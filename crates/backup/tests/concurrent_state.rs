#![allow(missing_docs)]

use std::{
    fmt::Display,
    sync::{Arc, Condvar, Mutex},
    thread,
    time::{Duration, Instant},
};

use moirai_backup::{
    BackupError, BackupOptions, RestoreOptions, create_backup, restore_backup, verify_backup,
};
use moirai_core_types::{ScalarValue, TensorData};
use moirai_durable_store::{
    DurabilityLevel, DurableError, DurableStore, LifecyclePolicy, SnapshotTrigger,
};
use moirai_performance_index::{IndexGeneration, RelationalRangeIndex};
use moirai_relational_engine::{Column, ColumnType, RelationalEngine, Row, Schema};
use moirai_store_validator::{ValidationPolicy, validate_store};
use moirai_tensor_store::KeyValueStore;
use tempfile::TempDir;

const SCHEDULE_REPETITIONS: usize = 8;
const PHASE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct PhaseState {
    arrived: usize,
    generation: u64,
}

#[derive(Debug)]
struct TimedBarrier {
    parties: usize,
    state: Mutex<PhaseState>,
    changed: Condvar,
}

impl TimedBarrier {
    fn new(parties: usize) -> Self {
        Self {
            parties,
            state: Mutex::new(PhaseState {
                arrived: 0,
                generation: 0,
            }),
            changed: Condvar::new(),
        }
    }

    fn wait(&self, name: &str) -> Result<(), String> {
        let deadline = Instant::now()
            .checked_add(PHASE_TIMEOUT)
            .ok_or_else(|| format!("{name} deadline overflow"))?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| format!("{name} barrier lock poisoned"))?;
        let generation = state.generation;
        state.arrived += 1;
        if state.arrived == self.parties {
            state.arrived = 0;
            state.generation = state.generation.saturating_add(1);
            self.changed.notify_all();
            return Ok(());
        }

        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| format!("{name} barrier timed out"))?;
            let (next, timeout) = self
                .changed
                .wait_timeout(state, remaining)
                .map_err(|_| format!("{name} barrier lock poisoned"))?;
            state = next;
            if state.generation != generation {
                return Ok(());
            }
            if timeout.timed_out() {
                return Err(format!("{name} barrier timed out"));
            }
        }
    }
}

fn context(error: impl Display, operation: &str) -> String {
    format!("{operation}: {error}")
}

fn row(value: i64) -> Row {
    let mut row = Row::new();
    row.insert("value", ScalarValue::Int(value))
        .expect("valid row column");
    row
}

fn create_relational_source(store: &DurableStore) {
    let relational = RelationalEngine::new(store.clone());
    relational
        .create_table(
            "numbers",
            Schema::new(vec![
                Column::new("value", ColumnType::Integer, false).expect("valid value column"),
            ])
            .expect("valid schema"),
        )
        .expect("create source table");
    for value in [3, 1, 2] {
        relational
            .insert("numbers", row(value))
            .expect("insert source row");
    }
}

fn require_thread<T>(name: &str, result: thread::Result<Result<T, String>>) -> T {
    match result {
        Ok(Ok(value)) => value,
        Ok(Err(error)) => panic!("{name} failed: {error}"),
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "the six-party barrier schedule stays linear so phase participation is auditable"
)]
fn run_schedule(
    store: &DurableStore,
    source: &std::path::Path,
    baseline_backup: &std::path::Path,
    attempted_backup: &std::path::Path,
    repetition: usize,
) {
    let staged = Arc::new(TimedBarrier::new(6));
    let observed = Arc::new(TimedBarrier::new(6));
    let committed = Arc::new(TimedBarrier::new(3));
    let key = format!("concurrent/{repetition:02}");

    thread::scope(|scope| {
        let writer_store = store.clone();
        let writer_key = key.clone();
        let writer_staged = Arc::clone(&staged);
        let writer_observed = Arc::clone(&observed);
        let writer_committed = Arc::clone(&committed);
        let writer = scope.spawn(move || -> Result<_, String> {
            let mut transaction = writer_store
                .begin()
                .map_err(|error| context(error, "begin writer transaction"))?;
            transaction
                .put(writer_key, TensorData::default())
                .map_err(|error| context(error, "stage writer value"))?;
            writer_staged.wait("writer staged")?;
            writer_observed.wait("writer observed")?;
            let commit = transaction
                .commit()
                .map_err(|error| context(error, "commit writer transaction"))?;
            writer_committed.wait("writer committed")?;
            Ok(commit)
        });

        let reader_store = store.clone();
        let reader_key = key.clone();
        let reader_staged = Arc::clone(&staged);
        let reader_observed = Arc::clone(&observed);
        let reader_committed = Arc::clone(&committed);
        let reader = scope.spawn(move || -> Result<(), String> {
            reader_staged.wait("reader staged")?;
            let before = reader_store
                .get(&reader_key)
                .map_err(|error| context(error, "read before commit"))?;
            let visibility = if before.is_none() {
                Ok(())
            } else {
                Err("reader observed an uncommitted value".to_owned())
            };
            reader_observed.wait("reader observed")?;
            reader_committed.wait("reader committed")?;
            visibility?;
            let after = reader_store
                .get(&reader_key)
                .map_err(|error| context(error, "read after commit"))?;
            if after == Some(TensorData::default()) {
                Ok(())
            } else {
                Err("reader did not observe the committed value".to_owned())
            }
        });

        let snapshot_store = store.clone();
        let snapshot_staged = Arc::clone(&staged);
        let snapshot_observed = Arc::clone(&observed);
        let snapshot_committed = Arc::clone(&committed);
        let snapshot = scope.spawn(move || -> Result<u64, String> {
            snapshot_staged.wait("snapshot staged")?;
            let overlap = snapshot_store.create_snapshot();
            let overlap_result = if matches!(overlap, Err(DurableError::TransactionBusy)) {
                Ok(())
            } else {
                Err(format!(
                    "snapshot overlap returned an unexpected result: {overlap:?}"
                ))
            };
            snapshot_observed.wait("snapshot observed")?;
            snapshot_committed.wait("snapshot committed")?;
            overlap_result?;
            match snapshot_store
                .run_lifecycle(&LifecyclePolicy::snapshot_only(SnapshotTrigger::Always))
                .map_err(|error| context(error, "run post-commit snapshot lifecycle"))?
            {
                moirai_durable_store::LifecycleOutcome::SnapshotCreated { snapshot, .. } => {
                    Ok(snapshot.wal_position)
                }
                moirai_durable_store::LifecycleOutcome::Skipped { .. } => {
                    Err("always-triggered snapshot was skipped".to_owned())
                }
            }
        });

        let validation_store = store.clone();
        let validation_staged = Arc::clone(&staged);
        let validation_observed = Arc::clone(&observed);
        let validation = scope.spawn(move || -> Result<(), String> {
            validation_staged.wait("validation staged")?;
            let result = validate_store(&validation_store, &ValidationPolicy::all())
                .map(|_| ())
                .map_err(|error| context(error, "validate overlapping store"));
            validation_observed.wait("validation observed")?;
            result
        });

        let rebuild_store = store.clone();
        let rebuild_staged = Arc::clone(&staged);
        let rebuild_observed = Arc::clone(&observed);
        let rebuild = scope.spawn(move || -> Result<usize, String> {
            rebuild_staged.wait("rebuild staged")?;
            let relational = RelationalEngine::new(rebuild_store);
            let generation = IndexGeneration::new(
                u64::try_from(repetition).map_err(|error| context(error, "index generation"))?,
            );
            let result = (|| {
                let index =
                    RelationalRangeIndex::rebuild(&relational, "numbers", "value", generation)
                        .map_err(|error| context(error, "rebuild relational range index"))?;
                let report = index
                    .check_invariants(&relational, generation)
                    .map_err(|error| context(error, "check rebuilt relational range index"))?;
                if report.is_valid() {
                    Ok(report.checked_entries())
                } else {
                    Err("rebuilt relational range index is invalid".to_owned())
                }
            })();
            rebuild_observed.wait("rebuild observed")?;
            result
        });

        let backup_staged = Arc::clone(&staged);
        let backup_observed = Arc::clone(&observed);
        let backup = scope.spawn(move || -> Result<(), String> {
            backup_staged.wait("backup staged")?;
            let result = (|| {
                verify_backup(baseline_backup, &BackupOptions::default())
                    .map_err(|error| context(error, "verify overlapping baseline backup"))?;
                match create_backup(source, attempted_backup, &BackupOptions::default()) {
                    Err(BackupError::Recovery {
                        source: DurableError::DirectoryAlreadyOpen(_),
                        ..
                    }) => {}
                    other => {
                        return Err(format!(
                            "live-source backup returned an unexpected result: {other:?}"
                        ));
                    }
                }
                if attempted_backup.exists() {
                    return Err("rejected live-source backup was published".to_owned());
                }
                Ok(())
            })();
            backup_observed.wait("backup observed")?;
            result
        });

        let commit = require_thread("writer", writer.join());
        require_thread("reader", reader.join());
        let snapshot_position = require_thread("snapshot", snapshot.join());
        require_thread("validation", validation.join());
        let indexed_entries = require_thread("rebuild", rebuild.join());
        require_thread("backup", backup.join());

        assert_eq!(commit.mutations, 1);
        assert_eq!(snapshot_position, commit.wal_position);
        assert_eq!(indexed_entries, 3);
    });
}

#[test]
fn barrier_schedules_preserve_commit_visibility_across_maintenance_operations() {
    let temporary = TempDir::new().expect("temporary directory");
    let source = temporary.path().join("source");
    let baseline_backup = temporary.path().join("baseline-backup");

    let (store, _) = DurableStore::open(&source, DurabilityLevel::Sync).expect("create source");
    create_relational_source(&store);
    drop(store);
    create_backup(&source, &baseline_backup, &BackupOptions::default())
        .expect("create baseline backup");

    let (store, _) = DurableStore::open(&source, DurabilityLevel::Sync).expect("reopen source");
    for repetition in 0..SCHEDULE_REPETITIONS {
        run_schedule(
            &store,
            &source,
            &baseline_backup,
            &temporary
                .path()
                .join(format!("rejected-live-backup-{repetition:02}")),
            repetition,
        );
    }
    drop(store);

    let (reopened, _) = DurableStore::open(&source, DurabilityLevel::Sync).expect("reopen source");
    let validation = validate_store(&reopened, &ValidationPolicy::all())
        .expect("validate source after concurrent schedules");
    assert!(validation.is_valid());
    for repetition in 0..SCHEDULE_REPETITIONS {
        assert_eq!(
            reopened
                .get(&format!("concurrent/{repetition:02}"))
                .expect("read reopened marker"),
            Some(TensorData::default())
        );
    }
    let expected = reopened.scan_prefix("").expect("capture reopened state");
    drop(reopened);

    let final_backup = temporary.path().join("final-backup");
    let restored = temporary.path().join("restored");
    create_backup(&source, &final_backup, &BackupOptions::default()).expect("create final backup");
    verify_backup(&final_backup, &BackupOptions::default()).expect("verify final backup");
    restore_backup(&final_backup, &restored, &RestoreOptions::default())
        .expect("restore final backup");

    let (restored, _) = DurableStore::open(&restored, DurabilityLevel::Sync)
        .expect("open restored concurrent state");
    assert_eq!(
        restored.scan_prefix("").expect("read restored state"),
        expected
    );
    assert!(
        validate_store(&restored, &ValidationPolicy::all())
            .expect("validate restored concurrent state")
            .is_valid()
    );
}
