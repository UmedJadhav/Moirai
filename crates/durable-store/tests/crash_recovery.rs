#![allow(missing_docs)]

use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{Mutex, mpsc},
    thread,
    time::Duration,
};

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_durable_store::{
    DurabilityLevel, DurableError, DurableStore, LifecycleOutcome, LifecyclePolicy, RecoveryReport,
    RecoveryStop, SnapshotTrigger,
};
use moirai_store_validator::{ValidationPolicy, validate_store};
use moirai_tensor_store::KeyValueStore;
use tempfile::TempDir;

const CHILD_TIMEOUT: Duration = Duration::from_secs(10);
const LEFT_KEY: &str = "transaction/left";
const RIGHT_KEY: &str = "transaction/right";
static PROCESS_TEST_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Copy)]
struct Scenario {
    operation: &'static str,
    durability: DurabilityLevel,
    recovery: RecoveryPolicy,
}

#[derive(Debug, Clone, Copy)]
struct RecoveryReplacementScenario {
    operation: &'static str,
    replacement_published: bool,
    temporary: TemporaryState,
}

#[derive(Debug, Clone, Copy)]
struct LifecycleCrashScenario {
    operation: &'static str,
    wal_replaced: bool,
    bridge: TemporaryState,
}

#[derive(Debug, Clone, Copy)]
struct MarkerCrashScenario {
    operation: &'static str,
    installed: bool,
    temporary: TemporaryState,
}

#[derive(Debug, Clone, Copy)]
enum TemporaryState {
    Missing,
    Empty,
    Complete,
}

#[derive(Debug, Clone, Copy)]
enum RecoveryPolicy {
    Required,
    Forbidden,
    Optional,
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn spawn(root: &Path, operation: &str, durability: DurabilityLevel) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_moirai-crash-child"))
            .arg(root)
            .arg(operation)
            .arg(match durability {
                DurabilityLevel::Memory => "memory",
                DurabilityLevel::Flush => "flush",
                DurabilityLevel::Sync => "sync",
            })
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn crash child");
        Self { child: Some(child) }
    }

    fn wait_for_marker(&mut self, expected: &str) {
        let stdout = self
            .child
            .as_mut()
            .expect("child is present")
            .stdout
            .take()
            .expect("child stdout is piped");
        let (sender, receiver) = mpsc::sync_channel(1);
        let reader = thread::spawn(move || {
            let mut line = String::new();
            let result = BufReader::new(stdout)
                .read_line(&mut line)
                .map(|bytes| (bytes, line));
            let _ = sender.send(result);
        });

        let marker_read = match receiver.recv_timeout(CHILD_TIMEOUT) {
            Ok(result) => result.expect("read child marker"),
            Err(error) => {
                self.terminate();
                reader.join().expect("join marker reader");
                panic!("child marker timed out: {error}");
            }
        };
        reader.join().expect("join marker reader");
        assert_ne!(
            marker_read.0, 0,
            "child exited before reporting its boundary"
        );
        assert_eq!(marker_read.1.trim_end(), format!("READY {expected}"));
        assert_eq!(
            self.child
                .as_mut()
                .expect("child is present")
                .try_wait()
                .expect("inspect child"),
            None,
            "child must remain live until the parent terminates it"
        );
    }

    fn terminate(&mut self) {
        if let Some(mut child) = self.child.take() {
            if child
                .try_wait()
                .expect("inspect child before termination")
                .is_none()
            {
                child.kill().expect("terminate child at observed boundary");
            }
            let status = child.wait().expect("reap child");
            assert!(
                !status.success(),
                "boundary child must not exit successfully"
            );
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn value(data: &TensorData) -> i64 {
    match data.get("value") {
        Some(TensorValue::Scalar(ScalarValue::Int(value))) => *value,
        other => panic!("unexpected value: {other:?}"),
    }
}

fn record(value: i64) -> TensorData {
    let mut data = TensorData::new();
    data.insert("value", TensorValue::Scalar(ScalarValue::Int(value)))
        .expect("valid test record");
    data
}

fn recover(root: &Path) -> (RecoveryReport, BTreeMap<String, i64>) {
    let (store, report) = DurableStore::open(root, DurabilityLevel::Sync).expect("recover store");
    validate_store(&store, &ValidationPolicy::all())
        .expect("aggregate validation of recovered authoritative state");
    let state = store
        .scan_prefix("")
        .expect("scan recovered state")
        .into_iter()
        .map(|(key, data)| (key, value(&data)))
        .collect();
    (report, state)
}

fn terminate_at(root: &Path, operation: &str, durability: DurabilityLevel) {
    let mut child = ChildGuard::spawn(root, operation, durability);
    child.wait_for_marker(operation);
    child.terminate();
}

fn classify_atomic_state(state: &BTreeMap<String, i64>) -> bool {
    let committed = BTreeMap::from([(LEFT_KEY.to_owned(), 11), (RIGHT_KEY.to_owned(), 29)]);
    if state == &committed {
        true
    } else if state.is_empty() {
        false
    } else {
        panic!("a transaction must recover in full or not at all: {state:?}");
    }
}

fn assert_recovery_is_stable(root: &Path, policy: RecoveryPolicy) -> (RecoveryReport, bool) {
    let (first_report, first_state) = recover(root);
    let recovered = classify_atomic_state(&first_state);
    assert!(
        matches!(
            (policy, recovered),
            (RecoveryPolicy::Required | RecoveryPolicy::Optional, true)
                | (RecoveryPolicy::Forbidden | RecoveryPolicy::Optional, false)
        ),
        "recovered state {recovered} violates policy {policy:?}"
    );
    for attempt in 1..10 {
        let (report, state) = recover(root);
        assert_eq!(
            report, first_report,
            "recovery report changed on attempt {attempt}"
        );
        assert_eq!(
            state, first_state,
            "recovery state changed on attempt {attempt}"
        );
    }
    (first_report, recovered)
}

#[test]
fn process_termination_at_commit_boundaries_matches_the_acknowledgement_model() {
    let _process_test = PROCESS_TEST_LOCK.lock().expect("lock process test suite");
    let scenarios = [
        Scenario {
            operation: "before-commit",
            durability: DurabilityLevel::Sync,
            recovery: RecoveryPolicy::Forbidden,
        },
        Scenario {
            operation: "before-append",
            durability: DurabilityLevel::Sync,
            recovery: RecoveryPolicy::Forbidden,
        },
        Scenario {
            operation: "after-append",
            durability: DurabilityLevel::Sync,
            recovery: RecoveryPolicy::Optional,
        },
        Scenario {
            operation: "before-sync",
            durability: DurabilityLevel::Sync,
            recovery: RecoveryPolicy::Optional,
        },
        Scenario {
            operation: "after-sync",
            durability: DurabilityLevel::Sync,
            recovery: RecoveryPolicy::Required,
        },
        Scenario {
            operation: "after-publish",
            durability: DurabilityLevel::Sync,
            recovery: RecoveryPolicy::Required,
        },
        Scenario {
            operation: "after-commit",
            durability: DurabilityLevel::Sync,
            recovery: RecoveryPolicy::Required,
        },
    ];

    for scenario in scenarios {
        let directory = TempDir::new().expect("temporary store directory");
        terminate_at(directory.path(), scenario.operation, scenario.durability);
        let (report, recovered) = assert_recovery_is_stable(directory.path(), scenario.recovery);
        assert_eq!(report.stop, RecoveryStop::Clean, "{}", scenario.operation);
        assert_eq!(
            report.replayed_transactions,
            usize::from(recovered),
            "{}",
            scenario.operation
        );
    }
}

#[test]
fn process_termination_around_snapshot_calls_recovers_a_complete_state() {
    let _process_test = PROCESS_TEST_LOCK.lock().expect("lock process test suite");
    for operation in ["before-snapshot", "after-snapshot"] {
        let directory = TempDir::new().expect("temporary store directory");
        terminate_at(directory.path(), operation, DurabilityLevel::Sync);
        let (report, _) = assert_recovery_is_stable(directory.path(), RecoveryPolicy::Required);
        assert_eq!(report.stop, RecoveryStop::Clean, "{operation}");
        if operation == "before-snapshot" {
            assert_eq!(report.snapshot_records, 0);
            assert_eq!(report.replayed_transactions, 1);
        } else {
            assert_eq!(report.snapshot_records, 2);
            assert_eq!(report.replayed_transactions, 0);
        }
    }
}

#[test]
fn process_termination_at_snapshot_storage_boundaries_is_atomic() {
    let _process_test = PROCESS_TEST_LOCK.lock().expect("lock process test suite");
    let scenarios = [
        ("before-snapshot-write", false),
        ("after-snapshot-write", false),
        ("before-snapshot-sync", false),
        ("after-snapshot-sync", false),
        ("before-snapshot-rename", false),
        ("after-snapshot-rename", true),
        ("before-snapshot-directory-sync", true),
        ("after-snapshot-directory-sync", true),
    ];

    for (operation, snapshot_installed) in scenarios {
        let directory = TempDir::new().expect("temporary store directory");
        terminate_at(directory.path(), operation, DurabilityLevel::Sync);
        let snapshot_path = directory.path().join("snapshot.bin");
        let temporary_path = directory.path().join("snapshot.tmp");
        assert_eq!(snapshot_path.exists(), snapshot_installed, "{operation}");
        assert_eq!(temporary_path.exists(), !snapshot_installed, "{operation}");
        if temporary_path.exists() {
            let temporary_bytes = fs::metadata(&temporary_path)
                .expect("temporary snapshot metadata")
                .len();
            assert_eq!(
                temporary_bytes == 0,
                operation == "before-snapshot-write",
                "{operation}"
            );
        }
        let (report, _) = assert_recovery_is_stable(directory.path(), RecoveryPolicy::Required);
        assert_eq!(report.stop, RecoveryStop::Clean, "{operation}");
        assert_eq!(
            report.snapshot_records,
            2 * usize::from(snapshot_installed),
            "{operation}"
        );
        assert_eq!(
            report.replayed_transactions,
            usize::from(!snapshot_installed),
            "{operation}"
        );
        assert!(!temporary_path.exists(), "{operation}");
    }
}

#[test]
fn process_termination_releases_the_directory_lease_without_losing_state() {
    let _process_test = PROCESS_TEST_LOCK.lock().expect("lock process test suite");
    let directory = TempDir::new().expect("temporary store directory");
    let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
        .expect("open store for seed data");
    let mut transaction = store.begin().expect("begin seed transaction");
    transaction
        .put(LEFT_KEY.to_owned(), record(11))
        .expect("stage left value");
    transaction
        .put(RIGHT_KEY.to_owned(), record(29))
        .expect("stage right value");
    transaction.commit().expect("commit seed transaction");
    drop(store);

    let mut child = ChildGuard::spawn(directory.path(), "hold-open", DurabilityLevel::Sync);
    child.wait_for_marker("hold-open");
    assert!(matches!(
        DurableStore::open(directory.path(), DurabilityLevel::Sync),
        Err(DurableError::DirectoryAlreadyOpen(_))
    ));

    child.terminate();
    let (report, _) = assert_recovery_is_stable(directory.path(), RecoveryPolicy::Required);
    assert_eq!(report.stop, RecoveryStop::Clean);
    assert_eq!(report.replayed_transactions, 1);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the explicit process-boundary matrix keeps artifact expectations auditable"
)]
fn process_termination_at_recovery_replacement_boundaries_preserves_authority() {
    let _process_test = PROCESS_TEST_LOCK.lock().expect("lock process test suite");
    let scenarios = [
        RecoveryReplacementScenario {
            operation: "before-recovery-truncate",
            replacement_published: false,
            temporary: TemporaryState::Empty,
        },
        RecoveryReplacementScenario {
            operation: "after-recovery-truncate",
            replacement_published: false,
            temporary: TemporaryState::Empty,
        },
        RecoveryReplacementScenario {
            operation: "before-recovery-write",
            replacement_published: false,
            temporary: TemporaryState::Empty,
        },
        RecoveryReplacementScenario {
            operation: "after-recovery-write",
            replacement_published: false,
            temporary: TemporaryState::Complete,
        },
        RecoveryReplacementScenario {
            operation: "before-recovery-sync",
            replacement_published: false,
            temporary: TemporaryState::Complete,
        },
        RecoveryReplacementScenario {
            operation: "after-recovery-sync",
            replacement_published: false,
            temporary: TemporaryState::Complete,
        },
        RecoveryReplacementScenario {
            operation: "before-recovery-rename",
            replacement_published: false,
            temporary: TemporaryState::Complete,
        },
        RecoveryReplacementScenario {
            operation: "after-recovery-rename",
            replacement_published: true,
            temporary: TemporaryState::Missing,
        },
        RecoveryReplacementScenario {
            operation: "before-recovery-directory-sync",
            replacement_published: true,
            temporary: TemporaryState::Missing,
        },
        RecoveryReplacementScenario {
            operation: "after-recovery-directory-sync",
            replacement_published: true,
            temporary: TemporaryState::Missing,
        },
    ];

    for scenario in scenarios {
        let directory = TempDir::new().expect("temporary store directory");
        let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("open store for seed data");
        stage_seed_transaction(&store);
        drop(store);
        let wal_path = directory.path().join("store.wal");
        let valid_wal = fs::read(&wal_path).expect("read valid WAL");
        let mut damaged_wal = valid_wal.clone();
        damaged_wal.push(0x7f);
        fs::write(&wal_path, &damaged_wal).expect("append incomplete WAL suffix");

        terminate_at(directory.path(), scenario.operation, DurabilityLevel::Sync);
        assert_eq!(
            fs::read(&wal_path).expect("read WAL after termination"),
            if scenario.replacement_published {
                valid_wal.clone()
            } else {
                damaged_wal
            },
            "{}",
            scenario.operation
        );
        let temporary_path = directory.path().join("store.wal.recovery.tmp");
        match scenario.temporary {
            TemporaryState::Missing => assert!(!temporary_path.exists(), "{}", scenario.operation),
            TemporaryState::Empty => assert_eq!(
                fs::metadata(&temporary_path)
                    .expect("recovery temporary metadata")
                    .len(),
                0,
                "{}",
                scenario.operation
            ),
            TemporaryState::Complete => assert_eq!(
                fs::read(&temporary_path).expect("read recovery temporary"),
                valid_wal,
                "{}",
                scenario.operation
            ),
        }

        let (report, state) = recover(directory.path());
        assert!(classify_atomic_state(&state), "{}", scenario.operation);
        assert_eq!(
            report.stop,
            if scenario.replacement_published {
                RecoveryStop::Clean
            } else {
                RecoveryStop::Truncated
            },
            "{}",
            scenario.operation
        );
        for attempt in 1..10 {
            let (reopen_report, reopened_state) = recover(directory.path());
            assert_eq!(
                reopen_report.stop,
                RecoveryStop::Clean,
                "{} reopen {attempt}",
                scenario.operation
            );
            assert_eq!(
                reopened_state, state,
                "{} reopen {attempt}",
                scenario.operation
            );
        }
        assert_eq!(
            fs::read(&wal_path).expect("read repaired WAL"),
            valid_wal,
            "{}",
            scenario.operation
        );
        assert!(
            !temporary_path.exists(),
            "successful recovery must consume its replacement: {}",
            scenario.operation
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the explicit lifecycle matrix keeps every namespace boundary auditable"
)]
fn process_termination_during_reclamation_recovers_one_complete_generation() {
    let _process_test = PROCESS_TEST_LOCK.lock().expect("lock process test suite");
    let scenarios = [
        LifecycleCrashScenario {
            operation: "before-bridge-write",
            wal_replaced: false,
            bridge: TemporaryState::Empty,
        },
        LifecycleCrashScenario {
            operation: "after-bridge-write",
            wal_replaced: false,
            bridge: TemporaryState::Complete,
        },
        LifecycleCrashScenario {
            operation: "before-bridge-sync",
            wal_replaced: false,
            bridge: TemporaryState::Complete,
        },
        LifecycleCrashScenario {
            operation: "after-bridge-sync",
            wal_replaced: false,
            bridge: TemporaryState::Complete,
        },
        LifecycleCrashScenario {
            operation: "before-bridge-directory-sync",
            wal_replaced: false,
            bridge: TemporaryState::Complete,
        },
        LifecycleCrashScenario {
            operation: "after-bridge-directory-sync",
            wal_replaced: false,
            bridge: TemporaryState::Complete,
        },
        LifecycleCrashScenario {
            operation: "before-lifecycle-wal-truncate",
            wal_replaced: false,
            bridge: TemporaryState::Complete,
        },
        LifecycleCrashScenario {
            operation: "after-lifecycle-wal-truncate",
            wal_replaced: false,
            bridge: TemporaryState::Complete,
        },
        LifecycleCrashScenario {
            operation: "before-lifecycle-wal-sync",
            wal_replaced: false,
            bridge: TemporaryState::Complete,
        },
        LifecycleCrashScenario {
            operation: "after-lifecycle-wal-sync",
            wal_replaced: false,
            bridge: TemporaryState::Complete,
        },
        LifecycleCrashScenario {
            operation: "before-lifecycle-wal-rename",
            wal_replaced: false,
            bridge: TemporaryState::Complete,
        },
        LifecycleCrashScenario {
            operation: "after-lifecycle-wal-rename",
            wal_replaced: true,
            bridge: TemporaryState::Complete,
        },
        LifecycleCrashScenario {
            operation: "before-lifecycle-wal-directory-sync",
            wal_replaced: true,
            bridge: TemporaryState::Complete,
        },
        LifecycleCrashScenario {
            operation: "after-lifecycle-wal-directory-sync",
            wal_replaced: true,
            bridge: TemporaryState::Complete,
        },
        LifecycleCrashScenario {
            operation: "before-bridge-promotion",
            wal_replaced: true,
            bridge: TemporaryState::Complete,
        },
        LifecycleCrashScenario {
            operation: "after-bridge-promotion",
            wal_replaced: true,
            bridge: TemporaryState::Missing,
        },
        LifecycleCrashScenario {
            operation: "before-lifecycle-final-sync",
            wal_replaced: true,
            bridge: TemporaryState::Missing,
        },
        LifecycleCrashScenario {
            operation: "after-lifecycle-final-sync",
            wal_replaced: true,
            bridge: TemporaryState::Missing,
        },
    ];

    for scenario in scenarios {
        let directory = TempDir::new().expect("temporary store directory");
        let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("open store for seed data");
        stage_seed_transaction(&store);
        drop(store);
        let wal_path = directory.path().join("store.wal");
        let snapshot_path = directory.path().join("snapshot.bin");
        let bridge_path = directory.path().join("snapshot.reclaim.tmp");
        let valid_wal = fs::read(&wal_path).expect("read valid WAL");

        terminate_at(directory.path(), scenario.operation, DurabilityLevel::Sync);
        assert!(snapshot_path.exists(), "{}", scenario.operation);
        assert_eq!(
            fs::metadata(&wal_path).expect("WAL metadata").len(),
            if scenario.wal_replaced {
                0
            } else {
                u64::try_from(valid_wal.len()).expect("WAL length")
            },
            "{}",
            scenario.operation
        );
        match scenario.bridge {
            TemporaryState::Missing => assert!(!bridge_path.exists(), "{}", scenario.operation),
            TemporaryState::Empty => assert_eq!(
                fs::metadata(&bridge_path).expect("bridge metadata").len(),
                0,
                "{}",
                scenario.operation
            ),
            TemporaryState::Complete => assert!(
                fs::metadata(&bridge_path).expect("bridge metadata").len() > 0,
                "{}",
                scenario.operation
            ),
        }

        let (report, state) = recover(directory.path());
        assert!(classify_atomic_state(&state), "{}", scenario.operation);
        assert_eq!(report.stop, RecoveryStop::Clean, "{}", scenario.operation);
        assert_eq!(report.snapshot_records, 2, "{}", scenario.operation);
        assert_eq!(report.replayed_transactions, 0, "{}", scenario.operation);
        assert!(!bridge_path.exists(), "{}", scenario.operation);
        assert!(
            !directory.path().join("store.wal.recovery.tmp").exists(),
            "{}",
            scenario.operation
        );
        assert!(
            !directory.path().join("snapshot.tmp").exists(),
            "{}",
            scenario.operation
        );
        let expected_wal_bytes = if scenario.wal_replaced {
            0
        } else {
            u64::try_from(valid_wal.len()).expect("WAL length")
        };
        for attempt in 1..10 {
            let (reopened, reopen_report) =
                DurableStore::open(directory.path(), DurabilityLevel::Sync)
                    .expect("reopen reclaimed store");
            validate_store(&reopened, &ValidationPolicy::all())
                .expect("validate reopened reclaimed store");
            let diagnostics = reopened
                .lifecycle_diagnostics()
                .expect("lifecycle diagnostics");
            assert_eq!(diagnostics.wal_bytes, expected_wal_bytes);
            assert_eq!(
                diagnostics.recovery_floor,
                if scenario.wal_replaced {
                    0
                } else {
                    expected_wal_bytes
                }
            );
            assert_eq!(reopen_report.stop, RecoveryStop::Clean);
            assert_eq!(
                reopened.scan_prefix("").expect("scan reopened state"),
                vec![
                    (LEFT_KEY.to_owned(), record(11)),
                    (RIGHT_KEY.to_owned(), record(29)),
                ],
                "{} reopen {attempt}",
                scenario.operation
            );
            drop(reopened);
        }
    }
}

#[test]
fn process_termination_at_required_snapshot_marker_boundaries_preserves_state() {
    let _process_test = PROCESS_TEST_LOCK.lock().expect("lock process test suite");
    let scenarios = [
        MarkerCrashScenario {
            operation: "before-marker-write",
            installed: false,
            temporary: TemporaryState::Empty,
        },
        MarkerCrashScenario {
            operation: "after-marker-write",
            installed: false,
            temporary: TemporaryState::Complete,
        },
        MarkerCrashScenario {
            operation: "before-marker-sync",
            installed: false,
            temporary: TemporaryState::Complete,
        },
        MarkerCrashScenario {
            operation: "after-marker-sync",
            installed: false,
            temporary: TemporaryState::Complete,
        },
        MarkerCrashScenario {
            operation: "before-marker-rename",
            installed: false,
            temporary: TemporaryState::Complete,
        },
        MarkerCrashScenario {
            operation: "after-marker-rename",
            installed: true,
            temporary: TemporaryState::Missing,
        },
        MarkerCrashScenario {
            operation: "before-marker-directory-sync",
            installed: true,
            temporary: TemporaryState::Missing,
        },
        MarkerCrashScenario {
            operation: "after-marker-directory-sync",
            installed: true,
            temporary: TemporaryState::Missing,
        },
    ];

    for scenario in scenarios {
        let directory = TempDir::new().expect("temporary store directory");
        let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
            .expect("open store for seed data");
        stage_seed_transaction(&store);
        let wal_bytes = store.wal_position();
        drop(store);
        let marker_path = directory.path().join("store.state");
        let temporary_path = directory.path().join("store.state.tmp");

        terminate_at(directory.path(), scenario.operation, DurabilityLevel::Sync);
        assert_eq!(
            marker_path.exists(),
            scenario.installed,
            "{}",
            scenario.operation
        );
        match scenario.temporary {
            TemporaryState::Missing => {
                assert!(!temporary_path.exists(), "{}", scenario.operation);
            }
            TemporaryState::Empty => assert_eq!(
                fs::metadata(&temporary_path)
                    .expect("marker temporary metadata")
                    .len(),
                0,
                "{}",
                scenario.operation
            ),
            TemporaryState::Complete => assert!(
                fs::metadata(&temporary_path)
                    .expect("marker temporary metadata")
                    .len()
                    > 0,
                "{}",
                scenario.operation
            ),
        }
        assert_eq!(
            fs::metadata(directory.path().join("store.wal"))
                .expect("WAL metadata")
                .len(),
            wal_bytes,
            "marker publication must precede WAL replacement: {}",
            scenario.operation
        );

        let (report, state) = recover(directory.path());
        assert!(classify_atomic_state(&state));
        assert_eq!(report.snapshot_records, 2);
        assert_eq!(report.replayed_transactions, 0);
        assert_eq!(report.stop, RecoveryStop::Clean);
        assert!(!temporary_path.exists());
    }
}

#[test]
fn repeated_recovery_and_snapshot_publication_keep_storage_bounded() {
    let _process_test = PROCESS_TEST_LOCK.lock().expect("lock process test suite");
    let directory = TempDir::new().expect("temporary store directory");
    let (store, _) = DurableStore::open(directory.path(), DurabilityLevel::Sync)
        .expect("open store for seed data");
    stage_seed_transaction(&store);
    let wal_path = directory.path().join("store.wal");
    let snapshot_path = directory.path().join("snapshot.bin");
    let initial_wal_length = fs::metadata(&wal_path).expect("WAL metadata").len();
    let first = store
        .run_lifecycle(&LifecyclePolicy::reclaiming(SnapshotTrigger::Always))
        .expect("create and reclaim baseline snapshot");
    assert!(matches!(
        first,
        LifecycleOutcome::SnapshotCreated {
            snapshot,
            reclaimed_wal_bytes,
        } if snapshot.wal_position == 0 && reclaimed_wal_bytes == initial_wal_length
    ));
    let wal_length = 0;
    let snapshot_length = fs::metadata(&snapshot_path)
        .expect("snapshot metadata")
        .len();

    for iteration in 0..32 {
        let outcome = store
            .run_lifecycle(&LifecyclePolicy::reclaiming(SnapshotTrigger::Always))
            .expect("replace and reclaim snapshot");
        assert!(matches!(
            outcome,
            LifecycleOutcome::SnapshotCreated {
                snapshot,
                reclaimed_wal_bytes: 0,
            } if snapshot.wal_position == 0
        ));
        let diagnostics = store
            .lifecycle_diagnostics()
            .expect("lifecycle diagnostics");
        assert_eq!(diagnostics.wal_bytes, 0);
        assert_eq!(diagnostics.recovery_floor, 0);
        assert_eq!(diagnostics.reclaimable_wal_bytes, 0);
        assert_eq!(
            fs::metadata(&wal_path).expect("WAL metadata").len(),
            wal_length,
            "snapshot iteration {iteration} grew the WAL"
        );
        assert!(
            fs::metadata(&snapshot_path)
                .expect("snapshot metadata")
                .len()
                <= snapshot_length.saturating_add(32),
            "snapshot iteration {iteration} exceeded the bounded metadata allowance"
        );
        assert!(!directory.path().join("snapshot.tmp").exists());
        assert!(!directory.path().join("snapshot.reclaim.tmp").exists());
        assert!(!directory.path().join("store.wal.recovery.tmp").exists());
    }
    drop(store);

    for iteration in 0..32 {
        OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("open WAL for suffix")
            .write_all(&[0x7f])
            .expect("append incomplete suffix");
        let (recovered, report) =
            DurableStore::open(directory.path(), DurabilityLevel::Sync).expect("repair WAL suffix");
        validate_store(&recovered, &ValidationPolicy::all())
            .expect("validate repaired authoritative state");
        assert_eq!(report.stop, RecoveryStop::Truncated);
        assert_eq!(
            fs::metadata(&wal_path).expect("WAL metadata").len(),
            wal_length,
            "recovery iteration {iteration} retained damaged bytes"
        );
        assert!(!directory.path().join("store.wal.recovery.tmp").exists());
        drop(recovered);
    }
}

fn stage_seed_transaction(store: &DurableStore) {
    let mut transaction = store.begin().expect("begin seed transaction");
    transaction
        .put(LEFT_KEY.to_owned(), record(11))
        .expect("stage left value");
    transaction
        .put(RIGHT_KEY.to_owned(), record(29))
        .expect("stage right value");
    transaction.commit().expect("commit seed transaction");
}
