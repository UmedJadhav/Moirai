//! Child process used to exercise durable-store termination boundaries.

use std::{
    env,
    error::Error,
    io::{self, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use moirai_core_types::{ScalarValue, TensorData, TensorValue};
use moirai_durable_store::{
    CommitFault, DurabilityLevel, DurableError, DurableStore, LifecyclePolicy, SnapshotTrigger,
    StorageEventMoment, StorageFaultPlan, StorageFaultPoint, StorageOperation, StorageTarget,
};

const LEFT_KEY: &str = "transaction/left";
const RIGHT_KEY: &str = "transaction/right";

fn record(value: i64) -> TensorData {
    let mut data = TensorData::new();
    data.insert("value", TensorValue::Scalar(ScalarValue::Int(value)))
        .expect("the child fixture is valid");
    data
}

fn stage_transaction(
    store: &DurableStore,
) -> Result<moirai_durable_store::Transaction, DurableError> {
    let mut transaction = store.begin()?;
    transaction.put(LEFT_KEY.to_owned(), record(11))?;
    transaction.put(RIGHT_KEY.to_owned(), record(29))?;
    Ok(transaction)
}

fn signal_and_park<T>(marker: &str, guard: &T) -> ! {
    println!("READY {marker}");
    io::stdout()
        .lock()
        .flush()
        .expect("the parent must receive the boundary marker");
    std::hint::black_box(guard);
    loop {
        std::thread::park();
    }
}

fn snapshot_boundary(operation: &str) -> Option<(StorageFaultPoint, StorageEventMoment)> {
    let (storage_operation, target, moment) = match operation {
        "before-snapshot-write" => (
            StorageOperation::Write,
            StorageTarget::SnapshotTemporary,
            StorageEventMoment::Before,
        ),
        "after-snapshot-write" => (
            StorageOperation::Write,
            StorageTarget::SnapshotTemporary,
            StorageEventMoment::AfterSuccess,
        ),
        "before-snapshot-sync" => (
            StorageOperation::SyncAll,
            StorageTarget::SnapshotTemporary,
            StorageEventMoment::Before,
        ),
        "after-snapshot-sync" => (
            StorageOperation::SyncAll,
            StorageTarget::SnapshotTemporary,
            StorageEventMoment::AfterSuccess,
        ),
        "before-snapshot-rename" => (
            StorageOperation::Rename,
            StorageTarget::Snapshot,
            StorageEventMoment::Before,
        ),
        "after-snapshot-rename" => (
            StorageOperation::Rename,
            StorageTarget::Snapshot,
            StorageEventMoment::AfterSuccess,
        ),
        "before-snapshot-directory-sync" => (
            StorageOperation::DirectorySync,
            StorageTarget::StoreDirectory,
            StorageEventMoment::Before,
        ),
        "after-snapshot-directory-sync" => (
            StorageOperation::DirectorySync,
            StorageTarget::StoreDirectory,
            StorageEventMoment::AfterSuccess,
        ),
        _ => return None,
    };
    Some((StorageFaultPoint::new(storage_operation, target), moment))
}

fn wal_boundary(operation: &str) -> Option<(StorageFaultPoint, StorageEventMoment, usize)> {
    let (storage_operation, moment, occurrence) = match operation {
        "before-append" => (StorageOperation::Write, StorageEventMoment::Before, 1),
        "after-append" => (StorageOperation::Write, StorageEventMoment::AfterSuccess, 1),
        "before-sync" => (StorageOperation::SyncData, StorageEventMoment::Before, 1),
        "after-sync" => (
            StorageOperation::SyncData,
            StorageEventMoment::AfterSuccess,
            1,
        ),
        _ => return None,
    };
    Some((
        StorageFaultPoint::new(storage_operation, StorageTarget::Wal),
        moment,
        occurrence,
    ))
}

fn recovery_boundary(operation: &str) -> Option<(StorageFaultPoint, StorageEventMoment, usize)> {
    let (storage_operation, target, moment, occurrence) = match operation {
        "before-recovery-truncate" => (
            StorageOperation::SetLen,
            StorageTarget::WalRecoveryTemporary,
            StorageEventMoment::Before,
            1,
        ),
        "after-recovery-truncate" => (
            StorageOperation::SetLen,
            StorageTarget::WalRecoveryTemporary,
            StorageEventMoment::AfterSuccess,
            1,
        ),
        "before-recovery-write" => (
            StorageOperation::Write,
            StorageTarget::WalRecoveryTemporary,
            StorageEventMoment::Before,
            1,
        ),
        "after-recovery-write" => (
            StorageOperation::Write,
            StorageTarget::WalRecoveryTemporary,
            StorageEventMoment::AfterSuccess,
            1,
        ),
        "before-recovery-sync" => (
            StorageOperation::SyncData,
            StorageTarget::WalRecoveryTemporary,
            StorageEventMoment::Before,
            1,
        ),
        "after-recovery-sync" => (
            StorageOperation::SyncData,
            StorageTarget::WalRecoveryTemporary,
            StorageEventMoment::AfterSuccess,
            1,
        ),
        "before-recovery-rename" => (
            StorageOperation::Rename,
            StorageTarget::Wal,
            StorageEventMoment::Before,
            1,
        ),
        "after-recovery-rename" => (
            StorageOperation::Rename,
            StorageTarget::Wal,
            StorageEventMoment::AfterSuccess,
            1,
        ),
        "before-recovery-directory-sync" => (
            StorageOperation::DirectorySync,
            StorageTarget::StoreDirectory,
            StorageEventMoment::Before,
            3,
        ),
        "after-recovery-directory-sync" => (
            StorageOperation::DirectorySync,
            StorageTarget::StoreDirectory,
            StorageEventMoment::AfterSuccess,
            3,
        ),
        _ => return None,
    };
    Some((
        StorageFaultPoint::new(storage_operation, target),
        moment,
        occurrence,
    ))
}

#[allow(
    clippy::too_many_lines,
    reason = "the explicit boundary table keeps persisted child-operation names auditable"
)]
fn lifecycle_boundary(operation: &str) -> Option<(StorageFaultPoint, StorageEventMoment, usize)> {
    let (storage_operation, target, moment, occurrence) = match operation {
        "before-bridge-write" => (
            StorageOperation::Write,
            StorageTarget::SnapshotTemporary,
            StorageEventMoment::Before,
            2,
        ),
        "after-bridge-write" => (
            StorageOperation::Write,
            StorageTarget::SnapshotTemporary,
            StorageEventMoment::AfterSuccess,
            2,
        ),
        "before-bridge-sync" => (
            StorageOperation::SyncAll,
            StorageTarget::SnapshotTemporary,
            StorageEventMoment::Before,
            2,
        ),
        "after-bridge-sync" => (
            StorageOperation::SyncAll,
            StorageTarget::SnapshotTemporary,
            StorageEventMoment::AfterSuccess,
            2,
        ),
        "before-bridge-directory-sync" => (
            StorageOperation::DirectorySync,
            StorageTarget::StoreDirectory,
            StorageEventMoment::Before,
            2,
        ),
        "after-bridge-directory-sync" => (
            StorageOperation::DirectorySync,
            StorageTarget::StoreDirectory,
            StorageEventMoment::AfterSuccess,
            2,
        ),
        "before-marker-write" => (
            StorageOperation::Write,
            StorageTarget::StoreStateTemporary,
            StorageEventMoment::Before,
            1,
        ),
        "after-marker-write" => (
            StorageOperation::Write,
            StorageTarget::StoreStateTemporary,
            StorageEventMoment::AfterSuccess,
            1,
        ),
        "before-marker-sync" => (
            StorageOperation::SyncAll,
            StorageTarget::StoreStateTemporary,
            StorageEventMoment::Before,
            1,
        ),
        "after-marker-sync" => (
            StorageOperation::SyncAll,
            StorageTarget::StoreStateTemporary,
            StorageEventMoment::AfterSuccess,
            1,
        ),
        "before-marker-rename" => (
            StorageOperation::Rename,
            StorageTarget::StoreState,
            StorageEventMoment::Before,
            1,
        ),
        "after-marker-rename" => (
            StorageOperation::Rename,
            StorageTarget::StoreState,
            StorageEventMoment::AfterSuccess,
            1,
        ),
        "before-marker-directory-sync" => (
            StorageOperation::DirectorySync,
            StorageTarget::StoreDirectory,
            StorageEventMoment::Before,
            3,
        ),
        "after-marker-directory-sync" => (
            StorageOperation::DirectorySync,
            StorageTarget::StoreDirectory,
            StorageEventMoment::AfterSuccess,
            3,
        ),
        "before-lifecycle-wal-truncate" => (
            StorageOperation::SetLen,
            StorageTarget::WalRecoveryTemporary,
            StorageEventMoment::Before,
            1,
        ),
        "after-lifecycle-wal-truncate" => (
            StorageOperation::SetLen,
            StorageTarget::WalRecoveryTemporary,
            StorageEventMoment::AfterSuccess,
            1,
        ),
        "before-lifecycle-wal-sync" => (
            StorageOperation::SyncData,
            StorageTarget::WalRecoveryTemporary,
            StorageEventMoment::Before,
            1,
        ),
        "after-lifecycle-wal-sync" => (
            StorageOperation::SyncData,
            StorageTarget::WalRecoveryTemporary,
            StorageEventMoment::AfterSuccess,
            1,
        ),
        "before-lifecycle-wal-rename" => (
            StorageOperation::Rename,
            StorageTarget::Wal,
            StorageEventMoment::Before,
            1,
        ),
        "after-lifecycle-wal-rename" => (
            StorageOperation::Rename,
            StorageTarget::Wal,
            StorageEventMoment::AfterSuccess,
            1,
        ),
        "before-lifecycle-wal-directory-sync" => (
            StorageOperation::DirectorySync,
            StorageTarget::StoreDirectory,
            StorageEventMoment::Before,
            4,
        ),
        "after-lifecycle-wal-directory-sync" => (
            StorageOperation::DirectorySync,
            StorageTarget::StoreDirectory,
            StorageEventMoment::AfterSuccess,
            4,
        ),
        "before-bridge-promotion" => (
            StorageOperation::Rename,
            StorageTarget::Snapshot,
            StorageEventMoment::Before,
            2,
        ),
        "after-bridge-promotion" => (
            StorageOperation::Rename,
            StorageTarget::Snapshot,
            StorageEventMoment::AfterSuccess,
            2,
        ),
        "before-lifecycle-final-sync" => (
            StorageOperation::DirectorySync,
            StorageTarget::StoreDirectory,
            StorageEventMoment::Before,
            5,
        ),
        "after-lifecycle-final-sync" => (
            StorageOperation::DirectorySync,
            StorageTarget::StoreDirectory,
            StorageEventMoment::AfterSuccess,
            5,
        ),
        _ => return None,
    };
    Some((
        StorageFaultPoint::new(storage_operation, target),
        moment,
        occurrence,
    ))
}

fn run_lifecycle_boundary(
    root: &Path,
    marker: &str,
    durability: DurabilityLevel,
    point: StorageFaultPoint,
    moment: StorageEventMoment,
    occurrence: usize,
) -> Result<(), Box<dyn Error>> {
    let marker_owned = marker.to_owned();
    let armed = Arc::new(AtomicBool::new(false));
    let observer_armed = Arc::clone(&armed);
    let matching_events = Arc::new(AtomicUsize::new(0));
    let observer_events = Arc::clone(&matching_events);
    let plan = StorageFaultPlan::new().with_observer(move |event| {
        if observer_armed.load(Ordering::Acquire)
            && event.point == point
            && event.moment == moment
            && observer_events.fetch_add(1, Ordering::AcqRel) + 1 == occurrence
        {
            signal_and_park(&marker_owned, &());
        }
    });
    let (store, _) = DurableStore::open_with_faults(root, durability, plan)?;
    armed.store(true, Ordering::Release);
    store.run_lifecycle(&LifecyclePolicy::reclaiming(SnapshotTrigger::Always))?;
    Err(format!("lifecycle boundary was not observed: {marker}").into())
}

fn run_recovery_boundary(
    root: &Path,
    marker: &str,
    durability: DurabilityLevel,
    point: StorageFaultPoint,
    moment: StorageEventMoment,
    occurrence: usize,
) -> Result<(), Box<dyn Error>> {
    let marker_owned = marker.to_owned();
    let plan = StorageFaultPlan::new().with_observer(move |event| {
        if event.point == point && event.occurrence == occurrence && event.moment == moment {
            signal_and_park(&marker_owned, &());
        }
    });
    drop(DurableStore::open_with_faults(root, durability, plan)?.0);
    Err(format!("recovery boundary was not observed: {marker}").into())
}

fn run_snapshot_boundary(
    root: &Path,
    marker: &str,
    durability: DurabilityLevel,
    point: StorageFaultPoint,
    moment: StorageEventMoment,
) -> Result<(), Box<dyn Error>> {
    drop(DurableStore::open(root, durability)?.0);
    let marker_owned = marker.to_owned();
    let armed = Arc::new(AtomicBool::new(false));
    let observer_armed = Arc::clone(&armed);
    let matching_events = Arc::new(AtomicUsize::new(0));
    let observer_events = Arc::clone(&matching_events);
    let plan = StorageFaultPlan::new().with_observer(move |event| {
        if observer_armed.load(Ordering::Acquire)
            && event.point == point
            && event.moment == moment
            && observer_events.fetch_add(1, Ordering::AcqRel) == 0
        {
            signal_and_park(&marker_owned, &());
        }
    });
    let (store, _) = DurableStore::open_with_faults(root, durability, plan)?;
    armed.store(true, Ordering::Release);
    stage_transaction(&store)?.commit()?;
    store.create_snapshot()?;
    Err(format!("snapshot boundary was not observed: {marker}").into())
}

fn run_wal_boundary(
    root: &Path,
    marker: &str,
    durability: DurabilityLevel,
    point: StorageFaultPoint,
    moment: StorageEventMoment,
    occurrence: usize,
) -> Result<(), Box<dyn Error>> {
    drop(DurableStore::open(root, durability)?.0);
    let marker_owned = marker.to_owned();
    let armed = Arc::new(AtomicBool::new(false));
    let observer_armed = Arc::clone(&armed);
    let matching_events = Arc::new(AtomicUsize::new(0));
    let observer_events = Arc::clone(&matching_events);
    let plan = StorageFaultPlan::new().with_observer(move |event| {
        if observer_armed.load(Ordering::Acquire)
            && event.point == point
            && event.moment == moment
            && observer_events.fetch_add(1, Ordering::AcqRel) + 1 == occurrence
        {
            signal_and_park(&marker_owned, &());
        }
    });
    let (store, _) = DurableStore::open_with_faults(root, durability, plan)?;
    armed.store(true, Ordering::Release);
    stage_transaction(&store)?.commit()?;
    Err(format!("WAL boundary was not observed: {marker}").into())
}

fn parse_durability(value: &str) -> Result<DurabilityLevel, Box<dyn Error>> {
    match value {
        "memory" => Ok(DurabilityLevel::Memory),
        "flush" => Ok(DurabilityLevel::Flush),
        "sync" => Ok(DurabilityLevel::Sync),
        unknown => Err(format!("unknown durability level: {unknown}").into()),
    }
}

fn run(root: &Path, operation: &str, durability: DurabilityLevel) -> Result<(), Box<dyn Error>> {
    if let Some((point, moment)) = snapshot_boundary(operation) {
        return run_snapshot_boundary(root, operation, durability, point, moment);
    }
    if let Some((point, moment, occurrence)) = wal_boundary(operation) {
        return run_wal_boundary(root, operation, durability, point, moment, occurrence);
    }
    if let Some((point, moment, occurrence)) = recovery_boundary(operation) {
        return run_recovery_boundary(root, operation, durability, point, moment, occurrence);
    }
    if let Some((point, moment, occurrence)) = lifecycle_boundary(operation) {
        return run_lifecycle_boundary(root, operation, durability, point, moment, occurrence);
    }
    let (store, _) = DurableStore::open(root, durability)?;
    match operation {
        "hold-open" => signal_and_park(operation, &store),
        "before-commit" => {
            let transaction = stage_transaction(&store)?;
            signal_and_park(operation, &transaction);
        }
        "after-commit" | "before-snapshot" => {
            stage_transaction(&store)?.commit()?;
            signal_and_park(operation, &store);
        }
        "after-publish" => run_publication_boundary(&store, operation),
        "after-snapshot" => {
            stage_transaction(&store)?.commit()?;
            store.create_snapshot()?;
            signal_and_park(operation, &store);
        }
        unknown => Err(format!("unknown child operation: {unknown}").into()),
    }
}

fn run_publication_boundary(store: &DurableStore, marker: &str) -> ! {
    // Publication is an in-memory event, so the public commit event is the
    // precise equivalent of the filesystem observer used for WAL operations.
    let result = stage_transaction(store)
        .and_then(|transaction| transaction.commit_with_fault(CommitFault::AfterPublish));
    assert!(
        matches!(
            &result,
            Err(DurableError::InjectedCrash(CommitFault::AfterPublish))
        ),
        "publication must interrupt the transaction: {result:?}"
    );
    signal_and_park(marker, store);
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut arguments = env::args_os().skip(1);
    let root = arguments.next().ok_or("missing store directory")?;
    let operation = arguments
        .next()
        .ok_or("missing child operation")?
        .into_string()
        .map_err(|_| "child operation is not valid UTF-8")?;
    let durability = arguments
        .next()
        .ok_or("missing durability level")?
        .into_string()
        .map_err(|_| "durability level is not valid UTF-8")?;
    if arguments.next().is_some() {
        return Err("unexpected child arguments".into());
    }
    run(Path::new(&root), &operation, parse_durability(&durability)?)
}
