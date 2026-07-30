//! Deterministic publication and cleanup fault qualification.
#![cfg(feature = "durability-qualification")]

use std::{fs, path::Path, thread};

use moirai_backup::{
    BackupError, BackupOptions, PublicationFailure, PublicationFaultPlan, PublicationFaultPoint,
    PublicationGate, PublicationOperation, PublicationWorkspace, RestoreOptions,
    StagingCleanupStep, create_backup, restore_backup, verify_backup,
};
use moirai_core_types::TensorData;
use moirai_durable_store::{DurabilityLevel, DurableStore};
use moirai_tensor_store::KeyValueStore;
use tempfile::TempDir;

fn create_source(path: &Path) {
    let (store, _) =
        DurableStore::open(path, DurabilityLevel::Sync).expect("create durable source");
    store
        .put("record/one".to_owned(), TensorData::default())
        .expect("commit source record");
}

fn fault_plan(
    workspace: PublicationWorkspace,
    operation: PublicationOperation,
    failure: PublicationFailure,
) -> PublicationFaultPlan {
    PublicationFaultPlan::new().fail_at(PublicationFaultPoint::new(workspace, operation), failure)
}

fn staging_paths(parent: &Path, prefix: &str) -> Vec<std::path::PathBuf> {
    fs::read_dir(parent)
        .expect("read test parent")
        .map(|entry| entry.expect("read directory entry").path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(prefix))
        })
        .collect()
}

fn canonical_publication_path(path: &Path) -> std::path::PathBuf {
    fs::canonicalize(path.parent().expect("publication parent"))
        .expect("canonicalize publication parent")
        .join(path.file_name().expect("publication name"))
}

#[test]
fn rename_failures_leave_no_destination_or_staging_workspace() {
    let temporary = TempDir::new().expect("create test root");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    create_source(&source);

    let options = BackupOptions::default().with_publication_fault_plan(fault_plan(
        PublicationWorkspace::Backup,
        PublicationOperation::Rename,
        PublicationFailure::PermissionDenied,
    ));
    let error = create_backup(&source, &backup, &options).expect_err("rename must fail");
    assert!(
        matches!(error, BackupError::Io { source, .. } if source.kind() == std::io::ErrorKind::PermissionDenied)
    );
    assert!(!backup.exists());
    assert!(staging_paths(temporary.path(), ".moirai-backup-").is_empty());

    let capacity_backup = temporary.path().join("capacity-backup");
    let options = BackupOptions::default().with_publication_fault_plan(fault_plan(
        PublicationWorkspace::Backup,
        PublicationOperation::Rename,
        PublicationFailure::DiskFull,
    ));
    let error = create_backup(&source, &capacity_backup, &options).expect_err("rename must fail");
    assert!(
        matches!(error, BackupError::Io { source, .. } if source.kind() == std::io::ErrorKind::StorageFull)
    );
    assert!(!capacity_backup.exists());

    create_backup(&source, &backup, &BackupOptions::default()).expect("create valid backup");
    let target = temporary.path().join("restored");
    let options = RestoreOptions::default().with_publication_fault_plan(fault_plan(
        PublicationWorkspace::Restore,
        PublicationOperation::Rename,
        PublicationFailure::ReadOnlyFilesystem,
    ));
    let error = restore_backup(&backup, &target, &options).expect_err("rename must fail");
    assert!(
        matches!(error, BackupError::Io { source, .. } if source.kind() == std::io::ErrorKind::ReadOnlyFilesystem)
    );
    assert!(!target.exists());
    assert!(staging_paths(temporary.path(), ".moirai-restore-").is_empty());
}

#[test]
fn parent_sync_failures_report_complete_but_uncertain_publication() {
    let temporary = TempDir::new().expect("create test root");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    create_source(&source);

    let options = BackupOptions::default().with_publication_fault_plan(fault_plan(
        PublicationWorkspace::Backup,
        PublicationOperation::SynchronizePublicationParent,
        PublicationFailure::InputOutput,
    ));
    let error = create_backup(&source, &backup, &options).expect_err("sync must be uncertain");
    assert!(matches!(
        error,
        BackupError::PublicationUncertain { destination, source }
            if destination == canonical_publication_path(&backup)
                && source.kind() == std::io::ErrorKind::Other
    ));
    verify_backup(&backup, &BackupOptions::default()).expect("published backup is complete");

    let target = temporary.path().join("restored");
    let options = RestoreOptions::default().with_publication_fault_plan(fault_plan(
        PublicationWorkspace::Restore,
        PublicationOperation::SynchronizePublicationParent,
        PublicationFailure::InputOutput,
    ));
    let error = restore_backup(&backup, &target, &options).expect_err("sync must be uncertain");
    assert!(matches!(
        error,
        BackupError::PublicationUncertain { destination, source }
            if destination == canonical_publication_path(&target)
                && source.kind() == std::io::ErrorKind::Other
    ));
    let (restored, _) =
        DurableStore::open(&target, DurabilityLevel::Sync).expect("published restore is complete");
    assert!(
        restored
            .get("record/one")
            .expect("read restored record")
            .is_some()
    );
}

#[test]
fn removal_failure_is_typed_and_retains_the_unpublished_workspace() {
    let temporary = TempDir::new().expect("create test root");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    create_source(&source);

    let plan = fault_plan(
        PublicationWorkspace::Backup,
        PublicationOperation::Rename,
        PublicationFailure::InputOutput,
    )
    .fail_at(
        PublicationFaultPoint::new(
            PublicationWorkspace::Backup,
            PublicationOperation::RemoveStaging,
        ),
        PublicationFailure::PermissionDenied,
    );
    let options = BackupOptions::default().with_publication_fault_plan(plan);
    let error = create_backup(&source, &backup, &options).expect_err("cleanup must fail");
    let retained = match error {
        BackupError::StagingCleanupFailed {
            staging,
            step: StagingCleanupStep::Remove,
            preceding,
            cleanup,
        } => {
            assert!(matches!(preceding.error(), Some(BackupError::Io { .. })));
            assert_eq!(cleanup.kind(), std::io::ErrorKind::PermissionDenied);
            staging
        }
        other => panic!("unexpected cleanup result: {other:?}"),
    };
    assert!(!backup.exists());
    assert!(retained.is_dir());
    fs::remove_dir_all(retained).expect("remove retained test workspace");

    create_backup(&source, &backup, &BackupOptions::default()).expect("create valid backup");
    let target = temporary.path().join("restored");
    let plan = fault_plan(
        PublicationWorkspace::Restore,
        PublicationOperation::Rename,
        PublicationFailure::InputOutput,
    )
    .fail_at(
        PublicationFaultPoint::new(
            PublicationWorkspace::Restore,
            PublicationOperation::RemoveStaging,
        ),
        PublicationFailure::PermissionDenied,
    );
    let options = RestoreOptions::default().with_publication_fault_plan(plan);
    let error = restore_backup(&backup, &target, &options).expect_err("cleanup must fail");
    let retained = match error {
        BackupError::StagingCleanupFailed {
            staging,
            step: StagingCleanupStep::Remove,
            preceding,
            cleanup,
        } => {
            assert!(matches!(preceding.error(), Some(BackupError::Io { .. })));
            assert_eq!(cleanup.kind(), std::io::ErrorKind::PermissionDenied);
            staging
        }
        other => panic!("unexpected cleanup result: {other:?}"),
    };
    assert!(!target.exists());
    assert!(retained.is_dir());
    fs::remove_dir_all(retained).expect("remove retained restore workspace");
}

#[test]
fn cleanup_sync_failure_is_typed_after_removal() {
    let temporary = TempDir::new().expect("create test root");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    create_source(&source);

    let plan = fault_plan(
        PublicationWorkspace::Backup,
        PublicationOperation::Rename,
        PublicationFailure::InputOutput,
    )
    .fail_at(
        PublicationFaultPoint::new(
            PublicationWorkspace::Backup,
            PublicationOperation::SynchronizeCleanupParent,
        ),
        PublicationFailure::InputOutput,
    );
    let options = BackupOptions::default().with_publication_fault_plan(plan);
    let error = create_backup(&source, &backup, &options).expect_err("cleanup sync must fail");
    match error {
        BackupError::StagingCleanupFailed {
            staging,
            step: StagingCleanupStep::SynchronizeParent,
            preceding,
            cleanup,
        } => {
            assert!(preceding.error().is_some());
            assert_eq!(cleanup.kind(), std::io::ErrorKind::Other);
            assert!(!staging.exists());
        }
        other => panic!("unexpected cleanup result: {other:?}"),
    }
    assert!(!backup.exists());
}

#[test]
fn successful_verification_reports_scratch_cleanup_failure() {
    let temporary = TempDir::new().expect("create test root");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    let scratch = temporary.path().join("scratch");
    fs::create_dir(&scratch).expect("create verification scratch");
    create_source(&source);
    create_backup(&source, &backup, &BackupOptions::default()).expect("create valid backup");

    let options = BackupOptions::default()
        .with_verification_scratch_parent(&scratch)
        .with_publication_fault_plan(fault_plan(
            PublicationWorkspace::Verification,
            PublicationOperation::RemoveStaging,
            PublicationFailure::PermissionDenied,
        ));
    let error = verify_backup(&backup, &options).expect_err("scratch cleanup must fail");
    let retained = match error {
        BackupError::StagingCleanupFailed {
            staging,
            step: StagingCleanupStep::Remove,
            preceding,
            cleanup,
        } => {
            assert!(preceding.error().is_none());
            assert_eq!(cleanup.kind(), std::io::ErrorKind::PermissionDenied);
            staging
        }
        other => panic!("unexpected cleanup result: {other:?}"),
    };
    assert!(retained.starts_with(fs::canonicalize(&scratch).expect("canonical scratch")));
    assert!(retained.is_dir());
    verify_backup(&backup, &BackupOptions::default()).expect("backup remains immutable and valid");
    fs::remove_dir_all(retained).expect("remove retained test workspace");
}

#[test]
fn synchronized_competitors_preserve_the_no_replace_winner() {
    let temporary = TempDir::new().expect("create test root");
    let first_source = temporary.path().join("first-source");
    let second_source = temporary.path().join("second-source");
    let destination = temporary.path().join("shared-destination");
    create_source(&first_source);
    create_source(&second_source);

    let gate = PublicationGate::pair();
    let plan = PublicationFaultPlan::new().gate_before_rename(PublicationWorkspace::Backup, gate);
    let first = {
        let source = first_source.clone();
        let destination = destination.clone();
        let plan = plan.clone();
        thread::spawn(move || {
            create_backup(
                source,
                destination,
                &BackupOptions::default().with_publication_fault_plan(plan),
            )
        })
    };
    let second = {
        let source = second_source.clone();
        let destination = destination.clone();
        let plan = plan.clone();
        thread::spawn(move || {
            create_backup(
                source,
                destination,
                &BackupOptions::default().with_publication_fault_plan(plan),
            )
        })
    };
    let first = first.join().expect("join first competitor");
    let second = second.join().expect("join second competitor");

    let winner = match (first, second) {
        (Ok(summary), Err(BackupError::DestinationExists(path)))
        | (Err(BackupError::DestinationExists(path)), Ok(summary)) => {
            assert_eq!(path, canonical_publication_path(&destination));
            summary
        }
        results => panic!("unexpected competing publication results: {results:?}"),
    };
    let verified =
        verify_backup(&destination, &BackupOptions::default()).expect("verify winning backup");
    assert_eq!(verified.store_identity(), winner.store_identity());
    assert_eq!(verified.state_digest(), winner.state_digest());
    assert!(staging_paths(temporary.path(), ".moirai-backup-").is_empty());
}
