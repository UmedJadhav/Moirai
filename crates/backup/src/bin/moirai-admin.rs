//! Local administrative commands for backup, verification, and restore.

#![forbid(unsafe_code)]

use std::{
    env,
    ffi::OsString,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use moirai_backup::{
    BackupError, BackupOptions, BackupSummary, RestoreOptions, StoreIdentity, create_backup,
    restore_backup, verify_backup,
};
use moirai_security_audit::{
    Action, Actor, ArchiveCorrelation, ArtifactId, AuditArchiveRequest, AuditEvent,
    CombinedAuditArchiveInfo, EventTimestamp, OperationId, Outcome, RequestId, SystemActor, Target,
    TargetId, TargetKind, create_combined_audit_archive, read_reconciliation_records,
    verify_combined_audit_archive,
};

const USAGE: &str = "usage: moirai-admin backup SOURCE DESTINATION\n       moirai-admin verify BACKUP\n       moirai-admin restore BACKUP TARGET EXPECTED_STORE_IDENTITY\n       moirai-admin audit-reconcile AUDIT_LEDGER REQUEST_CORRELATION|all AFTER_SEQUENCE LIMIT\n       moirai-admin audit-archive-create AUDIT_LEDGER ARCHIVE CREATED_AT_UNIX_MS OPERATOR_CORRELATION CUSTODY_CORRELATION\n       moirai-admin audit-archive-verify ARCHIVE";
const AUDIT_FAILURE_EXIT: u8 = 3;
const BACKUP_TARGET_ID: &str = "backup-artifact";
const RESTORE_TARGET_ID: &str = "restored-database";

enum Command {
    Backup {
        source: PathBuf,
        destination: PathBuf,
    },
    Verify {
        backup: PathBuf,
    },
    Restore {
        backup: PathBuf,
        target: PathBuf,
        expected_identity: StoreIdentity,
    },
    AuditReconcile {
        audit_ledger: PathBuf,
        request_id: Option<RequestId>,
        after_sequence: u64,
        maximum_records: usize,
    },
    AuditArchiveCreate {
        audit_ledger: PathBuf,
        archive: PathBuf,
        request: AuditArchiveRequest,
    },
    AuditArchiveVerify {
        archive: PathBuf,
    },
}

fn main() -> ExitCode {
    let Ok(command) = parse_arguments(env::args_os().skip(1)) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };

    execute(command)
}

fn execute(command: Command) -> ExitCode {
    match command {
        Command::Backup {
            source,
            destination,
        } => {
            let Some(operation_id) = allocate_operation_id("backup") else {
                return ExitCode::from(AUDIT_FAILURE_EXIT);
            };
            finish_audited(
                "backup",
                "backup complete",
                AuditMetadata {
                    actor: SystemActor::Backup,
                    action: Action::Backup,
                    target_kind: TargetKind::Backup,
                    target_id: BACKUP_TARGET_ID,
                },
                operation_id,
                None,
                create_backup(source, destination, &BackupOptions::default()),
            )
        }
        Command::Verify { backup } => match verify_backup(backup, &BackupOptions::default()) {
            Ok(summary) => {
                print_summary("backup verified", summary, None);
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("verify failed: {error}");
                ExitCode::FAILURE
            }
        },
        Command::Restore {
            backup,
            target,
            expected_identity,
        } => {
            let Some(operation_id) = allocate_operation_id("restore") else {
                return ExitCode::from(AUDIT_FAILURE_EXIT);
            };
            let result = restore_backup(
                backup,
                target,
                &RestoreOptions::default().with_expected_store_identity(expected_identity),
            );
            let artifact_id = result.as_ref().ok().map(|summary| summary.artifact_id());
            finish_audited(
                "restore",
                "restore complete",
                AuditMetadata {
                    actor: SystemActor::Restore,
                    action: Action::Restore,
                    target_kind: TargetKind::Database,
                    target_id: RESTORE_TARGET_ID,
                },
                operation_id,
                artifact_id,
                result,
            )
        }
        Command::AuditReconcile {
            audit_ledger,
            request_id,
            after_sequence,
            maximum_records,
        } => execute_audit_reconcile(audit_ledger, request_id, after_sequence, maximum_records),
        Command::AuditArchiveCreate {
            audit_ledger,
            archive,
            request,
        } => match create_combined_audit_archive(audit_ledger, archive, &request) {
            Ok(info) => print_audit_archive_info("audit_archive_created", &info),
            Err(error) => {
                eprintln!("audit archive creation failed: {error}");
                ExitCode::FAILURE
            }
        },
        Command::AuditArchiveVerify { archive } => match verify_combined_audit_archive(archive) {
            Ok(info) => print_audit_archive_info("audit_archive_verified", &info),
            Err(error) => {
                eprintln!("audit archive verification failed: {error}");
                ExitCode::FAILURE
            }
        },
    }
}

fn print_audit_archive_info(kind: &str, info: &CombinedAuditArchiveInfo) -> ExitCode {
    println!(
        "{}",
        serde_json::json!({
            "kind": kind,
            "manifest_version": moirai_security_audit::COMBINED_AUDIT_ARCHIVE_MANIFEST_VERSION,
            "ledger_version": info.ledger_version(),
            "ledger_entries": info.ledger_entry_count(),
            "ledger_bytes": info.ledger_byte_length(),
            "ledger_terminal_chain_digest": encode_hex(info.ledger_terminal_chain_digest()),
            "ledger_source_digest": encode_hex(info.ledger_source_digest()),
            "reconciliation_version": info.reconciliation_version(),
            "reconciliation_entries": info.reconciliation_entry_count(),
            "reconciliation_bytes": info.reconciliation_byte_length(),
            "reconciliation_terminal_chain_digest": encode_hex(
                info.reconciliation_terminal_chain_digest(),
            ),
            "reconciliation_source_digest": encode_hex(info.reconciliation_source_digest()),
            "archive_digest": encode_hex(info.archive_digest()),
            "created_at_utc_unix_ms": info.created_at_utc_unix_ms(),
            "operator_correlation": info.operator_correlation().as_str(),
            "custody_correlation": info.custody_correlation().as_str(),
        })
    );
    ExitCode::SUCCESS
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut encoded = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        write!(&mut encoded, "{byte:02x}").expect("writing to String cannot fail");
    }
    encoded
}

fn execute_audit_reconcile(
    audit_ledger: PathBuf,
    request_id: Option<RequestId>,
    after_sequence: u64,
    maximum_records: usize,
) -> ExitCode {
    let page = match read_reconciliation_records(
        audit_ledger,
        request_id,
        after_sequence,
        maximum_records,
    ) {
        Ok(page) => page,
        Err(error) => {
            eprintln!("audit reconciliation read failed: {error}");
            return ExitCode::FAILURE;
        }
    };
    for entry in page.records() {
        let record = entry.record();
        println!(
            "{}",
            serde_json::json!({
                "kind": "reconciliation_record",
                "sequence": entry.sequence(),
                "timestamp_unix_ms": record.timestamp().as_unix_millis(),
                "boundary": record.boundary(),
                "action": record.action(),
                "outcome": record.outcome(),
                "request_id": record.request_id(),
                "operation_id": record.operation_id(),
                "artifact_id": record.artifact_id(),
            })
        );
    }
    let recovery = page.recovery();
    println!(
        "{}",
        serde_json::json!({
            "kind": "reconciliation_summary",
            "verified_entries": recovery.entries(),
            "verified_bytes": recovery.valid_bytes(),
            "returned_records": page.records().len(),
            "has_more": page.has_more(),
        })
    );
    ExitCode::SUCCESS
}

fn finish_audited(
    operation: &str,
    success_message: &str,
    audit: AuditMetadata,
    operation_id: OperationId,
    artifact_id: Option<ArtifactId>,
    result: Result<BackupSummary, moirai_backup::BackupError>,
) -> ExitCode {
    let (summary, outcome, artifact_id) = match result {
        Ok(summary) => (
            Some(summary),
            Outcome::Succeeded,
            Some(summary.artifact_id()),
        ),
        Err(error) => {
            eprintln!(
                "{}",
                operation_failure_diagnostic(operation, operation_id, artifact_id, &error,)
            );
            (None, Outcome::Failed, artifact_id)
        }
    };

    if record_audit(audit, outcome, operation_id, artifact_id).is_err() {
        return ExitCode::from(AUDIT_FAILURE_EXIT);
    }

    if let Some(summary) = summary {
        print_summary(success_message, summary, Some(operation_id));
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn operation_failure_diagnostic(
    operation: &str,
    operation_id: OperationId,
    artifact_id: Option<ArtifactId>,
    error: &BackupError,
) -> String {
    format!(
        "{operation} failed operation_id={operation_id} artifact_id={}: {error}",
        display_artifact_id(artifact_id)
    )
}

fn allocate_operation_id(operation: &str) -> Option<OperationId> {
    let mut bytes = [0_u8; 16];
    if getrandom::fill(&mut bytes).is_err() {
        eprintln!("{operation} failed: secure correlation source unavailable");
        return None;
    }
    Some(OperationId::from_bytes(bytes))
}

#[derive(Clone, Copy)]
struct AuditMetadata {
    actor: SystemActor,
    action: Action,
    target_kind: TargetKind,
    target_id: &'static str,
}

fn record_audit(
    metadata: AuditMetadata,
    outcome: Outcome,
    operation_id: OperationId,
    artifact_id: Option<ArtifactId>,
) -> Result<(), ()> {
    let event = audit_event(metadata, outcome, operation_id, artifact_id)?;
    let encoded = event.to_json_line().map_err(|_| ())?;
    let stderr = io::stderr();
    let mut stderr = stderr.lock();
    stderr.write_all(&encoded).map_err(|_| ())?;
    stderr.flush().map_err(|_| ())
}

fn audit_event(
    metadata: AuditMetadata,
    outcome: Outcome,
    operation_id: OperationId,
    artifact_id: Option<ArtifactId>,
) -> Result<AuditEvent, ()> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let timestamp =
        EventTimestamp::from_unix_millis(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX));
    let target_id = TargetId::new(metadata.target_id).map_err(|_| ())?;
    Ok(AuditEvent::new(
        timestamp,
        Actor::System(metadata.actor),
        metadata.action,
        Target::new(metadata.target_kind, target_id),
        outcome,
        None,
    )
    .with_correlations(operation_id, artifact_id))
}

fn parse_arguments(mut arguments: impl Iterator<Item = OsString>) -> Result<Command, ()> {
    let command = arguments.next().ok_or(())?;
    match command.to_str() {
        Some("backup") => {
            let source = arguments.next().ok_or(())?.into();
            let destination = arguments.next().ok_or(())?.into();
            require_end(&mut arguments)?;
            Ok(Command::Backup {
                source,
                destination,
            })
        }
        Some("verify") => {
            let backup = arguments.next().ok_or(())?.into();
            require_end(&mut arguments)?;
            Ok(Command::Verify { backup })
        }
        Some("restore") => {
            let backup = arguments.next().ok_or(())?.into();
            let target = arguments.next().ok_or(())?.into();
            let expected_identity = arguments
                .next()
                .and_then(|value| value.into_string().ok())
                .and_then(|value| value.parse().ok())
                .ok_or(())?;
            require_end(&mut arguments)?;
            Ok(Command::Restore {
                backup,
                target,
                expected_identity,
            })
        }
        Some("audit-reconcile") => {
            let audit_ledger = arguments.next().ok_or(())?.into();
            let request_id = arguments
                .next()
                .and_then(|value| value.into_string().ok())
                .ok_or(())?;
            let request_id = if request_id == "all" {
                None
            } else {
                Some(request_id.parse().map_err(|_| ())?)
            };
            let after_sequence = parse_decimal(arguments.next())?;
            let maximum_records = parse_decimal(arguments.next())?;
            require_end(&mut arguments)?;
            Ok(Command::AuditReconcile {
                audit_ledger,
                request_id,
                after_sequence,
                maximum_records,
            })
        }
        Some("audit-archive-create") => {
            let audit_ledger = arguments.next().ok_or(())?.into();
            let archive = arguments.next().ok_or(())?.into();
            let created_at_utc = EventTimestamp::from_unix_millis(parse_decimal(arguments.next())?);
            let operator_correlation = arguments
                .next()
                .and_then(|value| value.into_string().ok())
                .ok_or(())?;
            let custody_correlation = arguments
                .next()
                .and_then(|value| value.into_string().ok())
                .ok_or(())?;
            require_end(&mut arguments)?;
            let request = AuditArchiveRequest::new(
                created_at_utc,
                ArchiveCorrelation::new(operator_correlation).map_err(|_| ())?,
                ArchiveCorrelation::new(custody_correlation).map_err(|_| ())?,
            );
            Ok(Command::AuditArchiveCreate {
                audit_ledger,
                archive,
                request,
            })
        }
        Some("audit-archive-verify") => {
            let archive = arguments.next().ok_or(())?.into();
            require_end(&mut arguments)?;
            Ok(Command::AuditArchiveVerify { archive })
        }
        _ => Err(()),
    }
}

fn parse_decimal<T: std::str::FromStr>(value: Option<OsString>) -> Result<T, ()> {
    value
        .and_then(|value| value.into_string().ok())
        .and_then(|value| value.parse().ok())
        .ok_or(())
}

fn print_summary(message: &str, summary: BackupSummary, operation_id: Option<OperationId>) {
    if let Some(operation_id) = operation_id {
        print!("{message} operation_id={operation_id} ");
    } else {
        print!("{message} ");
    }
    println!(
        "artifact_id={} identity={} state_digest={} records={} payload_files={} payload_bytes={} created_unix_seconds={}",
        display_artifact_id(Some(summary.artifact_id())),
        summary.store_identity(),
        summary.state_digest(),
        summary.record_count(),
        summary.payload_files(),
        summary.payload_bytes(),
        summary.created_unix_seconds(),
    );
}

fn display_artifact_id(artifact_id: Option<ArtifactId>) -> impl std::fmt::Display {
    artifact_id.map_or_else(
        || "unavailable".to_owned(),
        |identifier| identifier.to_string(),
    )
}

fn require_end(arguments: &mut impl Iterator<Item = OsString>) -> Result<(), ()> {
    if arguments.next().is_none() {
        Ok(())
    } else {
        Err(())
    }
}

#[cfg(all(test, feature = "durability-qualification"))]
mod tests {
    use std::error::Error as _;

    use moirai_backup::{
        PublicationFailure, PublicationFaultPlan, PublicationFaultPoint, PublicationOperation,
        PublicationWorkspace,
    };
    use moirai_durable_store::{DurabilityLevel, DurableStore};
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn cleanup_diagnostic_retains_both_failures_without_expanding_audit_schema() {
        let temporary = TempDir::new().expect("create test root");
        let source = temporary.path().join("source");
        let destination = temporary.path().join("destination");
        let (store, _) =
            DurableStore::open(&source, DurabilityLevel::Sync).expect("create source store");
        drop(store);
        let plan = PublicationFaultPlan::new()
            .fail_at(
                PublicationFaultPoint::new(
                    PublicationWorkspace::Backup,
                    PublicationOperation::Rename,
                ),
                PublicationFailure::InputOutput,
            )
            .fail_at(
                PublicationFaultPoint::new(
                    PublicationWorkspace::Backup,
                    PublicationOperation::RemoveStaging,
                ),
                PublicationFailure::PermissionDenied,
            );
        let error = create_backup(
            &source,
            &destination,
            &BackupOptions::default().with_publication_fault_plan(plan),
        )
        .expect_err("publication and cleanup must fail");
        let operation_id = OperationId::from_bytes([7_u8; 16]);
        let diagnostic = operation_failure_diagnostic("backup", operation_id, None, &error);
        assert!(diagnostic.contains("cleanup failure: injected publication permission denial"));
        assert!(
            diagnostic
                .contains("preceding operation failure: filesystem operation publish path failed")
        );
        assert!(diagnostic.contains(".moirai-backup-"));

        let preceding_context = error.source().expect("preceding operation context");
        assert!(
            preceding_context
                .to_string()
                .contains("filesystem operation publish path failed")
        );
        assert!(preceding_context.source().is_some());

        let event = audit_event(
            AuditMetadata {
                actor: SystemActor::Backup,
                action: Action::Backup,
                target_kind: TargetKind::Backup,
                target_id: BACKUP_TARGET_ID,
            },
            Outcome::Failed,
            operation_id,
            None,
        )
        .expect("build audit event")
        .to_json_line()
        .expect("encode audit event");
        let encoded = String::from_utf8(event).expect("audit event is UTF-8");
        assert!(!encoded.contains(".moirai-backup-"));
        assert!(!encoded.contains("permission denial"));
        assert!(!encoded.contains("publish path"));
    }
}
