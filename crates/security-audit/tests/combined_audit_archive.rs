#![allow(missing_docs)]

use std::{fs, fs::OpenOptions, io::Write, path::Path};

#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};

use moirai_security_audit::{
    Action, Actor, ArchiveCorrelation, AuditArchiveError, AuditArchiveRequest, AuditEvent,
    AuditLedgerError, AuditSink, CertificateFingerprint, DurableAuditSink, EventTimestamp,
    MAX_RECONCILIATION_JOURNAL_BYTES, Outcome, ReconciliationBoundary, ReconciliationRecord,
    RequestId, Target, TargetId, TargetKind, create_audit_archive, create_combined_audit_archive,
    reconciliation_journal_path, verify_audit_archive, verify_combined_audit_archive,
};
use rustix::fs::{FlockOperation, flock};
use tempfile::{TempDir, tempdir};

fn private_tempdir() -> TempDir {
    let directory = tempdir().expect("temporary directory");
    #[cfg(unix)]
    {
        let mut permissions = fs::metadata(directory.path())
            .expect("temporary directory metadata")
            .permissions();
        permissions.set_mode(0o700);
        fs::set_permissions(directory.path(), permissions).expect("protect temporary directory");
    }
    directory
}

fn event(sequence: u8) -> AuditEvent {
    AuditEvent::new(
        EventTimestamp::from_unix_millis(1_700_000_000_000 + u64::from(sequence)),
        Actor::Certificate(CertificateFingerprint::from_sha256([sequence; 32])),
        Action::Read,
        Target::new(
            TargetKind::Database,
            TargetId::new(format!("database-{sequence}")).expect("valid target"),
        ),
        Outcome::Succeeded,
        Some(RequestId::from_sha256([sequence; 32])),
    )
}

fn reconciliation(sequence: u8) -> ReconciliationRecord {
    ReconciliationRecord::new(
        EventTimestamp::from_unix_millis(1_700_000_100_000 + u64::from(sequence)),
        ReconciliationBoundary::ResponseDeliveryFailed,
        Action::Read,
        Outcome::Succeeded,
        RequestId::from_sha256([sequence; 32]),
        None,
        None,
    )
}

fn request() -> AuditArchiveRequest {
    AuditArchiveRequest::new(
        EventTimestamp::from_unix_millis(1_750_000_000_000),
        ArchiveCorrelation::new("operator-incident-42").expect("valid operator correlation"),
        ArchiveCorrelation::new("custody-transfer-7").expect("valid custody correlation"),
    )
}

fn closed_sources(path: &Path) -> (Vec<u8>, Vec<u8>) {
    let (sink, _) = DurableAuditSink::open(path, 1024 * 1024).expect("open ledger");
    sink.record(event(1)).expect("record first event");
    sink.record(event(2)).expect("record second event");
    sink.record_reconciliation(reconciliation(1))
        .expect("record reconciliation");
    drop(sink);
    (
        fs::read(path).expect("read ledger"),
        fs::read(reconciliation_journal_path(path)).expect("read reconciliation journal"),
    )
}

#[test]
fn combined_archive_round_trip_binds_both_exact_sources() {
    let directory = private_tempdir();
    let ledger = directory.path().join("audit.ledger");
    let archive = directory.path().join("audit-custody");
    let (ledger_bytes, reconciliation_bytes) = closed_sources(&ledger);

    let created = create_combined_audit_archive(&ledger, &archive, &request())
        .expect("create combined archive");
    let verified =
        verify_combined_audit_archive(&archive).expect("verify combined archive independently");

    assert_eq!(created, verified);
    assert_eq!(verified.ledger_entry_count(), 2);
    assert_eq!(verified.reconciliation_entry_count(), 1);
    assert_eq!(verified.ledger_byte_length(), ledger_bytes.len() as u64);
    assert_eq!(
        verified.reconciliation_byte_length(),
        reconciliation_bytes.len() as u64
    );
    assert_eq!(
        fs::read(archive.join("ledger.bin")).expect("archived ledger"),
        ledger_bytes
    );
    assert_eq!(
        fs::read(archive.join("reconciliation.bin")).expect("archived journal"),
        reconciliation_bytes
    );
    assert!(matches!(
        verify_audit_archive(&archive),
        Err(AuditArchiveError::InvalidMembership)
    ));
}

#[test]
fn existing_single_source_archive_contract_remains_available() {
    let directory = private_tempdir();
    let ledger = directory.path().join("audit.ledger");
    let archive = directory.path().join("ledger-only");
    closed_sources(&ledger);

    let created = create_audit_archive(&ledger, &archive, &request()).expect("create v1 archive");
    assert_eq!(
        created,
        verify_audit_archive(&archive).expect("verify v1 archive")
    );
    assert!(matches!(
        verify_combined_audit_archive(&archive),
        Err(AuditArchiveError::InvalidMembership)
    ));
}

#[test]
fn both_sources_must_exist_and_be_exclusively_leasable() {
    let directory = private_tempdir();
    let ledger = directory.path().join("audit.ledger");
    let archive = directory.path().join("missing-journal");
    closed_sources(&ledger);
    fs::remove_file(reconciliation_journal_path(&ledger)).expect("remove journal fixture");
    assert!(matches!(
        create_combined_audit_archive(&ledger, &archive, &request()),
        Err(AuditArchiveError::Io(_))
    ));
    assert!(!archive.exists());

    let leased_ledger = directory.path().join("leased.ledger");
    closed_sources(&leased_ledger);
    let journal = OpenOptions::new()
        .read(true)
        .open(reconciliation_journal_path(&leased_ledger))
        .expect("open journal");
    flock(&journal, FlockOperation::NonBlockingLockExclusive).expect("lease journal fixture");
    assert!(matches!(
        create_combined_audit_archive(
            &leased_ledger,
            directory.path().join("leased-archive"),
            &request()
        ),
        Err(AuditArchiveError::ReconciliationAlreadyOpen)
    ));
}

#[test]
fn torn_corrupt_and_oversized_journals_are_rejected_without_publication() {
    let directory = private_tempdir();
    let torn_ledger = directory.path().join("torn.ledger");
    let torn_archive = directory.path().join("torn-archive");
    closed_sources(&torn_ledger);
    OpenOptions::new()
        .append(true)
        .open(reconciliation_journal_path(&torn_ledger))
        .expect("open journal")
        .write_all(b"MRR")
        .expect("append torn frame");
    assert!(matches!(
        create_combined_audit_archive(&torn_ledger, &torn_archive, &request()),
        Err(AuditArchiveError::ReconciliationTorn { .. })
    ));
    assert!(!torn_archive.exists());

    let corrupt_ledger = directory.path().join("corrupt.ledger");
    let corrupt_archive = directory.path().join("corrupt-archive");
    let (_, mut journal) = closed_sources(&corrupt_ledger);
    journal[50] ^= 1;
    fs::write(reconciliation_journal_path(&corrupt_ledger), journal).expect("corrupt journal");
    assert!(matches!(
        create_combined_audit_archive(&corrupt_ledger, &corrupt_archive, &request()),
        Err(AuditArchiveError::Reconciliation(
            AuditLedgerError::Corrupt { .. }
        ))
    ));
    assert!(!corrupt_archive.exists());

    let large_ledger = directory.path().join("large.ledger");
    closed_sources(&large_ledger);
    OpenOptions::new()
        .write(true)
        .open(reconciliation_journal_path(&large_ledger))
        .expect("open journal")
        .set_len(MAX_RECONCILIATION_JOURNAL_BYTES + 1)
        .expect("extend journal");
    assert!(matches!(
        create_combined_audit_archive(
            &large_ledger,
            directory.path().join("large-archive"),
            &request()
        ),
        Err(AuditArchiveError::ReconciliationTooLarge)
    ));
}

#[test]
fn combined_archive_never_overwrites_or_adopts_temporary_paths() {
    let directory = private_tempdir();
    let ledger = directory.path().join("audit.ledger");
    let archive = directory.path().join("custody-copy");
    closed_sources(&ledger);
    create_combined_audit_archive(&ledger, &archive, &request()).expect("create archive");
    let manifest = fs::read(archive.join("manifest.json")).expect("read manifest");
    assert!(matches!(
        create_combined_audit_archive(&ledger, &archive, &request()),
        Err(AuditArchiveError::AlreadyExists)
    ));
    assert_eq!(
        fs::read(archive.join("manifest.json")).expect("preserved manifest"),
        manifest
    );

    let second = directory.path().join("second-copy");
    let temporary = directory.path().join(".second-copy.tmp");
    fs::create_dir(&temporary).expect("create preexisting temporary path");
    fs::write(temporary.join("evidence"), b"preserve").expect("write evidence");
    assert!(matches!(
        create_combined_audit_archive(&ledger, &second, &request()),
        Err(AuditArchiveError::TemporaryExists)
    ));
    assert_eq!(
        fs::read(temporary.join("evidence")).expect("preserved evidence"),
        b"preserve"
    );
}

#[cfg(unix)]
#[test]
fn source_journal_symlink_and_exposed_permissions_are_rejected() {
    let directory = private_tempdir();
    let ledger = directory.path().join("audit.ledger");
    closed_sources(&ledger);
    let journal = reconciliation_journal_path(&ledger);
    let saved = directory.path().join("saved-journal");
    fs::rename(&journal, &saved).expect("move journal");
    symlink(&saved, &journal).expect("link journal");
    assert!(matches!(
        create_combined_audit_archive(&ledger, directory.path().join("linked-copy"), &request()),
        Err(AuditArchiveError::Io(_))
    ));

    fs::remove_file(&journal).expect("remove link");
    fs::rename(&saved, &journal).expect("restore journal");
    let mut permissions = fs::metadata(&journal)
        .expect("journal metadata")
        .permissions();
    permissions.set_mode(0o640);
    fs::set_permissions(&journal, permissions).expect("expose journal");
    assert!(matches!(
        create_combined_audit_archive(
            &ledger,
            directory.path().join("permission-copy"),
            &request()
        ),
        Err(AuditArchiveError::UnsafeSourcePermissions)
    ));
}

#[cfg(unix)]
#[test]
fn verifier_rejects_member_tampering_links_permissions_and_extra_files() {
    let directory = private_tempdir();
    let ledger = directory.path().join("audit.ledger");
    closed_sources(&ledger);

    let mismatch = directory.path().join("digest-mismatch");
    create_combined_audit_archive(&ledger, &mismatch, &request()).expect("create archive");
    make_archive_writable(&mismatch);
    let manifest_path = mismatch.join("manifest.json");
    let mut manifest = fs::read_to_string(&manifest_path).expect("read manifest");
    let marker = "\"reconciliation_source_digest\":\"";
    let digest_start = manifest.find(marker).expect("digest field") + marker.len();
    let replacement = if &manifest[digest_start..=digest_start] == "0" {
        "1"
    } else {
        "0"
    };
    manifest.replace_range(digest_start..=digest_start, replacement);
    fs::write(&manifest_path, manifest).expect("change manifest");
    make_archive_read_only(&mismatch);
    assert!(matches!(
        verify_combined_audit_archive(&mismatch),
        Err(AuditArchiveError::ReconciliationDigestMismatch)
    ));

    let linked = directory.path().join("linked-member");
    create_combined_audit_archive(&ledger, &linked, &request()).expect("create archive");
    make_archive_writable(&linked);
    let member = linked.join("reconciliation.bin");
    fs::remove_file(&member).expect("remove member");
    symlink(reconciliation_journal_path(&ledger), &member).expect("link member");
    make_archive_read_only(&linked);
    assert!(matches!(
        verify_combined_audit_archive(&linked),
        Err(AuditArchiveError::UnsafeFileType)
    ));

    let extra = directory.path().join("extra-member");
    create_combined_audit_archive(&ledger, &extra, &request()).expect("create archive");
    make_archive_writable(&extra);
    fs::write(extra.join("unexpected"), b"x").expect("write unexpected member");
    make_archive_read_only(&extra);
    assert!(matches!(
        verify_combined_audit_archive(&extra),
        Err(AuditArchiveError::InvalidMembership)
    ));

    let exposed = directory.path().join("exposed-member");
    create_combined_audit_archive(&ledger, &exposed, &request()).expect("create archive");
    let journal = exposed.join("reconciliation.bin");
    let mut permissions = fs::metadata(&journal)
        .expect("member metadata")
        .permissions();
    permissions.set_mode(0o440);
    fs::set_permissions(&journal, permissions).expect("expose member");
    assert!(matches!(
        verify_combined_audit_archive(&exposed),
        Err(AuditArchiveError::UnsafeArchivePermissions)
    ));
}

#[cfg(unix)]
fn make_archive_writable(path: &Path) {
    let mut directory_permissions = fs::metadata(path).expect("archive metadata").permissions();
    directory_permissions.set_mode(0o700);
    fs::set_permissions(path, directory_permissions).expect("make archive writable");
    for name in ["ledger.bin", "reconciliation.bin", "manifest.json"] {
        let member = path.join(name);
        let mut permissions = fs::symlink_metadata(&member)
            .expect("member metadata")
            .permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(member, permissions).expect("make member writable");
    }
}

#[cfg(unix)]
fn make_archive_read_only(path: &Path) {
    for name in ["ledger.bin", "reconciliation.bin", "manifest.json"] {
        let member = path.join(name);
        if !fs::symlink_metadata(&member)
            .expect("member metadata")
            .file_type()
            .is_symlink()
        {
            let mut permissions = fs::metadata(&member)
                .expect("member metadata")
                .permissions();
            permissions.set_mode(0o400);
            fs::set_permissions(member, permissions).expect("make member read-only");
        }
    }
    let mut directory_permissions = fs::metadata(path).expect("archive metadata").permissions();
    directory_permissions.set_mode(0o500);
    fs::set_permissions(path, directory_permissions).expect("make archive read-only");
}
