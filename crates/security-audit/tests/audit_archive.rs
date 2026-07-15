#![allow(missing_docs)]

use std::{fs, fs::OpenOptions, io::Write, path::Path};

#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};

use moirai_security_audit::{
    Action, Actor, ArchiveCorrelation, AuditArchiveError, AuditArchiveRequest, AuditEvent,
    AuditLedgerError, AuditSink, CertificateFingerprint, DurableAuditSink, EventTimestamp, Outcome,
    RequestId, Target, TargetId, TargetKind, create_audit_archive, verify_audit_archive,
};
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

fn request() -> AuditArchiveRequest {
    AuditArchiveRequest::new(
        EventTimestamp::from_unix_millis(1_750_000_000_000),
        ArchiveCorrelation::new("operator-incident-42").expect("valid operator correlation"),
        ArchiveCorrelation::new("custody-transfer-7").expect("valid custody correlation"),
    )
}

fn closed_ledger(path: &Path) -> Vec<u8> {
    let (sink, _) = DurableAuditSink::open(path, 1024 * 1024).expect("open ledger");
    sink.record(event(1)).expect("record first event");
    sink.record(event(2)).expect("record second event");
    drop(sink);
    fs::read(path).expect("read closed ledger")
}

#[test]
fn archive_round_trip_binds_chain_content_and_custody() {
    let directory = private_tempdir();
    let ledger = directory.path().join("audit.ledger");
    let archive = directory.path().join("audit-2026-09-21");
    let source = closed_ledger(&ledger);

    let created = create_audit_archive(&ledger, &archive, &request()).expect("create archive");
    let verified = verify_audit_archive(&archive).expect("verify archive independently");

    assert_eq!(created, verified);
    assert_eq!(verified.entry_count(), 2);
    assert_eq!(verified.byte_length(), source.len() as u64);
    assert_eq!(verified.created_at_utc_unix_ms(), 1_750_000_000_000);
    assert_eq!(
        verified.operator_correlation().as_str(),
        "operator-incident-42"
    );
    assert_eq!(
        verified.custody_correlation().as_str(),
        "custody-transfer-7"
    );
    assert_eq!(
        fs::read(&ledger).expect("read source after archive"),
        source
    );
}

#[test]
fn archive_never_overwrites_an_existing_destination() {
    let directory = private_tempdir();
    let ledger = directory.path().join("audit.ledger");
    let archive = directory.path().join("audit-copy");
    closed_ledger(&ledger);
    create_audit_archive(&ledger, &archive, &request()).expect("create first archive");
    let manifest = fs::read(archive.join("manifest.json")).expect("read first manifest");

    assert!(matches!(
        create_audit_archive(&ledger, &archive, &request()),
        Err(AuditArchiveError::AlreadyExists)
    ));
    assert_eq!(
        fs::read(archive.join("manifest.json")).expect("read preserved manifest"),
        manifest
    );
}

#[test]
fn archive_requires_the_live_ledger_to_be_closed() {
    let directory = private_tempdir();
    let ledger = directory.path().join("audit.ledger");
    let archive = directory.path().join("audit-copy");
    let (sink, _) = DurableAuditSink::open(&ledger, 1024 * 1024).expect("open ledger");
    sink.record(event(1)).expect("record event");

    assert!(matches!(
        create_audit_archive(&ledger, &archive, &request()),
        Err(AuditArchiveError::SourceAlreadyOpen)
    ));
    assert!(!archive.exists());
}

#[test]
fn corrupt_and_torn_sources_are_rejected_without_artifacts() {
    let directory = private_tempdir();
    let corrupt_ledger = directory.path().join("corrupt.ledger");
    let corrupt_archive = directory.path().join("corrupt-copy");
    let mut corrupt = closed_ledger(&corrupt_ledger);
    corrupt[50] ^= 1;
    fs::write(&corrupt_ledger, &corrupt).expect("write corruption");
    assert!(matches!(
        create_audit_archive(&corrupt_ledger, &corrupt_archive, &request()),
        Err(AuditArchiveError::Ledger(AuditLedgerError::Corrupt { .. }))
    ));
    assert!(!corrupt_archive.exists());

    let torn_ledger = directory.path().join("torn.ledger");
    let torn_archive = directory.path().join("torn-copy");
    closed_ledger(&torn_ledger);
    OpenOptions::new()
        .append(true)
        .open(&torn_ledger)
        .expect("open ledger for torn write")
        .write_all(b"MRA")
        .expect("append torn header");
    assert!(matches!(
        create_audit_archive(&torn_ledger, &torn_archive, &request()),
        Err(AuditArchiveError::SourceTorn { .. })
    ));
    assert!(!torn_archive.exists());
}

#[cfg(unix)]
#[test]
fn source_symlinks_and_exposed_permissions_are_rejected() {
    let directory = private_tempdir();
    let ledger = directory.path().join("audit.ledger");
    closed_ledger(&ledger);
    let linked = directory.path().join("linked.ledger");
    symlink(&ledger, &linked).expect("create source symlink");
    assert!(matches!(
        create_audit_archive(&linked, directory.path().join("linked-copy"), &request()),
        Err(AuditArchiveError::Io(_))
    ));

    let mut permissions = fs::metadata(&ledger)
        .expect("ledger metadata")
        .permissions();
    permissions.set_mode(0o640);
    fs::set_permissions(&ledger, permissions).expect("expose source ledger");
    assert!(matches!(
        create_audit_archive(
            &ledger,
            directory.path().join("permission-copy"),
            &request()
        ),
        Err(AuditArchiveError::UnsafeSourcePermissions)
    ));
}

#[cfg(unix)]
#[test]
fn verifier_rejects_permission_torn_corrupt_and_manifest_mismatches() {
    let directory = private_tempdir();
    let ledger = directory.path().join("audit.ledger");
    let permission_archive = directory.path().join("permission-archive");
    closed_ledger(&ledger);
    create_audit_archive(&ledger, &permission_archive, &request()).expect("create archive");
    let mut directory_permissions = fs::metadata(&permission_archive)
        .expect("archive metadata")
        .permissions();
    directory_permissions.set_mode(0o700);
    fs::set_permissions(&permission_archive, directory_permissions).expect("expose archive");
    assert!(matches!(
        verify_audit_archive(&permission_archive),
        Err(AuditArchiveError::UnsafeArchivePermissions)
    ));

    let torn_archive = directory.path().join("torn-archive");
    create_audit_archive(&ledger, &torn_archive, &request()).expect("create torn fixture");
    make_archive_writable(&torn_archive);
    let archived_ledger = torn_archive.join("ledger.bin");
    let length = fs::metadata(&archived_ledger)
        .expect("archived ledger metadata")
        .len();
    OpenOptions::new()
        .write(true)
        .open(&archived_ledger)
        .expect("open archived ledger")
        .set_len(length - 1)
        .expect("truncate archived ledger");
    make_archive_read_only(&torn_archive);
    assert!(matches!(
        verify_audit_archive(&torn_archive),
        Err(AuditArchiveError::SourceTorn { .. })
    ));

    let mismatch_archive = directory.path().join("mismatch-archive");
    create_audit_archive(&ledger, &mismatch_archive, &request()).expect("create mismatch fixture");
    make_archive_writable(&mismatch_archive);
    let manifest_path = mismatch_archive.join("manifest.json");
    let manifest = fs::read_to_string(&manifest_path).expect("read manifest");
    let length = fs::metadata(mismatch_archive.join("ledger.bin"))
        .expect("archived ledger metadata")
        .len();
    let changed = manifest.replacen(&format!("\"byte_length\":{length}"), "\"byte_length\":1", 1);
    assert_ne!(changed, manifest);
    fs::write(&manifest_path, changed).expect("write changed manifest");
    make_archive_read_only(&mismatch_archive);
    assert!(matches!(
        verify_audit_archive(&mismatch_archive),
        Err(AuditArchiveError::LedgerMismatch)
    ));
}

#[cfg(unix)]
fn make_archive_writable(path: &Path) {
    let mut directory_permissions = fs::metadata(path).expect("archive metadata").permissions();
    directory_permissions.set_mode(0o700);
    fs::set_permissions(path, directory_permissions).expect("make archive directory writable");
    for name in ["ledger.bin", "manifest.json"] {
        let member = path.join(name);
        let mut permissions = fs::metadata(&member)
            .expect("member metadata")
            .permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(member, permissions).expect("make archive member writable");
    }
}

#[cfg(unix)]
fn make_archive_read_only(path: &Path) {
    for name in ["ledger.bin", "manifest.json"] {
        let member = path.join(name);
        let mut permissions = fs::metadata(&member)
            .expect("member metadata")
            .permissions();
        permissions.set_mode(0o400);
        fs::set_permissions(member, permissions).expect("make archive member read-only");
    }
    let mut directory_permissions = fs::metadata(path).expect("archive metadata").permissions();
    directory_permissions.set_mode(0o500);
    fs::set_permissions(path, directory_permissions).expect("make archive directory read-only");
}
