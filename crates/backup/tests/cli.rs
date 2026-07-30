//! Process-level qualification for the local backup administration command.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use moirai_backup::{BackupOptions, BackupSummary, verify_backup};
use moirai_durable_store::{DurabilityLevel, DurableStore};
use moirai_security_audit::{
    Action, AuditSink, DurableAuditSink, EventTimestamp, Outcome, ReconciliationBoundary,
    ReconciliationRecord, RequestId,
};
use serde_json::{Value, json};

static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new(label: &str) -> Self {
        let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "moirai-backup-cli-{}-{sequence}-{label}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create isolated test directory");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(arguments: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_moirai-admin"))
        .args(arguments)
        .output()
        .expect("run administration command")
}

fn run_words(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_moirai-admin"))
        .args(arguments)
        .output()
        .expect("run administration command")
}

fn assert_success(output: &Output, message: &str, summary: BackupSummary) {
    assert!(output.status.success(), "stderr: {:?}", output.stderr);
    let stdout = String::from_utf8(output.stdout.clone()).expect("success output is UTF-8");
    let operation = if message == "backup verified" {
        String::new()
    } else {
        let operation_id = field_value(&stdout, "operation_id").expect("operation id");
        assert_correlation(&operation_id);
        format!(" operation_id={operation_id}")
    };
    let artifact_id = summary.artifact_id().to_string();
    assert_eq!(
        stdout,
        format!(
            "{message}{operation} artifact_id={artifact_id} identity={} state_digest={} records={} payload_files={} payload_bytes={} created_unix_seconds={}\n",
            summary.store_identity(),
            summary.state_digest(),
            summary.record_count(),
            summary.payload_files(),
            summary.payload_bytes(),
            summary.created_unix_seconds(),
        )
    );
    assert!(human_stderr(output).is_empty());
}

fn create_backup_with_command(source: &Path, backup: &Path) -> BackupSummary {
    let output = run(&[Path::new("backup"), source, backup]);
    let summary = verify_backup(backup, &BackupOptions::default()).expect("verify created backup");
    assert_success(&output, "backup complete", summary);
    assert_audit(
        &output,
        "backup",
        "backup",
        "backup",
        "backup-artifact",
        "succeeded",
        &[source, backup],
    );
    summary
}

fn human_stderr(output: &Output) -> String {
    let stderr = String::from_utf8(output.stderr.clone()).expect("stderr is UTF-8");
    let mut human = String::new();
    for line in stderr.lines().filter(|line| !line.starts_with('{')) {
        if let Some(operation_start) = line.find(" operation_id=") {
            if let Some(message_start) = line[operation_start..].find(": ") {
                human.push_str(&line[..operation_start]);
                human.push_str(&line[operation_start + message_start..]);
            } else {
                human.push_str(line);
            }
        } else {
            human.push_str(line);
        }
        human.push('\n');
    }
    human
}

fn audit_records(output: &Output) -> Vec<Value> {
    let stderr = String::from_utf8(output.stderr.clone()).expect("stderr is UTF-8");
    stderr
        .lines()
        .filter(|line| line.starts_with('{'))
        .map(|line| serde_json::from_str(line).expect("audit record is valid JSON"))
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn assert_audit(
    output: &Output,
    actor: &str,
    action: &str,
    target_kind: &str,
    target_id: &str,
    outcome: &str,
    forbidden_paths: &[&Path],
) {
    let records = audit_records(output);
    assert_eq!(records.len(), 1, "stderr: {:?}", output.stderr);
    let record = &records[0];
    let object = record.as_object().expect("audit record is an object");
    assert!(matches!(object.len(), 6 | 7));
    assert!(
        record["timestamp_unix_ms"]
            .as_u64()
            .is_some_and(|timestamp| timestamp > 0)
    );
    assert_eq!(record["actor"], json!({ "kind": "system", "id": actor }));
    assert_eq!(record["action"], action);
    assert_eq!(
        record["target"],
        json!({ "kind": target_kind, "id": target_id })
    );
    assert_eq!(record["outcome"], outcome);
    assert!(record.get("request_id").is_none());
    let operation_id = record["operation_id"]
        .as_str()
        .expect("operation id is a string");
    assert_correlation(operation_id);
    let artifact_id = record.get("artifact_id").map(|value| {
        let value = value.as_str().expect("artifact id is a string");
        assert_correlation(value);
        value
    });

    let encoded = record.to_string();
    for forbidden in forbidden_paths {
        assert!(
            !encoded.contains(forbidden.to_string_lossy().as_ref()),
            "audit record disclosed command input: {encoded}"
        );
    }
    assert!(!encoded.contains("secret-marker"));
    let visible = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(visible.contains(&format!("operation_id={operation_id}")));
    if let Some(artifact_id) = artifact_id {
        assert!(visible.contains(&format!("artifact_id={artifact_id}")));
    }
}

fn field_value(line: &str, field: &str) -> Option<String> {
    let prefix = format!("{field}=");
    line.split_ascii_whitespace()
        .find_map(|part| part.strip_prefix(&prefix))
        .map(str::to_owned)
}

fn assert_correlation(value: &str) {
    assert_eq!(value.len(), 32);
    assert!(
        value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    );
}

#[test]
fn backup_verify_and_restore_complete_as_separate_processes() {
    let temporary = TestDirectory::new("round-trip-secret-marker");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    let restored = temporary.path().join("restored");

    let (store, _) =
        DurableStore::open(&source, DurabilityLevel::Sync).expect("create source durable store");
    drop(store);

    let summary = create_backup_with_command(&source, &backup);
    let verify = run(&[Path::new("verify"), &backup]);
    assert_success(&verify, "backup verified", summary);
    assert!(audit_records(&verify).is_empty());
    let identity = summary.store_identity().to_string();
    let restore = run(&[
        Path::new("restore"),
        &backup,
        &restored,
        Path::new(&identity),
    ]);
    assert_success(&restore, "restore complete", summary);
    assert_audit(
        &restore,
        "restore",
        "restore",
        "database",
        "restored-database",
        "succeeded",
        &[&backup, &restored, Path::new(&identity)],
    );

    let (restored_store, _) =
        DurableStore::open(&restored, DurabilityLevel::Sync).expect("open restored durable store");
    assert!(restored_store.is_empty().expect("read restored store"));
}

#[test]
fn backup_refuses_an_existing_destination_without_changing_it() {
    let temporary = TestDirectory::new("backup-overwrite");
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let sentinel = destination.join("sentinel");

    let (store, _) =
        DurableStore::open(&source, DurabilityLevel::Sync).expect("create source durable store");
    drop(store);
    fs::create_dir(&destination).expect("create existing destination");
    fs::write(&sentinel, b"keep").expect("write destination sentinel");

    let output = run(&[Path::new("backup"), &source, &destination]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = human_stderr(&output);
    assert!(stderr.starts_with("backup failed: destination already exists: "));
    assert!(stderr.contains(destination.to_str().expect("test path is UTF-8")));
    assert_audit(
        &output,
        "backup",
        "backup",
        "backup",
        "backup-artifact",
        "failed",
        &[&source, &destination],
    );
    assert_eq!(
        fs::read(sentinel).expect("read destination sentinel"),
        b"keep"
    );
}

#[test]
fn restore_refuses_an_existing_target_without_changing_it() {
    let temporary = TestDirectory::new("restore-overwrite");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    let target = temporary.path().join("target");
    let sentinel = target.join("sentinel");

    let (store, _) =
        DurableStore::open(&source, DurabilityLevel::Sync).expect("create source durable store");
    drop(store);
    let summary = create_backup_with_command(&source, &backup);
    fs::create_dir(&target).expect("create existing target");
    fs::write(&sentinel, b"keep").expect("write target sentinel");

    let identity = summary.store_identity().to_string();
    let output = run(&[Path::new("restore"), &backup, &target, Path::new(&identity)]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = human_stderr(&output);
    assert!(stderr.starts_with("restore failed: destination already exists: "));
    assert!(stderr.contains(target.to_str().expect("test path is UTF-8")));
    assert_audit(
        &output,
        "restore",
        "restore",
        "database",
        "restored-database",
        "failed",
        &[&backup, &target, Path::new(&identity)],
    );
    assert_eq!(fs::read(sentinel).expect("read target sentinel"), b"keep");
}

#[test]
fn operations_refuse_in_place_paths() {
    let temporary = TestDirectory::new("in-place");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");

    let (store, _) =
        DurableStore::open(&source, DurabilityLevel::Sync).expect("create source durable store");
    drop(store);

    let backup_in_place = run(&[Path::new("backup"), &source, &source]);
    assert_eq!(backup_in_place.status.code(), Some(1));
    let stderr = human_stderr(&backup_in_place);
    assert_eq!(
        stderr,
        "backup failed: source and destination must be different directories\n"
    );
    assert_audit(
        &backup_in_place,
        "backup",
        "backup",
        "backup",
        "backup-artifact",
        "failed",
        &[&source],
    );
    let (store, _) =
        DurableStore::open(&source, DurabilityLevel::Sync).expect("source remains openable");
    drop(store);

    let summary = create_backup_with_command(&source, &backup);
    let identity = summary.store_identity().to_string();
    let restore_in_place = run(&[Path::new("restore"), &backup, &backup, Path::new(&identity)]);
    assert_eq!(restore_in_place.status.code(), Some(1));
    let stderr = human_stderr(&restore_in_place);
    assert_eq!(
        stderr,
        "restore failed: source and destination must be different directories\n"
    );
    assert_audit(
        &restore_in_place,
        "restore",
        "restore",
        "database",
        "restored-database",
        "failed",
        &[&backup, Path::new(&identity)],
    );
    let verify = run(&[Path::new("verify"), &backup]);
    assert_success(&verify, "backup verified", summary);
    assert!(audit_records(&verify).is_empty());
}

#[test]
fn restore_rejects_the_wrong_identity_without_publishing_target() {
    let temporary = TestDirectory::new("wrong-identity");
    let source = temporary.path().join("source");
    let backup = temporary.path().join("backup");
    let target = temporary.path().join("target");

    let (store, _) =
        DurableStore::open(&source, DurabilityLevel::Sync).expect("create source durable store");
    drop(store);
    let summary = create_backup_with_command(&source, &backup);
    let actual = summary.store_identity().to_string();
    let wrong = if actual == "0".repeat(64) {
        "1".repeat(64)
    } else {
        "0".repeat(64)
    };

    let output = run(&[Path::new("restore"), &backup, &target, Path::new(&wrong)]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = human_stderr(&output);
    assert!(stderr.starts_with("restore failed: store identity mismatch: expected "));
    assert!(stderr.contains(&wrong));
    assert!(stderr.contains(&actual));
    assert_audit(
        &output,
        "restore",
        "restore",
        "database",
        "restored-database",
        "failed",
        &[&backup, &target, Path::new(&wrong), Path::new(&actual)],
    );
    assert!(!target.exists());
}

#[test]
fn separate_failed_attempts_receive_distinct_operation_correlations() {
    let temporary = TestDirectory::new("unique-correlations");
    let source = temporary.path().join("source");
    let first = temporary.path().join("first");
    let second = temporary.path().join("second");
    let (store, _) =
        DurableStore::open(&source, DurabilityLevel::Sync).expect("create source durable store");
    drop(store);
    fs::create_dir(&first).expect("create first existing destination");
    fs::create_dir(&second).expect("create second existing destination");

    let first_output = run(&[Path::new("backup"), &source, &first]);
    let second_output = run(&[Path::new("backup"), &source, &second]);
    assert_eq!(first_output.status.code(), Some(1));
    assert_eq!(second_output.status.code(), Some(1));
    let first_record = audit_records(&first_output)
        .pop()
        .expect("first audit event");
    let second_record = audit_records(&second_output)
        .pop()
        .expect("second audit event");

    assert_ne!(first_record["operation_id"], second_record["operation_id"]);
    assert!(first_record.get("artifact_id").is_none());
    assert!(second_record.get("artifact_id").is_none());
}

#[test]
fn malformed_invocations_return_usage_status() {
    for arguments in [
        Vec::<&str>::new(),
        vec!["unknown"],
        vec!["backup", "source"],
        vec!["backup", "source", "destination", "extra"],
        vec!["verify"],
        vec!["verify", "backup", "extra"],
        vec!["audit-reconcile"],
        vec!["audit-reconcile", "ledger", "all", "0"],
        vec!["audit-reconcile", "ledger", "invalid", "0", "10"],
        vec!["audit-reconcile", "ledger", "all", "invalid", "10"],
        vec!["audit-reconcile", "ledger", "all", "0", "0", "extra"],
        vec!["audit-archive-create"],
        vec![
            "audit-archive-create",
            "ledger",
            "archive",
            "invalid",
            "operator",
            "custody",
        ],
        vec![
            "audit-archive-create",
            "ledger",
            "archive",
            "1",
            "INVALID",
            "custody",
        ],
        vec![
            "audit-archive-create",
            "ledger",
            "archive",
            "1",
            "operator",
            "custody",
            "extra",
        ],
        vec!["audit-archive-verify"],
        vec!["audit-archive-verify", "archive", "extra"],
        vec!["restore", "backup"],
        vec!["restore", "backup", "target"],
        vec!["restore", "backup", "target", "not-an-identity"],
        vec![
            "restore",
            "backup",
            "target",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "extra",
        ],
    ] {
        let output = run_words(&arguments);
        assert_eq!(output.status.code(), Some(2), "arguments: {arguments:?}");
        assert!(output.stdout.is_empty());
        assert!(
            output.stderr.starts_with(b"usage: moirai-admin"),
            "arguments: {arguments:?}"
        );
        assert!(audit_records(&output).is_empty());
    }
}

#[test]
fn reconciliation_command_verifies_filters_and_pages_closed_journal() {
    let directory = TestDirectory::new("audit-reconciliation");
    let ledger = directory.path().join("security.ledger");
    let request_id = RequestId::from_sha256([0x41; 32]);
    let other_request_id = RequestId::from_sha256([0x42; 32]);
    let (sink, _) = DurableAuditSink::open(&ledger, 1024 * 1024).expect("open audit ledger");
    for (sequence, correlation) in [(1_u64, request_id), (2, other_request_id), (3, request_id)] {
        sink.record_reconciliation(ReconciliationRecord::new(
            EventTimestamp::from_unix_millis(1_700_000_000_000 + sequence),
            ReconciliationBoundary::ResponseDeliveryFailed,
            Action::Write,
            Outcome::Succeeded,
            correlation,
            None,
            None,
        ))
        .expect("record reconciliation");
    }
    drop(sink);

    let output = run_words(&[
        "audit-reconcile",
        ledger.to_str().expect("UTF-8 path"),
        &request_id.to_string(),
        "0",
        "1",
    ]);
    assert!(output.status.success(), "stderr: {:?}", output.stderr);
    assert!(output.stderr.is_empty());
    let lines = String::from_utf8(output.stdout).expect("UTF-8 output");
    let values = lines
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("JSON line"))
        .collect::<Vec<_>>();
    assert_eq!(values.len(), 2);
    assert_eq!(values[0]["kind"], "reconciliation_record");
    assert_eq!(values[0]["sequence"], 1);
    assert_eq!(values[0]["request_id"], request_id.to_string());
    assert_eq!(values[1]["kind"], "reconciliation_summary");
    assert_eq!(values[1]["verified_entries"], 3);
    assert_eq!(values[1]["returned_records"], 1);
    assert_eq!(values[1]["has_more"], true);
}

#[test]
fn combined_audit_archive_commands_create_and_independently_verify_custody() {
    let directory = TestDirectory::new("combined-audit-archive");
    #[cfg(unix)]
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
        .expect("protect archive parent");
    let ledger = directory.path().join("security.ledger");
    let archive = directory.path().join("custody-archive");
    let request_id = RequestId::from_sha256([0x51; 32]);
    let (sink, _) = DurableAuditSink::open(&ledger, 1024 * 1024).expect("open audit ledger");
    sink.record_reconciliation(ReconciliationRecord::new(
        EventTimestamp::from_unix_millis(1_700_000_000_001),
        ReconciliationBoundary::ResponseDeliveryFailed,
        Action::Write,
        Outcome::Succeeded,
        request_id,
        None,
        None,
    ))
    .expect("record reconciliation");
    drop(sink);

    let create = run_words(&[
        "audit-archive-create",
        ledger.to_str().expect("UTF-8 ledger path"),
        archive.to_str().expect("UTF-8 archive path"),
        "1700000001000",
        "operator-7",
        "custody-9",
    ]);
    assert!(create.status.success(), "stderr: {:?}", create.stderr);
    assert!(create.stderr.is_empty());
    let created: Value = serde_json::from_slice(&create.stdout).expect("created archive JSON");
    assert_eq!(created["kind"], "audit_archive_created");
    assert_eq!(created["manifest_version"], 2);
    assert_eq!(created["ledger_entries"], 0);
    assert_eq!(created["reconciliation_entries"], 1);
    assert_eq!(created["created_at_utc_unix_ms"], 1_700_000_001_000_u64);
    assert_eq!(created["operator_correlation"], "operator-7");
    assert_eq!(created["custody_correlation"], "custody-9");

    let verify = run_words(&[
        "audit-archive-verify",
        archive.to_str().expect("UTF-8 archive path"),
    ]);
    assert!(verify.status.success(), "stderr: {:?}", verify.stderr);
    assert!(verify.stderr.is_empty());
    let verified: Value = serde_json::from_slice(&verify.stdout).expect("verified archive JSON");
    assert_eq!(verified["kind"], "audit_archive_verified");
    let mut normalized_created = created;
    normalized_created["kind"] = Value::String("audit_archive_verified".to_owned());
    assert_eq!(verified, normalized_created);
}
