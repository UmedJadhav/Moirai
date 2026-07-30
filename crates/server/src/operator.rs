//! Bounded, mutually authenticated commands for site-owned operator workflows.

use std::{
    ffi::OsString,
    io::{self, Write},
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};

use moirai_network::{
    AdministrationRequest, AdministrationResponse, BackupName, Client, ClientTlsConfig,
    ServiceLifecycle,
};
use moirai_query_language::{StatementKind, parse};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{IdentityFile, config::read_secret_file, read_certificates, read_private_key};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OperatorConfig {
    schema_version: u32,
    address: SocketAddr,
    server_name: String,
    trusted_server_roots: PathBuf,
    certificate_chain: PathBuf,
    private_key: PathBuf,
    timeout_millis: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SmokeSpec {
    schema_version: u32,
    query: String,
    expected_count: usize,
    expected_sha256: String,
}

impl SmokeSpec {
    fn load(path: &Path) -> Result<Self, ()> {
        if !absolute(path) {
            return Err(());
        }
        let bytes = read_secret_file(path).map_err(|_| ())?;
        if bytes.expose_secret().len() > 16 * 1024 {
            return Err(());
        }
        let spec: Self = serde_json::from_slice(bytes.expose_secret()).map_err(|_| ())?;
        if spec.schema_version != 1
            || spec.query.len() > 4096
            || !(1..=32).contains(&spec.expected_count)
            || spec.expected_sha256.len() != 64
            || !spec
                .expected_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(());
        }
        // An explicit allowlist keeps future statement kinds and planning-only
        // operations from silently becoming valid data-read smoke checks.
        if !matches!(
            parse(&spec.query).map_err(|_| ())?.kind,
            StatementKind::Select { .. }
                | StatementKind::Neighbors { .. }
                | StatementKind::Similar { .. }
                | StatementKind::FindNode { .. }
                | StatementKind::SpatialIntersects { .. }
        ) {
            return Err(());
        }
        Ok(spec)
    }

    fn run(self, connection: &OperatorConnection, id: &str) -> Result<(Value, bool), ()> {
        let deadline = Instant::now().checked_add(connection.timeout).ok_or(())?;
        let client = Client::new_tls(
            connection.address,
            connection.tls.clone(),
            remaining(deadline)?,
            64 * 1024,
            32,
        );
        let items = client.execute(id, self.query).map_err(|_| ())?;
        let encoded = serde_json::to_vec(&items).map_err(|_| ())?;
        let digest = format!("{:x}", Sha256::digest(encoded));
        let passed = items.len() == self.expected_count && digest == self.expected_sha256;
        remaining(deadline)?;
        // Even a digest can disclose low-entropy data. Return only the verdict.
        Ok((
            json!({"operation": "query-smoke", "matched": passed}),
            passed,
        ))
    }
}

pub(crate) fn absolute(path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
}

pub(crate) struct OperatorConnection {
    address: SocketAddr,
    tls: ClientTlsConfig,
    timeout: Duration,
}

impl OperatorConnection {
    pub(crate) fn traffic_client(&self, timeout: Duration) -> Client {
        Client::new_tls(self.address, self.tls.clone(), timeout, 64 * 1024, 32)
    }

    pub(crate) fn client(&self, timeout: Duration) -> Client {
        Client::new_tls(self.address, self.tls.clone(), timeout, 1024 * 1024, 1000)
    }
}

pub(crate) fn client(path: &Path) -> Result<OperatorConnection, ()> {
    if !absolute(path) {
        return Err(());
    }
    // Configuration determines the trust boundary, so protect it like credentials.
    let bytes = read_secret_file(path).map_err(|_| ())?;
    if bytes.expose_secret().len() > 16 * 1024 {
        return Err(());
    }
    let config: OperatorConfig = serde_json::from_slice(bytes.expose_secret()).map_err(|_| ())?;
    if config.schema_version != 1
        || config.address.port() == 0
        || config.address.ip().is_unspecified()
        || config.address.ip().is_multicast()
        || !(1..=3_600_000).contains(&config.timeout_millis)
        || config.server_name.is_empty()
        || config.server_name.len() > 253
        || [
            &config.trusted_server_roots,
            &config.certificate_chain,
            &config.private_key,
        ]
        .iter()
        .any(|path| !absolute(path))
    {
        return Err(());
    }
    let key = read_secret_file(&config.private_key).map_err(|_| ())?;
    let tls = ClientTlsConfig::new(
        read_certificates(&config.trusted_server_roots, IdentityFile::ClientTrustRoot)
            .map_err(|_| ())?,
        read_certificates(&config.certificate_chain, IdentityFile::Certificate).map_err(|_| ())?,
        read_private_key(key.expose_secret()).map_err(|_| ())?,
        config.server_name,
    )
    .map_err(|_| ())?;
    Ok(OperatorConnection {
        address: config.address,
        tls,
        timeout: Duration::from_millis(config.timeout_millis),
    })
}

fn administration(
    command: &str,
    argument: Option<String>,
) -> Result<Option<AdministrationRequest>, ()> {
    if command == "backup" {
        return Ok(Some(AdministrationRequest::Backup {
            name: BackupName::new(argument.ok_or(())?).map_err(|_| ())?,
        }));
    }
    if argument.is_some() {
        return Err(());
    }
    Ok(match command {
        "health" | "liveness" | "readiness" | "quiesce" => None,
        "status" => Some(AdministrationRequest::Status {}),
        "drain" => Some(AdministrationRequest::Drain {}),
        "snapshot" => Some(AdministrationRequest::Snapshot {}),
        "validate" => Some(AdministrationRequest::Validate {}),
        "policy-status" => Some(AdministrationRequest::AuthorizationPolicyStatus {}),
        _ => return Err(()),
    })
}

fn remaining(deadline: Instant) -> Result<Duration, ()> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        Err(())
    } else {
        Ok(remaining)
    }
}

fn quiesce(
    timeout: Duration,
    mut administer: impl FnMut(AdministrationRequest, Duration) -> Result<AdministrationResponse, ()>,
) -> Result<(Value, bool), ()> {
    let deadline = Instant::now().checked_add(timeout).ok_or(())?;
    let response = administer(AdministrationRequest::Drain {}, remaining(deadline)?)?;
    if !matches!(
        response,
        AdministrationResponse::Drain {
            lifecycle: ServiceLifecycle::Draining
        }
    ) {
        return Err(());
    }
    let mut checks = 0_u32;
    loop {
        let status = administer(AdministrationRequest::Status {}, remaining(deadline)?)?;
        remaining(deadline)?;
        checks = checks.checked_add(1).ok_or(())?;
        let AdministrationResponse::Status {
            lifecycle,
            active_requests,
            storage_poisoned,
        } = status
        else {
            return Err(());
        };
        let valid = lifecycle == ServiceLifecycle::Draining && !storage_poisoned;
        if !valid || active_requests == 0 {
            return Ok((
                json!({"operation": "quiesce", "lifecycle": lifecycle,
                "active_requests": active_requests, "storage_poisoned": storage_poisoned,
                "status_checks": checks}),
                valid,
            ));
        }
        std::thread::sleep(remaining(deadline)?.min(Duration::from_millis(250)));
    }
}

fn perform(
    client: &Client,
    id: &str,
    command: &str,
    operation: Option<AdministrationRequest>,
) -> Result<(Value, bool), ()> {
    if let Some(operation) = operation {
        let result = client.administer(id, operation).map_err(|_| ())?;
        let passed = match (command, &result) {
            ("status", AdministrationResponse::Status { .. })
            | ("snapshot", AdministrationResponse::Snapshot { .. })
            | ("backup", AdministrationResponse::Backup { .. })
            | ("policy-status", AdministrationResponse::AuthorizationPolicyStatus { .. }) => true,
            ("drain", AdministrationResponse::Drain { lifecycle }) => {
                *lifecycle == ServiceLifecycle::Draining
            }
            (
                "validate",
                AdministrationResponse::Validate {
                    issues,
                    issues_truncated,
                },
            ) => *issues == 0 && !issues_truncated,
            _ => return Err(()),
        };
        return Ok((serde_json::to_value(result).map_err(|_| ())?, passed));
    }
    match command {
        "health" => {
            let healthy = client.health(id).map_err(|_| ())?;
            Ok((json!({"healthy": healthy}), healthy))
        }
        "liveness" => {
            let status = client.liveness(id).map_err(|_| ())?;
            Ok((
                json!({"live": status.live, "lifecycle": status.lifecycle}),
                status.live,
            ))
        }
        "readiness" => {
            let status = client.readiness(id).map_err(|_| ())?;
            Ok((
                json!({"ready": status.ready, "lifecycle": status.lifecycle}),
                status.ready,
            ))
        }
        _ => Err(()),
    }
}

/// Runs one operator command without starting a server or retrying mutations.
/// `quiesce` polls read-only status after one confirmed drain transition.
///
/// Arguments: absolute configuration path, retained request ID, command, and
/// a backup basename for `backup` or protected specification path for
/// `query-smoke`. Returns 0 on confirmed success, 1 on
/// remote failure/uncertainty or a failed health/validation predicate, 2 on
/// usage/configuration failure, and 3 when result output could not be delivered.
pub fn run(arguments: impl IntoIterator<Item = OsString>) -> u8 {
    let mut arguments = arguments.into_iter().peekable();
    if arguments
        .peek()
        .is_some_and(|argument| argument == "--help")
    {
        arguments.next();
        if arguments.next().is_some() {
            return 2;
        }
        let mut output = io::stdout().lock();
        let help = b"Usage: moirai-server operator CONFIG_PATH REQUEST_ID COMMAND [ARGUMENT]\nCommands: health liveness readiness status policy-status drain quiesce snapshot validate backup query-smoke\nbackup requires BACKUP_NAME; query-smoke requires SPEC_PATH.\nTLS-only; protected file credentials; no mutation retries. Quiesce polls status. Drain requires an approved restart to resume service.\n";
        return if output.write_all(help).and_then(|()| output.flush()).is_ok() {
            0
        } else {
            3
        };
    }
    if let Ok((report, passed)) = execute(arguments) {
        let mut output = io::stdout().lock();
        if serde_json::to_writer(&mut output, &report).is_err()
            || writeln!(output).is_err()
            || output.flush().is_err()
        {
            return 3;
        }
        u8::from(!passed)
    } else {
        eprintln!("moirai-server: operator usage or protected configuration rejected");
        2
    }
}

fn execute(arguments: impl IntoIterator<Item = OsString>) -> Result<(Value, bool), ()> {
    let mut args = arguments.into_iter();
    let path = PathBuf::from(args.next().ok_or(())?);
    let id = args.next().ok_or(())?.into_string().map_err(|_| ())?;
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(());
    }
    let command = args.next().ok_or(())?.into_string().map_err(|_| ())?;
    let argument = args
        .next()
        .map(OsString::into_string)
        .transpose()
        .map_err(|_| ())?;
    if args.next().is_some() {
        return Err(());
    }
    let (operation, smoke) = if command == "query-smoke" {
        (
            None,
            Some(SmokeSpec::load(Path::new(&argument.ok_or(())?))?),
        )
    } else {
        (administration(&command, argument)?, None)
    };
    let connection = client(&path)?;
    let outcome = if let Some(smoke) = smoke {
        smoke.run(&connection, &id)
    } else if command == "quiesce" {
        quiesce(connection.timeout, |request, timeout| {
            connection
                .client(timeout)
                .administer(&id, request)
                .map_err(|_| ())
        })
    } else {
        perform(
            &connection.client(connection.timeout),
            &id,
            &command,
            operation,
        )
    };
    let (result, passed, status) = match outcome {
        Ok((result, passed)) => (
            result,
            passed,
            if passed {
                "succeeded"
            } else {
                "predicate_failed"
            },
        ),
        Err(()) => (Value::Null, false, "failed_or_uncertain"),
    };
    Ok((
        json!({"schema_version": 1, "request_id": id, "operation": command, "status": status, "result": result}),
        passed,
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    use tempfile::TempDir;

    fn status(
        lifecycle: ServiceLifecycle,
        active_requests: usize,
        storage_poisoned: bool,
    ) -> AdministrationResponse {
        AdministrationResponse::Status {
            lifecycle,
            active_requests,
            storage_poisoned,
        }
    }

    #[test]
    fn quiesce_drains_once_and_waits_for_all_admitted_requests() {
        let mut calls = Vec::new();
        let mut budgets = Vec::new();
        let mut active = 2;
        let (report, passed) = quiesce(Duration::from_secs(3), |request, budget| {
            budgets.push(budget);
            calls.push(request.clone());
            match request {
                AdministrationRequest::Drain {} => Ok(AdministrationResponse::Drain {
                    lifecycle: ServiceLifecycle::Draining,
                }),
                AdministrationRequest::Status {} => {
                    let response = status(ServiceLifecycle::Draining, active, false);
                    active = active.saturating_sub(1);
                    Ok(response)
                }
                _ => panic!("unexpected mutation"),
            }
        })
        .unwrap();
        assert!(passed);
        assert_eq!(report["status_checks"], 3);
        assert_eq!(report["active_requests"], 0);
        assert_eq!(calls.len(), 4);
        assert!(matches!(calls[0], AdministrationRequest::Drain {}));
        assert!(
            calls[1..]
                .iter()
                .all(|request| matches!(request, AdministrationRequest::Status {}))
        );
        assert!(budgets.windows(2).all(|pair| pair[0] >= pair[1]));
    }

    #[test]
    fn quiesce_rejects_poison_and_unexpected_lifecycle_even_with_no_work() {
        for (lifecycle, poisoned) in [
            (ServiceLifecycle::Ready, false),
            (ServiceLifecycle::Stopping, false),
            (ServiceLifecycle::Poisoned, false),
            (ServiceLifecycle::Draining, true),
        ] {
            let (report, passed) = quiesce(Duration::from_secs(1), |request, _| {
                if matches!(request, AdministrationRequest::Drain {}) {
                    Ok(AdministrationResponse::Drain {
                        lifecycle: ServiceLifecycle::Draining,
                    })
                } else {
                    Ok(status(lifecycle, 0, poisoned))
                }
            })
            .unwrap();
            assert!(!passed);
            assert_eq!(report["status_checks"], 1);
        }
    }

    #[test]
    fn quiesce_does_not_retry_uncertain_requests_or_accept_wrong_responses() {
        for fail_drain in [true, false] {
            let mut calls = 0;
            assert!(
                quiesce(Duration::from_secs(1), |request, _| {
                    calls += 1;
                    if !fail_drain && matches!(request, AdministrationRequest::Drain {}) {
                        Ok(AdministrationResponse::Drain {
                            lifecycle: ServiceLifecycle::Draining,
                        })
                    } else {
                        Err(())
                    }
                })
                .is_err()
            );
            assert_eq!(calls, if fail_drain { 1 } else { 2 });
        }
        assert!(
            quiesce(Duration::from_secs(1), |_, _| Ok(status(
                ServiceLifecycle::Draining,
                0,
                false
            )))
            .is_err()
        );
    }

    #[test]
    fn quiesce_uses_one_deadline_for_drain_and_status() {
        assert!(
            quiesce(Duration::ZERO, |_, _| panic!(
                "zero budget must not dispatch"
            ))
            .is_err()
        );
        let mut calls = 0;
        assert!(
            quiesce(Duration::from_millis(10), |_, _| {
                calls += 1;
                std::thread::sleep(Duration::from_millis(20));
                Ok(AdministrationResponse::Drain {
                    lifecycle: ServiceLifecycle::Draining,
                })
            })
            .is_err()
        );
        assert_eq!(calls, 1);
        let started = Instant::now();
        assert!(
            quiesce(Duration::from_millis(20), |request, _| {
                if matches!(request, AdministrationRequest::Drain {}) {
                    Ok(AdministrationResponse::Drain {
                        lifecycle: ServiceLifecycle::Draining,
                    })
                } else {
                    Ok(status(ServiceLifecycle::Draining, 1, false))
                }
            })
            .is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    fn fixture(directory: &TempDir) -> (PathBuf, Value) {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../network/tests/fixtures/tls");
        for name in ["ca.pem", "client.cert.pem", "client.key.pem"] {
            let path = directory.path().join(name);
            fs::copy(root.join(name), &path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        (
            directory.path().join("operator.json"),
            json!({
                "schema_version": 1, "address": "127.0.0.1:9443", "server_name": "localhost",
                "trusted_server_roots": directory.path().join("ca.pem"),
                "certificate_chain": directory.path().join("client.cert.pem"),
                "private_key": directory.path().join("client.key.pem"), "timeout_millis": 1000
            }),
        )
    }

    fn save(path: &Path, document: &Value) {
        fs::write(path, serde_json::to_vec(document).unwrap()).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn smoke_spec_rejects_writes_plans_ambiguity_and_unbounded_inputs() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("smoke.json");
        let valid = json!({"schema_version": 1, "query": "SELECT * FROM records",
            "expected_count": 1, "expected_sha256": "a".repeat(64)});
        save(&path, &valid);
        assert!(SmokeSpec::load(&path).is_ok());
        for (field, value) in [
            ("schema_version", json!(2)),
            ("expected_count", json!(0)),
            ("expected_count", json!(33)),
            ("expected_sha256", json!("A".repeat(64))),
            ("expected_sha256", json!("a".repeat(63))),
            ("query", json!("CREATE TABLE records (value INTEGER)")),
            ("query", json!("INSERT INTO records (value) VALUES (1)")),
            ("query", json!("EXPLAIN SELECT * FROM records")),
            (
                "query",
                json!("SELECT * FROM records; SELECT * FROM records"),
            ),
            ("query", json!(" ".repeat(4097))),
            ("unknown", json!(true)),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = value;
            save(&path, &invalid);
            assert!(SmokeSpec::load(&path).is_err(), "accepted {field}");
        }
        save(&path, &valid);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(SmokeSpec::load(&path).is_err());
        save(&path, &valid);
        let link = directory.path().join("linked.json");
        symlink(&path, &link).unwrap();
        assert!(SmokeSpec::load(&link).is_err());
        assert!(SmokeSpec::load(Path::new("smoke.json")).is_err());
        let duplicate =
            serde_json::to_string(&valid)
                .unwrap()
                .replacen('{', "{\"schema_version\":1,", 1);
        fs::write(&path, duplicate).unwrap();
        assert!(SmokeSpec::load(&path).is_err());
    }

    #[test]
    fn operator_config_is_strict_bounded_and_file_only() {
        let directory = TempDir::new().unwrap();
        let (path, document) = fixture(&directory);
        save(&path, &document);
        assert!(client(&path).is_ok());
        for (key, value) in [
            ("schema_version", json!(2)),
            ("schema_version", json!(1.0)),
            ("unexpected", json!(true)),
            ("timeout_millis", json!(0)),
            ("timeout_millis", json!(3_600_001)),
            ("timeout_millis", json!(1.5)),
            ("address", json!("localhost:9443")),
            ("address", json!("127.0.0.1:0")),
            ("address", json!("0.0.0.0:9443")),
            ("server_name", json!("")),
            ("private_key", json!("env:OPERATOR_KEY")),
            ("certificate_chain", json!("relative.pem")),
            ("trusted_server_roots", json!("/tmp/../ca.pem")),
        ] {
            let mut invalid = document.clone();
            invalid[key] = value;
            save(&path, &invalid);
            assert!(client(&path).is_err(), "accepted {key}");
        }
        for key in document.as_object().unwrap().keys() {
            let mut invalid = document.clone();
            invalid.as_object_mut().unwrap().remove(key);
            save(&path, &invalid);
            assert!(client(&path).is_err());
        }
        let raw = serde_json::to_string(&document).unwrap();
        fs::write(&path, format!("{{\"schema_version\":1,{}", &raw[1..])).unwrap();
        assert!(client(&path).is_err());
        fs::write(&path, vec![b' '; 16 * 1024 + 1]).unwrap();
        assert!(client(&path).is_err());
    }

    #[test]
    fn unsafe_credentials_and_configuration_are_rejected() {
        let directory = TempDir::new().unwrap();
        let (path, document) = fixture(&directory);
        save(&path, &document);
        for target in [&path, &directory.path().join("client.key.pem")] {
            fs::set_permissions(target, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(client(&path).is_err());
            fs::set_permissions(target, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let linked = directory.path().join("linked.json");
        symlink(&path, &linked).unwrap();
        assert!(client(&linked).is_err());
        for key in ["trusted_server_roots", "certificate_chain", "private_key"] {
            let linked = directory.path().join(format!("linked-{key}"));
            symlink(document[key].as_str().unwrap(), &linked).unwrap();
            let mut invalid = document.clone();
            invalid[key] = json!(linked);
            save(&path, &invalid);
            assert!(client(&path).is_err());
        }
    }

    #[test]
    fn invalid_command_arguments_fail_closed() {
        for arguments in [
            vec!["/missing", "id", "unknown"],
            vec!["/missing", "id", "backup", "../escape"],
            vec!["/missing", "id", "backup"],
            vec!["/missing", "id", "status", "extra"],
            vec!["/missing", "bad\nid", "status"],
            vec!["/missing", "", "status"],
            vec!["/missing", "id", "status", "extra", "extra"],
        ] {
            assert!(execute(arguments.into_iter().map(OsString::from)).is_err());
        }
        assert!(administration("backup", Some("safe-backup_1".to_owned())).is_ok());
        assert!(administration("status", None).is_ok());
    }
}
