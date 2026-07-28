#![allow(missing_docs)]

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fmt::Write as _,
    fs::{self, File, Metadata},
    io::Read as _,
    net::SocketAddr,
    path::{Component, Path, PathBuf},
};

use moirai_server::config::{
    AUTHORIZED_TLS_CONFIG_VERSION, AuthorizationConfig, CONTROLLED_TLS_CONFIG_VERSION,
    CURRENT_CONFIG_VERSION, ConfigError, ConfiguredDurability, EffectiveConfig, Environment,
    LOOPBACK_CONFIG_VERSION, LogDestination, MONITORED_TLS_CONFIG_VERSION,
    MUTUAL_TLS_CONFIG_VERSION, MonitoringConfig, NetworkLimits, SecretBytes, SecretProvider,
    SecretProviderError, SecretReference, SecurityConfig, ServiceTimeouts,
    load_config_with_environment_and_secret_provider,
};
use serde::Deserialize;

const FIXTURE_MANIFEST: &str = include_str!("fixtures/SHA256SUMS");
const SECRET_NAME: &str = "MOIRAI_TEST_AUTH_SECRET";
const PRIVATE_KEY_REFERENCE: &str = "MOIRAI_TEST_TLS_PRIVATE_KEY";
const TEST_SECRET: &str = "runtime-only-compatibility-secret";
const TEST_PRIVATE_KEY: &[u8] = b"runtime-only-private-key";
const RETIREMENT_POLICY_FIXTURE: &str = "configuration-retirement-policy.json";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetirementPolicy {
    schema_version: u16,
    current_version: u16,
    minimum_readable_version: u16,
    future_version_floor: u16,
    versions: Vec<VersionPolicy>,
    migration_equivalence: Vec<MigrationEquivalence>,
    retirement_window: RetirementWindow,
    required_retirement_evidence: Vec<String>,
    stable_rejection_error: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VersionPolicy {
    version: u16,
    state: VersionState,
    fixture: String,
    migration_target: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum VersionState {
    Retired,
    ReadableMigrationRequired,
    Current,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MigrationEquivalence {
    source_version: u16,
    source_fixture: String,
    target_fixture: String,
    preserved_semantics: Vec<String>,
    required_additions: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetirementWindow {
    minimum_notice_days: u16,
    minimum_supported_releases: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemanticProjection {
    bind_address: SocketAddr,
    database_directory: PathBuf,
    durability: ConfiguredDurability,
    security: SecurityConfig,
    authorization: Option<AuthorizationConfig>,
    audit_ledger: Option<(PathBuf, u64)>,
    monitoring: Option<MonitoringConfig>,
    network_limits: NetworkLimits,
    timeouts: ServiceTimeouts,
    log_destination: LogDestination,
}

#[derive(Default)]
struct TestEnvironment(BTreeMap<String, OsString>);

impl TestEnvironment {
    fn with(mut self, name: &str, value: &str) -> Self {
        self.0.insert(name.to_owned(), OsString::from(value));
        self
    }
}

impl Environment for TestEnvironment {
    fn value(&self, name: &str) -> Option<OsString> {
        self.0.get(name).cloned()
    }
}

struct TestSecretProvider;

impl SecretProvider for TestSecretProvider {
    fn resolve(&self, reference: &SecretReference) -> Result<SecretBytes, SecretProviderError> {
        if reference.as_str() == PRIVATE_KEY_REFERENCE {
            SecretBytes::new(TEST_PRIVATE_KEY.to_vec())
        } else {
            Err(SecretProviderError::Missing)
        }
    }
}

fn fixture_path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn parse_fixture_hashes(input: &str) -> Result<BTreeMap<String, String>, &'static str> {
    if input.is_empty() {
        return Err("fixture manifest is empty");
    }
    let mut hashes = BTreeMap::new();
    for line in input.split_terminator('\n') {
        if line.is_empty() {
            return Err("fixture manifest contains a blank line");
        }
        let (hash, name) = line
            .split_once("  ")
            .ok_or("fixture hash entry has an invalid separator")?;
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        {
            return Err("fixture hash is not lowercase SHA-256 hex");
        }
        let mut components = Path::new(name).components();
        if name.is_empty()
            || name == "SHA256SUMS"
            || name.contains(['/', '\\', '\r'])
            || name.bytes().any(|byte| byte.is_ascii_whitespace())
            || Path::new(name).is_absolute()
            || !matches!(components.next(), Some(Component::Normal(_)))
            || components.next().is_some()
        {
            return Err("fixture path is unsafe");
        }
        if hashes.insert(name.to_owned(), hash.to_owned()).is_some() {
            return Err("fixture manifest contains a duplicate path");
        }
    }
    if hashes.is_empty() {
        return Err("fixture manifest has no entries");
    }
    Ok(hashes)
}

fn fixture_hashes() -> BTreeMap<String, String> {
    parse_fixture_hashes(FIXTURE_MANIFEST).expect("fixture manifest is strict")
}

#[cfg(unix)]
fn same_file(left: &Metadata, right: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(not(unix))]
fn same_file(left: &Metadata, right: &Metadata) -> bool {
    left.len() == right.len()
        && left.modified().ok() == right.modified().ok()
        && left.permissions().readonly() == right.permissions().readonly()
}

fn read_regular_fixture_with_hooks(
    path: &Path,
    before_open: impl FnOnce(),
    after_open: impl FnOnce(),
) -> Result<Vec<u8>, &'static str> {
    let before = fs::symlink_metadata(path).map_err(|_| "inspect fixture before open")?;
    if before.file_type().is_symlink() || !before.file_type().is_file() {
        return Err("configuration fixture is not a direct regular file");
    }

    before_open();
    let mut file = File::open(path).map_err(|_| "open configuration fixture")?;
    let held = file
        .metadata()
        .map_err(|_| "inspect held configuration fixture")?;
    if !held.file_type().is_file() {
        return Err("held configuration fixture is not a regular file");
    }

    after_open();
    let after = fs::symlink_metadata(path).map_err(|_| "inspect fixture after open")?;
    if after.file_type().is_symlink()
        || !after.file_type().is_file()
        || !same_file(&before, &held)
        || !same_file(&held, &after)
    {
        return Err("configuration fixture changed while opening");
    }

    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|_| "read held configuration fixture")?;
    Ok(bytes)
}

fn read_regular_fixture(path: &Path) -> Result<Vec<u8>, &'static str> {
    read_regular_fixture_with_hooks(path, || {}, || {})
}

fn fixture_files_from(directory: &Path) -> Result<BTreeMap<String, Vec<u8>>, &'static str> {
    let manifest = directory.join("SHA256SUMS");
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(directory).expect("read configuration fixture directory") {
        let entry = entry.expect("read configuration fixture entry");
        let path = entry.path();
        let file_type = fs::symlink_metadata(&path)
            .expect("inspect configuration fixture entry")
            .file_type();
        if file_type.is_symlink() {
            return Err("configuration fixtures cannot be symlinks");
        }
        if path == manifest {
            if !file_type.is_file() {
                return Err("fixture manifest is not a regular file");
            }
            continue;
        }
        if !file_type.is_file() {
            return Err("configuration fixture entry is not a regular file");
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "fixture name is not UTF-8")?;
        if files.insert(name, read_regular_fixture(&path)?).is_some() {
            return Err("duplicate fixture path");
        }
    }
    Ok(files)
}

fn fixture_files() -> BTreeMap<String, Vec<u8>> {
    fixture_files_from(&fixture_path("")).expect("configuration fixture directory is strict")
}

fn load(name: &str) -> Result<moirai_server::config::EffectiveConfig, ConfigError> {
    load_config_with_environment_and_secret_provider(
        fixture_path(name),
        &TestEnvironment::default().with(SECRET_NAME, TEST_SECRET),
        &TestSecretProvider,
    )
}

fn retirement_policy() -> RetirementPolicy {
    serde_json::from_slice(
        &fs::read(fixture_path(RETIREMENT_POLICY_FIXTURE)).expect("read retirement policy"),
    )
    .expect("retirement policy has a strict schema")
}

fn semantic_projection(config: &EffectiveConfig) -> SemanticProjection {
    SemanticProjection {
        bind_address: config.bind_address(),
        database_directory: config.database_directory().to_path_buf(),
        durability: config.durability(),
        security: config.security().clone(),
        authorization: config.authorization().cloned(),
        audit_ledger: config
            .audit_ledger()
            .map(|audit| (audit.path().to_path_buf(), audit.maximum_bytes())),
        monitoring: config.monitoring(),
        network_limits: config.network_limits(),
        timeouts: config.timeouts(),
        log_destination: config.log_destination().clone(),
    }
}

fn assert_preserved_semantic(
    field: &str,
    source: &SemanticProjection,
    target: &SemanticProjection,
) {
    match field {
        "bind_address" => assert_eq!(source.bind_address, target.bind_address),
        "database_directory" => {
            assert_eq!(source.database_directory, target.database_directory);
        }
        "durability" => assert_eq!(source.durability, target.durability),
        "security" => assert_eq!(source.security, target.security),
        "authorization" => assert_eq!(source.authorization, target.authorization),
        "audit_ledger" => assert_eq!(source.audit_ledger, target.audit_ledger),
        "monitoring" => assert_eq!(source.monitoring, target.monitoring),
        "network_limits" => assert_eq!(source.network_limits, target.network_limits),
        "timeouts" => assert_eq!(source.timeouts, target.timeouts),
        "log_destination" => assert_eq!(source.log_destination, target.log_destination),
        other => panic!("unknown semantic projection field: {other}"),
    }
}

fn assert_required_addition(field: &str, source: &SemanticProjection, target: &SemanticProjection) {
    match field {
        "security" => {
            assert_ne!(source.security, target.security);
            assert!(matches!(target.security, SecurityConfig::MutualTls(_)));
        }
        "authorization" => {
            assert!(target.authorization.is_some());
            assert_ne!(source.authorization, target.authorization);
        }
        "audit_ledger" => {
            assert!(source.audit_ledger.is_none());
            assert!(target.audit_ledger.is_some());
        }
        "monitoring" => {
            assert!(source.monitoring.is_none());
            assert!(target.monitoring.is_some());
        }
        other => panic!("unknown required migration addition: {other}"),
    }
}

#[test]
fn checked_in_configuration_fixtures_match_the_complete_hash_manifest() {
    let actual = fixture_files()
        .into_iter()
        .map(|(name, bytes)| (name, sha256_hex(&bytes)))
        .collect::<BTreeMap<_, _>>();

    assert_eq!(actual, fixture_hashes());
}

#[test]
fn fixture_manifest_parser_rejects_ambiguous_or_unsafe_entries() {
    let hash = "0".repeat(64);
    let uppercase_hash = "A".repeat(64);
    let invalid = [
        String::new(),
        format!("{hash} fixture.json\n"),
        format!("{hash}  fixture.json\n\n{hash}  second.json\n"),
        "short  fixture.json\n".to_owned(),
        format!("{uppercase_hash}  fixture.json\n"),
        format!("{hash}  fixture.json\n{hash}  fixture.json\n"),
        format!("{hash}  ../fixture.json\n"),
        format!("{hash}  /fixture.json\n"),
        format!("{hash}  nested/fixture.json\n"),
        format!("{hash}  nested\\fixture.json\n"),
        format!("{hash}  fixture.json  trailing\n"),
        format!("{hash}  SHA256SUMS\n"),
    ];
    for manifest in invalid {
        assert!(
            parse_fixture_hashes(&manifest).is_err(),
            "accepted invalid manifest: {manifest:?}"
        );
    }
    assert_eq!(
        parse_fixture_hashes(&format!("{hash}  fixture.json\n"))
            .expect("valid fixture manifest")
            .len(),
        1
    );
}

#[test]
fn fixture_discovery_rejects_non_regular_entries_without_touching_the_corpus() {
    let directory = tempfile::tempdir().expect("create isolated fixture directory");
    fs::create_dir(directory.path().join("nested")).expect("create non-regular fixture entry");
    assert!(fixture_files_from(directory.path()).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().expect("create isolated symlink directory");
        let target = directory.path().join("target.json");
        fs::write(&target, b"{}").expect("write symlink target");
        symlink(&target, directory.path().join("linked.json")).expect("create fixture symlink");
        assert!(fixture_files_from(directory.path()).is_err());
    }
}

#[cfg(unix)]
#[test]
fn held_fixture_handle_rejects_a_regular_symlink_regular_open_race() {
    use std::os::unix::fs::symlink;

    let directory = tempfile::tempdir().expect("create isolated race directory");
    let fixture = directory.path().join("fixture.json");
    let parked = directory.path().join("parked.json");
    let replacement = directory.path().join("replacement.json");
    fs::write(&fixture, b"original").expect("write original fixture");
    fs::write(&replacement, b"replacement").expect("write replacement fixture");

    let result = read_regular_fixture_with_hooks(
        &fixture,
        || {
            fs::rename(&fixture, &parked).expect("park original fixture");
            symlink(&replacement, &fixture).expect("swap fixture to symlink");
        },
        || {
            fs::remove_file(&fixture).expect("remove fixture symlink");
            fs::rename(&parked, &fixture).expect("restore original fixture path");
        },
    );

    assert!(result.is_err());
    assert_eq!(
        fs::read(&fixture).expect("read restored fixture"),
        b"original"
    );
}

#[test]
fn accepted_schema_fixtures_load_without_mutation_or_embedded_secrets() {
    for (name, expected_version) in [
        ("valid-config-v1.json", 1_u16),
        ("valid-config-v2.json", 2_u16),
        ("valid-config-v3.json", 3_u16),
        ("valid-config-v4.json", 4_u16),
        ("valid-config-v5.json", 5_u16),
        ("migrated-config-v1-to-v5.json", 5_u16),
    ] {
        let path = fixture_path(name);
        let before = fs::read(&path).expect("read valid fixture");
        assert!(
            !before
                .windows(TEST_SECRET.len())
                .any(|window| window == TEST_SECRET.as_bytes())
        );
        assert!(
            !before
                .windows(TEST_PRIVATE_KEY.len())
                .any(|window| window == TEST_PRIVATE_KEY)
        );
        let document: serde_json::Value =
            serde_json::from_slice(&before).expect("valid fixture is JSON");
        for pointer in [
            "/database_directory",
            "/security/certificate_chain_path",
            "/security/client_trust_root_path",
            "/audit/path",
        ] {
            if let Some(value) = document.pointer(pointer).and_then(|value| value.as_str()) {
                assert!(
                    !Path::new(value).is_absolute(),
                    "fixture path must remain deployment-independent: {pointer}"
                );
            }
        }

        let config = load(name).expect("accepted schema fixture must load");
        assert_eq!(config.version(), expected_version);
        assert_eq!(fs::read(path).expect("reread valid fixture"), before);
    }
    assert!(!fixture_path("data/store").exists());
}

#[test]
fn retirement_policy_is_complete_bounded_and_matches_decoder_versions() {
    let policy = retirement_policy();
    assert_eq!(policy.schema_version, 1);
    assert_eq!(policy.current_version, CURRENT_CONFIG_VERSION);
    assert_eq!(policy.minimum_readable_version, LOOPBACK_CONFIG_VERSION);
    assert_eq!(
        policy.future_version_floor,
        CURRENT_CONFIG_VERSION
            .checked_add(1)
            .expect("version has room")
    );
    assert_eq!(policy.stable_rejection_error, "unsupported_version");
    assert!(policy.retirement_window.minimum_notice_days >= 180);
    assert!(policy.retirement_window.minimum_supported_releases >= 2);

    let expected_evidence = BTreeSet::from([
        "migration_equivalence_green",
        "operator_notice_published",
        "rollback_procedure_verified",
        "service_security_operations_approval",
        "usage_inventory_reviewed",
    ]);
    assert_eq!(
        policy.required_retirement_evidence.len(),
        expected_evidence.len()
    );
    let actual_evidence = policy
        .required_retirement_evidence
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    assert_eq!(
        actual_evidence.len(),
        policy.required_retirement_evidence.len()
    );
    assert_eq!(actual_evidence, expected_evidence);

    let expected_versions = BTreeMap::from([
        (
            0_u16,
            (VersionState::Retired, "unsupported-config-v0.json", None),
        ),
        (
            LOOPBACK_CONFIG_VERSION,
            (
                VersionState::ReadableMigrationRequired,
                "valid-config-v1.json",
                Some(CURRENT_CONFIG_VERSION),
            ),
        ),
        (
            MUTUAL_TLS_CONFIG_VERSION,
            (
                VersionState::ReadableMigrationRequired,
                "valid-config-v2.json",
                Some(CURRENT_CONFIG_VERSION),
            ),
        ),
        (
            AUTHORIZED_TLS_CONFIG_VERSION,
            (
                VersionState::ReadableMigrationRequired,
                "valid-config-v3.json",
                Some(CURRENT_CONFIG_VERSION),
            ),
        ),
        (
            CONTROLLED_TLS_CONFIG_VERSION,
            (
                VersionState::ReadableMigrationRequired,
                "valid-config-v4.json",
                Some(CURRENT_CONFIG_VERSION),
            ),
        ),
        (
            MONITORED_TLS_CONFIG_VERSION,
            (
                VersionState::Current,
                "valid-config-v5.json",
                Some(CURRENT_CONFIG_VERSION),
            ),
        ),
    ]);
    assert_eq!(policy.versions.len(), expected_versions.len());
    let actual_versions = policy
        .versions
        .iter()
        .map(|entry| {
            assert!(fixture_hashes().contains_key(&entry.fixture));
            (
                entry.version,
                (entry.state, entry.fixture.as_str(), entry.migration_target),
            )
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(actual_versions.len(), policy.versions.len());
    assert_eq!(actual_versions, expected_versions);
}

#[test]
fn retirement_policy_schema_rejects_missing_and_unknown_fields() {
    let bytes = fs::read(fixture_path(RETIREMENT_POLICY_FIXTURE)).expect("read retirement policy");
    let mut unknown: serde_json::Value =
        serde_json::from_slice(&bytes).expect("retirement policy is JSON");
    unknown
        .as_object_mut()
        .expect("retirement policy is an object")
        .insert(
            "unrecognized_rule".to_owned(),
            serde_json::Value::Bool(true),
        );
    assert!(serde_json::from_value::<RetirementPolicy>(unknown).is_err());

    let mut missing: serde_json::Value =
        serde_json::from_slice(&bytes).expect("retirement policy is JSON");
    missing
        .as_object_mut()
        .expect("retirement policy is an object")
        .remove("retirement_window");
    assert!(serde_json::from_value::<RetirementPolicy>(missing).is_err());
}

#[test]
#[allow(clippy::too_many_lines)]
fn readable_versions_have_explicit_semantically_equivalent_current_migrations() {
    let policy = retirement_policy();
    let readable_versions = BTreeSet::from([
        LOOPBACK_CONFIG_VERSION,
        MUTUAL_TLS_CONFIG_VERSION,
        AUTHORIZED_TLS_CONFIG_VERSION,
        CONTROLLED_TLS_CONFIG_VERSION,
        MONITORED_TLS_CONFIG_VERSION,
    ]);
    assert_eq!(policy.migration_equivalence.len(), readable_versions.len());
    let migration_versions = policy
        .migration_equivalence
        .iter()
        .map(|migration| migration.source_version)
        .collect::<BTreeSet<_>>();
    assert_eq!(migration_versions.len(), policy.migration_equivalence.len());
    assert_eq!(migration_versions, readable_versions);

    let known_semantics = BTreeSet::from([
        "audit_ledger",
        "authorization",
        "bind_address",
        "database_directory",
        "durability",
        "log_destination",
        "monitoring",
        "network_limits",
        "security",
        "timeouts",
    ]);
    let known_additions =
        BTreeSet::from(["audit_ledger", "authorization", "monitoring", "security"]);
    let expected_additions = BTreeMap::from([
        (
            LOOPBACK_CONFIG_VERSION,
            BTreeSet::from(["audit_ledger", "authorization", "monitoring", "security"]),
        ),
        (
            MUTUAL_TLS_CONFIG_VERSION,
            BTreeSet::from(["audit_ledger", "authorization", "monitoring"]),
        ),
        (
            AUTHORIZED_TLS_CONFIG_VERSION,
            BTreeSet::from(["audit_ledger", "authorization", "monitoring"]),
        ),
        (
            CONTROLLED_TLS_CONFIG_VERSION,
            BTreeSet::from(["authorization", "monitoring"]),
        ),
        (MONITORED_TLS_CONFIG_VERSION, BTreeSet::new()),
    ]);
    let versions = policy
        .versions
        .iter()
        .map(|entry| (entry.version, entry))
        .collect::<BTreeMap<_, _>>();
    for migration in &policy.migration_equivalence {
        assert!(readable_versions.contains(&migration.source_version));
        assert!(fixture_hashes().contains_key(&migration.source_fixture));
        assert!(fixture_hashes().contains_key(&migration.target_fixture));

        let preserved = migration
            .preserved_semantics
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        let additions = migration
            .required_additions
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        assert_eq!(preserved.len(), migration.preserved_semantics.len());
        assert_eq!(additions.len(), migration.required_additions.len());
        assert!(preserved.is_subset(&known_semantics));
        assert!(additions.is_subset(&known_additions));
        assert!(preserved.is_disjoint(&additions));
        assert_eq!(
            additions, expected_additions[&migration.source_version],
            "required additions changed for version {}",
            migration.source_version
        );
        assert_eq!(
            preserved
                .union(&additions)
                .copied()
                .collect::<BTreeSet<_>>(),
            known_semantics
        );
        let version = versions[&migration.source_version];
        assert_eq!(version.fixture, migration.source_fixture);
        assert_eq!(version.migration_target, Some(CURRENT_CONFIG_VERSION));

        let source_config =
            load(&migration.source_fixture).expect("source version remains readable");
        let target_config = load(&migration.target_fixture).expect("migration target is readable");
        assert_eq!(source_config.version(), migration.source_version);
        assert_eq!(target_config.version(), CURRENT_CONFIG_VERSION);
        let source = semantic_projection(&source_config);
        let target = semantic_projection(&target_config);
        for field in &migration.preserved_semantics {
            assert_preserved_semantic(field, &source, &target);
        }
        for field in &migration.required_additions {
            assert_required_addition(field, &source, &target);
        }
    }
}

#[test]
fn invalid_schema_fixtures_are_strictly_rejected_without_mutation() {
    for name in [
        "invalid-config-v1-missing.json",
        "invalid-config-v1-duplicate.json",
        "invalid-config-v1-misspelled.json",
        "invalid-config-v2-unknown.json",
        "invalid-config-v3-missing.json",
        "invalid-config-v4-missing.json",
        "invalid-config-v5-missing.json",
    ] {
        let path = fixture_path(name);
        let before = fs::read(&path).expect("read invalid fixture");
        assert!(matches!(load(name), Err(ConfigError::Decode(_))));
        assert_eq!(fs::read(path).expect("reread invalid fixture"), before);
    }
    assert!(!fixture_path("data/store").exists());
}

#[test]
fn unsupported_schema_fixtures_return_stable_typed_errors_without_mutation() {
    let policy = retirement_policy();
    let before_directory = fixture_files();
    for (name, expected_version) in [
        ("unsupported-config-v0.json", 0_u16),
        ("unsupported-config-v6.json", 6_u16),
        ("unsupported-config-v65535.json", u16::MAX),
    ] {
        if expected_version < policy.minimum_readable_version {
            let retired = policy
                .versions
                .iter()
                .find(|entry| entry.version == expected_version)
                .expect("retired fixture version is declared by policy");
            assert_eq!(retired.state, VersionState::Retired);
            assert_eq!(retired.fixture, name);
        } else {
            assert!(expected_version >= policy.future_version_floor);
        }
        let path = fixture_path(name);
        let before = fs::read(&path).expect("read unsupported fixture");
        let error = load(name).expect_err("retired and future schemas must be rejected");
        assert_eq!(
            error.to_string(),
            format!("unsupported configuration version {expected_version}")
        );
        assert!(matches!(
            &error,
            ConfigError::UnsupportedVersion { version } if *version == expected_version
        ));
        assert_eq!(fs::read(path).expect("reread unsupported fixture"), before);
    }
    assert_eq!(policy.stable_rejection_error, "unsupported_version");
    assert_eq!(fixture_files(), before_directory);
    for side_effect_path in ["data", "identity", "audit"] {
        assert!(!fixture_path(side_effect_path).exists());
    }
}

const SHA256_INITIAL: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];
const SHA256_CONSTANTS: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn sha256_hex(input: &[u8]) -> String {
    let bit_length = u64::try_from(input.len())
        .expect("fixture length fits in u64")
        .wrapping_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_length.to_be_bytes());

    let mut hash = SHA256_INITIAL;
    for chunk in padded.chunks_exact(64) {
        compress_sha256(&mut hash, chunk);
    }
    let mut output = String::with_capacity(64);
    for word in hash {
        write!(output, "{word:08x}").expect("writing to a string cannot fail");
    }
    output
}

fn compress_sha256(hash: &mut [u32; 8], chunk: &[u8]) {
    let mut words = [0_u32; 64];
    for (index, bytes) in chunk.chunks_exact(4).enumerate() {
        words[index] = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }
    for index in 16..64 {
        let sigma0 = words[index - 15].rotate_right(7)
            ^ words[index - 15].rotate_right(18)
            ^ (words[index - 15] >> 3);
        let sigma1 = words[index - 2].rotate_right(17)
            ^ words[index - 2].rotate_right(19)
            ^ (words[index - 2] >> 10);
        words[index] = words[index - 16]
            .wrapping_add(sigma0)
            .wrapping_add(words[index - 7])
            .wrapping_add(sigma1);
    }

    let [
        mut state0,
        mut state1,
        mut state2,
        mut state3,
        mut state4,
        mut state5,
        mut state6,
        mut state7,
    ] = *hash;
    for index in 0..64 {
        let sum1 = state4.rotate_right(6) ^ state4.rotate_right(11) ^ state4.rotate_right(25);
        let choice = (state4 & state5) ^ ((!state4) & state6);
        let temporary1 = state7
            .wrapping_add(sum1)
            .wrapping_add(choice)
            .wrapping_add(SHA256_CONSTANTS[index])
            .wrapping_add(words[index]);
        let sum0 = state0.rotate_right(2) ^ state0.rotate_right(13) ^ state0.rotate_right(22);
        let majority = (state0 & state1) ^ (state0 & state2) ^ (state1 & state2);
        let temporary2 = sum0.wrapping_add(majority);
        state7 = state6;
        state6 = state5;
        state5 = state4;
        state4 = state3.wrapping_add(temporary1);
        state3 = state2;
        state2 = state1;
        state1 = state0;
        state0 = temporary1.wrapping_add(temporary2);
    }
    for (word, value) in hash.iter_mut().zip([
        state0, state1, state2, state3, state4, state5, state6, state7,
    ]) {
        *word = word.wrapping_add(value);
    }
}
