//! Boundary tests for strict service configuration loading.

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    time::Duration,
};

use moirai_server::config::{
    AUTHENTICATION_SECRET_ENVIRONMENT_OVERRIDE, AUTHORIZED_TLS_CONFIG_VERSION, AuthorizationRole,
    BIND_ADDRESS_OVERRIDE, CONTROLLED_TLS_CONFIG_VERSION, CertificateFingerprint, ConfigError,
    ConfiguredDurability, DATABASE_DIRECTORY_OVERRIDE, DEFAULT_LIFECYCLE_INTERVAL,
    DEFAULT_LIFECYCLE_WAL_THRESHOLD_BYTES, DURABILITY_OVERRIDE, EXECUTION_TIMEOUT_MILLIS_OVERRIDE,
    Environment, LIFECYCLE_INTERVAL_MILLIS_OVERRIDE, LIFECYCLE_WAL_THRESHOLD_BYTES_OVERRIDE,
    LOG_DESTINATION_OVERRIDE, LogDestination, MAX_AUTHORIZATION_PRINCIPALS, MAX_CONNECTIONS,
    MAX_CONNECTIONS_OVERRIDE, MAX_EXECUTION_TIMEOUT, MAX_FRAME_BYTES, MAX_FRAME_BYTES_OVERRIDE,
    MAX_LIFECYCLE_INTERVAL, MAX_LIFECYCLE_WAL_THRESHOLD_BYTES, MAX_PRINCIPAL_CONCURRENT_REQUESTS,
    MAX_PRINCIPAL_REQUEST_WINDOW, MAX_PRINCIPAL_REQUESTS_PER_WINDOW,
    MAX_PRINCIPAL_RESPONSE_BYTES_PER_REQUEST, MAX_READ_TIMEOUT, MAX_RESULTS, MAX_RESULTS_OVERRIDE,
    MAX_SHUTDOWN_TIMEOUT, MAX_STREAM_CHUNK_SIZE, MAX_WRITE_TIMEOUT, MIN_FRAME_BYTES,
    MIN_LIFECYCLE_INTERVAL, MIN_MONITORING_REQUEST_BYTES, MIN_MONITORING_RESPONSE_BYTES,
    MUTUAL_TLS_CONFIG_VERSION, ProcessSecretProvider, READ_TIMEOUT_MILLIS_OVERRIDE,
    SHUTDOWN_TIMEOUT_MILLIS_OVERRIDE, STREAM_CHUNK_SIZE_OVERRIDE, SecretBytes, SecretProvider,
    SecretProviderError, SecurityConfig, TLS_CERTIFICATE_CHAIN_OVERRIDE,
    TLS_CLIENT_TRUST_ROOT_OVERRIDE, TLS_PRIVATE_KEY_REFERENCE_OVERRIDE, TlsProtocol, TransportMode,
    WRITE_TIMEOUT_MILLIS_OVERRIDE, load_config_with_environment,
    load_config_with_environment_and_secret_provider,
};
use serde_json::{Value, json};
use tempfile::TempDir;

const SECRET_NAME: &str = "MOIRAI_TEST_AUTH_SECRET";
const SECRET: &str = "test-secret-with-enough-entropy";
const PRIVATE_KEY_REFERENCE: &str = "MOIRAI_TEST_TLS_PRIVATE_KEY";
const PRIVATE_KEY: &[u8] = b"private-key-material-for-config-boundary-tests";
const PRINCIPAL_FINGERPRINT: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[derive(Default)]
struct TestEnvironment(BTreeMap<String, OsString>);

impl TestEnvironment {
    fn with(mut self, name: &str, value: impl Into<OsString>) -> Self {
        self.0.insert(name.to_owned(), value.into());
        self
    }
}

impl Environment for TestEnvironment {
    fn value(&self, name: &str) -> Option<OsString> {
        self.0.get(name).cloned()
    }
}

#[derive(Default)]
struct TestSecretProvider(BTreeMap<String, Vec<u8>>);

impl TestSecretProvider {
    fn with(mut self, reference: &str, value: impl Into<Vec<u8>>) -> Self {
        self.0.insert(reference.to_owned(), value.into());
        self
    }
}

impl SecretProvider for TestSecretProvider {
    fn resolve(
        &self,
        reference: &moirai_server::config::SecretReference,
    ) -> Result<SecretBytes, SecretProviderError> {
        let bytes = self
            .0
            .get(reference.as_str())
            .cloned()
            .ok_or(SecretProviderError::Missing)?;
        SecretBytes::new(bytes)
    }
}

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/valid-config-v1.json"))
        .expect("fixture must be valid JSON")
}

fn tls_fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/valid-config-v2.json"))
        .expect("fixture must be valid JSON")
}

fn authorized_tls_fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/valid-config-v3.json"))
        .expect("fixture must be valid JSON")
}

fn controlled_tls_fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/valid-config-v4.json"))
        .expect("fixture must be valid JSON")
}

fn monitored_tls_fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/valid-config-v5.json"))
        .expect("fixture must be valid JSON")
}

#[test]
fn service_profile_is_explicit_strict_and_available_only_with_monitored_tls() {
    use moirai_server::config::ServiceProfile;

    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);
    let environment = TestEnvironment::default();
    let mut document = monitored_tls_fixture();
    assert_eq!(
        load_tls(&document, &environment, &provider)
            .expect("legacy default")
            .service_profile(),
        ServiceProfile::Oss
    );
    for (name, profile) in [
        ("oss", ServiceProfile::Oss),
        ("saas_v1", ServiceProfile::SaasV1),
    ] {
        document["service_profile"] = json!(name);
        assert_eq!(
            load_tls(&document, &environment, &provider)
                .expect("known profile")
                .service_profile(),
            profile
        );
    }
    for invalid in [
        json!("saas"),
        json!("SAAS_V1"),
        json!(null),
        json!(true),
        json!({}),
    ] {
        document["service_profile"] = invalid;
        assert!(matches!(
            load_tls(&document, &environment, &provider),
            Err(ConfigError::Decode(_))
        ));
    }
    document["service_profile"] = json!("saas_v1");
    document["version"] = json!(4);
    document
        .as_object_mut()
        .expect("object")
        .remove("monitoring");
    assert!(matches!(
        load_tls(&document, &environment, &provider),
        Err(ConfigError::Decode(_))
    ));
}

#[test]
fn monitored_tls_configuration_is_bounded_distinct_and_operator_accessible() {
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);
    let config = load_tls(
        &monitored_tls_fixture(),
        &TestEnvironment::default(),
        &provider,
    )
    .expect("monitored configuration");
    let monitoring = config.monitoring().expect("monitoring configuration");
    assert_eq!(
        monitoring.bind_address(),
        "0.0.0.0:7612".parse().expect("address")
    );
    assert_eq!(monitoring.max_series().get(), 2048);
    assert_eq!(monitoring.max_request_bytes().get(), 8192);
    assert_eq!(monitoring.max_response_bytes().get(), 4 * 1024 * 1024);
    assert_eq!(monitoring.max_connections().get(), 8);
    assert_eq!(monitoring.read_timeout(), Duration::from_secs(2));
    assert_eq!(monitoring.write_timeout(), Duration::from_secs(2));

    let mut collision = monitored_tls_fixture();
    collision["monitoring"]["bind_address"] = collision["bind_address"].clone();
    assert!(matches!(
        load_tls(&collision, &TestEnvironment::default(), &provider),
        Err(ConfigError::DuplicateMonitoringBindAddress)
    ));

    let mut without_operator = monitored_tls_fixture();
    without_operator["authorization"]["principals"][PRINCIPAL_FINGERPRINT]["role"] =
        json!("writer");
    assert!(matches!(
        load_tls(&without_operator, &TestEnvironment::default(), &provider),
        Err(ConfigError::MonitoringRequiresOperator)
    ));

    let mut unknown = monitored_tls_fixture();
    unknown["monitoring"]["unknown"] = json!(true);
    assert!(matches!(
        load_tls(&unknown, &TestEnvironment::default(), &provider),
        Err(ConfigError::Decode(_))
    ));

    let mut undersized_request = monitored_tls_fixture();
    undersized_request["monitoring"]["max_request_bytes"] = json!(MIN_MONITORING_REQUEST_BYTES - 1);
    assert!(matches!(
        load_tls(&undersized_request, &TestEnvironment::default(), &provider),
        Err(ConfigError::ValueBelowMinimum {
            field: "monitoring.max_request_bytes",
            minimum: MIN_MONITORING_REQUEST_BYTES
        })
    ));

    let mut minimum_response = monitored_tls_fixture();
    minimum_response["monitoring"]["max_response_bytes"] = json!(MIN_MONITORING_RESPONSE_BYTES);
    let config = load_tls(&minimum_response, &TestEnvironment::default(), &provider)
        .expect("the existing configuration-5 response minimum remains accepted");
    assert_eq!(
        config
            .monitoring()
            .expect("monitoring configuration")
            .max_response_bytes()
            .get(),
        MIN_MONITORING_RESPONSE_BYTES
    );
}

fn write_config(directory: &TempDir, value: &Value) -> std::path::PathBuf {
    let path = directory.path().join("service.json");
    fs::write(
        &path,
        serde_json::to_vec_pretty(value).expect("test value must encode"),
    )
    .expect("configuration fixture must be writable");
    path
}

fn load(
    value: &Value,
    environment: &TestEnvironment,
) -> Result<moirai_server::config::EffectiveConfig, ConfigError> {
    let directory = TempDir::new().expect("temporary directory must be available");
    let path = write_config(&directory, value);
    load_config_with_environment(path, environment)
}

fn load_tls(
    value: &Value,
    environment: &TestEnvironment,
    provider: &TestSecretProvider,
) -> Result<moirai_server::config::EffectiveConfig, ConfigError> {
    let directory = TempDir::new().expect("temporary directory must be available");
    let path = write_config(&directory, value);
    load_config_with_environment_and_secret_provider(path, environment, provider)
}

fn load_authorized_tls(
    value: &Value,
    environment: &TestEnvironment,
    provider: &TestSecretProvider,
) -> Result<moirai_server::config::EffectiveConfig, ConfigError> {
    let directory = TempDir::new().expect("temporary directory must be available");
    let path = write_config(&directory, value);
    load_config_with_environment_and_secret_provider(path, environment, provider)
}

#[test]
fn valid_configuration_resolves_relative_paths_and_typed_values() {
    let directory = TempDir::new().expect("temporary directory must be available");
    let path = write_config(&directory, &fixture());
    let environment = TestEnvironment::default().with(SECRET_NAME, SECRET);

    let config = load_config_with_environment(&path, &environment).expect("configuration is valid");
    let canonical_directory = fs::canonicalize(directory.path()).expect("directory exists");

    assert_eq!(
        config.bind_address(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7611)
    );
    assert_eq!(
        config.database_directory(),
        canonical_directory.join("data/store")
    );
    assert_eq!(config.durability(), ConfiguredDurability::Sync);
    assert_eq!(config.transport(), TransportMode::LoopbackPlaintext);
    assert_eq!(
        config.authentication_secret_environment(),
        Some(SECRET_NAME)
    );
    assert_eq!(
        config
            .authentication_secret()
            .expect("version 1 has a shared token")
            .expose_secret(),
        SECRET
    );
    assert_eq!(config.network_limits().max_frame_bytes(), MAX_FRAME_BYTES);
    assert_eq!(config.network_limits().max_results(), MAX_RESULTS);
    assert_eq!(
        config.network_limits().stream_chunk_size(),
        MAX_STREAM_CHUNK_SIZE
    );
    assert_eq!(config.network_limits().max_connections(), MAX_CONNECTIONS);
    assert_eq!(config.timeouts().read(), MAX_READ_TIMEOUT);
    assert_eq!(config.timeouts().write(), MAX_WRITE_TIMEOUT);
    assert_eq!(config.timeouts().execution(), MAX_EXECUTION_TIMEOUT);
    assert_eq!(config.timeouts().shutdown(), Duration::from_secs(30));
    assert_eq!(
        config.lifecycle_schedule().interval(),
        DEFAULT_LIFECYCLE_INTERVAL
    );
    assert_eq!(
        config.lifecycle_schedule().wal_threshold_bytes().get(),
        DEFAULT_LIFECYCLE_WAL_THRESHOLD_BYTES
    );
    assert_eq!(config.log_destination(), &LogDestination::Stdout);
    assert_eq!(config.source(), path.canonicalize().expect("path exists"));
}

#[test]
fn explicit_environment_overrides_are_applied_before_validation() {
    let directory = TempDir::new().expect("temporary directory must be available");
    let path = write_config(&directory, &fixture());
    let environment = TestEnvironment::default()
        .with(BIND_ADDRESS_OVERRIDE, "[::1]:8123")
        .with(DATABASE_DIRECTORY_OVERRIDE, "override/store")
        .with(DURABILITY_OVERRIDE, "sync")
        .with(
            AUTHENTICATION_SECRET_ENVIRONMENT_OVERRIDE,
            "MOIRAI_OVERRIDE_SECRET",
        )
        .with("MOIRAI_OVERRIDE_SECRET", "override-secret")
        .with(MAX_FRAME_BYTES_OVERRIDE, "4096")
        .with(MAX_RESULTS_OVERRIDE, "20")
        .with(STREAM_CHUNK_SIZE_OVERRIDE, "10")
        .with(MAX_CONNECTIONS_OVERRIDE, "8")
        .with(READ_TIMEOUT_MILLIS_OVERRIDE, "1000")
        .with(WRITE_TIMEOUT_MILLIS_OVERRIDE, "1100")
        .with(EXECUTION_TIMEOUT_MILLIS_OVERRIDE, "1200")
        .with(SHUTDOWN_TIMEOUT_MILLIS_OVERRIDE, "1300")
        .with(LIFECYCLE_INTERVAL_MILLIS_OVERRIDE, "250")
        .with(LIFECYCLE_WAL_THRESHOLD_BYTES_OVERRIDE, "4096")
        .with(LOG_DESTINATION_OVERRIDE, "stdout");

    let config = load_config_with_environment(path, &environment).expect("overrides are valid");
    let canonical_directory = fs::canonicalize(directory.path()).expect("directory exists");

    assert_eq!(
        config.bind_address(),
        "[::1]:8123".parse().expect("address")
    );
    assert_eq!(
        config.database_directory(),
        canonical_directory.join("override/store")
    );
    assert_eq!(
        config
            .authentication_secret()
            .expect("version 1 has a shared token")
            .expose_secret(),
        "override-secret"
    );
    assert_eq!(config.network_limits().max_frame_bytes(), 4096);
    assert_eq!(config.network_limits().max_results(), 20);
    assert_eq!(config.network_limits().stream_chunk_size(), 10);
    assert_eq!(config.network_limits().max_connections(), 8);
    assert_eq!(config.timeouts().read(), Duration::from_millis(1000));
    assert_eq!(config.timeouts().write(), Duration::from_millis(1100));
    assert_eq!(config.timeouts().execution(), Duration::from_millis(1200));
    assert_eq!(config.timeouts().shutdown(), Duration::from_millis(1300));
    assert_eq!(
        config.lifecycle_schedule().interval(),
        Duration::from_millis(250)
    );
    assert_eq!(
        config.lifecycle_schedule().wal_threshold_bytes().get(),
        4096
    );
    assert_eq!(config.log_destination(), &LogDestination::Stdout);
}

#[test]
fn strict_decoder_rejects_unknown_missing_and_duplicate_fields() {
    let environment = TestEnvironment::default().with(SECRET_NAME, SECRET);

    let mut unknown = fixture();
    unknown["limits"]["misspelled_limit"] = json!(1);
    assert!(matches!(
        load(&unknown, &environment),
        Err(ConfigError::Decode(_))
    ));

    let mut missing = fixture();
    missing.as_object_mut().expect("object").remove("log");
    assert!(matches!(
        load(&missing, &environment),
        Err(ConfigError::Decode(_))
    ));

    let directory = TempDir::new().expect("temporary directory must be available");
    let duplicate = include_str!("fixtures/valid-config-v1.json").replacen(
        "\"version\": 1,",
        "\"version\": 1,\n  \"version\": 1,",
        1,
    );
    let path = directory.path().join("duplicate.json");
    fs::write(&path, duplicate).expect("fixture must be writable");
    assert!(matches!(
        load_config_with_environment(path, &environment),
        Err(ConfigError::Decode(_))
    ));
}

#[test]
fn version_bind_transport_and_durability_are_closed() {
    let environment = TestEnvironment::default().with(SECRET_NAME, SECRET);
    let cases = [
        ("version", json!(2)),
        ("bind_address", json!("0.0.0.0:7611")),
        ("bind_address", json!("localhost:7611")),
        ("durability", json!("flush")),
        ("transport", json!("tls")),
    ];

    for (field, value) in cases {
        let mut document = fixture();
        document[field] = value;
        assert!(
            load(&document, &environment).is_err(),
            "accepted invalid {field}"
        );
    }
}

#[test]
fn every_network_limit_is_nonzero_and_bounded() {
    let environment = TestEnvironment::default().with(SECRET_NAME, SECRET);
    let cases = [
        ("max_frame_bytes", 0),
        ("max_frame_bytes", MAX_FRAME_BYTES + 1),
        ("max_results", 0),
        ("max_results", MAX_RESULTS + 1),
        ("stream_chunk_size", 0),
        ("stream_chunk_size", MAX_STREAM_CHUNK_SIZE + 1),
        ("max_connections", 0),
        ("max_connections", MAX_CONNECTIONS + 1),
    ];

    for (field, value) in cases {
        let mut document = fixture();
        document["limits"][field] = json!(value);
        assert!(
            load(&document, &environment).is_err(),
            "accepted invalid {field}={value}"
        );
    }

    let mut too_small = fixture();
    too_small["limits"]["max_frame_bytes"] = json!(511);
    assert!(load(&too_small, &environment).is_err());

    let mut chunk_exceeds_results = fixture();
    chunk_exceeds_results["limits"]["max_results"] = json!(2);
    chunk_exceeds_results["limits"]["stream_chunk_size"] = json!(3);
    assert!(matches!(
        load(&chunk_exceeds_results, &environment),
        Err(ConfigError::ChunkExceedsResultLimit)
    ));
}

#[test]
fn every_timeout_is_nonzero_and_bounded() {
    let environment = TestEnvironment::default().with(SECRET_NAME, SECRET);
    let maxima = [
        ("read_millis", MAX_READ_TIMEOUT),
        ("write_millis", MAX_WRITE_TIMEOUT),
        ("execution_millis", MAX_EXECUTION_TIMEOUT),
        ("shutdown_millis", MAX_SHUTDOWN_TIMEOUT),
    ];

    for (field, maximum) in maxima {
        let mut zero = fixture();
        zero["timeouts"][field] = json!(0);
        assert!(load(&zero, &environment).is_err(), "accepted zero {field}");

        let mut excess = fixture();
        let excess_millis = u64::try_from(maximum.as_millis()).expect("bound fits") + 1;
        excess["timeouts"][field] = json!(excess_millis);
        assert!(
            load(&excess, &environment).is_err(),
            "accepted excessive {field}"
        );
    }
}

#[test]
fn lifecycle_environment_controls_are_nonzero_and_bounded() {
    let minimum_millis =
        u64::try_from(MIN_LIFECYCLE_INTERVAL.as_millis()).expect("minimum interval fits in u64");
    let maximum_millis =
        u64::try_from(MAX_LIFECYCLE_INTERVAL.as_millis()).expect("maximum interval fits in u64");

    let below_minimum = TestEnvironment::default().with(SECRET_NAME, SECRET).with(
        LIFECYCLE_INTERVAL_MILLIS_OVERRIDE,
        minimum_millis.saturating_sub(1).to_string(),
    );
    assert!(matches!(
        load(&fixture(), &below_minimum),
        Err(ConfigError::LifecycleIntervalBelowMinimum { .. })
    ));

    let above_maximum = TestEnvironment::default().with(SECRET_NAME, SECRET).with(
        LIFECYCLE_INTERVAL_MILLIS_OVERRIDE,
        maximum_millis.saturating_add(1).to_string(),
    );
    assert!(matches!(
        load(&fixture(), &above_maximum),
        Err(ConfigError::LifecycleIntervalExceedsMaximum { .. })
    ));

    let zero_threshold = TestEnvironment::default()
        .with(SECRET_NAME, SECRET)
        .with(LIFECYCLE_WAL_THRESHOLD_BYTES_OVERRIDE, "0");
    assert!(matches!(
        load(&fixture(), &zero_threshold),
        Err(ConfigError::ZeroValue {
            field: "lifecycle.wal_threshold_bytes"
        })
    ));

    let excessive_threshold = TestEnvironment::default().with(SECRET_NAME, SECRET).with(
        LIFECYCLE_WAL_THRESHOLD_BYTES_OVERRIDE,
        MAX_LIFECYCLE_WAL_THRESHOLD_BYTES
            .saturating_add(1)
            .to_string(),
    );
    assert!(matches!(
        load(&fixture(), &excessive_threshold),
        Err(ConfigError::LifecycleWalThresholdExceedsMaximum { .. })
    ));
}

#[test]
fn authentication_secret_must_be_indirect_present_and_non_development() {
    let missing = TestEnvironment::default();
    assert!(matches!(
        load(&fixture(), &missing),
        Err(ConfigError::MissingAuthenticationSecret)
    ));

    let empty = TestEnvironment::default().with(SECRET_NAME, "   ");
    assert!(matches!(
        load(&fixture(), &empty),
        Err(ConfigError::EmptyAuthenticationSecret)
    ));

    let development = TestEnvironment::default().with(SECRET_NAME, "local-development");
    assert!(matches!(
        load(&fixture(), &development),
        Err(ConfigError::DevelopmentAuthenticationSecret)
    ));

    let mut literal = fixture();
    literal["authentication"]["secret"] = json!("must-never-appear");
    let error = load(
        &literal,
        &TestEnvironment::default().with(SECRET_NAME, SECRET),
    )
    .expect_err("literal secret field must be rejected");
    assert!(!format!("{error:?} {error}").contains("must-never-appear"));
}

#[test]
fn effective_configuration_and_errors_never_format_the_secret() {
    let environment = TestEnvironment::default().with(SECRET_NAME, SECRET);
    let config = load(&fixture(), &environment).expect("configuration is valid");

    assert!(!format!("{config:?}").contains(SECRET));
    assert!(!format!("{:?}", config.authentication_secret()).contains(SECRET));
    assert!(
        !config
            .authentication_secret()
            .expect("version 1 has a shared token")
            .to_string()
            .contains(SECRET)
    );

    let invalid_override = TestEnvironment::default()
        .with(SECRET_NAME, SECRET)
        .with(MAX_RESULTS_OVERRIDE, SECRET);
    let error = load(&fixture(), &invalid_override).expect_err("override must be numeric");
    assert!(!format!("{error:?} {error}").contains(SECRET));
}

#[test]
fn validation_failure_has_no_listener_or_storage_side_effects() {
    let directory = TempDir::new().expect("temporary directory must be available");
    let mut document = fixture();
    document["database_directory"] = json!("must-not-exist");
    document["bind_address"] = json!("127.0.0.1:0");
    document["limits"]["max_results"] = json!(0);
    let path = write_config(&directory, &document);
    let environment = TestEnvironment::default().with(SECRET_NAME, SECRET);

    assert!(load_config_with_environment(path, &environment).is_err());
    assert!(!directory.path().join("must-not-exist").exists());
}

#[test]
fn relative_environment_paths_resolve_against_configuration_directory() {
    let directory = TempDir::new().expect("temporary directory must be available");
    let path = write_config(&directory, &fixture());
    let environment = TestEnvironment::default()
        .with(SECRET_NAME, SECRET)
        .with(DATABASE_DIRECTORY_OVERRIDE, "../database");

    let config = load_config_with_environment(path, &environment).expect("paths are valid");
    let canonical_directory = fs::canonicalize(directory.path()).expect("directory exists");
    let parent = canonical_directory
        .as_path()
        .parent()
        .expect("temporary directory has parent");
    assert_eq!(config.database_directory(), parent.join("database"));
}

#[test]
fn file_log_destinations_are_rejected_before_side_effects() {
    let environment = TestEnvironment::default().with(SECRET_NAME, SECRET);
    let mut document = fixture();
    document["log"] = json!({ "kind": "file", "path": "service.json" });
    assert!(matches!(
        load(&document, &environment),
        Err(ConfigError::Decode(_))
    ));

    let override_environment = TestEnvironment::default()
        .with(SECRET_NAME, SECRET)
        .with(LOG_DESTINATION_OVERRIDE, "file:store.wal");
    assert!(matches!(
        load(&fixture(), &override_environment),
        Err(ConfigError::InvalidEnvironmentOverride {
            variable: LOG_DESTINATION_OVERRIDE
        })
    ));
}

#[test]
fn invalid_override_reports_only_the_fixed_variable_name() {
    let environment = TestEnvironment::default()
        .with(SECRET_NAME, SECRET)
        .with(MAX_CONNECTIONS_OVERRIDE, "not-a-number");
    let error = load(&fixture(), &environment).expect_err("override must be rejected");

    assert!(matches!(
        error,
        ConfigError::InvalidEnvironmentOverride {
            variable: MAX_CONNECTIONS_OVERRIDE
        }
    ));
}

#[test]
fn absolute_paths_are_preserved_after_lexical_normalization() {
    let directory = TempDir::new().expect("temporary directory must be available");
    let target = directory.path().join("a/../store");
    let mut document = fixture();
    document["database_directory"] = json!(target.to_string_lossy());
    let path = write_config(&directory, &document);
    let environment = TestEnvironment::default().with(SECRET_NAME, SECRET);

    let config = load_config_with_environment(path, &environment).expect("path is valid");
    assert_eq!(config.database_directory(), directory.path().join("store"));
}

#[test]
fn missing_configuration_file_is_typed_and_does_not_create_it() {
    let directory = TempDir::new().expect("temporary directory must be available");
    let path = directory.path().join("missing.json");
    let environment = TestEnvironment::default().with(SECRET_NAME, SECRET);

    assert!(matches!(
        load_config_with_environment(&path, &environment),
        Err(ConfigError::Read { .. })
    ));
    assert!(!Path::new(&path).exists());
}

#[test]
fn valid_mutual_tls_configuration_is_typed_and_allows_non_loopback_bind() {
    let directory = TempDir::new().expect("temporary directory must be available");
    let path = write_config(&directory, &tls_fixture());
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);

    let config = load_config_with_environment_and_secret_provider(
        &path,
        &TestEnvironment::default(),
        &provider,
    )
    .expect("mutual TLS configuration is valid");
    let base = directory.path().canonicalize().expect("directory exists");

    assert_eq!(config.version(), MUTUAL_TLS_CONFIG_VERSION);
    assert_eq!(config.transport(), TransportMode::MutualTls);
    assert_eq!(
        config.bind_address(),
        "0.0.0.0:7611".parse().expect("address")
    );
    assert!(config.authentication_secret().is_none());
    assert!(config.authentication_secret_environment().is_none());
    let SecurityConfig::MutualTls(tls) = config.security() else {
        panic!("version 2 must produce mutual TLS security");
    };
    assert_eq!(tls.protocol(), TlsProtocol::Tls13);
    assert_eq!(
        tls.certificate_chain_path(),
        base.join("identity/server-chain.pem")
    );
    assert_eq!(
        tls.client_trust_root_path(),
        base.join("identity/client-roots.pem")
    );
    assert_eq!(tls.private_key_reference().as_str(), PRIVATE_KEY_REFERENCE);
    assert_eq!(tls.private_key().expose_secret(), PRIVATE_KEY);
}

#[test]
fn mutual_tls_environment_overrides_are_explicit_and_resolve_relative_paths() {
    let directory = TempDir::new().expect("temporary directory must be available");
    let path = write_config(&directory, &tls_fixture());
    let environment = TestEnvironment::default()
        .with(BIND_ADDRESS_OVERRIDE, "[::]:8443")
        .with(DATABASE_DIRECTORY_OVERRIDE, "override/database")
        .with(TLS_CERTIFICATE_CHAIN_OVERRIDE, "override/server.pem")
        .with(TLS_CLIENT_TRUST_ROOT_OVERRIDE, "override/clients.pem")
        .with(TLS_PRIVATE_KEY_REFERENCE_OVERRIDE, "ROTATED_PRIVATE_KEY")
        .with(MAX_CONNECTIONS_OVERRIDE, "8");
    let provider = TestSecretProvider::default().with("ROTATED_PRIVATE_KEY", PRIVATE_KEY);

    let config = load_config_with_environment_and_secret_provider(&path, &environment, &provider)
        .expect("allow-listed overrides are valid");
    let base = directory.path().canonicalize().expect("directory exists");
    let tls = config.tls().expect("TLS configuration");

    assert_eq!(config.bind_address(), "[::]:8443".parse().expect("address"));
    assert_eq!(config.database_directory(), base.join("override/database"));
    assert_eq!(
        tls.certificate_chain_path(),
        base.join("override/server.pem")
    );
    assert_eq!(
        tls.client_trust_root_path(),
        base.join("override/clients.pem")
    );
    assert_eq!(tls.private_key_reference().as_str(), "ROTATED_PRIVATE_KEY");
    assert_eq!(config.network_limits().max_connections(), 8);
}

#[test]
fn version_specific_overrides_are_closed() {
    let v1_environment = TestEnvironment::default()
        .with(SECRET_NAME, SECRET)
        .with(TLS_CERTIFICATE_CHAIN_OVERRIDE, "unexpected.pem");
    assert!(matches!(
        load(&fixture(), &v1_environment),
        Err(ConfigError::OverrideNotAllowedForVersion {
            variable: TLS_CERTIFICATE_CHAIN_OVERRIDE
        })
    ));

    let v2_environment = TestEnvironment::default().with(
        AUTHENTICATION_SECRET_ENVIRONMENT_OVERRIDE,
        "UNEXPECTED_SHARED_TOKEN",
    );
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);
    assert!(matches!(
        load_tls(&tls_fixture(), &v2_environment, &provider),
        Err(ConfigError::OverrideNotAllowedForVersion {
            variable: AUTHENTICATION_SECRET_ENVIRONMENT_OVERRIDE
        })
    ));
}

#[test]
fn mutual_tls_schema_rejects_unknown_missing_and_duplicate_fields() {
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);

    let mut unknown = tls_fixture();
    unknown["security"]["private_key"] = json!("literal-secret");
    let error = load_tls(&unknown, &TestEnvironment::default(), &provider)
        .expect_err("literal key field must be unknown");
    assert!(matches!(error, ConfigError::Decode(_)));
    assert!(!format!("{error:?} {error}").contains("literal-secret"));

    let mut missing = tls_fixture();
    missing["security"]
        .as_object_mut()
        .expect("security object")
        .remove("client_trust_root_path");
    assert!(matches!(
        load_tls(&missing, &TestEnvironment::default(), &provider),
        Err(ConfigError::Decode(_))
    ));

    let directory = TempDir::new().expect("temporary directory must be available");
    let duplicate = include_str!("fixtures/valid-config-v2.json").replacen(
        "\"version\": 2,",
        "\"version\": 2,\n  \"version\": 2,",
        1,
    );
    let path = directory.path().join("duplicate-v2.json");
    fs::write(&path, duplicate).expect("fixture must be writable");
    assert!(matches!(
        load_config_with_environment_and_secret_provider(
            path,
            &TestEnvironment::default(),
            &provider
        ),
        Err(ConfigError::Decode(_))
    ));
}

#[test]
fn security_fields_cannot_cross_configuration_versions() {
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);
    let environment = TestEnvironment::default().with(SECRET_NAME, SECRET);

    let mut v1_with_tls = fixture();
    v1_with_tls["security"] = tls_fixture()["security"].clone();
    assert!(matches!(
        load(&v1_with_tls, &environment),
        Err(ConfigError::Decode(_))
    ));

    let mut v2_with_transport = tls_fixture();
    v2_with_transport["transport"] = json!("loopback_plaintext");
    assert!(matches!(
        load_tls(&v2_with_transport, &TestEnvironment::default(), &provider),
        Err(ConfigError::Decode(_))
    ));

    let mut v2_with_authentication = tls_fixture();
    v2_with_authentication["authentication"] =
        json!({ "secret_environment_variable": SECRET_NAME });
    assert!(matches!(
        load_tls(
            &v2_with_authentication,
            &TestEnvironment::default(),
            &provider
        ),
        Err(ConfigError::Decode(_))
    ));
}

#[test]
fn mutual_tls_mode_protocol_and_key_reference_are_closed() {
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);
    let cases = [
        ("mode", json!("server_tls")),
        ("protocol", json!("tls_1_2")),
        ("private_key_reference", json!("")),
        ("private_key_reference", json!("contains\ncontrol")),
    ];
    for (field, value) in cases {
        let mut document = tls_fixture();
        document["security"][field] = value;
        assert!(
            load_tls(&document, &TestEnvironment::default(), &provider).is_err(),
            "accepted invalid security.{field}"
        );
    }
}

#[test]
fn private_key_resolution_is_required_bounded_and_redacted() {
    let missing = load_tls(
        &tls_fixture(),
        &TestEnvironment::default(),
        &TestSecretProvider::default(),
    )
    .expect_err("missing private key must fail");
    assert!(matches!(
        missing,
        ConfigError::PrivateKeyProvider(SecretProviderError::Missing)
    ));

    let empty_provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, Vec::new());
    assert!(matches!(
        load_tls(&tls_fixture(), &TestEnvironment::default(), &empty_provider),
        Err(ConfigError::EmptyPrivateKeySecret)
    ));

    let oversized = vec![b'x'; 64 * 1024 + 1];
    let oversized_provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, oversized);
    assert!(matches!(
        load_tls(
            &tls_fixture(),
            &TestEnvironment::default(),
            &oversized_provider
        ),
        Err(ConfigError::PrivateKeyProvider(
            SecretProviderError::TooLarge
        ))
    ));

    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);
    let config = load_tls(&tls_fixture(), &TestEnvironment::default(), &provider)
        .expect("configuration is valid");
    let rendered = format!(
        "{config:?} {:?} {} {:?} {}",
        config.tls().expect("TLS").private_key(),
        config.tls().expect("TLS").private_key(),
        config.tls().expect("TLS").private_key_reference(),
        config.tls().expect("TLS").private_key_reference()
    );
    assert!(!rendered.contains(std::str::from_utf8(PRIVATE_KEY).expect("ASCII test key")));
    assert!(!rendered.contains(PRIVATE_KEY_REFERENCE));
}

#[test]
fn all_configured_paths_reject_empty_oversized_and_control_values() {
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);
    for field in ["certificate_chain_path", "client_trust_root_path"] {
        for value in [String::new(), "contains\0nul".to_owned(), "x".repeat(4097)] {
            let mut document = tls_fixture();
            document["security"][field] = json!(value);
            assert!(
                load_tls(&document, &TestEnvironment::default(), &provider).is_err(),
                "accepted invalid security.{field} path"
            );
        }
    }

    for mut document in [fixture(), tls_fixture()] {
        document["database_directory"] = json!("   ");
        let result = if document["version"] == json!(1) {
            load(
                &document,
                &TestEnvironment::default().with(SECRET_NAME, SECRET),
            )
        } else {
            load_tls(&document, &TestEnvironment::default(), &provider)
        };
        assert!(matches!(result, Err(ConfigError::InvalidPath { .. })));
    }
}

#[test]
fn invalid_mutual_tls_configuration_has_no_storage_side_effects() {
    let directory = TempDir::new().expect("temporary directory must be available");
    let mut document = tls_fixture();
    document["database_directory"] = json!("must-not-exist");
    document["security"]["protocol"] = json!("tls_1_2");
    let path = write_config(&directory, &document);
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);

    assert!(
        load_config_with_environment_and_secret_provider(
            path,
            &TestEnvironment::default(),
            &provider
        )
        .is_err()
    );
    assert!(!directory.path().join("must-not-exist").exists());
}

#[test]
fn process_secret_provider_rereads_a_protected_absolute_file() {
    let directory = TempDir::new().expect("temporary directory must be available");
    let key_path = directory.path().join("server-key.pem");
    fs::write(&key_path, b"initial-private-key").expect("key fixture must be writable");
    make_owner_only(&key_path);
    let mut document = tls_fixture();
    document["security"]["private_key_reference"] = json!(format!("file:{}", key_path.display()));
    let path = write_config(&directory, &document);

    let config = load_config_with_environment_and_secret_provider(
        path,
        &TestEnvironment::default(),
        &ProcessSecretProvider,
    )
    .expect("protected key file is valid");
    let tls = config.tls().expect("TLS configuration");
    assert_eq!(tls.private_key().expose_secret(), b"initial-private-key");

    fs::write(&key_path, b"rotated-private-key").expect("key fixture must be replaceable");
    make_owner_only(&key_path);
    let rotated = ProcessSecretProvider
        .resolve(tls.private_key_reference())
        .expect("provider must resolve the current file contents");
    assert_eq!(rotated.expose_secret(), b"rotated-private-key");
    assert_eq!(tls.private_key().expose_secret(), b"initial-private-key");
}

#[test]
fn valid_authorized_tls_configuration_exposes_typed_policy_and_quotas() {
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);
    let config = load_authorized_tls(
        &authorized_tls_fixture(),
        &TestEnvironment::default(),
        &provider,
    )
    .expect("authorized TLS configuration is valid");

    assert_eq!(config.version(), AUTHORIZED_TLS_CONFIG_VERSION);
    assert_eq!(config.transport(), TransportMode::MutualTls);
    let authorization = config.authorization().expect("authorization is required");
    assert_eq!(authorization.len(), 1);
    assert!(!authorization.is_empty());
    assert_eq!(authorization.principals().len(), 1);
    let fingerprint = CertificateFingerprint::from_bytes([0xaa; 32]);
    let policy = authorization
        .policy(&fingerprint)
        .expect("configured principal policy");
    assert_eq!(policy.role(), AuthorizationRole::Writer);
    assert!(policy.permits(AuthorizationRole::Reader));
    assert!(policy.permits(AuthorizationRole::Writer));
    assert!(!policy.permits(AuthorizationRole::Operator));
    assert_eq!(policy.quotas().concurrent_requests(), 8);
    assert_eq!(policy.quotas().requests_per_window(), 1_000);
    assert_eq!(policy.quotas().request_window(), Duration::from_secs(60));
    assert_eq!(policy.quotas().results_per_request(), 100);
    assert_eq!(policy.quotas().response_bytes_per_request(), 1_048_576);
}

#[test]
fn controlled_tls_configuration_exposes_a_bounded_external_audit_ledger() {
    let directory = TempDir::new().expect("temporary directory must be available");
    let path = write_config(&directory, &controlled_tls_fixture());
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);

    let config = load_config_with_environment_and_secret_provider(
        path,
        &TestEnvironment::default(),
        &provider,
    )
    .expect("controlled TLS configuration is valid");
    let canonical_directory = fs::canonicalize(directory.path()).expect("directory exists");

    assert_eq!(config.version(), CONTROLLED_TLS_CONFIG_VERSION);
    let audit = config.audit_ledger().expect("audit ledger is required");
    assert_eq!(
        audit.path(),
        canonical_directory.join("audit/security.ledger")
    );
    assert_eq!(
        audit.maximum_bytes(),
        moirai_security_audit::MAX_AUDIT_LEDGER_BYTES
    );
}

#[test]
fn controlled_tls_rejects_invalid_audit_limits_and_database_containment() {
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);
    for maximum_bytes in [0, moirai_security_audit::MAX_AUDIT_LEDGER_BYTES + 1] {
        let mut document = controlled_tls_fixture();
        document["audit"]["maximum_bytes"] = json!(maximum_bytes);
        assert!(matches!(
            load_authorized_tls(&document, &TestEnvironment::default(), &provider),
            Err(ConfigError::InvalidAuditLedgerLimit { .. })
        ));
    }

    let mut contained = controlled_tls_fixture();
    contained["audit"]["path"] = json!("data/store/security.ledger");
    assert!(matches!(
        load_authorized_tls(&contained, &TestEnvironment::default(), &provider),
        Err(ConfigError::AuditLedgerInsideDatabase)
    ));
}

#[test]
fn authorization_roles_are_closed_and_hierarchical() {
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);
    let cases = [
        ("reader", AuthorizationRole::Reader, false, false),
        ("writer", AuthorizationRole::Writer, true, false),
        ("operator", AuthorizationRole::Operator, true, true),
    ];
    for (raw_role, expected, permits_writer, permits_operator) in cases {
        let mut document = authorized_tls_fixture();
        document["authorization"]["principals"][PRINCIPAL_FINGERPRINT]["role"] = json!(raw_role);
        let config = load_authorized_tls(&document, &TestEnvironment::default(), &provider)
            .expect("closed role must be accepted");
        let policy = config
            .authorization()
            .expect("authorization")
            .policy(&CertificateFingerprint::from_bytes([0xaa; 32]))
            .copied()
            .expect("principal policy");
        assert_eq!(policy.role(), expected);
        assert!(policy.permits(AuthorizationRole::Reader));
        assert_eq!(policy.permits(AuthorizationRole::Writer), permits_writer);
        assert_eq!(
            policy.permits(AuthorizationRole::Operator),
            permits_operator
        );
    }

    let mut unknown = authorized_tls_fixture();
    unknown["authorization"]["principals"][PRINCIPAL_FINGERPRINT]["role"] = json!("administrator");
    assert!(matches!(
        load_authorized_tls(&unknown, &TestEnvironment::default(), &provider),
        Err(ConfigError::Decode(_))
    ));
}

#[test]
fn authorization_schema_rejects_unknown_missing_and_cross_version_fields() {
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);

    let mut unknown = authorized_tls_fixture();
    unknown["authorization"]["fallback_role"] = json!("reader");
    assert!(matches!(
        load_authorized_tls(&unknown, &TestEnvironment::default(), &provider),
        Err(ConfigError::Decode(_))
    ));

    let mut missing = authorized_tls_fixture();
    missing["authorization"]["principals"][PRINCIPAL_FINGERPRINT]
        .as_object_mut()
        .expect("policy object")
        .remove("quotas");
    assert!(matches!(
        load_authorized_tls(&missing, &TestEnvironment::default(), &provider),
        Err(ConfigError::Decode(_))
    ));

    let mut v2_with_authorization = tls_fixture();
    v2_with_authorization["authorization"] = authorized_tls_fixture()["authorization"].clone();
    assert!(matches!(
        load_tls(
            &v2_with_authorization,
            &TestEnvironment::default(),
            &provider
        ),
        Err(ConfigError::Decode(_))
    ));

    let mut v3_with_authentication = authorized_tls_fixture();
    v3_with_authentication["authentication"] =
        json!({ "secret_environment_variable": SECRET_NAME });
    assert!(matches!(
        load_authorized_tls(
            &v3_with_authentication,
            &TestEnvironment::default(),
            &provider
        ),
        Err(ConfigError::Decode(_))
    ));
}

#[test]
fn principal_fingerprints_are_canonical_and_redacted() {
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);
    for invalid in [
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
        format!("{}z", "a".repeat(63)),
    ] {
        let mut document = authorized_tls_fixture();
        let policy = document["authorization"]["principals"]
            .as_object_mut()
            .expect("principals object")
            .remove(PRINCIPAL_FINGERPRINT)
            .expect("policy exists");
        document["authorization"]["principals"][invalid.as_str()] = policy;
        let error = load_authorized_tls(&document, &TestEnvironment::default(), &provider)
            .expect_err("noncanonical fingerprint must fail");
        assert!(matches!(error, ConfigError::InvalidPrincipalFingerprint));
        assert!(!format!("{error:?} {error}").contains(&invalid));
    }

    let config = load_authorized_tls(
        &authorized_tls_fixture(),
        &TestEnvironment::default(),
        &provider,
    )
    .expect("configuration is valid");
    let fingerprint = CertificateFingerprint::from_bytes([0xaa; 32]);
    assert_eq!(fingerprint.as_bytes(), &[0xaa; 32]);
    assert!(!format!("{fingerprint:?} {fingerprint} {config:?}").contains(PRINCIPAL_FINGERPRINT));
}

#[test]
fn duplicate_principals_are_rejected_after_normalization_without_disclosure() {
    let directory = TempDir::new().expect("temporary directory must be available");
    let uppercase = PRINCIPAL_FINGERPRINT.to_ascii_uppercase();
    let duplicate_policy = r#"{
      "role": "reader",
      "quotas": {
        "max_concurrent_requests": 1,
        "max_requests_per_window": 1,
        "request_window_millis": 1,
        "max_results_per_request": 1,
        "max_response_bytes_per_request": 1
      }
    },"#;
    let contents = include_str!("fixtures/valid-config-v3.json").replacen(
        &format!("\"{PRINCIPAL_FINGERPRINT}\": {{"),
        &format!("\"{PRINCIPAL_FINGERPRINT}\": {duplicate_policy}\n      \"{uppercase}\": {{"),
        1,
    );
    let path = directory.path().join("duplicate-principal.json");
    fs::write(&path, contents).expect("fixture must be writable");
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);
    let error = load_config_with_environment_and_secret_provider(
        path,
        &TestEnvironment::default(),
        &provider,
    )
    .expect_err("normalized duplicate must fail");
    assert!(matches!(error, ConfigError::Decode(_)));
    let rendered = format!("{error:?} {error}");
    assert!(!rendered.contains(PRINCIPAL_FINGERPRINT));
    assert!(!rendered.contains(&uppercase));
}

#[test]
fn principal_collection_is_nonempty_and_bounded() {
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);
    let mut empty = authorized_tls_fixture();
    empty["authorization"]["principals"] = json!({});
    assert!(matches!(
        load_authorized_tls(&empty, &TestEnvironment::default(), &provider),
        Err(ConfigError::EmptyAuthorizationPrincipals)
    ));

    let policy =
        authorized_tls_fixture()["authorization"]["principals"][PRINCIPAL_FINGERPRINT].clone();
    let principals = (0..=MAX_AUTHORIZATION_PRINCIPALS)
        .map(|index| (format!("{index:064x}"), policy.clone()))
        .collect::<serde_json::Map<_, _>>();
    let mut excessive = authorized_tls_fixture();
    excessive["authorization"]["principals"] = Value::Object(principals);
    assert!(matches!(
        load_authorized_tls(&excessive, &TestEnvironment::default(), &provider),
        Err(ConfigError::TooManyAuthorizationPrincipals {
            maximum: MAX_AUTHORIZATION_PRINCIPALS
        })
    ));
}

#[test]
fn every_principal_quota_is_nonzero_and_bounded() {
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);
    let maxima = [
        ("max_concurrent_requests", MAX_PRINCIPAL_CONCURRENT_REQUESTS),
        ("max_requests_per_window", MAX_PRINCIPAL_REQUESTS_PER_WINDOW),
        ("max_results_per_request", MAX_RESULTS),
        (
            "max_response_bytes_per_request",
            MAX_PRINCIPAL_RESPONSE_BYTES_PER_REQUEST,
        ),
    ];
    for (field, maximum) in maxima {
        for value in [0, maximum + 1] {
            let mut document = authorized_tls_fixture();
            document["authorization"]["principals"][PRINCIPAL_FINGERPRINT]["quotas"][field] =
                json!(value);
            assert!(
                load_authorized_tls(&document, &TestEnvironment::default(), &provider).is_err(),
                "accepted invalid quota {field}={value}"
            );
        }
    }

    for millis in [
        0,
        u64::try_from(MAX_PRINCIPAL_REQUEST_WINDOW.as_millis()).expect("bound fits") + 1,
    ] {
        let mut document = authorized_tls_fixture();
        document["authorization"]["principals"][PRINCIPAL_FINGERPRINT]["quotas"]["request_window_millis"] =
            json!(millis);
        assert!(load_authorized_tls(&document, &TestEnvironment::default(), &provider).is_err());
    }

    let mut above_global_results = authorized_tls_fixture();
    above_global_results["limits"]["max_results"] = json!(10);
    above_global_results["limits"]["stream_chunk_size"] = json!(10);
    above_global_results["authorization"]["principals"][PRINCIPAL_FINGERPRINT]["quotas"]["max_results_per_request"] =
        json!(11);
    assert!(matches!(
        load_authorized_tls(
            &above_global_results,
            &TestEnvironment::default(),
            &provider
        ),
        Err(ConfigError::ResultsQuotaExceedsGlobalLimit)
    ));

    let mut below_minimum_response = authorized_tls_fixture();
    below_minimum_response["authorization"]["principals"][PRINCIPAL_FINGERPRINT]["quotas"]["max_response_bytes_per_request"] =
        json!(MIN_FRAME_BYTES - 1);
    assert!(matches!(
        load_authorized_tls(
            &below_minimum_response,
            &TestEnvironment::default(),
            &provider
        ),
        Err(ConfigError::ValueBelowMinimum {
            field: "authorization.principals.*.quotas.max_response_bytes_per_request",
            minimum: MIN_FRAME_BYTES
        })
    ));

    let mut minimum_response = authorized_tls_fixture();
    minimum_response["authorization"]["principals"][PRINCIPAL_FINGERPRINT]["quotas"]["max_response_bytes_per_request"] =
        json!(MIN_FRAME_BYTES);
    let config = load_authorized_tls(&minimum_response, &TestEnvironment::default(), &provider)
        .expect("minimum response-byte quota must be accepted");
    let policy = config
        .authorization()
        .expect("authorization")
        .policy(&CertificateFingerprint::from_bytes([0xaa; 32]))
        .expect("principal policy");
    assert_eq!(
        policy.quotas().response_bytes_per_request(),
        MIN_FRAME_BYTES
    );
}

#[test]
fn authorized_tls_keeps_explicit_tls_overrides_and_rejects_shared_secret_override() {
    let environment = TestEnvironment::default()
        .with(TLS_CERTIFICATE_CHAIN_OVERRIDE, "rotated/server.pem")
        .with(TLS_CLIENT_TRUST_ROOT_OVERRIDE, "rotated/clients.pem")
        .with(TLS_PRIVATE_KEY_REFERENCE_OVERRIDE, "ROTATED_KEY");
    let provider = TestSecretProvider::default().with("ROTATED_KEY", PRIVATE_KEY);
    let config = load_authorized_tls(&authorized_tls_fixture(), &environment, &provider)
        .expect("TLS overrides remain explicit");
    let tls = config.tls().expect("TLS configuration");
    assert!(tls.certificate_chain_path().ends_with("rotated/server.pem"));
    assert!(
        tls.client_trust_root_path()
            .ends_with("rotated/clients.pem")
    );
    assert_eq!(tls.private_key_reference().as_str(), "ROTATED_KEY");

    let unsafe_environment = TestEnvironment::default().with(
        AUTHENTICATION_SECRET_ENVIRONMENT_OVERRIDE,
        "UNEXPECTED_SHARED_SECRET",
    );
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);
    assert!(matches!(
        load_authorized_tls(&authorized_tls_fixture(), &unsafe_environment, &provider),
        Err(ConfigError::OverrideNotAllowedForVersion {
            variable: AUTHENTICATION_SECRET_ENVIRONMENT_OVERRIDE
        })
    ));
}

#[test]
fn invalid_authorization_has_no_storage_side_effects() {
    let directory = TempDir::new().expect("temporary directory must be available");
    let mut document = authorized_tls_fixture();
    document["database_directory"] = json!("must-not-exist");
    document["authorization"]["principals"] = json!({});
    let path = write_config(&directory, &document);
    let provider = TestSecretProvider::default().with(PRIVATE_KEY_REFERENCE, PRIVATE_KEY);

    assert!(
        load_config_with_environment_and_secret_provider(
            path,
            &TestEnvironment::default(),
            &provider
        )
        .is_err()
    );
    assert!(!directory.path().join("must-not-exist").exists());
}

#[cfg(unix)]
#[test]
fn process_secret_provider_rejects_symlinks_and_exposed_files() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let directory = TempDir::new().expect("temporary directory must be available");
    let target = directory.path().join("target.pem");
    fs::write(&target, b"private-key").expect("key fixture must be writable");
    make_owner_only(&target);
    let link = directory.path().join("link.pem");
    symlink(&target, &link).expect("symlink fixture must be creatable");

    let mut symlink_document = tls_fixture();
    symlink_document["security"]["private_key_reference"] =
        json!(format!("file:{}", link.display()));
    let symlink_path = write_config(&directory, &symlink_document);
    let symlink_error = load_config_with_environment_and_secret_provider(
        symlink_path,
        &TestEnvironment::default(),
        &ProcessSecretProvider,
    );
    assert!(matches!(
        symlink_error,
        Err(ConfigError::PrivateKeyProvider(
            SecretProviderError::UnsafeFile
        ))
    ));

    let mut permissions = fs::metadata(&target)
        .expect("key fixture metadata must be available")
        .permissions();
    permissions.set_mode(0o644);
    fs::set_permissions(&target, permissions).expect("key permissions must be set");
    let mut exposed_document = tls_fixture();
    exposed_document["security"]["private_key_reference"] =
        json!(format!("file:{}", target.display()));
    let path = write_config(&directory, &exposed_document);
    assert!(matches!(
        load_config_with_environment_and_secret_provider(
            path,
            &TestEnvironment::default(),
            &ProcessSecretProvider
        ),
        Err(ConfigError::PrivateKeyProvider(
            SecretProviderError::UnsafeFile
        ))
    ));
}

#[cfg(unix)]
fn make_owner_only(path: &Path) {
    use std::os::unix::fs::PermissionsExt;

    let mut permissions = fs::metadata(path)
        .expect("key fixture metadata must be available")
        .permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(path, permissions).expect("key fixture permissions must be set");
}

#[cfg(not(unix))]
fn make_owner_only(_path: &Path) {}
