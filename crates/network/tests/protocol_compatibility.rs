//! Immutable, socket-free wire compatibility evidence.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    path::{Component, Path, PathBuf},
};

use moirai_core_types::ScalarValue;
use moirai_network::{
    AdministrationRequest, AdministrationResponse, AdmissionRejection, NetworkError,
    ProtocolVersion, Request, RequestEnvelope, ResponseEnvelope, ResponseFrame,
    SUPPORTED_PROTOCOL_VERSIONS, StatusCode,
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

const MANIFEST: &str = include_str!("fixtures/protocol/SHA256SUMS");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FixtureTarget {
    Request,
    Response,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DecodeClassification {
    MissingProtocolVersion,
    MalformedJson,
    MalformedMessage,
    UnsupportedProtocolVersion,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InvalidFixture {
    name: String,
    target: FixtureTarget,
    classification: DecodeClassification,
    wire: String,
}

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/protocol")
}

fn fixture_path(relative: &str) -> PathBuf {
    fixture_root().join(relative)
}

fn parse_fixture_manifest(input: &str) -> Result<BTreeMap<String, String>, &'static str> {
    if input.is_empty() {
        return Err("manifest is empty");
    }
    let mut entries = BTreeMap::new();
    for line in input.split_terminator('\n') {
        if line.is_empty() {
            return Err("manifest contains a blank line");
        }
        let (digest, name) = line
            .split_once("  ")
            .ok_or("manifest entry has an invalid separator")?;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        {
            return Err("manifest digest is not lowercase SHA-256 hex");
        }
        if name.is_empty()
            || name == "SHA256SUMS"
            || name.contains(['\\', '\r'])
            || name.contains("//")
            || name.bytes().any(|byte| byte.is_ascii_whitespace())
            || Path::new(name).is_absolute()
            || !Path::new(name)
                .components()
                .all(|component| matches!(component, Component::Normal(_)))
        {
            return Err("manifest fixture path is unsafe");
        }
        if entries.insert(name.to_owned(), digest.to_owned()).is_some() {
            return Err("manifest contains a duplicate fixture path");
        }
    }
    if entries.is_empty() {
        return Err("manifest has no entries");
    }
    Ok(entries)
}

fn fixture_manifest() -> BTreeMap<String, String> {
    parse_fixture_manifest(MANIFEST).expect("protocol fixture manifest is strict")
}

fn collect_fixture_files(root: &Path, directory: &Path, output: &mut BTreeMap<String, Vec<u8>>) {
    for entry in fs::read_dir(directory).expect("read protocol fixture directory") {
        let entry = entry.expect("read protocol fixture entry");
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).expect("inspect protocol fixture entry");
        let file_type = metadata.file_type();
        assert!(
            !file_type.is_symlink(),
            "protocol fixtures cannot be symlinks"
        );
        if file_type.is_dir() {
            collect_fixture_files(root, &path, output);
        } else if file_type.is_file() && path != root.join("SHA256SUMS") {
            let relative = path
                .strip_prefix(root)
                .expect("fixture is beneath protocol fixture root")
                .components()
                .map(|component| component.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            output.insert(relative, fs::read(path).expect("read protocol fixture"));
        } else if !file_type.is_file() {
            panic!("protocol fixture entry is not a regular file");
        }
    }
}

fn fixture_files() -> BTreeMap<String, Vec<u8>> {
    let root = fixture_root();
    let mut output = BTreeMap::new();
    collect_fixture_files(&root, &root, &mut output);
    output
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(output, "{byte:02x}").expect("writing to a string cannot fail");
    }
    output
}

fn fixture_lines(relative: &str) -> Vec<String> {
    fs::read_to_string(fixture_path(relative))
        .expect("read JSON-lines fixture")
        .lines()
        .map(str::to_owned)
        .collect()
}

fn request_shape(request: &Request) -> &'static str {
    match request {
        Request::Health { .. } => "health",
        Request::Liveness { .. } => "liveness",
        Request::Readiness { .. } => "readiness",
        Request::Execute { .. } => "execute",
        Request::Cancel { .. } => "cancel",
        Request::Administration { operation, .. } => match operation {
            AdministrationRequest::Status {} => "administration_status",
            AdministrationRequest::Drain {} => "administration_drain",
            AdministrationRequest::Snapshot {} => "administration_snapshot",
            AdministrationRequest::Validate {} => "administration_validate",
            AdministrationRequest::Backup { .. } => "administration_backup",
            AdministrationRequest::AuthorizationPolicyStatus {} => {
                "administration_authorization_policy_status"
            }
            AdministrationRequest::ReplaceAuthorizationPolicy { .. } => {
                "administration_replace_authorization_policy"
            }
            AdministrationRequest::RevokePrincipal { .. } => "administration_revoke_principal",
        },
    }
}

fn response_shape(response: &ResponseFrame) -> &'static str {
    match response {
        ResponseFrame::Health { .. } => "health",
        ResponseFrame::Liveness { .. } => "liveness",
        ResponseFrame::Readiness { .. } => "readiness",
        ResponseFrame::Chunk { .. } => "chunk",
        ResponseFrame::Error { .. } => "error",
        ResponseFrame::Cancelled { .. } => "cancelled",
        ResponseFrame::Administration { result, .. } => match result {
            AdministrationResponse::Status { .. } => "administration_status",
            AdministrationResponse::Drain { .. } => "administration_drain",
            AdministrationResponse::Snapshot { .. } => "administration_snapshot",
            AdministrationResponse::Validate { .. } => "administration_validate",
            AdministrationResponse::Backup { .. } => "administration_backup",
            AdministrationResponse::AuthorizationPolicyStatus { .. } => {
                "administration_authorization_policy_status"
            }
            AdministrationResponse::ReplaceAuthorizationPolicy { .. } => {
                "administration_replace_authorization_policy"
            }
            AdministrationResponse::RevokePrincipal { .. } => "administration_revoke_principal",
        },
    }
}

fn status_name(status: StatusCode) -> &'static str {
    match status {
        StatusCode::UnsupportedProtocolVersion => "unsupported_protocol_version",
        StatusCode::Unauthenticated => "unauthenticated",
        StatusCode::PermissionDenied => "permission_denied",
        StatusCode::InvalidArgument => "invalid_argument",
        StatusCode::ResourceExhausted => "resource_exhausted",
        StatusCode::DeadlineExceeded => "deadline_exceeded",
        StatusCode::Cancelled => "cancelled",
        StatusCode::Internal => "internal",
        StatusCode::Unavailable => "unavailable",
    }
}

fn decode_classification(target: FixtureTarget, wire: &str) -> DecodeClassification {
    let Ok(value) = serde_json::from_str::<Value>(wire) else {
        return DecodeClassification::MalformedJson;
    };
    let Some(raw_version) = value.get("protocol_version") else {
        return DecodeClassification::MissingProtocolVersion;
    };
    let Ok(version) = serde_json::from_value::<ProtocolVersion>(raw_version.clone()) else {
        return DecodeClassification::MalformedMessage;
    };
    if !version.is_supported() {
        return DecodeClassification::UnsupportedProtocolVersion;
    }
    let decoded = match target {
        FixtureTarget::Request => serde_json::from_value::<RequestEnvelope>(value).map(|_| ()),
        FixtureTarget::Response => serde_json::from_value::<ResponseEnvelope>(value).map(|_| ()),
    };
    decoded.map_or(DecodeClassification::MalformedMessage, |()| {
        panic!("invalid fixture unexpectedly decoded")
    })
}

fn assert_request_corpus(relative: &str, version: ProtocolVersion, expected_shapes: &[&str]) {
    let mut shapes = BTreeSet::new();
    for line in fixture_lines(relative) {
        let envelope: RequestEnvelope =
            serde_json::from_str(&line).expect("decode request fixture");
        assert_eq!(envelope.protocol_version, version);
        assert_eq!(
            serde_json::to_string(&envelope).expect("encode request"),
            line
        );
        assert!(shapes.insert(request_shape(&envelope.request)));
    }
    assert_eq!(shapes, expected_shapes.iter().copied().collect());
}

fn assert_response_corpus(relative: &str, version: ProtocolVersion, expected_shapes: &[&str]) {
    let mut shapes = BTreeSet::new();
    for line in fixture_lines(relative) {
        let envelope: ResponseEnvelope =
            serde_json::from_str(&line).expect("decode response fixture");
        assert_eq!(envelope.protocol_version, version);
        assert_eq!(
            serde_json::to_string(&envelope).expect("encode response"),
            line
        );
        assert!(shapes.insert(response_shape(&envelope.response)));
    }
    assert_eq!(shapes, expected_shapes.iter().copied().collect());
}

#[test]
fn complete_protocol_fixture_manifest_matches_every_checked_in_byte() {
    let actual = fixture_files()
        .into_iter()
        .map(|(name, bytes)| (name, sha256_hex(&bytes)))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(actual, fixture_manifest());
}

#[test]
fn reserved_admission_details_round_trip_in_every_existing_envelope_version() {
    let mut seen = BTreeSet::new();
    for line in fixture_lines("admission-rejections.jsonl") {
        let envelope: ResponseEnvelope = serde_json::from_str(&line).unwrap();
        assert_eq!(serde_json::to_string(&envelope).unwrap(), line);
        let ResponseFrame::Error { code, message, .. } = envelope.response else {
            panic!("admission fixture must be an error response");
        };
        let reason = NetworkError::Remote { code, message }
            .admission_rejection()
            .unwrap();
        assert!(seen.insert(format!("{:?}-{reason:?}", envelope.protocol_version)));
    }
    assert_eq!(seen.len(), 8);
    for version in SUPPORTED_PROTOCOL_VERSIONS {
        for reason in [
            AdmissionRejection::ConcurrencyLimit,
            AdmissionRejection::RateLimit,
        ] {
            assert!(seen.contains(&format!("{version:?}-{reason:?}")));
        }
    }
}

#[test]
fn fixture_manifest_parser_rejects_ambiguous_or_unsafe_entries() {
    let digest = "0".repeat(64);
    let uppercase_digest = "A".repeat(64);
    let invalid = [
        String::new(),
        format!("{digest} fixture.json\n"),
        format!("{digest}  fixture.json  trailing\n"),
        format!("{digest}  fixture.json\n\n{digest}  second.json\n"),
        "short  fixture.json\n".to_owned(),
        format!("{uppercase_digest}  fixture.json\n"),
        format!("{digest}  fixture.json\n{digest}  fixture.json\n"),
        format!("{digest}  ../fixture.json\n"),
        format!("{digest}  /fixture.json\n"),
        format!("{digest}  nested//fixture.json\n"),
        format!("{digest}  nested\\fixture.json\n"),
        format!("{digest}  SHA256SUMS\n"),
    ];
    for manifest in invalid {
        assert!(
            parse_fixture_manifest(&manifest).is_err(),
            "accepted invalid manifest: {manifest:?}"
        );
    }
    assert_eq!(
        parse_fixture_manifest(&format!("{digest}  nested/fixture.json\n"))
            .expect("valid manifest")
            .len(),
        1
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn every_supported_request_and_response_shape_round_trips_deterministically() {
    assert_eq!(
        SUPPORTED_PROTOCOL_VERSIONS,
        &[
            ProtocolVersion::V1,
            ProtocolVersion::V2,
            ProtocolVersion::V3,
            ProtocolVersion::V4,
        ]
    );

    assert_request_corpus(
        "v1/requests.jsonl",
        ProtocolVersion::V1,
        &["cancel", "execute", "health"],
    );
    assert_response_corpus(
        "v1/responses.jsonl",
        ProtocolVersion::V1,
        &["cancelled", "health"],
    );
    assert_request_corpus(
        "v2/requests.jsonl",
        ProtocolVersion::V2,
        &["cancel", "execute", "health", "liveness", "readiness"],
    );
    assert_response_corpus(
        "v2/responses.jsonl",
        ProtocolVersion::V2,
        &["cancelled", "health", "liveness", "readiness"],
    );
    assert_request_corpus(
        "v3/requests.jsonl",
        ProtocolVersion::V3,
        &["cancel", "execute", "health", "liveness", "readiness"],
    );
    assert_response_corpus(
        "v3/responses.jsonl",
        ProtocolVersion::V3,
        &["cancelled", "health", "liveness", "readiness"],
    );
    assert_request_corpus(
        "v3/administration-requests.jsonl",
        ProtocolVersion::V3,
        &[
            "administration_authorization_policy_status",
            "administration_backup",
            "administration_drain",
            "administration_replace_authorization_policy",
            "administration_revoke_principal",
            "administration_snapshot",
            "administration_status",
            "administration_validate",
        ],
    );
    assert_response_corpus(
        "v3/administration-responses.jsonl",
        ProtocolVersion::V3,
        &[
            "administration_authorization_policy_status",
            "administration_backup",
            "administration_drain",
            "administration_replace_authorization_policy",
            "administration_revoke_principal",
            "administration_snapshot",
            "administration_status",
            "administration_validate",
        ],
    );
    assert_request_corpus(
        "v4/requests.jsonl",
        ProtocolVersion::V4,
        &["cancel", "execute", "health", "liveness", "readiness"],
    );
    assert_response_corpus(
        "v4/responses.jsonl",
        ProtocolVersion::V4,
        &["cancelled", "health", "liveness", "readiness"],
    );
    assert_request_corpus(
        "v4/administration-requests.jsonl",
        ProtocolVersion::V4,
        &[
            "administration_authorization_policy_status",
            "administration_backup",
            "administration_drain",
            "administration_replace_authorization_policy",
            "administration_revoke_principal",
            "administration_snapshot",
            "administration_status",
            "administration_validate",
        ],
    );
    assert_response_corpus(
        "v4/administration-responses.jsonl",
        ProtocolVersion::V4,
        &[
            "administration_authorization_policy_status",
            "administration_backup",
            "administration_drain",
            "administration_replace_authorization_policy",
            "administration_revoke_principal",
            "administration_snapshot",
            "administration_status",
            "administration_validate",
        ],
    );
}

#[test]
fn every_terminal_status_round_trips_for_every_supported_version() {
    let expected = BTreeSet::from([
        "cancelled",
        "deadline_exceeded",
        "internal",
        "invalid_argument",
        "permission_denied",
        "resource_exhausted",
        "unauthenticated",
        "unavailable",
        "unsupported_protocol_version",
    ]);
    for (version, relative) in [
        (ProtocolVersion::V1, "v1/statuses.jsonl"),
        (ProtocolVersion::V2, "v2/statuses.jsonl"),
        (ProtocolVersion::V3, "v3/statuses.jsonl"),
        (ProtocolVersion::V4, "v4/statuses.jsonl"),
    ] {
        let mut actual = BTreeSet::new();
        for line in fixture_lines(relative) {
            let envelope: ResponseEnvelope =
                serde_json::from_str(&line).expect("decode terminal status fixture");
            assert_eq!(envelope.protocol_version, version);
            assert_eq!(
                serde_json::to_string(&envelope).expect("encode status"),
                line
            );
            let ResponseFrame::Error { code, .. } = envelope.response else {
                panic!("terminal status fixture is not an error response");
            };
            assert!(actual.insert(status_name(code)));
        }
        assert_eq!(actual, expected);
    }
}

#[test]
fn chunk_streaming_shapes_and_scalar_values_round_trip_for_every_version() {
    for (version, relative) in [
        (ProtocolVersion::V1, "v1/chunks.jsonl"),
        (ProtocolVersion::V2, "v2/chunks.jsonl"),
        (ProtocolVersion::V3, "v3/chunks.jsonl"),
        (ProtocolVersion::V4, "v4/chunks.jsonl"),
    ] {
        let lines = fixture_lines(relative);
        assert_eq!(lines.len(), 3);
        let envelopes = lines
            .iter()
            .map(|line| {
                let envelope: ResponseEnvelope =
                    serde_json::from_str(line).expect("decode chunk fixture");
                assert_eq!(envelope.protocol_version, version);
                assert_eq!(
                    serde_json::to_string(&envelope).expect("encode chunk"),
                    *line
                );
                envelope
            })
            .collect::<Vec<_>>();

        assert!(matches!(
            &envelopes[0].response,
            ResponseFrame::Chunk {
                sequence: 0,
                items,
                done: true,
                ..
            } if items.is_empty()
        ));
        let ResponseFrame::Chunk {
            request_id,
            sequence: 0,
            items,
            done: false,
        } = &envelopes[1].response
        else {
            panic!("second chunk fixture must be the nonterminal shape");
        };
        assert_eq!(items.len(), 1);
        let scalar_kinds = items[0]
            .fields
            .values()
            .map(|value| match value {
                ScalarValue::Null => "null",
                ScalarValue::Bool(_) => "bool",
                ScalarValue::Int(_) => "int",
                ScalarValue::Float(_) => "float",
                ScalarValue::String(_) => "string",
                ScalarValue::Bytes(_) => "bytes",
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(
            scalar_kinds,
            BTreeSet::from(["bool", "bytes", "float", "int", "null", "string"])
        );
        assert!(matches!(
            &envelopes[2].response,
            ResponseFrame::Chunk {
                request_id: terminal_request_id,
                sequence: 1,
                items,
                done: true,
            } if terminal_request_id == request_id && !items.is_empty()
        ));
    }
}

#[test]
fn malformed_missing_and_unsupported_messages_have_stable_rejection_classes() {
    let fixtures: Vec<InvalidFixture> = serde_json::from_slice(
        &fs::read(fixture_path("invalid/cases.json")).expect("read invalid fixture corpus"),
    )
    .expect("decode invalid fixture corpus");
    assert_eq!(fixtures.len(), 16);

    let mut names = BTreeSet::new();
    let mut unsupported = BTreeMap::<&str, BTreeSet<u16>>::new();
    for fixture in &fixtures {
        assert!(names.insert(fixture.name.as_str()));
        assert_eq!(
            decode_classification(fixture.target, &fixture.wire),
            fixture.classification,
            "unexpected classification for {}",
            fixture.name
        );
        if fixture.classification == DecodeClassification::UnsupportedProtocolVersion {
            let document: Value = serde_json::from_str(&fixture.wire).expect("valid JSON");
            let raw = document["protocol_version"]
                .as_u64()
                .and_then(|value| u16::try_from(value).ok())
                .expect("unsupported fixture has a u16 version");
            let target = match fixture.target {
                FixtureTarget::Request => "request",
                FixtureTarget::Response => "response",
            };
            unsupported.entry(target).or_default().insert(raw);
        }
    }
    assert_eq!(unsupported["request"], BTreeSet::from([0, 5, u16::MAX]));
    assert_eq!(unsupported["response"], BTreeSet::from([0, 5, u16::MAX]));
}
