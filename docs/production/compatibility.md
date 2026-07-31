# Compatibility policy

Stored data, network messages, and server configuration evolve independently.
Each therefore has its own integer identifier and rejection behavior. Version
`1` is the initial supported value for every contract.

## Identifier registry

| Contract | Identifier | Where it appears | Current implementation | Required release behavior |
| --- | ---: | --- | --- | --- |
| WAL record | `1` | Two-byte little-endian value after the `MRWL` marker | `WAL_FORMAT_VERSION`, typed rejection, and immutable fixtures are present | Retain non-destructive rejection and add an upgrade path when another readable version exists |
| Snapshot | `1` | Two-byte little-endian value after the `MRSP` marker | `SNAPSHOT_FORMAT_VERSION`, typed rejection, and immutable fixtures are present | Retain non-destructive rejection and add an upgrade path when another readable version exists |
| Store state | `1` | Two-byte little-endian value after the `MRST` marker | `STORE_STATE_FORMAT_VERSION`, typed rejection, checksum validation, and an immutable fixture are present | Retain non-destructive rejection and evolve it with the snapshot/WAL recovery-set contract |
| Store identity | `1` | Two-byte little-endian value after the `MRID` marker | `STORE_IDENTITY_FORMAT_VERSION`, checksum validation, immutable byte fixtures, and typed non-destructive rejection are present | Retain the fixture and rejection contract when another readable version exists |
| Backup manifest | `1` | `manifest_format_version` in `manifest.json` | `MANIFEST_FORMAT_VERSION`, strict decoding, empty and representative recovery-set fixtures, complete SHA-256 coverage, and typed rejection are present | Retain independent stored-format validation and add upgrade fixtures when another readable version exists |
| Network protocol | `1`, `2`, `3`, `4` | `protocol_version` in every request and response envelope | Version `1` retains health, execution, cancellation, and response shapes; version `2` adds lifecycle liveness and readiness; version `3` adds strict operator administration; current version `4` requires stable operation and artifact correlations on successful backup results; all use an explicit allow-list and stable rejection status | Preserve versions `1` through `3` through their declared windows and retain complete immutable fixtures for every supported version |
| Server configuration | `1`, `2`, `3`, `4`, `5` | Top-level `version` field | Strict side-effect-free loading, immutable valid and invalid fixtures, complete SHA-256 coverage, and typed rejection are present; `1` is loopback plaintext with a shared token, `2` adds mandatory client-authenticated TLS, `3` adds fingerprint-keyed authorization and quotas, `4` adds a bounded durable audit ledger, and current version `5` adds authenticated bounded monitoring | Preserve each accepted schema through its declared window and establish a tested migration and retirement policy before retiring one |

The WAL, snapshot, store-state, store-identity, and backup-manifest formats use
separately named public constants. Sharing the numeric value `1` does not couple
their future evolution.

## Compatibility window

- A server reads and writes only the stored-data identifiers listed as supported
  in its release notes.
- The initial release accepts WAL `1`, snapshot `1`, and store state `1` and
  writes only those versions.
- A later release that changes a stored format must read the immediately
  preceding supported format and the current format. It writes only the current
  format after a successful, restart-safe upgrade.
- Compatibility with a preceding stored format is retained for at least one
  minor release and at least 180 days after the replacing release, whichever is
  longer.
- Network servers support current protocol `4` and protocols `1`, `2`, and `3`.
  Version `1` retains its previously declared window; version `2` remains
  supported for at least one minor release and 180 days after version `3` was
  introduced. Version `3` retains its exact administrative encodings and is
  supported for at least one minor release and 180 days after version `4` was
  introduced. Release evidence must record each introducing release and date
  before a removal window can begin.
- Configuration versions `1`, `2`, `3`, `4`, and `5` are accepted as distinct strict
  schemas. Version `1` remains local-only; version `2` authenticates peers but
  does not authorize operations; version `3` adds authorization and quotas;
  version `4` adds the durable audit ledger; and version `5` adds the
  authenticated monitoring boundary and is required for controlled
  deployments.
  A release must state which schemas it permits for each deployment class. A
  future removal requires a declared compatibility window and migration
  procedure; older schemas are never silently reinterpreted as a later schema.
- Unknown newer identifiers are never interpreted as corruption, ignored,
  truncated, or rewritten.
- Live downgrade, skipped stored-format versions, and mixed-version rolling
  operation are unsupported.

Patch releases must not change the bytes or meaning of an existing WAL,
snapshot, or store-state identifier, remove a protocol field or status, change
a field's type, or reinterpret an existing configuration key. Additive protocol
fields must be optional and have deterministic defaults throughout the
compatibility window.

## Stored-data upgrade protocol

A stored-format upgrade must:

1. Acquire exclusive ownership of the database directory.
2. Read and validate the complete source snapshot and WAL without modifying
   either.
3. Run whole-store validation and record the source state digest.
4. Write upgraded files into a separate directory on the same qualified
   filesystem.
5. Synchronize every new file and the containing directory.
6. Reopen the upgraded copy through normal recovery, run whole-store validation,
   and compare its logical state digest with the source.
7. Publish the upgraded directory atomically and retain the source backup until
   the next verified backup succeeds.

An interrupted upgrade must leave either the complete source format or the
complete target format available. It must never produce a mixture accepted as a
valid database.

## Wire evolution rules

Every request and response envelope must carry an explicitly supported protocol
identifier. The four-byte big-endian frame length remains outside the JSON body
and continues to count only the body bytes.

Protocol `1` retains its health, execution, cancellation, streaming, and error
shapes unchanged. Protocol `2` adds distinct liveness and readiness requests and
responses carrying the observed service lifecycle. Sending either new probe
under protocol `1` returns the protocol `1` `invalid_argument` error; the server
does not reinterpret or silently upgrade the request.

Protocol `3` adds a strict administrative request and response family for
status, drain, snapshot, whole-store validation, and backup. Sending an
administrative request under protocol `1` or `2` returns that version's
`invalid_argument` error before administration is invoked. Administrative
objects reject unknown fields. Backup accepts a validated opaque artifact
basename rather than a filesystem path.

Protocol `4` preserves protocol `3` request encodings and all non-backup
response encodings. A successful backup result adds required fixed-width
`operation_id` and `artifact_id` correlations. Protocol `3` backup responses
must omit both fields; protocol `4` clients reject a successful backup response
that omits either field. The version split avoids changing the established
protocol `3` wire contract.

- Unknown request kinds and unknown enum values return `invalid_argument`.
- A well-formed request with an unsupported protocol returns
  `unsupported_protocol_version`; the connection then closes.
- Unknown optional object fields may be ignored within one supported protocol
  version. Missing required fields and type changes are rejected.
- Response chunk sequence starts at zero, increases by one, and ends in exactly
  one terminal frame.
- Status names and meanings are stable within a protocol version.
- The 1 MiB frame maximum applies before JSON decoding and encoding.

The request and response envelopes carry the version, and the server rejects an
unsupported value before authentication or query execution. The network protocol
does not become a stable production interface until the immutable fixture matrix
and compatibility-window tests also pass.

## Configuration evolution rules

Configuration version `1` contains explicit values for bind address, database
directory, durability, transport mode, a secret-bearing environment-variable
name, frame and result bounds, connection and chunk limits, read and write
timeouts, execution and shutdown deadlines, and log destination. It accepts
only `Sync` durability and plaintext transport on an IP loopback address. The
shared secret has no built-in value and the development credential is rejected.
The log destination is restricted to standard output or standard error; file
sinks and file-style environment overrides are rejected before side effects.

This schema deliberately does not represent TLS identity, client identity,
authorization policy, trust roots, or credential reload. It is local-only and
cannot be promoted as the production security boundary.

Configuration version `2` retains the same explicit storage, resource, timeout,
and diagnostic fields but replaces plaintext transport and shared-token
authentication with mandatory TLS 1.3 identity fields. It requires a server
certificate-chain path, client trust-root path, and an indirect private-key
reference. There are no defaults for these fields and no shared request
credential. The loader rejects missing, duplicate, misspelled, or unknown
security fields, resolves relative certificate and trust paths against the
configuration directory, and resolves the private key through the configured
secret provider before startup side effects.

Certificate-chain and trust-root inputs are limited to 1 MiB each and must be
regular files opened without symbolic-link traversal. On Unix they may not be
group- or other-writable. Private-key provider results are limited to 64 KiB.

The process provider accepts explicit `env:NAME` and
`file:/absolute/path` references; a bare name retains environment-variable
compatibility. File references are bounded, must identify a regular file, must
not traverse a symbolic link, and require owner-only Unix permissions. These
reference forms are configuration `2`, `3`, `4`, and `5` contracts. Secret contents are never
part of the configuration compatibility surface.

Configuration version `3` retains configuration `2` transport, identity,
storage, resource, timeout, and diagnostic fields and adds a required
`authorization.principals` object. Each key is one canonical lowercase SHA-256
client-certificate fingerprint. Each value selects exactly one of the closed
hierarchical roles `reader`, `writer`, or `operator` and supplies explicit
nonzero limits for concurrent queries, queries per fixed time window, results
per query, and complete encoded response bytes per query. The serialized field
names remain `max_concurrent_requests`, `max_requests_per_window`,
`request_window_millis`, `max_results_per_request`, and
`max_response_bytes_per_request`. Authenticated probes and cancellation bypass
the two query counters and remain bounded by global connections and socket
deadlines. The principal map
must be nonempty and bounded. Duplicate canonical fingerprints,
unknown roles, missing quotas, unknown fields, and quotas outside global or
schema limits are rejected before storage or listener side effects.

Authorization entries are not accepted by configurations `1` or `2`, and
configurations `3`, `4`, and `5` have no shared request credential or anonymous fallback.
Configuration `2` remains useful for authenticated transport compatibility, but
it is not a controlled non-loopback deployment contract because every validated
certificate otherwise reaches the router without an operation policy.

Configuration version `4` retains the complete version `3` contract and adds a
required `audit` object. Its `path` is resolved relative to the configuration
file and must remain outside `database_directory`; `maximum_bytes` is nonzero
and cannot exceed 1 GiB. The ledger format is independently versioned. This
schema does not permit an environment override for the audit destination or
ceiling.

Configuration version `5` retains version `4` and adds a required `monitoring`
object. Its distinct numeric bind address serves exactly HTTP/1.1 `GET /metrics`
over the same reloadable mutual-TLS identity and durable principal policy. At
least one operator is required, and only operators may scrape. The schema fixes
nonzero maxima for retained series, request bytes, complete response bytes,
connections, and absolute read/write deadlines. The listener returns either a
complete OpenMetrics document ending in `# EOF` or a bounded error response.

- Unknown top-level keys are rejected to catch misspellings.
- Unknown configuration versions are rejected before side effects.
- Relative database paths are resolved against the configuration file
  directory. Secret contents are never logged.
- Effective resource values may be lower than the maxima in
  [supported-envelope.md](supported-envelope.md), never higher.
- Configuration `2`, `3`, `4`, or `5` identity reload may replace the certificate chain,
  private key, and trust roots as one atomic bundle for new handshakes. A failed
  reload preserves the last valid bundle. Bind address, database directory,
  durability, format policy, limits, and logging continue to require restart.
  Configuration `1` has no reloadable identity material. Identity reload does
  not change the version `3`, `4`, or `5` authorization map or its quotas. Protocol
  `3` operator administration can atomically replace that runtime map or revoke
  one principal using an expected generation. Successful changes are published
  to canonical durable policy state before becoming live and survive restart;
  when present, that state supersedes the validated configured seed policy.

Library defaults, including the development authentication token, are not
configuration version `1` and cannot be used for promotion. Successfully
loading version `1` proves bounded local configuration only; it does not prove
the TLS, identity, or authorization requirements. Successfully loading version
`2` proves only that its identity inputs are structurally valid. Successfully
loading version `3` proves only that identity, policy, and quota inputs satisfy
the local schema. Successfully loading version `4` additionally proves only
that the audit configuration is locally valid. Successfully loading version
`5` additionally proves only that its bounded monitoring configuration is
locally valid. Audit custody, credential revocation, external monitoring,
deployment qualification, operational controls, and release evidence remain
separate gates.

## Fixture and decoder evidence

The compatibility suite must retain immutable fixtures for:

- The smallest and representative WAL `1` streams.
- Truncated WAL headers, bodies, and checksums.
- WAL records using versions `0`, `2`, and `65535`.
- Empty and representative snapshot `1` files.
- Snapshots using versions `0`, `2`, and `65535`.
- The snapshot-required store-state `1` marker and unsupported or corrupt marker
  inputs.
- Store-identity `1` files and unsupported, corrupt, truncated, and extended
  identity inputs.
- Empty and representative backup-manifest `1` files, including every
  independently versioned stored format, plus malformed, unknown-field,
  unsafe-path, duplicate-path, and unsupported-version inputs.
- Every protocol `1` request, response, terminal status, and streaming shape.
- Every protocol `2` lifecycle request and response, plus every shared request,
  response, terminal status, and streaming shape encoded as protocol `2`.
- Every protocol `3` shared shape, administrative operation, administrative
  result, terminal status, and streaming shape.
- Every protocol `4` shared shape, administrative operation, administrative
  result including correlated backup, terminal status, and streaming shape.
- Protocol messages with a missing version and unsupported versions `0`, `5`,
  and `65535`.
- Minimal, complete, and invalid configuration `1`, `2`, `3`, `4`, and `5` files.
- Configuration files with missing, duplicate, misspelled, and unknown fields.

The WAL, snapshot, and store-state fixtures and their SHA-256 manifest live under
`crates/durable-store/tests/fixtures/`. Store-identity, backup-manifest, and
complete empty and representative recovery-set fixtures live under
`crates/backup/tests/fixtures/`; `format_compatibility` hashes every checked-in
byte, verifies and restores both recovery sets, opens the restored stores, and
proves stable non-destructive rejection for versions `0`, `2`, and `65535` and
for malformed inputs. Valid, invalid, and unsupported server configurations
live under `crates/server/tests/fixtures/`; `configuration_compatibility` hashes
the complete corpus, loads schemas `1`, `2`, `3`, and `4`, and proves strict typed
rejection without creating the configured database directory. These fixtures
contain relative paths and secret references only; runtime secret bytes are not
part of the compatibility surface.

The protocol corpus lives under `crates/network/tests/fixtures/protocol/`.
Its complete SHA-256 manifest pins the JSON-lines request, response,
terminal-status, streaming, and protocol `3` and `4` administration corpora, together
with missing, malformed, and unsupported-version cases. The socket-free
`protocol_compatibility` test decodes and deterministically re-encodes every
supported shape, checks every status for protocols `1`, `2`, `3`, and `4`, validates
chunk ordering forms and scalar encodings, and classifies versions `0`, `5`, and
`65535` before decoding their message bodies. Adding a shape, status, or readable
protocol version requires updating both the corpus and its manifest in the same
reviewed change.

The additive `admission-rejections.jsonl` corpus also pins the two reserved
pre-execution rate/concurrency rejection details under all four existing
envelope versions. Earlier fixture bytes and digests remain unchanged. These
details preserve the existing `resource_exhausted` status and framing; callers
requiring admission evidence reject older generic resource-limit details.

Cross-platform execution and stored-data upgrade evidence when another readable
version exists also remain required before promotion.

## Backup and release metadata

Every backup manifest records:

- Backup-manifest version.
- WAL version.
- Snapshot version.
- Store-state version.
- Store-identity version.
- Creating software version.
- Database logical identity.
- SHA-256 digest and byte length for every stored file.

The release evidence bundle additionally records the network-protocol version,
server-configuration version, release commit, and artifact digest.

Restore verifies this registry before copying data into the destination. A
release must publish its readable and writable identifier sets, and promotion is
blocked when those sets disagree with the decoder fixtures.
