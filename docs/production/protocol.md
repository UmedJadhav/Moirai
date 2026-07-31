# Network protocol guide

This guide defines the supported request, response, framing, version, and
failure contracts. It complements the exact fixture policy in
[compatibility.md](compatibility.md) and the security boundary in
[security.md](security.md).

## Transport and framing

- Controlled deployments use mutually authenticated TLS 1.3. Configuration
  version 1 plaintext is loopback-only and is not a production boundary.
- Each message is one JSON object preceded by a four-byte unsigned big-endian
  body length. The length excludes the prefix.
- The configured frame ceiling is checked before body allocation, JSON decode,
  or JSON encode. The supported maximum is 1 MiB.
- Read and write inactivity are independently bounded. The supported maximum
  for either deadline is five seconds.
- A connection carries one request and its response sequence. Unsupported
  protocol versions close the connection after the error response.

The reusable blocking `Client` interprets its timeout as one absolute request
budget, starting before connection establishment and covering TLS handshake,
request writes, and every response header, body and streaming frame. Partial
bytes or progress do not renew it. Zero and unrepresentable durations fail before
connecting. TLS authentication errors remain distinct from response I/O timeout
errors; operating systems may report an exhausted socket budget as `TimedOut`
or `WouldBlock`. Bounded encoding/decoding and OS scheduling are not hard-real-time
operations, so elapsed wall time can exceed the budget by processing/scheduling
overhead. Buffered TLS frames are checked against the deadline before acceptance.

A client timeout does not cancel or roll back an operation at the server. Treat
mutating requests as uncertain and reconcile their retained request/operation
identities before retrying; the client does not automatically retry. Configure
operator deadlines for the intended maintenance operation, not only normal query
latency. This client budget is separate from server admission/execution limits.

## Envelope

Every request carries `protocol_version`, `authentication_token`, and
`request`. TLS clients send an empty authentication token because identity is
derived from the validated leaf certificate. The legacy token is used only by
the loopback development configuration and is redacted from diagnostics.

Every response carries `protocol_version` and `response`. A response to a
supported request echoes its request protocol version. Request identifiers are
caller-selected strings of 1 through 128 bytes and are echoed in responses;
security audit records retain only their SHA-256 correlation.

## Supported requests

| Request | Minimum protocol | Result |
| --- | ---: | --- |
| `health` | 1 | Original boolean health response |
| `execute` | 1 | Ordered result chunks ending in exactly one terminal chunk |
| `cancel` | 1 | Cancellation acknowledgement; controlled mode restricts cancellation to the owning principal |
| `liveness` | 2 | Process liveness and observed lifecycle |
| `readiness` | 2 | Execution admission state and observed lifecycle |
| `administration` | 3 | Operator-only bounded administrative result |

The `execute` query surface includes bounded spatial intersection statements:
`SPATIAL INTERSECTS USING x, y, min_x, min_y, max_x, max_y BOUNDS
[a, b, c, d] LIMIT n`. Field names identify authoritative unified-entity point
and box properties. Bounds are finite and inclusive, `n` must not exceed the
configured result ceiling, execution observes the normal cooperative deadline,
and results are ordinary node items in canonical entity-key order.

Protocol `3` administration supports status inspection, drain, synchronized
snapshot publication, whole-store validation, immutable backup creation,
authorization-policy status and atomic replacement, and principal revocation.
Policy mutations use an expected generation as a compare-and-swap guard. A
replacement is bounded to 1,024 principals, requires at least one operator, and
validates every quota before publication. Revocation cannot remove the final
operator. Runtime mutations affect later requests on both new and established
TLS sessions. A successful mutation is published durably before it becomes
live; its generation and revocations survive restart. A present valid durable
policy supersedes the configured seed policy during startup.

Backup names are opaque basenames containing at most 64 lowercase ASCII
letters, digits, dots, underscores, or hyphens. They cannot select a path.

Protocol `4` preserves every protocol `3` request and response except the
successful backup result, which requires `operation_id` and `artifact_id` as
canonical 32-character lowercase hexadecimal values. The server assigns the
operation correlation before authorization and returns the same value recorded
by the admission and terminal audit events. The artifact correlation is
derived from the validated backup manifest and is shared by the successful
terminal event and response. A missing correlation is a contract violation;
clients reject it. Protocol `3` backup responses omit both fields and retain
their exact established encoding.

An operation sent under an older supported protocol receives
`invalid_argument`; it is never silently upgraded. Administrative objects use
a closed schema and reject unknown fields.

## Streaming contract

Execution emits zero or more `chunk` responses. Sequences start at zero and
increase by one. Exactly one final chunk has `done: true`. The complete stream
is limited to 1,000 items and 16 MiB encoded, in addition to the configured
per-frame and per-principal limits. Limit validation occurs before the first
result chunk whenever the complete result is available, so truncation is not a
successful response.

Clients must reject mismatched request identifiers, skipped or repeated
sequences, frames after the terminal response, oversized frames, and a stream
that exceeds the global byte ceiling.

## Stable status categories

`unsupported_protocol_version`, `unauthenticated`, `permission_denied`,
`invalid_argument`, `resource_exhausted`, `deadline_exceeded`, `cancelled`,
`internal`, and `unavailable` are the closed status set. Messages are diagnostic
text except for these two reserved `resource_exhausted` details:

- `request admission rejected: concurrency limit`
- `request admission rejected: rate limit`

These exact details are emitted only when the authenticated principal's gate
rejects the request before execution. `NetworkError::admission_rejection()`
recognizes only the matching status/detail pairs. Result-count, response-byte,
frame-size, administrative-busy, and older generic resource-limit responses are
not admission evidence. TLS authentication remains the caller's responsibility;
the saturation runner uses only the protected TLS client. No rejection is retried.

The envelope, closed status set, and supported versions are unchanged. Existing
clients still receive `resource_exhausted`; older generic server responses fail
closed when a new caller requires admission-specific evidence. The additive
`admission-rejections.jsonl` corpus pins both details under versions 1–4 without
changing any previously checked-in fixture bytes.

An audit-completion failure after execution returns `internal` with an explicit
uncertain-outcome message. A client must reconcile uncertain mutations through
an idempotent application workflow before retrying.

## Compatibility verification

The canonical corpus is
`crates/network/tests/fixtures/protocol/SHA256SUMS`. It pins every supported
request, response, terminal status, streaming shape, administration variant,
malformed input, missing version, and unsupported version. A protocol change is
incomplete until the decoder, encoder, corpus, manifest, compatibility policy,
and client/server tests change together.
