# Audit and response reconciliation

This procedure governs operations whose side effect, terminal audit event, and
client-visible response cannot be committed as one atomic action. It does not
make an uncertain operation safe to retry. It defines how to preserve evidence,
determine the authoritative state, and return the service to a reviewed state.

## Outcome classes

| Observed condition | What is known | Retry rule |
| --- | --- | --- |
| Admission or required pre-routing audit fails before invocation | The router or administration interface was not invoked | Retry only after the blocking audit condition is repaired and the original request is still appropriate |
| Execution returns an error before any durable publication | The typed operation contract determines whether state is unchanged | Follow the operation-specific contract; do not infer safety from an unclassified internal error |
| A mutation or administrative side effect completes but its terminal audit event fails | The side effect may be authoritative even though the caller receives an internal uncertain-outcome status | Do not retry automatically |
| A terminal audit event is durable but response delivery fails | The ledger may prove an outcome the caller did not observe | Do not retry automatically |
| The process exits during publication or synchronization | The filesystem or ledger may contain either complete authoritative generation | Reopen only through normal validation and inspect the recovered generation before deciding |

The fixed uncertain-outcome response is a safety signal, not proof of failure.
Client libraries and operator automation must surface it without an automatic
mutation, backup, policy, revocation, snapshot, drain, or shutdown retry.

## Evidence to preserve

Before changing the affected host, record:

- release commit, artifact digest, configuration digest, and host identity;
- UTC incident interval and the exact operation class;
- the opaque request-correlation digest when one exists;
- the verified audit-ledger sequence, terminal chain digest, byte length, and
  custody location;
- lifecycle, policy generation, storage recovery, snapshot, validation,
  backup, and exporter-health observations around the interval;
- database, backup, audit, and policy-file metadata without recording paths in
  security events or copying secrets into the incident record; and
- client and server result codes, preserving raw output only in the protected
  incident store.

Never edit either live source to make an event sequence appear complete.
Create and independently verify the combined closed-source archive under
[audit-custody.md](audit-custody.md) before any manual evidence transformation.

## Durable reconciliation journal

Configuration `4` owns an independent reconciliation journal beside the audit
ledger. Its path is the configured ledger path with `.reconciliation` appended.
The journal is a separate owner-only, exclusively leased, synchronous hash
chain with a fixed 64 MiB ceiling. It records only the UTC timestamp, delivery
boundary, fixed action and outcome, SHA-256 request correlation, and available
fixed-width operation and artifact correlations. It never records query text,
credentials, paths, record contents, raw request identifiers, or response
payloads.

The network boundary appends one record when execution reaches a terminal
outcome but terminal audit delivery fails, and when terminal audit delivery
succeeds but the corresponding controlled response write fails. A journal
write or synchronization failure poisons later audit admission. Startup verifies
both chains, removes only an incomplete journal tail through normal recovery,
and reports the verified journal record and byte counts. Complete corruption,
unsafe permissions, an unsupported version, another owner, or the 64 MiB
ceiling fails startup closed.

After the service is stopped, enumerate a bounded verified page with:

```text
moirai-admin audit-reconcile AUDIT_LEDGER REQUEST_CORRELATION|all AFTER_SEQUENCE LIMIT
```

`LIMIT` must be between 1 and 1,024. Output is deterministic JSON Lines: one
record per matching sequence followed by a summary containing the verified
whole-journal entry and byte counts and `has_more`. Continue with the last
returned sequence while `has_more` is true. Filtering never skips integrity
verification of nonmatching frames. The reader refuses a live journal, a torn
tail, unsafe permissions, excessive size, invalid record schema, or broken
chain before returning any record.

Deployments upgraded from a build that did not own this journal create an empty
sidecar at first controlled startup. Absence before that startup, or an empty
new sidecar, is not evidence that no earlier uncertain outcome occurred. Keep
the earlier ledger and incident records under the prior release's custody
procedure.

## Reconciliation sequence

1. Stop new execution admission. If authenticated drain is still available,
   use it; otherwise isolate traffic at the deployment boundary without
   deleting process or storage evidence.
2. Record the lifecycle state, active work, exporter health, audit-ledger
   position, and current authorization-policy generation.
3. Close the audit ledger and reconciliation journal, create their combined
   create-only custody archive with `moirai-admin audit-archive-create`, and
   independently verify both archived chains with
   `moirai-admin audit-archive-verify`. A chain failure in either file is a
   separate security incident and prevents an automated conclusion. Page the
   journal by the request correlation when available and retain its sequence
   and timestamp.
4. Reopen the database only through normal recovery and run whole-store
   validation. Do not copy individual WAL, snapshot, state, identity, policy,
   or backup files into place.
5. Inspect the operation-specific authority described below. Compare it with
   the last verified audit event and client-visible result.
6. Record one reconciliation result: `completed`, `not_completed`, or
   `indeterminate`. Include the evidence digests and reviewer identity, not
   credentials, record contents, query text, or unbounded caller input.
7. Resume admission only after validation passes, a new writable audit
   destination is ready when required, and an authorized reviewer accepts the
   reconciliation result and any residual risk.

An `indeterminate` result requires incident ownership and an explicit business
decision. It must never be converted into `not_completed` merely to permit a
retry.

## Operation-specific authority

| Operation | Authoritative inspection | Reconciliation rule |
| --- | --- | --- |
| Data mutation | Recovered and validated database state, interpreted using the transaction visibility and durability contract | If the intended state cannot be identified without query text or an idempotency key, classify as `indeterminate`; never replay blindly |
| Snapshot | Validated lifecycle diagnostics and the recovered snapshot/WAL generation | Treat a valid published generation as completed even if the response was lost |
| Whole-store validation | Retained validator output tied to the observed store generation | Rerunning validation is read-only, but the earlier attempt remains separately recorded |
| Backup | A create-only artifact that passes independent verification and matches the intended store identity and state digest | A valid artifact may be accepted as completed; an absent artifact may be retried only after ruling out uncertain publication at the requested destination |
| Policy replacement or principal revocation | Canonical durable policy and initialization marker, followed by authenticated generation inspection after restart when needed | The durable generation is authoritative; never republish with a guessed expected generation |
| Drain or shutdown | Process lifecycle, active-work counters, final snapshot generation, and service-manager state | Reissue only the idempotent lifecycle transition documented by the server; do not repeat an associated data or policy operation |
| Identity reload | New-handshake certificate identity plus the retained old-session rule | Determine which bundle new handshakes use; do not assume established sessions changed |
| Audit archival | Independently verified combined create-only archive and custody manifest that bind both closed chains | Existing destinations are never overwritten; verify before selecting a new ledger |

Restore is not exposed through remote administration. Its local command follows
the backup/restore uncertain-publication procedure in
[backup-restore.md](backup-restore.md).

## Automation boundary

Automated reconciliation is permitted only when a stable non-sensitive
operation identifier joins the request, terminal audit event, operator-visible
result, and authoritative artifact or state generation. Query and
administrative journal records carry the SHA-256 request correlation. Protocol
`4` backup additionally carries its operation and artifact correlations.
Arbitrary mutations still do not carry idempotency keys, and restore remains a
local command outside this network journal.

Until those gaps close, automation may collect and verify journal evidence but
must not decide that an uncertain mutation or restore is safe to repeat. A
backup decision additionally requires authoritative artifact verification; the
journal alone never authorizes retry.

## Required exercise evidence

For the exact release artifact, inject failures at each boundary below and
retain the command, timestamps, both source and terminal-chain digests, the
combined archive digest, recovered state,
validator result, decision, and reviewer:

- before required admission audit delivery;
- after mutation commit but before terminal audit delivery;
- after terminal audit synchronization but before response delivery;
- before and after snapshot, backup, policy, and archive rename;
- during file and parent-directory synchronization; and
- during drain and final snapshot with active work.

The exercise passes only when no automatic unsafe retry occurs, every completed
side effect is accounted for, every indeterminate outcome has an owner, and the
service resumes from validated state with continuous protected ledger and
journal custody. Repository failure-injection tests prove deterministic record
creation at mutation and administration response-write boundaries and after a
committed mutation's terminal audit failure. Native filesystem, process-crash,
archive/custody, and deployment exercises remain required.
