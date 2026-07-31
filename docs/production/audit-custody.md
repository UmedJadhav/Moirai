# Audit ledger archival and custody

This document defines the local archival and offline-verification contract for
the security audit ledger. It describes repository behavior and the evidence an
operator must retain. It does not claim that a deployment has completed an
archive or custody exercise.

Configuration `4` also creates the independent reconciliation journal named by
appending `.reconciliation` to the live ledger path. `DurableAuditSink` owns an
exclusive lease on both files. The journal uses owner-only permissions, a fixed
64 MiB ceiling, synchronous hash-chained frames, strict startup recovery, and a
bounded paged reader described in
[audit-reconciliation.md](audit-reconciliation.md).

## Safety model

The live ledger remains append-only and fail-closed. Combined archival is
permitted only after its writer has closed: `create_combined_audit_archive`
opens the ledger and its derived `.reconciliation` journal without following
symbolic links and acquires an exclusive filesystem lease on both sources. A
live `DurableAuditSink` therefore prevents archival. Both sources must be
regular owner-only `0600` files in the same owner-private directory and each
must remain within its declared size ceiling.

Before copying any byte, combined archival scans every complete frame in both
sources and verifies:

- ledger magic and format version;
- monotonically increasing sequence numbers beginning at one;
- each frame's previous-chain digest;
- bounded, valid JSON content of the expected event or reconciliation record
  type; and
- each frame digest.

An incomplete final frame in either source is rejected. Archival never invokes
the live-open recovery behavior that can remove such a tail. Complete
corruption, unsupported versions, unsafe permissions, another owner, or an
oversized source are typed failures and leave both sources unchanged.

## Artifact layout and manifest

An archive is a same-parent, read-only directory chosen by the operator. Its
name is one lowercase ASCII component of at most 120 bytes using letters,
digits, `.`, `_`, or `-`; it cannot begin with `.`. The source and archive paths
must have exactly the same parent. The final path must not exist.

Manifest version `2`, created by `create_combined_audit_archive`, contains
exactly:

```text
ledger.bin
reconciliation.bin
manifest.json
```

`ledger.bin` and `reconciliation.bin` are exact byte copies of the two verified
live sources. The manifest atomically binds both. Version `1` remains supported
by `create_audit_archive` and `verify_audit_archive` for ledger-only artifacts;
its semantics and exact two-member layout are unchanged. It does not establish
custody of a reconciliation journal and must not be used as the complete
custody artifact for a configuration that creates that journal. The version
`1` verifier continues to reject extra members, including
`reconciliation.bin`; the version `2` verifier rejects a missing journal.

An upgraded deployment creates an empty journal when the new durable sink first
opens. A journal missing before that first startup is legacy state, not proof
that the earlier interval had no uncertain outcome. Preserve the preceding
ledger and incident evidence under the rules applicable to that release.

`manifest.json` is a canonical single-line JSON object with a trailing newline
and no unknown or duplicate fields. Manifest version `2` binds:

- manifest version and both fixed member names;
- ledger and reconciliation frame-format versions;
- each source's verified entry count;
- each source's terminal hash-chain digest;
- each source's exact byte length;
- independent SHA-256 digests of `ledger.bin` and `reconciliation.bin`;
- domain-separated archive digest;
- creation instant as UTC Unix milliseconds;
- bounded opaque operator correlation; and
- bounded opaque custody correlation.

The archive digest is SHA-256 over the domain
`moirai-audit-archive-v2\0` followed by the canonical serialization of every
manifest field above except the archive digest itself. This avoids a circular
digest while binding both contents, formats, time, and custody identifiers.
The two source digests independently bind every source byte. The ledger and
reconciliation journal currently share frame-format version `1`; the manifest
records that version separately for each member so a later divergence cannot
be interpreted implicitly.

Correlations contain at most 64 lowercase ASCII letters, digits, `.`, `_`, or
`-`. They must identify records in the operator's incident and custody systems;
they must not encode a person name, credential, filesystem path, event content,
or other sensitive value. Callers provide the UTC creation instant explicitly,
which makes archive construction deterministic and prevents an implicit host
clock from becoming part of the API.

## Atomic publication

Archive construction creates `.<archive-name>.tmp` with `0700` permissions in
the ledger's directory. An existing temporary path is never adopted or
removed; the operation returns a typed error so an operator can investigate its
custody.

The implementation then:

1. copies both exclusively leased and verified sources through a fixed 64 KiB
   heap buffer while calculating their independent source digests; interrupted
   and short writes are retried, while a zero-length write fails closed;
2. rescans both copies, synchronizes them, changes both to `0400`, and
   synchronizes the permission changes;
3. creates the canonical manifest with `0600`, synchronizes it, changes it to
   `0400`, and synchronizes the permission change;
4. changes the temporary directory to `0500` and synchronizes it;
5. atomically renames it with no-replace semantics; and
6. synchronizes the parent directory.

Failures before rename remove only the temporary directory created by that
invocation. Cleanup first restores owner-write permission when the directory
has already become read-only. Cleanup failure is returned explicitly. A parent
directory synchronization error after rename is an uncertain publication: the
archive path may exist and must be independently verified rather than retried
blindly. No path overwrites an existing artifact.

Deterministic repository fault tests exercise every combined-archive write,
flush, file synchronization, permission transition, rename, directory
synchronization, and cleanup boundary. They prove that pre-publication failures
leave both source files byte-identical, remove only invocation-owned temporary
data, and preserve a destination created concurrently. They also prove that a
post-rename parent synchronization failure returns `PublicationUncertain` while
leaving an independently verifiable archive at the final path. This injected
coverage validates control flow; it does not establish the durability behavior
of a deployment filesystem or storage controller.

Read-only permissions prevent accidental modification by the owning account;
they are not a substitute for immutable storage, access control, remote
replication, or legal-hold policy. Transfer to the deployment's protected
custody system remains an operator responsibility.

## Independent offline verification

`verify_combined_audit_archive` accepts only the archive path. It neither opens
nor modifies either live source. Verification requires:

1. a regular `0500` archive directory with exactly the three declared members;
2. regular, non-symbolic-link `0400` member files;
3. a manifest no larger than 16 KiB that exactly matches canonical encoding;
4. supported manifest and ledger versions and valid bounded correlations;
5. complete ledger and reconciliation chains with no torn tail and valid typed
   JSON records;
6. agreement between both verified entry counts, terminal digests, byte
   lengths, and the manifest;
7. agreement between both member SHA-256 values and source digests; and
8. agreement between recomputed and declared archive digests.

Verification returns `CombinedAuditArchiveInfo`, including the two raw source
digests, two terminal chain digests, entry and byte counts, archive digest,
creation UTC, versions, and custody correlations. A verifier can compare this
result with transfer records without trusting the live service. Any unexpected
member, symbolic link, permission exposure, noncanonical manifest, chain
error, or metadata/digest mismatch is a typed rejection and is never repaired.
`verify_audit_archive` remains the independent verifier for version `1`
ledger-only artifacts and does not accept version `2` membership.

## Operator procedure

1. Drain covered operations and close the process that owns the audit ledger
   and reconciliation journal.
2. Record the incident or maintenance authorization, release digest, ledger
   path identity, operator correlation, custody correlation, and UTC creation
   instant. Do not record event contents or credentials.
3. Strictly page the complete reconciliation journal and correlate every
   matching record to an incident decision. A torn or corrupt journal stops
   this procedure.
4. Create a combined archive at a new same-directory path with
   `moirai-admin audit-archive-create AUDIT_LEDGER ARCHIVE CREATED_AT_UNIX_MS OPERATOR_CORRELATION CUSTODY_CORRELATION`.
   If either source is reported open, do not terminate or bypass its lease
   without incident authority.
5. Run `moirai-admin audit-archive-verify ARCHIVE` against the final path. The
   command performs independent verification without opening either live
   source and prints the complete bounded manifest facts as one JSON object.
6. Compare both returned entry counts, terminal chain digests, byte lengths,
   source digests, the archive digest, creation time, and correlations with the
   operation record.
7. Transfer the complete three-member directory to protected immutable
   custody. Record the receiving system's object identity and independent
   digest result.
8. Retain the local archive until custody policy and incident authority confirm
   successful transfer. Archival alone does not authorize deletion or rotation
   of the live ledger.
9. Configure any new live ledger as a separate owner-only destination, verify
   its exclusive lease, and record the continuity decision between the closed
   archive and new ledger before reopening covered admission.

## Failure handling

- `SourceAlreadyOpen` or `ReconciliationAlreadyOpen` means a live owner still
  holds one source. Stop and coordinate a clean close.
- `SourceTorn` or `ReconciliationTorn` means the named source needs its normal
  recovery and a new clean close before archival. Preserve the pre-recovery
  bytes and decision record.
- ledger corruption or an unsupported version requires incident escalation;
  do not repair the archive input.
- `AlreadyExists` and `TemporaryExists` protect prior artifacts. Inspect and
  verify them rather than deleting or overwriting them automatically.
- `PublicationUncertain` requires inspection of the final path and independent
  verification before any retry.
- a source, archive, or archive-digest mismatch is a custody-integrity incident.
  Preserve all copies and storage metadata and escalate to security ownership.

## Required custody evidence

Retain the following without sensitive event content:

- incident or maintenance authorization and operator identity record;
- source ledger and reconciliation identities, owner and permission evidence;
- release artifact digest and both source/manifest format versions;
- UTC creation time and opaque operator and custody correlations;
- both entry counts, byte lengths, terminal chains, source digests, and the
  archive digest;
- archive creation result and independent verification result;
- final archive directory and member permission evidence;
- transfer destination object identity, receiving digest, and custody
  acknowledgement; and
- any failure, uncertain-publication reconciliation, recovery, or rotation
  decision.

Repository tests cover deterministic combined creation and independent
verification, both exclusive leases, missing/corrupt/torn/oversized journals,
metadata and digest mismatches, symbolic links, unsafe permissions, unexpected
members, combined-archive write, flush, synchronization, permission, rename,
and cleanup fault boundaries, short and interrupted writes, explicit cleanup
failure, no-overwrite races, uncertain publication recovery, and continued
version `1` verification. Deployment
storage immutability, real crash and power-loss behavior, filesystem and storage
controller durability, remote custody, retention, restoration, and operator
exercises require separately retained platform evidence.
