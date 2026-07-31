# Backup and restore operations

This document defines the safe administrative workflow and the evidence needed
to operate backup and restore. Repository tests qualify a bounded test dataset;
they do not establish the maximum supported database size, restore objective, or
filesystem support envelope.

## Safety contract

A backup is a new immutable directory containing a manifest and the complete
authoritative recovery set captured from a closed store. `create_backup` opens
and validates the source under its exclusive store lease. On the first backup it
may atomically install and synchronize `store.identity`; this persistent
metadata is then included in every backup. Identity installation itself does
not change logical records or recovery payloads. Opening the source performs
normal recovery first and may apply its documented WAL repair and temporary-file
cleanup. Later backups reuse the identity. Lock and temporary files are never
backup payloads.

The server's `authorization-policy.json` and its initialization marker are also
excluded. They are durable service security state with an independent
lifecycle, not authoritative database contents. Restoring a data backup
therefore neither installs nor rolls back authorization policy, generation, or
revocations. Before activating a restored database, operators must separately
confirm the destination service's expected policy generation and credential
controls.

A restore writes only to a new, empty destination. Before success is returned,
the implementation must:

1. Decode and validate the manifest without trusting path data from it.
2. Require exactly the declared authoritative payload files.
3. Verify every declared byte length and checksum.
4. Verify the stored-format identifiers, logical store identity, and logical
   state digest recorded by the manifest.
5. Stage files under a random same-parent name without publishing a partially
   restored destination.
6. Synchronize staged files and required directory entries.
7. Open the staged store through normal recovery and run whole-store validation.
8. Publish the destination only after all prior steps succeed.

Restore rejects an existing destination, including an existing empty directory.
It does not merge with, repair, or replace a database. A failed restore must not
leave the requested destination before publication. Unpublished staging data is
removed on every ordinary failure path and the staging parent is synchronized.
A removal or cleanup-parent synchronization failure is returned as
`StagingCleanupFailed`, including the staging path, exact cleanup step, and any
operation error that preceded cleanup. Because recursive removal can make
partial progress before returning an error, the reported random workspace may
be intact, partially removed, or already absent and always requires inspection.
A cleanup-parent sync failure means removal was observed by the running process
but its crash-durable namespace state was not confirmed. A parent-directory
synchronization failure after the publication rename is instead an uncertain
publication: the complete requested destination may be present and must be
inspected and validated before any retry. The published destination is disarmed
from cleanup immediately after the successful rename and is never removed by
staging cleanup.

Containment is rejected before staging: a backup destination may not equal or
be anywhere below its source store, and a restore target may not equal or be
anywhere below its source backup. This includes names that otherwise resemble
storage temporary files. Rejection leaves the source tree unchanged.

On Unix, published backup and restore directories are owner-only (`0700`) and
their manifest and payload files are owner-readable and owner-writable only
(`0600`). The implementation sets these modes explicitly rather than depending
on the process umask.

The local-administration boundary rejects a source store, source backup,
publication parent, or configured verification scratch parent unless the final
component directly names a directory owned by the effective process user and
is not writable by group or other users. The automatically selected operating
system temporary directory may instead be a root-owned sticky directory on
supported Linux deployments; explicitly configuring that same public directory
does not enable the exception. Random 128-bit child names, exclusive creation,
sticky-parent semantics, and explicit `0700` child modes prevent other
unprivileged users from replacing or reading a verification workspace. A
private configured scratch parent is recommended for predictable capacity and
stronger isolation.

The server creates its backup root with explicit `0700` permissions and checks
the database directory, backup-root parent, and existing backup root before
creating a snapshot or staging an artifact. An insecure existing path is left
unchanged and the administrative request fails closed.

No other actor may rename, replace, or modify protected paths or their ancestors
while an operation runs. The implementation rejects final-component symlinks
and uses canonical absolute paths, but it does not yet hold descriptor-relative
handles across every path walk. If mutually hostile local actors enter the
supported envelope, descriptor-relative traversal and explicit ancestor-race
qualification are required before relying on these operations.

## Manifest verification

The strict `manifest.json` is the authority for backup membership, not the
directory listing alone. It records manifest, WAL, snapshot, store-state, and
identity format versions; creating software version; creation time; logical
store identity; logical state digest; record count; and each payload's path,
length, and SHA-256 digest. Verification rejects:

- a missing declared file or an undeclared extra file;
- a truncated, extended, or checksum-mismatched payload;
- malformed manifest syntax or an unsupported manifest version;
- a payload-size field that disagrees with the file;
- a WAL, snapshot, store-state, or store-identity format identifier that
  disagrees with the supported registry or the payload;
- a logical store identity mismatch;
- a logical state digest mismatch after normal recovery;
- duplicate, absolute, parent-relative, or otherwise unsafe payload names.

The creating software version is provenance, not an exact-version restore gate.
Compatibility is decided by the independently versioned manifest, WAL,
snapshot, store-state, and identity formats. Symlinks and all other non-regular
manifest or payload entries are rejected without being followed.

`verify_backup` is read-only and repeatable. It checks byte-level metadata first,
then copies payloads to an isolated directory, opens them through normal
recovery, and runs whole-store validation and logical digest comparison. It does
not rewrite the manifest or payloads or create files inside the backup
directory. Repeated verification and repeated restores to different absent
destinations must produce the same logical result.

`BackupOptions` selects an existing verification scratch parent; the default is
the operating-system temporary directory. Verification creates a random private
child there and removes it after use. The scratch parent must be a directory and
must not equal or be below the immutable backup. Operators provision space for
one complete recovery set and keep the scratch filesystem within the supported
security boundary. An explicit external scratch parent allows verification when
the backup and its parent are read-only.

## Resource bounds

Every operation applies `BackupLimits`. The defaults are 1 GiB per payload,
2 GiB of aggregate payload, 10,000,000 logical records, and a 1 MiB manifest.
Callers may select smaller non-zero limits. Exceeding any limit returns a typed
error before publication. These defensive defaults are not capacity claims and
do not replace the smaller supported limits that must be established by R0 and
measured by the maximum-envelope drill.

## Local administrative command

The local command surface is:

```text
moirai-admin backup SOURCE DESTINATION
moirai-admin verify BACKUP
moirai-admin restore BACKUP TARGET EXPECTED_STORE_IDENTITY
```

The expected identity is the 64-character lowercase value emitted by successful
backup and verification commands and recorded in `manifest.json`. Requiring it
for restore prevents an internally valid but unintended backup from being
published. A malformed identity is a usage error; a well-formed identity that
does not match the backup is an operation failure and leaves the target absent.

Success output records the operation correlation for backup and restore, the
artifact correlation when present, store identity, logical state digest,
record count, payload file and byte totals, and creation time. Verification
repeats the artifact correlation derived from the manifest bytes but does not create an
operation correlation. Preserve this line with the command, manifest digest,
release artifact digest, timing, validation report, and environment record
when collecting drill evidence.

Backup and restore also write one structured terminal audit event as JSON to
standard error. The event identifies a fixed internal actor and opaque target,
the `backup` or `restore` action, `succeeded` or `failed`, and the same fixed
width operation and available artifact correlations shown in the result; it
contains no input path, expected identity, manifest contents, or record data.
Verification is read-only and currently emits no audit event.

## Authenticated server backup

The packaged `moirai-server operator` client supplies authenticated readiness,
status, drain, snapshot, validation and backup commands. See the
[Linux operator workflow](../../operations/linux/README.md) for its protected
configuration, exit codes, correlation handling and required restart procedure.

Protocols `3` and `4` permit an `operator` principal on a controlled mutual-TLS
listener to create a backup from the already-open server store. The service
must first be drained and have zero admitted queries. The request carries only
a validated lowercase artifact basename of at most 64 bytes, not a filesystem
path. The server resolves it beneath the fixed `moirai-backups` directory next
to the database; absolute names, separators, `.` and `..`, unsupported
characters, existing destinations, and a symbolic-link backup root are
rejected. Reader and writer principals, older protocol versions, plaintext,
and uncontrolled TLS cannot invoke the backup implementation.

The server synchronizes a snapshot, validates the quiescent open store, stages
and independently verifies the recovery set, and publishes the absent target
atomically. The response contains record, payload-file, and payload-byte
counts. Protocol `3` retains this response unchanged. Protocol `4` additionally
requires a fixed-width operation identifier and artifact identifier on a
successful backup response. The server derives the operation identifier with a
domain-separated digest of the bounded request identifier before authorization;
the authorization attempt and terminal event share it. A successful terminal
event and response also share the artifact identifier. Failed terminal events
retain the operation identifier and omit the artifact identifier. Audit events
contain only the certificate actor, fixed action and target, outcome, bounded
correlations, and SHA-256 request correlation; the artifact name and paths are
not recorded. Remote restore is not part of the administrative protocol.

The local command allocates a cryptographically random 128-bit operation
identifier before backup or restore side effects. The artifact identifier is a
domain-separated 128-bit truncation of SHA-256 over the canonical bytes of the
existing strict manifest. It is derived after manifest validation and is not
stored in the manifest, so manifest version `1` bytes and strict older readers
remain compatible. Backup creation, verification, and restore therefore derive
the same artifact identifier from the same valid recovery set. The terminal
event and operator-visible result carry the same available identifiers. Failed
attempts that cannot validate a manifest still carry their operation identifier
and omit the artifact identifier. These fixed-width lowercase hexadecimal
values disclose no path, identity, record content, credential, or raw command
argument. Repository process tests cover success, failure, operation
uniqueness, redaction, unchanged manifest compatibility, and
backup-to-restore linkage.

| Exit status | Meaning |
| ---: | --- |
| `0` | Operation and required audit write/flush succeeded |
| `1` | Backup, verification, or restore operation failed and any required audit event was delivered |
| `2` | Invalid command syntax or malformed restore identity |
| `3` | A secure correlation could not be allocated, or a required backup or restore audit event could not be encoded, written, or flushed |

An exit status of `3` is an uncertain reporting outcome, not proof that the
storage operation failed. Backup or restore may already have completed before
the terminal audit write was attempted. Inspect the destination, validate it
through the normal verification procedure, reconcile the missing event, and do
not retry into an existing path. The administrative command still writes to
its standard-error destination and does not use the server's configuration `4`
ledger. Audit-delivery recovery and uncertain-result reconciliation remain
completion gates for this command.

## Repository qualification

Public-API integration tests cover:

- empty, representative, and bounded large test datasets;
- exact logical-state round trips followed by whole-store validation;
- unchanged source payload bytes after identity installation and unchanged
  backup bytes across repeated verification and restore;
- missing, extra, corrupt, malformed, unsupported, size-mismatched,
  checksum-mismatched, identity-mismatched, and state-digest-mismatched input;
- configured file, aggregate, record, and manifest bounds, plus non-regular and
  unsafe paths;
- exclusive source ownership and exclusion of lock, temporary, and unrelated
  source files;
- rejection of existing empty and non-empty destinations;
- cleanup after a staged restore fails;
- repeated verification and restores from one immutable backup.

The opt-in `durability-qualification` seam can inject portable permission,
read-only, capacity, and I/O categories at publication rename,
publication-parent synchronization, staging removal, and cleanup-parent
synchronization boundaries. The checked-in cases exercise permission and
capacity failures before backup rename, read-only failure before restore rename,
I/O failure before rename followed by permission failure during removal for
both backup and restore, I/O failure after backup and restore rename, backup
cleanup-parent synchronization failure, and verification-scratch removal
failure after successful verification. A bounded qualification-only gate stops
two source operations immediately before rename, after both have independently
staged and verified their candidate. Releasing that gate proves that a true
competing no-replace rename preserves one independently verifiable winner and
cleans the losing workspace. A missing competitor reaches a fixed deadline,
permanently poisons the one-shot gate, wakes existing waiters, and rejects late
arrivals rather than letting one proceed alone. This is targeted boundary
coverage, not a category-by-boundary cross-product. These deterministic
controls verify repository error handling; they do not replace native
filesystem or host-power testing.

The bounded large case is deliberately a regression workload rather than a
capacity claim. Production size qualification remains part of the controlled
capacity and restore drill below.

## Timed restore drill

Run this procedure on the declared deployment filesystem, kernel, mount
options, hardware, firmware, and release artifact:

1. Select a successfully verified backup at the maximum declared database size.
2. Record the release commit, artifact digest, host and filesystem details,
   backup manifest digest, expected logical state digest, and start time.
3. Restore into a new destination using the administrative interface.
4. Record staging, verification, recovery, validation, synchronization, and
   total elapsed durations, plus peak disk and memory use.
5. Reopen the published destination, run whole-store validation again, and
   compare the recovered logical state digest and store identity with the
   manifest.
6. Exercise one read and one write through the normal service path, then close
   and reopen the store and validate it once more.
7. Preserve command output, validation reports, metrics, logs, manifest, and
   checksums in the release evidence bundle.
8. Mark the drill successful only when all checks pass within the recovery-time
   objective and the required temporary-space headroom was available.

The drill must be repeated at the documented cadence and after changes to stored
formats, recovery, validation, backup, restore, deployment filesystems, or the
maximum supported database size. No timed external drill is represented by the
repository tests.

## Operator failure handling

On verification or restore failure, preserve the immutable backup and its
manifest. Capture the typed error. When it is `StagingCleanupFailed`, inspect
the reported path and cleanup step rather than searching or guessing; also
retain its preceding operation error when present. The path may identify an
intact, partially removed, or absent workspace, so record the directory state
before changing anything. The local command diagnostic prints both the cleanup
failure and preceding operation chain, while its audit event remains the fixed
non-sensitive schema and never includes either diagnostic or a staging path. Do
not publish, edit, or retry in place over a failed or uncertain destination.
Diagnose the source of the mismatch, then retry to another absent destination
only after authoritative inspection. Deletion of remaining staging data is an
explicit operator action after evidence capture and after confirming that it is
not the requested published destination.
