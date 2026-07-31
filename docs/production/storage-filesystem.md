# Storage and filesystem contract

This document defines the filesystem behavior required by the durable store and
separates implemented behavior from release prerequisites. It applies only
inside the platform and capacity limits in
[supported-envelope.md](supported-envelope.md).

## Directory layout and ownership

One database directory currently contains these files:

| Path | Role | Lifecycle |
| --- | --- | --- |
| `store.wal` | Authoritative transaction log | Created on first open and appended for every commit; explicit lifecycle maintenance can replace it with the suffix not covered by a new snapshot |
| `store.wal.recovery.tmp` | WAL replacement workspace | Rewritten, synchronized, and renamed over `store.wal`; removed on startup when it is not part of bridge recovery |
| `snapshot.bin` | Last published point-in-time snapshot | Replaced by snapshot publication; absent before the first snapshot |
| `snapshot.tmp` | Snapshot publication workspace | Truncated and rewritten by snapshot creation, then renamed; ignored during recovery |
| `snapshot.reclaim.tmp` | Position-zero bridge snapshot | Protects recovery while lifecycle maintenance replaces the WAL; promoted or removed during startup reconciliation |
| `store.state` | Checksummed lifecycle state marker | Published before WAL reclamation and requires an authoritative snapshot on every later open |
| `store.state.tmp` | State-marker publication workspace | Synchronized and renamed over `store.state`; removed as an abandoned temporary file on startup |
| `store.lock` | Advisory directory lease | Created on open and locked while any clone of the store handle remains live |

When the configured database directory is absent, the store creates every
missing directory component with owner-only permissions (`0700` on Unix),
independent of the process umask. Before acquiring its lease or changing store
files, it rejects a final component that is a symbolic link or is not a
directory. On Unix it also rejects an existing database directory that is not
owned by the effective process user or is writable by group or other users;
insecure existing permissions are never repaired implicitly. Other supported
platforms enforce the direct regular-directory and non-symbolic-link checks.
Before restarting an installation whose directory predates this contract,
operators must verify ownership and deliberately restrict its permissions while
the service is stopped; a rejected startup leaves the directory unchanged.

The store then canonicalizes the directory before acquiring its lease. The
in-process registry and a non-blocking exclusive advisory file lock prevent two
live store handles from owning the same canonical directory. The lock file is
persistent; ownership is represented by the held lock, not by file presence.
Locking is not a distributed coordination mechanism, and the database directory
must never be shared between hosts.

The current integration suite proves that the lease remains held until the final
handle clone is dropped. A separate-process test also proves that a second
process is excluded while the owner is live and that abrupt owner termination
releases the advisory lock without requiring deletion of the persistent lock
file. Native lock behavior still requires confirmation on each qualified kernel
and filesystem combination.

Injected filesystem controls, the deterministic commit-interruption hook, and
the crash helper are available only through the opt-in
`durability-qualification` feature. Default library and release builds use a
zero-state standard-filesystem path and do not build the helper executable. CI
enables the feature explicitly for its dedicated qualification tests.

## WAL append and acknowledgement

A transaction is encoded as one checksummed frame. Under the single-writer
contract, the store writes the complete frame at the current file position and
then applies the durability operation selected at open:

- `Memory` performs no explicit flush before publishing the batch in memory.
- `Flush` calls the file handle's buffered flush operation before publication.
- `Sync` calls `sync_data` before publication. This is the only supported
  setting for production data.

The append path assumes that a successful `sync_data` makes all bytes in the
complete frame recoverable on qualified storage. A write or synchronization
failure poisons the live handle. The process must close it and reopen through
normal recovery; continued reads or writes through that handle are invalid.
Recovery accepts complete checksum-valid frames and truncates an incomplete or
corrupt suffix to the last valid byte, then synchronizes the repaired WAL.

The deterministic storage-fault suite covers failed and short writes, flush,
file synchronization, metadata, truncate, rename, and directory
synchronization. It proves the expected handle-poisoning, retry, non-mutation,
and recovery behavior of the store's control flow. These injected failures do
not establish how a native kernel, filesystem, controller, or drive behaves
after an actual I/O error or lost device flush; native failure and host-power
qualification remain required.

## Snapshot publication

Snapshot creation currently uses this sequence in one database directory:

1. Capture a stable transaction view and current WAL byte position.
2. Open `snapshot.tmp` with create, write, and truncate behavior.
3. Write the complete framed and checksummed snapshot.
4. Call `sync_all` on `snapshot.tmp`.
5. Close the temporary file.
6. Rename `snapshot.tmp` over `snapshot.bin`.
7. Open the database directory and call `sync_all` on it.
8. Advance the in-memory recovery floor only after every preceding operation
   succeeds.

The temporary and final names are in the same directory, so publication depends
on same-filesystem rename being atomic. File synchronization must persist the
new snapshot bytes before the rename. Directory synchronization must persist
the name replacement before success is reported.

An error before rename can leave `snapshot.tmp`. An error at or after rename is
an uncertain publication outcome: callers must stop lifecycle work, close the
handle, and recover before deciding which snapshot is authoritative. The
deterministic fault suite exercises snapshot write, file-sync, rename, and
directory-sync failures and proves that a later retry recovers complete state.
The separate-process harness terminates before and after each of those storage
boundaries and proves that recovery selects a complete snapshot-plus-WAL state.
This is repository-level control-flow evidence, not ext4, XFS, or host-power
qualification.

Recovery never treats `snapshot.tmp`, `store.state.tmp`, or
`store.wal.recovery.tmp` as authoritative input. After acquiring the directory
lease, startup removes those known abandoned files without following symbolic
links and synchronizes the directory even when they are already absent, so a
retry confirms a previously uncertain deletion. Cleanup failure aborts open; it
does not invalidate `snapshot.bin` or fall back to an empty store. Files with
unrelated names are not removed. The bridge snapshot has separate reconciliation
rules because it can be the only snapshot compatible with a newly replaced WAL.

## Qualified filesystem assumptions

The intended release envelope is local ext4 in ordered mode or local XFS on
64-bit Linux. Qualification must use the actual kernel, mount options, block
device, controller, and drive firmware recorded in the release evidence.

Both supported filesystems must provide all of the following:

- Advisory exclusive locks apply consistently to every process opening the
  canonical directory on one host.
- Appending through one held file description preserves byte order.
- `sync_data` reports success only after WAL data needed for recovery has been
  issued to stable storage.
- `sync_all` persists snapshot data and required file metadata.
- Rename over an existing regular file is atomic when both names are in the same
  directory and filesystem.
- Synchronizing the containing directory persists creation of `store.wal` and
  publication or removal of directory entries.
- After a process or host failure, recovery observes either the prior published
  snapshot or the complete replacement, never a bytewise mixture accepted as a
  valid snapshot.

Network filesystems, distributed filesystems, userspace filesystems, object
store mounts, overlay or ephemeral container layers, and cross-filesystem
publication are outside the supported contract. Copy-on-write snapshots,
write-cache behavior without power-loss protection, disabled barriers, and
storage that acknowledges flushes before stable persistence require separate
qualification and are not covered by the ext4/XFS label alone.

## Recovery stability and failure semantics

Opening a store performs snapshot loading, WAL replay, suffix repair, WAL
synchronization, and application-level validation when `open_validated` is used.
With unchanged valid inputs, repeated recovery must return the same logical
state, recovery report, and transaction-order guarantees. Existing tests cover
repeated clean recovery, torn and corrupt WAL suffixes, snapshot-plus-WAL replay,
unsupported-format non-mutation, and temporary-file non-interference.

Unsupported WAL, snapshot, or store-state versions are typed, non-destructive
failures. Every present malformed snapshot and store-state marker is also
rejected with a structural corruption category; neither input is ignored or
rewritten. Operators must not manually alter these files.

An open failure does not authorize file deletion or fallback to an empty store.
Operators preserve the directory, capture diagnostics, and restore or repair
only through a qualified procedure.

When recovery finds an incomplete or corrupt WAL suffix, it does not truncate
the authoritative file in place. It rewrites the valid prefix into
`store.wal.recovery.tmp`, synchronizes that file, renames it over `store.wal`,
and synchronizes the database directory. A pre-publication failure can leave an
abandoned recovery temporary file; the authoritative WAL remains unchanged and
startup removes the temporary file before a later repair attempt. A rename that
may have modified directory state, a directory-sync failure after rename, or a
failure reopening the published WAL returns an explicit uncertain-publication
error. Successful rename removes the temporary name. A recovery temporary file
is never an authoritative recovery input or backup payload.

Deterministic tests cover every pre-publication failure in this replacement
sequence, uncertain publication after rename, retry through normal recovery,
and exact preservation of the authoritative WAL before publication. The
separate-process harness also terminates at each write, synchronization, rename,
and directory-synchronization boundary in the replacement sequence, then
requires stable repeated recovery and a successful whole-store validation.
Filesystem-specific and host-power qualification remains outstanding.

## Snapshot trigger, retention, and WAL reclamation

Lifecycle maintenance is explicit and opt-in. `run_lifecycle` accepts a
`LifecyclePolicy` with either an `Always` trigger or a non-zero total-WAL-byte
threshold. `snapshot_only` publishes a snapshot and retains the WAL.
`reclaiming` publishes a snapshot and then removes the prefix represented by
that snapshot. No background task invokes either policy, so a deployable server
must configure and schedule maintenance before storage can be described as
operationally bounded.

`SnapshotRetention::LatestOnly` is the only retention contract. One installed
snapshot is kept at the fixed name `snapshot.bin`; a history of snapshots is not
retained. This fixed-one policy avoids ambiguous recovery candidates until a
versioned manifest exists.

Reclamation holds the single-writer slot and uses this bridge protocol:

1. Capture one stable logical view and WAL position.
2. Publish and directory-synchronize the normal snapshot at that WAL position.
3. Write and synchronize `snapshot.reclaim.tmp` with the same view and a WAL
   position of zero, then synchronize its directory entry.
4. Publish and directory-synchronize the checksummed, versioned `store.state`
   marker declaring that an authoritative snapshot is required.
5. Copy the WAL suffix after the captured position into
   `store.wal.recovery.tmp`, synchronize it, rename it over `store.wal`, and
   synchronize the directory.
6. Rename the position-zero bridge over `snapshot.bin` and synchronize the
   directory.
7. Only then publish the zero recovery floor and last-snapshot metadata in
   memory.

If startup sees an installed snapshot whose recorded position is within the WAL,
that snapshot remains authoritative and an unused bridge is removed. If the
installed snapshot points beyond a shortened WAL, startup requires a valid
position-zero bridge, promotes it, and synchronizes the directory. Missing or
invalid bridge data produces a non-destructive open error rather than an empty
store. This protocol keeps either the pre-reclamation snapshot/WAL pair or the
position-zero pair recoverable at every repository-tested process boundary.
Once `store.state` exists, a missing or structurally invalid `snapshot.bin` is a
typed, non-destructive error. Present malformed snapshots are rejected even in
legacy directories. This prevents a reclaimed store with an empty WAL from being
mistaken for a never-populated store. Unknown marker versions and corrupt marker
bytes are also rejected without rewriting any durable input.

`lifecycle_diagnostics` reports current WAL bytes, recovery floor, reclaimable
prefix bytes, and the last successful snapshot's WAL position, record count, and
encoded size. A successful reclaiming run with no concurrent writer reports the
removed WAL bytes and leaves WAL bytes, recovery floor, and reclaimable bytes at
zero.

Public-API tests exercise threshold skipping, snapshot-only maintenance,
reclamation, reopen and whole-store validation, known temporary-file cleanup,
and repeated maintenance of a fixed logical dataset without accumulating files
or retained WAL bytes. These are deterministic regressions, not a substitute for
the controlled endurance, capacity, native-failure, and host-power evidence
required for release.

## Backup and restore

The `moirai-backup` package exposes `create_backup`, `verify_backup`, and
`restore_backup`, with equivalent local `moirai-admin` commands. Backup creation
opens and validates a closed source under the exclusive store lease. If the
source has no persistent `store.identity`, the first backup installs it through
a synchronized, no-replace publication; identity installation itself changes
source metadata but not logical records or recovery payloads. Opening the source
performs normal recovery first and may apply its documented WAL repair and
temporary-file cleanup. Later backups reuse the identity.

Backup creation writes only to a random staging directory beside an absent
destination. It copies the authoritative `store.identity`, `store.wal`, and any
present `snapshot.bin` and `store.state`. `store.lock`, `snapshot.tmp`,
`snapshot.reclaim.tmp`, `store.state.tmp`, and `store.wal.recovery.tmp` are never
payloads. The strict manifest records software and format versions, creation
time, logical store identity, logical state digest, record count, and the exact
size and SHA-256 digest of every payload. Creation verifies the staged recovery
set before a no-replace rename publishes it, then synchronizes the parent
directory.

Verification rejects missing, extra, non-regular, over-limit, malformed,
incompatible, size-mismatched, checksum-mismatched, identity-mismatched, and
logical-state-mismatched input. After checking the manifest and payload bytes,
it copies the payloads to an isolated directory, opens them through normal
recovery, runs whole-store validation, and compares the record count and logical
state digest. The backup directory remains unchanged.

Restore requires an absent target whose parent already exists. It verifies the
backup, and the local command requires the operator to provide the expected
store identity. The library can enforce the same identity through
`RestoreOptions`. Restore copies payloads to a random same-parent staging
directory, repeats recovery and validation there, removes the transient lock,
and publishes with a no-replace rename followed by parent-directory
synchronization. Existing empty and non-empty targets are rejected without
modification. A failure before rename leaves no requested target; explicit
cleanup removes the staging tree and synchronizes its parent. Cleanup removal
and synchronization failures are typed with the exact staging path, cleanup
step, and preceding operation error. Recursive removal can partially or fully
remove the workspace before returning an error, so the reported path may be
intact, partial, or absent and requires inspection. A parent-sync failure after
rename is reported as uncertain publication and requires operator inspection;
the complete published directory is disarmed before that synchronization and
cannot be removed by cleanup.

The opt-in deterministic publication seam covers backup, isolated verification,
and restore workspaces. It can inject pre-rename failure, post-rename parent-sync
failure, staging-removal failure, and cleanup-parent-sync failure with four
portable error categories. Checked-in cases target representative combinations:
backup permission and capacity rename failures; restore read-only rename
failure; I/O rename plus permission cleanup failure for backup and restore;
backup and restore publication-sync uncertainty; backup cleanup-sync failure;
and verification cleanup after successful validation. A bounded shared gate
holds two independently staged and verified candidates immediately before their
rename calls, then releases a true no-replace race and proves winner
preservation plus loser cleanup. Timeout permanently poisons this one-shot gate,
wakes a waiter, and rejects every late arrival. This is not a complete
category-by-boundary matrix. Native error and host-power behavior remains part
of filesystem qualification.

The local-administration implementation checks source stores, source backups,
publication parents, and configured scratch parents before workspace creation
or source mutation. Each final component must directly name a directory owned
by the effective process user and not be group- or world-writable. Only the
automatically selected verification scratch may use a trusted root-owned sticky
system temporary directory; its unpredictable exclusively created child is
forced to `0700`. The server also creates its backup root as `0700` and validates
the database directory, backup-root parent, and existing root before snapshot
creation. Operators should configure private scratch storage when qualification
requires controlled capacity or stricter isolation. No concurrent actor may
rename, replace, or modify protected paths or their ancestors. Canonical paths
and final-component no-follow opens do not provide descriptor-relative
protection against hostile ancestor replacement.

The detailed contract, negative cases, and timed drill procedure are in
[`backup-restore.md`](backup-restore.md). Repository tests cover empty,
representative, and bounded-at-the-configured-test-limit round trips, but do not
claim a maximum production capacity or a completed restore-time objective.

## Implemented repository evidence

- A separate-process harness terminates immediately before and after WAL append
  and WAL synchronization, then checks durability-aware acknowledgement
  outcomes, repeated recovery stability, and whole-store validation.
- The same harness terminates immediately before and after snapshot write,
  snapshot file synchronization, rename, and directory synchronization, then
  proves recovery yields a complete state. It does not claim coverage of
  in-memory publication as a filesystem boundary.
- A live child process excludes a second owner, and abrupt child termination
  releases the directory lease while preserving committed state.
- Deterministic injection covers write, short-write retry, flush, data and full
  synchronization, metadata, truncate, rename, and directory synchronization,
  including typed disk-full, permission, read-only, and I/O failures.
- WAL suffix repair uses an atomic replacement path with non-destructive
  pre-publication failures and explicit uncertain-publication reporting. The
  process harness exercises every replacement boundary and validates repeated
  recovery after termination.
- Explicit lifecycle policies expose threshold skipping, fixed-one snapshot
  retention, WAL reclamation, and storage diagnostics. Public-API tests cover
  repeated bounded maintenance and startup cleanup. The process harness covers
  both sides of state-marker publication, bridge publication, and WAL
  replacement during reclamation, followed by repeated recovery and whole-store
  validation. Stored-format fixtures pin the state marker alongside WAL and
  snapshot format `1`.
- Backup, verification, and restore use bounded public options, strict manifests,
  isolated recovery, whole-store validation, logical identity and state digests,
  same-parent staging, no-replace publication, and directory synchronization.
  Public-API tests cover round trips, immutability, repeated use, catalog and
  manifest corruption, identity and state mismatch, existing targets, and
  ordinary staging cleanup after failure. Portable final-component checks and
  Unix ownership and permission tests reject insecure sources, publication
  parents, backup roots, and configured scratch space before staging or source
  mutation.

## Evidence still required

- Controlled endurance and capacity evidence showing bounded disk use under the
  supported maximum dataset and update rate.
- Native operating-system fault campaigns, including real disk-full,
  permission, read-only-remount, short-write, and synchronization failures.
- ext4 and XFS process-crash and host-power-loss qualification on recorded
  kernels, hardware, firmware, and mount configurations.
- Controlled maximum-envelope backup and restore runs, timed drills against the
  recovery objective, and native filesystem/fault qualification of staging and
  publication.
- Descriptor-relative path traversal and ancestor-race qualification if
  mutually hostile local actors are added to the supported security envelope.
- Stored-data upgrade fixtures when a second readable format is introduced.
