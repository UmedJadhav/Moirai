# Transaction and consistency guide

The supported database is a single-node, single-writer system. Transactions
provide a stable snapshot, read-your-writes behavior, and atomic publication of
one bounded mutation batch.

## Visibility model

- Beginning a transaction captures the complete committed key/value view.
- Transaction reads consult buffered writes first and then that captured view.
- Prefix scans merge the captured view and buffered writes in lexical key order.
- Concurrent commits after the transaction begins are not added to its captured
  view.
- At most one write transaction is active. A second writer is rejected
  immediately rather than queued.
- Queries outside a transaction observe complete committed batches and never a
  partially published batch.

This is stable-snapshot isolation for one writer. It is not distributed serial
execution, multi-writer conflict detection, or cross-process coordination.

## Commit protocol

Commit performs the following ordered checks and actions:

1. Verify that the transaction and store are usable.
2. Construct and validate the complete transaction-visible state.
3. Enforce the 512 MiB authoritative-state ceiling.
4. Encode all mutations into one checksummed WAL frame and enforce the 8 MiB
   transaction ceiling.
5. Enforce the 512 MiB WAL-after-recovery-floor ceiling.
6. Append the complete frame and apply the selected durability operation.
7. Publish the batch atomically to the in-memory authoritative store.

With production `Sync` durability, successful `sync_data` precedes memory
publication. A successful commit returns its monotonic transaction identifier,
mutation count, and ending WAL position.

Dropping or explicitly aborting a transaction discards its buffer and releases
the writer slot. Validation and limit failures publish nothing. A write,
synchronization, or post-append uncertainty poisons the live handle; close it
and recover before performing more work.

## Recovery semantics

Recovery starts from the last valid snapshot and replays complete checksum-valid
WAL frames. An incomplete or corrupt suffix is removed to the last valid byte.
Recovery never invents a partial transaction. An acknowledged `Sync` commit is
expected to survive process and host restart on qualified storage; host-power
qualification remains required evidence for a release.

Repeated recovery must be idempotent. Whole-store validation is the oracle for
logical equivalence after recovery, backup restore, and stored-format upgrade.

## Application guidance

- Treat an error after an operation may have reached durable storage as an
  uncertain outcome. Reconcile using application identifiers rather than
  issuing a blind non-idempotent retry.
- Keep transactions bounded and short. Long CPU work should precede the write
  transaction where possible.
- Do not coordinate multiple processes through the database directory. The
  directory lease is exclusive and local to one host.
- Schedule snapshot and WAL lifecycle maintenance before the WAL ceiling is
  reached.
- Do not use `Memory` or `Flush` durability for production data.

The filesystem ordering assumptions and failure response are defined in
[storage-filesystem.md](storage-filesystem.md).
