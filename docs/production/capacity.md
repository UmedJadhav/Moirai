# Capacity qualification guide

Configured ceilings are safety bounds, not demonstrated operating capacity.
This guide defines how to turn them into supportable limits for one candidate
artifact and reference environment.

## Qualification environment

Record the release commit and artifact digest, build profile and toolchain,
CPU, memory, kernel, glibc, filesystem and mount options, storage device and
firmware, durability mode, configuration digest, dataset generator, cache state,
and every workload adapter. Use production `Sync` durability.

Two runs are comparable only when their environment fingerprint and benchmark
policy match. Raw outputs and the generated manifests must be retained.

## Required sweeps

For representative relational, vector, graph, and unified datasets, and for
spatial datasets when spatial behavior is supported:

1. Increase dataset size through the intended maximum while measuring open,
   validation, snapshot, recovery, backup, restore, and index-rebuild time.
2. At each size, increase offered query and mutation load from idle through
   saturation and controlled rejection.
3. Exercise maximum valid request, transaction, result, traversal, vector, and
   response sizes independently and in realistic mixtures.
4. Repeat with snapshot, backup, validation, cancellation, drain, restart, and
   recovery activity.
5. Run normal-load and near-boundary endurance windows while sampling CPU,
   resident memory, file descriptors, threads, queues, WAL, storage growth,
   synchronization latency, errors, and orphaned work.
6. For approximate search, compare against exact search and publish recall at
   the configured neighbor count for each qualified dataset class.

Use the bounded harness in [load-testing.md](load-testing.md), the evidence
runner in [benchmarking.md](benchmarking.md), and the capacity qualification
runner at `scripts/capacity/run.py`. The canonical catalog at
`scripts/capacity/qualification-catalog.json` defines four unconditional dataset
campaigns and one isolated spatial campaign. The runner requires complete
coverage of the declared operations, load states, limits, concurrent activities,
endurance windows, and approximate-search quality. It requires and executes the
spatial campaign only when the bound capability decision marks spatial behavior
supported.

Every execution requires a canonical capability envelope. Its exact JSON bytes
are retained by digest and its complete value is copied into the final and
per-scenario manifests. The envelope names the release commit, artifact digest,
decision, decision time, approver, and retained approval-record digest. A
supported decision carries no exclusion risk. An excluded decision must carry a
non-expired risk identifier, owner, expiry, and rationale. The runner rejects an
absent, undecided, candidate-mismatched, non-canonical, malformed, or expired
decision before creating output. Spatial
scenarios must be isolated from other dataset coverage before exclusion, and
all non-spatial coverage remains mandatory.

The approval record is a separate canonical input. It repeats the release
commit, artifact digest, decision identifier, outcome, approver, decision time,
exclusion-risk identifier, and a canonical digest of the complete risk object.
The runner hashes the record, requires its digest to equal the envelope
reference, and checks every repeated field and risk term. It therefore rejects
replay across candidates, outcomes, approvers, decisions, risk owners, expiries,
or rationales. The complete approval value and digest are retained in every
generated manifest.

The capacity runner separates the reviewed catalog from site-owned execution:

```text
python3 scripts/capacity/run.py validate \
  --catalog scripts/capacity/qualification-catalog.json \
  --capability-envelope /qualified-input/capability-envelope.json

python3 scripts/capacity/run.py run \
  --catalog scripts/capacity/qualification-catalog.json \
  --execution /qualified-input/capacity-execution.json \
  --environment /qualified-input/capacity-environment.json \
  --capability-envelope /qualified-input/capability-envelope.json \
  --capability-approval /qualified-input/capability-approval.json \
  --repository /qualified-checkout \
  --artifact /qualified-artifacts/moirai-server \
  --output /retained-evidence/capacity

python3 scripts/capacity/run.py verify \
  --output /retained-evidence/capacity
```

The capability envelope uses canonical JSON: UTF-8, sorted object members,
compact separators, and one trailing newline. `validate` is execution-free. If
called without `--capability-envelope`, it validates only the complete catalog
shape and does not authorize either capability outcome or a qualification run.
`run` always requires the decision input. It invokes adapter argument vectors
without a shell, uses an isolated environment, enforces deadlines and output
limits, terminates the adapter process group, derives the commit from the named
Git worktree root, hashes the bounded regular artifact directly, binds inputs to
their hashes, and writes create-only partial and final evidence. Git repository
selection environment variables are removed for commit resolution. After every
adapter finishes, the runner repeats the clean-worktree, HEAD, and stable
artifact checks before it can publish a successful final result. A mutation is
retained as a failed result rather than accepted as qualification. `verify`
requires canonical generated JSON, reopens regular files without following
symbolic links at any path component, reconstructs the inputs, reparses adapter
output, recomputes accounting and assertions, and independently enforces
conditional, per-dataset, and approximate-search catalog semantics. A
successful validation or verifier run proves evidence integrity, not that the
capacity requirements passed.

Adapters must finish and reap their child processes before returning. Surviving
process-group members after a parent exit fail the scenario with
`adapter_descendants`, even if the parent exited zero and emitted valid metrics.
Cleanup kills TERM-resistant group members after the leader exits as well as
on timeout, output rejection, and exceptions. It never turns a contaminated run
into passing evidence. Adapters must not daemonize or escape their session;
process-group cleanup does not replace independent supervisor/cgroup orphan
inspection for the deployed workload.

Site adapters must implement the schema consumed by the runner and must record
real measurements from the declared environment. Their commands, samplers,
supervisor integration, cleanup, and orphan checks remain deployment-owned.

Approximate-search campaigns use the configuration-free qualification sampler
on `HnswIndex`. They assign a stable zero-based sequence to each lookup and
retain every sampling disposition. The sampler selects sequence zero and every
128th lookup thereafter, computes a complete exact top-k baseline only for
indexes with at most 4,096 retained entries and at most 1,024 effective results,
and otherwise performs only the ordinary approximate lookup. A campaign cannot
claim a recall result from skipped samples, a caller-supplied partial baseline,
or extrapolation beyond those bounds. This is qualification evidence: the
shipped router currently performs exact vector ranking and does not expose the
optional approximate index as a service query path.

## Acceptance rules

For each contract limit, retain direct evidence at the limit or reduce it to
the highest demonstrated value with required headroom. A limit is accepted only
when:

- service and recovery objectives pass at the published headroom;
- overload is predictable and probes and administration remain responsive;
- no invariant violation, deadlock, orphan, or unexplained resource growth is
  observed;
- backup and restore meet their objectives at the maximum supported state;
- recovery, snapshot, and rebuild complete inside their objectives;
- approximate-search quality meets its published threshold where enabled; and
- two comparable reference-host runs support protected regression thresholds.

Do not extrapolate beyond measured data, combine results from incompatible
environments, or describe a codec ceiling as capacity. Failed and interrupted
runs remain evidence and must not be overwritten.

## Published capacity record

The final record names the maximum supported dataset and per-engine counts,
maximum sustained and burst load, concurrency, latency distribution, recovery,
snapshot, backup, restore and rebuild times, storage headroom, overload point,
quality thresholds, regression policy, and excluded workload shapes. It maps
each value to retained output in the release evidence bundle.

The repository provides the catalog, runner, verifier, and adversarial harness
tests. It does not contain site adapters or a completed campaign for a release
artifact. Until the capacity record is generated from two comparable runs,
reviewed, retained, and mapped into the release evidence bundle, R6.2 remains
open and the project is not production-ready.
