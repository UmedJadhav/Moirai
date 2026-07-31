# Reproducible Benchmark Evidence

Benchmark output is evidence only when the workload, source revision,
toolchain, host, limits, and comparison policy are captured together. The
repository provides `scripts/benchmarks/benchmark_evidence.py` for that purpose.
It wraps the checked-in Criterion targets and bounded process workloads. It
does not establish service capacity by itself.

## Safety and evidence contract

The runner refuses a dirty repository by default and checks the repository
state again after the workload. `--allow-dirty` exists for local investigation,
but evidence with `repository.dirty: true` is not suitable for a protected
gate. Evidence output must be outside the repository and must not already
exist. A completed run is published by an atomic rename; an invalid or unsafe
run leaves no partial evidence directory.

Commands are executed as an argument vector with `shell=False`. Standard input
is closed. Runtime is bounded to 3,600 seconds, and captured standard output and
standard error are each bounded to 64 MiB. Timeout kills the workload process
group. The child receives only a small allowlist of ordinary toolchain and
locale variables; the complete process environment is never recorded.

Do not pass credentials, tokens, private data, customer data, query text, or
filesystem contents as arguments, output, or measurements. The tool rejects
common secret markers in commands and captured artifacts, but that scan is a
last line of defense rather than permission to use sensitive inputs. Benchmark
fixtures must be generated, public, and non-sensitive.

Every manifest records:

- the exact commit and a digest of the worktree status;
- dirty-state policy;
- Rust and Cargo versions and compilation target;
- operating system, kernel, architecture, CPU model, logical CPU count, and
  physical-memory size, without a hostname or environment dump;
- the exact argv-only command and its runtime and output bounds;
- UTC start and end timestamps and monotonic duration;
- exit or timeout status;
- normalized measurements and sample counts;
- SHA-256 and byte size for every captured artifact; and
- the regression allowance, noise allowance, minimum sample count, and written
  justification used for comparison.

`verify` and `compare` reject unknown, missing, malformed, non-finite, duplicate,
or inconsistent fields. Artifact paths cannot escape the evidence directory,
and artifact bytes must match the recorded size and SHA-256.

## Reference-host preparation

Use one named, access-controlled reference host for both runs in a comparison.
Record its ownership and maintenance window outside the repository. Before each
run:

1. Check out the intended commit and confirm `git status --short` is empty.
2. Use the same firmware, kernel, power profile, Rust toolchain, target, and
   physical CPU/memory allocation.
3. Stop unrelated batch work and confirm the host is not thermally throttled or
   swapping.
4. Place the evidence directory on a filesystem with sufficient free space,
   outside the checkout.
5. Use generated fixed-size input and the same command, bounds, and policy for
   both runs.

The comparison fingerprint includes the stable host and toolchain facts above.
A mismatch is rejected rather than interpreted as a performance change.

## Criterion evidence

The allowlist covers each checked-in Criterion target. For example:

```sh
python3 scripts/benchmarks/benchmark_evidence.py criterion \
  --repo "$PWD" \
  --output /var/tmp/moirai-bench/reference-a \
  --package moirai-core-types \
  --bench vector_metrics \
  --timeout-seconds 1800 \
  --max-output-bytes 4194304 \
  --max-regression-percent 5 \
  --noise-budget-percent 2 \
  --minimum-samples 50 \
  --justification "Five percent protects the latency objective; two percent is the reviewed reference-host noise envelope."
```

The wrapper runs `cargo bench --locked` with a fixed Cargo target directory,
removes only its prior Criterion result subtree, and captures `estimates.json`,
`benchmark.json`, and `sample.json`. The mean estimate is normalized to
nanoseconds with `lower_is_better`. The declared minimum sample count is
enforced from Criterion's sample array.

Supported package and benchmark pairs are visible with:

```sh
python3 scripts/benchmarks/benchmark_evidence.py criterion --help
```

An unknown pair is rejected before execution.

## Bounded process workload evidence

A process workload receives `MOIRAI_BENCH_RESULT`, an output path in the
unpublished temporary evidence directory. It must atomically write strict JSON
before returning success:

```json
{
  "schema_version": 1,
  "measurements": [
    {
      "name": "requests_per_second",
      "value": 1250.0,
      "unit": "ops_per_second",
      "direction": "higher_is_better",
      "samples": 60
    }
  ]
}
```

Names and units are bounded identifiers. Direction is exactly
`lower_is_better` or `higher_is_better`; values must be finite and non-negative;
names must be unique; and every sample count must meet the declared minimum.
Unknown fields fail validation.

Invoke an already-built workload after `--`; no shell expression is accepted:

```sh
python3 scripts/benchmarks/benchmark_evidence.py process \
  --repo "$PWD" \
  --output /var/tmp/moirai-bench/process-a \
  --name fixed_read_workload \
  --timeout-seconds 600 \
  --max-output-bytes 4194304 \
  --max-regression-percent 5 \
  --noise-budget-percent 2 \
  --minimum-samples 60 \
  --justification "Five percent protects the read objective; two percent is the reviewed reference-host noise envelope." \
  -- ./target/release/reference-workload --input ./testdata/generated-fixed-input
```

A nonzero exit or timeout still publishes a hashed diagnostic manifest, but it
contains no measurements and is rejected by `compare`.

## Two-run comparison

Run the baseline and candidate on the same prepared host. Use different output
directories and exactly the same workload arguments and policy. Verify both:

```sh
python3 scripts/benchmarks/benchmark_evidence.py verify \
  /var/tmp/moirai-bench/reference-a/manifest.json
python3 scripts/benchmarks/benchmark_evidence.py verify \
  /var/tmp/moirai-bench/reference-b/manifest.json
```

Then compare them with the same explicit policy:

```sh
python3 scripts/benchmarks/benchmark_evidence.py compare \
  --baseline /var/tmp/moirai-bench/reference-a/manifest.json \
  --candidate /var/tmp/moirai-bench/reference-b/manifest.json \
  --output /var/tmp/moirai-bench/reference-comparison.json \
  --max-regression-percent 5 \
  --noise-budget-percent 2 \
  --minimum-samples 50 \
  --justification "Five percent protects the latency objective; two percent is the reviewed reference-host noise envelope."
```

For `lower_is_better`, regression is `(candidate - baseline) / baseline`. For
`higher_is_better`, it is `(baseline - candidate) / baseline`. The fail boundary
is the reviewed regression allowance plus the reviewed noise allowance. The
comparison exits 1 when any measurement exceeds that boundary, 0 when all pass,
and 2 for invalid or incomparable evidence. The report records every input,
calculated percentage, boundary, and verdict.

The example 5% and 2% values are illustrative policy inputs, not universal
defaults. Owners must derive and document thresholds from service objectives
and repeated reference-host variability. Looser values require a new written
justification and new evidence; the comparator refuses a policy that differs
from either run manifest.

## Protected enforcement

Do not enable a protected regression gate until all of the following evidence
has been reviewed:

- two successful comparable runs for every enforced workload;
- stable host variability supporting the chosen noise allowance;
- service objectives supporting the regression allowance;
- artifact retention, access control, and expiry ownership;
- a named owner for reference-host drift and toolchain upgrades; and
- a documented exception process that retains the failing comparison rather
  than deleting or rewriting it.

Once qualified, the protected job should download trusted baseline evidence,
run the candidate on the same reference-host class, invoke `verify`, then invoke
`compare`. It must preserve manifests, artifacts, and the comparison report for
both passing and failing executions. Updating a baseline is an explicit review
action, never an automatic consequence of a candidate result.

These artifacts establish repeatability and regression evidence. They must not
be described as measured service capacity until separate sustained-load,
failure, recovery, and resource-saturation qualifications have been completed
under the supported deployment envelope.
