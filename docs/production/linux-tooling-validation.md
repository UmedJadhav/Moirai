# Supplemental Linux tooling validation

This is a development validation note, not a release qualification bundle,
supported-platform declaration, independent review, or promotion authorization.
It records an observed run against source commit
`ccc84ada9a12678b5392feba192b37f74ba98199` with a clean source worktree.

## Environment

- Existing local Podman AppleHV VM; repository mounted from the macOS host.
- Fedora CoreOS `44.20260829.3.1`.
- Kernel `7.1.10-200.fc44.aarch64`, architecture `aarch64`.
- Python `3.14.7`.
- Test workspaces created by the suites in temporary directories.
- No service-manager changes, real service activation, cloud resources,
  repository credentials, or remote backup operations.

The approved release target is Linux x86-64. This ARM64 run does not qualify
that target, the repository mount, a filesystem, or a packaged server artifact.

## Commands and observed results

Run from the repository root inside the VM:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/deployment/tests -v
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s operations/linux/tests -v
```

| Suite | Observed result | Reported duration |
| --- | --- | --- |
| Deployment and activation | 49 tests passed, zero skipped | 84.101 seconds |
| Backup custody and freshness | 32 tests passed, zero skipped | 5.850 seconds |

The native procfs test inspected an actual controlled Python child using
`/proc/PID/exe`, command-line bytes, and process start identity, then terminated
and reaped that child. It passed rather than taking the non-Linux skip. All
systemd observations in the remaining activation tests were simulated; none
contacted the VM's service manager. Custody tests used fake child executables
and local fixtures, not a restic repository or production database.

## Evidence boundary and next gate

### Local AMD64 emulation check

On 2026-09-29 a cached AMD64 Rust image was executed locally using the existing
ARM64 Podman VM and its registered Rosetta binary-format handler. Image identity:
`docker.io/library/rust@sha256:43fe1843acacf003e79b2e0f429cb71b8715d30d4cf214aee4a59fa772f74076`.
The image reported Rust `1.97.1`, target `x86_64-unknown-linux-gnu`, and Python
`3.9.2`. This demonstrates local AMD64 execution, not a native x86-64 kernel.

The 24-test load-tooling suite ran with a read-only repository mount, no network,
no capabilities, no-new-privileges, and temporary writable test storage. Without
an init process, the child-reaping check and cross-process sampler test failed.
Repeating with Podman's `--init` passed 23 tests and retained one sampler failure.
A direct identity probe showed that `/proc/self/exe` identified Python while
another process's `/proc/PID/exe` identified `/var/mnt/rosetta`. The sampler's
expected-executable inode check therefore rejects this translated process.
That check remains unchanged; this run is not a passing sampler campaign.

Use an init process for container subprocess tests. Use native Linux processes
in the VM for executable-identity/procfs validation rather than weakening
identity checks to accommodate translation. Container and VM tests can advance
implementation without a cloud host, but these results cannot qualify production
performance, storage durability, or the supported operating envelope. This is a
development summary from the working tree, not exact-artifact release evidence.

The same 24 load-tooling tests subsequently passed in native ARM64 Linux inside
the existing VM, including cross-process executable identity and cleanup.
The final working-tree default-feature server suite passed 113 tests on macOS
and separately passed the same 113 tests inside the AMD64 container, including the new
paced TLS read/write traffic, independent result mismatch detection, and
protected-spec rejection. Native Clippy with warnings denied also passed. These are
separate environment results, not a combined platform qualification.

The AMD64 server suite compiled offline using cached dependencies. The repository
and Cargo registry were mounted read-only; target artifacts and test databases
were confined to disposable container filesystems. No server port was published
to the host, no remote dependency fetch was allowed, and the container used an
init process, dropped capabilities, and no-new-privileges. The command under
those container controls was `cargo test -p moirai-server --locked --offline`,
with `CARGO_BUILD_JOBS=2` and `CARGO_TARGET_DIR=/build`. Development compilation
took 3 minutes 52 seconds under translation; this is not a service benchmark.

The subsequent normal-load adapter has nine boundary tests, exercised on native
Linux and AMD64 emulation. The complete native Linux load-tooling suite reached
33 passing tests. The Linux server process test additionally invoked the actual
adapter CLI and reviewed traffic binary against its synthetic mutual-TLS server,
verified five completed requests and measured storage, and checked that temporary
query material was removed. Its initial fixture failed the private-workspace
check; supplying the same mode-0700 boundary used by the coordinator fixed the
fixture without relaxing adapter validation.

Broader AMD64 testing exposed a scheduler publication race: a terminal failure
counter became visible before the service's poisoned transition. The scheduler
now closes admission before release-publishing failure; status acquire-loads
failure before preceding accounting. A concurrent regression covers ready,
draining, and stopping states. After the fix the full suite passed and the
previously failing lifecycle test passed ten additional repetitions. These are
functional regression results, not a completed endurance campaign.

The snapshot extension subsequently raised native Linux load-tooling coverage
to 40 passing tests, with no skips. The Linux TLS process fixture now runs both
the normal and snapshot adapters with 20 requests each. It verifies retained
snapshot timing/count evidence, a nonempty published `snapshot.bin`, absence of
`snapshot.tmp`, and cleanup of private temporary query files. The synthetic
principal reserves two traffic slots plus one maintenance slot and sufficient
request budget for the workloads and subsequent smoke checks; production quota
enforcement was not relaxed.

Snapshot traffic uses typed internal observations and explicit schema 2. Tests
cover one-shot execution, uncertain failure, expiry, absent successful traffic,
version/action rejection, explicit-null rejection, and independent adapter and
coordinator validation. Event-only snapshot reports remain usable as test fixtures
but fail qualification admission. These short local runs do not qualify snapshot
latency, endurance, power-loss safety, backups, or the supported platform envelope.

### Decimal workload boundary regression

The subsequent load-tooling run passed all 43 tests in the same native ARM64
Linux VM, with no skips. The macOS run passed with one Linux-only test skipped.
New regressions first reproduced phantom duration/request requirements and a
snapshot deadline accepted one microsecond too late. Decimal accounting now
matches the duration sent to adapters. Tests cover every millisecond from 1900
through 2200, preserve upward rounding of genuine fractional targets, reject
one-unit under-runs, and independently reject deadline-equal snapshot evidence.
This is tooling correctness evidence, not a workload qualification campaign.

### Independent pre-load baseline

The next native ARM64 Linux VM run passed all 46 load-tooling tests with no
skips. The coordinator now captures a bounded resource baseline before starting
traffic, retains it separately from load samples, and independently compares
the cleanup checker's baseline counts. Tests reject inflated descriptor/thread
baselines and a runner that replaces the baseline file; a failed baseline
sample prevents traffic from starting. This closes the coordinator baseline
binding, not the site-specific active-request, child-process, process-identity,
or restart cleanup verifier. No workload qualification campaign was run.

### Non-restarted Linux cleanup adapter

The subsequent native ARM64 Linux VM run passed all 53 load-tooling tests with
no skips; macOS passed with two native-Linux checks skipped. The new adapter
combines the retained baseline, identity-checked resource samples, authenticated
operator-status parsing, and bounded per-thread direct-child enumeration.
Regression tests cover nonzero work, malformed and missing child observations,
unhealthy/unverified status, process replacement after status, rejected restart
selection, and fixed diagnostics. A native Linux test observes a live child.
Adapter orchestration tests use a controlled operator-response fixture; this run
does not establish the adapter's complete real-server TLS integration, endpoint
to PID mapping, restart handling, or escaped/reparented-process containment.
Those checks remain required before claiming complete cleanup qualification.

The counts and environment above are a human-readable summary of observed
command output. This note does not contain an independently retained raw-log
bundle, exact run timestamps, artifact digests, or an approver signature and
must not be substituted for such evidence.

The next platform gate still requires a pinned x86-64 Linux image and candidate
artifact, real systemd deployment and rollback, qualified storage, external
traffic withdrawal, authenticated readiness and query checks, and retained
backup/restoration exercises. Follow the [completion checklist](completion-checklist.md)
and [deployment procedure](deployment.md); no qualification row is closed by
this supplemental run.
