# Isolated Jammy VM smoke runbook

Scope: Moirai-only functional checks on `cor-neotest005` (`10.131.64.56`) and
`cor-neotest006` (`10.131.64.57`), coordinated by the SSH credential owner as
`phoneperoot`. These commands are prepared for coordinated execution; this
runbook does not record execution on either host. Do not run both hosts at once.
No package installation, service changes, external listener, load campaign,
crash injection, storage fault, or power-loss exercise belongs to this run.

## Prerequisites and stop conditions

- Coordinator finishes read-only preflight on both machines, confirms host keys,
  approves an unused directory on **persistent disk**, and waits for the existing
  apt/package operation on `.56` to finish naturally. Do not stop it. Do not run
  while another deployment, test, package operation, or busy workload competes.
- Linux x86-64, Python 3.8+, Bash, tar, sha256sum, timeout, findmnt, getconf, and
  normal readable native `/proc` are present. Rust is not required on targets.
- An exact-commit x86-64 release bundle has passed the existing release verifier
  on the build machine. Build on a prepared Jammy-compatible Linux environment
  with glibc no newer than 2.35; retain compiler/linker versions and `readelf -V`
  output and check other dynamic dependencies. Do not assume a binary from a
  newer distribution is compatible. No package changes on the target VMs.
- The fixture certificates must be valid at the hosts' UTC clocks. They are
  public, disposable repository test identities, never production identities.
  Copy no SSH secrets, user credentials, or production TLS keys into the kit.
- Reserve at least 512 MiB free persistent disk for the kit/run, plus ordinary
  host headroom. `/tmp` on `.56` is a 1 GiB tmpfs and is explicitly unsuitable.
  Use a newly created, private owner-only directory. Do not reuse a database.
- Stop if a prerequisite fails. Keep the failed logs; do not silently relax
  checksum, TLS, process-generation, ownership, or architecture checks.

## Build and package locally or on the prepared build host

Run from a clean checkout of the exact candidate commit:

```sh
set -euo pipefail
RELEASE_TARGET=x86_64-unknown-linux-gnu bash scripts/release/build-bundle.sh /absolute/new/release-directory
python3 scripts/vm-smoke/prepare.py \
  --release-directory /absolute/new/release-directory \
  --output /absolute/new/moirai-vm-smoke.tar
sha256sum /absolute/new/moirai-vm-smoke.tar
```

The existing build requires its documented Rust toolchain, cargo-cyclonedx
0.5.9, jq, GNU archive tooling, and resolved Cargo dependencies. Preparation
reuses `verify-bundle.sh`, requires release and kit commits to match, and packs
only the server binary, five public TLS fixtures, existing load/cleanup adapters,
the smoke launcher, this runbook, build metadata, source commit and SHA256SUMS.
The archive checksum must travel to the coordinator through the trusted handoff.
A source-only kit cannot substitute for the verified executable. Building under
emulation does not constitute native runtime evidence.

The coordinator transfers this archive after approving the location and timing.
No transfer or SSH command is supplied here: credentials remain with that person.
The archive contains no installer and does not alter system configuration.

## Read-only target preflight

Run separately on each host, retaining outputs outside `/tmp` once the chosen
persistent evidence parent exists. Substitute the approved path for `BASE`:

```sh
BASE=/absolute/approved/persistent/moirai-tests
hostname
uname -a
cat /etc/os-release
id
python3 --version
getconf GNU_LIBC_VERSION
getconf _NPROCESSORS_ONLN
free -m
findmnt -T "$BASE" -o TARGET,SOURCE,FSTYPE,OPTIONS
findmnt -T /tmp -o TARGET,SOURCE,FSTYPE,OPTIONS
df -Pk "$BASE"
ps -eo pid,comm | awk '$2 ~ /^(apt|apt-get|dpkg|unattended-upgr)$/ { print }'
```

If `BASE` does not exist, inspect its proposed parent first. Creating it is a
coordinator action after confirming the filesystem and access. Keep preflight
output, `readelf`/dependency inspection from the build, and the trusted archive
digest beside the result. The `.57` host facts remain unverified until collected.

## Execute only after coordination

Use a new per-host directory. Replace the digest with the independently received
archive SHA-256. The coordinator places the transferred archive at the named
location before running these commands. `RUN_ROOT` must not already exist.

```sh
set -euo pipefail
umask 077
BASE=/absolute/approved/persistent/moirai-tests
KIT_SHA256=REPLACE_WITH_TRUSTED_ARCHIVE_DIGEST
RUN_ROOT="$BASE/$(hostname)-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -m 700 "$RUN_ROOT"
printf '%s  %s\n' "$KIT_SHA256" "$BASE/moirai-vm-smoke.tar" | sha256sum -c -
tar -xf "$BASE/moirai-vm-smoke.tar" -C "$RUN_ROOT"
cd "$RUN_ROOT/moirai-vm-smoke"
sha256sum -c SHA256SUMS
KIT_COMMIT=$(cat KIT-COMMIT)
SERVER_SHA256=$(sha256sum bin/moirai-server | awk '{print $1}')
set +e
timeout --signal=TERM --kill-after=15s 90s python3 scripts/vm-smoke/run.py \
  --binary "$PWD/bin/moirai-server" --sha256 "$SERVER_SHA256" \
  --artifact-commit "$KIT_COMMIT" --kit-commit "$KIT_COMMIT" \
  --workdir "$RUN_ROOT/run" > "$RUN_ROOT/launcher.log" 2>&1
RUN_EXIT=$?
set -e
printf '%s\n' "$RUN_EXIT" > "$RUN_ROOT/exit-code.txt"
sha256sum "$RUN_ROOT/launcher.log" "$RUN_ROOT/exit-code.txt"
if test -f "$RUN_ROOT/run/result.json"; then
  cat "$RUN_ROOT/run/result.json"
  sha256sum "$RUN_ROOT/run/result.json"
fi
```

Inspect the exit code and result together. `0` plus `status: passed` is required;
missing result, timeout, error, forced cleanup, or mismatch is a failure. Do not
relabel a timeout as success. Retain the entire private run directory for review;
no automated deletion is performed. On interrupted runs, inspect only the PIDs
and executable identities belonging to this run before manual cleanup. Never
use broad `pkill`, stop host services, or remove another run's files.

## Resource budget and expected observations

The launcher pins itself and inherited children to one currently allowed CPU
and adds niceness 10. It enforces **per-process**, not aggregate, limits of
768 MiB virtual address space, 60 CPU seconds, 128 descriptors, 16 MiB per output
file and no core dumps. The outer wall timeout is 90 seconds plus 15 seconds of
cleanup grace. It runs one server at a time with four service connections and
two monitoring connections allowed; actual requests are sequential and bounded.
There are no sustained traffic loops. Each local startup has a 15-second bound.
Do not interpret CPU affinity or virtual-address limits as cgroup isolation or a
hard aggregate RSS/disk quota. Cancel coordinated execution if host contention
or unexpected growth appears; preserve evidence.

The service binds `127.0.0.1:0` and monitoring binds `127.0.0.2:0`; both are
loopback-only, distinct configuration addresses, with ports selected by the kernel. The server uses configuration 5, `saas_v1`, `Sync`, a fresh database,
and a private audit ledger. The existing real-server cleanup driver performs
TLS status calls, native procfs executable/start-generation checks, descriptor
and thread comparisons, and rejects a wrong generation and untrusted peer name.
The launcher repeats this after graceful shutdown and reopening the same small
store, proving basic lease reacquisition. It does not issue application queries,
populate data, test backup, crash the process, or prove recovery under failure.

Each run retains start/finish UTC timestamps, hostname, architecture, kernel,
exact artifact/kit commits, binary/runner hashes, checks, process logs and log
hashes. Preserve archive/build metadata and preflight with it. This is functional
VM evidence only: no performance, maximum-envelope, filesystem durability,
power-loss, backup, cgroup containment, or production promotion claim follows.
A candidate still needs its complete qualification and independent approval.
