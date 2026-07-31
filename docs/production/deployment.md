# Local deployment

This runbook defines the repository-supplied single-host deployment contract.
It operates on a release bundle that has already been built. It does not build,
download, sign, start, or supervise a service, and it does not require root,
`systemd`, a container runtime, or a cloud control plane. An optional Linux
systemd activation adapter is supplied alongside the coordinator. Site-owned commands
provide service configuration validation, activation, readiness, smoke, traffic,
and authenticated administration.

Deployment is not evidence that a release is qualified. The operator must use
the exact attested bundle and commit approved by the promotion record.

## Filesystem layout

Choose an existing, non-link install root on one qualified filesystem. The
automation owns only these entries below it:

```text
INSTALL_ROOT/
  current -> releases/VERSION
  releases/
    VERSION/
      bin/moirai-admin
      bin/moirai-server
      operations/linux/     # complete operations kit in new bundles
      release-manifest.json
```

Each release directory is immutable after publication. A deployment never
overwrites a version directory. It may reuse one only after its release
manifest, archive identity, commit, binary and operations-file digests, target, and stored-format
declaration all validate. The `current` link is always a relative link with the
exact form `releases/VERSION` and is published with an atomic rename.

Installed-record version 2 binds all nine operations files, their fixed paths,
non-executable modes, and complete directory inventory. Missing, modified, linked,
or injected operations files prevent reuse and rollback. Legacy binaries-only
archives retain record version 1 and cannot contain unbound operations files.
The coordinator installs templates but does not enable timers or overwrite site
configuration. Review changes to installed systemd and monitoring configuration
explicitly during upgrades. A rollback to a legacy archive must account for the
absence of operations tools before switching the service and monitoring paths.

The install root itself is the deployment lock. The tool takes an exclusive
nonblocking advisory lock on its directory descriptor and waits only for the
configured bound. This avoids creating a lock file before preflight. Every
operator and supervisor that changes this layout must use the same automation.

## Deployment configuration

The deployment configuration is strict JSON. Duplicate or unknown members,
relative paths, empty commands, unbounded values, and unsupported schemas are
rejected. Commands are argv arrays and are never evaluated by a shell.
Use schema 2 for the SaaS offering. Schema 1 remains readable for legacy
deployments but has no coordinator-managed traffic withdrawal and must not be
used to claim the schema-2 switching guarantees.

```json
{
  "schema_version": 2,
  "service_config": "/etc/moirai/service.json",
  "data_directory": "/var/lib/moirai",
  "lock_timeout_seconds": 30,
  "hooks": {
    "traffic_disable": {
      "command": ["/usr/local/libexec/moirai-disable-traffic"],
      "timeout_seconds": 20
    },
    "validate_config": {
      "command": ["/usr/local/libexec/moirai-validate-config"],
      "timeout_seconds": 15
    },
    "drain": {
      "command": ["/usr/local/libexec/moirai-drain"],
      "timeout_seconds": 30,
      "authentication": "mutual_tls_operator"
    },
    "activate": {
      "command": ["/usr/local/libexec/moirai-activate"],
      "timeout_seconds": 30
    },
    "readiness": {
      "command": ["/usr/local/libexec/moirai-readiness"],
      "timeout_seconds": 60,
      "interval_milliseconds": 250
    },
    "smoke": {
      "command": ["/usr/local/libexec/moirai-smoke"],
      "timeout_seconds": 20
    },
    "traffic_enable": {
      "command": ["/usr/local/libexec/moirai-enable-traffic"],
      "timeout_seconds": 20
    }
  }
}
```

The drain command must use a mutually authenticated TLS identity authorized for
the `operator` role and invoke the bounded administrative drain operation. Do
not place certificates, private keys, tokens, or secret values in this JSON or
in argv. Resolve them through the site secret provider used by the hook. The
literal `authentication` value makes this responsibility explicit and is
schema-validated; it does not replace server-side authentication and
authorization.

The packaged `moirai-server operator` interface can supply readiness and drain
hooks without a custom protocol client. Use `quiesce` for the drain hook, not
the transition-only `drain` command: it waits for zero admitted requests and
rejects poisoned or changed service state. For example, after selecting a
verified pinned client that supports this command:

```json
{
  "command": ["/opt/moirai/releases/0.1.0/bin/moirai-server", "operator", "/etc/moirai/operator.json", "deployment-001-quiesce", "quiesce"],
  "timeout_seconds": 35,
  "authentication": "mutual_tls_operator"
}
```

This is the `hooks.drain` value, not a complete deployment document. Provision
the protected [operator configuration](../../operations/linux/README.md) with a
30-second overall budget for this example; the hook's larger bound leaves room
for credential loading and result delivery. Allocate and retain the request ID
per deployment attempt, and preserve the client's result at the site diagnostics
destination when required (the coordinator discards stdout). Pin the client
outside `current` so rollback cannot remove the command. Readiness uses the
same invocation shape with `readiness` as the final argument. Neither command
replaces configuration validation, query smoke, traffic control, supervisor
activation, release approval, or host-level integration qualification.

For `hooks.smoke`, the same pinned client can run `query-smoke` with a protected
specification path as its final argument. The [operations kit](../../operations/linux/README.md)
defines the bounded read-only query, independent expected-result fingerprint,
and reader identity contract. Retain and approve the specification's digest;
do not learn the expected result from the candidate under test. Keep the client
deadline below the hook timeout and qualify the same fixture on the rollback
server. This data-read check supplements readiness and does not replace the
remaining deployment or qualification checks.

Every hook receives these environment variables:

| Variable | Meaning |
| --- | --- |
| `MOIRAI_DEPLOY_CONFIG` | Absolute service-configuration path |
| `MOIRAI_DEPLOY_DATA_DIRECTORY` | Absolute durable-store directory |
| `MOIRAI_DEPLOY_RELEASE_DIRECTORY` | Candidate or target release directory; empty during configuration preflight |
| `MOIRAI_DEPLOY_PREVIOUS_DIRECTORY` | Previously current release directory, or empty |
| `MOIRAI_DEPLOY_VERSION` | Requested release version |

Hook stdout is discarded. Hook stderr is also discarded by the coordinator so
site command output, including accidental sensitive output, cannot enter the
result manifest. Hooks must send their own bounded diagnostics to the approved
operations destination. A timed-out hook has its complete process group killed.
The coordinator also checks and kills remaining group members after the hook
parent exits. Any such descendants reject the hook with `hook_descendants`,
including after exit zero; readiness does not retry this error. Hooks must await
their own child processes and must not daemonize or escape their session.
Long-lived services belong to the reviewed supervisor, not to a background
child of a deployment hook. This check is not containment against escaped
processes and does not cancel jobs already submitted to systemd or an external
control plane. Existing uncertain-outcome and recovery procedures still apply.

`SIGINT` or `SIGTERM` requests cancellation, not rollback. The coordinator cleans
the active hook group and bypasses automatic recovery, restart, and further
traffic hooks. It attempts to record `failure.code: "interrupted"`,
`recovery: "recovery_failed"`, and `current_version: null` (unknown, not proof
that no release is selected). Inspect the actual `current` link, supervisor,
database, pending external jobs, and ingress before authorizing another attempt.
A cancellation during traffic enablement may leave ingress open; the result
does not claim successful withdrawal. Repeated INT/TERM signals are ignored
while cleanup and result recording finish. SIGKILL, host loss, and blocked
kernel operations cannot guarantee cleanup or a result record. Hook adapters
must still reconcile their own external side effects.

The readiness command is retried at the configured interval until it exits zero
or the single readiness deadline expires. All other hooks run once.

Schema 2 requires a bounded, idempotent `traffic_disable` hook. Its successful
exit must mean the service is withdrawn from **all** customer ingress paths,
including direct access if permitted. Returning after merely submitting an
asynchronous load-balancer change is insufficient. The site adapter must wait
for the effective state and retain its own evidence. Withdrawal must survive
process restart and release selection; activation must not implicitly re-enable
traffic. Only `traffic_enable`, after readiness and smoke, may reopen ingress.
Existing admitted work is completed by the separate authenticated drain barrier.
Both traffic hooks must tolerate invocation during recovery and return nonzero
on uncertain results. The coordinator cannot independently attest an external
firewall or load balancer; qualify those adapters on the actual site.

The `validate_config` hook can use the verified server's local `check-config`
command, for example:

```json
{
  "command": ["/srv/verified-client/bin/moirai-server", "check-config", "/etc/moirai/service.json"],
  "timeout_seconds": 15
}
```

This is only the `hooks.validate_config` value. The executable must already be
available and verified before preflight; the coordinator has not installed or
extracted the candidate at that point. Pin it to the candidate's configuration
contract and qualify its compatibility with the rollback target. Run with the
service account's secret access, environment overrides and filesystem view;
when the coordinator uses another account or environment, a reviewed site
adapter must provide that equivalent context. The configuration argument must
be the configured `service_config`, not another file. No environment-variable
or shell expansion occurs inside command arrays.

`check-config` validates configuration and initial identity only. It never
opens runtime storage or listeners and cannot prove startup/readiness. See the
[preflight scope](../../operations/linux/README.md) before interpreting success.
The coordinator still independently checks stored formats and runs activation,
readiness and smoke; all existing approval and qualification requirements apply.

## Systemd activation adapter

For the dedicated Linux systemd deployment, copy the reviewed
[`systemd_activate.py`](../../scripts/deployment/systemd_activate.py) from the
same pinned checkout as the coordinator into a protected tools directory.
Like the coordinator, it is checkout tooling, not a file inside the binary
release archive. Retain its digest and the reviewed unit configuration with
deployment evidence. An example `hooks.activate` value is:

```json
{
  "command": ["/usr/bin/python3", "/usr/local/libexec/moirai/systemd_activate.py", "--timeout-seconds", "150"],
  "timeout_seconds": 160
}
```

The adapter targets only the system manager's `moirai.service`. Install and
review that unit separately; it must directly execute the selected
`moirai-server` binary with exactly the service configuration path as its one
argument, use `Type=simple` or `Type=exec`, and `KillMode=control-group`. No
shell wrapper, container namespace, alternate service name, or user manager is
supported. Review unit dependencies and restart/stop behavior before granting
authority: `restart` can affect dependencies and starts an inactive unit too.
Restart uses `--job-mode=fail` so conflicting pending jobs are rejected instead
of replaced. This does not reject every pending job or serialize administrators;
the site must still reconcile uncertain prior attempts and serialize changes.
The adapter does not install units, reload manager configuration, change
privileges, bypass start limits, or enable traffic. Require schema-2 withdrawal
and quiescence before activation. Grant narrowly scoped local authorization and
the procfs access needed to inspect the service process; it never prompts for
passwords or calls sudo.

`MOIRAI_DEPLOY_RELEASE_DIRECTORY`, `MOIRAI_DEPLOY_VERSION`, and
`MOIRAI_DEPLOY_CONFIG` identify the already verified selection. These must come
from the coordinator or an equivalently reviewed workflow; the adapter does not
independently verify release manifests or promotion approval. It checks protected
regular input files, rejects final-component links for the binary/configuration,
and detects metadata changes before restart and before success. Protect all
ancestor directories and serialize supervisor/configuration changes; these are
not locks against a privileged administrator. The systemctl executable defaults
to `/usr/bin/systemctl`; an absolute `--systemctl` override supports distribution
layouts. Distribution links are resolved once and the resulting protected
executable is used. The controller receives a minimal fixed environment, not
inherited D-Bus, remote-host, loader, pager, or credential overrides. The service's
environment remains the unit's responsibility and is not inspected or printed.

The adapter reads a bounded, closed set of `systemctl show` properties, rejects
an unloaded/busy/unsupported unit before mutation, and submits exactly one
noninteractive `restart`. Read-only polling then requires `active/running`, a
positive MainPID, and a new nonempty InvocationID. Two consistent observations
must bind the process's `/proc/PID/exe` device/inode to the selected binary,
its exact command line to the expected configuration, and its process start
identity to the same invocation. Unit or process changes prevent confirmation.
The controller properties follow the upstream
[systemctl interface](https://github.com/systemd/systemd/blob/v257/man/systemctl.xml)
and [system-manager properties](https://github.com/systemd/systemd/blob/v257/man/org.freedesktop.systemd1.xml);
qualify the actual distribution/version, permissions and procfs mount at the site.

One 1–600 second command/poll deadline is shared by every controller call; stdout
and process metadata are each bounded to 16 KiB. Keep the adapter bound above the
reviewed stop/start allowance, and the outer hook bound above the adapter's bound
with execution margin. Local file reads must use the qualified local filesystem.
On timeout the controller client is killed, but a submitted systemd job may
still run: the adapter never retries or claims the restart was cancelled.
It stays in the coordinator's process group so an outer hook timeout can also
terminate the client. Reconcile supervisor, job, process and traffic state after
any uncertainty before another attempt.

Exit 0 emits JSON with `scope: "process_identity"`, the observed PID and invocation
ID. Exit 2 means rejected/failed/uncertain activation; exit 3 means successful
result delivery failed. No raw controller output, runtime paths or service
configuration is emitted in runtime errors. The coordinator discards stdout;
provide a reviewed bounded diagnostics wrapper if the identity report needs
retention. Success is a point-in-time process check, **not database readiness**,
effective-configuration equivalence, storage integrity, or future liveness.
Readiness, data-read smoke, and traffic enablement remain separate required hooks.
Unit tests use a fake controller and procfs; the native procfs test runs only on
Linux. Coordinator integration tests execute the real activation logic against
simulated supervisor observations during initial deployment, upgrade, explicit
rollback, and failed-candidate recovery. They verify that wrong candidate or
recovery executables cannot advance to readiness or traffic enablement. These
tests never contact a service manager. Actual systemd deployment/rollback drills
remain release requirements.
The [supplemental Linux tooling run](linux-tooling-validation.md) records a
native ARM64 procfs check and isolated suite results, not x86-64 qualification.

## Preflight and publication order

Run from a clean checkout containing the deployment scripts:

```sh
bash scripts/deployment/deploy.sh \
  /opt/moirai \
  /etc/moirai/deployment.json \
  /var/log/moirai/deploy-result.json \
  /srv/releases/moirai-0.1.0
```

The coordinator completes these checks before changing the install layout or
calling a mutating hook:

1. The result destination is absent or is a result manifest previously written
   by this automation. Unknown files are never replaced.
2. The deployment document, service configuration path, data directory, install
   root, commands, authentication declaration, and time bounds are structurally
   safe.
3. The bundle contains exactly `SHA256SUMS`, `BUILD-METADATA.json`, one Linux
   x86-64 archive, and two CycloneDX documents. Checksums, metadata subjects,
   commit, target, tool declaration, archive paths, types, ownership, modes, and
   timestamps are verified independently.
4. Every present durable header (`store.wal`, `snapshot.bin`, `store.state`, and
   `store.identity`) has the expected magic and a supported version. An empty
   WAL is accepted. A malformed, linked, truncated, or incompatible file stops
   deployment before configuration validation or install publication.
5. The read-only `validate_config` hook succeeds within its deadline.

The supported durable-format set is versioned with `deploy.py` and is copied
into each installed release manifest. A release that adds a readable format
must update this declaration and its compatibility tests in the same change;
operators must use the deployment script shipped with the candidate commit.

After preflight, the coordinator locks the install root, re-reads the current
release, cleans only temporary entries bearing its exact marker, and installs
the candidate through a same-parent temporary directory. Files and directories
are synchronized before the version directory is renamed into place. If a
release is currently active, the authenticated drain hook must succeed before
the `current` link changes. In schema 2, traffic withdrawal precedes that drain,
and also runs before an initial deployment with no current release. Activation,
readiness, smoke, and traffic enablement then run in that order. Dry runs and
rejected preflight never call traffic withdrawal.

If activation, readiness, smoke, or traffic enablement fails, the coordinator
attempts an authenticated drain, atomically restores the prior `current` link,
and runs activation, readiness, smoke, and traffic enablement for the prior
release. In schema 2, recovery first withdraws traffic again because a failed
enable may have partially succeeded. If withdrawal or drain fails, recovery
stops without changing `current` or activating another release. If recovery's
activation/readiness/smoke/enable sequence fails, a final withdrawal is attempted
and recovery remains failed regardless of that last hook's result. The result
records whether the prior release was reactivated, the
current link was removed on an initial-deployment failure, or recovery itself
failed. A failed recovery is an incident; the link value alone does not prove
service availability.

A schema-2 withdrawal or pre-switch drain failure leaves `current` unchanged,
reports `recovery_failed`, and does not automatically restart or enable anything.
Treat the traffic and service state as uncertain until independently reconciled;
even a timeout may follow a completed external change. A confirmed withdrawal
followed by failed drain deliberately leaves customer ingress closed.

For legacy schema 1, a failed or timed-out drain leaves `current` unchanged and triggers activation,
readiness, smoke, and traffic enablement for that current release. This handles
the uncertain case where the service drained successfully but the hook could
not report success. Its recovery outcome is recorded in the result manifest.

## Dry run and result manifest

A dry run performs bundle, durable-format, configuration-document, hook-schema,
configuration-hook, current-release, and locking checks. It does not create the
`releases` directory, extract a binary, call a mutating hook, clean temporary
state, or publish `current`.

```sh
bash scripts/deployment/deploy.sh \
  /opt/moirai \
  /etc/moirai/deployment.json \
  /var/log/moirai/deploy-plan.json \
  /srv/releases/moirai-0.1.0 \
  --dry-run
```

Every completed invocation writes schema `1` JSON with kind
`moirai-deployment-result`. Its stable fields record the operation, requested,
previous, and resulting versions, status (`planned`, `succeeded`, or `failed`),
known temporary paths cleaned, recovery outcome, and a bounded failure object.
Exit status `0` means planned or successful, `2` means deployment rejected or
failed, and `3` means the result could not be safely published. Archive the
result with the release evidence; do not infer success from a link inspection.

## Interrupted state

Temporary release directories use the exact name
`.deploy-VERSION-32_HEX.tmp` and contain `.moirai-deploy-temp` with the expected
kind and schema. Temporary current links use `.current-32_HEX.tmp` and may point
only to a bounded relative release target. The next non-dry invocation removes
only entries satisfying those contracts. A similarly named directory without
the exact marker, a non-directory, a non-link current temporary, or an unsafe
link target stops deployment and remains untouched for investigation.

After interruption, retain the failed result and site-hook diagnostics, inspect
the service and traffic manager, and rerun dry preflight before retrying.
