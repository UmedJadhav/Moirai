# Linux operations kit

Status: initial integration tooling, requiring Linux and site qualification.
The [approved product decision](../../docs/production/v1-decision.md) targets
dedicated SaaS instances and best-effort MVP support. These files do not deploy
infrastructure, manufacture evidence, or authorize release promotion.
Before admitting a customer, complete the [dedicated customer lifecycle](../../docs/production/customer-lifecycle.md)
and retain the instance-specific operational checks and ownership record.

## Tools and ownership

| Responsibility | Selected tool | Repository integration |
| --- | --- | --- |
| Service supervision and logs | systemd, journald | `moirai.service`; bounded restart and termination, private state, protected filesystem |
| Host metrics | Prometheus node_exporter | loopback port 9100, scrape job and filesystem alerts |
| Service metrics | Prometheus | mutual-TLS scrape, exporter-health and scrape-failure alerts |
| Incident notification | Alertmanager | explicit receiver template; replace the invalid endpoint and prove delivery |
| Backup custody | restic | verified immutable backup upload, full repository check, isolated restore drill |
| Upgrade and rollback | repository coordinator | existing bundle verification, activation hooks, readiness, smoke, and retained results |

Install reviewed, pinned packages from the distribution or upstream release
artifacts; retain version and checksum inventory. Do not use floating downloads
or pipe a remote installer into a privileged shell. Use a pinned Linux x86-64
image with ext4, encrypted persistent storage and independent backup credentials.
The database volume must not be an object-store or network-filesystem mount.

## Provision and supervise

Create a dedicated `moirai` service account. Provision `/var/lib/moirai` owned by
that account with mode 0700. Within it configure separate `data`, `audit`, and
backup/custody locations; the audit ledger must remain outside the database
directory. Keep `/opt/moirai/releases` and the installed tools root-owned.
Use the existing deployment coordinator to manage `/opt/moirai/current`.
Its optional [systemd activation adapter](../../docs/production/deployment.md#systemd-activation-adapter)
performs one bounded restart and verifies the selected executable and configuration
against the running main process. Install it from the pinned coordinator checkout,
review the unit and privilege policy, and retain Linux qualification results;
it does not install or approve infrastructure.
Use deployment schema 2 with a site-qualified `traffic_disable` adapter. Its
withdrawal must cover every customer ingress route, remain in force across
service restarts, and complete before the authenticated drain barrier. Do not
use service readiness alone as a substitute for ingress withdrawal. The
[deployment runbook](../../docs/production/deployment.md) defines the required
normal, timeout and recovery behavior; traffic and supervisor integration still
requires the actual site's firewall or load balancer and identity configuration.
Configure `server.json` as version 5 with `"service_profile": "saas_v1"`, `Sync`, and protected file-based secret
references. Certificates and keys are site inputs, never repository examples.
The profile rejects spatial queries for all principals, including operators and
nested `EXPLAIN` statements. Omitted profiles retain the OSS default and are not
suitable for this SaaS deployment. Unknown profiles fail configuration loading.
Retain the configuration digest and a spatial-rejection smoke result with the
deployment evidence; selecting the profile does not establish qualification.

Install `moirai.service` into `/etc/systemd/system`, then run:

```sh
systemd-analyze verify /etc/systemd/system/moirai.service
systemctl daemon-reload
systemctl enable moirai.service
systemctl start moirai.service
journalctl -u moirai.service --since today
```

Start only an authorized release. The example 120-second termination deadline
must exceed the actual configured graceful shutdown and snapshot allowance.
`active` means the process runs, not that database recovery/readiness completed.
Exercise the authenticated readiness and query smoke hooks before admitting
customer traffic. Keep diagnostic capture enabled and test disk/log failure.
Bound journald retention on disk and forward required audit and terminal
diagnostics to protected off-host retention; journald is not audit custody.

## Authenticated operator commands

### Local configuration preflight

Before starting an approved release, run its verified binary as the same service
account with the same controlled environment, secret references and filesystem
view used by the supervisor:

```sh
/opt/moirai/releases/0.1.0/bin/moirai-server check-config /etc/moirai/server.json
```

`check-config` uses the startup configuration loader, including supported
environment overrides, strict schema/resource validation and secret resolution.
For TLS configurations it additionally uses the startup certificate, trust-root,
private-key and complete identity-bundle validators. It reads those inputs but
does not open or recover the database, load persisted authorization policy, open
the audit ledger, initialize exporters, install signal handlers, or bind any
listener. `--help` prints usage without loading inputs. Legacy loopback
configurations are checked with their normal shared-secret validation; passing
this command does not turn a legacy or OSS configuration into a SaaS profile.

Exit 0 prints a fixed JSON report with `operation: "check-config"`,
`status: "succeeded"`, and `scope: "configuration_and_identity"`. Exit 2 means
usage, configuration or identity was rejected; exit 3 means stdout delivery
failed. Error output is intentionally generic and never contains raw input,
secret values or paths. Use the protected local configuration review procedure
to diagnose rejection, not broad logging of secret-bearing inputs.

This is not a startup rehearsal or a readiness probe. It does not establish
certificate validity against the actual peer/hostname/time, free ports,
storage/audit access, durable format compatibility, successful recovery,
persisted policy validity, tenant isolation, or live capacity. It may succeed
when another process occupies both listener ports or stored files are corrupt.
The deployment coordinator's format checks and subsequent actual startup,
readiness and smoke remain mandatory. Control environment overrides explicitly;
a check under one environment does not validate another. Retain candidate,
configuration and approved non-secret environment identities in deployment
evidence. Startup validates all inputs again; preflight does not lock them.

### Remote commands

The release's existing server binary also provides a client-only subcommand:

```text
moirai-server operator CONFIG_PATH REQUEST_ID COMMAND [ARGUMENT]
```

`moirai-server operator --help` prints usage without reading configuration or
connecting. All other successful invocations emit the JSON result described below.

It never starts a server, opens a database, installs signal handlers, or falls
back to plaintext. Supported commands are `health`, `liveness`, `readiness`,
`status`, `policy-status`, `drain`, `quiesce`, `snapshot`, `validate`, `backup`, and
`query-smoke`. `backup` requires a validated basename; `query-smoke` requires an
absolute protected specification path. The operator subcommand has no general
query, policy replacement/revocation, or remote restore command. Bounded synthetic
traffic uses the separate [traffic generator and load adapter](../../docs/production/load-testing.md).
Access is
still decided by the server's certificate principal policy, not by this tool.

Provision an independent client configuration, not the server configuration:

```json
{
  "schema_version": 1,
  "address": "127.0.0.1:9443",
  "server_name": "moirai.internal",
  "trusted_server_roots": "/etc/moirai/operator/ca.pem",
  "certificate_chain": "/etc/moirai/operator/client.pem",
  "private_key": "/etc/moirai/operator/client-key.pem",
  "timeout_millis": 30000
}
```

Use literal IP:port for the address and a matching certificate server name.
All paths must be absolute without parent traversal. Configuration and private
key must be protected regular files with no group/other permission bits;
certificates and trust roots must not be group/other writable. Final-component
symlinks are rejected. Protect the full directory hierarchy against replacement;
the same trusted-local-administrator assumption as the server applies. Unknown,
duplicate and missing configuration fields are rejected. The configuration is
limited to 16 KiB, identity inputs use existing bounded PEM readers, and the
request deadline must be 1–3,600,000 milliseconds. There are no environment or
command-line credential overrides. The command uses protocol 4 and TLS 1.3.

Choose a retained request ID of 1–128 ASCII letters, digits, underscores or
hyphens. IDs are correlation inputs, not idempotency keys. Allocate a distinct ID
for each intended mutation, retain it before invocation, and never blindly retry
an uncertain result. One JSON object is written to stdout with schema version,
request ID, operation, status and typed result. No raw remote error text, query
contents, credential bytes or credential paths are printed.

| Exit | Meaning |
| --- | --- |
| 0 | Confirmed command success; requested probe/validation predicate passes |
| 1 | `predicate_failed`, or `failed_or_uncertain` transport/server result |
| 2 | Usage or protected configuration rejected before connection |
| 3 | Result output could not be delivered; remote effects may have occurred |

`status` reports state, not readiness; require `readiness` before traffic.
`validate` requires zero issues and no truncation. `drain` confirms the transition,
not completion of existing requests. Poll `status` until `active_requests` is
zero and reject poisoned storage before quiescent maintenance. Readiness becomes
false while drained. Drain has no resume command: returning to service requires
a reviewed process restart and readiness/smoke checks. Do not attach `drain` to
an unattended timer without a complete maintenance/traffic/restart procedure.

Use `quiesce` as the bounded deployment/maintenance barrier. It sends `drain`
once, requires confirmation of `draining`, then polls authenticated `status` at
250 ms intervals. Drain, TLS handshakes, status reads and waits share the one
configured timeout; each client receives only the remaining budget. Success
requires `draining`, zero active requests and unpoisoned storage. Poisoned or
changed lifecycle state yields `predicate_failed`; any uncertain request,
unexpected response or deadline exhaustion yields `failed_or_uncertain`. There
is no automatic retry after a failed request. Read-only polls reuse the retained
request ID for correlation, and a confirmed result includes `status_checks`.

Quiescence is a point-in-time admission/work barrier, not a distributed lock.
Serialize other administrative actions, supervisor changes and deployments
through the site workflow; do not permit another actor to restart the service
or start maintenance concurrently. This command does not disable upstream
traffic, wait for every idle connection to close, or guarantee future state.
Allow the process supervisor's graceful shutdown to finish before replacing it.

For an approved maintenance window, for example:

```sh
/opt/moirai/current/bin/moirai-server operator /etc/moirai/operator.json maintenance-001-quiesce quiesce
# Continue only after a confirmed successful quiesce result.
/opt/moirai/current/bin/moirai-server operator /etc/moirai/operator.json maintenance-001-validate validate
/opt/moirai/current/bin/moirai-server operator /etc/moirai/operator.json maintenance-001-backup backup maintenance-001
```

The server publishes the backup under its existing `moirai-backups` root. Retain
the returned operation/artifact IDs, verify the local manifest and store identity,
then use the remote custody procedure below. A backup response alone is not
off-host protection. Timeout does not cancel server work. Reconcile uncertain
results against the audit ledger and immutable artifact before retrying. Use
these commands for deployment readiness/drain adapters; site traffic control,
supervisor activation and scheduling remain necessary.
For rollback hooks, pin a verified client binary that supports this command;
do not depend on `current` still exposing it after selecting an older release.
Qualify that client's protocol compatibility with both deployment and rollback
servers. A legacy binary may support protocol 4 without providing this CLI.

### Data-read smoke checks

Run `query-smoke` after readiness and before admitting customer traffic:

```sh
/opt/moirai/releases/0.1.0/bin/moirai-server operator /etc/moirai/reader.json deployment-001-smoke query-smoke /etc/moirai/smoke.json
```

Use a dedicated reader certificate with the same TLS configuration shape.
Provision stable, non-customer sentinel data through a separately approved
initialization procedure. The smoke command never initializes or repairs data.
For a fixture table `operator_records` whose first row has integer `value = 7`,
the specification is:

```json
{
  "schema_version": 1,
  "query": "SELECT * FROM operator_records",
  "expected_count": 1,
  "expected_sha256": "6057e5536c47ea986028609dfc39ab1f9ec4b36ad4912f1980c1b29664f198e7"
}
```

The digest is SHA-256 of the exact compact `serde_json::to_vec` encoding of the
ordered `Vec<moirai_network::WireItem>` returned by the pinned client, without a
newline. This example hashes these bytes:

```json
[{"kind":"row","key":"1","fields":{"value":{"int":7}},"score":null,"text":null}]
```

Item field order is `kind`, `key`, `fields`, `score`, `text`; scalar fields use
the wire scalar tags, and the fields map is sorted by key. All null optional
fields are included. Result order, row identifiers and numeric encoding matter.
Generate and review the expected fingerprint from an independent known fixture,
not from the candidate being tested. Bind the specification and client digests
to the deployment review, and qualify them against both candidate and rollback
servers. Do not use changing data or floating-point approximate expectations.

The specification uses the same private-file and path protections as the client
configuration, is limited to 16 KiB, and rejects unknown/duplicate/missing fields.
Query text is limited to 4 KiB and parsed as exactly one statement before any
connection. Only `SELECT`, `NEIGHBORS`, `SIMILAR`, `FIND NODE`, and
`SPATIAL INTERSECTS` data reads are allowed; writes and `EXPLAIN` are rejected.
Server authorization and capability restrictions still apply: spatial reads
remain unavailable in the SaaS profile. Require a nonempty expected result of
1–32 items; this is a sentinel-read check, not a complete capacity campaign.
Response frames are capped at 64 KiB and total items at 32. One configured
deadline covers the exchange and final comparison, with no retries.

Success requires both exact count and fingerprint. A mismatch returns exit 1
and `predicate_failed`; a transport, server, or limit failure returns exit 1
and `failed_or_uncertain`; invalid local input returns exit 2 before connecting.
Results contain only `operation` and Boolean `matched`, never query text,
returned data, observed count, or either fingerprint. Protect specifications as
sensitive: low-entropy expected values can be guessed from their hashes.
Timeout does not cancel remote execution. A passing read does not prove full
database integrity, tenant isolation, capability coverage, or workload capacity.

## Monitoring and incident response

Install the supplied Prometheus and Alertmanager YAML in their normal package
configuration locations. Adjust the metrics port and certificate DNS name to
the actual server configuration. The Prometheus client identity must have the
server's required operator role; protect its private key as an administrative
credential. Keep Prometheus (9090), Alertmanager (9093), and node_exporter (9100)
on loopback or a protected management network. No anonymous public dashboards.
Keep server and management firewall rules separate.

```sh
promtool check config /etc/prometheus/prometheus.yml
promtool check rules /etc/prometheus/moirai-alerts.yml
amtool check-config /etc/alertmanager/alertmanager.yml
```

Replace `alerts.example.invalid` before activation. Send a test firing and
resolved alert and retain receipt. Alert delivery and operator response are
separate measurements. The provided rules cover infrastructure and exporter
signals plus the backup-freshness adapter below: they are not a complete translation
of the 24-alert [monitoring contract](../monitoring/README.md). In particular,
query availability, latency percentiles, audit continuity, and terminal shutdown
health require their documented adapters. A healthy scrape is not proof of
query readiness or customer availability. Optional Grafana dashboards should
use provisioned, versioned definitions after those adapters exist.

`MoiraiExporterDegraded` and `MoiraiMetricsAdapterDegraded` are critical after
one minute, matching the export-failure contract's urgency. They independently
require the JSON exporter and pull adapter health gauges to equal one. A
successful scrape missing either gauge is not healthy, even if another host
still exports it. A failed scrape remains covered by `MoiraiScrapeUnavailable`;
missing-health detection does not produce an additional alert solely because
that scrape failed. Retained degraded values may still alert during an outage.
Configured scrape targets are the inventory; target removal requires separate
site reconciliation. These alerts do not prove audit-chain continuity or
replace terminal diagnostics after monitoring shutdown.

The pull adapter's health is sticky after loss or saturation. Capture its
drop, contention, series-overflow, saturation and snapshot-failure counters;
review series and snapshot-byte limits (including histogram expansion), scrape
load and process contention before changing configuration. Do not restart just
to clear the alert: a reset cannot reconstruct lost observations. Mark affected
measurement windows incomplete and follow the export-failure runbook below.

On an incident, capture service status, bounded journal output, alert timestamps,
release identity and storage headroom. Follow the
[incident runbooks](../../docs/production/incident-response.md); do not delete
WAL, repair checksums, or restart repeatedly after integrity errors. Restore or
rollback requires the relevant validated procedure and known artifact identity.

## Backup and remote custody

Initialize a separate encrypted restic repository once using reviewed backend
credentials. Use TLS certificate verification and separate repository/password
files, each mode 0600 and owned by the operating account. Keep a recoverable
copy of the repository password outside this host. Do not put secrets in argv.
Configure backend retention/access controls independently; restic encryption
alone does not prevent deletion by an actor holding write credentials.

First create a database-consistent backup using the
[backup procedure](../../docs/production/backup-restore.md). An offline example
requires a declared maintenance window: stop the service, confirm it is stopped,
run `moirai-admin backup SOURCE NEW_BACKUP` as its owning user, verify the new
backup, restart, then prove authenticated readiness. Alternatively use the
existing authenticated drain and backup protocol. Never run restic on the live
database directory. Keep the verified backup immutable throughout transfer.

The following command runs as the owner of the immutable backup and private
workspace (use fully versioned admin binary paths):

```sh
python3 operations/linux/custody.py \
  --restic /usr/bin/restic \
  --admin /opt/moirai/releases/VERSION/bin/moirai-admin \
  --repository-file /etc/moirai-custody/repository \
  --password-file /etc/moirai-custody/password \
  --workspace /var/lib/moirai/custody \
  upload --backup /var/lib/moirai/backups/BACKUP_ID
```

All nonzero restic exits, including partial backup exit 3, fail the operation.
No pruning, forgetting, unlocking, snapshot deletion, or local cleanup is
automatic. Failed workspaces are retained. Upload captures the full snapshot ID
from restic's final JSON summary and reads that exact snapshot back to confirm
its source path and `moirai` tag. It retains the ID, source path, and local
manifest digest in the private operation result. Retain this result with the
independently known store identity and candidate artifact. The helper's
result is an operational record, not a qualification bundle or proof of custody
authentication. It does not claim that an upload has passed a restore drill.
Only `status: succeeded` records may advance backup freshness. A failed record
may contain a snapshot ID if upload completed but later validation failed; do
not treat that as a successful backup. `latest` is unsuitable for a restore.
Measure freshness from the validated backup's `created_unix_seconds`, not this
upload's finish time: uploading an old backup again does not improve the RPO.
Captured output is bounded to 16 MiB per command and one total command deadline;
malformed/ambiguous JSON, missing IDs, dry runs, unexpected message types, or
snapshot metadata mismatches fail closed. Raw output is not retained or printed.
Use a pinned restic build whose documented JSON output passes site integration
tests; upgrading restic requires requalification of this adapter.

Schedule verified backups at least every 12 hours to provide margin within the
24-hour RPO target. A site scheduler must invoke the consistent-backup workflow
before upload and monitor freshness of the newest verified off-host backup.
This kit intentionally cannot invent the site's authenticated drain/readiness
credentials or maintenance authorization. That adapter and scheduler must be
installed and exercised before customer onboarding.

Run `check` with the same common options for `restic check --read-data`. For a
monthly isolated recovery drill, use `drill --snapshot FULL_64_HEX_ID
--source-path /var/lib/moirai/backups/BACKUP_ID --identity EXPECTED_64_HEX_ID
--manifest-sha256 RETAINED_MANIFEST_SHA256`
with the same common options. It downloads into a new private workspace,
verifies the backup through Moirai, compares the downloaded manifest with the
independently retained digest, and restores into a new database directory.
Never automatically select that database for production. Separately restore
and review the authorization policy, revocations, secrets, and audit continuity;
data backups deliberately exclude service security state. Time service startup,
readiness and query checks separately before claiming the restored-service RTO.

Trusted operators must keep all paths and ancestors stable during operations;
this wrapper is not a boundary against a hostile process with the same UID.
Keep raw process diagnostics protected. Preserve failed workspaces until reviewed
and remove only explicitly identified old workspaces under site retention policy.

## Backup freshness collector

`backup_metrics.py` converts the dedicated instance's private custody results
into four fixed numeric gauges for node_exporter. It publishes no paths, store
identities, snapshot IDs, or dynamic labels. Only successful uploads with the
expected store identity and validated backup creation time establish freshness.
Failed uploads do not advance freshness; newer uploads of older backups do not
advance it either. A collector failure publishes an unhealthy state and zero
freshness when output remains writable. Publication failure leaves the preceding
atomic file intact; heartbeat-age alerts then detect the stopped collector.

New release archives include `backup_metrics.py`, `custody.py`, and the operation
templates under `operations/linux`. The deployment coordinator installs and hashes
the complete inventory alongside the binaries; its `current` link selects both.
Keep installed releases root-owned and immutable. Python must not write bytecode
into them (the supplied collector service disables it). Legacy binaries-only
archives remain readable but do not provide these tools. Before rolling back to
one, explicitly plan how monitoring remains available; never leave a timer pointing
at missing scripts or silently copy unverified tools into the older release.
Provision `/var/lib/moirai-metrics` owned by `moirai:moirai-metrics`, mode 2750.
Give the node_exporter account membership in `moirai-metrics`, but do not grant
it access to the private custody directory. Published metrics have mode 0640.
Enable node_exporter's `--collector.textfile.directory=/var/lib/moirai-metrics`.

Set `MOIRAI_STORE_ID` in root-owned `/etc/moirai/backup-metrics.env` to the full
independently retained store identity. Install the supplied collector service
and timer, validate with `systemd-analyze verify`, then enable the timer:

```sh
systemctl daemon-reload
systemctl enable --now moirai-backup-metrics.timer
systemctl start moirai-backup-metrics.service
journalctl -u moirai-backup-metrics.service
```

The timer refreshes once per minute with a 30-second service deadline. It does
not schedule backups. Prometheus warns after 18 hours and pages at 24 hours
without a newer protected backup, with five-minute persistence. Missing, invalid,
or more-than-five-minute-old collection heartbeats raise a separate alert, even
when another host still has healthy metrics. Confirm these rules and notification
delivery on the site. Every required backup gauge must be present per host;
a heartbeat alone is not sufficient. Detection uses the configured scrape target
inventory: removing one host from discovery while others remain requires a
separate site inventory reconciliation check.

Collection is bounded to 4096 directory entries and 16 KiB per result. Keep a
dedicated workspace for one store; archive old records under reviewed retention
before reaching the bound. Existing successful results without store identity
and backup creation time are rejected, not assigned an inferred timestamp.
Retain those old records outside this collector's input and create a new verified
upload before enabling it. An unfinished attempt without a result contributes
no success. Corrupt, unsafe, wrong-store, or future-dated records fail collection.
Keep paths stable and clocks synchronized. These owner-controlled records are
operational inputs, not authenticated promotion evidence; periodic remote checks
and isolated restore drills remain necessary to detect later remote data loss.

## Upgrade and rollback

Use [deployment](../../docs/production/deployment.md) and
[rollback](../../docs/production/rollback.md) with the verified release bundle.
Wire their existing activation hook to systemd and their authenticated drain,
readiness, smoke and traffic hooks to the site. Do not substitute
`systemctl is-active` for readiness or bypass the authenticated drain contract.
Take a verified off-host backup before the change; prove that the previous
binary can read the current stored format. Preserve the current database and
choose a separately restored database if a rollback needs data recovery.

## Verification and upstream references

```sh
python3 -m unittest discover -s operations/linux/tests -v
python3 scripts/ci/verify-production-docs.py
promtool check rules operations/linux/moirai-alerts.yml
promtool test rules operations/linux/tests/alerts.test.yml
promtool test rules operations/linux/tests/histograms.test.yml
```

Python unit tests use controlled subprocess substitutes. Native rule tests cover
all ten alerts, persistence and age boundaries, recovery, missing per-host
gauges, stopped collectors and missing scrape jobs. CI uses a SHA-256-verified
Prometheus 3.5.0 test tool as a fixed compatibility baseline, not a production
version recommendation or security qualification. Repeat tests with the site's
selected supported version before deployment. Actual service sandboxing,
remote credentials, restic round trips, scrape access, alert delivery and
upgrade/rollback still require Linux site exercises. Record actual dependency
versions; do not describe these local tests as remote-system qualification.

- [systemd execution settings](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [Prometheus configuration](https://prometheus.io/docs/prometheus/latest/configuration/)
- [Alertmanager configuration](https://prometheus.io/docs/alerting/latest/configuration/)
- [node_exporter](https://github.com/prometheus/node_exporter)
- [restic restoration](https://restic.readthedocs.io/en/stable/050_restore.html)
- [restic repository checks](https://restic.readthedocs.io/en/stable/045_working_with_repos.html)
- [restic JSON scripting contract](https://restic.readthedocs.io/en/stable/075_scripting.html)
