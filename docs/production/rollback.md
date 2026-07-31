# Local rollback

Rollback is an explicit deployment to a previously installed and independently
validated release directory. It never accepts an arbitrary executable path,
archive, implicit "previous" target, or mutable version alias. The operator must
name the exact version approved by the incident authority.

Rollback does not change or downgrade durable data. It is allowed only when the
target release's installed manifest declares support for every stored-format
header currently present. If a newer release has written an unsupported format,
rollback stops before drain, link publication, or service mutation. Restore from
a verified backup or use an approved forward repair instead.

## Preconditions

Before rollback:

1. Confirm the target version and commit from the promotion and incident
   records.
2. Confirm the target directory is on the same qualified filesystem as
   `current` and has not been modified since installation.
3. Confirm the service configuration remains valid for the target release.
4. Confirm the operator drain hook uses mutual TLS credentials authorized for
   the `operator` role.
5. Preserve current diagnostics, audit events, the last deployment result, and
   any failure evidence.

The coordinator validates the target's release manifest, target, commit,
archive digest, stored-format declaration, exact binary names, and both binary
digests. It inspects current durable headers before any drain. A missing,
tampered, linked, malformed, or incompatible target is rejected without
changing `current`.

## Procedure

First perform a dry run:

```sh
bash scripts/deployment/rollback.sh \
  /opt/moirai \
  /etc/moirai/deployment.json \
  /var/log/moirai/rollback-plan.json \
  0.1.0 \
  --dry-run
```

Review the result's `requested_version`, `previous_version`, `current_version`,
and `status`. Then execute rollback with a new result path:

```sh
bash scripts/deployment/rollback.sh \
  /opt/moirai \
  /etc/moirai/deployment.json \
  /var/log/moirai/rollback-result.json \
  0.1.0
```

The coordinator acquires the install-root lock, revalidates current and target
releases, removes only recognized interrupted temporary entries, drains the
current service through authenticated administration, atomically points
`current` at the named target, activates it, waits for readiness, runs the smoke
command, and enables traffic.

Use deployment configuration schema 2 for SaaS rollback. It withdraws ingress
before drain and refuses to switch or restart after an uncertain withdrawal or
drain. Recovery also withdraws before returning to the previous release, and
attempts final withdrawal if recovery itself fails. A `recovery_failed` result
never proves that ingress is closed; reconcile the traffic adapter's retained
state and the actual service. See the [traffic contract](deployment.md).

If target activation or verification fails, the same recovery sequence attempts
to restore the release that was current when rollback began. Treat a
`recovery_failed` result as a high-severity incident: disable traffic through
the site control plane, preserve both release directories and durable storage,
and follow the storage and backup runbooks. Do not manually copy binaries into a
version directory or replace `current` with an absolute link.

## Acceptance and evidence

Rollback is successful only when all of the following agree:

- the command exits zero;
- the result status is `succeeded` and `current_version` is the requested exact
  version;
- authenticated drain, activation, readiness, smoke, and traffic hooks have
  successful site-side records;
- service telemetry and audit delivery remain healthy;
- the whole-store validator reports no violation; and
- the release result, operator identity, incident reference, hook evidence, and
  post-rollback observations are retained with the release evidence.

Exercise promotion and rollback on the qualified filesystem and supervisor with
the release candidate before approval. Repository tests prove deterministic
local mechanics and rejection behavior; they do not prove a particular traffic
manager, credential provider, supervisor, host, or filesystem deployment.
