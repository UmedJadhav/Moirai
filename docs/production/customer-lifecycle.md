# Dedicated SaaS customer lifecycle

Status: operator procedure requiring independent site exercises before launch.
This procedure implements the operational boundary in the [V1 decision](v1-decision.md):
invite-only customers, one dedicated VM and database per customer, and best-effort
asynchronous support. It does not supply a billing system, customer console,
cloud provisioner, or new authorization to deploy or delete resources.

## Private instance record

Before provisioning, create a private, access-controlled instance record. Use an
opaque instance identifier in operational references, not customer names in
metrics labels. Do not commit customer records, endpoint credentials, certificate
private keys, backup passwords, or data exports to this repository.

Record the following without secret values:

- Product owner, operations owner, customer contact, and published support channel.
- Hosting account/project, exact VM and volume identities, region, pinned image,
  architecture, kernel, filesystem/mount options, and encryption-key references.
- Release commit, binary/archive digests, approved evidence and promotion record,
  pinned operations-tool digests, configuration digest, and rollback artifact.
- Database store identity, configuration-5 `saas_v1` profile, `Sync` mode, measured
  resource envelope, service paths, and explicitly excluded capabilities.
- Customer certificate fingerprints and role/quota assignments; separate operator
  and monitoring principals; issuance, expiry, rotation, and revocation owners.
- Customer ingress and private administration routes, withdrawal/enable adapters,
  monitoring destination, alert receiver, and incident escalation contact.
- Backup repository identity, independent password/key custody reference,
  backup schedule, retention decision, restore-drill record, and audit custody.
- Customer export and termination procedure, retention/deletion owner, any hold,
  and the date each exception must be reviewed. An unresolved field blocks admission.

References to credentials must point to the approved secret store. Access to the
instance record must not by itself grant data, secret, or backup access.

## Admission sequence

1. **Review suitability.** Confirm the workload fits the measured envelope and
   exact-vector/customer-owned embedding model. Explain the lack of HA, failover,
   shared tenancy, PITR, and contractual uptime/response SLA. Planning objectives
   are not achieved guarantees. Publish the support contact and maintenance process.
2. **Allocate an isolated instance.** Use a new dedicated VM, service account,
   encrypted persistent volume, and backup custody boundary. Never reuse another
   customer's database, policy files, credentials, or backup identity. Keep customer
   ingress withdrawn. Record the actual platform; a template is not installation
   evidence. Follow the [Linux operations kit](../../operations/linux/README.md).
3. **Bind the approved deployment.** Verify the exact artifact and pinned tools,
   configuration, rollback target, and independent release authorization using
   [deployment](deployment.md) and [release evidence](release-evidence.md).
   Scope approval is not candidate promotion approval. Do not bypass a failing gate
   to admit an MVP customer.
4. **Issue least-privilege identities.** Use distinct customer, operations, and
   monitoring identities. Give the customer only the required reader/writer roles
   and bounded quotas, never operator access by default. Transfer private material
   only through the approved secret-delivery mechanism; verify receipt and identity
   through the agreed channel. Record fingerprints, not key material. Exercise
   denied administration and unrelated-instance access, not just a successful query.
   Monitoring currently requires the `operator` role, which also grants query
   mutation and administration; a separate monitoring identity is not a restricted
   monitoring-only role. Protect and review that credential accordingly.
5. **Prove the private service.** Check local configuration, authenticated readiness,
   independently specified query smoke, wrong/untrusted identity rejection, durable
   policy generation, monitoring authentication, and rejection of excluded spatial
   operations. Confirm data and audit paths belong to this instance. Preserve
   command/result references without embedding customer contents.
6. **Prove operations before traffic.** Deliver an alert to the real receiver and
   confirm acknowledgement. Install and exercise the consistent-backup schedule,
   verified off-host upload, backup freshness alert, isolated restore, and required
   audit/security-state custody. Verify the restored store identity and current
   revocations. Data backup alone does not restore security state. Follow
   [backup/restore](backup-restore.md) and [audit custody](audit-custody.md).
7. **Admit deliberately.** Obtain the instance owner's go/no-go against retained
   checks, enable only the approved customer ingress, and repeat customer-side
   readiness/query and permission checks. Give the customer the endpoint, trust
   configuration, supported limits, support contact, maintenance expectations,
   and export/termination process. Record admission time and accountable operator.

If a gate fails, keep ingress withdrawn and retain the failed check. Do not label
the instance active, count a failed upload as backup freshness, or automatically
retry uncertain mutations. Use the relevant incident/reconciliation procedure.

## Active operation and change

Monitor capacity, storage, identity expiry, backup freshness, and audit/telemetry
health. Route failures to the recorded operations owner. Rotation and revocation
must include established-session checks and durable policy state; see
[security](security.md). Upgrades must use the approved withdrawal, drain,
activation, readiness, smoke, and rollback flow. Updating a configuration, image,
artifact, principal, or custody destination requires updating the instance record
and repeating affected checks. Do not silently change the supported envelope.

## Suspension and termination

Suspension and deletion are separate actions. A billing or support event is not
authority to destroy data. Obtain an authenticated, instance-specific request and
record the owner, exact resource identities, and requested operation.

1. Withdraw customer ingress and revoke the selected customer principals through
   the authenticated, generation-checked policy interface. Retain operational
   access needed for the approved procedure. Verify rejection on new and existing
   sessions and record the resulting durable policy generation.
2. Drain admitted work and reconcile uncertain outcomes. Do not assume withdrawal
   alone terminated existing connections. Stop or retain the service according to
   the approved suspension/termination decision; do not automatically reopen it.
3. If requested and authorized, produce an independently verified data backup/export
   with its store identity and manifest digest. Agree on format, transfer channel,
   recipient verification, and confirmation of receipt. A Moirai backup is not a
   promise of a portable CSV export. Do not attach exports to ordinary support logs.
4. Inventory primary volumes, local backups, remote snapshots, replicas maintained
   by the infrastructure provider, audit custody, secret material, and retained
   evidence. Apply the recorded retention/hold decision. Ambiguous ownership,
   customer disputes, or an unresolved hold stop deletion and require owner review.
5. Obtain explicit approval for the exact deletion targets and irreversibility.
   Execute the provider/backend-specific reviewed procedure; the custody helper
   intentionally does not prune or forget snapshots. Never substitute a broad
   filesystem deletion or reuse credentials/volumes for a different customer.
6. Verify actual deletion or retained-until dates for each target, revoke obsolete
   credentials, remove active routing, and record completion and residual custody.
   Do not claim immediate secure erasure merely because a VM, file, or key was
   deleted. Communicate the verified outcome and any remaining retention accurately.

## Acceptance exercise

An independent operator must exercise this lifecycle using synthetic data in the
declared environment before customer admission: onboard two isolated instances,
prove cross-instance rejection, deliver an alert, restore one verified backup,
rotate/revoke credentials, upgrade and roll back, suspend access, export, and
terminate one instance without affecting the other. Retain exact artifact and
configuration identities, timestamps, checks, outcomes, and reviewer references.
This document is a procedure, not evidence that the exercise has passed. Its
results belong in the R8.1 operator evidence and R8.2 bundle under the
[completion checklist](completion-checklist.md).
