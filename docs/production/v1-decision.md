# V1 product and operations decision

Decision date: 2026-09-28. Source: explicit project-owner approval. This records product direction and operational responsibility;
it is not an authenticated candidate promotion record.

## Approved direction

- Target customer: an invite-only SaaS customer with a small, bounded retrieval
  or knowledge workload. Keep the database core independently usable as OSS.
- One customer per dedicated Linux x86-64 VM and persistent encrypted volume;
  one server process and database, a single active writer, and `Sync` durability.
- Initial qualification targets ext4 and one pinned Linux image. XFS remains an
  additional qualification target, not an automatically qualified platform.
- Support relational, graph, unified, and exact vector queries within measured
  capacity. Embedding generation remains customer-owned.
- Spatial queries and approximate service queries are excluded from supported
  SaaS V1. Configuration 5 with `"service_profile": "saas_v1"` enforces spatial
  rejection, including nested explanations. Candidate-specific exclusion
  evidence is still required before launch; the default OSS profile is not
  the SaaS deployment profile.
- No replication, automatic failover, shared database tenancy, point-in-time
  recovery, or unrestricted scale claim.
- Support is best effort through a published asynchronous channel, with no
  contractual response time, uptime SLA, service credits, or staffed 24-hour
  support promise. The owner must publish the actual contact before onboarding.
- Availability of 99.5%, disaster RPO of 24 hours, and restored-service RTO of
  60 minutes are planning targets to measure, not achieved customer promises.
  Existing stricter technical qualification objectives remain in force until
  their documents, machine contracts, and tests are deliberately revised
  together. Low support commitments do not waive integrity or security gates.

## Responsibility and approval boundary

The project owner accepts responsibility for infrastructure, backup custody,
monitoring, incident response, restoration, and upgrades. The security design
direction is approved: isolated instances, encrypted storage and backups,
configuration 5 mutual TLS, least privilege, revocation, protected audit custody,
and private operational interfaces. No enumerated residual risk with an owner,
mitigation, and expiry was supplied, so no specific risk acceptance is recorded.

The independent promotion flow is approved. A distinct human approver must
still be named and authenticate a decision over the actual candidate, bundle,
deployment, and rollback artifact. No artifact digest or independent identity
was supplied in the scope approval. Do not synthesize these values or reuse the
scope approval as candidate authorization.

## Selected operations stack

Use systemd and journald for supervision and terminal diagnostics, Prometheus
and node_exporter for metrics, Alertmanager for notifications, optional Grafana
for visualization, and restic for encrypted off-host backup custody. Reuse the
repository deployment and rollback coordinator and `moirai-admin` validation.
The [Linux operations kit](../../operations/linux/README.md) supplies initial
configuration, backup custody and restore-drill tooling, and installation and
incident procedures. Pin actual package versions in the site inventory and
retain configuration checks and drill results for the candidate.

Provisioning VMs, storage, firewall rules, certificates, repository credentials,
alert destinations, and customer management remains site work. No cloud account,
server inventory, credentials, or notification endpoint has been supplied.
No infrastructure or externally visible deployment is implied by this record.

## Launch acceptance

Demonstrate off-host restoration, certificate revocation, notification delivery,
service recovery, capacity limits, and deployment/rollback on the selected Linux
image. Enforce capability exclusions. Complete the qualification bundle and
obtain independent candidate approval under [release-evidence.md](release-evidence.md).
Track all remaining requirements in [completion-checklist.md](completion-checklist.md).
