# Configuration compatibility and retirement policy

The server accepts configuration versions 1 through 5. Version 5 is the current
write target. Versions 1 through 4 remain readable so operators can make a
controlled migration; they should not be used for newly managed configuration.
Version 0 is retired, and versions 6 and greater are treated as future versions.

Version 5 also accepts the optional `service_profile` field: `oss` (the legacy
default) or `saas_v1`. SaaS installations must explicitly select `saas_v1`, which
rejects spatial queries, including nested explanations, before query storage
access. It returns the existing `permission_denied` protocol status even for an
operator; changing principal roles cannot enable the excluded capability.
Unknown values, null, and use of this field in older schemas are rejected.
Profile changes require a reviewed configuration deployment and process restart;
identity reload does not change capabilities. Older binaries that do not know
this field reject it, so retain a compatible configuration with rollback artifacts.
Do not remove the field to make a SaaS rollback start: that restores the OSS
capability set. Profile selection is not a platform or capacity qualification.

| Version | Decoder state | Required action |
| --- | --- | --- |
| 0 | Retired | Replace it with a supported configuration before startup. |
| 1 | Readable | Migrate to version 5 and configure transport security, authorization, audit storage, and monitoring. |
| 2 | Readable | Migrate to version 5 and configure authorization, audit storage, and monitoring. |
| 3 | Readable | Migrate to version 5 and configure audit storage and monitoring. |
| 4 | Readable | Migrate to version 5 and configure monitoring. |
| 5 | Current | Keep the configuration under normal change control. |
| 6 and greater | Future | Use a server release whose decoder explicitly supports the version. |

The machine-readable policy is
`crates/server/tests/fixtures/configuration-retirement-policy.json`. Its fixture,
every configuration example, and every migration target are pinned in
`crates/server/tests/fixtures/SHA256SUMS`. Tests require the manifest to cover the
complete fixture directory, validate the policy with a closed schema, and compare
the declared semantic projection of each readable version with its version 5
target. The projection preserves settings shared by both schemas and explicitly
classifies the operator identity and monitoring boundary as required additions.

## Migration procedure

1. Inventory every deployed configuration and record its version, owner, and
   rollback artifact. Do not place secret values in the inventory.
2. Validate the source document with the server's strict decoder. Unknown fields,
   duplicate fields, missing fields, retired versions, and future versions are
   errors; do not silently discard them.
3. Copy the source's preserved settings into a version 5 document. Add the
   security and monitoring controls named in the table rather than inventing
   implicit defaults. The resulting authorization policy must contain at least
   one operator permitted to scrape the monitoring endpoint.
4. Resolve paths relative to the configuration file, supply secrets through the
   configured secret provider, and validate the candidate without opening a
   production listener or production data directory.
5. Compare the candidate against the semantic fields declared in the policy.
   The checked-in fixtures demonstrate the comparison, but they do not replace an
   operator review of deployment-specific values.
6. Deploy through the normal reviewed change process. Retain the prior server
   artifact and configuration until the rollback window closes.

The decoder reads and validates the version before constructing the effective
configuration. Retired and future fixtures must return the stable typed
`unsupported_version` classification without creating database, identity, or
audit paths. This behavior is covered by an integration test.

## Retirement window

A readable version may be proposed for retirement only after both minimums in
the policy have elapsed: 180 days of operator notice and two supported releases.
Elapsed time alone is insufficient. The proposal must also record all required
evidence named by the policy:

- passing migration-equivalence checks;
- reviewed usage inventory;
- published operator notice;
- a verified rollback procedure; and
- approval from service, security, and operations owners.

After those records exist, update the decoder support, policy, fixtures, hashes,
tests, and operator documentation in one reviewed change. A version is not
retired merely because it is old or absent from a local sample.

The repository tests establish decoder behavior and fixture consistency only.
They do not claim fleet inventory, notice delivery, rollback exercise results,
owner approval, or qualification of a particular deployment. Those records must
be produced and retained by the operating organization before a retirement
decision is approved.
