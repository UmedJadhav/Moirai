# Upgrade and downgrade guide

Stored data, server configuration, network protocol, and the executable have
independent compatibility contracts. An upgrade is approved only when each
contract is compatible with the target artifact.

## Preflight

Before changing an installed artifact:

1. Record the current release digest, configuration version, stored-format
   identifiers, database identity, backup manifest, and rollback candidate.
2. Verify an immutable backup and restore it into an isolated absent directory.
3. Run normal recovery and whole-store validation on the restored copy.
4. Validate the target configuration without opening the production listener
   or database.
5. Confirm the target artifact explicitly reads every stored identifier present
   in the recovery set.
6. Confirm rollback compatibility. If the prior artifact cannot read data the
   target may write, rollback after activation requires restoring the verified
   backup rather than selecting the older binary against newer data.

## Configuration migration

Configuration 4 is the current managed target. Migrate older readable schemas
using [configuration-compatibility.md](configuration-compatibility.md). Unknown,
retired, and future versions are rejected without storage or listener side
effects. Secrets remain indirect and are never copied into evidence records.

## Stored-format upgrade

The current WAL, snapshot, state, identity, and backup-manifest identifiers are
all 1. When a later readable format is introduced, upgrade by:

1. Draining the service and acquiring exclusive database ownership.
2. Validating the complete source recovery set without mutation.
3. Recording its logical state digest.
4. Writing the target recovery set into a separate directory on the same
   qualified filesystem.
5. Synchronizing every file and the directory.
6. Reopening through normal recovery, validating the whole store, and comparing
   the logical digest.
7. Publishing the target directory atomically while retaining the source and
   verified backup through the rollback window.

An interrupted upgrade must leave either the complete source or complete target
available. A mixture is never accepted as a database.

## Deployment and rollback

Use the create-only release workflow in [deployment.md](deployment.md). It
serializes installation, verifies bundle hashes and stored compatibility,
installs a versioned directory, switches `current` atomically, and runs bounded
readiness, smoke, and traffic hooks. Preserve its result manifest.

Rollback follows [rollback.md](rollback.md). Drain first, verify the prior
artifact and configuration, and check stored compatibility before switching.
Never bypass a compatibility refusal. Restore the pre-upgrade backup when a
newer stored format has already been published.

## Required evidence

Retain preflight output, source and target digests, backup verification, restore
and validation results, configuration migration review, deployment result,
smoke result, rollback exercise, start and finish times, environment identity,
and exact artifact hashes. A fixture test alone does not qualify an operational
upgrade.
