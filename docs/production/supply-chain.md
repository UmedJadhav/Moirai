# Dependency and release-artifact controls

This document defines the repository-enforced dependency and release-artifact
controls. It also distinguishes those controls from hosting and qualification
evidence that cannot be established by committed files alone.

The repository controls are active, but the project is not production-ready.
No workflow file proves that a hosting administrator made a job merge-blocking,
that a workflow has run on the intended release commit, or that an artifact was
rebuilt and compared on an independent clean host.

## Dependency policy

[`deny.toml`](../../deny.toml) is evaluated for the declared Linux x86-64
release target with every feature enabled. The policy:

- rejects every advisory unless a reviewed, explicit exception is added;
- accepts only the listed SPDX licenses and checks development dependencies;
- permits registry dependencies only from the crates.io registry and rejects
  unknown Git sources;
- rejects wildcard dependency versions and unreviewed duplicate versions;
- rejects `openssl` and `openssl-sys` because the supported transport uses
  rustls; and
- requires direct dependencies shared across workspace members to use the
  workspace dependency declaration.

The only shipped duplicate exception is `getrandom 0.2.17`, which is required
by `ring`; application code uses the newer major line. The exception names the
exact version. An upgrade that removes it produces an unused-exception warning,
and a new duplicate remains denied.

The `dependency-policy` CI job runs cargo-deny `0.20.2` through an action pinned
to the immutable `v2.1.1` commit. Its advisory, ban, license, and source checks
all fail the job on a policy violation. There are no advisory or license
exceptions at the time this document was written.

The strict advisory, ban, license, and source checks pass locally for the
current locked dependency graph with cargo-deny `0.20.2`. Internal package
dependencies and shared direct dependencies use centralized workspace
declarations, and PEM parsing uses `rustls-pki-types`; no policy
exception was added for those repairs. This local result does not replace a
green dependency-policy workflow run for the candidate commit.

Dependabot is configured to propose Cargo and GitHub Actions updates every
Monday. Update proposals must pass the complete CI set. The schedule is a
discovery mechanism, not evidence that an update was reviewed or deployed.
Advisory remediation follows the security-response objectives in
[`objectives.md`](objectives.md); any temporary acceptance must identify the
advisory, affected artifact, owner, mitigation, approval, and expiry in the
release evidence.

Run the policy locally with the pinned tool release:

```sh
cargo install --locked --version 0.20.2 cargo-deny
cargo deny check advisories bans licenses sources
```

The advisory check updates the RustSec database and therefore requires network
access. An offline result is not current advisory evidence.

## Continuous-integration gates

The CI workflow has separate jobs for:

- formatting;
- strict Clippy across the complete workspace, all targets, and all features;
- complete workspace tests on Rust `1.85.0` and current stable Rust;
- rustdoc with warnings denied;
- stored-data, backup, protocol, and configuration fixture verification;
- a fixed-seed generated-state smoke run;
- dependency policy; and
- release bundle construction and local verification.

All external actions are pinned to immutable commits with their reviewed release
tags recorded in comments. Rust toolchains are installed directly: the minimum
toolchain is exact, while `stable` intentionally tracks the current supported
compiler.

The excluded `fuzz/` package contains runnable libFuzzer targets and CI defines
a bounded smoke job on a pinned nightly toolchain and pinned `cargo-fuzz`
version. A scheduled campaign retains generated corpora and crash artifacts for
30 days. These definitions do not by themselves satisfy R5.1 or R7.1: a hosted
green smoke result, retained scheduled artifacts, and protected-check evidence
still have to be attached to the candidate commit.

Repository configuration does not control branch protection. Before promotion,
an administrator must require every applicable job, demonstrate with a
deliberately failing change that each one blocks merge, and retain the settings
and run links. Scheduled jobs cannot be merge requirements and need separate
retained evidence.

## Release bundle

`scripts/release/build-bundle.sh` builds on Linux from a clean worktree and
accepts only `x86_64-unknown-linux-gnu`. It uses the locked dependency graph and
the release profile, fixes locale and time inputs, derives timestamps from the
source commit, and creates a deterministically ordered archive containing:

- `moirai-server`;
- `moirai-admin`; and
- the exact nine-file `operations/linux` kit (two Python utilities, their README,
  three systemd units, and three monitoring configuration templates).

The operations files are first-party source covered by the archive digest and
attestation. They use Python's standard library; Python, systemd, Prometheus,
Alertmanager, node_exporter, and restic remain site-provisioned dependencies.
Retain their pinned versions in the deployment inventory and qualify their
integration separately. The two Rust CycloneDX documents do not describe those
external runtimes. Legacy binaries-only archives remain verifiable for controlled
rollback; new builds always include the complete operations kit.

The script generates separate CycloneDX 1.5 JSON bills of materials for the
server and administrative command with cargo-cyclonedx `0.5.9`. Generation runs
against a temporary `git archive` of the exact commit, so generated files never
enter crate source directories. The output also contains:

- `BUILD-METADATA.json`, recording the commit, target, timestamp, tool versions,
  and subject digests;
- `SHA256SUMS`, covering the archive, both bills of materials, and build
  metadata; and
- the two component bills of materials.

Run the same construction locally on a Linux x86-64 host:

```sh
cargo install --locked --version 0.5.9 cargo-cyclonedx
bash scripts/release/build-bundle.sh dist
bash scripts/release/verify-bundle.sh dist
```

The verifier rejects malformed or unsafe checksum entries, missing or extra
top-level release subjects, checksum or metadata disagreement, an unexpected
target, malformed bills of materials, and unexpected archive entries. Archive
validation requires the named root and `bin` directories plus exactly two
non-empty regular, non-link binaries. Every entry must be owned by uid and gid
zero, have the recorded build timestamp, and use mode `0755`; links, FIFOs,
devices, duplicates, and additional paths are rejected. Set
`EXPECTED_GIT_COMMIT` to require a particular commit:

```sh
EXPECTED_GIT_COMMIT="$(git rev-parse HEAD)" \
  bash scripts/release/verify-bundle.sh dist
```

These checks establish internal consistency. They do not independently prove
that every declared license is legally suitable, that a bill of materials is
semantically complete, or that two compiler invocations produce identical
binaries.

## Clean-build comparison evidence

`scripts/release/compare_bundles.py` compares two separately produced release
bundle directories. The inputs must resolve to different device-and-inode
identities. The tool runs the existing complete bundle verifier against each
input between two independent bounded snapshots, then snapshots both inputs
again after both verifications. Each snapshot uses no-follow reads and records
directory and file identities as well as content digests; any identity or byte
change through the complete verification interval fails the comparison. The
tool requires both bundles to name the same version, commit, target, and source
timestamp, and compares all four checksummed subjects, including build
metadata. Archive and bill-of-material subjects are hashed as streams rather
than retained in memory. Verifier subprocess output is discarded and its
runtime is bounded, so an untrusted diagnostic stream cannot exhaust memory.
The comparator resolves its own source path once and uses that exact directory
for verifier execution and verifier-source hashing. The shell verifier derives
the repository root from its own script directory, not from the caller's
working directory. Each bundle argument is resolved once against the caller's
working directory, rejects a symbolic-link final component, and the resulting
absolute path is used for every snapshot and verifier invocation.

Run it only after copying the two clean-build outputs into immutable local
directories:

```sh
python3 scripts/release/compare_bundles.py \
  /evidence/build-a/dist \
  /evidence/build-b/dist \
  /evidence/clean-build-comparison.json
```

Containment validation records the resolved output parent's device and inode.
Authorization must open that same identity before either verifier runs, and the
same descriptor is retained through publication. Its path, device, and inode
are checked before the write and after synchronization. The canonical JSON
report uses no-overwrite publication and read-only owner permissions;
replacement or an unconfirmed final synchronization is reported as uncertain
rather than as success. It records the common candidate identity, both build
tool descriptions and checksum-manifest digests, both SHA-256 values for every
subject, and SHA-256 identities for the exact comparator, bundle-verifier, and
archive-verifier source files used by the run.

Exit status `0` means every subject matched and a complete `matched` report was
confirmed. Exit status `1` means subject bytes differed and a complete
`different` report was confirmed for investigation. Invalid, unsafe,
unverifiable, incomparable, encoding, subprocess, or pre-publication filesystem
failures return status `2` without a final report. A post-link synchronization,
unlink, cleanup, or parent-identity failure also returns status `2`, but may
leave a complete report and an invocation-owned temporary name. Inspect the
authorized parent and its custody history before retrying; never treat status
`2` as permission to overwrite or discard either artifact.

Malformed JSON nesting, unsupported integer encodings, and invalid filesystem
path encodings are normalized to status `2`; they do not escape as an uncaught
interpreter error.

Deterministic tests inject report write, file synchronization, permission,
link, unlink, parent synchronization, and temporary-cleanup failures. They
prove that pre-publication failures leave no final report unless cleanup itself
fails, that an existing or concurrently created destination is preserved, and
that post-link uncertainty preserves the complete evidence bytes.

The comparator does not run either build, prove host independence, inventory
the host operating system, or make mutable directories race-free against a
process running as the same account. Retain each build's clean-host provision
record, operating-system and toolchain inventory, invocation log, and bundle
alongside the comparison. A matching report is evidence of byte-identical
subjects for those two inputs; it is not by itself a reproducible-build or
promotion claim.

## Signed build attestation

The `Release evidence` workflow is available for exact-version tags and manual
runs. Exact-version tags must equal the workspace version with a `v` prefix.
After local bundle verification, the workflow asks GitHub's official attestation
service to sign a statement over every subject in `SHA256SUMS`. The checkout,
upload, and attestation actions are pinned to immutable release commits. The
workflow grants only read access to repository contents plus the identity and
attestation permissions required for that signing step.

The workflow definition is not an attestation. A promotion record must retain a
successful workflow run, its downloaded bundle and attestation, and independent
verification against the expected repository and commit. For example:

```sh
gh attestation verify dist/moirai-0.1.0-x86_64-unknown-linux-gnu.tar.gz \
  --repo "<owner>/<repository>"
```

GitHub-hosted attestation availability depends on repository visibility, account
plan, and hosting product. That availability and the retention policy must be
confirmed before relying on this workflow. A detached artifact signature is not
currently published; the signed statement binds the recorded subject digests.

## Rebuild and promotion evidence still required

Before production promotion, retain all of the following for one exact commit:

1. A green CI run whose minimum/current tests, fixtures, dependency policy, and
   release-artifact jobs are configured as merge requirements.
2. A successful signed-attestation workflow run and an independent verification
   result for the downloaded archive.
3. Two clean Linux x86-64 builds in controlled environments, including complete
   toolchain and operating-system manifests. Retain the canonical comparison
   report, and investigate every difference; deterministic packaging or one
   matching pair alone is not a general reproducible-binary claim.
4. Independent bill-of-material completeness and policy review, including any
   expiring risk acceptance.
5. Artifact retention, access-control, compromise-response, revocation, and
   replacement procedures exercised by an operator.
6. A release-evidence record that maps the verified digests to the remaining
   correctness, recovery, security, endurance, performance, deployment, and
   rollback evidence.
