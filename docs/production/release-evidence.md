# Release evidence bundles

`scripts/evidence/evidence.py` creates a canonical, create-only manifest that binds retained qualification output to one source commit, one release artifact, and one named environment. Validation proves the bundle is internally consistent and that its referenced bytes still match; it does not declare a release production-ready.

## Inputs

Run the tool from a clean Git checkout. Keep the generated bundle outside that checkout so the output itself does not make the repository dirty.

The authoritative catalog is `scripts/evidence/readiness-catalog.json`. It lists
every readiness work item exactly once, preserves its current checklist status,
and names `R8.3` as the promotion item. The qualification bundle retains the
complete catalog but accepts evidence records only for `R0.1` through `R8.2`.
Evidence for `R8.3` belongs only in the separate promotion envelope described
below. This boundary lets the final decision bind the already finalized
qualification-bundle digest instead of requiring a document to contain its own
digest. Validation rejects a reduced or altered mapping and rejects an `R8.3`
qualification record. The command-line tool accepts only that repository file,
with its exact `R0.1` through `R8.3` membership; a copied, caller-selected, or
reduced catalog is not an authority boundary. An `active` status means required
retained evidence and approval are not complete. A `decision_required` status
is the only status eligible for an explicitly approved capability exclusion.

The evidence root contains one `*.evidence.json` record per qualification work
item and the retained outputs referenced by those records:

```json
{
  "work_item_id": "REL.1",
  "commit": "0123456789abcdef0123456789abcdef01234567",
  "artifact_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "environment": "qualification-linux-amd64",
  "procedure": "python3 qualification/check.py --strict",
  "started_at_utc": "2026-09-21T10:15:30Z",
  "finished_at_utc": "2026-09-21T10:16:30Z",
  "result": "passed",
  "retained_output": {
    "path": "REL.1.log",
    "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  }
}
```

Record the procedure exactly as executed. Start and finish must be UTC, start
must not follow finish, and finish must not be in the future at collection or
validation time. `result` is one of `passed`, `failed`, or `inconclusive`;
failed and inconclusive observations remain valid evidence and are never
converted into a success claim. Retained paths must be lexically canonical
relative POSIX paths beneath the evidence root. Symlinks, traversal, missing
files, and digest mismatches are rejected.

## Generate

```sh
python3 scripts/evidence/evidence.py generate \
  --repository /clean/moirai-checkout \
  --artifact /release/moirai-release.tar.gz \
  --environment qualification-linux-amd64 \
  --readiness scripts/evidence/readiness-catalog.json \
  --evidence-root /qualification/retained \
  --output /qualification/bundles/release-evidence.json
```

The tool obtains the full commit from `git`, computes artifact and retained-output SHA-256 integrity digests, and verifies complete one-to-one work-item coverage. It writes and synchronizes one temporary canonical envelope containing the manifest and its integrity digest, then publishes the envelope with an atomic hard link that fails if the destination exists. The temporary name is removed and the parent directory is synchronized before success is reported. Preserve the bundle file and retained-output tree together in write-protected storage.

If a failure occurs after linking but before durable publication is confirmed, the tool removes the destination only after verifying that it is the same inode it published and synchronizes the cleanup. If safe removal cannot be confirmed, it reports an indeterminate publication outcome and an operator must inspect the destination; it never overwrites or removes an inode it cannot identify.

## Validate

```sh
python3 scripts/evidence/evidence.py validate \
  --repository /clean/moirai-checkout \
  --artifact /release/moirai-release.tar.gz \
  --readiness scripts/evidence/readiness-catalog.json \
  --evidence-root /qualification/retained \
  --bundle /qualification/bundles/release-evidence.json
```

Validation fails closed on an unknown or missing field, boolean or unsupported schema version, duplicate or unknown work-item ID, incomplete category or item coverage, catalog disagreement, dirty checkout, commit disagreement, noncanonical manifest, unsafe path, symlink, size/count limit, invalid time interval, or integrity-checksum mismatch. SHA-256 detects byte changes; it does not establish producer identity or custody. A successful validation means only that the supplied bytes are internally consistent and bound to the supplied checkout and artifact. Release approval remains a separate human-controlled decision.

JSON documents, nesting depth, manifests, artifacts, retained outputs, directory entries, records, paths, and strings have fixed ceilings enforced before or during reads. Regular files are opened with no-follow descriptors where the host provides `O_NOFOLLOW`; retained paths are traversed relative to an already-open root directory. On platforms without equivalent kernel support, or against a malicious process running as the same account, local path replacement cannot be eliminated completely. Collect and validate from an immutable checkout and immutable artifact. The tool brackets each Git status check with matching `HEAD` reads and rechecks repository state before publication or successful validation, but those operations are not one atomic filesystem snapshot.

## Promotion envelope

`scripts/evidence/promotion.py` validates a human-supplied decision and publishes
a canonical create-only envelope for `R8.3`. It never chooses an outcome,
creates an approval, selects an approver, or converts a qualification result.
The supplied decision is the authoritative human input; the tool only checks
its schema, identities, evidence bindings, and release rules.

The decision and its separate authenticated human approval record bind:

- the exact source commit, artifact digest, environment, finalized
  qualification-bundle digest, and promotion item;
- one closure for every `R0.1` through `R8.2` item and one decision for each of
  the thirteen release-blocking gates;
- the canonical digest and result of each qualification record;
- explicit supported-envelope exclusions and their approver;
- every accepted risk, including its owner, impact, mitigation, approver, and
  future UTC expiry;
- retained deployment and rollback evidence for the candidate, plus an
  independently supplied rollback artifact whose bytes match the target
  digest and differ from the release candidate; and
- a preparer and one or more distinct approvers.

The human approval record is canonical JSON supplied by the release authority.
It carries the candidate identity, qualification-bundle digest, decision,
preparer, approvers, decision time, and authentication method, reference,
verifier, and verification time. Its `decision_authorization_sha256` is the
SHA-256 digest of the canonical complete promotion-decision object with only
`approval_record_sha256` omitted. The authorized bytes therefore include the
candidate and bundle identity, promotion item, outcome, preparer, approvers,
decision time, every closure and gate, exclusions, every accepted-risk field,
deployment evidence, and rollback evidence and target. Omitting the approval
record digest is the sole non-circular boundary: the final decision binds the
canonical approval-record digest, while the approval record binds the complete
decision core. Reusing an unchanged approval after changing any decision-core
field is rejected. The tool also verifies snapshot continuity; it cannot create
a human authorization or authenticate one without the organization's external
authentication process.

Gate evidence membership is fixed, not caller-selected:

- `supported_envelope`: `R0.1`, `R0.2`, `R0.3`
- `whole_store_correctness`: `R1.1`, `R1.2`, `R1.3`
- `durability_recovery_lifecycle`: `R2.1` through `R2.5`
- `concurrency_overload_endurance`: `R5.1` through `R5.3`
- `network_security`: `R3.1` through `R3.4`
- `observability_operations`: `R4.1` through `R4.3`
- `performance_capacity`: `R6.1`, `R6.2`
- `spatial_capability`: `R6.3`
- `compatibility_platform`: `R0.3`, `R2.5`, `R3.2`, `R7.1`
- `supply_chain`: `R7.1`, `R7.2`
- `operator_documentation`: `R7.3`, `R8.1`
- `accepted_risks` and `readiness_review`: `R8.2`

An `approved` decision is valid only when every closure is qualified or
explicitly excluded, every referenced qualification record passed, every gate
passed, every risk is referenced and unexpired, and all identities agree. A
`rejected` decision may retain non-passing gates, but validation never reports
it as approval. Exclusion approval and risk approval must come from a named
release approver. An exclusion is permitted only for a `decision_required`
catalog item and must bind that item's retained record, at least one accepted
risk, and a named release approver. Qualification finish, closure, decision,
and validation times must be ordered. Unknown, duplicate, missing, oversized,
noncanonical, deeply nested, or symbolic-link inputs fail closed.

Prepare the decision as canonical JSON, then publish its envelope:

```sh
python3 scripts/evidence/promotion.py generate \
  --repository /clean/moirai-checkout \
  --artifact /release/moirai-release.tar.gz \
  --readiness scripts/evidence/readiness-catalog.json \
  --evidence-root /qualification/retained \
  --bundle /qualification/bundles/release-evidence.json \
  --approval-record /qualification/review/authenticated-approval.json \
  --rollback-artifact /release/last-known-good.tar.gz \
  --decision /qualification/review/promotion-decision.json \
  --output /qualification/bundles/promotion-envelope.json
```

Independently validate the retained envelope against the same immutable inputs:

```sh
python3 scripts/evidence/promotion.py validate \
  --repository /clean/moirai-checkout \
  --artifact /release/moirai-release.tar.gz \
  --readiness scripts/evidence/readiness-catalog.json \
  --evidence-root /qualification/retained \
  --bundle /qualification/bundles/release-evidence.json \
  --approval-record /qualification/review/authenticated-approval.json \
  --rollback-artifact /release/last-known-good.tar.gz \
  --promotion /qualification/bundles/promotion-envelope.json
```

Promotion inputs and the output parent are opened by descriptor-relative,
no-follow traversal; every ancestor in each supplied path must be a real
directory rather than a symbolic link. The tool revalidates the complete
qualification bundle and rechecks the repository, catalog, candidate artifact,
rollback artifact, approval record, and relevant directory identities at the
final validation boundary. Generation repeats those checks after the envelope
has been linked and synchronized, then reopens the published envelope and
confirms its identity, size, and digest. Independent validation rechecks the
envelope after validating every other bound input.

The output is synchronized, owner-read-only, and published without overwrite.
A failure before publication leaves no final envelope unless temporary cleanup
also fails. A failure after linking, or an inability to confirm final directory
synchronization, is reported as `PromotionPublicationUncertain` and may leave
the complete envelope in place. The same typed outcome is returned when a bound
input changes during publication. The linked output's identity, size, and
content digest are checked before and after parent-directory synchronization
and again after the input revalidation. Inspect the authorized output directory
and its custody history before retrying; never overwrite an existing envelope.

The envelope proves that the supplied decision and authenticated approval
record are internally consistent with the retained candidate evidence. It does
not replace independent review or the external system that authenticates the
approval record. Retain the approval record, both candidate and rollback
artifacts, qualification bundle, evidence tree, and envelope together under the
release retention policy.
