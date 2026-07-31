#!/usr/bin/env python3
"""Adversarial tests for the final promotion-envelope boundary."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest
from collections.abc import Callable
from unittest import mock


SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "promotion.py"
SPEC = importlib.util.spec_from_file_location("promotion_evidence", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
PROMOTION = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROMOTION)
EVIDENCE = PROMOTION.EVIDENCE


def canonical(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


class PromotionTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(dir="/private/tmp")
        self.root = pathlib.Path(self.temporary.name)
        self.repository = self.root / "repository"
        self.repository.mkdir()
        subprocess.run(["git", "init", "-q", str(self.repository)], check=True)
        (self.repository / "tracked.txt").write_text("release source\n", encoding="utf-8")
        environment = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Promotion Test",
            "GIT_AUTHOR_EMAIL": "promotion@example.invalid",
            "GIT_COMMITTER_NAME": "Promotion Test",
            "GIT_COMMITTER_EMAIL": "promotion@example.invalid",
        }
        subprocess.run(
            ["git", "-C", str(self.repository), "add", "tracked.txt"],
            check=True,
            env=environment,
        )
        subprocess.run(
            ["git", "-C", str(self.repository), "commit", "-q", "-m", "fixture"],
            check=True,
            env=environment,
        )
        self.commit = subprocess.run(
            ["git", "-C", str(self.repository), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        self.artifact = self.root / "release.tar"
        self.artifact.write_bytes(b"release artifact\n")
        self.artifact_digest = hashlib.sha256(self.artifact.read_bytes()).hexdigest()
        self.rollback_artifact = self.root / "rollback.tar"
        self.rollback_artifact.write_bytes(b"independently retained rollback artifact\n")
        self.rollback_digest = hashlib.sha256(
            self.rollback_artifact.read_bytes()
        ).hexdigest()
        self.catalog = self.root / "readiness.json"
        self.catalog.write_bytes(
            EVIDENCE.AUTHORITATIVE_CATALOG.read_bytes()
        )
        self.evidence_root = self.root / "evidence"
        self.evidence_root.mkdir()
        catalog = json.loads(self.catalog.read_text(encoding="utf-8"))
        for item in catalog["work_items"]:
            if item["id"] != catalog["promotion_item_id"]:
                self.write_record(
                    item["id"],
                    f"{item['id'].lower().replace('.', '-')}.out",
                )
        self.bundle = self.root / "qualification.json"
        self.generate_bundle(self.bundle)
        self.approval_record = self.root / "human-approval.json"
        self.write_approval_record(decision_authorization_sha256="0" * 64)
        self.decision_path = self.root / "decision.json"
        self.output = self.root / "promotion.json"
        self.decision = self.make_decision()
        self.authorize_decision()
        self.write_decision()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_record(self, identifier: str, output_name: str, result: str = "passed") -> None:
        output = self.evidence_root / output_name
        output.write_text(f"retained output for {identifier}\n", encoding="utf-8")
        value = {
            "work_item_id": identifier,
            "commit": self.commit,
            "artifact_sha256": self.artifact_digest,
            "environment": "qualification-linux-amd64",
            "procedure": f"qualification/{identifier.lower()}.sh",
            "started_at_utc": "2026-01-01T00:00:00Z",
            "finished_at_utc": "2026-01-01T00:01:00Z",
            "result": result,
            "retained_output": {
                "path": output_name,
                "sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
            },
        }
        (self.evidence_root / f"{identifier}.evidence.json").write_bytes(canonical(value))

    def generate_bundle(self, path: pathlib.Path) -> None:
        EVIDENCE._generate_for_test(
            argparse.Namespace(
                repository=str(self.repository),
                artifact=str(self.artifact),
                environment="qualification-linux-amd64",
                readiness=str(self.catalog),
                evidence_root=str(self.evidence_root),
                output=str(path),
            )
        )

    def bundle_manifest(self, path: pathlib.Path | None = None) -> dict[str, object]:
        return json.loads((path or self.bundle).read_text(encoding="utf-8"))["manifest"]

    def make_decision(self, *, bundle: pathlib.Path | None = None) -> dict[str, object]:
        manifest = self.bundle_manifest(bundle)
        records = {item["work_item_id"]: item for item in manifest["evidence"]}
        closures = []
        for identifier in sorted(records):
            record = records[identifier]
            closures.append(
                {
                    "work_item_id": identifier,
                    "disposition": "qualified",
                    "owner": f"owner-{identifier}",
                    "reviewer": f"reviewer-{identifier}",
                    "closed_at_utc": "2026-01-02T00:00:00Z",
                    "result": record["result"],
                    "evidence_record_sha256": hashlib.sha256(canonical(record)).hexdigest(),
                    "accepted_risk_ids": [],
                    "exclusion": None,
                }
            )
        gates = []
        for identifier, evidence_items in PROMOTION.GATE_WORK_ITEMS.items():
            gates.append(
                {
                    "id": identifier,
                    "result": "passed",
                    "evidence_work_item_ids": sorted(evidence_items),
                    "reviewer": f"gate-reviewer-{identifier}",
                    "accepted_risk_ids": ["RISK.1"] if identifier == "accepted_risks" else [],
                }
            )
        deployment_digest = records["R7.3"]["retained_output"]["sha256"]
        return {
            "schema_version": 1,
            "kind": "moirai-promotion-decision",
            "promotion_item_id": "R8.3",
            "commit": self.commit,
            "artifact_sha256": self.artifact_digest,
            "environment": "qualification-linux-amd64",
            "qualification_bundle_sha256": hashlib.sha256(
                (bundle or self.bundle).read_bytes()
            ).hexdigest(),
            "approval_record_sha256": hashlib.sha256(
                self.approval_record.read_bytes()
            ).hexdigest(),
            "decision": "approved",
            "preparer": "release-preparer",
            "approvers": ["release-approver"],
            "decided_at_utc": "2026-01-03T00:00:00Z",
            "closures": closures,
            "gates": gates,
            "accepted_risks": [
                {
                    "id": "RISK.1",
                    "owner": "risk-owner",
                    "impact": "bounded service interruption",
                    "mitigation": "retain immediate rollback capability",
                    "approver": "release-approver",
                    "expires_at_utc": "2099-01-01T00:00:00Z",
                }
            ],
            "deployment": {
                "candidate_commit": self.commit,
                "candidate_artifact_sha256": self.artifact_digest,
                "work_item_id": "R7.3",
                "retained_output_sha256": deployment_digest,
            },
            "rollback": {
                "candidate_commit": self.commit,
                "candidate_artifact_sha256": self.artifact_digest,
                "target_artifact_sha256": self.rollback_digest,
                "work_item_id": "R7.3",
                "retained_output_sha256": deployment_digest,
            },
        }

    def write_approval_record(
        self,
        *,
        bundle: pathlib.Path | None = None,
        authorized_decision: dict[str, object] | None = None,
        **changes: object,
    ) -> None:
        value: dict[str, object] = {
            "schema_version": 1,
            "kind": "moirai-authenticated-human-approval",
            "commit": self.commit,
            "artifact_sha256": self.artifact_digest,
            "environment": "qualification-linux-amd64",
            "qualification_bundle_sha256": hashlib.sha256(
                (bundle or self.bundle).read_bytes()
            ).hexdigest(),
            "decision": "approved",
            "preparer": "release-preparer",
            "approvers": ["release-approver"],
            "decided_at_utc": "2026-01-03T00:00:00Z",
            "decision_authorization_sha256": (
                PROMOTION._decision_authorization_digest(authorized_decision)
                if authorized_decision is not None
                else "0" * 64
            ),
            "authentication": {
                "method": "organization-signing-service",
                "reference": "approval-record-123",
                "verifier": "approval-verifier",
                "verified_at_utc": "2026-01-03T00:01:00Z",
            },
        }
        if authorized_decision is not None:
            value.update(
                {
                    "decision": authorized_decision["decision"],
                    "preparer": authorized_decision["preparer"],
                    "approvers": authorized_decision["approvers"],
                    "decided_at_utc": authorized_decision["decided_at_utc"],
                }
            )
        value.update(changes)
        self.approval_record.write_bytes(canonical(value))

    def authorize_decision(
        self,
        *,
        bundle: pathlib.Path | None = None,
        **approval_changes: object,
    ) -> None:
        """Authenticate the current decision core without creating a digest cycle."""
        self.write_approval_record(
            bundle=bundle,
            authorized_decision=self.decision,
            **approval_changes,
        )
        self.decision["approval_record_sha256"] = hashlib.sha256(
            self.approval_record.read_bytes()
        ).hexdigest()

    def write_decision(self) -> None:
        self.decision_path.write_bytes(canonical(self.decision))

    def args(self, **changes: object) -> argparse.Namespace:
        values: dict[str, object] = {
            "repository": str(self.repository),
            "artifact": str(self.artifact),
            "readiness": str(self.catalog),
            "evidence_root": str(self.evidence_root),
            "bundle": str(self.bundle),
            "approval_record": str(self.approval_record),
            "rollback_artifact": str(self.rollback_artifact),
            "decision": str(self.decision_path),
            "output": str(self.output),
            "promotion": str(self.output),
        }
        values.update(changes)
        return argparse.Namespace(**values)

    def generate(self) -> dict[str, object]:
        self.authorize_decision()
        self.write_decision()
        return PROMOTION._generate_for_test(self.args())

    def assert_invalid(self, text: str, *, authorize: bool = True) -> None:
        if authorize:
            self.authorize_decision()
        self.write_decision()
        with self.assertRaisesRegex(PROMOTION.PromotionError, text):
            PROMOTION._generate_for_test(self.args())
        self.assertFalse(self.output.exists())

    def assert_approval_replay_rejected(self) -> None:
        """Keep the approval unchanged and prove a modified decision is rejected."""
        self.write_decision()
        with self.assertRaisesRegex(
            PROMOTION.PromotionError,
            "authorized decision payload",
        ):
            PROMOTION._generate_for_test(self.args())
        self.assertFalse(self.output.exists())

    def assert_publication_input_race_is_uncertain(
        self,
        mutate: Callable[[], None],
    ) -> None:
        """Publish completely, mutate one bound input, and require uncertainty."""
        self.authorize_decision()
        self.write_decision()
        real_publish = PROMOTION._publish

        def publish_then_mutate(path: pathlib.Path, data: bytes) -> object:
            publication = real_publish(path, data)
            mutate()
            return publication

        with mock.patch.object(
            PROMOTION,
            "_publish",
            side_effect=publish_then_mutate,
        ):
            with self.assertRaisesRegex(
                PROMOTION.PromotionPublicationUncertain,
                "uncertain",
            ):
                PROMOTION._generate_for_test(self.args())
        self.assertTrue(self.output.exists())

    def test_generate_and_validate_canonical_create_only_envelope(self) -> None:
        generated = self.generate()
        self.assertEqual(generated["decision"], "approved")
        envelope = json.loads(self.output.read_text(encoding="utf-8"))
        self.assertEqual(self.output.read_bytes(), canonical(envelope))
        self.assertEqual(
            envelope["qualification_bundle_sha256"],
            hashlib.sha256(self.bundle.read_bytes()).hexdigest(),
        )
        self.assertEqual(
            PROMOTION._validate_for_test(self.args())["decision"],
            "approved",
        )
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o400)
        with self.assertRaisesRegex(PROMOTION.PromotionError, "already exists"):
            PROMOTION._generate_for_test(self.args())

    def test_exact_closure_and_gate_coverage_is_required(self) -> None:
        self.decision["closures"].pop()
        self.assert_invalid("lack closures")
        self.decision = self.make_decision()
        self.decision["closures"].append(dict(self.decision["closures"][0]))
        self.assert_invalid("duplicate closure")
        self.decision = self.make_decision()
        self.decision["gates"].pop()
        self.assert_invalid("lack decisions")
        self.decision = self.make_decision()
        self.decision["gates"][0]["id"] = "unknown_gate"
        self.assert_invalid("unknown gate")
        self.decision = self.make_decision()
        for gate in self.decision["gates"]:
            gate["evidence_work_item_ids"] = ["R0.1"]
        self.assert_invalid("authoritative mapping")

    def test_approved_decision_rejects_failed_or_inconclusive_evidence(self) -> None:
        for result in ("failed", "inconclusive"):
            self.decision = self.make_decision()
            self.decision["closures"][0]["result"] = result
            self.assert_invalid("result differs")
        self.decision = self.make_decision()
        self.decision["gates"][0]["result"] = "failed"
        self.assert_invalid("non-passing gate")

        self.write_record("R0.1", "contract.out", result="failed")
        failed_bundle = self.root / "failed-qualification.json"
        self.generate_bundle(failed_bundle)
        self.decision = self.make_decision(bundle=failed_bundle)
        self.authorize_decision(bundle=failed_bundle)
        self.write_decision()
        with self.assertRaisesRegex(PROMOTION.PromotionError, "non-passing evidence"):
            PROMOTION._generate_for_test(self.args(bundle=str(failed_bundle)))

    def test_explicit_approved_exclusion_is_valid_and_malformed_exclusion_fails(self) -> None:
        closures = {
            item["work_item_id"]: item for item in self.decision["closures"]
        }
        closure = closures["R6.3"]
        closure["disposition"] = "excluded"
        closure["accepted_risk_ids"] = ["RISK.1"]
        record = next(
            item
            for item in self.bundle_manifest()["evidence"]
            if item["work_item_id"] == "R6.3"
        )
        closure["exclusion"] = {
            "reference": "supported-envelope#excluded-capability",
            "sha256": record["retained_output"]["sha256"],
            "approver": "release-approver",
        }
        self.generate()
        self.assertEqual(
            PROMOTION._validate_for_test(self.args())["decision"],
            "approved",
        )

        self.output.unlink()
        self.decision = self.make_decision()
        closure = next(
            item for item in self.decision["closures"] if item["work_item_id"] == "R6.3"
        )
        closure["disposition"] = "excluded"
        closure["accepted_risk_ids"] = ["RISK.1"]
        self.assert_invalid("must be an object")

        self.decision = self.make_decision()
        closure = next(
            item for item in self.decision["closures"] if item["work_item_id"] == "R6.3"
        )
        closure["disposition"] = "excluded"
        closure["accepted_risk_ids"] = ["RISK.1"]
        closure["exclusion"] = {
            "reference": "supported-envelope#excluded-capability",
            "sha256": "c" * 64,
            "approver": "release-approver",
        }
        self.assert_invalid("exclusion digest differs")

    def test_exclusion_bypasses_are_rejected(self) -> None:
        for identifier in ("R0.1", "R1.1"):
            self.decision = self.make_decision()
            closure = next(
                item
                for item in self.decision["closures"]
                if item["work_item_id"] == identifier
            )
            closure["disposition"] = "excluded"
            closure["accepted_risk_ids"] = ["RISK.1"]
            closure["exclusion"] = {
                "reference": "unsupported exclusion",
                "sha256": next(
                    item["retained_output"]["sha256"]
                    for item in self.bundle_manifest()["evidence"]
                    if item["work_item_id"] == identifier
                ),
                "approver": "release-approver",
            }
            self.assert_invalid("not eligible for exclusion")

        self.decision = self.make_decision()
        closure = next(
            item for item in self.decision["closures"] if item["work_item_id"] == "R6.3"
        )
        closure["disposition"] = "excluded"
        closure["exclusion"] = {
            "reference": "missing risk linkage",
            "sha256": next(
                item["retained_output"]["sha256"]
                for item in self.bundle_manifest()["evidence"]
                if item["work_item_id"] == "R6.3"
            ),
            "approver": "release-approver",
        }
        self.assert_invalid("must reference an accepted risk")

    def test_identity_and_bound_deployment_or_rollback_mismatch_fails(self) -> None:
        mutations = [
            ("commit", "f" * 40, "commit differs"),
            ("artifact_sha256", "f" * 64, "artifact differs"),
            ("environment", "other", "environment differs"),
        ]
        for field, value, message in mutations:
            self.decision = self.make_decision()
            self.decision[field] = value
            self.assert_invalid(message)
        self.decision = self.make_decision()
        self.decision["deployment"]["retained_output_sha256"] = "f" * 64
        self.assert_invalid("differs from R7.3")
        self.decision = self.make_decision()
        self.decision["rollback"]["candidate_commit"] = "f" * 40
        self.assert_invalid("rollback candidate commit differs")
        self.decision = self.make_decision()
        self.decision["rollback"]["target_artifact_sha256"] = "f" * 64
        self.assert_invalid("supplied rollback artifact")

        self.decision = self.make_decision()
        self.write_decision()
        with self.assertRaisesRegex(PROMOTION.PromotionError, "retained independently"):
            PROMOTION._generate_for_test(
                self.args(rollback_artifact=str(self.artifact))
            )

        same_bytes = self.root / "rollback-copy.tar"
        same_bytes.write_bytes(self.artifact.read_bytes())
        with self.assertRaisesRegex(PROMOTION.PromotionError, "differ from"):
            PROMOTION._generate_for_test(
                self.args(rollback_artifact=str(same_bytes))
            )

    def test_preparer_risk_and_expiry_rules_fail_closed(self) -> None:
        self.decision["approvers"] = ["release-preparer"]
        self.assert_invalid("must not be an approver")
        self.decision = self.make_decision()
        self.decision["accepted_risks"][0]["expires_at_utc"] = "2026-01-02T00:00:00Z"
        self.assert_invalid("expired")
        self.decision = self.make_decision()
        self.decision["accepted_risks"].append(dict(self.decision["accepted_risks"][0]))
        self.assert_invalid("duplicate accepted risk")
        self.decision = self.make_decision()
        self.decision["gates"][-2]["accepted_risk_ids"] = []
        self.assert_invalid("not tied")
        self.decision = self.make_decision()
        self.decision["gates"][0]["accepted_risk_ids"] = ["RISK.UNKNOWN"]
        self.assert_invalid("unknown accepted risks")

    def test_temporal_order_is_enforced(self) -> None:
        self.decision["closures"][0]["closed_at_utc"] = "2025-12-31T23:59:00Z"
        self.assert_invalid("closes before qualification finished")
        self.decision = self.make_decision()
        self.decision["closures"][0]["closed_at_utc"] = "2026-01-04T00:00:00Z"
        self.assert_invalid("closes after the decision")

    def test_human_approval_record_is_separately_bound(self) -> None:
        self.decision["approval_record_sha256"] = "f" * 64
        self.assert_invalid("different human approval record", authorize=False)
        self.decision = self.make_decision()
        self.write_approval_record(approvers=["different-approver"])
        self.assert_invalid("different human approval record", authorize=False)

    def test_unchanged_approval_rejects_every_decision_core_mutation(self) -> None:
        mutation_cases = (
            ("closure owner", lambda: self.decision["closures"][0].__setitem__("owner", "other-owner")),
            ("gate reviewer", lambda: self.decision["gates"][0].__setitem__("reviewer", "other-reviewer")),
            ("risk owner", lambda: self.decision["accepted_risks"][0].__setitem__("owner", "other-risk-owner")),
            ("risk impact", lambda: self.decision["accepted_risks"][0].__setitem__("impact", "different impact")),
            ("risk mitigation", lambda: self.decision["accepted_risks"][0].__setitem__("mitigation", "different mitigation")),
        )
        for label, mutate in mutation_cases:
            with self.subTest(label=label):
                self.decision = self.make_decision()
                self.authorize_decision()
                mutate()
                self.assert_approval_replay_rejected()

        self.decision = self.make_decision()
        self.decision["decision"] = "rejected"
        self.authorize_decision()
        self.decision["gates"][0]["result"] = "failed"
        self.assert_approval_replay_rejected()

        self.decision = self.make_decision()
        self.authorize_decision()
        closure = next(
            item for item in self.decision["closures"] if item["work_item_id"] == "R6.3"
        )
        record = next(
            item
            for item in self.bundle_manifest()["evidence"]
            if item["work_item_id"] == "R6.3"
        )
        closure["disposition"] = "excluded"
        closure["accepted_risk_ids"] = ["RISK.1"]
        closure["exclusion"] = {
            "reference": "supported-envelope#excluded-capability",
            "sha256": record["retained_output"]["sha256"],
            "approver": "release-approver",
        }
        self.assert_approval_replay_rejected()

        self.decision = self.make_decision()
        self.authorize_decision()
        self.decision["deployment"]["retained_output_sha256"] = "f" * 64
        self.assert_approval_replay_rejected()

        alternate_rollback = self.root / "alternate-rollback.tar"
        alternate_rollback.write_bytes(b"alternate retained rollback artifact\n")
        self.decision = self.make_decision()
        self.authorize_decision()
        self.decision["rollback"]["target_artifact_sha256"] = hashlib.sha256(
            alternate_rollback.read_bytes()
        ).hexdigest()
        self.write_decision()
        with self.assertRaisesRegex(
            PROMOTION.PromotionError,
            "authorized decision payload",
        ):
            PROMOTION._generate_for_test(
                self.args(rollback_artifact=str(alternate_rollback))
            )
        self.assertFalse(self.output.exists())

    def test_public_entry_point_rejects_caller_catalog(self) -> None:
        self.write_decision()
        with self.assertRaisesRegex(
            PROMOTION.PromotionError,
            "authoritative repository catalog",
        ):
            PROMOTION.generate(self.args())

    def test_rejected_human_decision_is_retained_but_never_reported_as_approved(self) -> None:
        self.write_approval_record(decision="rejected")
        self.decision = self.make_decision()
        self.decision["decision"] = "rejected"
        self.decision["gates"][0]["result"] = "failed"
        generated = self.generate()
        self.assertEqual(generated["decision"], "rejected")
        self.assertEqual(
            PROMOTION._validate_for_test(self.args())["decision"],
            "rejected",
        )

    def test_mutating_or_substituting_bundle_after_review_fails(self) -> None:
        self.generate()
        second = self.root / "qualification-second.json"
        record_path = self.evidence_root / "R0.1.evidence.json"
        record = json.loads(record_path.read_text(encoding="utf-8"))
        output = self.evidence_root / record["retained_output"]["path"]
        output.write_text("different retained output\n", encoding="utf-8")
        record["retained_output"]["sha256"] = hashlib.sha256(
            output.read_bytes()
        ).hexdigest()
        record_path.write_bytes(canonical(record))
        self.generate_bundle(second)
        with self.assertRaisesRegex(PROMOTION.PromotionError, "different qualification bundle"):
            PROMOTION._validate_for_test(self.args(bundle=str(second)))

    def test_decision_mutation_inside_envelope_fails_integrity_check(self) -> None:
        self.generate()
        os.chmod(self.output, 0o600)
        envelope = json.loads(self.output.read_text(encoding="utf-8"))
        envelope["decision"]["preparer"] = "different-preparer"
        self.output.write_bytes(canonical(envelope))
        with self.assertRaisesRegex(PROMOTION.PromotionError, "decision digest mismatch"):
            PROMOTION._validate_for_test(self.args())

    def test_final_recheck_detects_artifact_and_evidence_mutation(self) -> None:
        real_validate = EVIDENCE._validate_for_test
        calls = 0

        def mutate_artifact(arguments: argparse.Namespace) -> dict[str, object]:
            nonlocal calls
            manifest = real_validate(arguments)
            calls += 1
            if calls == 1:
                replacement = self.root / "replacement-artifact"
                replacement.write_bytes(b"replacement\n")
                os.replace(replacement, self.artifact)
            return manifest

        self.write_decision()
        with mock.patch.object(
            EVIDENCE,
            "_validate_for_test",
            side_effect=mutate_artifact,
        ):
            with self.assertRaisesRegex(PROMOTION.PromotionError, "invalid|changed"):
                PROMOTION._generate_for_test(self.args())
        self.assertFalse(self.output.exists())

        self.artifact.write_bytes(b"release artifact\n")
        calls = 0

        def mutate_evidence(arguments: argparse.Namespace) -> dict[str, object]:
            nonlocal calls
            manifest = real_validate(arguments)
            calls += 1
            if calls == 1:
                (self.evidence_root / "r0-1.out").write_text(
                    "mutated after review\n",
                    encoding="utf-8",
                )
            return manifest

        with mock.patch.object(
            EVIDENCE,
            "_validate_for_test",
            side_effect=mutate_evidence,
        ):
            with self.assertRaisesRegex(PROMOTION.PromotionError, "invalid"):
                PROMOTION._generate_for_test(self.args())
        self.assertFalse(self.output.exists())

    def test_final_recheck_detects_approval_mutation_and_validation_race(self) -> None:
        real_validate_decision = PROMOTION.validate_decision

        def mutate_approval(*arguments: object, **keywords: object) -> dict[str, object]:
            validated = real_validate_decision(*arguments, **keywords)
            replacement = self.root / "replacement-approval.json"
            replacement.write_bytes(canonical({"replaced": True}))
            os.replace(replacement, self.approval_record)
            return validated

        self.write_decision()
        with mock.patch.object(
            PROMOTION,
            "validate_decision",
            side_effect=mutate_approval,
        ):
            with self.assertRaisesRegex(PROMOTION.PromotionError, "approval record"):
                PROMOTION._generate_for_test(self.args())
        self.assertFalse(self.output.exists())

        self.write_approval_record()
        self.decision = self.make_decision()
        self.generate()

        def mutate_artifact(*arguments: object, **keywords: object) -> dict[str, object]:
            validated = real_validate_decision(*arguments, **keywords)
            replacement = self.root / "validation-race-artifact"
            replacement.write_bytes(b"replacement during validation\n")
            os.replace(replacement, self.artifact)
            return validated

        with mock.patch.object(
            PROMOTION,
            "validate_decision",
            side_effect=mutate_artifact,
        ):
            with self.assertRaisesRegex(PROMOTION.PromotionError, "invalid|changed"):
                PROMOTION._validate_for_test(self.args())

    def test_postpublication_recheck_detects_retained_evidence_mutation(self) -> None:
        self.assert_publication_input_race_is_uncertain(
            lambda: (self.evidence_root / "r0-1.out").write_text(
                "mutated during publication\n",
                encoding="utf-8",
            )
        )

    def test_postpublication_recheck_detects_approval_mutation(self) -> None:
        def mutate() -> None:
            replacement = self.root / "replacement-approval-during-publication.json"
            replacement.write_bytes(canonical({"replaced": True}))
            os.replace(replacement, self.approval_record)

        self.assert_publication_input_race_is_uncertain(mutate)

    def test_postpublication_recheck_detects_rollback_mutation(self) -> None:
        def mutate() -> None:
            replacement = self.root / "replacement-rollback-during-publication.tar"
            replacement.write_bytes(b"replacement rollback artifact\n")
            os.replace(replacement, self.rollback_artifact)

        self.assert_publication_input_race_is_uncertain(mutate)

    def test_validation_rechecks_envelope_after_bound_inputs(self) -> None:
        self.generate()
        real_recheck = PROMOTION._recheck_bound_inputs

        def recheck_then_mutate(*arguments: object, **keywords: object) -> None:
            real_recheck(*arguments, **keywords)
            os.chmod(self.output, 0o600)
            envelope = json.loads(self.output.read_text(encoding="utf-8"))
            envelope["decision_sha256"] = "f" * 64
            self.output.write_bytes(canonical(envelope))

        with mock.patch.object(
            PROMOTION,
            "_recheck_bound_inputs",
            side_effect=recheck_then_mutate,
        ):
            with self.assertRaisesRegex(PROMOTION.PromotionError, "promotion envelope"):
                PROMOTION._validate_for_test(self.args())

    def test_unknown_duplicate_noncanonical_deep_and_symlink_inputs_fail(self) -> None:
        self.decision["unknown"] = True
        self.assert_invalid("fields differ")
        self.decision = self.make_decision()
        self.write_decision()
        text = self.decision_path.read_text(encoding="utf-8")
        self.decision_path.write_text(
            text.replace(
                '{"accepted_risks":',
                '{"kind":"duplicate","accepted_risks":',
                1,
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(PROMOTION.PromotionError, "duplicate"):
            PROMOTION._generate_for_test(self.args())
        self.decision_path.write_text(
            json.dumps(self.make_decision(), indent=2) + "\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(PROMOTION.PromotionError, "not canonical"):
            PROMOTION._generate_for_test(self.args())
        self.decision_path.write_text("[" * 70 + "0" + "]" * 70, encoding="utf-8")
        with self.assertRaisesRegex(PROMOTION.PromotionError, "nesting"):
            PROMOTION._generate_for_test(self.args())
        self.decision_path.unlink()
        self.decision_path.symlink_to(self.catalog)
        with self.assertRaisesRegex(PROMOTION.PromotionError, "symbolic links"):
            PROMOTION._generate_for_test(self.args())

    def test_symbolic_link_ancestors_are_rejected(self) -> None:
        linked_root = self.root / "linked-root"
        linked_root.symlink_to(self.root, target_is_directory=True)
        self.write_decision()
        with self.assertRaisesRegex(PROMOTION.PromotionError, "symbolic links"):
            PROMOTION._generate_for_test(
                self.args(decision=str(linked_root / self.decision_path.name))
            )


class PublicationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(dir="/private/tmp")
        self.root = pathlib.Path(self.temporary.name)
        self.output = self.root / "promotion.json"
        self.data = b'{"valid":true}\n'

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def temporary_names(self) -> list[pathlib.Path]:
        return list(self.root.glob(".promotion.json.tmp-*"))

    def test_existing_destination_is_preserved(self) -> None:
        self.output.write_bytes(b"existing\n")
        with self.assertRaisesRegex(PROMOTION.PromotionError, "already exists"):
            PROMOTION._publish(self.output, self.data)
        self.assertEqual(self.output.read_bytes(), b"existing\n")

    def test_symbolic_link_output_ancestor_is_rejected(self) -> None:
        linked_root = self.root / "linked-root"
        linked_root.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(PROMOTION.PromotionError, "symbolic links"):
            PROMOTION._publish(linked_root / "promotion.json", self.data)
        self.assertFalse(self.output.exists())

    def test_concurrent_creator_is_preserved(self) -> None:
        def create_competing_destination(*args: object, **kwargs: object) -> None:
            self.output.write_bytes(b"competing\n")
            raise FileExistsError("injected competing creator")

        with mock.patch.object(
            PROMOTION.os,
            "link",
            side_effect=create_competing_destination,
        ):
            with self.assertRaisesRegex(PROMOTION.PromotionError, "already exists"):
                PROMOTION._publish(self.output, self.data)
        self.assertEqual(self.output.read_bytes(), b"competing\n")
        self.assertEqual(self.temporary_names(), [])

    def test_write_fsync_and_link_failures_leave_no_final_or_temporary(self) -> None:
        for operation in ("write", "fsync", "link"):
            with self.subTest(operation=operation):
                target = self.root / f"{operation}.json"
                with mock.patch.object(PROMOTION.os, operation, side_effect=OSError("injected")):
                    with self.assertRaises(PROMOTION.PromotionError):
                        PROMOTION._publish(target, self.data)
                self.assertFalse(target.exists())
                self.assertEqual(list(self.root.glob(f".{operation}.json.tmp-*")), [])

    def test_parent_sync_failure_reports_uncertain_and_preserves_complete_output(self) -> None:
        real_fsync = PROMOTION.os.fsync
        calls = 0

        def fail_parent(descriptor: int) -> None:
            nonlocal calls
            calls += 1
            if calls == 3:
                raise OSError("injected parent sync failure")
            real_fsync(descriptor)

        with mock.patch.object(PROMOTION.os, "fsync", side_effect=fail_parent):
            with self.assertRaisesRegex(PROMOTION.PromotionError, "uncertain"):
                PROMOTION._publish(self.output, self.data)
        self.assertEqual(self.output.read_bytes(), self.data)
        self.assertEqual(self.temporary_names(), [])

    def test_final_replacement_before_parent_sync_never_reports_success(self) -> None:
        real_fsync = PROMOTION.os.fsync
        calls = 0

        def replace_final(descriptor: int) -> None:
            nonlocal calls
            calls += 1
            real_fsync(descriptor)
            if calls == 3:
                self.output.unlink()
                self.output.write_bytes(b"competing replacement\n")

        with mock.patch.object(PROMOTION.os, "fsync", side_effect=replace_final):
            with self.assertRaisesRegex(PROMOTION.PromotionError, "uncertain"):
                PROMOTION._publish(self.output, self.data)
        self.assertEqual(self.output.read_bytes(), b"competing replacement\n")

    def test_prepublication_cleanup_failure_is_explicit(self) -> None:
        real_unlink = PROMOTION.os.unlink

        def fail_temporary(name: object, *args: object, **kwargs: object) -> None:
            if str(name).startswith(".promotion.json.tmp-"):
                raise OSError("injected cleanup failure")
            real_unlink(name, *args, **kwargs)

        with mock.patch.object(PROMOTION.os, "link", side_effect=OSError("injected link failure")):
            with mock.patch.object(PROMOTION.os, "unlink", side_effect=fail_temporary):
                with self.assertRaisesRegex(PROMOTION.PromotionError, "temporary cleanup failed"):
                    PROMOTION._publish(self.output, self.data)
        self.assertFalse(self.output.exists())
        self.assertEqual(len(self.temporary_names()), 1)

    def test_postlink_unlink_failure_is_uncertain_and_preserves_output(self) -> None:
        real_unlink = PROMOTION.os.unlink
        failed = False

        def fail_first_temporary(name: object, *args: object, **kwargs: object) -> None:
            nonlocal failed
            if not failed and str(name).startswith(".promotion.json.tmp-"):
                failed = True
                raise OSError("injected unlink failure")
            real_unlink(name, *args, **kwargs)

        with mock.patch.object(PROMOTION.os, "unlink", side_effect=fail_first_temporary):
            with self.assertRaisesRegex(PROMOTION.PromotionError, "uncertain"):
                PROMOTION._publish(self.output, self.data)
        self.assertEqual(self.output.read_bytes(), self.data)
        self.assertEqual(self.temporary_names(), [])


if __name__ == "__main__":
    unittest.main()
