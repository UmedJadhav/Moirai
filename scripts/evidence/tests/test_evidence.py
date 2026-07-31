#!/usr/bin/env python3
"""Deterministic tests for release evidence generation and validation."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import tempfile
import types
import unittest
from unittest import mock

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "evidence.py"
CATALOG = pathlib.Path(__file__).resolve().parents[1] / "readiness-catalog.json"
CHECKLIST = pathlib.Path(__file__).resolve().parents[3] / "docs/production/completion-checklist.md"
REQUIRED_CATEGORIES = [
    "correctness",
    "recovery",
    "security",
    "endurance",
    "performance",
    "compatibility",
    "supply_chain",
    "exercise",
    "documentation",
    "approval",
]
EXPECTED_WORK_ITEMS = [
    *(f"R0.{item}" for item in range(1, 4)),
    *(f"R1.{item}" for item in range(1, 4)),
    *(f"R2.{item}" for item in range(1, 6)),
    *(f"R3.{item}" for item in range(1, 5)),
    *(f"R4.{item}" for item in range(1, 4)),
    *(f"R5.{item}" for item in range(1, 4)),
    *(f"R6.{item}" for item in range(1, 4)),
    *(f"R7.{item}" for item in range(1, 4)),
    *(f"R8.{item}" for item in range(1, 4)),
]

SPEC = importlib.util.spec_from_file_location("release_evidence", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
EVIDENCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EVIDENCE)


def write_json(path: pathlib.Path, value: object) -> None:
    path.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")


class EvidenceTest(unittest.TestCase):
    def test_authoritative_catalog_is_canonical_and_has_exact_readiness_membership(self) -> None:
        contents = CATALOG.read_text(encoding="utf-8")
        value = json.loads(contents)
        self.assertEqual(contents, json.dumps(value, ensure_ascii=False, indent=2) + "\n")
        self.assertEqual(value["schema_version"], EVIDENCE.SCHEMA_VERSION)
        self.assertEqual(value["promotion_item_id"], "R8.3")
        self.assertEqual(value["required_categories"], REQUIRED_CATEGORIES)
        identifiers = [item["id"] for item in value["work_items"]]
        self.assertEqual(identifiers, EXPECTED_WORK_ITEMS)
        self.assertEqual(len(identifiers), len(set(identifiers)))
        self.assertEqual(
            {item["category"] for item in value["work_items"]}, set(REQUIRED_CATEGORIES)
        )
        statuses = {item["id"]: item["status"] for item in value["work_items"]}
        self.assertEqual(statuses["R8.2"], "active")
        self.assertNotIn("complete", statuses.values())

        checklist_states = {
            match.group(1): match.group(2).strip()
            for match in re.finditer(
                r"^\| (R\d+\.\d+) [^|]+ \| ([^|]+) \|",
                CHECKLIST.read_text(encoding="utf-8"),
                re.MULTILINE,
            )
        }
        normalized = {}
        for identifier, state in checklist_states.items():
            if state.startswith("Implemented"):
                normalized[identifier] = "implemented"
            elif state == "Active":
                normalized[identifier] = "active"
            elif state == "Decision required":
                normalized[identifier] = "decision_required"
            elif state == "Not started":
                normalized[identifier] = "not_started"
            else:
                self.fail(f"unknown checklist state for {identifier}: {state}")
        self.assertEqual(statuses, normalized)

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(dir="/private/tmp")
        self.root = pathlib.Path(self.temporary.name)
        self.repository = self.root / "repository"
        self.repository.mkdir()
        subprocess.run(["git", "init", "-q", str(self.repository)], check=True)
        (self.repository / "tracked.txt").write_text("release source\n", encoding="utf-8")
        environment = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Evidence Test",
            "GIT_AUTHOR_EMAIL": "evidence@example.invalid",
            "GIT_COMMITTER_NAME": "Evidence Test",
            "GIT_COMMITTER_EMAIL": "evidence@example.invalid",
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
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        self.catalog = self.root / "readiness.json"
        catalog = {
                "schema_version": 2,
                "promotion_item_id": "PROMOTION.1",
                "required_categories": ["correctness", "operations", "approval"],
                "work_items": [
                    {"id": "REL.1", "category": "correctness", "status": "active"},
                    {"id": "OPS.1", "category": "operations", "status": "active"},
                    {
                        "id": "PROMOTION.1",
                        "category": "approval",
                        "status": "not_started",
                    },
                ],
            }
        self.catalog.write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")
        self.write_record("REL.1", "rel.out")
        self.write_record("OPS.1", "ops.out")
        self.bundle = self.root / "bundle"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_record(self, identifier: str, output_name: str, **changes: object) -> pathlib.Path:
        output = self.evidence / output_name
        output.write_text(f"retained output for {identifier}\n", encoding="utf-8")
        value: dict[str, object] = {
            "work_item_id": identifier,
            "commit": self.commit,
            "artifact_sha256": self.artifact_digest,
            "environment": "qualification-linux-amd64",
            "procedure": "python3 qualification/check.py --strict",
            "started_at_utc": "2026-09-21T10:15:30Z",
            "finished_at_utc": "2026-09-21T10:16:30Z",
            "result": "passed",
            "retained_output": {
                "path": output_name,
                "sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
            },
        }
        value.update(changes)
        path = self.evidence / f"{identifier}.evidence.json"
        write_json(path, value)
        return path

    def run_generate(
        self, *, output: pathlib.Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        arguments = argparse.Namespace(
            repository=str(self.repository),
            artifact=str(self.artifact),
            environment="qualification-linux-amd64",
            readiness=str(self.catalog),
            evidence_root=str(self.evidence),
            output=str(output or self.bundle),
        )
        try:
            EVIDENCE._generate_for_test(arguments)
        except (EVIDENCE.EvidenceError, OSError, UnicodeError, json.JSONDecodeError) as error:
            return subprocess.CompletedProcess([], 2, "", str(error))
        return subprocess.CompletedProcess([], 0, "valid\n", "")

    def run_validate(self) -> subprocess.CompletedProcess[str]:
        arguments = argparse.Namespace(
            repository=str(self.repository),
            artifact=str(self.artifact),
            readiness=str(self.catalog),
            evidence_root=str(self.evidence),
            bundle=str(self.bundle),
        )
        try:
            EVIDENCE._validate_for_test(arguments)
        except (EVIDENCE.EvidenceError, OSError, UnicodeError, json.JSONDecodeError) as error:
            return subprocess.CompletedProcess([], 2, "", str(error))
        return subprocess.CompletedProcess([], 0, "valid\n", "")

    def assert_generate_fails(self, text: str) -> None:
        result = self.run_generate()
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn(text, result.stderr)
        self.assertFalse(self.bundle.exists())

    def read_bundle(self) -> dict[str, object]:
        return json.loads(self.bundle.read_text(encoding="utf-8"))

    def write_bundle(self, envelope: dict[str, object]) -> None:
        os.chmod(self.bundle, 0o600)
        self.bundle.write_bytes(
            (json.dumps(envelope, sort_keys=True, separators=(",", ":")) + "\n").encode()
        )

    def test_generate_and_validate_canonical_hash_verified_bundle(self) -> None:
        generated = self.run_generate()
        self.assertEqual(generated.returncode, 0, generated.stderr)
        envelope = self.read_bundle()
        manifest_data = (
            json.dumps(envelope["manifest"], sort_keys=True, separators=(",", ":")) + "\n"
        ).encode()
        self.assertEqual(
            hashlib.sha256(manifest_data).hexdigest(), envelope["manifest_sha256"]
        )
        manifest = envelope["manifest"]
        self.assertEqual(
            [item["work_item_id"] for item in manifest["evidence"]],
            ["OPS.1", "REL.1"],
        )
        validated = self.run_validate()
        self.assertEqual(validated.returncode, 0, validated.stderr)

    def test_generation_is_create_only(self) -> None:
        self.assertEqual(self.run_generate().returncode, 0)
        existing = self.bundle.read_bytes()
        repeated = self.run_generate()
        self.assertEqual(repeated.returncode, 2)
        self.assertEqual(self.bundle.read_bytes(), existing)

    def test_unknown_and_missing_record_fields_fail_closed(self) -> None:
        path = self.evidence / "REL.1.evidence.json"
        value = json.loads(path.read_text(encoding="utf-8"))
        value["unexpected"] = True
        write_json(path, value)
        self.assert_generate_fails("fields differ")

        value.pop("unexpected")
        value.pop("procedure")
        write_json(path, value)
        self.assert_generate_fails("fields differ")

    def test_non_string_results_fail_closed(self) -> None:
        path = self.evidence / "REL.1.evidence.json"
        for invalid in (["passed"], {"value": "passed"}):
            record = json.loads(path.read_text(encoding="utf-8"))
            record["result"] = invalid
            write_json(path, record)
            self.assert_generate_fails("must be a non-empty string")
            self.write_record("REL.1", "rel.out")

    def test_duplicate_json_fields_fail_closed(self) -> None:
        path = self.evidence / "REL.1.evidence.json"
        text = path.read_text(encoding="utf-8")
        duplicate = text.replace(
            '{"artifact_sha256":',
            '{"work_item_id":"REL.1","artifact_sha256":',
            1,
        )
        path.write_text(duplicate, encoding="utf-8")
        self.assert_generate_fails("duplicate field")

    def test_duplicate_unknown_and_incomplete_mappings_fail_closed(self) -> None:
        catalog = json.loads(self.catalog.read_text(encoding="utf-8"))
        catalog["work_items"].append(
            {"id": "REL.1", "category": "correctness", "status": "active"}
        )
        write_json(self.catalog, catalog)
        self.assert_generate_fails("duplicate work item id")

        catalog["work_items"].pop()
        catalog["work_items"].pop()
        write_json(self.catalog, catalog)
        self.assert_generate_fails("required categories have no work items")

    def test_path_traversal_and_symlink_outputs_are_rejected(self) -> None:
        path = self.evidence / "REL.1.evidence.json"
        value = json.loads(path.read_text(encoding="utf-8"))
        value["retained_output"]["path"] = "../release.tar"
        write_json(path, value)
        self.assert_generate_fails("lexically canonical")

        value["retained_output"]["path"] = "linked.out"
        link = self.evidence / "linked.out"
        link.symlink_to(self.artifact)
        value["retained_output"]["sha256"] = self.artifact_digest
        write_json(path, value)
        self.assert_generate_fails("cannot open")

    def test_retained_output_and_bundle_digest_mismatches_are_rejected(self) -> None:
        (self.evidence / "rel.out").write_text("tampered\n", encoding="utf-8")
        self.assert_generate_fails("digest mismatch")

        self.write_record("REL.1", "rel.out")
        self.assertEqual(self.run_generate().returncode, 0)
        envelope = self.read_bundle()
        envelope["manifest"]["environment"] = "tampered"
        self.write_bundle(envelope)
        validated = self.run_validate()
        self.assertEqual(validated.returncode, 2)
        self.assertIn("integrity checksum mismatch", validated.stderr)

    def test_dirty_and_inconsistent_repository_commits_are_rejected(self) -> None:
        (self.repository / "dirty.txt").write_text("dirty\n", encoding="utf-8")
        self.assert_generate_fails("uncommitted or untracked")
        (self.repository / "dirty.txt").unlink()
        self.assertEqual(self.run_generate().returncode, 0)
        envelope = self.read_bundle()
        envelope["manifest"]["commit"] = "f" * 40
        data = (
            json.dumps(envelope["manifest"], sort_keys=True, separators=(",", ":")) + "\n"
        ).encode()
        envelope["manifest_sha256"] = hashlib.sha256(data).hexdigest()
        self.write_bundle(envelope)
        validated = self.run_validate()
        self.assertEqual(validated.returncode, 2)
        self.assertIn("does not match repository HEAD", validated.stderr)

    def test_failed_result_is_preserved_without_completion_claim(self) -> None:
        self.write_record("REL.1", "rel.out", result="failed")
        generated = self.run_generate()
        self.assertEqual(generated.returncode, 0, generated.stderr)
        manifest = self.read_bundle()["manifest"]
        self.assertEqual(manifest["evidence"][1]["result"], "failed")
        self.assertNotIn("complete", manifest)

    def test_promotion_item_is_reserved_for_the_promotion_envelope(self) -> None:
        self.write_record("PROMOTION.1", "promotion.out")
        self.assert_generate_fails("belongs in the promotion envelope")

    def test_public_entry_point_rejects_caller_selected_reduced_catalog(self) -> None:
        arguments = argparse.Namespace(
            repository=str(self.repository),
            artifact=str(self.artifact),
            environment="qualification-linux-amd64",
            readiness=str(self.catalog),
            evidence_root=str(self.evidence),
            output=str(self.bundle),
        )
        with self.assertRaisesRegex(
            EVIDENCE.EvidenceError,
            "authoritative repository catalog",
        ):
            EVIDENCE.generate(arguments)

    def test_validator_rejects_reduced_catalog_with_recomputed_checksum(self) -> None:
        self.assertEqual(self.run_generate().returncode, 0)
        envelope = self.read_bundle()
        manifest = envelope["manifest"]
        manifest["work_items"] = [
            item for item in manifest["work_items"] if item["id"] != "OPS.1"
        ]
        manifest["evidence"] = [
            item for item in manifest["evidence"] if item["work_item_id"] != "OPS.1"
        ]
        data = (
            json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n"
        ).encode()
        envelope["manifest_sha256"] = hashlib.sha256(data).hexdigest()
        self.write_bundle(envelope)

        result = self.run_validate()
        self.assertEqual(result.returncode, 2)
        self.assertIn("differs from the canonical catalog", result.stderr)

    def test_boolean_schema_versions_are_rejected(self) -> None:
        catalog = json.loads(self.catalog.read_text(encoding="utf-8"))
        catalog["schema_version"] = True
        self.catalog.write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")
        self.assert_generate_fails("schema_version")

        catalog["schema_version"] = EVIDENCE.SCHEMA_VERSION
        self.catalog.write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")
        self.assertEqual(self.run_generate().returncode, 0)
        envelope = self.read_bundle()
        envelope["schema_version"] = True
        self.write_bundle(envelope)
        result = self.run_validate()
        self.assertEqual(result.returncode, 2)
        self.assertIn("unsupported evidence bundle", result.stderr)

        envelope["schema_version"] = EVIDENCE.SCHEMA_VERSION
        envelope["manifest"]["schema_version"] = True
        data = (
            json.dumps(envelope["manifest"], sort_keys=True, separators=(",", ":")) + "\n"
        ).encode()
        envelope["manifest_sha256"] = hashlib.sha256(data).hexdigest()
        self.write_bundle(envelope)
        result = self.run_validate()
        self.assertEqual(result.returncode, 2)
        self.assertIn("unsupported evidence manifest", result.stderr)

    def test_noncanonical_retained_path_and_reversed_interval_are_rejected(self) -> None:
        path = self.evidence / "REL.1.evidence.json"
        record = json.loads(path.read_text(encoding="utf-8"))
        record["retained_output"]["path"] = "nested//output.log"
        write_json(path, record)
        self.assert_generate_fails("lexically canonical")

        record["retained_output"]["path"] = "rel.out"
        record["started_at_utc"] = "2026-09-21T10:17:00Z"
        record["finished_at_utc"] = "2026-09-21T10:16:00Z"
        write_json(path, record)
        self.assert_generate_fails("starts after it finishes")

        self.write_record(
            "REL.1",
            "rel.out",
            started_at_utc="2099-01-01T00:00:00Z",
            finished_at_utc="2099-01-01T00:01:00Z",
        )
        self.assert_generate_fails("finishes in the future")

    def test_byte_file_record_and_string_ceilings_fail_before_publication(self) -> None:
        record_path = self.evidence / "REL.1.evidence.json"
        record_path.write_bytes(b" " * (EVIDENCE.MAX_JSON_BYTES + 1))
        self.assert_generate_fails("exceeds")

    def test_evidence_root_file_count_ceiling(self) -> None:
        for index in range(EVIDENCE.MAX_EVIDENCE_FILES):
            (self.evidence / f"extra-{index}").touch()
        self.assert_generate_fails("entries")

    def test_bounded_directory_iterator_stops_at_limit_plus_one(self) -> None:
        class Entries:
            def __init__(self) -> None:
                self.visited = 0

            def __enter__(self) -> "Entries":
                return self

            def __exit__(self, *unused: object) -> None:
                return None

            def __iter__(self):
                while True:
                    self.visited += 1
                    yield types.SimpleNamespace(name=f"entry-{self.visited}")

        entries = Entries()
        with mock.patch.object(EVIDENCE.os, "scandir", return_value=entries):
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "exceeds 3 entries"):
                EVIDENCE.bounded_directory_names(0, 3, "fixture directory")
        self.assertEqual(entries.visited, 4)

    def test_deep_json_fails_closed_with_stable_error(self) -> None:
        record = self.evidence / "REL.1.evidence.json"
        record.write_text("[" * 70 + "0" + "]" * 70, encoding="utf-8")
        self.assert_generate_fails("JSON nesting limit")

    def test_record_count_and_string_length_ceilings(self) -> None:
        catalog = json.loads(self.catalog.read_text(encoding="utf-8"))
        catalog["work_items"] = [
            {"id": f"REL.{index}", "category": "correctness", "status": "active"}
            for index in range(1, EVIDENCE.MAX_RECORDS + 2)
        ]
        catalog["required_categories"] = ["correctness"]
        self.catalog.write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")
        self.assert_generate_fails("bounded array")

        catalog["work_items"] = [
            {"id": "REL.1", "category": "correctness", "status": "active"},
            {"id": "OPS.1", "category": "operations", "status": "active"},
            {
                "id": "PROMOTION.1",
                "category": "approval",
                "status": "not_started",
            },
        ]
        catalog["required_categories"] = ["correctness", "operations", "approval"]
        self.catalog.write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")
        path = self.evidence / "REL.1.evidence.json"
        record = json.loads(path.read_text(encoding="utf-8"))
        record["procedure"] = "x" * (EVIDENCE.MAX_STRING_BYTES + 1)
        write_json(path, record)
        self.assert_generate_fails("UTF-8 bytes")

    def test_oversized_artifact_and_retained_output_are_rejected_from_metadata(self) -> None:
        with self.artifact.open("wb") as artifact:
            artifact.truncate(EVIDENCE.MAX_ARTIFACT_BYTES + 1)
        self.assert_generate_fails("release artifact exceeds")

        self.artifact.write_bytes(b"release artifact\n")
        self.artifact_digest = hashlib.sha256(self.artifact.read_bytes()).hexdigest()
        self.write_record("REL.1", "rel.out")
        self.write_record("OPS.1", "ops.out")
        with (self.evidence / "rel.out").open("wb") as output:
            output.truncate(EVIDENCE.MAX_RETAINED_OUTPUT_BYTES + 1)
        self.assert_generate_fails("retained output exceeds")

    def test_interrupted_publication_leaves_no_visible_bundle_or_temporary_file(self) -> None:
        output = self.root / "interrupted.bundle"
        with mock.patch.object(EVIDENCE.os, "link", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                EVIDENCE.publish_file(output, b"bundle\n")
        self.assertFalse(output.exists())
        self.assertEqual(list(self.root.glob(".interrupted.bundle.tmp-*")), [])

    def test_publication_rejects_a_symlinked_output_ancestor(self) -> None:
        authorized = self.root / "authorized-output"
        authorized.mkdir()
        linked = self.root / "linked-output"
        linked.symlink_to(authorized, target_is_directory=True)
        output = linked / "bundle"

        with self.assertRaisesRegex(
            EVIDENCE.EvidenceError,
            "cannot traverse bundle parent without symbolic links",
        ):
            EVIDENCE.publish_file(output, b"bundle\n")

        self.assertFalse((authorized / output.name).exists())

    def test_common_input_ancestor_symlink_swap_is_rejected(self) -> None:
        common = self.root / "qualification-inputs"
        common.mkdir()
        artifact = common / self.artifact.name
        catalog = common / self.catalog.name
        evidence = common / self.evidence.name
        self.artifact.rename(artifact)
        self.catalog.rename(catalog)
        self.evidence.rename(evidence)
        self.artifact = artifact
        self.catalog = catalog
        self.evidence = evidence

        arguments = argparse.Namespace(
            repository=str(self.repository),
            artifact=str(self.artifact),
            environment="qualification-linux-amd64",
            readiness=str(self.catalog),
            evidence_root=str(self.evidence),
            output=str(self.bundle),
        )
        displaced = self.root / "displaced-inputs"
        real_load = EVIDENCE.load_records_snapshot
        calls = 0

        def swap_after_load(*args: object, **kwargs: object):
            nonlocal calls
            result = real_load(*args, **kwargs)
            calls += 1
            if calls == 1:
                common.rename(displaced)
                common.symlink_to(displaced, target_is_directory=True)
            return result

        with mock.patch.object(
            EVIDENCE,
            "load_records_snapshot",
            side_effect=swap_after_load,
        ):
            with self.assertRaisesRegex(
                EVIDENCE.EvidenceError,
                "without symbolic links",
            ):
                EVIDENCE._generate_for_test(arguments)

        self.assertFalse(self.bundle.exists())

    def test_validation_rejects_a_temporary_common_ancestor_symlink(self) -> None:
        self.assertEqual(self.run_generate().returncode, 0)
        common = self.root / "validation-inputs"
        common.mkdir()
        artifact = common / self.artifact.name
        catalog = common / self.catalog.name
        evidence = common / self.evidence.name
        bundle = common / self.bundle.name
        self.artifact.rename(artifact)
        self.catalog.rename(catalog)
        self.evidence.rename(evidence)
        self.bundle.rename(bundle)
        self.artifact = artifact
        self.catalog = catalog
        self.evidence = evidence
        self.bundle = bundle

        arguments = argparse.Namespace(
            repository=str(self.repository),
            artifact=str(self.artifact),
            readiness=str(self.catalog),
            evidence_root=str(self.evidence),
            bundle=str(self.bundle),
        )
        displaced = self.root / "displaced-validation-inputs"
        real_git_state = EVIDENCE.git_state
        calls = 0

        def swap_after_repository_check(repository: pathlib.Path) -> str:
            nonlocal calls
            result = real_git_state(repository)
            calls += 1
            if calls == 1:
                common.rename(displaced)
                common.symlink_to(displaced, target_is_directory=True)
            return result

        with mock.patch.object(
            EVIDENCE,
            "git_state",
            side_effect=swap_after_repository_check,
        ):
            with self.assertRaisesRegex(
                EVIDENCE.EvidenceError,
                "without symbolic links",
            ):
                EVIDENCE._validate_for_test(arguments)

    def test_post_link_fsync_failure_removes_visible_bundle(self) -> None:
        output = self.root / "fsync-failure.bundle"
        with mock.patch.object(
            EVIDENCE.os,
            "fsync",
            side_effect=[None, None, OSError("parent fsync failed"), None],
        ):
            with self.assertRaises(OSError):
                EVIDENCE.publish_file(output, b"bundle\n")
        self.assertFalse(output.exists())
        self.assertEqual(list(self.root.glob(".fsync-failure.bundle.tmp-*")), [])

    def test_parent_replacement_after_link_never_reports_success(self) -> None:
        parent = self.root / "authorized"
        parent.mkdir()
        displaced = self.root / "displaced"
        output = parent / "parent-replaced.bundle"
        real_fsync = EVIDENCE.os.fsync
        calls = 0

        def replace_parent(descriptor: int) -> None:
            nonlocal calls
            calls += 1
            real_fsync(descriptor)
            if calls == 3:
                parent.rename(displaced)
                parent.mkdir()

        with mock.patch.object(EVIDENCE.os, "fsync", side_effect=replace_parent):
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "parent changed"):
                EVIDENCE.publish_file(output, b"bundle\n")
        self.assertFalse(output.exists())
        self.assertFalse((displaced / output.name).exists())

    def test_final_replacement_after_link_is_uncertain_and_preserved(self) -> None:
        output = self.root / "replacement.bundle"
        real_fsync = EVIDENCE.os.fsync
        calls = 0

        def replace_final(descriptor: int) -> None:
            nonlocal calls
            calls += 1
            real_fsync(descriptor)
            if calls == 3:
                output.unlink()
                output.write_bytes(b"competing replacement\n")

        with mock.patch.object(EVIDENCE.os, "fsync", side_effect=replace_final):
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "indeterminate"):
                EVIDENCE.publish_file(output, b"bundle\n")
        self.assertEqual(output.read_bytes(), b"competing replacement\n")

    def test_final_repository_recheck_prevents_publication(self) -> None:
        arguments = argparse.Namespace(
            repository=str(self.repository),
            artifact=str(self.artifact),
            environment="qualification-linux-amd64",
            readiness=str(self.catalog),
            evidence_root=str(self.evidence),
            output=str(self.bundle),
        )
        with mock.patch.object(
            EVIDENCE,
            "git_state",
            side_effect=[self.commit, "f" * 40],
        ), mock.patch.object(EVIDENCE, "publish_file") as publish:
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "changed during"):
                EVIDENCE._generate_for_test(arguments)
        publish.assert_not_called()

    def test_validation_final_repository_recheck_detects_change(self) -> None:
        self.assertEqual(self.run_generate().returncode, 0)
        arguments = argparse.Namespace(
            repository=str(self.repository),
            artifact=str(self.artifact),
            readiness=str(self.catalog),
            evidence_root=str(self.evidence),
            bundle=str(self.bundle),
        )
        with mock.patch.object(
            EVIDENCE,
            "git_state",
            side_effect=[self.commit, "f" * 40],
        ):
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "changed during"):
                EVIDENCE._validate_for_test(arguments)

    def test_git_state_brackets_status_with_matching_head_reads(self) -> None:
        result = types.SimpleNamespace(stdout="")
        first = types.SimpleNamespace(stdout=self.commit + "\n")
        changed = types.SimpleNamespace(stdout="f" * 40 + "\n")
        work_tree = types.SimpleNamespace(stdout=str(self.repository) + "\n")
        object_format = types.SimpleNamespace(stdout="sha1\n")
        index = types.SimpleNamespace(stdout="H tracked.txt\0")
        blob_text = subprocess.run(
            ["git", "-C", str(self.repository), "rev-parse", "HEAD:tracked.txt"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        staged = types.SimpleNamespace(
            stdout=f"100644 {blob_text.strip()} 0\ttracked.txt\0"
        )
        with mock.patch.object(
            EVIDENCE.subprocess,
            "run",
            side_effect=[
                work_tree,
                object_format,
                index,
                staged,
                first,
                result,
                index,
                staged,
                changed,
                object_format,
                work_tree,
            ],
        ):
            with self.assertRaisesRegex(EVIDENCE.EvidenceError, "HEAD changed"):
                EVIDENCE.git_state(self.repository)

    def test_git_state_uses_portable_path_and_rejects_path_replacement(self) -> None:
        replacement = self.root / "replacement-repository"
        replacement.mkdir()
        original = self.root / "original-repository"
        real_run = EVIDENCE.subprocess.run
        calls = 0

        def replace_after_git(arguments: list[str], **kwargs: object):
            nonlocal calls
            self.assertNotIn("-C", arguments)
            self.assertIn("preexec_fn", kwargs)
            self.assertIn("pass_fds", kwargs)
            result = real_run(arguments, **kwargs)
            calls += 1
            if calls == 1:
                self.repository.rename(original)
                replacement.rename(self.repository)
            return result

        with mock.patch.object(
            EVIDENCE.subprocess,
            "run",
            side_effect=replace_after_git,
        ):
            with self.assertRaisesRegex(
                EVIDENCE.EvidenceError,
                "repository path changed",
            ):
                EVIDENCE.git_state(self.repository)

    def test_git_state_is_bound_to_descriptor_during_temporary_path_swap(self) -> None:
        trusted_parent = self.root / "trusted-parent"
        trusted_parent.mkdir()
        repository = trusted_parent / "repository"
        self.repository.rename(repository)
        self.repository = repository

        alternate_parent = self.root / "alternate-parent"
        alternate_parent.mkdir()
        alternate = alternate_parent / "repository"
        alternate.mkdir()
        subprocess.run(["git", "init", "-q", str(alternate)], check=True)
        (alternate / "tracked.txt").write_text("alternate source\n", encoding="utf-8")
        environment = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Evidence Test",
            "GIT_AUTHOR_EMAIL": "evidence@example.invalid",
            "GIT_COMMITTER_NAME": "Evidence Test",
            "GIT_COMMITTER_EMAIL": "evidence@example.invalid",
        }
        subprocess.run(
            ["git", "-C", str(alternate), "add", "tracked.txt"],
            check=True,
            env=environment,
        )
        subprocess.run(
            ["git", "-C", str(alternate), "commit", "-q", "-m", "alternate"],
            check=True,
            env=environment,
        )
        alternate_commit = subprocess.run(
            ["git", "-C", str(alternate), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        self.assertNotEqual(alternate_commit, self.commit)

        displaced_parent = self.root / "descriptor-bound-parent"
        real_run = EVIDENCE.subprocess.run
        calls = 0

        def substitute_only_while_git_runs(
            arguments: list[str],
            **kwargs: object,
        ):
            nonlocal calls
            trusted_parent.rename(displaced_parent)
            trusted_parent.symlink_to(alternate_parent, target_is_directory=True)
            try:
                result = real_run(arguments, **kwargs)
            finally:
                trusted_parent.unlink()
                displaced_parent.rename(trusted_parent)
            calls += 1
            return result

        with mock.patch.object(
            EVIDENCE.subprocess,
            "run",
            side_effect=substitute_only_while_git_runs,
        ):
            with self.assertRaisesRegex(
                EVIDENCE.EvidenceError,
                "cannot traverse reported repository root",
            ):
                EVIDENCE.git_state(self.repository)

        self.assertEqual(calls, 1)

    def test_git_state_ignores_inherited_repository_selection(self) -> None:
        alternate = self.root / "environment-selected-repository"
        alternate.mkdir()
        subprocess.run(["git", "init", "-q", str(alternate)], check=True)
        (alternate / "tracked.txt").write_text("alternate source\n", encoding="utf-8")
        author_environment = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Evidence Test",
            "GIT_AUTHOR_EMAIL": "evidence@example.invalid",
            "GIT_COMMITTER_NAME": "Evidence Test",
            "GIT_COMMITTER_EMAIL": "evidence@example.invalid",
        }
        subprocess.run(
            ["git", "-C", str(alternate), "add", "tracked.txt"],
            check=True,
            env=author_environment,
        )
        subprocess.run(
            ["git", "-C", str(alternate), "commit", "-q", "-m", "alternate"],
            check=True,
            env=author_environment,
        )

        hostile_environment = {
            "GIT_DIR": str(alternate / ".git"),
            "GIT_WORK_TREE": str(alternate),
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.fsmonitor",
            "GIT_CONFIG_VALUE_0": "malicious-command",
        }
        with mock.patch.dict(os.environ, hostile_environment, clear=False):
            inspected = EVIDENCE.git_state(self.repository)

        self.assertEqual(inspected, self.commit)

    def test_git_state_rejects_repository_configured_alternate_work_tree(self) -> None:
        alternate = self.root / "configured-work-tree"
        alternate.mkdir()
        tracked = self.repository / "tracked.txt"
        (alternate / "tracked.txt").write_bytes(tracked.read_bytes())
        tracked.write_text("dirty unqualified source\n", encoding="utf-8")
        subprocess.run(
            [
                "git",
                "-C",
                str(self.repository),
                "config",
                "core.worktree",
                str(alternate),
            ],
            check=True,
        )

        with self.assertRaisesRegex(
            EVIDENCE.EvidenceError,
            "work tree differs",
        ):
            EVIDENCE.git_state(self.repository)

    def test_git_state_rejects_assume_unchanged_and_skip_worktree(self) -> None:
        tracked = self.repository / "tracked.txt"
        for flag in ("--assume-unchanged", "--skip-worktree"):
            with self.subTest(flag=flag):
                subprocess.run(
                    ["git", "-C", str(self.repository), "update-index", flag, "tracked.txt"],
                    check=True,
                )
                tracked.write_text("dirty unqualified source\n", encoding="utf-8")
                with self.assertRaisesRegex(
                    EVIDENCE.EvidenceError,
                    "assume-unchanged or skip-worktree",
                ):
                    EVIDENCE.git_state(self.repository)
                inverse = (
                    "--no-assume-unchanged"
                    if flag == "--assume-unchanged"
                    else "--no-skip-worktree"
                )
                subprocess.run(
                    ["git", "-C", str(self.repository), "update-index", inverse, "tracked.txt"],
                    check=True,
                )
                subprocess.run(
                    ["git", "-C", str(self.repository), "checkout", "--", "tracked.txt"],
                    check=True,
                )

    def test_git_state_ignores_local_file_mode_comparison_override(self) -> None:
        tracked = self.repository / "tracked.txt"
        subprocess.run(
            ["git", "-C", str(self.repository), "config", "core.fileMode", "false"],
            check=True,
        )
        tracked.chmod(0o755)
        with self.assertRaisesRegex(EVIDENCE.EvidenceError, "file mode differs"):
            EVIDENCE.git_state(self.repository)

    def test_git_state_ignores_local_symlink_comparison_override(self) -> None:
        target = self.repository / "target.txt"
        link = self.repository / "tracked-link"
        target.write_text("target\n", encoding="utf-8")
        link.symlink_to("target.txt")
        subprocess.run(
            ["git", "-C", str(self.repository), "add", "target.txt", "tracked-link"],
            check=True,
        )
        environment = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Evidence Test",
            "GIT_AUTHOR_EMAIL": "evidence@example.invalid",
            "GIT_COMMITTER_NAME": "Evidence Test",
            "GIT_COMMITTER_EMAIL": "evidence@example.invalid",
        }
        subprocess.run(
            ["git", "-C", str(self.repository), "commit", "-q", "-m", "add symlink"],
            check=True,
            env=environment,
        )
        subprocess.run(
            ["git", "-C", str(self.repository), "config", "core.symlinks", "false"],
            check=True,
        )
        link.unlink()
        link.write_text("target.txt", encoding="utf-8")
        with self.assertRaisesRegex(EVIDENCE.EvidenceError, "changed filesystem type"):
            EVIDENCE.git_state(self.repository)

    def test_git_state_accepts_an_unchanged_tracked_symlink(self) -> None:
        target = self.repository / "target.txt"
        link = self.repository / "tracked-link"
        target.write_text("contents\n", encoding="utf-8")
        link.symlink_to("target.txt")
        subprocess.run(
            ["git", "-C", str(self.repository), "add", "target.txt", "tracked-link"],
            check=True,
        )
        environment = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Evidence Test",
            "GIT_AUTHOR_EMAIL": "evidence@example.invalid",
            "GIT_COMMITTER_NAME": "Evidence Test",
            "GIT_COMMITTER_EMAIL": "evidence@example.invalid",
        }
        subprocess.run(
            ["git", "-C", str(self.repository), "commit", "-q", "-m", "clean symlink"],
            check=True,
            env=environment,
        )
        expected = subprocess.run(
            ["git", "-C", str(self.repository), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

        self.assertEqual(EVIDENCE.git_state(self.repository), expected)

    def test_git_state_accepts_a_clean_sha256_repository(self) -> None:
        repository = self.root / "sha256-repository"
        initialized = subprocess.run(
            ["git", "init", "-q", "--object-format=sha256", str(repository)],
            capture_output=True,
            text=True,
        )
        if initialized.returncode != 0:
            self.skipTest("installed Git does not support SHA-256 repositories")
        (repository / "tracked.txt").write_text("sha256 source\n", encoding="utf-8")
        (repository / "tracked-link").symlink_to("tracked.txt")
        subprocess.run(
            ["git", "-C", str(repository), "add", "tracked.txt", "tracked-link"],
            check=True,
        )
        environment = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Evidence Test",
            "GIT_AUTHOR_EMAIL": "evidence@example.invalid",
            "GIT_COMMITTER_NAME": "Evidence Test",
            "GIT_COMMITTER_EMAIL": "evidence@example.invalid",
        }
        subprocess.run(
            ["git", "-C", str(repository), "commit", "-q", "-m", "sha256 source"],
            check=True,
            env=environment,
        )
        expected = subprocess.run(
            ["git", "-C", str(repository), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

        self.assertEqual(len(expected), 64)
        self.assertEqual(EVIDENCE.git_state(repository), expected)

    def test_git_state_ignores_local_case_comparison_override(self) -> None:
        upper = self.repository / "CaseSensitiveName"
        lower = self.repository / "casesensitivename"
        upper.write_text("case-sensitive\n", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(self.repository), "add", "CaseSensitiveName"],
            check=True,
        )
        environment = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Evidence Test",
            "GIT_AUTHOR_EMAIL": "evidence@example.invalid",
            "GIT_COMMITTER_NAME": "Evidence Test",
            "GIT_COMMITTER_EMAIL": "evidence@example.invalid",
        }
        subprocess.run(
            ["git", "-C", str(self.repository), "commit", "-q", "-m", "add case path"],
            check=True,
            env=environment,
        )
        probe = self.repository / "CASESENSITIVENAME"
        if probe.exists():
            self.skipTest("filesystem does not distinguish path case")
        subprocess.run(
            ["git", "-C", str(self.repository), "config", "core.ignoreCase", "true"],
            check=True,
        )
        upper.rename(lower)
        with self.assertRaisesRegex(EVIDENCE.EvidenceError, "uncommitted"):
            EVIDENCE.git_state(self.repository)

    def test_git_state_compares_raw_bytes_without_clean_filters(self) -> None:
        tracked = self.repository / "tracked.txt"
        tracked.write_text("GOOD source\n", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(self.repository), "add", "tracked.txt"],
            check=True,
        )
        environment = {
            **os.environ,
            "GIT_AUTHOR_NAME": "Evidence Test",
            "GIT_AUTHOR_EMAIL": "evidence@example.invalid",
            "GIT_COMMITTER_NAME": "Evidence Test",
            "GIT_COMMITTER_EMAIL": "evidence@example.invalid",
        }
        subprocess.run(
            ["git", "-C", str(self.repository), "commit", "-q", "-m", "filtered source"],
            check=True,
            env=environment,
        )
        information = self.repository / ".git" / "info" / "attributes"
        information.write_text("tracked.txt filter=hide\n", encoding="utf-8")
        subprocess.run(
            [
                "git",
                "-C",
                str(self.repository),
                "config",
                "filter.hide.clean",
                "sed s/EVIL/GOOD/",
            ],
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(self.repository), "config", "filter.hide.required", "true"],
            check=True,
        )
        tracked.write_text("EVIL source\n", encoding="utf-8")

        with self.assertRaisesRegex(EVIDENCE.EvidenceError, "uncommitted tracked"):
            EVIDENCE.git_state(self.repository)


if __name__ == "__main__":
    unittest.main()
