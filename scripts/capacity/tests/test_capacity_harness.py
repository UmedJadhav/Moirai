#!/usr/bin/env python3
"""Adversarial tests for the capacity qualification harness."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import time
import unittest


SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "run.py"
def write_json(path: pathlib.Path, value: object) -> None:
    path.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")


def write_canonical_json(path: pathlib.Path, value: object) -> None:
    path.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")


def rewrite_hashed_json(path: pathlib.Path, value: object) -> str:
    write_canonical_json(path, value)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    path.with_name(path.name + ".sha256").write_text(f"{digest}  {path.name}\n", encoding="ascii")
    return digest


def load_module_constants() -> tuple[list[str], list[str]]:
    completed = subprocess.run(
        [sys.executable, "-c", "import json, run; print(json.dumps([sorted(run.ALL_COVERAGE), sorted(run.METRICS)]))"],
        cwd=SCRIPT.parent,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(completed.stdout)


COVERAGE, METRICS = load_module_constants()


def environment() -> dict[str, object]:
    return {
        "schema_version": 1,
        "kind": "moirai-capacity-environment",
        "build_profile": "release",
        "toolchain": "rustc 1.85.0",
        "cpu": "Reference CPU, 8 physical cores",
        "memory_bytes": 32 * 1024**3,
        "kernel": "Linux 6.8.0",
        "glibc": "2.36",
        "filesystem": "ext4 ordered",
        "mount_options": "rw,relatime",
        "storage_device": "reference-local-ssd",
        "storage_firmware": "fixture-1",
        "durability_mode": "Sync",
        "configuration_sha256": "c" * 64,
        "dataset_generator_sha256": "d" * 64,
        "cache_state": "warm after declared preload",
    }


def capability_approval(commit: str, artifact: str, status: str = "supported") -> dict[str, object]:
    risk = {
        "id": "spatial-exclusion-risk",
        "owner": "product-owner",
        "expires_at": "2099-01-01T00:00:00Z",
        "rationale": "Spatial behavior is not part of the supported capability envelope.",
    }
    return {
        "schema_version": 1,
        "kind": "moirai-capacity-capability-approval",
        "release_commit": commit,
        "artifact_sha256": artifact,
        "decision_id": f"spatial-{status}-decision",
        "spatial_status": status,
        "approved_by": "release-review-board",
        "decided_at": "2025-01-01T00:00:00Z",
        "risk_id": None if status == "supported" else "spatial-exclusion-risk",
        "risk_sha256": None
        if status == "supported"
        else hashlib.sha256(
            (json.dumps(risk, sort_keys=True, separators=(",", ":")) + "\n").encode()
        ).hexdigest(),
    }


def capability_envelope(commit: str, artifact: str, approval_digest: str, status: str = "supported") -> dict[str, object]:
    return {
        "schema_version": 1,
        "kind": "moirai-capacity-capability-envelope",
        "release_commit": commit,
        "artifact_sha256": artifact,
        "spatial": {
            "status": status,
            "decision_id": f"spatial-{status}-decision",
            "decided_at": "2025-01-01T00:00:00Z",
            "approved_by": "release-review-board",
            "approval_record_sha256": approval_digest,
            "risk": None
            if status == "supported"
            else {
                "id": "spatial-exclusion-risk",
                "owner": "product-owner",
                "expires_at": "2099-01-01T00:00:00Z",
                "rationale": "Spatial behavior is not part of the supported capability envelope.",
            },
        },
    }


def metric_value(name: str) -> float:
    values = {
        "requests.offered": 100,
        "requests.admitted": 90,
        "requests.succeeded": 89,
        "requests.rejected": 10,
        "requests.failed": 1,
        "latency.p50": 10,
        "latency.p95": 20,
        "latency.p99": 30,
        "latency.maximum": 40,
        "quality.recall": 0.99,
    }
    return values.get(name, 0)


class CapacityHarnessTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temporary.name)
        self.catalog = self.root / "catalog.json"
        self.execution = self.root / "execution.json"
        self.environment = self.root / "environment.json"
        self.capability_envelope = self.root / "capability-envelope.json"
        self.capability_approval = self.root / "capability-approval.json"
        self.repository = self.root / "repository"
        self.repository.mkdir()
        (self.repository / "source.txt").write_text("qualified source\n", encoding="utf-8")
        self.artifact = self.root / "artifact.bin"
        self.artifact.write_bytes(b"qualified artifact\n")
        subprocess.run(["git", "init", "-q"], cwd=self.repository, check=True)
        subprocess.run(["git", "add", "source.txt"], cwd=self.repository, check=True)
        subprocess.run(
            ["git", "-c", "user.name=Capacity Test", "-c", "user.email=capacity@example.invalid", "commit", "-q", "-m", "fixture"],
            cwd=self.repository,
            check=True,
        )
        self.commit = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=self.repository, capture_output=True, text=True, check=True
        ).stdout.strip()
        self.artifact_digest = hashlib.sha256(self.artifact.read_bytes()).hexdigest()
        self.behavior = self.root / "behavior.json"
        self.adapter = self.root / "adapter.py"
        write_json(self.environment, environment())
        self.write_decision()
        write_json(self.behavior, {})
        self.adapter.write_text(
            """import json, os, pathlib, subprocess, sys, time
behavior = json.loads(pathlib.Path(sys.argv[1]).read_text())
scenario = json.loads(pathlib.Path(os.environ['MOIRAI_CAPACITY_INPUT']).read_text())['scenario']
if behavior.get('mutate_path'):
    pathlib.Path(behavior['mutate_path']).write_text(behavior.get('mutate_value', 'mutated'))
if behavior.get('spawn_child'):
    child_code = ('import os,pathlib,signal,time; '
        'signal.signal(signal.SIGTERM, signal.SIG_IGN); '
        'pathlib.Path(' + repr(behavior['pid_file']) + ').write_text(str(os.getpid())); '
        'time.sleep(30)')
    child = subprocess.Popen([sys.executable, '-c', child_code])
    while not pathlib.Path(behavior['pid_file']).exists():
        time.sleep(0.005)
if behavior.get('sleep'):
    time.sleep(behavior['sleep'])
if behavior.get('oversize'):
    sys.stdout.write('x' * behavior['oversize'])
    sys.exit(0)
values = {
 'requests.offered': 100, 'requests.admitted': 90, 'requests.succeeded': 89,
 'requests.rejected': 10, 'requests.failed': 1,
 'latency.p50': 10, 'latency.p95': 20, 'latency.p99': 30, 'latency.maximum': 40,
 'quality.recall': 0.99,
}
measurements = []
for name in scenario['required_metrics']:
    unit = ('percent' if name == 'resource.cpu.maximum' else 'ratio' if name == 'quality.recall'
            else 'microseconds' if name.startswith('latency.') or name == 'synchronization.p99'
            else 'milliseconds' if name.startswith('operation.')
            else 'bytes' if name.startswith('resource.rss.') or name.startswith('resource.wal.') or name.startswith('resource.storage.')
            else 'count')
    measurements.append({'name': name, 'value': values.get(name, 0), 'unit': unit, 'samples': 100})
if behavior.get('low_recall'):
    next(item for item in measurements if item['name'] == 'quality.recall')['value'] = 0.5
if behavior.get('missing'):
    measurements.pop()
if behavior.get('bad_accounting'):
    next(item for item in measurements if item['name'] == 'requests.admitted')['value'] = 80
value = {'schema_version': 1, 'kind': 'moirai-capacity-adapter-result',
         'scenario_id': scenario['id'], 'measurements': measurements}
if behavior.get('malformed'):
    value['unexpected'] = True
print(json.dumps(value, sort_keys=True))
""",
            encoding="utf-8",
        )
        assertions = [
            {"metric": "correctness.acknowledged_write_loss", "comparison": "equal", "threshold": 0},
            {"metric": "correctness.partial_transactions", "comparison": "equal", "threshold": 0},
            {"metric": "correctness.silent_truncations", "comparison": "equal", "threshold": 0},
            {"metric": "correctness.orphaned_work", "comparison": "equal", "threshold": 0},
            {"metric": "quality.recall", "comparison": "at_least", "threshold": 0.95},
        ]
        self.scenario = {
            "id": "complete-sweep",
            "adapter": "fixture",
            "coverage": [item for item in COVERAGE if item != "dataset:spatial"],
            "required_metrics": list(METRICS),
            "assertions": assertions,
            "workload": {
                "duration_seconds": 0.02,
                "dataset_seed": 17,
                "dataset_bytes": 536870912,
                "offered_rate": 800,
                "concurrency": 64,
                "neighbor_count": 100,
            },
        }
        self.spatial_scenario = dict(self.scenario)
        self.spatial_scenario["id"] = "spatial-capacity-sweep"
        self.spatial_scenario["coverage"] = [
            item
            for item in COVERAGE
            if item == "dataset:spatial"
            or item.startswith(("operation:", "load:", "activity:", "endurance:"))
        ]
        self.write_catalog()
        self.write_execution()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def decision_documents(self, status: str = "supported") -> tuple[dict[str, object], dict[str, object]]:
        approval = capability_approval(self.commit, self.artifact_digest, status)
        approval_digest = hashlib.sha256(
            (json.dumps(approval, sort_keys=True, separators=(",", ":")) + "\n").encode()
        ).hexdigest()
        envelope = capability_envelope(self.commit, self.artifact_digest, approval_digest, status)
        return approval, envelope

    def write_decision(self, status: str = "supported") -> None:
        approval, envelope = self.decision_documents(status)
        write_canonical_json(self.capability_approval, approval)
        write_canonical_json(self.capability_envelope, envelope)

    def write_catalog(self) -> None:
        write_json(
            self.catalog,
            {
                "schema_version": 2,
                "kind": "moirai-capacity-catalog",
                "required_coverage": [item for item in COVERAGE if item != "dataset:spatial"],
                "conditional_coverage": {"spatial": ["dataset:spatial"]},
                "scenarios": [self.scenario, self.spatial_scenario],
            },
        )

    def write_execution(self, *, timeout: float = 5, maximum: int = 65536) -> None:
        write_json(
            self.execution,
            {
                "schema_version": 1,
                "execution_class": "test",
                "adapters": [
                    {
                        "name": "fixture",
                        "command": [sys.executable, str(self.adapter), str(self.behavior)],
                        "timeout_seconds": timeout,
                        "max_output_bytes": maximum,
                    }
                ],
            },
        )

    def run_harness(self, output: str = "output") -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "run",
                "--catalog",
                str(self.catalog),
                "--execution",
                str(self.execution),
                "--environment",
                str(self.environment),
                "--capability-envelope",
                str(self.capability_envelope),
                "--capability-approval",
                str(self.capability_approval),
                "--repository",
                str(self.repository),
                "--artifact",
                str(self.artifact),
                "--output",
                str(self.root / output),
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )

    def verify(self, output: str = "output") -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), "verify", "--output", str(self.root / output)],
            capture_output=True,
            text=True,
            timeout=10,
        )

    def result(self, output: str = "output") -> dict[str, object]:
        return json.loads((self.root / output / "result.json").read_text(encoding="utf-8"))

    def test_complete_run_captures_inputs_metrics_and_verifies_hashes(self) -> None:
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = self.result()
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["release_commit"], self.commit)
        self.assertEqual(result["artifact_sha256"], self.artifact_digest)
        self.assertEqual(result["observed_coverage"], COVERAGE)
        self.assertEqual(result["environment"], environment())
        self.assertEqual(self.verify().returncode, 0)
        partial = json.loads((self.root / "output" / "scenario-complete-sweep-partial.json").read_text())
        self.assertEqual(len(partial["measurements"]), len(METRICS))
        self.assertTrue(all(item["passed"] for item in partial["assertions"]))
        input_value = json.loads((self.root / "output" / "scenario-complete-sweep-input.json").read_text())
        encoded = json.dumps(self.scenario["workload"], sort_keys=True, separators=(",", ":")).encode() + b"\n"
        self.assertEqual(input_value["scenario"]["workload_sha256"], hashlib.sha256(encoded).hexdigest())

    def test_missing_declared_coverage_fails_before_creating_output(self) -> None:
        self.scenario["coverage"] = self.scenario["coverage"][:-1]
        self.write_catalog()
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertIn("missing_coverage", completed.stderr)
        self.assertFalse((self.root / "output").exists())

    def test_missing_capability_decision_fails_closed(self) -> None:
        self.capability_envelope.unlink()
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2)
        self.assertIn("unsafe_file", completed.stderr)
        self.assertFalse((self.root / "output").exists())

    def test_missing_or_replayed_approval_fails_closed(self) -> None:
        self.capability_approval.unlink()
        missing = self.run_harness("missing-approval")
        self.assertEqual(missing.returncode, 2)
        self.assertIn("unsafe_file", missing.stderr)
        approval, envelope = self.decision_documents()
        envelope["spatial"]["approved_by"] = "different-review-board"
        write_canonical_json(self.capability_approval, approval)
        write_canonical_json(self.capability_envelope, envelope)
        replayed = self.run_harness("replayed-approval")
        self.assertEqual(replayed.returncode, 2)
        self.assertIn("approval_mismatch", replayed.stderr)

    def test_exclusion_approval_binds_complete_risk_terms(self) -> None:
        self.write_decision("excluded")
        envelope = json.loads(self.capability_envelope.read_text(encoding="utf-8"))
        envelope["spatial"]["risk"]["owner"] = "different-owner"
        write_canonical_json(self.capability_envelope, envelope)
        replayed = self.run_harness("changed-risk")
        self.assertEqual(replayed.returncode, 2)
        self.assertIn("approval_mismatch", replayed.stderr)

    def test_artifact_and_repository_identity_are_derived(self) -> None:
        self.artifact.write_bytes(b"different artifact\n")
        artifact = self.run_harness("changed-artifact")
        self.assertEqual(artifact.returncode, 2)
        self.assertIn("identity_mismatch", artifact.stderr)
        self.artifact.write_bytes(b"qualified artifact\n")
        (self.repository / "source.txt").write_text("next source\n", encoding="utf-8")
        subprocess.run(["git", "add", "source.txt"], cwd=self.repository, check=True)
        subprocess.run(
            ["git", "-c", "user.name=Capacity Test", "-c", "user.email=capacity@example.invalid", "commit", "-q", "-m", "next"],
            cwd=self.repository,
            check=True,
        )
        repository = self.run_harness("changed-repository")
        self.assertEqual(repository.returncode, 2)
        self.assertIn("identity_mismatch", repository.stderr)

    def test_adapter_mutation_is_detected_before_success_publication(self) -> None:
        write_json(
            self.behavior,
            {"mutate_path": str(self.repository / "source.txt"), "mutate_value": "changed source\n"},
        )
        source_changed = self.run_harness("source-changed")
        self.assertEqual(source_changed.returncode, 2)
        source_result = self.result("source-changed")
        self.assertEqual(source_result["status"], "failed")
        self.assertEqual(source_result["failure"]["code"], "invalid_repository")

        subprocess.run(["git", "restore", "source.txt"], cwd=self.repository, check=True)
        write_json(
            self.behavior,
            {"mutate_path": str(self.artifact), "mutate_value": "changed artifact\n"},
        )
        artifact_changed = self.run_harness("artifact-changed")
        self.assertEqual(artifact_changed.returncode, 2)
        artifact_result = self.result("artifact-changed")
        self.assertEqual(artifact_result["status"], "failed")
        self.assertEqual(artifact_result["failure"]["code"], "input_changed")

    def test_noncanonical_capability_decision_is_rejected(self) -> None:
        _, envelope = self.decision_documents()
        write_json(self.capability_envelope, envelope)
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2)
        self.assertIn("noncanonical_input", completed.stderr)
        self.assertFalse((self.root / "output").exists())

    def test_capability_decision_for_another_artifact_is_rejected(self) -> None:
        approval = capability_approval(self.commit, "f" * 64)
        digest = hashlib.sha256(
            (json.dumps(approval, sort_keys=True, separators=(",", ":")) + "\n").encode()
        ).hexdigest()
        decision = capability_envelope(self.commit, "f" * 64, digest)
        write_canonical_json(self.capability_approval, approval)
        write_canonical_json(self.capability_envelope, decision)
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2)
        self.assertIn("identity_mismatch", completed.stderr)
        self.assertFalse((self.root / "output").exists())

    def test_excluded_spatial_campaign_retains_decision_and_full_other_coverage(self) -> None:
        common = [item for item in COVERAGE if item != "dataset:spatial"]
        non_spatial = dict(self.scenario)
        non_spatial["id"] = "supported-capacity-sweep"
        non_spatial["coverage"] = common
        spatial = dict(self.spatial_scenario)
        write_json(
            self.catalog,
            {
                "schema_version": 2,
                "kind": "moirai-capacity-catalog",
                "required_coverage": common,
                "conditional_coverage": {"spatial": ["dataset:spatial"]},
                "scenarios": [non_spatial, spatial],
            },
        )
        self.write_decision("excluded")
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = self.result()
        self.assertEqual(result["observed_coverage"], common)
        self.assertEqual([item["id"] for item in result["scenarios"]], ["supported-capacity-sweep"])
        self.assertEqual(result["capability_envelope"]["spatial"]["risk"]["id"], "spatial-exclusion-risk")
        self.assertEqual(self.verify().returncode, 0)

    def test_exclusion_cannot_hide_non_spatial_coverage_in_spatial_scenario(self) -> None:
        self.spatial_scenario["coverage"] = ["dataset:spatial", "dataset:relational"]
        self.write_catalog()
        self.write_decision("excluded")
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2)
        self.assertIn("mixes spatial and non-spatial datasets", completed.stderr)

    def test_exclusion_requires_unexpired_risk_and_approval_digest(self) -> None:
        _, decision = self.decision_documents("excluded")
        decision["spatial"]["risk"]["expires_at"] = "2025-06-01T00:00:00Z"
        write_canonical_json(self.capability_envelope, decision)
        expired = self.run_harness("expired")
        self.assertEqual(expired.returncode, 2)
        self.assertIn("expired_risk", expired.stderr)
        _, decision = self.decision_documents("excluded")
        decision["spatial"]["approval_record_sha256"] = "not-a-digest"
        write_canonical_json(self.capability_envelope, decision)
        invalid = self.run_harness("invalid-approval")
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("approval_record_sha256", invalid.stderr)

    def test_coverage_without_corresponding_metric_is_rejected(self) -> None:
        self.scenario["required_metrics"].remove("quality.recall")
        self.scenario["assertions"] = self.scenario["assertions"][:-1]
        self.write_catalog()
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2)
        self.assertIn("missing_metrics", completed.stderr)

    def test_malformed_adapter_output_is_retained_as_failed_final_result(self) -> None:
        write_json(self.behavior, {"malformed": True})
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2)
        result = self.result()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["failure"]["code"], "invalid_adapter_output")
        self.assertEqual(self.verify().returncode, 0)

    def test_missing_metric_and_inconsistent_accounting_fail_closed(self) -> None:
        for index, behavior in enumerate(({"missing": True}, {"bad_accounting": True})):
            write_json(self.behavior, behavior)
            completed = self.run_harness(f"output-{index}")
            self.assertEqual(completed.returncode, 2)
            self.assertIn(self.result(f"output-{index}")["failure"]["code"], {"missing_metrics", "inconsistent_metrics"})

    def test_oversized_output_is_killed_and_reported(self) -> None:
        write_json(self.behavior, {"oversize": 200000})
        self.write_execution(maximum=1024)
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertEqual(self.result()["failure"]["code"], "adapter_output_too_large")

    def test_timeout_kills_adapter_process_group(self) -> None:
        pid_file = self.root / "child.pid"
        write_json(self.behavior, {"spawn_child": True, "pid_file": str(pid_file), "sleep": 30})
        self.write_execution(timeout=2.0)
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(self.result()["failure"]["code"], "adapter_timeout")
        self.assert_child_stopped(pid_file)

    def test_successful_adapter_with_descendants_is_rejected(self) -> None:
        pid_file = self.root / "orphan.pid"
        write_json(self.behavior, {"spawn_child": True, "pid_file": str(pid_file)})
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertEqual(self.result()["failure"]["code"], "adapter_descendants")
        self.assert_child_stopped(pid_file)

    def test_output_rejection_cleans_resistant_descendants(self) -> None:
        pid_file = self.root / "output-child.pid"
        write_json(self.behavior, {"spawn_child": True, "pid_file": str(pid_file), "oversize": 200000})
        self.write_execution(maximum=1024)
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertIn(self.result()["failure"]["code"], ("adapter_output_too_large", "adapter_descendants"))
        self.assert_child_stopped(pid_file)

    def assert_child_stopped(self, pid_file):
        child_pid = int(pid_file.read_text())
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                break
            status = pathlib.Path(f"/proc/{child_pid}/status")
            if status.exists() and "State:\tZ" in status.read_text():
                break
            time.sleep(0.02)
        else:
            os.kill(child_pid, signal.SIGKILL)
            self.fail("adapter child remained alive after timeout")

    def test_create_only_output_refuses_reuse(self) -> None:
        self.assertEqual(self.run_harness().returncode, 0)
        second = self.run_harness()
        self.assertEqual(second.returncode, 2)
        self.assertIn("output_exists", second.stderr)

    def test_tampering_is_detected_by_verifier(self) -> None:
        self.assertEqual(self.run_harness().returncode, 0)
        partial = self.root / "output" / "scenario-complete-sweep-partial.json"
        partial.write_bytes(partial.read_bytes() + b" ")
        verified = self.verify()
        self.assertEqual(verified.returncode, 2)
        self.assertRegex(verified.stderr, "invalid_digest|noncanonical_manifest")

    def test_noncanonical_manifest_is_rejected_even_with_matching_sidecar(self) -> None:
        self.assertEqual(self.run_harness().returncode, 0)
        result = self.root / "output" / "result.json"
        result.write_bytes(result.read_bytes() + b" ")
        digest = hashlib.sha256(result.read_bytes()).hexdigest()
        (self.root / "output" / "result.json.sha256").write_text(
            f"{digest}  result.json\n", encoding="ascii"
        )
        verified = self.verify()
        self.assertEqual(verified.returncode, 2)
        self.assertIn("noncanonical_manifest", verified.stderr)

    def test_retained_approval_digest_is_recomputed(self) -> None:
        self.assertEqual(self.run_harness().returncode, 0)
        result_path = self.root / "output" / "result.json"
        result = json.loads(result_path.read_text(encoding="utf-8"))
        result["capability_approval_sha256"] = "f" * 64
        rewrite_hashed_json(result_path, result)
        verified = self.verify()
        self.assertEqual(verified.returncode, 2)
        self.assertIn("capability-approval digest differs", verified.stderr)

    def test_scenario_input_must_remain_canonical(self) -> None:
        self.assertEqual(self.run_harness().returncode, 0)
        output = self.root / "output"
        input_path = output / "scenario-complete-sweep-input.json"
        input_path.write_bytes(input_path.read_bytes() + b" ")
        input_digest = hashlib.sha256(input_path.read_bytes()).hexdigest()
        input_path.with_name(input_path.name + ".sha256").write_text(
            f"{input_digest}  {input_path.name}\n", encoding="ascii"
        )
        partial_path = output / "scenario-complete-sweep-partial.json"
        partial = json.loads(partial_path.read_text(encoding="utf-8"))
        input_artifact = next(item for item in partial["artifacts"] if item["path"] == input_path.name)
        input_artifact["bytes"] = len(input_path.read_bytes())
        input_artifact["sha256"] = input_digest
        partial_digest = rewrite_hashed_json(partial_path, partial)
        result_path = output / "result.json"
        result = json.loads(result_path.read_text(encoding="utf-8"))
        reference = next(item for item in result["scenarios"] if item["id"] == "complete-sweep")
        reference["sha256"] = partial_digest
        rewrite_hashed_json(result_path, result)
        verified = self.verify()
        self.assertEqual(verified.returncode, 2)
        self.assertIn("scenario input complete-sweep is not canonical", verified.stderr)

    def test_verifier_recomputes_per_dataset_spatial_semantics(self) -> None:
        self.assertEqual(self.run_harness().returncode, 0)
        output = self.root / "output"
        input_path = output / "scenario-spatial-capacity-sweep-input.json"
        scenario_input = json.loads(input_path.read_text(encoding="utf-8"))
        scenario_input["scenario"]["coverage"] = ["dataset:spatial"]
        input_digest = rewrite_hashed_json(input_path, scenario_input)

        partial_path = output / "scenario-spatial-capacity-sweep-partial.json"
        partial = json.loads(partial_path.read_text(encoding="utf-8"))
        partial["coverage"] = ["dataset:spatial"]
        input_artifact = next(item for item in partial["artifacts"] if item["path"] == input_path.name)
        input_artifact["bytes"] = len(input_path.read_bytes())
        input_artifact["sha256"] = input_digest
        partial_digest = rewrite_hashed_json(partial_path, partial)

        result_path = output / "result.json"
        result = json.loads(result_path.read_text(encoding="utf-8"))
        spatial_reference = next(item for item in result["scenarios"] if item["id"] == "spatial-capacity-sweep")
        spatial_reference["sha256"] = partial_digest
        rewrite_hashed_json(result_path, result)
        verified = self.verify()
        self.assertEqual(verified.returncode, 2)
        self.assertIn("dataset:spatial campaign omits", verified.stderr)

    def test_failed_assertion_retains_and_references_verifiable_partial(self) -> None:
        write_json(self.behavior, {"low_recall": True})
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2)
        result = self.result()
        self.assertEqual(result["failure"]["code"], "acceptance_failed")
        self.assertEqual(len(result["scenarios"]), 1)
        self.assertFalse(result["scenarios"][0]["passed"])
        self.assertEqual(self.verify().returncode, 0)

    def test_symlinked_input_and_retained_artifact_are_rejected(self) -> None:
        target = self.root / "real-environment.json"
        self.environment.rename(target)
        self.environment.symlink_to(target)
        completed = self.run_harness("symlink-input")
        self.assertEqual(completed.returncode, 2)
        self.assertIn("unsafe_file", completed.stderr)
        self.assertFalse((self.root / "symlink-input").exists())

        self.environment.unlink()
        target.rename(self.environment)
        self.assertEqual(self.run_harness().returncode, 0)
        artifact = self.root / "output" / "scenario-complete-sweep-stderr.txt"
        replacement = self.root / "replacement.txt"
        replacement.write_text("", encoding="utf-8")
        artifact.unlink()
        artifact.symlink_to(replacement)
        verified = self.verify()
        self.assertEqual(verified.returncode, 2)
        self.assertRegex(verified.stderr, "unsafe_file|invalid_manifest")

    def test_unsafe_environment_and_duplicate_json_are_rejected(self) -> None:
        unsafe = environment()
        unsafe["durability_mode"] = "Flush"
        write_json(self.environment, unsafe)
        completed = self.run_harness("unsafe")
        self.assertEqual(completed.returncode, 2)
        self.assertFalse((self.root / "unsafe").exists())
        self.catalog.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
        duplicate = self.run_harness("duplicate")
        self.assertEqual(duplicate.returncode, 2)
        self.assertIn("invalid_json", duplicate.stderr)


if __name__ == "__main__":
    unittest.main()
