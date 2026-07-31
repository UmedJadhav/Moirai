import copy
import datetime as dt
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).parents[1] / "benchmark_evidence.py"
SPEC = importlib.util.spec_from_file_location("benchmark_evidence", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
be = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = be
SPEC.loader.exec_module(be)


POLICY = {
    "max_regression_percent": 5.0,
    "noise_budget_percent": 2.0,
    "minimum_samples": 10,
    "justification": "Five percent protects latency while two percent covers host noise.",
}


class FakeClock:
    def __init__(self):
        self.utc_values = iter(
            [
                dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.timezone.utc),
                dt.datetime(2026, 1, 2, 3, 4, 7, tzinfo=dt.timezone.utc),
            ]
        )
        self.monotonic_values = iter([100.0, 102.25])

    def utc_now(self):
        return next(self.utc_values)

    def monotonic(self):
        return next(self.monotonic_values)


class FakeFacts:
    def collect(self, _repository, *, allow_dirty):
        environment = {
            "rustc_release": "1.85.0",
            "rustc_commit": "a" * 40,
            "cargo_version": "cargo 1.85.0",
            "target": "x86_64-unknown-linux-gnu",
            "os": "Linux",
            "kernel": "6.8.0",
            "architecture": "x86_64",
            "cpu_model": "Reference CPU",
            "logical_cpus": 8,
            "memory_bytes": 16 * 1024**3,
        }
        environment["comparison_fingerprint"] = be._sha256_json(environment)
        return {
            "repository": {
                "commit": "1" * 40,
                "dirty": False,
                "dirty_allowed": allow_dirty,
                "status_sha256": be.hashlib.sha256(b"").hexdigest(),
            },
            "environment": environment,
        }


class DirtyFacts:
    def collect(self, _repository, *, allow_dirty):
        if not allow_dirty:
            raise be.EvidenceError("repository is dirty; commit or pass --allow-dirty")
        raise AssertionError("not used")


class ProcessRunner:
    def __init__(self, *, stdout=b"bounded output\n", stderr=b""):
        self.stdout = stdout
        self.stderr = stderr
        self.argv = None

    def run(self, argv, *, cwd, env, timeout_seconds, max_output_bytes):
        self.argv = list(argv)
        self.cwd = cwd
        self.timeout_seconds = timeout_seconds
        self.max_output_bytes = max_output_bytes
        metrics = {
            "schema_version": 1,
            "measurements": [
                {
                    "name": "requests_per_second",
                    "value": 1000.0,
                    "unit": "ops_per_second",
                    "direction": "higher_is_better",
                    "samples": 10,
                }
            ],
        }
        Path(env["MOIRAI_BENCH_RESULT"]).write_text(json.dumps(metrics), encoding="utf-8")
        return be.CommandResult(exit_code=0, timed_out=False, stdout=self.stdout, stderr=self.stderr)


class CriterionRunner:
    def run(self, argv, *, cwd, env, timeout_seconds, max_output_bytes):
        root = Path(env["CARGO_TARGET_DIR"]) / "criterion" / "dot_product" / "size" / "new"
        root.mkdir(parents=True)
        (root / "estimates.json").write_text(
            json.dumps({"mean": {"point_estimate": 125.0}}), encoding="utf-8"
        )
        (root / "benchmark.json").write_text(
            json.dumps({"full_id": "dot_product/size"}), encoding="utf-8"
        )
        (root / "sample.json").write_text(
            json.dumps({"times": [125.0] * 20}), encoding="utf-8"
        )
        return be.CommandResult(exit_code=0, timed_out=False, stdout=b"criterion\n", stderr=b"")


class FailedRunner:
    def run(self, argv, *, cwd, env, timeout_seconds, max_output_bytes):
        return be.CommandResult(exit_code=9, timed_out=False, stdout=b"failed\n", stderr=b"error\n")


class ChangingFacts(FakeFacts):
    def __init__(self):
        self.calls = 0

    def collect(self, repository, *, allow_dirty):
        facts = super().collect(repository, allow_dirty=allow_dirty)
        self.calls += 1
        facts["repository"]["status_sha256"] = str(self.calls) * 64
        return facts


def comparable_manifest(value, *, commit="1" * 40):
    facts = FakeFacts().collect(Path("."), allow_dirty=False)
    facts["repository"]["commit"] = commit
    return {
        "schema_version": 1,
        **facts,
        "workload": {
            "kind": "process",
            "name": "reference_workload",
            "command": ["./reference-workload", "--fixed-input"],
            "timeout_seconds": 60,
            "max_output_bytes": 4096,
        },
        "policy": copy.deepcopy(POLICY),
        "timing": {
            "started_at": "2026-01-02T03:04:05Z",
            "finished_at": "2026-01-02T03:04:07Z",
            "duration_millis": 2000,
        },
        "status": {"exit_code": 0, "timed_out": False},
        "measurements": [
            {
                "name": "latency",
                "value": value,
                "unit": "milliseconds",
                "direction": "lower_is_better",
                "samples": 10,
            }
        ],
        "artifacts": [
            {
                "path": "artifacts/stderr.txt",
                "bytes": 0,
                "sha256": be.hashlib.sha256(b"").hexdigest(),
            },
            {
                "path": "artifacts/stdout.txt",
                "bytes": 0,
                "sha256": be.hashlib.sha256(b"").hexdigest(),
            },
        ],
    }


class BenchmarkEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.repository = self.root / "repository"
        self.repository.mkdir()
        (self.repository / ".git").mkdir()

    def tearDown(self):
        self.temporary.cleanup()

    def test_process_capture_is_atomic_bounded_and_reproducible(self):
        output = self.root / "run"
        runner = ProcessRunner()
        manifest = be.capture_run(
            repository=self.repository,
            output=output,
            workload={
                "kind": "process",
                "name": "reference_workload",
                "command": ["./workload", "--fixed-input"],
                "timeout_seconds": 60,
                "max_output_bytes": 4096,
            },
            policy=POLICY,
            allow_dirty=False,
            runner=runner,
            facts=FakeFacts(),
            clock=FakeClock(),
        )

        self.assertEqual(manifest["timing"]["duration_millis"], 2250)
        self.assertEqual(manifest["measurements"][0]["value"], 1000.0)
        self.assertEqual(runner.argv, ["./workload", "--fixed-input"])
        self.assertTrue((output / "manifest.json").is_file())
        self.assertFalse(any(self.root.glob(".run.tmp-*")))
        self.assertEqual(be.load_manifest(output / "manifest.json"), manifest)

    def test_criterion_wrapper_uses_checked_in_target_and_extracts_mean(self):
        output = self.root / "criterion-run"
        manifest = be.capture_run(
            repository=self.repository,
            output=output,
            workload={
                "kind": "criterion",
                "package": "moirai-core-types",
                "bench": "vector_metrics",
                "timeout_seconds": 60,
                "max_output_bytes": 4096,
            },
            policy=POLICY,
            allow_dirty=False,
            runner=CriterionRunner(),
            facts=FakeFacts(),
            clock=FakeClock(),
        )

        self.assertEqual(manifest["measurements"][0]["value"], 125.0)
        self.assertEqual(manifest["measurements"][0]["samples"], 20)
        self.assertEqual(manifest["workload"]["command"][0:2], ["cargo", "bench"])
        self.assertTrue(any("estimates.json" in item["path"] for item in manifest["artifacts"]))

    def test_dirty_repository_refusal_creates_no_output(self):
        output = self.root / "refused"
        with self.assertRaisesRegex(be.EvidenceError, "repository is dirty"):
            be.capture_run(
                repository=self.repository,
                output=output,
                workload={
                    "kind": "process",
                    "name": "reference",
                    "command": ["true"],
                    "timeout_seconds": 10,
                    "max_output_bytes": 4096,
                },
                policy=POLICY,
                allow_dirty=False,
                runner=ProcessRunner(),
                facts=DirtyFacts(),
                clock=FakeClock(),
            )
        self.assertFalse(output.exists())

    def test_failed_workload_still_publishes_verifiable_exit_evidence(self):
        output = self.root / "failed-run"
        manifest = be.capture_run(
            repository=self.repository,
            output=output,
            workload={
                "kind": "process",
                "name": "reference",
                "command": ["./workload"],
                "timeout_seconds": 10,
                "max_output_bytes": 4096,
            },
            policy=POLICY,
            allow_dirty=False,
            runner=FailedRunner(),
            facts=FakeFacts(),
            clock=FakeClock(),
        )
        self.assertEqual(manifest["status"]["exit_code"], 9)
        self.assertEqual(manifest["measurements"], [])
        be.load_manifest(output / "manifest.json")
        with self.assertRaisesRegex(be.EvidenceError, "comparable"):
            be.load_manifest(output / "manifest.json", require_comparable=True)

    def test_repository_state_change_prevents_publication(self):
        output = self.root / "changed-state"
        with self.assertRaisesRegex(be.EvidenceError, "changed repository or host state"):
            be.capture_run(
                repository=self.repository,
                output=output,
                workload={
                    "kind": "process",
                    "name": "reference",
                    "command": ["./workload"],
                    "timeout_seconds": 10,
                    "max_output_bytes": 4096,
                },
                policy=POLICY,
                allow_dirty=True,
                runner=ProcessRunner(),
                facts=ChangingFacts(),
                clock=FakeClock(),
            )
        self.assertFalse(output.exists())

    def test_possible_secret_in_output_is_refused_without_partial_publish(self):
        output = self.root / "secret-output"
        runner = ProcessRunner(stdout=b"token=do-not-record\n")
        with self.assertRaisesRegex(be.EvidenceError, "possible secret"):
            be.capture_run(
                repository=self.repository,
                output=output,
                workload={
                    "kind": "process",
                    "name": "reference",
                    "command": ["./workload"],
                    "timeout_seconds": 10,
                    "max_output_bytes": 4096,
                },
                policy=POLICY,
                allow_dirty=False,
                runner=runner,
                facts=FakeFacts(),
                clock=FakeClock(),
            )
        self.assertFalse(output.exists())
        self.assertFalse(any(self.root.glob(".secret-output.tmp-*")))

    def test_comparison_applies_regression_plus_noise_boundary(self):
        baseline = comparable_manifest(100.0)
        within = comparable_manifest(106.9, commit="2" * 40)
        beyond = comparable_manifest(107.1, commit="3" * 40)

        self.assertEqual(be.compare_manifests(baseline, within, POLICY)["verdict"], "pass")
        failed = be.compare_manifests(baseline, beyond, POLICY)
        self.assertEqual(failed["verdict"], "fail")
        self.assertEqual(failed["comparisons"][0]["failure_threshold_percent"], 7.0)

    def test_comparison_rejects_environment_and_policy_mismatch(self):
        baseline = comparable_manifest(100.0)
        candidate = comparable_manifest(101.0, commit="2" * 40)
        candidate["environment"]["kernel"] = "6.9.0"
        facts = dict(candidate["environment"])
        facts.pop("comparison_fingerprint")
        candidate["environment"]["comparison_fingerprint"] = be._sha256_json(facts)
        with self.assertRaisesRegex(be.EvidenceError, "not comparable"):
            be.compare_manifests(baseline, candidate, POLICY)
        candidate = comparable_manifest(101.0, commit="2" * 40)
        changed_policy = copy.deepcopy(POLICY)
        changed_policy["max_regression_percent"] = 6.0
        with self.assertRaisesRegex(be.EvidenceError, "does not exactly match"):
            be.compare_manifests(baseline, candidate, changed_policy)

    def test_schema_rejects_unknown_fields_and_artifact_tampering(self):
        manifest = comparable_manifest(100.0)
        manifest["unexpected"] = True
        with self.assertRaisesRegex(be.EvidenceError, "unknown"):
            be._validate_manifest(manifest)

        run = self.root / "fixture"
        (run / "artifacts").mkdir(parents=True)
        artifact = run / "artifacts" / "stdout.txt"
        artifact.write_bytes(b"expected")
        stderr_artifact = run / "artifacts" / "stderr.txt"
        stderr_artifact.write_bytes(b"")
        manifest = comparable_manifest(100.0)
        manifest["artifacts"] = [
            {
                "path": "artifacts/stdout.txt",
                "bytes": 8,
                "sha256": be.hashlib.sha256(b"expected").hexdigest(),
            },
            {
                "path": "artifacts/stderr.txt",
                "bytes": 0,
                "sha256": be.hashlib.sha256(b"").hexdigest(),
            },
        ]
        (run / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        artifact.write_bytes(b"tampered")
        with self.assertRaisesRegex(be.EvidenceError, "does not match"):
            be.load_manifest(run / "manifest.json")

    def test_sensitive_command_argument_is_rejected(self):
        with self.assertRaisesRegex(be.EvidenceError, "possible secret"):
            be._validate_command(["./workload", "--token=not-allowed"])

    def test_real_runner_bounds_both_output_streams_without_a_shell(self):
        result = be.SubprocessRunner().run(
            [
                sys.executable,
                "-c",
                "import sys; sys.stdout.write('o' * 2048); sys.stderr.write('e' * 2048)",
            ],
            cwd=self.repository,
            env=be._safe_environment(),
            timeout_seconds=10,
            max_output_bytes=1024,
        )
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(len(result.stdout), 1024)
        self.assertEqual(len(result.stderr), 1024)
        self.assertTrue(result.stdout_truncated)
        self.assertTrue(result.stderr_truncated)

    def test_compare_command_atomically_writes_a_failure_report(self):
        baseline_dir = self.root / "baseline"
        candidate_dir = self.root / "candidate"
        baseline_dir.mkdir()
        candidate_dir.mkdir()
        for directory in (baseline_dir, candidate_dir):
            (directory / "artifacts").mkdir()
            (directory / "artifacts" / "stdout.txt").write_bytes(b"")
            (directory / "artifacts" / "stderr.txt").write_bytes(b"")
        (baseline_dir / "manifest.json").write_text(
            json.dumps(comparable_manifest(100.0)), encoding="utf-8"
        )
        (candidate_dir / "manifest.json").write_text(
            json.dumps(comparable_manifest(110.0, commit="2" * 40)), encoding="utf-8"
        )
        output = self.root / "comparison.json"
        result = be.main(
            [
                "compare",
                "--baseline", str(baseline_dir / "manifest.json"),
                "--candidate", str(candidate_dir / "manifest.json"),
                "--output", str(output),
                "--max-regression-percent", "5",
                "--noise-budget-percent", "2",
                "--minimum-samples", "10",
                "--justification", POLICY["justification"],
            ]
        )
        self.assertEqual(result, 1)
        self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["verdict"], "fail")
        self.assertFalse(any(self.root.glob(".comparison.json.tmp-*")))


if __name__ == "__main__":
    unittest.main()
