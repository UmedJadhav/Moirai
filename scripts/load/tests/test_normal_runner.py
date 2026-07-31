"""Normal-load adapter admission, accounting, and subprocess boundaries."""

import copy
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import normal_runner as runner
import run as harness


def environment():
    return {"MOIRAI_LOAD_" + key: value for key, value in {
        "SCENARIO": "normal", "DURATION_SECONDS": "0.1", "RATE_PER_SECOND": "1000",
        "CONCURRENCY": "4", "READ_PERCENT": "100", "WRITE_PERCENT": "0",
        "ANALYTICAL_PERCENT": "0", "SLOW_PEER_CONNECTIONS": "0", "CONNECTION_CYCLES": "0",
        "MAINTENANCE": "none", "RESTART_MODE": "none"}.items()}


def template():
    return {"schema_version": 1, "duration_millis": 500, "rate_per_second": 1,
        "concurrency": 1, "request_timeout_millis": 1000, "max_start_lag_millis": 500,
        "queries": [{"category": "read", "weight": 100, "query": "SELECT * FROM records",
            "expected_count": 0, "expected_sha256": "0" * 64}]}


def report():
    return {"schema_version": 1, "kind": "moirai-traffic-result", "scope": "client_observations",
        "planned_requests": 100, "offered_requests": 100, "completed_requests": 100,
        "successful_requests": 100, "failed_or_uncertain_requests": 0, "result_mismatches": 0,
        "unoffered_requests": 0, "read_requests": 100, "write_requests": 0, "analytical_requests": 0,
        "elapsed_millis": 100, "max_start_lag_micros": 100,
        "latency_micros": {"count": 100, "p50": 5, "p95": 10, "p99": 20, "maximum": 30}, "passed": True}


class NormalRunnerTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = pathlib.Path(self.temporary.name).resolve()
        self.env = environment()
        self.env["MOIRAI_LOAD_OUTPUT"] = str(self.root / "output.json")

    def write(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value))
        path.chmod(0o600)
        return path

    def test_coordinator_inputs_override_template_without_changing_queries(self):
        spec, planned = runner.configure(template(), self.env)
        self.assertEqual((spec["duration_millis"], spec["rate_per_second"], spec["concurrency"], planned), (100, 1000, 4, 100))
        self.assertEqual(spec["queries"], template()["queries"])
        self.assertEqual(template()["duration_millis"], 500)

    def test_unsupported_actions_and_invalid_mix_are_rejected(self):
        for key, value in (("SCENARIO", "recovery"), ("MAINTENANCE", "snapshot"),
                ("RESTART_MODE", "graceful"), ("CONNECTION_CYCLES", "1"),
                ("SLOW_PEER_CONNECTIONS", "1"), ("READ_PERCENT", "99"),
                ("DURATION_SECONDS", "NaN"), ("DURATION_SECONDS", "0.0501"),
                ("CONCURRENCY", "129"), ("RATE_PER_SECOND", "100001")):
            with self.subTest(key=key, value=value), self.assertRaises((ValueError, ArithmeticError)):
                runner.configure(template(), dict(self.env, **{"MOIRAI_LOAD_" + key: value}))

    def test_report_reconciles_to_existing_runner_contract(self):
        spec, planned = runner.configure(template(), self.env)
        result = runner.reconcile(report(), spec, planned, 0.1)
        result.update(storage_before_bytes=8, storage_after_bytes=9)
        workload = harness.Workload("normal", 0.1, 1000, 4, 100, 0, 0, 0, 0, "none", "none")
        validated = harness.validate_runner_inner(result, workload)
        self.assertEqual(validated["storage_growth_bytes"], 1)

    def test_tampered_counters_timing_schema_and_mix_fail_closed(self):
        spec, planned = runner.configure(template(), self.env)
        mutations = [("passed", False), ("schema_version", True), ("completed_requests", 99),
            ("result_mismatches", 1), ("failed_or_uncertain_requests", 1), ("unoffered_requests", 1),
            ("read_requests", 99), ("write_requests", 1), ("elapsed_millis", 99),
            ("max_start_lag_micros", 500001), ("extra", "untrusted")]
        for key, value in mutations:
            changed = report()
            changed[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                runner.reconcile(changed, spec, planned, 0.1)
        with self.assertRaises(ValueError):
            runner.reconcile(report(), spec, planned, 0.09)

    def test_partial_cycle_mix_matches_generator_permutation(self):
        spec = template()
        spec["queries"][0]["weight"] = 75
        second = copy.deepcopy(spec["queries"][0])
        second.update(category="analytical", weight=25)
        spec["queries"].append(second)
        env = dict(self.env, MOIRAI_LOAD_READ_PERCENT="75", MOIRAI_LOAD_ANALYTICAL_PERCENT="25",
                   MOIRAI_LOAD_RATE_PER_SECOND="1010")
        spec, planned = runner.configure(spec, env)
        actual = report()
        for key in ("planned_requests", "offered_requests", "completed_requests", "successful_requests"):
            actual[key] = 101
        actual.update(read_requests=76, analytical_requests=25)
        actual["latency_micros"]["count"] = 101
        self.assertEqual(runner.reconcile(actual, spec, planned, 0.1)["successful_requests"], 101)

    def test_protected_inputs_reject_links_permissions_duplicates_and_size(self):
        path = self.write("input.json", {"a": 1})
        self.assertEqual(runner.protected_json(path, 100), {"a": 1})
        with self.assertRaises(ValueError):
            runner.protected_json(path, 1)
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            runner.protected_json(path, 100)
        path.chmod(0o600)
        path.write_text('{"a":1,"a":2}')
        with self.assertRaises(ValueError):
            runner.protected_json(path, 100)
        link = self.root / "link"
        link.symlink_to(path)
        with self.assertRaises(ValueError):
            runner.protected_json(link, 100)

    def test_execution_measures_storage_and_removes_private_transient_spec(self):
        data = self.root / "data"
        data.mkdir()
        (data / "segment").write_bytes(b"12345678")
        config = self.write("config.json", {"schema_version": 1, "binary": str(pathlib.Path(sys.executable).resolve()),
            "tls_configuration": str(self.root / "tls.json"),
            "traffic_spec": str(self.write("template.json", template())), "data_directory": str(data)})
        def traffic(binary, tls, spec_path, timeout):
            import time
            self.assertEqual(spec_path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(spec_path.parent.parent, self.root)
            self.assertEqual(json.loads(spec_path.read_text())["duration_millis"], 100)
            self.assertGreater(timeout, 1)
            (data / "segment").write_bytes(b"123456789")
            time.sleep(0.11)
            return report()
        with patch.object(runner, "run_traffic", side_effect=traffic):
            result = runner.execute(config, self.env)
        self.assertEqual((result["storage_before_bytes"], result["storage_after_bytes"]), (8, 9))
        self.assertEqual(list(self.root.glob("moirai-traffic-*")), [])
        with patch.object(runner, "run_traffic", side_effect=ValueError("synthetic failure")):
            with self.assertRaises(ValueError):
                runner.execute(config, self.env)
        self.assertEqual(list(self.root.glob("moirai-traffic-*")), [])
        self.root.chmod(0o755)
        try:
            with patch.object(runner, "run_traffic") as execute:
                with self.assertRaises(ValueError):
                    runner.execute(config, self.env)
                execute.assert_not_called()
        finally:
            self.root.chmod(0o700)

    def test_cli_failure_is_fixed_and_does_not_disclose_input(self):
        path = self.write("private-input.json", {"credential": "never-print-this-value"})
        completed = subprocess.run([sys.executable, str(pathlib.Path(runner.__file__)), str(path)],
            capture_output=True, timeout=5)
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(completed.stdout, b"")
        self.assertEqual(completed.stderr, b"moirai: normal workload unavailable\n")

    def test_subprocess_is_bounded_and_does_not_inherit_credentials(self):
        # A fixture launcher is used only to exercise transport bounds, not as
        # evidence that the Rust traffic generator ran.
        launcher = self.root / "launcher"
        launcher.write_text("#!" + sys.executable + "\nimport os,json\nprint(json.dumps({'secret': 'PRIVATE_TEST_SECRET' in os.environ, 'group': os.getpgrp()}))\n")
        launcher.chmod(0o700)
        with patch.dict(os.environ, PRIVATE_TEST_SECRET="sensitive"):
            self.assertEqual(runner.run_traffic(launcher, "unused", "unused", 5), {"secret": False, "group": os.getpgrp()})
        for body, timeout, message in (("print('x'*40000)", 5, "output exceeded limit"),
                ("import time; time.sleep(30)", 0.2, "deadline exceeded"),
                ("raise SystemExit(1)", 5, "traffic failed")):
            launcher.write_text("#!" + sys.executable + "\n" + body + "\n")
            with self.subTest(body=body), self.assertRaisesRegex(ValueError, message):
                runner.run_traffic(launcher, "unused", "unused", timeout)


if __name__ == "__main__":
    unittest.main()
