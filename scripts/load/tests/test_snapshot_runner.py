"""Snapshot interval evidence is required, retained, and independently checked."""

import copy
import pathlib
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import snapshot_runner as runner
import run as harness
import test_normal_runner as fixture


def inputs():
    template = fixture.template()
    template.update(schema_version=2, maintenance="snapshot")
    environment = fixture.environment()
    environment.update(MOIRAI_LOAD_SCENARIO="snapshot", MOIRAI_LOAD_MAINTENANCE="snapshot")
    return template, environment


def report():
    value = fixture.report()
    value.update(schema_version=2, snapshot={"started_micros": 1000, "finished_micros": 2000,
        "successful_before_start": 1, "successful_at_finish": 2, "wal_position": 17})
    return value


def workload():
    return harness.Workload("snapshot", 0.1, 1000, 4, 100, 0, 0, 0, 0, "snapshot", "none")


def result():
    spec, planned = runner.configure(*inputs())
    value = runner.reconcile(report(), spec, planned, 0.1)
    value.update(storage_before_bytes=8, storage_after_bytes=9)
    return value


class SnapshotRunnerTest(unittest.TestCase):
    def test_configuration_preserves_explicit_snapshot_and_coordinator_limits(self):
        spec, planned = runner.configure(*inputs())
        self.assertEqual((spec["schema_version"], spec["maintenance"], planned), (2, "snapshot", 100))
        self.assertEqual(spec["duration_millis"], 100)

    def test_configuration_cannot_silently_upgrade_or_ignore_actions(self):
        for key, value in (("schema_version", 1), ("schema_version", True), ("maintenance", "backup")):
            template, environment = inputs()
            template[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                runner.configure(template, environment)
        for key, value in (("SCENARIO", "normal"), ("MAINTENANCE", "none"),
                ("RESTART_MODE", "graceful"), ("CONCURRENCY", "1"),
                ("SLOW_PEER_CONNECTIONS", "1"), ("RATE_PER_SECOND", "1")):
            template, environment = inputs()
            environment["MOIRAI_LOAD_" + key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                runner.configure(template, environment)

    def test_coordinator_retains_verified_snapshot_interval(self):
        value = result()
        self.assertEqual(value["events"], ["snapshot_completed"])
        normalized = harness.validate_runner_inner(value, workload())
        self.assertEqual(normalized["snapshot"], report()["snapshot"])
        harness.validate_qualification_work(workload(), normalized, 100)

    def test_adapter_and_coordinator_independently_reject_invalid_intervals(self):
        spec, planned = runner.configure(*inputs())
        for key, invalid in (("started_micros", -1), ("finished_micros", 999),
                ("finished_micros", 100000), ("successful_before_start", 0),
                ("successful_at_finish", 0), ("successful_at_finish", 100),
                ("wal_position", 2**64), ("wal_position", True), ("extra", 1)):
            observed = report()
            observed["snapshot"][key] = invalid
            with self.subTest(key=key, value=invalid), self.assertRaises(ValueError):
                runner.reconcile(observed, spec, planned, 0.1)
            declared = result()
            declared["snapshot"][key] = invalid
            with self.subTest(coordinator=key), self.assertRaises(harness.HarnessError):
                harness.validate_runner_inner(declared, workload())

    def test_decimal_deadline_is_exclusive_for_adapter_and_coordinator(self):
        template, environment = inputs()
        environment["MOIRAI_LOAD_DURATION_SECONDS"] = "2.007"
        spec, planned = runner.configure(template, environment)
        observed = report()
        for key in ("planned_requests", "offered_requests", "completed_requests", "successful_requests", "read_requests"):
            observed[key] = planned
        observed["latency_micros"]["count"] = planned
        observed["elapsed_millis"] = 2007
        observed["snapshot"]["finished_micros"] = 2_006_999
        declared = runner.reconcile(observed, spec, planned, 2.008)
        declared.update(storage_before_bytes=8, storage_after_bytes=9)
        profile = harness.Workload("snapshot", 2.007, 1000, 4, 100, 0, 0, 0, 0, "snapshot", "none")
        declared["snapshot"]["finished_micros"] = 2_006_999
        harness.validate_runner_inner(declared, profile)
        for boundary in (2_007_000, 2_007_001):
            declared["snapshot"]["finished_micros"] = boundary
            observed["snapshot"]["finished_micros"] = boundary
            with self.subTest(boundary=boundary), self.assertRaises(harness.HarnessError):
                harness.validate_runner_inner(declared, profile)
            with self.subTest(adapter=boundary), self.assertRaises(ValueError):
                runner.reconcile(observed, spec, planned, 2.008)

    def test_old_runner_schema_is_not_snapshot_qualification_evidence(self):
        old = result()
        old["schema_version"] = 1
        old.pop("snapshot")
        normalized = harness.validate_runner_inner(old, workload())
        with self.assertRaises(harness.HarnessError) as error:
            harness.validate_qualification_work(workload(), normalized, 100)
        self.assertEqual(error.exception.code, "snapshot_evidence_missing")

    def test_snapshot_schema_cannot_be_used_for_another_scenario(self):
        normal = copy.copy(workload())
        normal = harness.Workload("normal", normal.duration, normal.rate, normal.concurrency,
            100, 0, 0, 0, 0, "none", "none")
        value = result()
        value["scenario"] = "normal"
        with self.assertRaises(harness.HarnessError):
            harness.validate_runner_inner(value, normal)
        for version in (True, 3, "2"):
            value = report()
            value["schema_version"] = version
            with self.assertRaises(ValueError):
                runner.reconcile(value, *runner.configure(*inputs()), 0.1)

    def test_cli_failure_is_fixed_and_has_no_partial_result(self):
        completed = subprocess.run([sys.executable, runner.__file__], capture_output=True, timeout=5)
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(completed.stdout, b"")
        self.assertEqual(completed.stderr, b"moirai: snapshot workload unavailable\n")


if __name__ == "__main__":
    unittest.main()
