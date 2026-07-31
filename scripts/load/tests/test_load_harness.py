#!/usr/bin/env python3
"""Deterministic tests for the bounded workload coordinator."""

from __future__ import annotations

import json
import importlib.util
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace


SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "run.py"
SPEC = importlib.util.spec_from_file_location("load_contract_under_test", SCRIPT)
HARNESS = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = HARNESS
SPEC.loader.exec_module(HARNESS)
COMMIT = "2" * 40
ARTIFACT = "3" * 64
NAMES = (
    "normal",
    "saturation",
    "slow_peer",
    "connection_churn",
    "snapshot",
    "backup",
    "restart",
    "recovery",
)
EVENTS = {
    "normal": ["steady_state_completed"],
    "saturation": ["overload_rejected"],
    "slow_peer": ["slow_peer_connections_released"],
    "connection_churn": ["connections_closed"],
    "snapshot": ["snapshot_completed"],
    "backup": ["backup_verified"],
    "restart": ["service_restarted"],
    "recovery": ["recovery_started", "whole_store_validated", "recovery_ready"],
}


def write_json(path: pathlib.Path, value: object) -> None:
    path.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")


def scenario(name: str, duration: float = 0.05) -> dict[str, object]:
    value: dict[str, object] = {
        "name": name,
        "duration_seconds": duration,
        "rate_per_second": 200 if name == "normal" else 400,
        "concurrency": 16,
        "read_percent": 80,
        "write_percent": 15,
        "analytical_percent": 5,
        "slow_peer_connections": 4 if name == "slow_peer" else 0,
        "connection_cycles": 20 if name == "connection_churn" else 0,
        "maintenance": name if name in {"snapshot", "backup"} else "none",
        "restart_mode": "graceful" if name == "restart" else "unclean" if name == "recovery" else "none",
    }
    return value


class LoadHarnessTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temporary.name)
        self.catalog = self.root / "scenarios.json"
        write_json(self.catalog, {"schema_version": 1, "scenarios": [scenario(name) for name in NAMES]})
        self.behavior = self.root / "behavior.json"
        write_json(self.behavior, {})
        self.runner = self.root / "runner.py"
        self.sampler = self.root / "sampler.py"
        self.orphans = self.root / "orphans.py"
        self.runner.write_text(
            """import json, os, pathlib, subprocess, sys, time
name = os.environ['MOIRAI_LOAD_SCENARIO']
behavior = json.loads(pathlib.Path(sys.argv[1]).read_text())
setting = behavior.get(name, {})
if setting.get('spawn_child'):
    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])
    pathlib.Path(setting['pid_file']).write_text(str(child.pid))
if setting.get('sleep'):
    time.sleep(setting['sleep'])
events = {
 'normal':['steady_state_completed'], 'saturation':['overload_rejected'],
 'slow_peer':['slow_peer_connections_released'], 'connection_churn':['connections_closed'],
 'snapshot':['snapshot_completed'], 'backup':['backup_verified'],
 'restart':['service_restarted'],
 'recovery':['recovery_started','whole_store_validated','recovery_ready']
}[name]
recovery = []
if name == 'recovery':
    recovery = [
      {'event': event, 'elapsed_millis': index + 1, 'validation_passed': True,
       'acknowledged_write_mismatches': 0, 'partial_transactions': 0}
      for index, event in enumerate(events)
    ]
value = {
 'schema_version':1, 'kind':'moirai-load-runner-result', 'scenario':name,
 'offered_requests':100, 'completed_requests':100, 'successful_requests':98,
 'rejected_requests':1, 'cancelled_requests':0, 'failed_requests':1,
 'latency_micros':{'count':99,'p50':10,'p95':20,'p99':30,'maximum':40},
 'errors':[{'code':'internal','count':1}], 'storage_before_bytes':1000,
 'storage_after_bytes':1100, 'events':events, 'recovery_events':recovery
}
if setting.get('malformed'):
    value.pop('latency_micros')
if 'TEST_UNSAFE_SECRET' in os.environ:
    value['secret_leaked'] = True
print(json.dumps(value))
sys.exit(setting.get('exit', 0))
""",
            encoding="utf-8",
        )
        self.sampler.write_text(
            """import json
print(json.dumps({'schema_version':1,'kind':'moirai-resource-sample','rss_bytes':1000,
'cpu_millis':20,'open_file_descriptors':5,'worker_threads':3,'storage_bytes':1100}))
""",
            encoding="utf-8",
        )
        self.orphans.write_text(
            """import json, os, pathlib, sys
behavior = json.loads(pathlib.Path(sys.argv[1]).read_text())
active = 1 if behavior.get('orphans') else 0
baseline = json.loads(pathlib.Path(os.environ['MOIRAI_LOAD_BASELINE']).read_text())
print(json.dumps({'schema_version':1,'kind':'moirai-orphan-check',
'baseline_open_file_descriptors':baseline['open_file_descriptors'] + behavior.get('inflate_fds', 0),
'final_open_file_descriptors':5,
'baseline_worker_threads':baseline['worker_threads'] + behavior.get('inflate_threads', 0),
'final_worker_threads':3,'active_requests':active,'child_processes':0}))
""",
            encoding="utf-8",
        )
        self.execution = self.root / "execution.json"
        self.write_execution()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write_execution(self, execution_class: str = "test", runner_timeout: float = 1.0) -> None:
        write_json(
            self.execution,
            {
                "schema_version": 1,
                "execution_class": execution_class,
                "runner": {
                    "command": [sys.executable, str(self.runner), str(self.behavior)],
                    "timeout_seconds": runner_timeout,
                },
                "resource_sampler": {
                    "command": [sys.executable, str(self.sampler)],
                    "timeout_seconds": 1,
                    "interval_seconds": 0.01,
                },
                "orphan_checker": {
                    "command": [sys.executable, str(self.orphans), str(self.behavior)],
                    "timeout_seconds": 1,
                },
            },
        )

    def run_harness(self, *, dry_run: bool = False, result_name: str = "result.json", env: object = None) -> subprocess.CompletedProcess[str]:
        command = [
            sys.executable,
            str(SCRIPT),
            "--scenarios",
            str(self.catalog),
            "--execution",
            str(self.execution),
            "--release-commit",
            COMMIT,
            "--artifact-sha256",
            ARTIFACT,
            "--result",
            str(self.root / result_name),
        ]
        if dry_run:
            command.append("--dry-run")
        return subprocess.run(command, capture_output=True, text=True, timeout=15, env=env)

    def result(self, name: str = "result.json") -> dict[str, object]:
        return json.loads((self.root / name).read_text(encoding="utf-8"))

    def test_dry_run_validates_complete_catalog_without_running_commands(self) -> None:
        write_json(self.behavior, {"normal": {"exit": 99}})
        completed = self.run_harness(dry_run=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = self.result()
        self.assertEqual(result["status"], "planned")
        self.assertEqual([item["name"] for item in result["scenarios"]], list(NAMES))
        self.assertEqual(result["release_commit"], COMMIT)
        self.assertEqual(result["artifact_sha256"], ARTIFACT)

    def test_checked_in_qualification_catalog_passes_strict_dry_run(self) -> None:
        self.catalog = SCRIPT.parent / "qualification-scenarios.json"
        self.write_execution(execution_class="qualification")
        completed = self.run_harness(dry_run=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = self.result()
        self.assertEqual(result["execution_class"], "qualification")
        self.assertEqual([item["name"] for item in result["scenarios"]], list(NAMES))

    def test_qualification_rejects_runner_that_finishes_early(self):
        self.catalog = SCRIPT.parent / "qualification-scenarios.json"
        self.write_execution(execution_class="qualification")
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertEqual(self.result()["failure"]["code"], "qualification_duration_short")
        self.assertEqual(self.result()["execution_class"], "qualification")

    def test_qualification_duration_load_and_terminal_boundaries(self):
        workload = SimpleNamespace(name="normal", duration=1.5, rate=3)
        for counts, elapsed, expected in (
            ({"offered_requests": 5, "completed_requests": 5}, 1499, "qualification_duration_short"),
            ({"offered_requests": 4, "completed_requests": 4}, 1500, "qualification_load_short"),
            ({"offered_requests": 5, "completed_requests": 4}, 1500, "qualification_requests_unfinished"),
        ):
            with self.subTest(expected=expected), self.assertRaises(HARNESS.HarnessError) as raised:
                HARNESS.validate_qualification_work(workload, counts, elapsed)
            self.assertEqual(raised.exception.code, expected)
        HARNESS.validate_qualification_work(workload, {"offered_requests": 5, "completed_requests": 5}, 1500)

    def test_decimal_workload_boundaries_do_not_add_phantom_work(self):
        # Cover every millisecond across a floating-point exponent boundary.
        for millis in range(1900, 2201):
            workload = SimpleNamespace(name="normal", duration=millis / 1000, rate=1000)
            counts = {"offered_requests": millis, "completed_requests": millis}
            with self.subTest(millis=millis):
                HARNESS.validate_qualification_work(workload, counts, millis)
                with self.assertRaises(HARNESS.HarnessError) as raised:
                    HARNESS.validate_qualification_work(workload, counts, millis - 1)
                self.assertEqual(raised.exception.code, "qualification_duration_short")
                with self.assertRaises(HARNESS.HarnessError) as raised:
                    HARNESS.validate_qualification_work(workload,
                        {"offered_requests": millis - 1, "completed_requests": millis - 1}, millis)
                self.assertEqual(raised.exception.code, "qualification_load_short")

    def test_fractional_request_and_millisecond_targets_still_round_up(self):
        workload = SimpleNamespace(name="normal", duration=2.0071, rate=1000)
        counts = {"offered_requests": 2008, "completed_requests": 2008}
        HARNESS.validate_qualification_work(workload, counts, 2008)
        with self.assertRaises(HARNESS.HarnessError) as raised:
            HARNESS.validate_qualification_work(workload, counts, 2007)
        self.assertEqual(raised.exception.code, "qualification_duration_short")
        with self.assertRaises(HARNESS.HarnessError) as raised:
            HARNESS.validate_qualification_work(workload,
                {"offered_requests": 2007, "completed_requests": 2007}, 2008)
        self.assertEqual(raised.exception.code, "qualification_load_short")

    def test_fake_runner_emits_reconciled_results_for_every_scenario(self) -> None:
        environment = dict(os.environ)
        environment["TEST_UNSAFE_SECRET"] = "must-not-reach-child"
        completed = self.run_harness(env=environment)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = self.result()
        self.assertEqual(result["status"], "completed")
        self.assertEqual(len(result["scenarios"]), 8)
        for item in result["scenarios"]:
            self.assertEqual(item["status"], "completed")
            self.assertEqual(item["storage_growth_bytes"], 100)
            self.assertGreaterEqual(item["resource_summary"]["sample_count"], 1)
            self.assertTrue(item["orphaned_work"]["passed"])
            self.assertEqual(item["resource_baseline"]["open_file_descriptors"], 5)
            self.assertEqual(item["resource_baseline"]["worker_threads"], 3)
            self.assertEqual(item["resource_baseline"]["elapsed_millis"], 0)
        recovery = result["scenarios"][-1]
        self.assertEqual(len(recovery["recovery_events"]), 3)
        self.assertNotIn("command", json.dumps(result))
        self.assertNotIn("must-not-reach-child", json.dumps(result))

    def test_catalog_missing_required_scenario_is_rejected_in_dry_run(self) -> None:
        write_json(self.catalog, {"schema_version": 1, "scenarios": [scenario(name) for name in NAMES[:-1]]})
        completed = self.run_harness(dry_run=True)
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(self.result()["failure"]["code"], "invalid_schema")

    def test_malformed_runner_result_retains_completed_scenario_results(self) -> None:
        write_json(self.behavior, {"saturation": {"malformed": True}})
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2)
        result = self.result()
        self.assertEqual(result["failure"]["code"], "invalid_schema")
        self.assertEqual(result["failure"]["scenario"], "saturation")
        self.assertEqual([item["name"] for item in result["scenarios"]], ["normal"])

    def test_orphaned_work_fails_the_run(self) -> None:
        write_json(self.behavior, {"orphans": True})
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(self.result()["failure"]["code"], "orphaned_work")
        self.assertEqual(self.result()["failure"]["scenario"], "normal")

    def test_inflated_orphan_baselines_fail_even_when_final_counts_fit(self):
        for field in ("inflate_fds", "inflate_threads"):
            write_json(self.behavior, {field: 1})
            with self.subTest(field=field):
                completed = self.run_harness()
                self.assertEqual(completed.returncode, 2, completed.stderr)
                self.assertEqual(self.result()["failure"]["code"], "orphan_baseline_mismatch")

    def test_baseline_precedes_runner_and_failure_prevents_traffic(self):
        marker = self.root / "traffic-started"
        self.runner.write_text(
            f"import pathlib\npathlib.Path({str(marker)!r}).touch()\n" + self.runner.read_text())
        self.sampler.write_text(
            f"import pathlib\nassert not pathlib.Path({str(marker)!r}).exists()\n"
            "raise SystemExit(1)\n")
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertFalse(marker.exists())
        self.assertEqual(self.result()["scenarios"], [])

    def test_runner_cannot_replace_the_coordinator_baseline(self):
        self.runner.write_text(
            "import json, os, pathlib\n"
            "baseline = pathlib.Path(os.environ['MOIRAI_LOAD_OUTPUT']).with_name("
            "os.environ['MOIRAI_LOAD_SCENARIO'] + '-baseline.json')\n"
            "value = json.loads(baseline.read_text())\n"
            "value['open_file_descriptors'] += 1\n"
            "baseline.write_text(json.dumps(value))\n" + self.runner.read_text())
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertEqual(self.result()["failure"]["code"], "orphan_baseline_mismatch")

    def test_runner_timeout_kills_its_process_group_and_cleans_workspace(self) -> None:
        pid_file = self.root / "child.pid"
        catalog = [scenario(name) for name in NAMES]
        # Leave room for both Python processes to start under parallel builds;
        # the 30-second sleeper must still be killed by the coordinator deadline.
        catalog[0]["duration_seconds"] = 2.0
        write_json(self.catalog, {"schema_version": 1, "scenarios": catalog})
        write_json(self.behavior, {"normal": {"spawn_child": True, "sleep": 30, "pid_file": str(pid_file)}})
        self.write_execution(runner_timeout=0.05)
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(self.result()["failure"]["code"], "runner_timeout")
        child_pid = int(pid_file.read_text(encoding="utf-8"))
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.02)
        else:
            os.kill(child_pid, signal.SIGKILL)
            self.fail("runner child survived process-group termination")
        self.assertEqual(list(self.root.glob(".load-*.tmp")), [])

    def test_unknown_result_file_is_not_overwritten_or_executed(self) -> None:
        result = self.root / "result.json"
        result.write_text("operator notes", encoding="utf-8")
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(result.read_text(encoding="utf-8"), "operator notes")

    def install_leaking_child(self, adapter, pid_file):
        # The child announces readiness only after ignoring TERM. A successful
        # leader exit must not hide it from cleanup or make the harness pass.
        child_code = (
            "import os,pathlib,signal,time; "
            "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid())); "
            "time.sleep(30)"
        )
        prefix = (
            "import pathlib,subprocess,sys,time\n"
            f"subprocess.Popen([sys.executable, '-c', {child_code!r}])\n"
            f"while not pathlib.Path({str(pid_file)!r}).exists(): time.sleep(0.005)\n"
        )
        adapter.write_text(prefix + adapter.read_text())

    def assert_child_stopped(self, pid_file):
        pid = int(pid_file.read_text())
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
                # Orphans can remain as zombies until the host init reaps them.
                status = pathlib.Path(f"/proc/{pid}/stat")
                if status.exists() and status.read_bytes().rpartition(b") ")[2].split()[0] == b"Z":
                    return
            except ProcessLookupError:
                return
            except FileNotFoundError:
                return
            time.sleep(0.02)
        os.kill(pid, signal.SIGKILL)
        self.fail("adapter descendant survived cleanup")

    def test_successful_runner_with_live_descendant_fails_and_cleans_group(self):
        pid_file = self.root / "runner-child.pid"
        self.install_leaking_child(self.runner, pid_file)
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertEqual(self.result()["failure"]["code"], "runner_descendants")
        self.assert_child_stopped(pid_file)
        self.assertEqual(list(self.root.glob(".load-*.tmp")), [])

    def test_successful_sampler_and_orphan_checker_cannot_leave_descendants(self):
        for adapter in (self.sampler, self.orphans):
            with self.subTest(adapter=adapter.name):
                original = adapter.read_text()
                pid_file = self.root / (adapter.name + ".pid")
                self.install_leaking_child(adapter, pid_file)
                try:
                    completed = self.run_harness()
                    self.assertEqual(completed.returncode, 2, completed.stderr)
                    self.assertEqual(self.result()["failure"]["code"], "command_descendants")
                    self.assert_child_stopped(pid_file)
                    self.assertEqual(list(self.root.glob(".load-*.tmp")), [])
                finally:
                    adapter.write_text(original)

    def test_timeout_kills_resistant_child_after_leader_exits_on_term(self):
        pid_file = self.root / "resistant-child.pid"
        self.install_leaking_child(self.runner, pid_file)
        write_json(self.behavior, {"normal": {"sleep": 30}})
        self.write_execution(runner_timeout=0.5)
        completed = self.run_harness()
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertEqual(self.result()["failure"]["code"], "runner_timeout")
        self.assert_child_stopped(pid_file)
        self.assertEqual(list(self.root.glob(".load-*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
