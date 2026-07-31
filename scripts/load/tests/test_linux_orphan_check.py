"""Independent cleanup observations and fail-closed adapter boundaries."""

import json
import os
import pathlib
import signal
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import linux_orphan_check as checker
import run as harness
import test_linux_resource_sample as fixtures


def status(active=0):
    return {"schema_version": 1, "request_id": "load-cleanup", "operation": "status",
        "status": "succeeded", "result": {"operation": "status", "lifecycle": "ready",
        "active_requests": active, "storage_poisoned": False}}


class CleanupTest(unittest.TestCase):
    # Reuse the procfs fixture without duplicating the sampler's test methods.
    def setUp(self):
        fixtures.ResourceSampleTest.setUp(self)
        self.root.chmod(0o700)
        self.baseline = self.root / "baseline.json"
        self.baseline.write_text(json.dumps(self.sample()))
        self.config = self.root / "cleanup.json"
        self.config.write_text(json.dumps({"schema_version": 1, "pid": 42,
            "start_ticks": 123, "executable": str(self.binary),
            "data_directory": str(self.data), "tls_configuration": str(self.root / "tls.json")}))
        self.config.chmod(0o600)
        self.children = self.proc / "42/task/42/children"
        self.children.parent.mkdir(parents=True)
        self.children.write_bytes(b"")
        self.env = {"MOIRAI_LOAD_RESTART_MODE": "none", "MOIRAI_LOAD_BASELINE": str(self.baseline)}

    sample = fixtures.ResourceSampleTest.sample

    def execute(self, response=None):
        with patch.object(checker.common, "run_json", return_value=status() if response is None else response):
            return checker.execute(self.config, self.env, proc=self.proc)

    def test_cleanup_result_uses_real_kernel_fixture_and_status(self):
        result = self.execute()
        self.assertTrue(harness.validate_orphans(result, "normal")["passed"])
        self.assertEqual(result["final_open_file_descriptors"], 1)
        self.children.write_bytes(b"91 92")
        other = self.proc / "42/task/43/children"
        other.parent.mkdir()
        other.write_bytes(b"92 93")
        result = self.execute(status(2))
        self.assertEqual((result["child_processes"], result["active_requests"]), (3, 2))
        self.assertFalse(harness.validate_orphans(result, "normal")["passed"])

    def test_missing_and_malformed_children_never_become_zero(self):
        for raw in (b"-1", b"0", b"2147483648", b"x", b"1 " * 32769):
            self.children.write_bytes(raw)
            with self.subTest(raw=raw[:20]), self.assertRaises(ValueError):
                self.execute()
        self.children.unlink()
        with self.assertRaises(OSError):
            self.execute()

    def test_status_requires_exact_success_and_healthy_typed_response(self):
        for key, value in (("schema_version", True), ("status", "failed_or_uncertain"),
                ("request_id", "other"), ("operation", "drain")):
            response = status()
            response[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.execute(response)
        for key, value in (("active_requests", True), ("active_requests", -1),
                ("storage_poisoned", 0), ("storage_poisoned", True), ("lifecycle", "stopping"),
                ("operation", "drain"), ("extra", 1)):
            response = status()
            response["result"][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.execute(response)

    def test_process_replacement_after_status_fails(self):
        def replace(*args):
            path = self.proc / "42/stat"
            path.write_bytes(path.read_bytes().replace(b"123", b"124"))
            return status()
        with patch.object(checker.common, "run_json", side_effect=replace), self.assertRaises(checker.resources.SampleError):
            checker.execute(self.config, self.env, proc=self.proc)

    def test_invalid_baseline_and_restart_are_rejected(self):
        for mode in ("graceful", "unclean", ""):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                checker.execute(self.config, dict(self.env, MOIRAI_LOAD_RESTART_MODE=mode), proc=self.proc)
        self.baseline.write_text('{}')
        with self.assertRaises(ValueError):
            self.execute()

    def configure_cgroup(self):
        self.cgroup = self.root / "cgroup"
        self.cgroup.mkdir()
        (self.cgroup / "cgroup.type").write_bytes(b"domain\n")
        (self.cgroup / "cgroup.procs").write_bytes(b"42\n")
        config = json.loads(self.config.read_text())
        config.update(schema_version=2, cgroup_directory=str(self.cgroup))
        self.config.write_text(json.dumps(config))
        self.addCleanup(patch.stopall)
        patch.object(checker, "require_cgroup_v2").start()

    def test_cgroup_detects_reparented_members_and_nested_sessions(self):
        self.configure_cgroup()
        self.assertTrue(harness.validate_orphans(self.execute(), "normal")["passed"])
        # No direct children remain; the cgroup still contains detached work.
        (self.cgroup / "cgroup.procs").write_bytes(b"42\n91\n")
        nested = self.cgroup / "nested"
        nested.mkdir()
        (nested / "cgroup.type").write_bytes(b"domain\n")
        (nested / "cgroup.procs").write_bytes(b"92\n93\n")
        result = self.execute()
        self.assertEqual(result["child_processes"], 3)
        self.assertFalse(harness.validate_orphans(result, "normal")["passed"])

    def test_cgroup_rejects_missing_service_and_malformed_members(self):
        self.configure_cgroup()
        for raw in (b"", b"91\n", b"42\n42\n", b"42\n0\n", b"-1", b"42\n2147483648",
                    b"42\nx", b"1 " * 524289):
            (self.cgroup / "cgroup.procs").write_bytes(raw)
            with self.subTest(raw=raw[:20]), self.assertRaises(ValueError):
                self.execute()
        (self.cgroup / "cgroup.procs").unlink()
        with self.assertRaises(OSError):
            self.execute()

    def test_cgroup_rejects_threaded_domains_links_and_changes(self):
        self.configure_cgroup()
        for raw in (b"threaded\n", b"domain threaded\n", b"domain invalid\n", b""):
            (self.cgroup / "cgroup.type").write_bytes(raw)
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.execute()
        (self.cgroup / "cgroup.type").write_bytes(b"domain\n")
        link = self.cgroup / "alias"
        link.symlink_to(self.root)
        with self.assertRaises(ValueError):
            self.execute()
        link.unlink()
        def changed(*args):
            (self.cgroup / "cgroup.procs").write_bytes(b"42\n91\n")
            return status()
        with patch.object(checker.common, "run_json", side_effect=changed), self.assertRaises(ValueError):
            checker.execute(self.config, self.env, proc=self.proc)

    def test_cgroup_traversal_is_bounded_and_rejects_replaced_root(self):
        self.configure_cgroup()
        with self.assertRaises(checker.resources.SampleError):
            checker.cgroup_members(self.cgroup, 42, time.monotonic() - 1)
        original = checker.os.scandir
        def replaced(fd):
            self.cgroup.rename(self.root / "previous")
            self.cgroup.mkdir()
            return original(fd)
        with patch.object(checker.os, "scandir", side_effect=replaced), self.assertRaises(ValueError):
            checker.cgroup_members(self.cgroup, 42, time.monotonic() + 3)

    @unittest.skipUnless(sys.platform == "linux", "requires native Linux cgroupfs")
    def test_ordinary_directory_cannot_impersonate_cgroupfs(self):
        descriptor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaises(ValueError):
                checker.require_cgroup_v2(descriptor)
        finally:
            os.close(descriptor)

    @unittest.skipUnless(sys.platform == "linux", "requires native Linux cgroup v2")
    def test_native_reparented_new_session_remains_observable(self):
        membership = pathlib.Path("/proc/self/cgroup").read_text().splitlines()
        unified = [line[3:] for line in membership if line.startswith("0::")]
        self.assertEqual(len(unified), 1, "native test requires cgroup v2")
        directory = checker.common.safe_path("/sys/fs/cgroup" + unified[0])
        # The launcher exits after creating a new session. Its surviving child
        # is no longer in the test process's ancestry or process group.
        code = "import subprocess,sys; p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)'], start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); print(p.pid)"
        launcher = subprocess.run([sys.executable, "-c", code], capture_output=True, check=True, timeout=5)
        child = int(launcher.stdout)
        try:
            self.assertEqual(os.getpgid(child), child)
            observed = checker.cgroup_members(directory, os.getpid(), time.monotonic() + 3)
            self.assertIn(child, observed)
            self.assertNotEqual(child, os.getpid())
        finally:
            os.kill(child, signal.SIGKILL)

    def test_cli_diagnostic_is_fixed_and_has_no_result(self):
        result = subprocess.run([sys.executable, checker.__file__], capture_output=True, timeout=5)
        self.assertEqual((result.returncode, result.stdout, result.stderr),
            (2, b"", b"moirai: cleanup check unavailable\n"))

    @unittest.skipUnless(sys.platform == "linux", "requires native Linux procfs")
    def test_native_child_is_observed(self):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            self.assertGreaterEqual(checker.child_count(pathlib.Path(f"/proc/{os.getpid()}"), time.monotonic() + 3), 1)
        finally:
            child.kill()
            child.wait()


if __name__ == "__main__":
    unittest.main()
