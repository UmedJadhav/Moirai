"""Activation contract tests; never contact the host service manager."""

import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "systemd_activate.py"
SPEC = importlib.util.spec_from_file_location("systemd_activate", SCRIPT)
ADAPTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ADAPTER)


class ActivationTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = pathlib.Path(self.temporary.name)
        self.release = self.root / "1.0.0"
        (self.release / "bin").mkdir(parents=True)
        self.binary = self.release / "bin/moirai-server"
        self.binary.write_bytes(b"fixture executable")
        self.binary.chmod(0o755)
        self.controller = self.root / "systemctl"
        self.controller.write_bytes(b"never executed")
        self.controller.chmod(0o755)
        self.config = self.root / "server.json"
        self.config.write_bytes(b"private fixture")
        self.config.chmod(0o600)
        self.proc = self.root / "proc"
        process = self.proc / "42"
        process.mkdir(parents=True)
        (process / "exe").symlink_to(self.binary)
        (process / "cmdline").write_bytes(b"moirai-server\0" + os.fsencode(self.config) + b"\0")
        (process / "stat").write_bytes(b"42 (name with ) parentheses) S " + b"0 " * 18 + b"123 0\n")
        self.state = dict(LoadState="loaded", ActiveState="active", SubState="running",
            MainPID="42", ControlPID="0", InvocationID="2" * 32,
            Type="simple", KillMode="control-group")

    def encoded(self, **changes):
        return "".join(f"{key}={value}\n" for key, value in dict(self.state, **changes).items()).encode()

    def run_activation(self, after=None, restart_failure=False, before=None):
        calls, deadlines = [], []
        shows = 0

        def command(argv, deadline):
            nonlocal shows
            calls.append(argv)
            deadlines.append(deadline)
            if "restart" in argv:
                if restart_failure:
                    raise ADAPTER.ActivationError("uncertain restart")
                return b""
            shows += 1
            if shows == 1:
                return before or self.encoded(InvocationID="1" * 32)
            if after:
                return after(shows)
            return self.encoded()

        self.calls, self.deadlines = calls, deadlines
        return ADAPTER.activate(self.controller, self.release, self.config, 1,
            proc=self.proc, command=command)

    def test_new_invocation_and_exact_process_confirm_activation(self):
        report = self.run_activation()
        self.assertEqual(report["scope"], "process_identity")
        self.assertEqual(report["pid"], 42)
        self.assertEqual(report["invocation_id"], "2" * 32)
        self.assertEqual(sum("restart" in argv for argv in self.calls), 1)
        restart = next(argv for argv in self.calls if "restart" in argv)
        self.assertIn("--job-mode=fail", restart)
        self.assertEqual(len(set(self.deadlines)), 1)
        self.assertTrue(all(argv[-1] == "moirai.service" for argv in self.calls))

    def test_controller_properties_reject_ambiguity_and_unsupported_units(self):
        invalid = [self.encoded() + b"MainPID=42\n", self.encoded() + b"Other=x\n",
            self.encoded().replace(b"ControlPID=0\n", b""), b"\xff",
            self.encoded(MainPID="../42"), self.encoded(MainPID="-1"),
            self.encoded(InvocationID="bad"), self.encoded(Type="forking"),
            self.encoded(KillMode="process"), self.encoded(ControlPID="9"),
            self.encoded(LoadState="not-found"), b"x" * (ADAPTER.MAX_OUTPUT + 1)]
        for value in invalid:
            with self.subTest(value=value[:40]):
                with self.assertRaises((ADAPTER.ActivationError, UnicodeError)):
                    ADAPTER.properties(value)

    def test_initial_start_accepts_an_inactive_unit_and_exec_type(self):
        self.state["Type"] = "exec"
        report = self.run_activation(before=self.encoded(ActiveState="inactive",
            SubState="dead", MainPID="0", InvocationID=""))
        self.assertEqual(report["status"], "succeeded")

    def test_busy_unit_is_rejected_before_restart(self):
        with self.assertRaises(ADAPTER.ActivationError):
            self.run_activation(before=self.encoded(ActiveState="activating"))
        self.assertEqual(len(self.calls), 1)

    def test_restart_failure_is_never_retried(self):
        with self.assertRaises(ADAPTER.ActivationError):
            self.run_activation(restart_failure=True)
        self.assertEqual(len(self.calls), 2)

    def test_failed_service_is_not_success(self):
        with self.assertRaises(ADAPTER.ActivationError):
            self.run_activation(after=lambda _: self.encoded(ActiveState="failed"))
        self.assertEqual(sum("restart" in argv for argv in self.calls), 1)

    def test_old_invocation_and_wrong_arguments_never_confirm(self):
        started = time.monotonic()
        with self.assertRaises(ADAPTER.ActivationError):
            self.run_activation(after=lambda _: self.encoded(InvocationID="1" * 32))
        self.assertLess(time.monotonic() - started, 3)
        (self.proc / "42/cmdline").write_bytes(b"moirai-server\0wrong-config\0")
        with self.assertRaises(ADAPTER.ActivationError):
            self.run_activation()

    def test_process_executable_and_start_metadata_are_required(self):
        executable = self.proc / "42/exe"
        executable.unlink()
        executable.symlink_to(self.controller)
        with self.assertRaises(ADAPTER.ActivationError):
            ADAPTER.process_identity(self.proc, "42", ADAPTER.identity(self.binary), self.config)
        executable.unlink()
        executable.symlink_to(self.binary)
        (self.proc / "42/stat").write_bytes(b"invalid")
        with self.assertRaises(ADAPTER.ActivationError):
            ADAPTER.process_identity(self.proc, "42", ADAPTER.identity(self.binary), self.config)

    def test_input_mutation_after_restart_prevents_success(self):
        def changed(shows):
            if shows == 2:
                self.config.write_bytes(b"changed after restart")
            return self.encoded()
        with self.assertRaises(ADAPTER.ActivationError):
            self.run_activation(after=changed)

    def test_input_mutation_during_initial_inspection_prevents_restart(self):
        calls = []

        def command(argv, deadline):
            calls.append(argv)
            self.config.write_bytes(b"changed before restart")
            return self.encoded(InvocationID="1" * 32)

        with self.assertRaises(ADAPTER.ActivationError):
            ADAPTER.activate(self.controller, self.release, self.config, 1,
                proc=self.proc, command=command)
        self.assertEqual(len(calls), 1)
        self.assertNotIn("restart", calls[0])

    def test_process_replacement_during_inspection_is_rejected(self):
        original = ADAPTER.bounded_read
        reads = 0

        def changing(path):
            nonlocal reads
            value = original(path)
            if path.name == "stat":
                reads += 1
                if reads == 2:
                    return value.replace(b"123 0", b"124 0")
            return value

        with mock.patch.object(ADAPTER, "bounded_read", side_effect=changing):
            with self.assertRaises(ADAPTER.ActivationError):
                ADAPTER.process_identity(self.proc, "42",
                    ADAPTER.identity(self.binary), self.config)

    def test_unsafe_inputs_prevent_controller_invocation(self):
        self.binary.chmod(0o777)
        with self.assertRaises(ADAPTER.ActivationError):
            self.run_activation()
        self.assertEqual(self.calls, [])
        self.binary.chmod(0o755)
        self.config.unlink()
        self.config.symlink_to(self.binary)
        with self.assertRaises(ADAPTER.ActivationError):
            self.run_activation()
        self.assertEqual(self.calls, [])

    def test_command_bounds_timeout_failure_and_environment(self):
        with self.assertRaises(ADAPTER.ActivationError):
            ADAPTER.bounded_command([sys.executable, "-c", "print('x'*20000)"], time.monotonic() + 2)
        with self.assertRaises((ADAPTER.ActivationError, subprocess.TimeoutExpired)):
            ADAPTER.bounded_command([sys.executable, "-c", "import time; time.sleep(10)"], time.monotonic() + 0.1)
        with self.assertRaises(ADAPTER.ActivationError):
            ADAPTER.bounded_command([sys.executable, "-c", "raise SystemExit(4)"], time.monotonic() + 2)
        with mock.patch.dict(os.environ, {"DBUS_SYSTEM_BUS_ADDRESS": "private-marker"}):
            output = ADAPTER.bounded_command([sys.executable, "-c",
                "import os; print(os.getenv('DBUS_SYSTEM_BUS_ADDRESS', 'absent'))"], time.monotonic() + 2)
        self.assertEqual(output, b"absent\n")

    def test_cli_help_and_invalid_inputs_do_not_touch_a_manager(self):
        result = subprocess.run([sys.executable, str(SCRIPT), "--help"], capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        with mock.patch.dict(os.environ, {}, clear=True):
            result = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"failed or uncertain", result.stderr)

    @unittest.skipUnless(sys.platform == "linux", "requires native Linux procfs")
    def test_native_procfs_identity_for_a_controlled_child(self):
        script = self.root / "sleeper.py"
        script.write_text("import time; time.sleep(30)\n")
        interpreter = pathlib.Path(sys.executable).resolve()
        child = subprocess.Popen([str(interpreter), str(script)])
        try:
            token = ADAPTER.process_identity(pathlib.Path("/proc"), str(child.pid),
                ADAPTER.identity(interpreter, executable=True), script)
            self.assertTrue(token.isdigit())
        finally:
            child.terminate()
            child.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
