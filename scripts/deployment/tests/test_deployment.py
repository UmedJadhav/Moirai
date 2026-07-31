#!/usr/bin/env python3
"""Deterministic tests for local deployment and rollback automation."""

from __future__ import annotations

import fcntl
import hashlib
import io
import json
import os
import pathlib
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from typing import Optional


SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "deploy.py"
TARGET = "x86_64-unknown-linux-gnu"
COMMIT = "1" * 40
EPOCH = 1_700_000_000


def digest(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: pathlib.Path, value: object) -> None:
    path.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")


def add_tar_directory(archive: tarfile.TarFile, name: str) -> None:
    member = tarfile.TarInfo(name)
    member.type = tarfile.DIRTYPE
    member.mode = 0o755
    member.uid = 0
    member.gid = 0
    member.uname = "root"
    member.gname = "root"
    member.mtime = EPOCH
    archive.addfile(member)


def add_tar_file(archive: tarfile.TarFile, name: str, payload: bytes, mode=0o755) -> None:
    member = tarfile.TarInfo(name)
    member.size = len(payload)
    member.mode = mode
    member.uid = 0
    member.gid = 0
    member.uname = "root"
    member.gname = "root"
    member.mtime = EPOCH
    archive.addfile(member, io.BytesIO(payload))


def make_bundle(parent: pathlib.Path, version: str, operations=False,
                operation_mode=0o644, omit_operation=None) -> pathlib.Path:
    bundle = parent / f"bundle-{version}"
    bundle.mkdir()
    root = f"moirai-{version}-{TARGET}"
    archive_name = f"{root}.tar.gz"
    with tarfile.open(bundle / archive_name, "w:gz") as archive:
        add_tar_directory(archive, root)
        add_tar_directory(archive, f"{root}/bin")
        add_tar_file(archive, f"{root}/bin/moirai-admin", f"admin-{version}".encode())
        add_tar_file(archive, f"{root}/bin/moirai-server", f"server-{version}".encode())
        if operations:
            add_tar_directory(archive, f'{root}/operations')
            add_tar_directory(archive, f'{root}/operations/linux')
            for name in ('README.md', 'backup_metrics.py', 'custody.py', 'moirai.service',
                         'moirai-backup-metrics.service', 'moirai-backup-metrics.timer',
                         'prometheus.yml', 'moirai-alerts.yml', 'alertmanager.yml'):
                if name != omit_operation:
                    add_tar_file(archive, f'{root}/operations/linux/{name}', name.encode(), operation_mode)

    sbom_names = []
    for package in ("moirai-backup", "moirai-server"):
        name = f"{package}-{version}.cdx.json"
        write_json(
            bundle / name,
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "metadata": {"component": {"name": package}},
                "components": [{"name": "serde", "version": "1.0"}],
                "dependencies": [{"ref": package, "dependsOn": []}],
            },
        )
        sbom_names.append(name)

    subjects = [archive_name] + sbom_names
    write_json(
        bundle / "BUILD-METADATA.json",
        {
            "schema_version": 1,
            "version": version,
            "commit": COMMIT,
            "target": TARGET,
            "source_date_epoch": EPOCH,
            "tools": {
                "rustc": "rustc test",
                "cargo": "cargo test",
                "cargo_cyclonedx": "cargo-cyclonedx 0.5.9",
            },
            "subjects": [{"name": name, "sha256": digest(bundle / name)} for name in subjects],
        },
    )
    checksum_names = ["BUILD-METADATA.json", archive_name] + sbom_names
    (bundle / "SHA256SUMS").write_text(
        "".join(f"{digest(bundle / name)}  {name}\n" for name in checksum_names),
        encoding="ascii",
    )
    return bundle


class DeploymentTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temporary.name)
        self.install = self.root / "install"
        self.data = self.root / "data"
        self.install.mkdir()
        self.data.mkdir()
        self.service_config = self.root / "service.json"
        write_json(self.service_config, {"version": 3})
        self.hook_log = self.root / "hooks.log"
        self.behavior = self.root / "behavior.json"
        write_json(self.behavior, {})
        self.hook_script = self.root / "hook.py"
        self.hook_script.write_text(
            """#!/usr/bin/env python3
import json, os, pathlib, subprocess, sys, time
name = sys.argv[1]
log = pathlib.Path(sys.argv[2])
behavior_path = pathlib.Path(sys.argv[3])
with log.open('a', encoding='utf-8') as target:
    target.write(name + ':' + os.environ.get('MOIRAI_DEPLOY_VERSION', '') + '\\n')
behavior = json.loads(behavior_path.read_text(encoding='utf-8'))
version = os.environ.get('MOIRAI_DEPLOY_VERSION', '')
setting = behavior.get(name + ':' + version, behavior.get(name, {}))
if isinstance(setting, list):
    occurrence = log.read_text(encoding='utf-8').splitlines().count(name + ':' + version)
    setting = setting[min(occurrence - 1, len(setting) - 1)]
if setting.get('child_pid_file'):
    child_code = ('import os,pathlib,signal,time; '
        'signal.signal(signal.SIGTERM, signal.SIG_IGN); '
        'pathlib.Path(' + repr(setting['child_pid_file']) + ').write_text(str(os.getpid())); '
        'time.sleep(30)')
    subprocess.Popen([sys.executable, '-c', child_code])
    while not pathlib.Path(setting['child_pid_file']).exists():
        time.sleep(0.005)
traffic = log.with_suffix('.traffic')
if traffic.exists():
    if name == 'activate' and traffic.read_text() != 'disabled':
        sys.exit(97)
    if name == 'traffic_enable':
        # Simulate an external change completed before a failure or timeout.
        traffic.write_text('enabled')
time.sleep(setting.get('sleep', 0))
if traffic.exists() and name == 'traffic_disable' and setting.get('exit', 0) == 0:
    traffic.write_text('disabled')
sys.exit(setting.get('exit', 0))
""",
            encoding="utf-8",
        )
        self.config = self.root / "deployment.json"
        self.write_config()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def hook(self, name: str, timeout: float = 1.0) -> dict[str, object]:
        result: dict[str, object] = {
            "command": [sys.executable, str(self.hook_script), name, str(self.hook_log), str(self.behavior)],
            "timeout_seconds": timeout,
        }
        if name == "readiness":
            result["interval_milliseconds"] = 10
        if name == "drain":
            result["authentication"] = "mutual_tls_operator"
        return result

    def write_config(self, *, lock_timeout: float = 0.2) -> None:
        write_json(
            self.config,
            {
                "schema_version": 1,
                "service_config": str(self.service_config),
                "data_directory": str(self.data),
                "lock_timeout_seconds": lock_timeout,
                "hooks": {
                    name: self.hook(name, 0.5 if name == "readiness" else 1.0)
                    for name in (
                        "validate_config",
                        "drain",
                        "activate",
                        "readiness",
                        "smoke",
                        "traffic_enable",
                    )
                },
            },
        )

    def run_deploy(
        self,
        bundle: pathlib.Path,
        *,
        result_name: str = "result.json",
        dry_run: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        command = [
            sys.executable,
            str(SCRIPT),
            "--install-root",
            str(self.install),
            "--config",
            str(self.config),
            "--result",
            str(self.root / result_name),
            "deploy",
            "--bundle",
            str(bundle),
        ]
        if dry_run:
            command.append("--dry-run")
        return subprocess.run(command, check=False, capture_output=True, text=True, timeout=10)

    def run_rollback(
        self, version: str, *, result_name: str = "rollback-result.json", dry_run: bool = False
    ) -> subprocess.CompletedProcess[str]:
        command = [
            sys.executable,
            str(SCRIPT),
            "--install-root",
            str(self.install),
            "--config",
            str(self.config),
            "--result",
            str(self.root / result_name),
            "rollback",
            "--to-version",
            version,
        ]
        if dry_run:
            command.append("--dry-run")
        return subprocess.run(command, check=False, capture_output=True, text=True, timeout=10)

    def result(self, name: str = "result.json") -> dict[str, object]:
        return json.loads((self.root / name).read_text(encoding="utf-8"))

    def current(self) -> Optional[str]:
        current = self.install / "current"
        return os.readlink(current).removeprefix("releases/") if current.is_symlink() else None

    def configure_failure(self, name: str, *, sleep: float = 0) -> None:
        write_json(self.behavior, {name: {"exit": 1, "sleep": sleep}})

    def enable_managed_traffic(self) -> None:
        config = json.loads(self.config.read_text())
        config["schema_version"] = 2
        config["hooks"]["traffic_disable"] = self.hook("traffic_disable")
        write_json(self.config, config)
        self.hook_log.with_suffix('.traffic').write_text('enabled')

    def test_managed_traffic_order_for_initial_deploy_upgrade_and_rollback(self):
        self.enable_managed_traffic()
        self.deploy_successfully("1.0.0", "first.json")
        self.assertEqual(self.hook_log.read_text().splitlines(), [
            "validate_config:1.0.0", "traffic_disable:1.0.0", "activate:1.0.0",
            "readiness:1.0.0", "smoke:1.0.0", "traffic_enable:1.0.0",
        ])
        self.hook_log.unlink()
        self.deploy_successfully("1.1.0", "second.json")
        self.assertEqual(self.hook_log.read_text().splitlines(), [
            "validate_config:1.1.0", "traffic_disable:1.1.0", "drain:1.1.0",
            "activate:1.1.0", "readiness:1.1.0", "smoke:1.1.0", "traffic_enable:1.1.0",
        ])
        self.hook_log.unlink()
        self.assertEqual(self.run_rollback("1.0.0").returncode, 0)
        self.assertEqual(self.hook_log.read_text().splitlines(), [
            "validate_config:1.0.0", "traffic_disable:1.0.0", "drain:1.0.0",
            "activate:1.0.0", "readiness:1.0.0", "smoke:1.0.0", "traffic_enable:1.0.0",
        ])

    def test_managed_dry_run_never_changes_traffic(self):
        self.enable_managed_traffic()
        completed = self.run_deploy(make_bundle(self.root, "1.0.0"), dry_run=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(self.hook_log.read_text().splitlines(), ["validate_config:1.0.0"])
        self.assertFalse((self.install / "releases").exists())

    def assert_hook_child_stopped(self, path):
        pid = int(path.read_text())
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
                metadata = pathlib.Path(f"/proc/{pid}/stat")
                if metadata.exists() and metadata.read_bytes().rpartition(b") ")[2].split()[0] == b"Z":
                    return
            except (ProcessLookupError, FileNotFoundError):
                return
            time.sleep(0.02)
        os.kill(pid, 9)
        self.fail("hook child survived coordinator cleanup")

    def test_successful_hook_parent_cannot_leave_descendants_or_advance_deployment(self):
        self.enable_managed_traffic()
        self.deploy_successfully("1.0.0", "first.json")
        bundle = make_bundle(self.root, "1.1.0")
        for name in ("validate_config", "traffic_disable", "drain", "activate", "readiness", "smoke", "traffic_enable"):
            with self.subTest(hook=name):
                self.hook_log.unlink(missing_ok=True)
                pid_file = self.root / (name + ".pid")
                write_json(self.behavior, {name + ":1.1.0": {"child_pid_file": str(pid_file)}})
                completed = self.run_deploy(bundle)
                self.assertEqual(completed.returncode, 2, completed.stderr)
                self.assertEqual(self.result()["failure"]["code"], "hook_descendants")
                self.assertEqual(self.result()["failure"]["step"], name)
                self.assertEqual(self.current(), "1.0.0")
                self.assert_hook_child_stopped(pid_file)
                lines = self.hook_log.read_text().splitlines()
                self.assertEqual(lines.count(name + ":1.1.0"), 1)
                if name != "traffic_enable":
                    self.assertNotIn("traffic_enable:1.1.0", lines)
                if name in ("activate", "readiness", "smoke", "traffic_enable"):
                    self.assertEqual(self.result()["recovery"], "previous_reactivated")
                elif name in ("traffic_disable", "drain"):
                    self.assertEqual(self.result()["recovery"], "recovery_failed")

    def interrupt_deployment_at_hook(self, hook, signum, expected_current):
        self.enable_managed_traffic()
        self.deploy_successfully("1.0.0", "first.json")
        self.hook_log.unlink()
        pid_file = self.root / "interrupted-child.pid"
        write_json(self.behavior, {hook + ":1.1.0": {"sleep": 30, "child_pid_file": str(pid_file)}})
        config = json.loads(self.config.read_text())
        config["hooks"][hook]["timeout_seconds"] = 40
        write_json(self.config, config)
        bundle = make_bundle(self.root, "1.1.0")
        command = [sys.executable, str(SCRIPT), "--install-root", str(self.install),
            "--config", str(self.config), "--result", str(self.root / "result.json"),
            "deploy", "--bundle", str(bundle)]
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 10
            while not pid_file.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(pid_file.exists(), "hook never reached interruption barrier")
            process.send_signal(signum)
            stdout, stderr = process.communicate(timeout=5)
            self.assertEqual(process.returncode, 2, stderr)
            self.assertEqual(stdout, b"")
            result = self.result()
            self.assertEqual(result["failure"]["code"], "interrupted")
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["recovery"], "recovery_failed")
            self.assertIsNone(result["current_version"])
            self.assertEqual(self.current(), expected_current)
            self.assert_hook_child_stopped(pid_file)
            lines = self.hook_log.read_text().splitlines()
            self.assertEqual(lines[-1], hook + ":1.1.0")
            self.assertFalse(any(line.startswith("traffic_enable:") for line in lines))
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)

    def test_sigterm_during_drain_stops_without_reactivation(self):
        self.interrupt_deployment_at_hook("drain", signal.SIGTERM, "1.0.0")

    def test_sigint_after_switch_preserves_uncertain_selection_without_recovery(self):
        self.interrupt_deployment_at_hook("activate", signal.SIGINT, "1.1.0")

    def enable_activation_adapter(self):
        self.enable_managed_traffic()
        config = json.loads(self.config.read_text())
        activation = config["hooks"]["activate"]
        fixture = pathlib.Path(__file__).parent / "fixtures/activation_hook.py"
        activation["command"].insert(1, str(fixture))
        activation["timeout_seconds"] = 3
        write_json(self.config, config)

    def test_adapter_identity_is_wired_through_deploy_upgrade_and_rollback(self):
        self.enable_activation_adapter()
        self.deploy_successfully("1.0.0", "first.json")
        self.deploy_successfully("1.1.0", "second.json")
        completed = self.run_rollback("1.0.0")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(self.current(), "1.0.0")
        self.assertEqual([line for line in self.hook_log.read_text().splitlines()
                          if line.startswith("activate:")],
                         ["activate:1.0.0", "activate:1.1.0", "activate:1.0.0"])

    def test_adapter_verifies_previous_identity_during_failed_candidate_recovery(self):
        self.enable_activation_adapter()
        self.deploy_successfully("1.0.0", "first.json")
        self.configure_failure("smoke:1.1.0")
        completed = self.run_deploy(make_bundle(self.root, "1.1.0"))
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertEqual(self.result()["recovery"], "previous_reactivated")
        self.assertEqual(self.current(), "1.0.0")
        self.assertEqual(self.hook_log.read_text().splitlines()[-4:],
            ["activate:1.0.0", "readiness:1.0.0", "smoke:1.0.0", "traffic_enable:1.0.0"])

    def test_adapter_wrong_executable_never_reaches_candidate_readiness_or_traffic(self):
        self.enable_activation_adapter()
        self.deploy_successfully("1.0.0", "first.json")
        write_json(self.behavior, {"adapter_wrong_executable:1.1.0": True})
        completed = self.run_deploy(make_bundle(self.root, "1.1.0"))
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertEqual(self.result()["failure"]["step"], "activate")
        self.assertEqual(self.result()["recovery"], "previous_reactivated")
        self.assertEqual(self.current(), "1.0.0")
        lines = self.hook_log.read_text().splitlines()
        for name in ("activate", "readiness", "smoke", "traffic_enable"):
            self.assertNotIn(name + ":1.1.0", lines)
        self.assertEqual(lines[-1], "traffic_enable:1.0.0")

    def test_adapter_rejects_wrong_recovery_process_without_enabling_traffic(self):
        self.enable_activation_adapter()
        self.deploy_successfully("1.0.0", "first.json")
        self.hook_log.unlink()
        write_json(self.behavior, {"smoke:1.1.0": {"exit": 1},
                                  "adapter_wrong_executable:1.0.0": True})
        completed = self.run_deploy(make_bundle(self.root, "1.1.0"))
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertEqual(self.result()["recovery"], "recovery_failed")
        self.assertEqual(self.current(), "1.0.0")
        lines = self.hook_log.read_text().splitlines()
        self.assertFalse(any(line.startswith("traffic_enable:") for line in lines))
        self.assertNotIn("readiness:1.0.0", lines)
        self.assertEqual(lines[-1], "traffic_disable:1.0.0")
        self.assertEqual(self.hook_log.with_suffix(".traffic").read_text(), "disabled")

    def test_managed_switch_stops_after_uncertain_withdrawal_or_drain(self):
        self.deploy_successfully("1.0.0", "first.json")
        self.enable_managed_traffic()
        bundle = make_bundle(self.root, "1.1.0")
        for hook, sleep in (("traffic_disable", 0), ("traffic_disable", 2), ("drain", 0)):
            with self.subTest(hook=hook, sleep=sleep):
                self.hook_log.unlink(missing_ok=True)
                self.configure_failure(hook, sleep=sleep)
                completed = self.run_deploy(bundle)
                self.assertEqual(completed.returncode, 2, completed.stderr)
                self.assertEqual(self.current(), "1.0.0")
                self.assertEqual(self.result()["current_version"], "1.0.0")
                self.assertEqual(self.result()["recovery"], "recovery_failed")
                self.assertEqual(self.result()["failure"]["step"], hook)
                expected = ["validate_config:1.1.0", "traffic_disable:1.1.0"]
                if hook == "drain":
                    expected.append("drain:1.1.0")
                self.assertEqual(self.hook_log.read_text().splitlines(), expected)

    def test_managed_failed_enable_withdraws_before_recovering_previous(self):
        self.deploy_successfully("1.0.0", "first.json")
        self.enable_managed_traffic()
        self.hook_log.unlink()
        self.configure_failure("traffic_enable:1.1.0")
        completed = self.run_deploy(make_bundle(self.root, "1.1.0"))
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertEqual(self.result()["recovery"], "previous_reactivated")
        self.assertEqual(self.current(), "1.0.0")
        self.assertEqual(self.hook_log.with_suffix('.traffic').read_text(), 'enabled')
        self.assertEqual(self.hook_log.read_text().splitlines(), [
            "validate_config:1.1.0", "traffic_disable:1.1.0", "drain:1.1.0",
            "activate:1.1.0", "readiness:1.1.0", "smoke:1.1.0", "traffic_enable:1.1.0",
            "traffic_disable:1.1.0", "drain:1.0.0", "activate:1.0.0",
            "readiness:1.0.0", "smoke:1.0.0", "traffic_enable:1.0.0",
        ])

    def test_managed_recovery_withdrawal_failure_preserves_selected_candidate(self):
        self.deploy_successfully("1.0.0", "first.json")
        self.enable_managed_traffic()
        self.hook_log.unlink()
        write_json(self.behavior, {"traffic_enable:1.1.0": {"exit": 1},
            "traffic_disable:1.1.0": [{}, {"exit": 1}]})
        completed = self.run_deploy(make_bundle(self.root, "1.1.0"))
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertEqual(self.current(), "1.1.0")
        self.assertEqual(self.result()["recovery"], "recovery_failed")
        lines = self.hook_log.read_text().splitlines()
        self.assertEqual(lines[-1], "traffic_disable:1.1.0")
        self.assertNotIn("activate:1.0.0", lines)
        self.assertEqual(self.hook_log.with_suffix('.traffic').read_text(), 'enabled')

    def test_managed_recovery_enable_failure_attempts_final_withdrawal(self):
        self.deploy_successfully("1.0.0", "first.json")
        self.enable_managed_traffic()
        self.hook_log.unlink()
        self.configure_failure("traffic_enable")
        completed = self.run_deploy(make_bundle(self.root, "1.1.0"))
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertEqual(self.result()["recovery"], "recovery_failed")
        self.assertEqual(self.current(), "1.0.0")
        self.assertEqual(self.hook_log.read_text().splitlines()[-2:],
            ["traffic_enable:1.0.0", "traffic_disable:1.0.0"])
        self.assertEqual(self.hook_log.with_suffix('.traffic').read_text(), 'disabled')

    def test_deployment_schema_versions_have_closed_hook_sets(self):
        bundle = make_bundle(self.root, "1.0.0")
        original = json.loads(self.config.read_text())
        for version in (True, 1.0, 3, 2):
            invalid = dict(original, schema_version=version)
            write_json(self.config, invalid)
            self.assertEqual(self.run_deploy(bundle).returncode, 2)
            self.assertFalse(self.hook_log.exists())
        write_json(self.config, original)
        self.enable_managed_traffic()
        invalid = json.loads(self.config.read_text())
        invalid["schema_version"] = 1
        write_json(self.config, invalid)
        self.assertEqual(self.run_deploy(bundle).returncode, 2)
        self.assertFalse(self.hook_log.exists())

    def test_managed_initial_failure_withdraws_and_removes_current(self):
        self.enable_managed_traffic()
        self.configure_failure("traffic_enable")
        completed = self.run_deploy(make_bundle(self.root, "1.0.0"))
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertIsNone(self.current())
        self.assertEqual(self.result()["recovery"], "current_removed")
        self.assertEqual(self.hook_log.read_text().splitlines()[-2:],
            ["traffic_disable:1.0.0", "drain:none"])

    def test_managed_recovery_drain_failure_does_not_switch_back(self):
        self.deploy_successfully("1.0.0", "first.json")
        self.enable_managed_traffic()
        self.hook_log.unlink()
        write_json(self.behavior, {"traffic_enable:1.1.0": {"exit": 1},
            "drain:1.0.0": {"exit": 1}})
        completed = self.run_deploy(make_bundle(self.root, "1.1.0"))
        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertEqual(self.current(), "1.1.0")
        self.assertEqual(self.result()["recovery"], "recovery_failed")
        self.assertEqual(self.hook_log.read_text().splitlines()[-2:],
            ["traffic_disable:1.1.0", "drain:1.0.0"])

    def test_managed_rollback_stops_after_failed_withdrawal_and_drain(self):
        self.deploy_successfully("1.0.0", "first.json")
        self.deploy_successfully("1.1.0", "second.json")
        self.enable_managed_traffic()
        for hook in ("traffic_disable", "drain"):
            self.hook_log.unlink(missing_ok=True)
            self.configure_failure(hook)
            completed = self.run_rollback("1.0.0")
            self.assertEqual(completed.returncode, 2, completed.stderr)
            self.assertEqual(self.current(), "1.1.0")
            result = self.result("rollback-result.json")
            self.assertEqual(result["current_version"], "1.1.0")
            self.assertEqual(result["recovery"], "recovery_failed")
            expected = ["validate_config:1.0.0", "traffic_disable:1.0.0"]
            if hook == "drain":
                expected.append("drain:1.0.0")
            self.assertEqual(self.hook_log.read_text().splitlines(), expected)

    def deploy_successfully(self, version: str, result_name: str) -> pathlib.Path:
        bundle = make_bundle(self.root, version)
        completed = self.run_deploy(bundle, result_name=result_name)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return bundle

    def test_deploy_happy_path_publishes_verified_release(self) -> None:
        self.deploy_successfully("1.0.0", "result.json")
        self.assertEqual(self.current(), "1.0.0")
        result = self.result()
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(result["current_version"], "1.0.0")
        release = self.install / "releases" / "1.0.0"
        self.assertTrue((release / "bin" / "moirai-server").is_file())
        self.assertTrue((release / "release-manifest.json").is_file())
        self.assertEqual(
            self.hook_log.read_text(encoding="utf-8").splitlines(),
            ["validate_config:1.0.0", "activate:1.0.0", "readiness:1.0.0", "smoke:1.0.0", "traffic_enable:1.0.0"],
        )

    def test_dry_run_has_no_installation_side_effects(self) -> None:
        bundle = make_bundle(self.root, "1.0.0")
        completed = self.run_deploy(bundle, dry_run=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(self.result()["status"], "planned")
        self.assertFalse((self.install / "releases").exists())
        self.assertIsNone(self.current())

    def test_operations_kit_is_installed_hashed_and_reused(self):
        bundle = make_bundle(self.root, '1.0.0', operations=True)
        result = self.run_deploy(bundle)
        self.assertEqual(result.returncode, 0, result.stderr)
        release = self.install / 'releases/1.0.0'
        record = json.loads((release / 'release-manifest.json').read_text())
        self.assertEqual(record['schema_version'], 2)
        self.assertEqual(len(record['operations']), 9)
        for name, expected in record['operations'].items():
            path = release / 'operations/linux' / name
            self.assertEqual(digest(path), expected)
            self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        other = make_bundle(self.root, '2.0.0', operations=True)
        self.assertEqual(self.run_deploy(other, result_name='second.json').returncode, 0)
        reused = self.run_deploy(bundle, result_name='reuse.json')
        self.assertEqual(reused.returncode, 0, reused.stderr)

    def test_incomplete_or_executable_operations_are_rejected_before_hooks(self):
        for index, changes in enumerate([{'omit_operation': 'custody.py'}, {'operation_mode': 0o755}]):
            bundle = make_bundle(self.root, f'1.0.{index}', operations=True, **changes)
            name = f'rejected-{index}.json'
            result = self.run_deploy(bundle, result_name=name)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(self.result(name)['failure']['code'], 'invalid_archive')
            self.assertFalse(self.hook_log.exists())
            self.assertIsNone(self.current())

    def test_modified_operations_prevent_reuse(self):
        bundle = make_bundle(self.root, '1.0.0', operations=True)
        result = self.run_deploy(bundle)
        self.assertEqual(result.returncode, 0, result.stderr)
        path = self.install / 'releases/1.0.0/operations/linux/custody.py'
        path.write_text('modified')
        second = self.run_deploy(bundle, result_name='second.json')
        self.assertNotEqual(second.returncode, 0)
        self.assertEqual(self.result('second.json')['failure']['code'], 'invalid_release')
        self.assertEqual(self.current(), '1.0.0')

    def test_operations_rollback_revalidates_every_tool(self):
        first = make_bundle(self.root, '1.0.0', operations=True)
        self.assertEqual(self.run_deploy(first).returncode, 0)
        second = make_bundle(self.root, '2.0.0', operations=True)
        self.assertEqual(self.run_deploy(second, result_name='second.json').returncode, 0)
        rollback = self.run_rollback('1.0.0', result_name='rollback.json')
        self.assertEqual(rollback.returncode, 0, rollback.stderr)
        self.assertEqual(self.current(), '1.0.0')

    def test_operations_tampering_blocks_rollback_before_drain(self):
        first = make_bundle(self.root, '1.0.0', operations=True)
        self.assertEqual(self.run_deploy(first).returncode, 0)
        self.deploy_successfully('2.0.0', 'second.json')
        path = self.install / 'releases/1.0.0/operations/linux/custody.py'
        original = path.read_bytes()
        for index, mutation in enumerate(('content', 'mode', 'link', 'extra')):
            self.hook_log.unlink(missing_ok=True)
            extra = path.parent / 'json.py'
            if mutation == 'content':
                path.write_bytes(b'changed')
            elif mutation == 'mode':
                path.chmod(0o666)
            elif mutation == 'link':
                path.unlink()
                path.symlink_to('backup_metrics.py')
            else:
                extra.write_text('unexpected import shadow')
            result_name = f'rollback-{index}.json'
            completed = self.run_rollback('1.0.0', result_name=result_name)
            self.assertEqual(completed.returncode, 2, completed.stderr)
            self.assertEqual(self.result(result_name)['failure']['code'], 'invalid_release')
            self.assertEqual(self.current(), '2.0.0')
            self.assertEqual(self.hook_log.read_text().splitlines(), ['validate_config:1.0.0'])
            path.unlink()
            path.write_bytes(original)
            path.chmod(0o644)
            extra.unlink(missing_ok=True)

    def test_checksum_failure_precedes_hooks_and_installation(self) -> None:
        bundle = make_bundle(self.root, "1.0.0")
        (bundle / f"moirai-1.0.0-{TARGET}.tar.gz").write_bytes(b"tampered")
        completed = self.run_deploy(bundle)
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(self.result()["failure"]["code"], "checksum_mismatch")
        self.assertFalse(self.hook_log.exists())
        self.assertFalse((self.install / "releases").exists())

    def test_config_validation_failure_precedes_installation(self) -> None:
        bundle = make_bundle(self.root, "1.0.0")
        self.configure_failure("validate_config")
        completed = self.run_deploy(bundle)
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(self.result()["failure"]["step"], "validate_config")
        self.assertFalse((self.install / "releases").exists())

    def test_incompatible_stored_format_precedes_hooks_and_installation(self) -> None:
        bundle = make_bundle(self.root, "1.0.0")
        (self.data / "store.state").write_bytes(b"MRST" + (2).to_bytes(2, "little") + b"payload")
        completed = self.run_deploy(bundle)
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(self.result()["failure"]["code"], "incompatible_stored_format")
        self.assertFalse(self.hook_log.exists())
        self.assertFalse((self.install / "releases").exists())

    def test_drain_failure_preserves_current_release(self) -> None:
        self.deploy_successfully("1.0.0", "first.json")
        bundle = make_bundle(self.root, "1.1.0")
        self.configure_failure("drain")
        completed = self.run_deploy(bundle)
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(self.result()["failure"]["step"], "drain")
        self.assertEqual(self.current(), "1.0.0")

    def test_post_switch_failure_restores_previous_link(self) -> None:
        for hook in ("activate", "readiness", "smoke", "traffic_enable"):
            with self.subTest(hook=hook):
                case_root = pathlib.Path(tempfile.mkdtemp(dir=self.root))
                old_install, old_data, old_config = self.install, self.data, self.config
                old_log, old_behavior = self.hook_log, self.behavior
                try:
                    self.install = case_root / "install"
                    self.data = case_root / "data"
                    self.install.mkdir()
                    self.data.mkdir()
                    self.service_config = case_root / "service.json"
                    write_json(self.service_config, {"version": 3})
                    self.hook_log = case_root / "hooks.log"
                    self.behavior = case_root / "behavior.json"
                    write_json(self.behavior, {})
                    self.config = case_root / "deployment.json"
                    self.write_config()
                    first = make_bundle(case_root, "1.0.0")
                    self.assertEqual(self.run_deploy(first, result_name="first.json").returncode, 0)
                    second = make_bundle(case_root, "1.1.0")
                    self.configure_failure(hook)
                    completed = self.run_deploy(second)
                    self.assertEqual(completed.returncode, 2)
                    self.assertEqual(self.result()["failure"]["step"], hook)
                    self.assertEqual(self.current(), "1.0.0")
                finally:
                    self.install, self.data, self.config = old_install, old_data, old_config
                    self.hook_log, self.behavior = old_log, old_behavior

    def test_rollback_targets_validated_compatible_prior_release(self) -> None:
        self.deploy_successfully("1.0.0", "first.json")
        self.deploy_successfully("1.1.0", "second.json")
        completed = self.run_rollback("1.0.0")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(self.current(), "1.0.0")
        result = self.result("rollback-result.json")
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(result["previous_version"], "1.1.0")

    def test_rollback_rejects_tampered_prior_binary_before_drain(self) -> None:
        self.deploy_successfully("1.0.0", "first.json")
        self.deploy_successfully("1.1.0", "second.json")
        self.hook_log.unlink()
        (self.install / "releases" / "1.0.0" / "bin" / "moirai-server").write_bytes(b"tampered")
        completed = self.run_rollback("1.0.0")
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(self.result("rollback-result.json")["failure"]["code"], "invalid_release")
        self.assertEqual(self.current(), "1.1.0")
        self.assertEqual(self.hook_log.read_text(encoding="utf-8").splitlines(), ["validate_config:1.0.0"])

    def test_rollback_rejects_incompatible_prior_release_before_drain(self) -> None:
        self.deploy_successfully("1.0.0", "first.json")
        self.deploy_successfully("1.1.0", "second.json")
        manifest_path = self.install / "releases" / "1.0.0" / "release-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["stored_formats"]["wal"] = [2]
        write_json(manifest_path, manifest)
        (self.data / "store.wal").write_bytes(b"MRWL" + (1).to_bytes(2, "little"))
        self.hook_log.unlink()
        completed = self.run_rollback("1.0.0")
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(
            self.result("rollback-result.json")["failure"]["code"],
            "incompatible_stored_format",
        )
        self.assertEqual(self.current(), "1.1.0")
        self.assertEqual(
            self.hook_log.read_text(encoding="utf-8").splitlines(),
            ["validate_config:1.0.0"],
        )

    def test_known_interrupted_temporary_directory_is_cleaned(self) -> None:
        releases = self.install / "releases"
        releases.mkdir()
        interrupted = releases / (".deploy-1.0.0-" + "a" * 32 + ".tmp")
        interrupted.mkdir()
        write_json(interrupted / ".moirai-deploy-temp", {"schema_version": 1, "kind": "moirai-deployment-temporary"})
        bundle = make_bundle(self.root, "1.0.0")
        completed = self.run_deploy(bundle)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertFalse(interrupted.exists())
        self.assertEqual(self.result()["cleaned_temporary_paths"], [interrupted.name])

    def test_unknown_temporary_directory_is_not_removed(self) -> None:
        releases = self.install / "releases"
        releases.mkdir()
        unknown = releases / (".deploy-1.0.0-" + "b" * 32 + ".tmp")
        unknown.mkdir()
        write_json(unknown / ".moirai-deploy-temp", {"owner": "someone-else"})
        bundle = make_bundle(self.root, "1.0.0")
        completed = self.run_deploy(bundle)
        self.assertEqual(completed.returncode, 2)
        self.assertTrue(unknown.exists())
        self.assertFalse((self.install / "current").exists())

    def test_concurrent_deployment_times_out_without_mutation(self) -> None:
        self.write_config(lock_timeout=0.08)
        bundle = make_bundle(self.root, "1.0.0")
        descriptor = os.open(self.install, os.O_RDONLY)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            completed = self.run_deploy(bundle)
        finally:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)
        self.assertEqual(completed.returncode, 2)
        self.assertEqual(self.result()["failure"]["code"], "deployment_locked")
        self.assertFalse((self.install / "releases").exists())

    def test_hook_timeout_kills_process_group_and_restores_previous_link(self) -> None:
        self.deploy_successfully("1.0.0", "first.json")
        bundle = make_bundle(self.root, "1.1.0")
        self.configure_failure("activate", sleep=2)
        started = time.monotonic()
        completed = self.run_deploy(bundle)
        elapsed = time.monotonic() - started
        self.assertEqual(completed.returncode, 2)
        self.assertLess(elapsed, 3)
        self.assertEqual(self.result()["failure"]["code"], "hook_timeout")
        self.assertEqual(self.current(), "1.0.0")

    def test_result_path_never_overwrites_unknown_file(self) -> None:
        unknown = self.root / "result.json"
        unknown.write_text("operator notes", encoding="utf-8")
        completed = self.run_deploy(make_bundle(self.root, "1.0.0"))
        self.assertEqual(completed.returncode, 3)
        self.assertEqual(unknown.read_text(encoding="utf-8"), "operator notes")
        self.assertFalse((self.install / "releases").exists())


if __name__ == "__main__":
    unittest.main()
