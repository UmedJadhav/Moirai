#!/usr/bin/env python3
"""Safely install, activate, and roll back verified release bundles."""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import pathlib
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterator, NoReturn, Optional


RESULT_SCHEMA_VERSION = 1
CONFIG_SCHEMA_VERSION = 2
RELEASE_RECORD_SCHEMA_VERSION = 2
OPERATIONS_FILES = (
    'README.md', 'backup_metrics.py', 'custody.py', 'moirai.service',
    'moirai-backup-metrics.service', 'moirai-backup-metrics.timer',
    'prometheus.yml', 'moirai-alerts.yml', 'alertmanager.yml',
)
RESULT_KIND = "moirai-deployment-result"
RELEASE_RECORD_KIND = "moirai-installed-release"
TEMP_MARKER_KIND = "moirai-deployment-temporary"
TARGET = "x86_64-unknown-linux-gnu"
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
HEX_40 = re.compile(r"^[0-9a-f]{40}$")
HEX_64 = re.compile(r"^[0-9a-f]{64}$")
TEMP_DIRECTORY = re.compile(r"^\.deploy-[A-Za-z0-9._+-]+-[0-9a-f]{32}\.tmp$")
TEMP_LINK = re.compile(r"^\.current-[0-9a-f]{32}\.tmp$")
MAX_JSON_BYTES = 1024 * 1024
MAX_COMMAND_ARGUMENTS = 128
MAX_ARGUMENT_BYTES = 4096
FORMAT_FILES = {
    "wal": ("store.wal", b"MRWL"),
    "snapshot": ("snapshot.bin", b"MRSP"),
    "store_state": ("store.state", b"MRST"),
    "store_identity": ("store.identity", b"MRID"),
}
CURRENT_FORMATS = {name: [1] for name in FORMAT_FILES}
HOOK_NAMES = (
    "validate_config",
    "drain",
    "activate",
    "readiness",
    "smoke",
    "traffic_enable",
)
RESULT_KEYS = {
    "schema_version",
    "kind",
    "operation",
    "status",
    "requested_version",
    "previous_version",
    "current_version",
    "cleaned_temporary_paths",
    "recovery",
    "failure",
}


class DeploymentError(RuntimeError):
    """A stable, operator-actionable deployment failure."""

    def __init__(self, code: str, message: str, *, step: str = "preflight") -> None:
        super().__init__(message)
        self.code = code
        self.step = step


class DeploymentInterrupted(BaseException):
    """Operator cancellation bypasses automatic recovery and traffic hooks."""


class InterruptState:
    def __init__(self) -> None:
        self.deferring = False
        self.requested = False

    def handle(self, _signum: int, _frame: Any) -> None:
        self.requested = True
        # A second signal must not interrupt hook cleanup or result recording.
        for name in (signal.SIGINT, signal.SIGTERM):
            signal.signal(name, signal.SIG_IGN)
        if not self.deferring:
            raise DeploymentInterrupted()

    @contextlib.contextmanager
    def defer(self) -> Iterator[None]:
        # Defer the Python exception, not OS signal delivery: children must not
        # inherit a blocked signal mask. Assign Popen before unwinding cleanup.
        self.deferring = True
        try:
            yield
        finally:
            self.deferring = False
            if self.requested:
                raise DeploymentInterrupted()


INTERRUPTS = InterruptState()


def fail(code: str, message: str, *, step: str = "preflight") -> NoReturn:
    raise DeploymentError(code, message, step=step)


def strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def read_json(path: pathlib.Path, *, label: str) -> dict[str, Any]:
    try:
        metadata = path.lstat()
    except OSError as error:
        fail("file_unavailable", f"{label} is unavailable: {path}: {error}")
    if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        fail("unsafe_file_type", f"{label} must be a regular non-link file: {path}")
    if metadata.st_size > MAX_JSON_BYTES:
        fail("file_too_large", f"{label} exceeds {MAX_JSON_BYTES} bytes: {path}")
    try:
        raw = path.read_bytes()
        value = json.loads(raw, object_pairs_hook=strict_object)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        fail("invalid_json", f"{label} is invalid: {path}: {error}")
    if not isinstance(value, dict):
        fail("invalid_json", f"{label} must be a JSON object: {path}")
    return value


def require_exact_keys(value: dict[str, Any], expected: set[str], label: str) -> None:
    found = set(value)
    if found != expected:
        fail(
            "invalid_schema",
            f"{label} members differ: missing={sorted(expected - found)}, "
            f"unexpected={sorted(found - expected)}",
        )


def require_safe_name(value: Any, label: str) -> str:
    if not isinstance(value, str) or SAFE_NAME.fullmatch(value) is None:
        fail("invalid_schema", f"{label} is not a safe bounded name")
    return value


def require_absolute_path(value: Any, label: str) -> pathlib.Path:
    if not isinstance(value, str) or not value or "\x00" in value:
        fail("invalid_schema", f"{label} must be a non-empty path string")
    path = pathlib.Path(value)
    if not path.is_absolute():
        fail("invalid_schema", f"{label} must be absolute")
    return path


def require_timeout(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        fail("invalid_schema", f"{label} must be a number")
    timeout = float(value)
    if not 0.05 <= timeout <= 3600:
        fail("invalid_schema", f"{label} must be between 0.05 and 3600 seconds")
    return timeout


@dataclass(frozen=True)
class Hook:
    command: tuple[str, ...]
    timeout: float
    interval: Optional[float] = None
    authentication: Optional[str] = None


@dataclass(frozen=True)
class Configuration:
    path: pathlib.Path
    service_config: pathlib.Path
    data_directory: pathlib.Path
    hooks: dict[str, Hook]
    lock_timeout: float


def parse_hook(name: str, value: Any) -> Hook:
    if not isinstance(value, dict):
        fail("invalid_schema", f"hook {name} must be an object")
    expected = {"command", "timeout_seconds"}
    if name == "readiness":
        expected.add("interval_milliseconds")
    if name == "drain":
        expected.add("authentication")
    require_exact_keys(value, expected, f"hook {name}")
    command = value["command"]
    if (
        not isinstance(command, list)
        or not command
        or len(command) > MAX_COMMAND_ARGUMENTS
        or any(
            not isinstance(argument, str)
            or not argument
            or "\x00" in argument
            or len(argument.encode("utf-8")) > MAX_ARGUMENT_BYTES
            for argument in command
        )
    ):
        fail("invalid_schema", f"hook {name} has an invalid command argv")
    interval = None
    if name == "readiness":
        raw_interval = value["interval_milliseconds"]
        if isinstance(raw_interval, bool) or not isinstance(raw_interval, int):
            fail("invalid_schema", "readiness interval_milliseconds must be an integer")
        if not 10 <= raw_interval <= 60_000:
            fail(
                "invalid_schema",
                "readiness interval_milliseconds must be between 10 and 60000",
            )
        interval = raw_interval / 1000
    authentication = value.get("authentication")
    if name == "drain" and authentication != "mutual_tls_operator":
        fail(
            "invalid_schema",
            "drain hook authentication must be mutual_tls_operator",
        )
    return Hook(tuple(command), require_timeout(value["timeout_seconds"], f"hook {name}"), interval, authentication)


def load_configuration(path: pathlib.Path) -> Configuration:
    value = read_json(path, label="deployment configuration")
    require_exact_keys(
        value,
        {
            "schema_version",
            "service_config",
            "data_directory",
            "lock_timeout_seconds",
            "hooks",
        },
        "deployment configuration",
    )
    if type(value["schema_version"]) is not int or value["schema_version"] not in (1, CONFIG_SCHEMA_VERSION):
        fail("unsupported_config", "unsupported deployment configuration schema")
    hooks = value["hooks"]
    if not isinstance(hooks, dict):
        fail("invalid_schema", "hooks must be an object")
    names = (*HOOK_NAMES, "traffic_disable") if value["schema_version"] == 2 else HOOK_NAMES
    require_exact_keys(hooks, set(names), "hooks")
    parsed_hooks = {name: parse_hook(name, hooks[name]) for name in names}
    service_config = require_absolute_path(value["service_config"], "service_config")
    data_directory = require_absolute_path(value["data_directory"], "data_directory")
    if not service_config.is_file() or service_config.is_symlink():
        fail("invalid_service_config", "service_config must be a regular non-link file")
    if not data_directory.is_dir() or data_directory.is_symlink():
        fail("invalid_data_directory", "data_directory must be a directory and not a link")
    return Configuration(
        path=path.resolve(strict=True),
        service_config=service_config,
        data_directory=data_directory,
        hooks=parsed_hooks,
        lock_timeout=require_timeout(value["lock_timeout_seconds"], "lock_timeout_seconds"),
    )


def sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as source:
            for block in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(block)
    except OSError as error:
        fail("file_unavailable", f"cannot hash {path}: {error}")
    return digest.hexdigest()


@dataclass(frozen=True)
class Bundle:
    directory: pathlib.Path
    version: str
    commit: str
    archive: pathlib.Path
    archive_sha256: str
    source_date_epoch: int
    formats: dict[str, list[int]] = field(default_factory=lambda: dict(CURRENT_FORMATS))


def parse_checksums(path: pathlib.Path) -> dict[str, str]:
    try:
        metadata = path.lstat()
        if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
            fail("invalid_checksums", "checksum manifest must be a regular non-link file")
        lines = path.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        fail("invalid_checksums", f"cannot read checksum manifest: {error}")
    if len(lines) != 4:
        fail("invalid_checksums", "checksum manifest must contain exactly four entries")
    checksums: dict[str, str] = {}
    for line in lines:
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._+-]+)", line)
        if match is None or match.group(2) in checksums:
            fail("invalid_checksums", "checksum manifest contains an invalid entry")
        checksums[match.group(2)] = match.group(1)
    return checksums


def verify_sbom(path: pathlib.Path) -> str:
    value = read_json(path, label="SBOM")
    if value.get("bomFormat") != "CycloneDX" or value.get("specVersion") != "1.5":
        fail("invalid_sbom", f"unsupported SBOM document: {path.name}")
    metadata = value.get("metadata")
    components = value.get("components")
    dependencies = value.get("dependencies")
    if (
        not isinstance(metadata, dict)
        or not isinstance(metadata.get("component"), dict)
        or not isinstance(metadata["component"].get("name"), str)
        or not isinstance(components, list)
        or not components
        or not isinstance(dependencies, list)
        or not dependencies
    ):
        fail("invalid_sbom", f"incomplete SBOM document: {path.name}")
    return metadata["component"]["name"]


def verify_archive(archive: pathlib.Path, root: str, source_date_epoch: int) -> None:
    expected = {root, f"{root}/bin", f"{root}/bin/moirai-admin", f"{root}/bin/moirai-server"}
    directories = {root, f"{root}/bin"}
    operations = {f"{root}/operations/linux/{name}" for name in OPERATIONS_FILES}
    current = expected | operations | {f"{root}/operations", f"{root}/operations/linux"}
    try:
        with tarfile.open(archive, "r:gz") as source:
            members = []
            for member in source:
                if member.name not in current:
                    fail('invalid_archive', 'release archive contains an unexpected entry')
                maximum = 1024 * 1024 if member.name in operations else 512 * 1024 * 1024
                if member.size > maximum:
                    fail('invalid_archive', 'release archive entry exceeds its unpacked size bound')
                members.append(member)
                if len(members) > len(current):
                    fail("invalid_archive", "release archive has too many entries")
    except (OSError, tarfile.TarError) as error:
        fail("invalid_archive", f"release archive cannot be read: {error}")
    names = [member.name for member in members]
    if set(names) == current:
        expected = current
        directories |= {f"{root}/operations", f"{root}/operations/linux"}
    if len(names) != len(set(names)) or set(names) != expected:
        fail("invalid_archive", "release archive does not have the exact expected layout")
    for member in members:
        if (
            member.uid != 0
            or member.gid != 0
            or member.uname not in ("", "root")
            or member.gname not in ("", "root")
            or member.mtime != source_date_epoch
        ):
            fail("invalid_archive", f"release archive has unsafe metadata: {member.name}")
        if member.name in directories:
            if not member.isdir() or member.mode != 0o755:
                fail("invalid_archive", f"invalid archive directory: {member.name}")
        elif member.name in operations:
            if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.mode != 0o644 or not 0 < member.size <= 1024 * 1024:
                fail("invalid_archive", f"invalid operations file: {member.name}")
        elif not member.isfile() or member.issym() or member.islnk() or member.mode != 0o755 or member.size <= 0:
            fail("invalid_archive", f"invalid archive binary: {member.name}")


def verify_bundle(directory: pathlib.Path) -> Bundle:
    try:
        original_metadata = directory.lstat()
        if not stat.S_ISDIR(original_metadata.st_mode) or stat.S_ISLNK(original_metadata.st_mode):
            fail("bundle_unavailable", "bundle must be a directory and not a link")
        directory = directory.resolve(strict=True)
    except OSError as error:
        fail("bundle_unavailable", f"bundle directory is unavailable: {error}")
    try:
        entries = {entry.name for entry in directory.iterdir()}
    except OSError as error:
        fail("bundle_unavailable", f"cannot inspect bundle: {error}")
    checksums = parse_checksums(directory / "SHA256SUMS")
    if entries != set(checksums) | {"SHA256SUMS"} or set(checksums) == {"SHA256SUMS"}:
        fail("invalid_bundle", "bundle subjects do not exactly match the checksum manifest")
    for name, expected_digest in checksums.items():
        path = directory / name
        if not path.is_file() or path.is_symlink() or sha256_file(path) != expected_digest:
            fail("checksum_mismatch", f"bundle subject failed checksum verification: {name}")
    metadata = read_json(directory / "BUILD-METADATA.json", label="build metadata")
    require_exact_keys(
        metadata,
        {"schema_version", "version", "commit", "target", "source_date_epoch", "tools", "subjects"},
        "build metadata",
    )
    version = require_safe_name(metadata["version"], "release version")
    commit = metadata["commit"]
    if metadata["schema_version"] != 1 or not isinstance(commit, str) or HEX_40.fullmatch(commit) is None:
        fail("invalid_metadata", "build metadata has an unsupported schema or commit")
    if metadata["target"] != TARGET:
        fail("unsupported_target", f"release target must be {TARGET}")
    tools = metadata["tools"]
    if not isinstance(tools, dict) or set(tools) != {"rustc", "cargo", "cargo_cyclonedx"}:
        fail("invalid_metadata", "build metadata tool declaration is invalid")
    if any(not isinstance(value, str) or not value for value in tools.values()):
        fail("invalid_metadata", "build metadata tool values must be non-empty strings")
    if "0.5.9" not in tools["cargo_cyclonedx"]:
        fail("invalid_metadata", "build metadata has an unsupported cargo-cyclonedx version")
    epoch = metadata["source_date_epoch"]
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        fail("invalid_metadata", "source_date_epoch must be a non-negative integer")
    subjects = metadata["subjects"]
    if not isinstance(subjects, list) or len(subjects) != 3:
        fail("invalid_metadata", "build metadata must declare exactly three subjects")
    declared: dict[str, str] = {}
    for subject in subjects:
        if not isinstance(subject, dict):
            fail("invalid_metadata", "build metadata subject must be an object")
        require_exact_keys(subject, {"name", "sha256"}, "build metadata subject")
        name = require_safe_name(subject["name"], "subject name")
        digest = subject["sha256"]
        if not isinstance(digest, str) or HEX_64.fullmatch(digest) is None or name in declared:
            fail("invalid_metadata", "build metadata subject has an invalid digest")
        declared[name] = digest
    if declared != {name: digest for name, digest in checksums.items() if name != "BUILD-METADATA.json"}:
        fail("invalid_metadata", "build metadata subjects disagree with checksums")
    archive_name = f"moirai-{version}-{TARGET}.tar.gz"
    if archive_name not in declared:
        fail("invalid_metadata", "build metadata does not identify the expected archive")
    sboms = [directory / name for name in declared if name.endswith(".cdx.json")]
    if len(sboms) != 2 or sorted(verify_sbom(path) for path in sboms) != ["moirai-backup", "moirai-server"]:
        fail("invalid_sbom", "bundle must describe server and administrative packages")
    archive = directory / archive_name
    verify_archive(archive, archive_name.removesuffix(".tar.gz"), epoch)
    return Bundle(directory, version, commit, archive, declared[archive_name], epoch)


def inspect_formats(data_directory: pathlib.Path) -> dict[str, int]:
    observed: dict[str, int] = {}
    for name, (filename, magic) in FORMAT_FILES.items():
        path = data_directory / filename
        try:
            metadata = path.lstat()
        except FileNotFoundError:
            continue
        except OSError as error:
            fail("stored_data_unavailable", f"cannot inspect stored data {path}: {error}")
        if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
            fail("unsafe_stored_data", f"stored data must be a regular non-link file: {path}")
        if metadata.st_size == 0 and name == "wal":
            continue
        if metadata.st_size < 6:
            fail("invalid_stored_data", f"stored data has a truncated header: {path}")
        try:
            with path.open("rb") as source:
                header = source.read(6)
        except OSError as error:
            fail("stored_data_unavailable", f"cannot read stored data {path}: {error}")
        if header[:4] != magic:
            fail("invalid_stored_data", f"stored data has invalid magic: {path}")
        observed[name] = int.from_bytes(header[4:6], "little")
    return observed


def verify_compatibility(formats: dict[str, list[int]], observed: dict[str, int]) -> None:
    if set(formats) != set(FORMAT_FILES):
        fail("invalid_release_record", "release compatibility declaration is incomplete")
    for name, versions in formats.items():
        if (
            not isinstance(versions, list)
            or not versions
            or any(isinstance(item, bool) or not isinstance(item, int) or not 0 <= item <= 65535 for item in versions)
            or len(versions) != len(set(versions))
        ):
            fail("invalid_release_record", f"release compatibility for {name} is invalid")
    for name, version in observed.items():
        if version not in formats[name]:
            fail(
                "incompatible_stored_format",
                f"release does not support {name} format {version}",
            )


def command_environment(
    config: Configuration,
    release_dir: Optional[pathlib.Path],
    previous_dir: Optional[pathlib.Path],
    version: str,
) -> dict[str, str]:
    environment = dict(os.environ)
    environment.update(
        {
            "MOIRAI_DEPLOY_CONFIG": str(config.service_config),
            "MOIRAI_DEPLOY_DATA_DIRECTORY": str(config.data_directory),
            "MOIRAI_DEPLOY_RELEASE_DIRECTORY": "" if release_dir is None else str(release_dir),
            "MOIRAI_DEPLOY_PREVIOUS_DIRECTORY": "" if previous_dir is None else str(previous_dir),
            "MOIRAI_DEPLOY_VERSION": version,
        }
    )
    return environment


def cleanup_hook_group(name: str, process: subprocess.Popen[Any]) -> bool:
    with INTERRUPTS.defer():
        return cleanup_hook_group_inner(name, process)


def cleanup_hook_group_inner(name: str, process: subprocess.Popen[Any]) -> bool:
    """Kill remaining hook-group members even when the leader has exited."""
    remaining = False
    try:
        os.killpg(process.pid, signal.SIGKILL)
        remaining = True
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        fail("hook_cleanup_failed", f"{name} hook could not be reaped", step=name)
    return remaining


def run_command(name: str, hook: Hook, environment: dict[str, str]) -> None:
    process = None
    try:
        with INTERRUPTS.defer():
            try:
                process = subprocess.Popen(
                    hook.command,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env=environment,
                    start_new_session=True,
                    text=True,
                )
            except OSError as error:
                fail("hook_start_failed", f"{name} hook could not start: {error}", step=name)
        process.communicate(timeout=hook.timeout)
    except subprocess.TimeoutExpired:
        cleanup_hook_group(name, process)
        fail("hook_timeout", f"{name} hook exceeded its timeout", step=name)
    except BaseException:
        if process is not None:
            cleanup_hook_group(name, process)
        raise
    if cleanup_hook_group(name, process):
        fail("hook_descendants", f"{name} hook left child processes", step=name)
    if process.returncode != 0:
        fail("hook_failed", f"{name} hook exited with {process.returncode}", step=name)


def wait_readiness(hook: Hook, environment: dict[str, str]) -> None:
    assert hook.interval is not None
    deadline = time.monotonic() + hook.timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            fail("readiness_timeout", "readiness deadline expired", step="readiness")
        attempt = Hook(hook.command, min(remaining, max(0.05, min(5.0, hook.timeout))))
        try:
            run_command("readiness", attempt, environment)
            return
        except DeploymentError as error:
            if error.code not in {"hook_failed", "hook_timeout"}:
                raise
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            fail("readiness_timeout", "readiness deadline expired", step="readiness")
        time.sleep(min(hook.interval, remaining))


@contextlib.contextmanager
def deployment_lock(root: pathlib.Path, timeout: float) -> Iterator[None]:
    try:
        descriptor = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError as error:
        fail("install_root_unavailable", f"cannot open install root: {error}")
    deadline = time.monotonic() + timeout
    try:
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    fail("deployment_locked", "another deployment holds the install-root lock")
                time.sleep(min(0.05, max(0, deadline - time.monotonic())))
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def fsync_directory(path: pathlib.Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def release_record(bundle: Bundle, binary_digests: dict[str, str], operations=None) -> dict[str, Any]:
    record = {
        "schema_version": RELEASE_RECORD_SCHEMA_VERSION if operations else 1,
        "kind": RELEASE_RECORD_KIND,
        "version": bundle.version,
        "commit": bundle.commit,
        "target": TARGET,
        "archive_sha256": bundle.archive_sha256,
        "stored_formats": bundle.formats,
        "binaries": binary_digests,
    }
    if operations:
        record['operations'] = operations
    return record


def write_new_json(path: pathlib.Path, value: dict[str, Any], mode: int = 0o644) -> None:
    payload = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as target:
            target.write(payload)
            target.flush()
            os.fsync(target.fileno())
    finally:
        os.close(descriptor)


def parse_release_record(release_dir: pathlib.Path) -> dict[str, Any]:
    if not release_dir.is_dir() or release_dir.is_symlink():
        fail("invalid_release", f"installed release is not a safe directory: {release_dir}")
    record = read_json(release_dir / "release-manifest.json", label="installed release manifest")
    current = record.get('schema_version') == RELEASE_RECORD_SCHEMA_VERSION
    require_exact_keys(
        record,
        {"schema_version", "kind", "version", "commit", "target", "archive_sha256", "stored_formats", "binaries"} | ({'operations'} if current else set()),
        "installed release manifest",
    )
    version = require_safe_name(record["version"], "installed release version")
    if release_dir.name != version or type(record['schema_version']) is not int or record["schema_version"] not in (1, RELEASE_RECORD_SCHEMA_VERSION) or record["kind"] != RELEASE_RECORD_KIND:
        fail("invalid_release", "installed release manifest does not match its directory")
    if record["target"] != TARGET or not isinstance(record["commit"], str) or HEX_40.fullmatch(record["commit"]) is None:
        fail("invalid_release", "installed release identity is invalid")
    if not isinstance(record["archive_sha256"], str) or HEX_64.fullmatch(record["archive_sha256"]) is None:
        fail("invalid_release", "installed release archive digest is invalid")
    verify_compatibility(record["stored_formats"], {})
    binaries = record["binaries"]
    expected = {"moirai-admin", "moirai-server"}
    if not isinstance(binaries, dict) or set(binaries) != expected:
        fail("invalid_release", "installed release binary manifest is invalid")
    binary_directory = release_dir / "bin"
    try:
        binary_directory_metadata = binary_directory.lstat()
    except OSError:
        fail("invalid_release", "installed release binary directory is unavailable")
    if not stat.S_ISDIR(binary_directory_metadata.st_mode) or stat.S_ISLNK(binary_directory_metadata.st_mode):
        fail("invalid_release", "installed release binary directory is unsafe")
    for name, digest in binaries.items():
        path = release_dir / "bin" / name
        if not isinstance(digest, str) or HEX_64.fullmatch(digest) is None:
            fail("invalid_release", "installed release binary digest is invalid")
        metadata = path.lstat() if path.exists() else None
        if metadata is None or not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode) or sha256_file(path) != digest:
            fail("invalid_release", f"installed release binary failed validation: {name}")
    operations_root = release_dir / 'operations'
    if current:
        operations = record['operations']
        if not isinstance(operations, dict) or set(operations) != set(OPERATIONS_FILES):
            fail('invalid_release', 'installed operations inventory is invalid')
        for directory, expected_children in [(operations_root, {'linux'}),
                                              (operations_root / 'linux', set(OPERATIONS_FILES))]:
            info = directory.lstat()
            if (not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o755 or
                    {entry.name for entry in directory.iterdir()} != expected_children):
                fail('invalid_release', 'installed operations directory is unsafe or incomplete')
        for name, digest in operations.items():
            path = operations_root / 'linux' / name
            info = path.lstat()
            if (not isinstance(digest, str) or HEX_64.fullmatch(digest) is None or
                    not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o644 or
                    not 0 < info.st_size <= 1024 * 1024 or
                    sha256_file(path) != digest):
                fail('invalid_release', 'installed operations file failed validation')
    elif operations_root.exists() or operations_root.is_symlink():
        fail('invalid_release', 'legacy release contains unbound operations files')
    return record


def extract_release(bundle: Bundle, releases: pathlib.Path) -> pathlib.Path:
    final = releases / bundle.version
    if final.exists() or final.is_symlink():
        record = parse_release_record(final)
        if record["archive_sha256"] != bundle.archive_sha256 or record["commit"] != bundle.commit:
            fail("release_conflict", f"release directory already exists with different content: {final}")
        return final
    token = uuid.uuid4().hex
    temporary = releases / f".deploy-{bundle.version}-{token}.tmp"
    temporary.mkdir(mode=0o755)
    try:
        write_new_json(temporary / ".moirai-deploy-temp", {"schema_version": 1, "kind": TEMP_MARKER_KIND})
        root = f"moirai-{bundle.version}-{TARGET}"
        with bundle.archive.open("rb") as archive_file:
            archive_digest = hashlib.sha256()
            for block in iter(lambda: archive_file.read(1024 * 1024), b""):
                archive_digest.update(block)
            if archive_digest.hexdigest() != bundle.archive_sha256:
                fail("checksum_mismatch", "release archive changed after preflight")
            archive_file.seek(0)
            with tarfile.open(fileobj=archive_file, mode="r:gz") as source:
                files = [(f"bin/{name}", 0o755) for name in ('moirai-admin', 'moirai-server')]
                if f'{root}/operations' in source.getnames():
                    files += [(f'operations/linux/{name}', 0o644) for name in OPERATIONS_FILES]
                for relative, mode in files:
                    name = f'{root}/{relative}'
                    member = source.getmember(name)
                    extracted = source.extractfile(member)
                    if extracted is None:
                        fail("invalid_archive", f"cannot extract archive member: {name}")
                    destination = temporary / relative
                    destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
                    try:
                        os.fchmod(descriptor, mode)
                        with os.fdopen(descriptor, "wb", closefd=False) as target:
                            shutil.copyfileobj(extracted, target, length=1024 * 1024)
                            target.flush()
                            os.fsync(target.fileno())
                    finally:
                        os.close(descriptor)
        marker = temporary / ".moirai-deploy-temp"
        marker.unlink()
        binaries = {name: sha256_file(temporary / "bin" / name) for name in ("moirai-admin", "moirai-server")}
        operations = None
        if (temporary / 'operations').exists():
            for directory in (temporary / 'operations', temporary / 'operations/linux'):
                directory.chmod(0o755)
            operations = {name: sha256_file(temporary / 'operations/linux' / name) for name in OPERATIONS_FILES}
            fsync_directory(temporary / 'operations/linux')
            fsync_directory(temporary / 'operations')
        write_new_json(temporary / "release-manifest.json", release_record(bundle, binaries, operations))
        fsync_directory(temporary / "bin")
        fsync_directory(temporary)
        os.rename(temporary, final)
        fsync_directory(releases)
        return final
    except BaseException:
        if temporary.exists() and not temporary.is_symlink():
            shutil.rmtree(temporary)
        raise


def cleanup_interrupted(releases: pathlib.Path, root: pathlib.Path) -> list[str]:
    cleaned: list[str] = []
    if releases.exists():
        for entry in releases.iterdir():
            if not TEMP_DIRECTORY.fullmatch(entry.name):
                continue
            if not entry.is_dir() or entry.is_symlink():
                fail("unsafe_temporary", f"refusing unknown deployment temporary path: {entry}")
            marker = read_json(entry / ".moirai-deploy-temp", label="deployment temporary marker")
            if marker != {"schema_version": 1, "kind": TEMP_MARKER_KIND}:
                fail("unsafe_temporary", f"refusing unrecognized deployment temporary path: {entry}")
            shutil.rmtree(entry)
            cleaned.append(entry.name)
    for entry in root.iterdir():
        if not TEMP_LINK.fullmatch(entry.name):
            continue
        if not entry.is_symlink():
            fail("unsafe_temporary", f"refusing unknown current-link temporary path: {entry}")
        target = os.readlink(entry)
        if not re.fullmatch(r"releases/[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", target):
            fail("unsafe_temporary", f"refusing unsafe current-link temporary path: {entry}")
        entry.unlink()
        cleaned.append(entry.name)
    if cleaned:
        fsync_directory(root)
        if releases.exists():
            fsync_directory(releases)
    return sorted(cleaned)


def current_release(
    root: pathlib.Path, releases: pathlib.Path
) -> tuple[Optional[str], Optional[pathlib.Path]]:
    current = root / "current"
    try:
        metadata = current.lstat()
    except FileNotFoundError:
        return None, None
    if not stat.S_ISLNK(metadata.st_mode):
        fail("unsafe_current", "current must be absent or a symbolic link")
    target = os.readlink(current)
    match = re.fullmatch(r"releases/([A-Za-z0-9][A-Za-z0-9._+-]{0,127})", target)
    if match is None:
        fail("unsafe_current", "current has an unsafe target")
    release_dir = releases / match.group(1)
    parse_release_record(release_dir)
    return match.group(1), release_dir


def publish_current(root: pathlib.Path, version: Optional[str]) -> None:
    current = root / "current"
    if version is None:
        if current.is_symlink():
            current.unlink()
            fsync_directory(root)
        return
    require_safe_name(version, "release version")
    temporary = root / f".current-{uuid.uuid4().hex}.tmp"
    os.symlink(f"releases/{version}", temporary)
    try:
        os.replace(temporary, current)
        fsync_directory(root)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()


def execute_activation(
    config: Configuration,
    release_dir: pathlib.Path,
    previous_dir: Optional[pathlib.Path],
    version: str,
) -> None:
    environment = command_environment(config, release_dir, previous_dir, version)
    run_command("activate", config.hooks["activate"], environment)
    wait_readiness(config.hooks["readiness"], environment)
    run_command("smoke", config.hooks["smoke"], environment)
    run_command("traffic_enable", config.hooks["traffic_enable"], environment)


def recover_previous(
    root: pathlib.Path,
    config: Configuration,
    previous_version: Optional[str],
    previous_dir: Optional[pathlib.Path],
    failed_dir: pathlib.Path,
) -> str:
    if "traffic_disable" in config.hooks:
        try:
            run_command(
                "traffic_disable", config.hooks["traffic_disable"],
                command_environment(config, failed_dir, previous_dir, failed_dir.name),
            )
        except DeploymentError:
            # A failed enable may have exposed the candidate. Never change the
            # selected release while withdrawal is unconfirmed.
            return "recovery_failed"
    drain_failed = False
    try:
        run_command(
            "drain",
            config.hooks["drain"],
            command_environment(
                config,
                previous_dir,
                failed_dir,
                previous_version or "none",
            ),
        )
    except DeploymentError:
        drain_failed = True
    if drain_failed and "traffic_disable" in config.hooks:
        return "recovery_failed"
    try:
        publish_current(root, previous_version)
        if previous_version is None or previous_dir is None:
            return "recovery_failed" if drain_failed else "current_removed"
        execute_activation(config, previous_dir, failed_dir, previous_version)
        return "recovery_failed" if drain_failed else "previous_reactivated"
    except (DeploymentError, OSError):
        if "traffic_disable" in config.hooks:
            # Recovery's own enable hook can partially succeed before failing.
            # Withdraw again, but never claim successful recovery either way.
            with contextlib.suppress(DeploymentError):
                run_command(
                    "traffic_disable", config.hooks["traffic_disable"],
                    command_environment(config, previous_dir, failed_dir, previous_version or "none"),
                )
        return "recovery_failed"


def withdraw_before_switch(
    config: Configuration,
    release_dir: pathlib.Path,
    previous_dir: Optional[pathlib.Path],
    version: str,
    result: dict[str, Any],
) -> None:
    if "traffic_disable" not in config.hooks:
        return
    try:
        run_command(
            "traffic_disable", config.hooks["traffic_disable"],
            command_environment(config, release_dir, previous_dir, version),
        )
    except DeploymentError:
        result["recovery"] = "recovery_failed"
        raise


def reactivate_current(
    config: Configuration,
    current_version: str,
    current_dir: pathlib.Path,
    candidate_dir: pathlib.Path,
) -> str:
    try:
        execute_activation(config, current_dir, candidate_dir, current_version)
        return "previous_reactivated"
    except (DeploymentError, OSError):
        return "recovery_failed"


def ensure_install_root(root: pathlib.Path) -> None:
    try:
        metadata = root.lstat()
    except OSError as error:
        fail("install_root_unavailable", f"install root is unavailable: {error}")
    if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        fail("install_root_unavailable", "install root must be a directory and not a link")


def validate_result_path(path: pathlib.Path) -> None:
    if not path.is_absolute() or not path.parent.is_dir() or path.parent.is_symlink():
        fail("invalid_result_path", "result path must be absolute with a safe existing parent")
    if path.exists() or path.is_symlink():
        existing = read_json(path, label="existing result manifest")
        if (
            set(existing) != RESULT_KEYS
            or existing.get("kind") != RESULT_KIND
            or existing.get("schema_version") != RESULT_SCHEMA_VERSION
            or existing.get("operation") not in {"deploy", "rollback"}
            or existing.get("status") not in {"planned", "succeeded", "failed"}
        ):
            fail("unsafe_result_path", "refusing to replace an unknown result file")


def write_result(path: pathlib.Path, value: dict[str, Any]) -> None:
    payload = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()
    temporary = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as target:
            target.write(payload)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, path)
        fsync_directory(path.parent)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()


def base_result(operation: str) -> dict[str, Any]:
    return {
        "schema_version": RESULT_SCHEMA_VERSION,
        "kind": RESULT_KIND,
        "operation": operation,
        "status": "failed",
        "requested_version": None,
        "previous_version": None,
        "current_version": None,
        "cleaned_temporary_paths": [],
        "recovery": "not_required",
        "failure": None,
    }


def deploy(arguments: argparse.Namespace, result: dict[str, Any]) -> None:
    root = arguments.install_root
    ensure_install_root(root)
    config = load_configuration(arguments.config)
    bundle = verify_bundle(arguments.bundle)
    result["requested_version"] = bundle.version
    observed = inspect_formats(config.data_directory)
    verify_compatibility(bundle.formats, observed)
    environment = command_environment(config, None, None, bundle.version)
    run_command("validate_config", config.hooks["validate_config"], environment)
    with deployment_lock(root, config.lock_timeout):
        releases = root / "releases"
        previous_version, previous_dir = current_release(root, releases)
        result["previous_version"] = previous_version
        result["current_version"] = previous_version
        if previous_version == bundle.version:
            fail("already_current", "requested release is already current")
        if arguments.dry_run:
            result["status"] = "planned"
            result["current_version"] = previous_version
            return
        releases.mkdir(mode=0o755, exist_ok=True)
        if releases.is_symlink() or not releases.is_dir():
            fail("unsafe_releases", "releases must be a directory and not a link")
        result["cleaned_temporary_paths"] = cleanup_interrupted(releases, root)
        release_dir = extract_release(bundle, releases)
        parse_release_record(release_dir)
        withdraw_before_switch(config, release_dir, previous_dir, bundle.version, result)
        if previous_dir is not None:
            drain_environment = command_environment(config, release_dir, previous_dir, bundle.version)
            try:
                run_command("drain", config.hooks["drain"], drain_environment)
            except DeploymentError:
                assert previous_version is not None
                result["recovery"] = (
                    "recovery_failed" if "traffic_disable" in config.hooks else
                    reactivate_current(config, previous_version, previous_dir, release_dir)
                )
                raise
        try:
            publish_current(root, bundle.version)
            execute_activation(config, release_dir, previous_dir, bundle.version)
        except (DeploymentError, OSError) as error:
            result["recovery"] = recover_previous(root, config, previous_version, previous_dir, release_dir)
            result["current_version"] = current_release(root, releases)[0]
            if isinstance(error, OSError):
                fail("publication_failed", "current release publication failed", step="publish")
            raise error
        result["status"] = "succeeded"
        result["current_version"] = bundle.version


def rollback(arguments: argparse.Namespace, result: dict[str, Any]) -> None:
    root = arguments.install_root
    ensure_install_root(root)
    config = load_configuration(arguments.config)
    requested = require_safe_name(arguments.to_version, "rollback version")
    result["requested_version"] = requested
    run_command(
        "validate_config",
        config.hooks["validate_config"],
        command_environment(config, None, None, requested),
    )
    with deployment_lock(root, config.lock_timeout):
        releases = root / "releases"
        if not releases.is_dir() or releases.is_symlink():
            fail("release_not_found", "no installed releases are available")
        current_version, current_dir = current_release(root, releases)
        result["previous_version"] = current_version
        result["current_version"] = current_version
        target_dir = releases / requested
        target_record = parse_release_record(target_dir)
        verify_compatibility(target_record["stored_formats"], inspect_formats(config.data_directory))
        if current_version == requested:
            fail("already_current", "requested rollback release is already current")
        if arguments.dry_run:
            result["status"] = "planned"
            result["current_version"] = current_version
            return
        result["cleaned_temporary_paths"] = cleanup_interrupted(releases, root)
        withdraw_before_switch(config, target_dir, current_dir, requested, result)
        if current_dir is not None:
            try:
                run_command(
                    "drain",
                    config.hooks["drain"],
                    command_environment(config, target_dir, current_dir, requested),
                )
            except DeploymentError:
                assert current_version is not None
                result["recovery"] = (
                    "recovery_failed" if "traffic_disable" in config.hooks else
                    reactivate_current(config, current_version, current_dir, target_dir)
                )
                raise
        try:
            publish_current(root, requested)
            execute_activation(config, target_dir, current_dir, requested)
        except (DeploymentError, OSError) as error:
            result["recovery"] = recover_previous(root, config, current_version, current_dir, target_dir)
            result["current_version"] = current_release(root, releases)[0]
            if isinstance(error, OSError):
                fail("publication_failed", "current release publication failed", step="publish")
            raise error
        result["status"] = "succeeded"
        result["current_version"] = requested


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--install-root", type=pathlib.Path, required=True)
    result.add_argument("--config", type=pathlib.Path, required=True)
    result.add_argument("--result", type=pathlib.Path, required=True)
    subparsers = result.add_subparsers(dest="operation", required=True)
    deploy_parser = subparsers.add_parser("deploy")
    deploy_parser.add_argument("--bundle", type=pathlib.Path, required=True)
    deploy_parser.add_argument("--dry-run", action="store_true")
    rollback_parser = subparsers.add_parser("rollback")
    rollback_parser.add_argument("--to-version", required=True)
    rollback_parser.add_argument("--dry-run", action="store_true")
    return result


def execute(arguments: argparse.Namespace, result: dict[str, Any]) -> int:
    result_path = arguments.result
    try:
        if not arguments.install_root.is_absolute() or not arguments.config.is_absolute():
            fail("invalid_path", "install root and configuration paths must be absolute")
        validate_result_path(result_path)
        if arguments.operation == "deploy":
            deploy(arguments, result)
        else:
            rollback(arguments, result)
    except OSError as error:
        error = DeploymentError("filesystem_failure", f"filesystem operation failed: {error}", step="filesystem")
        result["failure"] = {"code": error.code, "step": error.step, "message": str(error)}
        try:
            validate_result_path(result_path)
            write_result(result_path, result)
        except (DeploymentError, OSError) as manifest_error:
            print(f"deployment failed: {error}; result manifest failed: {manifest_error}", file=sys.stderr)
            return 3
        print(f"deployment failed: {error}", file=sys.stderr)
        return 2
    except DeploymentError as error:
        result["failure"] = {"code": error.code, "step": error.step, "message": str(error)}
        try:
            validate_result_path(result_path)
            write_result(result_path, result)
        except (DeploymentError, OSError) as manifest_error:
            print(f"deployment failed: {error}; result manifest failed: {manifest_error}", file=sys.stderr)
            return 3
        print(f"deployment failed: {error}", file=sys.stderr)
        return 2
    try:
        write_result(result_path, result)
    except (DeploymentError, OSError) as error:
        print(f"deployment result could not be written: {error}", file=sys.stderr)
        return 3
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


def main() -> int:
    arguments = parser().parse_args()
    result = base_result(arguments.operation)
    INTERRUPTS.requested = False
    previous = {name: signal.getsignal(name) for name in (signal.SIGINT, signal.SIGTERM)}
    try:
        for name in previous:
            signal.signal(name, INTERRUPTS.handle)
        try:
            return execute(arguments, result)
        except DeploymentInterrupted:
            result.update(status="failed", recovery="recovery_failed", current_version=None,
                failure={"code": "interrupted", "step": "interruption",
                         "message": "operator interruption; reconcile deployment and traffic state"})
            try:
                validate_result_path(arguments.result)
                write_result(arguments.result, result)
            except (DeploymentError, OSError):
                print("deployment interrupted; result recording failed", file=sys.stderr)
                return 3
            print("deployment interrupted; reconcile deployment and traffic state", file=sys.stderr)
            return 2
    finally:
        for name, handler in previous.items():
            signal.signal(name, handler)


if __name__ == "__main__":
    sys.exit(main())
