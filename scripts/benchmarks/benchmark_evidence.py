#!/usr/bin/env python3
"""Capture and compare reproducible benchmark evidence without a shell."""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import json
import math
import os
import platform
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Mapping, Protocol, Sequence

SCHEMA_VERSION = 1
MAX_OUTPUT_BYTES = 64 * 1024 * 1024
MAX_METRICS_BYTES = 1024 * 1024
MAX_TIMEOUT_SECONDS = 3_600
MAX_JUSTIFICATION_BYTES = 1_024
ALLOWED_CRITERION_TARGETS = {
    ("moirai-core-types", "vector_metrics"),
    ("moirai-durable-store", "commit_latency"),
    ("moirai-graph-engine", "graph_traversal"),
    ("moirai-performance-index", "derived_indexes"),
    ("moirai-relational-engine", "relational_scan"),
    ("moirai-spatial-index", "spatial"),
    ("moirai-tensor-store", "memory_store"),
    ("moirai-unified-engine", "combined_query"),
    ("moirai-vector-engine", "exact_search"),
}
SENSITIVE_PATTERN = re.compile(
    rb"(?i)(password\s*[=:]|secret\s*[=:]|token\s*[=:]|api[-_ ]?key\s*[=:]|access[-_ ]?key\s*[=:]|credential\s*[=:]|authorization\s*:|bearer\s+|BEGIN [A-Z ]*PRIVATE KEY)"
)
SAFE_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\Z")


class EvidenceError(Exception):
    """Expected fail-closed evidence tooling error."""


@dataclasses.dataclass(frozen=True)
class CommandResult:
    """Bounded subprocess outcome."""

    exit_code: int | None
    timed_out: bool
    stdout: bytes
    stderr: bytes
    stdout_truncated: bool = False
    stderr_truncated: bool = False


class Runner(Protocol):
    """Injectable subprocess boundary used by deterministic tests."""

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout_seconds: int,
        max_output_bytes: int,
    ) -> CommandResult:
        """Run one argv-only command with bounded output and elapsed time."""


class Clock(Protocol):
    """Injectable UTC and monotonic clock."""

    def utc_now(self) -> dt.datetime:
        """Return an aware UTC timestamp."""

    def monotonic(self) -> float:
        """Return monotonic seconds."""


class SystemClock:
    """Production clock."""

    def utc_now(self) -> dt.datetime:
        return dt.datetime.now(dt.timezone.utc)

    def monotonic(self) -> float:
        return time.monotonic()


class SubprocessRunner:
    """Production argv-only runner with bounded nonblocking pipe reads."""

    def run(
        self,
        argv: Sequence[str],
        *,
        cwd: Path,
        env: Mapping[str, str],
        timeout_seconds: int,
        max_output_bytes: int,
    ) -> CommandResult:
        if not argv:
            raise EvidenceError("workload command is empty")
        try:
            process = subprocess.Popen(
                list(argv),
                cwd=cwd,
                env=dict(env),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                start_new_session=True,
            )
        except OSError as error:
            raise EvidenceError("workload process could not be started") from error
        assert process.stdout is not None
        assert process.stderr is not None
        for pipe in (process.stdout, process.stderr):
            os.set_blocking(pipe.fileno(), False)
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        buffers = {"stdout": bytearray(), "stderr": bytearray()}
        truncated = {"stdout": False, "stderr": False}
        deadline = time.monotonic() + timeout_seconds
        timed_out = False
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                self._kill_group(process)
            events = selector.select(max(0.0, min(remaining, 0.1)))
            for key, _mask in events:
                chunk = os.read(key.fileobj.fileno(), 64 * 1024)
                if not chunk:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                destination = buffers[key.data]
                available = max_output_bytes - len(destination)
                if available > 0:
                    destination.extend(chunk[:available])
                if len(chunk) > available:
                    truncated[key.data] = True
            if process.poll() is not None and not events:
                for key in list(selector.get_map().values()):
                    chunk = os.read(key.fileobj.fileno(), 64 * 1024)
                    if chunk:
                        destination = buffers[key.data]
                        available = max_output_bytes - len(destination)
                        if available > 0:
                            destination.extend(chunk[:available])
                        if len(chunk) > available:
                            truncated[key.data] = True
                    else:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
        if process.poll() is None:
            remaining = deadline - time.monotonic()
            try:
                process.wait(timeout=max(0.0, remaining))
            except subprocess.TimeoutExpired:
                timed_out = True
                self._kill_group(process)
        try:
            exit_code = process.wait(timeout=5)
        except subprocess.TimeoutExpired as error:
            raise EvidenceError("workload process did not terminate after forced stop") from error
        return CommandResult(
            exit_code=None if timed_out else exit_code,
            timed_out=timed_out,
            stdout=bytes(buffers["stdout"]),
            stderr=bytes(buffers["stderr"]),
            stdout_truncated=truncated["stdout"],
            stderr_truncated=truncated["stderr"],
        )

    @staticmethod
    def _kill_group(process: subprocess.Popen[bytes]) -> None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


class FactProvider(Protocol):
    """Injectable repository and host fact source."""

    def collect(self, repository: Path, *, allow_dirty: bool) -> dict[str, Any]:
        """Return validated repository and environment facts."""


class SystemFactProvider:
    """Production repository, toolchain, and non-identifying host fact source."""

    def collect(self, repository: Path, *, allow_dirty: bool) -> dict[str, Any]:
        commit = _capture(["git", "rev-parse", "HEAD"], repository)
        dirty_output = _capture_bytes(
            ["git", "status", "--porcelain=v1", "--untracked-files=all"], repository
        )
        dirty = bool(dirty_output)
        if dirty and not allow_dirty:
            raise EvidenceError("repository is dirty; commit or pass --allow-dirty")
        rustc_verbose = _capture(["rustc", "--version", "--verbose"], repository)
        cargo_version = _capture(["cargo", "--version", "--verbose"], repository)
        rustc = _parse_key_values(rustc_verbose)
        target = rustc.get("host")
        release = rustc.get("release")
        rustc_commit = rustc.get("commit-hash")
        if not target or not release or not rustc_commit:
            raise EvidenceError("rustc verbose output is incomplete")
        environment = {
            "rustc_release": release,
            "rustc_commit": rustc_commit,
            "cargo_version": cargo_version.splitlines()[0],
            "target": target,
            "os": platform.system(),
            "kernel": platform.release(),
            "architecture": platform.machine(),
            "cpu_model": _cpu_model(),
            "logical_cpus": os.cpu_count() or 1,
            "memory_bytes": _memory_bytes(),
        }
        environment["comparison_fingerprint"] = _sha256_json(environment)
        return {
            "repository": {
                "commit": commit,
                "dirty": dirty,
                "dirty_allowed": allow_dirty,
                "status_sha256": hashlib.sha256(dirty_output).hexdigest(),
            },
            "environment": environment,
        }


def _capture(argv: Sequence[str], cwd: Path) -> str:
    return _capture_bytes(argv, cwd).decode("utf-8", errors="strict").strip()


def _capture_bytes(argv: Sequence[str], cwd: Path) -> bytes:
    try:
        return subprocess.run(
            list(argv),
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
            shell=False,
            timeout=30,
        ).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise EvidenceError(f"fact command failed: {argv[0]}") from error


def _parse_key_values(value: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in value.splitlines():
        key, separator, item = line.partition(": ")
        if separator:
            parsed[key] = item
    return parsed


def _cpu_model() -> str:
    if sys.platform == "linux":
        try:
            for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
                if line.lower().startswith("model name"):
                    return line.partition(":")[2].strip()[:256]
        except OSError:
            pass
    if sys.platform == "darwin":
        try:
            return _capture(["sysctl", "-n", "machdep.cpu.brand_string"], Path.cwd())[:256]
        except EvidenceError:
            pass
    return platform.processor()[:256] or "unknown"


def _memory_bytes() -> int:
    if sys.platform == "linux":
        try:
            for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) * 1024
        except (OSError, ValueError, IndexError):
            pass
    if sys.platform == "darwin":
        try:
            return int(_capture(["sysctl", "-n", "hw.memsize"], Path.cwd()))
        except (EvidenceError, ValueError):
            pass
    return 0


def _sha256_json(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _timestamp(value: dt.datetime) -> str:
    if value.tzinfo is None:
        raise EvidenceError("clock returned a naive timestamp")
    return value.astimezone(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def _safe_environment(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    allowed = (
        "PATH",
        "HOME",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "CARGO_HOME",
        "RUSTUP_HOME",
    )
    environment = {key: os.environ[key] for key in allowed if key in os.environ}
    environment["CARGO_TERM_COLOR"] = "never"
    if extra:
        environment.update(extra)
    return environment


def _validate_policy(policy: Mapping[str, Any]) -> dict[str, Any]:
    _exact_keys(
        policy,
        {"max_regression_percent", "noise_budget_percent", "minimum_samples", "justification"},
        "policy",
    )
    maximum = _bounded_number(policy["max_regression_percent"], "max_regression_percent", 0, 100)
    noise = _bounded_number(policy["noise_budget_percent"], "noise_budget_percent", 0, 100)
    if maximum + noise > 100:
        raise EvidenceError("regression and noise percentages must total no more than 100")
    samples = policy["minimum_samples"]
    if isinstance(samples, bool) or not isinstance(samples, int) or not 2 <= samples <= 10_000:
        raise EvidenceError("minimum_samples must be an integer from 2 through 10000")
    justification = policy["justification"]
    if not isinstance(justification, str) or not 20 <= len(justification.encode("utf-8")) <= MAX_JUSTIFICATION_BYTES:
        raise EvidenceError("policy justification must contain 20 through 1024 UTF-8 bytes")
    _reject_sensitive(justification.encode("utf-8"), "policy justification")
    return {
        "max_regression_percent": maximum,
        "noise_budget_percent": noise,
        "minimum_samples": samples,
        "justification": justification,
    }


def _bounded_number(value: Any, name: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EvidenceError(f"{name} must be numeric")
    converted = float(value)
    if not math.isfinite(converted) or not minimum <= converted <= maximum:
        raise EvidenceError(f"{name} must be between {minimum} and {maximum}")
    return converted


def _reject_sensitive(value: bytes, location: str) -> None:
    if SENSITIVE_PATTERN.search(value):
        raise EvidenceError(f"possible secret detected in {location}; evidence was not published")


def _validate_command(argv: Sequence[str]) -> list[str]:
    if not argv:
        raise EvidenceError("workload command is empty")
    if len(argv) > 256:
        raise EvidenceError("workload command has too many arguments")
    normalized: list[str] = []
    for argument in argv:
        if "\x00" in argument or len(argument.encode("utf-8")) > 4_096:
            raise EvidenceError("workload argument is invalid or too large")
        _reject_sensitive(argument.encode("utf-8"), "workload command")
        normalized_argument = argument.lower().replace("_", "-")
        if any(
            marker in normalized_argument
            for marker in (
                "password", "secret", "token", "authorization", "bearer",
                "api-key", "access-key", "credential", "private-key",
            )
        ):
            raise EvidenceError("possible secret-bearing workload argument was rejected")
        normalized.append(argument)
    return normalized


def _prepare_output(output: Path) -> tuple[Path, Path]:
    output = output.resolve()
    if output.exists():
        raise EvidenceError("output path already exists")
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=f".{output.name}.tmp-", dir=output.parent))
    return output, temporary


def _is_within(path: Path, parent: Path) -> bool:
    path = path.resolve()
    parent = parent.resolve()
    return path == parent or parent in path.parents


def _publish_directory(temporary: Path, output: Path) -> None:
    _fsync_tree(temporary)
    os.replace(temporary, output)
    directory = os.open(output.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _fsync_tree(root: Path) -> None:
    for path in sorted(root.rglob("*")):
        if path.is_file():
            with path.open("rb") as handle:
                os.fsync(handle.fileno())
    directory = os.open(root, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _write_bytes(path: Path, value: bytes) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(value)
    return {
        "path": path.name,
        "bytes": len(value),
        "sha256": hashlib.sha256(value).hexdigest(),
    }


def _artifact(path: Path, root: Path, *, truncated: bool = False) -> dict[str, Any]:
    value = path.read_bytes()
    record = {
        "path": path.relative_to(root).as_posix(),
        "bytes": len(value),
        "sha256": hashlib.sha256(value).hexdigest(),
    }
    if truncated:
        record["truncated"] = True
    return record


def _criterion_measurements(root: Path, minimum_samples: int, destination: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    measurements: list[dict[str, Any]] = []
    artifacts: list[dict[str, Any]] = []
    for estimate_path in sorted(root.glob("**/new/estimates.json")):
        relative = estimate_path.relative_to(root)
        benchmark = relative.parts[:-2]
        benchmark_path = estimate_path.parent / "benchmark.json"
        sample_path = estimate_path.parent / "sample.json"
        if not benchmark_path.is_file() or not sample_path.is_file():
            raise EvidenceError(f"Criterion metadata is missing for {'/'.join(benchmark)}")
        estimates = _read_json(estimate_path, MAX_METRICS_BYTES)
        samples = _read_json(sample_path, MAX_METRICS_BYTES)
        try:
            point = estimates["mean"]["point_estimate"]
            times = samples["times"]
        except (KeyError, TypeError) as error:
            raise EvidenceError("Criterion result schema is unsupported") from error
        value = _bounded_number(point, "Criterion mean", 0, float("inf"))
        if not isinstance(times, list) or len(times) < minimum_samples:
            raise EvidenceError("Criterion result does not satisfy minimum_samples")
        name = "/".join(benchmark)
        if not name:
            raise EvidenceError("Criterion benchmark name is empty")
        measurements.append(
            {
                "name": name,
                "value": value,
                "unit": "nanoseconds",
                "direction": "lower_is_better",
                "samples": len(times),
            }
        )
        for source in (estimate_path, benchmark_path, sample_path):
            _reject_sensitive(source.read_bytes(), "Criterion artifact")
            target = destination / "criterion" / source.relative_to(root)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            artifacts.append(_artifact(target, destination.parent))
    if not measurements:
        raise EvidenceError("Criterion produced no supported measurements")
    return measurements, artifacts


def _read_json(path: Path, maximum: int) -> Any:
    try:
        if path.stat().st_size > maximum:
            raise EvidenceError(f"JSON input exceeds {maximum} bytes")
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise EvidenceError("JSON input is unreadable or invalid") from error


def _process_measurements(path: Path, minimum_samples: int) -> list[dict[str, Any]]:
    raw = _read_json(path, MAX_METRICS_BYTES)
    if not isinstance(raw, dict):
        raise EvidenceError("process metrics must be an object")
    _exact_keys(raw, {"schema_version", "measurements"}, "process metrics")
    if raw["schema_version"] != SCHEMA_VERSION or not isinstance(raw["measurements"], list):
        raise EvidenceError("process metrics schema is unsupported")
    if not raw["measurements"]:
        raise EvidenceError("process metrics are empty")
    output: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw["measurements"]:
        if not isinstance(item, dict):
            raise EvidenceError("process measurement must be an object")
        _exact_keys(item, {"name", "value", "unit", "direction", "samples"}, "process measurement")
        name = item["name"]
        unit = item["unit"]
        direction = item["direction"]
        samples = item["samples"]
        if not isinstance(name, str) or not SAFE_NAME.fullmatch(name) or name in seen:
            raise EvidenceError("process measurement name is invalid or duplicated")
        if not isinstance(unit, str) or not SAFE_NAME.fullmatch(unit):
            raise EvidenceError("process measurement unit is invalid")
        if direction not in ("lower_is_better", "higher_is_better"):
            raise EvidenceError("process measurement direction is invalid")
        if isinstance(samples, bool) or not isinstance(samples, int) or samples < minimum_samples:
            raise EvidenceError("process measurement does not satisfy minimum_samples")
        seen.add(name)
        output.append(
            {
                "name": name,
                "value": _bounded_number(item["value"], "measurement value", 0, float("inf")),
                "unit": unit,
                "direction": direction,
                "samples": samples,
            }
        )
    return output


def capture_run(
    *,
    repository: Path,
    output: Path,
    workload: Mapping[str, Any],
    policy: Mapping[str, Any],
    allow_dirty: bool,
    runner: Runner | None = None,
    facts: FactProvider | None = None,
    clock: Clock | None = None,
) -> dict[str, Any]:
    """Execute one bounded workload and atomically publish its evidence."""
    runner = runner or SubprocessRunner()
    facts = facts or SystemFactProvider()
    clock = clock or SystemClock()
    repository = repository.resolve()
    if not (repository / ".git").exists():
        raise EvidenceError("repository does not contain .git")
    policy_value = _validate_policy(policy)
    fact_value = facts.collect(repository, allow_dirty=allow_dirty)
    kind = workload.get("kind")
    timeout_seconds = workload.get("timeout_seconds")
    max_output_bytes = workload.get("max_output_bytes")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS:
        raise EvidenceError("timeout_seconds is outside its supported bound")
    if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or not 1_024 <= max_output_bytes <= MAX_OUTPUT_BYTES:
        raise EvidenceError("max_output_bytes is outside its supported bound")
    if _is_within(output, repository):
        raise EvidenceError("output must be outside the repository")
    output, temporary = _prepare_output(output)
    try:
        artifact_root = temporary / "artifacts"
        artifact_root.mkdir()
        extra_environment: dict[str, str] = {}
        if kind == "criterion":
            package = workload.get("package")
            bench = workload.get("bench")
            if (package, bench) not in ALLOWED_CRITERION_TARGETS:
                raise EvidenceError("Criterion package and target are not in the checked-in allowlist")
            argv = ["cargo", "bench", "--locked", "-p", package, "--bench", bench, "--", "--noplot"]
            target_directory = repository / "target" / "benchmark-evidence"
            criterion_root = target_directory / "criterion"
            if any(path.is_symlink() for path in (repository / "target", target_directory, criterion_root)):
                raise EvidenceError("Criterion output directory must not be a symbolic link")
            if criterion_root.exists():
                shutil.rmtree(criterion_root)
            extra_environment["CARGO_TARGET_DIR"] = str(target_directory)
            workload_record = {
                "kind": "criterion",
                "name": f"{package}/{bench}",
                "command": argv,
                "timeout_seconds": timeout_seconds,
                "max_output_bytes": max_output_bytes,
            }
        elif kind == "process":
            name = workload.get("name")
            if not isinstance(name, str) or not SAFE_NAME.fullmatch(name):
                raise EvidenceError("process workload name is invalid")
            argv = _validate_command(workload.get("command", []))
            metrics_path = temporary / "process-metrics.json"
            extra_environment["MOIRAI_BENCH_RESULT"] = str(metrics_path)
            workload_record = {
                "kind": "process",
                "name": name,
                "command": argv,
                "timeout_seconds": timeout_seconds,
                "max_output_bytes": max_output_bytes,
            }
        else:
            raise EvidenceError("workload kind is unsupported")
        _reject_sensitive("\0".join(argv).encode("utf-8"), "workload command")
        started_at = clock.utc_now()
        monotonic_start = clock.monotonic()
        result = runner.run(
            argv,
            cwd=repository,
            env=_safe_environment(extra_environment),
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
        )
        elapsed = max(0.0, clock.monotonic() - monotonic_start)
        finished_at = clock.utc_now()
        final_facts = facts.collect(repository, allow_dirty=allow_dirty)
        if final_facts != fact_value:
            raise EvidenceError("workload changed repository or host state; evidence was not published")
        _reject_sensitive(result.stdout, "standard output")
        _reject_sensitive(result.stderr, "standard error")
        artifacts = []
        stdout_path = artifact_root / "stdout.txt"
        stderr_path = artifact_root / "stderr.txt"
        _write_bytes(stdout_path, result.stdout)
        _write_bytes(stderr_path, result.stderr)
        artifacts.append(_artifact(stdout_path, temporary, truncated=result.stdout_truncated))
        artifacts.append(_artifact(stderr_path, temporary, truncated=result.stderr_truncated))
        measurements: list[dict[str, Any]] = []
        if not result.timed_out and result.exit_code == 0:
            if kind == "criterion":
                found, criterion_artifacts = _criterion_measurements(
                    criterion_root, policy_value["minimum_samples"], artifact_root
                )
                measurements = found
                artifacts.extend(criterion_artifacts)
            else:
                measurements = _process_measurements(metrics_path, policy_value["minimum_samples"])
                _reject_sensitive(metrics_path.read_bytes(), "process metrics")
                target = artifact_root / "process-metrics.json"
                shutil.copyfile(metrics_path, target)
                artifacts.append(_artifact(target, temporary))
        manifest = {
            "schema_version": SCHEMA_VERSION,
            **fact_value,
            "workload": workload_record,
            "policy": policy_value,
            "timing": {
                "started_at": _timestamp(started_at),
                "finished_at": _timestamp(finished_at),
                "duration_millis": int(round(elapsed * 1_000)),
            },
            "status": {
                "exit_code": result.exit_code,
                "timed_out": result.timed_out,
            },
            "measurements": measurements,
            "artifacts": sorted(artifacts, key=lambda item: item["path"]),
        }
        _validate_manifest(manifest, require_comparable=False)
        encoded = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8") + b"\n"
        (temporary / "manifest.json").write_bytes(encoded)
        _publish_directory(temporary, output)
        return manifest
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def _exact_keys(value: Mapping[str, Any], expected: set[str], location: str) -> None:
    actual = set(value)
    if actual != expected:
        missing = sorted(expected - actual)
        unknown = sorted(actual - expected)
        raise EvidenceError(f"{location} fields are invalid; missing={missing}, unknown={unknown}")


def _validate_manifest(manifest: Any, *, require_comparable: bool = True) -> dict[str, Any]:
    if not isinstance(manifest, dict):
        raise EvidenceError("manifest must be an object")
    _exact_keys(
        manifest,
        {
            "schema_version", "repository", "environment", "workload", "policy",
            "timing", "status", "measurements", "artifacts",
        },
        "manifest",
    )
    if manifest["schema_version"] != SCHEMA_VERSION:
        raise EvidenceError("manifest schema version is unsupported")
    repository = manifest["repository"]
    environment = manifest["environment"]
    workload = manifest["workload"]
    timing = manifest["timing"]
    status = manifest["status"]
    if not all(isinstance(item, dict) for item in (repository, environment, workload, timing, status)):
        raise EvidenceError("manifest sections must be objects")
    _exact_keys(repository, {"commit", "dirty", "dirty_allowed", "status_sha256"}, "repository")
    _exact_keys(
        environment,
        {
            "rustc_release", "rustc_commit", "cargo_version", "target", "os", "kernel",
            "architecture", "cpu_model", "logical_cpus", "memory_bytes", "comparison_fingerprint",
        },
        "environment",
    )
    _exact_keys(workload, {"kind", "name", "command", "timeout_seconds", "max_output_bytes"}, "workload")
    _exact_keys(timing, {"started_at", "finished_at", "duration_millis"}, "timing")
    _exact_keys(status, {"exit_code", "timed_out"}, "status")
    _validate_policy(manifest["policy"])
    if not isinstance(repository["commit"], str) or not re.fullmatch(r"[0-9a-f]{40,64}", repository["commit"]):
        raise EvidenceError("repository commit is invalid")
    if not isinstance(repository["dirty"], bool) or not isinstance(repository["dirty_allowed"], bool):
        raise EvidenceError("repository dirty fields are invalid")
    if repository["dirty"] and not repository["dirty_allowed"]:
        raise EvidenceError("dirty manifest lacks explicit allowance")
    if not isinstance(repository["status_sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", repository["status_sha256"]):
        raise EvidenceError("repository status digest is invalid")
    if not repository["dirty"] and repository["status_sha256"] != hashlib.sha256(b"").hexdigest():
        raise EvidenceError("clean repository status digest is inconsistent")
    environment_without_fingerprint = dict(environment)
    fingerprint = environment_without_fingerprint.pop("comparison_fingerprint")
    if not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise EvidenceError("environment fingerprint is invalid")
    if fingerprint != _sha256_json(environment_without_fingerprint):
        raise EvidenceError("environment fingerprint does not match its facts")
    for key in ("rustc_release", "rustc_commit", "cargo_version", "target", "os", "kernel", "architecture", "cpu_model"):
        item = environment[key]
        if not isinstance(item, str) or not item or len(item.encode("utf-8")) > 512:
            raise EvidenceError(f"environment field is invalid: {key}")
    if environment["cpu_model"] == "unknown":
        raise EvidenceError("CPU model is unavailable")
    if isinstance(environment["logical_cpus"], bool) or not isinstance(environment["logical_cpus"], int) or environment["logical_cpus"] < 1:
        raise EvidenceError("logical CPU count is invalid")
    if isinstance(environment["memory_bytes"], bool) or not isinstance(environment["memory_bytes"], int) or environment["memory_bytes"] < 1:
        raise EvidenceError("memory size is invalid")
    if not isinstance(workload["command"], list) or not all(isinstance(item, str) for item in workload["command"]):
        raise EvidenceError("workload command must be a string array")
    _validate_command(workload["command"])
    if workload["kind"] not in ("criterion", "process") or not isinstance(workload["name"], str) or not workload["name"]:
        raise EvidenceError("workload identity is invalid")
    if workload["kind"] == "criterion":
        name_parts = workload["name"].split("/")
        if len(name_parts) != 2 or tuple(name_parts) not in ALLOWED_CRITERION_TARGETS:
            raise EvidenceError("Criterion workload identity is invalid")
        expected_command = [
            "cargo", "bench", "--locked", "-p", name_parts[0], "--bench",
            name_parts[1], "--", "--noplot",
        ]
        if workload["command"] != expected_command:
            raise EvidenceError("Criterion workload command is not canonical")
    elif not SAFE_NAME.fullmatch(workload["name"]):
        raise EvidenceError("process workload identity is invalid")
    timeout = workload["timeout_seconds"]
    output_bound = workload["max_output_bytes"]
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= MAX_TIMEOUT_SECONDS:
        raise EvidenceError("workload timeout is invalid")
    if isinstance(output_bound, bool) or not isinstance(output_bound, int) or not 1_024 <= output_bound <= MAX_OUTPUT_BYTES:
        raise EvidenceError("workload output bound is invalid")
    for key in ("started_at", "finished_at"):
        if not isinstance(timing[key], str) or not timing[key].endswith("Z"):
            raise EvidenceError("timing timestamp is invalid")
        try:
            dt.datetime.fromisoformat(timing[key].replace("Z", "+00:00"))
        except ValueError as error:
            raise EvidenceError("timing timestamp is invalid") from error
    started_time = dt.datetime.fromisoformat(timing["started_at"].replace("Z", "+00:00"))
    finished_time = dt.datetime.fromisoformat(timing["finished_at"].replace("Z", "+00:00"))
    if finished_time < started_time:
        raise EvidenceError("timing interval is reversed")
    if isinstance(timing["duration_millis"], bool) or not isinstance(timing["duration_millis"], int) or timing["duration_millis"] < 0:
        raise EvidenceError("timing duration is invalid")
    if not isinstance(status["timed_out"], bool):
        raise EvidenceError("timeout status is invalid")
    if status["exit_code"] is not None and (isinstance(status["exit_code"], bool) or not isinstance(status["exit_code"], int)):
        raise EvidenceError("exit status is invalid")
    if status["timed_out"] != (status["exit_code"] is None):
        raise EvidenceError("timeout and exit status are inconsistent")
    successful = status["timed_out"] is False and status["exit_code"] == 0
    if require_comparable and not successful:
        raise EvidenceError("only successful, non-timeout manifests are comparable")
    if not isinstance(manifest["measurements"], list) or (successful and not manifest["measurements"]):
        raise EvidenceError("manifest measurements are empty")
    if not successful and manifest["measurements"]:
        raise EvidenceError("failed manifest must not contain measurements")
    names: set[str] = set()
    for measurement in manifest["measurements"]:
        if not isinstance(measurement, dict):
            raise EvidenceError("manifest measurement must be an object")
        _exact_keys(measurement, {"name", "value", "unit", "direction", "samples"}, "measurement")
        name = measurement["name"]
        if not isinstance(name, str) or not name or len(name.encode("utf-8")) > 512 or any(ord(character) < 32 for character in name) or name in names:
            raise EvidenceError("manifest measurement names are invalid")
        names.add(name)
        _bounded_number(measurement["value"], "measurement value", 0, float("inf"))
        if measurement["direction"] not in ("lower_is_better", "higher_is_better"):
            raise EvidenceError("manifest measurement direction is invalid")
        if not isinstance(measurement["unit"], str) or not SAFE_NAME.fullmatch(measurement["unit"]):
            raise EvidenceError("manifest measurement unit is invalid")
        samples = measurement["samples"]
        if isinstance(samples, bool) or not isinstance(samples, int) or samples < manifest["policy"]["minimum_samples"]:
            raise EvidenceError("manifest measurement sample count is insufficient")
    if not isinstance(manifest["artifacts"], list):
        raise EvidenceError("manifest artifacts must be an array")
    artifact_paths: set[str] = set()
    for artifact in manifest["artifacts"]:
        if not isinstance(artifact, dict):
            raise EvidenceError("artifact record must be an object")
        if set(artifact) not in ({"path", "bytes", "sha256"}, {"path", "bytes", "sha256", "truncated"}):
            raise EvidenceError("artifact record fields are invalid")
        artifact_path_value = artifact["path"]
        if (
            not isinstance(artifact_path_value, str)
            or artifact_path_value.startswith(("/", "../"))
            or ".." in Path(artifact_path_value).parts
            or artifact_path_value in artifact_paths
        ):
            raise EvidenceError("artifact path is invalid")
        artifact_paths.add(artifact_path_value)
        if not isinstance(artifact["bytes"], int) or artifact["bytes"] < 0:
            raise EvidenceError("artifact size is invalid")
        if not isinstance(artifact["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", artifact["sha256"]):
            raise EvidenceError("artifact digest is invalid")
        if "truncated" in artifact and artifact["truncated"] is not True:
            raise EvidenceError("artifact truncation marker is invalid")
    if not {"artifacts/stdout.txt", "artifacts/stderr.txt"}.issubset(artifact_paths):
        raise EvidenceError("standard output artifacts are missing")
    return manifest


def load_manifest(
    path: Path, *, verify_artifacts: bool = True, require_comparable: bool = False
) -> dict[str, Any]:
    """Load and fail-closed validate one evidence manifest and its artifacts."""
    manifest = _validate_manifest(
        _read_json(path, MAX_METRICS_BYTES), require_comparable=require_comparable
    )
    if verify_artifacts:
        root = path.parent
        for artifact in manifest["artifacts"]:
            artifact_path = (root / artifact["path"]).resolve()
            if not _is_within(artifact_path, root) or artifact_path == root.resolve():
                raise EvidenceError("artifact escapes manifest directory")
            try:
                value = artifact_path.read_bytes()
            except OSError as error:
                raise EvidenceError("artifact is missing or unreadable") from error
            if len(value) != artifact["bytes"] or hashlib.sha256(value).hexdigest() != artifact["sha256"]:
                raise EvidenceError("artifact size or digest does not match manifest")
            _reject_sensitive(value, "artifact")
    return manifest


def compare_manifests(
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
    policy: Mapping[str, Any],
) -> dict[str, Any]:
    """Compare two validated manifests under one explicit policy."""
    baseline = _validate_manifest(dict(baseline), require_comparable=True)
    candidate = _validate_manifest(dict(candidate), require_comparable=True)
    policy_value = _validate_policy(policy)
    if baseline["policy"] != policy_value or candidate["policy"] != policy_value:
        raise EvidenceError("comparison policy does not exactly match both run manifests")
    if baseline["repository"]["dirty"] or candidate["repository"]["dirty"]:
        raise EvidenceError("dirty repository evidence cannot be compared")
    if baseline["environment"]["comparison_fingerprint"] != candidate["environment"]["comparison_fingerprint"]:
        raise EvidenceError("benchmark environments are not comparable")
    for key in ("kind", "name", "command", "timeout_seconds", "max_output_bytes"):
        if baseline["workload"][key] != candidate["workload"][key]:
            raise EvidenceError(f"workload field differs: {key}")
    baseline_metrics = {item["name"]: item for item in baseline["measurements"]}
    candidate_metrics = {item["name"]: item for item in candidate["measurements"]}
    if baseline_metrics.keys() != candidate_metrics.keys():
        raise EvidenceError("measurement sets differ")
    threshold = policy_value["max_regression_percent"] + policy_value["noise_budget_percent"]
    comparisons = []
    failed = False
    for name in sorted(baseline_metrics):
        before = baseline_metrics[name]
        after = candidate_metrics[name]
        if before["unit"] != after["unit"] or before["direction"] != after["direction"]:
            raise EvidenceError(f"measurement contract differs: {name}")
        baseline_value = float(before["value"])
        candidate_value = float(after["value"])
        if baseline_value <= 0:
            raise EvidenceError(f"baseline measurement must be positive: {name}")
        if before["direction"] == "lower_is_better":
            regression = (candidate_value - baseline_value) / baseline_value * 100.0
        else:
            regression = (baseline_value - candidate_value) / baseline_value * 100.0
        metric_failed = regression > threshold
        failed = failed or metric_failed
        comparisons.append(
            {
                "name": name,
                "unit": before["unit"],
                "direction": before["direction"],
                "baseline": baseline_value,
                "candidate": candidate_value,
                "regression_percent": regression,
                "failure_threshold_percent": threshold,
                "verdict": "fail" if metric_failed else "pass",
            }
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "baseline_commit": baseline["repository"]["commit"],
        "candidate_commit": candidate["repository"]["commit"],
        "environment_fingerprint": baseline["environment"]["comparison_fingerprint"],
        "workload": baseline["workload"]["name"],
        "policy": policy_value,
        "comparisons": comparisons,
        "verdict": "fail" if failed else "pass",
    }


def _atomic_write_json(path: Path, value: Any) -> None:
    path = path.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise EvidenceError("comparison output already exists")
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.tmp-", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(json.dumps(value, indent=2, sort_keys=True).encode("utf-8") + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def _policy_from_args(arguments: argparse.Namespace) -> dict[str, Any]:
    return {
        "max_regression_percent": arguments.max_regression_percent,
        "noise_budget_percent": arguments.noise_budget_percent,
        "minimum_samples": arguments.minimum_samples,
        "justification": arguments.justification,
    }


def _common_run_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--allow-dirty", action="store_true")
    parser.add_argument("--timeout-seconds", type=int, default=1_800)
    parser.add_argument("--max-output-bytes", type=int, default=4 * 1024 * 1024)
    parser.add_argument("--max-regression-percent", type=float, required=True)
    parser.add_argument("--noise-budget-percent", type=float, required=True)
    parser.add_argument("--minimum-samples", type=int, required=True)
    parser.add_argument("--justification", required=True)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="subcommand", required=True)
    allowed_targets = "\n".join(
        f"  {package} / {bench}" for package, bench in sorted(ALLOWED_CRITERION_TARGETS)
    )
    criterion = commands.add_parser(
        "criterion",
        help="run one checked-in Criterion target",
        description="Run one checked-in Criterion target.",
        epilog=f"Allowed package / benchmark pairs:\n{allowed_targets}",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _common_run_arguments(criterion)
    criterion.add_argument("--package", required=True)
    criterion.add_argument("--bench", required=True)
    process = commands.add_parser("process", help="run an argv-only bounded workload")
    _common_run_arguments(process)
    process.add_argument("--name", required=True)
    process.add_argument("command", nargs=argparse.REMAINDER)
    compare = commands.add_parser("compare", help="compare two evidence manifests")
    compare.add_argument("--baseline", type=Path, required=True)
    compare.add_argument("--candidate", type=Path, required=True)
    compare.add_argument("--output", type=Path, required=True)
    compare.add_argument("--max-regression-percent", type=float, required=True)
    compare.add_argument("--noise-budget-percent", type=float, required=True)
    compare.add_argument("--minimum-samples", type=int, required=True)
    compare.add_argument("--justification", required=True)
    verify = commands.add_parser("verify", help="validate one manifest and its artifacts")
    verify.add_argument("manifest", type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point."""
    arguments = _parser().parse_args(argv)
    try:
        if arguments.subcommand in ("criterion", "process"):
            workload: dict[str, Any] = {
                "kind": arguments.subcommand,
                "timeout_seconds": arguments.timeout_seconds,
                "max_output_bytes": arguments.max_output_bytes,
            }
            if arguments.subcommand == "criterion":
                workload.update(package=arguments.package, bench=arguments.bench)
            else:
                command = arguments.command
                if command and command[0] == "--":
                    command = command[1:]
                workload.update(name=arguments.name, command=command)
            manifest = capture_run(
                repository=arguments.repo,
                output=arguments.output,
                workload=workload,
                policy=_policy_from_args(arguments),
                allow_dirty=arguments.allow_dirty,
            )
            return 0 if manifest["status"]["exit_code"] == 0 and not manifest["status"]["timed_out"] else 1
        if arguments.subcommand == "compare":
            baseline = load_manifest(arguments.baseline, require_comparable=True)
            candidate = load_manifest(arguments.candidate, require_comparable=True)
            report = compare_manifests(baseline, candidate, _policy_from_args(arguments))
            _atomic_write_json(arguments.output, report)
            return 0 if report["verdict"] == "pass" else 1
        load_manifest(arguments.manifest)
        return 0
    except EvidenceError as error:
        print(f"benchmark-evidence: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
