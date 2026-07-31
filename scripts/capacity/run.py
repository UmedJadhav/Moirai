#!/usr/bin/env python3
"""Run and verify bounded capacity qualification catalogs."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import pathlib
import re
import signal
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, NoReturn


SCHEMA_VERSION = 1
CATALOG_SCHEMA_VERSION = 2
CATALOG_KIND = "moirai-capacity-catalog"
CAPABILITY_ENVELOPE_KIND = "moirai-capacity-capability-envelope"
CAPABILITY_APPROVAL_KIND = "moirai-capacity-capability-approval"
ENVIRONMENT_KIND = "moirai-capacity-environment"
ADAPTER_KIND = "moirai-capacity-adapter-result"
PARTIAL_KIND = "moirai-capacity-partial"
FINAL_KIND = "moirai-capacity-result"
MAX_JSON_BYTES = 2 * 1024 * 1024
MAX_ADAPTER_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024 * 1024
MAX_SCENARIOS = 128
MAX_COMMAND_ARGUMENTS = 128
MAX_ARGUMENT_BYTES = 4096
MAX_DURATION_SECONDS = 48 * 60 * 60
SAFE_TOKEN = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
HEX_40 = re.compile(r"^[0-9a-f]{40}$")
HEX_64 = re.compile(r"^[0-9a-f]{64}$")

ALL_COVERAGE = frozenset(
    {
        *(f"dataset:{name}" for name in ("relational", "vector", "graph", "unified", "spatial")),
        *(f"operation:{name}" for name in ("open", "validation", "snapshot", "recovery", "backup", "restore", "index_rebuild")),
        *(f"load:{name}" for name in ("idle", "sustained", "saturation", "overload")),
        *(f"limit:{name}" for name in ("request", "transaction", "result", "traversal", "vector", "response")),
        *(f"activity:{name}" for name in ("snapshot", "backup", "validation", "cancellation", "drain", "restart", "recovery")),
        "endurance:normal",
        "endurance:boundary",
        "quality:approximate_search",
    }
)
SPATIAL_COVERAGE = "dataset:spatial"
REQUIRED_COVERAGE = ALL_COVERAGE - {SPATIAL_COVERAGE}
DATASET_COVERAGE = frozenset(f"dataset:{name}" for name in ("relational", "vector", "graph", "unified", "spatial"))
PER_DATASET_COVERAGE = frozenset(
    {
        *(f"operation:{name}" for name in ("open", "validation", "snapshot", "recovery", "backup", "restore", "index_rebuild")),
        *(f"load:{name}" for name in ("idle", "sustained", "saturation", "overload")),
        *(f"activity:{name}" for name in ("snapshot", "backup", "validation", "cancellation", "drain", "restart", "recovery")),
        "endurance:normal",
        "endurance:boundary",
    }
)

METRICS: dict[str, tuple[str, bool]] = {
    "requests.offered": ("count", True),
    "requests.admitted": ("count", True),
    "requests.succeeded": ("count", True),
    "requests.rejected": ("count", True),
    "requests.failed": ("count", True),
    "latency.p50": ("microseconds", True),
    "latency.p95": ("microseconds", True),
    "latency.p99": ("microseconds", True),
    "latency.maximum": ("microseconds", True),
    "resource.cpu.maximum": ("percent", False),
    "resource.rss.start": ("bytes", True),
    "resource.rss.end": ("bytes", True),
    "resource.rss.maximum": ("bytes", True),
    "resource.file_descriptors.start": ("count", True),
    "resource.file_descriptors.end": ("count", True),
    "resource.file_descriptors.maximum": ("count", True),
    "resource.threads.start": ("count", True),
    "resource.threads.end": ("count", True),
    "resource.threads.maximum": ("count", True),
    "resource.queue.maximum": ("count", True),
    "resource.wal.maximum": ("bytes", True),
    "resource.storage.start": ("bytes", True),
    "resource.storage.end": ("bytes", True),
    "synchronization.p99": ("microseconds", True),
    "correctness.acknowledged_write_loss": ("count", True),
    "correctness.partial_transactions": ("count", True),
    "correctness.silent_truncations": ("count", True),
    "correctness.orphaned_work": ("count", True),
    "operation.open": ("milliseconds", True),
    "operation.validation": ("milliseconds", True),
    "operation.snapshot": ("milliseconds", True),
    "operation.recovery": ("milliseconds", True),
    "operation.backup": ("milliseconds", True),
    "operation.restore": ("milliseconds", True),
    "operation.index_rebuild": ("milliseconds", True),
    "quality.recall": ("ratio", False),
}

BASE_REQUIRED_METRICS = frozenset(
    {
        "requests.offered",
        "requests.admitted",
        "requests.succeeded",
        "requests.rejected",
        "requests.failed",
        "latency.p50",
        "latency.p95",
        "latency.p99",
        "latency.maximum",
        "resource.cpu.maximum",
        "resource.rss.start",
        "resource.rss.end",
        "resource.rss.maximum",
        "resource.file_descriptors.start",
        "resource.file_descriptors.end",
        "resource.file_descriptors.maximum",
        "resource.threads.start",
        "resource.threads.end",
        "resource.threads.maximum",
        "resource.queue.maximum",
        "resource.wal.maximum",
        "resource.storage.start",
        "resource.storage.end",
        "synchronization.p99",
        "correctness.acknowledged_write_loss",
        "correctness.partial_transactions",
        "correctness.silent_truncations",
        "correctness.orphaned_work",
    }
)


class QualificationError(RuntimeError):
    def __init__(self, code: str, message: str, *, scenario: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.scenario = scenario


def fail(code: str, message: str, *, scenario: str | None = None) -> NoReturn:
    raise QualificationError(code, message, scenario=scenario)


def strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def open_regular_descriptor(path: pathlib.Path, label: str) -> int:
    absolute = pathlib.Path(os.path.abspath(path))
    if sys.platform == "darwin" and absolute.parts[:2] in {("/", "var"), ("/", "tmp")}:
        absolute = pathlib.Path("/private", *absolute.parts[1:])
    components = absolute.parts[1:]
    if not components:
        fail("unsafe_file", f"{label} must name a file")
    directory_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    directory_flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        parent = os.open(os.sep, directory_flags)
    except OSError as error:
        fail("unsafe_file", f"{label} cannot be opened safely: {error}")
    try:
        for component in components[:-1]:
            child = os.open(component, directory_flags, dir_fd=parent)
            os.close(parent)
            parent = child
        return os.open(components[-1], file_flags, dir_fd=parent)
    except OSError as error:
        fail("unsafe_file", f"{label} cannot be opened safely: {error}")
    finally:
        os.close(parent)


def read_regular_bytes(path: pathlib.Path, label: str, maximum: int) -> bytes:
    descriptor = open_regular_descriptor(path, label)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            fail("unsafe_file", f"{label} must be a regular non-link file")
        if metadata.st_size > maximum:
            fail("file_too_large", f"{label} exceeds {maximum} bytes")
        chunks: list[bytes] = []
        consumed = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - consumed))
            if not chunk:
                break
            chunks.append(chunk)
            consumed += len(chunk)
            if consumed > maximum:
                fail("file_too_large", f"{label} exceeds {maximum} bytes")
        return b"".join(chunks)
    except OSError as error:
        fail("file_unavailable", f"{label} cannot be read: {error}")
    finally:
        os.close(descriptor)


def exact_keys(value: dict[str, Any], expected: set[str], label: str) -> None:
    if set(value) != expected:
        fail(
            "invalid_schema",
            f"{label} members differ: missing={sorted(expected - set(value))}, "
            f"unexpected={sorted(set(value) - expected)}",
        )


def decode_json(value_bytes: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(value_bytes, object_pairs_hook=strict_object)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        fail("invalid_json", f"{label} is invalid: {error}")
    if not isinstance(value, dict):
        fail("invalid_schema", f"{label} must be an object")
    return value


def read_json(path: pathlib.Path, label: str, maximum: int = MAX_JSON_BYTES) -> dict[str, Any]:
    return decode_json(read_regular_bytes(path, label, maximum), label)


def read_json_and_digest(path: pathlib.Path, label: str, maximum: int = MAX_JSON_BYTES) -> tuple[dict[str, Any], str]:
    raw = read_regular_bytes(path, label, maximum)
    return decode_json(raw, label), sha256_bytes(raw)


def read_canonical_json_and_digest(
    path: pathlib.Path, label: str, maximum: int = MAX_JSON_BYTES
) -> tuple[dict[str, Any], str]:
    raw = read_regular_bytes(path, label, maximum)
    value = decode_json(raw, label)
    if raw != canonical(value):
        fail("noncanonical_input", f"{label} must use canonical JSON encoding")
    return value, sha256_bytes(raw)


def canonical(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: pathlib.Path, maximum: int = MAX_ADAPTER_OUTPUT_BYTES) -> str:
    return sha256_bytes(read_regular_bytes(path, path.name, maximum))


def sha256_artifact(path: pathlib.Path) -> str:
    descriptor = open_regular_descriptor(path, "artifact")
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_ARTIFACT_BYTES:
            fail("unsafe_file", "artifact must be a bounded regular non-link file")
        digest = hashlib.sha256()
        consumed = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            consumed += len(chunk)
            if consumed > MAX_ARTIFACT_BYTES:
                fail("file_too_large", "artifact exceeds the supported hash bound")
            digest.update(chunk)
        after = os.fstat(descriptor)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            fail("input_changed", "artifact changed while it was being hashed")
        return digest.hexdigest()
    except OSError as error:
        fail("file_unavailable", f"artifact cannot be read: {error}")
    finally:
        os.close(descriptor)


def create_file(path: pathlib.Path, data: bytes, maximum: int = MAX_JSON_BYTES) -> str:
    if len(data) > maximum:
        fail("output_too_large", f"output {path.name} exceeds {maximum} bytes")
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
    except FileExistsError:
        fail("output_exists", f"refusing to overwrite {path}")
    except OSError as error:
        fail("output_failure", f"cannot create {path}: {error}")
    return sha256_bytes(data)


def create_hashed(path: pathlib.Path, data: bytes, maximum: int = MAX_JSON_BYTES) -> str:
    digest = create_file(path, data, maximum)
    create_file(path.with_name(path.name + ".sha256"), f"{digest}  {path.name}\n".encode(), 256)
    return digest


def bounded_string(value: Any, label: str, maximum: int = 4096) -> str:
    if not isinstance(value, str) or not value or "\x00" in value or len(value.encode()) > maximum:
        fail("invalid_schema", f"{label} must be a bounded non-empty string")
    return value


def bounded_number(value: Any, label: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        fail("invalid_schema", f"{label} must be a number")
    result = float(value)
    if not math.isfinite(result) or not minimum <= result <= maximum:
        fail("invalid_schema", f"{label} must be finite and between {minimum} and {maximum}")
    return result


def bounded_integer(value: Any, label: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        fail("invalid_schema", f"{label} must be an integer between {minimum} and {maximum}")
    return value


def token(value: Any, label: str) -> str:
    if not isinstance(value, str) or SAFE_TOKEN.fullmatch(value) is None:
        fail("invalid_schema", f"{label} must be a safe token")
    return value


def matches(pattern: re.Pattern[str], value: Any) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def bounded_json(value: Any, label: str, maximum: int = 64 * 1024) -> Any:
    try:
        encoded = canonical(value)
    except (TypeError, ValueError) as error:
        fail("invalid_schema", f"{label} is not JSON: {error}")
    if len(encoded) > maximum:
        fail("invalid_schema", f"{label} exceeds {maximum} bytes")
    return value


@dataclass(frozen=True)
class Adapter:
    name: str
    command: tuple[str, ...]
    timeout_seconds: float
    max_output_bytes: int


@dataclass(frozen=True)
class Scenario:
    identifier: str
    adapter: str
    coverage: tuple[str, ...]
    required_metrics: tuple[str, ...]
    assertions: tuple[dict[str, Any], ...]
    workload: dict[str, Any]
    workload_sha256: str


def parse_execution(value: dict[str, Any]) -> tuple[str, dict[str, Adapter]]:
    exact_keys(value, {"schema_version", "execution_class", "adapters"}, "execution")
    if value["schema_version"] != SCHEMA_VERSION:
        fail("unsupported_schema", "unsupported execution schema")
    execution_class = value["execution_class"]
    if execution_class not in {"test", "qualification"}:
        fail("invalid_schema", "execution_class must be test or qualification")
    entries = value["adapters"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= 32:
        fail("invalid_schema", "execution.adapters must contain 1 to 32 entries")
    adapters: dict[str, Adapter] = {}
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            fail("invalid_schema", f"execution.adapters[{index}] must be an object")
        exact_keys(entry, {"name", "command", "timeout_seconds", "max_output_bytes"}, f"adapter {index}")
        name = token(entry["name"], f"adapter {index}.name")
        if name in adapters:
            fail("invalid_schema", f"duplicate adapter {name}")
        command = entry["command"]
        if (
            not isinstance(command, list)
            or not command
            or len(command) > MAX_COMMAND_ARGUMENTS
            or any(
                not isinstance(argument, str)
                or not argument
                or "\x00" in argument
                or len(argument.encode()) > MAX_ARGUMENT_BYTES
                for argument in command
            )
        ):
            fail("invalid_schema", f"adapter {name} command must be a bounded argv array")
        adapters[name] = Adapter(
            name,
            tuple(command),
            bounded_number(entry["timeout_seconds"], f"adapter {name}.timeout_seconds", 0.05, MAX_DURATION_SECONDS),
            bounded_integer(entry["max_output_bytes"], f"adapter {name}.max_output_bytes", 256, MAX_ADAPTER_OUTPUT_BYTES),
        )
    return execution_class, adapters


def parse_environment(value: dict[str, Any]) -> dict[str, Any]:
    fields = {
        "schema_version",
        "kind",
        "build_profile",
        "toolchain",
        "cpu",
        "memory_bytes",
        "kernel",
        "glibc",
        "filesystem",
        "mount_options",
        "storage_device",
        "storage_firmware",
        "durability_mode",
        "configuration_sha256",
        "dataset_generator_sha256",
        "cache_state",
    }
    exact_keys(value, fields, "environment")
    if value["schema_version"] != SCHEMA_VERSION or value["kind"] != ENVIRONMENT_KIND:
        fail("unsupported_schema", "unsupported environment schema or kind")
    for name in fields - {"schema_version", "memory_bytes"}:
        bounded_string(value[name], f"environment.{name}")
    bounded_integer(value["memory_bytes"], "environment.memory_bytes", 1, 2**63 - 1)
    if value["durability_mode"] != "Sync":
        fail("invalid_environment", "qualification requires Sync durability")
    if not matches(HEX_64, value["configuration_sha256"]) or not matches(HEX_64, value["dataset_generator_sha256"]):
        fail("invalid_schema", "environment digests must be lowercase SHA-256 values")
    return value


def utc_timestamp(value: Any, label: str) -> datetime:
    text = bounded_string(value, label, 64)
    if not text.endswith("Z"):
        fail("invalid_schema", f"{label} must be a UTC timestamp ending in Z")
    try:
        parsed = datetime.fromisoformat(text[:-1] + "+00:00")
    except ValueError as error:
        fail("invalid_schema", f"{label} is invalid: {error}")
    if parsed.tzinfo != timezone.utc:
        fail("invalid_schema", f"{label} must be UTC")
    return parsed


def parse_capability_envelope(value: dict[str, Any], *, require_current_risk: bool = True) -> dict[str, Any]:
    exact_keys(
        value,
        {"schema_version", "kind", "release_commit", "artifact_sha256", "spatial"},
        "capability envelope",
    )
    if value["schema_version"] != SCHEMA_VERSION or value["kind"] != CAPABILITY_ENVELOPE_KIND:
        fail("unsupported_schema", "unsupported capability-envelope schema or kind")
    if not matches(HEX_40, value["release_commit"]) or not matches(HEX_64, value["artifact_sha256"]):
        fail("invalid_identity", "capability envelope must name one release commit and artifact digest")
    spatial = value["spatial"]
    if not isinstance(spatial, dict):
        fail("invalid_schema", "capability envelope spatial decision must be an object")
    exact_keys(
        spatial,
        {"status", "decision_id", "decided_at", "approved_by", "approval_record_sha256", "risk"},
        "capability envelope spatial decision",
    )
    status = spatial["status"]
    if status not in {"supported", "excluded"}:
        fail("decision_required", "spatial capability status must be supported or excluded")
    token(spatial["decision_id"], "spatial decision_id")
    decided_at = utc_timestamp(spatial["decided_at"], "spatial decided_at")
    if decided_at > datetime.now(timezone.utc):
        fail("invalid_schema", "spatial decision time is in the future")
    bounded_string(spatial["approved_by"], "spatial approved_by", 256)
    if not matches(HEX_64, spatial["approval_record_sha256"]):
        fail("invalid_schema", "spatial approval_record_sha256 must be lowercase SHA-256")
    risk = spatial["risk"]
    if status == "supported":
        if risk is not None:
            fail("invalid_schema", "a supported spatial decision must not carry exclusion risk")
    else:
        if not isinstance(risk, dict):
            fail("decision_required", "an excluded spatial decision requires retained risk identity")
        exact_keys(risk, {"id", "owner", "expires_at", "rationale"}, "spatial exclusion risk")
        token(risk["id"], "spatial exclusion risk.id")
        bounded_string(risk["owner"], "spatial exclusion risk.owner", 256)
        expiry = utc_timestamp(risk["expires_at"], "spatial exclusion risk.expires_at")
        if expiry <= decided_at:
            fail("invalid_schema", "spatial exclusion risk must expire after the decision")
        if require_current_risk and expiry <= datetime.now(timezone.utc):
            fail("expired_risk", "spatial exclusion risk has expired")
        bounded_string(risk["rationale"], "spatial exclusion risk.rationale", 4096)
    return value


def parse_capability_approval(value: dict[str, Any]) -> dict[str, Any]:
    exact_keys(
        value,
        {
            "schema_version",
            "kind",
            "release_commit",
            "artifact_sha256",
            "decision_id",
            "spatial_status",
            "approved_by",
            "decided_at",
            "risk_id",
            "risk_sha256",
        },
        "capability approval",
    )
    if value["schema_version"] != SCHEMA_VERSION or value["kind"] != CAPABILITY_APPROVAL_KIND:
        fail("unsupported_schema", "unsupported capability-approval schema or kind")
    if not matches(HEX_40, value["release_commit"]) or not matches(HEX_64, value["artifact_sha256"]):
        fail("invalid_identity", "capability approval must name one release commit and artifact digest")
    token(value["decision_id"], "capability approval decision_id")
    if value["spatial_status"] not in {"supported", "excluded"}:
        fail("invalid_schema", "capability approval spatial_status is invalid")
    bounded_string(value["approved_by"], "capability approval approved_by", 256)
    utc_timestamp(value["decided_at"], "capability approval decided_at")
    if value["spatial_status"] == "excluded":
        token(value["risk_id"], "capability approval risk_id")
        if not matches(HEX_64, value["risk_sha256"]):
            fail("invalid_schema", "excluded capability approval must bind the complete risk digest")
    elif value["risk_id"] is not None or value["risk_sha256"] is not None:
        fail("invalid_schema", "supported capability approval must not name exclusion risk terms")
    return value


def bind_capability_approval(
    envelope: dict[str, Any], approval: dict[str, Any], approval_digest: str
) -> None:
    spatial = envelope["spatial"]
    expected_risk = None if spatial["risk"] is None else spatial["risk"]["id"]
    expected_risk_digest = None if spatial["risk"] is None else sha256_bytes(canonical(spatial["risk"]))
    expected = {
        "release_commit": envelope["release_commit"],
        "artifact_sha256": envelope["artifact_sha256"],
        "decision_id": spatial["decision_id"],
        "spatial_status": spatial["status"],
        "approved_by": spatial["approved_by"],
        "decided_at": spatial["decided_at"],
        "risk_id": expected_risk,
        "risk_sha256": expected_risk_digest,
    }
    if any(approval[name] != expected[name] for name in expected):
        fail("approval_mismatch", "capability approval does not bind the complete capability decision")
    if spatial["approval_record_sha256"] != approval_digest:
        fail("approval_mismatch", "capability approval digest differs from the decision envelope")


def git_commit(repository: pathlib.Path) -> str:
    environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    environment.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_DIRECTORY", 0)
    try:
        descriptor = os.open(repository, flags)
    except OSError as error:
        fail("invalid_repository", f"cannot open repository root safely: {error}")
    try:
        identity = os.fstat(descriptor)
        if not stat.S_ISDIR(identity.st_mode):
            fail("invalid_repository", "repository root must be a non-link directory")

        def invoke(*arguments: str) -> str:
            return subprocess.run(
                ["git", *arguments],
                env=environment,
                capture_output=True,
                text=True,
                timeout=10,
                check=True,
                pass_fds=(descriptor,),
                preexec_fn=lambda: os.fchdir(descriptor),
            ).stdout

        top = invoke("rev-parse", "--show-toplevel").strip()
        top_metadata = os.stat(top, follow_symlinks=False)
        if (top_metadata.st_dev, top_metadata.st_ino) != (identity.st_dev, identity.st_ino):
            fail("invalid_repository", "repository must be the Git worktree root")
        flagged = invoke("ls-files", "-v", "-z")
        if any(record and (record[0].islower() or record[0] in {"S", "s"}) for record in flagged.split("\0")):
            fail("invalid_repository", "repository index contains assume-unchanged or skip-worktree entries")
        if invoke("status", "--porcelain=v1", "--untracked-files=all"):
            fail("invalid_repository", "repository worktree must be clean")
        commit = invoke("rev-parse", "--verify", "HEAD^{commit}").strip()
        after = os.fstat(descriptor)
        if (after.st_dev, after.st_ino) != (identity.st_dev, identity.st_ino):
            fail("invalid_repository", "repository identity changed during inspection")
    except (OSError, subprocess.SubprocessError) as error:
        fail("invalid_repository", f"cannot resolve repository HEAD: {error}")
    finally:
        os.close(descriptor)
    if not matches(HEX_40, commit):
        fail("invalid_repository", "repository HEAD is not a SHA-1 commit identity")
    return commit


def required_coverage(capability_envelope: dict[str, Any]) -> frozenset[str]:
    if capability_envelope["spatial"]["status"] == "excluded":
        return REQUIRED_COVERAGE
    return ALL_COVERAGE


def parse_catalog(
    value: dict[str, Any],
    execution_class: str,
    adapters: dict[str, Adapter],
    capability_envelope: dict[str, Any],
) -> list[Scenario]:
    exact_keys(
        value,
        {"schema_version", "kind", "required_coverage", "conditional_coverage", "scenarios"},
        "catalog",
    )
    if value["schema_version"] != CATALOG_SCHEMA_VERSION or value["kind"] != CATALOG_KIND:
        fail("unsupported_schema", "unsupported catalog schema or kind")
    declared = value["required_coverage"]
    if not isinstance(declared, list) or any(not isinstance(item, str) for item in declared):
        fail("invalid_schema", "required_coverage must be a string array")
    if len(declared) != len(set(declared)) or set(declared) != REQUIRED_COVERAGE:
        fail("missing_coverage", "required_coverage must exactly match the qualification contract")
    conditional = value["conditional_coverage"]
    if conditional != {"spatial": [SPATIAL_COVERAGE]}:
        fail("missing_coverage", "conditional_coverage must exactly declare the spatial contract")
    entries = value["scenarios"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_SCENARIOS:
        fail("invalid_schema", f"catalog must contain 1 to {MAX_SCENARIOS} scenarios")
    scenarios: list[Scenario] = []
    excluded_spatial_scenarios = 0
    identifiers: set[str] = set()
    observed: set[str] = set()
    for index, entry in enumerate(entries):
        label = f"scenario {index}"
        if not isinstance(entry, dict):
            fail("invalid_schema", f"{label} must be an object")
        exact_keys(entry, {"id", "adapter", "coverage", "required_metrics", "assertions", "workload"}, label)
        identifier = token(entry["id"], f"{label}.id")
        if identifier in identifiers:
            fail("invalid_schema", f"duplicate scenario id {identifier}")
        identifiers.add(identifier)
        adapter = token(entry["adapter"], f"{label}.adapter")
        if adapter not in adapters:
            fail("invalid_schema", f"scenario {identifier} names unknown adapter {adapter}")
        coverage = entry["coverage"]
        if (
            not isinstance(coverage, list)
            or not coverage
            or any(not isinstance(item, str) for item in coverage)
            or len(coverage) != len(set(coverage))
            or any(item not in ALL_COVERAGE for item in coverage)
        ):
            fail("invalid_schema", f"scenario {identifier} has invalid coverage")
        dataset_coverage = {item for item in coverage if item.startswith("dataset:")}
        if SPATIAL_COVERAGE in dataset_coverage and len(dataset_coverage) != 1:
            fail("invalid_schema", f"scenario {identifier} mixes spatial and non-spatial datasets")
        required = entry["required_metrics"]
        if (
            not isinstance(required, list)
            or any(not isinstance(item, str) for item in required)
            or len(required) != len(set(required))
            or any(item not in METRICS for item in required)
        ):
            fail("invalid_schema", f"scenario {identifier} has invalid required_metrics")
        required_set = set(required)
        if not BASE_REQUIRED_METRICS.issubset(required_set):
            fail("missing_metrics", f"scenario {identifier} omits baseline metrics")
        operation_coverage = {item.split(":", 1)[1] for item in coverage if item.startswith("operation:")}
        missing_operation_metrics = {f"operation.{item}" for item in operation_coverage} - required_set
        if missing_operation_metrics:
            fail("missing_metrics", f"scenario {identifier} omits {sorted(missing_operation_metrics)}")
        if "quality:approximate_search" in coverage and "quality.recall" not in required_set:
            fail("missing_metrics", f"scenario {identifier} omits quality.recall")
        assertions = entry["assertions"]
        if not isinstance(assertions, list) or not assertions or len(assertions) > 128:
            fail("invalid_schema", f"scenario {identifier} assertions must contain 1 to 128 entries")
        parsed_assertions: list[dict[str, Any]] = []
        for assertion_index, assertion in enumerate(assertions):
            if not isinstance(assertion, dict):
                fail("invalid_schema", f"scenario {identifier} assertion {assertion_index} must be an object")
            exact_keys(assertion, {"metric", "comparison", "threshold"}, "assertion")
            metric = assertion["metric"]
            if metric not in required_set:
                fail("invalid_schema", f"assertion metric {metric!r} is not required")
            comparison = assertion["comparison"]
            if comparison not in {"at_most", "at_least", "equal"}:
                fail("invalid_schema", "assertion comparison is invalid")
            threshold = bounded_number(assertion["threshold"], "assertion.threshold", 0, 2**63 - 1)
            parsed_assertions.append({"metric": metric, "comparison": comparison, "threshold": threshold})
        workload = entry["workload"]
        if not isinstance(workload, dict):
            fail("invalid_schema", f"scenario {identifier}.workload must be an object")
        bounded_json(workload, f"scenario {identifier}.workload")
        duration = workload.get("duration_seconds")
        if duration is None:
            fail("invalid_schema", f"scenario {identifier}.workload requires duration_seconds")
        minimum = 60.0 if execution_class == "qualification" else 0.01
        bounded_number(duration, f"scenario {identifier}.workload.duration_seconds", minimum, MAX_DURATION_SECONDS)
        workload_bytes = canonical(workload)
        scenario = Scenario(
            identifier, adapter, tuple(coverage), tuple(required), tuple(parsed_assertions), workload, sha256_bytes(workload_bytes)
        )
        if capability_envelope["spatial"]["status"] == "excluded" and SPATIAL_COVERAGE in coverage:
            excluded_spatial_scenarios += 1
            continue
        scenarios.append(scenario)
        observed.update(coverage)
    expected_coverage = required_coverage(capability_envelope)
    if capability_envelope["spatial"]["status"] == "excluded" and excluded_spatial_scenarios == 0:
        fail("missing_coverage", "catalog has no isolated spatial scenario to exclude")
    missing = expected_coverage - observed
    if missing:
        fail("missing_coverage", f"catalog scenarios omit {sorted(missing)}")
    for dataset in sorted(DATASET_COVERAGE & expected_coverage):
        dataset_coverage = {
            item
            for scenario in scenarios
            if dataset in scenario.coverage
            for item in scenario.coverage
        }
        missing_for_dataset = PER_DATASET_COVERAGE - dataset_coverage
        if missing_for_dataset:
            fail(
                "missing_coverage",
                f"{dataset} campaign omits {sorted(missing_for_dataset)}",
            )
    vector_coverage = {
        item
        for scenario in scenarios
        if "dataset:vector" in scenario.coverage
        for item in scenario.coverage
    }
    if "quality:approximate_search" not in vector_coverage:
        fail("missing_coverage", "dataset:vector campaign omits approximate-search quality")
    return scenarios


def verify_scenario_semantics(
    scenarios: list[Scenario], capability_envelope: dict[str, Any]
) -> None:
    expected = required_coverage(capability_envelope)
    observed = {item for scenario in scenarios for item in scenario.coverage}
    if observed != expected:
        fail("incomplete_result", "retained scenarios do not satisfy applicable catalog coverage")
    for scenario in scenarios:
        datasets = {item for item in scenario.coverage if item.startswith("dataset:")}
        if SPATIAL_COVERAGE in datasets and len(datasets) != 1:
            fail("invalid_manifest", "retained spatial scenario mixes dataset coverage")
    for dataset in sorted(DATASET_COVERAGE & expected):
        dataset_coverage = {
            item
            for scenario in scenarios
            if dataset in scenario.coverage
            for item in scenario.coverage
        }
        missing = PER_DATASET_COVERAGE - dataset_coverage
        if missing:
            fail("incomplete_result", f"retained {dataset} campaign omits {sorted(missing)}")
    vector_coverage = {
        item
        for scenario in scenarios
        if "dataset:vector" in scenario.coverage
        for item in scenario.coverage
    }
    if "quality:approximate_search" not in vector_coverage:
        fail("incomplete_result", "retained vector campaign omits approximate-search quality")


def measurement_map(value: Any, scenario: Scenario) -> dict[str, dict[str, Any]]:
    if not isinstance(value, list) or not 1 <= len(value) <= len(METRICS):
        fail("invalid_adapter_output", "measurements must be a bounded non-empty array", scenario=scenario.identifier)
    result: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            fail("invalid_adapter_output", f"measurement {index} must be an object", scenario=scenario.identifier)
        exact_keys(item, {"name", "value", "unit", "samples"}, "measurement")
        name = item["name"]
        if name not in METRICS or name in result:
            fail("invalid_adapter_output", f"unknown or duplicate metric {name!r}", scenario=scenario.identifier)
        expected_unit, integral = METRICS[name]
        if item["unit"] != expected_unit:
            fail("invalid_adapter_output", f"metric {name} has wrong unit", scenario=scenario.identifier)
        numeric = bounded_number(item["value"], f"metric {name}.value", 0, 2**63 - 1)
        if integral and numeric != int(numeric):
            fail("invalid_adapter_output", f"metric {name} must be integral", scenario=scenario.identifier)
        samples = bounded_integer(item["samples"], f"metric {name}.samples", 1, 2**31 - 1)
        result[name] = {"name": name, "value": int(numeric) if integral else numeric, "unit": expected_unit, "samples": samples}
    missing = set(scenario.required_metrics) - set(result)
    unexpected = set(result) - set(scenario.required_metrics)
    if missing or unexpected:
        fail(
            "missing_metrics",
            f"adapter metrics differ: missing={sorted(missing)}, unexpected={sorted(unexpected)}",
            scenario=scenario.identifier,
        )
    offered = result["requests.offered"]["value"]
    admitted = result["requests.admitted"]["value"]
    succeeded = result["requests.succeeded"]["value"]
    rejected = result["requests.rejected"]["value"]
    failed = result["requests.failed"]["value"]
    if offered != admitted + rejected or admitted != succeeded + failed:
        fail("inconsistent_metrics", "request accounting does not reconcile", scenario=scenario.identifier)
    if not (
        result["latency.p50"]["value"] <= result["latency.p95"]["value"]
        <= result["latency.p99"]["value"] <= result["latency.maximum"]["value"]
    ):
        fail("inconsistent_metrics", "latency quantiles are not monotonic", scenario=scenario.identifier)
    return result


def parse_adapter_result(raw: bytes, scenario: Scenario) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    try:
        value = json.loads(raw, object_pairs_hook=strict_object)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        fail("invalid_adapter_output", f"adapter output is invalid JSON: {error}", scenario=scenario.identifier)
    if not isinstance(value, dict):
        fail("invalid_adapter_output", "adapter output must be an object", scenario=scenario.identifier)
    expected = {"schema_version", "kind", "scenario_id", "measurements"}
    if set(value) != expected:
        fail(
            "invalid_adapter_output",
            f"adapter output members differ: missing={sorted(expected - set(value))}, "
            f"unexpected={sorted(set(value) - expected)}",
            scenario=scenario.identifier,
        )
    if value["schema_version"] != SCHEMA_VERSION or value["kind"] != ADAPTER_KIND or value["scenario_id"] != scenario.identifier:
        fail("invalid_adapter_output", "adapter schema, kind, or scenario id differs", scenario=scenario.identifier)
    mapped = measurement_map(value["measurements"], scenario)
    evaluations: list[dict[str, Any]] = []
    for assertion in scenario.assertions:
        measured = mapped[assertion["metric"]]["value"]
        threshold = assertion["threshold"]
        comparison = assertion["comparison"]
        passed = {
            "at_most": measured <= threshold,
            "at_least": measured >= threshold,
            "equal": measured == threshold,
        }[comparison]
        evaluations.append({**assertion, "measured": measured, "passed": passed})
    return [mapped[name] for name in sorted(mapped)], evaluations


def clean_environment(input_path: pathlib.Path, scenario_id: str) -> dict[str, str]:
    environment = {
        "MOIRAI_CAPACITY_INPUT": str(input_path),
        "MOIRAI_CAPACITY_SCENARIO": scenario_id,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    path = os.environ.get("PATH")
    if path:
        environment["PATH"] = path
    return environment


def kill_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        process.wait(timeout=2)
        return
    try:
        process.wait(timeout=0.5)
    except subprocess.TimeoutExpired:
        pass
    finally:
        # A terminated leader can leave TERM-resistant group members behind.
        cleanup_descendants(process.pid)
    process.wait(timeout=2)


def cleanup_descendants(process_group: int) -> bool:
    try:
        os.killpg(process_group, signal.SIGTERM)
    except ProcessLookupError:
        return False
    time.sleep(0.05)
    try:
        os.killpg(process_group, 0)
    except ProcessLookupError:
        return True
    try:
        os.killpg(process_group, signal.SIGKILL)
    except ProcessLookupError:
        pass
    return True


def execute_adapter(adapter: Adapter, input_path: pathlib.Path, stdout_path: pathlib.Path, stderr_path: pathlib.Path, scenario: Scenario) -> tuple[int, int]:
    stdout_fd = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    stderr_fd = os.open(stderr_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    started = time.monotonic()
    group_cleaned = False
    try:
        with os.fdopen(stdout_fd, "wb") as stdout, os.fdopen(stderr_fd, "wb") as stderr:
            try:
                process = subprocess.Popen(
                    adapter.command,
                    stdin=subprocess.DEVNULL,
                    stdout=stdout,
                    stderr=stderr,
                    env=clean_environment(input_path, scenario.identifier),
                    close_fds=True,
                    start_new_session=True,
                    shell=False,
                )
            except OSError as error:
                fail("adapter_start_failed", f"cannot start adapter: {error}", scenario=scenario.identifier)
            deadline = started + adapter.timeout_seconds
            while process.poll() is None:
                elapsed = time.monotonic()
                try:
                    output_size = os.fstat(stdout.fileno()).st_size
                    error_size = os.fstat(stderr.fileno()).st_size
                except OSError as error:
                    fail("output_failure", f"cannot inspect adapter output: {error}", scenario=scenario.identifier)
                if output_size > adapter.max_output_bytes or error_size > adapter.max_output_bytes:
                    fail("adapter_output_too_large", "adapter output exceeded its bound", scenario=scenario.identifier)
                if elapsed >= deadline:
                    fail("adapter_timeout", "adapter exceeded its deadline", scenario=scenario.identifier)
                time.sleep(min(0.01, max(0.001, deadline - elapsed)))
            return_code = process.returncode
            descendants = cleanup_descendants(process.pid)
            group_cleaned = True
            if descendants:
                fail("adapter_descendants", "adapter left child processes", scenario=scenario.identifier)
            stdout.flush()
            stderr.flush()
            os.fsync(stdout.fileno())
            os.fsync(stderr.fileno())
            if os.fstat(stdout.fileno()).st_size > adapter.max_output_bytes or os.fstat(stderr.fileno()).st_size > adapter.max_output_bytes:
                fail("adapter_output_too_large", "adapter output exceeded its bound", scenario=scenario.identifier)
    except BaseException:
        if "process" in locals() and not group_cleaned:
            kill_group(process)
        raise
    return return_code, int((time.monotonic() - started) * 1000)


def artifact_record(path: pathlib.Path, root: pathlib.Path) -> dict[str, Any]:
    raw = read_regular_bytes(path, path.name, MAX_ADAPTER_OUTPUT_BYTES)
    return {"path": path.relative_to(root).as_posix(), "bytes": len(raw), "sha256": sha256_bytes(raw)}


def run_scenario(
    scenario: Scenario,
    adapter: Adapter,
    root: pathlib.Path,
    identity: dict[str, Any],
) -> tuple[dict[str, Any], str]:
    stem = f"scenario-{scenario.identifier}"
    input_path = root / f"{stem}-input.json"
    stdout_path = root / f"{stem}-stdout.json"
    stderr_path = root / f"{stem}-stderr.txt"
    partial_path = root / f"{stem}-partial.json"
    scenario_input = {
        "schema_version": SCHEMA_VERSION,
        "kind": "moirai-capacity-scenario-input",
        **identity,
        "scenario": {
            "id": scenario.identifier,
            "coverage": list(scenario.coverage),
            "required_metrics": list(scenario.required_metrics),
            "assertions": list(scenario.assertions),
            "workload": scenario.workload,
            "workload_sha256": scenario.workload_sha256,
        },
    }
    create_hashed(input_path, canonical(scenario_input))
    return_code, duration_millis = execute_adapter(adapter, input_path, stdout_path, stderr_path, scenario)
    create_file(stdout_path.with_name(stdout_path.name + ".sha256"), f"{sha256_file(stdout_path)}  {stdout_path.name}\n".encode(), 256)
    create_file(stderr_path.with_name(stderr_path.name + ".sha256"), f"{sha256_file(stderr_path)}  {stderr_path.name}\n".encode(), 256)
    if return_code != 0:
        fail("adapter_failed", f"adapter exited with status {return_code}", scenario=scenario.identifier)
    raw = read_regular_bytes(stdout_path, stdout_path.name, adapter.max_output_bytes)
    measurements, evaluations = parse_adapter_result(raw, scenario)
    passed = all(item["passed"] for item in evaluations)
    partial = {
        "schema_version": SCHEMA_VERSION,
        "kind": PARTIAL_KIND,
        **identity,
        "scenario_id": scenario.identifier,
        "workload_sha256": scenario.workload_sha256,
        "coverage": list(scenario.coverage),
        "duration_millis": duration_millis,
        "measurements": measurements,
        "assertions": evaluations,
        "passed": passed,
        "artifacts": [
            artifact_record(input_path, root),
            artifact_record(stdout_path, root),
            artifact_record(stderr_path, root),
        ],
    }
    digest = create_hashed(partial_path, canonical(partial))
    return partial, digest


def final_result(
    *,
    status: str,
    identity: dict[str, Any],
    catalog_sha256: str,
    execution_sha256: str,
    environment_sha256: str,
    scenarios: list[dict[str, Any]],
    failure: QualificationError | None,
) -> dict[str, Any]:
    coverage = sorted({item for scenario in scenarios for item in scenario.get("coverage", [])})
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": FINAL_KIND,
        **identity,
        "catalog_sha256": catalog_sha256,
        "execution_sha256": execution_sha256,
        "environment_sha256": environment_sha256,
        "status": status,
        "observed_coverage": coverage,
        "scenarios": [
            {
                "id": item["scenario_id"],
                "partial": f"scenario-{item['scenario_id']}-partial.json",
                "sha256": item["partial_sha256"],
                "passed": item["passed"],
            }
            for item in scenarios
        ],
        "failure": None
        if failure is None
        else {"code": failure.code, "message": str(failure), "scenario": failure.scenario},
    }


def run(args: argparse.Namespace) -> int:
    catalog_path = pathlib.Path(os.path.abspath(args.catalog))
    execution_path = pathlib.Path(os.path.abspath(args.execution))
    environment_path = pathlib.Path(os.path.abspath(args.environment))
    capability_envelope_path = pathlib.Path(os.path.abspath(args.capability_envelope))
    capability_approval_path = pathlib.Path(os.path.abspath(args.capability_approval))
    repository_path = pathlib.Path(os.path.abspath(args.repository))
    artifact_path = pathlib.Path(os.path.abspath(args.artifact))
    catalog_value, catalog_digest = read_json_and_digest(catalog_path, "catalog")
    execution_value, execution_digest = read_json_and_digest(execution_path, "execution")
    environment_document, environment_digest = read_json_and_digest(environment_path, "environment")
    capability_envelope, capability_envelope_digest = read_canonical_json_and_digest(
        capability_envelope_path, "capability envelope"
    )
    capability_approval, capability_approval_digest = read_canonical_json_and_digest(
        capability_approval_path, "capability approval"
    )
    environment_value = parse_environment(environment_document)
    capability_envelope = parse_capability_envelope(capability_envelope)
    capability_approval = parse_capability_approval(capability_approval)
    bind_capability_approval(capability_envelope, capability_approval, capability_approval_digest)
    execution_class, adapters = parse_execution(execution_value)
    scenarios = parse_catalog(catalog_value, execution_class, adapters, capability_envelope)
    release_commit = git_commit(repository_path)
    artifact_sha256 = sha256_artifact(artifact_path)
    if capability_envelope["release_commit"] != release_commit or capability_envelope["artifact_sha256"] != artifact_sha256:
        fail("identity_mismatch", "capability envelope names a different release commit or artifact")
    root = pathlib.Path(args.output).resolve()
    try:
        root.mkdir(mode=0o700, parents=False, exist_ok=False)
    except FileExistsError:
        fail("output_exists", f"refusing to reuse output directory {root}")
    except OSError as error:
        fail("output_failure", f"cannot create output directory: {error}")
    identity = {
        "release_commit": release_commit,
        "artifact_sha256": artifact_sha256,
        "execution_class": execution_class,
        "environment": environment_value,
        "environment_fingerprint": sha256_bytes(canonical(environment_value)),
        "capability_envelope": capability_envelope,
        "capability_envelope_sha256": capability_envelope_digest,
        "capability_approval": capability_approval,
        "capability_approval_sha256": capability_approval_digest,
    }
    inputs = {
        "catalog_sha256": catalog_digest,
        "execution_sha256": execution_digest,
        "environment_sha256": environment_digest,
    }
    completed: list[dict[str, Any]] = []
    error: QualificationError | None = None
    try:
        for scenario in scenarios:
            partial, partial_digest = run_scenario(scenario, adapters[scenario.adapter], root, identity)
            partial["partial_sha256"] = partial_digest
            completed.append(partial)
            if not partial["passed"]:
                fail("acceptance_failed", "one or more assertions failed", scenario=scenario.identifier)
    except QualificationError as failure:
        error = failure
    if error is None:
        try:
            if git_commit(repository_path) != release_commit:
                fail("input_changed", "repository HEAD changed during qualification")
            if sha256_artifact(artifact_path) != artifact_sha256:
                fail("input_changed", "artifact changed during qualification")
        except QualificationError as failure:
            error = failure
    result = final_result(
        status="completed" if error is None else "failed",
        identity=identity,
        scenarios=completed,
        failure=error,
        **inputs,
    )
    create_hashed(root / "result.json", canonical(result))
    return 0 if error is None else 2


def checked_relative(root: pathlib.Path, value: Any, label: str) -> pathlib.Path:
    if not isinstance(value, str) or not value or pathlib.PurePosixPath(value).is_absolute() or ".." in pathlib.PurePosixPath(value).parts:
        fail("invalid_manifest", f"{label} is not a safe relative path")
    candidate = root / pathlib.PurePosixPath(value)
    try:
        if candidate.resolve().parent != root.resolve():
            fail("invalid_manifest", f"{label} escapes the result directory")
    except OSError as error:
        fail("invalid_manifest", f"cannot resolve {label}: {error}")
    return candidate


def verify_sidecar(path: pathlib.Path, digest: str) -> None:
    sidecar = path.with_name(path.name + ".sha256")
    try:
        text = read_regular_bytes(sidecar, f"digest for {path.name}", 256).decode("ascii")
    except UnicodeError as error:
        fail("invalid_digest", f"cannot read digest for {path.name}: {error}")
    if text != f"{digest}  {path.name}\n":
        fail("invalid_digest", f"digest sidecar differs for {path.name}")


def verify_blob(path: pathlib.Path, expected: str, expected_bytes: int, maximum: int) -> bytes:
    value = read_regular_bytes(path, path.name, maximum)
    if len(value) != expected_bytes:
        fail("invalid_manifest", f"{path.name} has an invalid size")
    digest = sha256_bytes(value)
    if digest != expected:
        fail("invalid_digest", f"artifact digest differs for {path.name}")
    verify_sidecar(path, digest)
    return value


def verify_hashed(path: pathlib.Path, expected: str | None = None) -> dict[str, Any]:
    raw = read_regular_bytes(path, path.name, MAX_JSON_BYTES)
    value = decode_json(raw, path.name)
    if raw != canonical(value):
        fail("noncanonical_manifest", f"{path.name} is not canonical JSON")
    digest = sha256_bytes(raw)
    verify_sidecar(path, digest)
    if expected is not None and digest != expected:
        fail("invalid_digest", f"manifest digest differs for {path.name}")
    return value


def verify(args: argparse.Namespace) -> int:
    root = pathlib.Path(args.output).resolve()
    result = verify_hashed(root / "result.json")
    exact_keys(
        result,
        {
            "schema_version", "kind", "release_commit", "artifact_sha256", "execution_class", "environment",
            "environment_fingerprint", "catalog_sha256", "execution_sha256", "environment_sha256", "status",
            "capability_envelope", "capability_envelope_sha256", "observed_coverage", "scenarios", "failure",
            "capability_approval", "capability_approval_sha256",
        },
        "result",
    )
    if result["schema_version"] != SCHEMA_VERSION or result["kind"] != FINAL_KIND or result["status"] not in {"completed", "failed"}:
        fail("invalid_manifest", "result schema, kind, or status is invalid")
    parse_environment(result["environment"])
    parse_capability_envelope(result["capability_envelope"], require_current_risk=False)
    parse_capability_approval(result["capability_approval"])
    if sha256_bytes(canonical(result["capability_approval"])) != result["capability_approval_sha256"]:
        fail("invalid_manifest", "capability-approval digest differs")
    bind_capability_approval(
        result["capability_envelope"], result["capability_approval"], result["capability_approval_sha256"]
    )
    if (
        not matches(HEX_40, result["release_commit"])
        or not matches(HEX_64, result["artifact_sha256"])
        or result["execution_class"] not in {"test", "qualification"}
        or any(not matches(HEX_64, result[name]) for name in ("catalog_sha256", "execution_sha256", "environment_sha256", "capability_envelope_sha256", "capability_approval_sha256"))
    ):
        fail("invalid_manifest", "result identity or input digests are invalid")
    if sha256_bytes(canonical(result["environment"])) != result["environment_fingerprint"]:
        fail("invalid_manifest", "environment fingerprint differs")
    if sha256_bytes(canonical(result["capability_envelope"])) != result["capability_envelope_sha256"]:
        fail("invalid_manifest", "capability-envelope digest differs")
    if (
        result["capability_envelope"]["release_commit"] != result["release_commit"]
        or result["capability_envelope"]["artifact_sha256"] != result["artifact_sha256"]
    ):
        fail("invalid_manifest", "capability-envelope identity differs")
    scenarios = result["scenarios"]
    if not isinstance(scenarios, list) or len(scenarios) > MAX_SCENARIOS:
        fail("invalid_manifest", "result scenarios are invalid")
    if result["status"] == "failed":
        failure = result["failure"]
        if not isinstance(failure, dict):
            fail("invalid_manifest", "failed result requires failure details")
        exact_keys(failure, {"code", "message", "scenario"}, "failure")
        bounded_string(failure["code"], "failure.code", 128)
        bounded_string(failure["message"], "failure.message", 4096)
        if failure["scenario"] is not None:
            token(failure["scenario"], "failure.scenario")
    observed: set[str] = set()
    identifiers: set[str] = set()
    retained_scenarios: list[Scenario] = []
    for item in scenarios:
        if not isinstance(item, dict):
            fail("invalid_manifest", "scenario reference must be an object")
        exact_keys(item, {"id", "partial", "sha256", "passed"}, "scenario reference")
        identifier = token(item["id"], "scenario reference id")
        if identifier in identifiers:
            fail("invalid_manifest", f"duplicate scenario reference {identifier}")
        identifiers.add(identifier)
        if (
            item["partial"] != f"scenario-{identifier}-partial.json"
            or not matches(HEX_64, item["sha256"])
            or not isinstance(item["passed"], bool)
        ):
            fail("invalid_manifest", "scenario reference is inconsistent")
        partial_path = checked_relative(root, item["partial"], "partial path")
        partial = verify_hashed(partial_path, item["sha256"])
        exact_keys(
            partial,
            {
                "schema_version", "kind", "release_commit", "artifact_sha256", "execution_class", "environment",
                "environment_fingerprint", "scenario_id", "workload_sha256", "coverage", "duration_millis",
                "capability_envelope", "capability_envelope_sha256", "measurements", "assertions", "passed", "artifacts",
                "capability_approval", "capability_approval_sha256",
            },
            "partial",
        )
        if (
            partial["schema_version"] != SCHEMA_VERSION
            or partial["kind"] != PARTIAL_KIND
            or partial["scenario_id"] != identifier
            or partial["passed"] != item["passed"]
            or any(partial[name] != result[name] for name in ("release_commit", "artifact_sha256", "execution_class", "environment", "environment_fingerprint", "capability_envelope", "capability_envelope_sha256", "capability_approval", "capability_approval_sha256"))
        ):
            fail("invalid_manifest", f"partial {identifier} is inconsistent")
        if (
            not isinstance(partial["coverage"], list)
            or not partial["coverage"]
            or any(not isinstance(value, str) for value in partial["coverage"])
            or len(partial["coverage"]) != len(set(partial["coverage"]))
            or any(value not in ALL_COVERAGE for value in partial["coverage"])
            or not matches(HEX_64, partial["workload_sha256"])
        ):
            fail("invalid_manifest", f"partial {identifier} coverage or workload digest is invalid")
        bounded_integer(partial["duration_millis"], "partial.duration_millis", 0, 2**63 - 1)
        artifacts = partial["artifacts"]
        if not isinstance(artifacts, list) or len(artifacts) != 3:
            fail("invalid_manifest", f"partial {identifier} must name exactly three artifacts")
        artifact_values: dict[str, bytes] = {}
        expected_paths = {
            f"scenario-{identifier}-input.json",
            f"scenario-{identifier}-stdout.json",
            f"scenario-{identifier}-stderr.txt",
        }
        for artifact in artifacts:
            if not isinstance(artifact, dict):
                fail("invalid_manifest", "artifact must be an object")
            exact_keys(artifact, {"path", "bytes", "sha256"}, "artifact")
            artifact_path = checked_relative(root, artifact["path"], "artifact path")
            if artifact_path.name not in expected_paths or artifact_path.name in artifact_values:
                fail("invalid_manifest", f"unexpected or duplicate artifact {artifact_path.name}")
            if not matches(HEX_64, artifact["sha256"]):
                fail("invalid_manifest", "artifact digest is invalid")
            expected_bytes = bounded_integer(artifact["bytes"], "artifact.bytes", 0, MAX_ADAPTER_OUTPUT_BYTES)
            artifact_values[artifact_path.name] = verify_blob(
                artifact_path, artifact["sha256"], expected_bytes, MAX_ADAPTER_OUTPUT_BYTES
            )
        if set(artifact_values) != expected_paths:
            fail("invalid_manifest", f"partial {identifier} artifact set differs")
        input_name = f"scenario-{identifier}-input.json"
        try:
            scenario_input = json.loads(artifact_values[input_name], object_pairs_hook=strict_object)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
            fail("invalid_manifest", f"scenario input is invalid: {error}")
        if not isinstance(scenario_input, dict):
            fail("invalid_manifest", "scenario input must be an object")
        if artifact_values[input_name] != canonical(scenario_input):
            fail("noncanonical_manifest", f"scenario input {identifier} is not canonical JSON")
        exact_keys(
            scenario_input,
            {
                "schema_version", "kind", "release_commit", "artifact_sha256", "execution_class", "environment",
                "environment_fingerprint", "scenario",
                "capability_envelope", "capability_envelope_sha256",
                "capability_approval", "capability_approval_sha256",
            },
            "scenario input",
        )
        if (
            scenario_input["schema_version"] != SCHEMA_VERSION
            or scenario_input["kind"] != "moirai-capacity-scenario-input"
            or any(scenario_input[name] != result[name] for name in ("release_commit", "artifact_sha256", "execution_class", "environment", "environment_fingerprint", "capability_envelope", "capability_envelope_sha256", "capability_approval", "capability_approval_sha256"))
            or not isinstance(scenario_input["scenario"], dict)
        ):
            fail("invalid_manifest", f"scenario input {identifier} is inconsistent")
        scenario_value = scenario_input["scenario"]
        exact_keys(scenario_value, {"id", "coverage", "required_metrics", "assertions", "workload", "workload_sha256"}, "retained scenario")
        if scenario_value["id"] != identifier or scenario_value["coverage"] != partial["coverage"]:
            fail("invalid_manifest", f"retained scenario {identifier} differs")
        if sha256_bytes(canonical(scenario_value["workload"])) != scenario_value["workload_sha256"] or scenario_value["workload_sha256"] != partial["workload_sha256"]:
            fail("invalid_manifest", f"retained workload {identifier} digest differs")
        retained_metrics = scenario_value["required_metrics"]
        if (
            not isinstance(retained_metrics, list)
            or any(not isinstance(metric, str) for metric in retained_metrics)
            or len(retained_metrics) != len(set(retained_metrics))
            or any(metric not in METRICS for metric in retained_metrics)
            or not BASE_REQUIRED_METRICS.issubset(set(retained_metrics))
        ):
            fail("invalid_manifest", f"retained scenario {identifier} metrics are invalid")
        retained_assertions = scenario_value["assertions"]
        if not isinstance(retained_assertions, list) or not retained_assertions or len(retained_assertions) > 128:
            fail("invalid_manifest", f"retained scenario {identifier} assertions are invalid")
        for assertion in retained_assertions:
            if not isinstance(assertion, dict):
                fail("invalid_manifest", f"retained scenario {identifier} assertion is invalid")
            exact_keys(assertion, {"metric", "comparison", "threshold"}, "retained assertion")
            if assertion["metric"] not in retained_metrics or assertion["comparison"] not in {"at_most", "at_least", "equal"}:
                fail("invalid_manifest", f"retained scenario {identifier} assertion differs")
            bounded_number(assertion["threshold"], "retained assertion threshold", 0, 2**63 - 1)
        retained = Scenario(
            identifier,
            "retained",
            tuple(scenario_value["coverage"]),
            tuple(retained_metrics),
            tuple(retained_assertions),
            scenario_value["workload"],
            scenario_value["workload_sha256"],
        )
        retained_scenarios.append(retained)
        measurements, assertions = parse_adapter_result(
            artifact_values[f"scenario-{identifier}-stdout.json"], retained
        )
        if measurements != partial["measurements"] or assertions != partial["assertions"] or all(value["passed"] for value in assertions) != partial["passed"]:
            fail("invalid_manifest", f"partial {identifier} does not match retained adapter output")
        observed.update(partial["coverage"])
    if sorted(observed) != result["observed_coverage"]:
        fail("invalid_manifest", "observed coverage differs from partial results")
    if result["status"] == "completed":
        verify_scenario_semantics(retained_scenarios, result["capability_envelope"])
        if result["failure"] is not None or any(not item["passed"] for item in scenarios):
            fail("incomplete_result", "completed result lacks full passing coverage")
    return 0


def validate(args: argparse.Namespace) -> int:
    catalog_path = pathlib.Path(os.path.abspath(args.catalog))
    catalog_value, catalog_digest = read_json_and_digest(catalog_path, "catalog")
    entries = catalog_value.get("scenarios")
    if not isinstance(entries, list):
        fail("invalid_schema", "catalog scenarios must be an array")
    names: set[str] = set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            fail("invalid_schema", f"scenario {index} must be an object")
        names.add(token(entry.get("adapter"), f"scenario {index}.adapter"))
    adapters = {
        name: Adapter(name, ("site-adapter-not-executed",), 1.0, 1024)
        for name in names
    }
    if args.capability_envelope is None:
        capability_envelope = {
            "schema_version": SCHEMA_VERSION,
            "kind": CAPABILITY_ENVELOPE_KIND,
            "release_commit": "0" * 40,
            "artifact_sha256": "0" * 64,
            "spatial": {
                "status": "supported",
                "decision_id": "catalog-validation",
                "decided_at": "1970-01-01T00:00:00Z",
                "approved_by": "catalog-validation-only",
                "approval_record_sha256": "0" * 64,
                "risk": None,
            },
        }
        capability_digest = None
        decision_status = "catalog-only"
    else:
        capability_envelope, capability_digest = read_canonical_json_and_digest(
            pathlib.Path(os.path.abspath(args.capability_envelope)), "capability envelope"
        )
        capability_envelope = parse_capability_envelope(capability_envelope)
        decision_status = capability_envelope["spatial"]["status"]
    scenarios = parse_catalog(catalog_value, "qualification", adapters, capability_envelope)
    value = {
        "schema_version": SCHEMA_VERSION,
        "kind": "moirai-capacity-catalog-validation",
        "catalog_sha256": catalog_digest,
        "capability_envelope_sha256": capability_digest,
        "spatial_status": decision_status,
        "scenario_count": len(scenarios),
        "coverage_count": len(required_coverage(capability_envelope)),
        "adapters": sorted(adapters),
        "valid": True,
    }
    sys.stdout.buffer.write(canonical(value))
    return 0


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)
    run_command = commands.add_parser("run", help="execute a bounded qualification catalog")
    run_command.add_argument("--catalog", required=True)
    run_command.add_argument("--execution", required=True)
    run_command.add_argument("--environment", required=True)
    run_command.add_argument("--capability-envelope", required=True)
    run_command.add_argument("--capability-approval", required=True)
    run_command.add_argument("--repository", required=True)
    run_command.add_argument("--artifact", required=True)
    run_command.add_argument("--output", required=True)
    run_command.set_defaults(handler=run)
    verify_command = commands.add_parser("verify", help="verify a retained result directory")
    verify_command.add_argument("--output", required=True)
    verify_command.set_defaults(handler=verify)
    validate_command = commands.add_parser("validate", help="validate a catalog without executing adapters")
    validate_command.add_argument("--catalog", required=True)
    validate_command.add_argument("--capability-envelope")
    validate_command.set_defaults(handler=validate)
    return result


def main() -> int:
    arguments = parser().parse_args()
    try:
        return arguments.handler(arguments)
    except QualificationError as error:
        print(f"capacity qualification failed [{error.code}]: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
