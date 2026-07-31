#!/usr/bin/env python3
"""Run bounded, commit-addressed service workload scenarios."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import os
import pathlib
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, NoReturn, Optional


SCHEMA_VERSION = 1
RESULT_KIND = "moirai-load-result"
RUNNER_KIND = "moirai-load-runner-result"
SAMPLE_KIND = "moirai-resource-sample"
ORPHAN_KIND = "moirai-orphan-check"
TEMP_KIND = "moirai-load-temporary"
SCENARIOS = (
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
    "normal": {"steady_state_completed"},
    "saturation": {"overload_rejected"},
    "slow_peer": {"slow_peer_connections_released"},
    "connection_churn": {"connections_closed"},
    "snapshot": {"snapshot_completed"},
    "backup": {"backup_verified"},
    "restart": {"service_restarted"},
    "recovery": {"recovery_started", "whole_store_validated", "recovery_ready"},
}
QUALIFICATION_MINIMUMS = {
    "normal": 3600.0,
    "saturation": 600.0,
    "slow_peer": 600.0,
    "connection_churn": 600.0,
    "snapshot": 600.0,
    "backup": 600.0,
    "restart": 300.0,
    "recovery": 300.0,
}
SAFE_TOKEN = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
HEX_40 = re.compile(r"^[0-9a-f]{40}$")
HEX_64 = re.compile(r"^[0-9a-f]{64}$")
MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_COMMAND_ARGUMENTS = 128
MAX_ARGUMENT_BYTES = 4096
MAX_DURATION_SECONDS = 24 * 60 * 60


class HarnessError(RuntimeError):
    """A stable harness validation or execution failure."""

    def __init__(self, code: str, message: str, *, scenario: Optional[str] = None) -> None:
        super().__init__(message)
        self.code = code
        self.scenario = scenario


def fail(code: str, message: str, *, scenario: Optional[str] = None) -> NoReturn:
    raise HarnessError(code, message, scenario=scenario)


def raise_for_scenario(error: HarnessError, scenario: str) -> NoReturn:
    if error.scenario is not None:
        raise error
    raise HarnessError(error.code, str(error), scenario=scenario) from error


def strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON member: {key}")
        value[key] = item
    return value


def read_json(path: pathlib.Path, label: str, maximum: int = MAX_JSON_BYTES) -> dict[str, Any]:
    try:
        metadata = path.lstat()
    except OSError as error:
        fail("file_unavailable", f"{label} is unavailable: {error}")
    if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
        fail("unsafe_file", f"{label} must be a regular non-link file")
    if metadata.st_size > maximum:
        fail("file_too_large", f"{label} exceeds {maximum} bytes")
    try:
        value = json.loads(path.read_bytes(), object_pairs_hook=strict_object)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as error:
        fail("invalid_json", f"{label} is invalid: {error}")
    if not isinstance(value, dict):
        fail("invalid_json", f"{label} must be a JSON object")
    return value


def exact_keys(value: dict[str, Any], keys: set[str], label: str) -> None:
    if set(value) != keys:
        fail(
            "invalid_schema",
            f"{label} members differ: missing={sorted(keys - set(value))}, "
            f"unexpected={sorted(set(value) - keys)}",
        )


def bounded_number(value: Any, label: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        fail("invalid_schema", f"{label} must be a number")
    result = float(value)
    if not minimum <= result <= maximum:
        fail("invalid_schema", f"{label} must be between {minimum} and {maximum}")
    return result


def bounded_integer(value: Any, label: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        fail("invalid_schema", f"{label} must be an integer between {minimum} and {maximum}")
    return value


def digest(path: pathlib.Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


@dataclass(frozen=True)
class Command:
    argv: tuple[str, ...]
    timeout: float


@dataclass(frozen=True)
class Execution:
    execution_class: str
    runner: Command
    sampler: Command
    sample_interval: float
    orphan_checker: Command


@dataclass(frozen=True)
class Workload:
    name: str
    duration: float
    rate: int
    concurrency: int
    read_percent: int
    write_percent: int
    analytical_percent: int
    slow_peer_connections: int
    connection_cycles: int
    maintenance: str
    restart_mode: str
    normal_reference: Workload | None = None


def parse_command(value: Any, label: str) -> Command:
    if not isinstance(value, dict):
        fail("invalid_schema", f"{label} must be an object")
    exact_keys(value, {"command", "timeout_seconds"}, label)
    argv = value["command"]
    if (
        not isinstance(argv, list)
        or not argv
        or len(argv) > MAX_COMMAND_ARGUMENTS
        or any(
            not isinstance(argument, str)
            or not argument
            or "\x00" in argument
            or len(argument.encode("utf-8")) > MAX_ARGUMENT_BYTES
            for argument in argv
        )
    ):
        fail("invalid_schema", f"{label}.command must be a bounded non-empty argv array")
    return Command(
        tuple(argv),
        bounded_number(value["timeout_seconds"], f"{label}.timeout_seconds", 0.05, 3600),
    )


def load_execution(path: pathlib.Path) -> Execution:
    value = read_json(path, "execution configuration")
    exact_keys(
        value,
        {"schema_version", "execution_class", "runner", "resource_sampler", "orphan_checker"},
        "execution configuration",
    )
    if value["schema_version"] != SCHEMA_VERSION:
        fail("unsupported_schema", "unsupported execution configuration schema")
    execution_class = value["execution_class"]
    if execution_class not in {"qualification", "test"}:
        fail("invalid_schema", "execution_class must be qualification or test")
    sampler = value["resource_sampler"]
    if not isinstance(sampler, dict):
        fail("invalid_schema", "resource_sampler must be an object")
    exact_keys(sampler, {"command", "timeout_seconds", "interval_seconds"}, "resource_sampler")
    sample_command = parse_command(
        {"command": sampler["command"], "timeout_seconds": sampler["timeout_seconds"]},
        "resource_sampler",
    )
    return Execution(
        execution_class,
        parse_command(value["runner"], "runner"),
        sample_command,
        bounded_number(sampler["interval_seconds"], "resource_sampler.interval_seconds", 0.01, 300),
        parse_command(value["orphan_checker"], "orphan_checker"),
    )


def parse_workload(value: Any, execution_class: str) -> Workload:
    if not isinstance(value, dict):
        fail("invalid_schema", "scenario must be an object")
    keys = {
        "name",
        "duration_seconds",
        "rate_per_second",
        "concurrency",
        "read_percent",
        "write_percent",
        "analytical_percent",
        "slow_peer_connections",
        "connection_cycles",
        "maintenance",
        "restart_mode",
    }
    exact_keys(value, keys, "scenario")
    name = value["name"]
    if name not in SCENARIOS:
        fail("invalid_schema", "scenario has an unsupported name")
    minimum = QUALIFICATION_MINIMUMS[name] if execution_class == "qualification" else 0.05
    duration = bounded_number(value["duration_seconds"], f"{name}.duration_seconds", minimum, MAX_DURATION_SECONDS)
    rate = bounded_integer(value["rate_per_second"], f"{name}.rate_per_second", 1, 1_000_000)
    concurrency = bounded_integer(value["concurrency"], f"{name}.concurrency", 1, 100_000)
    read = bounded_integer(value["read_percent"], f"{name}.read_percent", 0, 100)
    write = bounded_integer(value["write_percent"], f"{name}.write_percent", 0, 100)
    analytical = bounded_integer(value["analytical_percent"], f"{name}.analytical_percent", 0, 100)
    if read + write + analytical != 100:
        fail("invalid_schema", f"{name} operation percentages must total 100")
    slow = bounded_integer(value["slow_peer_connections"], f"{name}.slow_peer_connections", 0, 100_000)
    cycles = bounded_integer(value["connection_cycles"], f"{name}.connection_cycles", 0, 100_000_000)
    maintenance = value["maintenance"]
    restart_mode = value["restart_mode"]
    if maintenance not in {"none", "snapshot", "backup"}:
        fail("invalid_schema", f"{name}.maintenance is invalid")
    if restart_mode not in {"none", "graceful", "unclean"}:
        fail("invalid_schema", f"{name}.restart_mode is invalid")
    expected = {
        "normal": (0, 0, "none", "none"),
        "saturation": (0, 0, "none", "none"),
        "slow_peer": (1, 0, "none", "none"),
        "connection_churn": (0, 1, "none", "none"),
        "snapshot": (0, 0, "snapshot", "none"),
        "backup": (0, 0, "backup", "none"),
        "restart": (0, 0, "none", "graceful"),
        "recovery": (0, 0, "none", "unclean"),
    }[name]
    if (slow > 0, cycles > 0, maintenance, restart_mode) != (
        expected[0] > 0,
        expected[1] > 0,
        expected[2],
        expected[3],
    ):
        fail("invalid_schema", f"{name} does not declare its required behavior")
    return Workload(name, duration, rate, concurrency, read, write, analytical, slow, cycles, maintenance, restart_mode)


def load_scenarios(path: pathlib.Path, execution_class: str) -> list[Workload]:
    value = read_json(path, "scenario catalog")
    exact_keys(value, {"schema_version", "scenarios"}, "scenario catalog")
    if value["schema_version"] != SCHEMA_VERSION or not isinstance(value["scenarios"], list):
        fail("unsupported_schema", "unsupported scenario catalog schema")
    workloads = [parse_workload(item, execution_class) for item in value["scenarios"]]
    names = [item.name for item in workloads]
    if len(names) != len(set(names)) or set(names) != set(SCENARIOS):
        fail("invalid_schema", "scenario catalog must contain each required scenario exactly once")
    by_name = {item.name: item for item in workloads}
    if by_name["saturation"].rate <= by_name["normal"].rate:
        fail("invalid_schema", "saturation rate must exceed normal rate")
    return [replace(item, normal_reference=by_name["normal"]) if item.name == "saturation" else item
        for item in workloads]


def safe_environment(workload: Workload, output: pathlib.Path) -> dict[str, str]:
    environment = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
        "MOIRAI_LOAD_SCENARIO": workload.name,
        "MOIRAI_LOAD_DURATION_SECONDS": str(workload.duration),
        "MOIRAI_LOAD_RATE_PER_SECOND": str(workload.rate),
        "MOIRAI_LOAD_CONCURRENCY": str(workload.concurrency),
        "MOIRAI_LOAD_READ_PERCENT": str(workload.read_percent),
        "MOIRAI_LOAD_WRITE_PERCENT": str(workload.write_percent),
        "MOIRAI_LOAD_ANALYTICAL_PERCENT": str(workload.analytical_percent),
        "MOIRAI_LOAD_SLOW_PEER_CONNECTIONS": str(workload.slow_peer_connections),
        "MOIRAI_LOAD_CONNECTION_CYCLES": str(workload.connection_cycles),
        "MOIRAI_LOAD_MAINTENANCE": workload.maintenance,
        "MOIRAI_LOAD_RESTART_MODE": workload.restart_mode,
        "MOIRAI_LOAD_OUTPUT": str(output),
    }
    if workload.name == "saturation" and workload.normal_reference is not None:
        reference = normal_reference(workload)
        environment.update({"MOIRAI_LOAD_NORMAL_" + key.upper(): str(value) for key, value in reference.items()})
    return environment


def normal_reference(workload: Workload) -> dict[str, int]:
    reference = workload.normal_reference
    if reference is None or reference.name != "normal" or reference.rate >= workload.rate:
        fail("normal_reference_missing", "saturation requires the reviewed normal catalog workload", scenario=workload.name)
    return {"rate_per_second":reference.rate, "concurrency":reference.concurrency,
        "read_percent":reference.read_percent, "write_percent":reference.write_percent,
        "analytical_percent":reference.analytical_percent}


def terminate_group(process: subprocess.Popen[Any]) -> bool:
    """Clean the owned session even after its leader exits; report leftovers."""
    running = process.poll() is None
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        if running:
            process.wait(timeout=1)
        return False
    try:
        if running:
            process.wait(timeout=1)
        else:
            time.sleep(0.05)
    except subprocess.TimeoutExpired:
        pass
    finally:
        # A leader exiting on TERM does not prove its children also exited.
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            fail("process_cleanup_failed", "adapter leader could not be reaped")
    return not running


def interrupted(signum: int, _frame: Any) -> NoReturn:
    fail("interrupted", f"load harness interrupted by signal {signum}")


def run_json_command(
    command: Command,
    environment: dict[str, str],
    output: pathlib.Path,
    label: str,
    scenario: str,
) -> dict[str, Any]:
    with output.open("xb") as stdout:
        try:
            process = subprocess.Popen(
                command.argv,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=subprocess.DEVNULL,
                env=environment,
                start_new_session=True,
            )
        except OSError as error:
            fail("command_start_failed", f"{label} could not start: {error}", scenario=scenario)
        deadline = time.monotonic() + command.timeout
        try:
            while process.poll() is None:
                if output.stat().st_size > MAX_JSON_BYTES:
                    fail("command_output_too_large", f"{label} output exceeded its bound", scenario=scenario)
                if time.monotonic() >= deadline:
                    fail("command_timeout", f"{label} exceeded its timeout", scenario=scenario)
                time.sleep(0.01)
        finally:
            descendants = terminate_group(process)
    if process.returncode != 0:
        fail("command_failed", f"{label} exited with {process.returncode}", scenario=scenario)
    if descendants:
        fail("command_descendants", f"{label} left child processes", scenario=scenario)
    try:
        return read_json(output, label)
    except HarnessError as error:
        if error.scenario is not None:
            raise
        raise_for_scenario(error, scenario)


def nonnegative(value: Any, label: str, scenario: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        fail("invalid_runner_result", f"{label} must be a non-negative integer", scenario=scenario)
    return value


def validate_sample(value: dict[str, Any], scenario: str, elapsed_millis: int) -> dict[str, Any]:
    exact_keys(
        value,
        {"schema_version", "kind", "rss_bytes", "cpu_millis", "open_file_descriptors", "worker_threads", "storage_bytes"},
        "resource sample",
    )
    if value["schema_version"] != 1 or value["kind"] != SAMPLE_KIND:
        fail("invalid_resource_sample", "resource sample identity is invalid", scenario=scenario)
    return {
        "elapsed_millis": elapsed_millis,
        "rss_bytes": nonnegative(value["rss_bytes"], "rss_bytes", scenario),
        "cpu_millis": nonnegative(value["cpu_millis"], "cpu_millis", scenario),
        "open_file_descriptors": nonnegative(value["open_file_descriptors"], "open_file_descriptors", scenario),
        "worker_threads": nonnegative(value["worker_threads"], "worker_threads", scenario),
        "storage_bytes": nonnegative(value["storage_bytes"], "storage_bytes", scenario),
    }


def validate_orphans(value: dict[str, Any], scenario: str) -> dict[str, Any]:
    exact_keys(
        value,
        {"schema_version", "kind", "baseline_open_file_descriptors", "final_open_file_descriptors", "baseline_worker_threads", "final_worker_threads", "active_requests", "child_processes"},
        "orphan check",
    )
    if value["schema_version"] != 1 or value["kind"] != ORPHAN_KIND:
        fail("invalid_orphan_check", "orphan check identity is invalid", scenario=scenario)
    result = {key: nonnegative(item, key, scenario) for key, item in value.items() if key not in {"schema_version", "kind"}}
    result["passed"] = (
        result["active_requests"] == 0
        and result["child_processes"] == 0
        and result["final_open_file_descriptors"] <= result["baseline_open_file_descriptors"]
        and result["final_worker_threads"] <= result["baseline_worker_threads"]
    )
    return result


def validate_runner(value: dict[str, Any], workload: Workload) -> dict[str, Any]:
    try:
        return validate_runner_inner(value, workload)
    except HarnessError as error:
        if error.scenario is not None:
            raise
        raise_for_scenario(error, workload.name)


def validate_runner_inner(value: dict[str, Any], workload: Workload) -> dict[str, Any]:
    keys = {
        "schema_version", "kind", "scenario", "offered_requests", "completed_requests",
        "successful_requests", "rejected_requests", "cancelled_requests", "failed_requests",
        "latency_micros", "errors", "storage_before_bytes", "storage_after_bytes", "events",
        "recovery_events",
    }
    version = value.get("schema_version")
    if type(version) is not int or version not in {1, 2, 3, 4, 5} or (version == 2 and workload.name != "snapshot") or (version == 3 and workload.name != "connection_churn") or (version == 4 and workload.name != "slow_peer") or (version == 5 and workload.name != "saturation"):
        fail("invalid_runner_result", "unsupported runner evidence schema", scenario=workload.name)
    if version == 2:
        keys.add("snapshot")
    if version == 3:
        keys.add("connection_churn")
    if version == 4:
        keys.add("slow_peer")
    if version == 5:
        keys.add("saturation")
    exact_keys(value, keys, "runner result")
    if value["kind"] != RUNNER_KIND or value["scenario"] != workload.name:
        fail("invalid_runner_result", "runner result identity is invalid", scenario=workload.name)
    counts = {
        key: nonnegative(value[key], key, workload.name)
        for key in (
            "offered_requests", "completed_requests", "successful_requests", "rejected_requests",
            "cancelled_requests", "failed_requests", "storage_before_bytes", "storage_after_bytes",
        )
    }
    if counts["completed_requests"] > counts["offered_requests"]:
        fail("invalid_runner_result", "completed requests exceed offered requests", scenario=workload.name)
    if sum(counts[key] for key in ("successful_requests", "rejected_requests", "cancelled_requests", "failed_requests")) != counts["completed_requests"]:
        fail("invalid_runner_result", "terminal request counts do not reconcile", scenario=workload.name)
    latency = value["latency_micros"]
    if not isinstance(latency, dict):
        fail("invalid_runner_result", "latency_micros must be an object", scenario=workload.name)
    exact_keys(latency, {"count", "p50", "p95", "p99", "maximum"}, "latency_micros")
    latency = {key: nonnegative(item, f"latency_micros.{key}", workload.name) for key, item in latency.items()}
    if not latency["p50"] <= latency["p95"] <= latency["p99"] <= latency["maximum"]:
        fail("invalid_runner_result", "latency percentiles are not monotonic", scenario=workload.name)
    if latency["count"] > counts["completed_requests"]:
        fail("invalid_runner_result", "latency count exceeds completed requests", scenario=workload.name)
    errors = value["errors"]
    if not isinstance(errors, list):
        fail("invalid_runner_result", "errors must be an array", scenario=workload.name)
    normalized_errors = []
    error_total = 0
    seen_codes = set()
    for item in errors:
        if not isinstance(item, dict):
            fail("invalid_runner_result", "error entry must be an object", scenario=workload.name)
        exact_keys(item, {"code", "count"}, "error entry")
        code = item["code"]
        if not isinstance(code, str) or SAFE_TOKEN.fullmatch(code) is None or code in seen_codes:
            fail("invalid_runner_result", "error code is invalid or duplicated", scenario=workload.name)
        count = nonnegative(item["count"], "error count", workload.name)
        seen_codes.add(code)
        error_total += count
        normalized_errors.append({"code": code, "count": count})
    if error_total != counts["failed_requests"]:
        fail("invalid_runner_result", "error counts do not reconcile", scenario=workload.name)
    events = value["events"]
    if not isinstance(events, list) or any(not isinstance(item, str) or SAFE_TOKEN.fullmatch(item) is None for item in events):
        fail("invalid_runner_result", "events must be bounded event names", scenario=workload.name)
    if not EVENTS[workload.name].issubset(set(events)):
        fail("missing_scenario_event", "runner omitted a required scenario event", scenario=workload.name)
    recovery_events = value["recovery_events"]
    if not isinstance(recovery_events, list):
        fail("invalid_runner_result", "recovery_events must be an array", scenario=workload.name)
    normalized_recovery = []
    recovery_names = set()
    for item in recovery_events:
        if not isinstance(item, dict):
            fail("invalid_runner_result", "recovery event must be an object", scenario=workload.name)
        exact_keys(
            item,
            {
                "event",
                "elapsed_millis",
                "validation_passed",
                "acknowledged_write_mismatches",
                "partial_transactions",
            },
            "recovery event",
        )
        event = item["event"]
        if not isinstance(event, str) or SAFE_TOKEN.fullmatch(event) is None:
            fail("invalid_runner_result", "recovery event name is invalid", scenario=workload.name)
        if not isinstance(item["validation_passed"], bool):
            fail("invalid_runner_result", "recovery validation flag is invalid", scenario=workload.name)
        normalized = {
            "event": event,
            "elapsed_millis": nonnegative(item["elapsed_millis"], "recovery elapsed_millis", workload.name),
            "validation_passed": item["validation_passed"],
            "acknowledged_write_mismatches": nonnegative(
                item["acknowledged_write_mismatches"], "acknowledged_write_mismatches", workload.name
            ),
            "partial_transactions": nonnegative(
                item["partial_transactions"], "partial_transactions", workload.name
            ),
        }
        recovery_names.add(event)
        normalized_recovery.append(normalized)
    if workload.name == "recovery":
        if not EVENTS["recovery"].issubset(recovery_names):
            fail("missing_recovery_event", "recovery result omitted a required event", scenario=workload.name)
        if any(
            not item["validation_passed"]
            or item["acknowledged_write_mismatches"] != 0
            or item["partial_transactions"] != 0
            for item in normalized_recovery
        ):
            fail("recovery_invariant_failed", "recovery result reports an invariant failure", scenario=workload.name)
    normalized_snapshot = {}
    if version == 2:
        record = value["snapshot"]
        if not isinstance(record, dict):
            fail("invalid_runner_result", "snapshot evidence must be an object", scenario=workload.name)
        exact_keys(record, {"started_micros", "finished_micros", "successful_before_start", "successful_at_finish", "wal_position"}, "snapshot evidence")
        end = duration_units(workload.duration, 1_000_000) - 1
        started = bounded_integer(record["started_micros"], "snapshot start", 0, end)
        bounded_integer(record["finished_micros"], "snapshot finish", started, end)
        before = bounded_integer(record["successful_before_start"], "preceding successes", 1, counts["successful_requests"] - 1)
        bounded_integer(record["successful_at_finish"], "successes at finish", before, counts["successful_requests"] - 1)
        bounded_integer(record["wal_position"], "snapshot WAL position", 0, 2**64 - 1)
        normalized_snapshot["snapshot"] = dict(record)
    if version == 3:
        record = value["connection_churn"]
        if not isinstance(record, dict):
            fail("invalid_runner_result", "churn evidence must be an object", scenario=workload.name)
        exact_keys(record, {"scope", "planned_cycles", "attempted_cycles", "successful_cycles",
            "failed_or_uncertain_cycles", "returned_cycles", "max_start_lag_micros",
            "request_timeout_millis", "first_started_micros", "last_started_micros", "last_returned_micros"}, "churn evidence")
        if record["scope"] != "fresh_tls_liveness_client_calls":
            fail("invalid_runner_result", "unsupported churn observation", scenario=workload.name)
        for key in ("planned_cycles", "attempted_cycles", "successful_cycles", "returned_cycles"):
            bounded_integer(record[key], key, workload.connection_cycles, workload.connection_cycles)
        bounded_integer(record["failed_or_uncertain_cycles"], "churn failures", 0, 0)
        bounded_integer(record["max_start_lag_micros"], "churn lag", 0, 1_000_000)
        timeout = bounded_integer(record["request_timeout_millis"], "cycle timeout", 1, 60_000)
        end = duration_units(workload.duration, 1_000_000)
        started = bounded_integer(record["first_started_micros"], "first cycle start", 0, end - 1)
        last_started = bounded_integer(record["last_started_micros"], "last cycle start", started, end - 1)
        bounded_integer(record["last_returned_micros"], "last cycle return", last_started, end + timeout * 1000)
        normalized_snapshot["connection_churn"] = dict(record)
    if version == 4:
        record = value["slow_peer"]
        if not isinstance(record, dict):
            fail("invalid_runner_result", "slow-peer evidence must be an object", scenario=workload.name)
        exact_keys(record, {"scope", "mode", "connections", "hold_millis", "connect_timeout_millis",
            "opened_connections", "released_connections", "completed_cohorts", "peak_connections",
            "held_during_traffic_micros", "first_cohort_ready_micros", "traffic_started_micros",
            "traffic_finished_micros", "last_released_micros", "oracle_probes",
            "oracle_probe_started_micros", "oracle_probe_finished_micros", "oracle_cohort_released_micros"}, "slow-peer evidence")
        if record["scope"] != "authenticated_tls_partial_frame_client_holds" or record["mode"] != "tls_partial_frame":
            fail("invalid_runner_result", "unsupported slow-peer observation", scenario=workload.name)
        count = bounded_integer(record["connections"], "slow peer count", 1, min(64, 127 - workload.concurrency))
        if count != workload.slow_peer_connections:
            fail("invalid_runner_result", "slow-peer budget mismatch", scenario=workload.name)
        bounded_integer(record["peak_connections"], "slow peer peak", count, count)
        hold = bounded_integer(record["hold_millis"], "slow peer hold", 100, 1000) * 1000
        bounded_integer(record["connect_timeout_millis"], "slow peer connect timeout", 1, 1000)
        opened = bounded_integer(record["opened_connections"], "slow peers opened", count, 1_000_000)
        bounded_integer(record["released_connections"], "slow peers released", opened, opened)
        cohorts = bounded_integer(record["completed_cohorts"], "slow peer cohorts", 1, opened // count)
        duration = duration_units(workload.duration, 1_000_000)
        ceiling = duration + 130_000_000
        first = bounded_integer(record["first_cohort_ready_micros"], "slow peer first ready", 0, ceiling)
        start = bounded_integer(record["traffic_started_micros"], "slow peer traffic start", first, ceiling)
        end = bounded_integer(record["traffic_finished_micros"], "slow peer traffic finish", start + duration, ceiling)
        bounded_integer(record["last_released_micros"], "slow peer release", end, ceiling)
        bounded_integer(record["oracle_probes"], "slow peer read oracle", 1, 1)
        probe_start = bounded_integer(record["oracle_probe_started_micros"], "slow peer oracle start", start, end)
        probe_end = bounded_integer(record["oracle_probe_finished_micros"], "slow peer oracle finish", probe_start, end)
        bounded_integer(record["oracle_cohort_released_micros"], "slow peer oracle cohort release",
            probe_end, min(first + hold + 1_000_000, end))
        bounded_integer(record["held_during_traffic_micros"], "slow peer overlap", hold * count,
            min((end - start) * count, (cohorts + 1) * (hold + 1_000_000) * count))
        normalized_snapshot["slow_peer"] = dict(record)
    if version == 5:
        normalized_snapshot["saturation"] = validate_saturation(value["saturation"], workload, counts)
        bounded_integer(latency["count"], "overload latency count", counts["completed_requests"], counts["completed_requests"])
        bounded_integer(latency["maximum"], "overload latency maximum", 0, value["saturation"]["overload_finished_micros"])
        if errors:
            fail("invalid_runner_result", "saturation cannot hide failed outcomes", scenario=workload.name)
    return {
        **counts,
        **normalized_snapshot,
        "incomplete_requests": counts["offered_requests"] - counts["completed_requests"],
        "latency_micros": latency,
        "errors": normalized_errors,
        "storage_growth_bytes": counts["storage_after_bytes"] - counts["storage_before_bytes"],
        "events": events,
        "recovery_events": normalized_recovery,
    }


def validate_saturation(record: Any, workload: Workload, counts: dict[str, int]) -> dict[str, Any]:
    reference = normal_reference(workload)
    if not isinstance(record, dict):
        fail("invalid_runner_result", "saturation evidence must be an object", scenario=workload.name)
    exact_keys(record, {"scope", "admission_rejections", "request_timeout_millis",
        "overload_finished_micros", "settle_millis", "recovery_started_micros",
        "recovery_finished_micros", "recovery"}, "saturation evidence")
    if record["scope"] != "authenticated_admission_rejections_and_query_recovery":
        fail("invalid_runner_result", "unsupported overload observation", scenario=workload.name)
    planned = duration_units(workload.duration, workload.rate)
    for key in ("offered_requests", "completed_requests"):
        bounded_integer(counts[key], key, planned, planned)
    for key in ("failed_requests", "cancelled_requests"):
        bounded_integer(counts[key], key, 0, 0)
    successful = bounded_integer(counts["successful_requests"], "overload successes", 1, planned - 1)
    rejected = bounded_integer(counts["rejected_requests"], "overload rejections", 1, planned - 1)
    reasons = record["admission_rejections"]
    if not isinstance(reasons, dict):
        fail("invalid_runner_result", "admission reasons must be an object", scenario=workload.name)
    exact_keys(reasons, {"concurrency_limit", "rate_limit"}, "admission reasons")
    total = sum(bounded_integer(value, key, 0, rejected) for key, value in reasons.items())
    if total != rejected or successful + rejected != planned:
        fail("invalid_runner_result", "admission outcomes do not reconcile", scenario=workload.name)
    timeout = bounded_integer(record["request_timeout_millis"], "request timeout", 1, 60_000)
    duration = duration_units(workload.duration, 1_000_000)
    overloaded = bounded_integer(record["overload_finished_micros"], "overload finish", duration, duration + (timeout + 5000) * 1000)
    settle = bounded_integer(record["settle_millis"], "settle wait", 0, 60_000)
    started = bounded_integer(record["recovery_started_micros"], "recovery start",
        overloaded + settle * 1000, overloaded + (settle + 5000) * 1000)
    recovery = record["recovery"]
    if not isinstance(recovery, dict):
        fail("invalid_runner_result", "recovery evidence must be an object", scenario=workload.name)
    exact_keys(recovery, {"duration_millis", "rate_per_second", "concurrency", "read_percent", "write_percent", "analytical_percent", "planned_requests",
        "offered_requests", "completed_requests", "successful_requests", "failed_or_uncertain_requests",
        "result_mismatches", "unoffered_requests", "elapsed_millis", "max_start_lag_micros", "latency_micros"}, "normal-rate recovery")
    recovery_duration = bounded_integer(recovery["duration_millis"], "recovery duration", 1000, 60_000)
    for key, expected_value in reference.items():
        bounded_integer(recovery[key], key, expected_value, expected_value)
    rate = recovery["rate_per_second"]
    expected = (recovery_duration * rate + 999) // 1000
    for key in ("planned_requests", "offered_requests", "completed_requests", "successful_requests"):
        bounded_integer(recovery[key], key, expected, expected)
    for key in ("failed_or_uncertain_requests", "result_mismatches", "unoffered_requests"):
        bounded_integer(recovery[key], key, 0, 0)
    elapsed = bounded_integer(recovery["elapsed_millis"], "recovery elapsed", recovery_duration, recovery_duration + timeout)
    finished = bounded_integer(record["recovery_finished_micros"], "recovery finish",
        started + elapsed * 1000, started + (recovery_duration + timeout + 5000) * 1000)
    bounded_integer(recovery["max_start_lag_micros"], "recovery lag", 0, 1_000_000)
    latency = recovery["latency_micros"]
    if not isinstance(latency, dict):
        fail("invalid_runner_result", "recovery latency must be an object", scenario=workload.name)
    exact_keys(latency, {"count", "p50", "p95", "p99", "maximum"}, "recovery latency")
    bounded_integer(latency["count"], "recovery latency count", expected, expected)
    previous = 0
    for key in ("p50", "p95", "p99", "maximum"):
        previous = bounded_integer(latency[key], key, previous, finished - started)
    return dict(record)


def duration_units(duration: float, units_per_second: int) -> int:
    """Round the duration sent to adapters upward without binary float drift."""
    return math.ceil(Decimal(str(duration)) * units_per_second)


def validate_qualification_work(workload: Workload, runner: dict[str, Any], elapsed_millis: int) -> None:
    """Reject demonstrably short, under-offered, or unfinished campaigns."""
    if workload.name == "saturation" and "saturation" not in runner:
        fail("saturation_evidence_missing", "saturation requires admission and query recovery evidence", scenario=workload.name)
    if "saturation" in runner and runner["saturation"]["recovery_finished_micros"] >= (elapsed_millis + 1) * 1000:
        fail("saturation_completion_after_runner", "query recovery exceeds observed runner lifetime", scenario=workload.name)
    if workload.name == "slow_peer" and "slow_peer" not in runner:
        fail("slow_peer_evidence_missing", "slow-peer qualification requires measured hold evidence", scenario=workload.name)
    if "slow_peer" in runner and runner["slow_peer"]["last_released_micros"] >= (elapsed_millis + 1) * 1000:
        fail("slow_peer_completion_after_runner", "peer release exceeds observed runner lifetime", scenario=workload.name)
    if workload.name == "connection_churn" and "connection_churn" not in runner:
        fail("churn_evidence_missing", "churn qualification requires reconciled cycle evidence", scenario=workload.name)
    if workload.name == "snapshot" and "snapshot" not in runner:
        fail("snapshot_evidence_missing", "snapshot qualification requires interval evidence", scenario=workload.name)
    if "connection_churn" in runner and runner["connection_churn"]["last_returned_micros"] >= (elapsed_millis + 1) * 1000:
        fail("churn_completion_after_runner", "cycle completion exceeds observed runner lifetime", scenario=workload.name)
    if elapsed_millis < duration_units(workload.duration, 1000):
        fail("qualification_duration_short", "runner ended before the declared duration", scenario=workload.name)
    if runner["offered_requests"] < duration_units(workload.duration, workload.rate):
        fail("qualification_load_short", "offered load is below the declared campaign target", scenario=workload.name)
    if runner["completed_requests"] != runner["offered_requests"]:
        fail("qualification_requests_unfinished", "offered requests lack terminal outcomes", scenario=workload.name)


def run_scenario(workload: Workload, execution: Execution, temporary: pathlib.Path) -> dict[str, Any]:
    runner_output = temporary / f"{workload.name}-runner.json"
    environment = safe_environment(workload, runner_output)
    baseline_path = temporary / f"{workload.name}-baseline.json"
    try:
        baseline = validate_sample(run_json_command(
            execution.sampler, environment, baseline_path, "baseline resource sampler",
            workload.name), workload.name, 0)
    except HarnessError as error:
        raise_for_scenario(error, workload.name)
    with runner_output.open("xb") as stdout:
        try:
            process = subprocess.Popen(
                execution.runner.argv,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=subprocess.DEVNULL,
                env=environment,
                start_new_session=True,
            )
        except OSError as error:
            fail("command_start_failed", f"runner could not start: {error}", scenario=workload.name)
        started = time.monotonic()
        deadline = started + workload.duration + execution.runner.timeout
        samples: list[dict[str, Any]] = []
        next_sample = started
        try:
            while process.poll() is None:
                now = time.monotonic()
                if runner_output.stat().st_size > MAX_JSON_BYTES:
                    fail("runner_output_too_large", "runner output exceeded its bound", scenario=workload.name)
                if now >= deadline:
                    fail("runner_timeout", "runner exceeded duration plus grace", scenario=workload.name)
                if now >= next_sample:
                    sample_path = temporary / f"{workload.name}-sample-{len(samples)}.json"
                    sample_value = run_json_command(
                        execution.sampler,
                        environment,
                        sample_path,
                        "resource sampler",
                        workload.name,
                    )
                    try:
                        sample = validate_sample(
                            sample_value,
                            workload.name,
                            int((time.monotonic() - started) * 1000),
                        )
                    except HarnessError as error:
                        raise_for_scenario(error, workload.name)
                    samples.append(sample)
                    next_sample = now + execution.sample_interval
                time.sleep(min(0.01, max(0, deadline - time.monotonic())))
            elapsed_millis = int((time.monotonic() - started) * 1000)
        finally:
            descendants = terminate_group(process)
    if process.returncode != 0:
        fail("runner_failed", f"runner exited with {process.returncode}", scenario=workload.name)
    if descendants:
        fail("runner_descendants", "runner left child processes", scenario=workload.name)
    runner = validate_runner(read_json(runner_output, "runner result"), workload)
    if execution.execution_class == "qualification":
        validate_qualification_work(workload, runner, elapsed_millis)
    orphan_path = temporary / f"{workload.name}-orphans.json"
    try:
        orphan = validate_orphans(
            run_json_command(
                execution.orphan_checker,
                dict(environment, MOIRAI_LOAD_BASELINE=str(baseline_path)),
                orphan_path,
                "orphan checker",
                workload.name,
            ),
            workload.name,
        )
    except HarnessError as error:
        raise_for_scenario(error, workload.name)
    if (orphan["baseline_open_file_descriptors"] != baseline["open_file_descriptors"] or
            orphan["baseline_worker_threads"] != baseline["worker_threads"]):
        fail("orphan_baseline_mismatch", "orphan checker baseline differs from pre-load sample",
             scenario=workload.name)
    if not orphan["passed"]:
        fail("orphaned_work", "orphan checker found residual work", scenario=workload.name)
    if not samples:
        fail("missing_resource_samples", "no resource samples were collected", scenario=workload.name)
    return {
        "name": workload.name,
        "status": "completed",
        "definition": workload_manifest(workload),
        "elapsed_millis": elapsed_millis,
        **runner,
        "resource_baseline": baseline,
        "resource_samples": samples,
        "resource_summary": {
            "sample_count": len(samples),
            "maximum_rss_bytes": max(item["rss_bytes"] for item in samples),
            "maximum_open_file_descriptors": max(item["open_file_descriptors"] for item in samples),
            "maximum_worker_threads": max(item["worker_threads"] for item in samples),
            "maximum_storage_bytes": max(item["storage_bytes"] for item in samples),
        },
        "orphaned_work": orphan,
    }


def workload_manifest(workload: Workload) -> dict[str, Any]:
    result = {
        "duration_seconds": workload.duration,
        "rate_per_second": workload.rate,
        "concurrency": workload.concurrency,
        "read_percent": workload.read_percent,
        "write_percent": workload.write_percent,
        "analytical_percent": workload.analytical_percent,
        "slow_peer_connections": workload.slow_peer_connections,
        "connection_cycles": workload.connection_cycles,
        "maintenance": workload.maintenance,
        "restart_mode": workload.restart_mode,
        "required_events": sorted(EVENTS[workload.name]),
    }
    if workload.name == "saturation" and workload.normal_reference is not None:
        result["normal_reference"] = normal_reference(workload)
    return result


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def result_base(commit: str, artifact: str, catalog_digest: str, config_digest: str, execution_class: str) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": RESULT_KIND,
        "status": "failed",
        "release_commit": commit,
        "artifact_sha256": artifact,
        "scenario_catalog_sha256": catalog_digest,
        "execution_config_sha256": config_digest,
        "execution_class": execution_class,
        "started_at_utc": utc_now(),
        "finished_at_utc": None,
        "scenarios": [],
        "failure": None,
    }


def validate_result_path(path: pathlib.Path) -> None:
    if not path.is_absolute() or not path.parent.is_dir() or path.parent.is_symlink():
        fail("invalid_result_path", "result path must be absolute with a safe existing parent")
    if path.exists() or path.is_symlink():
        existing = read_json(path, "existing result")
        if existing.get("schema_version") != 1 or existing.get("kind") != RESULT_KIND:
            fail("unsafe_result_path", "refusing to replace an unknown result file")


def write_result(path: pathlib.Path, result: dict[str, Any]) -> None:
    validate_result_path(path)
    temporary = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    payload = (json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n").encode()
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(descriptor, "wb", closefd=False) as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenarios", type=pathlib.Path, required=True)
    parser.add_argument("--execution", type=pathlib.Path, required=True)
    parser.add_argument("--release-commit", required=True)
    parser.add_argument("--artifact-sha256", required=True)
    parser.add_argument("--result", type=pathlib.Path, required=True)
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args()


def main() -> int:
    arguments = parse_arguments()
    signal.signal(signal.SIGINT, interrupted)
    signal.signal(signal.SIGTERM, interrupted)
    if HEX_40.fullmatch(arguments.release_commit) is None or HEX_64.fullmatch(arguments.artifact_sha256) is None:
        print("load harness rejected invalid release identity", file=sys.stderr)
        return 2
    result: Optional[dict[str, Any]] = None
    temporary: Optional[pathlib.Path] = None
    try:
        validate_result_path(arguments.result)
        execution = load_execution(arguments.execution)
        result = result_base(
            arguments.release_commit,
            arguments.artifact_sha256,
            digest(arguments.scenarios),
            digest(arguments.execution),
            execution.execution_class,
        )
        workloads = load_scenarios(arguments.scenarios, execution.execution_class)
        if arguments.dry_run:
            result["status"] = "planned"
            result["scenarios"] = [
                {
                    "name": item.name,
                    "definition": workload_manifest(item),
                }
                for item in workloads
            ]
        else:
            temporary = arguments.result.parent / f".load-{uuid.uuid4().hex}.tmp"
            temporary.mkdir(mode=0o700)
            marker = temporary / ".moirai-load-temp"
            marker.write_text(json.dumps({"schema_version": 1, "kind": TEMP_KIND}), encoding="utf-8")
            for item in workloads:
                result["scenarios"].append(run_scenario(item, execution, temporary))
            result["status"] = "completed"
        result["finished_at_utc"] = utc_now()
        write_result(arguments.result, result)
    except (HarnessError, OSError) as error:
        if result is None:
            print(f"load harness failed before result initialization: {error}", file=sys.stderr)
            return 2
        code = error.code if isinstance(error, HarnessError) else "filesystem_failure"
        scenario = error.scenario if isinstance(error, HarnessError) else None
        result["failure"] = {"code": code, "scenario": scenario, "message": str(error)}
        result["finished_at_utc"] = utc_now()
        try:
            write_result(arguments.result, result)
        except (HarnessError, OSError) as result_error:
            print(f"load harness failed: {error}; result publication failed: {result_error}", file=sys.stderr)
            return 3
        print(f"load harness failed: {error}", file=sys.stderr)
        return 2
    finally:
        if temporary is not None and temporary.exists() and not temporary.is_symlink():
            marker = temporary / ".moirai-load-temp"
            try:
                marker_value = read_json(marker, "load temporary marker")
            except HarnessError:
                marker_value = None
            if marker_value == {"schema_version": 1, "kind": TEMP_KIND}:
                shutil.rmtree(temporary)
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
