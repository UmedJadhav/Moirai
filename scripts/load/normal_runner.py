#!/usr/bin/env python3
"""Connect paced TLS traffic to the normal-load coordinator contract."""

from __future__ import annotations

import json
import os
import pathlib
import selectors
import stat
import subprocess
import sys
import tempfile
import time
from decimal import Decimal

from linux_resource_sample import SampleError, storage_size


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate member")
        result[key] = value
    return result


def exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError("invalid schema")


def safe_path(value):
    if not isinstance(value, str):
        raise ValueError("invalid path")
    path = pathlib.Path(value)
    if not path.is_absolute() or ".." in path.parts or any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError("unsafe path")
    return path


def protected_json(path, maximum):
    path = safe_path(str(path))
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise ValueError("unprotected input")
        data = source.read(maximum + 1)
        if len(data) > maximum:
            raise ValueError("oversized input")
    return json.loads(data, object_pairs_hook=strict_object)


def number(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("invalid number")
    return value


def configure(template, environment):
    expected = {"SCENARIO": "normal", "SLOW_PEER_CONNECTIONS": "0",
                "CONNECTION_CYCLES": "0", "MAINTENANCE": "none", "RESTART_MODE": "none"}
    if any(environment.get("MOIRAI_LOAD_" + key) != value for key, value in expected.items()):
        raise ValueError("unsupported scenario")
    duration = Decimal(environment["MOIRAI_LOAD_DURATION_SECONDS"]) * 1000
    if not duration.is_finite() or duration != duration.to_integral_value() or not 50 <= duration <= 86_400_000:
        raise ValueError("invalid duration")
    exact(template, {"schema_version", "duration_millis", "rate_per_second", "concurrency",
                     "request_timeout_millis", "max_start_lag_millis", "queries"})
    if type(template["schema_version"]) is not int or template["schema_version"] != 1:
        raise ValueError("unsupported schema")
    spec = dict(template)
    spec["duration_millis"] = int(duration)
    for key, variable, maximum in (("rate_per_second", "RATE_PER_SECOND", 100_000), ("concurrency", "CONCURRENCY", 128)):
        spec[key] = number(int(environment["MOIRAI_LOAD_" + variable]), 1, maximum)
    number(spec["request_timeout_millis"], 1, 60_000)
    number(spec["max_start_lag_millis"], 1, 1000)
    queries = spec["queries"]
    if not isinstance(queries, list) or not 1 <= len(queries) <= 32:
        raise ValueError("invalid query list")
    weights = dict.fromkeys(("read", "write", "analytical"), 0)
    for query in queries:
        exact(query, {"category", "weight", "query", "expected_count", "expected_sha256"})
        weights[query["category"]] += number(query["weight"], 1, 100)
    expected_weights = {category: number(int(environment["MOIRAI_LOAD_" + category.upper() + "_PERCENT"]), 0, 100) for category in weights}
    if weights != expected_weights or sum(weights.values()) != 100:
        raise ValueError("workload mix mismatch")
    planned = (spec["duration_millis"] * spec["rate_per_second"] + 999) // 1000
    number(planned, 1, 10_000_000)
    return spec, planned


def run_traffic(binary, tls, spec_path, timeout):
    return run_json([str(binary), "traffic", str(tls), str(spec_path)], timeout)


def run_json(argv, timeout, cancelled=None):
    # Inherit the coordinator's process group. A nested session would escape its
    # timeout cleanup. The selected executable must be the reviewed server binary.
    process = subprocess.Popen(argv,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"})
    data = bytearray()
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map():
                if cancelled is not None and cancelled.is_set():
                    raise ValueError("traffic cancelled")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ValueError("traffic deadline exceeded")
                for key, _ in selector.select(min(remaining, 0.1)):
                    block = os.read(key.fd, 32769 - len(data))
                    if not block:
                        selector.unregister(key.fileobj)
                    data.extend(block)
                    if len(data) > 32768:
                        raise ValueError("traffic output exceeded limit")
        while process.poll() is None:
            if time.monotonic() >= deadline or (cancelled is not None and cancelled.is_set()):
                raise ValueError("traffic deadline exceeded or cancelled")
            time.sleep(.01)
        if process.returncode != 0:
            raise ValueError("traffic failed")
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
        process.stdout.close()
    return json.loads(data, object_pairs_hook=strict_object)


def reconcile(report, spec, planned, elapsed):
    exact(report, {"schema_version", "kind", "scope", "planned_requests", "offered_requests",
        "completed_requests", "successful_requests", "failed_or_uncertain_requests", "result_mismatches",
        "unoffered_requests", "read_requests", "write_requests", "analytical_requests", "elapsed_millis",
        "max_start_lag_micros", "latency_micros", "passed"})
    if (type(report["schema_version"]) is not int or report["schema_version"] != 1 or
        report["kind"] != "moirai-traffic-result" or report["scope"] != "client_observations" or
        report["passed"] is not True or elapsed * 1000 < spec["duration_millis"]):
        raise ValueError("unverified traffic")
    for key in ("planned_requests", "offered_requests", "completed_requests", "successful_requests"):
        number(report[key], planned, planned)
    for key in ("failed_or_uncertain_requests", "result_mismatches", "unoffered_requests"):
        number(report[key], 0, 0)
    number(report["elapsed_millis"], spec["duration_millis"], 86_465_000)
    number(report["max_start_lag_micros"], 0, spec["max_start_lag_millis"] * 1000)
    counts = dict.fromkeys(("read", "write", "analytical"), 0)
    for query in spec["queries"]:
        counts[query["category"]] += planned // 100 * query["weight"]
    for index in range(planned % 100):
        slot, upper = index * 37 % 100, 0
        for query in spec["queries"]:
            upper += query["weight"]
            if slot < upper:
                counts[query["category"]] += 1
                break
    for category, count in counts.items():
        number(report[category + "_requests"], count, count)
    latency = report["latency_micros"]
    exact(latency, {"count", "p50", "p95", "p99", "maximum"})
    number(latency["count"], planned, planned)
    previous = 0
    for key in ("p50", "p95", "p99", "maximum"):
        previous = number(latency[key], previous, 86_465_000_000)
    return {"schema_version": 1, "kind": "moirai-load-runner-result", "scenario": "normal",
        "offered_requests": planned, "completed_requests": planned, "successful_requests": planned,
        "rejected_requests": 0, "cancelled_requests": 0, "failed_requests": 0,
        "latency_micros": latency, "errors": [], "events": ["steady_state_completed"], "recovery_events": []}


def execute(path, environment, *, prepare=configure, verify=reconcile, traffic=None):
    if traffic is None:
        traffic = run_traffic
    config = protected_json(path, 16384)
    exact(config, {"schema_version", "binary", "tls_configuration", "traffic_spec", "data_directory"})
    if type(config["schema_version"]) is not int or config["schema_version"] != 1:
        raise ValueError("unsupported schema")
    binary, tls, template, data = (safe_path(config[key]) for key in ("binary", "tls_configuration", "traffic_spec", "data_directory"))
    metadata = binary.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o022:
        raise ValueError("unprotected executable")
    spec, planned = prepare(protected_json(template, 131072), environment)
    before = storage_size(data, time.monotonic() + 3)
    work = safe_path(environment["MOIRAI_LOAD_OUTPUT"]).parent
    info = work.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
        raise ValueError("unprotected workspace")
    # Keep transient query material inside the coordinator's owned directory so
    # its timeout/interruption cleanup also covers abrupt adapter termination.
    with tempfile.TemporaryDirectory(prefix="moirai-traffic-", dir=work) as temporary:
        spec_path = pathlib.Path(temporary).resolve() / "traffic.json"
        descriptor = os.open(spec_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as output:
            json.dump(spec, output)
        start = time.monotonic()
        report = traffic(binary, tls, spec_path,
            (spec["duration_millis"] + spec["request_timeout_millis"]) / 1000 + 5)
        result = verify(report, spec, planned, time.monotonic() - start)
    after = storage_size(data, time.monotonic() + 3)
    result.update(storage_before_bytes=before, storage_after_bytes=after)
    return result


def main(*, prepare=configure, verify=reconcile, execute_fn=execute,
         diagnostic="moirai: normal workload unavailable"):
    try:
        if len(sys.argv) != 2 or sys.platform != "linux":
            raise ValueError("invalid invocation")
        result = execute_fn(sys.argv[1], os.environ, prepare=prepare, verify=verify)
    except (OSError, ValueError, KeyError, TypeError, ArithmeticError, SampleError,
            subprocess.SubprocessError, KeyboardInterrupt):
        print(diagnostic, file=sys.stderr)
        return 2
    try:
        print(json.dumps(result, separators=(",", ":")), flush=True)
    except OSError:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
