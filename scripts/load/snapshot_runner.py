#!/usr/bin/env python3
"""Run one authenticated snapshot between observed successful workload requests."""

import normal_runner as normal


def configure(template, environment):
    if (environment.get("MOIRAI_LOAD_SCENARIO") != "snapshot" or
            environment.get("MOIRAI_LOAD_MAINTENANCE") != "snapshot"):
        raise ValueError("unsupported scenario")
    normal.exact(template, {"schema_version", "duration_millis", "rate_per_second", "concurrency",
        "request_timeout_millis", "max_start_lag_millis", "queries", "maintenance"})
    if type(template["schema_version"]) is not int or template["schema_version"] != 2 or template["maintenance"] != "snapshot":
        raise ValueError("snapshot specification required")
    base = dict(template)
    base.pop("maintenance")
    base["schema_version"] = 1
    settings = dict(environment, MOIRAI_LOAD_SCENARIO="normal", MOIRAI_LOAD_MAINTENANCE="none")
    spec, planned = normal.configure(base, settings)
    normal.number(spec["concurrency"], 2, 128)
    normal.number(planned, 3, 10_000_000)
    spec.update(schema_version=2, maintenance="snapshot")
    return spec, planned


def reconcile(report, spec, planned, elapsed):
    if not isinstance(report, dict) or type(report.get("schema_version")) is not int or report["schema_version"] != 2:
        raise ValueError("snapshot evidence required")
    base = dict(report)
    snapshot = base.pop("snapshot")
    normal.exact(snapshot, {"started_micros", "finished_micros", "successful_before_start",
                            "successful_at_finish", "wal_position"})
    maximum = spec["duration_millis"] * 1000 - 1
    started = normal.number(snapshot["started_micros"], 0, maximum)
    normal.number(snapshot["finished_micros"], started, maximum)
    before = normal.number(snapshot["successful_before_start"], 1, planned - 1)
    normal.number(snapshot["successful_at_finish"], before, planned - 1)
    normal.number(snapshot["wal_position"], 0, 2**64 - 1)
    base["schema_version"] = 1
    result = normal.reconcile(base, spec, planned, elapsed)
    result.update(schema_version=2, scenario="snapshot", events=["snapshot_completed"], snapshot=snapshot)
    return result


if __name__ == "__main__":
    raise SystemExit(normal.main(prepare=configure, verify=reconcile,
        diagnostic="moirai: snapshot workload unavailable"))
