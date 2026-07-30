#!/usr/bin/env python3
"""Validate the versioned monitoring contract without external dependencies."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

EVENT_NAMES = {
    "moirai.engine.validation",
    "moirai.index.approximate_search",
    "moirai.index.rebuild",
    "moirai.service.lifecycle",
    "moirai.network.request",
    "moirai.router.execution",
    "moirai.storage.recovery",
    "moirai.storage.snapshot",
    "moirai.storage.snapshot.status",
    "moirai.storage.synchronization",
    "moirai.storage.transaction",
    "moirai.store.validation",
    "moirai.work.activity",
}

METRIC_NAMES = {
    "moirai.engine.validation.duration",
    "moirai.engine.validations",
    "moirai.index.approximate_search.duration",
    "moirai.index.approximate_search.recall",
    "moirai.index.approximate_search.recall.samples",
    "moirai.index.approximate_search.results",
    "moirai.index.approximate_search.visited",
    "moirai.index.approximate_searches",
    "moirai.index.entries",
    "moirai.index.rebuild.duration",
    "moirai.index.rebuilds",
    "moirai.network.cancellations",
    "moirai.service.lifecycle.transitions",
    "moirai.network.requests",
    "moirai.network.request.duration",
    "moirai.network.response.bytes",
    "moirai.router.executions",
    "moirai.router.execution.duration",
    "moirai.storage.recoveries",
    "moirai.storage.recovery.duration",
    "moirai.storage.wal.bytes",
    "moirai.storage.replayed.transactions",
    "moirai.storage.snapshot.age",
    "moirai.storage.snapshot.bytes",
    "moirai.storage.snapshot.duration",
    "moirai.storage.snapshot.present",
    "moirai.storage.snapshot.records",
    "moirai.storage.snapshots",
    "moirai.storage.synchronization.duration",
    "moirai.storage.synchronizations",
    "moirai.storage.transactions",
    "moirai.storage.transaction.duration",
    "moirai.store.validation.duration",
    "moirai.store.validation.engines",
    "moirai.store.validation.live_indexes",
    "moirai.store.validations",
    "moirai.validation.issues",
    "moirai.work.active",
    "moirai.workers.active",
}

EXPORTER_HEALTH_NAMES = {
    "dropped",
    "queue_overflow",
    "destination_failures",
    "shutdown_timeouts",
    "pending",
    "destination_healthy",
    "worker_running",
}

REQUIRED_OBJECTIVE_IDS = {
    "request_availability",
    "server_error_rate",
    "acknowledged_write_loss",
    "partial_transaction_visibility",
    "silent_result_truncation",
    "health_request_latency",
    "point_read_latency",
    "bounded_graph_spatial_latency",
    "exact_vector_latency",
    "sync_write_latency",
    "mixed_request_latency",
    "point_read_throughput",
    "sync_write_throughput",
    "mixed_throughput",
    "overload_stability",
    "sync_commit_recovery_point",
    "process_crash_recovery_time",
    "host_restart_recovery_time",
    "recovery_validation",
    "repeated_recovery_stability",
    "backup_schedule",
    "backup_operation_success",
    "backup_recovery_point",
    "backup_completion",
    "restore_completion",
    "restore_drill",
    "corrupt_backup_acceptance",
    "security_critical_response",
    "security_high_response",
    "security_medium_response",
    "security_low_response",
    "credential_revocation",
    "credential_rotation",
}

OBJECTIVE_EVIDENCE_NAMES = {
    "successful eligible requests divided by all eligible requests",
    "server-attributable errors divided by eligible requests",
    "commit identifiers reconciled against recovered state",
    "whole-store validation and transaction trace checks",
    "response item and byte accounting compared with terminal frame status",
    "process RSS, worker count, file-descriptor count, and host CPU and storage metrics",
    "backup manifest and scheduler event stream",
    "administrative operation records",
    "restore start until validation succeeds",
    "drill record containing manifest digest, state digest, duration, and validation report",
    "security issue timestamps and release record",
    "security audit event stream and the rotation exercise record",
}

REQUIRED_SCENARIOS = {
    "storage_exhaustion",
    "storage_corruption",
    "recovery_failure",
    "slow_synchronization",
    "failed_index_rebuild",
    "authentication_outage",
    "overload",
    "audit_export_failure",
    "backup_failure",
    "rollback",
}

RUNBOOK_FIELDS = {
    "detection",
    "immediate_safety_action",
    "diagnosis",
    "recovery",
    "validation",
    "escalation",
    "evidence_capture",
}


class ContractError(ValueError):
    """The monitoring contract is incomplete or internally inconsistent."""


def _load(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ContractError(f"{path.name}: top-level value must be an object")
    if value.get("schema_version") != SCHEMA_VERSION:
        raise ContractError(f"{path.name}: unsupported schema_version")
    return value


def load_contract(root: Path) -> dict[str, dict[str, Any]]:
    """Load every contract document from ``root``."""
    return {
        name: _load(root / f"{name}.json")
        for name in ("signals", "objectives", "dashboards", "alerts", "runbooks")
    }


def _index(items: Any, kind: str) -> dict[str, dict[str, Any]]:
    if not isinstance(items, list) or not items:
        raise ContractError(f"{kind}: expected a non-empty list")
    indexed: dict[str, dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, dict):
            raise ContractError(f"{kind}: every entry must be an object")
        identifier = item.get("id")
        if not isinstance(identifier, str) or not identifier:
            raise ContractError(f"{kind}: every entry needs a non-empty id")
        if identifier in indexed:
            raise ContractError(f"{kind}: duplicate id {identifier}")
        indexed[identifier] = item
    return indexed


def _references(item: dict[str, Any], field: str, known: set[str], context: str) -> set[str]:
    values = item.get(field)
    if not isinstance(values, list) or not values:
        raise ContractError(f"{context}: {field} must be a non-empty list")
    if any(not isinstance(value, str) or not value for value in values):
        raise ContractError(f"{context}: {field} contains an invalid id")
    if len(values) != len(set(values)):
        raise ContractError(f"{context}: {field} contains duplicates")
    unknown = set(values) - known
    if unknown:
        raise ContractError(f"{context}: unknown {field}: {sorted(unknown)}")
    return set(values)


def validate_contract(contract: dict[str, dict[str, Any]]) -> None:
    """Raise ``ContractError`` unless all documents form one strict contract."""
    signals = _index(contract["signals"].get("signals"), "signals")
    objectives = _index(contract["objectives"].get("objectives"), "objectives")
    panels = _index(contract["dashboards"].get("panels"), "panels")
    alerts = _index(contract["alerts"].get("alerts"), "alerts")
    runbooks = _index(contract["runbooks"].get("runbooks"), "runbooks")

    objective_ids = set(objectives)
    if objective_ids != REQUIRED_OBJECTIVE_IDS:
        missing = REQUIRED_OBJECTIVE_IDS - objective_ids
        extra = objective_ids - REQUIRED_OBJECTIVE_IDS
        raise ContractError(
            f"objectives: incomplete objective coverage; missing={sorted(missing)} extra={sorted(extra)}"
        )

    allowed_by_kind = {
        "event": EVENT_NAMES,
        "metric": METRIC_NAMES,
        "exporter_health": EXPORTER_HEALTH_NAMES,
        "objective_evidence": OBJECTIVE_EVIDENCE_NAMES,
    }
    for signal_id, signal in signals.items():
        kind = signal.get("kind")
        if kind not in allowed_by_kind:
            raise ContractError(f"signal {signal_id}: unknown kind {kind!r}")
        if signal.get("name") not in allowed_by_kind[kind]:
            raise ContractError(f"signal {signal_id}: unknown catalog or objective signal")
        expected_availability = "adapter_required" if kind == "objective_evidence" else "native"
        if signal.get("availability") != expected_availability:
            raise ContractError(f"signal {signal_id}: invalid availability")
        if kind == "objective_evidence" and signal.get("source_objective_id") not in objective_ids:
            raise ContractError(f"signal {signal_id}: unknown source objective")

    for kind, expected in (("event", EVENT_NAMES), ("metric", METRIC_NAMES)):
        actual = {
            signal["name"]
            for signal in signals.values()
            if signal.get("kind") == kind
        }
        if actual != expected:
            raise ContractError(
                f"signals: incomplete {kind} catalog; "
                f"missing={sorted(expected - actual)} extra={sorted(actual - expected)}"
            )

    signal_ids = set(signals)
    panel_ids = set(panels)
    alert_ids = set(alerts)
    runbook_ids = set(runbooks)

    for panel_id, panel in panels.items():
        _references(panel, "signal_ids", signal_ids, f"panel {panel_id}")
        _references(panel, "objective_ids", objective_ids, f"panel {panel_id}")
        if not isinstance(panel.get("title"), str) or not panel["title"]:
            raise ContractError(f"panel {panel_id}: title is required")
        panel_signals = set(panel["signal_ids"])
        recall_signals = {
            "metric.index.approximate-search.recall-samples",
            "metric.index.approximate-search.recall",
        }
        if panel_signals & recall_signals and not recall_signals <= panel_signals:
            raise ContractError(
                f"panel {panel_id}: recall value and sample count must be paired"
            )

    used_runbooks: set[str] = set()
    covered_scenarios: set[str] = set()
    for alert_id, alert in alerts.items():
        _references(alert, "signal_ids", signal_ids, f"alert {alert_id}")
        _references(alert, "objective_ids", objective_ids, f"alert {alert_id}")
        if alert.get("severity") not in {"warning", "high", "critical"}:
            raise ContractError(f"alert {alert_id}: invalid severity")
        window = alert.get("evaluation_window_seconds")
        if not isinstance(window, int) or isinstance(window, bool) or not 1 <= window <= 2_678_400:
            raise ContractError(f"alert {alert_id}: evaluation window must be bounded")
        threshold = alert.get("threshold")
        if not isinstance(threshold, dict) or not {"operator", "value", "unit", "objective_basis"} <= threshold.keys():
            raise ContractError(f"alert {alert_id}: incomplete threshold/objective mapping")
        if not all(threshold.get(field) not in (None, "", []) for field in ("operator", "value", "unit", "objective_basis")):
            raise ContractError(f"alert {alert_id}: empty threshold/objective mapping")
        if not isinstance(alert.get("owner"), str) or not alert["owner"]:
            raise ContractError(f"alert {alert_id}: owner is required")
        runbook_id = alert.get("runbook_id")
        if runbook_id not in runbook_ids:
            raise ContractError(f"alert {alert_id}: dangling runbook {runbook_id!r}")
        used_runbooks.add(runbook_id)
        if alert.get("severity") in {"high", "critical"}:
            covered_scenarios.add(alert.get("scenario"))

    dangling_runbooks = runbook_ids - used_runbooks
    if dangling_runbooks:
        raise ContractError(f"runbooks: unreferenced runbooks {sorted(dangling_runbooks)}")

    for runbook_id, runbook in runbooks.items():
        if not isinstance(runbook.get("owner"), str) or not runbook["owner"]:
            raise ContractError(f"runbook {runbook_id}: owner is required")
        if not isinstance(runbook.get("scenario"), str) or not runbook["scenario"]:
            raise ContractError(f"runbook {runbook_id}: scenario is required")
        for field in RUNBOOK_FIELDS:
            values = runbook.get(field)
            if not isinstance(values, list) or not values or any(not isinstance(value, str) or not value.strip() for value in values):
                raise ContractError(f"runbook {runbook_id}: incomplete {field}")

    missing_scenarios = REQUIRED_SCENARIOS - covered_scenarios
    if missing_scenarios:
        raise ContractError(f"alerts: missing high-severity scenarios {sorted(missing_scenarios)}")

    for objective_id, objective in objectives.items():
        mapped_panels = _references(objective, "panel_ids", panel_ids, f"objective {objective_id}")
        mapped_alerts = _references(objective, "alert_ids", alert_ids, f"objective {objective_id}")
        for panel_id in mapped_panels:
            if objective_id not in panels[panel_id]["objective_ids"]:
                raise ContractError(f"objective {objective_id}: panel mapping is not bidirectional")
        for alert_id in mapped_alerts:
            if objective_id not in alerts[alert_id]["objective_ids"]:
                raise ContractError(f"objective {objective_id}: alert mapping is not bidirectional")

    for panel_id, panel in panels.items():
        for objective_id in panel["objective_ids"]:
            if panel_id not in objectives[objective_id]["panel_ids"]:
                raise ContractError(f"panel {panel_id}: objective mapping is not bidirectional")
    for alert_id, alert in alerts.items():
        for objective_id in alert["objective_ids"]:
            if alert_id not in objectives[objective_id]["alert_ids"]:
                raise ContractError(f"alert {alert_id}: objective mapping is not bidirectional")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    try:
        validate_contract(load_contract(args.root))
    except (ContractError, OSError, json.JSONDecodeError, KeyError) as error:
        print(f"monitoring contract invalid: {error}")
        return 1
    print("monitoring contract valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
