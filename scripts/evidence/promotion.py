#!/usr/bin/env python3
"""Validate a supplied release decision and publish its canonical envelope."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import secrets
import stat
import sys
from typing import Any


SCHEMA_VERSION = 1
MAX_DECISION_BYTES = 2 * 1024 * 1024
MAX_APPROVAL_BYTES = 1024 * 1024
MAX_PROMOTION_BYTES = 4 * 1024 * 1024
MAX_CLOSURES = 256
MAX_GATES = 32
MAX_RISKS = 256
MAX_IDENTITIES = 64
MAX_REFERENCES = 256
MAX_STRING_BYTES = 16 * 1024
DIGEST_RE = re.compile(r"[0-9a-f]{64}")
RISK_ID_RE = re.compile(r"[A-Z][A-Z0-9]*(?:[.-][A-Z0-9]+)+")
IDENTITY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@+:/-]{0,255}")

GATE_WORK_ITEMS = {
    "supported_envelope": {"R0.1", "R0.2", "R0.3"},
    "whole_store_correctness": {"R1.1", "R1.2", "R1.3"},
    "durability_recovery_lifecycle": {
        "R2.1",
        "R2.2",
        "R2.3",
        "R2.4",
        "R2.5",
    },
    "concurrency_overload_endurance": {"R5.1", "R5.2", "R5.3"},
    "network_security": {"R3.1", "R3.2", "R3.3", "R3.4"},
    "observability_operations": {"R4.1", "R4.2", "R4.3"},
    "performance_capacity": {"R6.1", "R6.2"},
    "spatial_capability": {"R6.3"},
    "compatibility_platform": {"R0.3", "R2.5", "R3.2", "R7.1"},
    "supply_chain": {"R7.1", "R7.2"},
    "operator_documentation": {"R7.3", "R8.1"},
    "accepted_risks": {"R8.2"},
    "readiness_review": {"R8.2"},
}
REQUIRED_GATES = tuple(GATE_WORK_ITEMS)


def _load_evidence_module() -> Any:
    path = pathlib.Path(__file__).with_name("evidence.py")
    specification = importlib.util.spec_from_file_location(
        "moirai_release_evidence",
        path,
    )
    if specification is None or specification.loader is None:
        raise RuntimeError("cannot load release evidence validator")
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module


EVIDENCE = _load_evidence_module()


class PromotionError(ValueError):
    """A supplied decision cannot form trustworthy promotion evidence."""


class PromotionPublicationUncertain(PromotionError):
    """A complete envelope may exist, but durable publication is not confirmed."""


def _canonical_bytes(value: Any) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        + "\n"
    ).encode("utf-8")


def _decision_authorization_core(decision: dict[str, Any]) -> dict[str, Any]:
    """Return the complete decision payload without its approval-record digest."""
    return {
        key: value
        for key, value in decision.items()
        if key != "approval_record_sha256"
    }


def _decision_authorization_digest(decision: dict[str, Any]) -> str:
    return hashlib.sha256(
        _canonical_bytes(_decision_authorization_core(decision))
    ).hexdigest()


def _exact_object(value: Any, fields: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PromotionError(f"{label} must be an object")
    actual = set(value)
    if actual != fields:
        raise PromotionError(
            f"{label} fields differ: missing={sorted(fields - actual)}, "
            f"unknown={sorted(actual - fields)}"
        )
    return value


def _string(value: Any, label: str, maximum: int = MAX_STRING_BYTES) -> str:
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise PromotionError(f"{label} must be a non-empty string")
    if len(value.encode("utf-8")) > maximum:
        raise PromotionError(f"{label} exceeds {maximum} UTF-8 bytes")
    return value


def _digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or DIGEST_RE.fullmatch(value) is None:
        raise PromotionError(f"{label} must be a lowercase SHA-256 digest")
    return value


def _identity(value: Any, label: str) -> str:
    checked = _string(value, label, 256)
    if IDENTITY_RE.fullmatch(checked) is None:
        raise PromotionError(f"{label} is not a canonical identity")
    return checked


def _string_list(
    value: Any,
    label: str,
    maximum: int,
    *,
    allow_empty: bool = False,
) -> list[str]:
    if not isinstance(value, list) or len(value) > maximum:
        raise PromotionError(f"{label} must be a bounded array")
    if not allow_empty and not value:
        raise PromotionError(f"{label} must not be empty")
    checked = [
        _identity(item, f"{label}[{index}]")
        for index, item in enumerate(value)
    ]
    if len(set(checked)) != len(checked):
        raise PromotionError(f"{label} contains duplicates")
    return checked


def _utc(value: Any, label: str) -> dt.datetime:
    try:
        return EVIDENCE.validate_utc(value, label)
    except EVIDENCE.EvidenceError as error:
        raise PromotionError(str(error)) from error


def _now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _absolute_path(path: pathlib.Path, label: str) -> pathlib.Path:
    candidate = path if path.is_absolute() else pathlib.Path.cwd() / path
    if ".." in candidate.parts or "." in candidate.parts:
        raise PromotionError(f"{label} path must be lexically canonical")
    return candidate


def _open_directory_path(path: pathlib.Path, label: str) -> int:
    absolute = _absolute_path(path, label)
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        current = os.open(absolute.anchor or "/", flags)
    except OSError as error:
        raise PromotionError(f"cannot open {label} root") from error
    try:
        for component in absolute.parts[1:]:
            following = os.open(component, flags, dir_fd=current)
            os.close(current)
            current = following
        metadata = os.fstat(current)
        if not stat.S_ISDIR(metadata.st_mode):
            raise PromotionError(f"{label} must be a directory")
        return current
    except BaseException as error:
        try:
            os.close(current)
        except OSError:
            pass
        if isinstance(error, PromotionError):
            raise
        raise PromotionError(f"cannot traverse {label} without symbolic links") from error


def _open_regular_path(path: pathlib.Path, label: str) -> int:
    absolute = _absolute_path(path, label)
    if absolute.name in {"", ".", ".."}:
        raise PromotionError(f"{label} path is invalid")
    parent = _open_directory_path(absolute.parent, f"{label} parent")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(absolute.name, flags, dir_fd=parent)
    except OSError as error:
        raise PromotionError(f"cannot open {label} without symbolic links") from error
    finally:
        os.close(parent)
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise PromotionError(f"{label} must be a regular file")
    return descriptor


def _directory_snapshot(path: pathlib.Path, label: str) -> tuple[int, int]:
    descriptor = _open_directory_path(path, label)
    try:
        metadata = os.fstat(descriptor)
        return (metadata.st_dev, metadata.st_ino)
    finally:
        os.close(descriptor)


def _inspect_regular(
    path: pathlib.Path,
    maximum: int,
    label: str,
    *,
    capture: bool,
) -> tuple[bytes | None, str, tuple[int, int, int, int]]:
    descriptor = _open_regular_path(path, label)
    try:
        opened = os.fstat(descriptor)
        identity = (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns)
        if opened.st_size > maximum:
            raise PromotionError(f"{label} exceeds {maximum} bytes")
        chunks: list[bytes] | None = [] if capture else None
        hasher = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > maximum:
                raise PromotionError(f"{label} exceeds {maximum} bytes")
            hasher.update(chunk)
            if chunks is not None:
                chunks.append(chunk)
        after = os.fstat(descriptor)
        after_identity = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        if after_identity != identity:
            raise PromotionError(f"{label} changed while it was read")
        return (
            b"".join(chunks) if chunks is not None else None,
            hasher.hexdigest(),
            identity,
        )
    finally:
        os.close(descriptor)


def _same_snapshot(
    first: tuple[bytes | None, str, tuple[int, int, int, int]],
    second: tuple[bytes | None, str, tuple[int, int, int, int]],
    label: str,
) -> None:
    if first[1:] != second[1:]:
        raise PromotionError(f"{label} changed during validation")


def _read_canonical_json(
    path: pathlib.Path,
    maximum: int,
    label: str,
) -> tuple[Any, tuple[bytes | None, str, tuple[int, int, int, int]]]:
    snapshot = _inspect_regular(path, maximum, label, capture=True)
    data = snapshot[0]
    assert data is not None
    try:
        value = EVIDENCE.strict_json_loads(data, label)
    except (EVIDENCE.EvidenceError, UnicodeError, json.JSONDecodeError) as error:
        raise PromotionError(f"cannot decode {label}: {error}") from error
    if _canonical_bytes(value) != data:
        raise PromotionError(f"{label} is not canonical JSON")
    return value, snapshot


def _validated_bundle(
    args: argparse.Namespace,
    *,
    allow_test_catalog: bool,
) -> tuple[dict[str, Any], str, Any]:
    _directory_snapshot(pathlib.Path(args.repository), "repository")
    _directory_snapshot(pathlib.Path(args.evidence_root), "evidence root")
    _inspect_regular(
        pathlib.Path(args.readiness),
        EVIDENCE.MAX_JSON_BYTES,
        "readiness catalog",
        capture=False,
    )
    bundle = pathlib.Path(args.bundle)
    before = _inspect_regular(
        bundle,
        EVIDENCE.MAX_BUNDLE_BYTES,
        "qualification bundle",
        capture=False,
    )
    namespace = argparse.Namespace(
        repository=args.repository,
        artifact=args.artifact,
        readiness=args.readiness,
        evidence_root=args.evidence_root,
        bundle=args.bundle,
    )
    try:
        validator = (
            EVIDENCE._validate_for_test if allow_test_catalog else EVIDENCE.validate
        )
        manifest = validator(namespace)
    except (EVIDENCE.EvidenceError, OSError, UnicodeError, json.JSONDecodeError) as error:
        raise PromotionError(f"qualification bundle is invalid: {error}") from error
    after = _inspect_regular(
        bundle,
        EVIDENCE.MAX_BUNDLE_BYTES,
        "qualification bundle",
        capture=False,
    )
    _same_snapshot(before, after, "qualification bundle")
    return manifest, before[1], before


def _record_maps(manifest: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    work_items = {item["id"]: item for item in manifest["work_items"]}
    records = {record["work_item_id"]: record for record in manifest["evidence"]}
    return work_items, records


def _validate_bound_record(
    value: Any,
    label: str,
    manifest: dict[str, Any],
    records: dict[str, Any],
) -> None:
    reference = _exact_object(
        value,
        {
            "candidate_commit",
            "candidate_artifact_sha256",
            "work_item_id",
            "retained_output_sha256",
        },
        label,
    )
    if reference["candidate_commit"] != manifest["commit"]:
        raise PromotionError(f"{label} candidate commit differs from the bundle")
    if reference["candidate_artifact_sha256"] != manifest["artifact_sha256"]:
        raise PromotionError(f"{label} candidate artifact differs from the bundle")
    if reference["work_item_id"] != "R7.3":
        raise PromotionError(f"{label} must reference R7.3 evidence")
    record = records.get("R7.3")
    if record is None:
        raise PromotionError(f"{label} references missing R7.3 evidence")
    digest = _digest(
        reference["retained_output_sha256"],
        f"{label}.retained_output_sha256",
    )
    if digest != record["retained_output"]["sha256"]:
        raise PromotionError(f"{label} retained output digest differs from R7.3 evidence")


def _validate_rollback(
    value: Any,
    manifest: dict[str, Any],
    records: dict[str, Any],
) -> None:
    rollback = _exact_object(
        value,
        {
            "candidate_commit",
            "candidate_artifact_sha256",
            "target_artifact_sha256",
            "work_item_id",
            "retained_output_sha256",
        },
        "rollback",
    )
    common = {key: rollback[key] for key in rollback if key != "target_artifact_sha256"}
    _validate_bound_record(common, "rollback", manifest, records)
    _digest(rollback["target_artifact_sha256"], "rollback.target_artifact_sha256")


def validate_approval_record(
    raw: Any,
    manifest: dict[str, Any],
    bundle_digest: str,
    *,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Validate an externally authenticated human approval record."""
    record = _exact_object(
        raw,
        {
            "schema_version",
            "kind",
            "commit",
            "artifact_sha256",
            "environment",
            "qualification_bundle_sha256",
            "decision",
            "preparer",
            "approvers",
            "decided_at_utc",
            "decision_authorization_sha256",
            "authentication",
        },
        "human approval record",
    )
    if type(record["schema_version"]) is not int or record["schema_version"] != 1:
        raise PromotionError("unsupported human approval record schema_version")
    if record["kind"] != "moirai-authenticated-human-approval":
        raise PromotionError("unsupported human approval record kind")
    if record["commit"] != manifest["commit"]:
        raise PromotionError("human approval commit differs from the bundle")
    if record["artifact_sha256"] != manifest["artifact_sha256"]:
        raise PromotionError("human approval artifact differs from the bundle")
    if record["environment"] != manifest["environment"]:
        raise PromotionError("human approval environment differs from the bundle")
    if record["qualification_bundle_sha256"] != bundle_digest:
        raise PromotionError("human approval names a different qualification bundle")
    outcome = _string(record["decision"], "human approval decision", 32)
    if outcome not in {"approved", "rejected"}:
        raise PromotionError("human approval decision must be approved or rejected")
    preparer = _identity(record["preparer"], "human approval preparer")
    approvers = _string_list(
        record["approvers"],
        "human approval approvers",
        MAX_IDENTITIES,
    )
    if preparer in approvers:
        raise PromotionError("human approval preparer must not be an approver")
    _digest(
        record["decision_authorization_sha256"],
        "human approval decision_authorization_sha256",
    )
    decided_at = _utc(record["decided_at_utc"], "human approval decided_at_utc")
    current = now or _now_utc()
    if decided_at > current:
        raise PromotionError("human approval decision time is in the future")
    authentication = _exact_object(
        record["authentication"],
        {"method", "reference", "verifier", "verified_at_utc"},
        "human approval authentication",
    )
    _string(authentication["method"], "human approval authentication.method", 256)
    _string(
        authentication["reference"],
        "human approval authentication.reference",
    )
    _identity(
        authentication["verifier"],
        "human approval authentication.verifier",
    )
    verified_at = _utc(
        authentication["verified_at_utc"],
        "human approval authentication.verified_at_utc",
    )
    if verified_at < decided_at or verified_at > current:
        raise PromotionError(
            "human approval authentication time must follow the decision and not be future"
        )
    return record


def validate_decision(
    raw: Any,
    manifest: dict[str, Any],
    bundle_digest: str,
    approval_record: dict[str, Any],
    approval_digest: str,
    rollback_artifact_digest: str,
    *,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Validate one supplied human decision without creating an approval."""
    decision = _exact_object(
        raw,
        {
            "schema_version",
            "kind",
            "promotion_item_id",
            "commit",
            "artifact_sha256",
            "environment",
            "qualification_bundle_sha256",
            "approval_record_sha256",
            "decision",
            "preparer",
            "approvers",
            "decided_at_utc",
            "closures",
            "gates",
            "accepted_risks",
            "deployment",
            "rollback",
        },
        "promotion decision",
    )
    if (
        type(decision["schema_version"]) is not int
        or decision["schema_version"] != SCHEMA_VERSION
    ):
        raise PromotionError("unsupported promotion decision schema_version")
    if decision["kind"] != "moirai-promotion-decision":
        raise PromotionError("unsupported promotion decision kind")
    if decision["promotion_item_id"] != manifest["promotion_item_id"]:
        raise PromotionError("promotion item differs from the qualification bundle")
    if decision["commit"] != manifest["commit"]:
        raise PromotionError("promotion commit differs from the qualification bundle")
    if decision["artifact_sha256"] != manifest["artifact_sha256"]:
        raise PromotionError("promotion artifact differs from the qualification bundle")
    if decision["environment"] != manifest["environment"]:
        raise PromotionError("promotion environment differs from the qualification bundle")
    if decision["qualification_bundle_sha256"] != bundle_digest:
        raise PromotionError("promotion decision names a different qualification bundle")
    if decision["approval_record_sha256"] != approval_digest:
        raise PromotionError("promotion decision names a different human approval record")
    if (
        approval_record["decision_authorization_sha256"]
        != _decision_authorization_digest(decision)
    ):
        raise PromotionError(
            "promotion decision differs from the authorized decision payload"
        )

    outcome = _string(decision["decision"], "decision", 32)
    if outcome not in {"approved", "rejected"}:
        raise PromotionError("decision must be approved or rejected")
    preparer = _identity(decision["preparer"], "preparer")
    approvers = _string_list(decision["approvers"], "approvers", MAX_IDENTITIES)
    if preparer in approvers:
        raise PromotionError("preparer must not be an approver")
    decided_at = _utc(decision["decided_at_utc"], "decided_at_utc")
    current = now or _now_utc()
    if current.tzinfo != dt.timezone.utc:
        raise PromotionError("validation clock must be UTC")
    if decided_at > current:
        raise PromotionError("promotion decision time is in the future")
    if (
        approval_record["decision"] != outcome
        or approval_record["preparer"] != preparer
        or approval_record["approvers"] != approvers
        or approval_record["decided_at_utc"] != decision["decided_at_utc"]
    ):
        raise PromotionError("promotion decision differs from human approval record")

    risks_raw = decision["accepted_risks"]
    if not isinstance(risks_raw, list) or len(risks_raw) > MAX_RISKS:
        raise PromotionError("accepted_risks must be a bounded array")
    risks: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(risks_raw):
        risk = _exact_object(
            item,
            {"id", "owner", "impact", "mitigation", "approver", "expires_at_utc"},
            f"accepted_risks[{index}]",
        )
        identifier = _string(risk["id"], f"accepted_risks[{index}].id", 128)
        if RISK_ID_RE.fullmatch(identifier) is None:
            raise PromotionError(f"accepted_risks[{index}].id is invalid")
        if identifier in risks:
            raise PromotionError(f"duplicate accepted risk: {identifier}")
        _identity(risk["owner"], f"accepted_risks[{index}].owner")
        _string(risk["impact"], f"accepted_risks[{index}].impact")
        _string(risk["mitigation"], f"accepted_risks[{index}].mitigation")
        risk_approver = _identity(
            risk["approver"],
            f"accepted_risks[{index}].approver",
        )
        if risk_approver not in approvers:
            raise PromotionError(
                f"accepted risk {identifier} has an unrecognized approver"
            )
        expires = _utc(risk["expires_at_utc"], f"accepted_risks[{index}].expires_at_utc")
        if expires <= decided_at or expires <= current:
            raise PromotionError(
                f"accepted risk {identifier} is expired or lacks a future expiry"
            )
        risks[identifier] = risk

    work_items, records = _record_maps(manifest)
    promotion_item_id = manifest["promotion_item_id"]
    expected_closures = set(work_items) - {promotion_item_id}
    closures_raw = decision["closures"]
    if (
        not isinstance(closures_raw, list)
        or not closures_raw
        or len(closures_raw) > MAX_CLOSURES
    ):
        raise PromotionError("closures must be a non-empty bounded array")
    closures: dict[str, dict[str, Any]] = {}
    referenced_risks: set[str] = set()
    for index, item in enumerate(closures_raw):
        closure = _exact_object(
            item,
            {
                "work_item_id",
                "disposition",
                "owner",
                "reviewer",
                "closed_at_utc",
                "result",
                "evidence_record_sha256",
                "accepted_risk_ids",
                "exclusion",
            },
            f"closures[{index}]",
        )
        identifier = _string(
            closure["work_item_id"],
            f"closures[{index}].work_item_id",
            128,
        )
        if identifier in closures:
            raise PromotionError(f"duplicate closure: {identifier}")
        if identifier not in expected_closures:
            raise PromotionError(
                f"closure references unknown qualification item: {identifier}"
            )
        disposition = _string(
            closure["disposition"],
            f"closures[{index}].disposition",
            32,
        )
        if disposition not in {"qualified", "excluded", "open"}:
            raise PromotionError(f"closure {identifier} has an unknown disposition")
        _identity(closure["owner"], f"closures[{index}].owner")
        _identity(closure["reviewer"], f"closures[{index}].reviewer")
        closed_at = _utc(closure["closed_at_utc"], f"closures[{index}].closed_at_utc")
        if closed_at > decided_at:
            raise PromotionError(f"closure {identifier} closes after the decision")
        result = _string(closure["result"], f"closures[{index}].result", 32)
        if result not in EVIDENCE.RESULTS:
            raise PromotionError(f"closure {identifier} has an unknown result")
        record = records.get(identifier)
        if record is None:
            raise PromotionError(f"closure {identifier} lacks qualification evidence")
        record_digest = hashlib.sha256(_canonical_bytes(record)).hexdigest()
        if _digest(
            closure["evidence_record_sha256"],
            f"closures[{index}].evidence_record_sha256",
        ) != record_digest:
            raise PromotionError(f"closure {identifier} evidence record digest differs")
        if result != record["result"]:
            raise PromotionError(f"closure {identifier} result differs from its evidence")
        qualification_finished = _utc(
            record["finished_at_utc"],
            f"closures[{index}].qualification_finished_at_utc",
        )
        if qualification_finished > closed_at:
            raise PromotionError(
                f"closure {identifier} closes before qualification finished"
            )
        risk_ids = _string_list(
            closure["accepted_risk_ids"],
            f"closures[{index}].accepted_risk_ids",
            MAX_REFERENCES,
            allow_empty=True,
        )
        referenced_risks.update(risk_ids)
        exclusion = closure["exclusion"]
        if disposition == "excluded":
            if work_items[identifier]["status"] != "decision_required":
                raise PromotionError(
                    f"closure {identifier} is not eligible for exclusion"
                )
            if not risk_ids:
                raise PromotionError(
                    f"closure {identifier} exclusion must reference an accepted risk"
                )
            checked_exclusion = _exact_object(
                exclusion,
                {"reference", "sha256", "approver"},
                f"closures[{index}].exclusion",
            )
            _string(
                checked_exclusion["reference"],
                f"closures[{index}].exclusion.reference",
            )
            exclusion_digest = _digest(
                checked_exclusion["sha256"],
                f"closures[{index}].exclusion.sha256",
            )
            if exclusion_digest != record["retained_output"]["sha256"]:
                raise PromotionError(
                    f"closure {identifier} exclusion digest differs from its evidence"
                )
            exclusion_approver = _identity(
                checked_exclusion["approver"],
                f"closures[{index}].exclusion.approver",
            )
            if exclusion_approver not in approvers:
                raise PromotionError(f"closure {identifier} exclusion is not approved")
        elif exclusion is not None:
            raise PromotionError(f"closure {identifier} has an unexpected exclusion")
        if outcome == "approved":
            if disposition not in {"qualified", "excluded"}:
                raise PromotionError(f"approved decision has open closure: {identifier}")
            if result != "passed" or record["result"] != "passed":
                raise PromotionError(
                    "approved decision relies on non-passing evidence: "
                    f"{identifier}"
                )
        closures[identifier] = closure
    missing_closures = sorted(expected_closures - set(closures))
    if missing_closures:
        raise PromotionError(f"qualification items lack closures: {missing_closures}")

    gates_raw = decision["gates"]
    if not isinstance(gates_raw, list) or len(gates_raw) > MAX_GATES:
        raise PromotionError("gates must be a bounded array")
    gates: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(gates_raw):
        gate = _exact_object(
            item,
            {
                "id",
                "result",
                "evidence_work_item_ids",
                "reviewer",
                "accepted_risk_ids",
            },
            f"gates[{index}]",
        )
        identifier = _string(gate["id"], f"gates[{index}].id", 128)
        if identifier in gates:
            raise PromotionError(f"duplicate gate: {identifier}")
        if identifier not in REQUIRED_GATES:
            raise PromotionError(f"unknown gate: {identifier}")
        result = _string(gate["result"], f"gates[{index}].result", 32)
        if result not in EVIDENCE.RESULTS:
            raise PromotionError(f"gate {identifier} has an unknown result")
        evidence_ids = _string_list(
            gate["evidence_work_item_ids"],
            f"gates[{index}].evidence_work_item_ids",
            MAX_REFERENCES,
        )
        unknown_evidence = sorted(set(evidence_ids) - set(closures))
        if unknown_evidence:
            raise PromotionError(
                f"gate {identifier} references unknown closures: {unknown_evidence}"
            )
        expected_evidence = GATE_WORK_ITEMS[identifier]
        if set(evidence_ids) != expected_evidence:
            raise PromotionError(
                f"gate {identifier} evidence mapping differs from the authoritative mapping"
            )
        _identity(gate["reviewer"], f"gates[{index}].reviewer")
        risk_ids = _string_list(
            gate["accepted_risk_ids"],
            f"gates[{index}].accepted_risk_ids",
            MAX_REFERENCES,
            allow_empty=True,
        )
        referenced_risks.update(risk_ids)
        if outcome == "approved":
            if result != "passed":
                raise PromotionError(
                    f"approved decision has a non-passing gate: {identifier}"
                )
            for evidence_id in evidence_ids:
                if closures[evidence_id]["result"] != "passed":
                    raise PromotionError(f"gate {identifier} relies on non-passing evidence")
        gates[identifier] = gate
    missing_gates = sorted(set(REQUIRED_GATES) - set(gates))
    if missing_gates:
        raise PromotionError(f"release gates lack decisions: {missing_gates}")

    unknown_risks = sorted(referenced_risks - set(risks))
    if unknown_risks:
        raise PromotionError(
            f"decision references unknown accepted risks: {unknown_risks}"
        )
    unreferenced_risks = sorted(set(risks) - referenced_risks)
    if unreferenced_risks:
        raise PromotionError(
            "accepted risks are not tied to a closure or gate: "
            f"{unreferenced_risks}"
        )

    _validate_bound_record(decision["deployment"], "deployment", manifest, records)
    _validate_rollback(decision["rollback"], manifest, records)
    if decision["rollback"]["target_artifact_sha256"] != rollback_artifact_digest:
        raise PromotionError("rollback target digest differs from supplied rollback artifact")
    return decision


def _parent_identity(path: pathlib.Path) -> tuple[int, int]:
    return _directory_snapshot(path, "promotion output parent")


def _authorize_output(path: pathlib.Path) -> tuple[int, tuple[int, int]]:
    if path.name in {"", ".", ".."}:
        raise PromotionError("promotion output name is invalid")
    parent_descriptor = _open_directory_path(path.parent, "promotion output parent")
    try:
        opened = os.fstat(parent_descriptor)
        identity = (opened.st_dev, opened.st_ino)
        if not stat.S_ISDIR(opened.st_mode) or _parent_identity(path.parent) != identity:
            raise PromotionError("promotion output parent changed during authorization")
        try:
            os.stat(path.name, dir_fd=parent_descriptor, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise PromotionError("promotion output already exists")
        return parent_descriptor, identity
    except BaseException:
        os.close(parent_descriptor)
        raise


def _verify_published_promotion(
    name: str,
    parent_descriptor: int,
    expected_identity: tuple[int, int],
    expected_size: int,
    expected_digest: str,
) -> None:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(name, flags, dir_fd=parent_descriptor)
    except OSError as error:
        raise PromotionError("published promotion output cannot be reopened") from error
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or (metadata.st_dev, metadata.st_ino) != expected_identity
            or metadata.st_size != expected_size
        ):
            raise PromotionError("published promotion output identity changed")
        hasher = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, expected_size + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > expected_size:
                raise PromotionError("published promotion output size changed")
            hasher.update(chunk)
        if total != expected_size or hasher.hexdigest() != expected_digest:
            raise PromotionError("published promotion output content changed")
    finally:
        os.close(descriptor)


def _publish_authorized(
    path: pathlib.Path,
    data: bytes,
    parent_descriptor: int,
    parent_identity: tuple[int, int],
) -> tuple[tuple[int, int], int, str]:
    temporary_name: str | None = None
    published = False
    published_identity: tuple[int, int] | None = None
    expected_digest = hashlib.sha256(data).hexdigest()
    descriptor = -1
    try:
        opened = os.fstat(parent_descriptor)
        if (
            not stat.S_ISDIR(opened.st_mode)
            or (opened.st_dev, opened.st_ino) != parent_identity
            or _parent_identity(path.parent) != parent_identity
        ):
            raise PromotionError("promotion output parent changed after authorization")
        for _attempt in range(32):
            candidate = f".{path.name}.tmp-{secrets.token_hex(12)}"
            try:
                descriptor = os.open(
                    candidate,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | getattr(os, "O_CLOEXEC", 0)
                    | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                    dir_fd=parent_descriptor,
                )
                temporary_name = candidate
                break
            except FileExistsError:
                continue
        else:
            raise PromotionError("cannot allocate promotion output temporary file")
        offset = 0
        while offset < len(data):
            written = os.write(descriptor, data[offset:])
            if written == 0:
                raise PromotionError("promotion output write made no progress")
            offset += written
        os.fsync(descriptor)
        os.fchmod(descriptor, 0o400)
        os.fsync(descriptor)
        metadata = os.fstat(descriptor)
        published_identity = (metadata.st_dev, metadata.st_ino)
        os.close(descriptor)
        descriptor = -1
        os.link(
            temporary_name,
            path.name,
            src_dir_fd=parent_descriptor,
            dst_dir_fd=parent_descriptor,
            follow_symlinks=False,
        )
        published = True
        _verify_published_promotion(
            path.name,
            parent_descriptor,
            published_identity,
            len(data),
            expected_digest,
        )
        os.unlink(temporary_name, dir_fd=parent_descriptor)
        temporary_name = None
        try:
            os.fsync(parent_descriptor)
            if _parent_identity(path.parent) != parent_identity:
                raise OSError("promotion output parent identity changed")
            _verify_published_promotion(
                path.name,
                parent_descriptor,
                published_identity,
                len(data),
                expected_digest,
            )
        except (OSError, PromotionError) as error:
            raise PromotionPublicationUncertain(
                "promotion output publication is uncertain"
            ) from error
        return published_identity, len(data), expected_digest
    except FileExistsError as error:
        raise PromotionError("promotion output already exists") from error
    except OSError as error:
        if published:
            raise PromotionPublicationUncertain(
                "promotion output publication is uncertain"
            ) from error
        raise PromotionError("promotion output publication failed") from error
    except PromotionError as error:
        if published:
            raise PromotionPublicationUncertain(
                "promotion output publication is uncertain"
            ) from error
        raise
    finally:
        if descriptor >= 0:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if temporary_name is not None:
            try:
                os.unlink(temporary_name, dir_fd=parent_descriptor)
            except FileNotFoundError:
                pass
            except OSError as error:
                if published:
                    raise PromotionPublicationUncertain(
                        "promotion output publication is uncertain and temporary cleanup failed"
                    ) from error
                raise PromotionError("promotion output temporary cleanup failed") from error


def _publish(
    path: pathlib.Path,
    data: bytes,
) -> tuple[tuple[int, int], int, str]:
    parent_descriptor, identity = _authorize_output(path)
    try:
        return _publish_authorized(path, data, parent_descriptor, identity)
    finally:
        try:
            os.close(parent_descriptor)
        except OSError as error:
            raise PromotionPublicationUncertain(
                "promotion output publication is uncertain: cannot close output parent"
            ) from error


def _recheck_published_output(
    path: pathlib.Path,
    publication: tuple[tuple[int, int], int, str],
) -> None:
    expected_identity, expected_size, expected_digest = publication
    snapshot = _inspect_regular(
        path,
        MAX_PROMOTION_BYTES,
        "promotion envelope",
        capture=False,
    )
    identity = snapshot[2]
    if (
        identity[:2] != expected_identity
        or identity[2] != expected_size
        or snapshot[1] != expected_digest
    ):
        raise PromotionError("published promotion output changed after publication")


def _load_bound_inputs(
    args: argparse.Namespace,
    *,
    allow_test_catalog: bool,
) -> dict[str, Any]:
    repository_identity = _directory_snapshot(
        pathlib.Path(args.repository),
        "repository",
    )
    evidence_root_identity = _directory_snapshot(
        pathlib.Path(args.evidence_root),
        "evidence root",
    )
    readiness_snapshot = _inspect_regular(
        pathlib.Path(args.readiness),
        EVIDENCE.MAX_JSON_BYTES,
        "readiness catalog",
        capture=False,
    )
    artifact_snapshot = _inspect_regular(
        pathlib.Path(args.artifact),
        EVIDENCE.MAX_ARTIFACT_BYTES,
        "release artifact",
        capture=False,
    )
    rollback_snapshot = _inspect_regular(
        pathlib.Path(args.rollback_artifact),
        EVIDENCE.MAX_ARTIFACT_BYTES,
        "rollback artifact",
        capture=False,
    )
    if rollback_snapshot[2][:2] == artifact_snapshot[2][:2]:
        raise PromotionError("rollback artifact must be retained independently")
    if rollback_snapshot[1] == artifact_snapshot[1]:
        raise PromotionError("rollback artifact must differ from the release candidate")
    manifest, bundle_digest, bundle_snapshot = _validated_bundle(
        args,
        allow_test_catalog=allow_test_catalog,
    )
    if artifact_snapshot[1] != manifest["artifact_sha256"]:
        raise PromotionError("release artifact digest differs from qualification bundle")
    approval_record, approval_snapshot = _read_canonical_json(
        pathlib.Path(args.approval_record),
        MAX_APPROVAL_BYTES,
        "human approval record",
    )
    approval_digest = approval_snapshot[1]
    validated_approval = validate_approval_record(
        approval_record,
        manifest,
        bundle_digest,
    )
    return {
        "manifest": manifest,
        "bundle_digest": bundle_digest,
        "bundle_snapshot": bundle_snapshot,
        "readiness_snapshot": readiness_snapshot,
        "artifact_snapshot": artifact_snapshot,
        "rollback_snapshot": rollback_snapshot,
        "approval_record": validated_approval,
        "approval_digest": approval_digest,
        "approval_snapshot": approval_snapshot,
        "repository_identity": repository_identity,
        "evidence_root_identity": evidence_root_identity,
    }


def _recheck_bound_inputs(
    args: argparse.Namespace,
    state: dict[str, Any],
    *,
    allow_test_catalog: bool,
) -> None:
    manifest, bundle_digest, bundle_snapshot = _validated_bundle(
        args,
        allow_test_catalog=allow_test_catalog,
    )
    if manifest != state["manifest"] or bundle_digest != state["bundle_digest"]:
        raise PromotionError("qualification bundle changed during promotion validation")
    _same_snapshot(state["bundle_snapshot"], bundle_snapshot, "qualification bundle")
    _same_snapshot(
        state["readiness_snapshot"],
        _inspect_regular(
            pathlib.Path(args.readiness),
            EVIDENCE.MAX_JSON_BYTES,
            "readiness catalog",
            capture=False,
        ),
        "readiness catalog",
    )
    _same_snapshot(
        state["artifact_snapshot"],
        _inspect_regular(
            pathlib.Path(args.artifact),
            EVIDENCE.MAX_ARTIFACT_BYTES,
            "release artifact",
            capture=False,
        ),
        "release artifact",
    )
    _same_snapshot(
        state["rollback_snapshot"],
        _inspect_regular(
            pathlib.Path(args.rollback_artifact),
            EVIDENCE.MAX_ARTIFACT_BYTES,
            "rollback artifact",
            capture=False,
        ),
        "rollback artifact",
    )
    approval_record, approval_snapshot = _read_canonical_json(
        pathlib.Path(args.approval_record),
        MAX_APPROVAL_BYTES,
        "human approval record",
    )
    if approval_record != state["approval_record"]:
        raise PromotionError("human approval record changed during validation")
    _same_snapshot(
        state["approval_snapshot"],
        approval_snapshot,
        "human approval record",
    )
    if (
        _directory_snapshot(pathlib.Path(args.repository), "repository")
        != state["repository_identity"]
    ):
        raise PromotionError("repository directory changed during promotion validation")
    if (
        _directory_snapshot(pathlib.Path(args.evidence_root), "evidence root")
        != state["evidence_root_identity"]
    ):
        raise PromotionError("evidence root changed during promotion validation")
    if EVIDENCE.git_state(pathlib.Path(args.repository)) != manifest["commit"]:
        raise PromotionError("repository changed during promotion validation")


def _generate(
    args: argparse.Namespace,
    *,
    allow_test_catalog: bool,
) -> dict[str, Any]:
    state = _load_bound_inputs(args, allow_test_catalog=allow_test_catalog)
    manifest = state["manifest"]
    bundle_digest = state["bundle_digest"]
    decision, decision_snapshot = _read_canonical_json(
        pathlib.Path(args.decision),
        MAX_DECISION_BYTES,
        "promotion decision",
    )
    validated = validate_decision(
        decision,
        manifest,
        bundle_digest,
        state["approval_record"],
        state["approval_digest"],
        state["rollback_snapshot"][1],
    )
    _same_snapshot(
        decision_snapshot,
        _inspect_regular(
            pathlib.Path(args.decision),
            MAX_DECISION_BYTES,
            "promotion decision",
            capture=False,
        ),
        "promotion decision",
    )
    _recheck_bound_inputs(args, state, allow_test_catalog=allow_test_catalog)
    decision_data = _canonical_bytes(validated)
    envelope = {
        "schema_version": SCHEMA_VERSION,
        "kind": "moirai-promotion-envelope",
        "qualification_bundle_sha256": bundle_digest,
        "approval_record_sha256": state["approval_digest"],
        "decision_sha256": hashlib.sha256(decision_data).hexdigest(),
        "decision": validated,
    }
    encoded = _canonical_bytes(envelope)
    if len(encoded) > MAX_PROMOTION_BYTES:
        raise PromotionError(f"promotion envelope exceeds {MAX_PROMOTION_BYTES} bytes")
    output = pathlib.Path(args.output)
    publication = _publish(output, encoded)
    try:
        _same_snapshot(
            decision_snapshot,
            _inspect_regular(
                pathlib.Path(args.decision),
                MAX_DECISION_BYTES,
                "promotion decision",
                capture=False,
            ),
            "promotion decision",
        )
        _recheck_bound_inputs(args, state, allow_test_catalog=allow_test_catalog)
        _recheck_published_output(output, publication)
    except (PromotionError, EVIDENCE.EvidenceError, OSError) as error:
        raise PromotionPublicationUncertain(
            "promotion output publication is uncertain because a bound input changed"
        ) from error
    return validated


def generate(args: argparse.Namespace) -> dict[str, Any]:
    return _generate(args, allow_test_catalog=False)


def _generate_for_test(args: argparse.Namespace) -> dict[str, Any]:
    """Generate with synthetic qualification inputs for isolated unit tests."""
    return _generate(args, allow_test_catalog=True)


def _validate(
    args: argparse.Namespace,
    *,
    allow_test_catalog: bool,
) -> dict[str, Any]:
    envelope_raw, promotion_snapshot = _read_canonical_json(
        pathlib.Path(args.promotion),
        MAX_PROMOTION_BYTES,
        "promotion envelope",
    )
    envelope = _exact_object(
        envelope_raw,
        {
            "schema_version",
            "kind",
            "qualification_bundle_sha256",
            "approval_record_sha256",
            "decision_sha256",
            "decision",
        },
        "promotion envelope",
    )
    if (
        type(envelope["schema_version"]) is not int
        or envelope["schema_version"] != SCHEMA_VERSION
    ):
        raise PromotionError("unsupported promotion envelope schema_version")
    if envelope["kind"] != "moirai-promotion-envelope":
        raise PromotionError("unsupported promotion envelope kind")
    state = _load_bound_inputs(args, allow_test_catalog=allow_test_catalog)
    manifest = state["manifest"]
    bundle_digest = state["bundle_digest"]
    if _digest(
        envelope["qualification_bundle_sha256"],
        "promotion envelope qualification_bundle_sha256",
    ) != bundle_digest:
        raise PromotionError("promotion envelope names a different qualification bundle")
    if _digest(
        envelope["approval_record_sha256"],
        "promotion envelope approval_record_sha256",
    ) != state["approval_digest"]:
        raise PromotionError("promotion envelope names a different human approval record")
    decision_data = _canonical_bytes(envelope["decision"])
    if _digest(
        envelope["decision_sha256"],
        "promotion envelope decision_sha256",
    ) != hashlib.sha256(decision_data).hexdigest():
        raise PromotionError("promotion decision digest mismatch")
    decision = validate_decision(
        envelope["decision"],
        manifest,
        bundle_digest,
        state["approval_record"],
        state["approval_digest"],
        state["rollback_snapshot"][1],
    )
    _same_snapshot(
        promotion_snapshot,
        _inspect_regular(
            pathlib.Path(args.promotion),
            MAX_PROMOTION_BYTES,
            "promotion envelope",
            capture=False,
        ),
        "promotion envelope",
    )
    _recheck_bound_inputs(args, state, allow_test_catalog=allow_test_catalog)
    _same_snapshot(
        promotion_snapshot,
        _inspect_regular(
            pathlib.Path(args.promotion),
            MAX_PROMOTION_BYTES,
            "promotion envelope",
            capture=False,
        ),
        "promotion envelope",
    )
    return decision


def validate(args: argparse.Namespace) -> dict[str, Any]:
    return _validate(args, allow_test_catalog=False)


def _validate_for_test(args: argparse.Namespace) -> dict[str, Any]:
    """Validate with synthetic qualification inputs for isolated unit tests."""
    return _validate(args, allow_test_catalog=True)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    commands = result.add_subparsers(dest="command", required=True)
    for name in ("generate", "validate"):
        command = commands.add_parser(name)
        command.add_argument("--repository", required=True)
        command.add_argument("--artifact", required=True)
        command.add_argument("--readiness", required=True)
        command.add_argument("--evidence-root", required=True)
        command.add_argument("--bundle", required=True)
        command.add_argument("--approval-record", required=True)
        command.add_argument("--rollback-artifact", required=True)
        if name == "generate":
            command.add_argument("--decision", required=True)
            command.add_argument("--output", required=True)
        else:
            command.add_argument("--promotion", required=True)
    return result


def main() -> int:
    args = parser().parse_args()
    try:
        decision = generate(args) if args.command == "generate" else validate(args)
    except (
        PromotionError,
        EVIDENCE.EvidenceError,
        OSError,
        UnicodeError,
        json.JSONDecodeError,
        RecursionError,
        ValueError,
    ) as error:
        print(
            json.dumps({"valid": False, "error": str(error)}, sort_keys=True),
            file=sys.stderr,
        )
        return 2
    print(
        json.dumps(
            {
                "valid": True,
                "decision": decision["decision"],
                "commit": decision["commit"],
                "promotion_item_id": decision["promotion_item_id"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
