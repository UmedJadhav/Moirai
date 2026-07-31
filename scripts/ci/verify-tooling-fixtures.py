#!/usr/bin/env python3
"""Strictly validate checked-in load and benchmark tooling fixtures."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import re
import sys
from typing import Any


ROOT = pathlib.Path(__file__).resolve().parents[2]
LOAD_SCRIPT = ROOT / "scripts" / "load" / "run.py"
BENCHMARK_SCRIPT = ROOT / "scripts" / "benchmarks" / "benchmark_evidence.py"
SCENARIO_CATALOG = ROOT / "scripts" / "load" / "qualification-scenarios.json"


def load_module(name: str, path: pathlib.Path) -> Any:
    specification = importlib.util.spec_from_file_location(name, path)
    if specification is None or specification.loader is None:
        raise RuntimeError(f"cannot load {path.relative_to(ROOT)}")
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module


def strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number: {value}")


def verify_catalog(load: Any) -> None:
    contents = SCENARIO_CATALOG.read_text(encoding="utf-8")
    value = json.loads(
        contents,
        object_pairs_hook=strict_object,
        parse_constant=reject_constant,
    )
    canonical = json.dumps(value, ensure_ascii=False, indent=2) + "\n"
    if contents != canonical:
        raise RuntimeError("qualification scenario catalog is not canonical JSON")
    workloads = load.load_scenarios(SCENARIO_CATALOG, "qualification")
    names = tuple(item.name for item in workloads)
    if names != load.SCENARIOS:
        raise RuntimeError("qualification scenario catalog order or membership changed")


def verify_benchmark_targets(benchmark: Any) -> None:
    for package, target in sorted(benchmark.ALLOWED_CRITERION_TARGETS):
        prefix = "moirai-"
        if not package.startswith(prefix):
            raise RuntimeError(f"benchmark package is invalid: {package}")
        crate = ROOT / "crates" / package[len(prefix) :]
        source = crate / "benches" / f"{target}.rs"
        manifest = crate / "Cargo.toml"
        if not source.is_file() or not manifest.is_file():
            raise RuntimeError(f"benchmark target is missing: {package}/{target}")
        contents = manifest.read_text(encoding="utf-8")
        declarations = re.findall(
            r"\[\[bench\]\]\s*\nname\s*=\s*\"([^\"]+)\"",
            contents,
        )
        if target not in declarations:
            raise RuntimeError(f"benchmark manifest declaration is missing: {package}/{target}")


def main() -> int:
    load = load_module("moirai_load_harness", LOAD_SCRIPT)
    benchmark = load_module("moirai_benchmark_evidence", BENCHMARK_SCRIPT)
    verify_catalog(load)
    verify_benchmark_targets(benchmark)
    print("load and benchmark fixtures are canonical and strictly valid")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
