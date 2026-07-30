"""Deterministic mutation tests for the monitoring contract validator."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

MONITORING_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(MONITORING_ROOT))

from validate import ContractError, load_contract, validate_contract  # noqa: E402


class MonitoringContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.contract = load_contract(MONITORING_ROOT)

    def test_checked_in_contract_is_valid(self) -> None:
        validate_contract(self.contract)

    def test_unknown_signal_is_rejected(self) -> None:
        mutated = copy.deepcopy(self.contract)
        mutated["alerts"]["alerts"][0]["signal_ids"].append("metric.unknown")
        with self.assertRaisesRegex(ContractError, "unknown signal_ids"):
            validate_contract(mutated)

    def test_missing_mapping_is_rejected(self) -> None:
        mutated = copy.deepcopy(self.contract)
        mutated["objectives"]["objectives"][0]["panel_ids"] = []
        with self.assertRaisesRegex(ContractError, "panel_ids must be a non-empty list"):
            validate_contract(mutated)

    def test_duplicate_id_is_rejected(self) -> None:
        mutated = copy.deepcopy(self.contract)
        mutated["alerts"]["alerts"].append(copy.deepcopy(mutated["alerts"]["alerts"][0]))
        with self.assertRaisesRegex(ContractError, "duplicate id"):
            validate_contract(mutated)

    def test_dangling_runbook_is_rejected(self) -> None:
        mutated = copy.deepcopy(self.contract)
        mutated["alerts"]["alerts"][0]["runbook_id"] = "missing-runbook"
        with self.assertRaisesRegex(ContractError, "dangling runbook"):
            validate_contract(mutated)

    def test_incomplete_objective_coverage_is_rejected(self) -> None:
        mutated = copy.deepcopy(self.contract)
        mutated["objectives"]["objectives"].pop()
        with self.assertRaisesRegex(ContractError, "incomplete objective coverage"):
            validate_contract(mutated)

    def test_incomplete_native_signal_catalog_is_rejected(self) -> None:
        mutated = copy.deepcopy(self.contract)
        mutated["signals"]["signals"] = [
            signal
            for signal in mutated["signals"]["signals"]
            if signal["id"] != "metric.network.cancellations"
        ]
        with self.assertRaisesRegex(ContractError, "incomplete metric catalog"):
            validate_contract(mutated)

    def test_recall_panel_requires_sample_count(self) -> None:
        mutated = copy.deepcopy(self.contract)
        indexes = next(
            panel
            for panel in mutated["dashboards"]["panels"]
            if panel["id"] == "indexes"
        )
        indexes["signal_ids"].remove(
            "metric.index.approximate-search.recall-samples"
        )
        with self.assertRaisesRegex(ContractError, "recall value and sample count"):
            validate_contract(mutated)

    def test_incomplete_runbook_is_rejected(self) -> None:
        mutated = copy.deepcopy(self.contract)
        mutated["runbooks"]["runbooks"][0]["validation"] = []
        with self.assertRaisesRegex(ContractError, "incomplete validation"):
            validate_contract(mutated)


if __name__ == "__main__":
    unittest.main()
