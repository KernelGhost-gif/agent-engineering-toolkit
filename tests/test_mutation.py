from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

from agent_engineering_toolkit.cli import build_parser
from agent_engineering_toolkit.mutation import run_mutation
from agent_engineering_toolkit.store import StateStore


class MutationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source = self.root / "calculator.py"
        self.source.write_text(
            "def add(left, right):\n    return left + right\n",
            encoding="utf-8",
        )
        self.store = StateStore(self.root)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_assertion_kills_operator_mutation_in_copy(self) -> None:
        result = run_mutation(
            self.store,
            ["calculator.py"],
            [
                sys.executable,
                "-c",
                "import calculator; assert calculator.add(2, 3) == 5",
            ],
            max_mutants=1,
            timeout_seconds=10,
        )
        self.assertTrue(result["baseline_passed"])
        self.assertEqual(result["mutants_executed"], 1)
        self.assertEqual(result["killed"], 1)
        self.assertEqual(result["survived"], 0)
        self.assertEqual(result["mutation_score_percent"], 100.0)
        self.assertEqual(result["mutants"][0]["status"], "KILLED")
        self.assertEqual(len(self.store.test_runs()), 2)
        self.assertTrue((self.root / result["mutants"][0]["patch"]).is_file())
        self.assertEqual(
            self.source.read_text(encoding="utf-8"),
            "def add(left, right):\n    return left + right\n",
        )

    def test_unasserted_mutation_survives_and_is_untriaged(self) -> None:
        result = run_mutation(
            self.store,
            ["calculator.py"],
            [sys.executable, "-c", "import calculator"],
            max_mutants=1,
            timeout_seconds=10,
        )
        self.assertTrue(result["baseline_passed"])
        self.assertEqual(result["survived"], 1)
        self.assertEqual(result["mutation_score_percent"], 0.0)
        self.assertEqual(result["mutants"][0]["status"], "SURVIVED")
        findings = self.store.findings()
        self.assertEqual(len(findings), 1)
        self.assertFalse(findings[0]["confirmed"])

    def test_baseline_failure_prevents_a_score(self) -> None:
        result = run_mutation(
            self.store,
            ["calculator.py"],
            [sys.executable, "-c", "raise SystemExit(3)"],
            max_mutants=1,
            timeout_seconds=10,
        )
        self.assertFalse(result["baseline_passed"])
        self.assertEqual(result["mutants_executed"], 0)
        self.assertIsNone(result["mutation_score_percent"])
        self.assertEqual(len(self.store.test_runs()), 1)

    def test_total_duration_budget_stops_additional_mutants(self) -> None:
        result = run_mutation(
            self.store,
            ["calculator.py"],
            [
                sys.executable, "-c",
                "import time; time.sleep(0.65); import calculator; assert calculator.add(1, 2) == 3",
            ],
            max_mutants=1,
            timeout_seconds=3,
            max_total_duration_seconds=1,
        )
        self.assertTrue(result["baseline_passed"])
        self.assertTrue(result["budget_exhausted"])
        self.assertEqual(result["mutants_executed"], 0)
        self.assertEqual(result["mutants_not_executed"], 1)
        self.assertIsNone(result["mutation_score_percent"])

    def test_cli_exposes_mutation_command_and_total_budget(self) -> None:
        args = build_parser().parse_args([
            "--root", str(self.root),
            "mutation", "run",
            "--source", "calculator.py",
            "--test-command", "python -m unittest",
            "--max-duration", "120",
        ])
        self.assertEqual(args.command, "mutation")
        self.assertEqual(args.sources, ["calculator.py"])
        self.assertEqual(args.max_duration, 120)

    def test_paths_outside_repository_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            run_mutation(
                self.store,
                ["../outside.py"],
                [sys.executable, "-c", "pass"],
                max_mutants=1,
            )


if __name__ == "__main__":
    unittest.main()
