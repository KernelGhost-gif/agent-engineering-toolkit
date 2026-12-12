from __future__ import annotations

import shlex
import sys
import tempfile
import unittest
from pathlib import Path

from agent_engineering_toolkit.deep_testing import run_differential
from agent_engineering_toolkit.store import StateStore


class DifferentialTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = StateStore(self.root)
        (self.root / "inputs.txt").write_bytes(b"alpha\nBeta\n123\n")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_equivalent_commands_match_the_corpus(self) -> None:
        command = shlex.join([
            sys.executable, "-c", "import sys; sys.stdout.write(sys.stdin.read().upper())"
        ])
        result = run_differential(self.store, "inputs.txt", command, command)
        self.assertEqual(result["cases_run"], 3)
        self.assertEqual(result["mismatch_count"], 0)
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(self.store.test_runs()[0]["result"], "PASS")

    def test_divergent_commands_preserve_untriaged_counterexamples(self) -> None:
        left = shlex.join([
            sys.executable, "-c", "import sys; sys.stdout.write(sys.stdin.read().upper())"
        ])
        right = shlex.join([
            sys.executable, "-c", "import sys; sys.stdout.write(sys.stdin.read().lower())"
        ])
        result = run_differential(self.store, "inputs.txt", left, right)
        self.assertEqual(result["cases_run"], 3)
        self.assertEqual(result["mismatch_count"], 2)
        self.assertEqual(len(result["counterexamples"]), 2)
        self.assertTrue(all(item["confirmed"] is False for item in self.store.findings()))
        self.assertEqual(self.store.test_runs()[0]["result"], "FAIL")
        for counterexample in result["counterexamples"]:
            self.assertTrue((self.root / counterexample["artifact"]).is_file())

    def test_matching_nonzero_exits_are_not_reported_as_pass(self) -> None:
        command = shlex.join([
            sys.executable, "-c", "import sys; sys.stderr.write('same failure'); raise SystemExit(4)"
        ])
        result = run_differential(self.store, "inputs.txt", command, command)
        self.assertEqual(result["mismatch_count"], 0)
        self.assertEqual(result["nonzero_child_runs"], 6)
        self.assertEqual(result["exit_code"], 1)
        self.assertEqual(self.store.test_runs()[0]["result"], "FAIL")

    def test_empty_corpus_is_not_recorded_as_a_success(self) -> None:
        (self.root / "empty.txt").write_bytes(b"")
        command = shlex.join([sys.executable, "-c", "pass"])
        with self.assertRaises(ValueError):
            run_differential(self.store, "empty.txt", command, command)
        self.assertEqual(self.store.test_runs(), [])


if __name__ == "__main__":
    unittest.main()
