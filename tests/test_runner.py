from __future__ import annotations

import sys
import unittest
from pathlib import Path

from agent_engineering_toolkit.runner import run_command


class RunnerTests(unittest.TestCase):
    def test_records_real_success_and_output(self) -> None:
        result = run_command(
            [sys.executable, "-c", "print('runner-ok')"],
            Path.cwd(),
            timeout_seconds=5,
        )
        self.assertEqual(result["exit_code"], 0)
        self.assertFalse(result["timed_out"])
        self.assertIn("runner-ok", result["stdout"])

    def test_records_nonzero_exit(self) -> None:
        result = run_command(
            [sys.executable, "-c", "raise SystemExit(7)"],
            Path.cwd(),
            timeout_seconds=5,
        )
        self.assertEqual(result["exit_code"], 7)
        self.assertFalse(result["timed_out"])

    def test_timeout_is_not_a_pass(self) -> None:
        result = run_command(
            [sys.executable, "-c", "import time; time.sleep(3)"],
            Path.cwd(),
            timeout_seconds=1,
        )
        self.assertTrue(result["timed_out"])
        self.assertIsNotNone(result["exit_code"])
        self.assertIn("Timed out", result["error"])

    def test_output_memory_is_bounded(self) -> None:
        result = run_command(
            [sys.executable, "-c", "print('x' * 100000)"],
            Path.cwd(),
            timeout_seconds=5,
            output_limit=2048,
        )
        self.assertEqual(result["exit_code"], 0)
        self.assertLessEqual(len(result["stdout"].encode("utf-8")), 2048)


if __name__ == "__main__":
    unittest.main()
