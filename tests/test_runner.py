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
        self.assertEqual(result["stdout_bytes"], len(result["stdout"].encode("utf-8")))
        self.assertEqual(len(result["stdout_sha256"]), 64)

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
        self.assertGreater(result["stdout_bytes"], 2048)
        self.assertEqual(len(result["stdout_sha256"]), 64)


    def test_digest_covers_output_omitted_from_bounded_excerpt(self) -> None:
        script = "import sys; sys.stdout.write(sys.argv[1] * 10000 + 'shared')"
        left = run_command(
            [sys.executable, "-c", script, "A"], Path.cwd(), timeout_seconds=5, output_limit=6
        )
        right = run_command(
            [sys.executable, "-c", script, "B"], Path.cwd(), timeout_seconds=5, output_limit=6
        )
        self.assertEqual(left["stdout"], right["stdout"])
        self.assertNotEqual(left["stdout_sha256"], right["stdout_sha256"])

    def test_child_environment_is_passed(self) -> None:
        import os

        env = os.environ.copy()
        env["AET_RUNNER_SENTINEL"] = "mutation-workspace"
        result = run_command(
            [sys.executable, "-c", "import os; print(os.environ['AET_RUNNER_SENTINEL'])"],
            Path.cwd(), timeout_seconds=5, env=env,
        )
        self.assertEqual(result["exit_code"], 0)
        self.assertIn("mutation-workspace", result["stdout"])

    def test_stdin_is_forwarded(self) -> None:
        result = run_command(
            [sys.executable, "-c", "import sys; sys.stdout.write(sys.stdin.read())"],
            Path.cwd(),
            timeout_seconds=5,
            input_data=b"binary-input\\n",
        )
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["stdout"], "binary-input\\n")

if __name__ == "__main__":
    unittest.main()
