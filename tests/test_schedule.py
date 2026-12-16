from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from agent_engineering_toolkit.cli import build_parser, main
from agent_engineering_toolkit.schedule import run_schedule_exploration
from agent_engineering_toolkit.store import StateStore


class ScheduleExplorationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = StateStore(self.root)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write_scenario(self, source: str | None = None) -> None:
        if source is None:
            source = """
from agent_engineering_toolkit.schedule import ScheduleScenario

def build_scenario():
    state = {"count": 0}

    def increment():
        state["count"] += 1

    return ScheduleScenario(
        tasks={"worker-a": [increment], "worker-b": [increment]},
        postcondition=lambda: state["count"] == 2,
    )
"""
        (self.root / "scenario.py").write_text(source.lstrip(), encoding="utf-8")

    def test_enumerates_all_interleavings_and_finds_lost_updates(self) -> None:
        self.write_scenario(
            """
from agent_engineering_toolkit.schedule import ScheduleScenario

def build_scenario():
    shared = {"counter": 0}
    reads = {}

    def read(name):
        def step():
            reads[name] = shared["counter"]
            return f"{name} read {reads[name]}"
        return step

    def write(name):
        def step():
            shared["counter"] = reads[name] + 1
            return f"{name} wrote {shared['counter']}"
        return step

    return ScheduleScenario(
        tasks={
            "worker-a": [read("a"), write("a")],
            "worker-b": [read("b"), write("b")],
        },
        invariant=lambda: shared["counter"] <= 2,
        postcondition=lambda: shared["counter"] == 2,
    )
"""
        )
        result = run_schedule_exploration(self.store, "scenario.py")
        self.assertEqual(result["schedules_explored"], 6)
        self.assertEqual(result["schedules_failed"], 4)
        self.assertEqual(result["schedules_passed"], 2)
        self.assertTrue(result["complete"])
        self.assertEqual(len(result["failures"]), 4)
        self.assertEqual(self.store.test_runs()[0]["result"], "FAIL")
        self.assertEqual(len(self.store.findings()), 4)
        for item in result["failures"]:
            self.assertTrue((self.root / item["artifact"]).is_file())

    def test_bounded_exploration_is_not_reported_as_complete(self) -> None:
        self.write_scenario()
        result = run_schedule_exploration(self.store, "scenario.py", max_schedules=1)
        self.assertEqual(result["schedules_explored"], 1)
        self.assertTrue(result["truncated"])
        self.assertFalse(result["complete"])
        self.assertEqual(result["exit_code"], 2)
        self.assertEqual(self.store.test_runs()[0]["result"], "FAIL")

    def test_invariant_is_checked_after_every_operation(self) -> None:
        self.write_scenario(
            """
from agent_engineering_toolkit.schedule import ScheduleScenario

def build_scenario():
    state = {"valid": True}

    def invalidate():
        state["valid"] = False
        return "state invalidated"

    return ScheduleScenario(
        tasks={"single": [invalidate]},
        invariant=lambda: state["valid"],
    )
"""
        )
        result = run_schedule_exploration(self.store, "scenario.py")
        self.assertEqual(result["schedules_failed"], 1)
        failure = result["failures"][0]
        self.assertEqual(failure["failure_kind"], "INVARIANT")
        self.assertEqual(failure["schedule"], ["single"])
        self.assertTrue((self.root / failure["artifact"]).is_file())

    def test_cli_loads_scenario_and_records_test_evidence(self) -> None:
        self.write_scenario()
        parsed = build_parser().parse_args([
            "--root", str(self.root), "schedule", "explore",
            "--scenario", "scenario.py", "--max-schedules", "7", "--max-steps", "20",
        ])
        self.assertEqual(parsed.command, "schedule")
        self.assertEqual(parsed.max_schedules, 7)
        self.assertEqual(parsed.max_steps, 20)
        with redirect_stdout(io.StringIO()):
            exit_code = main([
                "--root", str(self.root), "schedule", "explore", "--scenario", "scenario.py",
            ])
        self.assertEqual(exit_code, 0)
        self.assertEqual(self.store.test_runs()[0]["result"], "PASS")
        self.assertTrue(any(item["kind"] == "test" for item in self.store.evidence()))

    def test_rejects_symlink_and_outside_scenarios(self) -> None:
        outside_temp = tempfile.TemporaryDirectory()
        outside = Path(outside_temp.name) / "outside_schedule.py"
        outside.write_text("def build_scenario(): return None\n", encoding="utf-8")
        try:
            with self.assertRaises(ValueError):
                run_schedule_exploration(self.store, str(outside))
            link = self.root / "linked.py"
            link.symlink_to(outside)
            with self.assertRaises(ValueError):
                run_schedule_exploration(self.store, "linked.py")
        finally:
            outside_temp.cleanup()

    def test_cli_parser_exposes_schedule_limits(self) -> None:
        parsed = build_parser().parse_args([
            "schedule", "explore", "--scenario", "scenario.py",
            "--max-schedules", "12", "--max-steps", "80",
        ])
        self.assertEqual(parsed.max_schedules, 12)
        self.assertEqual(parsed.max_steps, 80)


if __name__ == "__main__":
    unittest.main()
