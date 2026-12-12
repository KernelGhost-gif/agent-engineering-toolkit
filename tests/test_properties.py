from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from agent_engineering_toolkit.models import TaskContract
from agent_engineering_toolkit.policy import PolicyEngine

_SAFE_SEGMENT = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-",
    min_size=1,
    max_size=16,
)


class PolicyPropertyTests(unittest.TestCase):
    @settings(max_examples=75, deadline=None)
    @given(parts=st.lists(_SAFE_SEGMENT, min_size=1, max_size=4))
    def test_allowed_descendants_remain_supporting(self, parts: list[str]) -> None:
        with tempfile.TemporaryDirectory() as directory:
            contract = TaskContract(objective="Property", allowed_paths=["src"])
            result = PolicyEngine(Path(directory), contract).evaluate("edit", "src/" + "/".join(parts))
            self.assertTrue(result.allowed)
            self.assertEqual(result.classification.value, "SUPPORTING")

    @settings(max_examples=75, deadline=None)
    @given(parts=st.lists(_SAFE_SEGMENT, min_size=1, max_size=4))
    def test_prohibited_descendants_are_blocked(self, parts: list[str]) -> None:
        with tempfile.TemporaryDirectory() as directory:
            contract = TaskContract(
                objective="Property", allowed_paths=["."], prohibited_paths=["private"]
            )
            result = PolicyEngine(Path(directory), contract).evaluate(
                "edit", "private/" + "/".join(parts)
            )
            self.assertFalse(result.allowed)
            self.assertEqual(result.classification.value, "BLOCKED")

    @settings(max_examples=75, deadline=None)
    @given(segment=_SAFE_SEGMENT)
    def test_parent_traversal_is_blocked(self, segment: str) -> None:
        with tempfile.TemporaryDirectory() as directory:
            contract = TaskContract(objective="Property", allowed_paths=["."])
            result = PolicyEngine(Path(directory), contract).evaluate("edit", "../" + segment)
            self.assertFalse(result.allowed)
            self.assertEqual(result.classification.value, "BLOCKED")

    @settings(max_examples=50, deadline=None)
    @given(objective=st.text(min_size=1, max_size=80).filter(lambda value: bool(value.strip())))
    def test_contract_round_trip_preserves_objective(self, objective: str) -> None:
        contract = TaskContract(objective=objective, allowed_paths=["src", "tests"])
        restored = TaskContract.from_dict(contract.to_dict())
        self.assertEqual(restored.to_dict(), contract.to_dict())


if __name__ == "__main__":
    unittest.main()
