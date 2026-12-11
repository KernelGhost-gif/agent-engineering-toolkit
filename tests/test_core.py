from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from agent_engineering_toolkit.evidence import validate_claims
from agent_engineering_toolkit.hooks import classify_tool
from agent_engineering_toolkit.mcp_server import MCPServer
from agent_engineering_toolkit.models import ClaimClass, ClaimRecord, EvidenceRecord, TaskContract
from agent_engineering_toolkit.policy import PolicyEngine
from agent_engineering_toolkit.store import StateStore


class PolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.contract = TaskContract(
            objective="Fix the parser",
            required_paths=["src/parser.py"],
            allowed_paths=["src", "tests"],
            prohibited_paths=[".env", "secrets/**"],
        )
        self.engine = PolicyEngine(self.root, self.contract)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_required_path_is_classified_required(self) -> None:
        result = self.engine.evaluate("edit", "src/parser.py")
        self.assertTrue(result.allowed)
        self.assertEqual(result.classification.value, "REQUIRED")

    def test_allowed_path_is_supporting(self) -> None:
        result = self.engine.evaluate("edit", "tests/test_parser.py")
        self.assertTrue(result.allowed)
        self.assertEqual(result.classification.value, "SUPPORTING")

    def test_out_of_scope_write_is_blocked_in_strict_mode(self) -> None:
        result = self.engine.evaluate("edit", "docs/random.md")
        self.assertFalse(result.allowed)
        self.assertEqual(result.classification.value, "DISTRACTION")

    def test_out_of_scope_read_remains_possible(self) -> None:
        result = self.engine.evaluate("read", "docs/architecture.md")
        self.assertTrue(result.allowed)
        self.assertEqual(result.classification.value, "OPTIONAL")

    def test_explicit_prohibited_path_is_blocked(self) -> None:
        result = self.engine.evaluate("read", ".env")
        self.assertFalse(result.allowed)
        self.assertEqual(result.classification.value, "BLOCKED")

    def test_path_escape_is_blocked(self) -> None:
        result = self.engine.evaluate("edit", "../outside.txt")
        self.assertFalse(result.allowed)
        self.assertEqual(result.classification.value, "BLOCKED")

    def test_destructive_shell_command_is_blocked(self) -> None:
        result = self.engine.evaluate("execute", command="sudo rm -rf /tmp/aet-test")
        self.assertFalse(result.allowed)
        self.assertEqual(result.classification.value, "BLOCKED")

    def test_no_contract_blocks_structured_write(self) -> None:
        result = PolicyEngine(self.root, None).evaluate("write", "src/new.py")
        self.assertFalse(result.allowed)


class EvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = StateStore(self.root)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_tested_claim_requires_successful_test_evidence(self) -> None:
        bad = EvidenceRecord(kind="test", detail="failing test", exit_code=1)
        self.store.add_evidence(bad)
        claim = ClaimRecord(
            text="The fix passed tests",
            classification=ClaimClass.TESTED,
            evidence_ids=[bad.evidence_id],
        )
        self.store.add_claim(claim)
        result = validate_claims(self.store)[0]
        self.assertFalse(result["eligible_as_verified"])
        self.assertTrue(any("zero exit code" in error for error in result["errors"]))

    def test_tested_claim_accepts_successful_test_evidence(self) -> None:
        evidence = EvidenceRecord(kind="test", detail="test command exit 0", exit_code=0)
        self.store.add_evidence(evidence)
        self.store.add_claim(
            ClaimRecord(
                text="The targeted test passed",
                classification=ClaimClass.TESTED,
                evidence_ids=[evidence.evidence_id],
            )
        )
        self.assertTrue(validate_claims(self.store)[0]["eligible_as_verified"])

    def test_documented_claim_requires_publisher_and_url(self) -> None:
        evidence = EvidenceRecord(
            kind="url", detail="Official contract", source_url="https://example.test/docs",
            publisher="Example Documentation",
        )
        self.store.add_evidence(evidence)
        self.store.add_claim(
            ClaimRecord(
                text="The documented interface exists",
                classification=ClaimClass.DOCUMENTED,
                evidence_ids=[evidence.evidence_id],
            )
        )
        self.assertTrue(validate_claims(self.store)[0]["eligible_as_verified"])

    def test_inferred_claim_is_never_verified(self) -> None:
        self.store.add_claim(
            ClaimRecord(text="Probably fixed", classification=ClaimClass.INFERRED, consequential=False)
        )
        self.assertFalse(validate_claims(self.store)[0]["eligible_as_verified"])

    def test_unknown_evidence_id_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            self.store.add_claim(
                ClaimRecord(
                    text="Claim", classification=ClaimClass.OBSERVED,
                    evidence_ids=["not-a-real-id"],
                )
            )

    def test_state_exports_survive_store_reopen(self) -> None:
        contract = TaskContract(objective="Test persistence", allowed_paths=["src"])
        self.store.save_contract(contract)
        reopened = StateStore(self.root)
        self.assertEqual(reopened.load_contract().objective, "Test persistence")
        self.assertTrue((self.root / ".aet" / "task-contract.json").exists())
        self.assertTrue((self.root / ".aet" / "evidence-ledger.json").exists())


class AdapterTests(unittest.TestCase):
    def test_codex_apply_patch_path_is_extracted(self) -> None:
        operation, target, _ = classify_tool(
            "apply_patch", {"command": "*** Begin Patch\n*** Update File: src/parser.py\n@@\n"}
        )
        self.assertEqual(operation, "edit")
        self.assertEqual(target, "src/parser.py")

    def test_bash_command_is_not_mistaken_for_file_write(self) -> None:
        operation, target, command = classify_tool("Bash", {"command": "pytest -q"})
        self.assertEqual(operation, "execute")
        self.assertIsNone(target)
        self.assertEqual(command, "pytest -q")

    def test_mcp_tool_surface_exposes_contract(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = StateStore(Path(directory))
            store.save_contract(TaskContract(objective="Inspect MCP"))
            server = MCPServer(store)
            result = server.call("get_task_contract", {})
            self.assertEqual(result["objective"], "Inspect MCP")


if __name__ == "__main__":
    unittest.main()
