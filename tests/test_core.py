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

    def test_unknown_operation_without_target_is_blocked(self) -> None:
        result = self.engine.evaluate("unknown")
        self.assertFalse(result.allowed)
        self.assertEqual(result.classification.value, "BLOCKED")

    def test_dotfile_and_plain_directory_are_not_conflated(self) -> None:
        contract = TaskContract(
            objective="Keep secrets protected",
            allowed_paths=["env"],
            prohibited_paths=[".env"],
        )
        engine = PolicyEngine(self.root, contract)
        self.assertEqual(engine.evaluate("edit", ".env").classification.value, "BLOCKED")
        self.assertEqual(engine.evaluate("edit", "env").classification.value, "SUPPORTING")

    def test_contract_rejects_parent_path_patterns(self) -> None:
        with self.assertRaises(ValueError):
            TaskContract(objective="Unsafe path", allowed_paths=["src", "../outside"]).validate()


class EvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = StateStore(self.root)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _test_evidence(self, run_id: str, exit_code: int) -> EvidenceRecord:
        command = ["python", "-m", "unittest"]
        evidence = EvidenceRecord(
            kind="test", detail="AET command runner execution", run_id=run_id,
            command=command, exit_code=exit_code,
        )
        self.store.add_evidence(evidence)
        result = {
            "run_id": run_id, "timestamp": evidence.timestamp, "command": command,
            "cwd": str(self.root), "environment": {"python": "3.11"},
            "exit_code": exit_code, "timed_out": False,
            "duration_seconds": 0.1, "stdout": "", "stderr": "", "error": None,
            "result": "PASS" if exit_code == 0 else "FAIL",
            "evidence_id": evidence.evidence_id,
        }
        self.store.add_test_run(result)
        return evidence

    def test_tested_claim_requires_successful_test_evidence(self) -> None:
        bad = self._test_evidence("run-fail", exit_code=1)
        self.store.add_claim(
            ClaimRecord(
                text="The fix passed tests", classification=ClaimClass.TESTED,
                evidence_ids=[bad.evidence_id],
            )
        )
        result = validate_claims(self.store)[0]
        self.assertFalse(result["eligible_as_verified"])
        self.assertTrue(any("exit code 0" in error for error in result["errors"]))

    def test_tested_claim_accepts_successful_runner_evidence(self) -> None:
        evidence = self._test_evidence("run-pass", exit_code=0)
        self.store.add_claim(
            ClaimRecord(
                text="The targeted test passed", classification=ClaimClass.TESTED,
                evidence_ids=[evidence.evidence_id],
            )
        )
        self.assertTrue(validate_claims(self.store)[0]["eligible_as_verified"])

    def test_test_evidence_without_run_record_is_not_verified(self) -> None:
        evidence = EvidenceRecord(
            kind="test", detail="Claimed test result", run_id="unrecorded",
            command=["pytest"], exit_code=0,
        )
        self.store.add_evidence(evidence)
        self.store.add_claim(
            ClaimRecord(
                text="A test passed", classification=ClaimClass.TESTED,
                evidence_ids=[evidence.evidence_id],
            )
        )
        self.assertFalse(validate_claims(self.store)[0]["eligible_as_verified"])

    def test_test_evidence_cannot_omit_runner_reference(self) -> None:
        with self.assertRaises(ValueError):
            EvidenceRecord(kind="test", detail="Unverified manual test", exit_code=0).validate()

    def test_run_record_must_match_test_evidence(self) -> None:
        evidence = EvidenceRecord(
            kind="test", detail="Test output", run_id="one",
            command=["pytest"], exit_code=0,
        )
        self.store.add_evidence(evidence)
        with self.assertRaises(ValueError):
            self.store.add_test_run({
                "run_id": "two", "timestamp": evidence.timestamp,
                "command": ["pytest"], "exit_code": 0, "timed_out": False,
                "result": "PASS", "evidence_id": evidence.evidence_id,
            })

    def test_documented_claim_requires_publisher_and_retrieved_url(self) -> None:
        evidence = EvidenceRecord(
            kind="url", detail="Official contract", source_url="https://example.test/docs",
            publisher="Example Documentation", retrieved_at="2026-12-11T00:00:00Z",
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
            ClaimRecord(
                text="Probably fixed", classification=ClaimClass.INFERRED,
                consequential=False,
            )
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

    def test_nested_multi_file_tool_checks_every_target(self) -> None:
        from agent_engineering_toolkit.hooks import _all_paths

        paths = _all_paths({
            "files": [{"path": "src/first.py"}, {"file_path": "docs/second.md"}]
        })
        self.assertEqual(paths, ["src/first.py", "docs/second.md"])


if __name__ == "__main__":
    unittest.main()
