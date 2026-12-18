"""Versioned local persistence. SQLite is authoritative; JSON files are audit exports."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any
from uuid import uuid4

from .models import ClaimRecord, EvidenceRecord, TaskContract, utc_now


_TABLE_INSERT_SQL = {
    "evidence": "INSERT INTO evidence(id, payload, timestamp) VALUES(?, ?, ?)",
    "claims": "INSERT INTO claims(id, payload, timestamp) VALUES(?, ?, ?)",
    "test_runs": "INSERT INTO test_runs(id, payload, timestamp) VALUES(?, ?, ?)",
    "operation_events": "INSERT INTO operation_events(id, payload, timestamp) VALUES(?, ?, ?)",
    "findings": "INSERT INTO findings(id, payload, timestamp) VALUES(?, ?, ?)",
}
_TABLE_SELECT_SQL = {
    "evidence": "SELECT payload FROM evidence ORDER BY timestamp",
    "claims": "SELECT payload FROM claims ORDER BY timestamp",
    "test_runs": "SELECT payload FROM test_runs ORDER BY timestamp",
    "operation_events": "SELECT payload FROM operation_events ORDER BY timestamp",
    "findings": "SELECT payload FROM findings ORDER BY timestamp",
}


class StateStore:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.state_dir = self.root / ".aet"
        self.db_path = self.state_dir / "state.sqlite3"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def _initialize(self) -> None:
        with self._connect() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in {0, 1}:
                raise RuntimeError(f"Unsupported AET state schema version: {version}")
            db.execute("PRAGMA journal_mode = WAL")
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS task_contract (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    payload TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS evidence (
                    id TEXT PRIMARY KEY, payload TEXT NOT NULL, timestamp TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS claims (
                    id TEXT PRIMARY KEY, payload TEXT NOT NULL, timestamp TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS test_runs (
                    id TEXT PRIMARY KEY, payload TEXT NOT NULL, timestamp TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS operation_events (
                    id TEXT PRIMARY KEY, payload TEXT NOT NULL, timestamp TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY, payload TEXT NOT NULL, timestamp TEXT NOT NULL
                );
                """
            )
            db.execute("PRAGMA user_version = 1")

    @staticmethod
    def _json(payload: dict[str, Any]) -> str:
        return json.dumps(payload, ensure_ascii=False, sort_keys=True)

    def load_contract(self) -> TaskContract | None:
        with self._connect() as db:
            row = db.execute("SELECT payload FROM task_contract WHERE singleton = 1").fetchone()
        if row is None:
            contract_file = self.state_dir / "task-contract.json"
            if contract_file.exists():
                return TaskContract.from_dict(json.loads(contract_file.read_text(encoding="utf-8")))
            return None
        return TaskContract.from_dict(json.loads(row["payload"]))

    def save_contract(self, contract: TaskContract) -> None:
        contract.validate()
        with self._connect() as db:
            db.execute(
                """
                INSERT INTO task_contract(singleton, payload, updated_at) VALUES(1, ?, ?)
                ON CONFLICT(singleton) DO UPDATE SET
                    payload=excluded.payload, updated_at=excluded.updated_at
                """,
                (self._json(contract.to_dict()), contract.updated_at),
            )
        self.export_snapshot()

    def _insert(self, table: str, key: str, payload: dict[str, Any], timestamp: str) -> None:
        statement = _TABLE_INSERT_SQL.get(table)
        if statement is None:
            raise ValueError("Invalid state table.")
        with self._connect() as db:
            db.execute(statement, (key, self._json(payload), timestamp))
        self.export_snapshot()

    def add_evidence(self, evidence: EvidenceRecord) -> None:
        evidence.validate()
        self._insert("evidence", evidence.evidence_id, evidence.to_dict(), evidence.timestamp)

    def add_claim(self, claim: ClaimRecord) -> None:
        with self._connect() as db:
            known = {row["id"] for row in db.execute("SELECT id FROM evidence").fetchall()}
        missing = sorted(set(claim.evidence_ids) - known)
        if missing:
            raise ValueError(f"Unknown evidence ID(s): {', '.join(missing)}")
        self._insert("claims", claim.claim_id, claim.to_dict(), claim.timestamp)

    def add_test_run(self, result: dict[str, Any]) -> None:
        if not isinstance(result, dict):
            raise ValueError("Test run must be a JSON object.")
        evidence_id = result.get("evidence_id")
        evidence = next(
            (item for item in self.evidence() if item["evidence_id"] == evidence_id),
            None,
        )
        if not evidence or evidence.get("kind") != "test":
            raise ValueError("A recorded test run must reference an existing AET test evidence record.")
        for field in ("run_id", "command", "exit_code", "timed_out"):
            if evidence.get(field) != result.get(field):
                raise ValueError(f"Test evidence and run record disagree on {field}.")
        if not result.get("run_id") or not result.get("command"):
            raise ValueError("Test run requires a run_id and non-empty command.")
        expected_result = (
            "PASS" if result.get("exit_code") == 0 and not result.get("timed_out") else "FAIL"
        )
        if result.get("result") != expected_result:
            raise ValueError("Test result label does not agree with the recorded process outcome.")
        self._insert("test_runs", result["run_id"], result, result["timestamp"])

    def add_event(self, event: dict[str, Any]) -> None:
        event_id = event.setdefault("event_id", os.urandom(12).hex())
        timestamp = event.setdefault("timestamp", utc_now())
        self._insert("operation_events", event_id, event, timestamp)

    def add_finding(self, finding: dict[str, Any]) -> None:
        self._insert("findings", finding["finding_id"], finding, finding["timestamp"])

    def _rows(self, table: str) -> list[dict[str, Any]]:
        statement = _TABLE_SELECT_SQL.get(table)
        if statement is None:
            raise ValueError("Invalid state table.")
        with self._connect() as db:
            rows = db.execute(statement).fetchall()
        return [json.loads(row["payload"]) for row in rows]

    def evidence(self) -> list[dict[str, Any]]:
        return self._rows("evidence")

    def claims(self) -> list[dict[str, Any]]:
        return self._rows("claims")

    def test_runs(self) -> list[dict[str, Any]]:
        return self._rows("test_runs")

    def events(self) -> list[dict[str, Any]]:
        return self._rows("operation_events")

    def findings(self) -> list[dict[str, Any]]:
        return self._rows("findings")

    def export_snapshot(self) -> None:
        contract = self.load_contract_from_db()
        exports: dict[str, Any] = {
            "evidence-ledger.json": {"schema_version": 1, "entries": self.evidence()},
            "test-results.json": {"schema_version": 1, "runs": self.test_runs()},
            "known-failures.json": {
                "schema_version": 1,
                "failures": [
                    run for run in self.test_runs()
                    if run.get("exit_code") != 0 or run.get("timed_out")
                ],
            },
            "agent-state.json": {
                "schema_version": 1, "updated_at": utc_now(),
                "contract_id": contract.contract_id if contract else None,
                "status": contract.status if contract else "uninitialized",
                "last_event": self.events()[-1] if self.events() else None,
            },
        }
        if contract:
            exports["task-contract.json"] = contract.to_dict()
        for name, value in exports.items():
            self._atomic_write(
                self.state_dir / name,
                json.dumps(value, indent=2, ensure_ascii=False) + "\n",
            )
        log = "".join(json.dumps(event, ensure_ascii=False) + "\n" for event in self.events())
        self._atomic_write(self.state_dir / "investigation-log.jsonl", log)
        self._write_decision_log()

    def load_contract_from_db(self) -> TaskContract | None:
        with self._connect() as db:
            row = db.execute("SELECT payload FROM task_contract WHERE singleton = 1").fetchone()
        return TaskContract.from_dict(json.loads(row["payload"])) if row else None

    def _write_decision_log(self) -> None:
        lines = ["# Decision log", "", "Generated from recorded policy decisions.", ""]
        for event in self.events():
            lines.append(
                f"- {event.get('timestamp', 'unknown')}: **{event.get('classification', 'UNKNOWN')}** — "
                f"{event.get('reason', 'No reason recorded')} (operation: "
                f"{event.get('operation', 'unknown')}, target: {event.get('target') or 'unavailable'})."
            )
        self._atomic_write(self.state_dir / "decision-log.md", "\n".join(lines) + "\n")

    @staticmethod
    def _atomic_write(path: Path, content: str) -> None:
        temporary = path.with_name(path.name + "." + uuid4().hex + ".tmp")
        try:
            temporary.write_text(content, encoding="utf-8")
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)

    def dashboard_data(self) -> dict[str, Any]:
        from .evidence import validate_claims

        contract = self.load_contract()
        claims = self.claims()
        evidence = self.evidence()
        tests = self.test_runs()
        findings = self.findings()
        events = self.events()
        validations = validate_claims(self)
        contradicted = sum(claim.get("classification") == "CONTRADICTED" for claim in claims)
        return {
            "contract": contract.to_dict() if contract else None,
            "claims": claims, "claim_validation": validations, "evidence": evidence,
            "tests": tests, "findings": findings, "events": events[-50:],
            "counts": {
                "claims": len(claims),
                "verified_claims": sum(item["eligible_as_verified"] for item in validations),
                "unverified_claims": sum(
                    not item["eligible_as_verified"] and item["classification"] != "CONTRADICTED"
                    for item in validations
                ),
                "contradicted_claims": contradicted,
                "tests": len(tests),
                "failed_tests": sum(
                    r.get("exit_code") != 0 or r.get("timed_out") for r in tests
                ),
                "findings": len(findings),
                "blocked_operations": sum(
                    e.get("classification") in {"BLOCKED", "DISTRACTION"} for e in events
                ),
            },
        }
