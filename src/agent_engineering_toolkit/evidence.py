"""Evidence-backed claim validation and report generation."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .models import ClaimRecord, EvidenceRecord, utc_now
from .store import StateStore

_CONSEQUENTIAL = re.compile(
    r"\b(fixed|works|working|passed|passes|tested|verified|secure|safe|supported|complete|"
    r"all tests|no bugs|bug-free|compatible|correct)\b",
    re.IGNORECASE,
)


def add_evidence(store: StateStore, evidence: EvidenceRecord) -> None:
    store.add_evidence(evidence)


def add_claim(store: StateStore, claim: ClaimRecord) -> None:
    store.add_claim(claim)


def validate_claims(store: StateStore) -> list[dict[str, Any]]:
    evidence_by_id = {entry["evidence_id"]: entry for entry in store.evidence()}
    successful_test_evidence: set[str] = set()
    for run in store.test_runs():
        evidence_id = run.get("evidence_id")
        evidence = evidence_by_id.get(evidence_id)
        if (
            evidence
            and evidence.get("kind") == "test"
            and evidence.get("run_id") == run.get("run_id")
            and evidence.get("command") == run.get("command")
            and evidence.get("exit_code") == run.get("exit_code")
            and evidence.get("timed_out") == run.get("timed_out")
            and run.get("exit_code") == 0
            and not run.get("timed_out")
            and run.get("result") == "PASS"
        ):
            successful_test_evidence.add(evidence_id)

    results: list[dict[str, Any]] = []
    for claim in store.claims():
        classification = claim["classification"]
        linked = [
            evidence_by_id[eid] for eid in claim.get("evidence_ids", []) if eid in evidence_by_id
        ]
        errors: list[str] = []
        verified_class = classification in {"OBSERVED", "TESTED", "DOCUMENTED"}
        if claim.get("consequential") or _CONSEQUENTIAL.search(claim["text"]):
            if not linked:
                errors.append("Consequential claim has no linked evidence.")
        if verified_class and not linked:
            errors.append("Verified classification requires at least one evidence record.")
        if classification == "TESTED" and not any(
            item["kind"] == "test" and item["evidence_id"] in successful_test_evidence
            for item in linked
        ):
            errors.append(
                "TESTED requires evidence linked to an AET-recorded command run with exit code 0."
            )
        if classification == "DOCUMENTED" and not any(
            item["kind"] == "url" and item.get("source_url") and item.get("publisher")
            and item.get("retrieved_at")
            for item in linked
        ):
            errors.append("DOCUMENTED requires retrieved URL evidence with a publisher.")
        if classification in {"INFERRED", "HYPOTHESIS", "UNKNOWN", "CONTRADICTED"}:
            errors.append(f"{classification} is not eligible for verified reporting.")
        results.append(
            {
                "claim_id": claim["claim_id"], "text": claim["text"],
                "classification": classification, "evidence_count": len(linked),
                "eligible_as_verified": verified_class and not errors, "errors": errors,
            }
        )
    return results


def build_report(store: StateStore) -> str:
    contract = store.load_contract()
    checks = validate_claims(store)
    tests = store.test_runs()
    findings = store.findings()
    unresolved = [item for item in checks if not item["eligible_as_verified"]]
    lines = [
        "# Engineering verification report", "",
        f"Generated: {utc_now()}", "", "## Task", "",
        contract.objective if contract else "No task contract has been created.",
        "", "## Verification summary", "",
        f"- Claims recorded: {len(checks)}",
        f"- Claims eligible for verified reporting: {len(checks) - len(unresolved)}",
        f"- Claims not eligible for verified reporting: {len(unresolved)}",
        f"- Test runs recorded: {len(tests)}",
        f"- Non-passing or timed-out test runs: {sum(r.get('exit_code') != 0 or r.get('timed_out') for r in tests)}",
        f"- UI findings recorded: {len(findings)}", "", "## Claims", "",
    ]
    if not checks:
        lines.append("No claims have been recorded.")
    for item in checks:
        status = "ELIGIBLE" if item["eligible_as_verified"] else "NOT VERIFIED"
        lines.extend([
            f"### {status}: {item['text']}", "",
            f"- Classification: {item['classification']}",
            f"- Evidence records: {item['evidence_count']}",
        ])
        lines.extend(f"- Limitation: {error}" for error in item["errors"])
        lines.append("")
    lines.extend(["## Test executions", ""])
    if tests:
        for run in tests:
            outcome = "TIMED OUT" if run.get("timed_out") else (
                "PASS" if run.get("exit_code") == 0 else "FAIL"
            )
            lines.append(f"- **{outcome}** — {json.dumps(run.get('command', []))}")
            lines.append(
                f"  - Exit code: {run.get('exit_code')}; duration: {run.get('duration_seconds')} s; "
                f"timestamp: {run.get('timestamp')}"
            )
    else:
        lines.append("No test command executions have been recorded.")
    lines.extend(["", "## UI findings", ""])
    if findings:
        for finding in findings:
            lines.append(
                f"- **{finding.get('severity', 'UNCLASSIFIED')}** {finding.get('title', 'Finding')} — "
                f"{finding.get('route', 'route unavailable')}; evidence: "
                f"{', '.join(finding.get('screenshots', [])) or finding.get('screenshot') or 'unavailable'}"
            )
    else:
        lines.append("No UI findings have been recorded.")
    lines.extend([
        "", "## Limitations", "",
        "- A claim's classification is an assertion by the recorder; this gate validates provenance fields, not semantic truth.",
        "- TESTED eligibility requires a linked evidence record and matching AET run record. Local state remains user-editable.",
        "- A successful process exit proves only that the recorded command exited successfully in its recorded scope.",
        "- Visual inspection is limited to the routes, browsers, states, and viewports captured in the stored run records.",
        "- No claim of exhaustive testing, universal compatibility, or absence of defects is made.", "",
    ])
    return "\n".join(lines)


def write_report(store: StateStore, destination: Path) -> tuple[bool, list[dict[str, Any]]]:
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(build_report(store), encoding="utf-8")
    invalid = [item for item in validate_claims(store) if not item["eligible_as_verified"]]
    return not invalid, invalid
