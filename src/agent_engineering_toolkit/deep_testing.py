"""Bounded Atheris fuzzing and differential executable comparison."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any
from uuid import uuid4

from .models import EvidenceRecord, utc_now
from .runner import run_command
from .store import StateStore

_SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|refresh[_-]?token|password|secret|authorization)"
    r"(\s*[:=]\s*)([^\s,;]+)"
)
_MAX_INPUT_BYTES = 1024 * 1024


def _redact(value: str) -> str:
    return _SECRET.sub(r"\1\2[REDACTED]", value)


def _inside_root(root: Path, supplied: str) -> Path:
    candidate = Path(supplied)
    candidate = candidate.resolve() if candidate.is_absolute() else (root / candidate).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError:
        raise ValueError(f"Path resolves outside the active repository: {supplied}") from None
    return candidate


def _record_execution(
    store: StateStore,
    command: list[str],
    execution: dict[str, Any],
    *,
    detail: str,
    scope: str,
    run_id: str | None = None,
) -> str:
    run_id = run_id or str(uuid4())
    timestamp = utc_now()
    exit_code = execution["exit_code"]
    timed_out = execution["timed_out"]
    outcome = "PASS" if exit_code == 0 and not timed_out else "FAIL"
    environment = {"python": sys.version, "platform": sys.platform}
    stdout = _redact(execution["stdout"])
    stderr = _redact(execution["stderr"])
    evidence = EvidenceRecord(
        kind="test",
        detail=f"{detail}; result={outcome}.",
        repository=str(store.root),
        command=command,
        exit_code=exit_code,
        timed_out=timed_out,
        run_id=run_id,
        environment=json.dumps(environment),
        test_scope=scope,
        output_excerpt=(stdout + "\n" + stderr)[-12000:],
    )
    result = {
        "run_id": run_id,
        "timestamp": timestamp,
        "command": command,
        "cwd": str(store.root),
        "environment": environment,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "duration_seconds": execution["duration_seconds"],
        "stdout": stdout,
        "stderr": stderr,
        "stdout_bytes": execution.get("stdout_bytes", len(stdout.encode("utf-8"))),
        "stderr_bytes": execution.get("stderr_bytes", len(stderr.encode("utf-8"))),
        "stdout_sha256": execution.get("stdout_sha256"),
        "stderr_sha256": execution.get("stderr_sha256"),
        "error": _redact(execution["error"] or ""),
        "result": outcome,
        "evidence_id": evidence.evidence_id,
        "test_scope": scope,
    }
    store.add_evidence(evidence)
    store.add_test_run(result)
    return run_id


def run_fuzz(
    store: StateStore,
    target_value: str,
    duration_seconds: int = 30,
    max_input_len: int = 4096,
) -> dict[str, Any]:
    if importlib.util.find_spec("atheris") is None:
        raise RuntimeError("Atheris is not installed. Install with: pip install -e '.[fuzz]'.")
    if not 1 <= duration_seconds <= 3600:
        raise ValueError("Fuzz duration must be between 1 and 3600 seconds.")
    if not 64 <= max_input_len <= _MAX_INPUT_BYTES:
        raise ValueError("Maximum fuzz input length must be between 64 bytes and 1 MiB.")
    target = _inside_root(store.root, target_value)
    if not target.is_file() or target.suffix != ".py":
        raise ValueError("The fuzz target must be an existing Python file inside the repository.")

    run_id = str(uuid4())
    work_dir = store.state_dir / "fuzz" / run_id
    corpus = work_dir / "corpus"
    artifacts = work_dir / "artifacts"
    corpus.mkdir(parents=True, exist_ok=True)
    artifacts.mkdir(parents=True, exist_ok=True)
    (corpus / "seed.json").write_text("null\n", encoding="utf-8")
    command = [
        sys.executable,
        str(target),
        str(corpus),
        f"-max_total_time={duration_seconds}",
        f"-max_len={max_input_len}",
        f"-artifact_prefix={artifacts / 'crash-'}",
        "-print_final_stats=1",
    ]
    execution = run_command(command, store.root, timeout_seconds=duration_seconds + 30)
    artifact_paths = sorted(
        path.relative_to(store.root).as_posix()
        for path in artifacts.rglob("*")
        if path.is_file()
    )
    _record_execution(
        store,
        command,
        execution,
        detail=f"Atheris coverage-guided fuzz run for {target.relative_to(store.root)}",
        scope=(
            "Bounded Atheris campaign. A zero exit means only that the supplied target "
            "reported no crash during this run; it is not exhaustive."
        ),
        run_id=run_id,
    )
    for artifact in artifact_paths:
        store.add_finding(
            {
                "finding_id": str(uuid4()),
                "timestamp": utc_now(),
                "severity": "UNTRIAGED",
                "title": "Fuzzer artifact requires triage",
                "kind": "fuzz-artifact",
                "confirmed": False,
                "source_file": target.relative_to(store.root).as_posix(),
                "artifact": artifact,
                "root_cause": "Not established; reproduce and minimize before classifying a defect.",
            }
        )
    report = {
        "run_id": run_id,
        "target": target.relative_to(store.root).as_posix(),
        "duration_budget_seconds": duration_seconds,
        "max_input_len": max_input_len,
        "exit_code": execution["exit_code"],
        "timed_out": execution["timed_out"],
        "duration_seconds": execution["duration_seconds"],
        "stdout": _redact(execution["stdout"]),
        "stderr": _redact(execution["stderr"]),
        "artifacts": artifact_paths,
        "limitations": [
            "Coverage depends on Atheris instrumentation and the selected target.",
            "No crash during a bounded run is not proof of correctness or complete coverage.",
            "Artifacts remain untriaged until independently reproduced and minimized.",
        ],
    }
    report_path = work_dir / "report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    store.add_evidence(
        EvidenceRecord(
            kind="observation",
            detail=f"Fuzz report: {report_path.relative_to(store.root).as_posix()}",
            repository=str(store.root),
            file_path=report_path.relative_to(store.root).as_posix(),
        )
    )
    return report


def run_differential(
    store: StateStore,
    inputs_value: str,
    left_command: str,
    right_command: str,
    max_cases: int = 100,
    timeout_seconds: int = 5,
    compare_stderr: bool = False,
) -> dict[str, Any]:
    if not 1 <= max_cases <= 10000:
        raise ValueError("max_cases must be between 1 and 10000.")
    if not 1 <= timeout_seconds <= 60:
        raise ValueError("Per-command timeout must be between 1 and 60 seconds.")
    left = shlex.split(left_command, posix=(os.name != "nt"))
    right = shlex.split(right_command, posix=(os.name != "nt"))
    if not left or not right:
        raise ValueError("Both differential commands must contain an executable.")
    inputs = _inside_root(store.root, inputs_value)
    if not inputs.is_file() or inputs.stat().st_size > 50 * 1024 * 1024:
        raise ValueError("Input corpus must be a file inside the repository and at most 50 MiB.")

    run_id = str(uuid4())
    output_dir = store.state_dir / "differential" / run_id
    output_dir.mkdir(parents=True, exist_ok=True)
    cases_run = mismatch_count = timeout_count = nonzero_run_count = 0
    elapsed = 0.0
    counterexamples: list[dict[str, Any]] = []

    with inputs.open("rb") as corpus:
        for index, input_bytes in enumerate(corpus):
            if index >= max_cases:
                break
            if len(input_bytes) > _MAX_INPUT_BYTES:
                raise ValueError(f"Corpus line {index + 1} exceeds the 1 MiB per-case limit.")
            cases_run += 1
            lhs = run_command(left, store.root, timeout_seconds, input_data=input_bytes)
            rhs = run_command(right, store.root, timeout_seconds, input_data=input_bytes)
            elapsed += lhs["duration_seconds"] + rhs["duration_seconds"]
            timeout = lhs["timed_out"] or rhs["timed_out"]
            timeout_count += int(timeout)
            nonzero_run_count += int(lhs["exit_code"] != 0) + int(rhs["exit_code"] != 0)
            different = (
                timeout
                or lhs["exit_code"] != rhs["exit_code"]
                or lhs["stdout_bytes"] != rhs["stdout_bytes"]
                or lhs["stdout_sha256"] != rhs["stdout_sha256"]
                or (
                    compare_stderr
                    and (
                        lhs["stderr_bytes"] != rhs["stderr_bytes"]
                        or lhs["stderr_sha256"] != rhs["stderr_sha256"]
                    )
                )
            )
            if not different:
                continue
            mismatch_count += 1
            if len(counterexamples) >= 100:
                continue
            artifact = output_dir / f"counterexample-{index + 1:05d}.json"
            payload = {
                "case_index": index,
                "input_base64": base64.b64encode(input_bytes).decode("ascii"),
                "input_text": input_bytes.decode("utf-8", errors="replace"),
                "left": {
                    "command": left,
                    "exit_code": lhs["exit_code"],
                    "timed_out": lhs["timed_out"],
                    "stdout": _redact(lhs["stdout"]),
                    "stderr": _redact(lhs["stderr"]),
                    "stderr_bytes": lhs["stderr_bytes"],
                    "stderr_sha256": lhs["stderr_sha256"],
                    "stdout_bytes": lhs["stdout_bytes"],
                    "stdout_sha256": lhs["stdout_sha256"],
                },
                "right": {
                    "command": right,
                    "exit_code": rhs["exit_code"],
                    "timed_out": rhs["timed_out"],
                    "stdout": _redact(rhs["stdout"]),
                    "stderr": _redact(rhs["stderr"]),
                    "stderr_bytes": rhs["stderr_bytes"],
                    "stderr_sha256": rhs["stderr_sha256"],
                    "stdout_bytes": rhs["stdout_bytes"],
                    "stdout_sha256": rhs["stdout_sha256"],
                },
            }
            artifact.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            counterexamples.append(
                {
                    "case_index": index,
                    "artifact": artifact.relative_to(store.root).as_posix(),
                    "input_sha256": hashlib.sha256(input_bytes).hexdigest(),
                }
            )

    if cases_run == 0:
        raise ValueError("The input corpus is empty; refusing to record an empty successful run.")

    invocation = [
        "aet-differential",
        "--inputs",
        inputs.relative_to(store.root).as_posix(),
        "--left",
        left_command,
        "--right",
        right_command,
        "--max-cases",
        str(max_cases),
        "--timeout",
        str(timeout_seconds),
    ]
    if compare_stderr:
        invocation.append("--compare-stderr")
    execution = {
        "exit_code": 1 if mismatch_count or timeout_count or nonzero_run_count else 0,
        "timed_out": timeout_count > 0,
        "duration_seconds": round(elapsed, 3),
        "stdout": (
            f"Compared {cases_run} cases; mismatches={mismatch_count}; "
            f"timeouts={timeout_count}; non-zero child runs={nonzero_run_count}."
        ),
        "stderr": "",
        "stdout_bytes": 0,
        "stderr_bytes": 0,
        "stdout_sha256": hashlib.sha256(b"").hexdigest(),
        "stderr_sha256": hashlib.sha256(b"").hexdigest(),
        "error": None,
    }
    _record_execution(
        store,
        invocation,
        execution,
        detail=f"Differential comparison of {left_command!r} and {right_command!r} over {cases_run} cases",
        scope=(
            "Each corpus line was passed as identical stdin bytes. Compared exit codes and "
            "complete stdout digests and byte counts"
            + (" plus stderr digests" if compare_stderr else "")
            + ". Equal failures can still match; inspect non-zero child run count."
        ),
        run_id=run_id,
    )
    for item in counterexamples:
        store.add_finding(
            {
                "finding_id": str(uuid4()),
                "timestamp": utc_now(),
                "severity": "UNTRIAGED",
                "title": "Differential behavior mismatch",
                "kind": "differential-mismatch",
                "confirmed": False,
                "case_index": item["case_index"],
                "artifact": item["artifact"],
                "input_sha256": item["input_sha256"],
                "left_command": left,
                "right_command": right,
                "root_cause": "Not established; reproduce and minimize before confirming a defect.",
            }
        )
    report = {
        "run_id": run_id,
        "inputs": inputs.relative_to(store.root).as_posix(),
        "left_command": left,
        "right_command": right,
        "cases_run": cases_run,
        "mismatch_count": mismatch_count,
        "nonzero_child_runs": nonzero_run_count,
        "timeout_count": timeout_count,
        "mismatches_not_saved": max(0, mismatch_count - len(counterexamples)),
        "counterexamples": counterexamples,
        "exit_code": execution["exit_code"],
        "timed_out": execution["timed_out"],
        "comparison": "process exit code and full stdout SHA-256 plus byte count"
        + (" and stderr SHA-256 plus byte count" if compare_stderr else ""),
        "limitations": [
            "Differential agreement does not prove either implementation is correct.",
            "Matching non-zero exits can represent identical failures, not successful behavior; the aggregate run is marked FAIL.",
            "A mismatch remains untriaged until reproduced, minimized, and understood.",
            "At most 100 counterexample artifacts are retained per run.",
            "Commands are user-supplied and run locally; use isolated, non-production targets.",
        ],
    }
    report_path = output_dir / "report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    store.add_evidence(
        EvidenceRecord(
            kind="observation",
            detail=f"Differential run report: {report_path.relative_to(store.root).as_posix()}",
            repository=str(store.root),
            file_path=report_path.relative_to(store.root).as_posix(),
        )
    )
    return report
