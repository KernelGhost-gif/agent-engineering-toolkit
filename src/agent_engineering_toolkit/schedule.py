"""Deterministic exploration of cooperative task interleavings."""

from __future__ import annotations

import hashlib
import json
import re
import runpy
import sys
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import uuid4

from .models import EvidenceRecord, utc_now
from .store import StateStore

_SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|refresh[_-]?token|password|secret|authorization)"
    r"(\s*[:=]\s*)([^\s,;]+)"
)
_MAX_TASKS = 8
_MAX_OPERATIONS = 200
_MAX_FAILURE_ARTIFACTS = 100


@dataclass(slots=True)
class ScheduleScenario:
    """Fresh task operations and predicates for one complete schedule replay.

    Each operation is an explicit cooperative scheduling boundary. The factory
    must return fresh state and fresh callables every time it is invoked.
    """

    tasks: Mapping[str, Sequence[Callable[[], Any]]]
    invariant: Callable[[], bool] | None = None
    postcondition: Callable[[], bool] | None = None


def _redact(value: str, limit: int = 1200) -> str:
    return _SECRET.sub(r"\1\2[REDACTED]", value)[:limit]


def _validate_scenario(scenario: ScheduleScenario) -> dict[str, int]:
    if not isinstance(scenario, ScheduleScenario):
        raise ValueError("build_scenario() must return a ScheduleScenario instance.")
    if not isinstance(scenario.tasks, Mapping) or not scenario.tasks:
        raise ValueError("A schedule scenario must define at least one task.")
    if len(scenario.tasks) > _MAX_TASKS:
        raise ValueError(f"A schedule scenario may define at most {_MAX_TASKS} tasks.")
    if scenario.invariant is not None and not callable(scenario.invariant):
        raise ValueError("Scenario invariant must be callable or None.")
    if scenario.postcondition is not None and not callable(scenario.postcondition):
        raise ValueError("Scenario postcondition must be callable or None.")

    lengths: dict[str, int] = {}
    total = 0
    for name, operations in scenario.tasks.items():
        if not isinstance(name, str) or not name.strip() or len(name) > 64:
            raise ValueError("Task names must be non-empty strings of at most 64 characters.")
        if not isinstance(operations, Sequence) or isinstance(operations, (str, bytes, bytearray)):
            raise ValueError(f"Operations for task {name!r} must be a list or tuple.")
        if not operations:
            raise ValueError(f"Task {name!r} must contain at least one operation.")
        if any(not callable(operation) for operation in operations):
            raise ValueError(f"Every operation in task {name!r} must be callable.")
        lengths[name] = len(operations)
        total += len(operations)
    if total > _MAX_OPERATIONS:
        raise ValueError(f"A schedule scenario may contain at most {_MAX_OPERATIONS} operations.")
    return lengths


def _iter_schedules(lengths: Mapping[str, int]) -> Iterator[tuple[str, ...]]:
    names = sorted(lengths)
    remaining = dict(lengths)
    total = sum(remaining.values())
    prefix: list[str] = []

    def visit() -> Iterator[tuple[str, ...]]:
        if len(prefix) == total:
            yield tuple(prefix)
            return
        for name in names:
            if remaining[name] == 0:
                continue
            remaining[name] -= 1
            prefix.append(name)
            yield from visit()
            prefix.pop()
            remaining[name] += 1

    yield from visit()


def _predicate_result(predicate: Callable[[], bool], label: str) -> tuple[bool, str | None]:
    try:
        result = predicate()
    except Exception as error:
        return False, f"{label} raised {_redact(type(error).__name__ + ': ' + str(error))}"
    if type(result) is not bool:
        return False, f"{label} must return bool, not {type(result).__name__}."
    if not result:
        return False, f"{label} returned false."
    return True, None


def _scenario_path(root: Path, supplied: str) -> Path:
    candidate = Path(supplied)
    candidate = candidate if candidate.is_absolute() else root / candidate
    if candidate.is_symlink():
        raise ValueError("Schedule scenario must not be a symbolic link.")
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        raise ValueError(f"Schedule scenario resolves outside the repository: {supplied}") from None
    if not resolved.is_file() or resolved.suffix != ".py":
        raise ValueError("Schedule scenario must be an existing Python file inside the repository.")
    return resolved


def run_schedule_exploration(
    store: StateStore,
    scenario_value: str,
    max_schedules: int = 1000,
    max_steps: int = 200,
) -> dict[str, Any]:
    """Replay every bounded interleaving of user-declared cooperative operations."""
    if not 1 <= max_schedules <= 10000:
        raise ValueError("max_schedules must be between 1 and 10000.")
    if not 1 <= max_steps <= _MAX_OPERATIONS:
        raise ValueError(f"max_steps must be between 1 and {_MAX_OPERATIONS}.")

    scenario_path = _scenario_path(store.root, scenario_value)
    scenario_import_paths = [str(store.root), str(scenario_path.parent)]
    for import_path in reversed(scenario_import_paths):
        if import_path not in sys.path:
            sys.path.insert(0, import_path)
    namespace = runpy.run_path(str(scenario_path))
    factory = namespace.get("build_scenario")
    if not callable(factory):
        raise ValueError("Schedule scenario must define build_scenario() and return ScheduleScenario.")

    try:
        first_scenario = factory()
    except Exception as error:
        raise RuntimeError(
            "build_scenario() failed before exploration: "
            + _redact(type(error).__name__ + ": " + str(error))
        ) from error
    lengths = _validate_scenario(first_scenario)
    operation_count = sum(lengths.values())
    if operation_count > max_steps:
        raise ValueError(
            f"Scenario has {operation_count} operations, exceeding --max-steps {max_steps}."
        )

    run_id = str(uuid4())
    started = time.monotonic()
    run_dir = store.state_dir / "schedule-runs" / run_id
    failure_dir = run_dir / "failures"
    failure_dir.mkdir(parents=True, exist_ok=True)

    schedules_explored = schedules_failed = 0
    saved_failures: list[dict[str, Any]] = []
    failures_not_saved = 0
    truncated = False

    for schedule in _iter_schedules(lengths):
        if schedules_explored >= max_schedules:
            truncated = True
            break
        schedules_explored += 1
        failure_kind: str | None = None
        failure_message: str | None = None
        trace: list[dict[str, Any]] = []

        try:
            scenario = first_scenario if schedules_explored == 1 else factory()
            current_lengths = _validate_scenario(scenario)
            if current_lengths != lengths:
                raise ValueError("build_scenario() returned a different task layout between replays.")

            if scenario.invariant is not None:
                valid, message = _predicate_result(scenario.invariant, "Invariant")
                if not valid:
                    failure_kind, failure_message = "INVARIANT", message

            cursors = {name: 0 for name in lengths}
            for ordinal, task_name in enumerate(schedule, start=1):
                if failure_kind:
                    break
                task_step = cursors[task_name]
                operation = scenario.tasks[task_name][task_step]
                try:
                    value = operation()
                    if hasattr(value, "__await__"):
                        close = getattr(value, "close", None)
                        if callable(close):
                            close()
                        raise TypeError("Schedule operations must be synchronous callables.")
                    event = _redact(value) if isinstance(value, str) else "operation completed"
                except Exception as error:
                    failure_kind = "OPERATION_EXCEPTION"
                    failure_message = _redact(type(error).__name__ + ": " + str(error))
                    trace.append({
                        "ordinal": ordinal, "task": task_name,
                        "task_step": task_step + 1, "event": "operation raised an exception",
                    })
                    break

                cursors[task_name] += 1
                trace.append({
                    "ordinal": ordinal, "task": task_name,
                    "task_step": task_step + 1, "event": event[:240],
                })
                if scenario.invariant is not None:
                    valid, message = _predicate_result(scenario.invariant, "Invariant")
                    if not valid:
                        failure_kind, failure_message = "INVARIANT", message
                        break

            if not failure_kind and scenario.postcondition is not None:
                valid, message = _predicate_result(scenario.postcondition, "Postcondition")
                if not valid:
                    failure_kind, failure_message = "POSTCONDITION", message
        except Exception as error:
            failure_kind = "SCENARIO_ERROR"
            failure_message = _redact(type(error).__name__ + ": " + str(error))

        if failure_kind:
            schedules_failed += 1
            if len(saved_failures) < _MAX_FAILURE_ARTIFACTS:
                failure_number = len(saved_failures) + 1
                artifact = failure_dir / f"failure-{failure_number:03d}.json"
                failure = {
                    "schedule_index": schedules_explored,
                    "schedule": list(schedule),
                    "failure_kind": failure_kind,
                    "failure": failure_message,
                    "trace": trace,
                }
                artifact.write_text(json.dumps(failure, indent=2), encoding="utf-8")
                relative_artifact = artifact.relative_to(store.root).as_posix()
                saved_failures.append({
                    "schedule_index": schedules_explored,
                    "schedule": list(schedule),
                    "failure_kind": failure_kind,
                    "failure": failure_message,
                    "artifact": relative_artifact,
                })
            else:
                failures_not_saved += 1

    complete = not truncated
    exit_code = 1 if schedules_failed else (2 if truncated else 0)
    duration = round(time.monotonic() - started, 3)
    report = {
        "run_id": run_id,
        "scenario": scenario_path.relative_to(store.root).as_posix(),
        "task_count": len(lengths),
        "operations_per_schedule": operation_count,
        "task_operation_counts": lengths,
        "max_schedules": max_schedules,
        "max_steps": max_steps,
        "schedules_explored": schedules_explored,
        "schedules_passed": schedules_explored - schedules_failed,
        "schedules_failed": schedules_failed,
        "failures_not_saved": failures_not_saved,
        "failures": saved_failures,
        "complete": complete,
        "truncated": truncated,
        "exit_code": exit_code,
        "duration_seconds": duration,
        "limitations": [
            "Only interleavings between explicitly declared synchronous operations are explored.",
            "This does not control or observe arbitrary OS threads, processes, locks, or scheduler decisions.",
            "Each schedule is replayed from a fresh build_scenario() result; external side effects are not rolled back.",
            "A passing bounded exploration is not proof that unmodelled operations or real threaded execution are safe.",
            "At most 100 failing schedule traces are saved; all failures are counted.",
        ],
    }

    report_path = run_dir / "report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    command = [
        "aet-schedule", "explore", "--scenario", scenario_path.relative_to(store.root).as_posix(),
        "--max-schedules", str(max_schedules), "--max-steps", str(max_steps),
    ]
    result_label = "PASS" if exit_code == 0 else "FAIL"
    summary = (
        f"Explored {schedules_explored} schedules; "
        f"failed={schedules_failed}; complete={complete}."
    )
    evidence = EvidenceRecord(
        kind="test",
        detail=f"Deterministic cooperative schedule exploration: {summary}",
        repository=str(store.root),
        command=command,
        exit_code=exit_code,
        timed_out=False,
        run_id=run_id,
        environment=json.dumps({"python": sys.version, "platform": sys.platform}),
        test_scope=(
            "Enumerated task interleavings at explicit synchronous operation boundaries. "
            "Checked the invariant initially and after each operation, then the postcondition."
        ),
        output_excerpt=summary,
    )
    store.add_evidence(evidence)
    store.add_test_run({
        "run_id": run_id,
        "timestamp": utc_now(),
        "command": command,
        "cwd": str(store.root),
        "environment": {"python": sys.version, "platform": sys.platform},
        "exit_code": exit_code,
        "timed_out": False,
        "duration_seconds": duration,
        "stdout": summary,
        "stderr": "",
        "stdout_bytes": len(summary.encode("utf-8")),
        "stderr_bytes": 0,
        "stdout_sha256": hashlib.sha256(summary.encode("utf-8")).hexdigest(),
        "stderr_sha256": hashlib.sha256(b"").hexdigest(),
        "error": None,
        "result": result_label,
        "evidence_id": evidence.evidence_id,
        "test_scope": evidence.test_scope,
    })

    for failure in saved_failures:
        store.add_finding({
            "finding_id": str(uuid4()),
            "timestamp": utc_now(),
            "severity": "UNTRIAGED",
            "title": "Cooperative schedule violates a declared condition",
            "kind": "schedule-failure",
            "confirmed": False,
            "source_file": scenario_path.relative_to(store.root).as_posix(),
            "schedule_index": failure["schedule_index"],
            "schedule": failure["schedule"],
            "failure_kind": failure["failure_kind"],
            "artifact": failure["artifact"],
            "root_cause": "Not established; reproduce the recorded schedule and inspect the scenario model.",
        })

    store.add_evidence(EvidenceRecord(
        kind="observation",
        detail=f"Schedule exploration report: {report_path.relative_to(store.root).as_posix()}",
        repository=str(store.root),
        file_path=report_path.relative_to(store.root).as_posix(),
    ))
    return report
