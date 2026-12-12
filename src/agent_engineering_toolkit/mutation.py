"""Bounded Python AST mutation testing in isolated disposable workspaces."""

from __future__ import annotations

import ast
import difflib
import json
import os
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

from .models import EvidenceRecord, utc_now
from .runner import run_command
from .store import StateStore

_MUTATIONS: dict[type[ast.AST], type[ast.AST]] = {
    ast.Add: ast.Sub,
    ast.Sub: ast.Add,
    ast.Mult: ast.FloorDiv,
    ast.FloorDiv: ast.Mult,
    ast.Div: ast.Mult,
    ast.Mod: ast.Mult,
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.Lt: ast.GtE,
    ast.LtE: ast.Gt,
    ast.Gt: ast.LtE,
    ast.GtE: ast.Lt,
    ast.And: ast.Or,
    ast.Or: ast.And,
}
_SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|refresh[_-]?token|password|secret|authorization)"
    r"(\s*[:=]\s*)([^\s,;]+)"
)
_EXCLUDED = {
    ".git", ".aet", ".venv", "venv", "__pycache__", ".pytest_cache",
    ".hypothesis", ".ruff_cache", "node_modules", "dist", "build", "coverage",
}


def _redact(value: str) -> str:
    return _SECRET.sub(r"\1\2[REDACTED]", value)


def _ignore_copy(directory: str, names: list[str]) -> set[str]:
    ignored: set[str] = set()
    for name in names:
        path = Path(directory) / name
        if name in _EXCLUDED or name.endswith(".egg-info") or path.is_symlink():
            ignored.add(name)
    return ignored


def _tree_size(root: Path) -> tuple[int, int]:
    total_bytes = 0
    total_files = 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [
            name for name in dirs
            if name not in _EXCLUDED and not (Path(directory) / name).is_symlink()
        ]
        for name in files:
            path = Path(directory) / name
            if name.endswith(".egg-info") or path.is_symlink():
                continue
            try:
                total_bytes += path.stat().st_size
            except OSError:
                continue
            total_files += 1
    return total_bytes, total_files


def _inside_root(root: Path, supplied: str) -> Path:
    candidate = Path(supplied)
    candidate = candidate.resolve() if candidate.is_absolute() else (root / candidate).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError:
        raise ValueError(f"Mutation source resolves outside the repository: {supplied}") from None
    return candidate


def _operator_sites(tree: ast.AST, relative_path: str) -> list[dict[str, Any]]:
    sites: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        operators: list[ast.AST] = []
        if isinstance(node, (ast.BinOp, ast.BoolOp, ast.UnaryOp)):
            operators = [node.op]
        elif isinstance(node, ast.Compare):
            operators = list(node.ops)
        for index, operator in enumerate(operators):
            replacement = _MUTATIONS.get(type(operator))
            if replacement is None:
                continue
            sites.append(
                {
                    "source": relative_path,
                    "line": getattr(node, "lineno", 1),
                    "column": getattr(node, "col_offset", 0),
                    "node_kind": type(node).__name__,
                    "operator_index": index,
                    "from_operator": type(operator).__name__,
                    "to_operator": replacement.__name__,
                }
            )
    return sites


def _apply_site(tree: ast.Module, site: dict[str, Any]) -> ast.Module:
    target = (
        site["line"], site["column"], site["node_kind"], site["operator_index"],
        site["from_operator"],
    )
    changed = False

    class Mutator(ast.NodeTransformer):
        def _matches(self, node: ast.AST) -> bool:
            return (
                getattr(node, "lineno", None) == target[0]
                and getattr(node, "col_offset", None) == target[1]
                and type(node).__name__ == target[2]
            )

        def visit_BinOp(self, node: ast.BinOp) -> ast.AST:
            nonlocal changed
            self.generic_visit(node)
            if (
                not changed and self._matches(node) and target[3] == 0
                and type(node.op).__name__ == target[4]
            ):
                node.op = _MUTATIONS[type(node.op)]()
                changed = True
            return node

        def visit_BoolOp(self, node: ast.BoolOp) -> ast.AST:
            nonlocal changed
            self.generic_visit(node)
            if (
                not changed and self._matches(node) and target[3] == 0
                and type(node.op).__name__ == target[4]
            ):
                node.op = _MUTATIONS[type(node.op)]()
                changed = True
            return node

        def visit_UnaryOp(self, node: ast.UnaryOp) -> ast.AST:
            nonlocal changed
            self.generic_visit(node)
            if (
                not changed and self._matches(node) and target[3] == 0
                and type(node.op).__name__ == target[4]
            ):
                node.op = _MUTATIONS[type(node.op)]()
                changed = True
            return node

        def visit_Compare(self, node: ast.Compare) -> ast.AST:
            nonlocal changed
            self.generic_visit(node)
            if not changed and self._matches(node):
                index = target[3]
                if index < len(node.ops) and type(node.ops[index]).__name__ == target[4]:
                    node.ops[index] = _MUTATIONS[type(node.ops[index])]()
                    changed = True
            return node

    mutated = Mutator().visit(tree)
    if not changed or not isinstance(mutated, ast.Module):
        raise ValueError("Could not apply the selected AST mutation.")
    ast.fix_missing_locations(mutated)
    compile(mutated, site["source"], "exec")
    return mutated


def _store_execution(
    store: StateStore,
    command: list[str],
    execution: dict[str, Any],
    cwd: Path,
    *,
    detail: str,
    scope: str,
) -> dict[str, Any]:
    run_id = str(uuid4())
    timestamp = utc_now()
    exit_code = execution["exit_code"]
    timed_out = execution["timed_out"]
    result_label = "PASS" if exit_code == 0 and not timed_out else "FAIL"
    environment = {"python": sys.version, "platform": sys.platform}
    stdout = _redact(execution["stdout"])
    stderr = _redact(execution["stderr"])
    evidence = EvidenceRecord(
        kind="test",
        detail=f"{detail}; result={result_label}.",
        repository=str(store.root),
        command=command,
        exit_code=exit_code,
        timed_out=timed_out,
        run_id=run_id,
        environment=json.dumps(environment),
        test_scope=scope,
        output_excerpt=(stdout + "\n" + stderr)[-12000:],
    )
    run = {
        "run_id": run_id,
        "timestamp": timestamp,
        "command": command,
        "cwd": str(cwd),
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
        "result": result_label,
        "evidence_id": evidence.evidence_id,
        "test_scope": scope,
    }
    store.add_evidence(evidence)
    store.add_test_run(run)
    return run


def run_mutation(
    store: StateStore,
    source_values: list[str],
    test_command: list[str],
    max_mutants: int = 30,
    timeout_seconds: int = 60,
    max_total_duration_seconds: int = 600,
) -> dict[str, Any]:
    if not source_values:
        raise ValueError("Supply at least one --source Python file.")
    if not test_command:
        raise ValueError("Supply a test command.")
    if not 1 <= max_mutants <= 100:
        raise ValueError("max_mutants must be between 1 and 100.")
    if not 1 <= timeout_seconds <= 600:
        raise ValueError("Mutation test timeout must be between 1 and 600 seconds.")
    if not 1 <= max_total_duration_seconds <= 3600:
        raise ValueError("Mutation total duration must be between 1 and 3600 seconds.")

    sources: dict[str, tuple[str, ast.Module]] = {}
    sites: list[dict[str, Any]] = []
    for supplied in source_values:
        path = _inside_root(store.root, supplied)
        if path.is_symlink() or not path.is_file() or path.suffix != ".py":
            raise ValueError(f"Mutation source must be a regular Python file inside the repository: {supplied}")
        relative = path.relative_to(store.root).as_posix()
        if relative in sources:
            continue
        text = path.read_text(encoding="utf-8")
        try:
            tree = ast.parse(text, filename=relative)
        except SyntaxError as error:
            raise ValueError(f"Cannot parse mutation source {relative}: {error}") from error
        sources[relative] = (text, tree)
        sites.extend(_operator_sites(tree, relative))

    if not sites:
        raise ValueError("No supported mutation operators were found in the selected source files.")
    sites = sites[:max_mutants]

    total_bytes, total_files = _tree_size(store.root)
    if total_bytes > 50 * 1024 * 1024:
        raise ValueError("Mutation testing is limited to repositories below 50 MiB of copied files.")
    if total_files > 20000:
        raise ValueError("Mutation testing is limited to repositories below 20,000 copied files.")

    started = time.monotonic()
    run_id = str(uuid4())
    run_dir = store.state_dir / "mutation-runs" / run_id
    snapshot = run_dir / "snapshot"
    report_dir = run_dir / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    shutil.copytree(store.root, snapshot, ignore=_ignore_copy, symlinks=True)

    baseline_workspace = run_dir / "baseline-workspace"
    shutil.copytree(snapshot, baseline_workspace, ignore=_ignore_copy, symlinks=True)
    base_env = os.environ.copy()
    project_paths = [str(baseline_workspace), str(baseline_workspace / "src")]
    if base_env.get("PYTHONPATH"):
        project_paths.append(base_env["PYTHONPATH"])
    base_env["PYTHONPATH"] = os.pathsep.join(project_paths)
    baseline = run_command(
        test_command,
        baseline_workspace,
        min(timeout_seconds, max_total_duration_seconds),
        env=base_env,
    )
    baseline_run = _store_execution(
        store,
        test_command,
        baseline,
        baseline_workspace,
        detail="Mutation testing baseline suite",
        scope="Baseline test command executed in an isolated working copy before mutation.",
    )
    shutil.rmtree(baseline_workspace, ignore_errors=True)
    if baseline["exit_code"] != 0 or baseline["timed_out"]:
        report = {
            "run_id": run_id,
            "baseline_passed": False,
            "baseline_run_id": baseline_run["run_id"],
            "mutants_generated": len(sites),
            "mutants_executed": 0,
            "mutation_score_percent": None,
            "max_total_duration_seconds": max_total_duration_seconds,
            "duration_seconds": round(time.monotonic() - started, 3),
            "reason": "Baseline test command did not pass; mutation scores would be meaningless.",
            "limitations": [
                "Baseline failure or timeout prevents mutation execution.",
                "The snapshot excludes common VCS, virtual-environment, cache, and AET state directories.",
            ],
        }
        (report_dir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        shutil.rmtree(snapshot, ignore_errors=True)
        return report

    mutants: list[dict[str, Any]] = []
    killed = survived = timed_out = 0
    budget_exhausted = False
    for index, site in enumerate(sites, start=1):
        remaining = max_total_duration_seconds - (time.monotonic() - started)
        if remaining < 1:
            budget_exhausted = True
            break
        relative = site["source"]
        original_text, _ = sources[relative]
        mutated_tree = _apply_site(ast.fix_missing_locations(ast.parse(original_text)), site)
        mutated_text = ast.unparse(mutated_tree) + "\n"
        patch_path = report_dir / f"mutant-{index:03d}.patch"
        patch = "".join(
            difflib.unified_diff(
                original_text.splitlines(keepends=True),
                mutated_text.splitlines(keepends=True),
                fromfile=f"a/{relative}",
                tofile=f"b/{relative}",
            )
        )
        patch_path.write_text(patch, encoding="utf-8")

        workspace = run_dir / f"workspace-{index:03d}"
        shutil.copytree(snapshot, workspace, ignore=_ignore_copy, symlinks=True)
        mutated_file = workspace / relative
        mutated_file.write_text(mutated_text, encoding="utf-8")
        env = os.environ.copy()
        project_paths = [str(workspace), str(workspace / "src")]
        if env.get("PYTHONPATH"):
            project_paths.append(env["PYTHONPATH"])
        env["PYTHONPATH"] = os.pathsep.join(project_paths)
        execution = run_command(
            test_command, workspace, min(timeout_seconds, max(1, int(remaining))), env=env
        )
        run_record = _store_execution(
            store,
            test_command,
            execution,
            workspace,
            detail=(
                f"Mutation {index}: {relative}:{site['line']} "
                f"{site['from_operator']}->{site['to_operator']}"
            ),
            scope=(
                "Test command executed against a disposable repository copy with one AST operator mutation. "
                "A non-zero exit is treated as a killed mutant but must be reviewed for failure cause."
            ),
        )
        if execution["timed_out"]:
            status = "TIMED_OUT"
            timed_out += 1
        elif execution["exit_code"] == 0:
            status = "SURVIVED"
            survived += 1
        else:
            status = "KILLED"
            killed += 1

        mutant = {
            **site,
            "mutant_id": f"{index:03d}",
            "status": status,
            "patch": patch_path.relative_to(store.root).as_posix(),
            "test_run_id": run_record["run_id"],
            "evidence_id": run_record["evidence_id"],
            "exit_code": execution["exit_code"],
            "timed_out": execution["timed_out"],
            "stdout_excerpt": _redact(execution["stdout"])[-2000:],
            "stderr_excerpt": _redact(execution["stderr"])[-2000:],
        }
        mutants.append(mutant)
        if status == "SURVIVED":
            store.add_finding(
                {
                    "finding_id": str(uuid4()),
                    "timestamp": utc_now(),
                    "severity": "UNTRIAGED",
                    "title": "Mutation survived the configured test suite",
                    "kind": "mutation-survivor",
                    "confirmed": False,
                    "source_file": relative,
                    "source_location": f"line {site['line']}, column {site['column']}",
                    "mutation": f"{site['from_operator']} -> {site['to_operator']}",
                    "artifact": mutant["patch"],
                    "root_cause": "Possible test gap or equivalent mutation; inspect the patch and test scope.",
                }
            )
        shutil.rmtree(workspace, ignore_errors=True)

    denominator = killed + survived
    score = round((killed / denominator) * 100, 2) if denominator else None
    report = {
        "run_id": run_id,
        "baseline_passed": True,
        "baseline_run_id": baseline_run["run_id"],
        "sources": list(sources),
        "test_command": test_command,
        "timeout_seconds": timeout_seconds,
        "max_total_duration_seconds": max_total_duration_seconds,
        "duration_seconds": round(time.monotonic() - started, 3),
        "budget_exhausted": budget_exhausted,
        "mutants_generated": len(sites),
        "mutants_executed": len(mutants),
        "mutants_not_executed": len(sites) - len(mutants),
        "killed": killed,
        "survived": survived,
        "timed_out": timed_out,
        "mutation_score_percent": score,
        "mutants": mutants,
        "limitations": [
            "Only the supported AST operator substitutions are generated; this is not a complete mutation model.",
            "A killed mutant means the configured command exited non-zero, not necessarily that an assertion detected the intended semantic defect.",
            "A surviving mutant may be equivalent or outside the exercised test paths; survivors are untriaged.",
            "The score excludes timed-out mutants and is not directly comparable across different mutant sets or test commands.",
            "The suite runs in a disposable copy, but it can still access networks or external services if the test command does so.",
        ],
    }
    (report_dir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    shutil.rmtree(snapshot, ignore_errors=True)
    return report
