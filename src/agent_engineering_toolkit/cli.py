"""Command-line interface for task setup, evidence, tests, hooks, and reports."""

from __future__ import annotations

import argparse
import json
import platform
import re
import shlex
import shutil
import sys
from pathlib import Path
from uuid import uuid4

from . import __version__
from .dashboard import serve_dashboard
from .deep_testing import run_differential, run_fuzz
from .evidence import write_report
from .hooks import run_hook
from .models import ClaimClass, ClaimRecord, EvidenceRecord, TaskContract, utc_now
from .mutation import run_mutation
from .policy import PolicyEngine
from .runner import run_command
from .schedule import run_schedule_exploration
from .security import run_security_scan
from .store import StateStore
from .visual import inspect_url

_SECRET = re.compile(
    r"(?i)(api[_-]?key|access[_-]?token|refresh[_-]?token|password|secret|authorization)"
    r"(\s*[:=]\s*)([^\s,;]+)"
)


def redact(text: str, limit: int = 12000) -> str:
    return _SECRET.sub(r"\1\2[REDACTED]", text)[:limit]


def _root(args: argparse.Namespace) -> Path:
    root = Path(getattr(args, "root", None) or Path.cwd()).resolve()
    if not root.is_dir():
        raise ValueError(f"Project root does not exist: {root}")
    return root


def _store(args: argparse.Namespace) -> StateStore:
    return StateStore(_root(args))


def _add_list(parser: argparse.ArgumentParser, name: str, dest: str) -> None:
    parser.add_argument(name, dest=dest, action="append", default=[])


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aet",
        description="Local-first engineering controls for AI coding agents.",
    )
    parser.add_argument("--root", help="Repository root (defaults to the current directory).")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    init = commands.add_parser("init", help="Create the persistent task contract.")
    init.add_argument("--objective", required=True)
    for flag, dest in (
        ("--requirement", "requirements"), ("--acceptance", "acceptance_criteria"),
        ("--required-path", "required_paths"), ("--allow", "allowed_paths"),
        ("--prohibit", "prohibited_paths"), ("--dependency", "dependencies"),
        ("--completion", "completion_conditions"),
    ):
        _add_list(init, flag, dest)
    init.add_argument("--advisory", action="store_true", help="Log out-of-scope edits without blocking them.")
    init.add_argument("--replace", action="store_true", help="Explicitly replace an existing contract.")

    commands.add_parser("status", help="Show persisted task, evidence, and test state.")
    commands.add_parser("context", help="Print compact task context for an agent.")
    commands.add_parser("export", help="Refresh the human-readable .aet audit exports.")

    policy = commands.add_parser("policy", help="Evaluate a proposed operation.")
    policy_commands = policy.add_subparsers(dest="policy_command", required=True)
    evaluate = policy_commands.add_parser("evaluate")
    evaluate.add_argument("--operation", required=True)
    evaluate.add_argument("--target")
    evaluate.add_argument("--command-text")

    evidence = commands.add_parser("evidence", help="Record source evidence.")
    evidence_commands = evidence.add_subparsers(dest="evidence_command", required=True)
    evidence_add = evidence_commands.add_parser("add")
    evidence_add.add_argument("--kind", required=True, choices=[
        "file", "command", "url", "observation", "screenshot"
    ])
    evidence_add.add_argument("--detail", required=True)
    evidence_add.add_argument("--file")
    evidence_add.add_argument("--line-start", type=int)
    evidence_add.add_argument("--line-end", type=int)
    evidence_add.add_argument("--source-url")
    evidence_add.add_argument("--publisher")
    evidence_add.add_argument("--passage")
    evidence_add.add_argument("--publication-date")
    evidence_add.add_argument("--test-scope")
    evidence_add.add_argument("--environment")
    evidence_add.add_argument("--output-excerpt")

    claim = commands.add_parser("claim", help="Record a factual claim and its evidence links.")
    claim_commands = claim.add_subparsers(dest="claim_command", required=True)
    claim_add = claim_commands.add_parser("add")
    claim_add.add_argument("--text", required=True)
    claim_add.add_argument("--classification", required=True, choices=[c.value for c in ClaimClass])
    _add_list(claim_add, "--evidence", "evidence_ids")
    claim_add.add_argument("--non-consequential", action="store_true")

    test = commands.add_parser("test", help="Inspect available test tools or record a real test run.")
    test_commands = test.add_subparsers(dest="test_command", required=True)
    test_commands.add_parser("profile")
    test_run = test_commands.add_parser("run")
    test_run.add_argument("--timeout", type=int, default=300)
    test_run.add_argument("argv", nargs=argparse.REMAINDER, help="Command and arguments after --.")

    visual = commands.add_parser("visual", help="Inspect a running web UI using Playwright.")
    visual_commands = visual.add_subparsers(dest="visual_command", required=True)
    visual_inspect = visual_commands.add_parser("inspect")
    visual_inspect.add_argument("--url", required=True)
    visual_inspect.add_argument("--browser", choices=["chromium", "firefox", "webkit"], default="chromium")
    visual_inspect.add_argument("--viewport", action="append", default=[])
    visual_inspect.add_argument("--timeout", type=int, default=30000)

    hook = commands.add_parser("hook", help="Run a provider lifecycle hook using stdin JSON.")
    hook.add_argument("provider", choices=["codex", "claude", "antigravity"])

    report = commands.add_parser("report", help="Generate a provenance-checked engineering report.")
    report.add_argument("--output", default=".aet/verification-report.md")
    report.add_argument("--strict", action="store_true", help="Exit non-zero when any claim is not eligible.")

    dashboard = commands.add_parser("dashboard", help="Serve a read-only dashboard on loopback.")
    dashboard.add_argument("--host", default="127.0.0.1")
    dashboard.add_argument("--port", type=int, default=8765)

    fuzz = commands.add_parser("fuzz", help="Run bounded coverage-guided fuzzing with Atheris.")
    fuzz_commands = fuzz.add_subparsers(dest="fuzz_command", required=True)
    fuzz_run = fuzz_commands.add_parser("run")
    fuzz_run.add_argument("--target", required=True, help="A Python Atheris target inside this repository.")
    fuzz_run.add_argument("--duration", type=int, default=30)
    fuzz_run.add_argument("--max-input-len", type=int, default=4096)

    differential = commands.add_parser("differential", help="Compare two executables against identical input lines.")
    differential_commands = differential.add_subparsers(dest="differential_command", required=True)
    compare = differential_commands.add_parser("compare")
    compare.add_argument("--inputs", required=True, help="Line-oriented corpus file inside this repository.")
    compare.add_argument("--left-command", required=True, help="Reference executable and arguments.")
    compare.add_argument("--right-command", required=True, help="Candidate executable and arguments.")
    compare.add_argument("--max-cases", type=int, default=100)
    compare.add_argument("--timeout", type=int, default=5)
    compare.add_argument("--compare-stderr", action="store_true")

    mutation = commands.add_parser("mutation", help="Run bounded AST mutation testing in an isolated project copy.")
    mutation_commands = mutation.add_subparsers(dest="mutation_command", required=True)
    mutation_run = mutation_commands.add_parser("run")
    mutation_run.add_argument("--source", action="append", required=True, dest="sources")
    mutation_run.add_argument("--test-command", required=True, help="Test command string; parsed into argv without a shell.")
    mutation_run.add_argument("--max-mutants", type=int, default=30)
    mutation_run.add_argument("--timeout", type=int, default=60)
    mutation_run.add_argument("--max-duration", type=int, default=600)
    mutation_run.add_argument("--strict", action="store_true", help="Exit non-zero when any mutant survives or times out.")

    schedule = commands.add_parser("schedule", help="Explore deterministic cooperative task interleavings.")
    schedule_commands = schedule.add_subparsers(dest="schedule_command", required=True)
    explore_schedule = schedule_commands.add_parser("explore")
    explore_schedule.add_argument("--scenario", required=True, help="Python scenario file inside this repository.")
    explore_schedule.add_argument("--max-schedules", type=int, default=1000)
    explore_schedule.add_argument("--max-steps", type=int, default=200)

    security = commands.add_parser("security", help="Run focused static security checks.")
    security_commands = security.add_subparsers(dest="security_command", required=True)
    security_scan = security_commands.add_parser("scan")
    security_scan.add_argument("--path", action="append", dest="paths", default=[], help="Python/text source or configuration file, or directory (repeatable; defaults to repository root).")
    security_scan.add_argument("--max-files", type=int, default=5000)
    baseline_group = security_scan.add_mutually_exclusive_group()
    baseline_group.add_argument("--baseline", help="Compare findings with a versioned JSON baseline.")
    baseline_group.add_argument("--write-baseline", dest="write_baseline", help="Create or replace a JSON baseline from a complete scan.")
    security_scan.add_argument("--strict", action="store_true", help="Exit non-zero when findings (or baseline-new findings) are present.")

    commands.add_parser("mcp", help="Run the local MCP server over stdio.")
    return parser


def _print_json(value: object) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=False, default=str))


def _init(args: argparse.Namespace) -> int:
    store = _store(args)
    if store.load_contract() and not args.replace:
        raise ValueError("A task contract already exists. Use --replace to replace it explicitly.")
    contract = TaskContract(
        objective=args.objective, requirements=args.requirements,
        acceptance_criteria=args.acceptance_criteria, required_paths=args.required_paths,
        allowed_paths=args.allowed_paths or ["."], prohibited_paths=args.prohibited_paths,
        dependencies=args.dependencies, completion_conditions=args.completion_conditions,
        strict_scope=not args.advisory,
    )
    store.save_contract(contract)
    print(f"Created task contract {contract.contract_id} in {store.state_dir}.")
    return 0


def _status(args: argparse.Namespace) -> int:
    data = _store(args).dashboard_data()
    contract = data["contract"]
    print(f"Project: {_root(args)}")
    print(f"Task: {contract['objective'] if contract else 'NOT INITIALIZED'}")
    print(f"State: {contract['status'] if contract else 'uninitialized'}")
    print(f"Claims: {data['counts']['claims']} ({data['counts']['verified_claims']} eligible with evidence)")
    print(f"Tests: {data['counts']['tests']} ({data['counts']['failed_tests']} failing or timed out)")
    print(f"Findings: {data['counts']['findings']}")
    print(f"Blocked operations: {data['counts']['blocked_operations']}")
    print(f"Persistent state: {_root(args) / '.aet'}")
    return 0


def _context(args: argparse.Namespace) -> int:
    contract = _store(args).load_contract()
    if not contract:
        print("No active task contract. Run aet init before modifying files.")
        return 1
    for label, value in (
        ("ACTIVE OBJECTIVE", contract.objective), ("REQUIREMENTS", contract.requirements),
        ("ACCEPTANCE", contract.acceptance_criteria), ("REQUIRED PATHS", contract.required_paths),
        ("ALLOWED PATHS", contract.allowed_paths), ("PROHIBITED PATHS", contract.prohibited_paths),
        ("OUTSTANDING WORK", contract.outstanding_work), ("VERIFIED FINDINGS", contract.verified_findings),
        ("UNRESOLVED QUESTIONS", contract.unresolved_questions),
    ):
        print(f"{label}: {value if isinstance(value, str) else json.dumps(value)}")
    print("Do not expand scope without updating this contract deliberately.")
    return 0


def _policy(args: argparse.Namespace) -> int:
    store = _store(args)
    decision = PolicyEngine(_root(args), store.load_contract()).evaluate(
        args.operation, args.target, args.command_text
    )
    _print_json(decision.to_dict())
    return 0 if decision.allowed else 2


def _add_evidence(args: argparse.Namespace) -> int:
    store = _store(args)
    evidence = EvidenceRecord(
        kind=args.kind, detail=args.detail, repository=str(_root(args)),
        file_path=args.file, line_start=args.line_start, line_end=args.line_end,
        source_url=args.source_url, publisher=args.publisher, passage=args.passage,
        publication_date=args.publication_date, retrieved_at=utc_now() if args.source_url else None,
        test_scope=args.test_scope, environment=args.environment,
        output_excerpt=redact(args.output_excerpt or ""),
    )
    store.add_evidence(evidence)
    print(evidence.evidence_id)
    return 0


def _add_claim(args: argparse.Namespace) -> int:
    store = _store(args)
    claim = ClaimRecord(
        text=args.text, classification=ClaimClass(args.classification),
        consequential=not args.non_consequential, evidence_ids=args.evidence_ids,
    )
    store.add_claim(claim)
    print(claim.claim_id)
    return 0


def _test_profile(args: argparse.Namespace) -> int:
    root = _root(args)
    profile = {
        "root": str(root),
        "detected_files": {
            name: (root / name).exists()
            for name in ("pyproject.toml", "package.json", "Cargo.toml", "go.mod", "pom.xml", "build.gradle")
        },
        "available_tools": {
            name: bool(shutil.which(name))
            for name in ("pytest", "ruff", "mypy", "coverage", "cargo", "go", "npm", "npx", "semgrep", "bandit")
        },
        "available_python_modules": {
            name: __import__("importlib.util", fromlist=["find_spec"]).find_spec(name) is not None
            for name in ("hypothesis", "atheris", "playwright")
        },
        "note": "Detection only. No test or scanner was executed by this command.",
    }
    _print_json(profile)
    return 0


def _test_run(args: argparse.Namespace) -> int:
    store = _store(args)
    argv = list(args.argv)
    if argv and argv[0] == "--":
        argv.pop(0)
    if not argv:
        raise ValueError("Supply a command after --, for example: aet test run -- python -m unittest.")
    if args.timeout < 1 or args.timeout > 86400:
        raise ValueError("--timeout must be between 1 and 86400 seconds.")
    timestamp = utc_now()
    run = run_command(argv, _root(args), args.timeout)
    stdout = redact(run["stdout"])
    stderr = redact(run["stderr"])
    timed_out = run["timed_out"]
    exit_code = run["exit_code"]
    outcome = "PASS" if exit_code == 0 and not timed_out else "FAIL"
    run_id = str(uuid4())
    evidence = EvidenceRecord(
        kind="test", detail=f"Executed {' '.join(shlex.quote(part) for part in argv)}; result={outcome}.",
        repository=str(_root(args)), command=argv, exit_code=exit_code, timed_out=timed_out,
        run_id=run_id, environment=json.dumps({"platform": platform.platform(), "python": platform.python_version()}),
        test_scope="Explicitly invoked command; see the run record for captured output.",
        output_excerpt=(stdout + "\n" + stderr)[-12000:],
    )
    result = {
        "run_id": run_id, "timestamp": timestamp, "command": argv,
        "cwd": str(_root(args)),
        "environment": {"platform": platform.platform(), "python": platform.python_version()},
        "exit_code": exit_code, "timed_out": timed_out,
        "duration_seconds": run["duration_seconds"],
        "stdout": stdout, "stderr": stderr, "error": redact(run["error"] or ""), "result": outcome,
        "stdout_bytes": run["stdout_bytes"], "stderr_bytes": run["stderr_bytes"],
        "stdout_sha256": run["stdout_sha256"], "stderr_sha256": run["stderr_sha256"],
        "evidence_id": evidence.evidence_id,
    }
    store.add_evidence(evidence)
    store.add_test_run(result)
    print(f"{outcome}: {' '.join(shlex.quote(part) for part in argv)}")
    print(f"Exit code: {exit_code}; timed_out: {timed_out}; duration: {run['duration_seconds']}s")
    print(f"Evidence: {evidence.evidence_id}")
    if run["error"]:
        print(run["error"], file=sys.stderr)
    return 0 if outcome == "PASS" else 1


def _mutation(args: argparse.Namespace) -> int:
    test_command = shlex.split(args.test_command, posix=(sys.platform != "win32"))
    result = run_mutation(
        _store(args), args.sources, test_command, args.max_mutants, args.timeout,
        args.max_duration,
    )
    _print_json(result)
    if not result["baseline_passed"]:
        return 1
    if args.strict and (
        result["survived"] > 0 or result["timed_out"] > 0 or result.get("budget_exhausted", False)
    ):
        return 1
    return 0


def _security(args: argparse.Namespace) -> int:
    result = run_security_scan(
        _store(args), args.paths, args.max_files, args.strict,
        args.baseline, args.write_baseline,
    )
    _print_json(result)
    return result["exit_code"]


def _schedule(args: argparse.Namespace) -> int:
    result = run_schedule_exploration(
        _store(args), args.scenario, args.max_schedules, args.max_steps
    )
    _print_json(result)
    return 0 if result["exit_code"] == 0 else 1


def _fuzz(args: argparse.Namespace) -> int:
    result = run_fuzz(_store(args), args.target, args.duration, args.max_input_len)
    _print_json(result)
    return 0 if result["exit_code"] == 0 and not result["timed_out"] else 1


def _differential(args: argparse.Namespace) -> int:
    result = run_differential(
        _store(args), args.inputs, args.left_command, args.right_command,
        args.max_cases, args.timeout, args.compare_stderr,
    )
    _print_json(result)
    return 0 if result["exit_code"] == 0 and not result["timed_out"] else 1


def _visual(args: argparse.Namespace) -> int:
    viewports = args.viewport or ["390x844", "768x1024", "1440x900"]
    parsed: list[tuple[int, int]] = []
    for value in viewports:
        try:
            width, height = (int(part) for part in value.lower().split("x", 1))
        except (ValueError, TypeError):
            raise ValueError(f"Invalid viewport '{value}'. Expected WIDTHxHEIGHT.") from None
        if not (240 <= width <= 7680 and 240 <= height <= 4320):
            raise ValueError(f"Viewport '{value}' is outside the supported safety bounds.")
        parsed.append((width, height))
    result = inspect_url(_root(args), args.url, parsed, args.browser, args.timeout)
    store = _store(args)
    for finding in result["findings"]:
        store.add_finding(finding)
    store.add_evidence(EvidenceRecord(
        kind="screenshot",
        detail=f"Browser inspection report for {args.url}; {len(result['viewports'])} viewport(s) attempted.",
        repository=str(_root(args)),
        file_path=str(Path(".aet") / "visual-runs" / result["run_id"] / "report.json"),
    ))
    store.add_event({
        "classification": "SUPPORTING", "allowed": True,
        "operation": "visual_inspection", "target": args.url,
        "reason": "Recorded browser inspection; see the run report and screenshots under .aet/visual-runs.",
        "timestamp": result["timestamp"],
    })
    _print_json(result)
    return 0 if result["navigation_succeeded"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            return _init(args)
        if args.command == "status":
            return _status(args)
        if args.command == "context":
            return _context(args)
        if args.command == "export":
            _store(args).export_snapshot()
            print(f"Audit exports refreshed in {_root(args) / '.aet'}.")
            return 0
        if args.command == "policy":
            return _policy(args)
        if args.command == "evidence":
            return _add_evidence(args)
        if args.command == "claim":
            return _add_claim(args)
        if args.command == "test" and args.test_command == "profile":
            return _test_profile(args)
        if args.command == "test" and args.test_command == "run":
            return _test_run(args)
        if args.command == "visual":
            return _visual(args)
        if args.command == "mutation" and args.mutation_command == "run":
            return _mutation(args)
        if args.command == "schedule" and args.schedule_command == "explore":
            return _schedule(args)
        if args.command == "security" and args.security_command == "scan":
            return _security(args)
        if args.command == "fuzz" and args.fuzz_command == "run":
            return _fuzz(args)
        if args.command == "differential" and args.differential_command == "compare":
            return _differential(args)
        if args.command == "hook":
            return run_hook(args.provider)
        if args.command == "report":
            store = _store(args)
            destination = Path(args.output)
            if not destination.is_absolute():
                destination = _root(args) / destination
            eligible, invalid = write_report(store, destination)
            print(f"Report written to {destination}")
            print(f"Claims eligible for verified reporting: {len(store.claims()) - len(invalid)}/{len(store.claims())}")
            return 1 if args.strict and not eligible else 0
        if args.command == "dashboard":
            if args.host not in {"127.0.0.1", "::1", "localhost"}:
                raise ValueError("The dashboard binds to loopback only; remote binding is intentionally disabled.")
            return serve_dashboard(_store(args), args.host, args.port)
        if args.command == "mcp":
            from .mcp_server import serve

            return serve(_store(args))
    except (ValueError, OSError, RuntimeError, ImportError, SyntaxError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    parser.error("Unsupported command.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
