"""Focused, bounded AST heuristics for Python security review; not full SAST."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any
from uuid import uuid4

from .models import EvidenceRecord, utc_now
from .store import StateStore

_EXCLUDED = {
    ".aet", ".git", ".hg", ".svn", ".venv", "venv", "env", "__pycache__",
    ".tox", ".nox", ".mypy_cache", ".ruff_cache", ".pytest_cache", "node_modules",
    "dist", "build", "site-packages", "htmlcov", "playwright-report", "test-results",
}
_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_TOTAL_BYTES = 50 * 1024 * 1024
_MAX_FILES = 20_000

_RULES: dict[str, dict[str, str]] = {
    "AET001": {"title": "Dynamic code execution", "severity": "HIGH",
        "message": "eval() or exec() executes dynamically supplied Python code.",
        "recommendation": "Avoid dynamic code execution; use a constrained parser or explicit dispatch table."},
    "AET002": {"title": "Subprocess shell execution", "severity": "HIGH",
        "message": "A subprocess call enables shell parsing with shell=True.",
        "recommendation": "Pass an argument vector with shell=False and validate untrusted arguments."},
    "AET003": {"title": "Operating-system command string", "severity": "HIGH",
        "message": "os.system(), os.popen(), or create_subprocess_shell() uses shell command parsing.",
        "recommendation": "Use an argument vector with shell=False and validate untrusted arguments."},
    "AET004": {"title": "Potentially unsafe object deserialization", "severity": "HIGH",
        "message": "This deserializer may execute code while loading untrusted data.",
        "recommendation": "Do not load untrusted pickle/dill/shelve data; prefer a data-only format such as JSON."},
    "AET005": {"title": "Potentially unsafe YAML loader", "severity": "HIGH",
        "message": "yaml.load() without a SafeLoader can construct arbitrary Python objects.",
        "recommendation": "Use yaml.safe_load() or pass SafeLoader/CSafeLoader explicitly."},
    "AET006": {"title": "TLS certificate verification disabled", "severity": "HIGH",
        "message": "TLS certificate validation is explicitly disabled.",
        "recommendation": "Keep certificate verification enabled and configure a trusted CA bundle when needed."},
    "AET007": {"title": "Race-prone temporary filename", "severity": "MEDIUM",
        "message": "tempfile.mktemp() returns a name without securely creating the file.",
        "recommendation": "Use NamedTemporaryFile, TemporaryDirectory, or another atomic creation API."},
    "AET008": {"title": "Weak cryptographic hash", "severity": "MEDIUM",
        "message": "MD5 or SHA-1 is used and is unsuitable for security-sensitive integrity or authentication.",
        "recommendation": "Use SHA-256 or stronger for integrity; use a password-hashing scheme for passwords."},
    "AET009": {"title": "Potential SQL injection", "severity": "HIGH",
        "message": "A SQL execution call receives a dynamically formatted or concatenated query.",
        "recommendation": "Use parameterized queries and pass values separately from the SQL statement."},
    "AET010": {"title": "Possible hard-coded credential", "severity": "HIGH",
        "message": "A string literal is assigned to a credential-like name or matches a known secret format; the value is intentionally omitted.",
        "recommendation": "Move credentials to a secret manager or runtime environment, and rotate exposed credentials."},
    "AET011": {"title": "Possible hard-coded credential in text source", "severity": "HIGH",
        "message": "A credential-like assignment or recognizable token appears in a supported text file; the value is intentionally omitted.",
        "recommendation": "Move credentials to a secret manager or runtime environment, and rotate exposed credentials."},
}
_SUBPROCESS = {
    "subprocess.run", "subprocess.call", "subprocess.check_call",
    "subprocess.check_output", "subprocess.Popen",
}
_SECRET_NAME_SUFFIXES = {
    "password", "passwd", "secret", "token", "apikey", "accesskey",
    "clientsecret", "privatekey", "secretkey", "signingkey", "authtoken",
    "bearertoken", "refreshtoken", "accesstoken", "dbpassword",
}
_PLACEHOLDER_SECRETS = {
    "changeme", "change_me", "replace_me", "your_secret_here",
    "your_api_key", "example", "example_secret", "dummy", "placeholder",
    "test", "testing", "password", "secret", "token", "none", "null",
}
_SECRET_FORMATS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)
_TEXT_SECRET_ASSIGNMENT = re.compile(
    r"""(?<![A-Za-z0-9])["']?(?P<name>[A-Za-z_][A-Za-z0-9_.-]{0,127})["']?\s*(?:=|:)\s*"""
    r"""(?:"(?P<double>(?:\\.|[^"\\])*)"|'(?P<single>(?:\\.|[^'\\])*)'|"""
    r"""(?P<bare>[^\s,;#}]+))"""
)
_TEXT_EXTENSIONS = {
    ".ini", ".cfg", ".conf", ".toml", ".json", ".yaml", ".yml", ".properties",
    ".sh", ".bash", ".zsh", ".fish", ".js", ".jsx", ".ts", ".tsx", ".mjs",
    ".cjs", ".go", ".rs", ".java", ".kt", ".rb", ".php", ".tf", ".hcl",
}


_DESERIALIZERS = {
    "pickle.load", "pickle.loads", "dill.load", "dill.loads", "shelve.open",
    "torch.load", "joblib.load",
}


def _dotted(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted(node.value)
        return f"{prefix}.{node.attr}" if prefix else None
    return None


def _aliases(tree: ast.AST) -> dict[str, str]:
    result: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                local = item.asname or item.name.split(".", 1)[0]
                result[local] = item.name if item.asname else item.name.split(".", 1)[0]
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for item in node.names:
                if item.name != "*":
                    result[item.asname or item.name] = f"{module}.{item.name}".strip(".")
    return result


def _resolve(node: ast.AST | None, aliases: dict[str, str]) -> str | None:
    if node is None:
        return None
    raw = _dotted(node)
    if raw is None:
        return None
    head, dot, tail = raw.partition(".")
    return f"{aliases.get(head, head)}.{tail}" if dot else aliases.get(head, head)


def _string_literal(node: ast.AST) -> bool:
    return any(isinstance(n, ast.Constant) and isinstance(n.value, str) for n in ast.walk(node))


def _dynamic_sql(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(part, ast.FormattedValue) for part in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _string_literal(node)
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and isinstance(node.func.value, (ast.Constant, ast.JoinedStr))
    )


def _credential_name(name: str) -> bool:
    compact = re.sub(r"[^a-z0-9]", "", name.lower())
    return any(compact == suffix or compact.endswith(suffix) for suffix in _SECRET_NAME_SUFFIXES)


def _target_names(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        return [node.attr]
    if isinstance(node, (ast.Tuple, ast.List)):
        return [name for item in node.elts for name in _target_names(item)]
    return []


def _credential_text(value: str) -> bool:
    value = value.strip()
    if len(value) < 8:
        return False
    normalized = value.casefold()
    if normalized in _PLACEHOLDER_SECRETS:
        return False
    return re.fullmatch(
        r"(?:your|example|dummy|sample|test|testing|placeholder|replace)[-_ ][a-z0-9_-]*",
        normalized,
    ) is None


def _literal_credential(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and _credential_text(node.value)
    )


def _known_secret_format(value: str) -> bool:
    return any(pattern.search(value) for pattern in _SECRET_FORMATS)


def _analyze(tree: ast.AST, filename: str) -> list[dict[str, Any]]:
    aliases = _aliases(tree)
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, int]] = set()
    secret_lines: set[int] = set()

    def emit_secret(node: ast.AST) -> None:
        line = int(getattr(node, "lineno", 1))
        if line not in secret_lines:
            secret_lines.add(line)
            emit("AET010", node)

    def emit(rule_id: str, node: ast.AST) -> None:
        line = int(getattr(node, "lineno", 1))
        column = int(getattr(node, "col_offset", 0)) + 1
        key = (rule_id, line, column)
        if key in seen:
            return
        seen.add(key)
        rule = _RULES[rule_id]
        findings.append({
            "rule_id": rule_id, "title": rule["title"], "severity": rule["severity"],
            "message": rule["message"], "recommendation": rule["recommendation"],
            "source_file": filename, "source_location": f"line {line}, column {column}",
            "line": line, "column": column, "confirmed": False,
        })

    for node in ast.walk(tree):
        credential_values: list[tuple[list[str], ast.AST]] = []
        if isinstance(node, ast.Assign):
            credential_values.extend((_target_names(target), node.value) for target in node.targets)
        elif isinstance(node, ast.AnnAssign):
            credential_values.append((_target_names(node.target), node.value))
        elif isinstance(node, ast.NamedExpr):
            credential_values.append((_target_names(node.target), node.value))
        elif isinstance(node, ast.Call):
            credential_values.extend(([keyword.arg], keyword.value) for keyword in node.keywords if keyword.arg)
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    credential_values.append(([key.value], value))

        for names, value in credential_values:
            if any(_credential_name(name) for name in names) and _literal_credential(value):
                emit_secret(value)

        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if _known_secret_format(node.value):
                emit_secret(node)

        if isinstance(node, ast.Call):
            name = _resolve(node.func, aliases) or ""
            if name in {"eval", "exec", "builtins.eval", "builtins.exec",
                        "__builtins__.eval", "__builtins__.exec"}:
                emit("AET001", node)
            if name in _SUBPROCESS and any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            ):
                emit("AET002", node)
            if name in {"os.system", "os.popen", "asyncio.create_subprocess_shell"}:
                emit("AET003", node)
            if name in _DESERIALIZERS:
                emit("AET004", node)
            if name == "yaml.unsafe_load":
                emit("AET005", node)
            if name == "yaml.load":
                loader = next((kw.value for kw in node.keywords if kw.arg == "Loader"), None)
                if loader is None and len(node.args) > 1:
                    loader = node.args[1]
                if _resolve(loader, aliases) not in {
                    "SafeLoader", "CSafeLoader", "yaml.SafeLoader", "yaml.CSafeLoader",
                }:
                    emit("AET005", node)
            if name == "ssl._create_unverified_context":
                emit("AET006", node)
            if name == "tempfile.mktemp":
                emit("AET007", node)
            if name in {"hashlib.md5", "hashlib.sha1"}:
                emit("AET008", node)
            if name == "hashlib.new" and node.args:
                arg = node.args[0]
                if isinstance(arg, ast.Constant) and str(arg.value).lower() in {"md5", "sha1"}:
                    emit("AET008", node)
            if name.startswith(("requests.", "httpx.")) or name.endswith(".request"):
                if any(
                    kw.arg == "verify" and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False for kw in node.keywords
                ):
                    emit("AET006", node)
            if (isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"execute", "executemany"}
                    and node.args and _dynamic_sql(node.args[0])):
                emit("AET009", node)
        elif isinstance(node, (ast.Attribute, ast.Name)):
            if _resolve(node, aliases) == "ssl.CERT_NONE":
                emit("AET006", node)

    return sorted(findings, key=lambda x: (x["source_file"], x["line"], x["column"], x["rule_id"]))


def _is_scannable_file(path: Path) -> bool:
    name = path.name.casefold()
    return (
        path.suffix.casefold() == ".py"
        or path.suffix.casefold() in _TEXT_EXTENSIONS
        or name == ".env"
        or name.startswith(".env.")
        or name == "dockerfile"
        or name.startswith("dockerfile.")
    )


def _analyze_text(source: str, filename: str) -> list[dict[str, Any]]:
    rule = _RULES["AET011"]
    findings: list[dict[str, Any]] = []
    seen_lines: set[int] = set()
    for line_number, line in enumerate(source.splitlines(), start=1):
        stripped = line.lstrip()
        if not stripped or stripped.startswith(("#", "//", ";", "/*", "*", "<!--")):
            continue
        matches: list[tuple[int, str]] = []
        for match in _TEXT_SECRET_ASSIGNMENT.finditer(line):
            name = match.group("name")
            value = match.group("double")
            if value is None:
                value = match.group("single")
            if value is None:
                value = match.group("bare") or ""
            if _credential_name(name) and _credential_text(value):
                matches.append((match.start("name"), value))
        if not matches and _known_secret_format(line):
            matches.append((0, ""))
        for column, _value in matches:
            if line_number in seen_lines:
                break
            seen_lines.add(line_number)
            findings.append({
                "rule_id": "AET011", "title": rule["title"],
                "severity": rule["severity"], "message": rule["message"],
                "recommendation": rule["recommendation"], "source_file": filename,
                "source_location": f"line {line_number}, column {column + 1}",
                "line": line_number, "column": column + 1, "confirmed": False,
            })
            break
    return findings


def _finding_fingerprint(finding: dict[str, Any]) -> str:
    identity = "\0".join((
        str(finding["rule_id"]), str(finding["source_file"]),
        str(finding["line"]), str(finding["column"]),
    ))
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _baseline_path(root: Path, supplied: str) -> Path:
    candidate = Path(supplied)
    candidate = candidate if candidate.is_absolute() else root / candidate
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        raise ValueError(f"Security baseline path resolves outside the repository: {supplied}") from None
    current = candidate
    while current != root and current != current.parent:
        if current.is_symlink():
            raise ValueError(f"Security baseline path must not traverse a symbolic link: {supplied}")
        current = current.parent
    if candidate.suffix.casefold() != ".json":
        raise ValueError("Security baseline path must use a .json extension.")
    if resolved.exists() and not resolved.is_file():
        raise ValueError("Security baseline path must be a regular file.")
    return resolved


def _read_baseline(path: Path) -> set[str]:
    if not path.exists():
        raise ValueError(f"Security baseline does not exist: {path.name}")
    if path.stat().st_size > 2 * 1024 * 1024:
        raise ValueError("Security baseline exceeds the 2 MiB limit.")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("Security baseline is not valid UTF-8 JSON.") from None
    if (
        not isinstance(document, dict)
        or type(document.get("schema_version")) is not int
        or document["schema_version"] != 1
    ):
        raise ValueError("Security baseline has an unsupported schema version.")
    fingerprints = document.get("fingerprints")
    if (
        not isinstance(fingerprints, list) or len(fingerprints) > 100_000
        or any(
            not isinstance(item, str) or re.fullmatch(r"[0-9a-f]{64}", item) is None
            for item in fingerprints
        )
    ):
        raise ValueError("Security baseline fingerprints are malformed.")
    return set(fingerprints)


def _write_baseline(path: Path, findings: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    document = {
        "schema_version": 1,
        "rule_set": list(_RULES),
        "fingerprints": sorted({item["fingerprint"] for item in findings}),
    }
    temporary = path.with_name(f".{path.name}.{uuid4().hex}.tmp")
    try:
        temporary.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _inside_root(root: Path, supplied: str) -> Path:
    candidate = Path(supplied)
    candidate = candidate if candidate.is_absolute() else root / candidate
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        raise ValueError(f"Security scan path resolves outside the repository: {supplied}") from None
    current = candidate
    while current != root and current != current.parent:
        if current.is_symlink():
            raise ValueError(f"Security scan path must not traverse a symbolic link: {supplied}")
        current = current.parent
    if not resolved.exists():
        raise ValueError(f"Security scan path does not exist: {supplied}")
    if not (resolved.is_file() or resolved.is_dir()):
        raise ValueError(f"Security scan path must be a file or directory: {supplied}")
    if resolved.is_file() and not _is_scannable_file(resolved):
        raise ValueError(
            "Security scan accepts Python files and supported text source/configuration files."
        )
    return resolved


def _collect(root: Path, paths: list[str], max_files: int) -> list[Path]:
    found: set[Path] = set()
    for value in paths or ["."]:
        target = _inside_root(root, value)
        if target.name in _EXCLUDED:
            continue
        if target.is_file():
            found.add(target)
            continue
        for current, dirs, names in os.walk(target, followlinks=False):
            folder = Path(current)
            dirs[:] = [
                name for name in dirs
                if name not in _EXCLUDED and not (folder / name).is_symlink()
            ]
            for name in names:
                path = folder / name
                if _is_scannable_file(path) and not path.is_symlink() and path.is_file():
                    found.add(path.resolve())
                    if len(found) > max_files:
                        raise ValueError(f"Scan exceeds --max-files limit ({max_files}).")
    ordered = sorted(found, key=lambda p: p.relative_to(root).as_posix())
    if len(ordered) > max_files:
        raise ValueError(f"Scan exceeds --max-files limit ({max_files}).")
    return ordered


def run_security_scan(
    store: StateStore, paths: list[str] | None = None, max_files: int = 5000,
    strict: bool = False, baseline_path: str | None = None,
    write_baseline_path: str | None = None,
) -> dict[str, Any]:
    if not 1 <= max_files <= _MAX_FILES:
        raise ValueError(f"max_files must be between 1 and {_MAX_FILES}.")
    if baseline_path and write_baseline_path:
        raise ValueError("Choose either --baseline or --write-baseline, not both.")
    root = store.root.resolve()
    baseline_target = (
        _baseline_path(root, baseline_path) if baseline_path
        else _baseline_path(root, write_baseline_path) if write_baseline_path
        else None
    )
    known_fingerprints = _read_baseline(baseline_target) if baseline_path and baseline_target else set()
    files = _collect(root, paths or [], max_files)
    run_id = str(uuid4())
    run_dir = store.state_dir / "security-runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    findings: list[dict[str, Any]] = []
    parse_errors: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    manifest: list[dict[str, Any]] = []
    python_files_scanned = 0
    text_files_scanned = 0
    total_bytes = 0

    for path in files:
        relative = path.relative_to(root).as_posix()
        if path.stat().st_size > _MAX_FILE_BYTES:
            skipped.append({"path": relative, "reason": "file exceeds 2 MiB limit"})
            continue
        with path.open("rb") as source_file:
            raw = source_file.read(_MAX_FILE_BYTES + 1)
        if len(raw) > _MAX_FILE_BYTES:
            skipped.append({"path": relative, "reason": "file grew beyond the 2 MiB limit during scan"})
            continue
        total_bytes += len(raw)
        if total_bytes > _MAX_TOTAL_BYTES:
            raise ValueError("Scan exceeds the 50 MiB total source limit.")
        try:
            source = raw.decode("utf-8")
        except UnicodeDecodeError:
            parse_errors.append({"path": relative, "error": "source is not valid UTF-8"})
            continue
        manifest.append({
            "path": relative, "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
        })
        if path.suffix.casefold() == ".py":
            try:
                tree = ast.parse(source, filename=relative)
            except SyntaxError as error:
                parse_errors.append({
                    "path": relative, "error": f"Python syntax error at line {error.lineno or 1}",
                })
                continue
            findings.extend(_analyze(tree, relative))
            python_files_scanned += 1
        else:
            findings.extend(_analyze_text(source, relative))
            text_files_scanned += 1

    for finding in findings:
        finding["fingerprint"] = _finding_fingerprint(finding)
    severities = {
        level: sum(f["severity"] == level for f in findings)
        for level in ("HIGH", "MEDIUM", "LOW")
    }
    for item in findings:
        store.add_finding({
            "finding_id": str(uuid4()), "timestamp": utc_now(),
            "severity": item["severity"], "title": item["title"],
            "kind": "static-security", "confirmed": False, "rule_id": item["rule_id"],
            "source_file": item["source_file"], "source_location": item["source_location"],
            "message": item["message"], "recommendation": item["recommendation"],
            "scan_id": run_id,
            "root_cause": "Static heuristic result; manually verify reachability and trust boundaries.",
        })

    complete = bool(files) and not parse_errors and not skipped
    new_findings = (
        [item for item in findings if item["fingerprint"] not in known_fingerprints]
        if baseline_path else findings
    )
    baseline_info: dict[str, Any] | None = None
    if baseline_path and baseline_target:
        baseline_info = {
            "mode": "compare", "path": baseline_target.relative_to(root).as_posix(),
            "known_fingerprints": len(known_fingerprints),
            "new_finding_count": len(new_findings),
            "suppressed_finding_count": len(findings) - len(new_findings),
            "passed": complete and not new_findings,
        }
    elif write_baseline_path and baseline_target:
        baseline_info = {
            "mode": "write", "path": baseline_target.relative_to(root).as_posix(),
            "fingerprint_count": len({item["fingerprint"] for item in findings}),
            "written": False,
        }
        if complete:
            _write_baseline(baseline_target, findings)
            baseline_info["written"] = True
        else:
            baseline_info["error"] = "Incomplete scans cannot create or replace a baseline."
    strict_findings = new_findings if baseline_path else findings
    exit_code = 2 if not complete else (1 if strict and strict_findings else 0)
    scanned = len(files) - len(skipped) - len(parse_errors)
    summary = (
        f"Scanned {scanned} source files ({python_files_scanned} Python, "
        f"{text_files_scanned} text); findings={len(findings)} "
        f"(high={severities['HIGH']}, medium={severities['MEDIUM']}); "
        f"parse_errors={len(parse_errors)}; skipped={len(skipped)}."
    )
    report = {
        "run_id": run_id, "requested_paths": paths or ["."],
        "files_discovered": len(files), "files_scanned": scanned,
        "python_files_scanned": python_files_scanned, "text_files_scanned": text_files_scanned,
        "files_skipped": skipped, "parse_errors": parse_errors,
        "bytes_read": total_bytes, "file_manifest": manifest,
        "complete": complete, "no_python_sources": python_files_scanned == 0,
        "no_scannable_sources": not files, "strict": strict, "rule_set": list(_RULES),
        "severity_counts": severities, "finding_count": len(findings),
        "new_finding_count": len(new_findings) if baseline_path else len(findings),
        "baseline_passed": (complete and not new_findings) if baseline_path else None,
        "new_findings": new_findings,
        "findings": findings, "baseline": baseline_info, "exit_code": exit_code,
        "limitations": [
            "Python checks use AST heuristics; supported non-Python files use line-oriented text heuristics only.",
            "Text scanning covers selected source/configuration extensions and .env/Dockerfile names; unsupported formats, binary files, and runtime behavior are not inspected.",
            "Credential detection uses names and selected token patterns; it does not decode arbitrary encodings, inspect all secret formats, or perform general data-flow analysis.",
            "Findings are potential risks requiring manual confirmation; absence of findings is not proof of security.",
            "No general taint analysis, arbitrary alias or wrapper resolution, dependency auditing, or deployment inspection.",
            "Baseline fingerprints use rule, repository-relative path, line, and column; moving a finding can make it appear new.",
            "At most 20,000 files, 50 MiB total source, and 2 MiB per file are considered.",
        ],
    }
    report_path = run_dir / "report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    store.add_evidence(EvidenceRecord(
        kind="observation",
        detail=(
            f"Static source/configuration security scan: {summary}; report SHA-256="
            f"{hashlib.sha256(report_path.read_bytes()).hexdigest()}."
        ),
        repository=str(root), file_path=report_path.relative_to(root).as_posix(),
        test_scope="Bounded Python AST and text source/configuration heuristics; findings require manual validation.",
    ))
    baseline_written = bool(baseline_info and baseline_info.get("written"))
    store.add_event({
        "classification": "SUPPORTING", "allowed": True,
        "operation": "security_baseline_write" if baseline_written else "static_security_scan",
        "target": ", ".join(paths or ["."]),
        "reason": (
            f"Security baseline written to {baseline_info['path']} with fingerprints only."
            if baseline_written
            else "Read-only source/configuration security scan; report saved under .aet/security-runs."
        ),
        "timestamp": utc_now(),
    })
    return report
