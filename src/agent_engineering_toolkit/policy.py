"""Conservative scope evaluation for structured tool operations."""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path

from .models import OperationClass, PolicyDecision, TaskContract, normalize_repo_path

_DESTRUCTIVE = re.compile(
    r"\b(?:(?:sudo\s+)?rm\s+-rf?\b|git\s+reset\s+--hard\b|git\s+clean\s+-[a-z]*f\b|"
    r"git\s+checkout\s+--(?:\s|$)|git\s+restore\s+--(?:\s|$)|mkfs(?:\.[a-z0-9]+)?\b|"
    r"dd\s+if=.*\bof=|diskpart\b|format\s+[a-z]:)",
    re.IGNORECASE,
)


def _matches(candidate: str, patterns: list[str]) -> bool:
    candidate = normalize_repo_path(candidate)
    for raw_pattern in patterns:
        pattern = normalize_repo_path(raw_pattern)
        if fnmatch.fnmatchcase(candidate, pattern):
            return True
        if not any(char in pattern for char in "*?[") and (
            candidate == pattern or candidate.startswith(pattern.rstrip("/") + "/")
        ):
            return True
        if pattern == ".":
            return True
    return False


class PolicyEngine:
    def __init__(self, root: Path, contract: TaskContract | None):
        self.root = root.resolve()
        self.contract = contract

    def evaluate(
        self,
        operation: str,
        target: str | None = None,
        command: str | None = None,
    ) -> PolicyDecision:
        normalized_operation = operation.lower()
        is_read = normalized_operation in {"read", "search", "list", "inspect"}
        is_write = normalized_operation in {"write", "edit", "delete", "move", "create"}
        is_known = is_read or is_write or normalized_operation == "execute"
        if not is_known:
            return PolicyDecision(
                OperationClass.BLOCKED,
                False,
                "Unknown operation type; side effects cannot be established safely.",
                normalized_operation,
                target,
            )
        if command and _DESTRUCTIVE.search(command):
            return PolicyDecision(
                OperationClass.BLOCKED, False,
                "The command matches a destructive-operation deny rule. Review its effects and run it manually.",
                normalized_operation, target,
            )
        if self.contract is None:
            if is_write:
                return PolicyDecision(
                    OperationClass.BLOCKED, False,
                    "No active task contract exists. Create one with 'aet init' before modifying files.",
                    normalized_operation, target,
                )
            return PolicyDecision(
                OperationClass.OPTIONAL, True,
                "No task contract exists; this operation cannot be checked against task scope.",
                normalized_operation, target,
            )

        if target:
            candidate = Path(target)
            absolute = candidate.resolve() if candidate.is_absolute() else (self.root / candidate).resolve()
            try:
                relative = absolute.relative_to(self.root).as_posix() or "."
            except ValueError:
                return PolicyDecision(
                    OperationClass.BLOCKED, False,
                    "The target resolves outside the active repository root.",
                    normalized_operation, target,
                )
            if _matches(relative, self.contract.prohibited_paths):
                return PolicyDecision(
                    OperationClass.BLOCKED, False,
                    f"Target '{relative}' matches an explicitly prohibited path.",
                    normalized_operation, relative,
                )
            if _matches(relative, self.contract.required_paths):
                return PolicyDecision(
                    OperationClass.REQUIRED, True,
                    "Target is explicitly listed as required by the task contract.",
                    normalized_operation, relative,
                )
            if _matches(relative, self.contract.allowed_paths):
                return PolicyDecision(
                    OperationClass.SUPPORTING, True,
                    "Target is within the task contract's allowed modification scope.",
                    normalized_operation, relative,
                )
            if is_read:
                return PolicyDecision(
                    OperationClass.OPTIONAL, True,
                    "Read-only investigation is outside declared scope; keep it narrowly tied to root-cause analysis.",
                    normalized_operation, relative,
                )
            classification = OperationClass.DISTRACTION
            allowed = not (self.contract.strict_scope and (is_write or normalized_operation == "unknown"))
            return PolicyDecision(
                classification, allowed,
                f"Target '{relative}' is outside allowed_paths. Expand the contract deliberately if necessary.",
                normalized_operation, relative,
            )

        if is_write:
            return PolicyDecision(
                OperationClass.BLOCKED, False,
                "A modifying operation has no identifiable target path; its scope cannot be established.",
                normalized_operation, None,
            )
        return PolicyDecision(
            OperationClass.SUPPORTING if is_read or normalized_operation == "execute" else OperationClass.OPTIONAL,
            True,
            "No out-of-scope target was identified. Shell command effects are not fully determined by this policy check.",
            normalized_operation, None,
        )
