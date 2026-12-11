"""Provider-specific lifecycle hook translation."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

from .policy import PolicyEngine
from .store import StateStore

_PATH_KEYS = ("file_path", "path", "target", "destination", "filename", "file")
_READ_TOOLS = {"read", "read_file", "grep", "glob", "list", "search", "find", "view_file"}
_WRITE_WORDS = ("write", "edit", "create", "delete", "remove", "move", "rename", "patch")
_COMMAND_TOOLS = {"bash", "shell", "run_command", "exec_command", "terminal", "command"}
_DESTRUCTIVE = re.compile(
    r"\b(?:(?:sudo\s+)?rm\s+-rf?\b|git\s+reset\s+--hard\b|git\s+clean\s+-[a-z]*f\b|"
    r"git\s+(?:checkout|restore)\s+--(?:\s|$)|mkfs|diskpart)\b",
    re.IGNORECASE,
)
_PATCH_PATH = re.compile(r"^\*\*\*\s+(?:Update|Add|Delete) File:\s*(.+?)\s*$", re.MULTILINE)


def _first_path(tool_input: dict[str, Any]) -> str | None:
    for key in _PATH_KEYS:
        value = tool_input.get(key)
        if isinstance(value, str) and value.strip():
            return value
    for value in tool_input.values():
        if isinstance(value, list) and value and isinstance(value[0], dict):
            for key in _PATH_KEYS:
                candidate = value[0].get(key)
                if isinstance(candidate, str) and candidate.strip():
                    return candidate
    patch = tool_input.get("command")
    if isinstance(patch, str):
        match = _PATCH_PATH.search(patch)
        if match:
            return match.group(1)
    return None


def classify_tool(tool_name: str, tool_input: dict[str, Any]) -> tuple[str, str | None, str | None]:
    name = tool_name.lower()
    command = tool_input.get("command") if isinstance(tool_input.get("command"), str) else None
    target = _first_path(tool_input)
    if name in _COMMAND_TOOLS or "terminal" in name or name.endswith("bash"):
        return "execute", target, command
    if name in _READ_TOOLS or any(word in name for word in ("read_file", "search", "grep", "glob")):
        return ("read" if "read" in name or name in _READ_TOOLS else "search"), target, command
    if any(word in name for word in _WRITE_WORDS):
        operation = "delete" if any(word in name for word in ("delete", "remove")) else "edit"
        return operation, target, command
    return "unknown", target, command


def _provider_payload(provider: str, blocked: bool, reason: str, context: str) -> dict[str, Any]:
    if provider in {"codex", "claude"}:
        output: dict[str, Any] = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "additionalContext": context,
            }
        }
        if blocked:
            output["hookSpecificOutput"]["permissionDecision"] = "deny"
            output["hookSpecificOutput"]["permissionDecisionReason"] = reason
        return output
    return {"decision": "deny" if blocked else "allow", "reason": reason if blocked else context}


def run_hook(provider: str) -> int:
    try:
        event = json.load(sys.stdin)
        if not isinstance(event, dict):
            raise ValueError("Hook input must be a JSON object.")
        if provider == "antigravity":
            tool_call = event.get("toolCall") or {}
            tool_name = str(tool_call.get("name", ""))
            tool_input = tool_call.get("args") or {}
        else:
            tool_name = str(event.get("tool_name", ""))
            tool_input = event.get("tool_input") or {}
        if not isinstance(tool_input, dict):
            raise ValueError("tool_input must be an object.")
        if not tool_name:
            raise ValueError("Hook event did not include a tool name.")

        root = Path(event.get("cwd") or event.get("workspace_path") or ".").resolve()
        store = StateStore(root)
        operation, target, command = classify_tool(tool_name, tool_input)
        contract = store.load_contract()
        targets = [target] if target else []
        if operation == "edit" and isinstance(command, str):
            targets = _PATCH_PATH.findall(command) or targets
        decisions = [
            PolicyEngine(root, contract).evaluate(operation, item, command)
            for item in (targets or [None])
        ]
        decision = next((item for item in decisions if not item.allowed), decisions[0])
        record = decision.to_dict()
        record.update({
            "provider": provider, "tool_name": tool_name,
            "session_id": event.get("session_id") or event.get("conversationId"),
            "event_name": event.get("hook_event_name") or event.get("hookEventName") or "PreToolUse",
            "targets_checked": targets,
        })
        store.add_event(record)
        context = (
            f"Agent Engineering Toolkit: {decision.classification.value}. {decision.reason} "
            "Keep the active task contract authoritative."
        )
        json.dump(_provider_payload(provider, not decision.allowed, decision.reason, context), sys.stdout)
        sys.stdout.write("\n")
        return 0
    except Exception as error:
        message = f"Agent Engineering Toolkit could not evaluate this operation: {error}"
        if provider == "antigravity":
            json.dump({"decision": "deny", "reason": message}, sys.stdout)
            sys.stdout.write("\n")
            return 0
        if provider == "claude":
            json.dump({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": message,
                }
            }, sys.stdout)
            sys.stdout.write("\n")
            return 0
        print(message, file=sys.stderr)
        return 2
