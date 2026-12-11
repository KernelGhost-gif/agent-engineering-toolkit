"""Minimal JSON-RPC MCP stdio server exposing local task and evidence tools."""

from __future__ import annotations

import json
import sys
from typing import Any

from .models import ClaimClass, ClaimRecord, EvidenceRecord
from .policy import PolicyEngine
from .store import StateStore

TOOLS = [
    {
        "name": "get_task_contract",
        "description": "Read the active task contract and current state. Does not modify files.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "evaluate_operation",
        "description": "Classify a proposed file or command operation against the active task contract.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "operation": {"type": "string"}, "target": {"type": "string"},
                "command": {"type": "string"},
            },
            "required": ["operation"], "additionalProperties": False,
        },
    },
    {
        "name": "record_evidence",
        "description": "Record provenance metadata. This does not independently verify the content.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["file", "command", "test", "url", "observation", "screenshot"]},
                "detail": {"type": "string"}, "file_path": {"type": "string"},
                "source_url": {"type": "string"}, "publisher": {"type": "string"},
                "exit_code": {"type": "integer"}, "timed_out": {"type": "boolean"},
            },
            "required": ["kind", "detail"], "additionalProperties": False,
        },
    },
    {
        "name": "record_claim",
        "description": "Record a claim with an explicit epistemic class and existing evidence IDs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string"},
                "classification": {"type": "string", "enum": [
                    "OBSERVED", "TESTED", "DOCUMENTED", "INFERRED", "HYPOTHESIS", "UNKNOWN", "CONTRADICTED"
                ]},
                "evidence_ids": {"type": "array", "items": {"type": "string"}},
                "consequential": {"type": "boolean"},
            },
            "required": ["text", "classification"], "additionalProperties": False,
        },
    },
    {
        "name": "list_evidence",
        "description": "List evidence records stored in this repository.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "list_test_runs",
        "description": "List commands actually executed through AET's recorded test runner.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]


class MCPServer:
    def __init__(self, store: StateStore):
        self.store = store

    def call(self, name: str, arguments: dict[str, Any]) -> Any:
        if name == "get_task_contract":
            contract = self.store.load_contract()
            return contract.to_dict() if contract else {"status": "uninitialized"}
        if name == "evaluate_operation":
            decision = PolicyEngine(self.store.root, self.store.load_contract()).evaluate(
                arguments["operation"], arguments.get("target"), arguments.get("command")
            )
            self.store.add_event(decision.to_dict())
            return decision.to_dict()
        if name == "record_evidence":
            record = EvidenceRecord(
                kind=arguments["kind"], detail=arguments["detail"],
                repository=str(self.store.root), file_path=arguments.get("file_path"),
                source_url=arguments.get("source_url"), publisher=arguments.get("publisher"),
                exit_code=arguments.get("exit_code"), timed_out=arguments.get("timed_out", False),
            )
            self.store.add_evidence(record)
            return record.to_dict()
        if name == "record_claim":
            claim = ClaimRecord(
                text=arguments["text"], classification=ClaimClass(arguments["classification"]),
                evidence_ids=arguments.get("evidence_ids", []),
                consequential=arguments.get("consequential", True),
            )
            self.store.add_claim(claim)
            return claim.to_dict()
        if name == "list_evidence":
            return self.store.evidence()
        if name == "list_test_runs":
            return self.store.test_runs()
        raise ValueError(f"Unknown MCP tool: {name}")

    def handle(self, message: dict[str, Any]) -> dict[str, Any] | None:
        method = message.get("method")
        request_id = message.get("id")
        if not method or method.startswith("notifications/"):
            return None
        try:
            params = message.get("params") or {}
            if method == "initialize":
                result = {
                    "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "agent-engineering-toolkit", "version": "0.1.0"},
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                name = params.get("name")
                arguments = params.get("arguments") or {}
                if not isinstance(arguments, dict):
                    raise ValueError("Tool arguments must be an object.")
                content = self.call(name, arguments)
                result = {
                    "content": [{"type": "text", "text": json.dumps(content, ensure_ascii=False, indent=2)}],
                    "isError": False,
                }
            else:
                raise ValueError(f"Unsupported MCP method: {method}")
            return {"jsonrpc": "2.0", "id": request_id, "result": result}
        except Exception as error:
            return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32000, "message": str(error)}}


def serve(store: StateStore) -> int:
    server = MCPServer(store)
    for line in sys.stdin:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
            if not isinstance(message, dict):
                raise ValueError("JSON-RPC message must be an object.")
            response = server.handle(message)
            if response is not None:
                sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
                sys.stdout.flush()
        except Exception as error:
            response = {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32700, "message": f"Parse error: {error}"},
            }
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()
    return 0
