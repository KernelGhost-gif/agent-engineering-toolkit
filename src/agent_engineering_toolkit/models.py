"""Typed domain models used by the task, policy, and evidence layers."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class ClaimClass(StrEnum):
    OBSERVED = "OBSERVED"
    TESTED = "TESTED"
    DOCUMENTED = "DOCUMENTED"
    INFERRED = "INFERRED"
    HYPOTHESIS = "HYPOTHESIS"
    UNKNOWN = "UNKNOWN"
    CONTRADICTED = "CONTRADICTED"


class OperationClass(StrEnum):
    REQUIRED = "REQUIRED"
    SUPPORTING = "SUPPORTING"
    OPTIONAL = "OPTIONAL"
    DISTRACTION = "DISTRACTION"
    BLOCKED = "BLOCKED"


@dataclass(slots=True)
class TaskContract:
    objective: str
    requirements: list[str] = field(default_factory=list)
    acceptance_criteria: list[str] = field(default_factory=list)
    required_paths: list[str] = field(default_factory=list)
    allowed_paths: list[str] = field(default_factory=lambda: ["."])
    prohibited_paths: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)
    outstanding_work: list[str] = field(default_factory=list)
    verified_findings: list[str] = field(default_factory=list)
    unresolved_questions: list[str] = field(default_factory=list)
    completion_conditions: list[str] = field(default_factory=list)
    strict_scope: bool = True
    contract_id: str = field(default_factory=lambda: str(uuid4()))
    schema_version: int = 1
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)
    status: str = "active"

    def validate(self) -> None:
        if not isinstance(self.objective, str) or not self.objective.strip():
            raise ValueError("The task objective must not be empty.")
        if self.schema_version != 1:
            raise ValueError(f"Unsupported task contract schema: {self.schema_version}")
        text_fields = (
            "requirements", "acceptance_criteria", "dependencies", "outstanding_work",
            "verified_findings", "unresolved_questions", "completion_conditions",
        )
        for field_name in text_fields:
            values = getattr(self, field_name)
            if not isinstance(values, list) or any(
                not isinstance(value, str) or not value.strip() for value in values
            ):
                raise ValueError(f"{field_name} must be a list of non-empty strings.")

        for field_name in ("required_paths", "allowed_paths", "prohibited_paths"):
            values = getattr(self, field_name)
            if not isinstance(values, list) or any(
                not isinstance(value, str) or not value.strip() for value in values
            ):
                raise ValueError(f"{field_name} must be a list of non-empty relative paths.")
            for value in values:
                normalized = value.replace("\\", "/")
                parts = normalized.split("/")
                is_drive_path = len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha()
                if normalized.startswith("/") or is_drive_path or ".." in parts:
                    raise ValueError(
                        f"{field_name} entries must stay within the repository: {value!r}"
                    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TaskContract:
        if not isinstance(data, dict):
            raise ValueError("Task contract data must be a JSON object.")
        allowed = cls.__dataclass_fields__.keys()
        contract = cls(**{key: value for key, value in data.items() if key in allowed})
        contract.validate()
        return contract


@dataclass(slots=True)
class PolicyDecision:
    classification: OperationClass
    allowed: bool
    reason: str
    operation: str
    target: str | None = None
    timestamp: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["classification"] = self.classification.value
        return result


@dataclass(slots=True)
class EvidenceRecord:
    kind: str
    detail: str
    evidence_id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: str = field(default_factory=utc_now)
    repository: str | None = None
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    command: list[str] | None = None
    exit_code: int | None = None
    timed_out: bool = False
    run_id: str | None = None
    environment: str | None = None
    test_scope: str | None = None
    source_url: str | None = None
    publisher: str | None = None
    passage: str | None = None
    publication_date: str | None = None
    retrieved_at: str | None = None
    output_excerpt: str | None = None

    def validate(self) -> None:
        if self.kind not in {"file", "command", "test", "url", "observation", "screenshot"}:
            raise ValueError(f"Unsupported evidence kind: {self.kind}")
        if not isinstance(self.detail, str) or not self.detail.strip():
            raise ValueError("Evidence detail must not be empty.")
        if (self.line_start is not None and self.line_start < 1) or (
            self.line_end is not None and self.line_end < 1
        ):
            raise ValueError("Evidence line numbers must be positive.")
        if self.line_start and self.line_end and self.line_end < self.line_start:
            raise ValueError("line_end must not be before line_start.")
        if self.kind == "url" and not self.source_url:
            raise ValueError("URL evidence requires source_url.")
        if self.kind == "test":
            if not self.run_id or not self.command:
                raise ValueError("Test evidence must reference an AET-run command and run_id.")
            if self.exit_code is None and not self.timed_out:
                raise ValueError("Test evidence requires an actual exit_code or timed_out=true.")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ClaimRecord:
    text: str
    classification: ClaimClass
    consequential: bool = True
    evidence_ids: list[str] = field(default_factory=list)
    claim_id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["classification"] = self.classification.value
        return result


def normalize_repo_path(value: str) -> str:
    """Normalize separators and redundant dot segments without stripping dotfile prefixes."""
    normalized = value.replace("\\", "/")
    absolute = normalized.startswith("/")
    parts = [part for part in normalized.split("/") if part not in {"", "."}]
    if not parts:
        return "/" if absolute else "."
    prefix = "/" if absolute else ""
    return prefix + "/".join(parts)
