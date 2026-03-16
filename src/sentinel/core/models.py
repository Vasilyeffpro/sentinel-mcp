"""
Базовые модели и конфигурация Sentinel.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any

import tomlkit


class ValidationMode(Enum):
    """Режимы валидации."""

    STRICT = "strict"  # Блокировать все ошибки
    RATCHET = "ratchet"  # Блокировать только новые ошибки
    PERMISSIVE = "permissive"  # Только предупреждения


class Severity(Enum):
    """Уровень серьезности нарушения."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Violation:
    """Нарушение правила безопасности."""

    rule_id: str
    message: str
    severity: Severity
    file_path: Path | None = None
    line_number: int | None = None
    context: str | None = None
    hash: str | None = None  # Для ratchet-режима

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "message": self.message,
            "severity": self.severity.value,
            "file_path": str(self.file_path) if self.file_path else None,
            "line_number": self.line_number,
            "context": self.context,
            "hash": self.hash,
        }


@dataclass
class ValidationResult:
    """Результат валидации."""

    passed: bool
    violations: list[Violation] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    files_checked: int = 0
    duration_ms: int = 0

    def add_violation(self, violation: Violation) -> None:
        self.violations.append(violation)
        if violation.severity in (Severity.CRITICAL, Severity.HIGH):
            self.passed = False

    def add_warning(self, message: str) -> None:
        self.warnings.append(message)


@dataclass
class WitnessRecord:
    """Запись о выполнении (witness)."""

    tool_id: str
    command: str
    exit_code: int
    started_at: datetime
    completed_at: datetime
    resources: dict[str, Any]
    hashes: dict[str, str]
    violations: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_id": self.tool_id,
            "command": self.command,
            "exit_code": self.exit_code,
            "started_at": self.started_at.isoformat(),
            "completed_at": self.completed_at.isoformat(),
            "resources": self.resources,
            "hashes": self.hashes,
            "violations": self.violations,
        }


def compute_hash(content: str) -> str:
    """Вычислить SHA256 хеш содержимого."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def compute_file_hash(file_path: Path) -> str:
    """Вычислить SHA256 хеш файла."""
    if not file_path.exists():
        return ""
    content = file_path.read_text(encoding="utf-8")
    return compute_hash(content)
