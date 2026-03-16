"""
Env Registry Guard — проверка переменных окружения.

Проверяет код на:
- Использование незарегистрированных переменных окружения
- Отсутствие required переменных
- Использование sensitive переменных в логах
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from sentinel.core.models import Violation, Severity, compute_hash


class EnvRegistryGuard:
    """Гард проверки переменных окружения."""

    # Паттерны для обнаружения переменных окружения
    ENV_PATTERNS = [
        # Python os.environ
        r"os\.environ\s*\[\s*['\"](\w+)['\"]\s*\]",
        r"os\.environ\s*\.\s*get\s*\(\s*['\"](\w+)['\"]",
        r"os\.getenv\s*\(\s*['\"](\w+)['\"]",
        # Python dotenv
        r"getenv\s*\(\s*['\"](\w+)['\"]",
        # Node.js process.env (для JS/TS файлов)
        r"process\.env\.(\w+)",
        r"process\.env\s*\[\s*['\"](\w+)['\"]\s*\]",
    ]

    # Паттерны для обнаружения логирования sensitive данных
    SENSITIVE_LOG_PATTERNS = [
        r"(?i)(print|log|logger\.(debug|info|warn|error))\s*\([^)]*(?:password|secret|token|key)[^)]*\)",
        r"(?i)(print|log)\s*\(\s*f?['\"].*(?:password|secret|token|key).*(?:\{|%|format)",
    ]

    def __init__(
        self,
        env_registry: dict[str, Any] | None = None,
        check_required: bool = True,
        check_sensitive_logs: bool = True,
        strict_mode: bool = False,
    ):
        """
        Инициализировать гард.

        Args:
            env_registry: Реестр переменных {NAME: {required, sensitive, ...}}
            check_required: Проверять наличие required переменных
            check_sensitive_logs: Проверять логирование sensitive данных
            strict_mode: Блокировать все незарегистрированные переменные
        """
        self.env_registry = env_registry or {}
        self.check_required = check_required
        self.check_sensitive_logs = check_sensitive_logs
        self.strict_mode = strict_mode

        # Компиляция паттернов
        self._compiled_env = [
            re.compile(pattern, re.MULTILINE)
            for pattern in self.ENV_PATTERNS
        ]
        self._compiled_sensitive = [
            re.compile(pattern, re.IGNORECASE)
            for pattern in self.SENSITIVE_LOG_PATTERNS
        ]

    def validate(self, file_path: Path, content: str) -> list[Violation]:
        """Проверить файл на проблемы с ENV."""
        violations = []

        # Поиск всех переменных окружения в коде
        found_env_vars = self._find_env_vars(content)

        # Проверка на незарегистрированные переменные
        violations.extend(
            self._check_unregistered_vars(file_path, found_env_vars)
        )

        # Проверка required переменных
        if self.check_required:
            violations.extend(
                self._check_required_vars(file_path, found_env_vars)
            )

        # Проверка логирования sensitive данных
        if self.check_sensitive_logs:
            violations.extend(
                self._check_sensitive_logs(file_path, content, found_env_vars)
            )

        return violations

    def validate_env(self) -> list[Violation]:
        """Проверить текущее окружение на наличие required переменных."""
        violations = []

        for var_name, var_config in self.env_registry.items():
            if isinstance(var_config, dict):
                required = var_config.get("required", False)
            else:
                required = getattr(var_config, "required", False)

            if required and var_name not in os.environ:
                violations.append(
                    Violation(
                        rule_id="MISSING_REQUIRED_ENV",
                        message=f"Отсутствует required переменная окружения: {var_name}",
                        severity=Severity.HIGH,
                    )
                )

        return violations

    def _find_env_vars(self, content: str) -> set[str]:
        """Найти все переменные окружения в коде."""
        env_vars = set()

        for pattern in self._compiled_env:
            for match in pattern.finditer(content):
                if match.groups():
                    env_vars.add(match.group(1))

        return env_vars

    def _check_unregistered_vars(
        self, file_path: Path, found_vars: set[str]
    ) -> list[Violation]:
        """Проверить на незарегистрированные переменные."""
        violations = []

        if not self.strict_mode:
            return violations

        for var_name in found_vars:
            if var_name not in self.env_registry:
                violation_hash = compute_hash(
                    f"UNREGISTERED_ENV:{file_path}:{var_name}"
                )

                violations.append(
                    Violation(
                        rule_id="UNREGISTERED_ENV",
                        message=f"Незарегистрированная переменная окружения: {var_name}",
                        severity=Severity.MEDIUM,
                        file_path=file_path,
                        context=f"Используется {var_name}",
                        hash=violation_hash,
                    )
                )

        return violations

    def _check_required_vars(
        self, file_path: Path, found_vars: set[str]
    ) -> list[Violation]:
        """Проверить использование required переменных."""
        violations = []

        for var_name, var_config in self.env_registry.items():
            if isinstance(var_config, dict):
                required = var_config.get("required", False)
                sensitive = var_config.get("sensitive", False)
            else:
                required = getattr(var_config, "required", False)
                sensitive = getattr(var_config, "sensitive", False)

            if required and var_name not in found_vars:
                violation_hash = compute_hash(
                    f"UNUSED_REQUIRED_ENV:{file_path}:{var_name}"
                )

                violations.append(
                    Violation(
                        rule_id="UNUSED_REQUIRED_ENV",
                        message=f"Required переменная не используется в коде: {var_name}",
                        severity=Severity.LOW,
                        file_path=file_path,
                        context=f"Требуется {var_name}",
                        hash=violation_hash,
                    )
                )

        return violations

    def _check_sensitive_logs(
        self, file_path: Path, content: str, found_vars: set[str]
    ) -> list[Violation]:
        """Проверить логирование sensitive переменных."""
        violations = []

        # Поиск sensitive переменных
        sensitive_vars = {
            var_name
            for var_name, var_config in self.env_registry.items()
            if (
                isinstance(var_config, dict)
                and var_config.get("sensitive", False)
            )
            or (
                not isinstance(var_config, dict)
                and getattr(var_config, "sensitive", False)
            )
        }

        # Проверка на логирование sensitive переменных
        for pattern in self._compiled_sensitive:
            for match in pattern.finditer(content):
                line_number = self._get_line_number(content, match.start())
                context = self._get_line_content(content, line_number)

                # Проверяем, есть ли в строке sensitive переменная
                has_sensitive = any(
                    var in context for var in sensitive_vars
                )

                if has_sensitive or any(
                    kw in context.lower()
                    for kw in ["password", "secret", "token", "key"]
                ):
                    violation_hash = compute_hash(
                        f"SENSITIVE_LOG:{file_path}:{line_number}"
                    )

                    violations.append(
                        Violation(
                            rule_id="SENSITIVE_LOG",
                            message=f"Возможное логирование sensitive данных: {context[:60]}...",
                            severity=Severity.HIGH,
                            file_path=file_path,
                            line_number=line_number,
                            context=context,
                            hash=violation_hash,
                        )
                    )

        return violations

    def get_missing_env(self) -> dict[str, Any]:
        """Получить список отсутствующих required переменных."""
        missing = {}

        for var_name, var_config in self.env_registry.items():
            if isinstance(var_config, dict):
                required = var_config.get("required", False)
                description = var_config.get("description", "")
            else:
                required = getattr(var_config, "required", False)
                description = getattr(var_config, "description", "")

            if required and var_name not in os.environ:
                missing[var_name] = {
                    "description": description,
                    "sensitive": (
                        var_config.get("sensitive", False)
                        if isinstance(var_config, dict)
                        else getattr(var_config, "sensitive", False)
                    ),
                }

        return missing

    def get_env_summary(self) -> dict[str, Any]:
        """Получить сводку по переменным окружения."""
        summary = {
            "total": len(self.env_registry),
            "required": 0,
            "sensitive": 0,
            "missing_required": [],
            "present": [],
        }

        for var_name, var_config in self.env_registry.items():
            if isinstance(var_config, dict):
                required = var_config.get("required", False)
                sensitive = var_config.get("sensitive", False)
            else:
                required = getattr(var_config, "required", False)
                sensitive = getattr(var_config, "sensitive", False)

            if required:
                summary["required"] += 1
                if var_name not in os.environ:
                    summary["missing_required"].append(var_name)
                else:
                    summary["present"].append(var_name)

            if sensitive:
                summary["sensitive"] += 1

        return summary

    def _get_line_number(self, content: str, position: int) -> int:
        """Получить номер строки по позиции."""
        return content[:position].count("\n") + 1

    def _get_line_content(self, content: str, line_number: int) -> str:
        """Получить содержимое строки."""
        lines = content.split("\n")
        if 0 < line_number <= len(lines):
            return lines[line_number - 1].strip()
        return ""

    @classmethod
    def from_config(cls, config: Any) -> EnvRegistryGuard:
        """Создать гард из конфигурации."""
        if hasattr(config, "env_registry"):
            return cls(
                env_registry=config.env_registry,
                check_required=True,
                check_sensitive_logs=True,
            )
        return cls()
