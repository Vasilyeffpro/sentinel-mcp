"""
Ядро валидации Sentinel.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Protocol

from sentinel.core.config import SentinelConfig
from sentinel.core.models import ValidationResult, ValidationMode, Violation, Severity


class Guard(Protocol):
    """Протокол для гардов (проверок)."""

    def validate(self, file_path: Path, content: str) -> list[Violation]:
        """Проверить файл и вернуть список нарушений."""
        ...


class Validator:
    """Основной валидатор кода."""

    def __init__(self, config: SentinelConfig):
        self.config = config
        self.guards: list[Guard] = []

    def register_guard(self, guard: Guard) -> None:
        """Зарегистрировать гард."""
        self.guards.append(guard)

    def validate_file(self, file_path: Path) -> ValidationResult:
        """Проверить один файл."""
        result = ValidationResult(passed=True)
        result.files_checked = 1

        if not file_path.exists():
            result.add_violation(
                Violation(
                    rule_id="FILE_NOT_FOUND",
                    message=f"Файл не найден: {file_path}",
                    severity=Severity.CRITICAL,
                    file_path=file_path,
                )
            )
            return result

        # Проверка allowlist
        if self._is_in_allowlist(file_path):
            return result

        try:
            content = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            result.add_warning(f"Не удалось прочитать файл (не UTF-8): {file_path}")
            return result

        # Запуск всех гардов
        for guard in self.guards:
            violations = guard.validate(file_path, content)
            for violation in violations:
                # В режиме ratchet пропускаем известные нарушения
                if self.config.mode == ValidationMode.RATCHET and violation.hash:
                    if self._is_known_violation(violation):
                        continue
                result.add_violation(violation)

        return result

    def validate_directory(self, directory: Path) -> ValidationResult:
        """Проверить директорию рекурсивно."""
        result = ValidationResult(passed=True)
        start_time = time.time()

        if not directory.exists():
            result.add_violation(
                Violation(
                    rule_id="DIR_NOT_FOUND",
                    message=f"Директория не найдена: {directory}",
                    severity=Severity.CRITICAL,
                )
            )
            return result

        # Сбор всех файлов
        files_to_check = self._collect_files(directory)
        result.files_checked = len(files_to_check)

        for file_path in files_to_check:
            file_result = self.validate_file(file_path)
            result.violations.extend(file_result.violations)
            result.warnings.extend(file_result.warnings)
            if not file_result.passed:
                result.passed = False

        result.duration_ms = int((time.time() - start_time) * 1000)
        return result

    def _collect_files(self, directory: Path) -> list[Path]:
        """Собрать файлы для проверки."""
        files = []
        # Исключаем служебные директории
        exclude_dirs = {
            ".git",
            ".sentinel",
            "node_modules",
            "__pycache__",
            ".venv",
            "venv",
            "env",
            ".idea",
            ".vscode",
        }

        for pattern in ["**/*.py", "**/*.js", "**/*.ts", "**/*.jsx", "**/*.tsx"]:
            for file_path in directory.glob(pattern):
                # Проверка на исключение
                if any(exclude in file_path.parts for exclude in exclude_dirs):
                    continue
                if self._is_in_allowlist(file_path):
                    continue
                files.append(file_path)

        return files

    def _is_in_allowlist(self, file_path: Path) -> bool:
        """Проверить, находится ли файл в allowlist."""
        # Проверка по относительному пути
        try:
            rel_path = file_path.relative_to(self.config.repo_root)
            for pattern in self.config.allowlist:
                if str(rel_path) == pattern or rel_path.match(pattern):
                    return True
        except ValueError:
            pass

        # Проверка по имени файла
        if file_path.name in self.config.allowlist:
            return True

        return False

    def _is_known_violation(self, violation: Violation) -> bool:
        """Проверить, известно ли нарушение (для ratchet-режима)."""
        if not violation.hash:
            return False

        # Поиск в allowlist нарушений
        allowlist_file = self.config.allowlist_dir / "violations.toml"
        if not allowlist_file.exists():
            return False

        import tomlkit

        data = tomlkit.parse(allowlist_file.read_text(encoding="utf-8"))
        known_hashes = data.get("hashes", [])
        return violation.hash in known_hashes

    def get_summary(self, result: ValidationResult) -> str:
        """Получить текстовое резюме валидации."""
        lines = []
        status = "✅ PASS" if result.passed else "❌ FAIL"
        lines.append(f"{status} | Файлов проверено: {result.files_checked}")

        if result.violations:
            lines.append(f"Нарушения: {len(result.violations)}")
            for v in result.violations[:10]:  # Первые 10
                severity_icon = {
                    Severity.CRITICAL: "🔴",
                    Severity.HIGH: "🟠",
                    Severity.MEDIUM: "🟡",
                    Severity.LOW: "🔵",
                    Severity.INFO: "⚪",
                }.get(v.severity, "⚪")
                lines.append(
                    f"  {severity_icon} [{v.rule_id}] {v.message}"
                    + (f" в {v.file_path}" if v.file_path else "")
                )

        if result.warnings:
            lines.append(f"Предупреждения: {len(result.warnings)}")

        if result.duration_ms > 0:
            lines.append(f"Время: {result.duration_ms} мс")

        return "\n".join(lines)
