"""
Secrets Boundary Guard — защита от утечек токенов и секретов.

Проверяет код на наличие паттернов, похожих на секреты:
- API ключи, токены, пароли
- Bearer токены в строках
- Секреты в логах и print-вызовах
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from sentinel.core.models import Violation, Severity, compute_hash


class SecretsGuard:
    """Гард защиты от утечек секретов."""

    # Паттерны по умолчанию для обнаружения секретов
    DEFAULT_PATTERNS = [
        # Общие паттерны
        r"(?i)(api[_-]?key|apikey)\s*[:=]\s*['\"][a-zA-Z0-9_-]{16,}['\"]",
        r"(?i)(secret[_-]?key|secretkey)\s*[:=]\s*['\"][a-zA-Z0-9_-]{16,}['\"]",
        r"(?i)(access[_-]?token|accesstoken)\s*[:=]\s*['\"][a-zA-Z0-9_-]{16,}['\"]",
        r"(?i)(refresh[_-]?token|refreshtoken)\s*[:=]\s*['\"][a-zA-Z0-9_-]{16,}['\"]",
        r"(?i)(auth[_-]?token|authtoken)\s*[:=]\s*['\"][a-zA-Z0-9_-]{16,}['\"]",
        r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"][^'\"]{8,}['\"]",
        r"(?i)(private[_-]?key|privatekey)\s*[:=]\s*['\"][^'\"]{20,}['\"]",
        # Bearer токены
        r"Bearer\s+[a-zA-Z0-9_-]{20,}",
        # Base64-подобные строки после ключевых слов
        r"(?i)(key|token|secret)\s*[:=]\s*['\"][A-Za-z0-9+/]{40,}={0,2}['\"]",
        # AWS ключи
        r"AKIA[0-9A-Z]{16}",
        r"(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*['\"][a-zA-Z0-9/+=]{40}['\"]",
        # GitHub токены
        r"gh[pousr]_[A-Za-z0-9_]{36,}",
        # Google API ключи
        r"AIza[0-9A-Za-z_-]{35}",
    ]

    # Паттерны для обнаружения логирования секретов
    LOG_PATTERNS = [
        r"(?i)(console\.log|print|logger\.(info|debug|warn|error))\s*\([^)]*(token|key|secret|password)[^)]*\)",
        r"(?i)(log|print)\s*\(\s*['\"].*(token|key|secret|password).*['\"][^)]*\)",
    ]

    def __init__(
        self,
        deny_patterns: list[str] | None = None,
        allowed_files: list[str] | None = None,
        check_runtime_logs: bool = False,
        custom_rules: dict[str, Any] | None = None,
    ):
        """
        Инициализировать гард.

        Args:
            deny_patterns: Дополнительные паттерны для блокировки
            allowed_files: Список файлов/паттернов, которые не проверять
            check_runtime_logs: Проверять на логирование секретов
            custom_rules: Кастомные правила в формате {rule_id: pattern}
        """
        self.deny_patterns = deny_patterns or []
        self.allowed_files = allowed_files or []
        self.check_runtime_logs = check_runtime_logs
        self.custom_rules = custom_rules or {}

        # Компиляция всех паттернов
        self._compiled_patterns = self._compile_patterns()
        self._compiled_log_patterns = self._compile_log_patterns()

    def _compile_patterns(self) -> list[tuple[str, re.Pattern]]:
        """Скомпилировать все паттерны."""
        compiled = []

        # Паттерны из конфига
        for pattern in self.deny_patterns:
            try:
                compiled.append(("CONFIG_PATTERN", re.compile(pattern, re.IGNORECASE)))
            except re.error:
                pass  # Игнорируем некорректные паттерны

        # Паттерны по умолчанию
        for pattern in self.DEFAULT_PATTERNS:
            try:
                compiled.append(("DEFAULT_PATTERN", re.compile(pattern, re.IGNORECASE)))
            except re.error:
                pass

        # Кастомные правила
        for rule_id, pattern in self.custom_rules.items():
            try:
                compiled.append((rule_id, re.compile(pattern, re.IGNORECASE)))
            except re.error:
                pass

        return compiled

    def _compile_log_patterns(self) -> list[re.Pattern]:
        """Скомпилировать паттерны для лог-проверок."""
        compiled = []
        for pattern in self.LOG_PATTERNS:
            try:
                compiled.append(re.compile(pattern, re.IGNORECASE))
            except re.error:
                pass
        return compiled

    def validate(self, file_path: Path, content: str) -> list[Violation]:
        """Проверить файл на утечки секретов."""
        violations = []

        # Проверка на разрешенные файлы
        if self._is_allowed_file(file_path):
            return violations

        # Проверка основных паттернов
        for rule_id, pattern in self._compiled_patterns:
            for match in pattern.finditer(content):
                line_number = self._get_line_number(content, match.start())
                context = self._get_line_content(content, line_number)
                violation_hash = compute_hash(f"{rule_id}:{file_path}:{line_number}")

                violations.append(
                    Violation(
                        rule_id=rule_id,
                        message=f"Обнаружен потенциальный секрет: {context[:50]}...",
                        severity=Severity.CRITICAL,
                        file_path=file_path,
                        line_number=line_number,
                        context=context,
                        hash=violation_hash,
                    )
                )

        # Проверка логирования (если включено)
        if self.check_runtime_logs:
            for pattern in self._compiled_log_patterns:
                for match in pattern.finditer(content):
                    line_number = self._get_line_number(content, match.start())
                    context = self._get_line_content(content, line_number)
                    violation_hash = compute_hash(
                        f"RUNTIME_LOG:{file_path}:{line_number}"
                    )

                    violations.append(
                        Violation(
                            rule_id="RUNTIME_LOG",
                            message=f"Возможная утечка секрета в лог: {context[:50]}...",
                            severity=Severity.HIGH,
                            file_path=file_path,
                            line_number=line_number,
                            context=context,
                            hash=violation_hash,
                        )
                    )

        return violations

    def _is_allowed_file(self, file_path: Path) -> bool:
        """Проверить, находится ли файл в списке разрешенных."""
        file_str = str(file_path)
        file_name = file_path.name

        for pattern in self.allowed_files:
            if file_name == pattern or file_str.endswith(pattern):
                return True
            # Glob-паттерны
            if "*" in pattern:
                import fnmatch

                if fnmatch.fnmatch(file_str, pattern):
                    return True

        return False

    def _get_line_number(self, content: str, position: int) -> int:
        """Получить номер строки по позиции в контенте."""
        return content[:position].count("\n") + 1

    def _get_line_content(self, content: str, line_number: int) -> str:
        """Получить содержимое строки."""
        lines = content.split("\n")
        if 0 < line_number <= len(lines):
            return lines[line_number - 1].strip()
        return ""

    @classmethod
    def from_config(cls, config: Any) -> SecretsGuard:
        """Создать гард из конфигурации Sentinel."""
        from sentinel.core.config import SentinelConfig

        if hasattr(config, "secrets"):
            return cls(
                deny_patterns=config.secrets.deny_patterns,
                allowed_files=config.secrets.allowed_files,
                check_runtime_logs=config.runtime.deny_runtime_logs,
                custom_rules=config.secrets.custom_rules,
            )
        return cls()
