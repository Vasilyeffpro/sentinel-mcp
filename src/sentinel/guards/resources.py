"""
Resource Limits Guard — контроль лимитов ресурсов.

Проверяет код на потенциальные проблемы с ресурсами:
- Бесконечные циклы без sleep/timeout
- Рекурсия без ограничения глубины
- Создание больших объектов в памяти
- Отсутствие обработки timeout
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from sentinel.core.models import Violation, Severity, compute_hash


class ResourceGuard:
    """Гард контроля ресурсов."""

    # Паттерны для обнаружения проблем с ресурсами
    INFINITE_LOOP_PATTERNS = [
        # while True без break
        (r"while\s+True\s*:", "INFINITE_LOOP_TRUE"),
        # while 1
        (r"while\s+1\s*:", "INFINITE_LOOP_ONE"),
        # for без range с ограничением
        (r"for\s+\w+\s+in\s+iter\s*\(", "INFINITE_ITER"),
    ]

    RECURSION_PATTERNS = [
        # Рекурсивный вызов без ограничения
        (r"def\s+(\w+)\s*\(.*\):.*\1\s*\(", "UNBOUNDED_RECURSION"),
    ]

    MEMORY_PATTERNS = [
        # Чтение больших файлов в память
        (r"\.read\s*\(\s*\)", "READ_ALL_MEMORY"),
        # Создание больших списков
        (r"\[.*for.*in.*range\s*\(\s*\d{6,}", "LARGE_LIST_MEMORY"),
        # Загрузка всего JSON
        (r"json\.load(s?)\s*\(\s*.*\.read\s*\(\s*\)", "JSON_LOAD_MEMORY"),
    ]

    TIMEOUT_PATTERNS = [
        # requests без timeout
        (r"requests\.(get|post|put|delete|patch)\s*\([^)]*\)(?![^)]*timeout\s*=)", "MISSING_TIMEOUT"),
        # subprocess без timeout
        (r"subprocess\.(run|call|Popen)\s*\([^)]*\)(?![^)]*timeout\s*=)", "SUBPROCESS_NO_TIMEOUT"),
    ]

    SLEEP_PATTERNS = [
        # Наличие sleep для смягчения бесконечных циклов
        r"time\.sleep\s*\(",
        r"asyncio\.sleep\s*\(",
        r"await\s+asyncio\.sleep\s*\(",
    ]

    def __init__(
        self,
        max_duration_sec: int = 300,
        max_memory_mb: int = 512,
        max_cpu_percent: int = 80,
        max_file_size_kb: int = 1024,
        check_infinite_loops: bool = True,
        check_recursion: bool = True,
        check_memory: bool = True,
        check_timeout: bool = True,
    ):
        """
        Инициализировать гард.

        Args:
            max_duration_sec: Макс. время выполнения (сек)
            max_memory_mb: Макс. использование памяти (МБ)
            max_cpu_percent: Макс. использование CPU (%)
            max_file_size_kb: Макс. размер файла (КБ)
            check_infinite_loops: Проверять бесконечные циклы
            check_recursion: Проверять рекурсию
            check_memory: Проверять проблемы с памятью
            check_timeout: Проверять отсутствие timeout
        """
        self.max_duration = max_duration_sec
        self.max_memory = max_memory_mb
        self.max_cpu = max_cpu_percent
        self.max_file_size = max_file_size_kb * 1024

        self.check_infinite_loops = check_infinite_loops
        self.check_recursion = check_recursion
        self.check_memory = check_memory
        self.check_timeout = check_timeout

        # Компиляция паттернов
        self._compiled_infinite = [
            (rule_id, re.compile(pattern, re.MULTILINE | re.DOTALL))
            for pattern, rule_id in self.INFINITE_LOOP_PATTERNS
        ]
        self._compiled_recursion = [
            (rule_id, re.compile(pattern, re.MULTILINE | re.DOTALL))
            for pattern, rule_id in self.RECURSION_PATTERNS
        ]
        self._compiled_memory = [
            (rule_id, re.compile(pattern, re.MULTILINE))
            for pattern, rule_id in self.MEMORY_PATTERNS
        ]
        self._compiled_timeout = [
            (rule_id, re.compile(pattern, re.MULTILINE))
            for pattern, rule_id in self.TIMEOUT_PATTERNS
        ]
        self._compiled_sleep = [
            re.compile(pattern, re.MULTILINE)
            for pattern in self.SLEEP_PATTERNS
        ]

    def validate(self, file_path: Path, content: str) -> list[Violation]:
        """Проверить файл на проблемы с ресурсами."""
        violations = []

        # Проверка размера файла
        file_size = len(content.encode("utf-8"))
        if file_size > self.max_file_size:
            violations.append(
                Violation(
                    rule_id="BLOAT_FILE",
                    message=f"Файл слишком большой: {file_size // 1024} КБ (лимит: {self.max_file_size // 1024} КБ)",
                    severity=Severity.MEDIUM,
                    file_path=file_path,
                )
            )

        # Проверка бесконечных циклов
        if self.check_infinite_loops:
            violations.extend(
                self._check_infinite_loops(file_path, content)
            )

        # Проверка рекурсии
        if self.check_recursion:
            violations.extend(
                self._check_recursion(file_path, content)
            )

        # Проверка памяти
        if self.check_memory:
            violations.extend(
                self._check_memory(file_path, content)
            )

        # Проверка timeout
        if self.check_timeout:
            violations.extend(
                self._check_timeout(file_path, content)
            )

        return violations

    def _check_infinite_loops(
        self, file_path: Path, content: str
    ) -> list[Violation]:
        """Проверить на бесконечные циклы."""
        violations = []

        # Проверка наличия sleep в коде
        has_sleep = any(
            pattern.search(content) for pattern in self._compiled_sleep
        )

        for rule_id, pattern in self._compiled_infinite:
            for match in pattern.finditer(content):
                line_number = self._get_line_number(content, match.start())

                # Если есть sleep в коде, снижаем серьезность
                severity = Severity.MEDIUM if has_sleep else Severity.HIGH

                violation_hash = compute_hash(
                    f"{rule_id}:{file_path}:{line_number}"
                )

                context = self._get_line_content(content, line_number)
                sleep_warning = (
                    " (обнаружен sleep — возможно, это polling)"
                    if has_sleep
                    else ""
                )

                violations.append(
                    Violation(
                        rule_id=rule_id,
                        message=f"{rule_id}: {context[:60]}...{sleep_warning}",
                        severity=severity,
                        file_path=file_path,
                        line_number=line_number,
                        context=context,
                        hash=violation_hash,
                    )
                )

        return violations

    def _check_recursion(
        self, file_path: Path, content: str
    ) -> list[Violation]:
        """Проверить на неограниченную рекурсию."""
        violations = []

        # Поиск рекурсивных функций
        func_pattern = re.compile(
            r"def\s+(\w+)\s*\([^)]*\):", re.MULTILINE
        )

        for match in func_pattern.finditer(content):
            func_name = match.group(1)
            func_start = match.start()

            # Находим тело функции
            func_body_start = match.end()
            next_func = func_pattern.search(content, func_body_start)
            func_body = (
                content[func_body_start : next_func.start()]
                if next_func
                else content[func_body_start:]
            )

            # Проверяем на рекурсивный вызов
            recursion_pattern = re.compile(
                rf"\b{re.escape(func_name)}\s*\("
            )

            if recursion_pattern.search(func_body):
                # Проверяем на наличие базового случая
                has_base_case = any(
                    kw in func_body
                    for kw in [
                        "if ",
                        "try:",
                        "except",
                        "return None",
                        "return False",
                        "return True",
                        "return []",
                        "return ''",
                        "return 0",
                        "return -1",
                    ]
                )

                if not has_base_case:
                    line_number = self._get_line_number(content, func_start)
                    violation_hash = compute_hash(
                        f"UNBOUNDED_RECURSION:{file_path}:{line_number}"
                    )

                    violations.append(
                        Violation(
                            rule_id="UNBOUNDED_RECURSION",
                            message=f"Функция '{func_name}' может иметь неограниченную рекурсию",
                            severity=Severity.HIGH,
                            file_path=file_path,
                            line_number=line_number,
                            context=f"def {func_name}(...)",
                            hash=violation_hash,
                        )
                    )

        return violations

    def _check_memory(self, file_path: Path, content: str) -> list[Violation]:
        """Проверить на проблемы с памятью."""
        violations = []

        for rule_id, pattern in self._compiled_memory:
            for match in pattern.finditer(content):
                line_number = self._get_line_number(content, match.start())
                context = self._get_line_content(content, line_number)
                violation_hash = compute_hash(
                    f"{rule_id}:{file_path}:{line_number}"
                )

                violations.append(
                    Violation(
                        rule_id=rule_id,
                        message=f"Потенциальная проблема с памятью: {context[:60]}...",
                        severity=Severity.MEDIUM,
                        file_path=file_path,
                        line_number=line_number,
                        context=context,
                        hash=violation_hash,
                    )
                )

        return violations

    def _check_timeout(self, file_path: Path, content: str) -> list[Violation]:
        """Проверить на отсутствие timeout."""
        violations = []

        for rule_id, pattern in self._compiled_timeout:
            for match in pattern.finditer(content):
                line_number = self._get_line_number(content, match.start())
                context = self._get_line_content(content, line_number)
                violation_hash = compute_hash(
                    f"{rule_id}:{file_path}:{line_number}"
                )

                violations.append(
                    Violation(
                        rule_id=rule_id,
                        message=f"Отсутствует timeout: {context[:60]}...",
                        severity=Severity.MEDIUM,
                        file_path=file_path,
                        line_number=line_number,
                        context=context,
                        hash=violation_hash,
                    )
                )

        return violations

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
    def from_config(cls, config: Any) -> ResourceGuard:
        """Создать гард из конфигурации."""
        if hasattr(config, "resources"):
            return cls(
                max_duration_sec=config.resources.max_duration_sec,
                max_memory_mb=config.resources.max_memory_mb,
                max_cpu_percent=config.resources.max_cpu_percent,
                max_file_size_kb=config.resources.max_file_size_kb,
            )
        return cls()
