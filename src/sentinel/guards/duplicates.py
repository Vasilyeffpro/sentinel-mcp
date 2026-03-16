"""
Dup & Bloat Check Guard — поиск дублей кода и контроль размера.

Обнаруживает:
- Дублирующиеся блоки кода (от 5 строк)
- Чрезмерное дублирование между файлами
- Подозрительно большие файлы
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinel.core.models import Violation, Severity, compute_hash


@dataclass
class CodeBlock:
    """Блок кода для сравнения."""

    file_path: Path
    start_line: int
    end_line: int
    content_hash: str
    content: str


class DuplicatesGuard:
    """Гард поиска дублей и контроля размера."""

    def __init__(
        self,
        min_lines_for_duplicate: int = 5,
        ignore_patterns: list[str] | None = None,
        max_duplicate_ratio: float = 0.1,
        max_file_size_kb: int = 1024,
    ):
        """
        Инициализировать гард.

        Args:
            min_lines_for_duplicate: Мин. количество строк для считания дублем
            ignore_patterns: Паттерны строк для игнорирования (импорты, etc.)
            max_duplicate_ratio: Макс. доля дублей в файле (0.0-1.0)
            max_file_size_kb: Макс. размер файла в КБ
        """
        self.min_lines = min_lines_for_duplicate
        self.ignore_patterns = ignore_patterns or []
        self.max_dup_ratio = max_duplicate_ratio
        self.max_file_size = max_file_size_kb * 1024  # В байтах

        # Компиляция паттернов игнорирования
        import re

        self._compiled_ignore = []
        for pattern in self.ignore_patterns:
            try:
                self._compiled_ignore.append(re.compile(pattern))
            except re.error:
                pass

    def validate(self, file_path: Path, content: str) -> list[Violation]:
        """Проверить файл на дубли и размер."""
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

        # Проверка на внутренние дубли (в одном файле)
        internal_dups = self._find_internal_duplicates(content)
        for dup in internal_dups:
            violation_hash = compute_hash(
                f"INTERNAL_DUP:{file_path}:{dup.start_line}"
            )
            violations.append(
                Violation(
                    rule_id="INTERNAL_DUP",
                    message=f"Дублирование кода внутри файла: строки {dup.start_line}-{dup.end_line} ({dup.count} раз)",
                    severity=Severity.MEDIUM,
                    file_path=file_path,
                    line_number=dup.start_line,
                    context=dup.content[:100],
                    hash=violation_hash,
                )
            )

        return violations

    def validate_multiple(
        self, files: dict[Path, str]
    ) -> list[Violation]:
        """Проверить несколько файлов на межфайловые дубли."""
        violations = []

        # Сбор всех блоков кода
        all_blocks: list[CodeBlock] = []
        for file_path, content in files.items():
            blocks = self._extract_blocks(file_path, content)
            all_blocks.extend(blocks)

        # Поиск дублей между файлами
        hash_to_blocks: dict[str, list[CodeBlock]] = defaultdict(list)
        for block in all_blocks:
            hash_to_blocks[block.content_hash].append(block)

        # Группировка дублей
        for content_hash, blocks in hash_to_blocks.items():
            if len(blocks) < 2:
                continue

            # Дубли должны быть из разных файлов
            unique_files = {b.file_path for b in blocks}
            if len(unique_files) < 2:
                continue

            # Создание нарушений для каждого файла
            for block in blocks:
                other_files = [b.file_path for b in blocks if b.file_path != block.file_path]
                violation_hash = compute_hash(
                    f"CROSS_FILE_DUP:{block.file_path}:{block.start_line}"
                )
                violations.append(
                    Violation(
                        rule_id="CROSS_FILE_DUP",
                        message=f"Дублирование кода из {len(other_files)} файла(ов): {', '.join(str(f) for f in other_files[:3])}",
                        severity=Severity.LOW,
                        file_path=block.file_path,
                        line_number=block.start_line,
                        context=block.content[:100],
                        hash=violation_hash,
                    )
                )

        return violations

    def _extract_blocks(self, file_path: Path, content: str) -> list[CodeBlock]:
        """Извлечь блоки кода для сравнения."""
        blocks = []
        lines = content.split("\n")

        # Фильтрация игнорируемых строк
        filtered_lines = []
        for i, line in enumerate(lines):
            if not self._should_ignore(line):
                filtered_lines.append((i + 1, line))

        # Создание хешей для скользящих окон
        for window_size in [self.min_lines, self.min_lines + 5, self.min_lines + 10]:
            if len(filtered_lines) < window_size:
                continue

            for i in range(len(filtered_lines) - window_size + 1):
                window_lines = filtered_lines[i : i + window_size]
                content_str = "\n".join(line for _, line in window_lines)
                content_hash = hashlib.sha256(content_str.encode("utf-8")).hexdigest()

                blocks.append(
                    CodeBlock(
                        file_path=file_path,
                        start_line=window_lines[0][0],
                        end_line=window_lines[-1][0],
                        content_hash=content_hash,
                        content=content_str,
                    )
                )

        return blocks

    def _find_internal_duplicates(self, content: str) -> list[CodeBlock]:
        """Найти дубли внутри одного файла."""
        blocks = self._extract_blocks(Path("<internal>"), content)

        # Группировка по хешу
        hash_to_blocks: dict[str, list[CodeBlock]] = defaultdict(list)
        for block in blocks:
            hash_to_blocks[block.content_hash].append(block)

        # Возврат блоков, которые встречаются более 1 раза
        duplicates = []
        for content_hash, hash_blocks in hash_to_blocks.items():
            if len(hash_blocks) > 1:
                # Берем первый блок как представитель
                dup_block = hash_blocks[0]
                dup_block.count = len(hash_blocks)  # type: ignore
                duplicates.append(dup_block)

        return duplicates

    def _should_ignore(self, line: str) -> bool:
        """Проверить, нужно ли игнорировать строку."""
        stripped = line.strip()

        # Пустые строки
        if not stripped:
            return True

        # Комментарии
        if stripped.startswith("#") or stripped.startswith("//"):
            return True

        # Паттерны из конфига
        for pattern in self._compiled_ignore:
            if pattern.match(stripped):
                return True

        return False

    def check_duplicate_ratio(
        self, file_path: Path, content: str
    ) -> Violation | None:
        """Проверить долю дублей в файле."""
        lines = content.split("\n")
        total_lines = len(lines)

        if total_lines < self.min_lines * 2:
            return None

        # Подсчет дублирующихся строк
        duplicate_lines = 0
        blocks = self._find_internal_duplicates(content)
        for block in blocks:
            if hasattr(block, "count") and block.count > 1:  # type: ignore
                duplicate_lines += (block.end_line - block.start_line + 1) * (
                    block.count - 1  # type: ignore
                )

        ratio = duplicate_lines / total_lines
        if ratio > self.max_dup_ratio:
            return Violation(
                rule_id="HIGH_DUP_RATIO",
                message=f"Высокая доля дублей: {ratio:.1%} (лимит: {self.max_dup_ratio:.1%})",
                severity=Severity.MEDIUM,
                file_path=file_path,
            )

        return None

    @classmethod
    def from_config(cls, config: Any) -> DuplicatesGuard:
        """Создать гард из конфигурации Sentinel."""
        from sentinel.core.config import SentinelConfig

        if hasattr(config, "duplicates"):
            return cls(
                min_lines_for_duplicate=config.duplicates.min_lines_for_duplicate,
                ignore_patterns=config.duplicates.ignore_patterns,
                max_duplicate_ratio=config.duplicates.max_duplicate_ratio,
            )
        return cls()
