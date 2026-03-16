"""
Network Gate Guard — контроль сетевых запросов.

Проверяет код на:
- Запросы к запрещённым доменам
- Отсутствие allowlist доменов
- Потенциально опасные сетевые операции
- SSRF уязвимости
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from sentinel.core.models import Violation, Severity, compute_hash


class NetworkGateGuard:
    """Гард контроля сетевых запросов."""

    # Паттерны для обнаружения сетевых запросов
    HTTP_PATTERNS = [
        # Python requests
        (r"requests\.(get|post|put|delete|patch|head|options)\s*\(\s*['\"]([^'\"]+)['\"]", "requests"),
        # Python httpx
        (r"httpx\.(get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)['\"]", "httpx"),
        (r"client\.(get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)['\"]", "httpx_client"),
        # Python urllib
        (r"urllib\.request\.(urlopen|Request)\s*\(\s*['\"]([^'\"]+)['\"]", "urllib"),
        # Node.js fetch
        (r"fetch\s*\(\s*['\"]([^'\"]+)['\"]", "fetch"),
        # Node.js axios
        (r"axios\.(get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)['\"]", "axios"),
        # Python aiohttp
        (r"session\.(get|post|put|delete|patch)\s*\(\s*['\"]([^'\"]+)['\"]", "aiohttp"),
    ]

    # Паттерны для обнаружения сокетов
    SOCKET_PATTERNS = [
        r"socket\.connect\s*\(",
        r"socket\.create_connection\s*\(",
        r"asyncio\.open_connection\s*\(",
    ]

    # Паттерны для обнаружения SSRF уязвимостей
    SSRF_PATTERNS = [
        # Запросы к localhost
        (r"['\"]https?://(localhost|127\.0\.0\.1|0\.0\.0\.0)[:\d]*/", "SSRF_LOCALHOST"),
        # Запросы к внутренним IP
        (r"['\"]https?://(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)", "SSRF_INTERNAL"),
        # Запросы к metadata сервисам облаков
        (r"['\"]https?://(169\.254\.169\.254|metadata\.google|100\.100\.100\.200)", "SSRF_CLOUD_METADATA"),
    ]

    # Опасные порты
    DANGEROUS_PORTS = {
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        3306: "MySQL",
        5432: "PostgreSQL",
        6379: "Redis",
        27017: "MongoDB",
        11211: "Memcached",
    }

    def __init__(
        self,
        allowed_domains: list[str] | None = None,
        deny_outbound: bool = False,
        deny_internal: bool = True,
        check_ssrf: bool = True,
        allowed_ports: list[int] | None = None,
    ):
        """
        Инициализировать гард.

        Args:
            allowed_domains: Список разрешённых доменов
            deny_outbound: Запретить все исходящие соединения
            deny_internal: Запретить соединения к внутренним IP
            check_ssrf: Проверять на SSRF уязвимости
            allowed_ports: Список разрешённых портов
        """
        self.allowed_domains = allowed_domains or []
        self.deny_outbound = deny_outbound
        self.deny_internal = deny_internal
        self.check_ssrf = check_ssrf
        self.allowed_ports = allowed_ports or []

        # Компиляция паттернов
        self._compiled_http = [
            (name, re.compile(pattern, re.IGNORECASE))
            for pattern, name in self.HTTP_PATTERNS
        ]
        self._compiled_socket = [
            re.compile(pattern, re.IGNORECASE)
            for pattern in self.SOCKET_PATTERNS
        ]
        self._compiled_ssrf = [
            (rule_id, re.compile(pattern, re.IGNORECASE))
            for pattern, rule_id in self.SSRF_PATTERNS
        ]

        # Компиляция allowed доменов
        self._allowed_domain_patterns = [
            re.compile(
                re.escape(domain).replace(r"\*", r".*"),
                re.IGNORECASE
            )
            for domain in self.allowed_domains
        ]

    def validate(self, file_path: Path, content: str) -> list[Violation]:
        """Проверить файл на сетевые нарушения."""
        violations = []

        # Проверка HTTP запросов
        violations.extend(
            self._check_http_requests(file_path, content)
        )

        # Проверка сокетов
        violations.extend(
            self._check_sockets(file_path, content)
        )

        # Проверка на SSRF
        if self.check_ssrf:
            violations.extend(
                self._check_ssrf(file_path, content)
            )

        # Проверка deny_outbound
        if self.deny_outbound:
            violations.extend(
                self._check_deny_outbound(file_path, content)
            )

        return violations

    def _check_http_requests(
        self, file_path: Path, content: str
    ) -> list[Violation]:
        """Проверить HTTP запросы."""
        violations = []

        for lib_name, pattern in self._compiled_http:
            for match in pattern.finditer(content):
                url = match.group(2) if len(match.groups()) >= 2 else match.group(1)
                line_number = self._get_line_number(content, match.start())

                # Проверка домена
                domain_violation = self._check_domain(url, file_path, line_number)
                if domain_violation:
                    violations.append(domain_violation)

                # Проверка порта
                port_violation = self._check_port(url, file_path, line_number)
                if port_violation:
                    violations.append(port_violation)

        return violations

    def _check_sockets(
        self, file_path: Path, content: str
    ) -> list[Violation]:
        """Проверить сокеты."""
        violations = []

        for pattern in self._compiled_socket:
            for match in pattern.finditer(content):
                line_number = self._get_line_number(content, match.start())
                context = self._get_line_content(content, line_number)
                violation_hash = compute_hash(
                    f"SOCKET_CONNECTION:{file_path}:{line_number}"
                )

                violations.append(
                    Violation(
                        rule_id="SOCKET_CONNECTION",
                        message=f"Низкоуровневое сетевое соединение: {context[:60]}...",
                        severity=Severity.MEDIUM,
                        file_path=file_path,
                        line_number=line_number,
                        context=context,
                        hash=violation_hash,
                    )
                )

        return violations

    def _check_ssrf(
        self, file_path: Path, content: str
    ) -> list[Violation]:
        """Проверить на SSRF уязвимости."""
        violations = []

        for rule_id, pattern in self._compiled_ssrf:
            for match in pattern.finditer(content):
                line_number = self._get_line_number(content, match.start())
                context = self._get_line_content(content, line_number)
                violation_hash = compute_hash(
                    f"{rule_id}:{file_path}:{line_number}"
                )

                violations.append(
                    Violation(
                        rule_id=rule_id,
                        message=f"Потенциальная SSRF уязвимость: {context[:60]}...",
                        severity=Severity.CRITICAL,
                        file_path=file_path,
                        line_number=line_number,
                        context=context,
                        hash=violation_hash,
                    )
                )

        return violations

    def _check_deny_outbound(
        self, file_path: Path, content: str
    ) -> list[Violation]:
        """Проверить запрет исходящих соединений."""
        violations = []

        for lib_name, pattern in self._compiled_http:
            for match in pattern.finditer(content):
                line_number = self._get_line_number(content, match.start())
                violation_hash = compute_hash(
                    f"OUTBOUND_DENIED:{file_path}:{line_number}"
                )

                violations.append(
                    Violation(
                        rule_id="OUTBOUND_DENIED",
                        message=f"Исходящее соединение запрещено (deny_outbound=true)",
                        severity=Severity.HIGH,
                        file_path=file_path,
                        line_number=line_number,
                        hash=violation_hash,
                    )
                )

        return violations

    def _check_domain(
        self, url: str, file_path: Path, line_number: int
    ) -> Violation | None:
        """Проверить домен на соответствие allowlist."""
        import re as regex

        # Извлечение домена из URL
        domain_match = regex.search(r"https?://([^/:]+)", url)
        if not domain_match:
            return None

        domain = domain_match.group(1)

        # Проверка на разрешённые домены
        if self.allowed_domains:
            for pattern in self._allowed_domain_patterns:
                if pattern.match(domain):
                    return None

            # Домен не в allowlist
            violation_hash = compute_hash(
                f"DOMAIN_NOT_ALLOWED:{file_path}:{line_number}:{domain}"
            )

            return Violation(
                rule_id="DOMAIN_NOT_ALLOWED",
                message=f"Домен не в allowlist: {domain}",
                severity=Severity.HIGH,
                file_path=file_path,
                line_number=line_number,
                context=f"URL: {url[:80]}",
                hash=violation_hash,
            )

        return None

    def _check_port(
        self, url: str, file_path: Path, line_number: int
    ) -> Violation | None:
        """Проверить порт на наличие в списке опасных."""
        import re as regex

        # Извлечение порта из URL
        port_match = regex.search(r":(\d+)", url)
        if not port_match:
            return None

        port = int(port_match.group(1))

        # Проверка на опасные порты
        if port in self.DANGEROUS_PORTS and port not in self.allowed_ports:
            service = self.DANGEROUS_PORTS[port]
            violation_hash = compute_hash(
                f"DANGEROUS_PORT:{file_path}:{line_number}:{port}"
            )

            return Violation(
                rule_id="DANGEROUS_PORT",
                message=f"Подключение к опасному порту {port} ({service})",
                severity=Severity.HIGH,
                file_path=file_path,
                line_number=line_number,
                context=f"URL: {url[:80]}",
                hash=violation_hash,
            )

        return None

    def get_network_summary(self, content: str) -> dict[str, Any]:
        """Получить сводку по сетевым запросам в коде."""
        summary = {
            "http_requests": [],
            "socket_connections": 0,
            "ssrf_risks": 0,
            "external_domains": set(),
        }

        # Сбор HTTP запросов
        for lib_name, pattern in self._compiled_http:
            for match in pattern.finditer(content):
                url = match.group(2) if len(match.groups()) >= 2 else match.group(1)
                summary["http_requests"].append({
                    "library": lib_name,
                    "url": url[:100],
                })

                # Извлечение домена
                import re as regex
                domain_match = regex.search(r"https?://([^/:]+)", url)
                if domain_match:
                    summary["external_domains"].add(domain_match.group(1))

        # Подсчёт сокетов
        for pattern in self._compiled_socket:
            summary["socket_connections"] += len(pattern.findall(content))

        # Подсчёт SSRF рисков
        for rule_id, pattern in self._compiled_ssrf:
            summary["ssrf_risks"] += len(pattern.findall(content))

        summary["external_domains"] = list(summary["external_domains"])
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
    def from_config(cls, config: Any) -> NetworkGateGuard:
        """Создать гард из конфигурации."""
        if hasattr(config, "network"):
            return cls(
                allowed_domains=config.network.allowed_domains,
                deny_outbound=config.network.deny_outbound,
            )
        return cls()
