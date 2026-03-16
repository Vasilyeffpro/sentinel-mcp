"""
MCP сервер Sentinel для интеграции с AI-агентами.

Предоставляет инструменты:
- validate_code: Проверка кода на нарушения
- check_secrets: Поиск утечек секретов
- find_duplicates: Поиск дублей кода
- get_catalog: Каталог разрешенных инструментов
- can_run: Проверка, можно ли запустить команду
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent

from sentinel.core.config import SentinelConfig
from sentinel.core.validator import Validator
from sentinel.guards.secrets import SecretsGuard
from sentinel.guards.duplicates import DuplicatesGuard
from sentinel.guards.resources import ResourceGuard
from sentinel.guards.env_registry import EnvRegistryGuard
from sentinel.guards.network_gate import NetworkGateGuard


def create_sentinel_server(repo_root: Path | None = None) -> Server:
    """Создать MCP сервер Sentinel."""

    server = Server("sentinel")
    root = repo_root or Path.cwd()

    @server.list_tools()
    async def list_tools() -> list[Tool]:
        """Вернуть список доступных инструментов."""
        return [
            Tool(
                name="validate_code",
                description="Проверить код на нарушения безопасности (секреты, дубли, ресурсы, сеть)",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "code": {
                            "type": "string",
                            "description": "Исходный код для проверки",
                        },
                        "file_path": {
                            "type": "string",
                            "description": "Путь к файлу (для контекста)",
                        },
                        "language": {
                            "type": "string",
                            "description": "Язык кода (python, javascript, typescript)",
                            "enum": ["python", "javascript", "typescript"],
                        },
                    },
                    "required": ["code"],
                },
            ),
            Tool(
                name="check_secrets",
                description="Проверить код на утечки секретов (токены, ключи, пароли)",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "code": {
                            "type": "string",
                            "description": "Код для проверки",
                        },
                        "file_path": {
                            "type": "string",
                            "description": "Путь к файлу",
                        },
                    },
                    "required": ["code"],
                },
            ),
            Tool(
                name="check_resources",
                description="Проверить код на проблемы с ресурсами (бесконечные циклы, память, timeout)",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "code": {
                            "type": "string",
                            "description": "Код для проверки",
                        },
                        "file_path": {
                            "type": "string",
                            "description": "Путь к файлу",
                        },
                    },
                    "required": ["code"],
                },
            ),
            Tool(
                name="check_network",
                description="Проверить сетевые запросы (разрешённые домены, SSRF, опасные порты)",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "code": {
                            "type": "string",
                            "description": "Код для проверки",
                        },
                        "file_path": {
                            "type": "string",
                            "description": "Путь к файлу",
                        },
                    },
                    "required": ["code"],
                },
            ),
            Tool(
                name="check_env",
                description="Проверить переменные окружения (required, sensitive, незарегистрированные)",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "code": {
                            "type": "string",
                            "description": "Код для проверки",
                        },
                        "file_path": {
                            "type": "string",
                            "description": "Путь к файлу",
                        },
                    },
                    "required": ["code"],
                },
            ),
            Tool(
                name="find_duplicates",
                description="Найти дубли кода в файле или между файлами",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "files": {
                            "type": "object",
                            "description": "Словарь {путь: содержимое}",
                            "additionalProperties": {"type": "string"},
                        },
                    },
                    "required": ["files"],
                },
            ),
            Tool(
                name="get_catalog",
                description="Получить каталог разрешенных инструментов",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "format": {
                            "type": "string",
                            "description": "Формат вывода",
                            "enum": ["text", "json"],
                            "default": "json",
                        },
                    },
                },
            ),
            Tool(
                name="can_run",
                description="Проверить, можно ли безопасно запустить команду",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "command": {
                            "type": "string",
                            "description": "Команда для проверки",
                        },
                        "code_file": {
                            "type": "string",
                            "description": "Путь к файлу с кодом (опционально)",
                        },
                    },
                    "required": ["command"],
                },
            ),
            Tool(
                name="get_config",
                description="Получить текущую конфигурацию Sentinel",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "section": {
                            "type": "string",
                            "description": "Секция конфига (secrets, resources, etc.)",
                            "enum": ["secrets", "resources", "network", "duplicates", "env_registry", "all"],
                        },
                    },
                },
            ),
        ]

    @server.call_tool()
    async def call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:
        """Выполнить инструмент."""

        # Загрузка конфигурации
        config = SentinelConfig.load(root)

        if name == "validate_code":
            code = arguments.get("code", "")
            file_path = arguments.get("file_path", "<stdin>")
            language = arguments.get("language", "python")

            validator = Validator(config)
            validator.register_guard(SecretsGuard.from_config(config))
            validator.register_guard(DuplicatesGuard.from_config(config))
            validator.register_guard(ResourceGuard.from_config(config))
            validator.register_guard(EnvRegistryGuard.from_config(config))
            validator.register_guard(NetworkGateGuard.from_config(config))

            # Временный файл для валидации
            import tempfile

            with tempfile.NamedTemporaryFile(
                mode="w", suffix=f".{language[:2]}", delete=False
            ) as f:
                f.write(code)
                temp_path = Path(f.name)

            try:
                result = validator.validate_file(temp_path)
            finally:
                temp_path.unlink()

            response = {
                "passed": result.passed,
                "violations": [v.to_dict() for v in result.violations],
                "warnings": result.warnings,
                "files_checked": result.files_checked,
            }

            return [TextContent(type="text", text=json.dumps(response, indent=2, ensure_ascii=False))]

        elif name == "check_secrets":
            code = arguments.get("code", "")
            file_path = Path(arguments.get("file_path", "<stdin>"))

            guard = SecretsGuard.from_config(config)
            violations = guard.validate(file_path, code)

            response = {
                "has_secrets": len(violations) > 0,
                "violations": [v.to_dict() for v in violations],
            }

            return [TextContent(type="text", text=json.dumps(response, indent=2, ensure_ascii=False))]

        elif name == "check_resources":
            code = arguments.get("code", "")
            file_path = Path(arguments.get("file_path", "<stdin>"))

            guard = ResourceGuard.from_config(config)
            violations = guard.validate(file_path, code)

            response = {
                "has_issues": len(violations) > 0,
                "violations": [v.to_dict() for v in violations],
            }

            return [TextContent(type="text", text=json.dumps(response, indent=2, ensure_ascii=False))]

        elif name == "check_network":
            code = arguments.get("code", "")
            file_path = Path(arguments.get("file_path", "<stdin>"))

            guard = NetworkGateGuard.from_config(config)
            violations = guard.validate(file_path, code)

            response = {
                "has_issues": len(violations) > 0,
                "violations": [v.to_dict() for v in violations],
                "summary": guard.get_network_summary(code),
            }

            return [TextContent(type="text", text=json.dumps(response, indent=2, ensure_ascii=False))]

        elif name == "check_env":
            code = arguments.get("code", "")
            file_path = Path(arguments.get("file_path", "<stdin>"))

            guard = EnvRegistryGuard.from_config(config)
            violations = guard.validate(file_path, code)

            response = {
                "has_issues": len(violations) > 0,
                "violations": [v.to_dict() for v in violations],
                "summary": guard.get_env_summary(),
                "missing": guard.get_missing_env(),
            }

            return [TextContent(type="text", text=json.dumps(response, indent=2, ensure_ascii=False))]

        elif name == "find_duplicates":
            files = arguments.get("files", {})

            if not files:
                return [TextContent(type="text", text='{"error": "No files provided"}')]

            guard = DuplicatesGuard.from_config(config)
            files_dict = {Path(k): v for k, v in files.items()}
            violations = guard.validate_multiple(files_dict)

            response = {
                "has_duplicates": len(violations) > 0,
                "violations": [v.to_dict() for v in violations],
            }

            return [TextContent(type="text", text=json.dumps(response, indent=2, ensure_ascii=False))]

        elif name == "get_catalog":
            output_format = arguments.get("format", "json")

            tools = [
                {"id": "python-run", "safe": True, "description": "Запуск Python скриптов"},
                {"id": "npm-install", "safe": True, "description": "Установка пакетов npm"},
                {"id": "pip-install", "safe": True, "description": "Установка пакетов pip"},
                {"id": "rm-rf", "safe": False, "description": "Удаление файлов (опасно)"},
                {"id": "curl", "safe": True, "description": "HTTP запросы"},
                {"id": "git-commit", "safe": True, "description": "Git commit"},
            ]

            if output_format == "json":
                return [TextContent(type="text", text=json.dumps(tools, indent=2, ensure_ascii=False))]
            else:
                text = "Каталог инструментов:\n"
                for tool in tools:
                    icon = "✅" if tool["safe"] else "❌"
                    text += f"  {icon} {tool['id']}: {tool['description']}\n"
                return [TextContent(type="text", text=text)]

        elif name == "can_run":
            command = arguments.get("command", "")
            code_file = arguments.get("code_file")

            # Проверка команды
            dangerous_patterns = ["rm -rf", "sudo", "chmod 777", "dd if=", "> /dev/"]
            is_dangerous = any(p in command for p in dangerous_patterns)

            # Проверка файла кода
            code_violations = []
            if code_file:
                validator = Validator(config)
                validator.register_guard(SecretsGuard.from_config(config))
                result = validator.validate_file(Path(code_file))
                code_violations = [v.to_dict() for v in result.violations]

            response = {
                "can_run": not is_dangerous and len(code_violations) == 0,
                "is_dangerous": is_dangerous,
                "code_violations": code_violations,
                "command": command,
            }

            return [TextContent(type="text", text=json.dumps(response, indent=2, ensure_ascii=False))]

        elif name == "get_config":
            section = arguments.get("section", "all")

            if section == "all":
                response = {
                    "secrets": {
                        "deny_patterns": config.secrets.deny_patterns,
                        "allowed_files": config.secrets.allowed_files,
                    },
                    "resources": {
                        "max_duration_sec": config.resources.max_duration_sec,
                        "max_memory_mb": config.resources.max_memory_mb,
                        "max_cpu_percent": config.resources.max_cpu_percent,
                    },
                    "network": {
                        "allowed_domains": config.network.allowed_domains,
                        "deny_outbound": config.network.deny_outbound,
                    },
                    "duplicates": {
                        "min_lines_for_duplicate": config.duplicates.min_lines_for_duplicate,
                        "max_duplicate_ratio": config.duplicates.max_duplicate_ratio,
                    },
                    "env_registry": {
                        var_name: {
                            "required": (
                                var_config.required
                                if hasattr(var_config, "required")
                                else var_config.get("required", False)
                            ),
                            "sensitive": (
                                var_config.sensitive
                                if hasattr(var_config, "sensitive")
                                else var_config.get("sensitive", False)
                            ),
                        }
                        for var_name, var_config in config.env_registry.items()
                    },
                }
            else:
                response = getattr(config, section, {})
                if hasattr(response, "__dict__"):
                    response = response.__dict__

            return [TextContent(type="text", text=json.dumps(response, indent=2, ensure_ascii=False))]

        else:
            return [TextContent(type="text", text=f'{{"error": "Unknown tool: {name}"}}')]

    return server


async def main():
    """Запустить MCP сервер."""
    repo_root = Path.cwd()

    # Проверка аргументов командной строки
    import sys

    if len(sys.argv) > 1:
        repo_root = Path(sys.argv[1])

    server = create_sentinel_server(repo_root)

    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options(),
        )


if __name__ == "__main__":
    import asyncio

    asyncio.run(main())
