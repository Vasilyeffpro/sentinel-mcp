"""
CLI интерфейс Sentinel.
"""

import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from sentinel import __version__
from sentinel.core.config import SentinelConfig
from sentinel.core.models import ValidationMode, WitnessRecord
from sentinel.core.validator import Validator
from sentinel.guards.secrets import SecretsGuard
from sentinel.guards.duplicates import DuplicatesGuard
from sentinel.guards.resources import ResourceGuard
from sentinel.guards.env_registry import EnvRegistryGuard
from sentinel.guards.network_gate import NetworkGateGuard

console = Console()


@click.group()
@click.version_option(version=__version__, prog_name="sentinel")
def main():
    """
    Sentinel MCP — Agent Safety Layer.

    Шлюз безопасности для AI-агентов и автоматизации.
    """
    pass


@main.command()
@click.option(
    "--profile",
    type=click.Choice(["python-bot", "node-bot", "default"]),
    default="default",
    help="Профиль конфигурации",
)
@click.option(
    "--repo-root",
    type=click.Path(exists=True, file_okay=False, dir_okay=True),
    default=None,
    help="Корень репозитория",
)
def init(profile: str, repo_root: str | None):
    """Инициализировать конфигурацию Sentinel в проекте."""
    root = Path(repo_root) if repo_root else Path.cwd()

    config = SentinelConfig(repo_root=root)

    # Настройка профиля
    if profile == "python-bot":
        config.secrets.deny_patterns.extend(
            [
                r"(?i)os\.environ\[['\"](?:.*TOKEN.*|.*KEY.*|.*SECRET.*)['\"]\]",
                r"(?i)print\s*\(\s*f?['\"].*(?:token|key|secret|password).*(?:\{|%|format)",
            ]
        )
        config.env_registry = {
            "PYTHONPATH": {"required": False, "sensitive": False},
            "DEBUG": {"required": False, "sensitive": False, "default": "false"},
        }

    elif profile == "node-bot":
        config.secrets.deny_patterns.extend(
            [
                r"(?i)process\.env\.(?:.*TOKEN.*|.*KEY.*|.*SECRET.*)",
                r"(?i)console\.log\s*\([^)]*(?:token|key|secret|password)",
            ]
        )

    # Сохранение конфигурации
    config.save()

    console.print(f"[green]✅[/green] Sentinel инициализирован в {root}")
    console.print(f"\nСоздана структура:")
    console.print(f"  📁 .sentinel/")
    console.print(f"  ├── guards/")
    console.print(f"  │   ├── security.toml")
    console.print(f"  │   └── resources.toml")
    console.print(f"  ├── env_registry.toml")
    console.print(f"  ├── allowlist/")
    console.print(f"  └── witness/")


@main.command()
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--mode",
    type=click.Choice(["strict", "ratchet", "permissive"]),
    default="strict",
    help="Режим валидации",
)
@click.option(
    "--repo-root",
    type=click.Path(exists=True, file_okay=False, dir_okay=True),
    default=None,
    help="Корень репозитория",
)
@click.option("--json-output", is_flag=True, help="Вывод в JSON формате")
def validate(path: str, mode: str, repo_root: str | None, json_output: bool):
    """
    Проверить код на нарушения безопасности.

    PATH — путь к файлу или директории для проверки.
    """
    root = Path(repo_root) if repo_root else Path.cwd()
    target = Path(path)

    # Загрузка конфигурации
    config = SentinelConfig.load(root)
    config.mode = ValidationMode(mode)

    # Создание валидатора
    validator = Validator(config)
    validator.register_guard(SecretsGuard.from_config(config))
    validator.register_guard(DuplicatesGuard.from_config(config))
    validator.register_guard(ResourceGuard.from_config(config))
    validator.register_guard(EnvRegistryGuard.from_config(config))
    validator.register_guard(NetworkGateGuard.from_config(config))

    # Валидация
    if target.is_file():
        result = validator.validate_file(target)
    else:
        result = validator.validate_directory(target)

    # Вывод результатов
    if json_output:
        output = {
            "passed": result.passed,
            "files_checked": result.files_checked,
            "duration_ms": result.duration_ms,
            "violations": [v.to_dict() for v in result.violations],
            "warnings": result.warnings,
        }
        console.print(json.dumps(output, indent=2))
    else:
        console.print(validator.get_summary(result))

    # Exit code
    sys.exit(0 if result.passed else 1)


@main.group()
def gate():
    """Шлюз выполнения — запуск кода с контролем."""
    pass


@gate.command("run")
@click.argument("command", nargs=-1, required=True)
@click.option(
    "--dry-run",
    is_flag=True,
    help="Показать команду, но не выполнять",
)
@click.option(
    "--write-witness",
    is_flag=True,
    help="Записать witness после выполнения",
)
@click.option(
    "--repo-root",
    type=click.Path(exists=True, file_okay=False, dir_okay=True),
    default=None,
    help="Корень репозитория",
)
def gate_run(command: tuple[str, ...], dry_run: bool, write_witness: bool, repo_root: str | None):
    """
    Запустить команду с контролем ресурсов.

    COMMAND — команда для выполнения.
    """
    root = Path(repo_root) if repo_root else Path.cwd()
    config = SentinelConfig.load(root)
    cmd_str = " ".join(command)

    console.print(f"[dim]Command:[/dim] {cmd_str}")

    if dry_run:
        console.print("[yellow]⚠️ Dry-run mode[/yellow]")
        return

    # Предварительная валидация (если указан файл)
    if command[0].endswith((".py", ".js", ".ts")):
        target = Path(command[0])
        if target.exists():
            validator = Validator(config)
            validator.register_guard(SecretsGuard.from_config(config))
            result = validator.validate_file(target)

            if not result.passed:
                console.print("[red]❌ Валидация не пройдена[/red]")
                console.print(validator.get_summary(result))
                sys.exit(1)
            console.print("[green]✅ Валидация пройдена[/green]")

    # Выполнение команды
    started_at = datetime.now()
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=config.resources.max_duration_sec,
        )
        completed_at = datetime.now()

        # Вывод результатов
        if result.stdout:
            console.print(result.stdout)
        if result.stderr:
            console.print(result.stderr, style="red")

        # Запись witness
        if write_witness:
            witness = WitnessRecord(
                tool_id=Path(command[0]).stem if command else "unknown",
                command=cmd_str,
                exit_code=result.returncode,
                started_at=started_at,
                completed_at=completed_at,
                resources={
                    "duration_ms": int((completed_at - started_at).total_seconds() * 1000),
                },
                hashes={
                    "stdout": compute_hash_safe(result.stdout),
                    "stderr": compute_hash_safe(result.stderr),
                },
            )
            witness_path = write_witness_record(config, witness)
            console.print(f"[dim]Witness записан:[/dim] {witness_path}")

        sys.exit(result.returncode)

    except subprocess.TimeoutExpired:
        console.print(f"[red]❌ Timeout: превышен лимит {config.resources.max_duration_sec} сек[/red]")
        sys.exit(124)
    except FileNotFoundError:
        console.print(f"[red]❌ Команда не найдена[/red]")
        sys.exit(127)


def compute_hash_safe(content: str) -> str:
    """Безопасное вычисление хеша."""
    import hashlib
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def write_witness_record(config: SentinelConfig, witness: WitnessRecord) -> Path:
    """Записать witness в файл."""
    import json

    config.witness_dir.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    witness_file = config.witness_dir / f"witness_{timestamp}.json"
    witness_file.write_text(json.dumps(witness.to_dict(), indent=2), encoding="utf-8")
    return witness_file


@main.group()
def exec():
    """Аудируемый запуск команд."""
    pass


@exec.command()
@click.argument("command", nargs=-1, required=True)
@click.option(
    "--write-witness",
    is_flag=True,
    default=True,
    help="Записать witness",
)
@click.option(
    "--repo-root",
    type=click.Path(exists=True, file_okay=False, dir_okay=True),
    default=None,
    help="Корень репозитория",
)
def run(command: tuple[str, ...], write_witness: bool, repo_root: str | None):
    """
    Выполнить команду с записью witness.

    COMMAND — команда для выполнения.
    """
    # Делегирование gate run
    ctx = click.get_current_context()
    ctx.forward(gate_run)


@main.group()
def catalog():
    """Каталог разрешенных инструментов."""
    pass


@catalog.command("list")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "json"]),
    default="text",
    help="Формат вывода",
)
def catalog_list(output_format: str):
    """Показать список разрешенных команд."""
    # Пример каталога инструментов
    tools = [
        {"id": "python-run", "safe": True, "description": "Запуск Python скриптов"},
        {"id": "npm-install", "safe": True, "description": "Установка пакетов npm"},
        {"id": "pip-install", "safe": True, "description": "Установка пакетов pip"},
        {"id": "rm-rf", "safe": False, "description": "Удаление файлов (опасно)"},
        {"id": "curl", "safe": True, "description": "HTTP запросы"},
        {"id": "git-commit", "safe": True, "description": "Git commit"},
    ]

    if output_format == "json":
        console.print(json.dumps(tools, indent=2))
    else:
        table = Table(title="Каталог инструментов")
        table.add_column("ID", style="cyan")
        table.add_column("Безопасно", justify="center")
        table.add_column("Описание")

        for tool in tools:
            safe_icon = "✅" if tool["safe"] else "❌"
            table.add_row(tool["id"], safe_icon, tool["description"])

        console.print(table)


if __name__ == "__main__":
    main()
