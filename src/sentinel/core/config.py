"""
Конфигурация Sentinel.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import tomlkit

from sentinel.core.models import ValidationMode


@dataclass
class SecretsConfig:
    """Конфигурация проверки секретов."""

    deny_patterns: list[str] = field(default_factory=list)
    allowed_files: list[str] = field(default_factory=list)
    custom_rules: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_toml(cls, data: dict[str, Any]) -> SecretsConfig:
        secrets = data.get("secrets", {})
        return cls(
            deny_patterns=secrets.get("deny_patterns", []),
            allowed_files=secrets.get("allowed_files", []),
            custom_rules=secrets.get("custom_rules", {}),
        )


@dataclass
class RuntimeConfig:
    """Конфигурация runtime-проверок."""

    deny_runtime_logs: bool = False
    allowed_log_patterns: list[str] = field(default_factory=list)

    @classmethod
    def from_toml(cls, data: dict[str, Any]) -> RuntimeConfig:
        runtime = data.get("runtime", {})
        return cls(
            deny_runtime_logs=runtime.get("deny_runtime_logs", False),
            allowed_log_patterns=runtime.get("allowed_log_patterns", []),
        )


@dataclass
class ResourceLimits:
    """Лимиты ресурсов."""

    max_duration_sec: int = 300
    max_memory_mb: int = 512
    max_cpu_percent: int = 80
    max_file_size_kb: int = 1024

    @classmethod
    def from_toml(cls, data: dict[str, Any]) -> ResourceLimits:
        limits = data.get("limits", {})
        return cls(
            max_duration_sec=limits.get("max_duration_sec", 300),
            max_memory_mb=limits.get("max_memory_mb", 512),
            max_cpu_percent=limits.get("max_cpu_percent", 80),
            max_file_size_kb=limits.get("max_file_size_kb", 1024),
        )


@dataclass
class NetworkConfig:
    """Конфигурация сетевых правил."""

    allowed_domains: list[str] = field(default_factory=list)
    deny_outbound: bool = False

    @classmethod
    def from_toml(cls, data: dict[str, Any]) -> NetworkConfig:
        network = data.get("network", {})
        return cls(
            allowed_domains=network.get("allowed_domains", []),
            deny_outbound=network.get("deny_outbound", False),
        )


@dataclass
class EnvVariable:
    """Описание переменной окружения."""

    required: bool = False
    sensitive: bool = False
    description: str = ""
    default: str | None = None
    allowed_values: list[str] = field(default_factory=list)

    @classmethod
    def from_toml(cls, name: str, data: dict[str, Any]) -> EnvVariable:
        return cls(
            required=data.get("required", False),
            sensitive=data.get("sensitive", False),
            description=data.get("description", ""),
            default=data.get("default"),
            allowed_values=data.get("allowed_values", []),
        )


@dataclass
class DuplicatesConfig:
    """Конфигурация проверки дублей."""

    min_lines_for_duplicate: int = 5
    ignore_patterns: list[str] = field(default_factory=list)
    max_duplicate_ratio: float = 0.1  # Макс. доля дублей в файле

    @classmethod
    def from_toml(cls, data: dict[str, Any]) -> DuplicatesConfig:
        duplicates = data.get("duplicates", {})
        return cls(
            min_lines_for_duplicate=duplicates.get("min_lines_for_duplicate", 5),
            ignore_patterns=duplicates.get("ignore_patterns", []),
            max_duplicate_ratio=duplicates.get("max_duplicate_ratio", 0.1),
        )


@dataclass
class SentinelConfig:
    """Основная конфигурация Sentinel."""

    repo_root: Path
    mode: ValidationMode = ValidationMode.STRICT
    secrets: SecretsConfig = field(default_factory=SecretsConfig)
    runtime: RuntimeConfig = field(default_factory=RuntimeConfig)
    resources: ResourceLimits = field(default_factory=ResourceLimits)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    env_registry: dict[str, EnvVariable] = field(default_factory=dict)
    duplicates: DuplicatesConfig = field(default_factory=DuplicatesConfig)
    allowlist: list[str] = field(default_factory=list)

    @property
    def sentinel_dir(self) -> Path:
        return self.repo_root / ".sentinel"

    @property
    def guards_dir(self) -> Path:
        return self.sentinel_dir / "guards"

    @property
    def witness_dir(self) -> Path:
        return self.sentinel_dir / "witness"

    @property
    def allowlist_dir(self) -> Path:
        return self.sentinel_dir / "allowlist"

    @classmethod
    def load(cls, repo_root: Path | None = None) -> SentinelConfig:
        """Загрузить конфигурацию из файлов."""
        if repo_root is None:
            repo_root = Path.cwd()

        config = cls(repo_root=repo_root)

        # Загрузка security.toml
        security_path = repo_root / ".sentinel" / "guards" / "security.toml"
        if security_path.exists():
            data = tomlkit.parse(security_path.read_text(encoding="utf-8"))
            config.secrets = SecretsConfig.from_toml(data)
            config.runtime = RuntimeConfig.from_toml(data)

        # Загрузка resources.toml
        resources_path = repo_root / ".sentinel" / "guards" / "resources.toml"
        if resources_path.exists():
            data = tomlkit.parse(resources_path.read_text(encoding="utf-8"))
            config.resources = ResourceLimits.from_toml(data)
            config.network = NetworkConfig.from_toml(data)

        # Загрузка env_registry.toml
        env_path = repo_root / ".sentinel" / "env_registry.toml"
        if env_path.exists():
            data = tomlkit.parse(env_path.read_text(encoding="utf-8"))
            for var_name, var_data in data.items():
                config.env_registry[var_name] = EnvVariable.from_toml(
                    var_name, dict(var_data)
                )

        # Загрузка duplicates.toml (опционально)
        duplicates_path = repo_root / ".sentinel" / "guards" / "duplicates.toml"
        if duplicates_path.exists():
            data = tomlkit.parse(duplicates_path.read_text(encoding="utf-8"))
            config.duplicates = DuplicatesConfig.from_toml(data)

        return config

    def save(self) -> None:
        """Сохранить конфигурацию в файлы."""
        self.sentinel_dir.mkdir(parents=True, exist_ok=True)
        self.guards_dir.mkdir(parents=True, exist_ok=True)
        self.witness_dir.mkdir(parents=True, exist_ok=True)
        self.allowlist_dir.mkdir(parents=True, exist_ok=True)

        # security.toml
        security_data = tomlkit.document()
        security_data["secrets"] = {
            "deny_patterns": self.secrets.deny_patterns,
            "allowed_files": self.secrets.allowed_files,
        }
        security_data["runtime"] = {
            "deny_runtime_logs": self.runtime.deny_runtime_logs,
        }
        (self.guards_dir / "security.toml").write_text(
            tomlkit.dumps(security_data), encoding="utf-8"
        )

        # resources.toml
        resources_data = tomlkit.document()
        resources_data["limits"] = {
            "max_duration_sec": self.resources.max_duration_sec,
            "max_memory_mb": self.resources.max_memory_mb,
            "max_cpu_percent": self.resources.max_cpu_percent,
        }
        resources_data["network"] = {
            "allowed_domains": self.network.allowed_domains,
            "deny_outbound": self.network.deny_outbound,
        }
        (self.guards_dir / "resources.toml").write_text(
            tomlkit.dumps(resources_data), encoding="utf-8"
        )

        # env_registry.toml
        env_data = tomlkit.document()
        for var_name, var_config in self.env_registry.items():
            # Поддержка и dict, и EnvVariable объектов
            if isinstance(var_config, dict):
                required = var_config.get("required", False)
                sensitive = var_config.get("sensitive", False)
                description = var_config.get("description", "")
                default = var_config.get("default")
                allowed_values = var_config.get("allowed_values", [])
            else:
                required = getattr(var_config, "required", False)
                sensitive = getattr(var_config, "sensitive", False)
                description = getattr(var_config, "description", "")
                default = getattr(var_config, "default", None)
                allowed_values = getattr(var_config, "allowed_values", [])

            env_data[var_name] = {
                "required": required,
                "sensitive": sensitive,
                "description": description,
            }
            if default:
                env_data[var_name]["default"] = default
            if allowed_values:
                env_data[var_name]["allowed_values"] = allowed_values
        (self.sentinel_dir / "env_registry.toml").write_text(
            tomlkit.dumps(env_data), encoding="utf-8"
        )
