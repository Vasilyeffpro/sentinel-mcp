"""
Sentinel MCP — Agent Safety Layer для AI-агентов и автоматизации.

Легковесный шлюз безопасности для проверки сгенерированного кода
перед выполнением: защита токенов, контроль ресурсов, поиск дублей.
"""

__version__ = "0.1.0-alpha"
__author__ = "Your Name"

from sentinel.core.validator import Validator
from sentinel.core.config import SentinelConfig
from sentinel.guards.secrets import SecretsGuard
from sentinel.guards.duplicates import DuplicatesGuard
from sentinel.guards.resources import ResourceGuard
from sentinel.guards.env_registry import EnvRegistryGuard
from sentinel.guards.network_gate import NetworkGateGuard

__all__ = [
    "Validator",
    "SentinelConfig",
    "SecretsGuard",
    "DuplicatesGuard",
    "ResourceGuard",
    "EnvRegistryGuard",
    "NetworkGateGuard",
]
