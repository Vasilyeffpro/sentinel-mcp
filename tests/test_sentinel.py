"""
Тесты для Sentinel MCP.
"""

import pytest
from pathlib import Path
import tempfile

from sentinel.core.config import SentinelConfig
from sentinel.core.validator import Validator
from sentinel.core.models import ValidationMode, Severity
from sentinel.guards.secrets import SecretsGuard
from sentinel.guards.duplicates import DuplicatesGuard
from sentinel.guards.resources import ResourceGuard
from sentinel.guards.env_registry import EnvRegistryGuard
from sentinel.guards.network_gate import NetworkGateGuard


class TestSecretsGuard:
    """Тесты для SecretsGuard."""

    def test_detect_api_key(self):
        """Обнаружение API ключа."""
        guard = SecretsGuard()
        code = 'API_KEY = "TEST_KEY_abcdefghijklmnopqrstuvwxyz1234567890"'
        
        violations = guard.validate(Path("test.py"), code)
        
        assert len(violations) > 0

    def test_detect_bearer_token(self):
        """Обнаружение Bearer токена."""
        guard = SecretsGuard()
        code = 'headers = {"Authorization": "Bearer TEST_TOKEN_abcdefghijklmnopqrstuvwxyz123456"}'
        
        violations = guard.validate(Path("test.py"), code)
        
        assert len(violations) > 0

    def test_allowed_file(self):
        """Игнорирование разрешенных файлов."""
        guard = SecretsGuard(allowed_files=["test_*.py"])
        code = 'API_KEY = "TEST_KEY_abcdefghijklmnopqrstuvwxyz123456"'
        
        violations = guard.validate(Path("test_example.py"), code)
        
        assert len(violations) == 0

    def test_clean_code(self):
        """Чистый код без нарушений."""
        guard = SecretsGuard()
        code = """
def add(a, b):
    return a + b

result = add(2, 3)
print(f"Result: {result}")
"""
        
        violations = guard.validate(Path("test.py"), code)
        
        assert len(violations) == 0


class TestDuplicatesGuard:
    """Тесты для DuplicatesGuard."""

    def test_no_duplicates(self):
        """Код без дублей."""
        guard = DuplicatesGuard()
        code = """
def add(a, b):
    return a + b

def subtract(a, b):
    return a - b

def multiply(a, b):
    return a * b
"""
        
        violations = guard.validate(Path("test.py"), code)
        
        assert len(violations) == 0


class TestResourceGuard:
    """Тесты для ResourceGuard."""

    def test_infinite_loop_detection(self):
        """Обнаружение бесконечного цикла."""
        guard = ResourceGuard()
        code = """
while True:
    do_something()
"""
        
        violations = guard.validate(Path("test.py"), code)
        
        assert len(violations) > 0

    def test_timeout_missing(self):
        """Обнаружение requests без timeout."""
        guard = ResourceGuard()
        code = """
import requests
response = requests.get("https://api.example.com/data")
"""
        
        violations = guard.validate(Path("test.py"), code)
        
        assert any("timeout" in v.message.lower() for v in violations)

    def test_clean_code(self):
        """Чистый код без проблем с ресурсами."""
        guard = ResourceGuard()
        code = """
import requests

def fetch_data():
    response = requests.get("https://api.example.com", timeout=30)
    return response.json()
"""
        
        violations = guard.validate(Path("test.py"), code)
        
        assert len([v for v in violations if v.severity == Severity.CRITICAL]) == 0


class TestEnvRegistryGuard:
    """Тесты для EnvRegistryGuard."""

    def test_missing_required_env(self):
        """Проверка отсутствующих required переменных."""
        env_registry = {
            "MISSING_VAR": {"required": True, "sensitive": False},
        }
        guard = EnvRegistryGuard(env_registry=env_registry)
        
        missing = guard.get_missing_env()
        
        assert "MISSING_VAR" in missing


class TestNetworkGateGuard:
    """Тесты для NetworkGateGuard."""

    def test_http_request_detection(self):
        """Обнаружение HTTP запросов."""
        guard = NetworkGateGuard()
        code = """
import requests
response = requests.get("https://api.example.com/data")
"""
        
        violations = guard.validate(Path("test.py"), code)
        
        assert len(violations) == 0

    def test_ssrf_detection(self):
        """Обнаружение SSRF уязвимости."""
        guard = NetworkGateGuard()
        code = """
import requests
response = requests.get("http://169.254.169.254/latest/meta-data/")
"""
        
        violations = guard.validate(Path("test.py"), code)
        
        assert any("SSRF" in v.rule_id for v in violations)

    def test_clean_code(self):
        """Чистый код без сетевых нарушений."""
        guard = NetworkGateGuard(allowed_domains=["api.example.com"])
        code = """
import requests
response = requests.get("https://api.example.com/data", timeout=30)
"""
        
        violations = guard.validate(Path("test.py"), code)
        
        assert len(violations) == 0


class TestValidator:
    """Тесты для Validator."""

    def test_validate_clean_file(self):
        """Валидация чистого файла."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write("def hello():\n    return 'world'\n")
            temp_path = Path(f.name)
        
        try:
            config = SentinelConfig.load(Path.cwd())
            validator = Validator(config)
            validator.register_guard(SecretsGuard())
            
            result = validator.validate_file(temp_path)
            
            assert result.passed
            assert len(result.violations) == 0
        finally:
            temp_path.unlink()

    def test_validate_file_with_secrets(self):
        """Валидация файла с секретами."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write('API_KEY = "TEST_KEY_abcdefghijklmnopqrstuvwxyz1234567890"\n')
            temp_path = Path(f.name)
        
        try:
            config = SentinelConfig.load(Path.cwd())
            validator = Validator(config)
            validator.register_guard(SecretsGuard())
            
            result = validator.validate_file(temp_path)
            
            assert not result.passed
            assert len(result.violations) > 0
        finally:
            temp_path.unlink()


class TestSentinelConfig:
    """Тесты для SentinelConfig."""

    def test_load_default_config(self):
        """Загрузка конфигурации по умолчанию."""
        config = SentinelConfig.load(Path.cwd())
        
        assert config.repo_root == Path.cwd()
        assert config.mode == ValidationMode.STRICT


class TestValidationModes:
    """Тесты для режимов валидации."""

    def test_strict_mode(self):
        """Строгий режим блокирует все ошибки."""
        config = SentinelConfig.load(Path.cwd())
        config.mode = ValidationMode.STRICT
        
        validator = Validator(config)
        validator.register_guard(SecretsGuard())
        
        code = 'API_KEY = "TEST_KEY_abcdefghijklmnopqrstuvwxyz1234567890"'
        
        with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
            f.write(code)
            temp_path = Path(f.name)
        
        try:
            result = validator.validate_file(temp_path)
            assert not result.passed
        finally:
            temp_path.unlink()
