# 🛡️ Гарды Sentinel MCP

Sentinel использует **гарды** (guards) — модули проверки кода на различные нарушения. Каждый гард отвечает за свой аспект безопасности.

## Список гардов

### 1. 🔒 SecretsGuard — Защита от утечек секретов

**Назначение:** Обнаружение токенов, ключей, паролей в коде и логах.

**Обнаруживает:**
- API ключи (`API_KEY = "sk_live_..."`)
- Bearer токены (`Authorization: Bearer ...`)
- Пароли и секреты в строках
- AWS ключи (`AKIA...`)
- GitHub токены (`ghp_...`)
- Логирование секретов (`print(f"Token: {token}")`)

**Пример нарушения:**
```python
# ❌ Нарушение
API_KEY = "TEST_KEY_abcdefghijklmnopqrstuvwxyz1234567890"
print(f"Using key: {API_KEY}")
```

**Конфигурация:**
```toml
# .sentinel/guards/security.toml
[secrets]
deny_patterns = [
  ".*(token|key|secret|password).*[:=].*",
  "Bearer [a-zA-Z0-9_-]{20,}"
]
allowed_files = ["test_*.py", "conftest.py"]

[secrets.custom_rules]
MY_SPECIAL_KEY = "MY_PREFIX_[a-zA-Z0-9]{32}"

[runtime]
deny_runtime_logs = true
```

---

### 2. 🧹 DuplicatesGuard — Поиск дублей кода

**Назначение:** Обнаружение дублирующегося кода и контроль размера файлов.

**Обнаруживает:**
- Внутренние дубли (в одном файле)
- Межфайловые дубли (между разными файлами)
- Превышение размера файла

**Пример нарушения:**
```python
# ❌ Дублирование кода
def send_twitter(text):
    if not text:
        return False
    client = get_client()
    response = client.post(text)
    return response.status == 200

def send_discord(text):  # Тот же код!
    if not text:
        return False
    client = get_client()
    response = client.post(text)
    return response.status == 200
```

**Конфигурация:**
```toml
# .sentinel/guards/duplicates.toml
[duplicates]
min_lines_for_duplicate = 5
max_duplicate_ratio = 0.1
ignore_patterns = [
  "^import\\s+",
  "^from\\s+.*\\s+import",
]
```

---

### 3. ⏱️ ResourceGuard — Контроль ресурсов

**Назначение:** Обнаружение проблем с памятью, CPU, timeout.

**Обнаруживает:**
- Бесконечные циклы без `sleep`
- Неограниченную рекурсию
- HTTP запросы без timeout
- Чтение больших файлов в память
- Создание больших списков в памяти

**Пример нарушения:**
```python
# ❌ Бесконечный цикл без sleep
while True:
    process_data()

# ❌ Запрос без timeout
import requests
response = requests.get("https://api.example.com")

# ❌ Чтение всего файла в память
with open("large.txt") as f:
    data = f.read()
```

**Конфигурация:**
```toml
# .sentinel/guards/resources.toml
[limits]
max_duration_sec = 300
max_memory_mb = 512
max_cpu_percent = 80
max_file_size_kb = 1024
```

---

### 4. 🌍 EnvRegistryGuard — Проверка переменных окружения

**Назначение:** Контроль использования переменных окружения.

**Обнаруживает:**
- Использование незарегистрированных переменных (в strict mode)
- Отсутствие required переменных
- Логирование sensitive переменных

**Пример нарушения:**
```python
# ❌ Логирование sensitive переменной
import os
API_KEY = os.environ.get("API_KEY")
print(f"API Key: {API_KEY}")  # Утечка!
```

**Конфигурация:**
```toml
# .sentinel/env_registry.toml
[TWITTER_API_KEY]
required = true
sensitive = true
description = "API ключ для Twitter"

[DEBUG_MODE]
required = false
default = "false"
allowed_values = ["true", "false"]
```

---

### 5. 🌐 NetworkGateGuard — Контроль сети

**Назначение:** Контроль сетевых запросов, защита от SSRF.

**Обнаруживает:**
- Запросы к запрещённым доменам
- SSRF уязвимости (localhost, внутренние IP, metadata сервисы)
- Подключения к опасным портам (MySQL, Redis, MongoDB)
- Исходящие соединения (при deny_outbound=true)

**Пример нарушения:**
```python
# ❌ SSRF уязвимость
import requests
response = requests.get("http://169.254.169.254/latest/meta-data/")

# ❌ Опасный порт
response = requests.get("http://db.internal:3306/")

# ❌ Запрос к localhost
response = requests.get("http://localhost:8080/admin")
```

**Конфигурация:**
```toml
# .sentinel/guards/resources.toml
[network]
allowed_domains = [
  "api.twitter.com",
  "api.telegram.org",
  "api.example.com"
]
deny_outbound = false
```

---

## Использование гардов

### Через CLI

```bash
# Проверка файла всеми гардами
sentinel validate ./bot.py

# Проверка с JSON выводом
sentinel validate ./bot.py --json-output

# Режим ratchet (игнорировать известные нарушения)
sentinel validate --mode ratchet ./src/
```

### Через MCP инструменты

```json
// Проверка кода всеми гардами
{
  "name": "validate_code",
  "arguments": {
    "code": "print(os.environ['API_KEY'])",
    "language": "python"
  }
}

// Только проверка секретов
{
  "name": "check_secrets",
  "arguments": {
    "code": "API_KEY = 'sk_live_...'"
  }
}

// Только проверка ресурсов
{
  "name": "check_resources",
  "arguments": {
    "code": "while True: do_something()"
  }
}

// Только проверка сети
{
  "name": "check_network",
  "arguments": {
    "code": "requests.get('http://169.254.169.254/')"
  }
}

// Только проверка ENV
{
  "name": "check_env",
  "arguments": {
    "code": "print(os.environ.get('API_KEY'))"
  }
}
```

### Программно

```python
from sentinel import (
    SentinelConfig,
    Validator,
    SecretsGuard,
    ResourceGuard,
    NetworkGateGuard,
    EnvRegistryGuard,
    DuplicatesGuard,
)

# Загрузка конфигурации
config = SentinelConfig.load(Path.cwd())

# Создание валидатора
validator = Validator(config)

# Регистрация гардов
validator.register_guard(SecretsGuard.from_config(config))
validator.register_guard(ResourceGuard.from_config(config))
validator.register_guard(NetworkGateGuard.from_config(config))
validator.register_guard(EnvRegistryGuard.from_config(config))
validator.register_guard(DuplicatesGuard.from_config(config))

# Валидация
result = validator.validate_file(Path("bot.py"))

if result.passed:
    print("✅ Все проверки пройдены")
else:
    print(f"❌ Найдено нарушений: {len(result.violations)}")
    for v in result.violations:
        print(f"  - [{v.rule_id}] {v.message}")
```

---

## Уровни серьезности

| Уровень | Значок | Описание |
|---------|--------|----------|
| CRITICAL | 🔴 | Критическая уязвимость, блокирует выполнение |
| HIGH | 🟠 | Серьезное нарушение, требует исправления |
| MEDIUM | 🟡 | Предупреждение, рекомендуется исправить |
| LOW | 🔵 | Минорное замечание |
| INFO | ⚪ | Информационное сообщение |

---

## Режимы валидации

### strict (по умолчанию)
Блокирует все нарушения.

```bash
sentinel validate --mode strict ./src/
```

### ratchet
Блокирует только новые нарушения, старые игнорирует (из allowlist).

```bash
sentinel validate --mode ratchet ./src/
```

### permissive
Только предупреждения, без блокировок.

```bash
sentinel validate --mode permissive ./src/
```

---

## Добавление кастомных правил

### Для SecretsGuard

```toml
# .sentinel/guards/security.toml
[secrets.custom_rules]
# Regex для специфичного секрета
MY_COMPANY_KEY = "MYCOMP_[a-zA-Z0-9]{32}"
INTERNAL_TOKEN = "INTERNAL_[0-9]{10}"
```

### Для NetworkGateGuard

```python
from sentinel import NetworkGateGuard

guard = NetworkGateGuard(
    allowed_domains=["api.mycompany.com"],
    deny_outbound=True,
    allowed_ports=[443, 80],
)
```

---

## Исключения (Allowlist)

### Файлы-исключения

```toml
# .sentinel/guards/security.toml
[secrets]
allowed_files = [
  "test_*.py",
  "*_test.py",
  "conftest.py",
  "mocks.py",
]
```

### Allowlist нарушений для ratchet

```toml
# .sentinel/allowlist/violations.toml
hashes = [
  "abc123...",  # Хеш известного нарушения
  "def456...",
]
```
