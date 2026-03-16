# 🧭 Sentinel (MCP Guard)

**Agent Safety Layer для AI-агентов и автоматизации**

Sentinel — это легковесный шлюз безопасности для AI-агентов, работающих с кодом. Он гарантирует, что сгенерированный скрипт (Python/Node.js) не сломает продакшн, не утечет в логи и не превысит лимиты перед запуском.

## 🚀 Зачем это вам?

| Проблема | Решение Sentinel |
|----------|------------------|
| AI-агент написал скрипт с `console.log(token)` | 🔒 **Secrets Boundary**: авто-детект утечек чувствительных данных |
| Бот завис в цикле и съел весь CPU/память | 🛑 **Resource Gate**: лимиты на время выполнения и память |
| Скрипт работает локально, но ломается в облаке | 🌍 **Env Registry**: проверка переменных окружения |
| Агент создал дубликаты кода | 🧹 **Dup & Bloat Check**: поиск дублей и контроль размера |
| HTTP запросы без timeout | ⏱️ **Resource Guard**: детекция проблем с ресурсами |
| Запросы к опасным доменам | 🌐 **Network Gate**: контроль сетевых запросов, SSRF |

## 📦 Установка

```bash
pip install sentinel-mcp
```

Или из исходников:

```bash
git clone https://github.com/Vasilyeffpro/sentinel-mcp.git
cd sentinel-mcp
pip install -e .
```

## 🛠️ Быстрый старт

### Инициализация в проекте

```bash
# Создать базовую конфигурацию
sentinel init --profile python-bot

# Проверить код на утечки секретов
sentinel validate ./agent_output/

# Запустить скрипт с контролем ресурсов
sentinel gate run -- ./my_bot.py
```

### Структура конфигурации

```
.sentinel/
├── guards/
│   ├── security.toml      # Правила безопасности (regex для секретов)
│   └── resources.toml     # Лимиты (timeout, memory, network)
├── env_registry.toml      # Разрешенные ENV-переменные
├── allowlist/             # Исключения (например, тестовые скрипты)
├── witness/               # Логи запусков (gitignored)
└── packs.lock             # Lockfile для детерминированных сборок
```

## 🔍 Основные команды

### `sentinel validate` — Пре-чек кода

```bash
# Проверка на утечки секретов
sentinel validate --mode strict ./agent_output/

# Ratchet-режим: новые ошибки блокируют, старые игнорируют
sentinel validate --mode ratchet
```

### `sentinel gate` — Шлюз выполнения

```bash
# Запуск скрипта с контролем ресурсов
sentinel gate run -- ./bot.py --profile twitter-automation

# Dry-run: показать, что будет выполнено, но не запускать
sentinel gate run --dry-run -- ./bot.py
```

### `sentinel exec` — Аудируемый запуск

```bash
# Выполнить и записать witness
sentinel exec -- ./script.py

# Batch-режим для множества аккаунтов
sentinel exec batch --accounts accounts.csv --script post.py
```

### `sentinel catalog` — Каталог инструментов

```bash
# Показать разрешенные команды
sentinel catalog list

# JSON-формат для AI-агентов
sentinel catalog list --format json
```

## ⚙️ Конфигурация

### guards/security.toml

```toml
[secrets]
# Запрещаем логировать переменные, похожие на токены
deny_patterns = [
  ".*(token|key|secret|password).*[:=].*",
  "Bearer [a-zA-Z0-9_-]{20,}"
]

[runtime]
# Запрещаем print/log токенов в продакшн-скриптах
deny_runtime_logs = true
```

### guards/resources.toml

```toml
[limits]
max_duration_sec = 300
max_memory_mb = 512
max_cpu_percent = 80

[network]
allowed_domains = ["api.twitter.com", "api.example.com"]
deny_outbound = false
```

### env_registry.toml

```toml
[TWITTER_API_KEY]
required = true
sensitive = true
description = "API ключ для Twitter v2"

[DEBUG_MODE]
required = false
default = "false"
allowed_values = ["true", "false"]
```

## 🔄 Интеграция

### GitHub Actions

```yaml
- name: Agent Safety Gate
  run: sentinel validate --mode strict

- name: Run with Witness
  run: sentinel exec -- ./bot.py --write-witness
```

### Pre-commit хук

```bash
#!/bin/bash
sentinel validate --mode ratchet || exit 1
```

## 🧠 Философия проекта

- **Code is Ephemeral, Config is King** — код генерируется ИИ, правила неизменны
- **Fail-Closed by Default** — неизвестное = заблокировано
- **No Legacy Drag** — устаревшие правила удаляем, история в Git
- **Witness over Trust** — требуем крипто-доказательство выполнения

## 📄 Лицензия

MIT
