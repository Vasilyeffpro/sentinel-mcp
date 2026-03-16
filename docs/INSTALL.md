# Установка и настройка Sentinel MCP

## Быстрый старт

### 1. Установка

```bash
# Из исходников
cd sentinel-mcp
pip install -e .

# Проверка установки
sentinel --version
```

### 2. Инициализация в проекте

```bash
# В корне вашего проекта
sentinel init --profile python-bot

# Создана структура:
# .sentinel/
# ├── guards/
# │   ├── security.toml
# │   ├── resources.toml
# │   └── duplicates.toml
# ├── env_registry.toml
# ├── allowlist/
# └── witness/
```

### 3. Первая проверка

```bash
# Проверить файл
sentinel validate ./my_bot.py

# Проверить директорию
sentinel validate ./src/

# С JSON выводом
sentinel validate ./src/ --json-output
```

### 4. Запуск с контролем

```bash
# Dry-run
sentinel gate run --dry-run -- python bot.py

# Реальное выполнение
sentinel gate run -- python bot.py

# С записью witness
sentinel gate run --write-witness -- python bot.py
```

## Настройка MCP-сервера

### Для Claude Desktop

1. Найдите конфиг Claude Desktop:
   - **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`
   - **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
   - **Linux:** `~/.config/Claude/claude_desktop_config.json`

2. Добавьте конфигурацию:

```json
{
  "mcpServers": {
    "sentinel": {
      "command": "python",
      "args": ["-m", "sentinel.mcp_server"],
      "cwd": "D:/Navigator/sentinel-mcp",
      "env": {}
    }
  }
}
```

3. Перезапустите Claude Desktop

### Для других MCP-клиентов

Используйте `mcp-config.json` как шаблон для вашей конфигурации.

## Профили

### python-bot

Для Python-проектов:
- Проверка `os.environ` на утечки
- Детекция `print()` с секретами
- Лимиты: 300 сек, 512 МБ

### node-bot

Для Node.js-проектов:
- Проверка `process.env` на утечки
- Детекция `console.log()` с секретами
- Лимиты: 300 сек, 512 МБ

### Создание своего профиля

```bash
# Скопируйте существующий профиль
cp -r profiles/python-bot profiles/my-custom-bot

# Отредактируйте конфиги в profiles/my-custom-bot/

# Используйте при инициализации
sentinel init --profile my-custom-bot
```

## Конфигурация

### guards/security.toml

```toml
[secrets]
# Паттерны для блокировки
deny_patterns = [
  ".*(token|key|secret|password).*[:=].*",
  "Bearer [a-zA-Z0-9_-]{20,}"
]

# Файлы-исключения
allowed_files = ["test_*.py", "conftest.py"]

# Кастомные правила
[secrets.custom_rules]
MY_SPECIAL_KEY = "MY_PREFIX_[a-zA-Z0-9]{32}"

[runtime]
# Запретить логирование секретов
deny_runtime_logs = true
```

### guards/resources.toml

```toml
[limits]
max_duration_sec = 300
max_memory_mb = 512
max_cpu_percent = 80
max_file_size_kb = 1024

[network]
allowed_domains = ["api.twitter.com", "api.example.com"]
deny_outbound = false
```

### env_registry.toml

```toml
[TWITTER_API_KEY]
required = true
sensitive = true
description = "API ключ для Twitter"

[DEBUG_MODE]
required = false
default = "false"
allowed_values = ["true", "false"]
```

## Режимы валидации

### strict (по умолчанию)

Блокирует все нарушения:

```bash
sentinel validate --mode strict ./src/
```

### ratchet

Блокирует только новые нарушения, старые (из allowlist) игнорирует:

```bash
sentinel validate --mode ratchet ./src/
```

### permissive

Только предупреждения, без блокировок:

```bash
sentinel validate --mode permissive ./src/
```

## Интеграция в CI/CD

### GitHub Actions

```yaml
- name: Install Sentinel
  run: pip install sentinel-mcp

- name: Initialize Sentinel
  run: sentinel init --profile python-bot

- name: Validate Code
  run: sentinel validate --mode strict ./src/

- name: Run with Witness
  run: sentinel gate run --write-witness -- python src/bot.py
```

### Pre-commit хук

```bash
#!/bin/bash
# .git/hooks/pre-commit

FILES=$(git diff --cached --name-only --diff-filter=ACM | grep -E '\.(py|js|ts)$')

for FILE in $FILES; do
    if [ -f "$FILE" ]; then
        sentinel validate --mode ratchet "$FILE" || exit 1
    fi
done
```

## Команды CLI

### sentinel init

Инициализация конфигурации в проекте.

```bash
sentinel init --profile python-bot
```

### sentinel validate

Проверка кода на нарушения.

```bash
sentinel validate ./path/to/check
sentinel validate --mode ratchet ./src/
sentinel validate --json-output ./src/
```

### sentinel gate run

Запуск команды с контролем ресурсов.

```bash
sentinel gate run -- python bot.py
sentinel gate run --dry-run -- python bot.py
sentinel gate run --write-witness -- python bot.py
```

### sentinel exec run

Выполнение с записью witness (алиас gate run).

```bash
sentinel exec run -- python bot.py
```

### sentinel catalog list

Показ каталога инструментов.

```bash
sentinel catalog list
sentinel catalog list --format json
```

## Witness (свидетельства выполнения)

Witness записываются в `.sentinel/witness/`:

```json
{
  "tool_id": "bot",
  "command": "python bot.py",
  "exit_code": 0,
  "started_at": "2024-03-16T14:30:22.123456",
  "completed_at": "2024-03-16T14:30:25.654321",
  "resources": {"duration_ms": 3531},
  "hashes": {
    "stdout": "sha256:abc...",
    "stderr": "sha256:xyz..."
  }
}
```

## Troubleshooting

### Ошибка: "Module not found: sentinel"

```bash
# Переустановите пакет
pip uninstall sentinel-mcp
pip install -e .
```

### MCP-сервер не подключается

1. Проверьте путь в конфиге MCP
2. Убедитесь, что Python в PATH
3. Проверьте логи MCP-клиента

### Ложные срабатывания

Добавьте файл в allowlist:

```toml
# .sentinel/guards/security.toml
[secrets]
allowed_files = ["test_*.py", "mocks.py"]
```

Или отключите проверку логов:

```toml
# .sentinel/guards/security.toml
[runtime]
deny_runtime_logs = false
```

## Лицензия

MIT
