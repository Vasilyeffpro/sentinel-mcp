# Настройка MCP Sentinel для AI-агентов

## Интеграция с Claude Desktop

Добавьте в конфиг `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "sentinel": {
      "command": "python",
      "args": ["-m", "sentinel.mcp_server"],
      "cwd": "/path/to/your/project",
      "env": {}
    }
  }
}
```

## Интеграция с другими MCP-клиентами

### Через npx (если установлен пакет)

```json
{
  "mcpServers": {
    "sentinel": {
      "command": "npx",
      "args": ["-y", "sentinel-mcp@latest"],
      "cwd": "/path/to/your/project"
    }
  }
}
```

### Прямой запуск

```json
{
  "mcpServers": {
    "sentinel": {
      "command": "sentinel-mcp",
      "args": [],
      "cwd": "/path/to/your/project"
    }
  }
}
```

## Доступные инструменты

### `validate_code`

Проверка кода на нарушения безопасности.

**Входные параметры:**
- `code` (string, required): Исходный код для проверки
- `file_path` (string, optional): Путь к файлу для контекста
- `language` (string, optional): Язык кода (python, javascript, typescript)

**Пример запроса:**
```json
{
  "name": "validate_code",
  "arguments": {
    "code": "print(os.environ['API_KEY'])",
    "file_path": "bot.py",
    "language": "python"
  }
}
```

**Пример ответа:**
```json
{
  "passed": false,
  "violations": [
    {
      "rule_id": "CONFIG_PATTERN",
      "message": "Обнаружен потенциальный секрет: print(os.environ['API_KEY'])",
      "severity": "critical",
      "line_number": 1
    }
  ],
  "warnings": []
}
```

### `check_secrets`

Поиск утечек секретов в коде.

**Входные параметры:**
- `code` (string, required): Код для проверки
- `file_path` (string, optional): Путь к файлу

### `find_duplicates`

Поиск дублей кода между файлами.

**Входные параметры:**
- `files` (object, required): Словарь {путь: содержимое}

**Пример:**
```json
{
  "name": "find_duplicates",
  "arguments": {
    "files": {
      "bot1.py": "content1...",
      "bot2.py": "content2..."
    }
  }
}
```

### `get_catalog`

Получение каталога разрешенных инструментов.

**Входные параметры:**
- `format` (string, optional): "text" или "json"

### `can_run`

Проверка безопасности команды перед выполнением.

**Входные параметры:**
- `command` (string, required): Команда для проверки
- `code_file` (string, optional): Путь к файлу с кодом

**Пример:**
```json
{
  "name": "can_run",
  "arguments": {
    "command": "python bot.py",
    "code_file": "bot.py"
  }
}
```

### `get_config`

Получение текущей конфигурации Sentinel.

**Входные параметры:**
- `section` (string, optional): "secrets", "resources", "network", "duplicates", "all"

## Примеры использования в диалоге с AI

### Перед генерацией кода

```
AI, проверь через sentinel.get_catalog, какие команды безопасны для выполнения.
```

### После генерации кода

```
AI, проверь сгенерированный код через sentinel.validate_code перед сохранением.
```

### Перед запуском скрипта

```
AI, используй sentinel.can_run для проверки команды "python bot.py".
```

### При работе с токенами

```
AI, проверь код через sentinel.check_secrets, чтобы убедиться в отсутствии утечек токенов.
```

## Workflow для AI-агента

1. **Перед генерацией:**
   - `get_catalog` → получить список разрешенных команд
   - `get_config` → узнать лимиты и правила

2. **После генерации:**
   - `validate_code` → проверить код
   - `check_secrets` → убедиться в отсутствии утечек

3. **Перед выполнением:**
   - `can_run` → проверить команду
   - Если OK → выполнить через CLI `sentinel gate run`

4. **После выполнения:**
   - Записать witness через CLI `--write-witness`
