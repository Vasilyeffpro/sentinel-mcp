# Примеры использования Sentinel

## Пример 1: Проверка кода Twitter-бота

### Код с нарушением (bot_bad.py)

```python
import os
import tweepy

# ❌ Утечка токена в лог
print(f"Using token: {os.environ['TWITTER_BEARER_TOKEN']}")

api = tweepy.Client(bearer_token=os.environ['TWITTER_BEARER_TOKEN'])
```

### Проверка

```bash
$ sentinel validate bot_bad.py

❌ FAIL | Файлов проверено: 1
Нарушения: 1
  🔴 [CONFIG_PATTERN] Обнаружен потенциальный секрет: print(f"Using token: {os.environ['TWITTER_...
  🔴 [RUNTIME_LOG] Возможная утечка секрета в лог: print(f"Using token: {os.environ['TWITTER_...
```

### Исправленный код (bot_good.py)

```python
import os
import tweepy

# ✅ Токен используется только внутри клиента
api = tweepy.Client(bearer_token=os.environ['TWITTER_BEARER_TOKEN'])

# ✅ Безопасное логирование
print("Twitter bot initialized")
```

### Проверка

```bash
$ sentinel validate bot_good.py

✅ PASS | Файлов проверено: 1
```

---

## Пример 2: Поиск дублей кода

### Файл 1 (twitter_bot.py)

```python
def send_message(text):
    if not text:
        return False
    
    # Подключение к API
    client = get_client()
    
    # Отправка сообщения
    response = client.post(text)
    
    if response.status == 200:
        print("Message sent")
        return True
    return False
```

### Файл 2 (discord_bot.py)

```python
def send_message(text):
    if not text:
        return False
    
    # Подключение к API
    client = get_client()
    
    # Отправка сообщения
    response = client.post(text)
    
    if response.status == 200:
        print("Message sent")
        return True
    return False
```

### Проверка

```bash
$ sentinel validate ./bots/

❌ FAIL | Файлов проверено: 2
Нарушения: 2
  🟡 [CROSS_FILE_DUP] Дублирование кода из 1 файла(ов): discord_bot.py
  🟡 [CROSS_FILE_DUP] Дублирование кода из 1 файла(ов): twitter_bot.py
```

### Решение

Создать общий модуль `social_bot.py`:

```python
# social_bot.py
def send_message(client, text):
    if not text:
        return False
    
    response = client.post(text)
    
    if response.status == 200:
        print("Message sent")
        return True
    return False
```

---

## Пример 3: Запуск с контролем ресурсов

### Запуск скрипта

```bash
# Dry-run (проверка без выполнения)
$ sentinel gate run --dry-run -- python bot.py

Command: python bot.py
⚠️ Dry-run mode

# Реальное выполнение
$ sentinel gate run -- python bot.py

✅ Валидация пройдена
Twitter bot initialized
Posted 5 tweets

# С записью witness
$ sentinel gate run --write-witness -- python bot.py

✅ Валидация пройдена
Witness записан: .sentinel/witness/witness_20240316_143022.json
```

### Witness файл

```json
{
  "tool_id": "bot",
  "command": "python bot.py",
  "exit_code": 0,
  "started_at": "2024-03-16T14:30:22.123456",
  "completed_at": "2024-03-16T14:30:25.654321",
  "resources": {
    "duration_ms": 3531
  },
  "hashes": {
    "stdout": "sha256:abc123...",
    "stderr": "sha256:def456..."
  }
}
```

---

## Пример 4: Интеграция в CI/CD

### GitHub Actions

```yaml
# .github/workflows/sentinel.yml
name: Sentinel Safety Check

on: [push, pull_request]

jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      
      - name: Install Sentinel
        run: pip install sentinel-mcp
      
      - name: Initialize Sentinel
        run: sentinel init --profile python-bot
      
      - name: Validate Code
        run: sentinel validate --mode strict ./src/
      
      - name: Run Bot with Witness
        run: sentinel gate run --write-witness -- python src/bot.py
      
      - name: Upload Witness
        uses: actions/upload-artifact@v4
        with:
          name: sentinel-witness
          path: .sentinel/witness/
```

---

## Пример 5: Pre-commit хук

### .git/hooks/pre-commit

```bash
#!/bin/bash

echo "🛡️  Sentinel: проверка на утечки секретов..."

# Проверка измененных файлов
FILES=$(git diff --cached --name-only --diff-filter=ACM | grep -E '\.(py|js|ts)$')

if [ -z "$FILES" ]; then
    exit 0
fi

# Валидация
for FILE in $FILES; do
    if [ -f "$FILE" ]; then
        sentinel validate --mode ratchet "$FILE"
        if [ $? -ne 0 ]; then
            echo "❌ Нарушения безопасности!"
            exit 1
        fi
    fi
done

echo "✅ Все проверки пройдены"
exit 0
```

### Сделать исполняемым

```bash
chmod +x .git/hooks/pre-commit
```

---

## Пример 6: Batch-запуск для множества аккаунтов

### accounts.csv

```csv
account_id,username,profile
1,@user1,profiles/user1.json
2,@user2,profiles/user2.json
3,@user3,profiles/user3.json
```

### batch_runner.py

```python
import csv
import subprocess
from pathlib import Path

def run_batch(accounts_file, script):
    with open(accounts_file) as f:
        reader = csv.DictReader(f)
        for row in reader:
            cmd = f"sentinel gate run -- python {script} --profile {row['profile']}"
            subprocess.run(cmd, shell=True)

if __name__ == "__main__":
    run_batch("accounts.csv", "post_tweet.py")
```

### Запуск

```bash
$ sentinel gate run -- python batch_runner.py

✅ Account 1: @user1 - Success
✅ Account 2: @user2 - Success
✅ Account 3: @user3 - Success
```

---

## Пример 7: Кастомные правила

### .sentinel/guards/security.toml

```toml
[secrets]
deny_patterns = [
  # Специфичные для проекта правила
  "MY_SPECIAL_API_KEY_[a-zA-Z0-9]{32}",
  "INTERNAL_TOKEN_[0-9]{10}",
]

[secrets.custom_rules]
# Regex для специфичных секретов
SPECIAL_KEY = "MY_SPECIAL_API_KEY_[a-zA-Z0-9]{32}"
INTERNAL = "INTERNAL_TOKEN_[0-9]{10}"

[runtime]
deny_runtime_logs = true
```

### Проверка

```bash
$ sentinel validate ./src/

❌ FAIL | Файлов проверено: 5
Нарушения: 1
  🔴 [SPECIAL_KEY] Обнаружен потенциальный секрет: key = "MY_SPECIAL_API_KEY_abc123..."
```
