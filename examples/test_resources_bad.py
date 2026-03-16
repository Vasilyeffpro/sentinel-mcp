"""
Пример кода с проблемами ресурсов.
"""

import requests
import time

# ❌ Проблема 1: Бесконечный цикл без sleep
while True:
    print("Processing...")

# ❌ Проблема 2: HTTP запрос без timeout
response = requests.get("https://api.example.com/data")
data = response.json()

# ❌ Проблема 3: Чтение всего файла в память
with open("large_file.txt") as f:
    content = f.read()

# ❌ Проблема 4: Потенциальная неограниченная рекурсия
def process_recursive(items):
    if not items:
        return []
    first = items[0]
    rest = items[1:]
    return [first] + process_recursive(rest)

# ✅ Правильно: с timeout и sleep
while True:
    try:
        response = requests.get("https://api.example.com/data", timeout=30)
        time.sleep(1)  # Polling с задержкой
    except Exception:
        break
