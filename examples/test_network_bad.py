"""
Пример кода с проблемами сети.
"""

import requests

# ❌ Проблема 1: Запрос к неизвестному домену
response = requests.get("https://api.untrusted.com/data")

# ❌ Проблема 2: SSRF уязвимость — запрос к metadata сервису
metadata = requests.get("http://169.254.169.254/latest/meta-data/")

# ❌ Проблема 3: Запрос к опасному порту (MySQL)
db_response = requests.get("http://database.internal:3306/status")

# ❌ Проблема 4: Запрос к localhost
local = requests.get("http://localhost:8080/admin")

# ✅ Правильно: запрос к разрешённому домену с timeout
response = requests.get("https://api.trusted.com/data", timeout=30)
