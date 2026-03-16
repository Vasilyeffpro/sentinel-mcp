"""
Пример кода с проблемами ENV.
"""

import os
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ❌ Проблема 1: Логирование sensitive переменной
API_KEY = os.environ.get("API_KEY")
print(f"Using API key: {API_KEY}")  # Утечка!

# ❌ Проблема 2: Логирование токена
TELEGRAM_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
logger.info(f"Telegram token: {TELEGRAM_TOKEN}")  # Утечка!

# ✅ Правильно: использование без логирования
def make_request():
    import requests
    headers = {"Authorization": f"Bearer {API_KEY}"}
    response = requests.get("https://api.example.com", headers=headers, timeout=30)
    logger.info(f"Request completed with status: {response.status_code}")
    return response.json()
