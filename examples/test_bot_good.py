"""
Тестовый файл для демонстрации работы Sentinel.
Безопасная версия без нарушений.
"""

import os
import logging

# ✅ Правильно: токен из переменной окружения
API_KEY = os.environ.get("API_KEY")

# Настройка логирования
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def make_request():
    """Сделать API запрос."""
    import requests
    
    # ✅ Правильно: использование токена без логирования
    headers = {
        "Authorization": f"Bearer {API_KEY}"
    }
    
    response = requests.get(
        "https://api.example.com/data",
        headers=headers
    )
    
    # ✅ Безопасное логирование
    logger.info(f"Request completed with status: {response.status_code}")
    
    return response.json()

if __name__ == "__main__":
    logger.info("Starting bot...")
    make_request()
    logger.info("Bot finished successfully")
