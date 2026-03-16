"""
Тестовый файл для демонстрации работы Sentinel.
Содержит нарушения безопасности для проверки.
"""

import os

# ❌ Нарушение: утечка токена (TEST_KEY — пример, не реальный ключ)
API_KEY = "TEST_KEY_abcdefghijklmnopqrstuvwxyz1234567890"

# ❌ Нарушение: логирование секрета
print(f"Using API key: {API_KEY}")

# ❌ Нарушение: Bearer токен в коде (TEST_TOKEN — пример)
headers = {
    "Authorization": "Bearer TEST_TOKEN_abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGH"
}

def make_request():
    # ✅ Безопасное использование
    import requests
    
    response = requests.get(
        "https://api.example.com/data",
        headers=headers
    )
    
    # ❌ Нарушение: логирование ответа с токеном
    print(f"Response: {response.text}")
    
    return response.json()

if __name__ == "__main__":
    print("Starting bot...")
    make_request()
