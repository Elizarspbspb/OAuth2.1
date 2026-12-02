import time
import jwt
from pathlib import Path

PRIVATE_KEY = Path("/keys/private.pem").read_text()
token = jwt.encode({"user_id": 42, "role": "admin"}, PRIVATE_KEY, algorithm="RS256")

print("\n[AUTH SERVICE] Приватный ключ загружен.")
print(f"[AUTH SERVICE] Выдан токен: {token[:40]}...\n")

# Держим контейнер запущенным (имитация работы веб-сервера)
while True:
    time.sleep(60)