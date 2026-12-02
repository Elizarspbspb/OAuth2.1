import jwt
import time
from pathlib import Path

PUBLIC_KEY = Path("/keys/public.pem").read_text()
token = input("Вставьте токен для проверки: ")

print("\n[RESOURCE SERVICE] Публичный ключ загружен. Приватного ключа здесь нет!")
print(f"[RESOURCE SERVICE] Начало ключа: {PUBLIC_KEY.splitlines()[1][:30]}...\n")

# Проверка без доступа к приватному ключу!
payload = jwt.decode(token, PUBLIC_KEY, algorithms=["RS256"])
print("Токен валиден! Данные:", payload)

while True:
    time.sleep(60)