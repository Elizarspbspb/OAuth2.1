from pathlib import Path

def get_jwt_secret() -> str:
    secret_path = Path("/run/secrets/jwt_secret")
    if not secret_path.exists():
        raise RuntimeError("Критическая ошибка: секрет JWT не найден!")
    return secret_path.read_text().strip()

JWT_SECRET = get_jwt_secret()
print(f"Секрет успешно загружен в память. Длина: {len(JWT_SECRET)} символов.")