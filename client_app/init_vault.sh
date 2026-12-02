#!/bin/sh
set -e
sleep 2

echo "1. Генерация и запись JWT секрета..."
GENERATED_SECRET=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
vault kv put secret/myapp JWT_SECRET="$GENERATED_SECRET" JWT_ALGORITHM="HS256"

echo "2. Применение политики доступа (Read-Only)..."
vault policy write myapp-readonly /vault/config/app_policy.hcl

echo "3. Выпуск ограниченного токена для приложения..."
# Выпускаем токен с политикой myapp-readonly
APP_TOKEN=$(vault token create -policy="myapp-readonly" -field=token)

# Передаем токен приложению через защищенный том в памяти
echo "$APP_TOKEN" > /app_token_vol/token
#chmod 600 /app_token_vol/token
chmod 644 /app_token_vol/token

echo "Настройка завершена! Приложению выдан токен с правами Read-Only."