#!/bin/sh
set -e
sleep 2

KEYS_FILE="/vault/file/init_keys.json"

# 1. Инициализация (только если файла нет или он пустой)
if [ ! -s "$KEYS_FILE" ]; then
  echo "Первичная инициализация Vault..."
  vault operator init -key-shares=1 -key-threshold=1 -format=json > "$KEYS_FILE"
fi

# Схлопываем JSON в одну строку без пробелов и вырезаем значения
FLAT_JSON=$(tr -d ' \n\r' < "$KEYS_FILE")
UNSEAL_KEY=$(echo "$FLAT_JSON" | sed -n 's/.*"unseal_keys_b64":\["\([^"]*\)".*/\1/p')
ROOT_TOKEN=$(echo "$FLAT_JSON" | sed -n 's/.*"root_token":"\([^"]*\)".*/\1/p')

# 2. Распечатывание (при каждом запуске/рестарте)
vault operator unseal "$UNSEAL_KEY"
export VAULT_TOKEN="$ROOT_TOKEN"

# 3. Включаем KV-хранилище и генерируем пароли, только если их еще нет
if ! vault secrets list | grep -q "^secret/"; then
  vault secrets enable -path=secret kv-v2

    echo "1. Генерация секретов..."
    GENERATED_JWT=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
    PG_ADMIN_PASS=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
    DB_APP_PASS=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
    DB_RES_PASS=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')

    echo "2. Запись секретов в Vault..."
    vault kv put secret/myapp JWT_SECRET="$GENERATED_JWT" JWT_ALGORITHM="HS256"

    vault kv put secret/db \
    POSTGRES_ADMIN_PASS="$PG_ADMIN_PASS" \
    DB_APP_PASSWORD="$DB_APP_PASS" \
    DB_RESOURCE_PASSWORD="$DB_RES_PASS"

    echo "3. Сохранение временных файлов паролей для инициализации Postgres..."
    mkdir -p /db_secrets
    echo "$PG_ADMIN_PASS" > /db_secrets/postgres_admin_pass
    echo "$DB_APP_PASS" > /db_secrets/db_app_pass
    echo "$DB_RES_PASS" > /db_secrets/db_res_pass
    chmod 755 /db_secrets
    chmod 644 /db_secrets/*
fi

# 4. Обновляем политику и токен для приложений
echo "3. Применение политики доступа (Read-Only)..."
vault policy write myapp-readonly /vault/config/app_policy.hcl

echo "4. Выпуск ограниченного токена для приложения..."
# Выпускаем токен с политикой myapp-readonly
APP_TOKEN=$(vault token create -policy="myapp-readonly" -field=token)

# Передаем токен приложению через защищенный том в памяти
echo "$APP_TOKEN" > /app_token_vol/token
#chmod 600 /app_token_vol/token
chmod 644 /app_token_vol/token

echo "Настройка завершена! Приложению выдан токен с правами Read-Only."