#!/bin/sh
set -e

DB_APP_PASSWORD=$(cat /run/db_secrets/db_app_pass)
DB_RESOURCE_PASSWORD=$(cat /run/db_secrets/db_res_pass)

# ==========================================
# 1. НАСТРОЙКА ПЕРВОЙ БАЗЫ: auth_db
# ==========================================
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<-EOSQL
    -- 1. Создаем все 3 таблицы из models.py от имени bank_admin
    CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        username VARCHAR(50) UNIQUE NOT NULL,
        password_hash VARCHAR(128) NOT NULL
    );

    CREATE TABLE IF NOT EXISTS oauth2_clients (
        client_id VARCHAR(50) PRIMARY KEY,
        redirect_uri VARCHAR(200) NOT NULL,
        allowed_scopes VARCHAR(100) DEFAULT 'read write'
    );

    CREATE TABLE IF NOT EXISTS oauth2_codes (
        authorization_code VARCHAR(100) PRIMARY KEY,
        client_id VARCHAR(50) NOT NULL,
        redirect_uri VARCHAR(200) NOT NULL,
        user_id INTEGER NOT NULL,
        scope VARCHAR(100) DEFAULT 'read',
        code_challenge VARCHAR(200)
    );

    -- 2. Создаем ограниченного пользователя для приложения
    CREATE USER auth_app WITH PASSWORD '$DB_APP_PASSWORD';

    -- 3. Выдаем права на работу с данными во всех таблицах
    GRANT CONNECT ON DATABASE auth_db TO auth_app;
    GRANT USAGE ON SCHEMA public TO auth_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO auth_app;
    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO auth_app;
EOSQL

# ==========================================
# 2. СОЗДАНИЕ И НАСТРОЙКА ВТОРОЙ БАЗЫ: resource_db
# ==========================================
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "postgres" <<-EOSQL
    CREATE DATABASE resource_db;
    CREATE USER resource_app WITH PASSWORD '$DB_RESOURCE_PASSWORD';
    GRANT CONNECT ON DATABASE resource_db TO resource_app;
EOSQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "resource_db" <<-EOSQL
    CREATE TABLE IF NOT EXISTS accounts (
        user_id INTEGER PRIMARY KEY,
        owner_name VARCHAR(50),
        balance DOUBLE PRECISION DEFAULT 0.0
    );

    GRANT USAGE ON SCHEMA public TO resource_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO resource_app;
    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO resource_app;
EOSQL