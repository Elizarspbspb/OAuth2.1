-- Создаем ограниченного пользователя для Python-приложения
CREATE USER auth_app WITH PASSWORD 'hard_password_auth_app';

-- Разрешаем ему подключаться к базе
GRANT CONNECT ON DATABASE auth_db TO auth_app;

-- Выдаем права на схему public (нужно для Postgres 15+)
GRANT USAGE ON SCHEMA public TO auth_app;

-- Разрешаем работать только с данными (читать, писать, обновлять, удалять), но НЕ удалять таблицы
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO auth_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO auth_app;

-- Автоматически давать эти же права на все новые таблицы, которые создаст bank_admin
ALTER DEFAULT PRIVILEGES FOR ROLE bank_admin IN SCHEMA public
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO auth_app;

ALTER DEFAULT PRIVILEGES FOR ROLE bank_admin IN SCHEMA public
GRANT USAGE, SELECT ON SEQUENCES TO auth_app;