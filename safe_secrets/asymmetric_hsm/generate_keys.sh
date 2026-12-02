#!/bin/sh
if [ ! -f /private/private.pem ]; then
    echo "Генерация новой пары RSA ключей..."
    # Генерация приватного ключа (хранится только в сервисе авторизации / HSM)
    openssl genpkey -algorithm RSA -out /private/private.pem -pkeyopt rsa_keygen_bits:2048
    # Извлечение публичного ключа (можно свободно раздавать всем микросеривсам)
    openssl rsa -pubout -in /private/private.pem -out /public/public.pem
    chmod 600 /private/private.pem
    echo "Ключи успешно созданы!"
else
    echo "Ключи уже существуют, пропускаем генерацию."
fi