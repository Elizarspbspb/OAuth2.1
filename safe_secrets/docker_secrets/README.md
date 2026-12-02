# Docker Secrets
Секрет хранится на хосте в файле с правами `chmod 600` (не попадает в Git) и прокидывается в оперативную память контейнера по пути `/run/secrets/jwt_secret`.
Запуск: 
```
openssl rand -hex 32 > jwt_secret.txt && docker compose up
```