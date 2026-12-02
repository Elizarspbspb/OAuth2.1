# 1. Сервер авторизации my_auth_server.py написан на FastAPI 
`Keycloak` - это open-source сервер авторизации, который очень часто используют для OAuth 2.1 и OpenID Connect. Потренируйтесь правильно настраивать потоки токенов (PKCE, Refresh Token Rotation).
## 1.1. Установка зависимостей
```
pip install fastapi uvicorn pyjwt
```
1. `fastapi` — это сам веб-фреймворк (каркас приложения). Он берет на себя всю рутину работы с HTTP
2. `uvicorn` — это веб-сервер (ASGI-сервер), который открывает порт 8000, принимает сетевой трафик, передает его в приложение на FastAPI, а ответ отправляет обратно пользователю.
3. `pyjwt` — библиотека для работы с JWT (JSON Web Tokens). PyJWT берет данные пользователя (ID, права scope, время жизни), упаковывает их в JSON и подписывает секретным ключом (JWT_SECRET).
4. Установка шаблонизатора jinja:
```
pip install jinja2
```

## 1.2 Запустить сервер
```
uvicorn my_auth_server:app --host 0.0.0.0 --port 8000 --reload
```
## 1.2 Автоматическая документация Swagger
1. Перейдите в браузере по адресу http://localhost:8000/docs. Вы увидите интерактивный интерфейс для всех эндпоинтов. Внутри `FastAPI` уже встроена готовая веб-страница с графическим интерфейсом `Swagger UI`.
2. По адресу http://localhost:8000/openapi.json будет лежать готовая схема для фаззера `Schemathesis`. `FastAPI` собирает технический паспорт вашего API по международному стандарту OpenAPI и публикует его по адресу

Эти два адреса появляются полностью автоматически благодаря фреймворку `FastAPI`.

## 1.3 Запрос
Сделайте запрос на получение токена:
```
http://localhost:8000/authorize?response_type=code&client_id=admin&redirect_uri=http://localhost:8000/docs
```

# 2. Сервер авторизации auth_server.py написан на FastAPI и библиотекой Authlib
В продакшене используют либо готовые Identity Provider (например, Keycloak), либо проверенные криптографические библиотеки уровня Authlib.
## 2.1. Установка зависимостей
```
pip install fastapi uvicorn authlib sqlalchemy jinja2 python-multipart psycopg[binary]
```
## 2.2 Как запустить и проверить
1. Откройте терминал в корневой папке oauth.
2. Запустите сборку и старт одной командой:
```
docker compose up --build
```
3. Сначала стартует bank_auth_db, затем срабатывает healthcheck, и следом запускается bank_auth_server (running on http://0.0.0).
4. Откройте в браузере форму входа, чтобы убедиться, что всё работает:
```
http://localhost:8000/authorize?response_type=code&client_id=my_client_app&redirect_uri=http://localhost:8002/callback&scope=read
```
Связка «Сервер авторизации + База данных» готова и упакована в Docker.

# 3. Клиентское ПО
1. Запустите все 3 контейнера из корневой папки:
```
docker compose up --build
```
2. Откройте в браузере клиентское приложение: 
http://localhost:8002.
3. Нажмите кнопку «Войти через Банк ID (OAuth 2.1)» — вас перекинет на порт 8000 (сервер авторизации).
4. Введите alice / 123 — вас вернет обратно на порт 8002, и прямо на экране отобразится ваш реальный `Access Token`, выданный библиотекой Authlib из базы PostgreSQL!

## 3.1 Менеджер секретов HashiCorp Vault
Реализован инструмент хранения секретов `HashiCorp Vault`.  
Создано 2 контейнера в `docker-compose` для создания и записи секретов. 

Всё создаётся внутри виртуальных дисков (volumes) самого Docker. Сам секрет запишется внутрь контейнера `vault`. Файл с пропуском (token) создастся внутри невидимого виртуального тома `app_token_vol`, который подключается прямо в оперативную память/файловую систему контейнера `client_app` по пути `/run/vault/token`.

Запустить сборку и старт контейнеров:
```bash
sudo docker compose up -d --build
```
Посмотри в консоль:
* Сначала запустится vault.
* Затем vault-init напишет: Настройка завершена! Приложению выдан токен с правами Read-Only. и завершит работу (exited with code 0).
* После этого запустится `client_app` и напишет: Секреты из Vault загружены! Используем алгоритм: HS256.

Откройте http://localhost:8200 (веб-интерфейс сейфа `Vault`), введите токен `root-dev-token` -> зайди в раздел `secret/` -> `myapp` — там будет сгенерированный JWT_SECRET.
Откройте http://localhost:8002/my_login (твой client_app), введите admin / superpass и получите JWT-токен, подписанный секретом из `Vault`.

Дайте файлу `init_vault.sh` права на запуск:
```bash
chmod +x ./client_app/init_vault.sh
```

Вся система держится на трёх путях, которые должны строго совпадать между собой.

### 3.1.1. Карта путей: что с чем должно совпадать
#### **Путь №1**: Адрес самого секрета внутри сейфа (Vault)
В `Vault` (движок KV v2) есть особенность: когда записываешь секрет через команду в терминале, путь пишется без слова `data`, а когда программа читает его через интернет (API) или даёшь права — слово `data` добавляется.
* В `init_vault.sh` (кладём секрет в сейф):
```
vault kv put secret/myapp ...
```
* В `app_policy.hcl` (разрешаем читать):
```
path "secret/data/myapp" (добавилось /data/)
```
* В `app.py` (программа забирает секрет):
```
requests.get(f"{VAULT_URL}/v1/secret/data/myapp") (тоже /data/)
```
> ***Главное - хвост (myapp) везде должен быть одинаковым. Назовёшь в скрипте инициализации - secret/client_keys, то значит и в политике, и в клиенте - secret/data/client_keys.***

#### Путь №2: Куда настройщик кладёт (токен) для клиента
Чтобы `client_app` пустили в менеджер секретов, настройщик (vault-init) выписывает ему токен и кладёт в общую папку ( `app_token_vol`).
* В `docker-compose.yml` мы связываем общую папку с двумя контейнерами:
  * У настройщика (`vault-init`): 
  ```
  app_token_vol:/app_token_vol
  ```
  * У клиента (`client_app`): 
  ```
  app_token_vol:/run/vault:ro
  ```
* В `init_vault.sh` настройщик кладёт файл в свою папку:
```
echo "$APP_TOKEN" > /app_token_vol/token
```
* В `app.py` клиент забирает этот же файл из своей папки:
```py
Path("/run/vault/token").read_text()
```
Оба контейнера смотрят в один и тот же виртуальный диск `app_token_vol`, просто у одного он называется `/app_token_vol`, а у другого `/run/vault`. Имя файла `token` должно совпадать!

#### Путь №3: Где лежат файлы на хосте
В `docker-compose.yml` слева от двоеточия пишется путь на хосте, а справа — путь внутри контейнера.
Если `docker-compose.yml` лежит в корне проекта, а папка `safe_secrets/2_vault_manager/` — внутри, то реальное расположение файлов:
```yaml
volumes:
  # Слева: где файл лежит у тебя на диске | Справа: куда он попадёт в контейнер
  - ./safe_secrets/2_vault_manager/init_vault.sh:/init_vault.sh
  - ./safe_secrets/2_vault_manager/app_policy.hcl:/vault/config/app_policy.hcl
```

## 3.2. Что делать, если нужно добавить новый секрет?
Есть два сценария.
### Сценарий А: Добавить новый ключ в ТУ ЖЕ папку (myapp) — самый простой!
Если новый секрет нужен тому же приложению `client_app`, не нужно менять ни политику, ни Python-функцию загрузки.
Открываем `init_vault.sh` и просто дописываем новую строчку:
```bash
vault kv put secret/myapp \
    JWT_SECRET="$GENERATED_SECRET" \
    JWT_ALGORITHM="HS256" \
    DB_PASSWORD="my_super_db_password_123"
```
Перезапускаешь настройщика (чтобы он обновил данные в сейфе):
```
docker compose up -d vault-init
```
В `app.py` этот секрет уже прилетел в том же словаре vault_secrets:
```python
DB_PASSWORD = vault_secrets["DB_PASSWORD"]
```

### Сценарий Б: Создать секрет для ДРУГОГО сервиса (resource_server)
Если надо сделать отдельный сейф только для `resource_server`, чтобы `client_app` его не видел:
1. В `init_vault.sh` создать новую папку секретов в Vault:
```bash
vault kv put secret/resource_secrets API_KEY="secret_999"
```
2. Создаёшь новый файл политики `resource_policy.hcl`:
```hcl
path "secret/data/resource_secrets" {
  capabilities = ["read"]
}
```
3. В `init_vault.sh`: применяешь новую политику и выпускаешь второй токен в другой файл:
```bash
vault policy write resource-readonly /vault/config/resource_policy.hcl
RES_TOKEN=$(vault token create -policy="resource-readonly" -field=token)
echo "$RES_TOKEN" > /app_token_vol/resource_token
```
4. В `app.py` (внутри resource_server): читаешь файл `/run/vault/resource_token` и стучишься по адресу `.../v1/secret/data/resource_secrets`.

# 4. Запуск всей инфраструктуры
1. Откройте терминал в папке OAuth2.1/.
2. Запустите сборку и старт всех 4 контейнеров:
```
sudo docker compose up --build

sudo apt install docker-compose-v2
sudo docker compose up --build
```
3. Дождитесь, пока в логах появятся сообщения о запуске всех трех Python-сервисов на портах 8000, 8001 и 8002.
4. Получение JWT-токена. Откройте в браузере клиентское приложение: http://localhost:8002.
5. Нажмите «Войти через Банк ID (OAuth 2.1)».
6. На странице банка введите логин alice и пароль 123.
7. Вернет обратно на клиент, и на экране появится длинный Access Token (начинается на eyJ...). Скопируйте его.
8. Протестировать стенд можно двумя способами:

Способ А: Ручной взлом (Swagger UI в браузере)

9. Откройте интерактивную документацию Сервера ресурсов: http://localhost:8001/docs.
10. Нажмите на эндпоинт `GET /accounts/{target_user_id}` -> `Try it out`. 
11. В поле authorization вставьте: Bearer ВАШ_ТОКЕН_АЛИСЫ.
12. В поле target_user_id введите 99 (ID Боба) и нажмите Execute.
13. Результат (IDOR): Сервер покажет баланс Боба (5000.0), хотя вы вошли как Алиса (42).
14. Теперь откройте `POST /transfer` -> `Try it out`, вставьте токен и отправьте тело запроса:
```json
{
  "to_user_id": 99,
  "amount": -500
}
```
15. Результат (Отрицательный перевод): Баланс Алисы вырастет с 1000 до 1500 — вы украли деньги со счета Боба!

Способ Б: Автоматический фаззинг (Schemathesis)

16. Если хотите, чтобы робот сам нашел баги и гонки состояний без ручного перебора - установите фаззер:
```
pip install schemathesis
```
17. Запустите атаку на схему OpenAPI вашего сервера ресурсов (подставьте свой скопированный токен):
```
schemathesis run http://localhost:8001/openapi.json \
  --header "Authorization: Bearer ВАШ_ТОКЕН_АЛИСЫ" \
  --workers 5
```
18. Фаззер в 5 параллельных потоков начнет бомбить /transfer и /accounts отрицательными числами, нулями и одновременными списаниями. Как только баланс уйдет в минус, сработает наш assert sender.balance >= 0, сервер выдаст ошибку 500 Internal Server Error, и Schemathesis выведет в консоль точный curl-запрос, которым он сломал ваш банк.
19. Чтобы сбросить балансы в базе к исходным 1000 и 5000 руб., остановите контейнеры Ctrl+C и удалите том базы: docker compose down -v, после чего снова запустите docker compose up.

20. Остановить контейнеры и удалить старый том БД флагом -v:
```
sudo docker compose down -v
```

# 5. Запустить фаззинг по серверу ресурсов
1. Поднимите все контейнеры: 
```
docker compose up --build.
```
2. Получите свой JWT-токен через браузер (http://localhost:8002 -> Войти через Банк ID -> скопируйте длинный `Access Token` с экрана).
3. Установите фаззер локально:
```
pip install schemathesis
```
и запустите автоматический поиск логических багов одной командой, подставив скопированный токен:
```
schemathesis run http://localhost:8001/openapi.json \
  --header "Authorization: Bearer ВАШ_JWT_ТОКЕН" \
  --workers 5
```
Фаззер сам прочитает `/openapi.json` сервера ресурсов, найдет ручку POST `/transfer`, начнет подставлять туда -100.0, 0, 9999999 в 5 параллельных потоков и через несколько секунд выдаст вам готовый отчет о найденных уязвимостях!

# 6. Клиентское приложение: SPA (Single Page Application)
Данный сервис представляет собой чистый фронтенд-клиент (Public Client), реализованный по архитектуре SPA без серверного состояния (Backend-less). 
## Как работает: 
* Веб-сервер Nginx отдает браузеру пустую HTML-оболочку (index.html) и статический JavaScript-файл (app.js). Вся логика авторизации и отрисовки интерфейса выполняется на стороне браузера.
## Безопасность (OAuth 2.1 + PKCE):
  * Генерация code_verifier, code_challenge (SHA-256) и state реализована в браузере через стандартный Web Crypto API (window.crypto).
  * access_token хранится исключительно в оперативной памяти JS-переменной (не используется localStorage, чтобы снизить риск кражи при XSS).
  * На уровне Nginx настроены заголовки безопасности: Content-Security-Policy (CSP), X-Frame-Options и X-Content-Type-Options.

## Зависимости и требования
Для запуска и работы SPA не требуются Node.js, npm или внешние JS-фреймворки:
* Docker и Docker Compose (V2)
* Образ: nginx:alpine (устанавливается автоматически при сборке контейнера)
* Требования к бэкенду: на auth_server и resource_server должен быть настроен CORS для домена SPA (http://localhost:8002), а в списке разрешенных redirect_uri клиента должен быть добавлен http://localhost:8002/callback.

## Запуск
1. Перейдите в корневую директорию проекта (где расположен docker-compose.yml).
2. Соберите и запустите контейнер:
   ```bash
   sudo docker compose up --build
   ```
   Или в другой системе
   ```
   sudo docker-compose up -d --build
   ```
3. Откройте приложение в браузере:
   ```text
   http://localhost:8003
   ```
4. Остановить контейнеры:
   ```bash
   sudo docker compose down -v
   ```