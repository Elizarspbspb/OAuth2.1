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
Работа с Dockerfile. В базовом образе (FROM..) нет предустановленного пользователя. 
* Необходимо создать системного пользователя и группу без домашней директории и возможности логина:
```
--system / --no-create-home
```
* Задать владельца файлов на этапе копирования:
```
COPY --chown=appuser:appgroup
```
* Переключать контекст. Например установки пакетов от имени root, а остальные фукнции от юзера (например перед CMD):
```
USER appuser
```
* Закрепить версию базового образа по хэшу для защиты от подмены тега в Docker Hub:
```
python:3.11.x-slim@sha256:...
```
* Проверять хэш пакетов. Генерировать файл `requirements.txt` с хэшами!

Для полной автоматизации процесса две утилиты: `pipreqs` (сканирует код) и `pip-tools` (разрешает зависимости и генерирует хэши):
```
pip install pipreqs pip-tools
```
Генерация `requirements.txt` с хэшами. Запустите в корневой папке проекта:
```
pipreqs . --ignore .venv --print | pip-compile --generate-hashes - -o requirements.txt
```
1. **pipreqs .** — сканирует все `.py` файлы в текущей папке (.), находит импорты и определяет названия пакетов в `PyPI` (даже если они еще не установлены).
2. **--ignore .venv** — запрещает сканировать папку виртуального окружения `.venv`, чтобы избежать ошибок чтения системных/бинарных файлов.
3. **--print** — выводит найденный список пакетов в поток консоли (stdout), не создавая лишних промежуточных файлов на диске.
4. **pip-compile** — утилита из pip-tools, которая вычисляет точные версии всех библиотек и их скрытых подзависимостей.
5. **--generate-hashes** — добавляет к каждому пакету его SHA-256 контрольную сумму для защиты от подмены.
6. **-** — указывает pip-compile, что список пакетов нужно взять из потока (от pipreqs), а не из файла.
7. **-o requirements.txt** — сохраняет итоговый результат в файл `requirements.txt`.

Если нужно выгрузить абсолютно все пакеты, которые есть в текущем окружении:
```
pip freeze > requirements.txt
```
* Также соответственно необходимо устанавливать зависимости с флагом --require-hashes для защиты от атак цепочки поставок и компрометации пакетов PyPI:
```
pip install --require-hashes -r requirements.txt
```
* Не обновлять pip без указания версии, а лучше использовать версию из образа. 
* Добавить файл `.dockerignore`, так как без него есть риск скопировать все файлы в образ (`COPY . .`). Указать можно .git, .env, `__pycache__`, *.pyc, Dockerfile, секреты, тесты и т.д. 
* Очищать кэш пакетного менеджера. Если надо сделать apt install, то обязательно добавлять флаг --no-install-recommends и удалить /var/lib/apt/lists/*.
* Если для сборки Python-библиотек понадобятся компиляторы (gcc, build-essential), ставьте их на первом этапе (builder). В финальный образ копируйте только виртуальное окружение (venv) или установленные пакеты.
* Создать переменные окружения для Python: `ENV PYTHONDONTWRITEBYTECODE=1` (не создавать .pyc файлы, критично, если запустить контейнер в режиме read-only) и `ENV PYTHONUNBUFFERED=1` (логи сразу уходят в stdout/stderr, не теряясь в буфере при падении).
* PID: при запуске через `CMD ["uvicorn", ...]` процесс корректно получает SIGTERM, но если в bash-скрипт (entrypoint.sh), обязательно используйте `exec uvicorn ...`.
* Настройки в оркестраторе (Docker Compose / K8s). При запуске контейнера необходимо прописать:
  * `read_only`: true (корневая ФС только для чтения, для временных файлов примонтируйте tmpfs в /tmp).
  * `cap_drop`: [ALL] (сброс всех Linux capabilities).
  * `security_opt`: [no-new-privileges:true] (запрет на повышение привилегий через setuid-бинарники).

Для работы сделать следующие шаги.
1. Запустите все 3 контейнера из корневой папки:
```
docker compose up --build
```
2. Откройте в браузере клиентское приложение: 
http://localhost:8002.
3. Нажмите кнопку «Войти через Банк ID (OAuth 2.1)» — вас перекинет на порт 8000 (сервер авторизации).
4. Введите alice / 123 — вас вернет обратно на порт 8002, и прямо на экране отобразится ваш реальный `Access Token`, выданный библиотекой Authlib из базы PostgreSQL!

## 3.1 Как хранить секреты
В коде секретов нет. В Git коммитим только .env.example. Локально тестируем через свой .env/Docker-файл, на проде секреты подтягиваются из Vault в оперативную память при старте контейнера.

* Локально у разработчика (на ветках / при тестировании) используется локальный `.env` или скрытый файл (также в gitignore), примонтированный в Docker.
> В репозитории лежит только шаблон `.env.example` с пустыми или фейковыми значениями полей (JWT_SECRET=change_me_to_random_string). Реальный файл с тестовым ключом лежит только на ноутбуке разработчика и добавлен в .gitignore.

* На продакшене и тестовом стенде используется HashiCorp Vault менеджер или облачный KMS. Код приложения вообще не меняется! Приложение при запуске просто читает переменную или файл в памяти. На проде его безопасно доставляет Vault.

Вся суть JWT в том, что сервер не хранит его у себя. Сервер сгенерировал токен в памяти, подписал ключом из Vault, отдал пользователю. Когда пользователь вернется через минуту, сервер просто проверит математическую подпись токена. 

Самый безопасный способ класть `JWT` в `Cookie` с тремя обязательными флагами:
* HttpOnly — запрещает JavaScript читать куку (защита от XSS-атак).
* Secure — кука передается только по шифрованному HTTPS.
* SameSite=Lax (или Strict) — защита от CSRF-атак (подделки запросов с чужих сайтов).

Не храним токены в `localStorage` или `sessionStorage` браузера — оттуда их легко вытащить через любую XSS-уязвимость.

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
Запустил, но там будет ошибка так как не созданы секреты для сервисов. Если **в режиме dev** то, надо заходить в менеджер секретов vault и создать их там как из docker-compose:
* URL: http://0.0.0.0:8200
* Method: Token
* Token: VAULT_DEV_ROOT_TOKEN_ID: "root-dev-token"

В **не-dev режиме** задать свой пароль заранее нельзя — Vault сам генерирует криптографически стойкий токен. Теперь для входа в UI вместо фиксированного root-dev-token нужно использовать случайный root_token, который Vault сгенерировал при первой инициализации и записал в файл `init_keys.json` (выглядит примерно как hvs.xxxxxxxxxxxx).

### Как узнать текущий токен для входа в UI:
Выполните в терминале команду, которая достанет только `root_token` из файла внутри контейнера:
```bash
docker compose exec vault grep -o '"root_token": *"[^"]*"' /vault/file/init_keys.json | cut -d'"' -f4
```
(Либо просто выведите весь файл: docker compose exec vault cat /vault/file/init_keys.json и скопируйте значение поля root_token.)

* **Просмотр сгенерированных секретов в Vault через CLI:**
```bash
  TOKEN=\$(docker compose exec -T vault grep -o '"root_token": *"[^"]*"' /vault/file/init_keys.json | cut -d'"' -f4)
  docker compose exec -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN="\$TOKEN" vault vault kv get secret/db
  docker compose exec -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN="\$TOKEN" vault vault kv get secret/myapp
```

# 7. База Данных
В ней 2 пользователя bank_admin и auth_app. 
* bank_admin - суперпользователь может создавать и удалять таблицы. Используется при первом создании базы и при ручном админе.
* auth_app - сервисный пользователь только читать, добавлять, обновлять и удалять строки в таблице. Используется нашими сервисами во время работы. 

Для минимизации рисков при компрометации любого из сервисов используется принцип минимальных привилегий:
* Суперпользователь (bank_admin) используется только для создания таблиц при первом запуске. Приложения под ним не работают.
* Каждый сервис ходит строго в свою базу под собственной учетной записью.
* Приложениям выданы права только на работу со строками (SELECT, INSERT, UPDATE, DELETE), но запрещено удалять или менять структуру таблиц (DROP, ALTER, TRUNCATE).

* auth_db - Сервис авторизации (auth_app), пользователь auth_app, только данные в таблицах: users, oauth2_clients, oauth2_codes

* resource_db - Сервис ресурсов (resource_app), пользователь resource_app, только данные в таблице: accounts

* Администратор - bank_admin. Полный доступ (владелец всех таблиц)

## 7.1 Как вносить изменения в структуру таблиц
Поскольку сервисы работают под бесправными пользователями, они не могут создавать новые таблицы или добавлять колонки через `Base.metadata.create_all()`.

Если вам нужно добавить новую таблицу или колонку:
* Добавьте модель в Python-код (models.py).
* Продублируйте SQL-запрос создания таблицы в init.sh (чтобы новые разработчики могли развернуть базу с нуля).
* Если база уже запущена и данные удалять нельзя — выполните CREATE TABLE или ALTER TABLE вручную от имени bank_admin и не забудьте выдать права сервисному пользователю:
```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO auth_app;
```

## 7.2 Подключение к консоли PostgreSQL (psql)
Зайти в базу `auth_db` под администратором:
```bash
docker exec -it auth_db psql -U bank_admin -d auth_db
```
Зайти в базу resource_db под администратором:
```bash
docker exec -it auth_db psql -U bank_admin -d resource_db
```

# 8. Архитектура секретов и хранилищ данных
В проекте используется связка **HashiCorp Vault** и **Docker Volumes** для безопасной генерации и передачи паролей без хранения их в открытом виде в Git или `.env`.

## 8.1 Схема работы (порядок запуска)
1. **`vault`** запускается в `dev`-режиме (все секреты живут только в оперативной памяти).
2. **`vault-init`** ждет старта `vault`, генерирует случайные ключи/пароли, сохраняет их в Vault и кладет временные файлы для инициализации в общие тома (`app_token_vol` и `db_secrets_vol`), после чего завершает работу.
3. **`auth_db`** стартует только после успешного завершения `vault-init`, читает сгенерированные пароли из тома `db_secrets_vol` и создает базу данных и пользователей.
4. **`auth_server` / `resource_server` / `client_app`** запускаются последними, берут токен доступа из `app_token_vol` и по API забирают нужные секреты напрямую из `vault`.

---

## 8.2 Карта путей и томов (где что лежит)

| Имя тома (Volume) | Путь в `vault-init` | Путь в других контейнерах |
| :--- | :--- | :--- |
| **`app_token_vol`** Ограниченный Read-Only токен для приложений, чтобы они могли читать секреты из Vault. | `/app_token_vol/token` | `/run/vault/token` *(в приложениях, `:ro`)* |
| **`db_secrets_vol`** Временные файлы с паролями (`postgres_admin_pass`, `db_app_pass`, `db_res_pass`) для первого запуска PostgreSQL. | `/db_secrets/...` | `/run/db_secrets/...` *(в `auth_db`, `:ro`)* | 
| **`auth_pg_data`** Сами файлы базы данных PostgreSQL (таблицы, пользователи, хеши паролей). | — | `/var/lib/postgresql/data` *(в `auth_db`)* | 
| **`vault_data`** Примонтирован, но **не используется** в `dev`-режиме (Vault держит всё в RAM). | — | `/vault/file` *(в `vault`)* |

---

## 8.3 Что происходит при перезапуске и пересоздании контейнеров

Из-за того, что `vault` работает в оперативной памяти (`dev`-режим), а база данных `auth_db` сохраняет данные на диск (`auth_pg_data`), важно правильно перезапускать стенд:

* **Обычный перезапуск (`docker compose restart` или `down` без флагов):**
  * **Vault** очистит память и забудет старые секреты.
  * **`vault-init`** запустится заново и сгенерирует **новые** случайные пароли.
  * **PostgreSQL (`auth_db`)** увидит, что том `auth_pg_data` уже не пустой, пропустит скрипт инициализации и **оставит старые пароли**.
  * *Итог:* Пароли в Vault и в базе данных перестанут совпадать, приложения не смогут подключиться к БД.

* **Правильный полный перезапуск с чистого листа (`docker compose down -v`):**
  * Флаг `-v` удаляет все тома (`auth_pg_data`, `app_token_vol`, `db_secrets_vol`).
  * При следующем `docker compose up -d` вся цепочка отработает заново: сгенерируются новые пароли, запишутся в Vault и с ними же инициализируется чистая база данных.

## 8.4 Доступ к веб-интерфейсу Vault
* **Адрес:** `http://localhost:8200/ui`
* **Метод входа:** `Token`
* **Токен:** `root-dev-token`

## 8.5 Настройка Vault с сохранением на диск (Production-like режим)
В обычном (не dev) режиме `Vault` сохраняет данные в том `vault_data`, но при каждом перезапуске контейнера его нужно инициализировать (1 раз) и распечатывать (unseal) с помощью ключа, который можно хранить в том же томе для локального стенда.

* Создать файл `./vault/config.hcl`:
```hcl
storage "file" {
  path = "/vault/file"
}
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = 1
}
ui = true
```

* Обновите vault и vault-init в docker-compose.yml:
Уберите переменные `VAULT_DEV_*` и пробросьте конфиг:
```yaml
  vault:
    image: hashicorp/vault:latest
    ports:
      - "8200:8200"
    volumes:
      - vault_data:/vault/file
      - ./vault/config.hcl:/vault/config/config.hcl:ro
    cap_add:
      - IPC_LOCK
    command: server -config=/vault/config/config.hcl
    healthcheck:
      test: ["CMD", "nc", "-z", "127.0.0.1", "8200"]
      interval: 2s
      timeout: 2s
      retries: 10

  vault-init:
    image: hashicorp/vault:latest
    user: root
    depends_on:
      vault:
        condition: service_healthy
    environment:
      VAULT_ADDR: "http://vault:8200"
    volumes:
      - vault_data:/vault/file # Нужен для сохранения unseal-ключа между перезапусками
      - ./client_app/init_vault.sh:/init_vault.sh
      - ./client_app/app_policy.hcl:/vault/config/app_policy.hcl
      - app_token_vol:/app_token_vol
      - db_secrets_vol:/db_secrets
    command: sh /init_vault.sh
```
* Добавьте авто-инициализацию и `unseal` в начало `init_vault.sh`. Скрипт проверит, инициализирован ли `Vault`. Если нет — создаст ключи и секреты; если да (после рестарта) — просто распечатает хранилище, не перезаписывая старые пароли БД:
```sh
#!/bin/sh
set -e
sleep 2

KEYS_FILE="/vault/file/init_keys.json"

# 1. Инициализация (только при самом первом запуске)
if [ ! -f "$KEYS_FILE" ]; then
  echo "Первичная инициализация Vault..."
  vault operator init -key-shares=1 -key-threshold=1 -format=json > "$KEYS_FILE"
fi

UNSEAL_KEY=$(grep -o '"unseal_keys_b64":\s*\[\s*"[^"]*"' "$KEYS_FILE" | cut -d'"' -f4)
ROOT_TOKEN=$(grep -o '"root_token":\s*"[^"]*"' "$KEYS_FILE" | cut -d'"' -f4)

# 2. Распечатывание (при каждом запуске/рестарте)
vault operator unseal "$UNSEAL_KEY"
export VAULT_TOKEN="$ROOT_TOKEN"

# 3. Включаем KV-хранилище и генерируем пароли, только если их еще нет
if ! vault secrets list | grep -q "^secret/"; then
  vault secrets enable -path=secret kv-v2

  GENERATED_JWT=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
fi
```
> **💡 Примечание по безопасности (проблема Secret Zero):** В этом локальном стенде ключ распечатывания (`unseal_key`) и `root_token` сохраняются в `init_keys.json` для автоматического старта после перезагрузки. В продакшн-среде так не делают: для защиты от компрометации диска используется **Cloud Auto-Unseal** (через облачный KMS) либо ручной ввод разделенных ключей по схеме **Shamir's Secret Sharing**.
