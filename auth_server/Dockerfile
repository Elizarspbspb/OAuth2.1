# Берем легкий официальный образ Python с версией и хэшем
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

# Запрещаем запись .pyc (нужно для read-only контейнера) и буферизацию логов
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Устанавливаем рабочую директорию внутри контейнера
WORKDIR /app

# Создание непривилегированного пользователя и группу
RUN groupadd --system auth_group && useradd --system --gid auth_group --no-create-home auth_user
# groupadd --system auth_group - создание системной (не пересекаться с реальными юзерами) группы auth_group не для юзера
# useradd --system - создание системного (не отображается при входе в ОС) юзера auth_user
# --gid auth_group - привязка юзера к группе
# --no-create-home - не создавать домашнюю папку
# --shell /usr/sbin/nologin - не дает зайти в консоль

# При работе с БД, в БД должна быть создана учетка с правами на конкретные действия (SELECT, UPDATE, DELETE, ...) и запретить другие действия


# Сначала копируем только зависимости и ставим их от root (это ускорит повторные сборки)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# RUN pip install --upgrade pip && pip install --no-cache-dir -r requirements.txt

# Копируем весь код (auth_server.py, models.py, database.py, templates) с правами root
#COPY . .
# Копируем код с указанием владельца и группы
COPY --chown=auth_user:auth_group auth_server.py database.py models.py ./
COPY --chown=auth_user:auth_group templates/ ./templates/
# --chown=auth_user:auth_group - указать владельца и его группу

# Явно задаем права: папка 755, файлы 644 (только чтение для auth_user)
RUN chmod -R 755 /app && find /app -type f -exec chmod 644 {} +

# Переключаемся на непривилегированного юзера
USER auth_user

# Открываем порт 8000
EXPOSE 8000

# Команда запуска сервера
CMD ["uvicorn", "auth_server:app", "--host", "0.0.0.0", "--port", "8000"]
