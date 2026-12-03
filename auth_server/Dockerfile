# Берем легкий официальный образ Python с версией и хэшем
FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

# Запрещаем запись .pyc (нужно для read-only контейнера) и буферизацию логов
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
    
# Устанавливаем рабочую директорию внутри контейнера
WORKDIR /app

# Сначала копируем только зависимости и ставим их (это ускорит повторные сборки)
COPY requirements.txt .

RUN pip install --upgrade pip && pip install --no-cache-dir -r requirements.txt

# Копируем весь остальной код (auth_server.py, models.py, database.py и папку templates)
COPY . .

# Открываем порт 8000
EXPOSE 8000

# Команда запуска сервера
CMD ["uvicorn", "auth_server:app", "--host", "0.0.0.0", "--port", "8000"]
