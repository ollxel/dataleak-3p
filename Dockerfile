# Dockerfile
FROM python:3.11-slim

# Установка системных зависимостей для WeasyPrint
RUN apt-get update && apt-get install -y \
    build-essential \
    python3-dev \
    python3-pip \
    python3-setuptools \
    python3-wheel \
    python3-cffi \
    libcairo2 \
    libpango-1.0-0 \
    libpangocairo-1.0-0 \
    libgdk-pixbuf2.0-0 \
    libffi-dev \
    shared-mime-info \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Копирование зависимостей
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Копирование исходного кода
COPY . .

# Создание пользователя для безопасности
RUN useradd -m -u 1000 dataleak && chown -R dataleak:dataleak /app
USER dataleak

# Переменные окружения
ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1
ENV DATALEAK_ENV=production

# Порт для API
EXPOSE 8000

# Команда по умолчанию
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]