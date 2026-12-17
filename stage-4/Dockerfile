FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    EXPOSURE_DB_PATH=/app/data/exposure.db

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

ENV PYTHONPATH=/app

COPY app /app/app
COPY tests /app/tests

RUN mkdir -p /app/data

EXPOSE 8080

CMD ["sh", "-c", "exec uvicorn app.server:app --host 0.0.0.0 --port \"${PORT:-8080}\" --no-access-log"]
