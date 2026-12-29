FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml ./
COPY loupe_api ./loupe_api

RUN pip install --no-cache-dir .

EXPOSE 8080

CMD ["uvicorn", "loupe_api.main:app", "--host", "0.0.0.0", "--port", "8080"]
