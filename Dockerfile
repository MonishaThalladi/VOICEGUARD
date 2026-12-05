
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VOICEGUARD_DATABASE_URL="sqlite:////app/data/voiceguard.db" \
    VOICEGUARD_SEED_DEMO_DATA_ON_STARTUP="true"

WORKDIR /app

RUN mkdir -p /app/data

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src ./src
COPY scripts ./scripts
COPY data ./data
COPY reports ./reports

EXPOSE 10000

CMD ["sh", "-c", "uvicorn src.backend.main:app --host 0.0.0.0 --port ${PORT:-10000}"]

