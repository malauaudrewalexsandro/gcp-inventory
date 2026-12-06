FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Tiga paket dibutuhkan: report/ ikut dipakai inventory saat REPORT_BQ_DATASET di-set
COPY common/ ./common/
COPY inventory/ ./inventory/
COPY report/ ./report/

RUN useradd -m app
USER app

CMD ["python", "-m", "inventory"]
