FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl gcc && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY anomaly_detector.py .
COPY rules/ /app/rules/

RUN mkdir -p /app/models

CMD ["python", "-u", "anomaly_detector.py"]
