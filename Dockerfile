FROM python:3.11-slim

WORKDIR /app

# Install system dependencies sslyze needs
RUN apt-get update && apt-get install -y \
    libssl-dev \
    libffi-dev \
    gcc \
    && rm -rf /var/lib/apt/lists/*

COPY requirements-api.txt .
RUN pip install --no-cache-dir -r requirements-api.txt

COPY . .

# Cloud Run sets PORT env var automatically
CMD uvicorn api:app --host 0.0.0.0 --port ${PORT:-8000}
