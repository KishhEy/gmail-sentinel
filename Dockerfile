FROM python:3.12-slim

WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy project source
COPY sentinel/ ./sentinel/
COPY main.py .

# Create persistent directories for DB and reports
RUN mkdir -p /data/reports

# Run as non-root user for better container security
RUN useradd --create-home --shell /bin/bash sentinel && \
    chown -R sentinel:sentinel /app /data
USER sentinel

ENV SENTINEL_DB_PATH=/data/gmail_sentinel.db \
    SENTINEL_REPORTS_DIR=/data/reports \
    PYTHONUNBUFFERED=1

CMD ["python", "main.py", "--mode", "demo"]
