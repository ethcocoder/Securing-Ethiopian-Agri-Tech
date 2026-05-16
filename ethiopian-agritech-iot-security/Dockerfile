# Multi-stage build for ENSA Platform

# Stage 1: Python API Server
FROM python:3.11-slim as python-builder

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy Python requirements
COPY ethiopian-agritech-iot-security/python/requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt && \
    pip install --no-cache-dir fastapi uvicorn pydantic

# Stage 2: C++ Gateway Compiler
FROM ubuntu:22.04 as cpp-builder

WORKDIR /app

# Install build tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    g++ \
    make \
    && rm -rf /var/lib/apt/lists/*

# Copy C++ source
COPY ethiopian-agritech-iot-security/cpp .

# Build the gateway
RUN make

# Stage 3: Final Runtime Image
FROM python:3.11-slim

WORKDIR /app

# Install runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    libssl3 \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy Python dependencies from builder
COPY --from=python-builder /usr/local/lib/python3.11/site-packages /usr/local/lib/python3.11/site-packages
COPY --from=python-builder /usr/local/bin /usr/local/bin

# Copy C++ gateway from builder
COPY --from=cpp-builder /app/build/ensa_gateway /app/ensa_gateway

# Copy application code
COPY ethiopian-agritech-iot-security/python /app/python
COPY ethiopian-agritech-iot-security/configs /app/configs

# Create necessary directories
RUN mkdir -p /app/data/logs

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV ENSA_DB_PATH=/app/data/ensa_security.db
ENV ENSA_HMAC_KEY=ENSA_ETHIOPIA_AGRI_SECRET_2024

# Expose ports
EXPOSE 8000 5683 1883 8883

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import requests; requests.get('http://localhost:8000/health')" || exit 1

# Default command: run API server
CMD ["python", "-m", "uvicorn", "python.api:app", "--host", "0.0.0.0", "--port", "8000"]
