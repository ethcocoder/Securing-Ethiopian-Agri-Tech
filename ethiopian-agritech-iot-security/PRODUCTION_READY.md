# ENSA Platform — Production Readiness Guide

**Version:** 1.0.0  
**Last Updated:** May 16, 2026  
**Author:** Manus AI

---

## Table of Contents

1. [Overview](#overview)
2. [Deployment Architecture](#deployment-architecture)
3. [Prerequisites](#prerequisites)
4. [Installation & Setup](#installation--setup)
5. [Configuration](#configuration)
6. [Security Hardening](#security-hardening)
7. [Monitoring & Alerting](#monitoring--alerting)
8. [Scaling & Performance](#scaling--performance)
9. [Disaster Recovery](#disaster-recovery)
10. [Troubleshooting](#troubleshooting)

---

## Overview

The ENSA (Ethiopian National Security Authority) Agri-Tech IoT Security Platform is now production-ready with the following enhancements:

- **RESTful API**: FastAPI-based HTTP interface for integration with external systems
- **Persistent Storage**: SQLite (development) and PostgreSQL (production) backends
- **Containerization**: Docker and Docker Compose for consistent deployment
- **Monitoring**: Prometheus metrics and Grafana dashboards
- **Scalability**: Designed for horizontal scaling with load balancing

### Key Components

| Component | Purpose | Technology |
|-----------|---------|-----------|
| **API Server** | RESTful interface for security monitoring | FastAPI + Uvicorn |
| **Database** | Persistent storage of alerts and metrics | SQLite / PostgreSQL |
| **MQTT Broker** | IoT device communication | Eclipse Mosquitto |
| **Metrics** | System performance monitoring | Prometheus |
| **Visualization** | Real-time dashboards | Grafana |
| **Gateway** | Embedded packet filtering | C++ (Raspberry Pi / Linux) |

---

## Deployment Architecture

### Single-Node Deployment (Development/Testing)

```
┌─────────────────────────────────────────┐
│        Docker Host (Single Node)        │
├─────────────────────────────────────────┤
│  ┌──────────────────────────────────┐   │
│  │   ENSA API Container (8000)      │   │
│  │  - FastAPI Server                │   │
│  │  - IoT Monitor                   │   │
│  │  - NIDS Engine                   │   │
│  └──────────────────────────────────┘   │
│  ┌──────────────────────────────────┐   │
│  │   MQTT Broker (1883/8883)        │   │
│  │  - Device Communication          │   │
│  └──────────────────────────────────┘   │
│  ┌──────────────────────────────────┐   │
│  │   SQLite Database                │   │
│  │  - Alerts & Metrics              │   │
│  └──────────────────────────────────┘   │
│  ┌──────────────────────────────────┐   │
│  │   Prometheus (9090)              │   │
│  │  - Metrics Collection            │   │
│  └──────────────────────────────────┘   │
│  ┌──────────────────────────────────┐   │
│  │   Grafana (3000)                 │   │
│  │  - Dashboards                    │   │
│  └──────────────────────────────────┘   │
└─────────────────────────────────────────┘
```

### Multi-Node Deployment (Production)

For production environments with high availability:

```
┌────────────────────────────────────────────────────────────┐
│                    Load Balancer (Nginx)                   │
│                    (Port 80/443)                           │
└────────────────────────────────────────────────────────────┘
         │                    │                    │
    ┌────▼────┐          ┌────▼────┐          ┌────▼────┐
    │  API 1  │          │  API 2  │          │  API 3  │
    │ (8000)  │          │ (8000)  │          │ (8000)  │
    └────┬────┘          └────┬────┘          └────┬────┘
         │                    │                    │
         └────────────────────┼────────────────────┘
                              │
                    ┌─────────▼─────────┐
                    │  PostgreSQL HA    │
                    │  (Primary/Replica)│
                    └───────────────────┘
                              │
         ┌────────────────────┼────────────────────┐
         │                    │                    │
    ┌────▼────┐          ┌────▼────┐          ┌────▼────┐
    │ MQTT 1  │          │ MQTT 2  │          │ MQTT 3  │
    │ (1883)  │          │ (1883)  │          │ (1883)  │
    └─────────┘          └─────────┘          └─────────┘
```

---

## Prerequisites

### System Requirements

- **OS**: Ubuntu 20.04 LTS or later (or equivalent Linux distribution)
- **CPU**: 2+ cores (4+ recommended for production)
- **RAM**: 4GB minimum (8GB+ recommended)
- **Storage**: 20GB+ for logs and database
- **Network**: Stable internet connection with firewall rules

### Software Requirements

- Docker 20.10+ and Docker Compose 2.0+
- Git for version control
- OpenSSL for certificate generation
- curl for API testing

### Installation

```bash
# Install Docker
curl -fsSL https://get.docker.com -o get-docker.sh
sudo sh get-docker.sh

# Install Docker Compose
sudo curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
sudo chmod +x /usr/local/bin/docker-compose

# Verify installation
docker --version
docker-compose --version
```

---

## Installation & Setup

### Step 1: Clone the Repository

```bash
git clone https://github.com/ethcocoder/Securing-Ethiopian-Agri-Tech.git
cd Securing-Ethiopian-Agri-Tech/ethiopian-agritech-iot-security
```

### Step 2: Configure Environment Variables

Create a `.env` file in the project root:

```bash
# ENSA Security Configuration
ENSA_HMAC_KEY=your-secret-key-here-min-32-chars
ENSA_DB_PATH=/app/data/ensa_security.db

# MQTT Configuration
MQTT_BROKER_HOST=mqtt-broker
MQTT_BROKER_PORT=1883
MQTT_USERNAME=ensa_user
MQTT_PASSWORD=secure_password_2024

# PostgreSQL (Production Only)
POSTGRES_DB=ensa_security
POSTGRES_USER=ensa
POSTGRES_PASSWORD=secure_db_password_2024

# Grafana
GRAFANA_PASSWORD=admin_password_2024

# API Configuration
API_HOST=0.0.0.0
API_PORT=8000
API_WORKERS=4
```

### Step 3: Build and Start Services

```bash
# Build Docker images
docker-compose build

# Start all services
docker-compose up -d

# Verify services are running
docker-compose ps

# Check logs
docker-compose logs -f ensa-api
```

### Step 4: Initialize Database

```bash
# Connect to the API container
docker-compose exec ensa-api bash

# Initialize the database
python database.py

# Exit container
exit
```

---

## Configuration

### API Server Configuration

Edit `configs/api.conf`:

```ini
[server]
host = 0.0.0.0
port = 8000
workers = 4
log_level = INFO

[security]
hmac_key = ENSA_ETHIOPIA_AGRI_SECRET_2024
key_rotation_interval = 86400  # 24 hours

[database]
type = sqlite  # or postgresql
path = /app/data/ensa_security.db
pool_size = 10
```

### MQTT Broker Configuration

Edit `configs/mosquitto.conf`:

```ini
# Default listener
listener 1883
protocol mqtt

# TLS listener
listener 8883
protocol mqtt
cafile /etc/mosquitto/certs/ca.crt
certfile /etc/mosquitto/certs/server.crt
keyfile /etc/mosquitto/certs/server.key
require_certificate false

# Authentication
allow_anonymous false
password_file /etc/mosquitto/passwd
```

### Prometheus Configuration

Edit `configs/prometheus.yml`:

```yaml
global:
  scrape_interval: 15s
  evaluation_interval: 15s

scrape_configs:
  - job_name: 'ensa-api'
    static_configs:
      - targets: ['ensa-api:8000']
    metrics_path: '/metrics'

  - job_name: 'mqtt-broker'
    static_configs:
      - targets: ['mqtt-broker:9001']
```

---

## Security Hardening

### 1. Enable TLS/SSL

Generate self-signed certificates:

```bash
# Generate CA certificate
openssl genrsa -out ca.key 2048
openssl req -new -x509 -days 365 -key ca.key -out ca.crt

# Generate server certificate
openssl genrsa -out server.key 2048
openssl req -new -key server.key -out server.csr
openssl x509 -req -days 365 -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt

# Place certificates in configs/certs/
mkdir -p configs/certs
cp ca.crt server.crt server.key configs/certs/
```

### 2. Firewall Rules

```bash
# Allow API access
sudo ufw allow 8000/tcp

# Allow MQTT
sudo ufw allow 1883/tcp
sudo ufw allow 8883/tcp

# Allow Grafana
sudo ufw allow 3000/tcp

# Allow Prometheus
sudo ufw allow 9090/tcp

# Deny all other traffic
sudo ufw default deny incoming
sudo ufw enable
```

### 3. Secret Management

Use environment variables or a secrets management system:

```bash
# Option 1: Environment variables
export ENSA_HMAC_KEY=$(openssl rand -hex 32)

# Option 2: Docker Secrets (Swarm)
echo "your-secret-key" | docker secret create ensa_hmac_key -

# Option 3: HashiCorp Vault
vault write secret/ensa/hmac_key value="your-secret-key"
```

### 4. API Authentication

Add JWT authentication to the API:

```python
# In api.py
from fastapi.security import HTTPBearer, HTTPAuthCredential
from fastapi import Depends

security = HTTPBearer()

async def verify_token(credentials: HTTPAuthCredential = Depends(security)):
    token = credentials.credentials
    # Verify JWT token
    # ...
    return token
```

### 5. Database Encryption

For production, enable database encryption:

```bash
# PostgreSQL with pgcrypto
CREATE EXTENSION IF NOT EXISTS pgcrypto;

# Enable SSL connections
ALTER SYSTEM SET ssl = on;
ALTER SYSTEM SET ssl_cert_file = '/path/to/server.crt';
ALTER SYSTEM SET ssl_key_file = '/path/to/server.key';
```

---

## Monitoring & Alerting

### 1. Prometheus Metrics

The API exposes metrics at `/metrics`:

```bash
curl http://localhost:8000/metrics
```

Key metrics:

- `ensa_packets_processed_total`: Total packets processed
- `ensa_alerts_raised_total`: Total alerts raised
- `ensa_devices_online`: Number of online devices
- `ensa_compliance_score`: Current compliance score

### 2. Grafana Dashboards

Access Grafana at `http://localhost:3000`:

1. Add Prometheus as a data source
2. Import pre-built dashboards from `configs/grafana/dashboards/`
3. Create custom alerts

### 3. Alert Rules

Create alert rules in `configs/prometheus-alerts.yml`:

```yaml
groups:
  - name: ensa_alerts
    rules:
      - alert: HighAlertRate
        expr: rate(ensa_alerts_raised_total[5m]) > 10
        for: 5m
        annotations:
          summary: "High alert rate detected"

      - alert: LowComplianceScore
        expr: ensa_compliance_score < 70
        for: 10m
        annotations:
          summary: "Compliance score below threshold"

      - alert: DevicesOffline
        expr: ensa_devices_online < ensa_devices_total * 0.8
        for: 15m
        annotations:
          summary: "More than 20% of devices offline"
```

---

## Scaling & Performance

### 1. Horizontal Scaling

Deploy multiple API instances behind a load balancer:

```bash
# Using Docker Compose
docker-compose up -d --scale ensa-api=3

# Using Kubernetes
kubectl apply -f k8s/deployment.yaml
```

### 2. Database Optimization

```sql
-- Create indexes for faster queries
CREATE INDEX idx_alerts_device_timestamp ON alerts(device_id, timestamp DESC);
CREATE INDEX idx_compliance_score_timestamp ON compliance_scores(timestamp DESC);

-- Partition large tables
CREATE TABLE alerts_2026_05 PARTITION OF alerts
  FOR VALUES FROM ('2026-05-01') TO ('2026-06-01');
```

### 3. Caching

Implement Redis caching for frequently accessed data:

```python
import redis

cache = redis.Redis(host='localhost', port=6379, db=0)

@app.get("/reports/compliance")
async def get_compliance_report():
    cached = cache.get("compliance_report")
    if cached:
        return json.loads(cached)
    
    report = dashboard.generate_report()
    cache.setex("compliance_report", 300, json.dumps(report))
    return report
```

### 4. Load Balancing

Use Nginx as a reverse proxy:

```nginx
upstream ensa_api {
    server ensa-api-1:8000;
    server ensa-api-2:8000;
    server ensa-api-3:8000;
}

server {
    listen 80;
    server_name ensa.example.com;

    location / {
        proxy_pass http://ensa_api;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

---

## Disaster Recovery

### 1. Backup Strategy

```bash
# Daily database backup
docker-compose exec postgres pg_dump -U ensa ensa_security > backup_$(date +%Y%m%d).sql

# Backup configuration files
tar -czf ensa_config_$(date +%Y%m%d).tar.gz configs/

# Store backups in S3
aws s3 cp backup_*.sql s3://ensa-backups/
```

### 2. Recovery Procedure

```bash
# Restore database
docker-compose exec -T postgres psql -U ensa ensa_security < backup_20260516.sql

# Restore configuration
tar -xzf ensa_config_20260516.tar.gz

# Restart services
docker-compose restart
```

### 3. High Availability

Deploy with PostgreSQL replication:

```yaml
# docker-compose.yml (production profile)
postgres-primary:
  image: postgres:15-alpine
  environment:
    POSTGRES_REPLICATION_MODE: master
    POSTGRES_REPLICATION_USER: replicator

postgres-replica:
  image: postgres:15-alpine
  environment:
    POSTGRES_REPLICATION_MODE: slave
    POSTGRES_REPLICATION_USER: replicator
```

---

## Troubleshooting

### Common Issues

#### 1. API Container Fails to Start

```bash
# Check logs
docker-compose logs ensa-api

# Verify database connection
docker-compose exec ensa-api python -c "from database import get_database; db = get_database(); print(db.get_statistics())"
```

#### 2. MQTT Connection Issues

```bash
# Test MQTT connectivity
docker-compose exec mqtt-broker mosquitto_sub -h mqtt-broker -t "test"

# Check MQTT logs
docker-compose logs mqtt-broker
```

#### 3. High Memory Usage

```bash
# Check container resource usage
docker stats

# Reduce worker count in API configuration
# Edit configs/api.conf: workers = 2
```

#### 4. Database Locks

```bash
# Check active connections
docker-compose exec postgres psql -U ensa -c "SELECT * FROM pg_stat_activity;"

# Kill long-running queries
docker-compose exec postgres psql -U ensa -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE state = 'idle';"
```

---

## Support & Documentation

- **API Documentation**: http://localhost:8000/docs
- **GitHub Repository**: https://github.com/ethcocoder/Securing-Ethiopian-Agri-Tech
- **Issue Tracker**: https://github.com/ethcocoder/Securing-Ethiopian-Agri-Tech/issues

---

## References

- [FastAPI Documentation](https://fastapi.tiangolo.com/)
- [Docker Best Practices](https://docs.docker.com/develop/dev-best-practices/)
- [PostgreSQL High Availability](https://www.postgresql.org/docs/current/warm-standby.html)
- [Prometheus Monitoring](https://prometheus.io/docs/)
- [Grafana Dashboards](https://grafana.com/docs/)
