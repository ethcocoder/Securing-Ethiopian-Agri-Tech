# ENSA Platform — Deployment & Usage Guide

**Version:** 1.0.0  
**Last Updated:** May 16, 2026

---

## Quick Start

### 1. Clone and Setup

```bash
git clone https://github.com/ethcocoder/Securing-Ethiopian-Agri-Tech.git
cd Securing-Ethiopian-Agri-Tech/ethiopian-agritech-iot-security

# Create environment file
cp .env.example .env

# Build and start
docker-compose up -d
```

### 2. Access Services

- **API**: http://localhost:8000
- **API Docs**: http://localhost:8000/docs
- **Grafana**: http://localhost:3000 (admin/admin)
- **Prometheus**: http://localhost:9090
- **MQTT**: mqtt-broker:1883

---

## API Usage Examples

### Register a Device

```bash
curl -X POST http://localhost:8000/devices/register \
  -H "Content-Type: application/json" \
  -d '{
    "device_id": "ETH-SOIL-001",
    "region": "Oromia",
    "sensor_type": "soil_moisture"
  }'
```

### Process a Sensor Packet

```bash
# First, generate HMAC signature
python3 -c "
import hmac, hashlib, json
packet = {
    'device_id': 'ETH-SOIL-001',
    'region': 'Oromia',
    'sensor_type': 'soil_moisture',
    'value': 42.5,
    'location': 'Jimma Farm',
    'timestamp': 1715862000
}
secret = b'ENSA_ETHIOPIA_AGRI_SECRET_2024'
sig = hmac.new(secret, json.dumps(packet, sort_keys=True).encode(), hashlib.sha256).hexdigest()
print(sig)
"

# Send packet with signature
curl -X POST http://localhost:8000/packets/process \
  -H "Content-Type: application/json" \
  -d '{
    "device_id": "ETH-SOIL-001",
    "region": "Oromia",
    "sensor_type": "soil_moisture",
    "value": 42.5,
    "location": "Jimma Farm",
    "signature": "<generated-signature>"
  }'
```

### Analyze Network Packet

```bash
curl -X POST http://localhost:8000/packets/analyze-network \
  -H "Content-Type: application/json" \
  -d '{
    "src_ip": "192.168.1.100",
    "dst_ip": "10.50.1.1",
    "protocol": "TCP",
    "src_port": 54321,
    "dst_port": 22,
    "payload": "SSH-2.0-OpenSSH",
    "device_id": "ETH-GW-001"
  }'
```

### Get Compliance Report

```bash
curl http://localhost:8000/reports/compliance | jq .
```

### Get System Status

```bash
curl http://localhost:8000/status | jq .
```

### List All Devices

```bash
curl http://localhost:8000/devices | jq .
```

### Get Alerts

```bash
# All alerts
curl http://localhost:8000/reports/alerts | jq .

# Filter by threat level
curl http://localhost:8000/reports/alerts?threat_level=HIGH | jq .

# Filter by device
curl http://localhost:8000/reports/alerts?device_id=ETH-SOIL-001 | jq .
```

---

## Deployment Scenarios

### Scenario 1: Single Farm (Development)

**Setup**: Single Docker container on a Raspberry Pi or small Linux server

```bash
# Minimal docker-compose
docker-compose -f docker-compose.yml up -d
```

**Devices**: 5-10 IoT sensors  
**Expected Load**: Low (< 100 packets/sec)

### Scenario 2: Regional Hub (Production)

**Setup**: Multi-container deployment with load balancing

```bash
# Scale API servers
docker-compose up -d --scale ensa-api=3

# Add Nginx load balancer
docker-compose -f docker-compose.prod.yml up -d
```

**Devices**: 50-200 IoT sensors  
**Expected Load**: Medium (100-1000 packets/sec)

### Scenario 3: National Infrastructure (Enterprise)

**Setup**: Kubernetes cluster with distributed components

```bash
# Deploy to Kubernetes
kubectl apply -f k8s/

# Scale horizontally
kubectl scale deployment ensa-api --replicas=10
```

**Devices**: 1000+ IoT sensors  
**Expected Load**: High (1000+ packets/sec)

---

## Integration with External Systems

### MQTT Integration

Devices publish sensor data to MQTT topics:

```
ensa/devices/{device_id}/sensor/{sensor_type}
```

Example payload:

```json
{
  "device_id": "ETH-SOIL-001",
  "region": "Oromia",
  "sensor_type": "soil_moisture",
  "value": 42.5,
  "timestamp": 1715862000,
  "signature": "abc123..."
}
```

### Webhook Notifications

Configure webhooks for critical alerts:

```python
# In api.py
async def send_webhook(alert):
    webhook_url = os.environ.get("WEBHOOK_URL")
    if webhook_url:
        async with httpx.AsyncClient() as client:
            await client.post(webhook_url, json=alert)
```

### Database Export

Export data for analysis:

```bash
# Export alerts to CSV
docker-compose exec postgres psql -U ensa ensa_security -c \
  "COPY (SELECT * FROM alerts) TO STDOUT WITH CSV HEADER" > alerts.csv

# Export compliance history
docker-compose exec postgres psql -U ensa ensa_security -c \
  "COPY (SELECT * FROM compliance_scores) TO STDOUT WITH CSV HEADER" > compliance.csv
```

---

## Performance Tuning

### 1. API Optimization

```python
# Increase worker count for high-load scenarios
# In docker-compose.yml
command: uvicorn python.api:app --workers 8 --worker-class uvicorn.workers.UvicornWorker
```

### 2. Database Optimization

```sql
-- Add connection pooling
-- Use PgBouncer for connection management

-- Optimize slow queries
EXPLAIN ANALYZE SELECT * FROM alerts WHERE timestamp > NOW() - INTERVAL '1 day';

-- Create materialized views for reports
CREATE MATERIALIZED VIEW daily_alerts AS
SELECT DATE(timestamp) as date, threat_level, COUNT(*) as count
FROM alerts
GROUP BY DATE(timestamp), threat_level;
```

### 3. Caching Strategy

```python
# Cache compliance reports (5 minutes)
# Cache device lists (1 minute)
# Cache blocked IPs (30 seconds)
```

---

## Monitoring & Alerting

### Key Metrics to Monitor

| Metric | Threshold | Action |
|--------|-----------|--------|
| API Response Time | > 500ms | Scale up API servers |
| Database CPU | > 80% | Optimize queries |
| Memory Usage | > 85% | Increase container limits |
| Compliance Score | < 70 | Investigate security issues |
| Alert Rate | > 100/min | Check for attack |
| Device Offline | > 20% | Check network connectivity |

### Alert Configuration

```yaml
# prometheus-alerts.yml
- alert: HighAlertRate
  expr: rate(ensa_alerts_raised_total[5m]) > 10
  for: 5m
  annotations:
    summary: "High alert rate: {{ $value }} alerts/sec"
    
- alert: APILatency
  expr: histogram_quantile(0.95, ensa_api_request_duration_seconds) > 0.5
  for: 5m
  annotations:
    summary: "API latency high: {{ $value }}s"
```

---

## Troubleshooting

### Check Service Status

```bash
# View all containers
docker-compose ps

# Check specific service logs
docker-compose logs -f ensa-api

# Inspect container
docker-compose exec ensa-api bash
```

### Common Problems

**Problem**: API not responding

```bash
# Solution: Check if container is running
docker-compose restart ensa-api

# Check logs for errors
docker-compose logs ensa-api | tail -50
```

**Problem**: MQTT broker connection refused

```bash
# Solution: Verify MQTT container is running
docker-compose ps mqtt-broker

# Check MQTT logs
docker-compose logs mqtt-broker
```

**Problem**: Database disk full

```bash
# Solution: Clean old logs
docker-compose exec postgres psql -U ensa ensa_security -c \
  "DELETE FROM alerts WHERE timestamp < NOW() - INTERVAL '90 days';"

# Vacuum database
docker-compose exec postgres psql -U ensa ensa_security -c "VACUUM FULL;"
```

---

## Maintenance

### Regular Tasks

**Daily**:
- Monitor compliance score
- Check for offline devices
- Review critical alerts

**Weekly**:
- Backup database
- Rotate encryption keys
- Review access logs

**Monthly**:
- Update container images
- Clean up old data
- Performance review

### Backup Procedure

```bash
# Automated daily backup
0 2 * * * docker-compose exec -T postgres pg_dump -U ensa ensa_security | gzip > /backups/ensa_$(date +\%Y\%m\%d).sql.gz
```

---

## Advanced Features

### Custom Rules

Add custom NIDS rules:

```python
from nids import IDS_Rule, RuleAction

custom_rule = IDS_Rule(
    rule_id="CUSTOM-001",
    name="Block Suspicious MQTT",
    description="Block MQTT connections from unknown brokers",
    action=RuleAction.BLOCK,
    protocol="TCP",
    dst_port=1884,
    severity=3,
)
```

### Machine Learning Integration

Integrate ML for anomaly detection:

```python
from sklearn.ensemble import IsolationForest

model = IsolationForest(contamination=0.1)
anomalies = model.fit_predict(sensor_data)
```

### Real-Time Dashboards

Create custom Grafana dashboards:

```json
{
  "dashboard": {
    "title": "ENSA Real-Time Monitoring",
    "panels": [
      {
        "title": "Compliance Score",
        "targets": [{"expr": "ensa_compliance_score"}]
      },
      {
        "title": "Alert Rate",
        "targets": [{"expr": "rate(ensa_alerts_raised_total[5m])"}]
      }
    ]
  }
}
```

---

## Support

For issues, questions, or contributions:

- **GitHub Issues**: https://github.com/ethcocoder/Securing-Ethiopian-Agri-Tech/issues
- **Documentation**: See PRODUCTION_READY.md
- **API Docs**: http://localhost:8000/docs (when running)

---

## License

This project is part of the Ethiopian National Security Authority (ENSA) initiative.
