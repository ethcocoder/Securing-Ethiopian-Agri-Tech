# ENSA Platform — Production Features & Capabilities

**Version:** 1.0.0  
**Last Updated:** May 16, 2026

---

## Overview

The ENSA (Ethiopian National Security Authority) Agri-Tech IoT Security Platform is a comprehensive, production-ready cybersecurity solution designed to protect precision agriculture IoT networks. This document outlines all features and capabilities.

---

## Core Security Features

### 1. Packet Authentication (HMAC-SHA256)

- **Purpose**: Verify packet integrity and authenticity
- **Algorithm**: HMAC-SHA256 (RFC 2104)
- **Key Rotation**: Automatic every 24 hours
- **Status**: ✅ Implemented & Tested

**Use Cases**:
- Detect tampered sensor data
- Prevent spoofed device identities
- Ensure data integrity in transit

### 2. Replay Attack Prevention

- **Mechanism**: Sequence numbers + 30-second timestamp window
- **Detection**: Identifies duplicate or out-of-order packets
- **Response**: Automatic packet rejection and alerting
- **Status**: ✅ Implemented & Tested

**Use Cases**:
- Prevent replay of old sensor readings
- Detect network packet capture/replay attacks
- Maintain temporal consistency

### 3. Rate Limiting & DoS Detection

- **Threshold**: 100 packets/second per device (configurable)
- **Window**: Sliding 1-second window
- **Detection**: Identifies flooding attacks
- **Response**: Throttle packets and raise alerts
- **Status**: ✅ Implemented & Tested

**Use Cases**:
- Detect denial-of-service attacks
- Prevent network saturation
- Identify compromised devices

### 4. Range Validation

- **Scope**: Validates sensor readings against physical bounds
- **Sensors Covered**: Soil moisture, temperature, humidity, irrigation, weather
- **Detection**: Identifies impossible readings (e.g., 150% soil moisture)
- **Response**: Quarantine packets and alert SOC
- **Status**: ✅ Implemented & Tested

**Use Cases**:
- Detect data manipulation
- Identify sensor hardware failures
- Flag suspicious readings

### 5. Statistical Anomaly Detection

- **Algorithm**: Rolling z-score (window = 50 samples, threshold = 3σ)
- **Detection**: Identifies unusual sensor behavior
- **Response**: Flag for SOC review
- **Status**: ✅ Implemented & Tested

**Use Cases**:
- Detect environmental changes
- Identify sensor drift
- Flag potential attacks

### 6. Network Intrusion Detection System (NIDS)

- **Rules**: 8 ENSA-specific rules for agricultural IoT
- **Coverage**: SSH brute force, MQTT rogue brokers, port scans, CoAP amplification
- **Actions**: ALLOW, ALERT, BLOCK, LOG
- **Status**: ✅ Implemented & Tested

**ENSA Rules**:

| Rule ID | Threat | Action | Severity |
|---------|--------|--------|----------|
| ENSA-001 | SSH Brute Force | BLOCK | High |
| ENSA-002 | MQTT Rogue Broker | ALERT | High |
| ENSA-003 | Malformed MQTT (SQL Injection) | BLOCK | Critical |
| ENSA-004 | Port Scan | ALERT | Medium |
| ENSA-005 | Unauthorized External IP | ALERT | High |
| ENSA-006 | CoAP Amplification Attack | BLOCK | Critical |
| ENSA-007 | Default Credentials | BLOCK | Critical |
| ENSA-008 | Unsigned Firmware Update | BLOCK | Critical |

### 7. Data Encryption

- **Algorithm**: AES-256-GCM (authenticated encryption)
- **Key Exchange**: X25519 ECDH + HKDF-SHA256
- **Nonce**: 96-bit random per encryption
- **AAD**: Device ID binding
- **Status**: ✅ Implemented & Tested

**Use Cases**:
- Encrypt sensor data at rest
- Secure data in transit
- Prevent eavesdropping

### 8. Compliance Scoring

- **Calculation**: 100 - (critical_alerts × 5) - (offline_devices / total × 20)
- **Range**: 0-100
- **Threshold**: 80+ = Compliant, <70 = Emergency audit
- **Tracking**: Historical scores stored for trend analysis
- **Status**: ✅ Implemented & Tested

**Use Cases**:
- Monitor ENSA compliance
- Track security posture over time
- Trigger automated responses

---

## API Endpoints

### System Management

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/health` | GET | Check API health status |
| `/status` | GET | Get system status & statistics |

### Device Management

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/devices/register` | POST | Register new IoT device |
| `/devices` | GET | List all registered devices |
| `/devices/{device_id}` | GET | Get device details |

### Monitoring & Processing

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/packets/process` | POST | Process sensor packet |
| `/packets/analyze-network` | POST | Analyze network packet |

### Reporting & Analytics

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/reports/compliance` | GET | Generate compliance report |
| `/reports/alerts` | GET | Retrieve security alerts |
| `/reports/blocked-ips` | GET | Get blocked IP addresses |
| `/reports/summary` | GET | High-level system summary |

### Security & Encryption

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/crypto/issue-key` | POST | Issue device encryption key |
| `/crypto/rotate-key` | POST | Rotate device key |

---

## Database Features

### Persistent Storage

- **Primary**: SQLite (development), PostgreSQL (production)
- **Tables**: Devices, Alerts, Network Events, Compliance Scores, Encryption Keys
- **Indexes**: Optimized for query performance
- **Backup**: Automated daily snapshots

### Data Retention

- **Alerts**: 90 days (configurable)
- **Network Events**: 30 days (configurable)
- **Compliance Scores**: 1 year (configurable)
- **Encryption Keys**: Until expiration + 30 days

### Querying Capabilities

- Filter alerts by threat level, device, region, time range
- Export data to CSV/JSON
- Generate compliance reports
- Analyze threat trends

---

## Containerization & Deployment

### Docker Support

- **Multi-stage builds**: Optimized image size
- **Health checks**: Automatic container monitoring
- **Volume mounts**: Persistent data storage
- **Network isolation**: Secure inter-container communication

### Docker Compose Orchestration

- **Services**: API, MQTT, Prometheus, Grafana, PostgreSQL
- **Profiles**: Development, production, enterprise
- **Scaling**: Horizontal scaling support
- **Networking**: Custom bridge network

### Deployment Scenarios

| Scenario | Devices | Load | Infrastructure |
|----------|---------|------|-----------------|
| Single Farm | 5-10 | Low | Raspberry Pi / Small Server |
| Regional Hub | 50-200 | Medium | Multi-container Docker |
| National | 1000+ | High | Kubernetes Cluster |

---

## Monitoring & Observability

### Prometheus Metrics

- `ensa_packets_processed_total`: Total packets processed
- `ensa_alerts_raised_total`: Total alerts raised
- `ensa_devices_online`: Number of online devices
- `ensa_compliance_score`: Current compliance score
- `ensa_api_request_duration_seconds`: API response time
- `ensa_database_query_duration_seconds`: Database query time

### Grafana Dashboards

- **Real-time Monitoring**: Live device status and alerts
- **Compliance Trends**: Historical compliance scores
- **Threat Analysis**: Alert distribution by type and severity
- **Performance Metrics**: API latency and throughput

### Alert Rules

- High alert rate (>10 alerts/sec)
- Low compliance score (<70)
- Devices offline (>20%)
- API latency high (>500ms)
- Database CPU high (>80%)

---

## Integration Capabilities

### MQTT Integration

- **Topics**: `ensa/devices/{device_id}/sensor/{sensor_type}`
- **Protocol**: MQTT 3.1.1 / 5.0
- **TLS Support**: Yes (port 8883)
- **Authentication**: Username/password

### Webhook Notifications

- **Trigger**: Critical alerts
- **Payload**: Alert details in JSON format
- **Retry**: Automatic retry with exponential backoff

### External Database

- **Support**: PostgreSQL, MySQL, MariaDB
- **Connection Pooling**: PgBouncer
- **Replication**: Master-slave, multi-master

### API Integrations

- **Authentication**: JWT tokens (optional)
- **Rate Limiting**: Per-IP or per-token
- **CORS**: Configurable origins
- **Versioning**: API v1.0

---

## Security Hardening

### Authentication & Authorization

- ✅ HMAC-SHA256 packet authentication
- ✅ JWT token support (optional)
- ✅ Role-based access control (RBAC) ready
- ✅ API key management

### Encryption

- ✅ AES-256-GCM data encryption
- ✅ TLS/SSL for MQTT and API
- ✅ X25519 ECDH key exchange
- ✅ Automatic key rotation

### Network Security

- ✅ Firewall rules (UFW)
- ✅ IP whitelisting
- ✅ DDoS protection (rate limiting)
- ✅ Network segmentation

### Data Protection

- ✅ Database encryption (pgcrypto)
- ✅ Encrypted backups
- ✅ Secure key storage
- ✅ Audit logging

---

## Scalability Features

### Horizontal Scaling

- **API Servers**: Scale up to N instances behind load balancer
- **Database**: Master-slave replication
- **MQTT Brokers**: Cluster mode
- **Cache Layer**: Redis support

### Performance Optimization

- **Connection Pooling**: Reduce database overhead
- **Caching**: Redis for frequently accessed data
- **Query Optimization**: Indexed tables and materialized views
- **Batch Processing**: Process multiple packets efficiently

### Load Balancing

- **Nginx**: Reverse proxy with load balancing
- **Docker Swarm**: Native Docker orchestration
- **Kubernetes**: Enterprise-grade orchestration

---

## Disaster Recovery

### Backup & Restore

- **Frequency**: Daily automated backups
- **Storage**: Local + S3 (configurable)
- **Retention**: 30-90 days (configurable)
- **Recovery Time**: <5 minutes

### High Availability

- **Redundancy**: Multi-node deployments
- **Failover**: Automatic failover to replica
- **Data Consistency**: ACID compliance
- **Uptime**: 99.9% SLA

### Disaster Scenarios

- **Database Failure**: Automatic failover to replica
- **Network Partition**: Graceful degradation
- **Data Corruption**: Restore from backup
- **Complete Outage**: Full infrastructure rebuild

---

## Regional Coverage

### Supported Ethiopian Regions

1. Addis Ababa
2. Oromia
3. Amhara
4. SNNPR (Southern Nations, Nationalities, and Peoples' Region)
5. Tigray
6. Afar
7. Somali
8. Benishangul-Gumuz
9. Gambela
10. Harari
11. Dire Dawa

### Regional Customization

- Region-specific compliance rules
- Local language support (Amharic, Oromo)
- Regional alert routing
- Zone-based device grouping

---

## Advanced Features

### Machine Learning Ready

- **Anomaly Detection**: Extensible for ML models
- **Predictive Alerting**: Forecast potential issues
- **Pattern Recognition**: Identify attack signatures
- **Behavioral Analysis**: Device fingerprinting

### Custom Rules Engine

- **Rule Creation**: Define custom NIDS rules
- **Rule Management**: Enable/disable rules dynamically
- **Rule Testing**: Sandbox environment
- **Rule Versioning**: Track rule changes

### Real-Time Analytics

- **Stream Processing**: Process packets in real-time
- **Aggregations**: Time-series data aggregation
- **Correlations**: Cross-device alert correlation
- **Trending**: Identify emerging threats

---

## Compliance & Standards

### Security Standards

- ✅ HMAC-SHA256 (RFC 2104)
- ✅ AES-256-GCM (NIST approved)
- ✅ X25519 ECDH (RFC 7748)
- ✅ HKDF-SHA256 (RFC 5869)

### Best Practices

- ✅ Defense in depth
- ✅ Least privilege access
- ✅ Secure by default
- ✅ Fail securely

### Documentation

- ✅ API documentation (OpenAPI/Swagger)
- ✅ Deployment guides
- ✅ Security hardening guide
- ✅ Troubleshooting guide

---

## Support & Maintenance

### Regular Updates

- **Security patches**: Within 24 hours
- **Feature releases**: Quarterly
- **Bug fixes**: As needed
- **Dependency updates**: Monthly

### Community Support

- **GitHub Issues**: Report bugs and request features
- **Documentation**: Comprehensive guides
- **Examples**: Real-world deployment scenarios
- **Community Forum**: (Coming soon)

---

## Roadmap

### Planned Features (Q3 2026)

- Machine learning-based anomaly detection
- Mobile app for alerts and monitoring
- Advanced threat intelligence integration
- Multi-tenancy support

### Future Enhancements (Q4 2026+)

- Blockchain-based audit trail
- Decentralized key management
- AI-powered incident response
- Autonomous security operations

---

## Conclusion

The ENSA Platform provides a comprehensive, production-ready solution for securing agricultural IoT networks across Ethiopia. With its multi-layered security architecture, extensive monitoring capabilities, and flexible deployment options, it can scale from individual farms to national infrastructure while maintaining the highest security standards.

For more information, visit the [GitHub repository](https://github.com/ethcocoder/Securing-Ethiopian-Agri-Tech).
