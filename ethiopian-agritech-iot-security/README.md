# 🌾 Ethiopian Agri-Tech IoT Security Platform
### ENSA — Ethiopian National Security Authority
### Cybersecurity Project | Version 1.0.0

---

## Overview

A full-stack IoT cybersecurity platform designed to protect **Ethiopian agricultural sensor networks** from cyber threats. Built with **Python** (monitoring, analytics, SOC dashboard) and **C++** (embedded gateway processor), this project addresses real-world threats faced by precision farming infrastructure across Ethiopian regions.

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│              ETHIOPIAN FARM IoT NETWORK                 │
│  Soil Sensors · Temperature · Irrigation · Drones       │
└────────────────────────┬────────────────────────────────┘
                         │  MQTT / CoAP (TLS)
                         ▼
┌─────────────────────────────────────────────────────────┐
│            C++ EMBEDDED GATEWAY PROCESSOR               │
│  • HMAC-SHA256 Authentication                           │
│  • Replay Attack Detection (sequence numbers)           │
│  • Hardware-level Rate Limiting                         │
│  • Range Validation                                     │
└────────────────────────┬────────────────────────────────┘
                         │  Authenticated Packets
                         ▼
┌─────────────────────────────────────────────────────────┐
│            PYTHON SECURITY MONITOR (ENSA SOC)           │
│  • Statistical Anomaly Detection                        │
│  • Network Intrusion Detection (NIDS)                   │
│  • AES-256-GCM Data Encryption                          │
│  • SOC Dashboard & ENSA Compliance Reporting            │
└─────────────────────────────────────────────────────────┘
```

---

## Project Structure

```
ethiopian-agritech-iot-security/
├── python/
│   ├── main.py                     ← Python entry point
│   ├── requirements.txt
│   └── src/
│       ├── iot_security_monitor.py ← Core security pipeline
│       ├── encryption.py           ← AES-256-GCM + X25519 key exchange
│       ├── nids.py                 ← Network Intrusion Detection System
│       └── soc_dashboard.py       ← SOC dashboard & ENSA reporting
│
├── cpp/
│   ├── Makefile
│   ├── include/
│   │   ├── iot_packet.hpp          ← Data structures & enums
│   │   └── hmac_auth.hpp           ← HMAC-SHA256 (no OpenSSL dependency)
│   └── src/
│       └── gateway_security.cpp   ← Embedded gateway processor
│
├── configs/
│   └── settings.yaml              ← Project configuration
│
├── data/
│   └── logs/                      ← Runtime logs & ENSA reports
│
└── README.md
```

---

## Security Features

| Feature | Layer | Method |
|---------|-------|--------|
| Packet Authentication | C++ Gateway | HMAC-SHA256 (RFC 2104) |
| Replay Attack Prevention | C++ Gateway | Sequence numbers + timestamp window |
| Rate Limiting / DoS Detection | Both | Sliding-window counter |
| Data Encryption | Python | AES-256-GCM (authenticated) |
| Key Exchange | Python | X25519 ECDH + HKDF-SHA256 |
| Anomaly Detection | Python | Rolling z-score (statistical) |
| Range Validation | Both | Sensor-specific physical bounds |
| Network Intrusion Detection | Python | Rule-based NIDS engine |
| SOC Alerting & Reporting | Python | ENSA compliance score + recommendations |

---

## Quick Start

### Python Layer

```bash
cd python

# Install dependencies
pip install -r requirements.txt

# Run full pipeline demo
python main.py --mode all

# Run individual modules
python main.py --mode monitor    # IoT security monitor
python main.py --mode nids       # Network intrusion detection
python main.py --mode dashboard  # SOC dashboard
```

### C++ Gateway Layer

```bash
cd cpp

# Build
make

# Build and run demo
make run

# Clean
make clean
```

**Requirements:** GCC/G++ with C++17 support. No external libraries needed.

---

## Threat Model — Ethiopian Agri-Tech Context

| Threat | Attack Vector | Countermeasure |
|--------|--------------|----------------|
| Sensor data spoofing | Fake IoT devices | HMAC-SHA256 authentication |
| Replay attacks | Captured packets replayed | Sequence numbers + timestamps |
| DoS / Flooding | Packet storm to gateway | Rate limiter (10 pkt/s per device) |
| Man-in-the-Middle | Network interception | AES-256-GCM + TLS |
| Default credentials | Unpatched IoT firmware | NIDS rule ENSA-007 |
| Rogue MQTT broker | Unauthorized broker on port 1884 | NIDS rule ENSA-002 |
| Firmware injection | Unsigned OTA updates | NIDS rule ENSA-008 |
| Statistical manipulation | Gradually shifting sensor values | Anomaly detection (z-score) |

---

## Covered Ethiopian Regions

- Addis Ababa · Oromia · Amhara · SNNPR · Tigray
- Afar · Somali · Benishangul-Gumuz · Gambela · Harari · Dire Dawa

---

## ENSA Compliance

The platform generates compliance reports scored from 0–100 based on:
- Active device health
- Alert frequency and severity
- Key rotation adherence
- Coverage across regions

Logs are saved to `data/logs/` and can be exported as JSON for ENSA SOC review.

---

## Authors

**ENSA Cybersecurity Team**
Ethiopian National Security Authority — AgriTech IoT Division
