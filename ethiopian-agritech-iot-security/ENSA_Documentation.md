# Ethiopian Agri-Tech IoT Security Platform
## ENSA — Ethiopian National Security Authority
### Official Technical Documentation | Version 1.0.0

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [System Architecture](#2-system-architecture)
3. [Security Features](#3-security-features)
4. [Project Structure](#4-project-structure)
5. [Python Layer — Modules](#5-python-layer--modules)
   - 5.1 [iot_security_monitor.py](#51-iot_security_monitorpy)
   - 5.2 [encryption.py](#52-encryptionpy)
   - 5.3 [nids.py](#53-nidspy)
   - 5.4 [soc_dashboard.py](#54-soc_dashboardpy)
   - 5.5 [main.py](#55-mainpy)
6. [C++ Layer — Modules](#6-c-layer--modules)
   - 6.1 [iot_packet.hpp](#61-iot_packethpp)
   - 6.2 [hmac_auth.hpp](#62-hmac_authhpp)
   - 6.3 [gateway_security.cpp](#63-gateway_securitycpp)
7. [Threat Model](#7-threat-model)
8. [Installation & Usage](#8-installation--usage)
9. [Configuration Reference](#9-configuration-reference)
10. [ENSA Compliance Scoring](#10-ensa-compliance-scoring)
11. [Ethiopian Region Coverage](#11-ethiopian-region-coverage)
12. [Glossary](#12-glossary)

---

## 1. Project Overview

The **Ethiopian Agri-Tech IoT Security Platform** is a cybersecurity system built for the Ethiopian National Security Authority (ENSA) to protect precision agriculture IoT networks deployed across Ethiopian farming regions.

Modern Ethiopian farms increasingly rely on connected sensors — soil moisture monitors, temperature gauges, irrigation controllers, weather stations, and livestock trackers. These devices communicate over wireless networks and are vulnerable to cyberattacks including data spoofing, replay attacks, denial-of-service flooding, and network intrusion.

This platform provides a **two-layer security architecture**:

- **C++ Gateway Layer** — runs on embedded hardware at the farm site, authenticating and filtering packets in real time before they enter the network.
- **Python Security Layer** — runs at the ENSA Security Operations Center (SOC), performing deep analytics, anomaly detection, encryption management, and compliance reporting.

### Goals

- Protect IoT sensor data from tampering and spoofing
- Detect and block network attacks at the gateway level
- Monitor statistical anomalies in sensor readings
- Provide ENSA with compliance reports and actionable alerts
- Cover all 11 Ethiopian administrative regions

---

## 2. System Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                 ETHIOPIAN FARM IoT NETWORK                   │
│   Soil Sensors · Temperature · Irrigation · Weather · GPS    │
└──────────────────────────┬───────────────────────────────────┘
                           │  Raw packets (MQTT / CoAP)
                           ▼
┌──────────────────────────────────────────────────────────────┐
│             C++ EMBEDDED GATEWAY PROCESSOR                   │
│  Deployed on: Raspberry Pi / Industrial Linux Gateway        │
│                                                              │
│  [1] HMAC-SHA256 Authentication                              │
│  [2] Replay Attack Detection (sequence + timestamp)          │
│  [3] Per-Device Rate Limiting (10 pkt/s)                     │
│  [4] Physical Range Validation                               │
└──────────────────────────┬───────────────────────────────────┘
                           │  Authenticated & filtered packets
                           ▼
┌──────────────────────────────────────────────────────────────┐
│           PYTHON SECURITY MONITOR — ENSA SOC                 │
│                                                              │
│  [5] AES-256-GCM Data Encryption (in transit + at rest)      │
│  [6] Statistical Anomaly Detection (z-score rolling window)  │
│  [7] Network Intrusion Detection (8-rule NIDS engine)        │
│  [8] SOC Dashboard + ENSA Compliance Reporting               │
└──────────────────────────────────────────────────────────────┘
```

### Communication Protocols

| Protocol | Port | Use Case |
|----------|------|----------|
| MQTT (TLS) | 8883 | Primary sensor data channel |
| MQTT (plain) | 1883 | Internal gateway bus |
| CoAP | 5683 (UDP) | Constrained sensors |
| HTTPS | 443 | ENSA SOC API |

---

## 3. Security Features

| Feature | Layer | Algorithm / Method |
|---------|-------|--------------------|
| Packet Authentication | C++ Gateway | HMAC-SHA256 (RFC 2104) |
| Replay Attack Prevention | C++ Gateway | Sequence numbers + 30-second timestamp window |
| Rate Limiting / DoS Detection | Both | Sliding-window counter (10 pkt/s per device) |
| Data Encryption | Python | AES-256-GCM (authenticated encryption) |
| Key Exchange | Python | X25519 ECDH + HKDF-SHA256 |
| Key Rotation | Python | Automatic every 24 hours |
| Anomaly Detection | Python | Rolling z-score (window = 50 samples, threshold = 3σ) |
| Range Validation | Both | Sensor-specific physical bounds checking |
| Network Intrusion Detection | Python | Rule-based NIDS (8 ENSA rules) |
| SOC Alerting | Python | 5-level threat classification + recommendations |
| Compliance Scoring | Python | 0–100 ENSA compliance score |

---

## 4. Project Structure

```
ethiopian-agritech-iot-security/
│
├── README.md                          ← Quick start guide
│
├── python/
│   ├── main.py                        ← CLI entry point
│   ├── requirements.txt               ← Python dependencies
│   └── src/
│       ├── iot_security_monitor.py    ← Core security pipeline
│       ├── encryption.py              ← AES-256-GCM + X25519
│       ├── nids.py                    ← Intrusion detection engine
│       └── soc_dashboard.py           ← SOC dashboard & reporting
│
├── cpp/
│   ├── Makefile                       ← Build system
│   ├── include/
│   │   ├── iot_packet.hpp             ← Data structures & enums
│   │   └── hmac_auth.hpp              ← HMAC-SHA256 implementation
│   └── src/
│       └── gateway_security.cpp       ← Gateway processor (main)
│
├── configs/
│   └── settings.yaml                  ← Project configuration
│
└── data/
    └── logs/                          ← Runtime logs & JSON reports
```

---

## 5. Python Layer — Modules

### 5.1 `iot_security_monitor.py`

**Purpose:** The central ENSA monitoring engine. Processes incoming sensor packets through a 4-stage security pipeline.

#### Key Classes

**`IoTSecurityMonitor`**
The main pipeline controller. Instantiate once and call `process_packet()` for each incoming packet.

```python
monitor = IoTSecurityMonitor()
result = monitor.process_packet(packet_dict)
# result: {"status": "OK" | "REJECTED" | "THROTTLED" | "QUARANTINED" | "ANOMALY", ...}
```

**`PacketAuthenticator`**
Signs and verifies HMAC-SHA256 signatures on sensor packets using the ENSA master key.

```python
auth = PacketAuthenticator()
signature = auth.sign_packet(packet_data)      # Returns hex string
is_valid  = auth.verify_packet(packet_data, signature)  # Returns bool
```

**`DeviceRateLimiter`**
Sliding-window rate limiter. Tracks packet frequency per device and blocks if the rate exceeds `MAX_PACKET_RATE` (default: 100 pkt/s).

**`AnomalyDetector`**
Maintains a rolling window of recent sensor values per device. Computes z-scores and flags readings that deviate more than `ANOMALY_THRESHOLD` (default: 3.0) standard deviations from the rolling mean.

**`SensorRangeValidator`**
Validates sensor readings against known physical bounds. For example, a soil moisture reading of 999% is physically impossible and indicates data manipulation.

| Sensor Type | Valid Range |
|------------|-------------|
| Soil Moisture | 0 – 100 % |
| Temperature | -10 – 60 °C |
| Humidity | 0 – 100 % |
| Irrigation Valve | 0 or 1 (binary) |
| Weather Station | -50 – 75 °C |

**`AlertManager`**
Generates structured `SecurityAlert` objects, queues them for the SOC, and logs to file. Five threat levels: `NONE`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.

#### Pipeline Flow

```
Incoming Packet
      │
      ▼
[1] HMAC Verification ──── FAIL ──→ REJECTED (HIGH alert)
      │ PASS
      ▼
[2] Rate Limiting ─────── FAIL ──→ THROTTLED (HIGH alert)
      │ PASS
      ▼
[3] Range Validation ──── FAIL ──→ QUARANTINED (MEDIUM alert)
      │ PASS
      ▼
[4] Anomaly Detection ─── FLAG ──→ ANOMALY (MEDIUM alert)
      │ CLEAN
      ▼
    OK — Packet accepted into data pipeline
```

---

### 5.2 `encryption.py`

**Purpose:** Provides AES-256-GCM authenticated encryption for sensor data, X25519 ECDH key exchange for device onboarding, and automated key rotation management.

**Dependency:** `pip install cryptography`

#### Key Classes

**`AESGCMEncryptor`**
Encrypts and decrypts sensor payloads using AES-256-GCM. Each encryption call generates a fresh 96-bit random nonce. The device ID is used as Additional Authenticated Data (AAD) to bind ciphertext to a specific device and prevent cross-device replay.

```python
enc = AESGCMEncryptor()                         # Auto-generates 256-bit key
payload = enc.encrypt(json_string, "ETH-SOIL-001")  # Returns EncryptedPayload
original = enc.decrypt(payload)                  # Returns original string
```

**`X25519KeyExchange`**
Implements Curve25519 Diffie-Hellman key exchange for secure session establishment between a new sensor device and the ENSA gateway. Uses HKDF-SHA256 to derive the final 256-bit AES session key.

```python
gateway = X25519KeyExchange()
device  = X25519KeyExchange()

# Gateway sends its public key to device, device sends its back
shared_key = gateway.derive_shared_key(device.get_public_key_b64())
# Both sides now have the same 256-bit key — no key ever transmitted
```

**`KeyRotationManager`**
Issues and tracks per-device AES-256 session keys. Automatically flags keys older than 24 hours for rotation.

```python
mgr = KeyRotationManager()
key = mgr.issue_key("ETH-SOIL-001")
if mgr.needs_rotation("ETH-SOIL-001"):
    key = mgr.rotate_key("ETH-SOIL-001")
```

---

### 5.3 `nids.py`

**Purpose:** A rule-based Network Intrusion Detection System (NIDS) that analyzes network packets for known attack patterns relevant to Ethiopian agricultural IoT deployments.

#### ENSA Rule Set

| Rule ID | Threat | Action | Severity |
|---------|--------|--------|----------|
| ENSA-001 | SSH Brute Force (port 22) | BLOCK | High |
| ENSA-002 | MQTT Rogue Broker (port 1884) | ALERT | High |
| ENSA-003 | Malformed MQTT CONNECT with SQL/script injection | BLOCK | Critical |
| ENSA-004 | Port Scan (>15 ports in 5 seconds) | ALERT | Medium |
| ENSA-005 | Unauthorized External IP Communication | ALERT | High |
| ENSA-006 | CoAP Amplification Attack (UDP 5683) | BLOCK | Critical |
| ENSA-007 | Default Credentials in Payload | BLOCK | Critical |
| ENSA-008 | Unsigned Firmware Update over HTTP | BLOCK | Critical |

#### Key Classes

**`ENSA_NIDS`**
The main detection engine. Accepts `NetworkPacket` objects and evaluates them against all loaded rules.

```python
nids = ENSA_NIDS()
alerts = nids.analyze(packet)     # Returns list of IDS_Alert
blocked = nids.get_blocked_ips()  # Returns set of blocked IP addresses
summary = nids.summary()          # Returns dict with counts
```

**`IDS_Rule`**
Defines a detection rule. Rules can match on protocol, source/destination IP (CIDR), port numbers, and payload regular expressions.

**`NetworkPacket`**
Represents a network packet with source/destination IP, protocol, ports, and payload.

---

### 5.4 `soc_dashboard.py`

**Purpose:** Aggregates device health, security events, and threat intelligence into a Security Operations Center dashboard. Generates ENSA compliance reports.

#### Key Classes

**`SOCDashboard`**
Manages the device registry, event log, and report generation.

```python
dash = SOCDashboard()
dash.register_device("ETH-SOIL-001", "Oromia", "soil_moisture")
dash.update_device("ETH-SOIL-001", value=42.5)
dash.log_event({"device_id": "ETH-SOIL-001", "threat_level": "HIGH", ...})
dash.print_dashboard()             # CLI output
dash.export_json("data/logs/report.json")
```

**`ENSAReport`** (dataclass)
Contains the full compliance report including device counts, alert summaries, regional coverage, top threats, and actionable recommendations.

#### Compliance Score Calculation

```
Score = 100
      - (critical_and_high_alerts × 5)
      - (offline_devices / total_devices × 20)

Capped at 0 minimum.
```

A score above 80 is considered compliant. Below 70 triggers an emergency audit recommendation.

---

### 5.5 `main.py`

**Purpose:** CLI entry point for running any or all security modules.

```bash
python main.py --mode monitor     # IoT security monitor demo
python main.py --mode nids        # NIDS demo
python main.py --mode dashboard   # SOC dashboard demo
python main.py --mode all         # Full pipeline (default)
```

---

## 6. C++ Layer — Modules

### 6.1 `iot_packet.hpp`

**Purpose:** Defines all core data structures used by the embedded gateway.

#### Key Types

**`IoTPacket`** (struct, 173 bytes serialized)

| Field | Type | Description |
|-------|------|-------------|
| `device_id` | char[32] | Unique device identifier (e.g., `ETH-SOIL-001`) |
| `region` | char[32] | Ethiopian administrative region |
| `location` | char[64] | Farm / site description |
| `sensor_type` | SensorType (uint8) | Sensor category enum |
| `value` | float | Sensor reading |
| `timestamp_ms` | uint64 | Unix timestamp in milliseconds |
| `sequence_number` | uint32 | Monotonic counter for replay detection |
| `hmac_sha256` | uint8[32] | HMAC-SHA256 signature over all other fields |
| `flags` | uint8 | Bit flags (encrypted, compressed, etc.) |

**`SensorType`** (enum class, uint8)
Values: `SOIL_MOISTURE`, `TEMPERATURE`, `HUMIDITY`, `IRRIGATION_VALVE`, `WEATHER_STATION`, `PESTICIDE_DRONE`, `LIVESTOCK_TRACKER`, `UNKNOWN`

**`ThreatLevel`** (enum class, uint8)
Values: `NONE (0)`, `LOW (1)`, `MEDIUM (2)`, `HIGH (3)`, `CRITICAL (4)`

**`SecurityAlert`** (struct)
Generated when a packet fails any security check. Contains device ID, threat level, description, action taken, and timestamp.

---

### 6.2 `hmac_auth.hpp`

**Purpose:** Self-contained HMAC-SHA256 implementation. No external dependencies (no OpenSSL required). Suitable for embedded Linux gateways with minimal system libraries.

#### `SHA256` class
A software SHA-256 implementation following FIPS 180-4. Supports incremental `update()` calls and a final `finalize()` to produce the 32-byte digest.

```cpp
uint8_t digest[32];
SHA256::hash(data, len, digest);  // Static one-shot API
```

#### `HMAC_SHA256` class
RFC 2104 HMAC using the SHA256 class above. The `verify()` method uses **constant-time comparison** to prevent timing side-channel attacks.

```cpp
uint8_t mac[32];
HMAC_SHA256::compute(key, key_len, data, data_len, mac);
bool valid = HMAC_SHA256::verify(received_mac, computed_mac);  // Timing-safe
```

---

### 6.3 `gateway_security.cpp`

**Purpose:** The main embedded gateway security processor. Processes every incoming IoT packet through 4 security checks and logs all events to an in-memory buffer.

#### Processing Pipeline

```
process_packet(IoTPacket)
      │
      ├─[1] auth_check()    — HMAC-SHA256 verification
      │       └─ FAIL → log HIGH alert, return AUTH_FAIL
      │
      ├─[2] rate_check()    — Sliding window 10 pkt/s per device
      │       └─ FAIL → log HIGH alert, return RATE_LIMITED
      │
      ├─[3] replay_check()  — Sequence number + timestamp freshness
      │       └─ FAIL → log HIGH alert, return REPLAY
      │
      └─[4] range_check()   — Physical sensor bounds
              └─ FAIL → log MEDIUM alert, return OUT_OF_RANGE
              └─ PASS → log NONE, return OK
```

#### Key Functions

| Function | Description |
|----------|-------------|
| `process_packet()` | Main entry — runs the 4-stage pipeline |
| `auth_check()` | Recomputes HMAC and does constant-time comparison |
| `rate_check()` | Sliding-window rate limiter per device |
| `replay_check()` | Validates sequence number monotonicity and timestamp freshness (30-second window) |
| `range_check()` | Validates sensor value against physical bounds |
| `make_test_packet()` | Helper for tests — builds a valid signed packet |
| `log_event()` | Writes to the in-memory security event log |
| `print_summary()` | Prints a final statistics summary to stdout |

#### Build & Run

```bash
cd cpp
make        # Compile with g++ -std=c++17
make run    # Compile and execute demo
make clean  # Remove build artifacts
```

**Requirements:** GCC/G++ with C++17. No external libraries.

---

## 7. Threat Model

| Threat | Description | Attack Vector | Countermeasure |
|--------|-------------|--------------|----------------|
| Sensor data spoofing | Attacker injects fake sensor readings | Rogue device on network | HMAC-SHA256 authentication |
| Replay attack | Captured valid packet replayed later | Network sniffing | Sequence numbers + 30s timestamp window |
| DoS / Packet flooding | Overwhelm gateway with packets | Compromised device or external | Rate limiter (10 pkt/s per device) |
| Man-in-the-middle | Intercept and modify data in transit | Rogue access point | AES-256-GCM + TLS |
| Default credentials | Attacker exploits factory defaults | Unpatched device | NIDS rule ENSA-007 blocks attempt |
| Rogue MQTT broker | Unauthorized broker captures all traffic | Internal network | NIDS rule ENSA-002 alerts on port 1884 |
| Unsigned firmware OTA | Malicious firmware pushed to device | HTTP update endpoint | NIDS rule ENSA-008 blocks request |
| Statistical manipulation | Gradually shift readings to hide attack | Compromised sensor firmware | Anomaly detection (z-score > 3σ) |
| CoAP amplification | Use CoAP to amplify DDoS traffic | Open UDP 5683 | NIDS rule ENSA-006 blocks amplified responses |
| SSH brute force | Attack gateway management interface | Internet-facing gateway | NIDS rule ENSA-001 blocks after detection |

---

## 8. Installation & Usage

### Prerequisites

| Component | Requirement |
|-----------|-------------|
| Python | 3.9 or higher |
| cryptography (pip) | 41.0.0 or higher |
| GCC / G++ | C++17 support |
| OS (Python layer) | Linux / macOS / Windows |
| OS (C++ layer) | Linux (Ubuntu 20.04+ recommended) |

### Python Layer Setup

```bash
# Navigate to Python directory
cd python

# Install dependencies
pip install -r requirements.txt

# Run full pipeline demo
python main.py --mode all

# Run individual modules
python main.py --mode monitor
python main.py --mode nids
python main.py --mode dashboard
```

### C++ Layer Setup

```bash
# Navigate to C++ directory
cd cpp

# Build the gateway processor
make

# Run the demo
make run

# Clean build artifacts
make clean
```

### Expected Output — Python

```
[MONITOR] Running IoT Security Monitor pipeline demo...
  ETH-SOIL-001: OK
  ETH-TEMP-002: OK

[NIDS] Running Network Intrusion Detection demo...
  10.50.1.1:22 → 1 alert(s)

[DASHBOARD] ENSA SOC Dashboard...
  Devices     : 2/2 ONLINE
  Total Alerts: 1
  Compliance  : 95.0 / 100
```

### Expected Output — C++

```
[TEST 1] Valid packets from Ethiopian farm sensors:
  ETH-SOIL-001         → ACCEPTED
  ETH-TEMP-002         → ACCEPTED

[TEST 2] Tampered HMAC packet:
  Tampered packet → BLOCKED (auth fail)

[TEST 3] Out-of-range temperature (999°C):
  OOR packet → QUARANTINED (range fail)
```

---

## 9. Configuration Reference

File: `configs/settings.yaml`

| Key | Default | Description |
|-----|---------|-------------|
| `monitor.max_packet_rate_pps` | 100 | Per-device packet rate limit |
| `monitor.anomaly_window_size` | 50 | Rolling window size for z-score |
| `monitor.anomaly_threshold_z` | 3.0 | Z-score threshold for anomaly alert |
| `monitor.replay_window_ms` | 30000 | Timestamp freshness window (ms) |
| `encryption.algorithm` | AES-256-GCM | Encryption cipher |
| `encryption.key_rotation_hours` | 24 | Hours before key rotation required |
| `network.allowed_cidr` | 10.50.0.0/16 | ENSA-assigned IoT subnet |
| `network.mqtt_port` | 1883 | Standard MQTT port |
| `network.gateway_port` | 8883 | TLS MQTT port |
| `logging.level` | INFO | Log verbosity (DEBUG / INFO / WARNING / ERROR) |
| `logging.log_dir` | data/logs | Directory for log files |
| `logging.retain_days` | 30 | Log retention period |

---

## 10. ENSA Compliance Scoring

The SOC Dashboard generates a compliance score from 0 to 100 for each reporting period.

### Scoring Formula

```
Score = 100
      − (number of HIGH + CRITICAL alerts × 5)
      − (offline devices / total devices × 20)

Minimum score: 0
```

### Score Interpretation

| Score | Status | Action |
|-------|--------|--------|
| 90–100 | Compliant | Routine monitoring |
| 75–89 | Acceptable | Review flagged alerts |
| 60–74 | Needs Attention | Investigate anomalies; check device health |
| Below 60 | Non-Compliant | Emergency audit required |

### Report Contents

Each ENSA report includes:
- Report ID and generation timestamp
- Total devices and online count
- Alert counts by threat level
- Regions covered
- Top threat categories
- Recommended remediation actions

---

## 11. Ethiopian Region Coverage

The platform is designed to operate across all 11 Ethiopian administrative regions and city administrations:

| Code | Region | Primary Agricultural Use |
|------|--------|--------------------------|
| 0x01 | Addis Ababa | Urban greenhouse monitoring |
| 0x02 | Oromia | Coffee, maize, livestock |
| 0x03 | Amhara | Wheat, teff, barley |
| 0x04 | SNNPR | Enset, coffee, vegetables |
| 0x05 | Tigray | Sorghum, millet irrigation |
| 0x06 | Afar | Livestock tracking, pastoralism |
| 0x07 | Somali | Pastoralist monitoring |
| 0x08 | Benishangul-Gumuz | Sesame, cotton |
| 0x09 | Gambela | Rice, fisheries |
| 0x0A | Harari | Khat, vegetable gardens |
| 0x0B | Dire Dawa | Drought monitoring |

---

## 12. Glossary

| Term | Definition |
|------|------------|
| **ENSA** | Ethiopian National Security Authority |
| **IoT** | Internet of Things — network-connected physical devices |
| **HMAC** | Hash-based Message Authentication Code — cryptographic signature method |
| **SHA-256** | Secure Hash Algorithm 256-bit — cryptographic hash function |
| **AES-256-GCM** | Advanced Encryption Standard, 256-bit key, Galois/Counter Mode (authenticated encryption) |
| **ECDH** | Elliptic Curve Diffie-Hellman — key exchange protocol |
| **X25519** | Curve25519-based ECDH — fast, secure key exchange for modern systems |
| **HKDF** | HMAC-based Key Derivation Function — derives cryptographic keys from shared secrets |
| **NIDS** | Network Intrusion Detection System — monitors network traffic for attack patterns |
| **DoS** | Denial of Service — attack that overwhelms a system with traffic |
| **MQTT** | Message Queuing Telemetry Transport — lightweight IoT messaging protocol |
| **CoAP** | Constrained Application Protocol — IoT protocol for very small devices |
| **SOC** | Security Operations Center — team and tools for monitoring security events |
| **AAD** | Additional Authenticated Data — data included in authentication but not encrypted |
| **Z-Score** | Statistical measure of how many standard deviations a value is from the mean |
| **OTA** | Over-the-Air — remote firmware or software update to a device |
| **TLS** | Transport Layer Security — encryption protocol for network communications |
| **HSM** | Hardware Security Module — dedicated hardware for storing cryptographic keys |

---

*ENSA Ethiopian Agri-Tech IoT Security Platform — Documentation v1.0.0*
*Ethiopian National Security Authority — AgriTech IoT Division*
