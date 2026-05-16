"""
====================================================================
ETHIOPIAN AGRI-TECH IoT SECURITY MONITOR
ENSA Cybersecurity Project — Ethiopian National Security Authority
====================================================================
Module: IoT Security Monitor
Author: ENSA Cyber Team
Version: 1.0.0
Description: Real-time monitoring, anomaly detection, and alerting
             for Ethiopian agricultural IoT sensor networks.
====================================================================
"""

import socket
import struct
import hashlib
import hmac
import json
import logging
import time
import threading
import queue
import os
import sys
from datetime import datetime
from typing import Optional, Dict, List, Any
from dataclasses import dataclass, asdict
from enum import Enum

# ─── Logging Setup ────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    handlers=[
        logging.FileHandler("data/logs/iot_monitor.log"),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger("ENSA.IoTMonitor")


# ─── Enums & Constants ────────────────────────────────────────────
class ThreatLevel(Enum):
    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class SensorType(Enum):
    SOIL_MOISTURE = "soil_moisture"
    TEMPERATURE = "temperature"
    HUMIDITY = "humidity"
    IRRIGATION_VALVE = "irrigation_valve"
    WEATHER_STATION = "weather_station"
    PESTICIDE_DRONE = "pesticide_drone"
    LIVESTOCK_TRACKER = "livestock_tracker"


VALID_SENSOR_RANGES = {
    SensorType.SOIL_MOISTURE:    (0.0, 100.0),
    SensorType.TEMPERATURE:      (-10.0, 60.0),
    SensorType.HUMIDITY:         (0.0, 100.0),
    SensorType.IRRIGATION_VALVE: (0, 1),
    SensorType.WEATHER_STATION:  (-50.0, 75.0),
}

ENSA_HMAC_SECRET = os.environ.get("ENSA_HMAC_KEY", "ENSA_ETHIOPIA_AGRI_SECRET_2024")
MAX_PACKET_RATE = 100        # packets/second per device
ANOMALY_THRESHOLD = 3.0      # standard deviations


# ─── Data Models ──────────────────────────────────────────────────
@dataclass
class SensorPacket:
    device_id: str
    sensor_type: str
    value: float
    timestamp: float
    location: str
    signature: str
    region: str = "Oromia"   # Ethiopian region


@dataclass
class SecurityAlert:
    alert_id: str
    device_id: str
    threat_level: str
    description: str
    timestamp: str
    action_taken: str
    region: str


# ─── HMAC Packet Verifier ─────────────────────────────────────────
class PacketAuthenticator:
    """Verifies HMAC-SHA256 signatures on incoming sensor packets."""

    def __init__(self, secret: str = ENSA_HMAC_SECRET):
        self.secret = secret.encode("utf-8")
        logger.info("PacketAuthenticator initialized with HMAC-SHA256.")

    def sign_packet(self, packet_data: dict) -> str:
        payload = json.dumps(packet_data, sort_keys=True).encode("utf-8")
        signature = hmac.new(self.secret, payload, hashlib.sha256).hexdigest()
        return signature

    def verify_packet(self, packet_data: dict, signature: str) -> bool:
        expected = self.sign_packet(packet_data)
        return hmac.compare_digest(expected, signature)


# ─── Rate Limiter ─────────────────────────────────────────────────
class DeviceRateLimiter:
    """Sliding-window rate limiter to detect flooding / DoS attacks."""

    def __init__(self, max_rate: int = MAX_PACKET_RATE):
        self.max_rate = max_rate
        self._windows: Dict[str, List[float]] = {}
        self._lock = threading.Lock()

    def is_allowed(self, device_id: str) -> bool:
        now = time.time()
        with self._lock:
            if device_id not in self._windows:
                self._windows[device_id] = []
            window = [t for t in self._windows[device_id] if now - t < 1.0]
            window.append(now)
            self._windows[device_id] = window
            if len(window) > self.max_rate:
                logger.warning(f"[RATE LIMIT] Device {device_id} exceeded {self.max_rate} pkt/s.")
                return False
            return True


# ─── Anomaly Detector ─────────────────────────────────────────────
class AnomalyDetector:
    """Statistical anomaly detection using rolling mean/stddev."""

    def __init__(self, window_size: int = 50):
        self.window_size = window_size
        self._history: Dict[str, List[float]] = {}

    def record(self, device_id: str, value: float) -> Optional[float]:
        """Returns z-score if anomalous, else None."""
        key = device_id
        if key not in self._history:
            self._history[key] = []
        self._history[key].append(value)
        if len(self._history[key]) > self.window_size:
            self._history[key].pop(0)
        history = self._history[key]
        if len(history) < 10:
            return None
        mean = sum(history) / len(history)
        variance = sum((x - mean) ** 2 for x in history) / len(history)
        stddev = variance ** 0.5
        if stddev == 0:
            return None
        z_score = abs((value - mean) / stddev)
        return z_score if z_score > ANOMALY_THRESHOLD else None


# ─── Range Validator ──────────────────────────────────────────────
class SensorRangeValidator:
    """Validates that sensor readings are physically plausible."""

    def validate(self, sensor_type_str: str, value: float) -> bool:
        try:
            sensor_type = SensorType(sensor_type_str)
        except ValueError:
            return True  # unknown sensor type → pass through
        if sensor_type not in VALID_SENSOR_RANGES:
            return True
        low, high = VALID_SENSOR_RANGES[sensor_type]
        if not (low <= value <= high):
            logger.warning(
                f"[RANGE] {sensor_type_str} value {value} outside [{low}, {high}]"
            )
            return False
        return True


# ─── Alert Manager ────────────────────────────────────────────────
class AlertManager:
    """Generates, logs, and queues security alerts for ENSA SOC."""

    def __init__(self):
        self.alert_queue: queue.Queue = queue.Queue()
        self._counter = 0

    def raise_alert(
        self,
        device_id: str,
        threat_level: ThreatLevel,
        description: str,
        action: str,
        region: str = "Unknown",
    ) -> SecurityAlert:
        self._counter += 1
        alert = SecurityAlert(
            alert_id=f"ENSA-ALERT-{self._counter:05d}",
            device_id=device_id,
            threat_level=threat_level.name,
            description=description,
            timestamp=datetime.utcnow().isoformat(),
            action_taken=action,
            region=region,
        )
        self.alert_queue.put(alert)
        logger.error(
            f"[ALERT {alert.alert_id}] [{alert.threat_level}] {device_id}: {description}"
        )
        return alert

    def flush_alerts(self) -> List[SecurityAlert]:
        alerts = []
        while not self.alert_queue.empty():
            alerts.append(self.alert_queue.get_nowait())
        return alerts


# ─── Core Security Monitor ────────────────────────────────────────
class IoTSecurityMonitor:
    """
    Central ENSA monitoring engine.
    Processes incoming sensor packets through a full security pipeline:
      1. Signature Authentication (HMAC-SHA256)
      2. Rate Limiting (DoS/Flood Detection)
      3. Range Validation (Spoofed Data Detection)
      4. Statistical Anomaly Detection
    """

    def __init__(self):
        self.authenticator = PacketAuthenticator()
        self.rate_limiter = DeviceRateLimiter()
        self.anomaly_detector = AnomalyDetector()
        self.range_validator = SensorRangeValidator()
        self.alert_manager = AlertManager()
        self._stats = {"processed": 0, "rejected": 0, "alerts": 0}
        logger.info("=" * 60)
        logger.info("  ENSA Ethiopian Agri-Tech IoT Security Monitor — READY")
        logger.info("=" * 60)

    def process_packet(self, raw: dict) -> Dict[str, Any]:
        """
        Process a single incoming sensor packet.
        Returns a result dict with status and any triggered alert.
        """
        self._stats["processed"] += 1
        device_id = raw.get("device_id", "UNKNOWN")
        region = raw.get("region", "Unknown")

        # Step 1 — Authentication
        signature = raw.pop("signature", "")
        if not self.authenticator.verify_packet(raw, signature):
            self._stats["rejected"] += 1
            alert = self.alert_manager.raise_alert(
                device_id, ThreatLevel.HIGH,
                "Invalid HMAC signature — possible spoofing/tampering",
                "Packet dropped; device flagged for investigation",
                region,
            )
            self._stats["alerts"] += 1
            return {"status": "REJECTED", "reason": "auth_failure", "alert": asdict(alert)}

        # Step 2 — Rate Limiting
        if not self.rate_limiter.is_allowed(device_id):
            self._stats["rejected"] += 1
            alert = self.alert_manager.raise_alert(
                device_id, ThreatLevel.HIGH,
                "Packet rate exceeded — possible DoS/flooding attack",
                "Rate limit enforced; packets throttled",
                region,
            )
            self._stats["alerts"] += 1
            return {"status": "THROTTLED", "reason": "rate_limit", "alert": asdict(alert)}

        # Step 3 — Range Validation
        value = raw.get("value", 0.0)
        sensor_type = raw.get("sensor_type", "")
        if not self.range_validator.validate(sensor_type, value):
            alert = self.alert_manager.raise_alert(
                device_id, ThreatLevel.MEDIUM,
                f"Out-of-range reading: {sensor_type}={value}",
                "Packet quarantined; value discarded from pipeline",
                region,
            )
            self._stats["alerts"] += 1
            return {"status": "QUARANTINED", "reason": "range_violation", "alert": asdict(alert)}

        # Step 4 — Anomaly Detection
        z_score = self.anomaly_detector.record(device_id, value)
        if z_score is not None:
            alert = self.alert_manager.raise_alert(
                device_id, ThreatLevel.MEDIUM,
                f"Statistical anomaly detected (z={z_score:.2f}): {sensor_type}={value}",
                "Alert raised to ENSA SOC; data flagged for review",
                region,
            )
            self._stats["alerts"] += 1
            return {"status": "ANOMALY", "z_score": z_score, "alert": asdict(alert)}

        return {"status": "OK", "device_id": device_id, "value": value}

    def get_stats(self) -> dict:
        return dict(self._stats)


# ─── Demonstration / Entry Point ──────────────────────────────────
if __name__ == "__main__":
    monitor = IoTSecurityMonitor()
    auth = PacketAuthenticator()

    # Simulate normal sensor packets from Ethiopian farms
    regions = ["Oromia", "Amhara", "SNNPR", "Tigray", "Afar"]
    devices = [
        ("ETH-SOIL-001", SensorType.SOIL_MOISTURE.value, 42.5, "Jimma Farm Zone A"),
        ("ETH-TEMP-002", SensorType.TEMPERATURE.value,   28.3, "Awash Valley Greenhouse"),
        ("ETH-HUM-003",  SensorType.HUMIDITY.value,      65.0, "Dire Dawa Nursery"),
        ("ETH-IRR-004",  SensorType.IRRIGATION_VALVE.value, 1, "Hawassa Irrigation Hub"),
    ]

    print("\n" + "═" * 60)
    print("  ENSA — ETHIOPIAN AGRI-TECH IoT SECURITY MONITOR")
    print("  Simulating packet processing pipeline...")
    print("═" * 60)

    for device_id, sensor_type, value, location in devices:
        packet = {
            "device_id":   device_id,
            "sensor_type": sensor_type,
            "value":       value,
            "timestamp":   time.time(),
            "location":    location,
            "region":      regions[hash(device_id) % len(regions)],
        }
        packet["signature"] = auth.sign_packet(packet)
        result = monitor.process_packet(packet)
        print(f"  [{result['status']:12s}] {device_id} | {sensor_type}={value}")

    # Simulate tampered packet
    print("\n  [!] Injecting tampered packet...")
    bad_packet = {
        "device_id": "ETH-SOIL-001", "sensor_type": "soil_moisture",
        "value": 42.5, "timestamp": time.time(),
        "location": "Jimma Farm Zone A", "region": "Oromia",
        "signature": "INVALID_SIGNATURE_XXXX",
    }
    result = monitor.process_packet(bad_packet)
    print(f"  [{result['status']:12s}] Tampered packet handled correctly.")

    # Out-of-range packet
    print("\n  [!] Injecting out-of-range temperature (999°C)...")
    oor_packet = {
        "device_id": "ETH-TEMP-002", "sensor_type": "temperature",
        "value": 999.0, "timestamp": time.time(),
        "location": "Awash Valley", "region": "Afar",
    }
    oor_packet["signature"] = auth.sign_packet(oor_packet)
    result = monitor.process_packet(oor_packet)
    print(f"  [{result['status']:12s}] Out-of-range packet handled correctly.")

    print("\n  Final Stats:", monitor.get_stats())
    print("═" * 60 + "\n")
