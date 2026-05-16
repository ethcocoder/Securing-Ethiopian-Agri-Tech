"""
====================================================================
ETHIOPIAN AGRI-TECH IoT SECURITY — DATABASE LAYER
ENSA Cybersecurity Project
====================================================================
Module: Persistent Storage & Database Models
Description: SQLite backend for storing alerts, devices, and metrics
====================================================================
"""

import sqlite3
import json
import logging
from datetime import datetime
from typing import List, Dict, Optional, Any
from contextlib import contextmanager
import os

logger = logging.getLogger("ENSA.Database")

DB_PATH = os.environ.get("ENSA_DB_PATH", "data/ensa_security.db")

# ─── Database Schema ──────────────────────────────────────────────

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT UNIQUE NOT NULL,
    region TEXT NOT NULL,
    sensor_type TEXT NOT NULL,
    status TEXT DEFAULT 'ONLINE',
    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_value REAL,
    alert_count INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT UNIQUE NOT NULL,
    device_id TEXT NOT NULL,
    threat_level TEXT NOT NULL,
    description TEXT,
    action_taken TEXT,
    region TEXT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (device_id) REFERENCES devices(device_id)
);

CREATE TABLE IF NOT EXISTS network_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    protocol TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    action TEXT,
    severity INTEGER,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS compliance_scores (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    score REAL NOT NULL,
    total_devices INTEGER,
    online_devices INTEGER,
    total_alerts INTEGER,
    critical_alerts INTEGER,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS encryption_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL,
    key_id TEXT UNIQUE NOT NULL,
    issued_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    status TEXT DEFAULT 'ACTIVE'
);

CREATE INDEX IF NOT EXISTS idx_alerts_device ON alerts(device_id);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_threat ON alerts(threat_level);
CREATE INDEX IF NOT EXISTS idx_network_events_timestamp ON network_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_compliance_timestamp ON compliance_scores(timestamp);
"""

# ─── Database Connection Manager ──────────────────────────────────

class ENSADatabase:
    """Manages persistent storage for ENSA security platform."""
    
    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        self._ensure_db_exists()
        logger.info(f"Database initialized at {db_path}")
    
    def _ensure_db_exists(self):
        """Create database and tables if they don't exist."""
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        with self.get_connection() as conn:
            conn.executescript(SCHEMA)
            conn.commit()
    
    @contextmanager
    def get_connection(self):
        """Get a database connection with context manager."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()
    
    # ─── Device Management ────────────────────────────────────────
    
    def register_device(self, device_id: str, region: str, sensor_type: str) -> bool:
        """Register a new device."""
        try:
            with self.get_connection() as conn:
                conn.execute(
                    "INSERT INTO devices (device_id, region, sensor_type) VALUES (?, ?, ?)",
                    (device_id, region, sensor_type)
                )
                conn.commit()
                logger.info(f"Device registered: {device_id}")
                return True
        except sqlite3.IntegrityError:
            logger.warning(f"Device {device_id} already exists")
            return False
    
    def get_device(self, device_id: str) -> Optional[Dict]:
        """Get device details."""
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM devices WHERE device_id = ?",
                (device_id,)
            ).fetchone()
            return dict(row) if row else None
    
    def get_all_devices(self) -> List[Dict]:
        """Get all registered devices."""
        with self.get_connection() as conn:
            rows = conn.execute("SELECT * FROM devices").fetchall()
            return [dict(row) for row in rows]
    
    def update_device_status(self, device_id: str, status: str, last_value: float = None):
        """Update device status and last seen timestamp."""
        with self.get_connection() as conn:
            if last_value is not None:
                conn.execute(
                    "UPDATE devices SET status = ?, last_seen = CURRENT_TIMESTAMP, last_value = ? WHERE device_id = ?",
                    (status, last_value, device_id)
                )
            else:
                conn.execute(
                    "UPDATE devices SET status = ?, last_seen = CURRENT_TIMESTAMP WHERE device_id = ?",
                    (status, device_id)
                )
            conn.commit()
    
    # ─── Alert Management ────────────────────────────────────────
    
    def store_alert(self, alert_id: str, device_id: str, threat_level: str, 
                   description: str, action_taken: str, region: str) -> bool:
        """Store a security alert."""
        try:
            with self.get_connection() as conn:
                conn.execute(
                    """INSERT INTO alerts 
                    (alert_id, device_id, threat_level, description, action_taken, region) 
                    VALUES (?, ?, ?, ?, ?, ?)""",
                    (alert_id, device_id, threat_level, description, action_taken, region)
                )
                # Increment device alert count
                conn.execute(
                    "UPDATE devices SET alert_count = alert_count + 1 WHERE device_id = ?",
                    (device_id,)
                )
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Failed to store alert: {e}")
            return False
    
    def get_alerts(self, limit: int = 100, threat_level: Optional[str] = None, 
                  device_id: Optional[str] = None) -> List[Dict]:
        """Retrieve alerts with optional filtering."""
        query = "SELECT * FROM alerts WHERE 1=1"
        params = []
        
        if threat_level:
            query += " AND threat_level = ?"
            params.append(threat_level)
        
        if device_id:
            query += " AND device_id = ?"
            params.append(device_id)
        
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        
        with self.get_connection() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(row) for row in rows]
    
    def get_alerts_by_region(self, region: str, limit: int = 100) -> List[Dict]:
        """Get alerts for a specific region."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM alerts WHERE region = ? ORDER BY timestamp DESC LIMIT ?",
                (region, limit)
            ).fetchall()
            return [dict(row) for row in rows]
    
    # ─── Network Events Management ────────────────────────────────
    
    def store_network_event(self, rule_id: str, rule_name: str, src_ip: str, 
                           dst_ip: str, protocol: str, src_port: int, dst_port: int,
                           action: str, severity: int) -> bool:
        """Store a network intrusion detection event."""
        try:
            with self.get_connection() as conn:
                conn.execute(
                    """INSERT INTO network_events 
                    (rule_id, rule_name, src_ip, dst_ip, protocol, src_port, dst_port, action, severity) 
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (rule_id, rule_name, src_ip, dst_ip, protocol, src_port, dst_port, action, severity)
                )
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Failed to store network event: {e}")
            return False
    
    def get_network_events(self, limit: int = 100) -> List[Dict]:
        """Get recent network events."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM network_events ORDER BY timestamp DESC LIMIT ?",
                (limit,)
            ).fetchall()
            return [dict(row) for row in rows]
    
    # ─── Compliance Scoring ──────────────────────────────────────
    
    def store_compliance_score(self, score: float, total_devices: int, 
                              online_devices: int, total_alerts: int, 
                              critical_alerts: int) -> bool:
        """Store a compliance score snapshot."""
        try:
            with self.get_connection() as conn:
                conn.execute(
                    """INSERT INTO compliance_scores 
                    (score, total_devices, online_devices, total_alerts, critical_alerts) 
                    VALUES (?, ?, ?, ?, ?)""",
                    (score, total_devices, online_devices, total_alerts, critical_alerts)
                )
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Failed to store compliance score: {e}")
            return False
    
    def get_compliance_history(self, limit: int = 100) -> List[Dict]:
        """Get historical compliance scores."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM compliance_scores ORDER BY timestamp DESC LIMIT ?",
                (limit,)
            ).fetchall()
            return [dict(row) for row in rows]
    
    def get_compliance_trend(self, hours: int = 24) -> List[Dict]:
        """Get compliance scores from the last N hours."""
        with self.get_connection() as conn:
            rows = conn.execute(
                """SELECT * FROM compliance_scores 
                WHERE timestamp > datetime('now', '-' || ? || ' hours')
                ORDER BY timestamp ASC""",
                (hours,)
            ).fetchall()
            return [dict(row) for row in rows]
    
    # ─── Encryption Key Management ───────────────────────────────
    
    def issue_key(self, device_id: str, key_id: str, expires_at: str) -> bool:
        """Issue a new encryption key for a device."""
        try:
            with self.get_connection() as conn:
                conn.execute(
                    "INSERT INTO encryption_keys (device_id, key_id, expires_at) VALUES (?, ?, ?)",
                    (device_id, key_id, expires_at)
                )
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Failed to issue key: {e}")
            return False
    
    def get_active_key(self, device_id: str) -> Optional[Dict]:
        """Get the active encryption key for a device."""
        with self.get_connection() as conn:
            row = conn.execute(
                """SELECT * FROM encryption_keys 
                WHERE device_id = ? AND status = 'ACTIVE' AND expires_at > datetime('now')
                ORDER BY issued_at DESC LIMIT 1""",
                (device_id,)
            ).fetchone()
            return dict(row) if row else None
    
    def revoke_key(self, key_id: str) -> bool:
        """Revoke an encryption key."""
        try:
            with self.get_connection() as conn:
                conn.execute(
                    "UPDATE encryption_keys SET status = 'REVOKED' WHERE key_id = ?",
                    (key_id,)
                )
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Failed to revoke key: {e}")
            return False
    
    # ─── Statistics & Reporting ──────────────────────────────────
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get overall system statistics."""
        with self.get_connection() as conn:
            total_devices = conn.execute("SELECT COUNT(*) as count FROM devices").fetchone()['count']
            online_devices = conn.execute("SELECT COUNT(*) as count FROM devices WHERE status = 'ONLINE'").fetchone()['count']
            total_alerts = conn.execute("SELECT COUNT(*) as count FROM alerts").fetchone()['count']
            critical_alerts = conn.execute("SELECT COUNT(*) as count FROM alerts WHERE threat_level IN ('CRITICAL', 'HIGH')").fetchone()['count']
            
            return {
                "total_devices": total_devices,
                "online_devices": online_devices,
                "offline_devices": total_devices - online_devices,
                "total_alerts": total_alerts,
                "critical_alerts": critical_alerts,
            }
    
    def get_threat_distribution(self) -> Dict[str, int]:
        """Get distribution of threats by level."""
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT threat_level, COUNT(*) as count FROM alerts GROUP BY threat_level"
            ).fetchall()
            return {row['threat_level']: row['count'] for row in rows}
    
    def get_regional_summary(self) -> Dict[str, Dict]:
        """Get summary statistics by region."""
        with self.get_connection() as conn:
            rows = conn.execute(
                """SELECT region, COUNT(DISTINCT device_id) as devices, 
                COUNT(DISTINCT CASE WHEN status = 'ONLINE' THEN device_id END) as online,
                COUNT(*) as alerts FROM alerts GROUP BY region"""
            ).fetchall()
            return {row['region']: dict(row) for row in rows}

# ─── Singleton Instance ────────────────────────────────────────────

_db_instance = None

def get_database() -> ENSADatabase:
    """Get or create the database singleton."""
    global _db_instance
    if _db_instance is None:
        _db_instance = ENSADatabase()
    return _db_instance

if __name__ == "__main__":
    db = ENSADatabase()
    print("Database initialized successfully!")
