"""
====================================================================
ETHIOPIAN AGRI-TECH IoT SECURITY — SOC DASHBOARD & REPORTING
ENSA Cybersecurity Project
====================================================================
Module: Security Operations Center (SOC) Dashboard
Description: Aggregates security events, generates ENSA compliance
             reports, and provides a CLI dashboard.
====================================================================
"""

import json
import time
import logging
import os
from datetime import datetime, timedelta
from typing import List, Dict, Any
from dataclasses import dataclass, asdict

logger = logging.getLogger("ENSA.Dashboard")

ETHIOPIAN_REGIONS = [
    "Addis Ababa", "Oromia", "Amhara", "SNNPR",
    "Tigray", "Afar", "Somali", "Benishangul-Gumuz",
    "Gambela", "Harari", "Dire Dawa",
]


@dataclass
class DeviceStatus:
    device_id: str
    region: str
    sensor_type: str
    last_seen: str
    status: str          # ONLINE, OFFLINE, COMPROMISED, QUARANTINED
    alert_count: int
    last_value: float


@dataclass
class ENSAReport:
    report_id: str
    generated_at: str
    period_start: str
    period_end: str
    total_devices: int
    online_devices: int
    total_alerts: int
    critical_alerts: int
    blocked_ips: int
    regions_covered: List[str]
    top_threats: List[Dict]
    recommendations: List[str]
    ensa_compliance_score: float  # 0-100


class SOCDashboard:
    """
    ENSA Security Operations Center Dashboard.
    Tracks device health, aggregates security events, generates reports.
    """

    def __init__(self):
        self._devices: Dict[str, DeviceStatus] = {}
        self._events: List[Dict] = []
        self._report_counter = 0
        self.compliance_history: List[Dict] = [] # Stores {'timestamp': ..., 'score': ...}
        self._start_time = datetime.utcnow()
        logger.info("ENSA SOC Dashboard initialized.")

    def register_device(self, device_id: str, region: str, sensor_type: str):
        self._devices[device_id] = DeviceStatus(
            device_id=device_id,
            region=region,
            sensor_type=sensor_type,
            last_seen=datetime.utcnow().isoformat(),
            status="ONLINE",
            alert_count=0,
            last_value=0.0,
        )
        logger.info(f"Device registered: {device_id} | {region} | {sensor_type}")

    def update_device(self, device_id: str, value: float, status: str = "ONLINE"):
        if device_id in self._devices:
            self._devices[device_id].last_seen = datetime.utcnow().isoformat()
            self._devices[device_id].last_value = value
            self._devices[device_id].status = status

    def log_event(self, event: Dict[str, Any]):
        event["logged_at"] = datetime.utcnow().isoformat()
        self._events.append(event)
        device_id = event.get("device_id")
        if device_id and device_id in self._devices:
            self._devices[device_id].alert_count += 1
            if event.get("threat_level") in ("HIGH", "CRITICAL"):
                self._devices[device_id].status = "COMPROMISED"

    def get_threat_summary(self) -> Dict[str, int]:
        summary: Dict[str, int] = {}
        for ev in self._events:
            threat = ev.get("threat_level", "NONE")
            summary[threat] = summary.get(threat, 0) + 1
        return summary

    def generate_report(self) -> ENSAReport:
        self._report_counter += 1
        now = datetime.utcnow()
        threats = self.get_threat_summary()
        online = sum(1 for d in self._devices.values() if d.status == "ONLINE")
        critical = threats.get("CRITICAL", 0) + threats.get("HIGH", 0)

        # Compliance score: penalize for critical alerts and offline devices
        total = len(self._devices) or 1
        score = max(0.0, 100.0 - (critical * 5) - ((total - online) / total * 20))
        self.compliance_history.append({
            "timestamp": now.isoformat(),
            "score": round(score, 2)
        })

        report = ENSAReport(
            report_id=f"ENSA-RPT-{self._report_counter:04d}",
            generated_at=now.isoformat(),
            period_start=self._start_time.isoformat(),
            period_end=now.isoformat(),
            total_devices=total,
            online_devices=online,
            total_alerts=len(self._events),
            critical_alerts=critical,
            blocked_ips=0,
            regions_covered=list({d.region for d in self._devices.values()}),
            top_threats=[{"level": k, "count": v} for k, v in sorted(
                threats.items(), key=lambda x: x[1], reverse=True
            )],
            recommendations=self._generate_recommendations(score, critical, online, total),
            ensa_compliance_score=round(score, 2),
        )
        return report

    def _generate_recommendations(self, score, critical, online, total) -> List[str]:
        recs = []
        if critical > 0:
            recs.append(
                f"URGENT: {critical} high/critical alerts require immediate ENSA SOC review."
            )
        if online < total:
            recs.append(
                f"{total - online} device(s) offline — check connectivity in rural regions."
            )
        if score < 70:
            recs.append("Conduct emergency security audit of all IoT gateways.")
        recs.append("Rotate HMAC keys for all devices on schedule (every 24 hours).")
        recs.append("Ensure all sensor firmware is updated to latest ENSA-certified version.")
        recs.append("Review MQTT broker ACL policies for Oromia and Amhara regions.")
        return recs

    def print_dashboard(self):
        """Print a CLI summary dashboard."""
        report = self.generate_report()
        print("\n" + "═" * 62)
        print("  ENSA — ETHIOPIAN AGRI-TECH IoT SECURITY SOC DASHBOARD")
        print(f"  Report ID : {report.report_id}")
        print(f"  Generated : {report.generated_at[:19]} UTC")
        print("═" * 62)
        print(f"  Devices       : {report.online_devices}/{report.total_devices} ONLINE")
        print(f"  Total Alerts  : {report.total_alerts}")
        print(f"  Critical/High : {report.critical_alerts}")
        print(f"  Regions       : {', '.join(report.regions_covered) or 'None registered'}")
        print(f"  Compliance    : {report.ensa_compliance_score:.1f} / 100")
        if len(self.compliance_history) > 1:
            print(f"  Last 5 Scores : {[s['score'] for s in self.compliance_history[-5:]]}")
        print("─" * 62)
        print("  Threat Summary:")
        for t in report.top_threats:
            bar = "█" * min(t["count"], 20)
            print(f"    {t['level']:10s} {bar} ({t['count']})")
        print("─" * 62)
        print("  Recommendations:")
        for i, rec in enumerate(report.recommendations, 1):
            # Wrap long recommendations
            words = rec.split()
            line, lines = "", []
            for w in words:
                if len(line) + len(w) + 1 > 52:
                    lines.append(line)
                    line = w
                else:
                    line = (line + " " + w).strip()
            if line:
                lines.append(line)
            print(f"    {i}. {lines[0]}")
            for continuation in lines[1:]:
                print(f"       {continuation}")
        print("═" * 62 + "\n")

    def export_json(self, filepath: str):
        report = self.generate_report()
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, "w") as f:
            json.dump(asdict(report), f, indent=2)
        logger.info(f"Report exported: {filepath}")


# ─── Demo ─────────────────────────────────────────────────────────
if __name__ == "__main__":
    dash = SOCDashboard()

    # Register sample Ethiopian farm devices
    devices = [
        ("ETH-SOIL-001", "Oromia",     "soil_moisture"),
        ("ETH-TEMP-002", "Amhara",     "temperature"),
        ("ETH-HUM-003",  "SNNPR",      "humidity"),
        ("ETH-IRR-004",  "Tigray",     "irrigation_valve"),
        ("ETH-WX-005",   "Afar",       "weather_station"),
    ]
    for dev_id, region, stype in devices:
        dash.register_device(dev_id, region, stype)
        dash.update_device(dev_id, value=42.0)

    # Simulate some security events
    dash.log_event({"device_id": "ETH-SOIL-001", "threat_level": "HIGH",
                    "description": "HMAC auth failure"})
    dash.log_event({"device_id": "ETH-TEMP-002", "threat_level": "MEDIUM",
                    "description": "Anomalous temperature spike"})
    dash.log_event({"device_id": "ETH-HUM-003",  "threat_level": "LOW",
                    "description": "Minor range deviation"})

    dash.print_dashboard()
    dash.export_json("data/logs/ensa_report.json")
