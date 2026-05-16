"""
====================================================================
ETHIOPIAN AGRI-TECH IoT SECURITY — NETWORK INTRUSION DETECTION
ENSA Cybersecurity Project
====================================================================
Module: Network Intrusion Detection System (NIDS)
Description: Packet-level analysis and rule-based intrusion detection
             for Ethiopian agricultural IoT network segments.
====================================================================
"""

import re
import time
import logging
import ipaddress
from typing import List, Dict, Optional, Callable
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger("ENSA.NIDS")


# ─── Rule Engine ──────────────────────────────────────────────────
class RuleAction(Enum):
    ALLOW = "ALLOW"
    ALERT = "ALERT"
    BLOCK = "BLOCK"
    LOG   = "LOG"


@dataclass
class IDS_Rule:
    rule_id: str
    name: str
    description: str
    action: RuleAction
    protocol: Optional[str] = None   # "TCP", "UDP", "ICMP", None=any
    src_ip: Optional[str] = None     # CIDR or IP, None=any
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    payload_pattern: Optional[str] = None   # regex
    severity: int = 2  # 1=Low, 2=Medium, 3=High, 4=Critical


@dataclass
class NetworkPacket:
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: int
    dst_port: int
    payload: str = ""
    timestamp: float = field(default_factory=time.time)
    device_id: str = ""


@dataclass
class IDS_Alert:
    rule_id: str
    rule_name: str
    action: str
    packet: NetworkPacket
    timestamp: str
    severity: int
    region: str = "Ethiopia"


# ─── Default ENSA Rule Set ────────────────────────────────────────
ENSA_AGRITECH_RULES: List[IDS_Rule] = [
    IDS_Rule(
        rule_id="ENSA-001",
        name="SSH Brute Force Attempt",
        description="Multiple SSH connection attempts from single source",
        action=RuleAction.BLOCK,
        protocol="TCP",
        dst_port=22,
        severity=3,
    ),
    IDS_Rule(
        rule_id="ENSA-002",
        name="MQTT Broker Unauthorized Access",
        description="MQTT connection to non-standard port (possible rogue broker)",
        action=RuleAction.ALERT,
        protocol="TCP",
        dst_port=1884,
        severity=3,
    ),
    IDS_Rule(
        rule_id="ENSA-003",
        name="Malformed MQTT CONNECT Packet",
        description="MQTT packet with injected command payload",
        action=RuleAction.BLOCK,
        protocol="TCP",
        payload_pattern=r"(CONNECT|PUBLISH).*(\bDROP\b|\bDELETE\b|;--|<script)",
        severity=4,
    ),
    IDS_Rule(
        rule_id="ENSA-004",
        name="Port Scan Detected",
        description="Rapid sequential port access — reconnaissance activity",
        action=RuleAction.ALERT,
        severity=2,
    ),
    IDS_Rule(
        rule_id="ENSA-005",
        name="Unauthorized External IP Communication",
        description="IoT device communicating outside allowed CIDR range",
        action=RuleAction.ALERT,
        dst_ip="0.0.0.0/0",   # Matched by custom logic
        severity=3,
    ),
    IDS_Rule(
        rule_id="ENSA-006",
        name="CoAP Amplification Attack",
        description="Large CoAP response from UDP 5683 (DDoS amplifier)",
        action=RuleAction.BLOCK,
        protocol="UDP",
        src_port=5683,
        severity=4,
    ),
    IDS_Rule(
        rule_id="ENSA-007",
        name="Default Credential Attempt",
        description="Known default IoT credential patterns detected in payload",
        action=RuleAction.BLOCK,
        payload_pattern=r"(admin:admin|root:root|guest:guest|password:1234|admin:1234)",
        severity=4,
    ),
    IDS_Rule(
        rule_id="ENSA-008",
        name="Firmware Update Injection",
        description="Unsigned firmware update attempt over HTTP",
        action=RuleAction.BLOCK,
        protocol="TCP",
        dst_port=80,
        payload_pattern=r"(firmware|update|flash|OTA).*\.bin",
        severity=4,
    ),
]


# ─── NIDS Engine ──────────────────────────────────────────────────
class ENSA_NIDS:
    """
    ENSA Network Intrusion Detection System.
    Evaluates network packets against the ENSA AgriTech rule set.
    """

    # Allowed CIDR for Ethiopian agricultural IoT deployment
    ALLOWED_CIDR = "10.50.0.0/16"   # ENSA-assigned private range

    def __init__(self, rules: List[IDS_Rule] = None):
        self.rules = rules or ENSA_AGRITECH_RULES
        self._alerts: List[IDS_Alert] = []
        self._port_scan_tracker: Dict[str, List[int]] = {}
        self._blocked_ips: set = set()
        logger.info(f"ENSA NIDS initialized with {len(self.rules)} rules.")

    def analyze(self, packet: NetworkPacket) -> List[IDS_Alert]:
        """Run a packet through all detection rules."""
        triggered = []

        # Skip already-blocked IPs for performance (still logged)
        if packet.src_ip in self._blocked_ips:
            logger.debug(f"Packet from blocked IP {packet.src_ip} silently dropped.")
            return []

        # Port scan heuristic
        self._track_port_scan(packet)

        for rule in self.rules:
            if self._matches(rule, packet):
                alert = IDS_Alert(
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    action=rule.action.value,
                    packet=packet,
                    timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    severity=rule.severity,
                )
                self._alerts.append(alert)
                triggered.append(alert)
                logger.warning(
                    f"[{rule.action.value}] {rule.rule_id} | {rule.name} | "
                    f"src={packet.src_ip}:{packet.src_port} "
                    f"dst={packet.dst_ip}:{packet.dst_port}"
                )
                if rule.action == RuleAction.BLOCK:
                    self._blocked_ips.add(packet.src_ip)

        return triggered

    def _matches(self, rule: IDS_Rule, pkt: NetworkPacket) -> bool:
        if rule.protocol and rule.protocol != pkt.protocol.upper():
            return False
        if rule.dst_port and rule.dst_port != pkt.dst_port:
            return False
        if hasattr(rule, "src_port") and rule.src_port and rule.src_port != pkt.src_port:
            return False
        if rule.src_ip:
            try:
                if ipaddress.ip_address(pkt.src_ip) not in ipaddress.ip_network(rule.src_ip):
                    return False
            except ValueError:
                pass
        if rule.payload_pattern:
            if not re.search(rule.payload_pattern, pkt.payload, re.IGNORECASE):
                return False
        return True

    def _track_port_scan(self, pkt: NetworkPacket):
        """Detect port scans: >15 distinct ports from one IP in 5 seconds."""
        src = pkt.src_ip
        now = time.time()
        if src not in self._port_scan_tracker:
            self._port_scan_tracker[src] = []
        self._port_scan_tracker[src].append((pkt.dst_port, now))
        # Prune old entries
        self._port_scan_tracker[src] = [
            (p, t) for p, t in self._port_scan_tracker[src] if now - t < 5.0
        ]
        unique_ports = {p for p, _ in self._port_scan_tracker[src]}
        if len(unique_ports) > 15:
            logger.warning(f"[PORT SCAN] {src} scanned {len(unique_ports)} ports in 5s")

    def get_alerts(self) -> List[IDS_Alert]:
        return list(self._alerts)

    def get_blocked_ips(self) -> set:
        return set(self._blocked_ips)

    def summary(self) -> dict:
        return {
            "total_alerts": len(self._alerts),
            "blocked_ips": len(self._blocked_ips),
            "rules_loaded": len(self.rules),
            "critical_alerts": sum(1 for a in self._alerts if a.severity == 4),
        }


# ─── Demo ─────────────────────────────────────────────────────────
if __name__ == "__main__":
    nids = ENSA_NIDS()

    test_packets = [
        NetworkPacket("192.168.1.100", "10.50.1.1", "TCP", 54321, 22,
                      "SSH-2.0-OpenSSH", device_id="ETH-GW-001"),
        NetworkPacket("10.50.1.55", "10.50.1.1", "TCP", 51234, 1884,
                      "MQTT CONNECT", device_id="ETH-MQTT-ROGUE"),
        NetworkPacket("203.0.113.99", "10.50.1.1", "TCP", 12345, 80,
                      "GET /firmware/update.bin HTTP/1.1", device_id="EXTERNAL"),
        NetworkPacket("10.50.2.1", "10.50.1.1", "TCP", 44123, 1883,
                      "CONNECT admin:admin", device_id="ETH-SOIL-003"),
    ]

    print("\n══════════════════════════════════════════")
    print("  ENSA NIDS — Packet Analysis Demo")
    print("══════════════════════════════════════════")
    for pkt in test_packets:
        alerts = nids.analyze(pkt)
        status = f"{len(alerts)} alert(s)" if alerts else "CLEAN"
        print(f"  {pkt.src_ip}:{pkt.src_port} → {pkt.dst_ip}:{pkt.dst_port} | {status}")

    print(f"\n  Summary: {nids.summary()}")
    print("══════════════════════════════════════════\n")
