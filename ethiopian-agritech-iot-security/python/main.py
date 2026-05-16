"""
====================================================================
ETHIOPIAN AGRI-TECH IoT SECURITY — MAIN ENTRY POINT
ENSA Cybersecurity Project
====================================================================
Usage:
  python main.py --mode monitor    # Run IoT monitor
  python main.py --mode nids       # Run NIDS demo
  python main.py --mode dashboard  # Run SOC dashboard
  python main.py --mode all        # Run full pipeline demo
====================================================================
"""

import argparse
import sys
import os

# Ensure src is importable
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))


def run_monitor():
    from iot_security_monitor import IoTSecurityMonitor, PacketAuthenticator, SensorType
    import time
    monitor = IoTSecurityMonitor()
    auth = PacketAuthenticator()
    print("\n[MONITOR] Running IoT Security Monitor pipeline demo...")
    packets = [
        {"device_id": "ETH-SOIL-001", "sensor_type": "soil_moisture",
         "value": 38.0, "timestamp": time.time(), "location": "Jimma", "region": "Oromia"},
        {"device_id": "ETH-TEMP-002", "sensor_type": "temperature",
         "value": 30.5, "timestamp": time.time(), "location": "Awash", "region": "Afar"},
    ]
    for pkt in packets:
        pkt["signature"] = auth.sign_packet(pkt)
        result = monitor.process_packet(pkt)
        print(f"  {pkt['device_id']}: {result['status']}")
    print(f"  Stats: {monitor.get_stats()}\n")


def run_nids():
    from nids import ENSA_NIDS, NetworkPacket
    nids = ENSA_NIDS()
    print("\n[NIDS] Running Network Intrusion Detection demo...")
    packets = [
        NetworkPacket("10.50.1.1", "10.50.1.5", "TCP", 55000, 22, "SSH attempt"),
        NetworkPacket("10.50.2.1", "10.50.1.1", "TCP", 44000, 1883, "CONNECT admin:admin"),
    ]
    for pkt in packets:
        alerts = nids.analyze(pkt)
        print(f"  {pkt.src_ip}:{pkt.dst_port} → {len(alerts)} alert(s)")
    print(f"  Summary: {nids.summary()}\n")


def run_dashboard():
    from soc_dashboard import SOCDashboard
    dash = SOCDashboard()
    print("\n[DASHBOARD] Running SOC Dashboard demo...")
    dash.register_device("ETH-SOIL-001", "Oromia", "soil_moisture")
    dash.register_device("ETH-TEMP-002", "Amhara", "temperature")
    dash.update_device("ETH-SOIL-001", 42.5)
    dash.log_event({"device_id": "ETH-SOIL-001", "threat_level": "MEDIUM",
                    "description": "Anomaly detected"})
    dash.print_dashboard()


def main():
    parser = argparse.ArgumentParser(
        description="ENSA Ethiopian Agri-Tech IoT Security Platform"
    )
    parser.add_argument(
        "--mode",
        choices=["monitor", "nids", "dashboard", "all"],
        default="all",
        help="Which module to run",
    )
    args = parser.parse_args()

    print("=" * 62)
    print("  ENSA — ETHIOPIAN AGRI-TECH IoT SECURITY PLATFORM")
    print("  Ethiopian National Security Authority")
    print("=" * 62)

    os.makedirs("data/logs", exist_ok=True)

    if args.mode in ("monitor", "all"):
        run_monitor()
    if args.mode in ("nids", "all"):
        run_nids()
    if args.mode in ("dashboard", "all"):
        run_dashboard()

    print("  Done. Check data/logs/ for output files.")


if __name__ == "__main__":
    main()
