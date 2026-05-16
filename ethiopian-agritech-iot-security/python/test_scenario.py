import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from iot_security_monitor import IoTSecurityMonitor, AlertManager
from nids import ENSA_NIDS, NetworkPacket
from soc_dashboard import SOCDashboard
import time

def run_real_life_scenario():
    print("=========================================================")
    print(" ENSA Real-Life Scenario Test: Ethiopian Farm IoT Network")
    print("=========================================================")

    # 1. Initialize SOC Dashboard
    dashboard = SOCDashboard()
    dashboard.register_device("ETH-SOIL-TIGRAY-001", "Tigray", "soil_moisture")
    dashboard.register_device("ETH-TEMP-OROMIA-002", "Oromia", "temperature")
    dashboard.register_device("ETH-WEATHER-AMHARA-003", "Amhara", "weather_station")

    # 2. Initialize IoT Security Monitor
    monitor = IoTSecurityMonitor()
    
    # 3. Initialize NIDS
    nids = ENSA_NIDS()

    print("\n[SCENARIO 1] Normal Operation (Tigray Soil Sensor)")
    normal_packet = {
        "device_id": "ETH-SOIL-TIGRAY-001",
        "region": "Tigray",
        "sensor_type": "soil_moisture",
        "value": 45.5,
        "timestamp_ms": int(time.time() * 1000),
        "sequence_number": 100
    }
    # Need to add HMAC to simulate valid packet
    from iot_security_monitor import PacketAuthenticator
    auth = PacketAuthenticator()
    normal_packet["signature"] = auth.sign_packet(normal_packet)
    
    result = monitor.process_packet(normal_packet)
    print(f"Result: {result['status']}")
    dashboard.update_device("ETH-SOIL-TIGRAY-001", 45.5)

    print("\n[SCENARIO 2] Anomaly Detection (Oromia Temp Sensor Spiking)")
    for i in range(50):
        # Warm up the anomaly detector with normal values
        pkt = {
            "device_id": "ETH-TEMP-OROMIA-002",
            "region": "Oromia",
            "sensor_type": "temperature",
            "value": 25.0 + (i % 5),
            "timestamp": time.time(),
            "location": "Oromia Farm",
        }
        pkt["signature"] = auth.sign_packet(pkt)
        monitor.process_packet(pkt)
    
    # Send anomalous spike
    spike_pkt = {
        "device_id": "ETH-TEMP-OROMIA-002",
        "region": "Oromia",
        "sensor_type": "temperature",
        "value": 58.0, # High spike
        "timestamp": time.time(),
        "location": "Oromia Farm",
    }
    spike_pkt["signature"] = auth.sign_packet(spike_pkt)
    result = monitor.process_packet(spike_pkt)
    print(f"Spike Result: {result['status']}")
    if result['status'] == 'ANOMALY':
        dashboard.log_event({"device_id": "ETH-TEMP-OROMIA-002", "threat_level": "MEDIUM", "message": "Temperature anomaly detected"})

    print("\n[SCENARIO 3] Network Intrusion (Amhara Weather Station Compromise Attempt)")
    # Simulating a rogue connection attempt to the weather station
    rogue_packet = NetworkPacket(
        src_ip="203.0.113.50", 
        dst_ip="10.50.3.100", 
        protocol="TCP", 
        src_port=4444, 
        dst_port=22,
        payload="SSH-2.0-OpenSSH", 
        device_id="UNKNOWN"
    )
    
    alerts = nids.analyze(rogue_packet)
    for alert in alerts:
        print(f"NIDS Alert: {alert.rule_name} - {alert.action}")
        dashboard.log_event({"device_id": "NETWORK", "threat_level": "HIGH", "message": f"NIDS Alert: {alert.rule_name}"})

    print("\n[SCENARIO 4] Range Validation Failure (Tampered Data)")
    tampered_pkt = {
        "device_id": "ETH-SOIL-TIGRAY-001",
        "region": "Tigray",
        "sensor_type": "soil_moisture",
        "value": 150.0, # Impossible value
        "timestamp": time.time(),
        "location": "Tigray Farm",
    }
    tampered_pkt["signature"] = auth.sign_packet(tampered_pkt)
    result = monitor.process_packet(tampered_pkt)
    print(f"Tampered Result: {result['status']}")
    if result['status'] == 'QUARANTINED':
        dashboard.log_event({"device_id": "ETH-SOIL-TIGRAY-001", "threat_level": "MEDIUM", "message": "Sensor range validation failed"})

    print("\n[FINAL DASHBOARD REPORT]")
    dashboard.print_dashboard()

if __name__ == "__main__":
    run_real_life_scenario()
