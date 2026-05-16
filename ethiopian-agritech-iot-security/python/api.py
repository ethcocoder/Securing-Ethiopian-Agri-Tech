"""
====================================================================
ETHIOPIAN AGRI-TECH IoT SECURITY — REST API
ENSA Cybersecurity Project
====================================================================
Module: FastAPI REST API Server
Description: Exposes ENSA security monitoring capabilities via HTTP
====================================================================
"""

import sys
import os
import json
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Any
from contextlib import asynccontextmanager

sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from fastapi import FastAPI, HTTPException, Query, Body
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
import uvicorn

from iot_security_monitor import IoTSecurityMonitor, PacketAuthenticator, ThreatLevel
from nids import ENSA_NIDS, NetworkPacket
from soc_dashboard import SOCDashboard
from encryption import AESGCMEncryptor, KeyRotationManager

# ─── Logging Setup ────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger("ENSA.API")

# ─── Global State ─────────────────────────────────────────────────
monitor = None
nids = None
dashboard = None
authenticator = None
encryptor = None
key_manager = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup and shutdown events."""
    global monitor, nids, dashboard, authenticator, encryptor, key_manager
    
    logger.info("Starting ENSA Security Platform API...")
    monitor = IoTSecurityMonitor()
    nids = ENSA_NIDS()
    dashboard = SOCDashboard()
    authenticator = PacketAuthenticator()
    encryptor = AESGCMEncryptor()
    key_manager = KeyRotationManager()
    logger.info("All components initialized successfully.")
    
    yield
    
    logger.info("Shutting down ENSA Security Platform API...")

# ─── FastAPI App Setup ────────────────────────────────────────────
app = FastAPI(
    title="ENSA Ethiopian Agri-Tech IoT Security Platform",
    description="RESTful API for monitoring and securing agricultural IoT networks",
    version="1.0.0",
    lifespan=lifespan,
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─── Pydantic Models ──────────────────────────────────────────────

class SensorPacketRequest(BaseModel):
    device_id: str = Field(..., description="Unique device identifier")
    region: str = Field(..., description="Ethiopian region")
    sensor_type: str = Field(..., description="Type of sensor")
    value: float = Field(..., description="Sensor reading value")
    location: str = Field(default="Unknown", description="Physical location")
    timestamp: Optional[float] = Field(default=None, description="Unix timestamp")
    signature: str = Field(..., description="HMAC-SHA256 signature")

class NetworkPacketRequest(BaseModel):
    src_ip: str = Field(..., description="Source IP address")
    dst_ip: str = Field(..., description="Destination IP address")
    protocol: str = Field(..., description="Protocol (TCP/UDP/ICMP)")
    src_port: int = Field(..., description="Source port")
    dst_port: int = Field(..., description="Destination port")
    payload: str = Field(default="", description="Packet payload")
    device_id: str = Field(default="UNKNOWN", description="Associated device ID")

class DeviceRegistrationRequest(BaseModel):
    device_id: str = Field(..., description="Unique device identifier")
    region: str = Field(..., description="Ethiopian region")
    sensor_type: str = Field(..., description="Type of sensor")

class AlertResponse(BaseModel):
    alert_id: str
    device_id: str
    threat_level: str
    description: str
    timestamp: str
    action_taken: str
    region: str

class DeviceStatusResponse(BaseModel):
    device_id: str
    region: str
    sensor_type: str
    status: str
    last_seen: str
    last_value: float
    alert_count: int

class ComplianceReportResponse(BaseModel):
    report_id: str
    generated_at: str
    total_devices: int
    online_devices: int
    total_alerts: int
    critical_alerts: int
    ensa_compliance_score: float
    regions_covered: List[str]
    top_threats: List[Dict[str, Any]]

# ─── Health & Status Endpoints ────────────────────────────────────

@app.get("/health", tags=["System"])
async def health_check():
    """Check API health status."""
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "version": "1.0.0"
    }

@app.get("/status", tags=["System"])
async def system_status():
    """Get overall system status."""
    if not monitor or not dashboard:
        raise HTTPException(status_code=503, detail="System not initialized")
    
    stats = monitor.get_stats()
    return {
        "timestamp": datetime.utcnow().isoformat(),
        "packets_processed": stats.get("processed", 0),
        "packets_rejected": stats.get("rejected", 0),
        "alerts_raised": stats.get("alerts", 0),
        "total_devices": len(dashboard._devices),
        "nids_blocked_ips": len(nids.get_blocked_ips()),
    }

# ─── Device Management Endpoints ──────────────────────────────────

@app.post("/devices/register", tags=["Devices"], response_model=Dict[str, str])
async def register_device(request: DeviceRegistrationRequest):
    """Register a new IoT device."""
    if not dashboard:
        raise HTTPException(status_code=503, detail="Dashboard not initialized")
    
    try:
        dashboard.register_device(
            request.device_id,
            request.region,
            request.sensor_type
        )
        return {
            "status": "success",
            "device_id": request.device_id,
            "message": f"Device {request.device_id} registered successfully"
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/devices", tags=["Devices"], response_model=List[DeviceStatusResponse])
async def list_devices():
    """List all registered devices."""
    if not dashboard:
        raise HTTPException(status_code=503, detail="Dashboard not initialized")
    
    devices = []
    for dev_id, dev_status in dashboard._devices.items():
        devices.append(DeviceStatusResponse(
            device_id=dev_status.device_id,
            region=dev_status.region,
            sensor_type=dev_status.sensor_type,
            status=dev_status.status,
            last_seen=dev_status.last_seen,
            last_value=dev_status.last_value,
            alert_count=dev_status.alert_count,
        ))
    return devices

@app.get("/devices/{device_id}", tags=["Devices"], response_model=DeviceStatusResponse)
async def get_device(device_id: str):
    """Get details for a specific device."""
    if not dashboard:
        raise HTTPException(status_code=503, detail="Dashboard not initialized")
    
    if device_id not in dashboard._devices:
        raise HTTPException(status_code=404, detail=f"Device {device_id} not found")
    
    dev = dashboard._devices[device_id]
    return DeviceStatusResponse(
        device_id=dev.device_id,
        region=dev.region,
        sensor_type=dev.sensor_type,
        status=dev.status,
        last_seen=dev.last_seen,
        last_value=dev.last_value,
        alert_count=dev.alert_count,
    )

# ─── Sensor Data Processing Endpoints ─────────────────────────────

@app.post("/packets/process", tags=["Monitoring"], response_model=Dict[str, Any])
async def process_sensor_packet(request: SensorPacketRequest):
    """Process an incoming sensor packet through the security pipeline."""
    if not monitor:
        raise HTTPException(status_code=503, detail="Monitor not initialized")
    
    try:
        packet_dict = {
            "device_id": request.device_id,
            "region": request.region,
            "sensor_type": request.sensor_type,
            "value": request.value,
            "location": request.location,
            "timestamp": request.timestamp or datetime.utcnow().timestamp(),
            "signature": request.signature,
        }
        
        result = monitor.process_packet(packet_dict)
        
        # Update dashboard
        if result["status"] == "OK":
            dashboard.update_device(request.device_id, request.value, "ONLINE")
        
        return {
            "status": result["status"],
            "device_id": request.device_id,
            "timestamp": datetime.utcnow().isoformat(),
            "details": result,
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/packets/analyze-network", tags=["Monitoring"], response_model=Dict[str, Any])
async def analyze_network_packet(request: NetworkPacketRequest):
    """Analyze a network packet for intrusion detection."""
    if not nids:
        raise HTTPException(status_code=503, detail="NIDS not initialized")
    
    try:
        pkt = NetworkPacket(
            src_ip=request.src_ip,
            dst_ip=request.dst_ip,
            protocol=request.protocol,
            src_port=request.src_port,
            dst_port=request.dst_port,
            payload=request.payload,
            device_id=request.device_id,
        )
        
        alerts = nids.analyze(pkt)
        
        return {
            "packet": {
                "src": f"{request.src_ip}:{request.src_port}",
                "dst": f"{request.dst_ip}:{request.dst_port}",
                "protocol": request.protocol,
            },
            "alerts_triggered": len(alerts),
            "alerts": [
                {
                    "rule_id": alert.rule_id,
                    "rule_name": alert.rule_name,
                    "action": alert.action,
                    "severity": alert.severity,
                }
                for alert in alerts
            ],
            "timestamp": datetime.utcnow().isoformat(),
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# ─── Reporting & Analytics Endpoints ──────────────────────────────

@app.get("/reports/compliance", tags=["Reporting"], response_model=ComplianceReportResponse)
async def get_compliance_report():
    """Generate a compliance report."""
    if not dashboard:
        raise HTTPException(status_code=503, detail="Dashboard not initialized")
    
    report = dashboard.generate_report()
    return ComplianceReportResponse(
        report_id=report.report_id,
        generated_at=report.generated_at,
        total_devices=report.total_devices,
        online_devices=report.online_devices,
        total_alerts=report.total_alerts,
        critical_alerts=report.critical_alerts,
        ensa_compliance_score=report.ensa_compliance_score,
        regions_covered=report.regions_covered,
        top_threats=report.top_threats,
    )

@app.get("/reports/alerts", tags=["Reporting"])
async def get_alerts(
    limit: int = Query(100, ge=1, le=1000),
    threat_level: Optional[str] = Query(None),
    device_id: Optional[str] = Query(None),
):
    """Retrieve security alerts with optional filtering."""
    if not dashboard:
        raise HTTPException(status_code=503, detail="Dashboard not initialized")
    
    alerts = dashboard._events
    
    # Filter by threat level
    if threat_level:
        alerts = [a for a in alerts if a.get("threat_level") == threat_level]
    
    # Filter by device ID
    if device_id:
        alerts = [a for a in alerts if a.get("device_id") == device_id]
    
    # Return latest alerts up to limit
    return {
        "total_alerts": len(alerts),
        "returned": min(len(alerts), limit),
        "alerts": alerts[-limit:],
        "timestamp": datetime.utcnow().isoformat(),
    }

@app.get("/reports/blocked-ips", tags=["Reporting"])
async def get_blocked_ips():
    """Get list of blocked IP addresses."""
    if not nids:
        raise HTTPException(status_code=503, detail="NIDS not initialized")
    
    blocked = list(nids.get_blocked_ips())
    return {
        "total_blocked": len(blocked),
        "blocked_ips": blocked,
        "timestamp": datetime.utcnow().isoformat(),
    }

@app.get("/reports/summary", tags=["Reporting"])
async def get_summary():
    """Get a high-level summary of the system."""
    if not monitor or not dashboard or not nids:
        raise HTTPException(status_code=503, detail="System not initialized")
    
    report = dashboard.generate_report()
    monitor_stats = monitor.get_stats()
    
    return {
        "timestamp": datetime.utcnow().isoformat(),
        "devices": {
            "total": report.total_devices,
            "online": report.online_devices,
            "offline": report.total_devices - report.online_devices,
        },
        "security": {
            "total_alerts": report.total_alerts,
            "critical_alerts": report.critical_alerts,
            "blocked_ips": len(nids.get_blocked_ips()),
        },
        "compliance": {
            "score": report.ensa_compliance_score,
            "status": "COMPLIANT" if report.ensa_compliance_score >= 80 else "NON-COMPLIANT",
        },
        "regions_covered": report.regions_covered,
        "top_threats": report.top_threats[:5],
    }

# ─── Encryption & Key Management Endpoints ────────────────────────

@app.post("/crypto/issue-key", tags=["Security"])
async def issue_device_key(device_id: str = Query(...)):
    """Issue a new encryption key for a device."""
    if not key_manager:
        raise HTTPException(status_code=503, detail="Key manager not initialized")
    
    try:
        key = key_manager.issue_key(device_id)
        return {
            "device_id": device_id,
            "key_id": key.get("key_id"),
            "issued_at": key.get("issued_at"),
            "expires_at": key.get("expires_at"),
            "status": "issued",
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/crypto/rotate-key", tags=["Security"])
async def rotate_device_key(device_id: str = Query(...)):
    """Rotate the encryption key for a device."""
    if not key_manager:
        raise HTTPException(status_code=503, detail="Key manager not initialized")
    
    try:
        if not key_manager.needs_rotation(device_id):
            return {
                "device_id": device_id,
                "status": "no_rotation_needed",
                "message": "Key is still valid",
            }
        
        key = key_manager.rotate_key(device_id)
        return {
            "device_id": device_id,
            "key_id": key.get("key_id"),
            "rotated_at": datetime.utcnow().isoformat(),
            "expires_at": key.get("expires_at"),
            "status": "rotated",
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

# ─── Error Handlers ────────────────────────────────────────────────

@app.exception_handler(HTTPException)
async def http_exception_handler(request, exc):
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": exc.detail,
            "timestamp": datetime.utcnow().isoformat(),
        },
    )

# ─── Entry Point ──────────────────────────────────────────────────

if __name__ == "__main__":
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
        log_level="info",
    )
