# Evaluation Report: Ethiopian Agri-Tech IoT Security Platform

**Author:** Manus AI
**Date:** May 16, 2026

## 1. Executive Summary

The Ethiopian Agri-Tech IoT Security Platform (ENSA) is a robust, multi-layered cybersecurity solution designed to protect precision agriculture IoT networks across Ethiopian farming regions. This evaluation report details the testing, analysis, and enhancements made to the platform, focusing on its real-world applicability and security efficacy.

## 2. Testing Methodology and Scenarios

To evaluate the platform's capabilities, a comprehensive real-life scenario test script (`test_scenario.py`) was developed and executed. The test simulated a typical Ethiopian farm IoT network with devices deployed across multiple regions (Tigray, Oromia, Amhara).

The following scenarios were tested:

1.  **Normal Operation (Tigray Soil Sensor):** Simulated a valid soil moisture reading with a correct HMAC-SHA256 signature. The system successfully authenticated and processed the packet.
2.  **Anomaly Detection (Oromia Temp Sensor Spiking):** Warmed up the anomaly detector with normal temperature readings, followed by a sudden spike (58.0°C). The system correctly identified the statistical anomaly (z-score > 3.0) and raised a `MEDIUM` alert.
3.  **Network Intrusion (Amhara Weather Station Compromise Attempt):** Simulated an SSH brute-force attempt and port scan from an external IP. The NIDS engine successfully detected the port scan, unauthorized external communication, and blocked the SSH brute-force attempt, raising `HIGH` and `CRITICAL` alerts.
4.  **Range Validation Failure (Tampered Data):** Injected an impossible soil moisture value (150.0%). The system correctly quarantined the packet and raised a `MEDIUM` alert for out-of-range data.

## 3. Identified Issues and Fixes

During the initial testing phase, several issues were identified and resolved:

*   **NIDS Rule Definition Error:** The `IDS_Rule` dataclass in `nids.py` was missing the `src_port` attribute, causing an initialization failure. This was fixed by adding `src_port: Optional[int] = None` to the dataclass definition.
*   **HMAC Signature Key Mismatch:** The test script initially used `hmac_sha256` as the key for the signature, but the `IoTSecurityMonitor` expected `signature`. This was corrected in the test script to ensure proper authentication.

## 4. Creative Improvements and Enhancements

To further enhance the platform's capabilities, the following creative improvements were implemented:

*   **Historical Compliance Score Tracking:** The `SOCDashboard` was updated to track and store historical compliance scores over time. This allows ENSA operators to monitor the security posture trend of the IoT network, rather than just viewing a point-in-time snapshot. The dashboard output was also updated to display the last 5 compliance scores.
*   **Real-Life Scenario Simulation:** A dedicated `test_scenario.py` script was created to provide a realistic, end-to-end demonstration of the platform's capabilities, making it easier for stakeholders to understand the system's value.

## 5. Conclusion

The Ethiopian Agri-Tech IoT Security Platform demonstrates a strong foundational architecture for securing agricultural IoT networks. The combination of HMAC authentication, rate limiting, anomaly detection, and a rule-based NIDS provides comprehensive protection against common IoT threats. The implemented fixes and enhancements further solidify the platform's reliability and usability for the Ethiopian National Security Authority.

## References

[1] ENSA Official Technical Documentation | Version 1.0.0
