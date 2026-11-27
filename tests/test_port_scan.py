"""Unit tests for the Port Scan Detector."""

from datetime import datetime, timezone
from pathlib import Path

from forensight.detectors.port_scan import PortScanDetector
from forensight.parser import load_events_from_json
from forensight.schema import SecurityEvent


def test_port_scan_detection():
    sample_file = Path("/Users/aradhyapanwar/.gemini/antigravity-ide/scratch/forensight/data/samples/port_scan.json")
    events = load_events_from_json(sample_file)
    detector = PortScanDetector(port_threshold=5, window_seconds=180)

    alerts = detector.detect(events)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_name == "Network Port Scan Detector"
    assert alert.source_ip == "10.0.0.99"
    assert alert.target_ip == "192.168.1.10"
    assert alert.mitre_technique_id == "T1046"
    assert alert.severity == "HIGH"
    assert alert.metadata["distinct_port_count"] >= 10
    assert 22 in alert.metadata["discovered_open_ports"]
    assert 80 in alert.metadata["discovered_open_ports"]


def test_single_port_flood_not_port_scan():
    """Verify that multiple requests to a single destination port do NOT trigger a port scan."""
    events = [
        SecurityEvent(
            timestamp=datetime(2026, 10, 26, 12, 0, i, tzinfo=timezone.utc),
            source_ip="192.168.1.50",
            destination_ip="192.168.1.10",
            destination_port=443,  # same port for every connection
            service="HTTPS",
            event_type="network_connection",
            status="success",
        )
        for i in range(25)  # 25 rapid requests
    ]
    detector = PortScanDetector(port_threshold=5, window_seconds=180)
    alerts = detector.detect(events)
    # Distinct ports == 1, so 0 port scan alerts should be triggered
    assert len(alerts) == 0
