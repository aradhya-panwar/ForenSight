"""End-to-end integration tests verifying all 4 synthetic scenarios through the complete pipeline."""

from pathlib import Path

from forensight.correlation import correlate_incidents
from forensight.detectors.brute_force import SSHBruteForceDetector
from forensight.detectors.port_scan import PortScanDetector
from forensight.ioc import extract_iocs
from forensight.mitre import get_mitigations_for_techniques
from forensight.parser import load_events_from_json


def run_pipeline(sample_name: str):
    file_path = Path("/Users/aradhyapanwar/.gemini/antigravity-ide/scratch/forensight/data/samples") / sample_name
    events = load_events_from_json(file_path)
    bf = SSHBruteForceDetector()
    ps = PortScanDetector()
    alerts = bf.detect(events) + ps.detect(events)
    incidents = correlate_incidents(events, alerts)
    iocs = extract_iocs(events, alerts)
    return events, alerts, incidents, iocs


def test_scenario_benign():
    events, alerts, incidents, iocs = run_pipeline("benign_traffic.json")
    assert len(events) == 6
    assert len(alerts) == 0
    assert len(incidents) == 0
    assert all(not ioc.is_flagged_threat for ioc in iocs)


def test_scenario_ssh_bruteforce():
    events, alerts, incidents, iocs = run_pipeline("ssh_bruteforce.json")
    assert len(events) == 7
    assert len(alerts) == 1
    assert alerts[0].rule_name == "SSH Brute-Force Detector"
    assert len(incidents) == 1
    assert incidents[0].source_ip == "192.168.1.150"
    flagged = [i for i in iocs if i.is_flagged_threat]
    assert len(flagged) == 1
    assert flagged[0].ip == "192.168.1.150"


def test_scenario_port_scan():
    events, alerts, incidents, iocs = run_pipeline("port_scan.json")
    assert len(events) == 11
    assert len(alerts) == 1
    assert alerts[0].rule_name == "Network Port Scan Detector"
    assert len(incidents) == 1
    assert incidents[0].source_ip == "10.0.0.99"
    flagged = [i for i in iocs if i.is_flagged_threat]
    assert len(flagged) == 1
    assert flagged[0].ip == "10.0.0.99"


def test_scenario_multi_stage():
    events, alerts, incidents, iocs = run_pipeline("multi_stage_incident.json")
    assert len(events) == 12
    assert len(alerts) == 2
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc.source_ip == "198.51.100.42"
    assert inc.risk_score >= 75.0
    assert inc.risk_level == "CRITICAL"
    assert set(inc.mitre_techniques) == {"T1046", "T1110.001"}
    mitigations = get_mitigations_for_techniques(inc.mitre_techniques)
    assert len(mitigations) > 0


def test_uploaded_json_seven_event_pipeline():
    """Verify that uploaded JSON passes through normalization, detection, correlation, and scoring.
    Tests the 7-event synthetic scenario:
    - 2 HTTPS connections
    - 4 failed SSH attempts within 15s
    - 1 successful SSH login 5s later
    """
    import json
    from datetime import datetime, timezone, timedelta

    base_time = datetime(2026, 10, 26, 12, 0, 0, tzinfo=timezone.utc)
    raw_payload = [
        # 2 HTTPS connections
        {
            "timestamp": (base_time).isoformat(),
            "source_ip": "192.168.1.150",
            "destination_ip": "192.168.1.10",
            "destination_port": 443,
            "service": "HTTPS",
            "status": "success",
            "event_type": "network_connection",
        },
        {
            "timestamp": (base_time + timedelta(seconds=2)).isoformat(),
            "source_ip": "192.168.1.150",
            "destination_ip": "192.168.1.10",
            "destination_port": 443,
            "service": "HTTPS",
            "status": "success",
            "event_type": "network_connection",
        },
        # 4 failed SSH attempts within 15s
        {
            "timestamp": (base_time + timedelta(seconds=5)).isoformat(),
            "source_ip": "192.168.1.150",
            "destination_ip": "192.168.1.10",
            "destination_port": 22,
            "service": "SSH",
            "status": "failure",
            "event_type": "auth_attempt",
            "user": "root",
        },
        {
            "timestamp": (base_time + timedelta(seconds=8)).isoformat(),
            "source_ip": "192.168.1.150",
            "destination_ip": "192.168.1.10",
            "destination_port": 22,
            "service": "SSH",
            "status": "failure",
            "event_type": "auth_attempt",
            "user": "admin",
        },
        {
            "timestamp": (base_time + timedelta(seconds=12)).isoformat(),
            "source_ip": "192.168.1.150",
            "destination_ip": "192.168.1.10",
            "destination_port": 22,
            "service": "SSH",
            "status": "failure",
            "event_type": "auth_attempt",
            "user": "ubuntu",
        },
        {
            "timestamp": (base_time + timedelta(seconds=15)).isoformat(),
            "source_ip": "192.168.1.150",
            "destination_ip": "192.168.1.10",
            "destination_port": 22,
            "service": "SSH",
            "status": "failure",
            "event_type": "auth_attempt",
            "user": "test",
        },
        # 1 successful SSH authentication 5s later
        {
            "timestamp": (base_time + timedelta(seconds=20)).isoformat(),
            "source_ip": "192.168.1.150",
            "destination_ip": "192.168.1.10",
            "destination_port": 22,
            "service": "SSH",
            "status": "success",
            "event_type": "auth_attempt",
            "user": "ubuntu",
        },
    ]

    # Test loading from raw JSON bytes (simulating uploaded file stream getvalue())
    json_bytes = json.dumps(raw_payload).encode("utf-8")
    events = load_events_from_json(json_bytes)
    assert len(events) == 7

    # At threshold 5 (default): 4 failures do NOT trigger brute force (4 < 5)
    bf_default = SSHBruteForceDetector(failure_threshold=5, window_seconds=120)
    alerts_default = bf_default.detect(events)
    incidents_default = correlate_incidents(events, alerts_default)
    assert len(alerts_default) == 0
    assert len(incidents_default) == 0

    # At threshold 4: 4 failures trigger brute force, and subsequent success escalates to CRITICAL
    bf_custom = SSHBruteForceDetector(failure_threshold=4, window_seconds=120)
    alerts_custom = bf_custom.detect(events)
    assert len(alerts_custom) == 1
    assert alerts_custom[0].severity == "CRITICAL"
    assert alerts_custom[0].source_ip == "192.168.1.150"
    assert alerts_custom[0].target_ip == "192.168.1.10"
    assert alerts_custom[0].metadata["has_subsequent_success"] is True

    # Correlate into incident
    incidents_custom = correlate_incidents(events, alerts_custom)
    assert len(incidents_custom) == 1
    inc = incidents_custom[0]
    assert inc.source_ip == "192.168.1.150"
    assert inc.risk_score == 45.0
    assert inc.risk_level == "CRITICAL"
    assert "T1110.001" in inc.mitre_techniques

    # Extract IOCs
    iocs = extract_iocs(events, alerts_custom)
    flagged = [i for i in iocs if i.is_flagged_threat]
    assert len(flagged) == 1
    assert flagged[0].ip == "192.168.1.150"

