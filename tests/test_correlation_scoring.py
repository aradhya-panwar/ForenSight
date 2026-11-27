"""Unit tests for incident correlation, risk scoring, and IOC extraction."""

from datetime import datetime, timezone
from pathlib import Path

from forensight.correlation import correlate_incidents
from forensight.detectors.brute_force import SSHBruteForceDetector
from forensight.detectors.port_scan import PortScanDetector
from forensight.ioc import extract_iocs, is_valid_ip
from forensight.mitre import get_mitigations_for_techniques, get_technique_info
from forensight.parser import load_events_from_json
from forensight.schema import DetectionAlert, Incident, SecurityEvent
from forensight.scoring import calculate_risk_score


def test_ip_validation():
    assert is_valid_ip("192.168.1.1") is True
    assert is_valid_ip("10.0.0.99") is True
    assert is_valid_ip("999.999.999.999") is False
    assert is_valid_ip("not-an-ip") is False


def test_multi_stage_incident_correlation_and_scoring():
    multi_file = Path("/Users/aradhyapanwar/.gemini/antigravity-ide/scratch/forensight/data/samples/multi_stage_incident.json")
    events = load_events_from_json(multi_file)

    bf_detector = SSHBruteForceDetector(failure_threshold=5, window_seconds=120)
    ps_detector = PortScanDetector(port_threshold=5, window_seconds=180)

    alerts = bf_detector.detect(events) + ps_detector.detect(events)
    assert len(alerts) == 2

    # Verify both rules triggered
    rule_names = {a.rule_name for a in alerts}
    assert "SSH Brute-Force Detector" in rule_names
    assert "Network Port Scan Detector" in rule_names

    # Correlate into incidents
    incidents = correlate_incidents(events, alerts, window_seconds=1800)
    assert len(incidents) == 1

    inc = incidents[0]
    assert inc.source_ip == "198.51.100.42"
    assert "10.10.1.5" in inc.target_ips
    assert len(inc.alerts) == 2
    assert "T1046" in inc.mitre_techniques
    assert "T1110.001" in inc.mitre_techniques

    # Check risk scoring:
    # 12 (Medium Port Scan) + 45 (Critical SSH Brute Force) + 15 (Synergy) + 0 (No Double Count) + 5 (Volume >= 10) = 77.0
    assert inc.risk_score == 77.0
    assert inc.risk_level == "CRITICAL"
    factor_names = [f["factor"] for f in inc.score_factors]
    assert any("Multi-Stage Attack Lifecycle" in f for f in factor_names)

    # Verify that the success evidence is accounted for without double counting
    success_factors = [f for f in inc.score_factors if "Subsequent Authentication Success" in f["factor"]]
    assert len(success_factors) == 1
    assert success_factors[0]["points"] == 0.0
    assert "prevent double counting" in success_factors[0]["explanation"]

    # Check IOC extraction
    iocs = extract_iocs(events, alerts)
    iocs_by_ip = {ioc.ip: ioc for ioc in iocs}

    assert "198.51.100.42" in iocs_by_ip
    assert iocs_by_ip["198.51.100.42"].category == "SUSPICIOUS_ACTOR"
    assert iocs_by_ip["198.51.100.42"].is_flagged_threat is True

    assert "10.10.1.5" in iocs_by_ip
    assert iocs_by_ip["10.10.1.5"].category == "TARGET_ASSET"
    assert iocs_by_ip["10.10.1.5"].is_flagged_threat is False


def test_no_double_counting_success_evidence():
    """Verify that an alert with CRITICAL severity reflecting authentication success does not receive +20 again."""
    alert = DetectionAlert(
        alert_id="alert-1",
        rule_name="SSH Brute-Force Detector",
        severity="CRITICAL",
        timestamp=datetime(2026, 10, 26, 12, 0, 0, tzinfo=timezone.utc),
        source_ip="192.168.1.150",
        target_ip="192.168.1.10",
        description="Repeated failures followed by success",
        mitre_technique_id="T1110.001",
        mitre_tactic="Credential Access",
        evidence_count=6,
        metadata={"has_subsequent_success": True},
    )
    score, level, factors = calculate_risk_score([alert], events=[])
    # Alert base points: 45.0. Success factor should award 0.0 to prevent double counting.
    assert score == 45.0
    success_factors = [f for f in factors if "Subsequent Authentication Success" in f["factor"]]
    assert len(success_factors) == 1
    assert success_factors[0]["points"] == 0.0


def test_incident_risk_level_not_lower_than_alert_severity():
    """Verify that an incident's risk level is never lower than its highest constituent alert,
    even when numeric score alone falls below the category threshold."""
    alert = DetectionAlert(
        alert_id="alert-standalone-critical",
        rule_name="Custom Critical Alert",
        severity="CRITICAL",
        timestamp=datetime(2026, 10, 26, 12, 0, 0, tzinfo=timezone.utc),
        source_ip="192.168.1.150",
        target_ip="192.168.1.10",
        description="Standalone critical event",
        mitre_technique_id="T0000",
        mitre_tactic="Initial Access",
        evidence_count=1,
    )
    score, risk_level, factors = calculate_risk_score([alert], events=[])
    # Continuous numeric heuristic score is preserved
    assert score == 45.0
    # Incident severity level reflects the constituent alert floor
    assert risk_level == "CRITICAL"
    assert any("Incident Risk Floor Enforcement" in f["factor"] for f in factors)


def test_benign_traffic_ioc_neutrality():
    benign_file = Path("/Users/aradhyapanwar/.gemini/antigravity-ide/scratch/forensight/data/samples/benign_traffic.json")
    events = load_events_from_json(benign_file)

    bf_detector = SSHBruteForceDetector()
    ps_detector = PortScanDetector()
    alerts = bf_detector.detect(events) + ps_detector.detect(events)

    assert len(alerts) == 0
    incidents = correlate_incidents(events, alerts)
    assert len(incidents) == 0

    iocs = extract_iocs(events, alerts)
    for ioc in iocs:
        assert ioc.category == "OBSERVED_NEUTRAL"
        assert ioc.is_flagged_threat is False
        assert ioc.detection_count == 0


def test_mitre_mapping_and_mitigations():
    info = get_technique_info("T1110.001")
    assert info is not None
    assert info["technique_name"] == "Brute Force: Password Guessing"

    mitigations = get_mitigations_for_techniques(["T1110.001", "T1046"])
    assert len(mitigations) >= 4
    mit_names = [m["name"] for m in mitigations]
    assert "Multi-Factor Authentication (MFA)" in mit_names
    assert "Filter Network Traffic" in mit_names


def test_alert_and_incident_id_stability_across_reruns():
    """Verify that alert IDs and incident IDs are 100% stable across repeated processing of the same input."""
    multi_file = Path("/Users/aradhyapanwar/.gemini/antigravity-ide/scratch/forensight/data/samples/multi_stage_incident.json")
    events = load_events_from_json(multi_file)

    bf_detector = SSHBruteForceDetector()
    ps_detector = PortScanDetector()

    # Run 1
    alerts_run1 = bf_detector.detect(events) + ps_detector.detect(events)
    incidents_run1 = correlate_incidents(events, alerts_run1)

    # Run 2
    alerts_run2 = bf_detector.detect(events) + ps_detector.detect(events)
    incidents_run2 = correlate_incidents(events, alerts_run2)

    # Run 3
    alerts_run3 = bf_detector.detect(events) + ps_detector.detect(events)
    incidents_run3 = correlate_incidents(events, alerts_run3)

    # Alert IDs must be completely identical across runs
    alert_ids_1 = [a.alert_id for a in alerts_run1]
    alert_ids_2 = [a.alert_id for a in alerts_run2]
    alert_ids_3 = [a.alert_id for a in alerts_run3]
    assert alert_ids_1 == alert_ids_2 == alert_ids_3

    # Incident IDs must be completely identical across runs
    incident_ids_1 = [inc.incident_id for inc in incidents_run1]
    incident_ids_2 = [inc.incident_id for inc in incidents_run2]
    incident_ids_3 = [inc.incident_id for inc in incidents_run3]
    assert incident_ids_1 == incident_ids_2 == incident_ids_3

    # Rule-rationale factor strings must also be completely identical across runs
    factors_1 = [f["explanation"] for f in incidents_run1[0].score_factors]
    factors_2 = [f["explanation"] for f in incidents_run2[0].score_factors]
    factors_3 = [f["explanation"] for f in incidents_run3[0].score_factors]
    assert factors_1 == factors_2 == factors_3


def test_distinct_detections_receive_distinct_ids():
    """Verify that distinct detections across different targets, rules, or timestamps produce distinct IDs."""
    bf_detector = SSHBruteForceDetector()

    # Host A events
    events_a = [
        SecurityEvent(
            timestamp=datetime(2026, 10, 26, 10, 0, i, tzinfo=timezone.utc),
            source_ip="192.168.1.150",
            destination_ip="10.0.0.1",
            destination_port=22,
            service="SSH",
            event_type="auth_attempt",
            status="failure",
            user="root",
        )
        for i in range(5)
    ]
    # Host B events (different destination)
    events_b = [
        SecurityEvent(
            timestamp=datetime(2026, 10, 26, 10, 0, i, tzinfo=timezone.utc),
            source_ip="192.168.1.150",
            destination_ip="10.0.0.2",
            destination_port=22,
            service="SSH",
            event_type="auth_attempt",
            status="failure",
            user="root",
        )
        for i in range(5)
    ]
    # Host C events (different timestamp window)
    events_c = [
        SecurityEvent(
            timestamp=datetime(2026, 10, 26, 15, 0, i, tzinfo=timezone.utc),
            source_ip="192.168.1.150",
            destination_ip="10.0.0.1",
            destination_port=22,
            service="SSH",
            event_type="auth_attempt",
            status="failure",
            user="root",
        )
        for i in range(5)
    ]

    alert_a = bf_detector.detect(events_a)[0]
    alert_b = bf_detector.detect(events_b)[0]
    alert_c = bf_detector.detect(events_c)[0]

    # Verify all alert IDs are distinct
    assert alert_a.alert_id != alert_b.alert_id
    assert alert_a.alert_id != alert_c.alert_id
    assert alert_b.alert_id != alert_c.alert_id

    # Verify incidents correlated for distinct clusters also receive distinct IDs
    inc_a = correlate_incidents(events_a, [alert_a])[0]
    inc_b = correlate_incidents(events_b, [alert_b])[0]
    inc_c = correlate_incidents(events_c, [alert_c])[0]

    assert inc_a.incident_id != inc_b.incident_id
    assert inc_a.incident_id != inc_c.incident_id
    assert inc_b.incident_id != inc_c.incident_id


def test_score_based_boundary_thresholds():
    """Verify numeric risk score to severity mapping across exact boundary values:
    0 (INFORMATIONAL), 24 (LOW), 25 (MEDIUM), 49 (MEDIUM), 50 (HIGH), 74 (HIGH), 75 (CRITICAL), 100 (CRITICAL).
    """
    # 0.0 with no alerts and no events -> INFORMATIONAL
    score, level, _ = calculate_risk_score([], [])
    assert score == 0.0
    assert level == "INFORMATIONAL"

    # Helper to construct a synthetic alert with specific severity
    def make_alert(severity: str, alert_id: str = "alert-test") -> DetectionAlert:
        return DetectionAlert(
            alert_id=alert_id,
            rule_name="Test Rule",
            severity=severity,
            timestamp=datetime(2026, 10, 28, 12, 0, 0, tzinfo=timezone.utc),
            source_ip="192.0.2.1",
            target_ip="10.0.0.1",
            description="Test alert",
            evidence_count=1,
            mitre_technique_id="T1000",
            mitre_tactic="Initial Access",
        )

    # LOW alert contributes 5.0 pts -> LOW
    score, level, _ = calculate_risk_score([make_alert("LOW")], [])
    assert score == 5.0
    assert level == "LOW"

    # Two LOW alerts (10.0 pts) + 10 events (5.0 pts) = 15.0 pts -> LOW (< 25)
    dummy_events = [
        SecurityEvent(
            timestamp=datetime(2026, 10, 28, 12, 0, i, tzinfo=timezone.utc),
            source_ip="192.0.2.1",
            destination_ip="10.0.0.1",
            destination_port=80,
            status="failure",
        )
        for i in range(10)
    ]
    score, level, _ = calculate_risk_score([make_alert("LOW", "a1"), make_alert("LOW", "a2")], dummy_events)
    assert score == 15.0
    assert level == "LOW"

    # Two MEDIUM alerts = 24.0 pts (12.0 each) -> LOW boundary (24.0 < 25.0)
    # constituent alerts are MEDIUM, so floor policy elevates to MEDIUM
    score, level, _ = calculate_risk_score([make_alert("MEDIUM", "a1"), make_alert("MEDIUM", "a2")], [])
    assert score == 24.0
    assert level == "MEDIUM"  # alert floor enforcement

    # HIGH alert (25.0 pts) -> 25.0 boundary -> MEDIUM by score, HIGH by constituent alert
    score, level, _ = calculate_risk_score([make_alert("HIGH")], [])
    assert score == 25.0
    assert level == "HIGH"  # alert floor enforcement

    # Two HIGH alerts = 50.0 pts -> HIGH boundary (>= 50.0)
    score, level, _ = calculate_risk_score([make_alert("HIGH", "h1"), make_alert("HIGH", "h2")], [])
    assert score == 50.0
    assert level == "HIGH"

    # Two HIGH alerts (50.0) + T1046/T1110.001 synergy (15.0) + 10 events (5.0) + 4 failures = 70.0
    # Add CRITICAL alert (45.0) + HIGH alert (25.0) + 10 events (5.0) = 75.0 -> CRITICAL boundary (>= 75.0)
    score, level, _ = calculate_risk_score([make_alert("CRITICAL", "c1"), make_alert("HIGH", "h1")], dummy_events)
    assert score == 75.0
    assert level == "CRITICAL"

    # Max clamp at 100.0
    multiple_crit = [make_alert("CRITICAL", f"c{i}") for i in range(5)]  # 5 * 45 = 225
    score, level, _ = calculate_risk_score(multiple_crit, [])
    assert score == 100.0
    assert level == "CRITICAL"


def test_incident_risk_floor_policy_45_critical_explanation():
    """Verify the exact reason score 45 is classified as CRITICAL:
    A single CRITICAL alert (such as brute force with credential compromise) contributes 45.0 points.
    While 45.0 alone falls into the MEDIUM score bracket, the Alert-Floor Policy ensures an incident
    containing a CRITICAL threat is never downgraded to MEDIUM.
    """
    crit_alert = DetectionAlert(
        alert_id="alert-ssh-compromise",
        rule_name="SSH Brute-Force Detector",
        severity="CRITICAL",
        timestamp=datetime(2026, 10, 28, 12, 0, 0, tzinfo=timezone.utc),
        source_ip="198.51.100.77",
        target_ip="10.10.1.10",
        description="SSH brute force followed by successful authentication",
        evidence_count=6,
        mitre_technique_id="T1110.001",
        mitre_tactic="Credential Access",
        metadata={"has_subsequent_success": True},
    )
    score, risk_level, factors = calculate_risk_score([crit_alert], [])
    assert score == 45.0
    assert risk_level == "CRITICAL"

    # Verify that score factor explains the alert floor enforcement
    floor_factors = [f for f in factors if "Incident Risk Floor Enforcement" in f["factor"]]
    assert len(floor_factors) == 1
    assert floor_factors[0]["points"] == 0.0
    assert "Incident risk classification set to CRITICAL to match the most severe" in floor_factors[0]["explanation"]


def test_forensight_multi_attack_demo_pipeline():
    """Verify the multi-source-IP dataset forensight_multi_attack_demo.json:
    - 203.0.113.50 (Port reconnaissance)
    - 198.51.100.77 (SSH brute-force)
    - 192.0.2.66 (Port probing followed by SSH compromise)
    - Benign background traffic (neutral, no alerts)
    """
    demo_file = Path(__file__).parent.parent / "forensight_multi_attack_demo.json"
    assert demo_file.exists(), "forensight_multi_attack_demo.json must exist"

    events = load_events_from_json(demo_file)
    assert len(events) >= 20

    bf_detector = SSHBruteForceDetector()
    ps_detector = PortScanDetector()
    alerts = bf_detector.detect(events) + ps_detector.detect(events)

    # 4 alerts triggered across the 3 attacking IPs
    assert len(alerts) == 4
    alert_sources = {a.source_ip for a in alerts}
    assert alert_sources == {"203.0.113.50", "198.51.100.77", "192.0.2.66"}

    # Correlate into incidents
    incidents = correlate_incidents(events, alerts)
    assert len(incidents) == 3

    inc_sources = {inc.source_ip for inc in incidents}
    assert inc_sources == {"203.0.113.50", "198.51.100.77", "192.0.2.66"}

    # Check multi-stage correlation for 192.0.2.66
    inc_66 = next(i for i in incidents if i.source_ip == "192.0.2.66")
    assert len(inc_66.alerts) == 2
    rule_names = {a.rule_name for a in inc_66.alerts}
    assert "SSH Brute-Force Detector" in rule_names
    assert "Network Port Scan Detector" in rule_names
    assert inc_66.risk_level == "CRITICAL"
    assert inc_66.risk_score == 77.0

    # Check that benign IPs did NOT trigger any alerts or incidents
    benign_ips = {"10.10.1.100", "192.168.1.25"}
    assert not benign_ips.intersection(alert_sources)
    assert not benign_ips.intersection(inc_sources)

    # Check IOC extraction
    iocs = extract_iocs(events, alerts)
    flagged_ips = {i.ip for i in iocs if i.is_flagged_threat}
    assert flagged_ips == {"203.0.113.50", "198.51.100.77", "192.0.2.66"}

    neutral_ips = {i.ip for i in iocs if i.category == "OBSERVED_NEUTRAL"}
    assert "10.10.1.100" in neutral_ips
    assert "192.168.1.25" in neutral_ips

