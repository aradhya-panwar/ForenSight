"""Unit tests for the SSH Brute-Force Detector."""

from datetime import datetime, timezone
from pathlib import Path

from forensight.detectors.brute_force import SSHBruteForceDetector
from forensight.parser import load_events_from_json
from forensight.schema import SecurityEvent


def test_ssh_brute_force_detection():
    sample_file = Path("/Users/aradhyapanwar/.gemini/antigravity-ide/scratch/forensight/data/samples/ssh_bruteforce.json")
    events = load_events_from_json(sample_file)
    detector = SSHBruteForceDetector(failure_threshold=5, window_seconds=120)

    alerts = detector.detect(events)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_name == "SSH Brute-Force Detector"
    assert alert.source_ip == "192.168.1.150"
    assert alert.target_ip == "192.168.1.10"
    assert alert.mitre_technique_id == "T1110.001"
    assert alert.evidence_count == 7
    assert "admin" in alert.metadata["targeted_users"]
    assert "root" in alert.metadata["targeted_users"]


def test_ssh_brute_force_window_expiration():
    """Verify that failures spaced far apart beyond the window do not trigger an alert."""
    events = [
        SecurityEvent(
            timestamp=datetime(2026, 10, 26, 10, i * 10, 0, tzinfo=timezone.utc),
            source_ip="192.168.1.200",
            destination_ip="192.168.1.10",
            destination_port=22,
            service="SSH",
            event_type="auth_attempt",
            status="failure",
            user=f"user_{i}",
        )
        for i in range(5)  # 5 failures, but 10 minutes apart each
    ]
    detector = SSHBruteForceDetector(failure_threshold=5, window_seconds=120)
    alerts = detector.detect(events)
    assert len(alerts) == 0


def test_ssh_brute_force_with_suspicious_success():
    """Verify that five failures followed by a successful login trigger a suspicious-authentication alert
    without claiming compromise is confirmed."""
    events = [
        SecurityEvent(
            timestamp=datetime(2026, 10, 26, 11, 0, i * 5, tzinfo=timezone.utc),
            source_ip="192.168.1.150",
            destination_ip="192.168.1.10",
            destination_port=22,
            service="SSH",
            event_type="auth_attempt",
            status="failure",
            user="admin",
        )
        for i in range(5)
    ]
    # Add subsequent successful authentication
    events.append(
        SecurityEvent(
            timestamp=datetime(2026, 10, 26, 11, 0, 30, tzinfo=timezone.utc),
            source_ip="192.168.1.150",
            destination_ip="192.168.1.10",
            destination_port=22,
            service="SSH",
            event_type="auth_attempt",
            status="success",
            user="admin",
        )
    )
    detector = SSHBruteForceDetector(failure_threshold=5, window_seconds=120)
    alerts = detector.detect(events)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.severity == "CRITICAL"
    assert alert.metadata["has_subsequent_success"] is True
    assert alert.metadata["authenticated_user"] == "admin"
    assert alert.source_ip == "192.168.1.150"
    assert alert.target_ip == "192.168.1.10"
    assert len(alert.evidence_events) == 6

    # Verify evidence-grounded wording and that compromise is not claimed as confirmed
    expected_phrase = (
        "Repeated SSH authentication failures followed by a successful login; "
        "investigate whether the login was authorized."
    )
    assert expected_phrase in alert.description
    assert "admin" in alert.description
    assert "succeeded!" not in alert.description.lower()
    assert "compromise is confirmed" not in alert.description.lower()


def test_four_failures_below_threshold_five_no_alert():
    """Verify that 4 failures do not trigger an alert when threshold is 5, even with subsequent success."""
    events = [
        SecurityEvent(
            timestamp=datetime(2026, 10, 26, 11, 0, i * 4, tzinfo=timezone.utc),
            source_ip="192.168.1.150",
            destination_ip="192.168.1.10",
            destination_port=22,
            service="SSH",
            event_type="auth_attempt",
            status="failure",
            user="user",
        )
        for i in range(4)
    ]
    # Subsequent successful login
    events.append(
        SecurityEvent(
            timestamp=datetime(2026, 10, 26, 11, 0, 25, tzinfo=timezone.utc),
            source_ip="192.168.1.150",
            destination_ip="192.168.1.10",
            destination_port=22,
            service="SSH",
            event_type="auth_attempt",
            status="success",
            user="user",
        )
    )
    detector = SSHBruteForceDetector(failure_threshold=5, window_seconds=120)
    alerts = detector.detect(events)
    assert len(alerts) == 0


def test_four_failures_threshold_four_within_window_triggers_alert():
    """Verify that 4 failures trigger an alert when threshold is 4, and escalates to CRITICAL on success."""
    events = [
        SecurityEvent(
            timestamp=datetime(2026, 10, 26, 11, 0, i * 4, tzinfo=timezone.utc),
            source_ip="192.168.1.150",
            destination_ip="192.168.1.10",
            destination_port=22,
            service="SSH",
            event_type="auth_attempt",
            status="failure",
            user="user",
        )
        for i in range(4)
    ]
    # Without success: triggers MEDIUM alert
    detector_no_success = SSHBruteForceDetector(failure_threshold=4, window_seconds=120)
    alerts_no_success = detector_no_success.detect(events)
    assert len(alerts_no_success) == 1
    assert alerts_no_success[0].severity == "MEDIUM"

    # With subsequent success: escalates to CRITICAL
    events.append(
        SecurityEvent(
            timestamp=datetime(2026, 10, 26, 11, 0, 25, tzinfo=timezone.utc),
            source_ip="192.168.1.150",
            destination_ip="192.168.1.10",
            destination_port=22,
            service="SSH",
            event_type="auth_attempt",
            status="success",
            user="user",
        )
    )
    detector_with_success = SSHBruteForceDetector(failure_threshold=4, window_seconds=120)
    alerts_with_success = detector_with_success.detect(events)
    assert len(alerts_with_success) == 1
    assert alerts_with_success[0].severity == "CRITICAL"
    assert alerts_with_success[0].metadata["has_subsequent_success"] is True


def test_four_failures_outside_window_no_alert():
    """Verify that 4 failures spread across 300 seconds (outside 120s window) do NOT trigger an alert."""
    from datetime import timedelta
    base = datetime(2026, 10, 26, 11, 0, 0, tzinfo=timezone.utc)
    events = [
        SecurityEvent(
            timestamp=base + timedelta(seconds=i * 100),  # 0s, 100s, 200s, 300s
            source_ip="192.168.1.150",
            destination_ip="192.168.1.10",
            destination_port=22,
            service="SSH",
            event_type="auth_attempt",
            status="failure",
            user="user",
        )
        for i in range(4)
    ]
    detector = SSHBruteForceDetector(failure_threshold=4, window_seconds=120)
    alerts = detector.detect(events)
    assert len(alerts) == 0

