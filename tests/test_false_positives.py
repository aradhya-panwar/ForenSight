"""Tests ensuring benign baseline traffic produces zero false positive alerts."""

from pathlib import Path

from forensight.detectors.brute_force import SSHBruteForceDetector
from forensight.detectors.port_scan import PortScanDetector
from forensight.parser import load_events_from_json


def test_benign_traffic_no_alerts():
    sample_file = Path("/Users/aradhyapanwar/.gemini/antigravity-ide/scratch/forensight/data/samples/benign_traffic.json")
    events = load_events_from_json(sample_file)

    bf_detector = SSHBruteForceDetector(failure_threshold=5, window_seconds=120)
    ps_detector = PortScanDetector(port_threshold=5, window_seconds=180)

    bf_alerts = bf_detector.detect(events)
    ps_alerts = ps_detector.detect(events)

    assert len(bf_alerts) == 0, f"Expected 0 brute-force alerts, got {len(bf_alerts)}"
    assert len(ps_alerts) == 0, f"Expected 0 port scan alerts, got {len(ps_alerts)}"
