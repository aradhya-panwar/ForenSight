"""Port Scan Detection Engine.

Detects network reconnaissance activity where a source IP probes multiple distinct
destination ports on a target host within a rolling temporal window.
"""

import hashlib
from collections import defaultdict
from datetime import timedelta
from typing import Dict, List, Set, Tuple

from forensight.detectors.base import BaseDetector
from forensight.schema import DetectionAlert, SecurityEvent


class PortScanDetector(BaseDetector):
    """Deterministic Port Scan Detector."""

    name: str = "Network Port Scan Detector"
    rule_id: str = "RULE-NET-PORT-SCAN"
    description: str = "Reconnaissance scan probing multiple distinct destination ports on a target"
    mitre_technique_id: str = "T1046"
    mitre_tactic: str = "Discovery"

    def __init__(self, port_threshold: int = 5, window_seconds: int = 180):
        self.port_threshold = port_threshold
        self.window_seconds = window_seconds

    def detect(self, events: List[SecurityEvent]) -> List[DetectionAlert]:
        alerts: List[DetectionAlert] = []
        if not events:
            return alerts

        # Group chronologically sorted events by (source_ip, destination_ip)
        pairs: Dict[Tuple[str, str], List[SecurityEvent]] = defaultdict(list)
        for ev in events:
            if ev.destination_port is not None:
                pairs[(ev.source_ip, ev.destination_ip)].append(ev)

        for (src_ip, dst_ip), stream in pairs.items():
            if src_ip in ("0.0.0.0", "127.0.0.1", ""):
                continue

            i = 0
            while i < len(stream):
                window_start = stream[i].timestamp
                window_end = window_start + timedelta(seconds=self.window_seconds)

                # Events in current window
                window_events = [
                    ev for ev in stream[i:]
                    if ev.timestamp <= window_end
                ]

                distinct_ports: Set[int] = {
                    ev.destination_port for ev in window_events
                    if ev.destination_port is not None
                }

                if len(distinct_ports) >= self.port_threshold:
                    rejected_or_dropped = [
                        ev for ev in window_events
                        if ev.status in ("rejected", "dropped", "failure")
                    ]
                    open_ports = [
                        ev.destination_port for ev in window_events
                        if ev.status == "success" and ev.destination_port is not None
                    ]

                    # Determine severity
                    if len(distinct_ports) >= 10:
                        severity = "HIGH"
                    else:
                        severity = "MEDIUM"

                    desc = (
                        f"Port scan reconnaissance detected from {src_ip} targeting {dst_ip}: "
                        f"{len(distinct_ports)} distinct ports probed across {len(window_events)} attempts "
                        f"in {self.window_seconds}s."
                    )

                    # Deterministic alert ID based on rule, endpoints, timestamps, and probed ports
                    sorted_ports_str = ",".join(str(p) for p in sorted(list(distinct_ports)))
                    seed = (
                        f"{self.rule_id}:{src_ip}:{dst_ip}:"
                        f"{window_events[0].timestamp.isoformat()}:"
                        f"{window_events[-1].timestamp.isoformat()}:"
                        f"{sorted_ports_str}"
                    )
                    alert_hash = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8]

                    alert = DetectionAlert(
                        alert_id=f"alert-scan-{alert_hash}",
                        rule_name=self.name,
                        severity=severity,
                        timestamp=window_events[-1].timestamp,
                        source_ip=src_ip,
                        target_ip=dst_ip,
                        description=desc,
                        mitre_technique_id=self.mitre_technique_id,
                        mitre_tactic=self.mitre_tactic,
                        evidence_count=len(window_events),
                        evidence_events=window_events,
                        metadata={
                            "distinct_port_count": len(distinct_ports),
                            "probed_ports": sorted(list(distinct_ports)),
                            "rejected_or_dropped_count": len(rejected_or_dropped),
                            "discovered_open_ports": sorted(list(set(open_ports))),
                            "window_seconds": self.window_seconds,
                        },
                    )
                    alerts.append(alert)

                    # Advance pointer beyond last event in cluster
                    last_event_in_cluster = window_events[-1]
                    i = stream.index(last_event_in_cluster) + 1
                else:
                    i += 1

        return alerts
