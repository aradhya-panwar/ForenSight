"""SSH Brute-Force Detection Engine.

Detects repeated failed authentication attempts against SSH within a rolling time window.
Identifies potential credential stuffing, password spraying, or dictionary attacks.
Elevates severity if a successful authentication follows the burst of failures.
"""

import hashlib
from collections import defaultdict
from datetime import timedelta
from typing import Dict, List, Tuple

from forensight.detectors.base import BaseDetector
from forensight.schema import DetectionAlert, SecurityEvent


class SSHBruteForceDetector(BaseDetector):
    """Deterministic SSH Brute-Force Detector."""

    name: str = "SSH Brute-Force Detector"
    rule_id: str = "RULE-SSH-BRUTE-FORCE"
    description: str = "Excessive failed SSH authentication attempts within a temporal window"
    mitre_technique_id: str = "T1110.001"
    mitre_tactic: str = "Credential Access"

    def __init__(self, failure_threshold: int = 5, window_seconds: int = 120):
        self.failure_threshold = failure_threshold
        self.window_seconds = window_seconds

    def _is_ssh_event(self, event: SecurityEvent) -> bool:
        """Determine if an event is an SSH authentication event."""
        if event.service == "SSH" or event.destination_port == 22:
            return True
        if event.event_type == "auth_attempt":
            return True
        return False

    def detect(self, events: List[SecurityEvent]) -> List[DetectionAlert]:
        alerts: List[DetectionAlert] = []
        if not events:
            return alerts

        # Group chronologically sorted events by (source_ip, destination_ip)
        pairs: Dict[Tuple[str, str], List[SecurityEvent]] = defaultdict(list)
        for ev in events:
            if self._is_ssh_event(ev):
                pairs[(ev.source_ip, ev.destination_ip)].append(ev)

        for (src_ip, dst_ip), stream in pairs.items():
            if src_ip in ("0.0.0.0", "127.0.0.1", ""):
                continue

            # Sliding window over failure events
            i = 0
            while i < len(stream):
                if stream[i].status != "failure":
                    i += 1
                    continue

                window_start = stream[i].timestamp
                window_end = window_start + timedelta(seconds=self.window_seconds)

                # Collect all failed events within this window
                window_failures = [
                    ev for ev in stream[i:]
                    if ev.status == "failure" and ev.timestamp <= window_end
                ]

                if len(window_failures) >= self.failure_threshold:
                    # Check for subsequent successful login within 5 minutes after window
                    post_window_end = window_end + timedelta(seconds=300)
                    success_events = [
                        ev for ev in stream
                        if ev.status == "success" and window_start <= ev.timestamp <= post_window_end
                    ]

                    has_success = len(success_events) > 0
                    compromised_user = success_events[0].user if has_success else None

                    # Determine severity
                    if has_success:
                        severity = "CRITICAL"
                        desc = (
                            f"Repeated SSH authentication failures followed by a successful login; "
                            f"investigate whether the login was authorized. Detected {len(window_failures)} "
                            f"failed attempt(s) followed by successful authentication as user '{compromised_user}' "
                            f"from {src_ip} targeting {dst_ip}."
                        )
                    elif len(window_failures) >= self.failure_threshold * 2:
                        severity = "HIGH"
                        desc = (
                            f"Heavy SSH Brute-Force attack detected from {src_ip}: {len(window_failures)} "
                            f"failed attempts within {self.window_seconds}s."
                        )
                    else:
                        severity = "MEDIUM"
                        desc = (
                            f"SSH Brute-Force activity detected from {src_ip}: {len(window_failures)} "
                            f"failed attempts within {self.window_seconds}s."
                        )

                    unique_users = sorted(list({ev.user for ev in window_failures if ev.user}))

                    # Deterministic alert ID based on rule, endpoints, timestamps, and failure count
                    seed = (
                        f"{self.rule_id}:{src_ip}:{dst_ip}:"
                        f"{window_failures[0].timestamp.isoformat()}:"
                        f"{window_failures[-1].timestamp.isoformat()}:"
                        f"{len(window_failures)}"
                    )
                    alert_hash = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8]

                    alert = DetectionAlert(
                        alert_id=f"alert-ssh-{alert_hash}",
                        rule_name=self.name,
                        severity=severity,
                        timestamp=window_failures[-1].timestamp,
                        source_ip=src_ip,
                        target_ip=dst_ip,
                        description=desc,
                        mitre_technique_id=self.mitre_technique_id,
                        mitre_tactic=self.mitre_tactic,
                        evidence_count=len(window_failures) + (len(success_events) if has_success else 0),
                        evidence_events=window_failures + (success_events if has_success else []),
                        metadata={
                            "failure_count": len(window_failures),
                            "targeted_users": unique_users,
                            "has_subsequent_success": has_success,
                            "authenticated_user": compromised_user,
                            "compromised_user": compromised_user,
                            "window_seconds": self.window_seconds,
                        },
                    )
                    alerts.append(alert)

                    # Advance pointer beyond current cluster
                    last_failure_in_cluster = window_failures[-1]
                    i = stream.index(last_failure_in_cluster) + 1
                else:
                    i += 1

        return alerts
