"""Incident Correlation Engine for ForenSight.

Correlates disparate security events and detection alerts sharing a common source IP
across a configurable temporal window into unified Incident objects.
"""

import hashlib
from collections import defaultdict
from datetime import timedelta
from typing import Dict, List

from forensight.schema import DetectionAlert, Incident, SecurityEvent
from forensight.scoring import calculate_risk_score


def correlate_incidents(
    events: List[SecurityEvent],
    alerts: List[DetectionAlert],
    window_seconds: int = 1800,  # 30-minute correlation window
) -> List[Incident]:
    """
    Correlate security events and alerts into cohesive Incident timelines.

    Groups alerts by shared source IP. If multiple alerts from the same IP occur within
    window_seconds of each other, they are unified into a single Incident.
    Associated events within the incident time window are attached to reconstruct the timeline.
    """
    if not alerts:
        return []

    # Group alerts by source IP
    alerts_by_ip: Dict[str, List[DetectionAlert]] = defaultdict(list)
    for alert in alerts:
        alerts_by_ip[alert.source_ip].append(alert)

    incidents: List[Incident] = []

    for src_ip, ip_alerts in alerts_by_ip.items():
        # Sort alerts chronologically
        sorted_alerts = sorted(ip_alerts, key=lambda a: a.timestamp)

        # Cluster alerts by temporal window
        clusters: List[List[DetectionAlert]] = []
        current_cluster: List[DetectionAlert] = [sorted_alerts[0]]

        for next_alert in sorted_alerts[1:]:
            # If the next alert is within window_seconds of the cluster's latest alert
            if (next_alert.timestamp - current_cluster[-1].timestamp).total_seconds() <= window_seconds:
                current_cluster.append(next_alert)
            else:
                clusters.append(current_cluster)
                current_cluster = [next_alert]
        clusters.append(current_cluster)

        for cluster in clusters:
            start_time = cluster[0].timestamp
            end_time = cluster[-1].timestamp

            # Buffer window for associated events (e.g. 5 minutes before and after)
            buffer_start = start_time - timedelta(minutes=5)
            buffer_end = end_time + timedelta(minutes=5)

            # Gather all events involving this source IP in this temporal window
            incident_events = [
                ev for ev in events
                if (ev.source_ip == src_ip or ev.destination_ip == src_ip)
                and buffer_start <= ev.timestamp <= buffer_end
            ]
            incident_events.sort(key=lambda e: e.timestamp)

            target_ips = sorted(list({a.target_ip for a in cluster}))
            mitre_techniques = sorted(list({a.mitre_technique_id for a in cluster if a.mitre_technique_id}))

            # Calculate risk score
            score, level, factors = calculate_risk_score(cluster, incident_events)

            # Deterministic incident ID based on entity, temporal boundaries, and constituent alert IDs
            sorted_alert_ids = ",".join(sorted(a.alert_id for a in cluster))
            sorted_target_ips = ",".join(target_ips)
            seed = (
                f"{src_ip}:{start_time.isoformat()}:{end_time.isoformat()}:"
                f"{sorted_target_ips}:{sorted_alert_ids}"
            )
            incident_hash = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8].upper()

            incident = Incident(
                incident_id=f"INC-{src_ip.replace('.', '-')}-{incident_hash}",
                source_ip=src_ip,
                target_ips=target_ips,
                start_time=start_time,
                end_time=end_time,
                alerts=cluster,
                events=incident_events,
                risk_score=score,
                risk_level=level,
                score_factors=factors,
                mitre_techniques=mitre_techniques,
            )
            incidents.append(incident)

    # Sort incidents by risk score descending, then start_time descending
    incidents.sort(key=lambda inc: (inc.risk_score, inc.start_time), reverse=True)
    return incidents
