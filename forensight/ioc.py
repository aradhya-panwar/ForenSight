"""Indicator of Compromise (IOC) Extraction and Validation Module.

Extracts, validates, and categorizes IP addresses from security events and alerts.
Critically, avoids labeling all observed IPs as malicious:
- Categorizes IPs as SUSPICIOUS_ACTOR, TARGET_ASSET, or OBSERVED_NEUTRAL.
- Performs RFC 1918 / IPv4 format validation.
"""

import ipaddress
from collections import defaultdict
from typing import Dict, List, Optional, Set

from forensight.schema import DetectionAlert, IOCRecord, SecurityEvent


def is_valid_ip(ip_str: str) -> bool:
    """Validate whether a string is a legitimate IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(ip_str.strip())
        return True
    except ValueError:
        return False


def extract_iocs(
    events: List[SecurityEvent],
    alerts: List[DetectionAlert],
) -> List[IOCRecord]:
    """
    Extract and categorize IP addresses observed across events and alerts.

    Does NOT mark all IPs as malicious:
    - SUSPICIOUS_ACTOR: Source IP of detected threat alerts (is_flagged_threat = True).
    - TARGET_ASSET: Destination IP targeted by attacks, but not initiating threats (is_flagged_threat = False).
    - OBSERVED_NEUTRAL: IP observed only in routine or non-alerting communication (is_flagged_threat = False).
    """
    if not events and not alerts:
        return []

    # Map alert sources and targets
    alerting_source_ips: Dict[str, List[str]] = defaultdict(list)
    alerting_target_ips: Set[str] = set()

    for alert in alerts:
        alerting_source_ips[alert.source_ip].append(alert.rule_name)
        alerting_target_ips.add(alert.target_ip)

    # Track activity metrics per valid IP
    ip_events: Dict[str, List[SecurityEvent]] = defaultdict(list)
    for ev in events:
        if is_valid_ip(ev.source_ip):
            ip_events[ev.source_ip].append(ev)
        if is_valid_ip(ev.destination_ip):
            ip_events[ev.destination_ip].append(ev)

    ioc_records: List[IOCRecord] = []

    for ip_str, related_events in ip_events.items():
        if ip_str in ("0.0.0.0", "127.0.0.1", "255.255.255.255"):
            continue

        sorted_evs = sorted(related_events, key=lambda e: e.timestamp)
        first_seen = sorted_evs[0].timestamp
        last_seen = sorted_evs[-1].timestamp
        total_count = len(sorted_evs)

        ip_obj = ipaddress.ip_address(ip_str)
        ip_type = "Private (RFC 1918)" if ip_obj.is_private else "Public Routable"

        if ip_str in alerting_source_ips:
            rules = sorted(list(set(alerting_source_ips[ip_str])))
            record = IOCRecord(
                ip=ip_str,
                category="SUSPICIOUS_ACTOR",
                is_flagged_threat=True,
                detection_count=len(alerting_source_ips[ip_str]),
                first_seen=first_seen,
                last_seen=last_seen,
                associated_rules=rules,
                notes=f"Flagged threat source ({ip_type}). Triggered {len(rules)} detection rule(s): {', '.join(rules)}.",
            )
        elif ip_str in alerting_target_ips:
            record = IOCRecord(
                ip=ip_str,
                category="TARGET_ASSET",
                is_flagged_threat=False,
                detection_count=0,
                first_seen=first_seen,
                last_seen=last_seen,
                associated_rules=[],
                notes=f"Targeted internal asset ({ip_type}). Received probe/connection attempts from external entities.",
            )
        else:
            record = IOCRecord(
                ip=ip_str,
                category="OBSERVED_NEUTRAL",
                is_flagged_threat=False,
                detection_count=0,
                first_seen=first_seen,
                last_seen=last_seen,
                associated_rules=[],
                notes=f"Benign observed host ({ip_type}) participating in standard baseline network activity.",
            )

        ioc_records.append(record)

    # Sort: Flagged threats first, then target assets, then neutral
    order_map = {"SUSPICIOUS_ACTOR": 0, "TARGET_ASSET": 1, "OBSERVED_NEUTRAL": 2}
    ioc_records.sort(key=lambda r: (order_map.get(r.category, 3), r.ip))
    return ioc_records
