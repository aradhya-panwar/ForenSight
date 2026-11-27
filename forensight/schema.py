"""Canonical data models for ForenSight using Python dataclasses."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional


@dataclass
class SecurityEvent:
    """Represents a normalized canonical security log event."""
    timestamp: datetime
    source_ip: str
    destination_ip: str
    destination_port: Optional[int] = None
    source_port: Optional[int] = None
    protocol: str = "TCP"
    service: str = "UNKNOWN"
    event_type: str = "generic"
    status: str = "unknown"
    user: Optional[str] = None
    message: str = ""
    raw: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert the SecurityEvent to a serializable dictionary."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "destination_port": self.destination_port,
            "source_port": self.source_port,
            "protocol": self.protocol,
            "service": self.service,
            "event_type": self.event_type,
            "status": self.status,
            "user": self.user,
            "message": self.message,
        }


@dataclass
class DetectionAlert:
    """Represents an alert triggered by a deterministic detection rule."""
    alert_id: str
    rule_name: str
    severity: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    timestamp: datetime
    source_ip: str
    target_ip: str
    description: str
    mitre_technique_id: str
    mitre_tactic: str
    evidence_count: int
    evidence_events: List[SecurityEvent] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert the DetectionAlert to a serializable dictionary."""
        return {
            "alert_id": self.alert_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "timestamp": self.timestamp.isoformat(),
            "source_ip": self.source_ip,
            "target_ip": self.target_ip,
            "description": self.description,
            "mitre_technique_id": self.mitre_technique_id,
            "mitre_tactic": self.mitre_tactic,
            "evidence_count": self.evidence_count,
            "metadata": self.metadata,
        }


@dataclass
class Incident:
    """Represents a correlated incident comprising multiple related events and alerts."""
    incident_id: str
    source_ip: str
    target_ips: List[str]
    start_time: datetime
    end_time: datetime
    alerts: List[DetectionAlert] = field(default_factory=list)
    events: List[SecurityEvent] = field(default_factory=list)
    risk_score: float = 0.0
    risk_level: str = "LOW"  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    score_factors: List[Dict[str, Any]] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert the Incident to a serializable dictionary."""
        return {
            "incident_id": self.incident_id,
            "source_ip": self.source_ip,
            "target_ips": self.target_ips,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat(),
            "alert_count": len(self.alerts),
            "event_count": len(self.events),
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "score_factors": self.score_factors,
            "mitre_techniques": self.mitre_techniques,
        }


@dataclass
class IOCRecord:
    """Represents an Indicator of Compromise (IOC) record for an IP address."""
    ip: str
    category: str  # "SUSPICIOUS_ACTOR", "TARGET_ASSET", "INTERNAL_OBSERVED"
    is_flagged_threat: bool
    detection_count: int
    first_seen: datetime
    last_seen: datetime
    associated_rules: List[str] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Convert the IOCRecord to a serializable dictionary."""
        return {
            "ip": self.ip,
            "category": self.category,
            "is_flagged_threat": self.is_flagged_threat,
            "detection_count": self.detection_count,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "associated_rules": self.associated_rules,
            "notes": self.notes,
        }
