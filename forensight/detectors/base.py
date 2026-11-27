"""Base interface for deterministic security detection rules."""

from abc import ABC, abstractmethod
from typing import List

from forensight.schema import DetectionAlert, SecurityEvent


class BaseDetector(ABC):
    """Abstract base class for deterministic detection engines."""

    name: str = "BaseDetector"
    rule_id: str = "RULE-BASE"
    description: str = "Base detection rule"
    mitre_technique_id: str = "T0000"
    mitre_tactic: str = "Unknown"

    @abstractmethod
    def detect(self, events: List[SecurityEvent]) -> List[DetectionAlert]:
        """Inspect a sequence of SecurityEvents and return a list of triggered DetectionAlerts."""
        pass
