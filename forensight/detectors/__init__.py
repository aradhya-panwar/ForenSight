"""Detection modules for ForenSight."""

from forensight.detectors.base import BaseDetector
from forensight.detectors.brute_force import SSHBruteForceDetector
from forensight.detectors.port_scan import PortScanDetector

__all__ = ["BaseDetector", "SSHBruteForceDetector", "PortScanDetector"]
