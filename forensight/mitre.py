"""MITRE ATT&CK Mapping Catalog and Mitigation Guidance.

Provides structured mappings from ForenSight detection rules to formal MITRE ATT&CK
tactics, techniques, and actionable defensive mitigations.
"""

from typing import Any, Dict, List, Optional

MITRE_CATALOG: Dict[str, Dict[str, Any]] = {
    "T1110.001": {
        "technique_id": "T1110.001",
        "technique_name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "tactic_id": "TA0006",
        "description": (
            "Adversaries may systematically guess passwords to authenticate against network services "
            "such as SSH, RDP, or web logins without prior knowledge of credentials."
        ),
        "url": "https://attack.mitre.org/techniques/T1110/001/",
        "mitigations": [
            {
                "id": "M1036",
                "name": "Account Use Policies & Lockout",
                "action": "Implement account lockout thresholds and progressive delays following consecutive failed logins.",
            },
            {
                "id": "M1032",
                "name": "Multi-Factor Authentication (MFA)",
                "action": "Enforce mandatory MFA or public-key cryptographic authentication for remote access services.",
            },
            {
                "id": "M1035",
                "name": "Limit Access to Resource over Network",
                "action": "Restrict SSH management ports (port 22) behind a bastion host, VPN, or firewall whitelist.",
            },
        ],
    },
    "T1046": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "tactic_id": "TA0007",
        "description": (
            "Adversaries may enumerate open ports and listening network services to discover active hosts, "
            "vulnerable services, and identify potential avenues for exploitation."
        ),
        "url": "https://attack.mitre.org/techniques/T1046/",
        "mitigations": [
            {
                "id": "M1037",
                "name": "Filter Network Traffic",
                "action": "Enforce perimeter and host-based firewall rules to drop unsolicited SYN packets and port scans.",
            },
            {
                "id": "M1030",
                "name": "Network Segmentation",
                "action": "Isolate critical services and databases into dedicated VLANs/subnets with restrictive security groups.",
            },
            {
                "id": "M1031",
                "name": "Network Intrusion Prevention",
                "action": "Deploy network IDS/IPS rules to detect, rate-limit, and automatically throttle port sweeps.",
            },
        ],
    },
    "T1078": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Initial Access",
        "tactic_id": "TA0001",
        "description": (
            "Adversaries may obtain and abuse credentials of existing legitimate accounts to gain initial access "
            "and evade behavioral detection systems."
        ),
        "url": "https://attack.mitre.org/techniques/T1078/",
        "mitigations": [
            {
                "id": "M1027",
                "name": "Password Policies",
                "action": "Enforce strong, unique passwords and eliminate default or shared credentials across servers.",
            },
            {
                "id": "M1026",
                "name": "Privileged Account Management",
                "action": "Audit authorized user keys and revoke unused or dormant user accounts immediately.",
            },
        ],
    },
}


def get_technique_info(technique_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve MITRE technique metadata by technique ID."""
    return MITRE_CATALOG.get(technique_id)


def get_mitigations_for_techniques(technique_ids: List[str]) -> List[Dict[str, Any]]:
    """Retrieve deduplicated defensive mitigations for a list of MITRE technique IDs."""
    seen_ids = set()
    mitigations = []
    for tid in technique_ids:
        info = get_technique_info(tid)
        if info:
            for mit in info.get("mitigations", []):
                if mit["id"] not in seen_ids:
                    seen_ids.add(mit["id"])
                    mitigations.append({**mit, "source_technique": tid})
    return mitigations
