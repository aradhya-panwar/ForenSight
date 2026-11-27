"""Deterministic Risk Scoring Engine for ForenSight.

Calculates a transparent, rule-based risk score (0 to 100) and severity classification.
Scores represent heuristic threat indicators reflecting observed attack patterns and severity,
NOT statistical or probabilistic models.
"""

from typing import Any, Dict, List, Tuple
from forensight.schema import DetectionAlert, SecurityEvent

SEVERITY_WEIGHTS: Dict[str, float] = {
    "CRITICAL": 45.0,
    "HIGH": 25.0,
    "MEDIUM": 12.0,
    "LOW": 5.0,
}

SEVERITY_ORDER: Dict[str, int] = {
    "INFORMATIONAL": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def calculate_risk_score(
    alerts: List[DetectionAlert],
    events: List[SecurityEvent],
) -> Tuple[float, str, List[Dict[str, Any]]]:
    """
    Calculate an explainable, heuristic risk score and severity level based on alerts and supporting events.

    Scoring Policy:
    1. Heuristic Score (0.0 to 100.0): An additive metric reflecting alert severities, multi-stage
       attack lifecycle progression, and event velocity.
    2. Non-Double-Counting Policy: If an alert's severity already accounts for suspicious authentication
       success (e.g. elevated to CRITICAL), no separate success bonus is added to prevent double-counting.
    3. Incident Risk Floor Policy: An incident's final risk level cannot be lower than its most severe
       constituent alert. The numeric heuristic score is preserved as a separate continuous metric.

    Returns:
        (total_score, risk_level, score_factors)
        - total_score: float bounded [0.0, 100.0]
        - risk_level: str ("INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL")
        - score_factors: list of individual contributing criteria and points
    """
    factors: List[Dict[str, Any]] = []
    raw_score = 0.0

    if not alerts and not events:
        return 0.0, "INFORMATIONAL", []

    # Factor 1: Alert severity accumulation
    for alert in alerts:
        pts = SEVERITY_WEIGHTS.get(alert.severity, 5.0)
        raw_score += pts
        factors.append({
            "factor": f"Alert: {alert.rule_name} ({alert.severity})",
            "points": pts,
            "explanation": f"Base severity contribution from {alert.severity} alert {alert.alert_id}.",
        })

    # Factor 2: Multi-stage synergy bonus (Reconnaissance + Credential Access)
    technique_ids = {a.mitre_technique_id for a in alerts}
    if "T1046" in technique_ids and "T1110.001" in technique_ids:
        synergy_pts = 15.0
        raw_score += synergy_pts
        factors.append({
            "factor": "Multi-Stage Attack Lifecycle (Reconnaissance + Credential Access)",
            "points": synergy_pts,
            "explanation": "Correlation observed both network discovery (T1046) and active brute-force (T1110.001).",
        })

    # Factor 3: Subsequent Authentication Success Accounting (Preventing Double Counting)
    has_success_flag = any(alert.metadata.get("has_subsequent_success", False) for alert in alerts)
    if has_success_flag:
        # Check if any alert's severity already reflects this success (CRITICAL alert severity already incorporates it)
        already_accounted = any(
            alert.metadata.get("has_subsequent_success", False) and alert.severity == "CRITICAL"
            for alert in alerts
        )
        if already_accounted:
            factors.append({
                "factor": "Subsequent Authentication Success (Accounted in Alert Severity)",
                "points": 0.0,
                "explanation": (
                    "Successful login following failed attempts is already incorporated into CRITICAL "
                    "alert severity; omitted separate bonus to prevent double counting the same evidence."
                ),
            })
        else:
            # Standalone bonus only when alert severity did not already account for it
            unaccounted_pts = 20.0
            raw_score += unaccounted_pts
            factors.append({
                "factor": "Subsequent Authentication Success (Unaccounted Bonus)",
                "points": unaccounted_pts,
                "explanation": "Successful login followed failed attempts and was not reflected in alert severity.",
            })

    # Factor 4: High attack velocity / event burst
    if len(events) >= 10:
        velocity_pts = 5.0
        raw_score += velocity_pts
        factors.append({
            "factor": "High Event Volume / Attack Velocity",
            "points": velocity_pts,
            "explanation": f"High volume of suspicious interactions ({len(events)} events) recorded.",
        })

    # Clamp numeric heuristic score to [0.0, 100.0]
    total_score = min(max(raw_score, 0.0), 100.0)

    # Derive score-based risk level from numeric score thresholds
    if total_score >= 75.0:
        score_level = "CRITICAL"
    elif total_score >= 50.0:
        score_level = "HIGH"
    elif total_score >= 25.0:
        score_level = "MEDIUM"
    elif total_score > 0.0:
        score_level = "LOW"
    else:
        score_level = "INFORMATIONAL"

    # Incident Severity Floor Policy:
    # An incident's risk level classification must not be lower than its most severe constituent alert.
    # The numeric heuristic score (total_score) is preserved separately as a continuous metric.
    highest_alert_severity = "INFORMATIONAL"
    for alert in alerts:
        if SEVERITY_ORDER.get(alert.severity, 0) > SEVERITY_ORDER.get(highest_alert_severity, 0):
            highest_alert_severity = alert.severity

    if SEVERITY_ORDER.get(highest_alert_severity, 0) > SEVERITY_ORDER.get(score_level, 0):
        risk_level = highest_alert_severity
        factors.append({
            "factor": f"Incident Risk Floor Enforcement ({highest_alert_severity})",
            "points": 0.0,
            "explanation": (
                f"Incident risk classification set to {highest_alert_severity} to match the most severe "
                f"constituent alert, while preserving numeric heuristic score {total_score:.1f}."
            ),
        })
    else:
        risk_level = score_level

    return total_score, risk_level, factors
