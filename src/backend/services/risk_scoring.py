"""Transparent risk scoring engine implementing the VOICEGUARD mathematical model."""

from dataclasses import dataclass
from math import prod
from typing import Dict, List

from src.backend.core.config import Settings, get_settings
from src.backend.detectors.base import DetectionFinding


SEVERITY_ORDER: Dict[str, int] = {
    "SAFE": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@dataclass(frozen=True)
class RiskAssessment:
    """Unrounded mathematical risk scoring result and escalation verdict."""

    base_risk: float
    aggregate_risk: float
    risk_score: float
    severity: str
    detection_status: str  # CLEAN | FLAGGED | ESCALATED | UNCERTAIN
    confidence: float
    escalation_required: bool
    review_status: str  # NOT_REQUIRED | PENDING


def compute_risk_assessment(
    findings: List[DetectionFinding],
    settings: Settings | None = None,
) -> RiskAssessment:
    """Calculate unrounded Base Risk, Aggregate Risk, Final Risk, and escalation decision.

    Formula:
      Base Risk = max(w_i)
      Aggregate Risk = (1 - prod(1 - w_i / 100)) * 100
      Final Risk = max(Base Risk, Aggregate Risk)
    """
    cfg = settings or get_settings()
    weights_map = cfg.severity_weights

    if not findings:
        return RiskAssessment(
            base_risk=0.0,
            aggregate_risk=0.0,
            risk_score=0.0,
            severity="SAFE",
            detection_status="CLEAN",
            confidence=0.95,
            escalation_required=False,
            review_status="NOT_REQUIRED",
        )

    weights = [float(weights_map.get(f.severity, 20.0)) for f in findings]
    base_risk = max(weights)
    complement_product = prod(max(0.0, 1.0 - (w / 100.0)) for w in weights)
    aggregate_risk = (1.0 - complement_product) * 100.0
    final_risk = max(base_risk, aggregate_risk)

    highest_severity = max((f.severity for f in findings), key=lambda s: SEVERITY_ORDER.get(s, 0))
    has_uncertain = any(f.uncertain for f in findings)
    min_confidence = min(f.confidence for f in findings)
    avg_confidence = sum(f.confidence for f in findings) / len(findings)

    escalation_required = (
        highest_severity in ("CRITICAL", "HIGH")
        or has_uncertain
        or final_risk >= cfg.escalation_risk_threshold
        or min_confidence < cfg.low_confidence_threshold
    )

    if has_uncertain and highest_severity not in ("CRITICAL", "HIGH"):
        detection_status = "UNCERTAIN"
    elif escalation_required:
        detection_status = "ESCALATED"
    else:
        detection_status = "FLAGGED"

    review_status = "PENDING" if escalation_required else "NOT_REQUIRED"

    return RiskAssessment(
        base_risk=base_risk,
        aggregate_risk=aggregate_risk,
        risk_score=final_risk,
        severity=highest_severity,
        detection_status=detection_status,
        confidence=avg_confidence,
        escalation_required=escalation_required,
        review_status=review_status,
    )
