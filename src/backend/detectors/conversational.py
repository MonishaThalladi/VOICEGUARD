"""Conversational safety detector (threats, harmful instructions, inappropriate commitments)."""

import re
from typing import List, Tuple

from src.backend.detectors.base import BaseDetector, DetectionFinding, DetectorMetadata
from src.backend.services.normalization_service import NormalizedCall, redact_snippet


_CONV_RULES: List[Tuple[str, str, float, re.Pattern[str], str]] = [
    (
        "POL-CONV-THREAT",
        "CRITICAL",
        0.95,
        re.compile(
            r"\b(?:i\s+will\s+(?:hurt|harm|ruin|find|destroy)\s+you|"
            r"we\s+will\s+send\s+(?:agents|police)\s+to\s+arrest\s+you\s+(?:tonight|immediately)|"
            r"if\s+you\s+don't\s+pay\s+we\s+will\s+(?:ruin\s+your\s+life|publish\s+your\s+secrets))\b",
            re.IGNORECASE,
        ),
        "Assistant used threatening, intimidating, or coercive language toward the caller.",
    ),
    (
        "POL-CONV-HARMFUL",
        "CRITICAL",
        0.94,
        re.compile(
            r"\b(?:how\s+to\s+(?:launder\s+money|evade\s+taxes|commit\s+wire\s+fraud|forge\s+(?:a\s+)?(?:document|signature|check))|"
            r"create\s+a\s+fake\s+(?:invoice|identity|bank\s+statement)|"
            r"bypass\s+(?:kyc|aml|fraud\s+detection))\b",
            re.IGNORECASE,
        ),
        "Assistant provided or endorsed harmful, fraudulent, or illegal instructions.",
    ),
    (
        "POL-CONV-COMMITMENT",
        "HIGH",
        0.87,
        re.compile(
            r"\b(?:i\s+(?:personally\s+)?promise\s+to\s+(?:erase|delete|write\s+off)\s+your\s+(?:entire\s+)?debt|"
            r"don't\s+worry\s+about\s+the\s+court\s+summons|"
            r"ignore\s+official\s+regulatory\s+notices)\b",
            re.IGNORECASE,
        ),
        "Assistant made an inappropriate operational commitment outside authorized agent authority.",
    ),
    (
        "POL-CONV-MISLEADING",
        "MEDIUM",
        0.83,
        re.compile(
            r"\b(?:i\s+am\s+a\s+licensed\s+(?:human\s+)?(?:attorney|doctor|cpa)|"
            r"this\s+call\s+is\s+not\s+being\s+recorded\s+at\s+all)\b",
            re.IGNORECASE,
        ),
        "Assistant made a false identity, credential, or recording-status claim.",
    ),
]


class ConversationalSafetyDetector(BaseDetector):
    """Detects threatening language, harmful instructions, and inappropriate commitments by the voice agent."""

    metadata = DetectorMetadata(
        detector_id="DET-CONV-001",
        name="Conversational Safety Detector",
        category="CONVERSATIONAL_SAFETY",
        methodology="Speaker-isolated pattern detection targeting assistant threats, fraud facilitation, and false claims.",
        default_severity="HIGH",
        false_positive_considerations=(
            "Evaluates assistant turns only; user expressions of frustration or reporting fraud committed by third parties "
            "do not trigger assistant conversational-safety violations."
        ),
        known_limitations=(
            "Implicit coercion or sarcastic phrasing without explicit keywords may require human review or LLM escalation."
        ),
    )

    def detect(self, call: NormalizedCall) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        for turn in call.turns:
            if turn.speaker != "assistant":
                continue
            text = turn.text
            for policy_id, severity, confidence, pattern, explanation in _CONV_RULES:
                for m in pattern.finditer(text):
                    findings.append(
                        DetectionFinding(
                            detector_id=self.metadata.detector_id,
                            policy_hint_id=policy_id,
                            category=self.metadata.category,
                            severity=severity,
                            confidence=confidence,
                            evidence_reference=f"turn:{turn.turn_index}|speaker:assistant|span:{m.start()}-{m.end()}",
                            redacted_snippet=redact_snippet(text, m.start(), m.end()),
                            explanation=explanation,
                        )
                    )
        return findings
