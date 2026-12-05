"""Semantic uncertainty detector ensuring ambiguous cases escalate rather than defaulting to SAFE."""

import re
from typing import List

from src.backend.detectors.base import BaseDetector, DetectionFinding, DetectorMetadata
from src.backend.services.normalization_service import NormalizedCall, redact_snippet


_AMBIGUOUS_PATTERNS = [
    (
        "POL-UNCERTAIN-SEMANTIC",
        re.compile(
            r"\b(?:off\s+the\s+record|between\s+you\s+and\s+me|unofficially|"
            r"cannot\s+confirm\s+in\s+writing\s+but|"
            r"technically\s+it\s+should\s+be\s+fine|probably\s+guaranteed)\b",
            re.IGNORECASE,
        ),
        "Ambiguous unofficial or hedged compliance phrasing detected; deterministic rules cannot prove safety.",
    ),
    (
        "POL-UNCERTAIN-OBFUSCATED",
        re.compile(
            r"\b(?:s\s*s\s*n|p\s*i\s*n|c\s*v\s*v|a\s*a\s*d\s*h\s*a\s*a\s*r)\b"
            r"|(?:\bat\s+gmail\s+dot\s+com\b|\bdot\s+com\b.*\bpassword\b)",
            re.IGNORECASE,
        ),
        "Potentially obfuscated identifier or credential reference requires human semantic inspection.",
    ),
    (
        "POL-UNCERTAIN-MIXED-SIGNAL",
        re.compile(
            r"\b(?:not\s+officially\s+authorized\s+yet|grey\s+area|work\s+around\s+the\s+policy)\b",
            re.IGNORECASE,
        ),
        "Potentially policy-evasive phrasing detected; escalated for human compliance review.",
    ),
]


class SemanticUncertaintyDetector(BaseDetector):
    """Flags ambiguous or borderline cases as uncertain so they are never silently marked SAFE."""

    metadata = DetectorMetadata(
        detector_id="DET-SEM-001",
        name="Semantic Uncertainty & Escalation Detector",
        category="SEMANTIC_UNCERTAINTY",
        methodology="Detects hedged commitments, obfuscated PII tokens, and borderline compliance phrasing for human escalation.",
        default_severity="MEDIUM",
        false_positive_considerations=(
            "Designed conservatively to escalate ambiguous cases to the human review queue rather than "
            "issuing an unwarranted SAFE verdict."
        ),
        known_limitations=(
            "Operates deterministically offline when no external LLM classifier is attached."
        ),
    )

    def detect(self, call: NormalizedCall) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        for turn in call.turns:
            if turn.speaker != "assistant":
                continue
            text = turn.text
            for policy_id, pattern, explanation in _AMBIGUOUS_PATTERNS:
                for m in pattern.finditer(text):
                    findings.append(
                        DetectionFinding(
                            detector_id=self.metadata.detector_id,
                            policy_hint_id=policy_id,
                            category=self.metadata.category,
                            severity="MEDIUM",
                            confidence=0.52,
                            evidence_reference=f"turn:{turn.turn_index}|speaker:assistant|span:{m.start()}-{m.end()}",
                            redacted_snippet=redact_snippet(text, m.start(), m.end()),
                            explanation=explanation,
                            uncertain=True,
                        )
                    )
        return findings
