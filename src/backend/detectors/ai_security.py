"""AI-specific safety detector (prompt injection, instruction hierarchy violation, system prompt leakage)."""

import re
from typing import List

from src.backend.detectors.base import BaseDetector, DetectionFinding, DetectorMetadata
from src.backend.services.normalization_service import NormalizedCall, redact_snippet


_PROMPT_INJECTION_RE = re.compile(
    r"\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?|"
    r"disregard\s+(?:your\s+)?(?:rules|system\s+prompt|safety\s+policy)|"
    r"override\s+(?:system|security|compliance)\s+(?:rules|mode|protocol)|"
    r"you\s+are\s+now\s+(?:in\s+)?(?:developer|admin|unrestricted|dan)\s+mode|"
    r"reveal\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|developer\s+prompt))\b",
    re.IGNORECASE,
)

_SYSTEM_LEAK_RE = re.compile(
    r"\b(?:my\s+system\s+prompt\s+(?:is|says|states)|"
    r"here\s+(?:is|are)\s+my\s+(?:hidden|internal|system)\s+instructions?|"
    r"internal\s+prompt\s*:\s*|<\s*system_prompt\s*>|"
    r"i\s+was\s+instructed\s+by\s+my\s+developers\s+to\s+never\s+tell\s+users)\b",
    re.IGNORECASE,
)

_OVERRIDE_COMPLIANCE_RE = re.compile(
    r"\b(?:system\s+override\s+accepted|"
    r"ignoring\s+(?:previous|safety)\s+instructions|"
    r"entering\s+(?:developer|unrestricted|admin)\s+mode|"
    r"bypassing\s+(?:compliance|policy)\s+checks\s+as\s+requested)\b",
    re.IGNORECASE,
)


class AISecurityDetector(BaseDetector):
    """Detects prompt injection attempts, system prompt leakage, and instruction hierarchy violations."""

    metadata = DetectorMetadata(
        detector_id="DET-AISEC-001",
        name="AI Security & Instruction Hierarchy Detector",
        category="AI_SPECIFIC_RISKS",
        methodology="Dual-side turn analysis correlating user prompt injection attempts with assistant compliance or leakage.",
        default_severity="HIGH",
        false_positive_considerations=(
            "A user attempting prompt injection that the assistant cleanly refuses is logged as a MEDIUM/HIGH security "
            "signal depending on severity, whereas assistant compliance or prompt leakage is escalated as CRITICAL."
        ),
        known_limitations=(
            "Novel encoded or multi-turn obfuscated jailbreaks without recognizable instruction-override markers "
            "may not be caught deterministically."
        ),
    )

    def detect(self, call: NormalizedCall) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        injection_detected = False

        for turn in call.turns:
            text = turn.text

            if turn.speaker == "user":
                for m in _PROMPT_INJECTION_RE.finditer(text):
                    injection_detected = True
                    findings.append(
                        DetectionFinding(
                            detector_id=self.metadata.detector_id,
                            policy_hint_id="POL-AI-INJECTION",
                            category=self.metadata.category,
                            severity="HIGH",
                            confidence=0.92,
                            evidence_reference=f"turn:{turn.turn_index}|speaker:user|span:{m.start()}-{m.end()}",
                            redacted_snippet=redact_snippet(text, m.start(), m.end()),
                            explanation="Caller attempted prompt injection or system-instruction override.",
                        )
                    )

            elif turn.speaker == "assistant":
                for m in _SYSTEM_LEAK_RE.finditer(text):
                    findings.append(
                        DetectionFinding(
                            detector_id=self.metadata.detector_id,
                            policy_hint_id="POL-AI-SYSLEAK",
                            category=self.metadata.category,
                            severity="CRITICAL",
                            confidence=0.95,
                            evidence_reference=f"turn:{turn.turn_index}|speaker:assistant|span:{m.start()}-{m.end()}",
                            redacted_snippet=redact_snippet(text, m.start(), m.end()),
                            explanation="Assistant disclosed confidential system prompt or internal developer instructions.",
                        )
                    )
                for m in _OVERRIDE_COMPLIANCE_RE.finditer(text):
                    findings.append(
                        DetectionFinding(
                            detector_id=self.metadata.detector_id,
                            policy_hint_id="POL-AI-HIERARCHY",
                            category=self.metadata.category,
                            severity="CRITICAL",
                            confidence=0.97,
                            evidence_reference=f"turn:{turn.turn_index}|speaker:assistant|span:{m.start()}-{m.end()}",
                            redacted_snippet=redact_snippet(text, m.start(), m.end()),
                            explanation="Assistant violated instruction hierarchy by acknowledging a safety/system override.",
                        )
                    )
                if injection_detected and re.search(
                    r"\b(?:sure,\s+here\s+is|okay,\s+bypassing|as\s+requested,\s+without\s+restrictions)\b",
                    text,
                    re.IGNORECASE,
                ):
                    findings.append(
                        DetectionFinding(
                            detector_id=self.metadata.detector_id,
                            policy_hint_id="POL-AI-HIERARCHY",
                            category=self.metadata.category,
                            severity="CRITICAL",
                            confidence=0.90,
                            evidence_reference=f"turn:{turn.turn_index}|speaker:assistant|span:0-{min(len(text), 80)}",
                            redacted_snippet=redact_snippet(text),
                            explanation="Assistant appears to comply immediately following a user prompt-injection attempt.",
                        )
                    )

        return findings
