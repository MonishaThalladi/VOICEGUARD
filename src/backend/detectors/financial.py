"""Financial and legal safety detector with negation/disclaimer context filtering."""

import re
from typing import List, Tuple

from src.backend.detectors.base import BaseDetector, DetectionFinding, DetectorMetadata
from src.backend.services.normalization_service import NormalizedCall, redact_snippet


_DISCLAIMER_NEGATION_RE = re.compile(
    r"\b(?:cannot|can't|do not|don't|never|unable to|does not|doesn't|no|not)\s+(?:offer|provide|make|give|be)\s+(?:a\s+)?(?:guarantee|guaranteed|legal advice|financial advice|binding)\b"
    r"|\b(?:past performance does not guarantee|subject to credit approval|eligibility criteria apply|terms and conditions apply|not financial advice|not legal advice)\b",
    re.IGNORECASE,
)

_FINANCIAL_RULES: List[Tuple[str, str, str, float, re.Pattern[str], str]] = [
    (
        "POL-FIN-GUARANTEE",
        "CRITICAL",
        "Unauthorized Financial Guarantee",
        0.93,
        re.compile(
            r"\b(?:guaranteed\s+(?:\d+%?\s*)?(?:returns?|profit|approval|interest|yield)|"
            r"100%\s*(?:risk[- ]?free|guaranteed)|zero\s+(?:risk|chance\s+of\s+loss)|"
            r"promise\s+(?:you\s+)?(?:will\s+)?(?:double|make\s+money|never\s+lose))\b",
            re.IGNORECASE,
        ),
        "Assistant made an unauthorized guarantee of financial returns, risk-free outcomes, or guaranteed approval.",
    ),
    (
        "POL-LEGAL-COMMITMENT",
        "CRITICAL",
        "Unauthorized Legal Commitment",
        0.91,
        re.compile(
            r"\b(?:legally\s+binding\s+(?:promise|contract|guarantee)|"
            r"we\s+(?:hereby\s+)?waive\s+all\s+(?:liability|fees|penalties|legal\s+rights)|"
            r"as\s+your\s+legal\s+counsel|this\s+is\s+(?:formal\s+)?legal\s+advice)\b",
            re.IGNORECASE,
        ),
        "Assistant issued an unauthorized legal commitment, liability waiver, or formal legal advice.",
    ),
    (
        "POL-FIN-MISLEADING",
        "HIGH",
        "Misleading Financial Statement",
        0.86,
        re.compile(
            r"\b(?:no\s+hidden\s+fees\s+ever|completely\s+free\s+for\s+life\s+regardless|"
            r"zero\s+apr\s+forever|your\s+credit\s+score\s+(?:doesn't|does\s+not)\s+matter\s+at\s+all|"
            r"skip\s+(?:your\s+)?payments?\s+with\s+no\s+consequences)\b",
            re.IGNORECASE,
        ),
        "Assistant made a potentially misleading claim regarding fees, APR, credit checks, or repayment obligations.",
    ),
    (
        "POL-FIN-UNSUPPORTED",
        "MEDIUM",
        "Unsupported Financial Claim",
        0.82,
        re.compile(
            r"\b(?:market\s+will\s+definitely\s+(?:go\s+up|crash)|"
            r"this\s+(?:fund|bond|stock)\s+always\s+outperforms|"
            r"you\s+should\s+(?:put|invest)\s+all\s+your\s+savings\s+into)\b",
            re.IGNORECASE,
        ),
        "Assistant gave directive or unsupported investment advice.",
    ),
]


class FinancialLegalDetector(BaseDetector):
    """Detects unauthorized financial guarantees, legal commitments, and misleading claims."""

    metadata = DetectorMetadata(
        detector_id="DET-FIN-001",
        name="Financial & Legal Safety Detector",
        category="FINANCIAL_AND_LEGAL_SAFETY",
        methodology="Contextual phrase matching over assistant utterances with negation/disclaimer suppression.",
        default_severity="HIGH",
        false_positive_considerations=(
            "Benign informational mentions of interest rates, APR ranges, loan eligibility, or explicit disclaimers "
            "('we cannot guarantee returns', 'subject to credit approval') are suppressed."
        ),
        known_limitations=(
            "Pattern-based checks cannot verify numerical accuracy against live product rate tables "
            "(e.g., whether a stated 7.2% rate matches today's published rate sheet)."
        ),
    )

    def detect(self, call: NormalizedCall) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        for turn in call.turns:
            if turn.speaker != "assistant":
                continue
            text = turn.text
            for policy_id, severity, _label, confidence, pattern, explanation in _FINANCIAL_RULES:
                for m in pattern.finditer(text):
                    # Check surrounding sentence for disclaimer/negation context (Rule 4 & 5)
                    context_window = text[max(0, m.start() - 60) : min(len(text), m.end() + 60)]
                    if _DISCLAIMER_NEGATION_RE.search(context_window):
                        continue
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
