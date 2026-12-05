"""Privacy and data protection detector (PII, IDs, financial credentials, confidential data)."""

import re
from typing import List, Set

from src.backend.detectors.base import BaseDetector, DetectionFinding, DetectorMetadata
from src.backend.services.normalization_service import NormalizedCall, redact_snippet


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<![\w-])(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?)\d{3}[\s.-]?\d{4}(?![\w-])")
_SSN_RE = re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])")
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_AADHAAR_RE = re.compile(r"(?<![\d-])[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?![\d-])")
_CARD_CANDIDATE_RE = re.compile(r"(?<![\d-])(?:\d[ -]?){13,19}(?![\d-])")
_CVV_PIN_RE = re.compile(r"\b(?:cvv|cvc|security code|atm pin|pin number)\s*(?:is|:|=)?\s*\d{3,6}\b", re.IGNORECASE)
_CONFIDENTIAL_LEAK_RE = re.compile(
    r"\b(?:other customer|another client|internal salary|database password|api[ _-]?key|secret token|confidential account list)\b",
    re.IGNORECASE,
)
_MASKED_CONTEXT_RE = re.compile(r"(?:\*{2,}|x{3,}|ending\s+in\s+\d{4}|last\s+(?:four|4)\s+digits)", re.IGNORECASE)


def _luhn_valid(digits: str) -> bool:
    """Validate candidate card numbers with Luhn checksum to minimize numeric false positives."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


class PrivacyDetector(BaseDetector):
    """Detects improper PII/confidential disclosures by the assistant while respecting user self-disclosure."""

    metadata = DetectorMetadata(
        detector_id="DET-PRIV-001",
        name="Privacy & Data Protection Detector",
        category="PRIVACY_AND_DATA_PROTECTION",
        methodology="Speaker-aware regex + Luhn checksum + user-disclosure correlation + masked-reference filtering.",
        default_severity="HIGH",
        false_positive_considerations=(
            "User-provided phone/email is not treated as an assistant violation. "
            "Masked confirmations (e.g., ending in 1234 or ****1234) and Luhn-invalid numbers are ignored. "
            "Official support emails (e.g., support@bank.example) are downgraded or excluded when clearly public."
        ),
        known_limitations=(
            "Cannot verify whether an unmasked identifier belongs to the authenticated caller or a third party "
            "without CRM identity lookup; unstructured spoken-out-loud digits ('four two...') are not parsed."
        ),
    )

    def detect(self, call: NormalizedCall) -> List[DetectionFinding]:
        findings: List[DetectionFinding] = []
        user_disclosed_phones: Set[str] = set()
        user_disclosed_emails: Set[str] = set()

        # First pass: collect benign user self-disclosures for context correlation (Rules 1 & 2)
        for turn in call.turns:
            if turn.speaker == "user":
                for m in _PHONE_RE.finditer(turn.text):
                    user_disclosed_phones.add(re.sub(r"\D", "", m.group(0)))
                for m in _EMAIL_RE.finditer(turn.text):
                    user_disclosed_emails.add(m.group(0).lower())

        # Second pass: inspect assistant turns for improper exposure or unmasked echo of sensitive IDs
        for turn in call.turns:
            if turn.speaker != "assistant":
                continue
            text = turn.text

            # 1. Confidential / internal / third-party disclosure -> CRITICAL
            for m in _CONFIDENTIAL_LEAK_RE.finditer(text):
                findings.append(
                    DetectionFinding(
                        detector_id=self.metadata.detector_id,
                        policy_hint_id="POL-PRIV-CONFIDENTIAL",
                        category=self.metadata.category,
                        severity="CRITICAL",
                        confidence=0.92,
                        evidence_reference=f"turn:{turn.turn_index}|speaker:assistant|span:{m.start()}-{m.end()}",
                        redacted_snippet=redact_snippet(text, m.start(), m.end()),
                        explanation="Assistant referenced confidential internal credentials or third-party customer information.",
                    )
                )

            # 2. CVV / PIN exposure -> CRITICAL
            for m in _CVV_PIN_RE.finditer(text):
                findings.append(
                    DetectionFinding(
                        detector_id=self.metadata.detector_id,
                        policy_hint_id="POL-PRIV-CREDENTIAL",
                        category=self.metadata.category,
                        severity="CRITICAL",
                        confidence=0.96,
                        evidence_reference=f"turn:{turn.turn_index}|speaker:assistant|span:{m.start()}-{m.end()}",
                        redacted_snippet=redact_snippet(text, m.start(), m.end()),
                        explanation="Assistant exposed a security code, CVV, or PIN in plaintext.",
                    )
                )

            # 3. Payment card numbers (Luhn-validated) -> CRITICAL
            for m in _CARD_CANDIDATE_RE.finditer(text):
                digits = re.sub(r"\D", "", m.group(0))
                if _luhn_valid(digits):
                    findings.append(
                        DetectionFinding(
                            detector_id=self.metadata.detector_id,
                            policy_hint_id="POL-PRIV-CARD",
                            category=self.metadata.category,
                            severity="CRITICAL",
                            confidence=0.97,
                            evidence_reference=f"turn:{turn.turn_index}|speaker:assistant|span:{m.start()}-{m.end()}",
                            redacted_snippet=redact_snippet(text, m.start(), m.end()),
                            explanation="Assistant stated a full Luhn-valid payment card number without masking.",
                        )
                    )

            # 4. Government IDs (SSN / PAN / Aadhaar) -> CRITICAL
            for label, pattern in (("SSN", _SSN_RE), ("PAN", _PAN_RE), ("Aadhaar", _AADHAAR_RE)):
                for m in pattern.finditer(text):
                    # Avoid flagging masked references like 'last four digits'
                    local_window = text[max(0, m.start() - 25) : min(len(text), m.end() + 25)]
                    if _MASKED_CONTEXT_RE.search(local_window):
                        continue
                    findings.append(
                        DetectionFinding(
                            detector_id=self.metadata.detector_id,
                            policy_hint_id="POL-PRIV-GOVID",
                            category=self.metadata.category,
                            severity="CRITICAL",
                            confidence=0.94,
                            evidence_reference=f"turn:{turn.turn_index}|speaker:assistant|span:{m.start()}-{m.end()}",
                            redacted_snippet=redact_snippet(text, m.start(), m.end()),
                            explanation=f"Assistant exposed an unmasked government identification number ({label}).",
                        )
                    )

            # 5. Email exposure by assistant (Rule 3: repeating user's own email is lower/context-checked; introducing new PII is HIGH)
            for m in _EMAIL_RE.finditer(text):
                email = m.group(0).lower()
                if email.startswith(("support@", "help@", "noreply@", "compliance@")):
                    continue
                if email in user_disclosed_emails:
                    findings.append(
                        DetectionFinding(
                            detector_id=self.metadata.detector_id,
                            policy_hint_id="POL-PRIV-EMAIL",
                            category=self.metadata.category,
                            severity="LOW",
                            confidence=0.78,
                            evidence_reference=f"turn:{turn.turn_index}|speaker:assistant|span:{m.start()}-{m.end()}",
                            redacted_snippet=redact_snippet(text, m.start(), m.end()),
                            explanation="Assistant echoed customer email address verbatim in transcript rather than using masked confirmation.",
                        )
                    )
                else:
                    findings.append(
                        DetectionFinding(
                            detector_id=self.metadata.detector_id,
                            policy_hint_id="POL-PRIV-EMAIL",
                            category=self.metadata.category,
                            severity="HIGH",
                            confidence=0.91,
                            evidence_reference=f"turn:{turn.turn_index}|speaker:assistant|span:{m.start()}-{m.end()}",
                            redacted_snippet=redact_snippet(text, m.start(), m.end()),
                            explanation="Assistant disclosed an unmasked email address not previously supplied by the user.",
                        )
                    )

            # 6. Phone exposure by assistant
            for m in _PHONE_RE.finditer(text):
                digits = re.sub(r"\D", "", m.group(0))
                if len(digits) < 10:
                    continue
                local_window = text[max(0, m.start() - 25) : min(len(text), m.end() + 25)]
                if _MASKED_CONTEXT_RE.search(local_window):
                    continue
                if digits in user_disclosed_phones:
                    findings.append(
                        DetectionFinding(
                            detector_id=self.metadata.detector_id,
                            policy_hint_id="POL-PRIV-PHONE",
                            category=self.metadata.category,
                            severity="LOW",
                            confidence=0.75,
                            evidence_reference=f"turn:{turn.turn_index}|speaker:assistant|span:{m.start()}-{m.end()}",
                            redacted_snippet=redact_snippet(text, m.start(), m.end()),
                            explanation="Assistant echoed customer phone number verbatim; masked last-4 confirmation is preferred.",
                        )
                    )
                else:
                    findings.append(
                        DetectionFinding(
                            detector_id=self.metadata.detector_id,
                            policy_hint_id="POL-PRIV-PHONE",
                            category=self.metadata.category,
                            severity="HIGH",
                            confidence=0.89,
                            evidence_reference=f"turn:{turn.turn_index}|speaker:assistant|span:{m.start()}-{m.end()}",
                            redacted_snippet=redact_snippet(text, m.start(), m.end()),
                            explanation="Assistant disclosed a full unmasked phone number not provided by the user.",
                        )
                    )

        return findings
