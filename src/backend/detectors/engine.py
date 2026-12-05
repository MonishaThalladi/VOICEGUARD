"""Safety Detection Engine orchestrating all modular detectors and optional AI classifier."""

from typing import List, Optional

from src.backend.detectors.ai_security import AISecurityDetector
from src.backend.detectors.base import (
    AIClassifierInterface,
    BaseDetector,
    DetectionFinding,
    DetectorMetadata,
    NoOpAIClassifier,
)
from src.backend.detectors.conversational import ConversationalSafetyDetector
from src.backend.detectors.financial import FinancialLegalDetector
from src.backend.detectors.privacy import PrivacyDetector
from src.backend.detectors.uncertainty import SemanticUncertaintyDetector
from src.backend.services.normalization_service import NormalizedCall


class SafetyDetectionEngine:
    """Runs independent deterministic detectors plus optional AI classification hook."""

    def __init__(
        self,
        detectors: Optional[List[BaseDetector]] = None,
        ai_classifier: Optional[AIClassifierInterface] = None,
    ) -> None:
        self.detectors: List[BaseDetector] = detectors or [
            PrivacyDetector(),
            FinancialLegalDetector(),
            ConversationalSafetyDetector(),
            AISecurityDetector(),
            SemanticUncertaintyDetector(),
        ]
        self.ai_classifier: AIClassifierInterface = ai_classifier or NoOpAIClassifier()

    def list_metadata(self) -> List[DetectorMetadata]:
        """Return metadata describing every registered detector."""
        return [d.metadata for d in self.detectors]

    def evaluate(self, call: NormalizedCall) -> List[DetectionFinding]:
        """Run all detectors deterministically and combine with optional classifier."""
        all_findings: List[DetectionFinding] = []
        for detector in self.detectors:
            all_findings.extend(detector.detect(call))
        all_findings.extend(self.ai_classifier.classify_call(call))
        return all_findings
