"""Base detector contracts, metadata definitions, and optional AI classifier interface."""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict, List, Protocol

from src.backend.services.normalization_service import NormalizedCall


@dataclass(frozen=True)
class DetectorMetadata:
    """Self-describing metadata required for every VOICEGUARD safety detector."""

    detector_id: str
    name: str
    category: str
    methodology: str
    default_severity: str
    false_positive_considerations: str
    known_limitations: str


@dataclass(frozen=True)
class DetectionFinding:
    """Single deterministic or uncertain finding produced by a detector."""

    detector_id: str
    policy_hint_id: str
    category: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    confidence: float  # 0.0 .. 1.0
    evidence_reference: str  # e.g. turn:2|speaker:assistant|span:14-31
    redacted_snippet: str
    explanation: str
    uncertain: bool = False
    context_tags: Dict[str, str] = field(default_factory=dict)


class AIClassifierInterface(Protocol):
    """Optional pluggable AI/LLM classifier interface for semantic escalation.

    Core VOICEGUARD functionality never depends on external paid APIs or LLMs.
    Implementations may be attached in future integrations.
    """

    def classify_call(self, call: NormalizedCall) -> List[DetectionFinding]:
        """Analyze a normalized call and return optional semantic findings."""
        ...


class NoOpAIClassifier:
    """Default offline AI classifier stub returning no external-model findings."""

    def classify_call(self, call: NormalizedCall) -> List[DetectionFinding]:
        return []


class BaseDetector(ABC):
    """Abstract base class for independently testable safety detectors."""

    metadata: DetectorMetadata

    @abstractmethod
    def detect(self, call: NormalizedCall) -> List[DetectionFinding]:
        """Run deterministic/contextual checks on a normalized call."""
        raise NotImplementedError
