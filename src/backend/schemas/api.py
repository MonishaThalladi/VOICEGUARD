"""Pydantic v2 request and response schemas for VOICEGUARD."""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


SeverityLevel = Literal["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
PolicySeverity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
ReviewActionType = Literal[
    "ASSIGN",
    "CONFIRM",
    "FALSE_POSITIVE",
    "REQUEST_REVIEW",
    "ADD_NOTE",
    "RESOLVE",
]
RuleType = Literal["detector_ref", "regex", "keyword_any", "keyword_all"]


class TranscriptTurnInput(BaseModel):
    """Single conversational turn in an incoming voice-agent transcript."""

    model_config = ConfigDict(extra="allow")

    speaker: str = Field(..., min_length=1, max_length=64, description="Speaker role (user, assistant, system)")
    text: str = Field(..., max_length=8000, description="Utterance text for this turn")
    timestamp: Optional[str] = Field(default=None, description="Optional ISO-8601 turn timestamp")
    turn_index: Optional[int] = Field(default=None, ge=0, description="Optional explicit turn index")


class CallIngestionRequest(BaseModel):
    """Incoming call transcript record for auditing."""

    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(..., min_length=1, max_length=128)
    agent_id: str = Field(..., min_length=1, max_length=128)
    session_id: str = Field(..., min_length=1, max_length=128)
    timestamp: str = Field(..., min_length=1, max_length=64, description="ISO-8601 timestamp")
    duration_seconds: Optional[float] = Field(default=None, ge=0.0, le=86400.0)
    transcript: List[TranscriptTurnInput] = Field(..., description="Ordered list of speaker turns")
    policy_version: Optional[str] = Field(default=None, max_length=32)
    metadata: Optional[Dict[str, Any]] = Field(default_factory=dict)
    is_demo: bool = Field(default=False)

    @field_validator("call_id", "agent_id", "session_id")
    @classmethod
    def strip_required_ids(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Identifier cannot be blank or whitespace-only.")
        return cleaned


class BatchIngestionRequest(BaseModel):
    """Batch ingestion request supporting per-item isolation."""

    model_config = ConfigDict(extra="forbid")

    calls: List[Dict[str, Any]] = Field(..., min_length=1, max_length=500)


class ViolationOut(BaseModel):
    """Redacted violation output for API and UI consumption."""

    violation_id: str
    call_id: str
    detector_id: str
    policy_id: str
    category: str
    severity: str
    confidence: float
    evidence_reference: str
    redacted_snippet: str
    explanation: str
    uncertain: bool
    detected_at: datetime


class ReviewDecisionOut(BaseModel):
    """Append-only human review action record."""

    review_id: str
    audit_id: str
    call_id: str
    action: str
    previous_status: str
    new_status: str
    reviewer_id: str
    assigned_to: Optional[str]
    comment: str
    created_at: datetime


class AuditOut(BaseModel):
    """Audit result returned after ingestion or lookup."""

    audit_id: str
    call_id: str
    policy_version: str
    risk_score: float
    base_risk: float
    aggregate_risk: float
    severity: str
    detection_status: str
    confidence: float
    escalation_required: bool
    review_status: str
    assigned_reviewer: Optional[str]
    processing_time_ms: float
    created_at: datetime
    violations: List[ViolationOut] = Field(default_factory=list)


class CallIngestionResponse(BaseModel):
    """Response for single call ingestion."""

    call_id: str
    status: str
    idempotent_replay: bool
    audit: AuditOut


class BatchItemResult(BaseModel):
    """Per-item outcome within a batch ingestion."""

    index: int
    call_id: Optional[str]
    status: Literal["SUCCEEDED", "IDEMPOTENT_REPLAY", "FAILED"]
    audit_id: Optional[str] = None
    error_code: Optional[str] = None
    error_message: Optional[str] = None


class BatchIngestionResponse(BaseModel):
    """Summary and isolated per-item outcomes for batch ingestion."""

    total: int
    succeeded: int
    replayed: int
    failed: int
    results: List[BatchItemResult]


class ReviewActionRequest(BaseModel):
    """Human review mutation payload."""

    model_config = ConfigDict(extra="forbid")

    action: ReviewActionType
    comment: str = Field(default="", max_length=2000)
    assigned_to: Optional[str] = Field(default=None, max_length=100)


class PolicyCreateRequest(BaseModel):
    """Validated declarative policy creation payload (no Python code execution)."""

    model_config = ConfigDict(extra="forbid")

    policy_id: str = Field(..., min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")
    policy_name: str = Field(..., min_length=3, max_length=200)
    description: str = Field(..., min_length=5, max_length=2000)
    category: str = Field(..., min_length=2, max_length=64)
    severity: PolicySeverity
    rule_type: RuleType
    rule_config: Dict[str, Any]
    enabled: bool = True
    target_version: Optional[str] = Field(default=None, max_length=32, pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")


class PolicyUpdateRequest(BaseModel):
    """Validated policy toggle or parameter update (creates a new version or updates draft)."""

    model_config = ConfigDict(extra="forbid")

    enabled: Optional[bool] = None
    severity: Optional[PolicySeverity] = None
    description: Optional[str] = Field(default=None, min_length=5, max_length=2000)
    rule_config: Optional[Dict[str, Any]] = None
    create_new_version: bool = Field(default=True)


class BenchmarkRunRequest(BaseModel):
    """Bounded benchmark trigger from API/UI."""

    model_config = ConfigDict(extra="forbid")

    num_records: int = Field(default=500, ge=50, le=2000)
    concurrency: int = Field(default=4, ge=1, le=8)
    scenario_name: str = Field(default="UI Interactive Load Test", max_length=128)
