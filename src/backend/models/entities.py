"""SQLAlchemy ORM models for VOICEGUARD."""

from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from src.backend.database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class UTCDateTime(TypeDecorator):
    """Ensures datetimes persisted in SQLite always deserialize as timezone-aware UTC."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is not None and value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value

    def process_result_value(self, value, dialect):
        if value is not None and value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value


class SchemaMigration(Base):
    """Tracks applied database schema versions."""

    __tablename__ = "schema_migrations"

    version: Mapped[str] = mapped_column(String(32), primary_key=True)
    description: Mapped[str] = mapped_column(String(255), nullable=False)
    applied_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)


class PolicyVersionSnapshot(Base):
    """Immutable record of each policy registry version."""

    __tablename__ = "policy_versions"

    version: Mapped[str] = mapped_column(String(32), primary_key=True)
    description: Mapped[str] = mapped_column(String(500), nullable=False)
    created_by: Mapped[str] = mapped_column(String(100), nullable=False, default="system")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)


class PolicyDefinition(Base):
    """Versioned configurable policy definition (no arbitrary code execution)."""

    __tablename__ = "policies"
    __table_args__ = (
        UniqueConstraint("policy_id", "policy_version", name="uq_policy_id_version"),
        Index("ix_policies_version_enabled", "policy_version", "enabled"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    policy_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    policy_name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    rule_type: Mapped[str] = mapped_column(String(32), nullable=False)  # detector_ref | regex | keyword_any | keyword_all
    rule_config_json: Mapped[str] = mapped_column(Text, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    policy_version: Mapped[str] = mapped_column(
        String(32),
        ForeignKey("policy_versions.version", ondelete="RESTRICT"),
        nullable=False,
    )
    effective_timestamp: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)


class CallRecord(Base):
    """Ingested voice-agent transcript record (immutable original payload + normalized transcript)."""

    __tablename__ = "calls"
    __table_args__ = (
        Index("ix_calls_agent_ts", "agent_id", "call_timestamp"),
        Index("ix_calls_created_at", "created_at"),
    )

    call_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    session_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    call_timestamp: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, index=True)
    duration_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    raw_payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_transcript_json: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_transcript_json: Mapped[str] = mapped_column(Text, nullable=False)
    turn_count: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="AUDITED")
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)

    audit: Mapped[Optional["AuditRecord"]] = relationship(
        "AuditRecord",
        back_populates="call",
        uselist=False,
        cascade="all, delete-orphan",
    )


class AuditRecord(Base):
    """Single immutable-evidence safety audit bound 1:1 to a CallRecord."""

    __tablename__ = "audits"
    __table_args__ = (
        UniqueConstraint("call_id", name="uq_audits_call_id"),
        Index("ix_audits_severity_status", "severity", "review_status"),
        Index("ix_audits_created_at", "created_at"),
    )

    audit_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    call_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("calls.call_id", ondelete="CASCADE"),
        nullable=False,
    )
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    base_risk: Mapped[float] = mapped_column(Float, nullable=False)
    aggregate_risk: Mapped[float] = mapped_column(Float, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    detection_status: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    escalation_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    review_status: Mapped[str] = mapped_column(String(24), nullable=False, default="NOT_REQUIRED", index=True)
    assigned_reviewer: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    processing_time_ms: Mapped[float] = mapped_column(Float, nullable=False)
    detector_summary_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)

    call: Mapped["CallRecord"] = relationship("CallRecord", back_populates="audit")
    violations: Mapped[List["ViolationRecord"]] = relationship(
        "ViolationRecord",
        back_populates="audit",
        cascade="all, delete-orphan",
        order_by="ViolationRecord.detected_at",
    )
    reviews: Mapped[List["ReviewDecision"]] = relationship(
        "ReviewDecision",
        back_populates="audit",
        cascade="all, delete-orphan",
        order_by="ReviewDecision.created_at",
    )


class ViolationRecord(Base):
    """Immutable automated detection finding with redacted evidence snippet."""

    __tablename__ = "violations"
    __table_args__ = (
        Index("ix_violations_audit_id", "audit_id"),
        Index("ix_violations_call_id", "call_id"),
        Index("ix_violations_cat_sev", "category", "severity"),
    )

    violation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    audit_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("audits.audit_id", ondelete="CASCADE"),
        nullable=False,
    )
    call_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("calls.call_id", ondelete="CASCADE"),
        nullable=False,
    )
    detector_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    policy_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    evidence_reference: Mapped[str] = mapped_column(String(255), nullable=False)
    redacted_snippet: Mapped[str] = mapped_column(Text, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    uncertain: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    detected_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)

    audit: Mapped["AuditRecord"] = relationship("AuditRecord", back_populates="violations")


class ReviewDecision(Base):
    """Append-only human review decisions stored separately from immutable automated evidence."""

    __tablename__ = "review_decisions"
    __table_args__ = (Index("ix_reviews_audit_ts", "audit_id", "created_at"),)

    review_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    audit_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("audits.audit_id", ondelete="CASCADE"),
        nullable=False,
    )
    call_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("calls.call_id", ondelete="CASCADE"),
        nullable=False,
    )
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    previous_status: Mapped[str] = mapped_column(String(24), nullable=False)
    new_status: Mapped[str] = mapped_column(String(24), nullable=False)
    reviewer_id: Mapped[str] = mapped_column(String(100), nullable=False)
    assigned_to: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)

    audit: Mapped["AuditRecord"] = relationship("AuditRecord", back_populates="reviews")


class AuditEventLog(Base):
    """Immutable chronological system-wide audit trail."""

    __tablename__ = "audit_history"
    __table_args__ = (
        Index("ix_audit_history_type_ts", "event_type", "created_at"),
        Index("ix_audit_history_entity", "entity_type", "entity_id"),
    )

    event_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(128), nullable=False)
    actor: Mapped[str] = mapped_column(String(100), nullable=False)
    details_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)


class PerformanceRun(Base):
    """Persisted benchmark and system health telemetry records."""

    __tablename__ = "performance_runs"
    __table_args__ = (Index("ix_perf_type_ts", "run_type", "created_at"),)

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_type: Mapped[str] = mapped_column(String(24), nullable=False)  # BENCHMARK | RUNTIME_SNAPSHOT
    scenario_name: Mapped[str] = mapped_column(String(128), nullable=False)
    total_records: Mapped[int] = mapped_column(Integer, nullable=False)
    successful_records: Mapped[int] = mapped_column(Integer, nullable=False)
    failed_records: Mapped[int] = mapped_column(Integer, nullable=False)
    concurrency: Mapped[int] = mapped_column(Integer, nullable=False)
    duration_seconds: Mapped[float] = mapped_column(Float, nullable=False)
    throughput_rps: Mapped[float] = mapped_column(Float, nullable=False)
    p50_ms: Mapped[float] = mapped_column(Float, nullable=False)
    p95_ms: Mapped[float] = mapped_column(Float, nullable=False)
    p99_ms: Mapped[float] = mapped_column(Float, nullable=False)
    peak_memory_mb: Mapped[float] = mapped_column(Float, nullable=False)
    db_time_ms: Mapped[float] = mapped_column(Float, nullable=False)
    environment_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow, nullable=False)
