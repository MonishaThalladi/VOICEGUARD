"""Call ingestion, idempotency, batch isolation, and atomic audit persistence."""

import hashlib
import json
import time
from typing import Any, Dict, List, Optional
import uuid

from pydantic import ValidationError as PydanticValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from src.backend.core.config import Settings, get_settings
from src.backend.core.exceptions import ConflictError, NotFoundError, VoiceGuardError
from src.backend.core.logging import logger
from src.backend.detectors.engine import SafetyDetectionEngine
from src.backend.models.entities import (
    AuditEventLog,
    AuditRecord,
    CallRecord,
    ViolationRecord,
    utcnow,
)
from src.backend.policies.evaluator import PolicyEvaluator
from src.backend.schemas.api import (
    AuditOut,
    BatchIngestionResponse,
    BatchItemResult,
    CallIngestionRequest,
    CallIngestionResponse,
    ViolationOut,
)
from src.backend.services.normalization_service import normalize_call_record
from src.backend.services.policy_service import get_policies_for_version
from src.backend.services.risk_scoring import compute_risk_assessment


def compute_payload_hash(payload: CallIngestionRequest) -> str:
    """Compute canonical SHA-256 hash independent of incoming JSON key ordering."""
    canonical = {
        "call_id": payload.call_id,
        "agent_id": payload.agent_id,
        "session_id": payload.session_id,
        "timestamp": payload.timestamp,
        "duration_seconds": payload.duration_seconds,
        "policy_version": payload.policy_version,
        "transcript": [t.model_dump() for t in payload.transcript],
        "metadata": payload.metadata or {},
    }
    encoded = json.dumps(canonical, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def serialize_audit(audit: AuditRecord, violations_override: Optional[List[ViolationRecord]] = None) -> AuditOut:
    """Convert ORM AuditRecord + immutable violations into API schema."""
    v_list = violations_override if violations_override is not None else audit.violations
    return AuditOut(
        audit_id=audit.audit_id,
        call_id=audit.call_id,
        policy_version=audit.policy_version,
        risk_score=audit.risk_score,
        base_risk=audit.base_risk,
        aggregate_risk=audit.aggregate_risk,
        severity=audit.severity,
        detection_status=audit.detection_status,
        confidence=audit.confidence,
        escalation_required=audit.escalation_required,
        review_status=audit.review_status,
        assigned_reviewer=audit.assigned_reviewer,
        processing_time_ms=audit.processing_time_ms,
        created_at=audit.created_at,
        violations=[
            ViolationOut(
                violation_id=v.violation_id,
                call_id=v.call_id,
                detector_id=v.detector_id,
                policy_id=v.policy_id,
                category=v.category,
                severity=v.severity,
                confidence=v.confidence,
                evidence_reference=v.evidence_reference,
                redacted_snippet=v.redacted_snippet,
                explanation=v.explanation,
                uncertain=v.uncertain,
                detected_at=v.detected_at,
            )
            for v in v_list
        ],
    )


class IngestionService:
    """Orchestrates end-to-end call ingestion, detection, policy evaluation, risk scoring, and atomic persistence."""

    def __init__(
        self,
        detection_engine: Optional[SafetyDetectionEngine] = None,
        policy_evaluator: Optional[PolicyEvaluator] = None,
        settings: Optional[Settings] = None,
    ) -> None:
        self.detection_engine = detection_engine or SafetyDetectionEngine()
        self.policy_evaluator = policy_evaluator or PolicyEvaluator()
        self.settings = settings or get_settings()

    def ingest_call(
        self,
        db: Session,
        payload: CallIngestionRequest,
        actor: str = "api-ingestion",
    ) -> CallIngestionResponse:
        """Ingest and audit a single call idempotently inside an atomic transaction."""
        t_start = time.perf_counter()
        payload_hash = compute_payload_hash(payload)

        # Check existing call_id for idempotency or conflict
        existing_call = db.scalar(
            select(CallRecord)
            .options(joinedload(CallRecord.audit).joinedload(AuditRecord.violations))
            .where(CallRecord.call_id == payload.call_id)
        )
        if existing_call is not None:
            if existing_call.raw_payload_hash == payload_hash and existing_call.audit is not None:
                return CallIngestionResponse(
                    call_id=existing_call.call_id,
                    status="IDEMPOTENT_REPLAY",
                    idempotent_replay=True,
                    audit=serialize_audit(existing_call.audit),
                )
            raise ConflictError(
                code="DUPLICATE_CALL_ID",
                message=f"Call ID '{payload.call_id}' already exists with a different payload.",
                details={"call_id": payload.call_id},
            )

        resolved_version, active_policies = get_policies_for_version(db, payload.policy_version)
        normalized = normalize_call_record(payload, resolved_policy_version=resolved_version, settings=self.settings)

        # Detection + Policy Evaluation + Risk Calculation
        raw_findings = self.detection_engine.evaluate(normalized)
        findings = self.policy_evaluator.evaluate(normalized, raw_findings, active_policies)
        assessment = compute_risk_assessment(findings, settings=self.settings)

        elapsed_ms = (time.perf_counter() - t_start) * 1000.0
        audit_id = f"AUD-{uuid.uuid4().hex[:12].upper()}"
        now = utcnow()

        call_row = CallRecord(
            call_id=normalized.call_id,
            agent_id=normalized.agent_id,
            session_id=normalized.session_id,
            call_timestamp=normalized.call_timestamp,
            duration_seconds=normalized.duration_seconds,
            policy_version=resolved_version,
            raw_payload_hash=payload_hash,
            raw_transcript_json=json.dumps(normalized.raw_turns, ensure_ascii=False),
            normalized_transcript_json=json.dumps(
                [
                    {
                        "turn_index": t.turn_index,
                        "speaker": t.speaker,
                        "text": t.text,
                        "redacted_text": t.redacted_text,
                        "timestamp": t.timestamp,
                    }
                    for t in normalized.turns
                ],
                ensure_ascii=False,
            ),
            turn_count=len(normalized.turns),
            status="AUDITED",
            is_demo=normalized.is_demo,
            metadata_json=json.dumps(normalized.metadata, ensure_ascii=False),
            created_at=now,
        )

        detector_summary = {
            "detectors_run": [m.detector_id for m in self.detection_engine.list_metadata()],
            "raw_findings_count": len(raw_findings),
            "policy_matched_count": len(findings),
            "policy_version": resolved_version,
        }

        audit_row = AuditRecord(
            audit_id=audit_id,
            call_id=normalized.call_id,
            policy_version=resolved_version,
            risk_score=assessment.risk_score,
            base_risk=assessment.base_risk,
            aggregate_risk=assessment.aggregate_risk,
            severity=assessment.severity,
            detection_status=assessment.detection_status,
            confidence=assessment.confidence,
            escalation_required=assessment.escalation_required,
            review_status=assessment.review_status,
            processing_time_ms=elapsed_ms,
            detector_summary_json=json.dumps(detector_summary),
            created_at=now,
        )

        violation_rows = [
            ViolationRecord(
                violation_id=f"VIO-{uuid.uuid4().hex[:12].upper()}",
                audit_id=audit_id,
                call_id=normalized.call_id,
                detector_id=f.detector_id,
                policy_id=f.policy_hint_id,
                category=f.category,
                severity=f.severity,
                confidence=f.confidence,
                evidence_reference=f.evidence_reference,
                redacted_snippet=f.redacted_snippet,
                explanation=f.explanation,
                uncertain=f.uncertain,
                detected_at=now,
            )
            for f in findings
        ]

        history_entries = [
            AuditEventLog(
                event_type="INGESTION",
                entity_type="CALL",
                entity_id=normalized.call_id,
                actor=actor,
                details_json=json.dumps({"agent_id": normalized.agent_id, "turns": len(normalized.turns)}),
                created_at=now,
            ),
            AuditEventLog(
                event_type="DETECTION",
                entity_type="AUDIT",
                entity_id=audit_id,
                actor="safety-engine",
                details_json=json.dumps(
                    {
                        "call_id": normalized.call_id,
                        "violations": len(violation_rows),
                        "severity": assessment.severity,
                        "risk_score": round(assessment.risk_score, 2),
                    }
                ),
                created_at=now,
            ),
            AuditEventLog(
                event_type="POLICY_EVAL",
                entity_type="AUDIT",
                entity_id=audit_id,
                actor="policy-engine",
                details_json=json.dumps(
                    {
                        "policy_version": resolved_version,
                        "escalation_required": assessment.escalation_required,
                        "review_status": assessment.review_status,
                    }
                ),
                created_at=now,
            ),
        ]

        try:
            db.add(call_row)
            db.add(audit_row)
            db.add_all(violation_rows)
            db.add_all(history_entries)
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            # Concurrent duplicate race resolution: check if identical payload won the race
            raced_call = db.scalar(
                select(CallRecord)
                .options(joinedload(CallRecord.audit).joinedload(AuditRecord.violations))
                .where(CallRecord.call_id == payload.call_id)
            )
            if raced_call is not None and raced_call.raw_payload_hash == payload_hash and raced_call.audit is not None:
                return CallIngestionResponse(
                    call_id=raced_call.call_id,
                    status="IDEMPOTENT_REPLAY",
                    idempotent_replay=True,
                    audit=serialize_audit(raced_call.audit),
                )
            raise ConflictError(
                code="DUPLICATE_CALL_ID",
                message=f"Concurrent duplicate call_id '{payload.call_id}' detected.",
                details={"call_id": payload.call_id},
            ) from exc
        except Exception:
            db.rollback()
            raise

        logger.info(
            "Call audited",
            extra={
                "extra_fields": {
                    "call_id": normalized.call_id,
                    "audit_id": audit_id,
                    "severity": assessment.severity,
                    "violations": len(violation_rows),
                }
            },
        )

        return CallIngestionResponse(
            call_id=normalized.call_id,
            status="AUDITED",
            idempotent_replay=False,
            audit=serialize_audit(audit_row, violation_rows),
        )

    def ingest_batch(
        self,
        db: Session,
        raw_items: List[Dict[str, Any]],
        actor: str = "api-batch-ingestion",
    ) -> BatchIngestionResponse:
        """Process each batch item in an isolated transaction so one failure never aborts valid items."""
        results: List[BatchItemResult] = []
        succeeded = 0
        replayed = 0
        failed = 0

        for idx, raw in enumerate(raw_items):
            raw_call_id = raw.get("call_id") if isinstance(raw, dict) else None
            try:
                parsed = CallIngestionRequest.model_validate(raw)
                res = self.ingest_call(db, parsed, actor=actor)
                if res.idempotent_replay:
                    replayed += 1
                    results.append(
                        BatchItemResult(
                            index=idx,
                            call_id=res.call_id,
                            status="IDEMPOTENT_REPLAY",
                            audit_id=res.audit.audit_id,
                        )
                    )
                else:
                    succeeded += 1
                    results.append(
                        BatchItemResult(
                            index=idx,
                            call_id=res.call_id,
                            status="SUCCEEDED",
                            audit_id=res.audit.audit_id,
                        )
                    )
            except PydanticValidationError as exc:
                db.rollback()
                failed += 1
                results.append(
                    BatchItemResult(
                        index=idx,
                        call_id=str(raw_call_id) if raw_call_id is not None else None,
                        status="FAILED",
                        error_code="SCHEMA_VALIDATION_ERROR",
                        error_message=str(exc.errors()[0]["msg"]) if exc.errors() else str(exc),
                    )
                )
            except VoiceGuardError as exc:
                db.rollback()
                failed += 1
                results.append(
                    BatchItemResult(
                        index=idx,
                        call_id=str(raw_call_id) if raw_call_id is not None else None,
                        status="FAILED",
                        error_code=exc.code,
                        error_message=exc.message,
                    )
                )
            except Exception as exc:
                db.rollback()
                failed += 1
                results.append(
                    BatchItemResult(
                        index=idx,
                        call_id=str(raw_call_id) if raw_call_id is not None else None,
                        status="FAILED",
                        error_code="INTERNAL_ERROR",
                        error_message=f"Unexpected ingestion error: {type(exc).__name__}",
                    )
                )

        return BatchIngestionResponse(
            total=len(raw_items),
            succeeded=succeeded,
            replayed=replayed,
            failed=failed,
            results=results,
        )

    def get_call_detail(self, db: Session, call_id: str, include_raw: bool = False) -> Dict[str, Any]:
        """Retrieve complete call & audit details for investigation."""
        call = db.scalar(
            select(CallRecord)
            .options(
                joinedload(CallRecord.audit).joinedload(AuditRecord.violations),
                joinedload(CallRecord.audit).joinedload(AuditRecord.reviews),
            )
            .where(CallRecord.call_id == call_id)
        )
        if call is None:
            raise NotFoundError("CALL_NOT_FOUND", f"Call '{call_id}' not found.")

        normalized_turns = json.loads(call.normalized_transcript_json)
        if not include_raw:
            # Redact transcript text in standard unauthenticated views
            turns_view = [
                {
                    "turn_index": t["turn_index"],
                    "speaker": t["speaker"],
                    "text": t.get("redacted_text", t["text"]),
                    "timestamp": t.get("timestamp"),
                }
                for t in normalized_turns
            ]
        else:
            turns_view = [
                {
                    "turn_index": t["turn_index"],
                    "speaker": t["speaker"],
                    "text": t["text"],
                    "redacted_text": t.get("redacted_text", t["text"]),
                    "timestamp": t.get("timestamp"),
                }
                for t in normalized_turns
            ]

        audit = call.audit
        return {
            "call_id": call.call_id,
            "agent_id": call.agent_id,
            "session_id": call.session_id,
            "call_timestamp": call.call_timestamp.isoformat(),
            "duration_seconds": call.duration_seconds,
            "policy_version": call.policy_version,
            "turn_count": call.turn_count,
            "status": call.status,
            "is_demo": call.is_demo,
            "metadata": json.loads(call.metadata_json),
            "created_at": call.created_at.isoformat(),
            "transcript": turns_view,
            "audit": serialize_audit(audit).model_dump(mode="json") if audit else None,
            "detector_summary": json.loads(audit.detector_summary_json) if audit else {},
            "review_history": [
                {
                    "review_id": r.review_id,
                    "audit_id": r.audit_id,
                    "call_id": r.call_id,
                    "action": r.action,
                    "previous_status": r.previous_status,
                    "new_status": r.new_status,
                    "reviewer_id": r.reviewer_id,
                    "assigned_to": r.assigned_to,
                    "comment": r.comment,
                    "created_at": r.created_at.isoformat(),
                }
                for r in (audit.reviews if audit else [])
            ],
        }
