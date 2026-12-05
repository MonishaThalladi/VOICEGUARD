"""Human Review service: queue management, assignment, and append-only decision trail."""

from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional
import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from src.backend.core.exceptions import NotFoundError, ValidationError
from src.backend.models.entities import (
    AuditEventLog,
    AuditRecord,
    CallRecord,
    ReviewDecision,
    utcnow,
)
from src.backend.schemas.api import ReviewActionRequest


_ACTION_TO_STATUS = {
    "ASSIGN": "IN_REVIEW",
    "CONFIRM": "CONFIRMED",
    "FALSE_POSITIVE": "FALSE_POSITIVE",
    "REQUEST_REVIEW": "PENDING",
    "RESOLVE": "RESOLVED",
    # ADD_NOTE preserves the existing review_status
}


class ReviewService:
    """Manages human compliance reviews without ever mutating original automated evidence."""

    def list_queue(
        self,
        db: Session,
        status_filter: Optional[str] = None,
        severity_filter: Optional[str] = None,
        assigned_to: Optional[str] = None,
        page: int = 1,
        page_size: int = 20,
    ) -> Dict[str, Any]:
        """List review cases ordered by severity priority and age."""
        stmt = (
            select(AuditRecord)
            .join(CallRecord, AuditRecord.call_id == CallRecord.call_id)
            .options(joinedload(AuditRecord.call), joinedload(AuditRecord.violations))
        )

        if status_filter and status_filter != "ALL":
            stmt = stmt.where(AuditRecord.review_status == status_filter)
        else:
            stmt = stmt.where(AuditRecord.review_status != "NOT_REQUIRED")

        if severity_filter and severity_filter != "ALL":
            stmt = stmt.where(AuditRecord.severity == severity_filter)

        if assigned_to:
            stmt = stmt.where(AuditRecord.assigned_reviewer == assigned_to)

        all_rows = list(db.scalars(stmt.order_by(AuditRecord.risk_score.desc(), AuditRecord.created_at.asc())).unique().all())
        total = len(all_rows)
        start = (page - 1) * page_size
        page_rows = all_rows[start : start + page_size]

        now = datetime.now(timezone.utc)
        items: List[Dict[str, Any]] = []
        for audit in page_rows:
            created = audit.created_at
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            age_minutes = max(0.0, (now - created).total_seconds() / 60.0)
            priority = (
                "P1 - CRITICAL"
                if audit.severity == "CRITICAL"
                else "P2 - HIGH"
                if audit.severity == "HIGH"
                else "P3 - MEDIUM"
            )
            items.append(
                {
                    "audit_id": audit.audit_id,
                    "call_id": audit.call_id,
                    "agent_id": audit.call.agent_id if audit.call else "unknown",
                    "severity": audit.severity,
                    "risk_score": round(audit.risk_score, 2),
                    "detection_status": audit.detection_status,
                    "review_status": audit.review_status,
                    "priority": priority,
                    "assigned_reviewer": audit.assigned_reviewer,
                    "violation_count": len(audit.violations),
                    "age_minutes": round(age_minutes, 1),
                    "created_at": created.isoformat(),
                    "is_demo": audit.call.is_demo if audit.call else False,
                }
            )

        return {
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size),
        }

    def apply_review_action(
        self,
        db: Session,
        audit_id: str,
        req: ReviewActionRequest,
        reviewer_id: str,
    ) -> Dict[str, Any]:
        """Append a human review decision and update review_status while preserving immutable violations."""
        audit = db.scalar(
            select(AuditRecord)
            .options(joinedload(AuditRecord.reviews))
            .where(AuditRecord.audit_id == audit_id)
        )
        if audit is None:
            raise NotFoundError("AUDIT_NOT_FOUND", f"Audit '{audit_id}' not found.")

        if req.action == "ASSIGN" and not (req.assigned_to and req.assigned_to.strip()):
            raise ValidationError("ASSIGNEE_REQUIRED", "assigned_to is required for ASSIGN action.")

        if req.action == "FALSE_POSITIVE" and not req.comment.strip():
            raise ValidationError(
                "COMMENT_REQUIRED",
                "A reviewer comment explaining why the finding is a false positive is required.",
            )

        previous_status = audit.review_status
        new_status = _ACTION_TO_STATUS.get(req.action, previous_status)
        if req.action == "ASSIGN":
            audit.assigned_reviewer = req.assigned_to.strip() if req.assigned_to else reviewer_id
        elif audit.assigned_reviewer is None and req.action in {"CONFIRM", "FALSE_POSITIVE", "RESOLVE"}:
            audit.assigned_reviewer = reviewer_id

        audit.review_status = new_status
        now = utcnow()
        review_id = f"REV-{uuid.uuid4().hex[:12].upper()}"

        decision = ReviewDecision(
            review_id=review_id,
            audit_id=audit.audit_id,
            call_id=audit.call_id,
            action=req.action,
            previous_status=previous_status,
            new_status=new_status,
            reviewer_id=reviewer_id,
            assigned_to=audit.assigned_reviewer,
            comment=req.comment.strip(),
            created_at=now,
        )
        history = AuditEventLog(
            event_type="REVIEW_ACTION",
            entity_type="AUDIT",
            entity_id=audit.audit_id,
            actor=reviewer_id,
            details_json=json.dumps(
                {
                    "review_id": review_id,
                    "call_id": audit.call_id,
                    "action": req.action,
                    "previous_status": previous_status,
                    "new_status": new_status,
                    "assigned_to": audit.assigned_reviewer,
                }
            ),
            created_at=now,
        )
        status_history = (
            AuditEventLog(
                event_type="STATUS_TRANSITION",
                entity_type="AUDIT",
                entity_id=audit.audit_id,
                actor=reviewer_id,
                details_json=json.dumps(
                    {"from": previous_status, "to": new_status, "reason": req.action}
                ),
                created_at=now,
            )
            if previous_status != new_status
            else None
        )

        db.add(decision)
        db.add(history)
        if status_history is not None:
            db.add(status_history)
        db.commit()

        return {
            "review_id": review_id,
            "audit_id": audit.audit_id,
            "call_id": audit.call_id,
            "action": req.action,
            "previous_status": previous_status,
            "new_status": new_status,
            "reviewer_id": reviewer_id,
            "assigned_to": audit.assigned_reviewer,
            "comment": decision.comment,
            "created_at": now.isoformat(),
        }
