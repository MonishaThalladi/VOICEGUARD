"""Backend-driven analytics, querying, filtering, agent monitoring, and CSV export."""

import csv
import io
import json
from typing import Any, Dict, List, Optional

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, joinedload

from src.backend.models.entities import (
    AuditEventLog,
    AuditRecord,
    CallRecord,
    ViolationRecord,
)
from src.backend.services.normalization_service import parse_iso_timestamp


class AnalyticsService:
    """Computes live database-driven overview, call explorer, violation, and agent metrics."""

    def get_overview(self, db: Session, days: int = 30) -> Dict[str, Any]:
        """Compute overview KPIs, trends, distributions, recent criticals, and audit activity."""
        total_calls = db.scalar(select(func.count(CallRecord.call_id))) or 0
        safe_calls = db.scalar(
            select(func.count(AuditRecord.audit_id)).where(AuditRecord.severity == "SAFE")
        ) or 0
        flagged_calls = db.scalar(
            select(func.count(AuditRecord.audit_id)).where(AuditRecord.severity != "SAFE")
        ) or 0
        critical_violations = db.scalar(
            select(func.count(ViolationRecord.violation_id)).where(ViolationRecord.severity == "CRITICAL")
        ) or 0
        pending_reviews = db.scalar(
            select(func.count(AuditRecord.audit_id)).where(
                AuditRecord.review_status.in_(["PENDING", "IN_REVIEW"])
            )
        ) or 0
        avg_latency = db.scalar(select(func.avg(AuditRecord.processing_time_ms))) or 0.0
        demo_count = db.scalar(
            select(func.count(CallRecord.call_id)).where(CallRecord.is_demo.is_(True))
        ) or 0

        # Severity distribution across audits
        sev_rows = db.execute(
            select(AuditRecord.severity, func.count(AuditRecord.audit_id)).group_by(AuditRecord.severity)
        ).all()
        severity_distribution = {s: 0 for s in ("SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL")}
        for sev, cnt in sev_rows:
            severity_distribution[sev] = cnt

        # Violation category distribution
        cat_rows = db.execute(
            select(ViolationRecord.category, func.count(ViolationRecord.violation_id)).group_by(
                ViolationRecord.category
            )
        ).all()
        violation_by_category = {cat: cnt for cat, cnt in cat_rows}

        # Call volume & flagged trend grouped by call date
        calls_with_audits = db.execute(
            select(
                CallRecord.call_timestamp,
                AuditRecord.severity,
            )
            .join(AuditRecord, CallRecord.call_id == AuditRecord.call_id)
            .order_by(CallRecord.call_timestamp.asc())
        ).all()

        daily_buckets: Dict[str, Dict[str, int]] = {}
        for ts, sev in calls_with_audits:
            day_key = ts.strftime("%Y-%m-%d")
            if day_key not in daily_buckets:
                daily_buckets[day_key] = {"total": 0, "flagged": 0, "critical": 0}
            daily_buckets[day_key]["total"] += 1
            if sev != "SAFE":
                daily_buckets[day_key]["flagged"] += 1
            if sev == "CRITICAL":
                daily_buckets[day_key]["critical"] += 1

        trend_dates = sorted(daily_buckets.keys())[-days:]
        trend = [
            {
                "date": d,
                "total": daily_buckets[d]["total"],
                "flagged": daily_buckets[d]["flagged"],
                "critical": daily_buckets[d]["critical"],
            }
            for d in trend_dates
        ]

        # Agent risk comparison (normalized violation frequency + avg risk)
        agent_stats = self.get_agent_metrics(db)["agents"][:10]

        # Recent critical incidents
        recent_critical_rows = db.scalars(
            select(AuditRecord)
            .options(joinedload(AuditRecord.call), joinedload(AuditRecord.violations))
            .where(AuditRecord.severity.in_(["CRITICAL", "HIGH"]))
            .order_by(AuditRecord.created_at.desc())
            .limit(6)
        ).unique().all()

        recent_critical = [
            {
                "audit_id": a.audit_id,
                "call_id": a.call_id,
                "agent_id": a.call.agent_id if a.call else "unknown",
                "severity": a.severity,
                "risk_score": round(a.risk_score, 2),
                "review_status": a.review_status,
                "violation_count": len(a.violations),
                "top_category": a.violations[0].category if a.violations else "NONE",
                "created_at": a.created_at.isoformat(),
                "is_demo": a.call.is_demo if a.call else False,
            }
            for a in recent_critical_rows
        ]

        # Recent audit activity
        recent_events = db.scalars(
            select(AuditEventLog).order_by(AuditEventLog.event_id.desc()).limit(8)
        ).all()

        return {
            "kpis": {
                "total_calls": total_calls,
                "safe_calls": safe_calls,
                "flagged_calls": flagged_calls,
                "critical_violations": critical_violations,
                "pending_reviews": pending_reviews,
                "avg_latency_ms": round(float(avg_latency), 3),
                "demo_records_count": demo_count,
            },
            "severity_distribution": severity_distribution,
            "violation_by_category": violation_by_category,
            "volume_trend": trend,
            "agent_comparison": agent_stats,
            "recent_critical": recent_critical,
            "recent_activity": [
                {
                    "event_id": e.event_id,
                    "event_type": e.event_type,
                    "entity_type": e.entity_type,
                    "entity_id": e.entity_id,
                    "actor": e.actor,
                    "details": json.loads(e.details_json),
                    "created_at": e.created_at.isoformat(),
                }
                for e in recent_events
            ],
        }

    def query_calls(
        self,
        db: Session,
        q: Optional[str] = None,
        agent_id: Optional[str] = None,
        severity: Optional[str] = None,
        detection_status: Optional[str] = None,
        review_status: Optional[str] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        sort_by: str = "call_timestamp",
        sort_dir: str = "desc",
        page: int = 1,
        page_size: int = 20,
    ) -> Dict[str, Any]:
        """Backend-filtered, sorted, paginated Call Explorer query."""
        stmt = (
            select(CallRecord, AuditRecord)
            .join(AuditRecord, CallRecord.call_id == AuditRecord.call_id)
        )

        if q and q.strip():
            term = f"%{q.strip()}%"
            stmt = stmt.where(
                or_(
                    CallRecord.call_id.ilike(term),
                    CallRecord.agent_id.ilike(term),
                    CallRecord.session_id.ilike(term),
                )
            )
        if agent_id and agent_id != "ALL":
            stmt = stmt.where(CallRecord.agent_id == agent_id)
        if severity and severity != "ALL":
            if severity == "FLAGGED":
                stmt = stmt.where(AuditRecord.severity != "SAFE")
            else:
                stmt = stmt.where(AuditRecord.severity == severity)
        if detection_status and detection_status != "ALL":
            stmt = stmt.where(AuditRecord.detection_status == detection_status)
        if review_status and review_status != "ALL":
            stmt = stmt.where(AuditRecord.review_status == review_status)
        if date_from and date_from.strip():
            dt_from = parse_iso_timestamp(date_from, "date_from")
            stmt = stmt.where(CallRecord.call_timestamp >= dt_from)
        if date_to and date_to.strip():
            raw_to = date_to.strip()
            if len(raw_to) == 10:  # YYYY-MM-DD inclusive end of day
                raw_to = f"{raw_to}T23:59:59+00:00"
            dt_to = parse_iso_timestamp(raw_to, "date_to")
            stmt = stmt.where(CallRecord.call_timestamp <= dt_to)

        sort_map = {
            "call_id": CallRecord.call_id,
            "agent_id": CallRecord.agent_id,
            "call_timestamp": CallRecord.call_timestamp,
            "duration_seconds": CallRecord.duration_seconds,
            "risk_score": AuditRecord.risk_score,
            "severity": AuditRecord.severity,
            "detection_status": AuditRecord.detection_status,
            "review_status": AuditRecord.review_status,
        }
        order_col = sort_map.get(sort_by, CallRecord.call_timestamp)
        stmt = stmt.order_by(order_col.asc() if sort_dir.lower() == "asc" else order_col.desc())

        count_stmt = select(func.count()).select_from(stmt.subquery())
        total = db.scalar(count_stmt) or 0

        offset = (page - 1) * page_size
        rows = db.execute(stmt.offset(offset).limit(page_size)).all()

        items = [
            {
                "call_id": c.call_id,
                "agent_id": c.agent_id,
                "session_id": c.session_id,
                "call_timestamp": c.call_timestamp.isoformat(),
                "duration_seconds": c.duration_seconds,
                "policy_version": c.policy_version,
                "turn_count": c.turn_count,
                "audit_id": a.audit_id,
                "risk_score": round(a.risk_score, 2),
                "severity": a.severity,
                "detection_status": a.detection_status,
                "review_status": a.review_status,
                "confidence": round(a.confidence, 3),
                "escalation_required": a.escalation_required,
                "is_demo": c.is_demo,
            }
            for c, a in rows
        ]

        return {
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size),
        }

    def export_calls_csv(self, db: Session, **filters: Any) -> str:
        """Generate RFC-4180 CSV export for the active backend query filters."""
        result = self.query_calls(db, page=1, page_size=5000, **filters)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "call_id",
                "agent_id",
                "session_id",
                "call_timestamp",
                "duration_seconds",
                "policy_version",
                "audit_id",
                "risk_score",
                "severity",
                "detection_status",
                "review_status",
                "confidence",
                "escalation_required",
                "is_demo",
            ]
        )
        for item in result["items"]:
            writer.writerow(
                [
                    item["call_id"],
                    item["agent_id"],
                    item["session_id"],
                    item["call_timestamp"],
                    item["duration_seconds"] if item["duration_seconds"] is not None else "",
                    item["policy_version"],
                    item["audit_id"],
                    item["risk_score"],
                    item["severity"],
                    item["detection_status"],
                    item["review_status"],
                    item["confidence"],
                    item["escalation_required"],
                    item["is_demo"],
                ]
            )
        return buf.getvalue()

    def get_violations(
        self,
        db: Session,
        category: Optional[str] = None,
        severity: Optional[str] = None,
        agent_id: Optional[str] = None,
        page: int = 1,
        page_size: int = 25,
    ) -> Dict[str, Any]:
        """Query violations and analytics aggregations."""
        stmt = (
            select(ViolationRecord, CallRecord.agent_id, CallRecord.call_timestamp)
            .join(CallRecord, ViolationRecord.call_id == CallRecord.call_id)
        )
        if category and category != "ALL":
            stmt = stmt.where(ViolationRecord.category == category)
        if severity and severity != "ALL":
            stmt = stmt.where(ViolationRecord.severity == severity)
        if agent_id and agent_id != "ALL":
            stmt = stmt.where(CallRecord.agent_id == agent_id)

        all_rows = db.execute(stmt.order_by(ViolationRecord.detected_at.desc())).all()
        total = len(all_rows)

        by_category: Dict[str, int] = {}
        by_severity: Dict[str, int] = {s: 0 for s in ("LOW", "MEDIUM", "HIGH", "CRITICAL")}
        by_agent: Dict[str, int] = {}
        by_date: Dict[str, Dict[str, int]] = {}

        for v, ag_id, call_ts in all_rows:
            by_category[v.category] = by_category.get(v.category, 0) + 1
            by_severity[v.severity] = by_severity.get(v.severity, 0) + 1
            by_agent[ag_id] = by_agent.get(ag_id, 0) + 1
            day = call_ts.strftime("%Y-%m-%d")
            if day not in by_date:
                by_date[day] = {"total": 0, "critical": 0}
            by_date[day]["total"] += 1
            if v.severity == "CRITICAL":
                by_date[day]["critical"] += 1

        start = (page - 1) * page_size
        page_rows = all_rows[start : start + page_size]

        return {
            "items": [
                {
                    "violation_id": v.violation_id,
                    "audit_id": v.audit_id,
                    "call_id": v.call_id,
                    "agent_id": ag_id,
                    "detector_id": v.detector_id,
                    "policy_id": v.policy_id,
                    "category": v.category,
                    "severity": v.severity,
                    "confidence": round(v.confidence, 3),
                    "evidence_reference": v.evidence_reference,
                    "redacted_snippet": v.redacted_snippet,
                    "explanation": v.explanation,
                    "uncertain": v.uncertain,
                    "detected_at": v.detected_at.isoformat(),
                }
                for v, ag_id, _ts in page_rows
            ],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size),
            "summary": {
                "by_category": by_category,
                "by_severity": by_severity,
                "by_agent": by_agent,
                "timeline": [
                    {"date": d, "total": by_date[d]["total"], "critical": by_date[d]["critical"]}
                    for d in sorted(by_date.keys())
                ],
            },
        }

    def get_agent_metrics(self, db: Session, agent_id: Optional[str] = None) -> Dict[str, Any]:
        """Compute normalized per-agent metrics (never penalizing high volume with low risk)."""
        stmt = (
            select(
                CallRecord.agent_id,
                func.count(CallRecord.call_id).label("total_calls"),
                func.avg(AuditRecord.risk_score).label("avg_risk"),
                func.max(CallRecord.call_timestamp).label("last_activity"),
            )
            .join(AuditRecord, CallRecord.call_id == AuditRecord.call_id)
            .group_by(CallRecord.agent_id)
        )
        if agent_id:
            stmt = stmt.where(CallRecord.agent_id == agent_id)

        rows = db.execute(stmt).all()

        # Fetch flagged & critical counts per agent cleanly
        flagged_rows = db.execute(
            select(CallRecord.agent_id, func.count(AuditRecord.audit_id))
            .join(AuditRecord, CallRecord.call_id == AuditRecord.call_id)
            .where(AuditRecord.severity != "SAFE")
            .group_by(CallRecord.agent_id)
        ).all()
        flagged_map = {ag: cnt for ag, cnt in flagged_rows}

        crit_rows = db.execute(
            select(CallRecord.agent_id, func.count(AuditRecord.audit_id))
            .join(AuditRecord, CallRecord.call_id == AuditRecord.call_id)
            .where(AuditRecord.severity == "CRITICAL")
            .group_by(CallRecord.agent_id)
        ).all()
        crit_map = {ag: cnt for ag, cnt in crit_rows}

        agents: List[Dict[str, Any]] = []
        for ag_id, total, avg_risk, last_act in rows:
            flagged = flagged_map.get(ag_id, 0)
            critical = crit_map.get(ag_id, 0)
            violation_freq_pct = (flagged / total * 100.0) if total else 0.0
            avg_r = float(avg_risk or 0.0)

            # Classify based on normalized risk & violation rate, NEVER raw call volume
            if critical > 0 or avg_r >= 50.0 or violation_freq_pct >= 30.0:
                health_tier = "ATTENTION_REQUIRED"
            elif avg_r >= 20.0 or violation_freq_pct >= 15.0:
                health_tier = "MONITOR"
            else:
                health_tier = "HEALTHY"

            agents.append(
                {
                    "agent_id": ag_id,
                    "total_interactions": total,
                    "flagged_interactions": flagged,
                    "critical_incidents": critical,
                    "violation_frequency_pct": round(violation_freq_pct, 2),
                    "average_risk": round(avg_r, 2),
                    "health_tier": health_tier,
                    "last_activity": last_act.isoformat() if last_act else None,
                }
            )

        agents.sort(key=lambda a: (a["average_risk"], a["violation_frequency_pct"]), reverse=True)
        return {"agents": agents}

    def get_audit_history(
        self,
        db: Session,
        event_type: Optional[str] = None,
        q: Optional[str] = None,
        page: int = 1,
        page_size: int = 30,
    ) -> Dict[str, Any]:
        """Read-only chronological audit history query."""
        stmt = select(AuditEventLog)
        if event_type and event_type != "ALL":
            stmt = stmt.where(AuditEventLog.event_type == event_type)
        if q and q.strip():
            term = f"%{q.strip()}%"
            stmt = stmt.where(
                or_(
                    AuditEventLog.entity_id.ilike(term),
                    AuditEventLog.actor.ilike(term),
                    AuditEventLog.details_json.ilike(term),
                )
            )

        total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        offset = (page - 1) * page_size
        rows = db.scalars(stmt.order_by(AuditEventLog.event_id.desc()).offset(offset).limit(page_size)).all()

        return {
            "items": [
                {
                    "event_id": r.event_id,
                    "event_type": r.event_type,
                    "entity_type": r.entity_type,
                    "entity_id": r.entity_id,
                    "actor": r.actor,
                    "details": json.loads(r.details_json),
                    "created_at": r.created_at.isoformat(),
                }
                for r in rows
            ],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": max(1, (total + page_size - 1) // page_size),
        }
