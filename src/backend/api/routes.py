"""REST API v1 endpoints for VOICEGUARD."""

from typing import Optional

from fastapi import APIRouter, Depends, Query, Response
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from src.backend.analytics.analytics_service import AnalyticsService
from src.backend.core.config import Settings, get_settings
from src.backend.core.exceptions import NotFoundError
from src.backend.core.security import DemoPrincipal, require_admin, require_reviewer, resolve_principal
from src.backend.database.session import check_database_health, get_db
from src.backend.detectors.engine import SafetyDetectionEngine
from src.backend.models.entities import AuditRecord, CallRecord
from src.backend.schemas.api import (
    BatchIngestionRequest,
    BatchIngestionResponse,
    BenchmarkRunRequest,
    CallIngestionRequest,
    CallIngestionResponse,
    PolicyCreateRequest,
    PolicyUpdateRequest,
    ReviewActionRequest,
)
from src.backend.services.ingestion_service import IngestionService, serialize_audit
from src.backend.services.performance_service import PerformanceService
from src.backend.services.policy_service import (
    create_custom_policy,
    get_latest_policy_version,
    get_policies_for_version,
    list_policy_versions,
    serialize_policy,
    update_policy_parameter,
)
from src.backend.services.review_service import ReviewService


router = APIRouter(prefix="/api/v1", tags=["VOICEGUARD API v1"])

_ingestion_service = IngestionService()
_review_service = ReviewService()
_analytics_service = AnalyticsService()
_performance_service = PerformanceService()
_detection_engine = SafetyDetectionEngine()


@router.get("/health")
def health_check(db: Session = Depends(get_db), settings: Settings = Depends(get_settings)) -> dict:
    """Return service and SQLite WAL / database health status."""
    db_status = check_database_health(db)
    latest_policy = get_latest_policy_version(db)
    return {
        "status": "healthy" if db_status.get("status") == "healthy" else "degraded",
        "service": settings.app_name,
        "version": settings.app_version,
        "active_policy_version": latest_policy,
        "database": db_status,
        "demo_auth_mode": settings.demo_auth_enabled,
    }


@router.post("/calls", response_model=CallIngestionResponse)
def ingest_single_call(
    payload: CallIngestionRequest,
    db: Session = Depends(get_db),
    principal: Optional[DemoPrincipal] = Depends(resolve_principal),
) -> JSONResponse:
    """Ingest and audit a single voice-agent transcript idempotently."""
    actor = principal.actor_id if principal else "api-ingestion"
    result = _ingestion_service.ingest_call(db, payload, actor=actor)
    status_code = 200 if result.idempotent_replay else 201
    return JSONResponse(status_code=status_code, content=result.model_dump(mode="json"))


@router.post("/calls/batch", response_model=BatchIngestionResponse)
def ingest_batch_calls(
    payload: BatchIngestionRequest,
    db: Session = Depends(get_db),
    principal: Optional[DemoPrincipal] = Depends(resolve_principal),
) -> BatchIngestionResponse:
    """Ingest a batch of calls with strict per-record failure isolation."""
    actor = principal.actor_id if principal else "api-batch-ingestion"
    return _ingestion_service.ingest_batch(db, payload.calls, actor=actor)


@router.get("/calls")
def list_calls(
    q: Optional[str] = Query(default=None, max_length=128),
    agent_id: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    detection_status: Optional[str] = Query(default=None),
    review_status: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    sort_by: str = Query(default="call_timestamp"),
    sort_dir: str = Query(default="desc"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict:
    """Backend-filtered, sorted, and paginated Call Explorer endpoint."""
    return _analytics_service.query_calls(
        db=db,
        q=q,
        agent_id=agent_id,
        severity=severity,
        detection_status=detection_status,
        review_status=review_status,
        date_from=date_from,
        date_to=date_to,
        sort_by=sort_by,
        sort_dir=sort_dir,
        page=page,
        page_size=page_size,
    )


@router.get("/calls/export")
def export_calls_csv(
    q: Optional[str] = Query(default=None, max_length=128),
    agent_id: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    detection_status: Optional[str] = Query(default=None),
    review_status: Optional[str] = Query(default=None),
    date_from: Optional[str] = Query(default=None),
    date_to: Optional[str] = Query(default=None),
    sort_by: str = Query(default="call_timestamp"),
    sort_dir: str = Query(default="desc"),
    db: Session = Depends(get_db),
) -> Response:
    """Generate and stream a real CSV download matching the active Call Explorer filters."""
    csv_text = _analytics_service.export_calls_csv(
        db=db,
        q=q,
        agent_id=agent_id,
        severity=severity,
        detection_status=detection_status,
        review_status=review_status,
        date_from=date_from,
        date_to=date_to,
        sort_by=sort_by,
        sort_dir=sort_dir,
    )
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="voiceguard_calls_export.csv"'},
    )


@router.get("/calls/{call_id}")
def get_call_detail(
    call_id: str,
    include_raw: bool = Query(default=False),
    db: Session = Depends(get_db),
    principal: Optional[DemoPrincipal] = Depends(resolve_principal),
) -> dict:
    """Return call metadata, transcript (redacted unless authorized), violations, and review trail."""
    allow_raw = include_raw and principal is not None and principal.role in {"reviewer", "admin"}
    return _ingestion_service.get_call_detail(db, call_id, include_raw=allow_raw)


@router.get("/audits")
def list_audits(
    severity: Optional[str] = Query(default=None),
    review_status: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict:
    """List audit records with optional severity and review status filters."""
    return _analytics_service.query_calls(
        db=db,
        severity=severity,
        review_status=review_status,
        page=page,
        page_size=page_size,
    )


@router.get("/audits/{audit_id}")
def get_audit_detail(audit_id: str, db: Session = Depends(get_db)) -> dict:
    """Fetch a single audit by audit_id along with immutable violations and review history."""
    audit = db.scalar(
        select(AuditRecord)
        .options(
            joinedload(AuditRecord.call),
            joinedload(AuditRecord.violations),
            joinedload(AuditRecord.reviews),
        )
        .where(AuditRecord.audit_id == audit_id)
    )
    if audit is None:
        raise NotFoundError("AUDIT_NOT_FOUND", f"Audit '{audit_id}' not found.")
    return _ingestion_service.get_call_detail(db, audit.call_id, include_raw=False)


@router.get("/violations")
def list_violations(
    category: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    agent_id: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict:
    """Return filtered redacted violation records plus summary breakdowns."""
    return _analytics_service.get_violations(
        db=db,
        category=category,
        severity=severity,
        agent_id=agent_id,
        page=page,
        page_size=page_size,
    )


@router.get("/analytics/overview")
def analytics_overview(
    days: int = Query(default=30, ge=1, le=365),
    db: Session = Depends(get_db),
) -> dict:
    """Backend-driven overview dashboard metrics and charts."""
    return _analytics_service.get_overview(db, days=days)


@router.get("/analytics/agents")
def analytics_agents(
    agent_id: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> dict:
    """Normalized per-agent monitoring metrics."""
    return _analytics_service.get_agent_metrics(db, agent_id=agent_id)


@router.get("/analytics/performance")
def analytics_performance(db: Session = Depends(get_db)) -> dict:
    """Live runtime metrics and historical benchmark runs."""
    return _performance_service.get_performance_summary(db)


@router.post("/analytics/performance/benchmark")
def run_benchmark(
    req: BenchmarkRunRequest,
    db: Session = Depends(get_db),
    principal: DemoPrincipal = Depends(require_admin),
) -> dict:
    """Execute a bounded interactive benchmark against an isolated scratch SQLite DB."""
    return _performance_service.run_interactive_benchmark(db, req)


@router.get("/reviews")
def list_review_queue(
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    assigned_to: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
) -> dict:
    """List human review queue cases ordered by priority and age."""
    return _review_service.list_queue(
        db=db,
        status_filter=status,
        severity_filter=severity,
        assigned_to=assigned_to,
        page=page,
        page_size=page_size,
    )


@router.post("/reviews/{audit_id}")
def submit_review_action(
    audit_id: str,
    req: ReviewActionRequest,
    db: Session = Depends(get_db),
    principal: DemoPrincipal = Depends(require_reviewer),
) -> dict:
    """Record a human review decision without overwriting original automated detections."""
    return _review_service.apply_review_action(
        db=db,
        audit_id=audit_id,
        req=req,
        reviewer_id=principal.actor_id,
    )


@router.get("/policies")
def list_policies(
    version: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
) -> dict:
    """List policies for the active or requested policy version plus version history."""
    resolved_ver, rows = get_policies_for_version(db, version)
    serialized = [serialize_policy(r) for r in rows]
    if q and q.strip():
        term = q.strip().lower()
        serialized = [
            p
            for p in serialized
            if term in p["policy_id"].lower()
            or term in p["policy_name"].lower()
            or term in p["category"].lower()
            or term in p["description"].lower()
        ]
    return {
        "active_version": get_latest_policy_version(db),
        "requested_version": resolved_ver,
        "versions": list_policy_versions(db),
        "policies": serialized,
    }


@router.post("/policies", status_code=201)
def create_policy(
    req: PolicyCreateRequest,
    db: Session = Depends(get_db),
    principal: DemoPrincipal = Depends(require_admin),
) -> dict:
    """Create a validated declarative policy in a new policy version snapshot."""
    return create_custom_policy(db, req, actor=principal.actor_id)


@router.patch("/policies/{policy_id}")
def update_policy(
    policy_id: str,
    req: PolicyUpdateRequest,
    db: Session = Depends(get_db),
    principal: DemoPrincipal = Depends(require_admin),
) -> dict:
    """Modify policy parameters or enabled state by issuing a new immutable policy version."""
    return update_policy_parameter(db, policy_id, req, actor=principal.actor_id)


@router.get("/history")
def list_audit_history(
    event_type: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=30, ge=1, le=200),
    db: Session = Depends(get_db),
) -> dict:
    """Searchable read-only chronological audit history."""
    return _analytics_service.get_audit_history(db, event_type=event_type, q=q, page=page, page_size=page_size)


@router.get("/detectors")
def list_detectors() -> dict:
    """Return metadata for every registered safety detector."""
    return {
        "detectors": [
            {
                "detector_id": m.detector_id,
                "name": m.name,
                "category": m.category,
                "methodology": m.methodology,
                "default_severity": m.default_severity,
                "false_positive_considerations": m.false_positive_considerations,
                "known_limitations": m.known_limitations,
            }
            for m in _detection_engine.list_metadata()
        ]
    }
