"""Jinja2 HTML page routes for all 10 VOICEGUARD screens."""

from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from src.backend.core.config import Settings, get_settings
from src.backend.database.session import get_db
from src.backend.models.entities import CallRecord


TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

ui_router = APIRouter(tags=["VOICEGUARD UI"])


def _ctx(request: Request, settings: Settings, active_nav: str, page_title: str, breadcrumb: str, **extra) -> dict:
    return {
        "request": request,
        "app_name": settings.app_name,
        "app_tagline": settings.app_tagline,
        "app_version": settings.app_version,
        "active_nav": active_nav,
        "page_title": page_title,
        "breadcrumb": breadcrumb,
        "demo_reviewer_token": settings.demo_reviewer_token,
        "demo_admin_token": settings.demo_admin_token,
        **extra,
    }


@ui_router.get("/", response_class=HTMLResponse)
def page_overview(request: Request, settings: Settings = Depends(get_settings)) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "overview.html",
        _ctx(request, settings, "overview", "Overview Dashboard", "Operations / Overview"),
    )


@ui_router.get("/calls", response_class=HTMLResponse)
def page_calls(request: Request, settings: Settings = Depends(get_settings)) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "calls.html",
        _ctx(request, settings, "calls", "Call Explorer", "Operations / Call Explorer"),
    )


@ui_router.get("/audits", response_class=HTMLResponse)
def page_audits_landing(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> HTMLResponse:
    latest_call_id: Optional[str] = db.scalar(
        select(CallRecord.call_id).order_by(CallRecord.created_at.desc()).limit(1)
    )
    return templates.TemplateResponse(
        request,
        "investigation.html",
        _ctx(
            request,
            settings,
            "audits",
            "Audit Investigation",
            "Operations / Audit Investigation",
            call_id=latest_call_id or "",
        ),
    )


@ui_router.get("/calls/{call_id}", response_class=HTMLResponse)
def page_call_investigation(
    call_id: str,
    request: Request,
    settings: Settings = Depends(get_settings),
) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "investigation.html",
        _ctx(
            request,
            settings,
            "audits",
            f"Investigation: {call_id}",
            f"Operations / Call Explorer / {call_id}",
            call_id=call_id,
        ),
    )


@ui_router.get("/violations", response_class=HTMLResponse)
def page_violations(request: Request, settings: Settings = Depends(get_settings)) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "violations.html",
        _ctx(request, settings, "violations", "Violations Analytics", "Intelligence / Violations"),
    )


@ui_router.get("/agents", response_class=HTMLResponse)
def page_agents(request: Request, settings: Settings = Depends(get_settings)) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "agents.html",
        _ctx(request, settings, "agents", "Agent Monitoring", "Intelligence / Agent Monitoring"),
    )


@ui_router.get("/reviews", response_class=HTMLResponse)
def page_reviews(request: Request, settings: Settings = Depends(get_settings)) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "reviews.html",
        _ctx(request, settings, "reviews", "Human Review Queue", "Compliance / Review Queue"),
    )


@ui_router.get("/policies", response_class=HTMLResponse)
def page_policies(request: Request, settings: Settings = Depends(get_settings)) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "policies.html",
        _ctx(request, settings, "policies", "Policy Center", "Governance / Policy Center"),
    )


@ui_router.get("/performance", response_class=HTMLResponse)
def page_performance(request: Request, settings: Settings = Depends(get_settings)) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "performance.html",
        _ctx(request, settings, "performance", "Performance & System Health", "System / Performance"),
    )


@ui_router.get("/history", response_class=HTMLResponse)
def page_history(request: Request, settings: Settings = Depends(get_settings)) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "history.html",
        _ctx(request, settings, "history", "Audit History", "Governance / Audit History"),
    )


@ui_router.get("/settings", response_class=HTMLResponse)
def page_settings(request: Request, settings: Settings = Depends(get_settings)) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "settings.html",
        _ctx(
            request,
            settings,
            "settings",
            "System Settings & Invariants",
            "System / Settings",
            settings_snapshot={
                "max_payload_bytes": settings.max_payload_bytes,
                "max_turns_per_call": settings.max_turns_per_call,
                "max_turn_chars": settings.max_turn_chars,
                "max_batch_size": settings.max_batch_size,
                "severity_weights": settings.severity_weights,
                "escalation_risk_threshold": settings.escalation_risk_threshold,
                "low_confidence_threshold": settings.low_confidence_threshold,
                "database_dialect": "sqlite (WAL + FK)" if settings.database_url.startswith("sqlite") else "postgresql",
            },
        ),
    )
