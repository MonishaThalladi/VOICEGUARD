"""Demonstration authentication & RBAC dependencies.

NOTE: This module implements demonstration token authentication for local evaluation.
It is explicitly NOT enterprise production authentication (no OIDC/SSO/JWT rotation).
"""

import secrets
from dataclasses import dataclass
from typing import Optional

from fastapi import Depends, Header, Request

from src.backend.core.config import Settings, get_settings
from src.backend.core.exceptions import AuthenticationError, AuthorizationError


@dataclass(frozen=True)
class DemoPrincipal:
    """Authenticated actor for audit history and RBAC enforcement."""

    actor_id: str
    role: str  # "viewer", "reviewer", "admin"
    auth_mode: str


def resolve_principal(
    request: Request,
    authorization: Optional[str] = Header(default=None),
    x_demo_token: Optional[str] = Header(default=None),
    settings: Settings = Depends(get_settings),
) -> Optional[DemoPrincipal]:
    """Extract demonstration token from Authorization Bearer or X-Demo-Token header."""
    token: Optional[str] = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    elif x_demo_token:
        token = x_demo_token.strip()

    if not token:
        return None

    if secrets.compare_digest(token, settings.demo_admin_token):
        return DemoPrincipal(actor_id="demo-compliance-admin", role="admin", auth_mode="demo_token")
    if secrets.compare_digest(token, settings.demo_reviewer_token):
        return DemoPrincipal(actor_id="demo-safety-reviewer", role="reviewer", auth_mode="demo_token")

    raise AuthenticationError("Invalid demonstration authentication token.")


def require_reviewer(principal: Optional[DemoPrincipal] = Depends(resolve_principal)) -> DemoPrincipal:
    """Require at least reviewer role for human review mutations."""
    if principal is None:
        raise AuthenticationError(
            "Demonstration authentication required. Provide Authorization: Bearer <token> or X-Demo-Token."
        )
    if principal.role not in {"reviewer", "admin"}:
        raise AuthorizationError("Reviewer or admin role required.")
    return principal


def require_admin(principal: Optional[DemoPrincipal] = Depends(resolve_principal)) -> DemoPrincipal:
    """Require admin role for policy mutations or benchmark execution."""
    if principal is None:
        raise AuthenticationError(
            "Demonstration authentication required. Provide Authorization: Bearer <token> or X-Demo-Token."
        )
    if principal.role != "admin":
        raise AuthorizationError("Admin role required for policy or system configuration changes.")
    return principal
