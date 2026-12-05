"""Policy management service with immutable version snapshots."""

import json
from typing import Any, Dict, List, Optional
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from src.backend.core.config import get_settings
from src.backend.core.exceptions import ConflictError, NotFoundError, ValidationError
from src.backend.models.entities import (
    AuditEventLog,
    PolicyDefinition,
    PolicyVersionSnapshot,
    utcnow,
)
from src.backend.policies.registry import DEFAULT_POLICIES, DEFAULT_POLICY_VERSION, validate_rule_definition
from src.backend.schemas.api import PolicyCreateRequest, PolicyUpdateRequest


def ensure_default_policies(db: Session) -> None:
    """Idempotently initialize default policy version 1.0.0."""
    existing_ver = db.get(PolicyVersionSnapshot, DEFAULT_POLICY_VERSION)
    if existing_ver is None:
        db.add(
            PolicyVersionSnapshot(
                version=DEFAULT_POLICY_VERSION,
                description="Initial built-in VOICEGUARD compliance policy pack",
                created_by="system",
            )
        )
        db.flush()

    existing_policies = db.scalars(
        select(PolicyDefinition).where(PolicyDefinition.policy_version == DEFAULT_POLICY_VERSION)
    ).all()
    if existing_policies:
        return

    now = utcnow()
    for p in DEFAULT_POLICIES:
        db.add(
            PolicyDefinition(
                policy_id=p["policy_id"],
                policy_name=p["policy_name"],
                description=p["description"],
                category=p["category"],
                severity=p["severity"],
                rule_type=p["rule_type"],
                rule_config_json=json.dumps(p["rule_config"]),
                enabled=p["enabled"],
                policy_version=DEFAULT_POLICY_VERSION,
                effective_timestamp=now,
            )
        )
    db.add(
        AuditEventLog(
            event_type="CONFIG_CHANGE",
            entity_type="POLICY_VERSION",
            entity_id=DEFAULT_POLICY_VERSION,
            actor="system",
            details_json=json.dumps({"action": "initialize_default_policies", "count": len(DEFAULT_POLICIES)}),
        )
    )
    db.flush()


def get_latest_policy_version(db: Session) -> str:
    """Return the most recently created policy version string."""
    latest = db.scalar(
        select(PolicyVersionSnapshot.version).order_by(PolicyVersionSnapshot.created_at.desc())
    )
    return latest or get_settings().default_policy_version


def list_policy_versions(db: Session) -> List[Dict[str, Any]]:
    """Return all policy version snapshots chronologically (newest first)."""
    rows = db.scalars(
        select(PolicyVersionSnapshot).order_by(PolicyVersionSnapshot.created_at.desc())
    ).all()
    return [
        {
            "version": r.version,
            "description": r.description,
            "created_by": r.created_by,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


def get_policies_for_version(db: Session, version: Optional[str] = None) -> tuple[str, List[PolicyDefinition]]:
    """Load policies for the specified version (or latest if omitted)."""
    resolved_version = version or get_latest_policy_version(db)
    snap = db.get(PolicyVersionSnapshot, resolved_version)
    if snap is None:
        raise NotFoundError(
            code="POLICY_VERSION_NOT_FOUND",
            message=f"Policy version '{resolved_version}' does not exist.",
            details={"policy_version": resolved_version},
        )
    policies = list(
        db.scalars(
            select(PolicyDefinition)
            .where(PolicyDefinition.policy_version == resolved_version)
            .order_by(PolicyDefinition.category, PolicyDefinition.policy_id)
        ).all()
    )
    return resolved_version, policies


def _next_patch_version(db: Session) -> str:
    """Generate next monotonic semver patch version string."""
    versions = list(db.scalars(select(PolicyVersionSnapshot.version)).all())
    parsed = []
    for v in versions:
        parts = v.split(".")
        if len(parts) == 3 and all(p.isdigit() for p in parts):
            parsed.append(tuple(int(p) for p in parts))
    if not parsed:
        return "1.0.1"
    major, minor, patch = max(parsed)
    return f"{major}.{minor}.{patch + 1}"


def _clone_policies_to_new_version(
    db: Session,
    source_version: str,
    new_version: str,
    description: str,
    actor: str,
) -> List[PolicyDefinition]:
    """Snapshot existing policies into a new immutable policy version."""
    if db.get(PolicyVersionSnapshot, new_version) is not None:
        raise ConflictError("POLICY_VERSION_EXISTS", f"Policy version '{new_version}' already exists.")

    _, source_policies = get_policies_for_version(db, source_version)
    db.add(
        PolicyVersionSnapshot(
            version=new_version,
            description=description,
            created_by=actor,
        )
    )
    db.flush()

    now = utcnow()
    cloned: List[PolicyDefinition] = []
    for p in source_policies:
        new_row = PolicyDefinition(
            policy_id=p.policy_id,
            policy_name=p.policy_name,
            description=p.description,
            category=p.category,
            severity=p.severity,
            rule_type=p.rule_type,
            rule_config_json=p.rule_config_json,
            enabled=p.enabled,
            policy_version=new_version,
            effective_timestamp=now,
        )
        db.add(new_row)
        cloned.append(new_row)
    db.flush()
    return cloned


def create_custom_policy(
    db: Session,
    req: PolicyCreateRequest,
    actor: str,
) -> Dict[str, Any]:
    """Create a validated declarative policy, producing a new policy version snapshot."""
    validate_rule_definition(req.rule_type, req.rule_config)
    latest_version = get_latest_policy_version(db)
    new_version = req.target_version or _next_patch_version(db)

    cloned = _clone_policies_to_new_version(
        db=db,
        source_version=latest_version,
        new_version=new_version,
        description=f"Added custom policy {req.policy_id} ({req.policy_name})",
        actor=actor,
    )
    if any(p.policy_id == req.policy_id for p in cloned):
        raise ConflictError("POLICY_EXISTS", f"Policy ID '{req.policy_id}' already exists in registry.")

    new_policy = PolicyDefinition(
        policy_id=req.policy_id,
        policy_name=req.policy_name,
        description=req.description,
        category=req.category.upper(),
        severity=req.severity,
        rule_type=req.rule_type,
        rule_config_json=json.dumps(req.rule_config),
        enabled=req.enabled,
        policy_version=new_version,
        effective_timestamp=utcnow(),
    )
    db.add(new_policy)
    db.add(
        AuditEventLog(
            event_type="CONFIG_CHANGE",
            entity_type="POLICY",
            entity_id=f"{req.policy_id}@{new_version}",
            actor=actor,
            details_json=json.dumps(
                {
                    "action": "create_policy",
                    "policy_id": req.policy_id,
                    "new_version": new_version,
                    "previous_version": latest_version,
                    "rule_type": req.rule_type,
                }
            ),
        )
    )
    db.commit()
    db.refresh(new_policy)
    return serialize_policy(new_policy)


def update_policy_parameter(
    db: Session,
    policy_id: str,
    req: PolicyUpdateRequest,
    actor: str,
) -> Dict[str, Any]:
    """Update a policy safely by creating a new policy version so historical audits remain untouched."""
    latest_version = get_latest_policy_version(db)
    new_version = _next_patch_version(db)

    cloned = _clone_policies_to_new_version(
        db=db,
        source_version=latest_version,
        new_version=new_version,
        description=f"Updated policy {policy_id}",
        actor=actor,
    )
    target = next((p for p in cloned if p.policy_id == policy_id), None)
    if target is None:
        raise NotFoundError("POLICY_NOT_FOUND", f"Policy '{policy_id}' not found in version {latest_version}.")

    changes: Dict[str, Any] = {}
    if req.enabled is not None:
        changes["enabled"] = {"from": target.enabled, "to": req.enabled}
        target.enabled = req.enabled
    if req.severity is not None:
        changes["severity"] = {"from": target.severity, "to": req.severity}
        target.severity = req.severity
    if req.description is not None:
        changes["description"] = "updated"
        target.description = req.description
    if req.rule_config is not None:
        validate_rule_definition(target.rule_type, req.rule_config)
        target.rule_config_json = json.dumps(req.rule_config)
        changes["rule_config"] = "updated"

    if not changes:
        raise ValidationError("NO_CHANGES", "No policy parameters were supplied to update.")

    db.add(
        AuditEventLog(
            event_type="CONFIG_CHANGE",
            entity_type="POLICY",
            entity_id=f"{policy_id}@{new_version}",
            actor=actor,
            details_json=json.dumps(
                {
                    "action": "update_policy",
                    "policy_id": policy_id,
                    "previous_version": latest_version,
                    "new_version": new_version,
                    "changes": changes,
                }
            ),
        )
    )
    db.commit()
    db.refresh(target)
    return serialize_policy(target)


def serialize_policy(p: PolicyDefinition) -> Dict[str, Any]:
    return {
        "policy_id": p.policy_id,
        "policy_name": p.policy_name,
        "description": p.description,
        "category": p.category,
        "severity": p.severity,
        "rule_type": p.rule_type,
        "rule_config": json.loads(p.rule_config_json),
        "enabled": p.enabled,
        "policy_version": p.policy_version,
        "effective_timestamp": p.effective_timestamp.isoformat(),
    }
