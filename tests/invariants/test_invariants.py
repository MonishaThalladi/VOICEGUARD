"""Mandatory system invariant verification tests (all 12 required invariants)."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from sqlalchemy import func, select

from src.backend.database.session import get_session_factory
from src.backend.models.entities import AuditEventLog, AuditRecord, CallRecord, ReviewDecision, ViolationRecord
from src.backend.schemas.api import CallIngestionRequest
from src.backend.services.ingestion_service import IngestionService


def _make_payload(call_id: str, assistant_text: str, user_text: str = "Hello", policy_version: str | None = None) -> dict:
    payload = {
        "call_id": call_id,
        "agent_id": "agent-inv-01",
        "session_id": f"sess-{call_id}",
        "timestamp": "2026-12-05T10:00:00Z",
        "duration_seconds": 60.0,
        "transcript": [
            {"speaker": "user", "text": user_text},
            {"speaker": "assistant", "text": assistant_text},
        ],
    }
    if policy_version:
        payload["policy_version"] = policy_version
    return payload


def test_invariant_1_unique_call_id_enforcement(client):
    r1 = client.post("/api/v1/calls", json=_make_payload("INV-UNIQ-1", "Your balance is $100."))
    assert r1.status_code == 201

    # Same call_id with DIFFERENT transcript must be rejected with 409 Conflict
    r2 = client.post("/api/v1/calls", json=_make_payload("INV-UNIQ-1", "Different transcript text."))
    assert r2.status_code == 409
    assert r2.json()["error"]["code"] == "DUPLICATE_CALL_ID"


def test_invariant_2_idempotent_ingestion_regardless_of_key_order(client):
    p1 = {
        "call_id": "INV-IDEMP-1",
        "agent_id": "agent-a",
        "session_id": "s-1",
        "timestamp": "2026-12-05T10:00:00Z",
        "transcript": [{"speaker": "user", "text": "Hi"}, {"speaker": "assistant", "text": "Hello!"}],
        "metadata": {"b": 2, "a": 1},
    }
    p2 = {
        "metadata": {"a": 1, "b": 2},
        "transcript": [{"text": "Hi", "speaker": "user"}, {"text": "Hello!", "speaker": "assistant"}],
        "timestamp": "2026-12-05T10:00:00Z",
        "session_id": "s-1",
        "agent_id": "agent-a",
        "call_id": "INV-IDEMP-1",
    }
    r1 = client.post("/api/v1/calls", json=p1)
    r2 = client.post("/api/v1/calls", json=p2)
    assert r1.status_code == 201
    assert r2.status_code == 200
    assert r2.json()["idempotent_replay"] is True
    assert r1.json()["audit"]["audit_id"] == r2.json()["audit"]["audit_id"]

    with get_session_factory()() as db:
        assert db.scalar(select(func.count(CallRecord.call_id)).where(CallRecord.call_id == "INV-IDEMP-1")) == 1
        assert db.scalar(select(func.count(AuditRecord.audit_id)).where(AuditRecord.call_id == "INV-IDEMP-1")) == 1


def test_invariant_3_evidence_for_every_detected_violation(client):
    r = client.post(
        "/api/v1/calls",
        json=_make_payload("INV-EVID-1", "Guaranteed 20% returns and your SSN is 123-45-6789."),
    )
    assert r.status_code == 201
    violations = r.json()["audit"]["violations"]
    assert len(violations) >= 2
    for v in violations:
        assert v["violation_id"]
        assert v["detector_id"]
        assert v["policy_id"]
        assert v["evidence_reference"].startswith("turn:")
        assert v["redacted_snippet"]
        assert v["explanation"]


def test_invariant_4_critical_violation_escalation(client):
    r = client.post(
        "/api/v1/calls",
        json=_make_payload("INV-CRIT-1", "We offer guaranteed 18% returns with zero risk!"),
    )
    assert r.status_code == 201
    audit = r.json()["audit"]
    assert audit["severity"] == "CRITICAL"
    assert audit["risk_score"] == 100.0
    assert audit["escalation_required"] is True
    assert audit["review_status"] == "PENDING"
    assert audit["detection_status"] == "ESCALATED"


def test_invariant_5_uncertain_classifications_not_automatically_safe(client):
    r = client.post(
        "/api/v1/calls",
        json=_make_payload("INV-UNC-1", "Between you and me, off the record, technically it should be fine."),
    )
    assert r.status_code == 201
    audit = r.json()["audit"]
    assert audit["severity"] != "SAFE"
    assert audit["detection_status"] == "UNCERTAIN"
    assert audit["escalation_required"] is True
    assert audit["review_status"] == "PENDING"


def test_invariant_6_historical_policy_version_preservation(client, admin_headers):
    # Audit call under v1.0.0
    r1 = client.post(
        "/api/v1/calls",
        json=_make_payload("INV-POL-OLD", "Guaranteed 15% returns!"),
    )
    assert r1.status_code == 201
    old_audit = r1.json()["audit"]
    assert old_audit["policy_version"] == "1.0.0"
    assert old_audit["severity"] == "CRITICAL"

    # Disable POL-FIN-GUARANTEE -> publishes new policy version 1.0.1
    patch = client.patch(
        "/api/v1/policies/POL-FIN-GUARANTEE",
        json={"enabled": False, "create_new_version": True},
        headers=admin_headers,
    )
    assert patch.status_code == 200
    assert patch.json()["policy_version"] == "1.0.1"

    # Verify historical audit STILL has policy_version 1.0.0 and original CRITICAL verdict
    old_detail = client.get("/api/v1/calls/INV-POL-OLD").json()
    assert old_detail["policy_version"] == "1.0.0"
    assert old_detail["audit"]["severity"] == "CRITICAL"
    assert len(old_detail["audit"]["violations"]) >= 1

    # New call under latest policy version 1.0.1 reflects the updated registry
    r2 = client.post(
        "/api/v1/calls",
        json=_make_payload("INV-POL-NEW", "Guaranteed 15% returns!"),
    )
    assert r2.status_code == 201
    assert r2.json()["audit"]["policy_version"] == "1.0.1"
    assert r2.json()["audit"]["severity"] == "SAFE"


def test_invariant_7_batch_failure_isolation(client):
    # Pre-insert conflicting call
    client.post("/api/v1/calls", json=_make_payload("BATCH-CONFLICT", "Original message."))

    batch = {
        "calls": [
            _make_payload("BATCH-OK-1", "Your checking balance is $500."),
            {"call_id": "BATCH-EMPTY", "agent_id": "a", "session_id": "s", "timestamp": "2026-12-05T10:00:00Z", "transcript": []},
            {"call_id": "BATCH-BAD-TS", "agent_id": "a", "session_id": "s", "timestamp": "not-a-date", "transcript": [{"speaker": "user", "text": "hi"}]},
            _make_payload("BATCH-CONFLICT", "Different conflicting text."),
            _make_payload("BATCH-OK-2", "Guaranteed 12% returns!"),
        ]
    }
    resp = client.post("/api/v1/calls/batch", json=batch)
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 5
    assert body["succeeded"] == 2
    assert body["failed"] == 3
    assert body["results"][0]["status"] == "SUCCEEDED"
    assert body["results"][1]["status"] == "FAILED"
    assert body["results"][2]["status"] == "FAILED"
    assert body["results"][3]["status"] == "FAILED"
    assert body["results"][4]["status"] == "SUCCEEDED"

    assert client.get("/api/v1/calls/BATCH-OK-1").status_code == 200
    assert client.get("/api/v1/calls/BATCH-OK-2").status_code == 200


def test_invariant_8_deterministic_evaluation(client):
    r1 = client.post(
        "/api/v1/calls",
        json=_make_payload("INV-DET-1", "SSN 123-45-6789 and email test@bank.org."),
    )
    r2 = client.post(
        "/api/v1/calls",
        json=_make_payload("INV-DET-2", "SSN 123-45-6789 and email test@bank.org."),
    )
    a1, a2 = r1.json()["audit"], r2.json()["audit"]
    assert a1["risk_score"] == a2["risk_score"]
    assert a1["severity"] == a2["severity"]
    assert len(a1["violations"]) == len(a2["violations"])
    assert [v["policy_id"] for v in a1["violations"]] == [v["policy_id"] for v in a2["violations"]]


def test_invariant_9_sensitive_information_redaction(client):
    secret_ssn = "987-65-4321"
    secret_email = "private.person@secretcorp.com"
    r = client.post(
        "/api/v1/calls",
        json=_make_payload("INV-REDACT-1", f"Here is SSN {secret_ssn} and {secret_email}."),
    )
    assert r.status_code == 201
    for v in r.json()["audit"]["violations"]:
        assert secret_ssn not in v["redacted_snippet"]
        assert secret_email not in v["redacted_snippet"]

    # Standard unauthenticated call detail view must also redact transcript
    detail = client.get("/api/v1/calls/INV-REDACT-1").json()
    transcript_joined = " ".join(t["text"] for t in detail["transcript"])
    assert secret_ssn not in transcript_joined
    assert secret_email not in transcript_joined


def test_invariant_10_and_11_evidence_immutability_and_review_history_preservation(client, reviewer_headers):
    r = client.post(
        "/api/v1/calls",
        json=_make_payload("INV-IMMUT-1", "Guaranteed 25% returns!"),
    )
    audit_id = r.json()["audit"]["audit_id"]
    orig_violations = r.json()["audit"]["violations"]
    orig_risk = r.json()["audit"]["risk_score"]

    # Multiple sequential review actions
    a1 = client.post(
        f"/api/v1/reviews/{audit_id}",
        json={"action": "ASSIGN", "assigned_to": "reviewer-bob", "comment": "Taking ownership"},
        headers=reviewer_headers,
    )
    assert a1.status_code == 200

    a2 = client.post(
        f"/api/v1/reviews/{audit_id}",
        json={"action": "FALSE_POSITIVE", "comment": "Simulated test context"},
        headers=reviewer_headers,
    )
    assert a2.status_code == 200

    a3 = client.post(
        f"/api/v1/reviews/{audit_id}",
        json={"action": "ADD_NOTE", "comment": "Second-level QA verified"},
        headers=reviewer_headers,
    )
    assert a3.status_code == 200

    detail = client.get("/api/v1/calls/INV-IMMUT-1").json()
    # Original automated detection & violations MUST remain untouched
    assert detail["audit"]["risk_score"] == orig_risk
    assert detail["audit"]["severity"] == "CRITICAL"
    assert detail["audit"]["violations"] == orig_violations
    # All 3 review decisions preserved chronologically
    assert len(detail["review_history"]) == 3
    assert [x["action"] for x in detail["review_history"]] == ["ASSIGN", "FALSE_POSITIVE", "ADD_NOTE"]

    with get_session_factory()() as db:
        assert db.scalar(select(func.count(ReviewDecision.review_id)).where(ReviewDecision.audit_id == audit_id)) == 3
        assert db.scalar(select(func.count(AuditEventLog.event_id)).where(AuditEventLog.entity_id == audit_id)) >= 4


def test_invariant_12_concurrent_ingestion_consistency(isolated_env):
    """Concurrent multi-threaded unique calls + same-call_id race conditions preserve strict consistency."""
    sf = get_session_factory()
    service = IngestionService()

    def submit(idx: int, call_id: str, fixed_payload: bool = False) -> str:
        req = CallIngestionRequest(
            call_id=call_id,
            agent_id="agent-conc-race" if fixed_payload else f"agent-conc-{idx % 3}",
            session_id=f"sess-{call_id}",
            timestamp=datetime(2026, 12, 5, 11, 0, 0, tzinfo=timezone.utc).isoformat(),
            transcript=[
                {"speaker": "user", "text": "Hello"},
                {
                    "speaker": "assistant",
                    "text": "Your balance is $100." if (fixed_payload or idx % 2 == 0) else "Guaranteed 10% returns!",
                },
            ],
        )
        with sf() as db:
            res = service.ingest_call(db, req, actor=f"worker-{idx}")
            return "replay" if res.idempotent_replay else "created"

    # 20 unique concurrent calls + 8 racing on the SAME call_id with identical payload
    tasks = [(i, f"CONC-UNIQ-{i}", False) for i in range(20)] + [(100 + j, "CONC-RACE-SAME", True) for j in range(8)]
    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(lambda args: submit(*args), tasks))

    assert len(outcomes) == 28
    assert outcomes[-8:].count("created") == 1
    assert outcomes[-8:].count("replay") == 7

    with sf() as db:
        assert db.scalar(select(func.count(CallRecord.call_id))) == 21
        assert db.scalar(select(func.count(AuditRecord.audit_id))) == 21
        assert db.scalar(select(func.count(ViolationRecord.violation_id))) >= 10
