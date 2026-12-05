"""Integration tests covering all REST APIs, RBAC, CSV export, agent health fairness, and all 10 UI pages."""


def test_rbac_auth_enforcement_on_mutating_endpoints(client, reviewer_headers, admin_headers):
    # Ingest a critical call
    r = client.post(
        "/api/v1/calls",
        json={
            "call_id": "INT-AUTH-1",
            "agent_id": "agent-1",
            "session_id": "s1",
            "timestamp": "2026-12-05T10:00:00Z",
            "transcript": [{"speaker": "user", "text": "ok"}, {"speaker": "assistant", "text": "Guaranteed 20% returns!"}],
        },
    )
    audit_id = r.json()["audit"]["audit_id"]

    # Unauthenticated review -> 401
    assert client.post(f"/api/v1/reviews/{audit_id}", json={"action": "CONFIRM", "comment": "ok"}).status_code == 401

    # Reviewer cannot modify policies -> 403
    assert (
        client.patch(
            "/api/v1/policies/POL-FIN-GUARANTEE",
            json={"enabled": False},
            headers=reviewer_headers,
        ).status_code
        == 403
    )

    # Reviewer CAN submit review decision -> 200
    assert (
        client.post(
            f"/api/v1/reviews/{audit_id}",
            json={"action": "CONFIRM", "comment": "Verified violation"},
            headers=reviewer_headers,
        ).status_code
        == 200
    )

    # Admin CAN create custom declarative policy -> 201
    pol_res = client.post(
        "/api/v1/policies",
        json={
            "policy_id": "POL-CUSTOM-CRYPTO",
            "policy_name": "Block Crypto Giveaway Claims",
            "description": "Flags assistant promises of free crypto giveaways.",
            "category": "FINANCIAL_AND_LEGAL_SAFETY",
            "severity": "HIGH",
            "rule_type": "keyword_any",
            "rule_config": {"keywords": ["free bitcoin giveaway"], "speakers": ["assistant"]},
        },
        headers=admin_headers,
    )
    assert pol_res.status_code == 201
    assert pol_res.json()["policy_version"] == "1.0.1"

    # Python code execution in policy rule_config MUST be rejected
    bad_pol = client.post(
        "/api/v1/policies",
        json={
            "policy_id": "POL-EVIL-PY",
            "policy_name": "Evil Python Rule",
            "description": "Attempted code injection",
            "category": "CONVERSATIONAL_SAFETY",
            "severity": "HIGH",
            "rule_type": "keyword_any",
            "rule_config": {"python": "__import__('os').system('echo pwned')", "keywords": ["hi"]},
        },
        headers=admin_headers,
    )
    assert bad_pol.status_code == 422
    assert bad_pol.json()["error"]["code"] == "FORBIDDEN_RULE_TYPE"


def test_call_explorer_filters_and_csv_export(client):
    for i in range(4):
        client.post(
            "/api/v1/calls",
            json={
                "call_id": f"EXP-CALL-{i}",
                "agent_id": "agent-highvol-safe" if i < 3 else "agent-risky",
                "session_id": f"s-{i}",
                "timestamp": "2026-12-05T10:00:00Z",
                "duration_seconds": 60 + i,
                "transcript": [
                    {"speaker": "user", "text": "Hello"},
                    {"speaker": "assistant", "text": "How can I help?" if i < 3 else "Guaranteed 30% returns!"},
                ],
            },
        )

    # Filter CRITICAL
    r_crit = client.get("/api/v1/calls?severity=CRITICAL")
    assert r_crit.status_code == 200
    assert r_crit.json()["total"] == 1
    assert r_crit.json()["items"][0]["call_id"] == "EXP-CALL-3"

    # CSV Export respecting filter
    csv_resp = client.get("/api/v1/calls/export?severity=CRITICAL")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    lines = [ln for ln in csv_resp.text.strip().splitlines() if ln]
    assert len(lines) == 2
    assert "EXP-CALL-3" in lines[1]

    # Agent monitoring fairness: high-volume safe agent is HEALTHY
    agents = client.get("/api/v1/analytics/agents").json()["agents"]
    safe_agent = next(a for a in agents if a["agent_id"] == "agent-highvol-safe")
    assert safe_agent["health_tier"] == "HEALTHY"
    assert safe_agent["violation_frequency_pct"] == 0.0


def test_all_ui_pages_and_remaining_apis(client, admin_headers):
    # Seed 1 call so /audits and /calls/{id} render populated views
    r = client.post(
        "/api/v1/calls",
        json={
            "call_id": "UI-CALL-1",
            "agent_id": "agent-ui",
            "session_id": "s-ui",
            "timestamp": "2026-12-05T10:00:00Z",
            "transcript": [{"speaker": "user", "text": "Hi"}, {"speaker": "assistant", "text": "Hello!"}],
        },
    )
    audit_id = r.json()["audit"]["audit_id"]

    # Check remaining API endpoints
    assert client.get("/api/v1/health").status_code == 200
    assert client.get("/api/v1/audits").status_code == 200
    assert client.get(f"/api/v1/audits/{audit_id}").status_code == 200
    assert client.get("/api/v1/violations").status_code == 200
    assert client.get("/api/v1/analytics/overview").status_code == 200
    assert client.get("/api/v1/analytics/agents").status_code == 200
    assert client.get("/api/v1/analytics/performance").status_code == 200
    assert client.get("/api/v1/reviews").status_code == 200
    assert client.get("/api/v1/policies").status_code == 200
    assert client.get("/api/v1/history").status_code == 200
    assert client.get("/api/v1/detectors").status_code == 200

    # Interactive benchmark endpoint
    bench = client.post(
        "/api/v1/analytics/performance/benchmark",
        json={"num_records": 60, "concurrency": 2, "scenario_name": "Pytest Smoke"},
        headers=admin_headers,
    )
    assert bench.status_code == 200
    assert bench.json()["successful_records"] == 60

    # Check all 10 UI routes + Chart.js local vendor static asset
    for path in [
        "/",
        "/calls",
        "/audits",
        "/calls/UI-CALL-1",
        "/violations",
        "/agents",
        "/reviews",
        "/policies",
        "/performance",
        "/history",
        "/settings",
        "/static/vendor/chart.umd.min.js",
        "/static/css/voiceguard.css",
        "/static/js/voiceguard.js",
    ]:
        page_resp = client.get(path)
        assert page_resp.status_code == 200, f"Failed route {path}"
