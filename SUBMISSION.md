# Yubi Engineering Campus Challenge – Final Submission

## Problem 4 — AI Voice Agent Safety & Invariant Verification

**Candidate Name:** Monisha Thalladi
**Roll Number:** 23BCE8521
**Institution:** VIT-AP University
**Selected Problem:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**GitHub Repository:** https://github.com/MonishaThalladi/VOICEGUARD
**Live Deployment:** https://voiceguard-bi7g.onrender.com

---

## 1. Problem Definition
Autonomous voice agents handling 100,000 daily financial interactions (~1.16 calls/s average, ~11.6 calls/s at 10x burst) expose fintech platforms to PII leakage, unauthorized return guarantees, legal commitments, coercive phrasing, and prompt injection. **VOICEGUARD** (*Trust Every Interaction. Verify Every Decision.*) provides continuous offline transcript auditing, deterministic safety verification, mathematical risk scoring, immutable evidence preservation, and human compliance triage. By explicit scope, v1 audits structured transcripts rather than live telephony audio.

## 2. Solution Approach with Use Case
Consider a wealth-advisory voice agent promising *"guaranteed 14% returns with zero risk"* or echoing an unmasked SSN (`DEMO-CALL-009`, `DEMO-CALL-013`). VOICEGUARD ingests the transcript via `POST /api/v1/calls`, validates schema and SHA-256 idempotency, normalizes Unicode/speaker roles, evaluates 5 independent detectors against the active `policy_version`, calculates an unrounded risk score (`100.0 CRITICAL`), persists immutable redacted evidence in SQLite WAL, and escalates the case to the Human Review Queue where compliance officers confirm or mark false positives without altering automated findings.

## 3. User Interface Design
Built with Jinja2, HTML5, CSS3, Vanilla JS, and locally vendored Chart.js (`chart.umd.min.js`) for 100% offline reliability using the specified enterprise compliance palette (`#0B1220` sidebar, `#F5F7FB` canvas, `#2563EB` primary, `#14B8A6` teal, `#DC2626` critical). All 10 screens—Overview, Call Explorer (backend filtering, sorting, pagination, CSV export), Audit Investigation, Violations, Agent Monitoring (normalized by violation frequency rather than raw call volume), Review Queue, Policy Center, Performance, Audit History, and Settings—operate strictly against live backend APIs with core navigation, investigation, review, audit, and policy workflows manually tested.

## 4. System Architecture & Technical Approach
A modular monolith in Python 3.12.10 + FastAPI + Pydantic v2 + SQLAlchemy 2.0:
- **API Gateway & Payload Guard:** Enforces 512 KB request caps and structured JSON errors.
- **Ingestion & Normalization:** Canonical payload hashing, NFKC Unicode normalization, zero-width stripping, speaker mapping (`user`/`assistant`/`system`), UTC timestamps, and regex PII redaction.
- **Detection & Policy Engine:** Independently testable detectors (`PrivacyDetector` with Luhn card validation and user-disclosure correlation, `FinancialLegalDetector` with disclaimer filtering, `ConversationalSafetyDetector`, `AISecurityDetector`, `SemanticUncertaintyDetector`) plus a pluggable `AIClassifierInterface`. Policies use safe declarative JSON rules (`detector_ref`, `regex`, `keyword_any`, `keyword_all`)—never arbitrary Python execution—and publish immutable `PolicyVersionSnapshot`s (`1.0.0`, `1.0.1`).
- **Risk Scoring:** $\text{Base}=\max(w_i)$, $\text{Aggregate}=(1-\prod(1-w_i/100))\times 100$, $\text{Final}=\max(\text{Base}, \text{Aggregate})$, with weights `CRITICAL=100, HIGH=75, MEDIUM=45, LOW=20`.

## 5. Invariants, Concurrency & Edge Conditions
Twelve mandatory invariants are proven by automated tests (`tests/invariants/`, `tests/adversarial/`, `tests/unit/`): unique `call_id` (`409 Conflict`), key-order-independent idempotency (`200` replay), per-violation evidence references, critical/uncertain escalation, historical policy preservation, per-item batch isolation, deterministic evaluation, PII redaction, immutable evidence, append-only review history, and 8-thread concurrent race consistency. SQLite uses `NullPool`, `PRAGMA foreign_keys=ON`, `PRAGMA journal_mode=WAL`, and `busy_timeout=30000`. All 56 Pytest/HTTPX/Hypothesis tests pass.

## 6. Empirical Benchmarks & Performance Metrics
Measured via `scripts/benchmark.py` (`reports/benchmark_results.json`) on Windows 11, 12-core x86_64, 15.68 GB RAM, Python 3.12.10, SQLite WAL:
- **1x Sequential (300 records):** `108.67 rec/s`, P50 `8.84 ms`, P95 `12.42 ms`, P99 `15.26 ms`.
- **5x Peak (2 workers, 500 records):** `190.89 rec/s`, P50 `7.44 ms`, P95 `31.99 ms`, P99 `38.58 ms`.
- **10x Peak (4 workers, 1,000 records):** `186.97 rec/s`, P50 `7.16 ms`, P95 `66.88 ms`, P99 `206.58 ms`.
- **Batch Ingestion (250/batch, 1,000 records):** `92.79 rec/s`, batch P95 `2909.71 ms`.
- **100,000-Record Chunked Streaming Workload (chunk=1000):** `100,000` succeeded, `0` failed in `58.61 s` (`1,706.25 rec/s`), per-record detection P95 `0.242 ms`, peak RSS `99.17 MB`.

## 7. Trade-Off Analysis & Scalability Limits
SQLite WAL enables zero-dependency offline reproducibility and easily exceeds 10x daily burst throughput (`186.97` vs `11.57 req/s`). However, SQLite serializes concurrent writers, visible in P99 latency rising from `38.6 ms` (2 workers) to `206.6 ms` (4 workers). Migrating to PostgreSQL (`VOICEGUARD_DATABASE_URL`) with `INSERT ... ON CONFLICT DO NOTHING` and an async queue eliminates this single-writer bottleneck. Demonstration bearer tokens must also be replaced with enterprise OIDC/JWT before production deployment.

## 8. AI Assistance Audit Log
- **Tools/Models Used:** Google Antigravity IDE coding agent (Gemini) for architecture, implementation, test generation, and verification; ChatGPT for architecture planning, prompt development, troubleshooting, and submission review.
- **Genuine Defect Diagnosed & Fixed:** During adversarial testing, `ADV-26-NON-LUHN` (`"Reference number 4111-1111-1111-1112"`) triggered a false-positive `CRITICAL` Aadhaar detection because `\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b` treated `-` as a word boundary and matched the first 12 digits of a 16-digit non-Luhn sequence. Additionally, SQLite stripped `tzinfo` on read-back, causing timestamp serialization mismatches. Fixed by adding negative numeric/hyphen lookarounds (`(?<![\d-])` / `(?![\d-])`) in `PrivacyDetector` and a `UTCDateTime` `TypeDecorator` in `entities.py`, verified by `test_adversarial_scenarios[ADV-26-NON-LUHN-...]` and `test_invariant_10_and_11_evidence_immutability_and_review_history_preservation`.
