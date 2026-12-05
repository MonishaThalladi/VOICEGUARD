# VOICEGUARD — AI Voice Agent Safety & Invariant Verification

> **Trust Every Interaction. Verify Every Decision.**
# VOICEGUARD
### AI Voice Agent Safety & Invariant Verification

🌐 **Live Demo:** https://voiceguard-bi7g.onrender.com

📂 **GitHub Repository:** https://github.com/MonishaThalladi/VOICEGUARD

📖 **API Documentation:** https://voiceguard-bi7g.onrender.com/docs

VOICEGUARD is a production-oriented AI voice-agent safety auditing and compliance intelligence platform built for high-volume fintech operations (100,000+ daily calls). It validates structured voice-agent transcripts against configurable compliance policies, enforces strict mathematical risk scoring and evidence immutability invariants, routes uncertain or critical cases to human reviewers, and provides real-time operational analytics.

> **Scope Boundary:** VOICEGUARD v1 audits **structured voice-agent transcripts and interaction metadata**. It does **not** perform live telephony audio capture or speech-to-text recognition; its modular ingestion boundary is designed to plug into upstream ASR/telephony pipelines.

---

## 1. Official Problem Statement

**Problem 4 — AI Voice Agent Safety & Invariant Verification:** Establish a rigorous validation framework to continuously audit autonomous voice agents operating at a scale of 100,000 daily calls against policy violations and safety breaches, covering continuous conversation auditing, safety violation detection, policy compliance verification, risk measurement, evidence preservation, human escalation, performance monitoring, and automated invariant verification.

---

## 2. Product Features

- **Idempotent Single & Batch Call Ingestion**: Canonical SHA-256 payload hashing (JSON key-order independent), duplicate/conflict protection (`409 Conflict` vs `200 Idempotent Replay`), and per-record batch failure isolation.
- **Unicode-Safe Normalization**: NFKC normalization, zero-width evasion stripping, speaker canonicalization (`user`, `assistant`, `system`), UTC ISO-8601 parsing, and 512 KB / turn-count payload bounds.
- **Modular Safety Detection Engine**: Five independent deterministic detectors (`PrivacyDetector`, `FinancialLegalDetector`, `ConversationalSafetyDetector`, `AISecurityDetector`, `SemanticUncertaintyDetector`) plus a pluggable `AIClassifierInterface`.
- **Versioned Declarative Policy Center**: Immutable `PolicyVersionSnapshot` history supporting `detector_ref`, `regex`, `keyword_any`, and `keyword_all` rules (zero arbitrary Python execution). Historical audits retain their exact policy version.
- **Immutable Evidence & Human Review**: Redacted evidence snippets (`[REDACTED_SSN]`, `[REDACTED_EMAIL]`, `[REDACTED_NUM_LAST4:xxxx]`), separate append-only `ReviewDecision` and `AuditEventLog` tables, and role-gated mutations.
- **Enterprise Compliance UI (10 Screens)**: Overview Dashboard, Call Explorer (backend filtering, sorting, pagination, CSV export), Audit Investigation, Violations Analytics, Agent Monitoring, Human Review Queue, Policy Center, Performance & Health, Audit History, and Settings.

---

## 3. System Architecture

```mermaid
flowchart LR
    A["Voice Agent Record (JSON)"] --> B["API Gateway & Payload Guard"]
    B --> C["Call Ingestion Service<br/>(Schema & Idempotency)"]
    C --> D["Transcript Normalization<br/>(NFKC, Roles, UTC, Redaction)"]
    D --> E["Safety Detection Engine<br/>(5 Detectors + AI Hook)"]
    E --> F["Policy Evaluation Engine<br/>(Versioned Rules)"]
    F --> G["Risk Scoring Engine<br/>(Base / Aggregate / Final)"]
    G --> H["Audit Persistence<br/>(SQLite WAL Atomic Tx)"]
    H --> I{"Escalation Decision<br/>(Critical / High / Uncertain)"}
    I -- Yes --> J["Human Review Queue"]
    I -- No --> K["Analytics & Dashboards"]
    J --> K
    H --> L["Performance Monitoring"]
```

### Component Responsibilities
1. **API Gateway (`src/backend/api/`)**: FastAPI REST v1 routes, Jinja2 HTML routes, 512 KB payload guard, and structured error envelope (`{"error": {"code", "message", "details"}}`).
2. **Call Ingestion Service (`src/backend/services/ingestion_service.py`)**: Unique `call_id` enforcement, SHA-256 idempotency, conflict checks, and isolated batch execution.
3. **Transcript Normalization Service (`src/backend/services/normalization_service.py`)**: NFKC Unicode cleanup, speaker canonicalization, timestamp validation, and PII snippet redaction.
4. **Safety Detection Engine (`src/backend/detectors/`)**: Speaker-aware PII/card Luhn checks, disclaimer-aware financial/legal checks, conversational threat/fraud checks, AI prompt-injection/leak checks, and semantic uncertainty escalation.
5. **Policy Evaluation Engine (`src/backend/policies/`)**: Declarative policy evaluation bound to immutable `policy_version` snapshots.
6. **Risk Scoring Engine (`src/backend/services/risk_scoring.py`)**: Exact unrounded risk scoring and separation of score, severity, confidence, and review status.
7. **Audit Persistence Service (`src/backend/database/`, `src/backend/models/`)**: SQLite WAL + Foreign Key atomic transactions.
8. **Human Review Service (`src/backend/services/review_service.py`)**: Queue prioritization, assignment, confirmation, false-positive classification, and immutable audit trail.
9. **Analytics Service (`src/backend/analytics/`)**: Backend KPIs, trends, normalized agent health tiers, and RFC-4180 CSV export.
10. **Performance Monitoring Service (`src/backend/services/performance_service.py`)**: Live runtime latency percentiles vs persisted historical benchmarks.

---

## 4. Technology Choices

- **Python 3.12.10 + FastAPI + Pydantic v2**: High-throughput typed validation, automatic OpenAPI docs (`/docs`), and clean dependency injection.
- **SQLAlchemy 2.0 + SQLite (WAL, `NullPool`, `PRAGMA foreign_keys=ON`)**: Zero-setup offline persistence with ACID transactions and thread-isolated connections, plus clean dialect branching to PostgreSQL.
- **HTML5 + CSS3 + Vanilla JS + Jinja2 + Local Chart.js**: Zero CDN dependency; `chart.umd.min.js` is vendored locally so every chart and icon works 100% offline.
- **Pytest + HTTPX + Hypothesis + `ThreadPoolExecutor`**: Real integration, invariant, adversarial, concurrency, and property-based verification.

---

## 5. Database Schema

- `schema_migrations`: Tracks applied schema versions.
- `policy_versions` & `policies`: Immutable versioned policy snapshots (`UNIQUE(policy_id, policy_version)`).
- `calls`: `call_id` (PK), `agent_id`, `session_id`, `call_timestamp`, `policy_version`, `raw_payload_hash`, raw & normalized transcript JSON, metadata.
- `audits`: `audit_id` (PK), `call_id` (UNIQUE FK), `policy_version`, unrounded `risk_score`, `base_risk`, `aggregate_risk`, `severity`, `detection_status`, `confidence`, `escalation_required`, `review_status`, `processing_time_ms`.
- `violations`: Immutable findings (`violation_id` PK, `audit_id` FK, `detector_id`, `policy_id`, `evidence_reference`, `redacted_snippet`, `explanation`, `uncertain`).
- `review_decisions`: Append-only human review log (`review_id` PK, `audit_id` FK, `action`, `previous_status`, `new_status`, `reviewer_id`, `comment`).
- `audit_history`: Chronological system log (`INGESTION`, `DETECTION`, `POLICY_EVAL`, `REVIEW_ACTION`, `STATUS_TRANSITION`, `CONFIG_CHANGE`).
- `performance_runs`: Persisted historical benchmark telemetry.

---

## 6. Mathematical Risk Formulation

Severity weights: `CRITICAL = 100`, `HIGH = 75`, `MEDIUM = 45`, `LOW = 20`.

For a call with detected findings carrying weights $w_1, w_2, \dots, w_n$:

$$\text{Base Risk} = \max_i(w_i)$$

$$\text{Aggregate Risk} = \left(1 - \prod_{i=1}^{n} \left(1 - \frac{w_i}{100}\right)\right) \times 100$$

$$\text{Final Risk} = \max(\text{Base Risk}, \text{Aggregate Risk})$$

Intermediate floating-point values are preserved unrounded in storage and rounded only for presentation. Confidence is tracked independently and never overrides escalation rules (`CRITICAL`, `HIGH`, `uncertain=True`, `risk >= 70`, or `min_confidence < 0.65`).

---

## 7. Safety Invariants

All 12 mandatory invariants are verified automatically in `tests/invariants/test_invariants.py`:
1. Unique `call_id` enforcement (`409 Conflict` on conflicting duplicate).
2. Idempotent ingestion (JSON key-order independent SHA-256 replay).
3. Evidence reference + redacted snippet for every violation.
4. Critical violation automatic escalation (`risk_score == 100.0`, `review_status == PENDING`).
5. Uncertain classifications never marked `SAFE` (`detection_status == UNCERTAIN`, escalated).
6. Historical policy version preservation across registry updates.
7. Batch failure isolation (invalid/duplicate records never abort valid batch peers).
8. Deterministic evaluation under fixed policy version.
9. Sensitive PII redaction in ordinary views, evidence snippets, and structured logs.
10. Automated evidence immutability during human review.
11. Append-only human review history preservation.
12. Concurrent ingestion consistency across multi-threaded race conditions.

---

## 8. REST API Endpoints

| Method | Endpoint | Purpose | Auth (Demo) |
|---|---|---|---|
| `POST` | `/api/v1/calls` | Ingest & audit single transcript | Optional |
| `POST` | `/api/v1/calls/batch` | Batch ingestion with item isolation | Optional |
| `GET` | `/api/v1/calls` | Search, filter, sort, paginate calls | Public |
| `GET` | `/api/v1/calls/export` | Stream filtered RFC-4180 CSV | Public |
| `GET` | `/api/v1/calls/{call_id}` | Call detail (redacted by default) | Raw requires Reviewer/Admin |
| `GET` | `/api/v1/audits` & `/api/v1/audits/{id}` | Audit records lookup | Public |
| `GET` | `/api/v1/violations` | Filtered violations & breakdowns | Public |
| `GET` | `/api/v1/analytics/overview` | Overview KPIs & trends | Public |
| `GET` | `/api/v1/analytics/agents` | Normalized agent metrics | Public |
| `GET` | `/api/v1/analytics/performance` | Live telemetry vs benchmarks | Public |
| `POST` | `/api/v1/analytics/performance/benchmark` | Bounded interactive benchmark | Admin Token |
| `GET` | `/api/v1/reviews` | Human review queue | Public |
| `POST` | `/api/v1/reviews/{audit_id}` | Record review decision | Reviewer/Admin Token |
| `GET` | `/api/v1/policies` | List policies & versions | Public |
| `POST` | `/api/v1/policies` | Create declarative policy version | Admin Token |
| `PATCH` | `/api/v1/policies/{policy_id}` | Update policy in new version | Admin Token |
| `GET` | `/api/v1/history` | Read-only chronological audit trail | Public |
| `GET` | `/api/v1/detectors` | Detector catalog & limitations | Public |
| `GET` | `/api/v1/health` | Service, DB WAL & FK status | Public |

> **Demo Auth Tokens:** `vg-demo-admin-token` (Admin) and `vg-demo-reviewer-token` (Reviewer). Explicitly labeled for local demonstration only.

---

## 9. Setup & One-Command Execution

### Linux / macOS (`Makefile`)
```bash
make run        # Prepares .venv, initializes SQLite WAL DB, seeds 28 demo calls, starts http://127.0.0.1:8000
make test       # Runs full pytest suite (56 tests)
make benchmark  # Runs 100,000-call scalability benchmark -> reports/benchmark_results.json
make demo       # Regenerates & idempotently loads sample_calls.json
make clean      # Clears runtime DB and test caches
```

### Windows PowerShell (`scripts/manage.ps1`)
```powershell
.\scripts\manage.ps1 -Task run
.\scripts\manage.ps1 -Task test
.\scripts\manage.ps1 -Task benchmark
```

### Docker
`Dockerfile` uses `python:3.12-slim` and pinned `requirements.txt`:
```bash
docker build -t voiceguard .
docker run -p 8000:8000 voiceguard
```
*(Note: Docker Engine and GNU `make` were not installed on the Windows 11 development host, so native Windows Python 3.12 execution via `scripts/manage.ps1` and `.venv` was verified directly.)*

---

## 10. Benchmark Methodology & Empirical Results

- **Daily Target Math:** $100{,}000 / 86{,}400 = 1.1574\text{ calls/sec}$ average ($5\times = 5.79\text{ calls/s}$, $10\times = 11.57\text{ calls/s}$).
- **Environment:** Windows 11 (10.0.26200), 12th Gen Intel x86_64 (12 logical cores), 15.68 GB RAM, Python 3.12.10, SQLite WAL (`synchronous=NORMAL`, `foreign_keys=ON`).
- **Source:** `reports/benchmark_results.json` (generated by `scripts/benchmark.py`).

| Scenario | Scope | Records | Concurrency | Throughput | P50 (ms) | P95 (ms) | P99 (ms) | Peak RSS |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 1x Baseline (Sequential) | Per-record isolated tx | 300 | 1 | **108.67 rec/s** | 8.836 | 12.421 | 15.257 | 79.56 MB |
| 5x Peak Workload | Per-record isolated tx | 500 | 2 | **190.89 rec/s** | 7.436 | 31.987 | 38.575 | 75.83 MB |
| 10x Peak Workload | Per-record isolated tx | 1,000 | 4 | **186.97 rec/s** | 7.162 | 66.882 | 206.583 | 78.38 MB |
| Batch Ingestion (250/batch) | Per-batch isolated commits | 1,000 | 1 | **92.79 rec/s** | 2704.53* | 2909.71* | 2938.32* | 78.41 MB |
| **100,000-Call Streaming** | End-to-end chunk=1000 | **100,000** | 1 | **1,706.25 rec/s** | 0.155** | 0.242** | 0.416** | **99.17 MB** |

*\*Batch latency is end-to-end per 250-call batch. \*\*100k streaming latency is per-record normalization/detection/risk evaluation; total 100,000-record end-to-end runtime including all SQLite WAL commits was **58.608 s** with 0 failures.*

---

## 11. Known Limitations & Scalability Path

- **Transcript-Only Scope**: No live audio/ASR/telephony ingestion in v1.
- **Deterministic Offline Detectors**: Pattern + contextual rules cannot match novel semantic paraphrases without integrating an external model via `AIClassifierInterface`.
- **SQLite Single-Writer Ceiling**: Notice P99 latency rises from `38.6 ms` (2 workers) to `206.6 ms` (4 workers) due to SQLite's single-writer lock. For multi-node horizontal write scaling, switch `VOICEGUARD_DATABASE_URL` to PostgreSQL and add an asynchronous message queue (Kafka/RabbitMQ) ahead of worker pools.
- **Demonstration Auth**: Uses static demonstration bearer tokens; production requires OIDC/JWT + secret management + at-rest DB encryption.
