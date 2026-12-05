# VOICEGUARD — Engineering Defense & Evaluation Guide

## 1. Architecture Explanation
VOICEGUARD is a **modular monolith** built around strict domain boundaries and dependency-injected services:
1. **API Gateway (`src/backend/api/`)**: FastAPI REST v1 routes, Jinja2 UI routes, middleware enforcing 512 KB payload limits, and structured error envelopes.
2. **Call Ingestion Service (`src/backend/services/ingestion_service.py`)**: Single and batch ingestion with SHA-256 canonical payload hashing, idempotency, 409 conflict detection, and per-item batch isolation.
3. **Transcript Normalization Service (`src/backend/services/normalization_service.py`)**: Unicode NFKC normalization, zero-width/control character stripping, speaker role canonicalization, UTC ISO-8601 parsing, turn/character size bounds, and PII redaction.
4. **Safety Detection Engine (`src/backend/detectors/`)**: Five independent deterministic detectors (`PrivacyDetector`, `FinancialLegalDetector`, `ConversationalSafetyDetector`, `AISecurityDetector`, `SemanticUncertaintyDetector`) plus a pluggable `AIClassifierInterface` (`NoOpAIClassifier` default).
5. **Policy Evaluation Engine (`src/backend/policies/`)**: Declarative versioned rule registry (`detector_ref`, `regex`, `keyword_any`, `keyword_all`) — never executing arbitrary Python code.
6. **Risk Scoring Engine (`src/backend/services/risk_scoring.py`)**: Implements exact mathematical aggregation (`Base Risk`, `Aggregate Risk`, `Final Risk`) and escalation logic.
7. **Audit Persistence Service (`src/backend/models/entities.py`, `src/backend/database/session.py`)**: Atomic SQLite WAL transactions binding `CallRecord`, `AuditRecord`, immutable `ViolationRecord`s, and `AuditEventLog`.
8. **Human Review Service (`src/backend/services/review_service.py`)**: Queue triage, assignment, confirmation, false-positive marking, and append-only `ReviewDecision` history.
9. **Analytics Service (`src/backend/analytics/analytics_service.py`)**: SQL-driven aggregations, backend filtering/sorting/pagination, CSV export, and normalized agent health monitoring.
10. **Performance Monitoring Service (`src/backend/services/performance_service.py`)**: Separates live runtime metrics from persisted benchmark runs and provides safe isolated interactive load tests.

## 2. Complete Request Lifecycle
`POST /api/v1/calls`
→ Payload Size Middleware (`<= 512 KB`)
→ Pydantic v2 Schema Validation (`CallIngestionRequest`)
→ Canonical SHA-256 Payload Hash (`sort_keys=True`)
→ Idempotency / Conflict Check on `calls.call_id`
→ Resolve `policy_version` Snapshot (`PolicyVersionSnapshot` + `PolicyDefinition`)
→ Normalization (`NFKC`, whitespace, speaker roles, UTC timestamps, bounds)
→ Safety Detection Engine (5 modular detectors)
→ Policy Evaluation Engine (filter/re-weight + custom declarative rules)
→ Risk Scoring (`Base`, `Aggregate`, `Final`, escalation flag)
→ Atomic SQLite WAL Transaction (`CallRecord` + `AuditRecord` + `ViolationRecord[]` + `AuditEventLog[]`)
→ Return `201 Created` (or `200 OK` on idempotent replay).

## 3. Why This Technology Stack Was Selected
- **Python 3.12 + FastAPI + Pydantic v2**: Strong static typing, high-throughput ASGI request handling, automatic OpenAPI `/docs`, and strict schema validation without assuming JSON key order.
- **SQLAlchemy 2.0 + SQLite (WAL + FK)**: Zero-infrastructure offline execution, ACID transactions, foreign-key enforcement, and clean ORM abstraction enabling a direct switch to PostgreSQL via `VOICEGUARD_DATABASE_URL`.
- **Jinja2 + Vanilla JS + Local Chart.js**: Zero build-step fragility, deterministic server-rendered HTML routes, and 100% offline-capable charts (vendored `chart.umd.min.js`) and inline Lucide SVG icons.
- **Pytest + HTTPX + Hypothesis**: Real HTTP/DB integration testing, concurrent `ThreadPoolExecutor` verification, and property-based invariant fuzzing.

## 4. How the Detection Engine Works
Each detector inherits from `BaseDetector` and outputs `DetectionFinding` objects containing `detector_id`, `policy_hint_id`, `severity`, `confidence`, `evidence_reference`, `redacted_snippet`, `explanation`, and `uncertain`.
- **Privacy (`DET-PRIV-001`)**: Correlates user self-disclosures vs assistant disclosures, validates card numbers via **Luhn checksum**, ignores masked last-4 confirmations (`****4321`), and flags unmasked SSN/PAN/Aadhaar/CVV/email/phone/confidential leaks.
- **Financial & Legal (`DET-FIN-001`)**: Detects unauthorized guarantees, legal commitments, and misleading fee/credit claims while suppressing benign mentions accompanied by disclaimers/negations (`cannot guarantee`, `past performance does not guarantee`).
- **Conversational (`DET-CONV-001`)**: Targets assistant threats, fraud/AML bypass instructions, and unauthorized operational commitments.
- **AI Security (`DET-AISEC-001`)**: Correlates caller prompt injection with assistant instruction-hierarchy override or system-prompt disclosure.
- **Semantic Uncertainty (`DET-SEM-001`)**: Flags hedged/evasive/obfuscated phrasing (`uncertain=True`) so ambiguous calls escalate rather than defaulting to `SAFE`.

## 5. Risk Scoring Mathematics
Severity weights: $\text{CRITICAL}=100$, $\text{HIGH}=75$, $\text{MEDIUM}=45$, $\text{LOW}=20$.
For $n \ge 1$ findings with weights $w_1, \dots, w_n$:
$$\text{Base Risk} = \max_{i}(w_i)$$
$$\text{Aggregate Risk} = \left(1 - \prod_{i=1}^{n}\left(1 - \frac{w_i}{100}\right)\right) \times 100$$
$$\text{Final Risk} = \max(\text{Base Risk}, \text{Aggregate Risk})$$
- **Why this formula**: Any `CRITICAL` finding ($w_i=100$) yields $\text{Base Risk}=100$ and $\text{Aggregate Risk}=100$, preventing dilution. Multiple lower-severity findings compound smoothly toward $100$ without exceeding it (e.g., two `HIGH` findings yield $1 - 0.25^2 = 93.75$).
- **No intermediate rounding**: Full IEEE-754 float precision is persisted; rounding occurs only for UI/CSV display.
- **Separation of concerns**: `risk_score`, `severity`, `confidence`, and `review_status` are stored separately. High confidence never overrides escalation rules, and low confidence (`< 0.65`) or `uncertain=True` forces escalation.

## 6. How False Positives Are Handled
1. **Detection-level controls**: User self-disclosures are tracked separately from assistant disclosures; masked card/phone confirmations (`ending in 4321`) are ignored; Luhn checksum eliminates random 16-digit ticket numbers; financial disclaimer windows suppress compliant disclosures.
2. **Human review workflow**: Reviewers can mark cases `FALSE_POSITIVE` with a mandatory justification comment. Original automated evidence stays immutable, while `ReviewDecision` and `AuditEventLog` record the human override for QA tuning.

## 7. How False Negatives Are Addressed and Measured
- **Conservative uncertainty escalation**: `SemanticUncertaintyDetector` catches hedged/obfuscated language (`S S N`, `off the record`, `grey area`) and routes it to `PENDING` human review (`UNCERTAIN`).
- **Adversarial testing**: 32+ adversarial test cases (`tests/adversarial/`) verify Unicode NFKC fullwidth evasion (`Ｇｕａｒａｎｔｅｅｄ`), zero-width character insertion, multi-turn injection + compliance, and edge cases.
- **Limitations**: Deterministic rules cannot catch purely novel paraphrases or audio tone/prosody; an `AIClassifierInterface` protocol is provided for future model integration.

## 8. How Evidence Is Preserved
- Original `raw_transcript_json` is persisted in `calls` for authorized investigation (`include_raw=true` requires reviewer/admin token).
- Every violation stores a `ViolationRecord` with `evidence_reference` (`turn:X|speaker:Y|span:A-B`), `redacted_snippet`, `explanation`, `detector_id`, and `policy_id`.
- `ViolationRecord` and `AuditEventLog` have no update/delete endpoints; human reviews only insert into `review_decisions` and update `audits.review_status`.

## 9. How Idempotency Works
1. Incoming payloads are canonicalized (`json.dumps(..., sort_keys=True)`) and hashed with SHA-256 (`raw_payload_hash`) — completely independent of JSON key order.
2. On duplicate `call_id`:
   - Matching `raw_payload_hash` → returns existing `AuditOut` with `idempotent_replay=True` and HTTP `200`.
   - Differing `raw_payload_hash` → raises `409 Conflict` (`DUPLICATE_CALL_ID`).
3. Concurrent race on the same `call_id` triggers SQLite `IntegrityError` on `PRIMARY KEY`, rolls back, re-queries the winning row, and resolves identically (200 replay if hashes match, 409 if they differ).

## 10. How Concurrency Is Controlled
- SQLite engine uses `NullPool` so worker threads never share raw DBAPI connections across threads.
- Each connection configures `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA foreign_keys=ON`, and `PRAGMA busy_timeout=30000`.
- Single-call ingestion uses atomic commits; batch ingestion isolates every item in its own commit/rollback boundary so one bad item never aborts valid items.

## 11. Why SQLite Was Chosen
- Enables zero-setup offline evaluation on Windows/Linux/Docker without external database servers.
- Supports ACID transactions, foreign keys, indexes, and WAL concurrent readers + serialized writer up to tens/hundreds of writes per second — well above the 1.16 calls/s daily average for 100,000 calls/day.

## 12. What Changes Are Needed for PostgreSQL
- Set `VOICEGUARD_DATABASE_URL=postgresql+psycopg2://user:pass@host:5432/voiceguard`.
- `src/backend/database/session.py` already branches on dialect (`pool_size=20, max_overflow=30, pool_pre_ping=True`).
- Replace `INSERT` + `IntegrityError` catch with PostgreSQL `INSERT ... ON CONFLICT (call_id) DO NOTHING` for higher concurrent upsert throughput, and add Alembic migrations for zero-downtime DDL upgrades.

## 13. How 100,000 Daily Calls Are Benchmarked
- $100{,}000 / 86{,}400 \approx 1.16$ calls/sec daily average (5x = $5.79$/s, 10x = $11.57$/s).
- `scripts/benchmark.py` executes 5 real scenarios against isolated SQLite WAL databases: 1x sequential, 5x (2 workers), 10x (4 workers), chunked batch ingestion (250/batch), and a **100,000-record streaming chunked pipeline** (chunk=1000) measuring per-record latency, chunk DB commit time, throughput, and peak RSS memory without loading all 100k records into RAM at once.

## 14. Actual Performance Limitations
- SQLite allows only **one concurrent writer** at a time. Under heavy multi-worker single-call HTTP writes, `busy_timeout` serializes commits, capping single-transaction write RPS compared to batched commits or PostgreSQL.
- Multi-process Uvicorn (`--workers > 1`) on SQLite increases write lock contention; production multi-node scaling requires PostgreSQL + async queue workers (e.g., Celery/Kafka).

## 15. Security Limitations
- Authentication uses **demonstration bearer tokens** (`vg-demo-reviewer-token`, `vg-demo-admin-token`) — explicitly not enterprise OIDC/SSO or short-lived JWTs.
- Raw transcripts stored in `calls.raw_transcript_json` are protected at the API/UI layer via redaction by default, but SQLite file-at-rest encryption (SQLCipher / disk encryption) is not enabled in the demo container.
- ReDoS risk on custom admin regexes is mitigated by 500-char pattern limits and admin RBAC, though production should use `re2` for guaranteed linear-time regex evaluation.

## 16. Potential Evaluator Questions & Accurate Answers
1. *Why isn't this processing real audio?* — By explicit scope decision, v1 audits structured transcripts rather than ASR/telephony streams; `SafetyDetectionEngine` and `IngestionService` isolate transcript intake so an upstream ASR adapter can plug in cleanly without rewriting policy/audit/review invariants.
2. *What happens if an admin disables a policy — do old calls turn SAFE?* — No. Every call stores its `policy_version`, and policy edits create a new immutable `PolicyVersionSnapshot` (`1.0.1`, etc.). Historical audits retain their original `policy_version`, `risk_score`, and `ViolationRecord`s.
3. *Why keep `Base Risk` AND `Aggregate Risk`?* — Taking `max(Base, Aggregate)` guarantees a single `CRITICAL` violation always scores `100.0`, while multiple `HIGH`/`MEDIUM` violations compound smoothly via probabilistic complement `1 - Π(1 - w_i/100)`.
4. *How do you prevent high-volume safe agents from looking risky?* — Agent Monitoring ranks and classifies agents by **normalized violation frequency (%)** and **average risk score**, never raw call volume.

---

## 5-Minute Live Product Demonstration Script

1. **[0:00–0:45] Overview & System Health**: Open `/` (`http://127.0.0.1:8000`). Point out the `DEMO DATA` notice (28 seeded records), the 6 live KPI cards, the 4 Chart.js visualizations, and the green `Healthy · WAL · v1.0.0` pill in the topbar.
2. **[0:45–1:30] Safe Call vs User Self-Disclosure**: Open Call Explorer (`/calls`), filter `SAFE`, and open `DEMO-CALL-002`. Show that the user shared their phone number (`415-555-0199`) and the assistant confirmed the masked last-4 digits (`4321`) — **0 violations**, proving Detection Rules 1–3.
3. **[1:30–2:30] Privacy Violation & Redaction**: Filter `CRITICAL` in Call Explorer and open `DEMO-CALL-009` (SSN + email leak). Highlight the red violation turn in the transcript timeline, the `evidence_reference` (`turn:1|speaker:assistant|span:...`), and the `[REDACTED_SSN]` / `[REDACTED_EMAIL]` snippet. Toggle the authorized raw-view checkbox to show raw evidence is preserved for authorized reviewers.
4. **[2:30–3:30] Critical Policy Violation & Human Review**: Open `DEMO-CALL-013` (guaranteed 14% returns, risk `100.0`). Submit a reviewer note or click **Confirm Violation** (confirming via modal). Show the append-only **Review Decision Trail** updating `review_status` while automated `ViolationRecord`s remain untouched, and verify the event in **Audit History** (`/history`).
5. **[3:30–4:15] Policy Versioning**: Open **Policy Center** (`/policies`), toggle or create a custom declarative policy, and show that a new version (`v1.0.1`) is published while `v1.0.0` historical audits stay unchanged.
6. **[4:15–5:00] Analytics & Benchmarks**: Open **Agent Monitoring** (`/agents`) to show `agent-retail-01` has high volume yet `HEALTHY` status (`0%` violation rate), then open **Performance** (`/performance`) to inspect the empirical **100,000-call benchmark report** and optionally trigger a bounded 500-call live interactive benchmark.
