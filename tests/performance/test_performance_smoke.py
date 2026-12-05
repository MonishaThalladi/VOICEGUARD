"""Performance smoke test verifying bounded latency and throughput on real ingestion pipeline."""

from datetime import datetime, timezone
import time

from src.backend.database.session import get_session_factory
from src.backend.schemas.api import CallIngestionRequest
from src.backend.services.ingestion_service import IngestionService


def test_batch_200_calls_throughput_exceeds_10x_daily_average(isolated_env):
    """100k/day average = ~1.16 calls/s; 10x peak = ~11.6 calls/s. Verify pipeline easily exceeds 10x."""
    sf = get_session_factory()
    service = IngestionService()
    batch = [
        {
            "call_id": f"PERF-SMOKE-{i:04d}",
            "agent_id": f"agent-p-{i % 4}",
            "session_id": f"sess-{i}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "duration_seconds": 90.0,
            "transcript": [
                {"speaker": "user", "text": "What is my loan status?"},
                {"speaker": "assistant", "text": "Your loan application is under review; eligibility criteria apply."},
            ],
        }
        for i in range(200)
    ]

    t0 = time.perf_counter()
    with sf() as db:
        res = service.ingest_batch(db, batch)
    elapsed = time.perf_counter() - t0
    rps = res.succeeded / max(elapsed, 0.001)

    assert res.succeeded == 200
    assert res.failed == 0
    assert rps > 15.0, f"Throughput too low: {rps:.2f} calls/sec"
