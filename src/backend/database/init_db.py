"""Database initialization, schema versioning, and idempotent demonstration seeding."""

import json
from pathlib import Path
from typing import Optional

from sqlalchemy.orm import Session, sessionmaker

from src.backend.core.config import Settings, get_settings
from src.backend.core.logging import logger
from src.backend.database.session import Base, get_engine, get_session_factory
from src.backend.models.entities import SchemaMigration
from src.backend.schemas.api import CallIngestionRequest
from src.backend.services.ingestion_service import IngestionService
from src.backend.services.policy_service import ensure_default_policies


SCHEMA_VERSION = "2026.12.05.01"


def initialize_database(
    seed_demo: Optional[bool] = None,
    session_factory: Optional[sessionmaker[Session]] = None,
) -> dict:
    """Create tables idempotently, ensure default policies, and optionally seed demo records."""
    cfg: Settings = get_settings()
    engine = get_engine()
    Base.metadata.create_all(bind=engine)

    sf = session_factory or get_session_factory()
    should_seed = cfg.seed_demo_data_on_startup if seed_demo is None else seed_demo

    seeded_new = 0
    replayed = 0

    with sf() as db:
        if db.get(SchemaMigration, SCHEMA_VERSION) is None:
            db.add(
                SchemaMigration(
                    version=SCHEMA_VERSION,
                    description="Initial VOICEGUARD schema with WAL, FK enforcement, immutable violations, and versioned policies",
                )
            )
            db.commit()

        ensure_default_policies(db)
        db.commit()

        if should_seed:
            sample_path = Path(__file__).resolve().parents[3] / "data" / "sample_calls.json"
            if not sample_path.exists():
                from scripts.generate_data import build_demo_dataset

                sample_path.parent.mkdir(parents=True, exist_ok=True)
                sample_path.write_text(json.dumps(build_demo_dataset(), indent=2, ensure_ascii=False), encoding="utf-8")

            raw_items = json.loads(sample_path.read_text(encoding="utf-8"))
            ingestor = IngestionService()
            for item in raw_items:
                req = CallIngestionRequest.model_validate(item)
                res = ingestor.ingest_call(db, req, actor="demo-seeder")
                if res.idempotent_replay:
                    replayed += 1
                else:
                    seeded_new += 1

    logger.info(
        "Database initialized",
        extra={"extra_fields": {"schema_version": SCHEMA_VERSION, "seeded_new": seeded_new, "replayed": replayed}},
    )
    return {"schema_version": SCHEMA_VERSION, "seeded_new": seeded_new, "replayed": replayed}


if __name__ == "__main__":
    summary = initialize_database(seed_demo=True)
    print(json.dumps(summary))
