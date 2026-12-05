"""Database engine, SQLite WAL configuration, and thread-safe session management."""

from contextlib import contextmanager
from pathlib import Path
from typing import Generator

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import NullPool

from src.backend.core.config import Settings, get_settings


class Base(DeclarativeBase):
    """Base declarative class for all ORM entities."""


def create_db_engine(settings: Settings | None = None) -> Engine:
    """Create a configured SQLAlchemy Engine with SQLite WAL & FK enforcement."""
    cfg = settings or get_settings()
    url = cfg.database_url

    if url.startswith("sqlite"):
        if ":memory:" not in url:
            db_file = url.replace("sqlite:///", "", 1)
            Path(db_file).parent.mkdir(parents=True, exist_ok=True)
        # Use NullPool for SQLite so concurrent worker threads never share raw DBAPI connections
        # and each unit of work uses an independent connection under WAL concurrency.
        engine = create_engine(
            url,
            connect_args={
                "check_same_thread": False,
                "timeout": cfg.sqlite_busy_timeout_ms / 1000.0,
            },
            poolclass=NullPool,
            future=True,
        )

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys = ON")
            cursor.execute("PRAGMA journal_mode = WAL")
            cursor.execute("PRAGMA synchronous = NORMAL")
            cursor.execute(f"PRAGMA busy_timeout = {int(cfg.sqlite_busy_timeout_ms)}")
            cursor.close()

        return engine

    # PostgreSQL / other RDBMS path for high write concurrency
    return create_engine(
        url,
        pool_pre_ping=True,
        pool_size=20,
        max_overflow=30,
        future=True,
    )


_default_engine: Engine | None = None
_SessionLocal: sessionmaker[Session] | None = None


def get_engine() -> Engine:
    """Return singleton engine for the application."""
    global _default_engine, _SessionLocal
    if _default_engine is None:
        _default_engine = create_db_engine()
        _SessionLocal = sessionmaker(bind=_default_engine, autoflush=False, autocommit=False, expire_on_commit=False)
    return _default_engine


def get_session_factory() -> sessionmaker[Session]:
    """Return sessionmaker bound to current engine."""
    global _SessionLocal
    if _SessionLocal is None:
        get_engine()
    assert _SessionLocal is not None
    return _SessionLocal


def configure_database(database_url: str) -> Engine:
    """Reconfigure global engine (used by isolated tests and CLI tools)."""
    global _default_engine, _SessionLocal
    if _default_engine is not None:
        _default_engine.dispose()
    cfg = Settings(database_url=database_url)
    _default_engine = create_db_engine(cfg)
    _SessionLocal = sessionmaker(bind=_default_engine, autoflush=False, autocommit=False, expire_on_commit=False)
    return _default_engine


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding an isolated DB session per request."""
    factory = get_session_factory()
    db = factory()
    try:
        yield db
    finally:
        db.close()


@contextmanager
def session_scope(factory: sessionmaker[Session] | None = None) -> Generator[Session, None, None]:
    """Transactional context manager with explicit commit/rollback."""
    sf = factory or get_session_factory()
    session = sf()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def check_database_health(db: Session) -> dict:
    """Verify live database connectivity and SQLite pragma status."""
    db.execute(text("SELECT 1")).scalar()
    dialect = db.bind.dialect.name if db.bind else "unknown"
    info = {"status": "healthy", "dialect": dialect}
    if dialect == "sqlite":
        info["journal_mode"] = db.execute(text("PRAGMA journal_mode")).scalar()
        info["foreign_keys"] = bool(db.execute(text("PRAGMA foreign_keys")).scalar())
    return info
