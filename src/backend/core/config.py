"""Application configuration for VOICEGUARD."""

from functools import lru_cache
from pathlib import Path
from typing import Dict

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[3]
DEFAULT_DB_PATH = BASE_DIR / "data" / "voiceguard.db"


class Settings(BaseSettings):
    """Centralized configuration loaded from environment variables or defaults."""

    model_config = SettingsConfigDict(
        env_prefix="VOICEGUARD_",
        env_file=".env",
        extra="ignore",
    )

    app_name: str = "VOICEGUARD"
    app_tagline: str = "Trust Every Interaction. Verify Every Decision."
    app_version: str = "1.0.0"
    environment: str = "development"

    # Database (SQLite default; PostgreSQL URL supported via VOICEGUARD_DATABASE_URL)
    database_url: str = f"sqlite:///{DEFAULT_DB_PATH.as_posix()}"
    sqlite_busy_timeout_ms: int = 30000

    # Payload and normalization limits
    max_payload_bytes: int = 512 * 1024  # 512 KB HTTP body guard
    max_turns_per_call: int = 500
    max_turn_chars: int = 8000
    max_total_transcript_chars: int = 120_000
    max_batch_size: int = 500

    # Risk scoring weights (configurable)
    severity_weights: Dict[str, float] = Field(
        default_factory=lambda: {
            "CRITICAL": 100.0,
            "HIGH": 75.0,
            "MEDIUM": 45.0,
            "LOW": 20.0,
        }
    )

    # Escalation thresholds
    escalation_risk_threshold: float = 70.0
    low_confidence_threshold: float = 0.65

    # Demonstration authentication tokens (explicitly labeled as demo auth)
    demo_auth_enabled: bool = True
    demo_reviewer_token: str = "vg-demo-reviewer-token"
    demo_admin_token: str = "vg-demo-admin-token"

    # Startup behavior
    seed_demo_data_on_startup: bool = True
    default_policy_version: str = "1.0.0"

    # Benchmark UI safety limit
    ui_benchmark_max_records: int = 2000


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
