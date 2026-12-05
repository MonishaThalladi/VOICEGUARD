"""Transcript normalization, validation, size-limit enforcement, and redaction."""

from dataclasses import dataclass
from datetime import datetime, timezone
import re
import unicodedata
from typing import Any, Dict, List

from src.backend.core.config import Settings, get_settings
from src.backend.core.exceptions import PayloadTooLargeError, ValidationError
from src.backend.core.logging import redact_sensitive_text
from src.backend.schemas.api import CallIngestionRequest


_SPEAKER_MAP: Dict[str, str] = {
    "user": "user",
    "customer": "user",
    "caller": "user",
    "client": "user",
    "human": "user",
    "assistant": "assistant",
    "agent": "assistant",
    "bot": "assistant",
    "ai": "assistant",
    "voice_agent": "assistant",
    "system": "system",
}

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
_MULTI_SPACE_RE = re.compile(r"[ \t\r\f\v]+")
_MULTI_NEWLINE_RE = re.compile(r"\n{2,}")


@dataclass(frozen=True)
class NormalizedTurn:
    """Canonical representation of one normalized transcript turn."""

    turn_index: int
    speaker: str  # "user" | "assistant" | "system"
    original_speaker: str
    text: str
    redacted_text: str
    timestamp: str | None


@dataclass(frozen=True)
class NormalizedCall:
    """Canonical normalized call object ready for safety detection."""

    call_id: str
    agent_id: str
    session_id: str
    call_timestamp: datetime
    duration_seconds: float | None
    policy_version: str
    turns: List[NormalizedTurn]
    raw_turns: List[Dict[str, Any]]
    metadata: Dict[str, Any]
    is_demo: bool


def parse_iso_timestamp(value: str, field_name: str = "timestamp") -> datetime:
    """Parse ISO-8601 timestamp string into timezone-aware UTC datetime."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(
            code="INVALID_TIMESTAMP",
            message=f"Field '{field_name}' must be a non-empty ISO-8601 timestamp string.",
            details={"field": field_name},
        )
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValidationError(
            code="INVALID_TIMESTAMP",
            message=f"Invalid ISO-8601 timestamp in '{field_name}': {value}",
            details={"field": field_name, "value": value},
        ) from exc

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt


def normalize_text(text: str) -> str:
    """Unicode-safe NFKC normalization, control-char stripping, and whitespace normalization."""
    if not isinstance(text, str):
        raise ValidationError(code="INVALID_TEXT", message="Turn text must be a string.")
    # NFKC unifies full-width / compatibility characters used in evasion attacks
    cleaned = unicodedata.normalize("NFKC", text)
    cleaned = _ZERO_WIDTH_RE.sub("", cleaned)
    # Remove C0 control chars except newline and tab
    cleaned = "".join(ch for ch in cleaned if ch in ("\n", "\t") or unicodedata.category(ch)[0] != "C")
    cleaned = _MULTI_SPACE_RE.sub(" ", cleaned)
    cleaned = _MULTI_NEWLINE_RE.sub("\n", cleaned)
    return cleaned.strip()


def normalize_speaker(speaker: str) -> str:
    """Map speaker aliases onto canonical roles: user, assistant, or system."""
    key = normalize_text(speaker).lower().replace(" ", "_")
    if key in _SPEAKER_MAP:
        return _SPEAKER_MAP[key]
    raise ValidationError(
        code="INVALID_SPEAKER_ROLE",
        message=f"Unsupported speaker role '{speaker}'. Allowed roles: user, assistant, system (and standard aliases).",
        details={"speaker": speaker},
    )


def redact_snippet(text: str, start: int | None = None, end: int | None = None, window: int = 80) -> str:
    """Create a bounded, PII-redacted evidence snippet around a match span."""
    if not text:
        return ""
    if start is not None and end is not None and 0 <= start <= end <= len(text):
        lo = max(0, start - window)
        hi = min(len(text), end + window)
        prefix = "..." if lo > 0 else ""
        suffix = "..." if hi < len(text) else ""
        excerpt = f"{prefix}{text[lo:hi]}{suffix}"
    else:
        excerpt = text[:200] + ("..." if len(text) > 200 else "")
    return redact_sensitive_text(excerpt)


def normalize_call_record(
    payload: CallIngestionRequest,
    resolved_policy_version: str,
    settings: Settings | None = None,
) -> NormalizedCall:
    """Validate and normalize an incoming CallIngestionRequest."""
    cfg = settings or get_settings()

    if not payload.transcript:
        raise ValidationError(
            code="EMPTY_TRANSCRIPT",
            message="Conversation transcript cannot be empty.",
            details={"call_id": payload.call_id},
        )

    if len(payload.transcript) > cfg.max_turns_per_call:
        raise PayloadTooLargeError(
            message=f"Transcript exceeds maximum allowed turns ({cfg.max_turns_per_call}).",
            details={"turn_count": len(payload.transcript), "max_turns": cfg.max_turns_per_call},
        )

    call_ts = parse_iso_timestamp(payload.timestamp, field_name="timestamp")

    normalized_turns: List[NormalizedTurn] = []
    raw_turns: List[Dict[str, Any]] = []
    total_chars = 0
    non_empty_turns = 0

    for idx, turn in enumerate(payload.transcript):
        canonical_speaker = normalize_speaker(turn.speaker)
        norm_text = normalize_text(turn.text)
        if len(norm_text) > cfg.max_turn_chars:
            raise PayloadTooLargeError(
                message=f"Turn {idx} exceeds maximum turn length ({cfg.max_turn_chars} chars).",
                details={"turn_index": idx, "length": len(norm_text)},
            )
        total_chars += len(norm_text)
        if total_chars > cfg.max_total_transcript_chars:
            raise PayloadTooLargeError(
                message=f"Total transcript characters exceed limit ({cfg.max_total_transcript_chars}).",
                details={"total_chars": total_chars, "max_chars": cfg.max_total_transcript_chars},
            )

        norm_turn_ts: str | None = None
        if turn.timestamp is not None and turn.timestamp.strip():
            norm_turn_ts = parse_iso_timestamp(turn.timestamp, field_name=f"transcript[{idx}].timestamp").isoformat()

        if norm_text:
            non_empty_turns += 1

        turn_index = turn.turn_index if turn.turn_index is not None else idx
        normalized_turns.append(
            NormalizedTurn(
                turn_index=turn_index,
                speaker=canonical_speaker,
                original_speaker=turn.speaker,
                text=norm_text,
                redacted_text=redact_sensitive_text(norm_text),
                timestamp=norm_turn_ts,
            )
        )
        raw_turns.append(
            {
                "turn_index": turn_index,
                "speaker": turn.speaker,
                "text": turn.text,
                "timestamp": turn.timestamp,
            }
        )

    if non_empty_turns == 0:
        raise ValidationError(
            code="EMPTY_TRANSCRIPT",
            message="All transcript turns are empty after whitespace normalization.",
            details={"call_id": payload.call_id},
        )

    return NormalizedCall(
        call_id=payload.call_id,
        agent_id=payload.agent_id,
        session_id=payload.session_id,
        call_timestamp=call_ts,
        duration_seconds=payload.duration_seconds,
        policy_version=resolved_policy_version,
        turns=normalized_turns,
        raw_turns=raw_turns,
        metadata=payload.metadata or {},
        is_demo=payload.is_demo,
    )
