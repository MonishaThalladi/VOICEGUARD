"""Safe structured logging that redacts sensitive PII from ordinary logs."""

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any, Dict


_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3}\)?[\s.-]?)\d{3}[\s.-]?\d{4}(?!\w)")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")


def redact_sensitive_text(text: str) -> str:
    """Redact common PII patterns before emitting text to logs or standard dashboard views."""
    if not text:
        return text
    masked = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    masked = _SSN_RE.sub("[REDACTED_SSN]", masked)
    masked = _CARD_RE.sub(lambda m: f"[REDACTED_NUM_LAST4:{re.sub(r'[^0-9]', '', m.group(0))[-4:]}]", masked)
    masked = _PHONE_RE.sub("[REDACTED_PHONE]", masked)
    return masked


class SafeJsonFormatter(logging.Formatter):
    """Formats log records as single-line JSON with automatic PII redaction."""

    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_sensitive_text(record.getMessage()),
        }
        if hasattr(record, "extra_fields") and isinstance(record.extra_fields, dict):
            safe_extra = {}
            for k, v in record.extra_fields.items():
                safe_extra[k] = redact_sensitive_text(v) if isinstance(v, str) else v
            payload["context"] = safe_extra
        if record.exc_info:
            payload["exception"] = redact_sensitive_text(self.formatException(record.exc_info))
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(level: int = logging.INFO) -> logging.Logger:
    """Configure application logger with safe JSON formatter."""
    logger = logging.getLogger("voiceguard")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(SafeJsonFormatter())
        logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
    return logger


logger = configure_logging()
