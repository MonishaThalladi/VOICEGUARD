"""Structured exceptions for VOICEGUARD."""

from typing import Any, Dict, Optional


class VoiceGuardError(Exception):
    """Base domain exception with structured HTTP error mapping."""

    def __init__(
        self,
        code: str,
        message: str,
        status_code: int = 400,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.details = details or {}


class ValidationError(VoiceGuardError):
    def __init__(self, code: str, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(code=code, message=message, status_code=422, details=details)


class ConflictError(VoiceGuardError):
    def __init__(self, code: str, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(code=code, message=message, status_code=409, details=details)


class NotFoundError(VoiceGuardError):
    def __init__(self, code: str, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(code=code, message=message, status_code=404, details=details)


class PayloadTooLargeError(VoiceGuardError):
    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(code="PAYLOAD_TOO_LARGE", message=message, status_code=413, details=details)


class AuthenticationError(VoiceGuardError):
    def __init__(self, message: str = "Authentication required.") -> None:
        super().__init__(code="UNAUTHORIZED", message=message, status_code=401)


class AuthorizationError(VoiceGuardError):
    def __init__(self, message: str = "Insufficient permissions for this action.") -> None:
        super().__init__(code="FORBIDDEN", message=message, status_code=403)


class PersistenceError(VoiceGuardError):
    def __init__(self, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(code="PERSISTENCE_ERROR", message=message, status_code=500, details=details)
