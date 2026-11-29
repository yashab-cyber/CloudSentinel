"""Structured logging with automatic secret and credential redaction."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import datetime, timezone
from typing import Any

_SENSITIVE_KEY_PATTERN = re.compile(
    r"(password|passwd|secret|token|private_key|access_key|api_key|authorization|"
    r"client_secret|aws_secret|credential|session_key|cookie)",
    re.IGNORECASE,
)

_INLINE_SECRET_PATTERNS = [
    (re.compile(r"(AKIA|ASIA)[0-9A-Z]{16}"), r"\1[REDACTED_AWS_KEY]"),
    (
        re.compile(r"(Bearer\s+)[A-Za-z0-9\-_\.=]+", re.IGNORECASE),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(
            r'(["\']?(?:password|secret|token|api_key|private_key|client_secret|access_key)["\']?\s*[:=]\s*["\']?)([^"\',\s\}]+)',
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
]


def redact_text(value: str) -> str:
    """Scrub secret patterns from log strings."""
    result = value
    for pattern, replacement in _INLINE_SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def redact_mapping(data: Any) -> Any:
    """Recursively redact sensitive dictionary keys and strings."""
    if isinstance(data, dict):
        sanitized: dict[str, Any] = {}
        for k, v in data.items():
            if _SENSITIVE_KEY_PATTERN.search(str(k)):
                sanitized[str(k)] = "[REDACTED]"
            else:
                sanitized[str(k)] = redact_mapping(v)
        return sanitized
    if isinstance(data, list):
        return [redact_mapping(item) for item in data]
    if isinstance(data, tuple):
        return [redact_mapping(item) for item in data]
    if isinstance(data, str):
        return redact_text(data)
    return data


class SecretRedactionFilter(logging.Filter):
    """Logging filter that scrubs secrets from log messages and extra attributes."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg)
        elif isinstance(record.msg, dict):
            record.msg = redact_mapping(record.msg)

        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_mapping(arg) for arg in record.args
                )
            elif isinstance(record.args, dict):
                record.args = redact_mapping(record.args)
        return True


class JsonFormatter(logging.Formatter):
    """Emit structured JSON log records."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_text(record.getMessage()),
        }
        for field in ("request_id", "organization_id", "user_id", "path", "method", "status_code"):
            val = getattr(record, field, None)
            if val is not None:
                payload[field] = val
        if record.exc_info:
            payload["exception"] = redact_text(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


def configure_logging(log_level: str = "INFO", log_format: str = "json") -> None:
    """Configure root logger with redaction filter and chosen formatter."""
    root = logging.getLogger()
    root.setLevel(getattr(logging, log_level.upper(), logging.INFO))
    root.handlers.clear()

    handler = logging.StreamHandler(sys.stdout)
    handler.addFilter(SecretRedactionFilter())
    if log_format == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(
            logging.Formatter(
                "%(asctime)s %(levelname)s [%(name)s] %(message)s"
            )
        )
    root.addHandler(handler)

    # Reduce overly noisy third-party loggers while keeping security visibility
    for noisy in ("botocore", "urllib3", "httpx"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
