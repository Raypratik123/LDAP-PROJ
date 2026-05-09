"""Logging helpers shared with the rest of the LDAP-CLIENT package.

The CLIENT keeps its bespoke ``ldap_client.auth`` logger (with the audit
handler that forwards events to the proxy), but the *format* of every log
record is centralised here so that flipping ``LOG_FORMAT=json`` produces
structured logs everywhere — including the auth log file.
"""

from __future__ import annotations

import json
import logging
import os

_TEXT_FORMAT_DEFAULT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
_DATEFMT = "%Y-%m-%dT%H:%M:%S%z"


class JsonFormatter(logging.Formatter):
    """Emit one JSON object per record. ``extra=`` fields are included."""

    _RESERVED = {
        "args", "asctime", "created", "exc_info", "exc_text", "filename",
        "funcName", "levelname", "levelno", "lineno", "message", "module",
        "msecs", "msg", "name", "pathname", "process", "processName",
        "relativeCreated", "stack_info", "thread", "threadName",
    }

    def format(self, record: logging.LogRecord) -> str:
        payload: dict = {
            "ts": self.formatTime(record, _DATEFMT),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exc_info"] = self.formatException(record.exc_info)
        for key, value in record.__dict__.items():
            if key in self._RESERVED or key.startswith("_"):
                continue
            try:
                json.dumps(value)
            except (TypeError, ValueError):
                value = repr(value)
            payload[key] = value
        return json.dumps(payload, default=str)


def build_formatter(text_format: str = _TEXT_FORMAT_DEFAULT) -> logging.Formatter:
    """Return a JSON or text formatter based on ``LOG_FORMAT`` env var."""
    fmt = (os.getenv("LOG_FORMAT", "text") or "text").strip().lower()
    if fmt == "json":
        return JsonFormatter()
    return logging.Formatter(text_format, datefmt=_DATEFMT)
