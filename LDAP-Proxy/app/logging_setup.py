"""Logging configuration for the LDAP proxy service.

Two log formats are supported, switched via the ``LOG_FORMAT`` env var:
- ``text`` (default): human-readable, single-line records
- ``json``:  one JSON object per line, suitable for ingestion by Loki/CloudWatch

Both go through a rotating file handler and a console handler.
"""

from __future__ import annotations

import json
import logging
import os
from logging.handlers import RotatingFileHandler

_DEFAULT_FILE_BYTES = 10 * 1024 * 1024
_DEFAULT_BACKUP_COUNT = 5

_TEXT_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
_DATEFMT = "%Y-%m-%dT%H:%M:%S%z"


class JsonFormatter(logging.Formatter):
    """Render each LogRecord as a single-line JSON object.

    Includes structured ``extra=`` fields automatically — anything passed via
    ``logger.info("msg", extra={"foo": 1})`` is merged into the JSON envelope.
    """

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


def _build_formatter(fmt: str) -> logging.Formatter:
    if fmt == "json":
        return JsonFormatter()
    return logging.Formatter(_TEXT_FORMAT, datefmt=_DATEFMT)


def setup_logging(
    *,
    level: str = "INFO",
    log_dir: str | None = None,
    log_filename: str = "app.log",
    fmt: str | None = None,
) -> None:
    """Idempotent logger setup. Safe to call multiple times.

    ``fmt`` defaults to the ``LOG_FORMAT`` env var (``text`` or ``json``).
    ``log_dir`` defaults to ``$LOG_DIR`` (env) and falls back to ``./logs``
    next to the caller's package root. Routing logs outside the source
    tree matters in dev mode: writes inside the watcher's tree under
    ``--reload`` retrigger the loader and on Windows that loops the broker
    into a multi-GB stderr storm within minutes.
    """
    fmt = (fmt or os.getenv("LOG_FORMAT", "text")).strip().lower()
    if fmt not in {"text", "json"}:
        fmt = "text"
    formatter = _build_formatter(fmt)

    log_dir = (
        log_dir
        or os.getenv("LOG_DIR")
        or os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "logs"))
    )
    os.makedirs(log_dir, exist_ok=True)

    log_level = getattr(logging, str(level).upper(), logging.INFO)

    root = logging.getLogger()
    root.setLevel(log_level)

    has_rotating = any(isinstance(h, RotatingFileHandler) for h in root.handlers)
    if not has_rotating:
        file_handler = RotatingFileHandler(
            os.path.join(log_dir, log_filename),
            maxBytes=_DEFAULT_FILE_BYTES,
            backupCount=_DEFAULT_BACKUP_COUNT,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)

    has_stream = any(
        isinstance(h, logging.StreamHandler) and not isinstance(h, RotatingFileHandler)
        for h in root.handlers
    )
    if not has_stream:
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(formatter)
        root.addHandler(stream_handler)

    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
