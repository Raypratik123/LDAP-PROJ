"""Smoke tests for the JSON logging formatter."""

from __future__ import annotations

import importlib
import json
import logging
import sys


def _fresh_module(monkeypatch, fmt: str, proxy_app_path):
    monkeypatch.setenv("LOG_FORMAT", fmt)
    if "app.logging_setup" in sys.modules:
        del sys.modules["app.logging_setup"]
    return importlib.import_module("app.logging_setup")


def test_json_formatter_emits_valid_json(monkeypatch, proxy_app_path):
    mod = _fresh_module(monkeypatch, "json", proxy_app_path)
    formatter = mod.JsonFormatter()
    record = logging.LogRecord(
        name="x",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="hello %s",
        args=("world",),
        exc_info=None,
    )
    record.username = "alice"
    record.source_ip = "10.0.0.1"
    line = formatter.format(record)
    payload = json.loads(line)
    assert payload["message"] == "hello world"
    assert payload["level"] == "INFO"
    assert payload["username"] == "alice"
    assert payload["source_ip"] == "10.0.0.1"


def test_text_formatter_default(monkeypatch, proxy_app_path):
    mod = _fresh_module(monkeypatch, "text", proxy_app_path)
    formatter = mod._build_formatter("text")
    line = formatter.format(
        logging.LogRecord(
            name="x", level=logging.INFO, pathname=__file__, lineno=1,
            msg="hi", args=(), exc_info=None,
        )
    )
    assert "[INFO]" in line
    assert "hi" in line


def test_setup_logging_is_idempotent(monkeypatch, tmp_path, proxy_app_path):
    mod = _fresh_module(monkeypatch, "text", proxy_app_path)
    log_dir = tmp_path / "logs"
    mod.setup_logging(level="DEBUG", log_dir=str(log_dir), log_filename="t.log")
    handlers_after_first = len(logging.getLogger().handlers)
    mod.setup_logging(level="DEBUG", log_dir=str(log_dir), log_filename="t.log")
    assert len(logging.getLogger().handlers) == handlers_after_first
