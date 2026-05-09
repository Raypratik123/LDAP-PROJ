"""Tests for the X-Request-ID + access logging middleware."""

from __future__ import annotations

import importlib
import sys

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient


def _fresh_middleware(service_path):
    for mod in list(sys.modules):
        if mod == "app" or mod.startswith("app."):
            del sys.modules[mod]
    return importlib.import_module("app.middleware.request_id")


def _build_app(middleware_module) -> FastAPI:
    app = FastAPI()
    app.add_middleware(middleware_module.RequestIdMiddleware)

    @app.get("/echo")
    def _echo(request: Request):
        return {"rid": request.state.request_id}

    @app.get("/boom")
    def _boom():
        raise RuntimeError("kaboom")

    return app


def test_middleware_mints_a_request_id(proxy_app_path):
    mod = _fresh_middleware(proxy_app_path)
    app = _build_app(mod)
    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.get("/echo")
    assert resp.status_code == 200
    rid = resp.headers["X-Request-ID"]
    assert mod._REQUEST_ID_RE.fullmatch(rid)
    assert resp.json()["rid"] == rid


def test_middleware_propagates_valid_inbound_id(proxy_app_path):
    mod = _fresh_middleware(proxy_app_path)
    app = _build_app(mod)
    inbound = "abc-12345_LMNOP"
    with TestClient(app) as client:
        resp = client.get("/echo", headers={"X-Request-ID": inbound})
    assert resp.headers["X-Request-ID"] == inbound


def test_middleware_rejects_garbage_inbound_id(proxy_app_path):
    mod = _fresh_middleware(proxy_app_path)
    app = _build_app(mod)
    with TestClient(app) as client:
        resp = client.get("/echo", headers={"X-Request-ID": "x"})  # too short
    rid = resp.headers["X-Request-ID"]
    assert rid != "x"
    assert mod._REQUEST_ID_RE.fullmatch(rid)


def test_middleware_logs_on_handler_exception(proxy_app_path, caplog):
    mod = _fresh_middleware(proxy_app_path)
    app = _build_app(mod)
    caplog.set_level("INFO", logger="app.access")
    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.get("/boom")
    assert resp.status_code == 500
    access_records = [r for r in caplog.records if r.name == "app.access"]
    assert any(r.status == 500 and r.path == "/boom" for r in access_records)


def test_client_middleware_independently_importable(client_app_path):
    mod = _fresh_middleware(client_app_path)
    assert mod.REQUEST_ID_HEADER == "X-Request-ID"
    rid = mod._new_request_id()
    assert mod._REQUEST_ID_RE.fullmatch(rid)
