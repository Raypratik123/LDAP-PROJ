"""Tests for the Prometheus exposition under /api/metrics."""

from __future__ import annotations

import importlib
import sys


def _fresh_metrics(proxy_app_path):
    for mod in list(sys.modules):
        if mod == "app" or mod.startswith("app."):
            del sys.modules[mod]
    return importlib.import_module("app.modules.metrics")


def test_metrics_renders_valid_prometheus_text(proxy_app_path):
    metrics = _fresh_metrics(proxy_app_path)
    body = metrics.render()

    # Required exposition headers
    assert "# HELP ldap_broker_build_info" in body
    assert "# TYPE ldap_broker_build_info gauge" in body

    # All metric names should appear at least once
    for name in (
        "ldap_broker_build_info",
        "ldap_proxy_listening",
        "ldap_proxy_uptime_seconds",
        "ldap_proxy_connections_active",
        "ldap_proxy_connections_total",
        "ldap_proxy_bind_attempts_total",
        "ldap_proxy_bind_results_total",
    ):
        assert name in body, f"{name} not found in /metrics body"


def test_metrics_label_escapes(proxy_app_path):
    metrics = _fresh_metrics(proxy_app_path)
    escaped = metrics._escape_label('hello "quoted"\nbreak\\')
    assert escaped == 'hello \\"quoted\\"\\nbreak\\\\'


def test_metrics_reflect_state_changes(proxy_app_path):
    proxy_state = importlib.import_module("app.proxy.state")
    metrics = importlib.import_module("app.modules.metrics")

    proxy_state.mark_stopped("test")
    assert "ldap_proxy_listening 0" in metrics.render()

    proxy_state.mark_listening("127.0.0.1", 389)
    proxy_state.record_bind(success=True)
    proxy_state.record_bind(success=False)
    body = metrics.render()
    assert "ldap_proxy_listening 1" in body
    assert "ldap_proxy_bind_attempts_total 2" in body
    assert 'ldap_proxy_bind_results_total{result="success"} 1' in body
    assert 'ldap_proxy_bind_results_total{result="failure"} 1' in body
