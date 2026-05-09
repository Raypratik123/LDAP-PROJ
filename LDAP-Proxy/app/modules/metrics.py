"""Prometheus exposition for the LDAP-Proxy.

Hand-rolled rather than pulling ``prometheus_client`` in: the broker only
needs to expose a tiny static set of counters/gauges (listener state,
bind tally, optional admin counters), and the cost of a third-party
runtime registry — plus its own multiprocessing dance — is not worth it
for a single-process service.

The format follows the v0.0.4 text exposition with ``# HELP`` / ``# TYPE``
preambles. ``ldap_broker_build_info`` is emitted as a gauge with a
``version`` label so dashboards can pivot on rolled-out versions.
"""

from __future__ import annotations

from app.api.routes import APP_VERSION
from app.config import config
from app.proxy import state as proxy_state

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def _line(metric: str, value: float, labels: dict[str, str] | None = None) -> str:
    if labels:
        rendered = ",".join(
            f'{k}="{_escape_label(v)}"' for k, v in labels.items()
        )
        return f"{metric}{{{rendered}}} {value}\n"
    return f"{metric} {value}\n"


def _escape_label(value: str) -> str:
    return (value or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render() -> str:
    snap = proxy_state.snapshot()
    out: list[str] = []

    out.append("# HELP ldap_broker_build_info Broker build/version metadata.\n")
    out.append("# TYPE ldap_broker_build_info gauge\n")
    out.append(
        _line(
            "ldap_broker_build_info",
            1,
            {"version": APP_VERSION, "env": config.APP_ENV},
        )
    )

    out.append("# HELP ldap_proxy_listening 1 when the proxy listener is serving.\n")
    out.append("# TYPE ldap_proxy_listening gauge\n")
    out.append(_line("ldap_proxy_listening", 1 if snap["listening"] else 0))

    out.append("# HELP ldap_proxy_uptime_seconds Seconds since the listener last bound.\n")
    out.append("# TYPE ldap_proxy_uptime_seconds gauge\n")
    out.append(_line("ldap_proxy_uptime_seconds", snap["uptime_seconds"]))

    out.append("# HELP ldap_proxy_connections_active Currently open client TCP connections.\n")
    out.append("# TYPE ldap_proxy_connections_active gauge\n")
    out.append(_line("ldap_proxy_connections_active", snap["active_connections"]))

    out.append("# HELP ldap_proxy_connections_total Total client connections handled since boot.\n")
    out.append("# TYPE ldap_proxy_connections_total counter\n")
    out.append(_line("ldap_proxy_connections_total", snap["total_connections"]))

    out.append("# HELP ldap_proxy_bind_attempts_total LDAP bind attempts observed by the proxy.\n")
    out.append("# TYPE ldap_proxy_bind_attempts_total counter\n")
    out.append(_line("ldap_proxy_bind_attempts_total", snap["bind_attempts"]))

    out.append("# HELP ldap_proxy_bind_results_total Bind outcomes broken down by result.\n")
    out.append("# TYPE ldap_proxy_bind_results_total counter\n")
    out.append(
        _line(
            "ldap_proxy_bind_results_total",
            snap["bind_successes"],
            {"result": "success"},
        )
    )
    out.append(
        _line(
            "ldap_proxy_bind_results_total",
            snap["bind_failures"],
            {"result": "failure"},
        )
    )

    return "".join(out)
