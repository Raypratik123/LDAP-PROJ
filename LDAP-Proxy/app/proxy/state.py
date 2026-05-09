"""Process-wide state for the LDAP proxy listener.

Used by ``/api/healthz`` and ``/api/readyz`` to report whether the proxy is
serving connections, and by the proxy module itself to bump counters.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


@dataclass
class _State:
    listening: bool = False
    started_at: float | None = None
    last_listen_error: str | None = None
    active_connections: int = 0
    total_connections: int = 0
    bind_attempts: int = 0
    bind_successes: int = 0
    bind_failures: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)


_state = _State()


def mark_listening(host: str, port: int) -> None:
    with _state.lock:
        _state.listening = True
        _state.started_at = time.time()
        _state.last_listen_error = None
    # `host`/`port` are only logged via the proxy module — kept for symmetry.


def mark_stopped(error: str | None = None) -> None:
    with _state.lock:
        _state.listening = False
        _state.last_listen_error = error


def bump_active(delta: int) -> None:
    with _state.lock:
        _state.active_connections = max(0, _state.active_connections + delta)
        if delta > 0:
            _state.total_connections += 1


def record_bind(success: bool) -> None:
    with _state.lock:
        _state.bind_attempts += 1
        if success:
            _state.bind_successes += 1
        else:
            _state.bind_failures += 1


def snapshot() -> dict:
    with _state.lock:
        return {
            "listening": _state.listening,
            "started_at": _state.started_at,
            "uptime_seconds": (
                time.time() - _state.started_at
                if _state.started_at and _state.listening
                else 0
            ),
            "last_listen_error": _state.last_listen_error,
            "active_connections": _state.active_connections,
            "total_connections": _state.total_connections,
            "bind_attempts": _state.bind_attempts,
            "bind_successes": _state.bind_successes,
            "bind_failures": _state.bind_failures,
        }
