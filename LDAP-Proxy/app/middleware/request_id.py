"""Request-ID + structured access logging middleware.

Every inbound HTTP request is tagged with a stable correlation ID:

* If the upstream (Caddy / a load balancer / a smoke-test client) already
  sent ``X-Request-ID`` we trust and propagate it. Anything that doesn't
  look like a sane token (length, charset) is regenerated to prevent log
  injection.
* Otherwise we mint a new ``urlsafe`` token.

The ID is exposed via ``request.state.request_id`` so route handlers can
attach it to outbound LDAP / HTTP calls, and emitted on the response as
``X-Request-ID`` so the user / proxy can correlate. A single structured
access log line is emitted per request with method, path, status, and
duration (ms) — useful both in JSON mode (for log shipping) and text
mode (for grep).
"""

from __future__ import annotations

import logging
import re
import secrets
import time
from collections.abc import Awaitable, Callable
from contextvars import ContextVar

from fastapi import Request
from fastapi.responses import Response
from starlette.middleware.base import BaseHTTPMiddleware

REQUEST_ID_HEADER = "X-Request-ID"
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{8,64}$")

# Context variable so logging filters can pick the current request id up
# even from coroutines that don't have direct access to ``request``.
current_request_id: ContextVar[str] = ContextVar("current_request_id", default="-")

_access_logger = logging.getLogger("app.access")


def _new_request_id() -> str:
    return secrets.token_urlsafe(12)


def _coerce_request_id(value: str | None) -> str:
    if not value:
        return _new_request_id()
    value = value.strip()
    if not _REQUEST_ID_RE.fullmatch(value):
        return _new_request_id()
    return value


class RequestIdLogFilter(logging.Filter):
    """Attach ``request_id`` to every log record from this process."""

    def filter(self, record: logging.LogRecord) -> bool:
        if not hasattr(record, "request_id"):
            record.request_id = current_request_id.get()
        return True


class RequestIdMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        rid = _coerce_request_id(request.headers.get(REQUEST_ID_HEADER))
        token = current_request_id.set(rid)
        request.state.request_id = rid
        start = time.perf_counter()
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            response.headers[REQUEST_ID_HEADER] = rid
            return response
        finally:
            duration_ms = round((time.perf_counter() - start) * 1000.0, 2)
            client_ip = request.client.host if request.client else "-"
            _access_logger.info(
                "access method=%s path=%s status=%s ms=%s ip=%s rid=%s",
                request.method,
                request.url.path,
                status,
                duration_ms,
                client_ip,
                rid,
                extra={
                    "event": "http_access",
                    "method": request.method,
                    "path": request.url.path,
                    "status": status,
                    "duration_ms": duration_ms,
                    "client_ip": client_ip,
                    "request_id": rid,
                },
            )
            current_request_id.reset(token)


def install(app) -> None:
    """Convenience helper: wire up the middleware and the log filter."""
    app.add_middleware(RequestIdMiddleware)

    flt = RequestIdLogFilter()
    root = logging.getLogger()
    if not any(isinstance(f, RequestIdLogFilter) for f in root.filters):
        root.addFilter(flt)
    for handler in root.handlers:
        if not any(isinstance(f, RequestIdLogFilter) for f in handler.filters):
            handler.addFilter(flt)
