"""HTTP interface for ddns-simple-server (Phase 4).

A small stdlib ``http.server`` service exposing:

- ``POST /update`` — verify the signed request (:mod:`auth`) and apply it (:mod:`dns`).
- ``GET /health`` — liveness probe, no auth.

Responses are JSON. Status codes follow the refactor plan §8:

- ``200`` ok / nothing to change
- ``400`` malformed request (e.g. bad IP address)
- ``401`` unknown key / bad signature / missing or invalid timestamp
- ``429`` rate limited
- ``500`` nsupdate failure

The ``ThreadingHTTPServer`` is constructed with a ready :class:`~ddns_simple_server.auth.Auth`
and :class:`~ddns_simple_server.dns.DNSClient` so tests can inject a stubbed client and
avoid real ``nsupdate`` executions.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl

from ddns_simple_server.auth import Auth, AuthError
from ddns_simple_server.config import Config
from ddns_simple_server.dns import (
    DDNSUpdate,
    DNSClient,
    DNSUpdateError,
    InvalidIP,
    DEFAULT_NSUPDATE_SERVER,
    NSUPDATE_TIMEOUT,
)

logger = logging.getLogger("ddns_simple_server.server")


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class DDNSServer(ThreadingHTTPServer):
    """A threaded HTTP server holding the auth, DNS and config context."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address,
        handler,
        *,
        config: Config,
        auth: Auth,
        dns: DNSClient,
    ) -> None:
        self.config = config
        self.auth = auth
        self.dns = dns
        super().__init__(server_address, handler)


class UpdateHandler(BaseHTTPRequestHandler):
    """Request handler for the DDNS endpoint."""

    server_version = "DDNSServer"

    def do_GET(self) -> None:  # noqa: N802 (http.server API naming)
        if self.path == "/health":
            self._send_json(200, {"status": "ok", "service": "ddns-simple-server"})
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802 (http.server API naming)
        if self.path != "/update":
            self._send_json(404, {"error": "not found"})
            return
        self._handle_update()

    def _handle_update(self) -> None:
        params = self._read_params()
        if params is None:
            self._send_json(400, {"error": "request body is required"})
            return

        client_ip = self.client_address[0]
        try:
            user = self.server.auth.verify(params, params.get("signature"), client_ip)
        except AuthError as exc:
            logger.info("auth failed from %s: %s", client_ip, exc.message)
            self._send_json(exc.status_code, {"error": exc.message})
            return

        update = DDNSUpdate(
            name=user.name,
            zone=user.effective_zone(self.server.config.options.zone),
            ttl=user.effective_ttl(self.server.config.options.ttl),
            ipv4=(params.get("ipv4") or None),
            ipv6=(params.get("ipv6") or None),
            records=user.records,
            timestamp=_now_iso(),
        )

        try:
            result = self.server.dns.update(update, user.key)
        except InvalidIP as exc:
            self._send_json(400, {"error": str(exc)})
        except DNSUpdateError as exc:
            self._send_json(500, {"error": str(exc)})
        else:
            if result.changed:
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "message": "updated " + ", ".join(result.records),
                        "records": list(result.records),
                    },
                )
            else:
                self._send_json(200, {"status": "ok", "message": "no changes"})

    def _read_params(self) -> dict[str, str] | None:
        """Parse the URL-encoded request body into a dict, or ``None`` if unusable."""
        length = self.headers.get("Content-Length")
        if length is None:
            return None
        try:
            length = int(length)
        except ValueError:
            return None
        if length <= 0:
            return None
        raw = self.rfile.read(length)
        return dict(parse_qsl(raw.decode("utf-8"), keep_blank_values=True))

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args) -> None:  # noqa: A002 (shadow builtin name)
        # Route access logs through the logging module instead of stderr.
        logger.info("%s - %s", self.address_string(), format % args)


def make_server(
    config: Config,
    *,
    auth: Auth | None = None,
    dns: DNSClient | None = None,
    nsupdate_server: str = DEFAULT_NSUPDATE_SERVER,
    nsupdate_timeout: int = NSUPDATE_TIMEOUT,
) -> DDNSServer:
    """Build a :class:`DDNSServer` from ``config``.

    ``auth`` and ``dns`` may be supplied (e.g. a stubbed client in tests); otherwise fresh
    instances are created from ``config``.
    """
    auth = auth or Auth(config)
    dns = dns or DNSClient(server=nsupdate_server, timeout=nsupdate_timeout)
    return DDNSServer(
        (config.options.listen, config.options.port),
        UpdateHandler,
        config=config,
        auth=auth,
        dns=dns,
    )
