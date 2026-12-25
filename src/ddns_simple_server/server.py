"""HTTP interface for ddns-simple-server (Phase 4).

A small stdlib ``http.server`` service exposing:

- ``POST /update`` — verify the signed request (:mod:`auth`) and apply it (:mod:`dns`).
  ``ipv4=auto`` is a special value: the server substitutes the client's IPv4 address
  (``X-Real-IP`` / ``X-Forwarded-For`` when present, else the TCP peer — e.g. the
  public IP behind NAT), after signature verification. IPv6 clients have no such
  value, so the A record is left unchanged; an absent/empty ``ipv4`` simply skips
  the A record.
- ``GET /health`` — liveness probe, no auth.

The listener is dual-stack: an IPv4 ``listen`` address binds ``AF_INET``; an IPv6 address
(e.g. ``::``) binds ``AF_INET6`` with ``IPV6_V6ONLY`` disabled, so IPv6 is served natively
and IPv4 clients are accepted via IPv4-mapped addresses.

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

import ipaddress
import json
import logging
import socket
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


def _peer_ip(client_address: tuple) -> str:
    """Return the peer IP from a ``client_address`` tuple, unwrapping IPv4-mapped forms.

    On a dual-stack (AF_INET6) socket, IPv4 clients arrive as ``::ffff:1.2.3.4``.
    Unwrap them so access logs and ``ipv4=auto`` resolution show the plain IPv4
    address and stay consistent with IPv4-only deployments.
    """
    try:
        addr = ipaddress.ip_address(client_address[0])
    except ValueError:
        return client_address[0]
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def _client_ip(handler: "UpdateHandler") -> str:
    """Best-effort client IP for logs and ``ipv4=auto`` resolution.

    Honors reverse-proxy forwarding headers when present — ``X-Real-IP`` first
    (a single unambiguous value), then the leftmost ``X-Forwarded-For`` entry —
    falling back to the TCP peer address. The headers are trusted
    unconditionally: clients are authenticated, an authenticated client could
    set ``ipv4`` explicitly anyway, and the rate limiter is keyed per account
    rather than per IP, so a spoofed header gains nothing.
    """
    real_ip = handler.headers.get("X-Real-IP")
    if real_ip and real_ip.strip():
        return real_ip.strip()
    forwarded_for = handler.headers.get("X-Forwarded-For")
    if forwarded_for:
        first = forwarded_for.split(",")[0].strip()
        if first:
            return first
    return _peer_ip(handler.client_address)


def _peer_ipv4(client_ip: str) -> str | None:
    """Return ``client_ip`` if it is an IPv4 address, else ``None``.

    Used to resolve ``ipv4=auto``: the client IP (a forwarding-header value, or
    the peer address of an IPv4 connection — native, or IPv4-mapped on a
    dual-stack socket) is the address the server actually sees for the client —
    typically its public IP behind NAT, unlike the host's own (often private)
    interface address.
    """
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:
        return None
    return str(addr) if addr.version == 4 else None


class DDNSServer(ThreadingHTTPServer):
    """A threaded HTTP server holding the auth, DNS and config context.

    Dual-stack by design: an IPv4 ``listen`` address binds an ``AF_INET`` socket (as
    before); any other address (e.g. ``::`` or ``::1``) binds ``AF_INET6`` with
    ``IPV6_V6ONLY`` disabled, so one socket serves IPv6 natively *and* accepts IPv4
    clients via IPv4-mapped addresses. IPv6 is therefore the primary family whenever
    the host has it, with IPv4 as a compatibility fallback.
    """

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
        host = server_address[0]
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            # IPv6 literal (or anything else): dual-stack AF_INET6 socket.
            self.address_family = socket.AF_INET6
        else:
            self.address_family = socket.AF_INET
        super().__init__(server_address, handler)

    def server_bind(self) -> None:
        if self.address_family == socket.AF_INET6:
            # Accept IPv4 clients on the same socket (IPv4-mapped addresses).
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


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

        client_ip = _client_ip(self)
        try:
            user = self.server.auth.verify(params, params.get("signature"))
        except AuthError as exc:
            logger.info("auth failed from %s: %s", client_ip, exc.message)
            self._send_json(exc.status_code, {"error": exc.message})
            return

        ipv4 = params.get("ipv4") or None
        if ipv4 == "auto":
            # Explicit opt-in to server-side detection: substitute the incoming
            # connection's IPv4. An IPv6 peer has no IPv4 value, so the A record
            # is left unchanged (the signature covered the literal "auto" and was
            # already verified before this substitution).
            ipv4 = _peer_ipv4(client_ip)
            if ipv4 is None:
                logger.info(
                    "ipv4=auto requested from %s but the peer is not IPv4; skipping A",
                    client_ip,
                )

        update = DDNSUpdate(
            name=user.name,
            zone=user.effective_zone(self.server.config.options.zone),
            ttl=user.effective_ttl(self.server.config.options.ttl),
            ipv4=ipv4,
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

    def address_string(self) -> str:
        # Forwarding headers first, then the (IPv4-mapped-normalized) peer address.
        return _client_ip(self)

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
