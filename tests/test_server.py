"""Tests for :mod:`ddns_simple_server.server` (Phase 4).

Spins up a real ``ThreadingHTTPServer`` on an ephemeral port and drives it with
``urllib`` as a signed client. The DNS client is stubbed so no real ``nsupdate`` runs.
"""

from __future__ import annotations

import json
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager

import pytest

from ddns_simple_server.auth import Auth, compute_signature
from ddns_simple_server.config import load_config
from ddns_simple_server.dns import DDNSUpdate, DNSUpdateError, InvalidIP, UpdateResult
from ddns_simple_server.server import (
    DDNSServer,
    UpdateHandler,
    _client_ip,
    _peer_ip,
    _peer_ipv4,
)

SECRET = "topsecret"


def _ipv6_available() -> bool:
    """True if this host can bind an IPv6 loopback socket."""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
            probe.bind(("::1", 0))
        return True
    except OSError:
        return False


ipv6_only = pytest.mark.skipif(
    not _ipv6_available(), reason="IPv6 not available on this host"
)


def write_config(tmp_path, *, inline_api_key=True):
    api = f"api_key = {SECRET}" if inline_api_key else f"api_key_file = {tmp_path / 'key'}"
    ini = (
        "[DDNS-OPTIONS]\n"
        "listen = 127.0.0.1\n"
        "port = 18080\n"
        "log_file = /tmp/ddns-test.log\n"
        "zone = ddns.example.com\n"
        "user = ddns\n"
        "group = nobody\n\n"
        "[host1]\n"
        "key = /etc/ddns-simple-server/keys/host1.key\n"
        f"{api}\n"
        "records = A\n"
    )
    path = tmp_path / "ddns-simple-server.ini"
    path.write_text(ini, encoding="utf-8")
    return str(path)


class FakeDNS:
    """Stand-in for :class:`DNSClient` that records calls and returns/raises as configured."""

    def __init__(self, result=None, exc=None):
        self._result = result if result is not None else UpdateResult(True, ("A", "TXT"))
        self.exc = exc
        self.calls: list[tuple[DDNSUpdate, str]] = []

    def update(self, update: DDNSUpdate, keyfile: str):
        self.calls.append((update, keyfile))
        if self.exc is not None:
            raise self.exc
        return self._result


class LiveServer:
    """A started server bound to an ephemeral port on ``listen`` (default 127.0.0.1).

    The config uses a valid port so ``load_config`` validation passes, but we bind
    directly to port 0 here to avoid any port collision between tests.
    """

    def __init__(self, config, dns, listen="127.0.0.1"):
        self.config = config
        self.dns = dns
        self.server = DDNSServer(
            (listen, 0),
            UpdateHandler,
            config=config,
            auth=Auth(config),
            dns=dns,
        )
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=5)

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()


@contextmanager
def running(dns, config_path, listen="127.0.0.1"):
    server = LiveServer(load_config(config_path), dns, listen=listen)
    try:
        yield server.start()
    finally:
        server.stop()


def _request(method, url, data=None, headers=None):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8")
        return exc.code, json.loads(body)


def signed_body(**overrides):
    params = {
        "username": "host1",
        "ipv4": "1.2.3.4",
        "ipv6": "",
        "timestamp": str(int(time.time())),
        "api_key": SECRET,
    }
    params.update(overrides)
    if "signature" not in params:
        params["signature"] = compute_signature(SECRET, params)
    return urllib.parse.urlencode(params)


# ---------------------------------------------------------------------------
# /health and routing
# ---------------------------------------------------------------------------


def test_health_ok(tmp_path):
    config_path = write_config(tmp_path)
    with running(FakeDNS(), config_path) as srv:
        status, body = _request("GET", f"http://127.0.0.1:{srv.port}/health")
    assert status == 200
    assert body["status"] == "ok"


def test_health_unknown_route_404(tmp_path):
    config_path = write_config(tmp_path)
    with running(FakeDNS(), config_path) as srv:
        status, body = _request("GET", f"http://127.0.0.1:{srv.port}/nope")
    assert status == 404
    assert body["error"] == "not found"


def test_update_wrong_method_404(tmp_path):
    config_path = write_config(tmp_path)
    with running(FakeDNS(), config_path) as srv:
        status, _ = _request("GET", f"http://127.0.0.1:{srv.port}/update")
    assert status == 404


# ---------------------------------------------------------------------------
# dual-stack listening (IPv6 primary, IPv4 via IPv4-mapped addresses)
# ---------------------------------------------------------------------------


def _make_server(listen):
    """Construct a DDNSServer on an ephemeral port (binds in the constructor)."""
    return DDNSServer(
        (listen, 0), UpdateHandler, config=None, auth=None, dns=None
    )


def test_ipv4_listen_uses_af_inet():
    server = _make_server("127.0.0.1")
    try:
        assert server.address_family == socket.AF_INET
    finally:
        server.server_close()


@ipv6_only
def test_ipv6_listen_uses_dual_stack_af_inet6():
    server = _make_server("::")
    try:
        assert server.address_family == socket.AF_INET6
        # V6ONLY must be off so IPv4 clients are accepted on the same socket.
        assert server.socket.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY) == 0
    finally:
        server.server_close()


@ipv6_only
def test_dual_stack_socket_serves_ipv6_and_ipv4(tmp_path):
    config_path = write_config(tmp_path)
    dns = FakeDNS()
    with running(dns, config_path, listen="::") as srv:
        status6, body6 = _request("GET", f"http://[::1]:{srv.port}/health")
        status4, body4 = _request("GET", f"http://127.0.0.1:{srv.port}/health")
    assert status6 == 200
    assert body6["status"] == "ok"
    assert status4 == 200
    assert body4["status"] == "ok"


def test_peer_ip_unwraps_ipv4_mapped():
    # On a dual-stack socket IPv4 clients arrive as ::ffff:1.2.3.4; logs and
    # ipv4=auto resolution must show the plain IPv4 address.
    assert _peer_ip(("::ffff:1.2.3.4", 4444, 0, 0)) == "1.2.3.4"


def test_peer_ip_passes_through_native_addresses():
    assert _peer_ip(("127.0.0.1", 4444, 0, 0)) == "127.0.0.1"
    assert _peer_ip(("2001:db8::1", 4444, 0, 0)) == "2001:db8::1"


class _FakeHandler:
    """Minimal stand-in for UpdateHandler: headers dict + client_address tuple."""

    def __init__(self, headers=None, client_address=("127.0.0.1", 4444, 0, 0)):
        self.headers = headers or {}
        self.client_address = client_address


def test_client_ip_prefers_x_real_ip():
    handler = _FakeHandler({
        "X-Real-IP": "203.0.113.7",
        "X-Forwarded-For": "198.51.100.1, 203.0.113.7",
    })
    assert _client_ip(handler) == "203.0.113.7"


def test_client_ip_falls_back_to_xff_leftmost():
    handler = _FakeHandler({"X-Forwarded-For": "198.51.100.9, 203.0.113.7"})
    assert _client_ip(handler) == "198.51.100.9"


def test_client_ip_falls_back_to_peer():
    assert _client_ip(_FakeHandler()) == "127.0.0.1"


def test_client_ip_ignores_blank_headers():
    handler = _FakeHandler({"X-Real-IP": "  ", "X-Forwarded-For": ""})
    assert _client_ip(handler) == "127.0.0.1"


def test_peer_ipv4_only_accepts_ipv4():
    # The A-record fallback must only fire for IPv4 peers; IPv6 addresses and
    # unparseable values yield None.
    assert _peer_ipv4("1.2.3.4") == "1.2.3.4"
    assert _peer_ipv4("2001:db8::1") is None
    assert _peer_ipv4("garbage") is None


# ---------------------------------------------------------------------------
# update happy path
# ---------------------------------------------------------------------------


def test_update_success(tmp_path):
    config_path = write_config(tmp_path)
    dns = FakeDNS()
    with running(dns, config_path) as srv:
        status, body = _request(
            "POST",
            f"http://127.0.0.1:{srv.port}/update",
            data=signed_body().encode(),
        )
    assert status == 200
    assert body["status"] == "ok"
    assert body["records"] == ["A", "TXT"]

    update, keyfile = dns.calls[0]
    assert update.name == "host1"
    assert update.zone == "ddns.example.com"
    assert update.ttl == 60
    assert update.ipv4 == "1.2.3.4"
    assert update.ipv6 is None
    assert update.records == ("A",)
    assert keyfile == "/etc/ddns-simple-server/keys/host1.key"


def test_update_no_changes(tmp_path):
    config_path = write_config(tmp_path)
    dns = FakeDNS(UpdateResult(False, ()))
    with running(dns, config_path) as srv:
        status, body = _request(
            "POST",
            f"http://127.0.0.1:{srv.port}/update",
            data=signed_body().encode(),
        )
    assert status == 200
    assert body["message"] == "no changes"


def test_update_ipv6_only(tmp_path):
    # An empty ipv4 means "no IPv4 to report": the A record is skipped.
    config_path = write_config(tmp_path)
    dns = FakeDNS()
    with running(dns, config_path) as srv:
        _request(
            "POST",
            f"http://127.0.0.1:{srv.port}/update",
            data=signed_body(ipv4="", ipv6="2001:db8::1").encode(),
        )
    update, _ = dns.calls[0]
    assert update.ipv4 is None
    assert update.ipv6 == "2001:db8::1"


def test_update_ipv4_auto_uses_incoming_connection(tmp_path):
    # ipv4=auto is a special value: the server substitutes the connection's peer
    # address (127.0.0.1 here) as the A-record value.
    config_path = write_config(tmp_path)
    dns = FakeDNS()
    with running(dns, config_path) as srv:
        status, _ = _request(
            "POST",
            f"http://127.0.0.1:{srv.port}/update",
            data=signed_body(ipv4="auto").encode(),
        )
    assert status == 200
    update, _ = dns.calls[0]
    assert update.ipv4 == "127.0.0.1"


def test_update_ipv4_auto_honors_x_real_ip(tmp_path):
    # Behind a reverse proxy that sets X-Real-IP, ipv4=auto resolves to the
    # header value, not the TCP peer.
    config_path = write_config(tmp_path)
    dns = FakeDNS()
    with running(dns, config_path) as srv:
        status, _ = _request(
            "POST",
            f"http://127.0.0.1:{srv.port}/update",
            data=signed_body(ipv4="auto").encode(),
            headers={"X-Real-IP": "203.0.113.7"},
        )
    assert status == 200
    update, _ = dns.calls[0]
    assert update.ipv4 == "203.0.113.7"


def test_update_ipv4_auto_honors_x_forwarded_for(tmp_path):
    # Without X-Real-IP, the leftmost X-Forwarded-For entry is used.
    config_path = write_config(tmp_path)
    dns = FakeDNS()
    with running(dns, config_path) as srv:
        status, _ = _request(
            "POST",
            f"http://127.0.0.1:{srv.port}/update",
            data=signed_body(ipv4="auto").encode(),
            headers={"X-Forwarded-For": "198.51.100.23, 203.0.113.7"},
        )
    assert status == 200
    update, _ = dns.calls[0]
    assert update.ipv4 == "198.51.100.23"


@ipv6_only
def test_update_ipv4_auto_over_ipv6_peer_skips_a(tmp_path):
    # ipv4=auto over a native IPv6 peer: no IPv4 value is available, so the A
    # record is left unset.
    config_path = write_config(tmp_path)
    dns = FakeDNS()
    with running(dns, config_path, listen="::") as srv:
        status, _ = _request(
            "POST",
            f"http://[::1]:{srv.port}/update",
            data=signed_body(ipv4="auto", ipv6="2001:db8::1").encode(),
        )
    assert status == 200
    update, _ = dns.calls[0]
    assert update.ipv4 is None
    assert update.ipv6 == "2001:db8::1"


# ---------------------------------------------------------------------------
# update failures
# ---------------------------------------------------------------------------


def test_update_bad_signature(tmp_path):
    config_path = write_config(tmp_path)
    with running(FakeDNS(), config_path) as srv:
        status, _ = _request(
            "POST",
            f"http://127.0.0.1:{srv.port}/update",
            data=signed_body(signature="deadbeef").encode(),
        )
    assert status == 401


def test_update_tampered_param(tmp_path):
    config_path = write_config(tmp_path)
    # Sign the original, then change ipv4 so the signature no longer matches.
    with running(FakeDNS(), config_path) as srv:
        params = {
            "username": "host1",
            "ipv4": "9.9.9.9",
            "ipv6": "",
            "timestamp": str(int(time.time())),
            "api_key": SECRET,
            "signature": compute_signature(SECRET, {
                "username": "host1",
                "ipv4": "1.2.3.4",
                "ipv6": "",
                "timestamp": str(int(time.time())),
            }),
        }
        status, _ = _request(
            "POST",
            f"http://127.0.0.1:{srv.port}/update",
            data=urllib.parse.urlencode(params).encode(),
        )
    assert status == 401


def test_update_unknown_key(tmp_path):
    config_path = write_config(tmp_path)
    with running(FakeDNS(), config_path) as srv:
        status, _ = _request(
            "POST",
            f"http://127.0.0.1:{srv.port}/update",
            data=signed_body(api_key="wrong").encode(),
        )
    assert status == 401


def test_update_missing_body(tmp_path):
    config_path = write_config(tmp_path)
    with running(FakeDNS(), config_path) as srv:
        status, _ = _request(
            "POST",
            f"http://127.0.0.1:{srv.port}/update",
            data=b"",
        )
    assert status == 400


def test_update_invalid_ip_400(tmp_path):
    config_path = write_config(tmp_path)
    dns = FakeDNS(exc=InvalidIP("invalid IPv4 address: nope"))
    with running(dns, config_path) as srv:
        status, _ = _request(
            "POST",
            f"http://127.0.0.1:{srv.port}/update",
            data=signed_body(ipv4="nope").encode(),
        )
    assert status == 400


def test_update_nsupdate_failure_500(tmp_path):
    config_path = write_config(tmp_path)
    dns = FakeDNS(exc=DNSUpdateError("nsupdate failed (exit 1): zone not found"))
    with running(dns, config_path) as srv:
        status, _ = _request(
            "POST",
            f"http://127.0.0.1:{srv.port}/update",
            data=signed_body().encode(),
        )
    assert status == 500


def test_update_wrong_route_404(tmp_path):
    config_path = write_config(tmp_path)
    dns = FakeDNS()
    with running(dns, config_path) as srv:
        status, _ = _request(
            "POST",
            f"http://127.0.0.1:{srv.port}/other",
            data=signed_body().encode(),
        )
    assert status == 404
    assert dns.calls == []


# ---------------------------------------------------------------------------
# rate limiting surfaced as 429
# ---------------------------------------------------------------------------


def test_rate_limited_returns_429(tmp_path):
    ini = (
        "[DDNS-OPTIONS]\n"
        "listen = 127.0.0.1\n"
        "port = 18080\n"
        "log_file = /tmp/ddns-test.log\n"
        "zone = ddns.example.com\n"
        "user = ddns\n"
        "group = nobody\n"
        "rate_limit = 1\n\n"
        "[host1]\n"
        "key = /etc/ddns-simple-server/keys/host1.key\n"
        f"api_key = {SECRET}\n"
        "records = A\n"
    )
    path = tmp_path / "ddns-simple-server.ini"
    path.write_text(ini, encoding="utf-8")

    dns = FakeDNS()
    with running(dns, str(path)) as srv:
        first = _request(
            "POST",
            f"http://127.0.0.1:{srv.port}/update",
            data=signed_body().encode(),
        )
        second = _request(
            "POST",
            f"http://127.0.0.1:{srv.port}/update",
            data=signed_body().encode(),
        )
    assert first[0] == 200
    assert second[0] == 429
