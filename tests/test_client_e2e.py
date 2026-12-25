"""End-to-end test for the shell client (Phase 7).

Drives the real ``ThreadingHTTPServer`` with the committed ``scripts/update_dns_record.sh``
client, so the whole chain — bash signing via ``openssl`` -> HTTP -> server auth -> DNS — is
exercised. Skips when ``bash``/``openssl``/``curl`` are unavailable.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import threading

import pytest

from ddns_simple_server.auth import Auth
from ddns_simple_server.config import load_config
from ddns_simple_server.dns import DDNSUpdate, UpdateResult
from ddns_simple_server.server import DDNSServer, UpdateHandler

SECRET = "client-secret"
SECRET_FILE_NAME = "client.apikey"


def _has_tools() -> bool:
    return all(shutil.which(t) for t in ("bash", "openssl", "curl"))


pytestmark = pytest.mark.skipif(
    not _has_tools(), reason="requires bash, openssl and curl"
)


def _can_run_auto_client() -> bool:
    """True if the auto client can run here: needs iproute2 and a default route."""
    if not _has_tools() or not shutil.which("ip"):
        return False
    try:
        proc = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0 and bool(proc.stdout.strip())


auto_client_only = pytest.mark.skipif(
    not _can_run_auto_client(),
    reason="requires iproute2 and a default route",
)


class _StubDNS:
    def __init__(self) -> None:
        self.calls: list[tuple[DDNSUpdate, str]] = []

    def update(self, update: DDNSUpdate, keyfile: str) -> UpdateResult:
        self.calls.append((update, keyfile))
        return UpdateResult(changed=True, records=("A", "TXT"))


def _write_config(tmp_path, port: int) -> str:
    api_key = tmp_path / SECRET_FILE_NAME
    api_key.write_text(SECRET, encoding="utf-8")
    ini = (
        "[DDNS-OPTIONS]\n"
        f"listen = 127.0.0.1\n"
        f"port = {port}\n"
        "log_file = /tmp/ddns-test.log\n"
        "zone = ddns.example.com\n"
        "user = ddns\n"
        "group = nobody\n\n"
        "[host1]\n"
        "key = /etc/ddns-simple-server/keys/host1.key\n"
        f"api_key_file = {api_key}\n"
        "records = A\n"
    )
    path = tmp_path / "ddns-simple-server.ini"
    path.write_text(ini, encoding="utf-8")
    return str(path)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_shell_client_updates_real_server(tmp_path):
    port = _free_port()
    config_path = _write_config(tmp_path, port)
    dns = _StubDNS()
    server = DDNSServer(
        ("127.0.0.1", port),
        UpdateHandler,
        config=load_config(config_path),
        auth=Auth(load_config(config_path)),
        dns=dns,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        script = os.path.join(
            os.path.dirname(__file__), "..", "scripts", "update_dns_record.sh"
        )
        result = subprocess.run(
            [
                script,
                "--url", f"http://127.0.0.1:{port}",
                "--username", "host1",
                "--api-key-file", str(tmp_path / SECRET_FILE_NAME),
                "--ipv4", "203.0.113.7",
                "--ipv6", "2001:db8::7",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    body = json.loads(result.stdout)
    assert result.returncode == 0
    assert body["status"] == "ok"
    assert dns.calls, "server did not receive the client's update"
    update, keyfile = dns.calls[0]
    assert update.name == "host1"
    assert update.ipv4 == "203.0.113.7"
    assert update.ipv6 == "2001:db8::7"
    assert keyfile == "/etc/ddns-simple-server/keys/host1.key"


@auto_client_only
def test_auto_client_ipv4_auto_updates_real_server(tmp_path):
    # Exercises the auto client's hand-built canonical string (ipv4=auto signed
    # as-is) against the server's compute_signature, and the server-side
    # substitution of the incoming connection's IPv4.
    port = _free_port()
    config_path = _write_config(tmp_path, port)
    dns = _StubDNS()
    server = DDNSServer(
        ("127.0.0.1", port),
        UpdateHandler,
        config=load_config(config_path),
        auth=Auth(load_config(config_path)),
        dns=dns,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        script = os.path.join(
            os.path.dirname(__file__), "..", "scripts", "update_dns_record_auto.sh"
        )
        result = subprocess.run(
            [
                script,
                "--url", f"http://127.0.0.1:{port}",
                "--username", "host1",
                "--api-key-file", str(tmp_path / SECRET_FILE_NAME),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    body = json.loads(result.stdout)
    assert result.returncode == 0
    assert body["status"] == "ok"
    assert dns.calls, "server did not receive the client's update"
    update, _ = dns.calls[0]
    assert update.name == "host1"
    # ipv4=auto resolved to the peer address of the connection.
    assert update.ipv4 == "127.0.0.1"
