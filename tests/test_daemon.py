"""Tests for :mod:`ddns_simple_server.daemon` (Phase 5).

Covers the safe, deterministic pieces: logging setup, PID file handling, signal-handler
installation, and ``sd_notify`` with no ``NOTIFY_SOCKET``.

``daemonize`` (fork) runs as the service user set by the systemd unit (via the unit's
``User=``, not via in-process privilege dropping), so it is deliberately *not* exercised
here, since forking a test process is unsafe under ``pytest``.
"""

from __future__ import annotations

import logging
import os
import signal
import time

import pytest

from ddns_simple_server import __main__, __version__, daemon


class _FakeServer:
    """Minimal stand-in for the threaded HTTP server (only needs ``shutdown``)."""

    def __init__(self) -> None:
        self.shut_down = False

    def shutdown(self) -> None:
        self.shut_down = True


@pytest.fixture(autouse=True)
def _reset_root_logging():
    root = logging.getLogger()
    saved_handlers = list(root.handlers)
    saved_level = root.level
    yield
    root.handlers = saved_handlers
    root.level = saved_level


# ---------------------------------------------------------------------------
# setup_logging
# ---------------------------------------------------------------------------


def test_setup_logging_writes_file(tmp_path):
    log_file = tmp_path / "ddns.log"
    handler = daemon.setup_logging(str(log_file))
    try:
        logging.getLogger("ddns_simple_server.daemon").info("hello world")
    finally:
        root = logging.getLogger()
        root.removeHandler(handler)
    assert "hello world" in log_file.read_text()


def test_setup_logging_creates_parent_dir(tmp_path):
    log_file = tmp_path / "sub" / "deep" / "ddns.log"
    daemon.setup_logging(str(log_file))
    assert log_file.parent.exists()
    assert log_file.exists()


def test_setup_logging_level(tmp_path):
    daemon.setup_logging(str(tmp_path / "d.log"), debug=True)
    assert logging.getLogger().level == logging.DEBUG


def test_setup_logging_console_writes_stderr(capsys):
    # No log file -> systemd-first console (stderr) output.
    daemon.setup_logging(None)
    try:
        logging.getLogger("ddns_simple_server.daemon").info("to console")
    finally:
        root = logging.getLogger()
        root.removeHandler(root.handlers[0])
    assert "to console" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# PID file
# ---------------------------------------------------------------------------


def test_write_and_remove_pidfile(tmp_path):
    pidfile = tmp_path / "ddns.pid"
    daemon.write_pidfile(str(pidfile))
    assert pidfile.read_text().strip() == str(os.getpid())
    daemon.remove_pidfile(str(pidfile))
    assert not pidfile.exists()


def test_remove_pidfile_missing_is_noop(tmp_path):
    daemon.remove_pidfile(str(tmp_path / "missing.pid"))  # must not raise


# ---------------------------------------------------------------------------
# signal handlers
# ---------------------------------------------------------------------------


def test_install_signal_handlers_triggers_shutdown():
    server = _FakeServer()
    original_term = signal.getsignal(signal.SIGTERM)
    original_int = signal.getsignal(signal.SIGINT)
    try:
        handler = daemon.install_signal_handlers(server)
        assert signal.getsignal(signal.SIGTERM) is handler
        assert signal.getsignal(signal.SIGINT) is handler

        handler(signal.SIGTERM, None)
        # shutdown() must run on another thread; wait for it.
        deadline = time.time() + 2
        while not server.shut_down and time.time() < deadline:
            time.sleep(0.02)
        assert server.shut_down
    finally:
        signal.signal(signal.SIGTERM, original_term)
        signal.signal(signal.SIGINT, original_int)


# ---------------------------------------------------------------------------
# sd_notify
# ---------------------------------------------------------------------------


def test_notify_ready_no_notify_socket(monkeypatch):
    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    assert daemon.notify_ready() is None


# ---------------------------------------------------------------------------
# CLI (main)
# ---------------------------------------------------------------------------


def _valid_config(tmp_path) -> str:
    ini = (
        "[DDNS-OPTIONS]\n"
        "listen = 127.0.0.1\n"
        "port = 18080\n"
        f"log_file = {tmp_path / 'ddns.log'}\n"
        "zone = example.com\n"
        "user = ddns\n"
        "group = nogroup\n\n"
        "[host1]\n"
        "key = /etc/ddns-simple-server/keys/host1.key\n"
        "api_key = secret123\n"
        "records = A\n"
    )
    path = tmp_path / "ddns-simple-server.ini"
    path.write_text(ini, encoding="utf-8")
    return str(path)


def test_main_bad_config_returns_2(tmp_path, capsys):
    bad = tmp_path / "broken.ini"
    bad.write_text("[not-an-options-section]\nx = 1\n", encoding="utf-8")
    assert __main__.main(["--config", str(bad)]) == 2
    assert "error:" in capsys.readouterr().err


def test_main_version(capsys):
    with pytest.raises(SystemExit) as exc:
        __main__.main(["--version"])
    assert exc.value.code == 0
    # Assert against the package's __version__ (single source of truth), never a
    # hardcoded literal — a literal breaks on every version bump.
    assert __version__ in capsys.readouterr().out
