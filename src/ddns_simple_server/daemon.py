"""Daemon lifecycle for ddns-simple-server (Phase 5).

The service is **systemd-first**: it runs in the foreground and writes no PID file.
``--fork`` performs the classic double-fork daemonization for non-systemd hosts, in
which case a PID file is written. All logging goes through the :mod:`logging` module.

Responsibilities:

- :func:`setup_logging` — route logs to the console (systemd-first, foreground) or to a file (``--fork``).
- :func:`daemonize` — double-fork into the background (writes a PID file if asked).
- :func:`install_signal_handlers` — graceful shutdown on ``SIGTERM``/``SIGINT``.
- :func:`notify_ready` — send ``READY=1`` to systemd (optional ``systemd-python``).
"""

from __future__ import annotations

import logging
import os
import signal
import sys
import threading
from collections.abc import Callable

logger = logging.getLogger("ddns_simple_server.daemon")


def setup_logging(log_file: str | None = None, *, debug: bool = False) -> logging.Handler:
    """Configure root logging and return the installed handler.

    Logs go to ``log_file`` when one is given (``--fork`` for non-systemd hosts, where the
    daemon has no console), or to ``stderr`` otherwise, so a systemd-first foreground
    service is captured by the journal. The formatter is identical in both cases.
    """
    handler: logging.Handler
    if log_file is not None:
        path = os.path.abspath(log_file)
        parent = os.path.dirname(path)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        handler = logging.FileHandler(path, encoding="utf-8")
    else:
        handler = logging.StreamHandler(sys.stderr)

    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s")
    )

    root = logging.getLogger()
    root.addHandler(handler)
    root.setLevel(logging.DEBUG if debug else logging.INFO)
    return handler


def write_pidfile(path: str) -> None:
    """Write the current PID to ``path``."""
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(f"{os.getpid()}\n")
    logger.info("wrote pidfile %s (pid %d)", path, os.getpid())


def remove_pidfile(path: str) -> None:
    """Remove ``path`` if it exists (ignoring a missing file)."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def daemonize(*, pidfile: str | None = None) -> None:
    """Double-fork into the background; optionally write ``pidfile``."""
    # First fork; the parent exits.
    if os.fork() > 0:
        os._exit(0)
    os.setsid()
    # Second fork so the process cannot re-acquire a controlling terminal.
    if os.fork() > 0:
        os._exit(0)

    os.chdir("/")
    devnull = os.open(os.devnull, os.O_RDWR)
    os.dup2(devnull, 0)
    os.dup2(devnull, 1)
    os.dup2(devnull, 2)
    if devnull > 2:
        os.close(devnull)

    if pidfile:
        write_pidfile(pidfile)
    logger.info("daemonized (pid %d)", os.getpid())


def _make_signal_handler(server) -> Callable[[int, object], None]:
    def handler(signum: int, _frame: object) -> None:
        name = getattr(signal.Signals(signum), "name", str(signum))
        logger.info("received signal %s; requesting graceful shutdown", name)
        # ``server.shutdown()`` can only be called from another thread.
        threading.Thread(target=server.shutdown, name="ddns-shutdown", daemon=True).start()

    return handler


def install_signal_handlers(server) -> Callable[[int, object], None]:
    """Register ``SIGTERM``/``SIGINT`` handlers that request a graceful shutdown."""
    handler = _make_signal_handler(server)
    signal.signal(signal.SIGTERM, handler)
    signal.signal(signal.SIGINT, handler)
    return handler


def notify_ready() -> None:
    """Send ``READY=1`` to systemd via ``sd_notify`` (no-op outside systemd).

    Only acts when ``$NOTIFY_SOCKET`` is set. Uses the optional ``systemd-python``
    package (guarded import); if the socket is set but the package is missing, logs a
    warning rather than failing the service.
    """
    socket_path = os.environ.get("NOTIFY_SOCKET")
    if not socket_path:
        return
    try:
        from systemd.daemon import Daemon
    except ImportError:
        logger.warning(
            "NOTIFY_SOCKET is set but systemd-python is not installed; "
            "not sending sd_notify(READY=1)"
        )
        return

    if Daemon().notify(b"READY=1"):
        logger.info("sd_notify: READY=1")
    else:
        logger.warning("sd_notify(READY=1) reported failure")
