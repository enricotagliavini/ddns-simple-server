"""Command-line entry point for ``ddns-simple-server`` (Phase 5).

Wires the CLI (:mod:`argparse`) to the daemon lifecycle (:mod:`daemon`), the config
(:mod:`config`), the HTTP layer (:func:`ddns_simple_server.server.make_server`), and
the auth/DNS clients.

Typical systemd-first flow::

    ddns-simple-server --config /etc/ddns-simple-server/ddns-simple-server.ini

Runs in the foreground, no PID file. ``--fork`` daemonizes (double-fork) and writes a
PID file for non-systemd hosts.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from ddns_simple_server import __version__, daemon
from ddns_simple_server.auth import Auth
from ddns_simple_server.config import Config, ConfigError, load_config
from ddns_simple_server.dns import DNSClient
from ddns_simple_server.server import make_server

DEFAULT_CONFIG = "/etc/ddns-simple-server/ddns-simple-server.ini"
DEFAULT_PIDFILE = "/run/ddns-simple-server.pid"


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the daemon."""
    parser = argparse.ArgumentParser(
        prog="ddns-simple-server",
        description="DDNS daemon that updates BIND named records via nsupdate.",
    )
    parser.add_argument(
        "-c",
        "--config",
        default=DEFAULT_CONFIG,
        metavar="PATH",
        help=f"path to the INI configuration file (default: {DEFAULT_CONFIG})",
    )
    parser.add_argument(
        "--fork",
        action="store_true",
        help="daemonize via double-fork (for non-systemd hosts); writes a PID file",
    )
    parser.add_argument(
        "--pidfile",
        default=DEFAULT_PIDFILE,
        metavar="PATH",
        help=f"PID file path (default: {DEFAULT_PIDFILE}; only used with --fork)",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="log at DEBUG level instead of INFO",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _serve(config: Config, *, fork: bool, pidfile: str) -> int:
    """Run the daemon until a shutdown signal is received."""
    if fork:
        daemon.daemonize(pidfile=pidfile)

    server = make_server(config)
    daemon.install_signal_handlers(server)
    daemon.notify_ready()

    try:
        server.serve_forever()
    finally:
        if fork:
            daemon.remove_pidfile(pidfile)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    args = build_parser().parse_args(argv)

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    daemon.setup_logging(config.options.log_file if args.fork else None, debug=args.debug)
    try:
        return _serve(config, fork=args.fork, pidfile=args.pidfile)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
