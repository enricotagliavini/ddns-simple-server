"""Command-line entry point for ddns-simple-server.

Usage:

    ddns-simple-server [--config PATH]
    ddns-simple-server --version

Running with no subcommand starts the daemon (foreground by default).
"""

import sys

from ddns_simple_server import __version__

DEFAULT_CONFIG = "/etc/ddns-simple-server/ddns-simple-server.ini"


def build_parser():
    """Build the top-level argument parser."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="ddns-simple-server",
        description="Simple Dynamic DNS daemon that updates BIND named records.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--config",
        default=DEFAULT_CONFIG,
        metavar="PATH",
        help=f"path to the configuration file (default: {DEFAULT_CONFIG})",
    )
    return parser


def main(argv=None):
    """Parse arguments and dispatch. Returns a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    # Lazy import so the CLI scaffolding works before daemon.py exists.
    try:
        from ddns_simple_server.daemon import run_daemon
    except ModuleNotFoundError:
        print(
            "ddns-simple-server: daemon runner not implemented yet (scaffold).",
            file=sys.stderr,
        )
        return 2

    return run_daemon(args.config)


if __name__ == "__main__":
    raise SystemExit(main())
