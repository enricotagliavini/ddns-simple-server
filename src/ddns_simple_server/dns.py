"""DNS update via ``nsupdate`` (Phase 3).

Builds ``nsupdate`` input for A/AAAA/TXT records, validates and normalizes the IP
addresses, and executes ``nsupdate`` with a per-user TSIG key. Updates are idempotent:
address records whose value is unchanged are skipped, and the TXT "last changed" record
is only rewritten when an address actually changes.

The subprocess call is injectable so tests can run without ``nsupdate`` or network access.
"""

from __future__ import annotations

import ipaddress
import logging
import subprocess
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Callable

logger = logging.getLogger("ddns_simple_server.dns")

# Default nsupdate target. The legacy daemon always used 'localhost'; keep that default.
DEFAULT_NSUPDATE_SERVER = "localhost"
NSUPDATE_TIMEOUT = 15  # seconds

Runner = Callable[[str, str, int], tuple[int, str]]
"""Return the nsupdate return code and its decoded stderr."""


class DNSUpdateError(Exception):
    """Raised when a DNS update cannot be performed successfully."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class InvalidIP(DNSUpdateError):
    """The provided IPv4/IPv6 address is malformed or of the wrong version."""


def normalize_ipv4(value: str) -> str:
    """Return the canonical form of ``value`` as an IPv4 address.

    Raises :class:`InvalidIP` if it is not a valid IPv4 address.
    """
    try:
        addr = ipaddress.ip_address(value)
    except ValueError as exc:
        raise InvalidIP(f"invalid IPv4 address: {value!r}") from exc
    if addr.version != 4:
        raise InvalidIP(f"expected IPv4 address, got {value!r}")
    return str(addr)


def normalize_ipv6(value: str) -> str:
    """Return the canonical form of ``value`` as an IPv6 address.

    Raises :class:`InvalidIP` if it is not a valid IPv6 address.
    """
    try:
        addr = ipaddress.ip_address(value)
    except ValueError as exc:
        raise InvalidIP(f"invalid IPv6 address: {value!r}") from exc
    if addr.version != 6:
        raise InvalidIP(f"expected IPv6 address, got {value!r}")
    return str(addr)


@dataclass(frozen=True)
class DDNSUpdate:
    """A resolved request to update the records for a single user."""

    name: str  # record name (the INI section name)
    zone: str  # zone the record lives in
    ttl: int  # record TTL in seconds
    ipv4: str | None = None
    ipv6: str | None = None
    records: tuple[str, ...] = ("A",)  # record types to manage (A/AAAA/TXT)
    update_txt: bool = True  # whether to rewrite the TXT "last changed" record
    timestamp: str = ""  # ISO timestamp used in the TXT content


@dataclass(frozen=True)
class UpdateResult:
    """Outcome of a DNS update."""

    changed: bool  # whether nsupdate was run
    records: tuple[str, ...]  # record types that were written


def build_nsupdate_input(update: DDNSUpdate, *, server: str) -> str:
    """Build the ``nsupdate`` stdin text for ``update``.

    Only the record types in ``update.records`` that have a value (or that are TXT with
    ``update_txt``) are emitted. The output ends with a trailing ``send`` line.

    Record names are fully qualified (``<name>.<zone>.``): nsupdate does not append the
    zone to relative names in update commands, so a bare name would be rejected by named
    with NOTZONE.
    """
    lines = [f"server {server}", f"zone {update.zone}"]
    name = f"{update.name}.{update.zone}."
    for record_type in update.records:
        if record_type == "A" and update.ipv4:
            lines.append(f"update delete {name} A")
            lines.append(f"update add {name} {update.ttl} A {update.ipv4}")
        elif record_type == "AAAA" and update.ipv6:
            lines.append(f"update delete {name} AAAA")
            lines.append(f"update add {name} {update.ttl} AAAA {update.ipv6}")
        elif record_type == "TXT" and update.update_txt:
            ip = update.ipv4 or update.ipv6
            lines.append(f"update delete {name} TXT")
            lines.append(
                f'update add {name} {update.ttl} TXT '
                f'"ddns-simple-server updated {update.timestamp} from {ip}"'
            )
    lines.append("send")
    return "\n".join(lines) + "\n"


def _run_nsupdate(input_text: str, keyfile: str, timeout: int) -> tuple[int, str]:
    """Execute nsupdate and return (returncode, decoded stderr)."""
    proc = subprocess.run(
        ["nsupdate", "-k", keyfile],
        input=input_text.encode("utf-8"),
        capture_output=True,
        timeout=timeout,
    )
    stderr = proc.stderr.decode("utf-8", "replace")
    return proc.returncode, stderr


class DNSClient:
    """Runs nsupdate for a set of users, tracking the last applied address per record."""

    def __init__(
        self,
        *,
        server: str = DEFAULT_NSUPDATE_SERVER,
        timeout: int = NSUPDATE_TIMEOUT,
        runner: Runner | None = None,
    ) -> None:
        self._server = server
        self._timeout = timeout
        self._runner: Runner = runner or _run_nsupdate
        # fqdn -> {record_type: last-applied-value}
        self._last: dict[str, dict[str, str]] = {}

    def update(self, update: DDNSUpdate, keyfile: str) -> UpdateResult:
        """Apply ``update`` via nsupdate, returning whether anything changed.

        Address records whose value is unchanged are skipped, and TXT is only rewritten
        when an address actually changed. Raises :class:`InvalidIP` for malformed input and
        :class:`DNSUpdateError` if nsupdate fails.
        """
        if update.ipv4 is not None:
            update = replace(update, ipv4=normalize_ipv4(update.ipv4))
        if update.ipv6 is not None:
            update = replace(update, ipv6=normalize_ipv6(update.ipv6))

        fqdn = f"{update.name}.{update.zone}"
        last = self._last.setdefault(fqdn, {})

        to_update: list[str] = []
        address_changed = False
        for record_type in update.records:
            if record_type not in ("A", "AAAA"):
                continue
            new_value = update.ipv4 if record_type == "A" else update.ipv6
            if new_value is None or last.get(record_type) == new_value:
                continue
            to_update.append(record_type)
            address_changed = True

        # Only rewrite TXT when an address actually changed.
        records_to_write = to_update + (["TXT"] if address_changed else [])
        if not records_to_write:
            return UpdateResult(changed=False, records=())

        write = replace(update, update_txt=address_changed, records=tuple(records_to_write))
        input_text = build_nsupdate_input(write, server=self._server)

        # Always log the exact command and input: essential for troubleshooting.
        logger.info(
            "running nsupdate -k %s with input:\n%s",
            keyfile,
            input_text.rstrip("\n"),
        )

        returncode, stderr = self._runner(input_text, keyfile, self._timeout)
        if returncode != 0:
            logger.error("nsupdate failed (exit %d): %s", returncode, stderr.strip())
            raise DNSUpdateError(
                f"nsupdate failed (exit {returncode}): {stderr.strip()}"
            )

        # Record the newly applied values so repeated updates are idempotent.
        for record_type in to_update:
            last[record_type] = update.ipv4 if record_type == "A" else update.ipv6
        return UpdateResult(changed=True, records=tuple(records_to_write))
