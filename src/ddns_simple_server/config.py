"""Configuration loading and validation for ddns-simple-server.

The configuration is an INI file (see :file:`etc/ddns-simple-server/ddns-simple-server.ini`).
This module parses it and validates its structure, raising :class:`ConfigError` with a
human-readable message on any problem so the daemon can fail fast at startup.

System-level checks (that ``user``/``group`` exist in the system database, that the TSIG key
file and API-key file are readable) are intentionally *not* performed here; they belong to the
daemon startup flow and would make this module hard to test in isolation.
"""

from __future__ import annotations

import ipaddress
import os
from configparser import ConfigParser
from dataclasses import dataclass

# Section that holds server-wide options. It is never treated as a user.
OPTIONS_SECTION = "DDNS-OPTIONS"

# Default values for optional server-wide options.
DEFAULT_TTL = 60
DEFAULT_SIGNATURE_TTL = 300
DEFAULT_RATE_LIMIT = 0  # 0 == disabled

# Record types this daemon understands.
VALID_RECORD_TYPES = ("A", "AAAA", "TXT")
# A DDNS update must be able to set an address record; TXT-only is not meaningful.
REQUIRED_ADDRESS_RECORDS = ("A", "AAAA")


class ConfigError(Exception):
    """Raised when the configuration file is missing, malformed, or invalid."""


@dataclass(frozen=True)
class UserConfig:
    """Configuration for a single DDNS user (one section in the INI file)."""

    name: str
    key: str  # path to the BIND TSIG key file used by nsupdate
    api_key: str  # resolved secret (inline ``api_key`` or contents of ``api_key_file``)
    records: tuple[str, ...]  # e.g. ("A", "AAAA"); always ordered A, AAAA, TXT
    zone: str | None = None  # per-user zone override; None means use the global zone
    ttl: int | None = None  # per-user record TTL override; None means use the global TTL

    def effective_zone(self, default_zone: str) -> str:
        """Return the zone this user's records live in."""
        return self.zone if self.zone is not None else default_zone

    def effective_ttl(self, default_ttl: int) -> int:
        """Return the record TTL for this user."""
        return self.ttl if self.ttl is not None else default_ttl


@dataclass(frozen=True)
class Options:
    """Server-wide options from the ``[DDNS-OPTIONS]`` section."""

    listen: str
    port: int
    log_file: str
    zone: str
    user: str
    group: str
    ttl: int = DEFAULT_TTL
    signature_ttl: int = DEFAULT_SIGNATURE_TTL
    rate_limit: int = DEFAULT_RATE_LIMIT


@dataclass(frozen=True)
class Config:
    """A fully parsed and validated configuration."""

    options: Options
    users: dict[str, UserConfig]


def load_config(path: str) -> Config:
    """Parse and validate the INI file at ``path``.

    Raises :class:`ConfigError` on any problem.
    """
    parser = ConfigParser()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            parser.read_file(handle)
    except OSError as exc:
        raise ConfigError(f"cannot read configuration file {path!r}: {exc}") from exc

    if not parser.has_section(OPTIONS_SECTION):
        raise ConfigError(f"section [{OPTIONS_SECTION}] is missing in {path!r}")

    options = _parse_options(parser[OPTIONS_SECTION])

    user_sections = [name for name in parser.sections() if name != OPTIONS_SECTION]
    if not user_sections:
        raise ConfigError(
            f"no user sections found in {path!r}; "
            f"add at least one section besides [{OPTIONS_SECTION}]"
        )

    users = {name: _parse_user(name, parser[name], options) for name in user_sections}
    return Config(options=options, users=users)


def _parse_options(section: "ConfigParser._SectionProxy") -> Options:
    return Options(
        listen=_validate_listen(_require(section, "listen", OPTIONS_SECTION), OPTIONS_SECTION),
        port=_validate_port(_require(section, "port", OPTIONS_SECTION), OPTIONS_SECTION),
        log_file=_require(section, "log_file", OPTIONS_SECTION),
        zone=_require(section, "zone", OPTIONS_SECTION),
        user=_require(section, "user", OPTIONS_SECTION),
        group=_require(section, "group", OPTIONS_SECTION),
        ttl=_validate_non_negative_int(
            _get_optional(section, "ttl"), OPTIONS_SECTION, "ttl", DEFAULT_TTL
        ),
        signature_ttl=_validate_non_negative_int(
            _get_optional(section, "signature_ttl"), OPTIONS_SECTION, "signature_ttl", DEFAULT_SIGNATURE_TTL
        ),
        rate_limit=_validate_non_negative_int(
            _get_optional(section, "rate_limit"), OPTIONS_SECTION, "rate_limit", DEFAULT_RATE_LIMIT
        ),
    )


def _parse_user(name: str, section: "ConfigParser._SectionProxy", options: Options) -> UserConfig:
    key = _require(section, "key", name)
    api_key = _resolve_api_key(section, name)
    records = _parse_records(section, name)
    zone = _get_optional(section, "zone")
    ttl_raw = _get_optional(section, "ttl")
    ttl = (
        _parse_int(ttl_raw, name, "ttl")
        if ttl_raw is not None
        else options.ttl
    )
    return UserConfig(name=name, key=key, api_key=api_key, records=records, zone=zone, ttl=ttl)


def _resolve_api_key(section: "ConfigParser._SectionProxy", name: str) -> str:
    inline = (_get_optional(section, "api_key") or "").strip()
    api_key_file = (_get_optional(section, "api_key_file") or "").strip()

    if inline and api_key_file:
        raise ConfigError(
            f"user {name!r}: specify only one of 'api_key' or 'api_key_file'"
        )
    if not inline and not api_key_file:
        raise ConfigError(
            f"user {name!r}: must set either 'api_key' or 'api_key_file'"
        )

    if inline:
        return inline

    try:
        with open(api_key_file, "r", encoding="utf-8") as handle:
            secret = handle.read().strip()
    except OSError as exc:
        raise ConfigError(
            f"user {name!r}: cannot read api_key_file {api_key_file!r}: {exc}"
        ) from exc
    if not secret:
        raise ConfigError(f"user {name!r}: api_key_file {api_key_file!r} is empty")
    return secret


def _parse_records(section: "ConfigParser._SectionProxy", name: str) -> tuple[str, ...]:
    raw = (_get_optional(section, "records") or "A").strip().upper()
    tokens = raw.split()
    if not tokens:
        raise ConfigError(f"user {name!r}: 'records' must list at least one record type")

    seen: set[str] = set()
    for token in tokens:
        if token not in VALID_RECORD_TYPES:
            raise ConfigError(
                f"user {name!r}: invalid record type {token!r} in 'records' "
                f"(allowed: {', '.join(VALID_RECORD_TYPES)})"
            )
        if token in seen:
            raise ConfigError(f"user {name!r}: duplicate record type {token!r} in 'records'")
        seen.add(token)

    if not seen & set(REQUIRED_ADDRESS_RECORDS):
        raise ConfigError(
            f"user {name!r}: 'records' must include at least one of A or AAAA"
        )

    # Normalize to the canonical order A, AAAA, TXT.
    return tuple(record for record in VALID_RECORD_TYPES if record in seen)


def _require(section: "ConfigParser._SectionProxy", option: str, where: str) -> str:
    value = _get_optional(section, option)
    if value is None or not value.strip():
        raise ConfigError(f"missing or empty option {option!r} in [{where}]")
    return value.strip()


def _get_optional(section: "ConfigParser._SectionProxy", option: str) -> str | None:
    """Return the stripped value of ``option`` or ``None`` if unset/blank."""
    value = section.get(option)
    if value is None:
        return None
    stripped = value.strip()
    return stripped if stripped else None


def _parse_int(value: str, where: str, option: str) -> int:
    try:
        return int(value)
    except ValueError as exc:
        raise ConfigError(
            f"option {option!r} in [{where}] must be an integer, got {value!r}"
        ) from exc


def _validate_port(value: str, where: str) -> int:
    port = _parse_int(value, where, "port")
    if not 1 <= port <= 65535:
        raise ConfigError(
            f"option {port!r} in [{where}] is out of range; port must be 1-65535"
        )
    return port


def _validate_listen(value: str, where: str) -> str:
    """Validate that ``listen`` is a literal IPv4 or IPv6 address.

    Hostnames are rejected on purpose: the server picks its socket family from the
    address (IPv4 -> AF_INET, IPv6 -> dual-stack AF_INET6), so the bind address must
    be unambiguous at config-load time.
    """
    try:
        ipaddress.ip_address(value)
    except ValueError as exc:
        raise ConfigError(
            f"option 'listen' in [{where}] must be a valid IPv4 or IPv6 address, "
            f"got {value!r} (e.g. 127.0.0.1, ::1, ::)"
        ) from exc
    return value


def _validate_non_negative_int(
    value: str | None, where: str, option: str, default: int
) -> int:
    if value is None or not value.strip():
        return default
    number = _parse_int(value, where, option)
    if number < 0:
        raise ConfigError(f"option {option!r} in [{where}] must not be negative, got {number}")
    return number
