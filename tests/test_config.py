"""Tests for :mod:`ddns_simple_server.config` (Phase 1)."""

from __future__ import annotations

import pathlib
import re
import textwrap

import pytest

from ddns_simple_server import config
from ddns_simple_server.config import (
    DEFAULT_RATE_LIMIT,
    DEFAULT_SIGNATURE_TTL,
    DEFAULT_TTL,
    Options,
    UserConfig,
    load_config,
)

# A minimal-but-valid INI: one server-wide section plus a single user.
BASE_INI = """\
[DDNS-OPTIONS]
listen = 127.0.0.1
port = 8080
log_file = /var/log/ddns-simple-server.log
zone = ddns.example.com
user = ddns
group = nobody

[host1]
key = /etc/ddns-simple-server/keys/host1.key
api_key = topsecret
records = A
"""


def _write(tmp_path, text: str) -> str:
    """Write ``text`` to a temp file and return its path."""
    path = tmp_path / "ddns-simple-server.ini"
    path.write_text(textwrap.dedent(text), encoding="utf-8")
    return str(path)


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


def test_valid_minimal_config(tmp_path):
    cfg = load_config(_write(tmp_path, BASE_INI))

    assert isinstance(cfg, config.Config)
    assert isinstance(cfg.options, Options)
    assert cfg.options.listen == "127.0.0.1"
    assert cfg.options.port == 8080
    assert cfg.options.log_file == "/var/log/ddns-simple-server.log"
    assert cfg.options.zone == "ddns.example.com"
    assert cfg.options.user == "ddns"
    assert cfg.options.group == "nobody"


def test_options_defaults(tmp_path):
    cfg = load_config(_write(tmp_path, BASE_INI))
    opts = cfg.options
    assert opts.ttl == DEFAULT_TTL
    assert opts.signature_ttl == DEFAULT_SIGNATURE_TTL
    assert opts.rate_limit == DEFAULT_RATE_LIMIT


def test_single_user_parsed(tmp_path):
    cfg = load_config(_write(tmp_path, BASE_INI))
    assert list(cfg.users) == ["host1"]
    user = cfg.users["host1"]
    assert isinstance(user, UserConfig)
    assert user.name == "host1"
    assert user.key == "/etc/ddns-simple-server/keys/host1.key"
    assert user.api_key == "topsecret"
    assert user.records == ("A",)
    assert user.zone is None
    assert user.ttl == DEFAULT_TTL


def test_all_user_options(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key = topsecret
        records = A AAAA TXT
        ttl = 30
        zone = other.example.com
        """
    )
    cfg = load_config(_write(tmp_path, ini))
    user = cfg.users["host1"]
    assert user.records == ("A", "AAAA", "TXT")
    assert user.ttl == 30
    assert user.zone == "other.example.com"


def test_per_user_ttl_uses_global_when_absent(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody
        ttl = 42

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key = topsecret
        records = A
        """
    )
    cfg = load_config(_write(tmp_path, ini))
    # No per-user ttl -> inherits the global 42.
    assert cfg.options.ttl == 42
    assert cfg.users["host1"].ttl == 42


def test_effective_zone_and_ttl_helpers(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody
        ttl = 60

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key = topsecret
        records = A
        zone = override.example.com
        ttl = 15
        """
    )
    cfg = load_config(_write(tmp_path, ini))
    user = cfg.users["host1"]
    assert user.effective_zone("ddns.example.com") == "override.example.com"
    assert user.effective_ttl(60) == 15


def test_api_key_from_file(tmp_path):
    secret = tmp_path / "apikey"
    secret.write_text("  file-secret\n", encoding="utf-8")
    ini = textwrap.dedent(
        f"""\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key_file = {secret}
        records = A
        """
    )
    cfg = load_config(_write(tmp_path, ini))
    assert cfg.users["host1"].api_key == "file-secret"


# ---------------------------------------------------------------------------
# records parsing / normalization
# ---------------------------------------------------------------------------


def test_records_default_to_a(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key = topsecret
        """
    )
    cfg = load_config(_write(tmp_path, ini))
    assert cfg.users["host1"].records == ("A",)


def test_records_case_insensitive_and_normalized(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key = topsecret
        records = txt aaaA a
        """
    )
    cfg = load_config(_write(tmp_path, ini))
    assert cfg.users["host1"].records == ("A", "AAAA", "TXT")


# ---------------------------------------------------------------------------
# Error cases
# ---------------------------------------------------------------------------


def test_missing_file(tmp_path):
    with pytest.raises(config.ConfigError, match="cannot read configuration file"):
        load_config(str(tmp_path / "does-not-exist.ini"))


def test_missing_options_section(tmp_path):
    ini = "[host1]\nkey = /k\napi_key = s\nrecords = A\n"
    with pytest.raises(config.ConfigError, match=r"section \[DDNS-OPTIONS\] is missing"):
        load_config(_write(tmp_path, ini))


def test_missing_required_option(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key = topsecret
        records = A
        """
    )
    with pytest.raises(config.ConfigError, match="missing or empty option 'port'"):
        load_config(_write(tmp_path, ini))


def test_blank_required_option_is_missing(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file =
        zone = ddns.example.com
        user = ddns
        group = nobody

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key = topsecret
        records = A
        """
    )
    with pytest.raises(config.ConfigError, match="missing or empty option 'log_file'"):
        load_config(_write(tmp_path, ini))


@pytest.mark.parametrize(
    "bad_port",
    ["0", "65536", "-1", "abc"],
)
def test_bad_port(tmp_path, bad_port):
    ini = textwrap.dedent(
        f"""\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = {bad_port}
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key = topsecret
        records = A
        """
    )
    with pytest.raises(config.ConfigError):
        load_config(_write(tmp_path, ini))


# ---------------------------------------------------------------------------
# listen address validation (IPv4 or IPv6 literal only)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "listen",
    ["127.0.0.1", "0.0.0.0", "::1", "::", "2001:db8::1"],
)
def test_valid_listen_addresses(tmp_path, listen):
    ini = BASE_INI.replace("listen = 127.0.0.1", f"listen = {listen}")
    cfg = load_config(_write(tmp_path, ini))
    assert cfg.options.listen == listen


@pytest.mark.parametrize(
    "bad_listen",
    ["localhost", "nope", "0.0.0.256", "::g"],
)
def test_invalid_listen_rejected(tmp_path, bad_listen):
    ini = BASE_INI.replace("listen = 127.0.0.1", f"listen = {bad_listen}")
    with pytest.raises(
        config.ConfigError, match="must be a valid IPv4 or IPv6 address"
    ):
        load_config(_write(tmp_path, ini))


def test_no_user_sections(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody
        """
    )
    with pytest.raises(config.ConfigError, match="no user sections found"):
        load_config(_write(tmp_path, ini))


def test_user_missing_key(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody

        [host1]
        api_key = topsecret
        records = A
        """
    )
    with pytest.raises(config.ConfigError, match="missing or empty option 'key'"):
        load_config(_write(tmp_path, ini))


def test_user_missing_api_key(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        records = A
        """
    )
    with pytest.raises(
        config.ConfigError, match=r"must set either 'api_key' or 'api_key_file'"
    ):
        load_config(_write(tmp_path, ini))


def test_user_both_api_key_and_file(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key = topsecret
        api_key_file = /etc/ddns-simple-server/keys/host1.apikey
        records = A
        """
    )
    with pytest.raises(
        config.ConfigError, match=r"specify only one of 'api_key' or 'api_key_file'"
    ):
        load_config(_write(tmp_path, ini))


def test_api_key_file_missing(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key_file = /etc/ddns-simple-server/keys/missing.apikey
        records = A
        """
    )
    with pytest.raises(config.ConfigError, match="cannot read api_key_file"):
        load_config(_write(tmp_path, ini))


def test_api_key_file_empty(tmp_path):
    empty = tmp_path / "empty.apikey"
    empty.write_text("   \n", encoding="utf-8")
    ini = textwrap.dedent(
        f"""\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key_file = {empty}
        records = A
        """
    )
    with pytest.raises(config.ConfigError, match="is empty"):
        load_config(_write(tmp_path, ini))


def test_invalid_record_type(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key = topsecret
        records = NS
        """
    )
    with pytest.raises(config.ConfigError, match="invalid record type 'NS'"):
        load_config(_write(tmp_path, ini))


def test_duplicate_record_type(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key = topsecret
        records = A A
        """
    )
    with pytest.raises(config.ConfigError, match="duplicate record type 'A'"):
        load_config(_write(tmp_path, ini))


def test_records_missing_address(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key = topsecret
        records = TXT
        """
    )
    with pytest.raises(
        config.ConfigError, match="must include at least one of A or AAAA"
    ):
        load_config(_write(tmp_path, ini))


def test_negative_ttl(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = 8080
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody
        ttl = -5

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key = topsecret
        records = A
        """
    )
    with pytest.raises(config.ConfigError, match="must not be negative"):
        load_config(_write(tmp_path, ini))


def test_non_integer_port(tmp_path):
    ini = textwrap.dedent(
        """\
        [DDNS-OPTIONS]
        listen = 127.0.0.1
        port = abc
        log_file = /var/log/ddns-simple-server.log
        zone = ddns.example.com
        user = ddns
        group = nobody

        [host1]
        key = /etc/ddns-simple-server/keys/host1.key
        api_key = topsecret
        records = A
        """
    )
    with pytest.raises(config.ConfigError, match="must be an integer"):
        load_config(_write(tmp_path, ini))


# ---------------------------------------------------------------------------
# Module-level constants sanity
# ---------------------------------------------------------------------------


def test_default_constants():
    assert DEFAULT_TTL == 60
    assert DEFAULT_SIGNATURE_TTL == 300
    assert DEFAULT_RATE_LIMIT == 0
    assert config.VALID_RECORD_TYPES == ("A", "AAAA", "TXT")
    assert config.REQUIRED_ADDRESS_RECORDS == ("A", "AAAA")


# ---------------------------------------------------------------------------
# Shipped example config
# ---------------------------------------------------------------------------

EXAMPLE_INI = (
    pathlib.Path(__file__).resolve().parents[1]
    / "etc"
    / "ddns-simple-server"
    / "ddns-simple-server.ini"
)


def test_shipped_example_config_loads(tmp_path):
    """The shipped example must parse cleanly.

    Regression guard: configparser does not strip inline comments, so any
    ``key = value # comment`` in the example would leak the comment into the
    value and make the example fail at startup.
    """
    text = EXAMPLE_INI.read_text(encoding="utf-8")
    # point the example's api_key_file at a real temp file so the load can succeed
    api_key_file = tmp_path / "dnsrecord.apikey"
    api_key_file.write_text("topsecret\n", encoding="utf-8")
    text = re.sub(
        r"^api_key_file = .*$",
        f"api_key_file = {api_key_file}",
        text,
        flags=re.MULTILINE,
    )
    path = tmp_path / "ddns-simple-server.ini"
    path.write_text(text, encoding="utf-8")

    cfg = load_config(str(path))

    assert cfg.options.listen == "::1"
    assert cfg.options.port == 8080
    assert cfg.options.log_file == "/var/log/ddns-simple-server.log"
    assert cfg.options.zone == "ddns.example.com"
    assert cfg.options.user == "ddns"
    assert cfg.options.group == "ddns"
    assert cfg.options.ttl == DEFAULT_TTL
    assert cfg.options.signature_ttl == DEFAULT_SIGNATURE_TTL
    assert cfg.options.rate_limit == DEFAULT_RATE_LIMIT

    user = cfg.users["dnsrecord"]
    assert user.key == "/etc/ddns-simple-server/keys/dnsrecord.key"
    assert user.api_key == "topsecret"
    assert user.records == ("A",)
