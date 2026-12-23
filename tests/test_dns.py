"""Tests for :mod:`ddns_simple_server.dns` (Phase 3)."""

from __future__ import annotations

import logging

import pytest

from ddns_simple_server.dns import (
    DEFAULT_NSUPDATE_SERVER,
    DNSClient,
    DNSUpdateError,
    InvalidIP,
    DDNSUpdate,
    build_nsupdate_input,
    normalize_ipv4,
    normalize_ipv6,
)


def fake_runner(returncode=0, stderr="", calls=None):
    """Return a runner that records its arguments and returns the given code."""
    def _run(input_text, keyfile, timeout):
        if calls is not None:
            calls.append((input_text, keyfile, timeout))
        return returncode, stderr

    return _run


# ---------------------------------------------------------------------------
# IP normalization / validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value,expected",
    [
        ("127.0.0.1", "127.0.0.1"),
        ("1.2.3.4", "1.2.3.4"),
    ],
)
def test_normalize_ipv4_ok(value, expected):
    assert normalize_ipv4(value) == expected


@pytest.mark.parametrize("value", ["", "256.1.1.1", "1.2.3", "abc", "1.2.3.4.5"])
def test_normalize_ipv4_invalid(value):
    with pytest.raises(InvalidIP, match="invalid IPv4 address"):
        normalize_ipv4(value)


def test_normalize_ipv4_wrong_version():
    with pytest.raises(InvalidIP, match="expected IPv4"):
        normalize_ipv4("::1")


@pytest.mark.parametrize(
    "value,expected",
    [
        ("::1", "::1"),
        ("2001:db8::1", "2001:db8::1"),
        ("2001:0DB8::0001", "2001:db8::1"),  # normalized
    ],
)
def test_normalize_ipv6_ok(value, expected):
    assert normalize_ipv6(value) == expected


@pytest.mark.parametrize("value", ["", "gggg::", "12345::", "nope"])
def test_normalize_ipv6_invalid(value):
    with pytest.raises(InvalidIP, match="invalid IPv6 address"):
        normalize_ipv6(value)


def test_normalize_ipv6_wrong_version():
    with pytest.raises(InvalidIP, match="expected IPv6"):
        normalize_ipv6("1.2.3.4")


# ---------------------------------------------------------------------------
# nsupdate input building
# ---------------------------------------------------------------------------


def test_build_input_a_only():
    req = DDNSUpdate(name="dnsrecord", zone="ddns.example.com", ttl=60, ipv4="1.2.3.4")
    out = build_nsupdate_input(req, server="localhost")
    expected = (
        "server localhost\n"
        "zone ddns.example.com\n"
        "update delete dnsrecord.ddns.example.com. A\n"
        "update add dnsrecord.ddns.example.com. 60 A 1.2.3.4\n"
        "send\n"
    )
    assert out == expected


def test_build_input_a_and_aaaa_and_txt():
    req = DDNSUpdate(
        name="dnsrecord",
        zone="ddns.example.com",
        ttl=60,
        ipv4="1.2.3.4",
        ipv6="2001:db8::1",
        records=("A", "AAAA", "TXT"),
        update_txt=True,
        timestamp="2026-12-17 10:00:00+00:00",
    )
    out = build_nsupdate_input(req, server="127.0.0.1")
    expected = (
        "server 127.0.0.1\n"
        "zone ddns.example.com\n"
        "update delete dnsrecord.ddns.example.com. A\n"
        "update add dnsrecord.ddns.example.com. 60 A 1.2.3.4\n"
        "update delete dnsrecord.ddns.example.com. AAAA\n"
        "update add dnsrecord.ddns.example.com. 60 AAAA 2001:db8::1\n"
        "update delete dnsrecord.ddns.example.com. TXT\n"
        'update add dnsrecord.ddns.example.com. 60 TXT "ddns-simple-server updated 2026-12-17 10:00:00+00:00 from 1.2.3.4"\n'
        "send\n"
    )
    assert out == expected


def test_build_input_txt_absent_when_flag_false():
    req = DDNSUpdate(
        name="dnsrecord",
        zone="ddns.example.com",
        ttl=60,
        ipv4="1.2.3.4",
        records=("A", "TXT"),
        update_txt=False,
        timestamp="2026-12-17 10:00:00+00:00",
    )
    out = build_nsupdate_input(req, server="localhost")
    assert "TXT" not in out
    assert out.endswith("send\n")


def test_build_input_txt_falls_back_to_ipv6():
    req = DDNSUpdate(
        name="dnsrecord",
        zone="ddns.example.com",
        ttl=60,
        ipv6="2001:db8::1",
        records=("AAAA", "TXT"),
        update_txt=True,
        timestamp="2026-12-17 10:00:00+00:00",
    )
    out = build_nsupdate_input(req, server="localhost")
    assert 'from 2001:db8::1"' in out


def test_build_input_uses_record_names_only():
    req = DDNSUpdate(
        name="dnsrecord",
        zone="ddns.example.com",
        ttl=60,
        ipv4="1.2.3.4",
        ipv6="2001:db8::1",
        records=("A", "AAAA"),
    )
    out = build_nsupdate_input(req, server="localhost")
    assert "TXT" not in out


# ---------------------------------------------------------------------------
# DNSClient.update happy path + idempotency
# ---------------------------------------------------------------------------


def test_update_runs_nsupdate_and_reports_changed():
    calls: list = []
    client = DNSClient(runner=fake_runner(returncode=0, calls=calls))
    req = DDNSUpdate(name="dnsrecord", zone="ddns.example.com", ttl=60, ipv4="1.2.3.4")
    result = client.update(req, "/keys/ddns.key")

    assert result.changed is True
    assert result.records == ("A", "TXT")
    assert len(calls) == 1
    input_text, keyfile, timeout = calls[0]
    assert keyfile == "/keys/ddns.key"
    assert timeout == 15
    assert "update add dnsrecord.ddns.example.com. 60 A 1.2.3.4" in input_text


def test_update_is_idempotent_for_unchanged_address():
    client = DNSClient(runner=fake_runner(returncode=0))
    req = DDNSUpdate(name="dnsrecord", zone="ddns.example.com", ttl=60, ipv4="1.2.3.4")

    first = client.update(req, "/keys/ddns.key")
    second = client.update(req, "/keys/ddns.key")

    assert first.changed is True
    assert second.changed is False  # value unchanged -> nothing written
    assert second.records == ()


def test_address_change_triggers_txt_rewrite():
    client = DNSClient(runner=fake_runner(returncode=0))
    old = DDNSUpdate(name="dnsrecord", zone="ddns.example.com", ttl=60, ipv4="1.2.3.4")
    new = DDNSUpdate(name="dnsrecord", zone="ddns.example.com", ttl=60, ipv4="5.6.7.8")

    client.update(old, "/keys/ddns.key")
    result = client.update(new, "/keys/ddns.key")

    assert result.changed is True
    assert "A" in result.records
    assert "TXT" in result.records


def test_txt_not_written_without_address_change():
    # If only TXT is requested but no address changes, nothing is written.
    client = DNSClient(runner=fake_runner(returncode=0))
    req = DDNSUpdate(
        name="dnsrecord",
        zone="ddns.example.com",
        ttl=60,
        ipv4="1.2.3.4",
        records=("A", "TXT"),
    )
    first = client.update(req, "/keys/ddns.key")
    second = client.update(req, "/keys/ddns.key")

    assert first.changed is True
    assert second.changed is False


def test_second_identical_update_writes_nothing():
    client = DNSClient(runner=fake_runner(returncode=0))
    req = DDNSUpdate(name="dnsrecord", zone="ddns.example.com", ttl=60, ipv4="1.2.3.4")
    client.update(req, "/keys/ddns.key")
    # A second runner call should NOT happen for the unchanged update.
    calls: list = []
    client2 = DNSClient(runner=fake_runner(returncode=0, calls=calls))
    client2._last = client._last  # share state (same applied values)
    changed = client2.update(req, "/keys/ddns.key")
    assert changed.changed is False
    assert calls == []


def test_fqdn_state_keyed_per_zone():
    client = DNSClient(runner=fake_runner(returncode=0))
    a = DDNSUpdate(name="dnsrecord", zone="a.example.com", ttl=60, ipv4="1.1.1.1")
    b = DDNSUpdate(name="dnsrecord", zone="b.example.com", ttl=60, ipv4="1.1.1.1")
    # Same value, different zones -> both are the first write for their fqdn.
    assert client.update(a, "/k").changed is True
    assert client.update(b, "/k").changed is True


def test_both_addresses_updated_together():
    client = DNSClient(runner=fake_runner(returncode=0))
    req = DDNSUpdate(
        name="dnsrecord",
        zone="ddns.example.com",
        ttl=60,
        ipv4="1.2.3.4",
        ipv6="2001:db8::1",
        records=("A", "AAAA", "TXT"),
    )
    result = client.update(req, "/k")
    assert result.records == ("A", "AAAA", "TXT")


def test_changed_address_updates_tracked_state():
    client = DNSClient(runner=fake_runner(returncode=0))
    req = DDNSUpdate(name="dnsrecord", zone="ddns.example.com", ttl=60, ipv4="1.2.3.4")
    client.update(req, "/k")
    assert client._last["dnsrecord.ddns.example.com"]["A"] == "1.2.3.4"


# ---------------------------------------------------------------------------
# failure paths
# ---------------------------------------------------------------------------


def test_invalid_ip_raises_before_nsupdate():
    calls: list = []
    client = DNSClient(runner=fake_runner(returncode=0, calls=calls))
    req = DDNSUpdate(name="dnsrecord", zone="ddns.example.com", ttl=60, ipv4="not-an-ip")
    with pytest.raises(InvalidIP):
        client.update(req, "/k")
    assert calls == []  # nsupdate never ran


def test_nsupdate_failure_raises_dns_update_error():
    client = DNSClient(runner=fake_runner(returncode=1, stderr="zone not found\n"))
    req = DDNSUpdate(name="dnsrecord", zone="ddns.example.com", ttl=60, ipv4="1.2.3.4")
    with pytest.raises(DNSUpdateError, match="exit 1"):
        client.update(req, "/k")


def test_nsupdate_command_and_input_logged_at_info(caplog):
    caplog.set_level(logging.INFO, logger="ddns_simple_server.dns")
    client = DNSClient(runner=fake_runner(returncode=0))
    req = DDNSUpdate(name="dnsrecord", zone="ddns.example.com", ttl=60, ipv4="1.2.3.4")
    client.update(req, "/keys/ddns.key")

    records = [r for r in caplog.records if r.name == "ddns_simple_server.dns"]
    assert len(records) == 1
    record = records[0]
    assert record.levelno == logging.INFO
    assert "nsupdate -k /keys/ddns.key" in record.getMessage()
    assert "update add dnsrecord.ddns.example.com. 60 A 1.2.3.4" in record.getMessage()


def test_nothing_logged_when_update_skipped(caplog):
    caplog.set_level(logging.INFO, logger="ddns_simple_server.dns")
    client = DNSClient(runner=fake_runner(returncode=0))
    req = DDNSUpdate(name="dnsrecord", zone="ddns.example.com", ttl=60, ipv4="1.2.3.4")
    client.update(req, "/k")
    caplog.clear()
    client.update(req, "/k")  # unchanged -> nsupdate not run, nothing logged

    assert [r for r in caplog.records if r.name == "ddns_simple_server.dns"] == []


def test_nsupdate_failure_logged_at_error(caplog):
    caplog.set_level(logging.INFO, logger="ddns_simple_server.dns")
    client = DNSClient(runner=fake_runner(returncode=1, stderr="zone not found\n"))
    req = DDNSUpdate(name="dnsrecord", zone="ddns.example.com", ttl=60, ipv4="1.2.3.4")
    with pytest.raises(DNSUpdateError):
        client.update(req, "/k")

    errors = [
        r for r in caplog.records
        if r.name == "ddns_simple_server.dns" and r.levelno == logging.ERROR
    ]
    assert len(errors) == 1
    assert "exit 1" in errors[0].getMessage()
    assert "zone not found" in errors[0].getMessage()


def test_default_runner_used_when_none():
    # Sanity: a client without an injected runner still constructs.
    client = DNSClient()
    assert client._server == DEFAULT_NSUPDATE_SERVER


def test_ipv6_normalized_before_being_written():
    calls: list = []
    client = DNSClient(runner=fake_runner(returncode=0, calls=calls))
    req = DDNSUpdate(
        name="dnsrecord",
        zone="ddns.example.com",
        ttl=60,
        ipv6="2001:0DB8::0001",
        records=("AAAA", "TXT"),
    )
    client.update(req, "/k")
    assert "2001:db8::1" in calls[0][0]
    assert "0DB8" not in calls[0][0]
