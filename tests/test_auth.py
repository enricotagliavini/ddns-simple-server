"""Tests for :mod:`ddns_simple_server.auth` (Phase 2)."""

from __future__ import annotations

import pytest

from ddns_simple_server.auth import (
    Auth,
    BadSignature,
    RateLimited,
    RateLimiter,
    StaleTimestamp,
    UnknownKey,
    compute_signature,
)
from ddns_simple_server.config import Config, Options, UserConfig

# Reference HMAC vector (see also the signed-request spec in the refactor plan §6).
SECRET = "topsecret"
NOW = 1_700_000_000  # pinned so tests don't depend on the real clock
REFERENCE_PARAMS = {
    "api_key": SECRET,
    "timestamp": str(NOW),
    "username": "host1",
    "ipv4": "1.2.3.4",
    "ipv6": "",
}
REFERENCE_SIGNATURE = "fbc1c5055901ac9b307bd14322fb4046e5e8bc06c5f1039be6689ab38fb665ef"


def make_user(**overrides) -> UserConfig:
    kwargs = dict(
        name="host1",
        key="/etc/ddns-simple-server/keys/host1.key",
        api_key=SECRET,
        records=("A",),
        zone=None,
        ttl=None,
    )
    kwargs.update(overrides)
    return UserConfig(**kwargs)


def make_config(options_overrides=None, user=None) -> Config:
    opts = Options(
        listen="127.0.0.1",
        port=8080,
        log_file="/var/log/ddns-simple-server.log",
        zone="ddns.example.com",
        user="ddns",
        group="nobody",
        ttl=60,
        signature_ttl=300,
        rate_limit=0,
    )
    if options_overrides:
        opts = Options(**dict(vars(opts), **options_overrides))
    return Config(options=opts, users={"host1": user or make_user()})


def signed_params(**overrides) -> dict[str, str]:
    params = dict(REFERENCE_PARAMS)
    params.update(overrides)
    return params


# ---------------------------------------------------------------------------
# compute_signature
# ---------------------------------------------------------------------------


def test_compute_signature_matches_reference():
    assert compute_signature(SECRET, REFERENCE_PARAMS) == REFERENCE_SIGNATURE


def test_compute_signature_ignores_api_key():
    params = dict(REFERENCE_PARAMS, api_key="other")
    assert compute_signature(SECRET, params) == REFERENCE_SIGNATURE


def test_compute_signature_depends_on_each_param():
    base = compute_signature(SECRET, REFERENCE_PARAMS)
    assert compute_signature(SECRET, signed_params(ipv4="9.9.9.9")) != base
    assert compute_signature(SECRET, signed_params(username="other")) != base
    assert compute_signature(SECRET, signed_params(timestamp="1700000001")) != base


# ---------------------------------------------------------------------------
# Auth.verify happy path
# ---------------------------------------------------------------------------


def test_verify_ok_returns_user():
    auth = Auth(make_config())
    user = auth.verify(signed_params(), REFERENCE_SIGNATURE, now=NOW)
    assert user.name == "host1"
    assert user.api_key == SECRET


def test_verify_missing_timestamp_param_uses_empty_in_canonical():
    # An absent timestamp is not a valid signature unless the client signed it so.
    auth = Auth(make_config())
    params = {k: v for k, v in REFERENCE_PARAMS.items() if k != "timestamp"}
    bad = compute_signature(SECRET, params)
    with pytest.raises(StaleTimestamp):
        auth.verify(params, bad)


# ---------------------------------------------------------------------------
# Auth.verify failure modes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "params,signature,exc",
    [
        ({}, REFERENCE_SIGNATURE, UnknownKey),  # missing api_key
        ({"api_key": "nope"}, REFERENCE_SIGNATURE, UnknownKey),  # unknown key
    ],
)
def test_verify_unknown_key(params, signature, exc):
    auth = Auth(make_config())
    with pytest.raises(exc, match="unknown api key"):
        auth.verify(params, signature)


def test_verify_bad_signature():
    auth = Auth(make_config())
    with pytest.raises(BadSignature):
        auth.verify(signed_params(), "deadbeef")


def test_verify_tampered_param():
    auth = Auth(make_config())
    # Signature valid for the original params, but ipv4 was changed.
    with pytest.raises(BadSignature):
        auth.verify(signed_params(ipv4="5.6.7.8"), REFERENCE_SIGNATURE)


def test_verify_none_signature():
    auth = Auth(make_config())
    with pytest.raises(BadSignature):
        auth.verify(signed_params(), None)


def test_verify_missing_timestamp():
    auth = Auth(make_config())
    # A client that omits the timestamp sends no 'timestamp' key at all.
    params = {k: v for k, v in REFERENCE_PARAMS.items() if k != "timestamp"}
    with pytest.raises(StaleTimestamp, match="missing or invalid timestamp"):
        auth.verify(params, compute_signature(SECRET, params))


def test_verify_non_integer_timestamp():
    auth = Auth(make_config())
    params = signed_params(timestamp="soon")
    bad = compute_signature(SECRET, params)
    with pytest.raises(StaleTimestamp, match="missing or invalid timestamp"):
        auth.verify(params, bad, now=NOW)


def test_verify_timestamp_inside_window():
    now = 1_700_000_100  # 100s after the signed timestamp (window is 300)
    auth = Auth(make_config())
    user = auth.verify(signed_params(), REFERENCE_SIGNATURE, now=now)
    assert user.name == "host1"


@pytest.mark.parametrize("delta", [301, 10_000])
def test_verify_timestamp_outside_window_forward(delta):
    now = 1_700_000_000 + delta
    auth = Auth(make_config())
    with pytest.raises(StaleTimestamp, match="outside validity window"):
        auth.verify(signed_params(), REFERENCE_SIGNATURE, now=now)


@pytest.mark.parametrize("delta", [301, 10_000])
def test_verify_timestamp_outside_window_past(delta):
    now = 1_700_000_000 - delta
    auth = Auth(make_config())
    with pytest.raises(StaleTimestamp, match="outside validity window"):
        auth.verify(signed_params(), REFERENCE_SIGNATURE, now=now)


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------


def test_rate_limiter_allows_up_to_limit():
    fixed = 1000.0
    rl = RateLimiter(limit=3, window=60, now=lambda: fixed)
    assert rl.allow("1.2.3.4") is True
    assert rl.allow("1.2.3.4") is True
    assert rl.allow("1.2.3.4") is True
    assert rl.allow("1.2.3.4") is False  # 4th within the window is rejected


def test_rate_limiter_keyed_independently():
    rl = RateLimiter(limit=1, window=60, now=lambda: 1000.0)
    assert rl.allow("a") is True
    assert rl.allow("a") is False
    assert rl.allow("b") is True  # separate key


def test_rate_limiter_window_prunes_old_hits():
    clock = {"t": 1000.0}
    rl = RateLimiter(limit=2, window=60, now=lambda: clock["t"])
    assert rl.allow("x") is True
    assert rl.allow("x") is True
    assert rl.allow("x") is False
    clock["t"] = 1000.0 + 61  # advance past the window
    assert rl.allow("x") is True


def test_rate_limiter_requires_positive_limit():
    with pytest.raises(ValueError):
        RateLimiter(limit=0)


def test_auth_rate_limit_enforced_when_enabled():
    now = 1_700_000_000.0
    auth = Auth(make_config({"rate_limit": 2}), now=lambda: now)
    params = signed_params()
    # Two allowed, third request from the same account is rate limited.
    auth.verify(params, REFERENCE_SIGNATURE, now=now)
    auth.verify(params, REFERENCE_SIGNATURE, now=now)
    with pytest.raises(RateLimited, match="rate limit exceeded"):
        auth.verify(params, REFERENCE_SIGNATURE, now=now)


def test_auth_rate_limit_disabled_by_default():
    auth = Auth(make_config())  # rate_limit == 0
    for _ in range(50):
        auth.verify(signed_params(), REFERENCE_SIGNATURE, now=NOW)


def test_auth_rate_limit_is_per_account():
    # Each account has its own bucket: exhausting host1 does not affect host2.
    now = 1_700_000_000.0
    config = make_config({"rate_limit": 1})
    config.users["host2"] = make_user(name="host2", api_key="other-secret")
    auth = Auth(config, now=lambda: now)

    auth.verify(signed_params(), REFERENCE_SIGNATURE, now=now)
    with pytest.raises(RateLimited, match="rate limit exceeded"):
        auth.verify(signed_params(), REFERENCE_SIGNATURE, now=now)

    params2 = signed_params(username="host2", api_key="other-secret")
    user = auth.verify(params2, compute_signature("other-secret", params2), now=now)
    assert user.name == "host2"


def test_lookup_empty_and_unknown():
    auth = Auth(make_config())
    assert auth.lookup(None) is None
    assert auth.lookup("") is None
    assert auth.lookup("unknown") is None
    assert auth.lookup(SECRET).name == "host1"
