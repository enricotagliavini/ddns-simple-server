"""Authentication: per-user API-key registry, HMAC-SHA256 verification, rate limiting.

The request body (URL-encoded) carries ``username``, ``ipv4``, ``ipv6`` (any omitted),
``api_key``, ``timestamp`` and ``signature``. The client signs the parameters that affect
the update (see :func:`compute_signature`); ``api_key`` is the identifier, not the secret.

Verification (server side), in order:

1. Look up the user by ``api_key`` (startup builds an ``api_key -> user`` registry).
2. Recompute the HMAC over ``timestamp`` + params and compare with
   :func:`hmac.compare_digest` (constant time).
3. Reject if ``abs(now - timestamp) > signature_ttl`` (anti-replay).
4. Enforce the optional per-account ``rate_limit`` (keyed by the user's record name).

All failures raise an :class:`AuthError`; subclasses carry the HTTP status code the server
should return (``401`` for signature/key/timestamp problems, ``429`` for rate limiting).
"""

from __future__ import annotations

import hashlib
import hmac
import threading
import time
from collections.abc import Mapping

from ddns_simple_server.config import Config, UserConfig

# Rate-limit window, in seconds (requests per IP per minute).
RATE_LIMIT_WINDOW = 60


class AuthError(Exception):
    """Base class for authentication failures.

    ``status_code`` is the HTTP status the server should respond with.
    """

    status_code = 401

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class UnknownKey(AuthError):
    """The ``api_key`` is missing or unknown."""


class BadSignature(AuthError):
    """The signature does not match, or the request was tampered with."""


class StaleTimestamp(AuthError):
    """The ``timestamp`` is missing or outside the validity window."""


class RateLimited(AuthError):
    """The account has exceeded the configured request rate."""

    status_code = 429


def compute_signature(secret: str, params: Mapping[str, str]) -> str:
    """Return the expected HMAC-SHA256 hex digest for ``params`` under ``secret``.

    The canonical string is::

        <timestamp>
        username=<username>
        ipv4=<ipv4 or ''>
        ipv6=<ipv6 or ''>

    ``api_key`` is deliberately excluded: it is the identifier, not the signed payload.
    """
    timestamp = params.get("timestamp", "")
    username = params.get("username", "")
    ipv4 = params.get("ipv4", "")
    ipv6 = params.get("ipv6", "")
    canonical = f"{timestamp}\nusername={username}\nipv4={ipv4}\nipv6={ipv6}"
    return hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()


class RateLimiter:
    """A thread-safe sliding-window per-key request limiter.

    Allows up to ``limit`` hits per ``window`` seconds for each key (typically the
    account name). Entries older than the window are pruned on access. ``now`` is
    injectable for deterministic tests.
    """

    def __init__(self, limit: int, window: int = RATE_LIMIT_WINDOW, *, now=time.time) -> None:
        if limit <= 0:
            raise ValueError("rate limit must be positive")
        self.limit = limit
        self.window = window
        self._now = now
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        """Record and answer whether a request from ``key`` is within the limit.

        Returns ``True`` and records the hit when allowed; returns ``False`` without
        recording when the limit is already reached.
        """
        now = self._now()
        cutoff = now - self.window
        with self._lock:
            hits = self._hits.setdefault(key, [])
            hits[:] = [t for t in hits if t >= cutoff]
            if len(hits) >= self.limit:
                return False
            hits.append(now)
            return True


class Auth:
    """Builds the ``api_key -> user`` registry and verifies signed requests."""

    def __init__(self, config: Config, *, now=time.time) -> None:
        self._now = now
        self._signature_ttl = config.options.signature_ttl

        # Duplicate api_keys are impossible (config validation rejects them) but guard
        # anyway so the registry is deterministic.
        self._users_by_key: dict[str, UserConfig] = {}
        for user in config.users.values():
            self._users_by_key[user.api_key] = user

        # ``rate_limit == 0`` means disabled; only build a limiter when enabled.
        self._rate_limiter: RateLimiter | None = None
        if config.options.rate_limit > 0:
            self._rate_limiter = RateLimiter(
                config.options.rate_limit, now=now
            )

    def lookup(self, api_key: str | None) -> UserConfig | None:
        """Return the user for ``api_key``, or ``None`` if unknown/empty."""
        if not api_key:
            return None
        return self._users_by_key.get(api_key)

    def verify(
        self,
        params: Mapping[str, str],
        signature: str | None,
        *,
        now: float | None = None,
    ) -> UserConfig:
        """Verify a signed request and return the authenticated user.

        Rate limiting (when enabled) is keyed by the authenticated account
        (``user.name``). Client IP would be evadable via forwarding-header
        spoofing and adds nothing: authenticated clients can set ``ipv4``
        explicitly anyway.

        Raises :class:`AuthError` (with the appropriate ``status_code``) on any failure.
        """
        if now is None:
            now = self._now()

        api_key = params.get("api_key")
        user = self.lookup(api_key)
        if user is None:
            raise UnknownKey("unknown api key")

        expected = compute_signature(user.api_key, params)
        if not hmac.compare_digest(expected, signature or ""):
            raise BadSignature("invalid signature")

        timestamp_raw = params.get("timestamp")
        try:
            timestamp = int(timestamp_raw)
        except (TypeError, ValueError):
            raise StaleTimestamp("missing or invalid timestamp")
        if abs(now - timestamp) > self._signature_ttl:
            raise StaleTimestamp(
                f"timestamp outside validity window ({self._signature_ttl}s)"
            )

        if self._rate_limiter is not None and not self._rate_limiter.allow(user.name):
            raise RateLimited("rate limit exceeded")

        return user
