"""Access-token validation for the gateway, as an OAuth 2.1 resource server.

The MCP authorization section requires an MCP server to accept only tokens
issued *for it* (RFC 8707 audience binding) and to reject every other token.
``JwtVerifier`` checks a JWT access token against the authorization server's
published keys: signature (with an allow-list of algorithms, so ``none`` and
key-confusion tricks are refused), issuer, audience, expiry and not-before. A
token whose audience is any other server is refused even if it is otherwise
valid. Every refusal is written to the decision log with a reason and without
the token.

The SDK's own middleware turns a ``None`` from ``verify_token`` into the
``401`` and ``WWW-Authenticate`` challenge the specification asks for, and
publishes the RFC 9728 protected-resource metadata document.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import httpx2
import jwt
from jwt import PyJWK
from mcp.server.auth.provider import AccessToken, TokenVerifier

from .decisionlog import DecisionLog, DecisionLogError

ALLOWED_ALGORITHMS = ("ES256", "RS256")


class JwksUnavailable(ValueError):
    """The key set could not be fetched, now or very recently."""


class JwksCache:
    """Fetches the authorization server's key set.

    The set is fetched again when it is older than ``ttl`` seconds, whatever key id arrives, so a signing key
    that the authorization server has stopped publishing stops being trusted within ``ttl`` seconds (300 by
    default). A token with an unknown key id also triggers a fetch, at most once every five seconds. If a
    needed fetch fails, the verifier refuses the token: stale keys are not used. A failed fetch is remembered for
    ``FAIL_MEMORY`` seconds, during which tokens that need a fetch are refused at once instead of each waiting out
    the request timeout behind the same lock.
    """

    MIN_REFETCH = 5.0
    FAIL_MEMORY = 5.0

    def __init__(self, jwks_uri: str, ttl: float = 300.0, fetch_timeout: float = 5.0) -> None:
        self._uri = jwks_uri
        self._ttl = ttl
        self._timeout = fetch_timeout
        self._fail_until = float("-inf")
        self._keys: dict[str, PyJWK] = {}
        self._fetched = float("-inf")
        self._lock = asyncio.Lock()

    async def _fetch(self) -> None:
        async with httpx2.AsyncClient(timeout=self._timeout) as http:
            r = await http.get(self._uri)
        r.raise_for_status()
        body = r.json()
        entries = body.get("keys") if isinstance(body, dict) else None
        if not isinstance(entries, list) or not all(isinstance(k, dict) for k in entries):
            raise JwksUnavailable("the key set has the wrong shape")  # a clean refusal, not an exception out of verify_token
        keys: dict[str, PyJWK] = {}
        for k in entries:
            kid = k.get("kid")
            if isinstance(kid, str) and kid:  # a key id that is not text (a list, an object) cannot be looked up: skipped
                keys[kid] = PyJWK(k)
        self._keys = keys
        self._fetched = time.monotonic()

    async def key(self, kid: str) -> PyJWK | None:
        async with self._lock:
            age = time.monotonic() - self._fetched
            if age > self._ttl or (kid not in self._keys and age > self.MIN_REFETCH):
                if time.monotonic() < self._fail_until:
                    raise JwksUnavailable("the key set could not be fetched a moment ago")
                try:
                    await self._fetch()
                except Exception:
                    self._fail_until = time.monotonic() + self.FAIL_MEMORY
                    raise
            return self._keys.get(kid)


class JwtVerifier(TokenVerifier):
    def __init__(
        self,
        *,
        issuer: str,
        resource: str,
        jwks: JwksCache,
        log: DecisionLog | None = None,
        leeway: float = 0.0,
    ) -> None:
        """``leeway`` is the clock difference, in seconds, tolerated for ``exp``, ``nbf`` and ``iat``.

        The scope a token must carry is not checked here: the SDK's middleware refuses a token without it (403).
        """
        self._issuer = issuer
        self._resource = resource
        self._jwks = jwks
        self._log = log
        self._leeway = leeway
        self._window_start = float("-inf")
        self._window_count = 0
        self._suppressed = 0

    # A caller with no valid token can cause a log line per request. At most DENY_LINES lines are written per
    # DENY_WINDOW seconds; the number left out is written on the next line that is.
    DENY_LINES = 50
    DENY_WINDOW = 10.0

    def _deny(self, reason: str, claims: dict[str, Any] | None = None) -> None:
        if self._log is None:
            return
        now = time.monotonic()
        if now - self._window_start > self.DENY_WINDOW:
            self._window_start, self._window_count = now, 0
        if self._window_count >= self.DENY_LINES:
            self._suppressed += 1
            return
        self._window_count += 1
        c = claims or {}
        try:
            self._log.append(
                "auth_denied", reason=reason,
                client=str(c.get("client_id") or c.get("azp") or "") or None,
                presented_audience=_aud_for_log(c.get("aud")),
                suppressed_before=self._suppressed or None,
            )
            self._suppressed = 0
        except DecisionLogError:
            pass  # the token is refused either way; an unwritable log must not turn a 401 into a 500

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            header = jwt.get_unverified_header(token)
            alg = header.get("alg")
            kid = header.get("kid")
        except jwt.PyJWTError:
            self._deny("malformed_token")
            return None
        if alg not in ALLOWED_ALGORITHMS:
            self._deny("algorithm_not_allowed")
            return None
        if not isinstance(kid, str):
            self._deny("no_key_id")
            return None
        try:
            key = await self._jwks.key(kid)
        except (httpx2.HTTPError, ValueError, OSError, jwt.PyJWTError):
            self._deny("jwks_unavailable")
            return None
        if key is None:
            self._deny("unknown_key")
            return None
        try:
            claims = jwt.decode(
                token, key.key, algorithms=[alg], audience=self._resource, issuer=self._issuer,
                leeway=self._leeway, options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.ExpiredSignatureError:
            self._deny("expired", _unverified(token))
            return None
        except jwt.InvalidAudienceError:
            self._deny("wrong_audience", _unverified(token))
            return None
        except jwt.InvalidIssuerError:
            self._deny("wrong_issuer", _unverified(token))
            return None
        except jwt.InvalidSignatureError:
            self._deny("bad_signature")
            return None
        except jwt.PyJWTError:
            self._deny("invalid_token", _unverified(token))
            return None
        scopes = str(claims.get("scope", "")).split()
        client_id = str(claims.get("client_id") or claims.get("azp") or claims["sub"])
        # The token itself is not kept: AccessToken requires the field, the caller never reads it.
        return AccessToken(
            token="redacted", client_id=client_id, scopes=scopes, expires_at=int(claims["exp"]),
            resource=self._resource, subject=str(claims["sub"]), claims={"iss": claims["iss"]},
        )


def _unverified(token: str) -> dict[str, Any]:
    """Claims for the log only; never used to grant anything."""
    try:
        return dict(jwt.decode(token, options={"verify_signature": False}))
    except jwt.PyJWTError:
        return {}


def _aud_for_log(aud: Any) -> str | None:
    if isinstance(aud, str):
        return aud[:200]
    if isinstance(aud, list):
        return ",".join(str(a) for a in aud)[:200]
    return None
