"""Token validation against the local authorization-server stand-in (localhost only).

No hosted identity provider is involved anywhere in this suite.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from pathlib import Path

import httpx2
import pytest

from mcp_gateway_policy.auth import JwksCache, JwtVerifier
from mcp_gateway_policy.authstub import AuthStub, SigningKey, StubClient
from mcp_gateway_policy.decisionlog import DecisionLog
from mcp_gateway_policy.stack import ThreadedServer, free_port

pytestmark = pytest.mark.anyio

GATEWAY = "http://localhost:9/mcp"
SECRET = secrets.token_urlsafe(18)  # made up per run


@pytest.fixture
def stub() -> Iterator[tuple[AuthStub, str]]:
    port = free_port()
    issuer = f"http://127.0.0.1:{port}"
    s = AuthStub(issuer, {"agent": StubClient(SECRET, (GATEWAY,))})
    srv = ThreadedServer(s.app(), port)
    srv.start()
    yield s, issuer
    srv.stop()


def verifier(stub: AuthStub, issuer: str, tmp_path: Path) -> JwtVerifier:
    return JwtVerifier(issuer=issuer, resource=GATEWAY, jwks=JwksCache(issuer + "/jwks.json"), log=DecisionLog(tmp_path / "log.jsonl"))


async def test_valid_token_is_accepted(stub: tuple[AuthStub, str], tmp_path: Path) -> None:
    s, issuer = stub
    tok = await verifier(s, issuer, tmp_path).verify_token(s.mint("agent", GATEWAY))
    assert tok is not None and tok.client_id == "agent" and tok.resource == GATEWAY and tok.scopes == ["gateway:use"]


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"resource": "http://localhost:10/mcp"}, "wrong_audience"),
        ({"resource": ["http://a.example/mcp", "http://b.example/mcp"]}, "wrong_audience"),
        ({"expires_in": -60}, "expired"),
        ({"issuer": "http://evil.example"}, "wrong_issuer"),
        ({"signer": "rogue"}, "unknown_key"),
        ({"signer": "rogue_same_kid"}, "bad_signature"),
        ({"algorithm": "none"}, "algorithm_not_allowed"),
        ({"drop": ("exp",)}, "invalid_token"),
    ],
)
async def test_bad_tokens_are_refused_and_logged(stub: tuple[AuthStub, str], tmp_path: Path, kwargs: dict, reason: str) -> None:  # type: ignore[type-arg]
    s, issuer = stub
    kw = dict(kwargs)
    signer = kw.pop("signer", None)
    if signer == "rogue":
        kw["signer"] = SigningKey()
    elif signer == "rogue_same_kid":
        k = SigningKey()
        k.kid = s.key.kid
        kw["signer"] = k
    resource = kw.pop("resource", GATEWAY)
    v = verifier(s, issuer, tmp_path)
    assert await v.verify_token(s.mint("agent", resource, **kw)) is None
    last = v._log.entries()[-1]  # type: ignore[union-attr]
    assert last["event"] == "auth_denied" and last["reason"] == reason
    assert "eyJ" not in str(last)  # the token itself is never logged


async def test_list_audience_with_the_gateway_is_accepted(stub: tuple[AuthStub, str], tmp_path: Path) -> None:
    s, issuer = stub
    assert await verifier(s, issuer, tmp_path).verify_token(s.mint("agent", [GATEWAY, "http://other.example/mcp"])) is not None


async def test_garbage_is_refused(stub: tuple[AuthStub, str], tmp_path: Path) -> None:
    s, issuer = stub
    assert await verifier(s, issuer, tmp_path).verify_token("not-a-jwt") is None


async def test_stub_issues_tokens_bound_to_the_requested_resource(stub: tuple[AuthStub, str]) -> None:
    s, issuer = stub
    async with httpx2.AsyncClient() as http:
        ok = await http.post(issuer + "/token", data={"grant_type": "client_credentials", "client_id": "agent", "client_secret": SECRET, "resource": GATEWAY})
        assert ok.status_code == 200
        bad_resource = await http.post(issuer + "/token", data={"grant_type": "client_credentials", "client_id": "agent", "client_secret": SECRET, "resource": "http://other.example/mcp"})
        assert bad_resource.status_code == 400 and bad_resource.json()["error"] == "invalid_target"
        bad_secret = await http.post(issuer + "/token", data={"grant_type": "client_credentials", "client_id": "agent", "client_secret": SECRET + "x", "resource": GATEWAY})
        assert bad_secret.status_code == 401
        meta = (await http.get(issuer + "/.well-known/oauth-authorization-server")).json()
        assert meta["issuer"] == issuer and meta["jwks_uri"].endswith("/jwks.json")
