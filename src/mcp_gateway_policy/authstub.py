"""A small local OAuth authorization server, for tests, the corpus and the demo.

It is a stand-in, not an identity provider. It publishes RFC 8414 metadata and a
JWKS, and issues JWT access tokens through the client-credentials grant, with
the RFC 8707 ``resource`` parameter becoming the token's ``aud``. It has no
user login, no authorization-code flow, no refresh tokens, no revocation and no
persistence. No hosted identity provider was used anywhere in this project.

``mint`` signs arbitrary claims with the stub's key, or with a different key
(``signer=other_key``), so tests can produce expired tokens, wrong audiences,
wrong issuers and forged signatures.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route


@dataclass
class StubClient:
    secret: str
    resources: tuple[str, ...]
    scopes: tuple[str, ...] = ("gateway:use",)


class SigningKey:
    def __init__(self) -> None:
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.kid = "stub-" + secrets.token_hex(4)

    def jwk(self) -> dict[str, Any]:
        d: dict[str, Any] = ECAlgorithm.to_jwk(self.private.public_key(), as_dict=True)  # type: ignore[assignment]
        d.update({"kid": self.kid, "use": "sig", "alg": "ES256"})
        return d


class AuthStub:
    def __init__(self, issuer: str, clients: dict[str, StubClient], *, ttl: int = 300) -> None:
        self.issuer = issuer.rstrip("/")
        self.clients = clients
        self.ttl = ttl
        self.key = SigningKey()

    # ---- token minting -------------------------------------------------

    def mint(
        self,
        client_id: str,
        resource: str | list[str],
        *,
        scope: str = "gateway:use",
        expires_in: int | None = None,
        issuer: str | None = None,
        signer: SigningKey | None = None,
        algorithm: str = "ES256",
        extra: dict[str, Any] | None = None,
        drop: tuple[str, ...] = (),
    ) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": issuer or self.issuer,
            "sub": client_id,
            "client_id": client_id,
            "aud": resource,
            "scope": scope,
            "iat": now,
            "exp": now + (self.ttl if expires_in is None else expires_in),
            "jti": secrets.token_hex(8),
        }
        claims.update(extra or {})
        for k in drop:
            claims.pop(k, None)
        key = signer or self.key
        if algorithm == "none":
            return jwt.encode(claims, key=None, algorithm="none", headers={"kid": key.kid})
        return jwt.encode(claims, key.private, algorithm=algorithm, headers={"kid": key.kid})

    # ---- HTTP ----------------------------------------------------------

    def app(self) -> Starlette:
        async def metadata(request: Request) -> JSONResponse:
            return JSONResponse(
                {
                    "issuer": self.issuer,
                    "token_endpoint": self.issuer + "/token",
                    "jwks_uri": self.issuer + "/jwks.json",
                    "grant_types_supported": ["client_credentials"],
                    "token_endpoint_auth_methods_supported": ["client_secret_post"],
                    "response_types_supported": [],
                }
            )

        async def jwks(request: Request) -> JSONResponse:
            return JSONResponse({"keys": [self.key.jwk()]})

        async def token(request: Request) -> JSONResponse:
            form = await request.form()
            if form.get("grant_type") != "client_credentials":
                return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)
            c = self.clients.get(str(form.get("client_id", "")))
            if c is None or not secrets.compare_digest(str(form.get("client_secret", "")), c.secret):
                return JSONResponse({"error": "invalid_client"}, status_code=401)
            resource = str(form.get("resource", ""))
            if resource not in c.resources:
                return JSONResponse({"error": "invalid_target", "error_description": "resource not allowed"}, status_code=400)
            want = str(form.get("scope", "") or " ".join(c.scopes)).split()
            if not set(want) <= set(c.scopes):
                return JSONResponse({"error": "invalid_scope"}, status_code=400)
            tok = self.mint(str(form["client_id"]), resource, scope=" ".join(want))
            return JSONResponse({"access_token": tok, "token_type": "Bearer", "expires_in": self.ttl, "scope": " ".join(want)})

        return Starlette(
            routes=[
                Route("/.well-known/oauth-authorization-server", metadata),
                Route("/jwks.json", jwks),
                Route("/token", token, methods=["POST"]),
            ]
        )
