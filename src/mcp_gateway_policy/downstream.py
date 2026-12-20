"""Connections from the gateway to the downstream MCP servers.

The gateway is an MCP *client* here, built on the SDK's ``Client``. It never
forwards the token a caller presented to the gateway: a token is good for one
audience, and passing it on would let any downstream server replay it (the
"token passthrough" the authorization section forbids). If a downstream server
needs a token the gateway gets its own, from the authorization server, with the
downstream server's URL as the RFC 8707 ``resource``.

The SDK ``Client`` is an async context manager that owns a task group, so one
long-lived task enters it and holds it open; request handlers only borrow the
client object. After a transport failure the holder task reconnects.
"""

from __future__ import annotations

import asyncio
import os
import time
from contextlib import AsyncExitStack
from typing import Any, Protocol

import httpx2
from mcp import Client
from mcp import types as t
from mcp.client.streamable_http import streamable_http_client

from .policy import ServerRef


class DownstreamError(RuntimeError):
    """A downstream server could not be reached or answered with a protocol error."""


class Downstream(Protocol):
    name: str

    async def list_tools(self) -> list[t.Tool]: ...

    async def call_tool(self, name: str, arguments: dict[str, Any], *, retry: bool = True) -> t.CallToolResult: ...

    async def aclose(self) -> None: ...


class ClientCredentialsToken:
    """OAuth client-credentials token for one resource, cached until shortly before expiry."""

    def __init__(self, token_endpoint: str, client_id: str, secret: str, resource: str, scope: str | None) -> None:
        self._endpoint = token_endpoint
        self._client_id = client_id
        self._secret = secret
        self._resource = resource
        self._scope = scope
        self._token: str | None = None
        self._expires = 0.0
        self._lock = asyncio.Lock()

    async def get(self) -> str:
        async with self._lock:
            if self._token is None or time.monotonic() >= self._expires - 10:
                data = {
                    "grant_type": "client_credentials",
                    "client_id": self._client_id,
                    "client_secret": self._secret,
                    "resource": self._resource,
                }
                if self._scope:
                    data["scope"] = self._scope
                async with httpx2.AsyncClient(timeout=10) as http:
                    r = await http.post(self._endpoint, data=data)
                if r.status_code != 200:
                    raise DownstreamError(f"token endpoint answered {r.status_code}")
                body = r.json()
                self._token = str(body["access_token"])
                self._expires = time.monotonic() + float(body.get("expires_in", 60))
            return self._token


class McpDownstream:
    """One downstream server behind a persistent SDK ``Client``; reconnects after a failure."""

    def __init__(self, ref: ServerRef, token: ClientCredentialsToken | None = None, target: Any = None) -> None:
        self.name = ref.name
        self._ref = ref
        self._token = token
        self._target = target  # a Server object for in-process use (tests); otherwise the URL
        self._client: Client | None = None
        self._ready = asyncio.Event()
        self._reset = asyncio.Event()
        self._stop = asyncio.Event()
        self._holder: asyncio.Task[None] | None = None
        self._last_error = "not connected"

    @classmethod
    def from_ref(cls, ref: ServerRef) -> McpDownstream:
        token = None
        if ref.token_endpoint and ref.client_id:
            secret = os.environ.get(ref.credential_env or "")
            if not secret:
                raise DownstreamError(f"environment variable {ref.credential_env!r} for server {ref.name!r} is not set")
            token = ClientCredentialsToken(ref.token_endpoint, ref.client_id, secret, ref.audience, ref.scope)
        return cls(ref, token)

    async def _open(self, stack: AsyncExitStack) -> Client:
        if self._target is not None:
            return await stack.enter_async_context(Client(self._target))
        hooks: list[Any] = []
        if self._token is not None:
            token = self._token

            async def add_auth(request: httpx2.Request) -> None:
                request.headers["Authorization"] = f"Bearer {await token.get()}"

            hooks.append(add_auth)
        http = await stack.enter_async_context(
            httpx2.AsyncClient(timeout=httpx2.Timeout(30.0, read=60.0), event_hooks={"request": hooks})
        )
        transport = streamable_http_client(self._ref.url, http_client=http, max_sse_event_size=16 * 1024 * 1024)
        return await stack.enter_async_context(Client(transport, cache=None))

    async def _hold(self) -> None:
        while not self._stop.is_set():
            self._reset.clear()
            try:
                async with AsyncExitStack() as stack:
                    self._client = await self._open(stack)
                    self._ready.set()
                    waiters = [asyncio.ensure_future(self._stop.wait()), asyncio.ensure_future(self._reset.wait())]
                    await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
                    for w in waiters:
                        w.cancel()
            except Exception as exc:  # connection failed or closed badly: record, then retry
                self._last_error = type(exc).__name__
            finally:
                self._client = None
                self._ready.clear()
            if not self._stop.is_set() and not self._reset.is_set():
                self._ready.set()  # let a waiting caller see the failure instead of hanging
                await asyncio.sleep(0.25)
                self._ready.clear()

    async def _get(self) -> Client:
        if self._holder is None:
            self._holder = asyncio.create_task(self._hold())
        try:
            await asyncio.wait_for(self._ready.wait(), timeout=15)
        except TimeoutError:
            raise DownstreamError(f"{self.name}: connect timed out") from None
        if self._client is None:
            raise DownstreamError(f"{self.name}: {self._last_error}")
        return self._client

    async def _run(self, op: Any, attempts: int = 2) -> Any:
        last: Exception | None = None
        for _ in range(attempts):
            try:
                client = await self._get()
                return await op(client)
            except DownstreamError as exc:
                last = exc
            except (httpx2.HTTPError, OSError, RuntimeError, EOFError) as exc:
                last = exc
                self._reset.set()
                await asyncio.sleep(0.05)
        raise DownstreamError(f"{self.name}: {type(last).__name__}") from last

    async def list_tools(self) -> list[t.Tool]:
        async def op(client: Client) -> list[t.Tool]:
            tools: list[t.Tool] = []
            cursor: str | None = None
            for _ in range(20):
                page = await client.list_tools(cursor=cursor, cache_mode="refresh")
                tools.extend(page.tools)
                cursor = page.next_cursor
                if not cursor:
                    break
            return tools

        return await self._run(op)  # type: ignore[no-any-return]

    async def call_tool(self, name: str, arguments: dict[str, Any], *, retry: bool = True) -> t.CallToolResult:
        async def op(client: Client) -> t.CallToolResult:
            return await client.call_tool(name, arguments)

        # A write must not be sent twice because an answer was lost, so only reads retry.
        return await self._run(op, attempts=2 if retry else 1)  # type: ignore[no-any-return]

    async def aclose(self) -> None:
        self._stop.set()
        self._reset.set()
        if self._holder is not None:
            try:
                await asyncio.wait_for(self._holder, timeout=10)
            except (TimeoutError, asyncio.CancelledError, Exception):
                self._holder.cancel()
            self._holder = None
