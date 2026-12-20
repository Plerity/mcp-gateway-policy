"""Start and stop the pieces of a local stack: authorization stub, three demo servers, the gateway.

Used by the demo, the evaluation and the integration tests. The authorization
stub runs in this process (so a test can mint tokens with its key); the demo
servers and the gateway run as child processes on free localhost ports and are
terminated when the stack closes.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import uvicorn

from .authstub import AuthStub, StubClient

DOWNSTREAM_CRED_ENV = "MCP_GW_DOWNSTREAM_CRED"
SERVERS = ("crm", "files", "deploy")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(port: int, timeout: float = 25.0, proc: subprocess.Popen[bytes] | None = None) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"process exited early with code {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"port {port} did not open")


class ThreadedServer:
    """A uvicorn server on its own thread and event loop."""

    def __init__(self, app: Any, port: int) -> None:
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def start(self) -> None:
        self.thread.start()
        deadline = time.time() + 15
        while not self.server.started and time.time() < deadline:
            time.sleep(0.05)

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)


@dataclass
class Stack:
    root: Path
    policy_text: str  # YAML with the placeholders {ISSUER} {GATEWAY} {CRM} {FILES} {DEPLOY}
    extra_dir: Path | None = None
    seed: int = 7
    extra_env: dict[str, str] = field(default_factory=dict)
    gateway_args: list[str] = field(default_factory=list)

    stub: AuthStub = field(init=False)
    ports: dict[str, int] = field(init=False, default_factory=dict)
    procs: dict[str, subprocess.Popen[bytes]] = field(init=False, default_factory=dict)
    stub_server: ThreadedServer = field(init=False)
    downstream_secret: str = field(init=False, default="")
    clients: dict[str, StubClient] = field(init=False, default_factory=dict)

    # ---- addresses ----
    @property
    def issuer(self) -> str:
        return f"http://127.0.0.1:{self.ports['issuer']}"

    def url(self, name: str) -> str:
        return f"http://127.0.0.1:{self.ports[name]}/mcp"

    @property
    def gateway_url(self) -> str:
        return self.url("gateway")

    @property
    def state_dir(self) -> Path:
        return self.root / "gateway_state"

    def server_dir(self, name: str) -> Path:
        return self.root / f"state_{name}"

    # ---- lifecycle ----
    def start(self) -> Stack:
        import secrets

        self.root.mkdir(parents=True, exist_ok=True)
        for name in ("issuer", "gateway", *SERVERS):
            self.ports[name] = free_port()
        self.downstream_secret = secrets.token_urlsafe(24)
        self.clients["gateway-svc"] = StubClient(
            secret=self.downstream_secret, resources=tuple(self.url(n) for n in SERVERS), scopes=("downstream:use",)
        )
        self.stub = AuthStub(self.issuer, self.clients)
        self.stub_server = ThreadedServer(self.stub.app(), self.ports["issuer"])
        self.stub_server.start()
        subs = {
            "ISSUER": self.issuer, "GATEWAY": self.gateway_url,
            "CRM": self.url("crm"), "FILES": self.url("files"), "DEPLOY": self.url("deploy"),
        }
        text = self.policy_text
        for k, v in subs.items():
            text = text.replace("{" + k + "}", v)
        self.policy_path = self.root / "policy.yaml"
        self.policy_path.write_text(text, encoding="utf-8")
        for name in SERVERS:
            cmd = [
                sys.executable, "-m", "mcp_gateway_policy.cli", "demo-server", name,
                "--port", str(self.ports[name]), "--state-dir", str(self.server_dir(name)),
                "--issuer", self.issuer, "--url", self.url(name), "--seed", str(self.seed),
            ]
            if name == "files" and self.extra_dir is not None:
                cmd += ["--extra-dir", str(self.extra_dir)]
            self._spawn(name, cmd)
        for name in SERVERS:
            wait_port(self.ports[name], proc=self.procs[name])
        return self

    def start_gateway(self, pin_approver: str | None = "setup") -> None:
        if pin_approver:
            self.run_cli(["pin", "--policy", str(self.policy_path), "--state-dir", str(self.state_dir), "--approve-by", pin_approver])
        cmd = [
            sys.executable, "-m", "mcp_gateway_policy.cli", "serve", "--policy", str(self.policy_path),
            "--state-dir", str(self.state_dir), "--port", str(self.ports["gateway"]), *self.gateway_args,
        ]
        self._spawn("gateway", cmd)
        wait_port(self.ports["gateway"], proc=self.procs["gateway"])

    def run_cli(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        env = self._env()
        r = subprocess.run([sys.executable, "-m", "mcp_gateway_policy.cli", *args], env=env, capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise RuntimeError(f"cli {args[0]} failed ({r.returncode}): {r.stderr[-500:]}")
        return r

    def _env(self) -> dict[str, str]:
        env = dict(os.environ)
        env[DOWNSTREAM_CRED_ENV] = self.downstream_secret
        env.update(self.extra_env)
        return env

    def _spawn(self, name: str, cmd: list[str]) -> None:
        log = (self.root / f"{name}.log").open("wb")
        self.procs[name] = subprocess.Popen(
            cmd, env=self._env(), stdout=log, stderr=subprocess.STDOUT, start_new_session=True, preexec_fn=_die_with_parent
        )

    def stop_gateway(self) -> None:
        p = self.procs.pop("gateway", None)
        if p is not None:
            _terminate(p)

    def stop(self) -> None:
        for p in list(self.procs.values()):
            _terminate(p)
        self.procs.clear()
        if getattr(self, "stub_server", None) is not None:
            self.stub_server.stop()

    def __enter__(self) -> Stack:
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    # ---- ground truth ----
    def ledger(self, server: str) -> list[dict[str, Any]]:
        p = self.server_dir(server) / "ledger.jsonl"
        if not p.exists():
            return []
        return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]

    def set_control(self, server: str, control: dict[str, Any]) -> None:
        (self.server_dir(server) / "control.json").write_text(json.dumps(control), encoding="utf-8")

    def token(self, client_id: str, **kw: Any) -> str:
        return self.stub.mint(client_id, kw.pop("resource", self.gateway_url), **kw)


def _die_with_parent() -> None:
    """Linux: ask the kernel to send SIGTERM to this child when its parent dies, so a killed run leaves no servers behind."""
    try:
        import ctypes
        import signal

        ctypes.CDLL("libc.so.6", use_errno=True).prctl(1, signal.SIGTERM)  # PR_SET_PDEATHSIG
    except (OSError, AttributeError):
        pass


def _terminate(p: subprocess.Popen[bytes]) -> None:
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=8)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=5)


