"""The README's commands work as printed.

Two checks: every ``mcp-gateway-policy`` command line in a README code block parses against the real command line
parser, and the "Running the pieces yourself" block is executed, as printed, in a scratch folder (with free ports
substituted for the printed ones). Everything stays on localhost.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_gateway_policy.cli import build_parser
from mcp_gateway_policy.stack import free_port

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")


def code_blocks() -> list[str]:
    return re.findall(r"```bash\n(.*?)```", README, flags=re.S)


def commands(block: str) -> list[list[str]]:
    joined = block.replace("\\\n", " ")
    out = []
    for line in joined.splitlines():
        line = line.split("#", 1)[0].strip().rstrip("&").strip()
        if not line:
            continue
        try:
            words = shlex.split(line)
        except ValueError:
            continue
        while words and re.fullmatch(r"[A-Z_]+=.*", words[0]):
            words = words[1:]
        if words and words[0] == "mcp-gateway-policy":
            out.append(words[1:])
    return out


def test_every_printed_command_parses() -> None:
    parser = build_parser()
    seen = 0
    for block in code_blocks():
        for argv in commands(block):
            parser.parse_args(argv)  # raises SystemExit on a flag or subcommand that does not exist
            seen += 1
    assert seen >= 9


def test_the_policy_files_the_readme_names_exist() -> None:
    for name in re.findall(r"examples/[\w./-]+\.yaml", README):
        assert (ROOT / name).exists(), name


@pytest.mark.skipif(shutil.which("curl") is None or shutil.which("bash") is None, reason="needs bash and curl")
def test_the_run_the_pieces_block_runs_as_printed(tmp_path: Path) -> None:
    block = README.split("<!-- run-the-pieces -->")[1].split("```bash\n", 1)[1].split("```", 1)[0]
    policy = (ROOT / "examples" / "one_server_policy.yaml").read_text(encoding="utf-8")
    for printed in ("8800", "8801", "8900"):
        free = str(free_port())
        block, policy = block.replace(printed, free), policy.replace(printed, free)
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "one_server_policy.yaml").write_text(policy, encoding="utf-8")
    # Real executables on PATH (not shell functions), so `jobs -p` in the README block names the processes themselves.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = shlex.quote(sys.executable)
    for name, body in (("python", f'exec {exe} "$@"'), ("mcp-gateway-policy", f'exec {exe} -m mcp_gateway_policy.cli "$@"')):
        (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n")
        (bin_dir / name).chmod(0o755)
    script = f"set -eo pipefail\n{block}"
    env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}", PYTHONPATH=str(ROOT / "src") + os.pathsep + os.environ.get("PYTHONPATH", ""))
    proc = subprocess.Popen(["bash", "-c", script], cwd=tmp_path, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        out, err = proc.communicate(timeout=120)
    finally:
        try:
            os.killpg(proc.pid, signal.SIGTERM)  # nothing the block started may outlive the test
        except ProcessLookupError:
            pass
    assert proc.returncode == 0, err[-1500:]
    assert "pinned    crm.get_contact" in out
    m = re.search(r'^(?:data: )?(\{"jsonrpc".*\})\s*$', out, re.M)
    assert m, out[-800:]
    names = {t["name"] for t in json.loads(m.group(1))["result"]["tools"]}
    assert names == {"crm.search_contacts", "crm.get_contact", "crm.list_all_contacts"}  # the read tier sees no write tool
    assert out.strip().splitlines()[-1].startswith("ok:")  # the decision log verifies
