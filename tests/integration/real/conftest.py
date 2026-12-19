"""Runs the CLI against real iptables, only inside a separate network namespace.

Not part of the default run. CI starts it with: sudo unshare --net ... pytest tests/integration/real
"""

import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[3]
REAL_POPEN = subprocess.Popen

sys.path.insert(0, str(Path(__file__).parent))
from isolation import refusal


def pytest_configure():
    """Stop before any test unless this is root in a new, empty network namespace."""
    reason = refusal(
        os.geteuid(),
        os.readlink("/proc/self/ns/net"),
        os.readlink("/proc/1/ns/net") if os.geteuid() == 0 else "",
        [name for _, name in socket.if_nameindex()],
    )
    if reason:
        pytest.exit(f"refusing to run: {reason}", returncode=2)


@pytest.fixture(params=["nft", "legacy"])
def machine(request, tmp_path):
    """A clean firewall for one iptables variant, and the CLI installed next to it."""
    path = tmp_path / "bin"
    path.mkdir()
    for name in ("iptables", "iptables-save", "iptables-restore"):
        variant = name.replace("iptables", f"iptables-{request.param}", 1)
        (path / name).symlink_to(shutil.which(variant, path="/usr/sbin:/sbin"))
    app = tmp_path / "app"
    app.mkdir()
    shutil.copy(ROOT / "firewall-manager.py", app)
    shutil.copytree(ROOT / "firewall_manager", app / "firewall_manager")
    env = {"PATH": f"{path}:/usr/sbin:/usr/bin:/sbin:/bin"}

    def execute(command, text=""):
        process = REAL_POPEN(
            command,
            cwd=app,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        output, _ = process.communicate(text, timeout=60)
        return process.returncode, output

    def iptables(*arguments):
        code, output = execute(["iptables", *arguments])
        assert code == 0, output
        # Lines starting with "#" are notices, such as "legacy tables present".
        return [line for line in output.splitlines() if not line.startswith("#")]

    def cli(*answers, prefix=()):
        code, output = execute(
            [*prefix, sys.executable, "-B", "firewall-manager.py"],
            "".join(f"{a}\n" for a in (*answers, "0")),
        )
        assert code == 0, output
        return output

    def fresh_cli(*answers):
        return cli(*answers, prefix=("unshare", "--net"))

    def reset():
        for policy in ("INPUT", "FORWARD", "OUTPUT"):
            iptables("-P", policy, "ACCEPT")
        iptables("-F")
        iptables("-X")

    yield SimpleNamespace(
        iptables=iptables, cli=cli, fresh_cli=fresh_cli, reset=reset, app=app
    )
    reset()
