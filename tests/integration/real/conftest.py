"""Runs the code against real programs, only inside a separate network namespace.

Not part of the default run. CI starts it with: sudo unshare --net ... pytest tests/integration/real
"""

import json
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
    for program in ("iptables", "ip6tables"):
        for suffix in ("", "-save", "-restore"):
            variant = f"{program}-{request.param}{suffix}"
            binary = shutil.which(variant, path="/usr/sbin:/sbin")
            (path / f"{program}{suffix}").symlink_to(binary)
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

    def iptables(*arguments, program="iptables"):
        code, output = execute([program, *arguments])
        assert code == 0, output
        # Lines starting with "#" are notices, such as "legacy tables present".
        return [
            line for line in output.rstrip("\n").split("\n") if not line.startswith("#")
        ]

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
        for program in ("iptables", "ip6tables"):
            for policy in ("INPUT", "FORWARD", "OUTPUT"):
                iptables("-P", policy, "ACCEPT", program=program)
            iptables("-F", program=program)
            iptables("-X", program=program)

    yield SimpleNamespace(
        iptables=iptables, cli=cli, fresh_cli=fresh_cli, reset=reset, app=app
    )
    reset()


# Puts temporary files in place of the system ones. Only this process and those
# that join it see them, and they disappear with it.
PRIVATE_SYSTEM = """
set -e
mount --bind "$1/ufw" /etc/ufw
mount --bind "$1/default-ufw" /etc/default/ufw
mount --bind "$1/fail2ban" /etc/fail2ban
mount --bind "$1/run" /run
ip link set lo up
echo 0 > /proc/sys/net/ipv4/ip_forward
echo 0 > /proc/sys/net/ipv6/conf/all/forwarding
echo ready
exec sleep 600
"""
JAILS = """[DEFAULT]
backend = polling
action =
bantime = 3600
[sshd]
enabled = true
filter = any
logpath = /run/empty.log
[web]
enabled = true
filter = any
logpath = /run/empty.log
"""
FAIL2BAN = """[Definition]
loglevel = INFO
logtarget = /run/fail2ban.log
syslogsocket = auto
socket = /run/fail2ban/fail2ban.sock
pidfile = /run/fail2ban/fail2ban.pid
dbfile = None
dbpurgeage = 1d
"""


@pytest.fixture
def desktop(tmp_path):
    """Real UFW and fail2ban with their own network, settings and /run."""
    stock = Path("/usr/share/ufw")
    ufw_files = tmp_path / "ufw"
    (ufw_files / "applications.d").mkdir(parents=True)
    for source in (
        *stock.glob("iptables/*.rules"),
        *stock.glob("*.init"),
        stock / "ufw.conf",
        Path("/etc/ufw/sysctl.conf"),
    ):
        shutil.copy(source, ufw_files)
    shutil.copy("/etc/default/ufw", tmp_path / "default-ufw")
    (tmp_path / "run" / "fail2ban").mkdir(parents=True)
    (tmp_path / "run" / "empty.log").touch()
    (tmp_path / "fail2ban" / "filter.d").mkdir(parents=True)
    for name, text in {
        "fail2ban.conf": FAIL2BAN,
        "jail.conf": JAILS,
        "filter.d/any.conf": "[Definition]\nfailregex = ^bad <HOST>$\n",
    }.items():
        (tmp_path / "fail2ban" / name).write_text(text)

    # Its own processes too: what is started here ends with it.
    isolated = "unshare --net --mount --pid --fork --kill-child --mount-proc"
    keeper = REAL_POPEN(
        [*isolated.split(), "sh", "-c", PRIVATE_SYSTEM, "sh", tmp_path],
        stdout=subprocess.PIPE,
        text=True,
    )
    children = Path(f"/proc/{keeper.pid}/task/{keeper.pid}/children")

    def run(*command, code=0):
        process = REAL_POPEN(
            [
                "nsenter",
                f"--target={children.read_text().strip()}",
                *("--net", "--mount", "--pid"),
                *command,
            ],
            cwd=ROOT,
            env={
                "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                "LC_ALL": "C.UTF-8",
            },
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        output, errors = process.communicate(timeout=60)
        assert process.returncode == code, output + errors
        return output

    def read(expression):
        """Evaluate a reader in that system and return its result as JSON types."""
        script = (
            "import dataclasses, json, sys\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from firewall_manager import fail2ban, programs, ufw\n"
            "try:\n"
            f"    result = {expression}\n"
            "except programs.StatusError as error:\n"
            "    result = [type(error).__name__, str(error)]\n"
            "print(json.dumps(result, default=dataclasses.asdict))\n"
        )
        return json.loads(run(sys.executable, "-B", "-I", "-c", script))

    try:
        assert keeper.stdout.readline() == "ready\n"
        yield SimpleNamespace(run=run, read=read, files=ufw_files, root=tmp_path)
    finally:
        keeper.kill()
        keeper.wait()
