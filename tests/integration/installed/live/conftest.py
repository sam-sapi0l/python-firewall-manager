"""UFW and fail2ban really on, so this is only for a disposable container.

The container has a network of its own. The check below prevents mistakes; it is
not a protection.
"""

import os
import shlex
import subprocess
from pathlib import Path

import pytest

JAIL = """[demo]
enabled = true
filter = sshd
backend = polling
logpath = /var/log/demo.log
banaction = iptables-multiport
"""


def pytest_configure():
    # The preparation script creates this file. Besides "lo", a container has one
    # network card, so this also refuses one that shares the network of its host.
    disposable = Path("/etc/firewall-manager-disposable").exists()
    cards = {path.name for path in Path("/sys/class/net").iterdir()}
    if (
        os.environ.get("GITHUB_ACTIONS") != "true"
        or not disposable
        or not Path("/.dockerenv").exists()
        or cards - {"lo", "eth0", "bonding_masters"}
        or Path("/sys/class/net/eth0/device").exists()  # a real card, not a virtual one
    ):
        pytest.exit("refusing to run: only for a container in CI", returncode=2)


@pytest.fixture
def sudo(run):
    def start(*command):
        code, output, errors = run("sudo", *command)
        assert code == 0, (command, output, errors)
        return output

    return start


@pytest.fixture
def live(sudo, tmp_path):
    """Rules in UFW, and a jail of fail2ban with one address."""
    jail = tmp_path / "demo.local"
    jail.write_text(JAIL)
    sudo("install", "-m", "644", str(jail), "/etc/fail2ban/jail.d/zz-demo.local")
    sudo("touch", "/var/log/demo.log")
    sudo("ufw", "--force", "enable")
    for line in sudo("ufw", "show", "added").splitlines():  # Fedora comes with some
        if line.startswith("ufw "):
            sudo("ufw", "delete", *shlex.split(line)[1:])
    assert "(None)" in sudo("ufw", "show", "added")
    for rule in (
        ["allow", "80/tcp"],
        ["insert", "1", "deny", "from", "203.0.113.5"],
        ["limit", "22/tcp", "comment", "SSH access"],
        ["reject", "out", "25"],
    ):
        sudo("ufw", *rule)
    sudo("systemctl", "start", "fail2ban")
    subprocess.run(
        ["sudo", "sh", "-c", "until fail2ban-client status demo; do sleep 0.5; done"],
        check=True,
        timeout=30,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    sudo("fail2ban-client", "set", "demo", "banip", "203.0.113.9")
    yield
    sudo("systemctl", "stop", "fail2ban")
    sudo("ufw", "disable")
