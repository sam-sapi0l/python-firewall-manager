"""UFW and fail2ban really on, so this is only for a disposable container.

The container has a network of its own. The check below prevents mistakes; it is
not a protection.
"""

import os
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
    if os.environ.get("GITHUB_ACTIONS") != "true" or not Path("/.dockerenv").exists():
        pytest.exit("refusing to run: only for a container in CI", returncode=2)


@pytest.fixture
def sudo(run):
    def start(*command):
        code, output, errors = run("sudo", *command)
        assert code == 0, (command, output, errors)
        return output

    return start


@pytest.fixture
def live(run, sudo, tmp_path):
    """Rules in UFW, and a jail of fail2ban with one address."""
    jail = tmp_path / "demo.local"
    jail.write_text(JAIL)
    sudo("install", "-m", "644", str(jail), "/etc/fail2ban/jail.d/zz-demo.local")
    sudo("touch", "/var/log/demo.log")
    for _ in range(20):  # Fedora comes with some rules, also after "ufw reset"
        if run("sudo", "ufw", "--force", "delete", "1")[0] != 0:
            break
    assert "(None)" in sudo("ufw", "show", "added")
    for rule in (
        ["allow", "80/tcp"],
        ["insert", "1", "deny", "from", "203.0.113.5"],
        ["limit", "22/tcp", "comment", "SSH access"],
        ["reject", "out", "25"],
    ):
        sudo("ufw", *rule)
    sudo("ufw", "--force", "enable")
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
    sudo("ufw", "--force", "reset")
