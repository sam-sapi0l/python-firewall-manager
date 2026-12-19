"""Asks the helper installed in this machine, through real pkexec.

Not part of the default run. It adds a permission rule, so it runs only in the
disposable machine of GitHub Actions, as a normal user.
"""

import os
import subprocess
import time
from pathlib import Path

import pytest

from firewall_manager import client

RULE = "/etc/polkit-1/rules.d/00-firewall-manager-test.rules"
ALLOW = f"""polkit.addRule(function(action, subject) {{
    if (action.id == "{client.ACTION}" && subject.user == "runner")
        return polkit.Result.YES;
}});
"""


def pytest_configure():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.geteuid() == 0:
        pytest.exit("refusing to run: only for a normal user in CI", returncode=2)
    if not Path(client.HELPER).exists():
        pytest.exit("refusing to run: the helper is not installed", returncode=2)


@pytest.fixture(autouse=True)
def host_firewall_guard():
    """Replaces the guard of the other tests: these need real programs."""


@pytest.fixture
def run():
    """Start a real program and return its code, output and errors."""

    def start(*command, **kwargs):
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            stdin=kwargs.pop("stdin", subprocess.DEVNULL),
            **kwargs,
        )
        return result.returncode, result.stdout, result.stderr

    return start


@pytest.fixture
def allowed(run):
    """The user may use the reading permission without a password."""
    result = subprocess.run(
        ["sudo", "tee", RULE], input=ALLOW, text=True, capture_output=True, check=True
    )
    assert result.stdout == ALLOW
    deadline = time.monotonic() + 20
    # polkit notices the new file by itself, after a moment.
    while run(*client.COMMAND)[0] == 127:
        assert time.monotonic() < deadline, run(*client.COMMAND)
        time.sleep(0.5)
    yield
    subprocess.run(["sudo", "rm", RULE], check=True)
    while run(*client.COMMAND)[0] != 127:
        assert time.monotonic() < deadline + 20, "the permission was not removed"
        time.sleep(0.5)
