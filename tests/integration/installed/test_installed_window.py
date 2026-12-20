"""Scope: the real window asking the installed helper through pkexec."""

import json
import os
from pathlib import Path

SCRIPT = Path(__file__).with_name("real_window.py")
DESKTOP = Path(__file__).parent.parent / "window" / "desktop.sh"
ROOT = Path(__file__).resolve().parents[3]


def open_window(run):
    """GTK belongs to the Python of Ubuntu, so the app runs with that one."""
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    command = (str(DESKTOP), "/usr/bin/python3", "-B", str(SCRIPT))
    code, output, errors = run(*command, env=env)
    assert code == 0, errors
    return json.loads(output.splitlines()[-1])


def test_window_shows_the_machine(run, allowed):
    """GitHub has UFW off and fail2ban stopped, as another test checks with the programs."""
    overview, ports, banned = open_window(run)
    start = overview.index("UFW is off")
    assert overview[start : start + 3] == [
        "UFW is off",
        "Its saved rules are not applied",
        "Off",
    ]
    start = overview.index("fail2ban")
    command = "Start it with: sudo systemctl start fail2ban"
    assert overview[start : start + 3] == [
        "fail2ban",
        f"fail2ban is not running. {command}",
        "Stopped",
    ]
    if "ID=fedora" not in Path("/etc/os-release").read_text().splitlines():
        assert {"No rules", "UFW is off."} <= set(ports)
    else:  # Fedora comes with some rules
        assert "These rules are not applied. UFW is off." in ports
        assert "Saved in UFW. The first rule that matches applies." in ports
    assert {"fail2ban is not running", "Copy command"} <= set(banned)


def test_window_without_permission(run):
    for texts in open_window(run):
        assert "The state could not be read" in texts
        assert any(text.startswith("Permission denied: ") for text in texts)
        assert not any("UFW is" in text for text in texts)
