"""Scope: what a person sees in the window when UFW and fail2ban are really on."""

import json
import os
from pathlib import Path

HERE = Path(__file__).resolve().parent
DESKTOP = HERE.parent.parent / "window" / "desktop.sh"
ROOT = HERE.parents[3]


def after(texts, title, count):
    """The texts that follow a title, which belong to the same row or list."""
    start = texts.index(title)
    return texts[start + 1 : start + 1 + count]


def open_window(run):
    script = HERE.parent / "real_window.py"
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    code, output, errors = run(
        str(DESKTOP), "/usr/bin/python3", "-B", str(script), env=env
    )
    assert code == 0, errors
    return json.loads(output.splitlines()[-1])


def test_window_warns_about_firewalld(run, sudo, allowed):
    """Fedora uses it by default, and UFW knows nothing about its rules."""
    notice = (
        "Another firewall may be active. "
        "firewalld may have other rules, which are not shown here."
    )
    assert notice not in open_window(run)[0]
    sudo("systemctl", "start", "firewalld")
    try:
        overview, ports, _ = open_window(run)
    finally:
        sudo("systemctl", "stop", "firewalld")
    assert notice in overview
    assert notice in ports


def test_window_shows_the_real_rules_and_bans(run, allowed, live):
    overview, ports, banned = open_window(run)

    assert after(overview, "UFW is on", 2) == ["For IPv4 and IPv6", "On"]
    assert after(overview, "Incoming", 2) == ["Connections to this computer", "Blocked"]
    assert after(overview, "Outgoing", 2) == [
        "Connections from this computer",
        "Allowed",
    ]
    running = after(overview, "fail2ban is running", 2)
    assert running[0].startswith("1 ban in ") and running[1] == "Running"

    assert after(ports, "Incoming", 10) == [
        "Saved in UFW. The first rule that matches applies.",
        *("All traffic", "From 203.0.113.5 · IPv4 only", "Blocked"),
        *("80/tcp", "From anywhere", "Allowed"),
        *("22/tcp", "From anywhere · Comment: “SSH access”", "Limited"),
    ]
    assert after(ports, "Outgoing", 4)[1:] == ["25", "To anywhere", "Rejected"]
    assert after(banned, "demo", 2) == ["203.0.113.9", "IPv4"]
