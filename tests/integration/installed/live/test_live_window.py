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


def test_window_shows_the_real_rules_and_bans(run, allowed, live):
    command = (
        str(DESKTOP),
        "/usr/bin/python3",
        "-B",
        str(HERE.parent / "real_window.py"),
    )
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    code, output, errors = run(*command, env=env)
    assert code == 0, errors
    overview, ports, banned = json.loads(output.splitlines()[-1])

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
