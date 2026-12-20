"""Scope: the real window asking the installed helper through pkexec."""

import json
import os
from pathlib import Path

from firewall_manager import client, view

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


def test_window_shows_what_the_helper_answers(run, allowed):
    system = client.parse_answer(*run(*client.COMMAND))
    shown = open_window(run)
    for texts, show in zip(
        shown, (view.overview, view.ports, view.banned), strict=True
    ):
        screen = show(system)
        expected = [row for group in screen.groups for row in group.rows]
        assert expected or screen.empty
        for row in expected:
            assert {row.title, row.subtitle, row.label} <= {*texts, ""}
        for notice in screen.notices:
            assert f"{notice.title}. {notice.text}" in texts
        if screen.empty:
            assert {screen.empty.title, screen.empty.text} <= set(texts)
    assert "Firewall is off" in shown[0]


def test_window_without_permission(run):
    for texts in open_window(run):
        assert "The state could not be read" in texts
        assert not any("Firewall is" in text for text in texts)
