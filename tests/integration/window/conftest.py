"""Opens the real window on a desktop that nobody sees, with scripted answers.

Not part of the default run, because it needs GTK. Run it with:
tests/integration/window/desktop.sh python3 -m pytest tests/integration/window

Nothing here asks the real helper, so the firewall is not even read.
The guard of the other tests does not see programs started by GTK, so the command
of the helper is replaced too.
"""

import itertools
import json
import os
import time
from types import SimpleNamespace

import gi
import pytest

gi.require_version("Adw", "1")
gi.require_version("Gtk", "4.0")
from gi.repository import Adw, Gio, GLib, Gtk

from firewall_manager import client
from firewall_manager import window as module

NUMBERS = itertools.count()
RULE = {"version": 4, "action": "allow", "direction": "in", "port": "22"}
UFW = {
    "active": True,
    "ipv6": True,
    "incoming": "deny",
    "outgoing": "allow",
    "routed": "deny",
    "rules": [RULE, {**RULE, "version": 6}],
}
GOOD = {
    "version": 1,
    "ufw": {"value": UFW},
    "bans": {"value": {"sshd": ["203.0.113.5"]}},
    "other_firewalls": {"value": []},
}


def pytest_configure():
    if os.environ.get("WINDOW_TESTS") != "1":
        pytest.exit("refusing to run: run it through desktop.sh", returncode=2)
    if not Gtk.init_check():
        pytest.exit("refusing to run: there is no display", returncode=2)
    Adw.init()


def walk(widget):
    """Every widget that is on screen, in order."""
    if not widget.get_mapped():
        return
    yield widget
    child = widget.get_first_child()
    while child:
        yield from walk(child)
        child = child.get_next_sibling()


@pytest.fixture(autouse=True)
def no_real_helper(monkeypatch):
    monkeypatch.setattr(client, "COMMAND", ["/nonexistent/pkexec"])


@pytest.fixture
def good():
    """The answer of the helper in a healthy system."""
    return GOOD


@pytest.fixture
def app():
    """The window, with tools to answer for the helper and look at the result."""
    pending = []
    application = module.App(pending.append)
    application.set_application_id(f"test.window.n{next(NUMBERS)}")
    application.set_flags(Gio.ApplicationFlags.NON_UNIQUE)
    application.register()
    application.activate()
    window = application.get_active_window()

    def settle(seconds=0.3):
        context = GLib.MainContext.default()
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if not context.iteration(False):
                time.sleep(0.005)

    def answer(code=0, errors="", **changes):
        pending.pop(0)(
            code, json.dumps({**GOOD, **changes}) if code == 0 else "", errors
        )
        settle()

    def read(**changes):
        window.activate_action("win.refresh")
        answer(**changes)

    def texts():
        return [w.get_text() for w in walk(window) if isinstance(w, Gtk.Label)]

    def find(kind, text=None):
        found = [w for w in walk(window) if isinstance(w, kind)]
        if text is None:
            return found
        return next(
            w
            for w in found
            if text in [c.get_text() for c in walk(w) if isinstance(c, Gtk.Label)]
        )

    settle()
    yield SimpleNamespace(
        window=window,
        pending=pending,
        settle=settle,
        answer=answer,
        read=read,
        texts=texts,
        find=find,
        walk=lambda: list(walk(window)),
    )
    window.destroy()
    settle(0.05)
