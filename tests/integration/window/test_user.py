"""Scope: the app used from outside, with real keys and what a screen reader gets."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import gi
import pytest

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi, Gdk, Gio, GLib

SCRIPT = Path(__file__).with_name("scripted_app.py")
# The only program started here. Its helper is replaced, so it starts no other.
REAL_POPEN = subprocess.Popen
MUTTER = "org.gnome.Mutter.RemoteDesktop"


@pytest.fixture(scope="module")
def call():
    """Call a method of the desktop. mutter removes the keyboard if its caller leaves."""
    bus = Gio.bus_get_sync(Gio.BusType.SESSION)

    def send(name, path, interface, method, arguments=None):
        flags = Gio.DBusCallFlags.NONE
        return bus.call_sync(
            name, path, interface, method, arguments, None, flags, 5000
        )

    return send


@pytest.fixture(scope="module")
def press(call):
    """Press keys as a real keyboard, for example press("Alt_L", "2")."""
    try:
        overview = GLib.Variant(
            "(ssv)", ("org.gnome.Shell", "OverviewActive", GLib.Variant("b", 0))
        )
        properties = "org.freedesktop.DBus.Properties"
        call("org.gnome.Shell", "/org/gnome/Shell", properties, "Set", overview)
    except GLib.Error:
        pass  # mutter alone has no overview to close
    root = "/org/gnome/Mutter/RemoteDesktop"
    (session,) = call(MUTTER, root, MUTTER, "CreateSession")
    interface = f"{MUTTER}.Session"
    call(MUTTER, session, interface, "Start")

    def send(*names):
        for names_, down in ((names, True), (names[::-1], False)):
            for name in names_:
                key = GLib.Variant("(ub)", (Gdk.keyval_from_name(name), down))
                call(MUTTER, session, interface, "NotifyKeyboardKeysym", key)
                time.sleep(0.03)
        time.sleep(0.2)

    send("Shift_L")  # windows get the focus only after there is a keyboard
    yield send
    call(MUTTER, session, interface, "Stop")


def walk(node):
    """Everything on screen that a screen reader can find."""
    for index in range(node.get_child_count()):
        child = node.get_child_at_index(index)
        if child and child.get_state_set().contains(Atspi.StateType.SHOWING):
            yield child
            yield from walk(child)


def wait(check, what):
    end = time.monotonic() + 15
    while not (value := check()):
        assert time.monotonic() < end, f"timed out: {what}"
        GLib.MainContext.default().iteration(False)
        time.sleep(0.05)
    return value


@pytest.fixture
def user(press, good, tmp_path):
    """Start the app and return what a person, or a screen reader, can do with it."""
    file = tmp_path / "answer.json"
    process = None
    heard = []

    def answer(code=0, errors="", **changes):
        output = json.dumps({**good, **changes}) if code == 0 else ""
        file.write_text(json.dumps([code, output, errors]))

    def node():
        desktop = Atspi.get_desktop(0)
        for index in range(desktop.get_child_count()):
            child = desktop.get_child_at_index(index)
            if child and child.get_process_id() == process.pid:
                return child
        return None

    def names():
        Atspi.get_desktop(0).clear_cache()
        return [child.get_name() for child in walk(node())]

    def focused():
        for child in walk(node()):
            child.clear_cache()
            if child.get_state_set().contains(Atspi.StateType.FOCUSED):
                return child.get_name()
        return None

    def start(**env):
        nonlocal process
        command = [sys.executable, "-B", str(SCRIPT), str(file)]
        process = REAL_POPEN(
            command,
            cwd=tmp_path,
            env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path), **env},
        )
        return process

    listener = Atspi.EventListener.new(lambda event: heard.append(event.any_data))
    listener.register("object:announcement")
    answer()
    yield SimpleNamespace(
        answer=answer,
        start=start,
        press=press,
        names=names,
        focused=focused,
        node=node,
        heard=heard,
        shown=file.with_suffix(".shown").exists,
        sees=lambda text: wait(lambda: any(text in n for n in names()), text),
    )
    listener.deregister("object:announcement")
    if process and process.poll() is None:
        process.kill()
    if process:
        process.wait()


@pytest.fixture
def opened(user):
    """The app, open and with the focus on its first button."""
    user.process = user.start()
    wait(user.node, "the app did not open")
    wait(
        lambda: user.focused() == "Read firewall state", "the first button has no focus"
    )
    return user


def test_use_with_the_keyboard_only(opened):
    opened.press("Return")
    opened.sees("UFW is on")
    opened.press("Alt_L", "2")
    opened.sees("22, Allowed, From anywhere")
    opened.press("Alt_L", "3")
    opened.sees("203.0.113.5, IPv4")
    opened.press("Alt_L", "1")
    opened.sees("UFW is on")
    opened.press("Control_L", "w")
    assert opened.process.wait(10) == 0


@pytest.mark.parametrize("keys", [("F5",), ("Control_L", "r")])
def test_refresh_keys(opened, keys):
    opened.press(*keys)
    assert opened.sees("UFW is on")


def test_rows_are_read_in_full(opened):
    """The state is in the name of the row, because only the name is always read."""
    opened.press("Return")
    opened.sees("UFW is on")
    names = opened.names()
    assert "UFW is on, On, For IPv4 and IPv6" in names
    assert "Incoming, Blocked, Connections to this computer" in names
    described = [child.get_description() for child in walk(opened.node())]
    assert "For IPv4 and IPv6" not in described, "it would be read twice"


def tab(user, times=20):
    """The names that get the focus, in order."""
    names = []
    for _ in range(times):
        user.press("Tab")
        names.append(user.focused())
    return names


def test_tab_reaches_everything_in_every_screen(opened, good):
    rules = [{**good["ufw"]["value"]["rules"][0], "port": str(n)} for n in range(1, 13)]
    opened.answer(
        ufw={"value": {**good["ufw"]["value"], "rules": rules}},
        bans={"value": {"sshd": ["203.0.113.5"], "web": ["2001:db8::7"]}},
    )
    opened.press("Return")
    opened.sees("UFW is on")
    expected = [
        {
            "UFW is on, On, For IPv4 and IPv6",
            "fail2ban is running, Running, 2 bans in 2 jails",
            "Incoming, Blocked, Connections to this computer",
            "Outgoing, Allowed, Connections from this computer",
            "Routed, Blocked, Traffic that passes through this computer",
        },
        {f"{n}, Allowed, From anywhere · IPv4 only" for n in range(1, 13)},
        {"203.0.113.5, IPv4", "2001:db8::7, IPv6"},
    ]
    for number, rows in enumerate(expected, 1):
        opened.press("Alt_L", str(number))
        reached = tab(opened)
        assert rows | {"Refresh"} <= set(reached), reached
        assert all(reached), reached


def test_copy_command_is_reached(opened):
    opened.answer(bans={"error": "NotRunning", "message": "fail2ban is not running."})
    opened.press("Return")
    opened.sees("UFW is on")
    opened.press("Alt_L", "3")
    assert "Copy command" in tab(opened, 6)


def test_arrows_choose_a_screen(opened):
    opened.press("Return")
    opened.sees("UFW is on")
    for _ in range(25):
        if opened.focused() == "Overview":
            break
        opened.press("Tab")
    opened.press("Right")
    assert opened.focused() == "Ports"
    opened.press("space")
    opened.sees("22, Allowed, From anywhere")


def test_other_firewall_is_announced(opened):
    opened.answer(other_firewalls={"value": ["firewalld"]})
    opened.press("Return")
    text = "Firewall state updated. Another firewall may be active"
    wait(lambda: text in opened.heard, opened.heard)
    assert opened.sees("Another firewall may be active. firewalld may have other rules")


def test_results_are_announced(opened):
    opened.press("Return")
    wait(lambda: "Firewall state updated" in opened.heard, opened.heard)
    assert "Reading the firewall state…" in opened.heard


def test_failure_is_announced_and_can_be_tried_again(opened):
    opened.answer(code=126)
    opened.press("Return")
    text = "The state could not be read. The request was cancelled."
    wait(lambda: text in opened.heard, opened.heard)
    wait(lambda: opened.focused() == "Try again", "the focus is not on the button")
    opened.answer()
    opened.press("Return")
    opened.sees("UFW is on")
    assert "The state could not be read" not in opened.names()


def test_works_without_an_accessibility_service(user):
    """GTK itself crashed here, so the app must not announce in this case."""
    process = user.start(DBUS_SESSION_BUS_ADDRESS="unix:path=/nonexistent")
    time.sleep(3)
    user.press("Return")
    wait(user.shown, "the answer was not shown")
    assert process.poll() is None
    user.press("Control_L", "w")
    assert process.wait(10) == 0
