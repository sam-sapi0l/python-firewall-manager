"""Scope: the window shows the answer of the helper, and never an old or false one."""

import pytest
from gi.repository import Adw, Gtk

from firewall_manager import window as module


def show(app, number):
    app.window.activate_action("win.screen", module.GLib.Variant("i", number))
    app.settle()


def test_nothing_is_asked_before_the_user_wants_it(app):
    assert app.pending == []
    assert "See your firewall" in app.texts()
    assert app.window.get_focus().get_label() == "Read firewall state"


def test_button_asks_and_shows_the_state(app):
    app.find(Gtk.Button, "Read firewall state").emit("clicked")
    app.settle()
    assert "Reading the firewall state…" in app.texts()
    app.answer()
    assert {"UFW is on", "On", "Incoming", "Blocked"} <= set(app.texts())


def test_every_screen(app):
    app.read()
    show(app, 1)
    assert {"22", "From anywhere", "Allowed"} <= set(app.texts())
    show(app, 2)
    assert {"sshd", "203.0.113.5", "IPv4"} <= set(app.texts())
    show(app, 0)
    assert "UFW is on" in app.texts()


def test_only_one_request_at_a_time(app):
    for _ in range(3):
        app.window.activate_action("win.refresh")
    assert len(app.pending) == 1
    app.answer()
    app.window.activate_action("win.refresh")
    assert len(app.pending) == 1


def test_old_state_disappears_while_reading(app):
    app.read()
    app.window.activate_action("win.refresh")
    app.settle()
    assert "UFW is on" not in app.texts()
    show(app, 1)
    assert "Allowed" not in app.texts()


@pytest.mark.parametrize(
    ("code", "errors", "expected"),
    [
        (126, "", "The request was cancelled."),
        (127, "Error executing command as another user: Not authorized", "denied"),
        (127, "Error accessing /x: No such file or directory", "No such file"),
        (1, "Traceback", "The helper failed: Traceback"),
        (-1, "<b>&", "The helper failed: <b>&"),
    ],
)
def test_failure_replaces_the_old_state(app, code, errors, expected):
    app.read()
    app.read(code=code, errors=errors)
    texts = app.texts()
    assert "The state could not be read" in texts
    assert any(expected in text for text in texts)
    assert "UFW is on" not in texts
    assert app.window.get_focus().get_label() == "Try again"
    app.read()
    assert "UFW is on" in app.texts()


def test_screen_stays_the_same_after_refresh(app):
    app.read()
    show(app, 2)
    app.read()
    assert "sshd" in app.texts()


def test_warnings_are_visible(app):
    app.read(other_firewalls={"value": ["firewalld"]})
    (banner,) = app.find(Adw.Banner)
    assert "firewalld may have other rules" in banner.get_title()


def test_command_to_start_fail2ban_is_copied(app):
    message = "fail2ban is not running."
    app.read(bans={"error": "NotRunning", "message": message})
    show(app, 2)
    assert message in app.texts()
    button = app.find(Gtk.Button, "Copy command")
    button.emit("clicked")
    copied = []
    button.get_clipboard().read_text_async(
        None, lambda source, result: copied.append(source.read_text_finish(result))
    )
    app.settle()
    assert copied == ["sudo systemctl start fail2ban"]
    assert "Copied" in app.texts()


def test_text_from_the_system_is_not_markup(app):
    evil = "<span size='9999'>x</span> & <b>"
    rule = {"version": 4, "action": "allow", "direction": "in", "comment": evil}
    ufw = {
        "active": True,
        "ipv6": True,
        "incoming": "deny",
        "outgoing": "deny",
        "routed": "deny",
        "rules": [rule],
    }
    app.read(
        ufw={"value": ufw},
        bans={"value": {evil: [evil]}},
        other_firewalls={"value": [evil]},
    )
    assert any(evil in text for text in app.texts())
    show(app, 1)
    assert any(f"Comment: “{evil}”" in text for text in app.texts())
    show(app, 2)
    assert app.texts().count(evil) == 2
    app.read(bans={"error": "StatusError", "message": evil})
    assert evil in app.texts()


def test_switcher_moves_to_the_bottom_when_narrow(app):
    app.read()
    assert app.find(Adw.ViewSwitcher)
    app.window.set_default_size(360, 600)
    app.settle(1)
    assert app.window.narrow
    assert app.window.narrow_switcher.get_reveal()
    assert app.window.header.get_title_widget() is None


def test_shortcuts(app):
    application = app.window.get_application()
    for action, keys in module.SHORTCUTS.items():
        assert application.get_accels_for_action(action) == list(keys)
        for key in keys:
            assert Gtk.accelerator_parse(key)[0]


def test_state_is_never_only_a_color(app):
    """Each colored label has words, and not only a style."""
    app.read()
    for widget in app.walk():
        if {"success", "warning", "error"} & set(widget.get_css_classes()):
            assert widget.get_text().strip()


def test_root_is_refused(monkeypatch, capsys):
    monkeypatch.setattr(module.os, "geteuid", lambda: 0)
    assert module.main() == 1
    assert "Do not run the desktop app as root" in capsys.readouterr().out


def test_missing_pkexec(app):
    app.window.ask = module.ask_helper
    app.window.activate_action("win.refresh")
    app.settle()
    assert any("/nonexistent/pkexec" in text for text in app.texts())


@pytest.mark.parametrize(
    ("script", "expected"),
    [
        ("exit 126", "The request was cancelled."),
        ("echo broken >&2; exit 1", "The helper failed: broken"),
        ("kill -9 $$", "The helper failed"),
        ("printf '\\377'", "The helper failed"),
    ],
)
def test_real_process(app, monkeypatch, script, expected):
    """A harmless program stands in for pkexec, to check how its end is read."""
    monkeypatch.setattr(module.client, "COMMAND", ["/bin/sh", "-c", script])
    app.window.ask = module.ask_helper
    app.window.activate_action("win.refresh")
    app.settle(1)
    assert any(expected in text for text in app.texts()), app.texts()


def test_time_of_the_reading_is_shown_with_the_state(app, monkeypatch):
    """The state can change after it is read, so each screen says when that was."""
    assert not any("Read at" in text for text in app.texts())
    monkeypatch.setattr(module.time, "strftime", lambda _: "2026-12-19 12:34:56")
    app.read()
    for number in range(3):
        show(app, number)
        assert "Read at 2026-12-19 12:34:56" in app.texts()
    app.window.activate_action("win.refresh")
    app.settle()
    assert "Read at 2026-12-19 12:34:56" not in app.texts()


def test_no_accessibility_context(app, monkeypatch):
    monkeypatch.setattr(module.Window, "get_at_context", lambda self: None)
    app.read()
    assert "UFW is on" in app.texts()


@pytest.mark.parametrize("text", ["<b>x</b>", "&lt;"])
def test_valid_markup_from_the_system_is_shown_as_it_is(app, good, text):
    rule = {"version": 4, "action": "allow", "direction": "in", "comment": text}
    app.read(
        ufw={"value": {**good["ufw"]["value"], "rules": [rule]}},
        bans={"value": {text: [text]}},
        other_firewalls={"value": [text]},
    )
    for number in range(3):
        show(app, number)
        assert any(text in shown for shown in app.texts())
    show(app, 0)
    title = "Another firewall may be active"
    notice = f"{title}. {text} may have other rules, which are not shown here."
    assert notice in app.texts()


@pytest.mark.parametrize("width", [360, 600, 700, 780, 900])
def test_names_of_the_screens_are_never_cut(app, width):
    """Also with the three window buttons that Ubuntu has."""
    layout = "icon:minimize,maximize,close"
    Gtk.Settings.get_default().set_property("gtk-decoration-layout", layout)
    app.window.set_default_size(width, 640)
    app.read()
    app.settle(1)
    names = {"Overview", "Ports", "Banned addresses"}
    labels = [w for w in app.find(Gtk.Label) if w.get_text() in names]
    assert {w.get_text() for w in labels} == names
    assert not any(w.get_layout().is_ellipsized() for w in labels)
