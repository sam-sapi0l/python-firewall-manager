"""Scope: starting the desktop app where GTK is missing or too old."""

import importlib
import platform
import sys
from types import SimpleNamespace

import pytest


@pytest.fixture
def start(monkeypatch):
    """Import the window as if it were on another system, and return the message."""

    def stopped(system, gi=None):
        def release():
            if system is None:
                raise OSError("no such file")
            return system

        monkeypatch.setattr(platform, "freedesktop_os_release", release)
        monkeypatch.setitem(sys.modules, "gi", gi)
        monkeypatch.delitem(sys.modules, "firewall_manager.window", raising=False)
        with pytest.raises(SystemExit) as stop:
            importlib.import_module("firewall_manager.window")
        return str(stop.value)

    return stopped


@pytest.mark.parametrize(
    ("system", "expected"),
    [
        ({"ID": "debian"}, "sudo apt install python3-gi gir1.2-adw-1 pkexec"),
        ({"ID": "ubuntu", "ID_LIKE": "debian"}, "sudo apt install"),
        ({"ID": "linuxmint", "ID_LIKE": "ubuntu debian"}, "sudo apt install"),
        ({"ID": "fedora"}, "sudo dnf install python3-gobject libadwaita polkit"),
        ({"ID": "arch"}, "sudo pacman -S python-gobject libadwaita polkit"),
        ({"ID": "other"}, "with the package manager of your system"),
        ({}, "with the package manager of your system"),
        (None, "with the package manager of your system"),
    ],
)
def test_missing_gtk_says_what_to_install(start, system, expected):
    message = start(system)
    assert "needs GTK 4 and libadwaita" in message
    assert expected in message


@pytest.mark.parametrize(("gtk", "adw"), [(8, 2), (12, 4), (14, 3)])
def test_old_versions_are_refused(start, monkeypatch, gtk, adw):
    """Debian 12 has GTK 4.8 and libadwaita 1.2."""
    gi = SimpleNamespace(require_version=lambda *_: None)
    repository = SimpleNamespace(
        Gtk=SimpleNamespace(MAJOR_VERSION=4, MINOR_VERSION=gtk),
        Adw=SimpleNamespace(MINOR_VERSION=adw),
        Gio=None,
        GLib=None,
    )
    monkeypatch.setitem(sys.modules, "gi.repository", repository)
    message = start({"ID": "debian"}, gi)
    assert "needs GTK 4.14 and libadwaita 1.4, or newer" in message
    assert f"GTK 4.{gtk} and libadwaita 1.{adw}" in message
