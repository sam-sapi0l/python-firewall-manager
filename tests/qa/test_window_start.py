"""Scope: starting the desktop app where GTK is not installed."""

import importlib
import sys

import pytest


def test_missing_gtk_says_what_to_install(monkeypatch):
    monkeypatch.setitem(sys.modules, "gi", None)
    monkeypatch.delitem(sys.modules, "firewall_manager.window", raising=False)
    with pytest.raises(SystemExit) as stopped:
        importlib.import_module("firewall_manager.window")
    assert "sudo apt install python3-gi gir1.2-adw-1" in str(stopped.value)
