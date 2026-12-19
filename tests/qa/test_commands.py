"""Scope: commands.py. How process results are reported to callers."""

import os
import subprocess

from firewall_manager import commands


def test_success_returns_stdout(firewall):
    assert commands.run_command(["iptables-save"]) == (True, firewall.saved)


def test_failure_returns_stderr(firewall):
    firewall.fail = "iptables-save"
    assert commands.run_command(["iptables-save"]) == (False, "simulated failure")


def test_missing_binary_is_reported_and_not_raised(monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError("iptables")

    monkeypatch.setattr(subprocess, "run", missing)
    success, message = commands.run_command(["iptables"])
    assert success is False
    assert "Command not found" in message


def test_root_check_accepts_uid_zero(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert commands.check_root() is True
