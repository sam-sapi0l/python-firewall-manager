"""Scope: commands.py. No command can hang the tool."""

import subprocess

import pytest

from firewall_manager import commands, rules


def test_every_command_has_a_time_limit(firewall):
    commands.run_command(["iptables-save"])
    assert firewall.timeouts == [30]


def test_expired_command_is_reported_as_a_failure(monkeypatch):
    def hang(command, **kwargs):
        raise subprocess.TimeoutExpired(command, 30)

    monkeypatch.setattr(subprocess, "run", hang)
    success, message = commands.run_command(["iptables-save"])
    assert success is False
    assert "did not finish within 30 seconds" in message


@pytest.mark.parametrize(
    ("action", "answers"),
    [
        pytest.param(
            rules.create_rule, ("1", "tcp", "443", "ACCEPT", "y"), id="create"
        ),
        pytest.param(
            rules.update_rule, ("1", "1", "tcp", "443", "DROP", "y"), id="update"
        ),
        pytest.param(rules.delete_rule, ("1", "1", "y"), id="delete"),
        pytest.param(rules.list_rules, (), id="list"),
    ],
)
def test_iptables_waits_for_the_lock(firewall, action, answers):
    firewall.answer(*answers)
    action()
    used = [c for c in firewall.calls if c[0] == "iptables"]
    assert used
    assert all(c[1:3] == ["-w", "5"] for c in used)
