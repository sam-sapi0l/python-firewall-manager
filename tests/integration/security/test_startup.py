"""Scope: process start and end. Root check and interrupted input."""

import pytest

ENTRY_POINTS = [
    pytest.param(("firewall-manager.py",), id="script"),
    pytest.param(("-m", "firewall_manager"), id="module"),
]


@pytest.mark.parametrize("entry", ENTRY_POINTS)
def test_other_users_never_reach_the_menu(cli, entry):
    result = cli("1", "0", entry=entry, uid=1000)
    assert result.code == 1
    assert "must be executed as root" in result.output
    assert "IPTABLES MANAGER" not in result.output
    assert result.calls == []


def test_end_of_input_at_the_menu_exits_cleanly(cli):
    result = cli()
    assert result.code == 0
    assert "Traceback" not in result.output


def test_end_of_input_before_confirming_changes_nothing(cli):
    result = cli("3", "1", "tcp", "443", "ACCEPT")
    assert result.code == 0
    assert "Traceback" not in result.output
    assert result.calls == [["iptables", "-w", "5", "-L", "-n"]]


def test_ctrl_c_exits_without_a_traceback(cli):
    result = cli(interrupt=True)
    assert result.code == 130
    assert "Traceback" not in result.output
