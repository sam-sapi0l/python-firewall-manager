"""Scope: rules.py prompts. Hostile or invalid input never becomes a change."""

import pytest

from firewall_manager import rules


def rejected(firewall, action, *answers):
    firewall.answer(*answers)
    action()
    return firewall.changes() == [] and not firewall.backups.exists()


@pytest.mark.parametrize(
    "protocol",
    [
        pytest.param("icmp", id="unsupported-protocol"),
        pytest.param("tcp; reboot", id="shell-separator"),
        pytest.param("-j", id="iptables-option"),
        pytest.param("", id="empty"),
    ],
)
def test_create_rejects_protocol(firewall, protocol):
    assert rejected(firewall, rules.create_rule, "1", protocol)


@pytest.mark.parametrize(
    "port",
    [
        pytest.param("0", id="below-range"),
        pytest.param("65536", id="above-range"),
        pytest.param("-1", id="negative"),
        pytest.param("80 -j ACCEPT", id="extra-arguments"),
        pytest.param("$(id)", id="command-substitution"),
        pytest.param("1:65535", id="port-range"),
    ],
)
def test_create_rejects_port(firewall, port):
    assert rejected(firewall, rules.create_rule, "1", "tcp", port)


def test_update_rejects_port_out_of_range(firewall):
    assert rejected(firewall, rules.update_rule, "1", "1", "tcp", "65536")


@pytest.mark.parametrize(
    "target",
    [
        pytest.param("REJECT", id="unsupported-target"),
        pytest.param("ACCEPT -s 0.0.0.0/0", id="extra-arguments"),
    ],
)
def test_create_rejects_action(firewall, target):
    assert rejected(firewall, rules.create_rule, "1", "tcp", "80", target)


def test_update_rejects_unknown_action(firewall):
    assert rejected(firewall, rules.update_rule, "1", "1", "tcp", "80", "LOG")


@pytest.mark.parametrize(
    "choice",
    [
        pytest.param("0", id="zero-does-not-wrap-to-last"),
        pytest.param("4", id="past-the-end"),
        pytest.param("INPUT", id="name-instead-of-number"),
    ],
)
def test_chain_selection_rejects(firewall, choice):
    assert rejected(firewall, rules.create_rule, choice)


def test_delete_rejects_rule_number_zero(firewall):
    assert rejected(firewall, rules.delete_rule, "1", "0")


def test_delete_rejects_non_numeric_rule_number(firewall):
    assert rejected(firewall, rules.delete_rule, "1", "1 2")


def test_update_rejects_rule_number_zero(firewall):
    assert rejected(firewall, rules.update_rule, "1", "0")


def test_update_rejects_port_zero(firewall):
    assert rejected(firewall, rules.update_rule, "1", "1", "tcp", "0")


def test_update_rejects_unsupported_protocol(firewall):
    assert rejected(firewall, rules.update_rule, "1", "1", "icmp", "80", "DROP", "y")
