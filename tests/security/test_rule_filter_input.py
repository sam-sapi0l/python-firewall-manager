"""Scope: optional filters. Invalid or dangerous values never become a change."""

import pytest

from firewall_manager import rules
from firewall_manager.rule import Rule

SIMPLE = ("1", "tcp", "22", "ACCEPT", "f")


def refused(firewall, capsys, *answers):
    """True when the value stops the flow before any confirmation it could pass."""
    firewall.answer_then_apply(*answers)
    rules.create_rule()
    confirmations = [p for p in firewall.prompts if p.startswith("Apply")]
    return (
        len(confirmations) == answers.count("f")
        and not firewall.backups.exists()
        and firewall.changes() == []
        and "Invalid" in capsys.readouterr().out
    )


@pytest.mark.parametrize(
    "address",
    [
        pytest.param("192.0.2.256", id="octet-out-of-range"),
        pytest.param("192.0.2.1/33", id="prefix-out-of-range"),
        pytest.param("192.0.2.1/255.255.255.0", id="netmask-notation"),
        pytest.param("192.0.2.1/024", id="three-digit-prefix"),
        pytest.param("192.0.2.010", id="leading-zero-octal"),
        pytest.param("2001:db8::1", id="ipv6"),
        pytest.param("example.com", id="hostname-needs-dns"),
        pytest.param("! 192.0.2.1", id="negation"),
        pytest.param("192.0.2.1,192.0.2.2", id="list"),
        pytest.param("-j", id="iptables-option"),
        pytest.param("١٩٢.0.2.1", id="non-ascii-digits"),
        pytest.param("0.0.0.0/0", id="matches-everything"),
    ],
)
def test_source_is_refused(firewall, capsys, address):
    assert refused(firewall, capsys, *SIMPLE, address)


def test_destination_is_checked_like_the_source(firewall, capsys):
    assert refused(firewall, capsys, *SIMPLE, "", "192.0.2.256")


@pytest.mark.parametrize(
    "name",
    [
        pytest.param("-o", id="iptables-option"),
        pytest.param("eth0 -j ACCEPT", id="extra-arguments"),
        pytest.param("a" * 16, id="longer-than-the-kernel-allows"),
        pytest.param("+", id="matches-everything"),
        pytest.param("eth0\x1b[2J", id="terminal-escape"),
        pytest.param("../eth0", id="path"),
        pytest.param("e+h0", id="wildcard-in-the-middle"),
    ],
)
def test_interface_is_refused(firewall, capsys, name):
    assert refused(firewall, capsys, *SIMPLE, "", "", name)


def test_output_interface_is_checked_like_the_input_one(firewall, capsys):
    answers = ("2", "tcp", "22", "ACCEPT", "f", "", "", "", "-j")
    assert refused(firewall, capsys, *answers)


@pytest.mark.parametrize(
    "states",
    [
        pytest.param("OPEN", id="unknown"),
        pytest.param("NEW,", id="trailing-comma"),
        pytest.param("NEW ESTABLISHED", id="missing-comma"),
    ],
)
def test_state_is_refused(firewall, capsys, states):
    assert refused(firewall, capsys, *SIMPLE, "", "", "", states)


def test_any_protocol_without_filters_is_refused(firewall, capsys):
    assert refused(firewall, capsys, "1", "any", "DROP", "", "", "", "")


def test_asking_for_filters_is_not_a_confirmation(firewall):
    firewall.answer(*SIMPLE, "", "", "", "", "n")
    rules.create_rule()
    assert firewall.changes() == []


def test_filtered_command_is_shown_before_the_confirmation(
    firewall, capsys, monkeypatch
):
    answers = iter([*SIMPLE, "192.0.2.7", "", "", "", "y"])
    shown = []

    def reply(prompt):
        if prompt.startswith("Apply"):
            shown.append(capsys.readouterr().out.splitlines())
        return next(answers)

    monkeypatch.setattr("builtins.input", reply)
    rules.create_rule()
    assert " ".join(firewall.changes()[0]) in shown[-1]


@pytest.mark.parametrize(
    "fields",
    [
        pytest.param({"protocol": "icmp", "port": 22}, id="protocol"),
        pytest.param({"protocol": "tcp", "port": 0}, id="port-zero"),
        pytest.param({"protocol": "tcp", "port": 65536}, id="port-too-high"),
        pytest.param({"protocol": "tcp", "port": 22, "action": "LOG"}, id="action"),
        pytest.param({"protocol": "tcp", "port": 22, "states": ("OPEN",)}, id="state"),
    ],
)
def test_rule_object_checks_its_own_fields(fields):
    with pytest.raises(ValueError, match="Invalid rule"):
        Rule(**{"chain": "INPUT", "action": "DROP", **fields})


def test_rule_object_refuses_a_port_without_tcp_or_udp():
    with pytest.raises(ValueError, match="port"):
        Rule(chain="INPUT", action="DROP", port=22, source="192.0.2.7")


def test_rule_object_refuses_to_match_everything():
    with pytest.raises(ValueError, match="filter"):
        Rule(chain="INPUT", action="DROP")


def test_rule_object_cannot_change_after_it_is_shown():
    rule = Rule(chain="INPUT", action="DROP", protocol="tcp", port=22)
    with pytest.raises(AttributeError):
        rule.action = "ACCEPT"  # type: ignore[misc]
