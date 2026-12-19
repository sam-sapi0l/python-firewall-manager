"""Scope: update and delete. The rule changed is the rule the user saw."""

import pytest

from firewall_manager import rules

ACTIONS = [
    pytest.param(
        rules.update_rule, ("1", "2", "tcp", "443", "DROP"), "UPDATE", id="update"
    ),
    pytest.param(rules.delete_rule, ("1", "2"), "DELETE", id="delete"),
]


@pytest.mark.parametrize(("action", "answers", "name"), ACTIONS)
def test_current_rule_is_shown(firewall, capsys, action, answers, name):
    firewall.answer(*answers, "n")
    action()
    assert f"Current rule: {firewall.rules[1]}" in capsys.readouterr().out


@pytest.mark.parametrize(("action", "answers", "name"), ACTIONS)
def test_change_stops_if_the_rules_moved(firewall, capsys, action, answers, name):
    def another_program_inserts_a_rule(command):
        if command == ["iptables-save"]:
            firewall.rules.insert(0, "-A INPUT -j DROP")

    firewall.after = another_program_inserts_a_rule
    firewall.answer(*answers, "y")
    action()
    assert firewall.changes() == []
    assert "changed by another program" in capsys.readouterr().out
    assert f" FAILED {name} chain=INPUT rule_number=2" in firewall.log.read_text()


@pytest.mark.parametrize(("action", "answers", "name"), ACTIONS)
def test_rules_are_checked_right_before_the_change(firewall, action, answers, name):
    firewall.answer(*answers, "y")
    action()
    change = firewall.calls.index(firewall.changes()[0])
    assert firewall.calls[change - 1] == ["iptables", "-w", "5", "-S", "INPUT"]


@pytest.mark.parametrize(("action", "answers", "name"), ACTIONS)
def test_change_stops_if_the_rules_cannot_be_read_again(
    firewall, action, answers, name
):
    def break_listing(command):
        if command == ["iptables-save"]:
            firewall.fail = "iptables -w 5 -S"

    firewall.after = break_listing
    firewall.answer(*answers, "y")
    action()
    assert firewall.changes() == []


def test_number_past_the_last_rule_is_refused(firewall, capsys):
    firewall.answer("1", "10")
    rules.delete_rule()
    assert "Rule 10 does not exist." in capsys.readouterr().out


@pytest.mark.parametrize("action", [rules.update_rule, rules.delete_rule])
def test_unreadable_rules_stop_before_asking_for_a_number(firewall, capsys, action):
    firewall.fail = "iptables -w 5 -S"
    firewall.answer("1")
    action()
    assert "Failed to read the current rules." in capsys.readouterr().out


def test_failed_check_is_not_blamed_on_another_program(firewall, capsys):
    def break_listing(command):
        if command == ["iptables-save"]:
            firewall.fail = "iptables -w 5 -S"

    firewall.after = break_listing
    firewall.answer("1", "2", "y")
    rules.delete_rule()
    output = capsys.readouterr().out
    assert "another program" not in output
    assert "Nothing was done" in output


@pytest.mark.parametrize(("action", "answers", "name"), ACTIONS)
def test_change_stops_if_only_another_rule_changed(firewall, action, answers, name):
    """The chosen rule is the same, but the chain is not the one the user saw."""

    def another_program_adds_a_rule(command):
        if command == ["iptables-save"]:
            firewall.rules.append("-A INPUT -j DROP")

    firewall.after = another_program_adds_a_rule
    firewall.answer(*answers, "y")
    action()
    assert firewall.changes() == []


@pytest.mark.parametrize(("action", "answers", "name"), ACTIONS)
def test_unconfirmed_rule_is_not_blamed_on_another_program(
    firewall, capsys, action, answers, name
):
    """The chain is the same, but iptables could not confirm the chosen rule."""

    def break_confirmation(command):
        if command == ["iptables-save"]:
            firewall.fail = "iptables -w 5 -S INPUT 2"

    firewall.after = break_confirmation
    firewall.answer(*answers, "y")
    action()
    output = capsys.readouterr().out
    assert firewall.changes() == []
    assert "another program" not in output
    assert "Rule 2 could not be confirmed." in output
    assert "Nothing was done" in output
