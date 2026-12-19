"""Scope: every numeric prompt. Only plain ASCII digits count as a number."""

import pytest

from firewall_manager import backup, rules

NOT_PLAIN_DIGITS = [
    pytest.param("٨٠", id="arabic-digits"),
    pytest.param("+1", id="sign"),
    pytest.param("1_0", id="underscore"),
    pytest.param("9" * 5000, id="very-long"),
]


@pytest.mark.parametrize("text", NOT_PLAIN_DIGITS)
def test_port_must_be_plain_digits(firewall, text):
    firewall.answer("1", "tcp", text, "ACCEPT", "y")
    rules.create_rule()
    assert firewall.changes() == []


def test_chain_number_must_be_plain_digits(firewall):
    firewall.answer("١")
    assert rules.get_chain() is None


def test_rule_number_must_be_plain_digits(firewall):
    firewall.answer("1", "١", "y")
    rules.delete_rule()
    assert firewall.changes() == []


def test_backup_number_must_be_plain_digits(firewall):
    firewall.backups.mkdir()
    (firewall.backups / "a.rules").write_text(firewall.saved)
    firewall.answer("١", "y")
    backup.restore_rules()
    assert firewall.calls == []
