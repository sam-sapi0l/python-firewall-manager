"""Scope: line breaks inside rule comments. They never shift rule numbers."""

import pytest

from firewall_manager import backup, rules

PHANTOM = "-A INPUT -j DROP"
# Python's splitlines() breaks at all of these. iptables ends rules only with "\n".
SEPARATORS = ["\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"]


def commented(text):
    return f'-A INPUT -p tcp -m comment --comment "{text}" -j ACCEPT'


@pytest.mark.parametrize("separator", SEPARATORS, ids=ascii)
def test_separator_in_a_comment_does_not_create_a_rule(firewall, capsys, separator):
    firewall.rules = [
        commented(f"a{separator}{PHANTOM}"),
        "-A INPUT -s 192.0.2.7 -j DROP",
    ]
    firewall.answer("1", "2", "n")
    rules.delete_rule()
    assert "Current rule: -A INPUT -s 192.0.2.7 -j DROP" in capsys.readouterr().out


@pytest.mark.parametrize("action", [rules.update_rule, rules.delete_rule])
def test_newline_in_a_comment_stops_numbered_changes(firewall, capsys, action):
    firewall.rules = [commented(f"a\n{PHANTOM}\nb"), "-A INPUT -s 192.0.2.7 -j DROP"]
    firewall.answer("1")
    action()
    assert firewall.changes() == []
    assert "line break" in capsys.readouterr().out


@pytest.mark.parametrize(
    "comment", ['say \\"hi\\"', "it's", "ends with \\\\", "", 'one \\" only'], ids=ascii
)
def test_quotes_in_a_comment_are_not_a_line_break(firewall, capsys, comment):
    firewall.rules = [commented(comment), "-A INPUT -s 192.0.2.7 -j DROP"]
    firewall.answer("1", "2", "n")
    rules.delete_rule()
    assert "192.0.2.7" in capsys.readouterr().out


def test_shown_rule_cannot_control_the_terminal(firewall, capsys):
    firewall.rules = [commented("\x1b[2Jhidden")]
    firewall.answer("1", "1", "n")
    rules.delete_rule()
    assert "\x1b" not in capsys.readouterr().out


def test_policy_inside_a_comment_does_not_complete_a_backup(firewall):
    firewall.saved = firewall.saved.replace(
        ":INPUT ACCEPT [0:0]", "# x\u2028:INPUT ACCEPT [0:0]"
    )
    assert backup.backup_rules() is False


def test_backup_with_a_newline_in_a_comment_is_refused(firewall):
    rule = commented("a\nb")
    firewall.saved = firewall.saved.replace("COMMIT", f"{rule}\nCOMMIT")
    assert backup.backup_rules() is False


def test_policy_declared_twice_is_refused(firewall):
    line = ":INPUT ACCEPT [0:0]\n"
    firewall.saved = firewall.saved.replace(line, line + ":INPUT DROP [0:0]\n")
    assert backup.backup_rules() is False


def test_listed_rules_cannot_control_the_terminal(firewall, capsys):
    firewall.chains = "Chain INPUT (policy ACCEPT)\nACCEPT /* \x1b[2J */\n"
    rules.list_rules()
    assert capsys.readouterr().out == "Chain INPUT (policy ACCEPT)\nACCEPT /* ?[2J */\n"


def test_chain_declared_without_a_policy_field_is_refused(firewall):
    firewall.saved = firewall.saved.replace(":INPUT ACCEPT [0:0]", ":INPUT")
    assert backup.backup_rules() is False


def test_output_that_is_not_text_stops_the_change(firewall, capsys):
    def not_utf8(command):
        if "-S" in command:
            b"\xff".decode()

    firewall.after = not_utf8
    firewall.answer("1")
    rules.delete_rule()
    assert firewall.changes() == []
    assert "Failed to read the current rules." in capsys.readouterr().out


def test_separator_in_a_comment_does_not_create_a_chain(firewall):
    firewall.chains = "Chain INPUT (policy ACCEPT)\nDROP /* a\u2028Chain FAKE ( */\n"
    assert rules.get_available_chains() == ["INPUT"]


def test_quote_in_a_note_does_not_refuse_the_backup(firewall):
    firewall.saved = '# 24" rack\n' + firewall.saved
    assert backup.backup_rules() is True
