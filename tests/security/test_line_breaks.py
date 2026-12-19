"""Scope: line breaks inside rule comments. They never shift rule numbers."""

import pytest

from firewall_manager import backup, rules
from firewall_manager.commands import IPV4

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


@pytest.mark.parametrize(
    "rule",
    [
        '-A INPUT -i a"b -m comment --comment "a\n-A INPUT -j DROP\n#b" -j ACCEPT',
        '-A INPUT -i a"b -m comment --comment "a\n-A INPUT \\" -j DROP" -j ACCEPT',
        '-A INPUT -m comment --comment "a"b -j ACCEPT',
        '-A INPUT -i a"b -m comment --comment " a\n-A INPUT -j DROP\n#b" -j ACCEPT',
        '-A INPUT -m comment --comment "a\\" b\n-A INPUT -j DROP\n#c" -j ACCEPT',
    ],
    ids=[
        "hidden-by-a-note",
        "balanced-by-an-escape",
        "text-after-the-quote",
        "comment-starting-with-a-space",
        "escaped-quote-before-a-space",
    ],
)
def test_quote_outside_a_comment_cannot_hide_a_line_break(firewall, rule):
    firewall.rules = [rule, "-A INPUT -j ACCEPT"]
    firewall.saved = firewall.saved.replace("COMMIT", f"{rule}\nCOMMIT")
    assert rules.read_rules("INPUT", IPV4) is None
    assert backup.backup_rules() is False


def test_chain_name_with_a_separator_is_not_shortened(firewall):
    firewall.chains = "Chain INPUT\u2028lab (0 references)\n"
    assert rules.get_available_chains() == ["INPUT\u2028lab"]


def test_target_named_chain_is_not_a_chain(firewall):
    firewall.chains += "Chain      tcp  --  0.0.0.0/0    0.0.0.0/0\n"
    assert "tcp" not in rules.get_available_chains()


def test_policy_field_is_split_only_at_spaces(firewall):
    firewall.saved = firewall.saved.replace(
        ":INPUT ACCEPT [0:0]", ":INPUT\u2028ACCEPT - [0:0]"
    )
    assert backup.backup_rules() is False


@pytest.mark.parametrize("action", [rules.get_chain, rules.list_chains])
def test_chain_name_cannot_control_the_terminal(firewall, capsys, action):
    firewall.chains = "Chain \x1b[2J (0 references)\n"
    firewall.answer("1")
    action()
    assert "\x1b" not in capsys.readouterr().out


def test_backup_name_cannot_control_the_terminal(firewall, capsys):
    firewall.backups.mkdir()
    (firewall.backups / "\x1b[2J.rules").write_text(firewall.saved)
    firewall.answer("1", "n")
    backup.restore_rules()
    assert "\x1b" not in capsys.readouterr().out


@pytest.mark.parametrize("action", [rules.update_rule, rules.delete_rule])
def test_iptables_has_the_last_word_on_the_rule_number(firewall, capsys, action):
    """An interface can be named with a quote, which makes the text ambiguous."""
    tricky = '-A INPUT -i " -m comment --comment " a\n-A INPUT -j DROP\n#b" -j ACCEPT'
    firewall.rules = [tricky, "-A INPUT -j REJECT"]
    firewall.answer("1", "2")
    action()
    assert ["iptables", "-w", "5", "-S", "INPUT", "2"] in firewall.calls
    assert firewall.changes() == []
    assert "cannot be identified" in capsys.readouterr().out


def test_unreadable_rule_stops_the_change(firewall, capsys):
    firewall.fail = "iptables -w 5 -S INPUT 2"
    firewall.answer("1", "2")
    rules.delete_rule()
    assert firewall.changes() == []
    assert "cannot be identified" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("action", "answers"),
    [
        (rules.create_rule, ("1", "tcp", "443", "DROP", "n")),
        (rules.delete_rule, ("1", "1", "n")),
    ],
)
def test_command_preview_cannot_control_the_terminal(firewall, capsys, action, answers):
    firewall.chains = "Chain \x1b[2J (0 references)\n"
    firewall.answer(*answers)
    action()
    assert "\x1b" not in capsys.readouterr().out


@pytest.mark.parametrize(
    ("action", "answers"),
    [
        (rules.update_rule, ("1", "2", "tcp", "443", "DROP", "y")),
        (rules.delete_rule, ("1", "2", "y")),
    ],
)
def test_iptables_confirms_the_number_again_before_the_change(
    firewall, action, answers
):
    """Two different rule sets that read as the same text, one before, one after."""
    start = '-A INPUT -i " -m comment --comment " a\n'
    firewall.rules = [f'{start}#b" -j ACCEPT', "-A INPUT -j DROP", "-A INPUT -j ACCEPT"]

    def another_program_changes_the_rules(command):
        if command == ["iptables-save"]:
            firewall.rules = [
                f'{start}-A INPUT -j DROP\n#b" -j ACCEPT',
                "-A INPUT -j ACCEPT",
            ]

    firewall.after = another_program_changes_the_rules
    firewall.answer(*answers)
    action()
    assert ["iptables-save"] in firewall.calls
    assert firewall.changes() == []
    assert " FAILED " in firewall.log.read_text()
