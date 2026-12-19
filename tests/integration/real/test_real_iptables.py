"""Scope: what real iptables does with the commands the CLI builds."""

INPUT, FORWARD = "1", "2"
EMPTY = """*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
COMMIT
"""


def test_simple_rule_is_stored_as_shown(machine):
    machine.cli("3", INPUT, "tcp", "443", "ACCEPT", "y")
    assert machine.iptables("-S", "INPUT")[1:] == [
        "-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT"
    ]


def test_every_filter_is_understood(machine):
    filters = ("192.0.2.0/24", "198.51.100.7", "eth0", "docker0", "new,established")
    machine.cli("3", FORWARD, "tcp", "443", "ACCEPT", "f", *filters, "y")
    assert machine.iptables("-S", "FORWARD")[1:] == [
        (
            "-A FORWARD -s 192.0.2.0/24 -d 198.51.100.7/32 -i eth0 -o docker0 -p tcp"
            " -m tcp --dport 443 -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT"
        )
    ]


def test_any_protocol_blocks_one_address(machine):
    machine.cli("3", INPUT, "any", "DROP", "203.0.113.9", "", "", "", "y")
    assert machine.iptables("-S", "INPUT")[1:] == ["-A INPUT -s 203.0.113.9/32 -j DROP"]


def test_update_changes_only_the_chosen_rule(machine):
    for port in ("80", "81", "82"):
        machine.iptables("-A", "INPUT", "-p", "tcp", "--dport", port, "-j", "ACCEPT")
    machine.cli("4", INPUT, "2", "udp", "53", "DROP", "y")
    assert machine.iptables("-S", "INPUT")[1:] == [
        "-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT",
        "-A INPUT -p udp -m udp --dport 53 -j DROP",
        "-A INPUT -p tcp -m tcp --dport 82 -j ACCEPT",
    ]


def test_delete_removes_only_the_chosen_rule(machine):
    for port in ("80", "81", "82"):
        machine.iptables("-A", "INPUT", "-p", "tcp", "--dport", port, "-j", "ACCEPT")
    machine.cli("5", INPUT, "2", "y")
    assert machine.iptables("-S", "INPUT")[1:] == [
        "-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT",
        "-A INPUT -p tcp -m tcp --dport 82 -j ACCEPT",
    ]


def test_restore_brings_back_rules_chains_and_policies(machine):
    machine.iptables("-N", "CUSTOM")
    machine.iptables(
        "-A", "CUSTOM", "-m", "comment", "--comment", "two words", "-j", "DROP"
    )
    machine.iptables("-P", "FORWARD", "DROP")
    before = machine.iptables("-S")
    machine.cli("6")
    machine.reset()
    machine.cli("3", INPUT, "tcp", "22", "DROP", "y")
    output = machine.cli("7", "1", "y")
    assert "Rules restored successfully." in output
    assert machine.iptables("-S") == before


def test_backup_with_a_syntax_error_is_refused_by_the_test_step(machine):
    (machine.app / "backups").mkdir()
    (machine.app / "backups" / "a.rules").write_text(
        EMPTY.replace("COMMIT", "not a rule\nCOMMIT")
    )
    assert "not a valid backup" in machine.cli("7", "1", "y")


def test_backup_with_a_missing_chain_changes_nothing(machine):
    """The nft variant accepts this in --test and only refuses it when applying."""
    machine.iptables("-A", "INPUT", "-p", "tcp", "--dport", "22", "-j", "ACCEPT")
    before = machine.iptables("-S")
    (machine.app / "backups").mkdir()
    (machine.app / "backups" / "a.rules").write_text(
        EMPTY.replace("COMMIT", "-A INPUT -j NOWHERE\nCOMMIT")
    )
    output = machine.cli("7", "1", "y")
    assert "Rules restored successfully." not in output
    assert machine.iptables("-S") == before


def test_rule_number_past_the_end_changes_nothing(machine):
    machine.iptables("-A", "INPUT", "-p", "tcp", "--dport", "22", "-j", "ACCEPT")
    before = machine.iptables("-S")
    assert "Rule 2 does not exist." in machine.cli("5", INPUT, "2")
    assert machine.iptables("-S") == before


def test_chosen_rule_is_shown_as_iptables_stores_it(machine):
    machine.iptables("-A", "INPUT", "-p", "tcp", "--dport", "22", "-j", "ACCEPT")
    output = machine.cli("5", INPUT, "1", "n")
    assert "Current rule: -A INPUT -p tcp -m tcp --dport 22 -j ACCEPT" in output


def test_first_change_on_an_empty_firewall_has_a_usable_backup(machine):
    machine.cli("3", INPUT, "tcp", "22", "DROP", "y")
    [backup] = (machine.app / "backups").iterdir()
    content = backup.read_text()
    assert "*filter" in content
    assert content.rstrip().splitlines()[-1].startswith(("COMMIT", "# Completed"))


def test_very_first_change_can_be_undone(machine):
    """In a new namespace, where iptables has not created its tables yet."""
    create = ("3", INPUT, "tcp", "22", "DROP", "y")
    output = machine.fresh_cli(*create, "1", "7", "1", "y", "1")
    changed, restored = output.split("Rules restored successfully.")
    assert "dpt:22" in changed
    assert "Chain INPUT (policy ACCEPT" in restored
    assert "dpt:22" not in restored


def test_line_separator_in_a_comment_does_not_shift_rule_numbers(machine):
    comment = "a\u2028-A INPUT -j DROP"
    machine.iptables(
        "-A", "INPUT", "-m", "comment", "--comment", comment, "-j", "ACCEPT"
    )
    machine.iptables("-A", "INPUT", "-s", "192.0.2.7", "-j", "DROP")
    output = machine.cli("5", INPUT, "2", "y")
    assert "Current rule: -A INPUT -s 192.0.2.7/32 -j DROP" in output
    [left] = [line for line in machine.iptables("-S", "INPUT") if "-A" in line]
    assert "a\u2028" in left


def test_newline_in_a_comment_stops_numbered_changes(machine):
    comment = "a\n-A INPUT -j DROP\nb"
    machine.iptables(
        "-A", "INPUT", "-m", "comment", "--comment", comment, "-j", "ACCEPT"
    )
    before = machine.iptables("-S")
    assert "line break" in machine.cli("5", INPUT, "2", "y")
    assert machine.iptables("-S") == before


def test_ambiguous_quotes_never_select_the_wrong_rule(machine):
    """An interface named with a quote pairs with the quote that opens the comment."""
    comment = " a\n-A INPUT -j DROP\n#b"
    machine.iptables(
        *("-A", "INPUT", "-i", '"', "-m", "comment", "--comment", comment),
        *("-j", "ACCEPT"),
    )
    machine.iptables("-A", "INPUT", "-s", "192.0.2.7", "-j", "DROP")
    before = machine.iptables("-S")
    assert "cannot be identified" in machine.cli("5", INPUT, "2", "y")
    assert machine.iptables("-S") == before
