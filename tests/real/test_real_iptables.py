"""Scope: what real iptables does with the commands the CLI builds."""

INPUT, FORWARD = "1", "2"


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


def test_invalid_backup_changes_nothing(machine):
    machine.iptables("-A", "INPUT", "-p", "tcp", "--dport", "22", "-j", "ACCEPT")
    before = machine.iptables("-S")
    (machine.app / "backups").mkdir()
    (machine.app / "backups" / "a.rules").write_text(
        "*filter\n-A INPUT -j NOWHERE\nCOMMIT\n"
    )
    output = machine.cli("7", "1", "y")
    assert "not a valid backup" in output
    assert machine.iptables("-S") == before


def test_rejected_rule_is_reported(machine):
    output = machine.cli("5", INPUT, "1", "y")
    assert "Rule deleted successfully." not in output


def test_first_change_on_an_empty_firewall_has_a_usable_backup(machine):
    machine.cli("3", INPUT, "tcp", "22", "DROP", "y")
    [backup] = (machine.app / "backups").iterdir()
    content = backup.read_text()
    assert "*filter" in content
    assert content.rstrip().splitlines()[-1].startswith(("COMMIT", "# Completed"))


def test_very_first_backup_contains_the_filter_table(machine):
    """Uses a new namespace: the other tests already made iptables create its tables."""
    output = machine.fresh_cli("3", INPUT, "tcp", "22", "DROP", "y")
    assert "Rule created successfully." in output
    [backup] = (machine.app / "backups").iterdir()
    assert "*filter" in backup.read_text()
