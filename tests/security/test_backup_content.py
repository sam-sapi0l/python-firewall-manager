"""Scope: backup content. A backup that could not undo a change stops the change."""

from firewall_manager import backup, rules


def test_unused_firewall_is_saved_as_an_empty_filter_table(firewall):
    """With nft, iptables-save prints nothing until iptables creates its tables."""
    firewall.saved = ""
    assert backup.backup_rules() is True
    [saved] = firewall.backups.iterdir()
    assert saved.read_text().splitlines() == [
        "*filter",
        ":INPUT ACCEPT [0:0]",
        ":FORWARD ACCEPT [0:0]",
        ":OUTPUT ACCEPT [0:0]",
        "COMMIT",
    ]


def test_other_tables_are_kept_when_the_filter_table_is_added(firewall):
    firewall.saved = "*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n"
    backup.backup_rules()
    [saved] = firewall.backups.iterdir()
    assert saved.read_text().startswith(firewall.saved + "*filter\n")


def test_missing_filter_table_with_existing_rules_stops_the_change(firewall, capsys):
    firewall.saved = ""
    firewall.policies += "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n"
    firewall.answer("1", "tcp", "80", "DROP", "y")
    rules.create_rule()
    assert firewall.changes() == []
    assert "incomplete" in capsys.readouterr().out


def test_missing_filter_table_with_a_drop_policy_stops_the_change(firewall):
    firewall.saved = ""
    firewall.policies = firewall.policies.replace("INPUT ACCEPT", "INPUT DROP")
    assert backup.backup_rules() is False


def test_truncated_output_is_refused(firewall):
    firewall.saved = "*filter\n:INPUT ACCEPT [0:0]\n"
    assert backup.backup_rules() is False
    assert not firewall.backups.exists()


def test_incomplete_backup_is_logged_as_a_failure(firewall):
    firewall.saved = "*filter\n"
    backup.backup_rules()
    assert firewall.log.read_text().rstrip().endswith("FAILED BACKUP")
