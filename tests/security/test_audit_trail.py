"""Scope: audit log. Failures are recorded and entries cannot be forged."""

import pytest

from firewall_manager import audit, backup, rules


def last_entry(firewall):
    return firewall.log.read_text().splitlines()[-1].split(maxsplit=2)[2]


@pytest.mark.parametrize(
    ("action", "answers", "flag", "entry"),
    [
        pytest.param(
            rules.create_rule,
            ("1", "tcp", "443", "ACCEPT", "y"),
            "-A",
            "FAILED CREATE chain=INPUT protocol=tcp port=443 action=ACCEPT",
            id="create",
        ),
        pytest.param(
            rules.update_rule,
            ("1", "2", "udp", "53", "DROP", "y"),
            "-R",
            "FAILED UPDATE chain=INPUT rule_number=2 protocol=udp port=53 action=DROP",
            id="update",
        ),
        pytest.param(
            rules.delete_rule,
            ("1", "3", "y"),
            "-D",
            "FAILED DELETE chain=INPUT rule_number=3",
            id="delete",
        ),
    ],
)
def test_failed_change_is_logged(firewall, action, answers, flag, entry):
    firewall.fail = f"iptables -w 5 {flag}"
    firewall.answer(*answers)
    action()
    assert last_entry(firewall) == entry


def test_failed_backup_is_logged(firewall):
    firewall.fail = "iptables-save"
    backup.backup_rules()
    assert last_entry(firewall) == "FAILED BACKUP"


def test_rejected_restore_is_logged(firewall):
    firewall.backups.mkdir()
    (firewall.backups / "a.rules").write_text(firewall.saved)
    firewall.fail = "iptables-restore --test"
    firewall.answer("1", "y")
    backup.restore_rules()
    assert last_entry(firewall) == "FAILED RESTORE file=a.rules"


def test_restore_that_fails_while_applying_is_logged(firewall):
    firewall.backups.mkdir()
    (firewall.backups / "a.rules").write_text(firewall.saved)
    firewall.answer("1", "y")

    def fail_next(command):
        if command == ["iptables-save"]:
            firewall.fail = "iptables-restore"

    firewall.after = fail_next
    backup.restore_rules()
    assert last_entry(firewall) == "FAILED RESTORE file=a.rules"


def test_line_breaks_cannot_forge_an_entry(firewall):
    audit.write_audit_log("RESTORE file=x\n2026-01-01 00:00:00 DELETE chain=INPUT")
    assert len(firewall.log.read_text().splitlines()) == 1


def test_unwritable_log_is_announced(firewall, capsys):
    firewall.log.parent.write_text("a file, not a directory")
    audit.write_audit_log("TEST")
    assert "Warning: this operation was not logged" in capsys.readouterr().out


def test_backup_that_cannot_be_written_is_logged(firewall):
    firewall.backups.write_text("a file, not a directory")
    backup.backup_rules()
    assert last_entry(firewall) == "FAILED BACKUP"


def test_unreadable_backup_is_logged(firewall):
    firewall.backups.mkdir()
    (firewall.backups / "a.rules").write_bytes(b"\xff\xfe\x00")
    firewall.answer("1", "y")
    backup.restore_rules()
    assert last_entry(firewall) == "FAILED RESTORE file=a.rules"


def test_successful_update_is_logged(firewall):
    firewall.answer("1", "2", "udp", "53", "DROP", "y")
    rules.update_rule()
    assert last_entry(firewall) == (
        "UPDATE chain=INPUT rule_number=2 protocol=udp port=53 action=DROP"
    )


def test_successful_delete_is_logged(firewall):
    firewall.answer("1", "3", "y")
    rules.delete_rule()
    assert last_entry(firewall) == "DELETE chain=INPUT rule_number=3"
