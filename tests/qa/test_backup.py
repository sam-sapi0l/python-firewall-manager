"""Scope: backup.py. Content, naming and selection of backups."""

import re

from firewall_manager import backup


def test_backup_stores_iptables_save_output_unchanged(firewall):
    assert backup.backup_rules() is True
    [saved] = firewall.backups.iterdir()
    assert saved.read_text() == firewall.saved


def test_backup_name_carries_a_timestamp(firewall):
    backup.backup_rules()
    [saved] = firewall.backups.iterdir()
    assert re.fullmatch(r"iptables_backup_\d{8}_\d{6}\.rules", saved.name)


def test_failed_iptables_save_leaves_no_file(firewall):
    firewall.fail = "iptables-save"
    assert backup.backup_rules() is False
    assert not firewall.backups.exists()


def test_restore_sends_the_selected_file_to_iptables_restore(firewall):
    firewall.backups.mkdir()
    (firewall.backups / "a.rules").write_text("# first\n" + firewall.saved)
    (firewall.backups / "b.rules").write_text("# second\n" + firewall.saved)
    firewall.answer("2", "y")
    backup.restore_rules()
    assert firewall.calls[-1] == ["iptables-restore"]
    assert firewall.stdin == ["# second\n" + firewall.saved] * 2


def test_restore_without_backups_says_so(firewall, capsys):
    backup.restore_rules()
    assert "No backup files found." in capsys.readouterr().out
    assert firewall.calls == []


def test_restore_lists_only_rules_files(firewall, capsys):
    firewall.backups.mkdir()
    (firewall.backups / "a.rules").write_text(firewall.saved)
    (firewall.backups / "notes.txt").write_text(firewall.saved)
    firewall.answer("1", "n")
    backup.restore_rules()
    assert "notes.txt" not in capsys.readouterr().out


def test_failed_restore_shows_the_error(firewall, capsys):
    firewall.backups.mkdir()
    (firewall.backups / "a.rules").write_text(firewall.saved)
    firewall.answer("1", "y")

    def fail_after_the_test(command):
        firewall.fail = "iptables-restore"

    firewall.after = fail_after_the_test
    backup.restore_rules()
    output = capsys.readouterr().out
    assert "Failed to restore rules." in output
    assert "simulated failure" in output
