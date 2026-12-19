"""Scope: confirmation, backup-before-change and audit trail."""

import os

import pytest

from firewall_manager import backup, commands, rules

ACTIONS = [
    pytest.param(rules.create_rule, ("1", "tcp", "443", "ACCEPT"), "-A", id="create"),
    pytest.param(
        rules.update_rule, ("1", "1", "tcp", "443", "ACCEPT"), "-R", id="update"
    ),
    pytest.param(rules.delete_rule, ("1", "1"), "-D", id="delete"),
]


@pytest.mark.parametrize(("action", "answers", "flag"), ACTIONS)
def test_nothing_changes_without_an_explicit_yes(firewall, action, answers, flag):
    firewall.answer(*answers, "")
    action()
    assert firewall.changes() == []


@pytest.mark.parametrize(("action", "answers", "flag"), ACTIONS)
def test_change_is_aborted_when_the_backup_fails(firewall, action, answers, flag):
    firewall.fail = "iptables-save"
    firewall.answer(*answers, "y")
    action()
    assert firewall.changes() == []


@pytest.mark.parametrize(("action", "answers", "flag"), ACTIONS)
def test_backup_runs_before_the_change(firewall, action, answers, flag):
    firewall.answer(*answers, "y")
    action()
    commands_run = [c[0] if c[0] == "iptables-save" else c[3] for c in firewall.calls]
    assert commands_run.index("iptables-save") < commands_run.index(flag)


@pytest.mark.parametrize(("action", "answers", "flag"), ACTIONS)
def test_command_shown_is_the_command_run(firewall, capsys, action, answers, flag):
    firewall.answer(*answers, "y")
    action()
    assert " ".join(firewall.changes()[0]) in capsys.readouterr().out.splitlines()


@pytest.mark.parametrize(("action", "answers", "flag"), ACTIONS)
def test_failed_change_is_not_logged_as_done(firewall, action, answers, flag):
    firewall.fail = f"iptables -w 5 {flag}"
    firewall.answer(*answers, "y")
    action()
    saved, failed = firewall.log.read_text().splitlines()
    assert " BACKUP file=" in saved
    assert " FAILED " in failed


def test_successful_change_is_logged_with_its_details(firewall):
    firewall.answer("1", "tcp", "443", "ACCEPT", "y")
    rules.create_rule()
    last = firewall.log.read_text().splitlines()[-1]
    assert last.endswith(" CREATE chain=INPUT protocol=tcp port=443 action=ACCEPT")


def test_restore_needs_an_explicit_yes(firewall):
    firewall.backups.mkdir()
    (firewall.backups / "a.rules").write_text(firewall.saved)
    firewall.answer("1", "no")
    backup.restore_rules()
    assert firewall.calls == []


def test_restore_is_aborted_when_the_current_rules_cannot_be_saved(firewall):
    firewall.backups.mkdir()
    (firewall.backups / "a.rules").write_text(firewall.saved)
    firewall.fail = "iptables-save"
    firewall.answer("1", "y")
    backup.restore_rules()
    assert firewall.changes() == []


def test_restore_rejects_number_zero(firewall):
    firewall.backups.mkdir()
    (firewall.backups / "a.rules").write_text(firewall.saved)
    firewall.answer("0")
    backup.restore_rules()
    assert firewall.calls == []


def test_root_check_refuses_other_users(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert commands.check_root() is False


def test_restore_rejects_a_number_past_the_end(firewall, capsys):
    firewall.backups.mkdir()
    (firewall.backups / "a.rules").write_text(firewall.saved)
    firewall.answer("2")
    backup.restore_rules()
    assert "Invalid backup number." in capsys.readouterr().out
    assert firewall.calls == []


def test_log_keeps_earlier_entries(firewall):
    firewall.answer("1", "tcp", "443", "ACCEPT", "y")
    rules.create_rule()
    entries = firewall.log.read_text().splitlines()
    assert [entry.split()[2] for entry in entries] == ["BACKUP", "CREATE"]
