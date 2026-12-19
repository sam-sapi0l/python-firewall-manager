"""Scope: files the tool reads or appends to. Only plain files of its own user."""

import os

import pytest

from firewall_manager import audit, backup, rules


@pytest.fixture
def stored(firewall):
    firewall.backups.mkdir()
    firewall.file = firewall.backups / "a.rules"
    firewall.answer("1", "y")
    return firewall


def test_symlinked_backup_is_refused(stored, tmp_path):
    other = tmp_path / "other"
    other.write_text(stored.saved)
    stored.file.symlink_to(other)
    backup.restore_rules()
    assert stored.calls == []


def test_hard_linked_backup_is_refused(stored, tmp_path):
    other = tmp_path / "other"
    other.write_text(stored.saved)
    os.link(other, stored.file)
    backup.restore_rules()
    assert stored.calls == []


def test_named_pipe_is_refused_without_waiting(stored):
    os.mkfifo(stored.file)
    backup.restore_rules()
    assert stored.calls == []


def test_huge_backup_is_refused(stored):
    stored.file.write_text(stored.saved + "#" * (11 * 1024 * 1024))
    backup.restore_rules()
    assert stored.calls == []


def test_files_of_another_user_are_not_restored(stored, monkeypatch, capsys):
    stored.file.write_text(stored.saved)
    monkeypatch.setattr(os, "getuid", lambda: os.stat(stored.file).st_uid + 1)
    backup.restore_rules()
    assert stored.calls == []
    assert "belongs to another user" in capsys.readouterr().out


def test_log_of_another_user_is_not_used(firewall, monkeypatch, capsys):
    firewall.log.parent.mkdir()
    firewall.log.write_text("")
    owner = firewall.log.stat().st_uid
    monkeypatch.setattr(os, "getuid", lambda: owner + 1)
    assert audit.write_audit_log("TEST") is False
    assert firewall.log.read_text() == ""


def test_hard_linked_log_is_not_used(firewall, tmp_path):
    other = tmp_path / "other"
    other.write_text("")
    firewall.log.parent.mkdir()
    os.link(other, firewall.log)
    assert audit.write_audit_log("TEST") is False
    assert other.read_text() == ""


def test_change_stops_when_it_cannot_be_logged(firewall, capsys):
    firewall.log.parent.write_text("a file, not a directory")
    firewall.answer("1", "tcp", "443", "ACCEPT", "y")
    rules.create_rule()
    assert firewall.changes() == []
    assert "cannot be logged" in capsys.readouterr().out
