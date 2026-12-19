"""Scope: files the tool reads or appends to. Only plain files of its own user."""

import os
import signal

import pytest

from firewall_manager import audit, backup, files, rules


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


def test_named_pipe_is_refused_without_waiting(tmp_path):
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    signal.alarm(5)  # ends the run if opening the pipe ever waits again
    try:
        with pytest.raises(OSError, match="not a plain file"):
            files.read_private_file(pipe)
    finally:
        signal.alarm(0)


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


def test_file_ownership_is_checked_apart_from_its_directory(tmp_path, monkeypatch):
    file = tmp_path / "file"
    file.write_text("x")
    monkeypatch.setattr(os, "getuid", lambda: file.stat().st_uid + 1)
    with pytest.raises(OSError, match="belongs to another user"):
        files.read_private_file(file)


def test_directory_of_another_user_is_refused_and_left_alone(tmp_path, monkeypatch):
    directory = tmp_path / "backups"
    directory.mkdir()
    directory.chmod(0o755)
    monkeypatch.setattr(os, "getuid", lambda: directory.stat().st_uid + 1)
    with pytest.raises(OSError, match="belongs to another user"):
        files.ensure_private_dir(directory)
    assert directory.stat().st_mode & 0o777 == 0o755


@pytest.mark.parametrize("mode", [0o620, 0o602], ids=["group", "others"])
def test_backup_that_others_can_change_is_refused(stored, capsys, mode):
    stored.file.write_text(stored.saved)
    stored.file.chmod(mode)
    backup.restore_rules()
    assert stored.calls == []
    assert "can be changed by other users" in capsys.readouterr().out


def test_backup_too_large_to_restore_stops_the_change(firewall):
    firewall.saved += "#" * (11 * 1024 * 1024)
    firewall.answer("1", "tcp", "443", "ACCEPT", "y")
    rules.create_rule()
    assert firewall.changes() == []
    assert list(firewall.backups.iterdir()) == []


def test_log_that_fails_after_the_change_is_announced(firewall, capsys):
    def break_log(command):
        if "-A" in command:
            firewall.log.unlink()
            firewall.log.mkdir()

    firewall.after = break_log
    firewall.answer("1", "tcp", "443", "ACCEPT", "y")
    rules.create_rule()
    output = capsys.readouterr().out
    assert "Rule created successfully." in output
    assert "Warning: this operation was not logged" in output


def test_log_file_of_another_user_is_refused_in_an_own_directory(firewall, monkeypatch):
    firewall.log.parent.mkdir()
    firewall.log.write_text("")
    foreign = firewall.log.stat()
    real_fstat = os.fstat

    def fstat(fd):
        info = real_fstat(fd)
        if info.st_ino != foreign.st_ino:
            return info
        fields = list(info)
        fields[4] += 1  # st_uid
        return os.stat_result(fields)

    monkeypatch.setattr(os, "fstat", fstat)
    assert audit.write_audit_log("TEST") is False
    assert firewall.log.read_text() == ""


def test_backup_appears_only_when_complete(tmp_path, monkeypatch):
    seen = []
    real_fsync = os.fsync

    def fsync(fd):
        seen.append([path.name for path in tmp_path.glob("*.rules")])
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    files.create_private_file(tmp_path / "a.rules", "content")
    assert seen[0] == []
    assert [path.name for path in tmp_path.iterdir()] == ["a.rules"]
    assert files.read_private_file(tmp_path / "a.rules") == "content"


def test_existing_backup_is_never_replaced(tmp_path):
    (tmp_path / "a.rules").write_text("old")
    with pytest.raises(FileExistsError):
        files.create_private_file(tmp_path / "a.rules", "new")
    assert [path.name for path in tmp_path.iterdir()] == ["a.rules"]
    assert (tmp_path / "a.rules").read_text() == "old"
