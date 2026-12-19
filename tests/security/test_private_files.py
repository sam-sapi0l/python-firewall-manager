"""Scope: files written by the tool. Names, permissions and partial writes."""

import os
import stat
from datetime import datetime

import pytest

from firewall_manager import audit, backup


@pytest.fixture(autouse=True)
def permissive_umask():
    previous = os.umask(0)
    yield
    os.umask(previous)


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def test_backups_in_the_same_second_are_all_kept(firewall, monkeypatch):
    class Frozen(datetime):
        @classmethod
        def now(cls):
            return cls(2026, 1, 2, 3, 4, 5)

    monkeypatch.setattr(backup, "datetime", Frozen)
    contents = [f"# {n}\n{firewall.saved}" for n in ("first", "second", "third")]
    for content in contents:
        firewall.saved = content
        assert backup.backup_rules() is True
    saved = sorted(firewall.backups.iterdir())
    assert [p.read_text() for p in saved] == contents
    assert [p.name.removeprefix("iptables_backup_20260102_030405") for p in saved] == [
        ".rules",
        "_02.rules",
        "_03.rules",
    ]


def test_backup_file_is_private(firewall):
    backup.backup_rules()
    [saved] = firewall.backups.iterdir()
    assert mode(saved) == 0o600


def test_backup_directory_is_private(firewall):
    backup.backup_rules()
    assert mode(firewall.backups) == 0o700


def test_log_file_is_private(firewall):
    audit.write_audit_log("TEST")
    assert mode(firewall.log) == 0o600


def test_log_directory_is_private(firewall):
    audit.write_audit_log("TEST")
    assert mode(firewall.log.parent) == 0o700


def test_files_left_open_by_older_versions_are_closed(firewall):
    firewall.log.parent.mkdir(mode=0o777)
    firewall.log.write_text("old entry\n")
    audit.write_audit_log("TEST")
    assert (mode(firewall.log.parent), mode(firewall.log)) == (0o700, 0o600)
    assert firewall.log.read_text().startswith("old entry\n")


def test_log_is_not_written_through_a_symlink(firewall, tmp_path, capsys):
    target = tmp_path / "target"
    target.write_text("untouched")
    firewall.log.parent.mkdir()
    firewall.log.symlink_to(target)
    audit.write_audit_log("TEST")
    assert target.read_text() == "untouched"
    assert "not logged" in capsys.readouterr().out


def test_backup_directory_may_not_be_a_symlink(firewall, tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    firewall.backups.symlink_to(target)
    assert backup.backup_rules() is False
    assert list(target.iterdir()) == []


def test_unusable_backup_directory_is_reported_and_not_raised(firewall, capsys):
    firewall.backups.write_text("a file, not a directory")
    assert backup.backup_rules() is False
    assert "Failed to write backup file" in capsys.readouterr().out


def test_partial_backup_is_removed(firewall, monkeypatch):
    def full_disk(fd):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "fsync", full_disk)
    assert backup.backup_rules() is False
    assert list(firewall.backups.iterdir()) == []
