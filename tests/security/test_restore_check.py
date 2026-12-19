"""Scope: restore. A backup is tested before it replaces the current rules."""

import pytest

from firewall_manager import backup


@pytest.fixture
def stored(firewall):
    firewall.backups.mkdir()
    (firewall.backups / "a.rules").write_text(firewall.saved)
    firewall.answer("1", "y")
    return firewall


def test_backup_is_tested_before_it_is_applied(stored):
    backup.restore_rules()
    assert stored.calls == [
        ["iptables-restore", "--test"],
        ["iptables-save"],
        ["iptables-restore"],
    ]


def test_rejected_backup_is_never_applied(stored, capsys):
    stored.fail = "iptables-restore --test"
    backup.restore_rules()
    assert stored.calls == [["iptables-restore", "--test"]]
    output = capsys.readouterr().out
    assert "not a valid backup" in output
    assert "simulated failure" in output


def test_content_applied_is_the_content_tested(stored):
    def swap_file_after_test(command):
        if "--test" in command:
            (stored.backups / "a.rules").write_text("swapped")

    stored.after = swap_file_after_test
    backup.restore_rules()
    assert stored.stdin == [stored.saved] * 2


def test_binary_file_is_refused(stored):
    (stored.backups / "a.rules").write_bytes(b"\xff\xfe\x00")
    backup.restore_rules()
    assert stored.calls == []


@pytest.mark.parametrize(
    "content",
    [
        pytest.param("", id="empty-backup-from-older-versions"),
        pytest.param("*nat\n:PREROUTING ACCEPT [0:0]\nCOMMIT\n", id="no-filter-table"),
        pytest.param("*filter\n:INPUT ACCEPT [0:0]\n", id="truncated"),
        pytest.param("*filter\n   \nCOMMIT\n", id="blank-line-with-spaces"),
    ],
)
def test_incomplete_backup_is_refused_before_any_command(stored, capsys, content):
    (stored.backups / "a.rules").write_text(content)
    backup.restore_rules()
    assert stored.calls == []
    assert "not a valid backup" in capsys.readouterr().out
