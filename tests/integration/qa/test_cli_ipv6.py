"""Scope: IPv6 mode of the whole CLI as a process, with fake binaries."""


def test_create_in_ipv6_mode(cli):
    result = cli("8", "3", "1", "any", "DROP", "2001:db8::9", "", "", "", "y", "0")
    assert result.code == 0
    assert result.calls[-1] == ["ip6tables", "-w", "5", "-A", "INPUT"] + [
        "-s",
        "2001:db8::9",
        "-j",
        "DROP",
    ]


def test_backup_then_restore_in_ipv6_mode(cli):
    saved = cli("8", "6", "0")
    [backup] = (saved.app / "backups").iterdir()
    restored = cli("8", "7", "1", "y", "0")
    assert restored.calls[-1] == ["ip6tables-restore"]
    assert restored.stdin["ip6tables-restore"] == backup.read_text() != ""


def test_tool_starts_in_ipv4_mode(cli):
    assert "MANAGER (IPv4)" in cli("0").output
