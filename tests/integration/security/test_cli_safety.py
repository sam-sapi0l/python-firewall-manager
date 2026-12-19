"""Scope: process boundary. What really reaches iptables and the disk."""


def test_shell_metacharacters_are_never_executed(cli):
    result = cli("3", "1", "tcp; touch pwned", "0")
    assert not (result.app / "pwned").exists()
    assert result.calls == [["iptables", "-w", "5", "-L", "-n"]]


def test_declined_change_leaves_no_trace(cli):
    result = cli("3", "1", "tcp", "443", "ACCEPT", "n", "0")
    assert result.calls == [["iptables", "-w", "5", "-L", "-n"]]
    assert not (result.app / "backups").exists()
    assert not (result.app / "logs").exists()


def test_failed_backup_stops_the_change(cli):
    result = cli("5", "1", "1", "y", "0", fail="iptables-save")
    assert result.calls[-1] == ["iptables-save"]
    assert "Rule deletion aborted because backup failed." in result.output


def test_files_are_written_only_to_backups_and_logs(cli):
    before = {"firewall-manager.py", "firewall_manager"}
    result = cli("3", "1", "tcp", "443", "ACCEPT", "y", "0")
    assert {p.name for p in result.app.iterdir()} - before == {"backups", "logs"}
