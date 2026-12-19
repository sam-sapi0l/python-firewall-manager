"""Scope: the whole CLI as a process, with fake iptables binaries."""


def test_exit_option_ends_cleanly(cli):
    result = cli("0")
    assert result.code == 0
    assert result.output.endswith("Exiting...\n")


def test_module_entry_point_shows_the_same_menu(cli):
    assert cli("0", entry=("-m", "firewall_manager")).output == cli("0").output


def test_unknown_option_returns_to_the_menu(cli):
    result = cli("9", "0")
    assert "Invalid option." in result.output
    assert result.output.count("IPTABLES MANAGER") == 2


def test_option_1_lists_rules(cli):
    assert cli("1", "0").calls == [
        ["iptables", "-w", "5", "-L", "-n", "-v", "--line-numbers"]
    ]


def test_option_2_lists_chains(cli):
    assert "3 - DOCKER-USER" in cli("2", "0").output


def test_option_3_creates_a_rule(cli):
    result = cli("3", "1", "tcp", "443", "ACCEPT", "y", "0")
    assert result.calls[-1] == [
        "iptables",
        "-w",
        "5",
        "-A",
        "INPUT",
        "-p",
        "tcp",
        "--dport",
        "443",
        "-j",
        "ACCEPT",
    ]


def test_option_4_updates_a_rule(cli):
    result = cli("4", "1", "2", "udp", "53", "DROP", "y", "0")
    assert [
        "iptables",
        "-w",
        "5",
        "-R",
        "INPUT",
        "2",
        "-p",
        "udp",
        "--dport",
        "53",
        "-j",
        "DROP",
    ] in (result.calls)


def test_option_5_deletes_a_rule(cli):
    assert ["iptables", "-w", "5", "-D", "FORWARD", "1"] in cli(
        "5", "2", "1", "y", "0"
    ).calls


def test_backup_then_restore_returns_the_same_rules(cli):
    saved = cli("6", "0")
    [backup] = (saved.app / "backups").iterdir()
    restored = cli("7", "1", "y", "0")
    assert restored.calls[-1] == ["iptables-restore"]
    assert restored.stdin["iptables-restore"] == backup.read_text() != ""
