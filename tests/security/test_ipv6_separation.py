"""Scope: IPv4 and IPv6 never mix: programs, addresses, backups and log entries."""

import pytest

from firewall_manager import backup, menu, rules
from firewall_manager.commands import IPV4, IPV6
from firewall_manager.rule import parse_address

# Menu option and answers, and how many changes they make. The last group restores the only backup on the list.
OPERATIONS = [
    pytest.param(("1",), 0, id="list-rules"),
    pytest.param(("2",), 0, id="list-chains"),
    pytest.param(("3", "1", "tcp", "443", "ACCEPT", "y"), 1, id="create"),
    pytest.param(("4", "1", "2", "tcp", "443", "DROP", "y"), 1, id="update"),
    pytest.param(("5", "1", "2", "y"), 1, id="delete"),
    pytest.param(("6",), 0, id="backup"),
    pytest.param(("6", "7", "1", "y"), 1, id="restore"),
]


@pytest.mark.parametrize("saved", ["full", "unused"])
@pytest.mark.parametrize(
    ("switch", "program"), [((), "iptables"), (("8",), "ip6tables")], ids=["v4", "v6"]
)
@pytest.mark.parametrize(("answers", "changes"), OPERATIONS)
def test_each_operation_uses_one_family_only(
    firewall, switch, program, answers, changes, saved
):
    if saved == "unused":
        firewall.saved = ""
    firewall.answer(*switch, *answers, "0")
    menu.menu_options()
    assert firewall.calls
    assert len(firewall.changes()) == changes
    assert {call[0].split("-")[0] for call in firewall.calls} == {program}


@pytest.mark.parametrize(
    ("text", "version"),
    [
        pytest.param("2001:db8::1", 4, id="v6-address-in-v4"),
        pytest.param("192.0.2.1", 6, id="v4-address-in-v6"),
        pytest.param("::/0", 6, id="matches-everything"),
        pytest.param("2001:db8::/129", 6, id="prefix-too-long"),
        pytest.param("2001:db8::/", 6, id="empty-prefix"),
        pytest.param("2001:db8::/+64", 6, id="signed-prefix"),
        pytest.param("2001:db8::/٦٤", 6, id="non-ascii-prefix"),
        pytest.param("2001:db8::/ffff::", 6, id="mask"),
        pytest.param("fe80::1%eth0", 6, id="zone"),
        pytest.param("fe80::1%-j", 6, id="option-in-zone"),
        pytest.param("[2001:db8::1]", 6, id="brackets"),
        pytest.param("2001:db8::1,2001:db8::2", 6, id="list"),
        pytest.param("! 2001:db8::1", 6, id="negation"),
        pytest.param("example.com", 6, id="host-name"),
        pytest.param("-j", 6, id="option"),
    ],
)
def test_address_is_refused(text, version):
    with pytest.raises(ValueError, match="Invalid address"):
        parse_address(text, version)


@pytest.mark.parametrize(
    ("family", "example"), [(IPV4, "192.0.2.1"), (IPV6, "2001:db8::1")]
)
def test_message_shows_an_address_of_the_right_family(
    firewall, capsys, family, example
):
    firewall.answer("1", "any", "DROP", "nonsense")
    rules.create_rule(family)
    assert example in capsys.readouterr().out
    assert firewall.changes() == []


@pytest.mark.parametrize(
    ("family", "shown", "hidden"),
    [
        (IPV4, "iptables_backup_a.rules", "ip6tables_backup_b.rules"),
        (IPV6, "ip6tables_backup_b.rules", "- iptables_backup_a.rules"),
    ],
    ids=["v4", "v6"],
)
def test_only_backups_of_the_active_family_are_offered(
    firewall, capsys, family, shown, hidden
):
    firewall.backups.mkdir()
    for name in ("iptables_backup_a.rules", "ip6tables_backup_b.rules"):
        (firewall.backups / name).write_text(firewall.saved)
    firewall.answer("2")
    backup.restore_rules(family)
    output = capsys.readouterr().out
    assert f"1 - {shown}" in output
    assert hidden not in output
    assert "Invalid backup number." in output


@pytest.mark.parametrize(
    ("action", "answers", "entry"),
    [
        (rules.create_rule, ("1", "tcp", "443", "DROP", "y"), "CREATE family=ipv6 "),
        (
            rules.update_rule,
            ("1", "2", "tcp", "443", "DROP", "y"),
            "UPDATE family=ipv6 ",
        ),
        (rules.delete_rule, ("1", "2", "y"), "DELETE family=ipv6 "),
    ],
    ids=["create", "update", "delete"],
)
def test_log_tells_ipv6_changes_apart(firewall, action, answers, entry):
    firewall.answer(*answers)
    action(IPV6)
    assert entry in firewall.log.read_text()


def break_save(firewall):
    firewall.fail = "ip6tables-save"


def break_output(firewall):
    firewall.saved = "*filter\n"


def break_directory(firewall):
    firewall.backups.write_text("a file, not a directory")


@pytest.mark.parametrize("problem", [break_save, break_output, break_directory])
def test_failed_ipv6_backup_is_logged_as_ipv6(firewall, problem):
    problem(firewall)
    assert backup.backup_rules(IPV6) is False
    assert firewall.log.read_text().rstrip().endswith("FAILED BACKUP family=ipv6")


def test_menu_restores_the_backup_of_the_active_family(firewall):
    firewall.answer("8", "6", "7", "1", "y", "0")
    menu.menu_options()
    assert firewall.calls[-1] == ["ip6tables-restore"]


def test_failed_ipv6_backup_stops_the_change(firewall):
    firewall.fail = "ip6tables-save"
    firewall.answer("1", "tcp", "443", "DROP", "y")
    rules.create_rule(IPV6)
    assert firewall.changes() == []


def test_changed_ipv6_rules_stop_the_change(firewall):
    def another_program_inserts_a_rule(command):
        if command == ["ip6tables-save"]:
            firewall.rules.insert(0, "-A INPUT -j DROP")

    firewall.after = another_program_inserts_a_rule
    firewall.answer("1", "2", "y")
    rules.delete_rule(IPV6)
    assert firewall.changes() == []


IPV6_MARK = "# family=ipv6\n"


@pytest.mark.parametrize(
    ("family", "name", "mark"),
    [
        (IPV4, "old.rules", IPV6_MARK),
        (IPV4, "iptables_backup_a.rules", IPV6_MARK),
        (IPV6, "ip6tables_backup_a.rules", ""),
    ],
    ids=["v6-as-unknown-name", "v6-as-v4", "v4-as-v6"],
)
def test_renamed_backup_of_the_other_family_is_refused(
    firewall, capsys, family, name, mark
):
    """With policies only, the same content is valid for both programs."""
    firewall.backups.mkdir()
    (firewall.backups / name).write_text(mark + firewall.saved)
    firewall.answer("1", "y")
    backup.restore_rules(family)
    assert firewall.calls == []
    assert f"not an {family.name} backup" in capsys.readouterr().out


def test_backup_created_while_listing_is_not_offered_to_the_other_family(
    firewall, monkeypatch
):
    firewall.backups.mkdir()
    (firewall.backups / "iptables_backup_a.rules").write_text(firewall.saved)
    glob = type(firewall.backups).glob

    def glob_then_create(path, pattern):
        found = list(glob(path, pattern))
        (firewall.backups / "ip6tables_backup_b.rules").write_text(firewall.saved)
        return found

    monkeypatch.setattr(type(firewall.backups), "glob", glob_then_create)
    names = [path.name for path in backup.list_backups(IPV4)]
    assert names == ["iptables_backup_a.rules"]


def test_log_tells_ipv6_backup_and_restore_apart(firewall):
    firewall.answer("8", "6", "7", "1", "y", "0")
    menu.menu_options()
    entries = [line.split(" ", 2)[2] for line in firewall.log.read_text().splitlines()]
    assert [entry.split(" file=")[0] for entry in entries] == [
        "BACKUP family=ipv6",
        "BACKUP family=ipv6",
        "RESTORE family=ipv6",
    ]


@pytest.mark.parametrize("problem", ["unreadable", "refused", "not-applied"])
def test_failed_ipv6_restore_is_logged_as_ipv6(firewall, capsys, problem):
    firewall.backups.mkdir()
    file = firewall.backups / "ip6tables_backup_a.rules"
    file.write_text(IPV6_MARK + firewall.saved)
    message = {
        "unreadable": "Failed to read backup file",
        "refused": "not a valid backup",
        "not-applied": "Failed to restore rules",
    }[problem]

    def fail_after_the_test(command):
        firewall.fail = "ip6tables-restore"

    if problem == "unreadable":
        file.chmod(0o622)
    elif problem == "refused":
        firewall.fail = "ip6tables-restore --test"
    else:
        firewall.after = fail_after_the_test

    firewall.answer("1", "y")
    backup.restore_rules(IPV6)
    assert message in capsys.readouterr().out
    assert "FAILED RESTORE family=ipv6 file=" in firewall.log.read_text()
