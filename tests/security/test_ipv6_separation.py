"""Scope: IPv4 and IPv6 never mix: programs, addresses, backups and log entries."""

import pytest

from firewall_manager import backup, menu, rules
from firewall_manager.commands import IPV4, IPV6
from firewall_manager.rule import parse_address

# Menu option and answers. The last group restores the only backup on the list.
OPERATIONS = [
    pytest.param(("1",), id="list-rules"),
    pytest.param(("2",), id="list-chains"),
    pytest.param(("3", "1", "tcp", "443", "ACCEPT", "y"), id="create"),
    pytest.param(("4", "1", "2", "tcp", "443", "DROP", "y"), id="update"),
    pytest.param(("5", "1", "2", "y"), id="delete"),
    pytest.param(("6",), id="backup"),
    pytest.param(("6", "7", "1", "y"), id="restore"),
]


@pytest.mark.parametrize("saved", ["full", "unused"])
@pytest.mark.parametrize(
    ("switch", "program"), [((), "iptables"), (("8",), "ip6tables")], ids=["v4", "v6"]
)
@pytest.mark.parametrize("answers", OPERATIONS)
def test_each_operation_uses_one_family_only(firewall, switch, program, answers, saved):
    if saved == "unused":
        firewall.saved = ""
    firewall.answer(*switch, *answers, "0")
    menu.menu_options()
    assert firewall.calls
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
