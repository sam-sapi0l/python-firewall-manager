"""Scope: IPv6 mode. The same operations, with the ip6tables programs."""

import re

import pytest

from firewall_manager import backup, menu, rules
from firewall_manager.commands import IPV4, IPV6
from firewall_manager.rule import parse_address


@pytest.mark.parametrize(
    ("typed", "expected"),
    [
        pytest.param("2001:db8::1", "2001:db8::1", id="address"),
        pytest.param("2001:DB8:0:0::1", "2001:db8::1", id="shortened"),
        pytest.param("2001:db8::1/128", "2001:db8::1", id="single-address-prefix"),
        pytest.param("2001:db8::1/64", "2001:db8::/64", id="network"),
        pytest.param("::1", "::1", id="loopback"),
        pytest.param("fe80::/10", "fe80::/10", id="link-local"),
    ],
)
def test_ipv6_address_is_accepted(typed, expected):
    assert parse_address(typed, 6) == expected


def test_create(firewall):
    firewall.answer("1", "tcp", "443", "ACCEPT", "y")
    rules.create_rule(IPV6)
    assert firewall.changes() == [
        ["ip6tables", "-w", "5", "-A", "INPUT"]
        + ["-p", "tcp", "--dport", "443", "-j", "ACCEPT"]
    ]


def test_create_with_addresses(firewall):
    addresses = ("2001:db8::/32", "2001:db8::7")
    firewall.answer("1", "tcp", "443", "ACCEPT", "f", *addresses, "", "", "y")
    rules.create_rule(IPV6)
    [change] = firewall.changes()
    assert change[change.index("-s") + 1] == "2001:db8::/32"
    assert change[change.index("-d") + 1] == "2001:db8::7"


def test_update(firewall):
    firewall.answer("1", "2", "udp", "53", "DROP", "y")
    rules.update_rule(IPV6)
    [change] = firewall.changes()
    assert change[:6] == ["ip6tables", "-w", "5", "-R", "INPUT", "2"]


def test_delete(firewall):
    firewall.answer("1", "2", "y")
    rules.delete_rule(IPV6)
    assert firewall.changes() == [["ip6tables", "-w", "5", "-D", "INPUT", "2"]]


def test_backup_has_its_own_name(firewall):
    assert backup.backup_rules(IPV6) is True
    assert firewall.calls == [["ip6tables-save"]]
    [saved] = firewall.backups.iterdir()
    assert re.fullmatch(r"ip6tables_backup_\d{8}_\d{6}\.rules", saved.name)


def test_unused_ipv6_firewall_is_saved_as_an_empty_filter_table(firewall):
    firewall.saved = ""
    assert backup.backup_rules(IPV6) is True
    assert firewall.calls[-1] == ["ip6tables", "-w", "5", "-S"]
    [saved] = firewall.backups.iterdir()
    assert saved.read_text() == "# family=ipv6\n" + backup.UNUSED_FILTER_TABLE


def test_restore(firewall):
    content = "# family=ipv6\n" + firewall.saved
    firewall.backups.mkdir()
    (firewall.backups / "ip6tables_backup_a.rules").write_text(content)
    firewall.answer("1", "y")
    backup.restore_rules(IPV6)
    assert firewall.calls == [
        ["ip6tables-restore", "--test"],
        ["ip6tables-save"],
        ["ip6tables-restore"],
    ]
    assert firewall.stdin == [content, content]


def test_menu_switches_both_ways_and_names_the_active_family(firewall, capsys):
    firewall.answer("8", "2", "8", "2", "0")
    menu.menu_options()
    assert [call[0] for call in firewall.calls] == ["ip6tables", "iptables"]
    titles = re.findall(r"MANAGER \((IPv\d)\)", capsys.readouterr().out)
    assert titles == ["IPv4", "IPv6", "IPv6", "IPv4", "IPv4"]


@pytest.mark.parametrize(("family", "other"), [(IPV4, "IPv6"), (IPV6, "IPv4")])
def test_menu_offers_the_other_family(firewall, capsys, family, other):
    firewall.answer(*(["8"] if family is IPV6 else []), "0")
    menu.menu_options()
    last_menu = capsys.readouterr().out.rpartition("MANAGER")[2]
    assert f"8 - Switch to {other}" in last_menu
