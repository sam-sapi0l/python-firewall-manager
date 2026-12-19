"""Scope: what is read from UFW. Samples come from UFW 0.36.2."""

import pytest

from firewall_manager import ufw
from firewall_manager.ufw import Rule, parse_rule, read_ufw

ANY4, ANY6 = "0.0.0.0/0", "::/0"


def test_active_firewall_with_policies(programs):
    status = read_ufw()
    assert status.active
    assert status.ipv6
    assert (status.incoming, status.outgoing, status.routed) == (
        "deny",
        "allow",
        "disabled",
    )
    assert status.rules == ()


def test_inactive_firewall_still_lists_the_stored_rules(programs):
    programs.answers["ufw"] = (0, "Status: inactive\n", "")
    programs.write_rules(4, f"allow tcp 22 {ANY4} any {ANY4} in")
    status = read_ufw()
    assert not status.active
    assert status.incoming is None
    assert [rule.port for rule in status.rules] == ["22"]


@pytest.mark.parametrize(
    ("version", "line", "expected"),
    [
        (4, f"allow tcp 22 {ANY4} any {ANY4} in", {"protocol": "tcp", "port": "22"}),
        (6, f"allow tcp 22 {ANY6} any {ANY6} in", {"protocol": "tcp", "port": "22"}),
        (
            4,
            f"deny any any {ANY4} any 203.0.113.5 in",
            {"action": "deny", "source": "203.0.113.5"},
        ),
        (
            4,
            f"limit tcp 2222 {ANY4} any {ANY4} in_eth0",
            {
                "action": "limit",
                "protocol": "tcp",
                "port": "2222",
                "in_interface": "eth0",
            },
        ),
        (
            4,
            f"allow_log udp 6000:6007 {ANY4} any {ANY4} in",
            {"protocol": "udp", "port": "6000:6007", "log": "log"},
        ),
        (
            4,
            f"deny_log-all any any {ANY4} any {ANY4} in",
            {"action": "deny", "log": "log-all"},
        ),
        (
            4,
            f"allow tcp 80,443 {ANY4} any {ANY4} My%20App - in",
            {"protocol": "tcp", "port": "80,443", "app": "My App"},
        ),
        (
            4,
            f"allow udp any {ANY4} 53 {ANY4} - DNS in",
            {"protocol": "udp", "source_port": "53", "source_app": "DNS"},
        ),
        (
            4,
            f"reject any 25 {ANY4} any {ANY4} out",
            {"action": "reject", "direction": "out", "port": "25"},
        ),
        (
            4,
            f"allow any any {ANY4} any {ANY4} out_wg_0",
            {"direction": "out", "out_interface": "wg_0"},
        ),
        (
            4,
            f"route:allow tcp 80 10.0.0.2 any {ANY4} in_eth0!out_eth1",
            {
                "direction": "routed",
                "protocol": "tcp",
                "port": "80",
                "destination": "10.0.0.2",
                "in_interface": "eth0",
                "out_interface": "eth1",
            },
        ),
        (
            6,
            "allow tcp 443 2001:db8:1:2:3:4:5:6 any 2001:db8::/32 in",
            {
                "protocol": "tcp",
                "port": "443",
                "destination": "2001:db8:1:2:3:4:5:6",
                "source": "2001:db8::/32",
            },
        ),
        (
            4,
            f"allow tcp 22 {ANY4} any {ANY4} in comment=73736820c3a9",
            {"protocol": "tcp", "port": "22", "comment": "ssh é"},
        ),
    ],
)
def test_rule(version, line, expected):
    fields = {"version": version, "action": "allow", "direction": "in", **expected}
    assert parse_rule(line, version) == Rule(**fields)


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("10.0.0.0/255.0.255.0", "10.0.0.0/255.0.255.0"),
        ("0.0.2.3/0.0.255.255", "0.0.2.3/0.0.255.255"),
        ("10.0.0.0/8", "10.0.0.0/8"),
        ("10.0.0.0/255.00.255.0", "10.0.0.0/255.00.255.0"),
        ("0.0.0.0/0.0.0.0", None),
    ],
)
def test_masks_that_ufw_accepts(address, expected):
    assert parse_rule(f"allow any any {ANY4} any {address} in", 4).source == expected


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (f"allow tcp 22 {ANY4} any {ANY4}", {"port": "22"}),
        (f"allow tcp 80 {ANY4} any {ANY4} Web -", {"port": "80", "app": "Web"}),
        (f"allow tcp 000022 {ANY4} any {ANY4} in", {"port": "000022"}),
        (f"allow\ttcp  22 {ANY4} any {ANY4} in ", {"port": "22"}),
    ],
    ids=["no direction", "no direction, with app", "zeros", "spaces"],
)
def test_old_or_edited_forms_that_ufw_accepts(line, expected):
    rule = Rule(version=4, action="allow", direction="in", protocol="tcp", **expected)
    assert parse_rule(line, 4) == rule


def test_ipv4_rules_come_before_ipv6_rules(programs):
    programs.write_rules(4, f"allow tcp 22 {ANY4} any {ANY4} in")
    programs.write_rules(6, f"allow tcp 22 {ANY6} any {ANY6} in")
    assert [rule.version for rule in read_ufw().rules] == [4, 6]


@pytest.mark.parametrize("value", ["no", '"no"', "NO", "yes # comment", "'yes'"])
def test_ipv6_rules_are_left_out_when_ufw_ignores_ipv6(programs, value):
    """UFW keeps the file, but does not apply it."""
    programs.settings[0].write_text(f"IPV6={value}\n")
    programs.write_rules(6, f"allow tcp 22 {ANY6} any {ANY6} in")
    status = read_ufw()
    assert not status.ipv6
    assert status.rules == ()


@pytest.mark.parametrize("value", ["yes", '"yes"', "YES"])
def test_ipv6_rules_are_listed_when_ufw_uses_ipv6(programs, value):
    programs.settings[0].write_text(f"IPV6={value}\n")
    assert read_ufw().ipv6


def test_second_settings_file_wins_as_in_ufw(programs):
    programs.settings[1].write_text("IPV6=no\n")
    assert not read_ufw().ipv6


def test_ipv6_rules_are_left_out_when_the_kernel_has_no_ipv6(
    programs, monkeypatch, tmp_path
):
    monkeypatch.setattr(ufw, "IPV6_SUPPORT", tmp_path / "missing")
    assert not read_ufw().ipv6
