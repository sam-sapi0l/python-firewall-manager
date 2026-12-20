"""Scope: what each screen says about the state of the machine."""

import itertools
import time

import pytest

from firewall_manager.client import System
from firewall_manager.ufw import Rule, Status
from firewall_manager.view import Row, banned, overview, ports


def status(*rules, **changes):
    fields = {
        "active": True,
        "ipv6": True,
        "incoming": "deny",
        "outgoing": "allow",
        "routed": "disabled",
        **changes,
    }
    if not fields["active"]:
        fields |= {"incoming": None, "outgoing": None, "routed": None}
    return Status(rules=tuple(rules), **fields)


def system(ufw=None, bans=None, others=()):
    return System(ufw or status(), {} if bans is None else bans, others)


def rule(version=4, **fields):
    return Rule(**{"version": version, "action": "allow", "direction": "in", **fields})


def rows(screen):
    return [row for group in screen.groups for row in group.rows]


def test_overview_of_a_protected_machine():
    screen = overview(system(bans={"sshd": ("203.0.113.5", "2001:db8::7"), "web": ()}))
    assert screen.notices == ()
    protection, policies = screen.groups
    assert protection.rows == (
        Row("UFW is on", "For IPv4 and IPv6", "On", "success"),
        Row("fail2ban is running", "2 bans in 2 jails", "Running", "success"),
    )
    assert policies.title == "When no rule matches"
    assert policies.rows == (
        Row("Incoming", "Connections to this computer", "Blocked"),
        Row("Outgoing", "Connections from this computer", "Allowed"),
        Row("Routed", "Traffic that passes through this computer", "Disabled"),
    )


def test_overview_when_the_firewall_is_off():
    screen = overview(system(status(active=False)))
    assert screen.groups[0].rows[0] == Row(
        "UFW is off", "Its saved rules are not applied", "Off", "error"
    )
    assert len(screen.groups) == 1


def test_overview_without_ipv6():
    """UFW blocks IPv6 in this case, so it must not say that IPv6 is open."""
    row = overview(system(status(ipv6=False))).groups[0].rows[0]
    assert row.subtitle == "For IPv4. IPv6 is turned off in its settings"


@pytest.mark.parametrize(
    ("bans", "expected"),
    [
        ({}, "0 bans in 0 jails"),
        ({"sshd": ("203.0.113.5",)}, "1 ban in 1 jail"),
    ],
)
def test_number_of_bans(bans, expected):
    assert overview(system(bans=bans)).groups[0].rows[1].subtitle == expected


@pytest.mark.parametrize(
    ("others", "title", "text"),
    [
        (("firewalld",), "Another firewall is running", "firewalld has its own rules"),
        (
            ("firewalld", "nftables"),
            "Other firewalls are running",
            "firewalld and nftables have their own rules",
        ),
    ],
)
def test_other_firewalls_are_in_every_screen_about_rules(others, title, text):
    for screen in (overview, ports):
        (notice,) = screen(system(status(rule()), others=others)).notices
        assert notice.title == title
        assert notice.text == f"{text}, which are not shown here."


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({"port": "22", "protocol": "tcp"}, ("22/tcp", "From anywhere")),
        ({"port": "8080"}, ("8080", "From anywhere")),
        ({"port": "80,443", "protocol": "tcp"}, ("80, 443/tcp", "From anywhere")),
        ({"port": "6000:6007", "protocol": "udp"}, ("6000-6007/udp", "From anywhere")),
        ({"source": "10.0.0.0/8"}, ("All traffic", "From 10.0.0.0/8")),
        ({"protocol": "tcp"}, ("Any tcp port", "From anywhere")),
        ({"protocol": "esp"}, ("Protocol esp", "From anywhere")),
        (
            {"port": "22", "source": "10.0.0.1", "source_port": "1000"},
            ("22", "From 10.0.0.1, port 1000"),
        ),
        ({"source_port": "53"}, ("All traffic", "From anywhere, port 53")),
        ({"destination": "10.0.0.2"}, ("All traffic", "From anywhere · To 10.0.0.2")),
        ({"in_interface": "eth0"}, ("All traffic", "From anywhere · In on eth0")),
        (
            {"port": "80", "app": "Nginx Full", "source_app": "Web"},
            ("80", "From anywhere · App: Nginx Full · Source app: Web"),
        ),
        (
            {"log": "log", "comment": "my server"},
            ("All traffic", "From anywhere · Logged · Comment: “my server”"),
        ),
    ],
)
def test_incoming_rule(fields, expected):
    both = status(rule(4, **fields), rule(6, **fields))
    (group,) = ports(system(both)).groups
    assert group.title == "Incoming"
    (row,) = group.rows
    assert (row.title, row.subtitle) == expected


def test_outgoing_and_routed_rules():
    out = {"direction": "out", "port": "25", "out_interface": "wg0"}
    routed = {
        "direction": "routed",
        "source": "10.0.0.0/8",
        "in_interface": "eth0",
        "out_interface": "eth1",
    }
    both = [rule(version, **fields) for version in (4, 6) for fields in (routed, out)]
    outgoing, passing = ports(system(status(*both))).groups
    assert (outgoing.title, passing.title) == ("Outgoing", "Routed")
    assert outgoing.rows[0].subtitle == "To anywhere · Out on wg0"
    assert passing.rows[0].subtitle == (
        "From 10.0.0.0/8 · To anywhere · In on eth0 · Out on eth1"
    )


@pytest.mark.parametrize(
    ("action", "label", "style"),
    [
        ("allow", "Allowed", "success"),
        ("deny", "Blocked", "error"),
        ("reject", "Rejected", "error"),
        ("limit", "Limited", "warning"),
    ],
)
def test_action(action, label, style):
    (row,) = rows(ports(system(status(rule(action=action)))))
    assert (row.label, row.style) == (label, style)


def test_rule_for_one_ip_version_says_so():
    screen = ports(system(status(rule(4, port="22"), rule(6, port="80"))))
    assert [(row.title, row.subtitle) for row in rows(screen)] == [
        ("22", "From anywhere · IPv4 only"),
        ("80", "From anywhere · IPv6 only"),
    ]


def test_rules_that_differ_are_not_joined():
    screen = ports(system(status(rule(4, port="22"), rule(6, port="22", log="log"))))
    assert len(rows(screen)) == 2


def test_order_is_kept_when_the_ip_versions_differ_in_it():
    """The first rule that matches applies, so a joined list would mislead."""
    first, second = {"port": "22"}, {"port": "22", "action": "deny"}
    screen = ports(
        system(
            status(
                rule(4, **first), rule(4, **second), rule(6, **second), rule(6, **first)
            )
        )
    )
    assert [(row.label, row.subtitle[-9:]) for row in rows(screen)] == [
        ("Allowed", "IPv4 only"),
        ("Blocked", "IPv4 only"),
        ("Blocked", "IPv6 only"),
        ("Allowed", "IPv6 only"),
    ]


def seen_by(version, screen):
    """The rules of one IP version, in the order the screen gives them."""
    other = f"IPv{10 - version} only"
    return [(row.title, row.label) for row in rows(screen) if other not in row.subtitle]


def test_rule_of_one_version_before_a_common_one():
    """Found in review: the common rule came first, and the first match applies."""
    both = {"port": "22"}
    blocked = rule(6, port="22", action="deny", source="2001:db8::1")
    screen = ports(system(status(rule(4, **both), blocked, rule(6, **both))))
    assert [(row.label, row.subtitle) for row in rows(screen)] == [
        ("Blocked", "From 2001:db8::1 · IPv6 only"),
        ("Allowed", "From anywhere"),
    ]


def test_order_of_each_ip_version_is_always_kept():
    """Every pair of lists with up to three of three rules."""
    choices = [
        list(order)
        for size in range(4)
        for order in itertools.permutations(("22", "25", "80"), size)
    ]
    for four, six in itertools.product(choices, repeat=2):
        if four or six:
            rules = [rule(4, port=port) for port in four]
            rules += [rule(6, port=port) for port in six]
            screen = ports(system(status(*rules)))
            assert [title for title, _ in seen_by(4, screen)] == four
            assert [title for title, _ in seen_by(6, screen)] == six


def test_repeated_rules_are_all_shown():
    repeated = [rule(version, port="22") for version in (4, 4, 6)]
    assert len(rows(ports(system(status(*repeated))))) == 3


def test_long_lists_are_quick():
    """The window does not answer while this runs."""
    rules = [rule(v, port=str(n + 1)) for v in (4, 6) for n in range(8000)]
    start = time.process_time()
    ports(system(status(*rules)))
    assert time.process_time() - start < 2


def test_order_in_one_direction_does_not_matter_for_the_other():
    a, b = {"port": "22"}, {"port": "25", "direction": "out"}
    screen = ports(
        system(status(rule(4, **a), rule(4, **b), rule(6, **b), rule(6, **a)))
    )
    assert len(rows(screen)) == 2


def test_rules_of_a_firewall_that_is_off():
    screen = ports(system(status(rule(), active=False)))
    assert screen.notices[0].title == "These rules are not applied"
    assert len(rows(screen)) == 1


def test_no_rules():
    text = "You added no rules to UFW. The policies in Overview apply."
    assert ports(system()).empty.text == text
    off = ports(system(status(active=False))).empty
    assert off.text == "UFW is off."


def test_bans_by_jail():
    screen = banned(
        system(
            bans={
                "sshd": (
                    "203.0.113.5",
                    "198.51.100.0/24",
                    "2001:db8::7",
                    "2001:db8::/32",
                ),
                "web": ("user x",),
                "mail": (),
            }
        )
    )
    assert [group.title for group in screen.groups] == ["sshd", "web", "mail"]
    assert [(row.title, row.subtitle) for row in rows(screen)] == [
        ("203.0.113.5", "IPv4"),
        ("198.51.100.0/24", "IPv4 range"),
        ("2001:db8::7", "IPv6"),
        ("2001:db8::/32", "IPv6 range"),
        ("user x", "Not an address"),
        ("No banned addresses", ""),
    ]


def test_no_jails_and_no_bans():
    assert banned(system()).empty.title == "No jails"
    assert banned(system(bans={"sshd": ()})).empty.title == "No banned addresses"
