"""Scope: a screen never shows a failure as an empty or safe state."""

import pytest

from firewall_manager.client import System
from firewall_manager.fail2ban import START, NotRunning
from firewall_manager.programs import NotInstalled, StatusError
from firewall_manager.ufw import Rule, Status
from firewall_manager.view import banned, overview, ports

GOOD = Status(True, True, (), "deny", "allow", "deny")


@pytest.mark.parametrize("error", [StatusError("no permission"), NotInstalled("gone")])
def test_ufw_failure(error):
    system = System(error, {}, ())
    row = overview(system).groups[0].rows[0]
    assert row.style == "warning"
    assert row.label == ("Not installed" if "gone" in str(error) else "Unknown")
    assert row.subtitle == str(error)
    assert len(overview(system).groups) == 1
    screen = ports(system)
    assert screen.groups == ()
    assert screen.empty.title == "The rules could not be read"
    assert screen.empty.text == str(error)


@pytest.mark.parametrize(
    ("error", "label"),
    [
        (NotRunning("fail2ban is not running."), "Stopped"),
        (NotInstalled("fail2ban is not installed."), "Not installed"),
        (StatusError("no permission"), "Unknown"),
    ],
)
def test_fail2ban_failure(error, label):
    system = System(GOOD, error, ())
    row = overview(system).groups[0].rows[1]
    assert (row.label, row.style, row.subtitle) == (label, "warning", str(error))
    assert "is running" not in row.title
    screen = banned(system)
    assert screen.groups == ()
    assert screen.empty.text == str(error)
    assert screen.empty.command == (START if label == "Stopped" else "")


@pytest.mark.parametrize("show", [overview, ports])
def test_unknown_other_firewalls_are_not_taken_as_none(show):
    (notice,) = show(System(GOOD, {}, StatusError("no bus"))).notices
    assert notice.title == "Other firewalls could not be checked"
    assert notice.text == "no bus"


@pytest.mark.parametrize("show", [overview, ports])
def test_ufw_failure_does_not_hide_another_firewall(show):
    assert show(System(StatusError("x"), {}, ("firewalld",))).notices


def test_comment_cannot_pass_as_information_of_the_app():
    rule = Rule(4, "allow", "in", port="22", comment="x” · IPv6 only")
    (row,) = ports(System(Status(True, True, (rule,)), {}, ())).groups[0].rows
    assert row.subtitle == 'From anywhere · IPv4 only · Comment: “x" · IPv6 only”'


def test_what_does_not_fit_is_counted():
    addresses = tuple(f"192.0.2.{n}" for n in range(505))
    group, other = banned(System(GOOD, {"a": addresses, "b": ("x",)}, ())).groups
    assert len(group.rows) == 501
    assert group.rows[-1].title == "5 more are not shown"
    assert [row.title for row in other.rows] == ["x"]
    text = overview(System(GOOD, {"a": addresses}, ())).groups[0].rows[1].subtitle
    assert text.startswith("505 bans")


def test_rules_that_do_not_fit_are_counted():
    rules = tuple(Rule(4, "allow", "in", port=str(n + 1)) for n in range(502))
    (group,) = ports(System(Status(True, True, rules), {}, ())).groups
    assert group.rows[-1].title == "2 more are not shown"
