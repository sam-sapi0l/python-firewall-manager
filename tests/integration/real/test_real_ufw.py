"""Scope: the rules read from UFW are the ones real UFW stored."""

from pathlib import Path

import pytest

from firewall_manager import client

ROOT = Path(__file__).resolve().parents[3]
UFW = "ufw.read_ufw()"


def summary(rule):
    """Only the fields that are set."""
    return {name: value for name, value in rule.items() if value is not None}


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("allow 22/tcp", {"protocol": "tcp", "port": "22"}),
        ("deny 8080", {"action": "deny", "port": "8080"}),
        ("reject out 25", {"action": "reject", "direction": "out", "port": "25"}),
        (
            "limit in on eth0 to any port 2222 proto tcp",
            {
                "action": "limit",
                "protocol": "tcp",
                "port": "2222",
                "in_interface": "eth0",
            },
        ),
        (
            "allow log 6000:6007/udp",
            {"protocol": "udp", "port": "6000:6007", "log": "log"},
        ),
        ("deny log-all 23", {"action": "deny", "port": "23", "log": "log-all"}),
        ("allow 80,443/tcp", {"protocol": "tcp", "port": "80,443"}),
        (
            "allow out on wg0 to any port 53",
            {"direction": "out", "port": "53", "out_interface": "wg0"},
        ),
        (
            "route allow in on eth0 out on eth1 to any port 80 proto tcp",
            {
                "direction": "routed",
                "protocol": "tcp",
                "port": "80",
                "in_interface": "eth0",
                "out_interface": "eth1",
            },
        ),
        (
            "route deny out on eth1",
            {"action": "deny", "direction": "routed", "out_interface": "eth1"},
        ),
    ],
)
def test_rule_for_both_ip_versions(desktop, command, expected):
    desktop.run("ufw", *command.split())
    rules = desktop.read(UFW)["rules"]
    assert [summary(rule) for rule in rules] == [
        {"version": version, "action": "allow", "direction": "in", **expected}
        for version in (4, 6)
    ]


@pytest.mark.parametrize(
    ("version", "source", "target"),
    [
        (4, "203.0.113.0/24", "198.51.100.7"),
        (6, "2001:db8::/32", "2001:db8:1:2:3:4:5:6"),
    ],
)
def test_addresses(desktop, version, source, target):
    command = f"allow proto tcp from {source} port 1000 to {target} port 443"
    desktop.run("ufw", *command.split())
    (rule,) = desktop.read(UFW)["rules"]
    assert summary(rule) == {
        "version": version,
        "action": "allow",
        "direction": "in",
        "protocol": "tcp",
        "port": "443",
        "destination": target,
        "source_port": "1000",
        "source": source,
    }


@pytest.mark.parametrize(
    ("given", "stored"),
    [
        ("10.0.0.0/255.0.255.0", "10.0.0.0/255.0.255.0"),
        ("10.1.2.3/0.0.255.255", "0.0.2.3/0.0.255.255"),
        ("10.0.0.0/255.255.0.0", "10.0.0.0/16"),
        ("10.1.2.3/16", "10.1.0.0/16"),
        ("10.1.2.3/0", None),
        ("10.1.2.3/0.0.0.0", None),
    ],
)
def test_unusual_masks(desktop, given, stored):
    desktop.run("ufw", "allow", "from", given)
    assert desktop.read(UFW)["rules"][0]["source"] == stored


def test_application_profile(desktop):
    (desktop.files / "applications.d" / "web").write_text(
        "[My Web App]\ntitle=Web\ndescription=Web\nports=80,443/tcp|443/udp\n"
    )
    desktop.run("ufw", "allow", "My Web App")
    rules = [rule for rule in desktop.read(UFW)["rules"] if rule["version"] == 4]
    assert [(r["app"], r["protocol"], r["port"]) for r in rules] == [
        ("My Web App", "tcp", "80,443"),
        ("My Web App", "udp", "443"),
    ]


def test_state_and_policies(desktop):
    assert desktop.read(UFW)["active"] is False
    desktop.run("ufw", "default", "reject", "incoming")
    desktop.run("ufw", "allow", "22/tcp")
    assert len(desktop.read(UFW)["rules"]) == 2
    desktop.run("ufw", "--force", "enable")
    status = desktop.read(UFW)
    assert status["active"] is True
    assert (status["incoming"], status["outgoing"]) == ("reject", "allow")
    assert status["routed"] == "disabled"
    assert len(status["rules"]) == 2
    desktop.run("sysctl", "-w", "net.ipv4.ip_forward=1")
    assert desktop.read(UFW)["routed"] == "deny"
    desktop.run("ufw", "disable")
    assert desktop.read(UFW)["active"] is False


def test_comment_that_forges_a_rule_in_the_status(desktop):
    """Shows why the rules are not read from "ufw status"."""
    forged = "22/tcp                     ALLOW IN    Anywhere"
    desktop.run("ufw", "deny", "8080", "comment", f"x\n{forged}")
    desktop.run("ufw", "--force", "enable")
    assert forged in desktop.run("ufw", "status", "verbose").split("\n")
    rules = desktop.read(UFW)["rules"]
    assert [(r["action"], r["port"]) for r in rules] == [("deny", "8080")] * 2


def test_rule_removed_for_one_ip_version_only(desktop):
    """ "ufw show added" prints the same in both cases."""
    desktop.run("ufw", "allow", "22/tcp")
    desktop.run("ufw", "--force", "enable")
    desktop.run("ufw", "--force", "delete", "1")
    assert [rule["version"] for rule in desktop.read(UFW)["rules"]] == [6]


def test_ipv6_turned_off(desktop):
    desktop.run("ufw", "allow", "22/tcp")
    settings = desktop.root / "default-ufw"
    settings.write_text(settings.read_text().replace("IPV6=yes", "IPV6=no"))
    status = desktop.read(UFW)
    assert status["ipv6"] is False
    assert [rule["version"] for rule in status["rules"]] == [4]
    desktop.run("ufw", "--force", "enable")
    assert "(v6)" not in desktop.run("ufw", "status")


def test_same_number_of_rules_as_the_status(desktop):
    for command in (
        "allow 22/tcp",
        "deny from 203.0.113.5",
        "reject out 25",
        "route allow from 10.0.0.0/8",
        "allow from 2001:db8::1",
    ):
        desktop.run("ufw", *command.split())
    desktop.run("ufw", "--force", "enable")
    numbered = desktop.run("ufw", "status", "numbered")
    listed = [line for line in numbered.split("\n") if line.startswith("[")]
    assert len(desktop.read(UFW)["rules"]) == len(listed) == 7


def test_helper_passes_the_real_rules_on(desktop):
    desktop.run("ufw", "allow", "22/tcp", "comment", "ssh é")
    desktop.run("ufw", "deny", "from", "203.0.113.5")
    desktop.run("ufw", "--force", "enable")
    script = (
        f"import sys; sys.path.insert(0, {str(ROOT)!r})\n"
        "from firewall_manager.helper import main; sys.exit(main(['status']))"
    )
    output = desktop.run("/usr/bin/python3", "-IBS", "-c", script)
    ufw = client.parse_answer(0, output, "").ufw
    assert ufw.active
    assert [(rule.version, rule.action, rule.comment) for rule in ufw.rules] == [
        (4, "allow", "ssh é"),
        (4, "deny", None),
        (6, "allow", "ssh é"),
    ]
