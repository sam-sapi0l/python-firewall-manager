"""Scope: what the helper prints is what the window receives."""

import json

import pytest

from firewall_manager import client, helper
from firewall_manager.services import OTHER_FIREWALLS
from firewall_manager.ufw import Rule

ANY = "0.0.0.0/0"


@pytest.fixture
def root(monkeypatch, programs):
    """A machine where UFW, fail2ban and systemd answer, seen by root."""
    monkeypatch.setattr("os.geteuid", lambda: 0)
    programs.answers["fail2ban-client"] = (0, "[{'sshd': ['203.0.113.5']}]", "")
    programs.answers["systemctl"] = (
        0,
        "\n\n".join(
            f"Id={name}\nActiveState={'active' if 'nft' in name else 'inactive'}"
            for name in OTHER_FIREWALLS
        ),
        "",
    )
    return programs


def ask(capsys):
    code = helper.main(["status"])
    output, errors = capsys.readouterr()
    return client.parse_answer(code, output, errors)


def test_complete_state(root, capsys):
    root.write_rules(4, f"allow tcp 22 {ANY} any 10.0.0.0/8 in comment=73736820c3a9")
    system = ask(capsys)
    assert system.ufw.active
    assert system.ufw.incoming == "deny"
    assert system.ufw.rules == (
        Rule(
            version=4,
            action="allow",
            direction="in",
            protocol="tcp",
            port="22",
            source="10.0.0.0/8",
            comment="ssh é",
        ),
    )
    assert system.bans == {"sshd": ("203.0.113.5",)}
    assert system.other_firewalls == ("nftables",)


def test_one_failure_does_not_hide_the_rest(root, capsys):
    root.missing.add("fail2ban-client")
    system = ask(capsys)
    assert isinstance(system.bans, client.NotInstalled)
    assert str(system.bans) == "fail2ban is not installed."
    assert system.ufw.active
    assert system.other_firewalls == ("nftables",)


def test_stopped_fail2ban(root, capsys):
    root.answers["fail2ban-client"] = (255, "", "Is fail2ban running?")
    assert isinstance(ask(capsys).bans, client.NotRunning)


def test_answer_is_one_line_of_json(root, capsys):
    helper.main(["status"])
    output = capsys.readouterr().out
    assert output.count("\n") == 1
    assert output.isascii()
    assert json.loads(output)["version"] == 1
