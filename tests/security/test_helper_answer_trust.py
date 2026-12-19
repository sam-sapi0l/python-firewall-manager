"""Scope: an answer that is missing, refused or unknown is never an empty state."""

import json

import pytest

from firewall_manager import client
from firewall_manager.programs import StatusError

UFW = {
    "active": True,
    "ipv6": True,
    "rules": [],
    "incoming": "deny",
    "outgoing": "allow",
    "routed": "deny",
}
GOOD = {
    "version": 1,
    "ufw": {"value": UFW},
    "bans": {"value": {}},
    "other_firewalls": {"value": []},
}
RULE = {"version": 4, "action": "allow", "direction": "in"}


def answer(**changes):
    return json.dumps({**GOOD, **changes})


def test_good_answer():
    system = client.parse_answer(0, answer(), "")
    assert system.ufw.rules == ()
    assert system.bans == {}
    assert system.other_firewalls == ()


def test_routed_traffic_can_be_disabled():
    output = answer(ufw={"value": {**UFW, "routed": "disabled"}})
    assert client.parse_answer(0, output, "").ufw.routed == "disabled"


@pytest.mark.parametrize(
    "output",
    [
        "",
        "null",
        "[]",
        "{}",
        "[" * 100_000,
        answer()[:-1],
        answer(version=2),
        answer(version=None),
        answer(version=True),
        answer(ufw={"value": {**UFW, "incoming": None}}),
        answer(ufw={"value": {**UFW, "routed": None}}),
        answer(ufw={"value": {**UFW, "outgoing": "maybe"}}),
        answer(ufw={"value": {**UFW, "incoming": "disabled"}}),
        answer(ufw={"value": {**UFW, "outgoing": "disabled"}}),
        answer(ufw={"value": {**UFW, "routed": "maybe"}}),
        answer(ufw={"value": {**UFW, "active": False}}),
        answer(ufw={"value": {**UFW, "rules": [{**RULE, "version": True}]}}),
        answer(ufw={"value": {**UFW, "rules": [{**RULE, "version": 5}]}}),
        answer(ufw={"value": {**UFW, "rules": [{**RULE, "action": "bogus"}]}}),
        answer(ufw={"value": {**UFW, "rules": [{**RULE, "direction": "up"}]}}),
        answer(extra={}),
        json.dumps({name: GOOD[name] for name in ("version", "ufw", "bans")}),
        answer(ufw=None),
        answer(ufw={}),
        answer(ufw={"value": None}),
        answer(ufw={"value": {**UFW, "color": "red"}}),
        answer(ufw={"value": {"active": True}}),
        answer(ufw={"value": {**UFW, "active": "no"}}),
        answer(ufw={"value": {**UFW, "ipv6": 0}}),
        answer(ufw={"value": {**UFW, "incoming": 5}}),
        answer(ufw={"value": {**UFW, "rules": None}}),
        answer(ufw={"value": {**UFW, "rules": {}}}),
        answer(ufw={"value": {**UFW, "rules": [5]}}),
        answer(ufw={"value": {**UFW, "rules": [{"version": 4}]}}),
        answer(ufw={"value": {**UFW, "rules": [{**RULE, "version": "4"}]}}),
        answer(ufw={"value": {**UFW, "rules": [{**RULE, "port": 22}]}}),
        answer(ufw={"value": {**UFW, "rules": [{**RULE, "color": "red"}]}}),
        answer(ufw={"value": UFW, "error": "StatusError", "message": "x"}),
        answer(ufw={"error": "StatusError"}),
        answer(ufw={"error": "StatusError", "message": 5}),
        answer(ufw={"error": "StatusError", "message": ["x"]}),
        answer(ufw={"error": "SystemExit", "message": "x"}),
        answer(bans={"value": []}),
        answer(bans={"value": {"sshd": "203.0.113.5"}}),
        answer(bans={"value": {"sshd": [5]}}),
        answer(other_firewalls={"value": "nftables"}),
        answer(other_firewalls={"value": [5]}),
    ],
)
def test_unknown_answer_is_an_error(output):
    with pytest.raises(StatusError, match="not recognized"):
        client.parse_answer(0, output, "")


def test_closed_password_dialog():
    with pytest.raises(client.NotAllowed, match="cancelled"):
        client.parse_answer(126, "", "Request dismissed")


def test_refused_permission():
    with pytest.raises(client.NotAllowed, match="Not authorized"):
        client.parse_answer(
            127, "", "Error executing command as another user: Not authorized\n"
        )


def test_missing_helper_is_not_called_a_refusal():
    with pytest.raises(StatusError, match="No such file") as error:
        client.parse_answer(127, "", "Error accessing /x: No such file or directory")
    assert not isinstance(error.value, client.NotAllowed)


@pytest.mark.parametrize("code", [1, 2, -9])
def test_failed_helper_is_an_error_even_with_an_answer(code):
    with pytest.raises(StatusError, match="helper failed"):
        client.parse_answer(code, answer(), "Traceback\n\x1b[2J")


def test_messages_are_safe_to_show():
    output = answer(bans={"error": "StatusError", "message": "a\x1b[2J\nb"})
    assert str(client.parse_answer(0, output, "").bans) == "a?[2J?b"
