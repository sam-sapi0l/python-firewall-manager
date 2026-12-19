"""Scope: other firewalls running next to UFW."""

import pytest

from firewall_manager.programs import StatusError
from firewall_manager.services import OTHER_FIREWALLS, other_firewalls


def units(**states):
    names = [service.removesuffix(".service") for service in OTHER_FIREWALLS]
    return "\n".join(
        f"Id={name}.service\nActiveState={states.get(name, 'inactive')}\n"
        for name in names
    )


@pytest.mark.parametrize(
    ("states", "expected"),
    [
        ({}, ()),
        ({"firewalld": "active"}, ("firewalld",)),
        ({"nftables": "active", "firewalld": "failed"}, ("nftables",)),
        ({"firewalld": "reloading"}, ("firewalld",)),
        ({"firewalld": "a new state"}, ("firewalld",)),
    ],
)
def test_running_firewalls_are_named(programs, states, expected):
    programs.answers["systemctl"] = (0, units(**states), "")
    assert other_firewalls() == expected


@pytest.mark.parametrize(
    "output",
    ["", units().replace("firewalld", "other"), units().replace("ActiveState=", "")],
)
def test_missing_answer_is_not_taken_as_no_conflict(programs, output):
    programs.answers["systemctl"] = (0, output, "")
    with pytest.raises(StatusError, match="not recognized"):
        other_firewalls()


def test_failure_is_an_error(programs):
    programs.answers["systemctl"] = (1, "", "no bus")
    with pytest.raises(StatusError, match="no bus"):
        other_firewalls()


def test_only_a_reading_command_runs(programs):
    programs.answers["systemctl"] = (0, units(), "")
    other_firewalls()
    (command,) = programs.calls
    assert command == [
        "systemctl",
        "show",
        "--property=Id,ActiveState",
        *OTHER_FIREWALLS,
    ]
