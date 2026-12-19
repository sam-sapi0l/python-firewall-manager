"""What the desktop app needs to ask the helper and understand its answer."""

import json
from dataclasses import dataclass, fields

from firewall_manager.fail2ban import NotRunning
from firewall_manager.programs import NotInstalled, StatusError, expect
from firewall_manager.ufw import Rule, Status

VERSION = 1
ACTION = "io.github.sam-sapi0l.firewall-manager.read"
HELPER = "/usr/libexec/firewall-manager-helper"
# Without the internal agent, pkexec never asks for a password in a terminal.
COMMAND = ["/usr/bin/pkexec", "--disable-internal-agent", HELPER, "status"]

POLICIES = {"allow", "deny", "reject"}
ERRORS = {kind.__name__: kind for kind in (StatusError, NotInstalled, NotRunning)}


class NotAllowed(StatusError):
    """The user closed the password dialog, or has no permission."""


@dataclass(frozen=True)
class System:
    """The state of the machine. A part that could not be read is a StatusError."""

    ufw: Status | StatusError
    bans: dict[str, tuple[str, ...]] | StatusError
    other_firewalls: tuple[str, ...] | StatusError


def parse_answer(code, output, errors):
    """Return the System in the answer of COMMAND. Raises StatusError.

    The helper runs as root and is trusted. The checks are for an answer that was
    cut, or that comes from another version.
    """
    reason = " ".join(errors.split())

    if code == 126:
        raise NotAllowed("The request was cancelled.")

    if code == 127 and "as another user" in reason:
        raise NotAllowed(f"Permission denied: {reason}")

    if code != 0:
        raise StatusError(f"The helper failed: {reason}")

    try:
        answer = expect(dict, json.loads(output))

        if expect(int, answer.pop("version", None)) != VERSION:
            raise ValueError("another version")

        return _build(
            System,
            answer,
            ufw=_part(answer["ufw"], _status),
            bans=_part(answer["bans"], _bans),
            other_firewalls=_part(answer["other_firewalls"], _texts),
        )
    except (KeyError, TypeError, ValueError, RecursionError) as error:
        raise StatusError("The answer of the helper was not recognized.") from error


def _part(data, read):
    if expect(dict, data).keys() == {"value"}:
        return read(data["value"])

    if data.keys() != {"error", "message"}:
        raise ValueError("unknown part")

    return ERRORS[data["error"]](expect(str, data["message"]))


def _build(kind, data, **ready):
    """Create a dataclass from JSON. A missing, extra or mistyped field is an error."""
    for field in fields(kind):
        if field.name not in ready:
            expect(field.type, data[field.name])

    return kind(**{**data, **ready})


def _status(data):
    rules = expect(list, expect(dict, data).get("rules"))
    status = _build(Status, data, rules=tuple(_rule(rule) for rule in rules))
    known = POLICIES if status.active else {None}  # known only while UFW is active
    routed = {*known, "disabled"} if status.active else known

    if not {status.incoming, status.outgoing} <= known or status.routed not in routed:
        raise ValueError("unknown policy")

    return status


def _rule(data):
    # Fields that are not set can be left out.
    unset = {field.name: None for field in fields(Rule) if field.default is None}
    rule = _build(Rule, {**unset, **expect(dict, data)})

    if (
        rule.version not in (4, 6)
        or rule.action not in ("allow", "deny", "reject", "limit")
        or rule.direction not in ("in", "out", "routed")
    ):
        raise ValueError("unknown rule")

    return rule


def _bans(data):
    return {jail: _texts(addresses) for jail, addresses in expect(dict, data).items()}


def _texts(data):
    return tuple(expect(str, item) for item in expect(list, data))
