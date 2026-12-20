"""Decides what each screen of the desktop app says. Has no graphical code."""

import ipaddress
from dataclasses import dataclass, replace

from firewall_manager.fail2ban import START, NotRunning
from firewall_manager.programs import NotInstalled, StatusError

LIMIT = 500  # rows in one group, so a long list does not freeze the window

ACTIONS = {
    "allow": ("Allowed", "success"),
    "deny": ("Blocked", "error"),
    "reject": ("Rejected", "error"),
    "limit": ("Limited", "warning"),
}
POLICIES = {
    "allow": "Allowed",
    "deny": "Blocked",
    "reject": "Rejected",
    "disabled": "Disabled",
}
DIRECTIONS = {"in": "Incoming", "out": "Outgoing", "routed": "Routed"}


@dataclass(frozen=True)
class Row:
    title: str
    subtitle: str = ""
    label: str = ""
    style: str = ""  # success, warning or error. The label says the same in words.


@dataclass(frozen=True)
class Group:
    title: str
    rows: tuple[Row, ...]
    description: str = ""


@dataclass(frozen=True)
class Notice:
    title: str
    text: str


@dataclass(frozen=True)
class Empty:
    """Shown in place of a list, with the reason."""

    title: str
    text: str
    command: str = ""


@dataclass(frozen=True)
class Screen:
    notices: tuple[Notice, ...] = ()
    groups: tuple[Group, ...] = ()
    empty: Empty | None = None


def overview(system):
    groups = [Group("Protection", (_ufw_row(system.ufw), _bans_row(system.bans)))]

    if not isinstance(system.ufw, StatusError) and system.ufw.active:
        groups.append(_policies(system.ufw))

    return Screen(_other_firewalls(system.other_firewalls), tuple(groups))


def ports(system):
    notices = _other_firewalls(system.other_firewalls)
    ufw = system.ufw

    if isinstance(ufw, StatusError):
        return Screen(notices, empty=Empty("The rules could not be read", str(ufw)))

    if not ufw.rules:
        # UFW lets some traffic in by itself, such as ping, so this is not "all traffic".
        text = "You added no rules to UFW. The policies in Overview apply."
        return Screen(
            notices,
            empty=Empty("No rules", text if ufw.active else "UFW is off."),
        )

    if not ufw.active:
        notices = (
            Notice("These rules are not applied", "UFW is off."),
            *notices,
        )

    groups = []

    for direction, title in DIRECTIONS.items():
        rules = [rule for rule in ufw.rules if rule.direction == direction]

        if rules:
            joined = _join(rules)
            groups.append(
                Group(title, _limit(joined, lambda pair: _rule_row(*pair)), "Saved in UFW. The first rule that matches applies.")
            )

    return Screen(notices, tuple(groups))


def banned(system):
    bans = system.bans

    if isinstance(bans, NotRunning):
        return Screen(empty=Empty("fail2ban is not running", str(bans), START))

    if isinstance(bans, StatusError):
        return Screen(empty=Empty("The bans could not be read", str(bans)))

    if not bans:
        return Screen(
            empty=Empty("No jails", "fail2ban is running, but watches no service.")
        )

    if not any(bans.values()):
        jails = ", ".join(bans)
        return Screen(empty=Empty("No banned addresses", f"fail2ban watches: {jails}."))

    return Screen(
        groups=tuple(
            Group(
                jail,
                _limit(addresses, lambda address: Row(address, _kind(address)))
                or (Row("No banned addresses"),),
            )
            for jail, addresses in bans.items()
        )
    )


def _ufw_row(ufw):
    if isinstance(ufw, StatusError):
        return _failure("UFW", ufw)

    if not ufw.active:
        return Row("UFW is off", "Its saved rules are not applied", "Off", "error")

    versions = (
        "IPv4 and IPv6" if ufw.ipv6 else "IPv4. IPv6 is turned off in its settings"
    )
    return Row("UFW is on", f"For {versions}", "On", "success")


def _bans_row(bans):
    if isinstance(bans, StatusError):
        return _failure("fail2ban", bans)

    total = sum(len(addresses) for addresses in bans.values())
    noun = "ban" if total == 1 else "bans"
    jails = "jail" if len(bans) == 1 else "jails"
    text = f"{total} {noun} in {len(bans)} {jails}"
    return Row("fail2ban is running", text, "Running", "success")


def _failure(name, error):
    label = "Unknown"

    if isinstance(error, NotInstalled):
        label = "Not installed"
    elif isinstance(error, NotRunning):
        label = "Stopped"

    return Row(name, str(error), label, "warning")


def _policies(ufw):
    return Group(
        "When no rule matches",
        (
            Row("Incoming", "Connections to this computer", POLICIES[ufw.incoming]),
            Row("Outgoing", "Connections from this computer", POLICIES[ufw.outgoing]),
            Row(
                "Routed",
                "Traffic that passes through this computer",
                POLICIES[ufw.routed],
            ),
        ),
    )


def _other_firewalls(names):
    if isinstance(names, StatusError):
        return (Notice("Other firewalls could not be checked", str(names)),)

    if not names:
        return ()

    if len(names) == 1:
        title, verb = "Another firewall is running", "has its"
    else:
        title, verb = "Other firewalls are running", "have their"

    text = f"{' and '.join(names)} {verb} own rules, which are not shown here."
    return (Notice(title, text),)


def _join(rules):
    """Pair each rule with its IP version, or with None if it is for both.

    The first rule that matches applies, so the order of each version is kept.
    """
    four, six = (
        [replace(rule, version=0) for rule in rules if rule.version == version]
        for version in (4, 6)
    )
    in_four, in_six = set(four), set(six)
    both = [rule for rule in four if rule in in_six]

    if both != [rule for rule in six if rule in in_four] or len(both) != len(set(both)):
        return [(rule, 4) for rule in four] + [(rule, 6) for rule in six]

    joined: list[tuple] = []
    rest = iter(six)

    for rule in four:
        if rule not in in_six:
            joined.append((rule, 4))
            continue

        for other in rest:
            if other == rule:
                break
            joined.append((other, 6))

        joined.append((rule, None))

    return joined + [(rule, 6) for rule in rest]


def _rule_row(rule, version):
    label, style = ACTIONS[rule.action]
    parts = []

    if rule.direction != "out" or rule.source or rule.source_port:
        port = f", port {_ports(rule.source_port)}" if rule.source_port else ""
        parts.append(f"From {rule.source or 'anywhere'}{port}")

    if rule.direction != "in" or rule.destination:
        parts.append(f"To {rule.destination or 'anywhere'}")

    for text, value in (
        ("In on ", rule.in_interface),
        ("Out on ", rule.out_interface),
        ("App: ", rule.app),
        ("Source app: ", rule.source_app),
    ):
        if value:
            parts.append(text + value)

    if rule.log:
        parts.append("Logged")

    if version:
        parts.append(f"IPv{version} only")

    # Free text goes last, so it cannot pass as something the app says.
    if rule.comment:
        comment = rule.comment.replace("”", '"')
        parts.append(f"Comment: “{comment}”")

    return Row(_traffic(rule), " · ".join(parts), label, style)


def _traffic(rule):
    if rule.port:
        return _ports(rule.port) + (f"/{rule.protocol}" if rule.protocol else "")

    if rule.protocol in ("tcp", "udp"):
        return f"Any {rule.protocol} port"

    return f"Protocol {rule.protocol}" if rule.protocol else "All traffic"


def _ports(text):
    return text.replace(",", ", ").replace(":", "-")


def _limit(items, make):
    hidden = len(items) - LIMIT
    more = (Row(f"{hidden} more are not shown"),) if hidden > 0 else ()
    return (*(make(item) for item in items[:LIMIT]), *more)


def _kind(text):
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return "Not an address"

    return f"IPv{network.version}" + (" range" if network.num_addresses > 1 else "")
