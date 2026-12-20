"""Reads the state and the rules of UFW.

The rules come from the files UFW itself loads, not from "ufw status". There, a
line break in a comment prints a line that looks like another rule.
"""

import ipaddress
import re
from dataclasses import dataclass, replace
from pathlib import Path

from firewall_manager.programs import StatusError, read_output
from firewall_manager.text import printable, split_lines

RULES = {4: Path("/etc/ufw/user.rules"), 6: Path("/etc/ufw/user6.rules")}
FEDORA_RULES = {4: Path("/var/lib/ufw/user.rules"), 6: Path("/var/lib/ufw/user6.rules")}
SETTINGS = (Path("/etc/default/ufw"), Path("/etc/ufw/ufw.conf"))

IPV6_SUPPORT = Path("/proc/sys/net/ipv6")

SETTING = re.compile(r'IPV6="?\w', re.IGNORECASE)
RULE_MARK = "### tuple ###"
USER_RULE = re.compile(r"-\S+ ufw6?-user-(input|output|forward)\b")
POLICIES = re.compile(
    r"Default: (allow|deny|reject) \(incoming\), (allow|deny|reject) \(outgoing\), "
    r"(allow|deny|reject|disabled) \(routed\)"
)
ACTION = re.compile(r"(route:)?(allow|deny|reject|limit)(?:_(log|log-all))?")
INTERFACES = re.compile(r"in(?:_([^!:]+)(?:!out_([^!:]+))?)?|out(?:_([^!:]+))?")
APP = re.compile(r"[A-Za-z0-9][A-Za-z0-9 _.+-]*")
PORT = re.compile(r"([0-9]+)(?::([0-9]+))?")


@dataclass(frozen=True)
class Rule:
    """One stored rule. None means any, or not set."""

    version: int
    action: str
    direction: str  # in, out or routed
    protocol: str | None = None
    port: str | None = None
    destination: str | None = None
    source_port: str | None = None
    source: str | None = None
    app: str | None = None
    source_app: str | None = None
    in_interface: str | None = None
    out_interface: str | None = None
    log: str | None = None
    comment: str | None = None


@dataclass(frozen=True)
class Status:
    active: bool
    ipv6: bool  # False if UFW ignores IPv6, so its IPv6 rules are not applied
    rules: tuple[Rule, ...]
    incoming: str | None = None  # the policies are known only while UFW is active
    outgoing: str | None = None
    routed: str | None = None


def read_ufw():
    """Return the Status of UFW. Raises StatusError."""
    previous = None

    # The state and the rules are read apart, so read until nothing changes between reads.
    for _ in range(4):
        status = _read_once()

        if status == previous:
            return status

        previous = status

    raise StatusError("UFW is changing. Try again.")


def _read_once():
    status = parse_status(read_output(["ufw", "status", "verbose"], "UFW"))
    ipv6 = uses_ipv6()
    versions = (4, 6) if ipv6 else (4,)
    rules = tuple(rule for version in versions for rule in read_rules(version))
    return replace(status, ipv6=ipv6, rules=rules)


def parse_status(output):
    """Read the first lines only. What follows them includes free text."""
    if output == "Status: inactive\n":
        return Status(active=False, ipv6=False, rules=())

    lines = split_lines(output)
    policies = POLICIES.fullmatch(lines[2]) if len(lines) > 2 else None

    if lines[0] != "Status: active" or policies is None:
        raise StatusError("The status of UFW was not recognized.")

    return Status(True, False, (), *policies.groups())


def read_file(path):
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise StatusError(f"Could not read {path}: {error}") from error


def uses_ipv6():
    """Decide as UFW does: the last setting wins, and anything but "yes" means no."""
    value = None

    for path in SETTINGS:
        for line in split_lines(read_file(path)):
            if SETTING.match(line):
                value = line.split("=")[1].strip().lower().strip("\"'")

    return value == "yes" and IPV6_SUPPORT.exists()


def read_rules(version):
    path = RULES[version]

    if FEDORA_RULES[version].exists():
        if path.exists():
            raise StatusError(f"UFW has rules in two places: {path}, {FEDORA_RULES[version]}")

        path = FEDORA_RULES[version]

    lines = split_lines(read_file(path).rstrip("\n"))

    if "### RULES ###" not in lines or lines[-1] != "COMMIT":
        raise StatusError(f"{path} is incomplete.")

    rules = []
    described = False
    ended = False

    for line in lines:
        if line == "### END RULES ###":
            ended = True
        elif ended:
            # After the rules, UFW writes only lines about logging and rate limits.
            if line.startswith(RULE_MARK) or USER_RULE.match(line):
                raise StatusError(f"A rule in {path} is out of place: {line}")
        elif line.startswith(RULE_MARK):
            rules.append(parse_rule(line.removeprefix(RULE_MARK), version))
            described = True
        elif not line:
            described = False
        elif USER_RULE.match(line) and not described:
            # UFW would apply it, so a list without it would be wrong.
            raise StatusError(f"A rule in {path} was not recognized: {line}")

    return rules


def parse_rule(text, version):
    """Read "ACTION PROTOCOL PORT TO PORT FROM [APP APP] [INTERFACES] [comment=HEX]".

    Accepts what UFW writes now and wrote in the past. Anything else, such as a
    file edited by hand, is an error and not a guess.
    """
    try:
        return _parse_rule(text, version)
    except ValueError as error:
        raise StatusError(f"A UFW rule was not recognized: {text}") from error


def _parse_rule(text, version):
    text, has_comment, stored = text.partition(" comment=")
    fields = text.split()
    comment = None

    if has_comment:
        # bytes.fromhex() skips spaces, and UFW does not.
        if not re.fullmatch(r"([0-9a-fA-F]{2})+", stored):
            raise ValueError("unknown comment")

        comment = bytes.fromhex(stored)

    if len(fields) in (6, 8):  # written by old versions, only for incoming traffic
        fields.append("in")

    if len(fields) == 7:
        fields[6:6] = ["-", "-"]

    action, protocol, port, destination, source_port, source, *apps, interfaces = fields

    if len(apps) != 2:
        raise ValueError("wrong number of fields")

    action_match = ACTION.fullmatch(action)
    interface_match = INTERFACES.fullmatch(interfaces)

    if not action_match or not interface_match or not re.fullmatch(r"[a-z0-9-]+", protocol):
        raise ValueError("unknown field")

    routed, action, log = action_match.groups()
    in_interface, routed_out, out_interface = interface_match.groups()

    return Rule(
        version=version,
        action=action,
        direction="routed" if routed else interfaces.partition("_")[0],
        protocol=None if protocol == "any" else protocol,
        port=_port(port),
        destination=_address(destination, version),
        source_port=_port(source_port),
        source=_address(source, version),
        app=_app(apps[0]),
        source_app=_app(apps[1]),
        in_interface=_shown(in_interface),
        out_interface=_shown(routed_out or out_interface),
        log=log,
        comment=_shown(comment and comment.decode("utf-8", "backslashreplace")),
    )


def _port(text):
    if text == "any":
        return None

    for item in text.split(","):
        match = PORT.fullmatch(item)

        if not match:
            raise ValueError("unknown port")

        ports = [int(port) for port in match.groups() if port]

        if min(ports) < 1 or max(ports) > 65535 or ports != sorted(set(ports)):
            raise ValueError("port out of range")

    return text


def _address(text, version):
    address, _, mask = text.partition("/")

    if "%" in text:
        raise ValueError("address with a scope")

    if ipaddress.ip_address(address).version != version:
        raise ValueError("address of the other IP version")

    # UFW accepts masks such as 255.0.255.0, which ip_network() refuses.
    if version == 4 and "." in mask:
        any_address = not any(_octets(mask))
    else:
        any_address = ipaddress.ip_network(text, strict=False).prefixlen == 0

    return None if any_address else text


def _octets(mask):
    if not re.fullmatch(r"[0-9]+(\.[0-9]+){3}", mask):
        raise ValueError("unknown mask")

    octets = [int(octet) for octet in mask.split(".")]

    if max(octets) > 255:
        raise ValueError("mask out of range")

    return octets


def _app(text):
    if text == "-":
        return None

    name = text.replace("%20", " ")

    if not APP.fullmatch(name):
        raise ValueError("unknown application name")

    return name


def _shown(text):
    return text and printable(text)
