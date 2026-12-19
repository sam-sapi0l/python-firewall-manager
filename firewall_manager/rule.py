import ipaddress
import re
from dataclasses import dataclass

ACTIONS = ("ACCEPT", "DROP")
PROTOCOLS = ("tcp", "udp", "any")
STATES = ("ESTABLISHED", "INVALID", "NEW", "RELATED")

# Linux limits names to 15 characters. A final "+" matches any name with that prefix.
INTERFACE = re.compile(r"(?=.{1,15}\Z)[A-Za-z0-9_][A-Za-z0-9_.-]*\+?")


def parse_address(text, version=4):
    """Return an address or network in the form iptables or ip6tables uses."""
    example = "192.0.2.1 or 192.0.2.0/24" if version == 4 else "2001:db8::1 or 2001:db8::/32"
    error = ValueError(f"Invalid address. Use {example}.")
    _, slash, prefix = text.partition("/")

    digits = r"[0-9]{1,2}" if version == 4 else r"[0-9]{1,3}"

    if slash and not re.fullmatch(digits, prefix):
        raise error

    # A zone, as in fe80::1%eth0, is not part of what ip6tables can match.
    if "%" in text:
        raise error

    try:
        network: ipaddress.IPv4Network | ipaddress.IPv6Network = (
            ipaddress.IPv4Network(text, strict=False)
            if version == 4
            else ipaddress.IPv6Network(text, strict=False)
        )
    except ValueError:
        raise error from None

    if network.prefixlen == 0:
        raise ValueError("Invalid address: /0 matches everything. Leave it blank.")

    if network.prefixlen == network.max_prefixlen:
        return str(network.network_address)

    return str(network)


def parse_interface(text):
    if not INTERFACE.fullmatch(text):
        raise ValueError("Invalid interface name.")

    return text


def parse_states(text):
    states = {state.strip() for state in text.upper().split(",")}

    if not states <= set(STATES):
        raise ValueError(f"Invalid state. Use {', '.join(STATES)}.")

    return tuple(sorted(states))


@dataclass(frozen=True)
class Rule:
    """One rule of the filter table. Text fields must already be parsed."""

    chain: str
    action: str
    protocol: str = "any"
    port: int | None = None
    source: str | None = None
    destination: str | None = None
    in_interface: str | None = None
    out_interface: str | None = None
    states: tuple[str, ...] = ()

    def __post_init__(self):
        if self.protocol not in PROTOCOLS or self.action not in ACTIONS:
            raise ValueError("Invalid rule: unknown protocol or action.")

        if self.port is not None and not 1 <= self.port <= 65535:
            raise ValueError("Invalid rule: port must be between 1 and 65535.")

        if not set(self.states) <= set(STATES):
            raise ValueError("Invalid rule: unknown state.")

        if (self.port is None) != (self.protocol == "any"):
            raise ValueError("Invalid rule: tcp and udp need a port, any cannot have one.")

        if self.protocol == "any" and not self.filters():
            raise ValueError("Invalid rule: protocol any needs at least one filter.")

    def filters(self):
        """Return the filters in use as (log name, iptables arguments, value)."""
        options = (
            ("source", ["-s"], self.source),
            ("destination", ["-d"], self.destination),
            ("in_interface", ["-i"], self.in_interface),
            ("out_interface", ["-o"], self.out_interface),
            ("states", ["-m", "conntrack", "--ctstate"], ",".join(self.states)),
        )
        return [option for option in options if option[2]]

    def arguments(self):
        arguments = []

        if self.protocol != "any":
            arguments += ["-p", self.protocol, "--dport", str(self.port)]

        for _, flags, value in self.filters():
            arguments += [*flags, value]

        return [*arguments, "-j", self.action]

    def describe(self):
        fields = [f"protocol={self.protocol}"]

        if self.port is not None:
            fields.append(f"port={self.port}")

        fields += [f"{name}={value}" for name, _, value in self.filters()]
        return " ".join([*fields, f"action={self.action}"])
