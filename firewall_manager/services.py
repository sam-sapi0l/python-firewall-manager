"""Finds other firewalls that are running and can conflict with UFW."""

from firewall_manager.programs import StatusError, read_output
from firewall_manager.text import split_lines

OTHER_FIREWALLS = (
    "firewalld.service",
    "nftables.service",
    "netfilter-persistent.service",
)


def other_firewalls():
    """Return the names of the other firewalls that are running. Raises StatusError."""
    output = read_output(
        ["systemctl", "show", "--property=Id,ActiveState", *OTHER_FIREWALLS], "systemd"
    )
    states = {}

    for block in output.split("\n\n"):
        fields = dict(line.partition("=")[::2] for line in split_lines(block))
        states[fields.get("Id")] = fields.get("ActiveState")

    if not all(states.get(service) for service in OTHER_FIREWALLS):
        raise StatusError("The state of the services was not recognized.")

    # Any state other than these can mean that its rules are loaded.
    return tuple(
        service.removesuffix(".service")
        for service in OTHER_FIREWALLS
        if states[service] not in ("inactive", "failed")
    )
