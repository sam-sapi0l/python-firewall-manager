"""Runs the programs whose state is shown, only to read it."""

import shutil

from firewall_manager.commands import run_command
from firewall_manager.text import printable

# Nothing else is passed on: these programs run as root, and some are Python scripts.
ENVIRONMENT = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"}


class StatusError(Exception):
    """The state could not be read. The message is safe to show."""

    def __init__(self, message):
        super().__init__(printable(message))


class NotInstalled(StatusError):
    pass


def expect(kind, value):
    """Return the value if it has this type. Raises TypeError."""
    if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
        raise TypeError(f"expected {kind}")

    return value


def read_output(command, name):
    """Return what the command prints, in English. Raises StatusError."""
    if shutil.which(command[0], path=ENVIRONMENT["PATH"]) is None:
        raise NotInstalled(f"{name} is not installed.")

    success, output = run_command(command, "", ENVIRONMENT)

    if not success:
        raise StatusError(f"Could not read {name}: {' '.join(output.split())}")

    return output
