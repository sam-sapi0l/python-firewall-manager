"""Runs the programs whose state is shown, only to read it."""

import os
import shutil

from firewall_manager.commands import run_command
from firewall_manager.text import printable


class StatusError(Exception):
    """The state could not be read. The message is safe to show."""

    def __init__(self, message):
        super().__init__(printable(message))


class NotInstalled(StatusError):
    pass


def read_output(command, name):
    """Return what the command prints, in English. Raises StatusError."""
    if shutil.which(command[0]) is None:
        raise NotInstalled(f"{name} is not installed.")

    # LANGUAGE comes before LC_ALL when Python programs choose a translation.
    env = {**os.environ, "LC_ALL": "C.UTF-8", "LANGUAGE": ""}
    success, output = run_command(command, env=env)

    if not success:
        raise StatusError(f"Could not read {name}: {' '.join(output.split())}")

    return output
