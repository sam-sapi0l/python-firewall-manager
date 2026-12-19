"""The part that runs as root, started by pkexec for the desktop app.

It does only what is in OPERATIONS. A request is one fixed word, so nothing the
caller writes reaches a command. It prints one line of JSON.
"""

import dataclasses
import json
import os
import signal
import sys

from firewall_manager.fail2ban import read_bans
from firewall_manager.programs import StatusError
from firewall_manager.services import other_firewalls
from firewall_manager.ufw import read_ufw

VERSION = 1


def read_status():
    """Read each part on its own, so one failure does not hide the others."""
    return {
        "ufw": _attempt(read_ufw),
        "bans": _attempt(read_bans),
        "other_firewalls": _attempt(other_firewalls),
    }


OPERATIONS = {"status": read_status}


def _attempt(reader):
    try:
        return {"value": reader()}
    except StatusError as error:
        return {"error": type(error).__name__, "message": str(error)}


def main(arguments):
    if len(arguments) != 1 or arguments[0] not in OPERATIONS:
        print("Usage: firewall-manager-helper status", file=sys.stderr)
        return 2

    if os.geteuid() != 0:
        print("This program must be started by pkexec.", file=sys.stderr)
        return 1

    # If the caller ignores this signal, so does this process, and Python would then
    # report every failed program as successful.
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)

    answer = {"version": VERSION, **OPERATIONS[arguments[0]]()}
    print(json.dumps(answer, default=dataclasses.asdict))
    return 0
