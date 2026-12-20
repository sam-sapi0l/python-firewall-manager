"""Reads the addresses banned by fail2ban."""

import ast
import re

from firewall_manager.programs import StatusError, expect, read_output
from firewall_manager.text import printable

START = "sudo systemctl start fail2ban"


class NotRunning(StatusError):
    pass


def read_bans():
    """Return {jail: banned addresses}. Raises StatusError."""
    try:
        output = read_output(["fail2ban-client", "banned"], "fail2ban")
    except StatusError as error:
        # No socket, or nothing listening on it. Other failures may be temporary.
        if re.search(r"Is fail2ban running\?|\[Errno 111\].* Unable to contact", str(error)):
            raise NotRunning(
                f"fail2ban is not running. Start it with: {START}"
            ) from error
        raise

    return parse_bans(output)


def parse_bans(output):
    """Read a Python list with one {jail: [address, ...]} per jail."""
    bans = {}

    try:
        # literal_eval only reads values. It does not run code.
        for entry in expect(list, ast.literal_eval(output.strip())):
            for jail, addresses in expect(dict, entry).items():
                name = printable(expect(str, jail))

                if name in bans:
                    raise ValueError("repeated jail")

                bans[name] = tuple(
                    printable(expect(str, address)) for address in expect(list, addresses)
                )
    except (TypeError, ValueError, SyntaxError, MemoryError, RecursionError) as error:
        raise StatusError("The list of bans was not recognized.") from error

    return bans
