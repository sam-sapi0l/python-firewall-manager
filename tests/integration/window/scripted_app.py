"""The real app, but the helper is replaced by a file with its answer.

Usage: scripted_app.py FILE, which holds [code, output, errors].
"""

import json
import sys
from pathlib import Path

from gi.repository import GLib

from firewall_manager import window


def ask(answer):
    def reply():
        answer(*json.loads(Path(sys.argv[1]).read_text()))

    GLib.timeout_add(300, reply)


sys.exit(window.App(ask).run([]))
