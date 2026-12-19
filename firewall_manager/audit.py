from datetime import datetime
from pathlib import Path

from firewall_manager.files import append_private_line, ensure_private_dir

BASE_DIR = Path(__file__).resolve().parent.parent
LOG_DIR = BASE_DIR / "logs"


def write_audit_log(message):
    """Add an entry. Returns False, after a warning, if it could not be written."""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # One entry per line: a file name with a line break must not add entries.
    message = "".join(char if char.isprintable() else "?" for char in message)

    try:
        ensure_private_dir(LOG_DIR)
        append_private_line(LOG_DIR / "iptables_manager.log", f"{timestamp} {message}")
    except OSError as error:
        print(f"Warning: this operation was not logged: {error}")
        return False

    return True
