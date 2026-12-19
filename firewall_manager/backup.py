from datetime import datetime
from itertools import count
from pathlib import Path

from firewall_manager.audit import write_audit_log
from firewall_manager.commands import IPV4, IPV6, run_command
from firewall_manager.files import (
    create_private_file,
    ensure_private_dir,
    read_private_file,
)
from firewall_manager.prompt import read_number
from firewall_manager.text import has_broken_line, printable, split_lines

BASE_DIR = Path(__file__).resolve().parent.parent
BACKUP_DIR = BASE_DIR / "backups"


# First line of IPv6 backups. A backup without it is for IPv4.
IPV6_MARK = "# family=ipv6"

UNUSED_POLICIES = ["-P INPUT ACCEPT", "-P FORWARD ACCEPT", "-P OUTPUT ACCEPT"]
UNUSED_FILTER_TABLE = """*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
COMMIT
"""


def read_tables(content):
    """Return {table: lines} from iptables-save output, or None if malformed."""
    tables: dict[str, list[str]] = {}
    current = None

    lines = split_lines(content)

    if has_broken_line(lines):
        return None

    for line in lines:
        if not line.strip() or line.startswith("#"):
            continue

        if line.startswith("*"):
            if current is not None or line in tables:
                return None
            current = tables[line] = []
        elif current is None:
            return None
        elif line == "COMMIT":
            current = None
        else:
            current.append(line)

    return tables if current is None else None


def has_filter_table(tables):
    """True if the tables can replace the whole filter table, policies included."""
    fields = [line.split(" ") for line in tables.get("*filter", [])]
    return all(
        [line[1:2] for line in fields if line[0] == f":{chain}"] in ([["ACCEPT"]], [["DROP"]])
        for chain in ("INPUT", "FORWARD", "OUTPUT")
    )


def complete_rules(content, family):
    """Return rules that can undo a change to the filter table, or None."""
    tables = read_tables(content)

    if tables is None:
        return None

    if "*filter" in tables:
        return content if has_filter_table(tables) else None

    # The nft variant prints nothing for a table that was never used. Restoring
    # that would undo nothing, so write the empty table, if it really is empty.
    success, output = run_command([*family.command, "-S"])

    if not success or split_lines(output) != UNUSED_POLICIES:
        return None

    if content and not content.endswith("\n"):
        content += "\n"

    return content + UNUSED_FILTER_TABLE


def save_backup(content, family):
    ensure_private_dir(BACKUP_DIR)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    for number in count(1):
        suffix = "" if number == 1 else f"_{number:02}"
        filename = BACKUP_DIR / f"{family.program}_backup_{timestamp}{suffix}.rules"

        try:
            create_private_file(filename, content)
        except FileExistsError:
            continue

        return filename


def backup_rules(family=IPV4):
    success, output = run_command([family.save])

    if not success:
        print("Failed to backup rules.")
        print(output)
        write_audit_log(f"FAILED BACKUP{family.log_field}")
        return False

    content = complete_rules(output, family)

    if content is None:
        print(f"Failed to backup rules: the output of {family.save} is incomplete.")
        write_audit_log(f"FAILED BACKUP{family.log_field}")
        return False

    if family == IPV6:
        content = f"{IPV6_MARK}\n{content}"

    try:
        filename = save_backup(content, family)
    except OSError as error:
        print(f"Failed to write backup file: {error}")
        write_audit_log(f"FAILED BACKUP{family.log_field}")
        return False

    print(f"Backup created successfully: {filename}")

    if not write_audit_log(f"BACKUP{family.log_field} file={filename.name}"):
        print("No change is made while operations cannot be logged.")
        return False

    return True


def list_backups(family):
    """Return the backups of one family. Any other name is an IPv4 backup."""
    return sorted(
        path
        for path in BACKUP_DIR.glob("*.rules")
        if path.name.startswith(f"{IPV6.program}_") == (family == IPV6)
    )


def restore_rules(family=IPV4):
    backups = list_backups(family)

    if not backups:
        print("No backup files found.")
        return

    print("\n===== AVAILABLE BACKUPS =====")

    for index, backup in enumerate(backups, start=1):
        print(f"{index} - {printable(backup.name)}")

    try:
        choice = read_number("Select backup: ")
    except ValueError:
        print("Selection must be an integer.")
        return

    if choice < 1 or choice > len(backups):
        print("Invalid backup number.")
        return

    selected_backup = backups[choice - 1]

    print(f"\nSelected backup: {printable(selected_backup.name)}")

    confirm = input("Restore this backup? (y/n): ").lower()

    if confirm != "y":
        print("Operation cancelled.")
        return

    # Read once, so the content tested is the content applied.
    try:
        content = read_private_file(selected_backup)
    except (OSError, UnicodeDecodeError) as error:
        print(f"Failed to read backup file: {error}")
        write_audit_log(f"FAILED RESTORE{family.log_field} file={selected_backup.name}")
        return

    tables = read_tables(content)

    # The name can change, and the same rules can be valid for both versions.
    if content.startswith(f"{IPV6_MARK}\n") != (family == IPV6):
        success, output = False, f"This is not an {family.name} backup."
    elif tables is None or not has_filter_table(tables):
        success, output = False, "The filter table is missing or incomplete."
    else:
        success, output = run_command([family.restore, "--test"], content)

    if not success:
        print("Restore aborted because this is not a valid backup.")
        print(output)
        write_audit_log(f"FAILED RESTORE{family.log_field} file={selected_backup.name}")
        return

    if not backup_rules(family):
        print("Restore aborted because current rules could not be backed up.")
        return

    success, output = run_command([family.restore], content)

    if success:
        print("Rules restored successfully.")
        write_audit_log(f"RESTORE{family.log_field} file={selected_backup.name}")
    else:
        print("Failed to restore rules.")
        print(output)
        write_audit_log(f"FAILED RESTORE{family.log_field} file={selected_backup.name}")
