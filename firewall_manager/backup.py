from datetime import datetime
from itertools import count
from pathlib import Path

from firewall_manager.audit import write_audit_log
from firewall_manager.commands import IPTABLES, run_command
from firewall_manager.files import create_private_file, ensure_private_dir
from firewall_manager.prompt import read_number

BASE_DIR = Path(__file__).resolve().parent.parent
BACKUP_DIR = BASE_DIR / "backups"


UNUSED_POLICIES = ["-P INPUT ACCEPT", "-P FORWARD ACCEPT", "-P OUTPUT ACCEPT"]
UNUSED_FILTER_TABLE = """*filter
:INPUT ACCEPT [0:0]
:FORWARD ACCEPT [0:0]
:OUTPUT ACCEPT [0:0]
COMMIT
"""


def complete_rules(content):
    """Return rules that can undo a change to the filter table, or None."""
    lines = content.splitlines()

    # Every table starts with "*name" and ends with "COMMIT".
    if sum(line.startswith("*") for line in lines) != lines.count("COMMIT"):
        return None

    if "*filter" in lines:
        return content

    # The nft variant prints nothing for a table that was never used. Restoring
    # that would undo nothing, so write the empty table, if it really is empty.
    success, output = run_command([*IPTABLES, "-S"])

    if success and output.splitlines() == UNUSED_POLICIES:
        return content + UNUSED_FILTER_TABLE

    return None


def save_backup(content):
    ensure_private_dir(BACKUP_DIR)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    for number in count(1):
        suffix = "" if number == 1 else f"_{number:02}"
        filename = BACKUP_DIR / f"iptables_backup_{timestamp}{suffix}.rules"

        try:
            create_private_file(filename, content)
        except FileExistsError:
            continue

        return filename


def backup_rules():
    success, output = run_command(["iptables-save"])

    if not success:
        print("Failed to backup rules.")
        print(output)
        write_audit_log("FAILED BACKUP")
        return False

    content = complete_rules(output)

    if content is None:
        print("Failed to backup rules: the output of iptables-save is incomplete.")
        write_audit_log("FAILED BACKUP")
        return False

    try:
        filename = save_backup(content)
    except OSError as error:
        print(f"Failed to write backup file: {error}")
        write_audit_log("FAILED BACKUP")
        return False

    print(f"Backup created successfully: {filename}")
    write_audit_log(
        f"BACKUP file={filename.name}"
    )

    return True


def restore_rules():
    backups = sorted(BACKUP_DIR.glob("*.rules"))

    if not backups:
        print("No backup files found.")
        return

    print("\n===== AVAILABLE BACKUPS =====")

    for index, backup in enumerate(backups, start=1):
        print(f"{index} - {backup.name}")

    try:
        choice = read_number("Select backup: ")
    except ValueError:
        print("Selection must be an integer.")
        return

    if choice < 1 or choice > len(backups):
        print("Invalid backup number.")
        return

    selected_backup = backups[choice - 1]

    print(f"\nSelected backup: {selected_backup.name}")

    confirm = input("Restore this backup? (y/n): ").lower()

    if confirm != "y":
        print("Operation cancelled.")
        return

    # Read once, so the content tested is the content applied.
    try:
        content = selected_backup.read_text()
    except (OSError, UnicodeDecodeError) as error:
        print(f"Failed to read backup file: {error}")
        write_audit_log(f"FAILED RESTORE file={selected_backup.name}")
        return

    success, output = run_command(["iptables-restore", "--test"], content)

    if not success:
        print("Restore aborted because this is not a valid backup.")
        print(output)
        write_audit_log(f"FAILED RESTORE file={selected_backup.name}")
        return

    if not backup_rules():
        print("Restore aborted because current rules could not be backed up.")
        return

    success, output = run_command(["iptables-restore"], content)

    if success:
        print("Rules restored successfully.")
        write_audit_log(f"RESTORE file={selected_backup.name}")
    else:
        print("Failed to restore rules.")
        print(output)
        write_audit_log(f"FAILED RESTORE file={selected_backup.name}")
