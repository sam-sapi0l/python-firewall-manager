import os
import subprocess

TIMEOUT = 30

# Wait up to 5 seconds if another program holds the iptables lock.
IPTABLES = ["iptables", "-w", "5"]


def check_root():
    if os.geteuid() != 0:
        print("This program must be executed as root. Run it with sudo.")
        return False

    return True


def run_command(command, stdin_text=None):
    try:
        # Argument list, never a shell.
        result = subprocess.run(  # nosec B603
            command,
            input=stdin_text,
            capture_output=True,
            text=True,
            check=False,
            timeout=TIMEOUT
        )

        if result.returncode == 0:
            return True, result.stdout

        return False, result.stderr

    except FileNotFoundError as error:
        return False, f"Command not found: {error}"
    except subprocess.TimeoutExpired:
        return False, (
            f"{command[0]} did not finish within {TIMEOUT} seconds. "
            "Check the current rules."
        )
