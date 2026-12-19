import os
import subprocess
from dataclasses import dataclass

TIMEOUT = 30


@dataclass(frozen=True)
class Family:
    """The programs that manage one IP version. Their rules are separate."""

    version: int
    program: str

    @property
    def name(self):
        return f"IPv{self.version}"

    @property
    def command(self):
        # Wait up to 5 seconds if another program holds the iptables lock.
        return [self.program, "-w", "5"]

    @property
    def save(self):
        return f"{self.program}-save"

    @property
    def restore(self):
        return f"{self.program}-restore"

    @property
    def log_field(self):
        return "" if self.version == 4 else f" family={self.name.lower()}"


IPV4 = Family(4, "iptables")
IPV6 = Family(6, "ip6tables")


def check_root():
    if os.geteuid() != 0:
        print("This program must be executed as root. Run it with sudo.")
        return False

    return True


def run_command(command, stdin_text=None, env=None):
    try:
        # Argument list, never a shell.
        result = subprocess.run(  # nosec B603
            command,
            input=stdin_text,
            capture_output=True,
            text=True,
            check=False,
            timeout=TIMEOUT,
            env=env
        )

        if result.returncode == 0:
            return True, result.stdout

        return False, result.stderr

    except FileNotFoundError as error:
        return False, f"Command not found: {error}"
    except OSError as error:
        # It can also happen after the command did its work.
        return False, f"{command[0]} failed: {error}. Check the current rules."
    except UnicodeDecodeError:
        return False, f"The output of {command[0]} is not valid text."
    except subprocess.TimeoutExpired:
        return False, (
            f"{command[0]} did not finish within {TIMEOUT} seconds. "
            "Check the current rules."
        )
