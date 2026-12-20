"""Shared fixtures.

HOST_FIREWALL_GUARD: tests never reach the host firewall. In-process tests
cannot start any process. Integration tests run a copy of the CLI whose PATH
holds only fake iptables binaries. There are two exceptions, both only for CI:
tests/integration/real uses real iptables and refuses to run outside a new, empty
network namespace. tests/integration/installed only reads the firewall, through
the installed helper, and refuses to run outside GitHub Actions. Its folder "live"
changes the firewall of a disposable container there, which has its own network.
tests/integration/window starts only the desktop app, with the helper replaced.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
REAL_POPEN = subprocess.Popen

CHAINS = """Chain INPUT (policy ACCEPT)
target     prot opt source               destination

Chain FORWARD (policy DROP)
target     prot opt source               destination

Chain DOCKER-USER (1 references)
target     prot opt source               destination
"""
SAVED = """*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER-USER - [0:0]
COMMIT
"""
RULES = [f"-A INPUT -p tcp -m tcp --dport {port} -j ACCEPT" for port in range(1, 10)]

FAKE_BINARY = """
import json, os, sys
name = os.path.basename(sys.argv[1])
args = sys.argv[2:]
stdin = sys.stdin.read() if name.endswith("-restore") else ""
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps([[name, *args], stdin]) + "\\n")
if " ".join([name, *args]).startswith(os.environ["FAKE_FAIL"]):
    sys.exit("simulated failure")
if name.endswith("-save"):
    sys.stdout.write(os.environ["FAKE_SAVED"])
elif "-L" in args:
    sys.stdout.write(os.environ["FAKE_CHAINS"])
elif args[-3:-2] == ["-S"]:
    print(os.environ["FAKE_RULES"].split("\\n")[int(args[-1]) - 1])
elif "-S" in args:
    sys.stdout.write(os.environ["FAKE_RULES"])
"""

# Runs an entry point as the given user id. Ctrl-C is simulated at the first prompt.
LAUNCHER = """
import builtins, os, runpy, sys
uid, interrupt, *entry = sys.argv[1:]
sys.path.insert(0, os.getcwd())
os.geteuid = lambda: int(uid)
if interrupt == "True":
    def ctrl_c(prompt=""):
        raise KeyboardInterrupt
    builtins.input = ctrl_c
if entry[0] == "-m":
    runpy.run_module(entry[1], run_name="__main__")
else:
    runpy.run_path(entry[0], run_name="__main__")
"""


@pytest.fixture(autouse=True)
def host_firewall_guard(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError(f"HOST_FIREWALL_GUARD: tried to start a process: {args}")

    for name in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, name, blocked)
    for name in dir(os):
        if name in ("system", "popen") or name.startswith(
            ("exec", "spawn", "posix_spawn")
        ):
            monkeypatch.setattr(os, name, blocked)


@pytest.fixture
def firewall(monkeypatch, tmp_path):
    """Run the code in-process with a fake subprocess.run and scripted answers."""
    from firewall_manager import audit, backup

    state = SimpleNamespace(
        calls=[],
        stdin=[],
        timeouts=[],
        prompts=[],
        after=lambda command: None,
        fail="\0",
        chains=CHAINS,
        saved=SAVED,
        rules=list(RULES),
        policies="-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n",
        backups=tmp_path / "backups",
        log=tmp_path / "logs" / "iptables_manager.log",
    )

    def run(command, **kwargs):
        assert isinstance(command, list), "commands must be argument lists"
        assert not kwargs.get("shell"), "commands must not go through a shell"
        state.calls.append(command)
        state.timeouts.append(kwargs.get("timeout"))
        if kwargs.get("stdin"):
            state.stdin.append(kwargs["stdin"].read())
        if kwargs.get("input") is not None:
            state.stdin.append(kwargs["input"])
        failed = " ".join(command).startswith(state.fail)
        state.after(command)
        if failed:
            return subprocess.CompletedProcess(command, 1, "", "simulated failure")
        output = ""
        if command in (["iptables-save"], ["ip6tables-save"]):
            output = state.saved
        elif "-L" in command:
            output = state.chains
        elif command[-1] == "-S":
            output = state.policies
        elif command[-3:-2] == ["-S"]:
            output = state.rules[int(command[-1]) - 1] + "\n"
        elif "-S" in command:
            output = "\n".join(["-P INPUT ACCEPT", *state.rules])
        return subprocess.CompletedProcess(command, 0, output, "")

    def answer(*answers):
        pending = iter(answers)
        monkeypatch.setattr("builtins.input", lambda prompt="": next(pending))

    def answer_then_apply(*answers):
        """Give the answers, leave later filters blank and say yes to any confirmation."""
        pending = iter(answers)

        def reply(prompt=""):
            state.prompts.append(prompt)
            return next(pending, "y" if prompt.startswith("Apply") else "")

        monkeypatch.setattr("builtins.input", reply)

    state.answer = answer
    state.answer_then_apply = answer_then_apply
    state.changes = lambda: [
        c
        for c in state.calls
        if c in (["iptables-restore"], ["ip6tables-restore"])
        or {"-A", "-R", "-D"} & set(c)
    ]
    previous_umask = os.umask(0o022)
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(backup, "BACKUP_DIR", state.backups)
    monkeypatch.setattr(audit, "LOG_DIR", state.log.parent)
    yield state
    os.umask(previous_umask)


@pytest.fixture
def cli(tmp_path):
    """Run a copy of the real CLI as a process, with fake binaries as its only PATH."""
    app = tmp_path / "app"
    app.mkdir()
    shutil.copy(ROOT / "firewall-manager.py", app)
    shutil.copytree(
        ROOT / "firewall_manager",
        app / "firewall_manager",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    fake = tmp_path / "fake.py"
    fake.write_text(FAKE_BINARY)
    path = tmp_path / "bin"
    path.mkdir()
    for name in (
        f"{program}{suffix}"
        for program in ("iptables", "ip6tables")
        for suffix in ("", "-save", "-restore")
    ):
        binary = path / name
        binary.write_text(f'#!/bin/sh\nexec "{sys.executable}" -I "{fake}" "$0" "$@"\n')
        binary.chmod(0o755)
    log = tmp_path / "calls.jsonl"

    def run(
        *answers, fail="\1", entry=("firewall-manager.py",), uid=0, interrupt=False
    ):
        log.write_text("")
        process = REAL_POPEN(
            [sys.executable, "-B", "-c", LAUNCHER, str(uid), str(interrupt), *entry],
            cwd=app,
            env={
                "PATH": str(path),
                "FAKE_LOG": str(log),
                "FAKE_FAIL": fail,
                "FAKE_CHAINS": CHAINS,
                "FAKE_SAVED": SAVED,
                "FAKE_RULES": "\n".join(RULES),
            },
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            output, _ = process.communicate(
                "".join(f"{a}\n" for a in answers), timeout=30
            )
        finally:
            process.kill()
        calls = [json.loads(line) for line in log.read_text().splitlines()]
        return SimpleNamespace(
            code=process.returncode,
            output=output,
            calls=[argv for argv, _ in calls],
            stdin={argv[0]: text for argv, text in calls},
            app=app,
        )

    return run


@pytest.fixture
def programs(monkeypatch, tmp_path):
    """Scripted answers for UFW, fail2ban and systemd, and temporary UFW files."""
    from firewall_manager import ufw

    state = SimpleNamespace(calls=[], kwargs=[], answers={}, missing=set(), after=[])

    def run(command, **kwargs):
        assert isinstance(command, list), "commands must be argument lists"
        assert not kwargs.get("shell"), "commands must not go through a shell"
        state.calls.append(command)
        state.kwargs.append(kwargs)
        answer = state.answers[command[0]]
        if state.after:
            state.after.pop(0)()
        if isinstance(answer, Exception):
            raise answer
        code, stdout, stderr = answer
        return subprocess.CompletedProcess(command, code, stdout, stderr)

    def which(name, path=""):
        """The programs are in /usr/sbin, which is not in the PATH of every user."""
        found = "/usr/sbin" in path.split(":") and name not in state.missing
        return f"/usr/sbin/{name}" if found else None

    state.rules = {4: tmp_path / "user.rules", 6: tmp_path / "user6.rules"}
    state.settings = (tmp_path / "default", tmp_path / "ufw.conf")

    def write_rules(version, *tuples):
        lines = [f"### tuple ### {line}" for line in tuples]
        state.rules[version].write_text(
            "\n".join(["*filter", "### RULES ###", "", *lines, "", "COMMIT", ""])
        )

    state.write_rules = write_rules
    write_rules(4)
    write_rules(6)
    state.settings[0].write_text('# comment\nIPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\n')
    state.settings[1].write_text("ENABLED=yes\nLOGLEVEL=low\n")
    state.answers["ufw"] = (
        0,
        (
            "Status: active\nLogging: on (low)\n"
            "Default: deny (incoming), allow (outgoing), disabled (routed)\n"
            "New profiles: skip\n"
        ),
        "",
    )
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(shutil, "which", which)
    monkeypatch.setattr(ufw, "RULES", state.rules)
    state.fedora_rules = {n: tmp_path / f"fedora-{n}.rules" for n in (4, 6)}
    monkeypatch.setattr(ufw, "FEDORA_RULES", state.fedora_rules, raising=False)
    monkeypatch.setattr(ufw, "SETTINGS", state.settings)
    monkeypatch.setattr(ufw, "IPV6_SUPPORT", tmp_path)
    return state


@pytest.fixture
def run_script():
    """Run a shell script of the project that only writes to the folder it is given."""

    def run(script, *arguments):
        process = REAL_POPEN(
            ["/bin/sh", str(script), *map(str, arguments)],
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        output, _ = process.communicate(timeout=30)
        assert process.returncode == 0, output

    return run
