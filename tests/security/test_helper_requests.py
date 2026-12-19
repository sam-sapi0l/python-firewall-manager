"""Scope: the helper runs as root, so it does only what is on its list."""

import ast
import signal
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from firewall_manager import client, helper

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data"


@pytest.mark.parametrize(
    "arguments",
    [
        [],
        [""],
        ["status", "status"],
        ["status", ""],
        ["STATUS"],
        ["status "],
        ["status\n"],
        ["--help"],
        ["ufw", "disable"],
        ["$(id)"],
        ["__class__"],
    ],
)
def test_anything_else_is_refused(monkeypatch, programs, capsys, arguments):
    monkeypatch.setattr("os.geteuid", lambda: 0)
    assert helper.main(arguments) == 2
    output, errors = capsys.readouterr()
    assert output == ""
    assert errors == "Usage: firewall-manager-helper status\n"
    assert programs.calls == []


def test_only_reading_is_on_the_list():
    assert list(helper.OPERATIONS) == ["status"]


def test_refuses_to_run_without_root(monkeypatch, programs, capsys):
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    assert helper.main(["status"]) == 1
    assert capsys.readouterr().out == ""
    assert programs.calls == []


def test_ignored_child_signal_is_not_inherited(monkeypatch, programs):
    """With it, Python takes every failed program as successful."""
    monkeypatch.setattr("os.geteuid", lambda: 0)
    seen = []
    monkeypatch.setitem(
        helper.OPERATIONS, "status", lambda: seen.append(get(signal.SIGCHLD)) or {}
    )
    get = signal.getsignal
    previous = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    try:
        helper.main(["status"])
    finally:
        signal.signal(signal.SIGCHLD, previous)
    assert seen == [signal.SIG_DFL]


def test_program_that_cannot_start_does_not_hide_the_rest(programs):
    programs.answers["ufw"] = OSError(24, "Too many open files")
    programs.answers["fail2ban-client"] = (0, "[]", "")
    programs.answers["systemctl"] = (1, "", "no bus")
    answer = helper.read_status()
    assert "Too many open files" in answer["ufw"]["message"]
    assert answer["bans"] == {"value": {}}


def test_programs_do_not_receive_the_input_of_the_caller(programs):
    from firewall_manager.ufw import read_ufw

    read_ufw()
    assert [kwargs["input"] for kwargs in programs.kwargs] == ["", ""]


def imported_modules(name):
    """The project modules that a module loads, itself included."""
    found, pending = set(), {name}
    while pending:
        current = pending.pop()
        found.add(current)
        tree = ast.parse((ROOT / "firewall_manager" / f"{current}.py").read_text())
        pending |= {
            node.module.removeprefix("firewall_manager.")
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            and node.module.startswith("firewall_manager.")
        } - found
    return found


def test_only_the_code_the_helper_needs_is_installed():
    """Nothing that changes rules is put where root loads code from."""
    (line,) = [
        line
        for line in (DATA / "install-helper.sh").read_text().split("\n")
        if line.startswith("modules=")
    ]
    installed = set(line.removeprefix("modules=").strip('"').split())
    assert installed == {"__init__", *imported_modules("helper")}
    assert not installed & {"rules", "backup", "menu", "rule"}


def test_entry_point_ignores_the_environment_and_local_packages():
    first, *_ = (DATA / "firewall-manager-helper").read_text().split("\n")
    assert first == "#!/usr/bin/python3 -IBS"


def action():
    (found,) = ET.parse(DATA / f"{client.ACTION}.policy").iter("action")
    return found


def test_permission_covers_only_the_reading_request():
    assert action().get("id") == client.ACTION
    notes = {note.get("key"): note.text for note in action().iter("annotate")}
    prefix = "org.freedesktop.policykit.exec"
    assert notes == {f"{prefix}.path": client.HELPER, f"{prefix}.argv1": "status"}
    assert client.COMMAND[-2:] == [client.HELPER, "status"]


def test_permission_always_needs_an_administrator_at_the_machine():
    defaults = {item.tag: item.text for item in action().find("defaults")}
    assert defaults == {
        "allow_any": "no",
        "allow_inactive": "no",
        "allow_active": "auth_admin_keep",
    }
