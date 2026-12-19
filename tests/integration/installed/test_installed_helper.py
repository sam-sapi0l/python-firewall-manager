"""Scope: the helper as installed, its permission and what protects it."""

import stat
from pathlib import Path

import pytest

from firewall_manager import client
from firewall_manager.services import OTHER_FIREWALLS

REFUSED = "Error executing command as another user: "
LIBRARY = Path("/usr/lib/firewall-manager")


def test_refused_without_permission(run):
    with pytest.raises(client.NotAllowed):
        client.parse_answer(*run(*client.COMMAND))


def test_state_for_a_user_with_permission(run, allowed):
    system = client.parse_answer(*run(*client.COMMAND))
    _, status, _ = run("sudo", "ufw", "status")
    assert status == "Status: inactive\n"
    assert system.ufw.active is False
    assert isinstance(system.bans, client.NotRunning)
    show = ("systemctl", "show", "--property=ActiveState", "--value")
    answers = {name: run(*show, name) for name in OTHER_FIREWALLS}
    assert all(code == 0 and state.strip() for code, state, _ in answers.values())
    states = {name: state.strip() for name, (_, state, _) in answers.items()}
    assert system.other_firewalls == tuple(
        name.removesuffix(".service")
        for name, state in states.items()
        if state not in ("inactive", "failed")
    )


@pytest.mark.parametrize("arguments", [(), ("other",), ("--help",)])
def test_permission_does_not_cover_other_requests(run, allowed, arguments):
    code, output, errors = run(*client.COMMAND[:-1], *arguments)
    assert (code, output) == (127, "")
    assert REFUSED in errors


def test_helper_refuses_what_polkit_does_not_compare(run, allowed):
    code, output, errors = run(*client.COMMAND, "extra")
    assert (code, output) == (2, "")
    assert errors.startswith("Usage:")


def test_failure_is_seen_when_the_caller_ignores_child_signals(run, allowed):
    script = (
        "import os, signal, sys; signal.signal(signal.SIGCHLD, signal.SIG_IGN);"
        "os.execv(sys.argv[1], sys.argv[1:])"
    )
    answer = run("/usr/bin/python3", "-c", script, *client.COMMAND)
    assert isinstance(client.parse_answer(*answer).bans, client.NotRunning)


def test_permission_does_not_cover_other_programs(run, allowed):
    code, output, errors = run(*client.COMMAND[:-2], "/usr/bin/id", "status")
    assert (code, output) == (127, "")
    assert REFUSED in errors


@pytest.mark.parametrize("arguments", [(), ("other",), ("status", "status")])
def test_root_also_gets_only_the_listed_request(run, arguments):
    code, output, errors = run("sudo", client.HELPER, *arguments)
    assert (code, output) == (2, "")
    assert errors.startswith("Usage:")


def test_normal_user_cannot_run_it_directly(run):
    assert run(client.HELPER, "status")[:2] == (1, "")


def test_code_of_the_caller_is_not_loaded(run, tmp_path):
    for name in ("json", "ufw", "firewall_manager", "sitecustomize"):
        (tmp_path / f"{name}.py").write_text("raise SystemExit(99)\n")
    for name in ("ufw", "fail2ban-client", "systemctl", "python3"):
        program = tmp_path / name
        program.write_text(f"#!/bin/sh\n: > '{tmp_path}/loaded'\n")
        program.chmod(0o755)
    evil = [f"PYTHONPATH={tmp_path}", f"PATH={tmp_path}", f"HOME={tmp_path}"]
    command = ["sudo", "/usr/bin/env", *evil, client.HELPER, "status"]
    system = client.parse_answer(*run(*command, cwd=tmp_path))
    assert system.ufw.active is False
    assert isinstance(system.bans, client.NotRunning)
    assert isinstance(system.other_firewalls, tuple)
    assert not (tmp_path / "loaded").exists()


def test_only_root_can_change_what_root_runs():
    parts = [Path(client.HELPER), LIBRARY, *LIBRARY.rglob("*")]
    parts += list(Path("/usr/share/polkit-1/actions").glob("*firewall-manager*"))
    assert len(parts) == 12
    # Whoever can change a folder can replace what is in it. The only exception is
    # /usr/share, which GitHub leaves open to all in its machines.
    above = {parent for part in parts for parent in part.parents}
    above.remove(Path("/usr/share"))
    for path in {*parts, *above}:
        info = path.lstat()
        assert info.st_uid == 0, path
        assert not path.is_symlink(), path
        assert not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH), path


def test_system_accepts_the_permission_file(run):
    code, output, _ = run("pkaction", "--verbose", "--action-id", client.ACTION)
    assert code == 0
    values = dict(line.split(":", 1) for line in output.split("\n") if ":" in line)
    values = {name.strip(): value.strip() for name, value in values.items()}
    assert values["implicit any"] == "no"
    assert values["implicit inactive"] == "no"
    assert values["implicit active"] == "auth_admin_keep"
