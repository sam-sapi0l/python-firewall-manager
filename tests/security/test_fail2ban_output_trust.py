"""Scope: fail2ban output that is incomplete, unknown or made to mislead."""

import pytest

from firewall_manager.fail2ban import NotRunning, read_bans
from firewall_manager.programs import NotInstalled, StatusError


@pytest.mark.parametrize(
    "output",
    [
        "",
        "None",
        "{'sshd': []}",
        "({'sshd': []},)",
        "['sshd']",
        "[{'sshd': '203.0.113.5'}]",
        "[{'sshd': [5]}]",
        "[{5: []}]",
        "[{'sshd': []}, {'sshd': []}]",
        "[{'sshd': ['203.0.113.5']}",
        "[{'sshd': []}]\n[{'web': []}]",
        "__import__('os').getcwd()",
        "[" * 100_000,
        "-" * 100_000 + "1",
    ],
)
def test_unknown_output_is_an_error(programs, output):
    programs.answers["fail2ban-client"] = (0, output, "")
    with pytest.raises(StatusError, match="not recognized"):
        read_bans()


def test_text_that_controls_the_terminal_is_replaced(programs):
    programs.answers["fail2ban-client"] = (0, r"[{'a\x1b': ['b\n1.2.3.4']}]", "")
    assert read_bans() == {"a?": ("b?1.2.3.4",)}


def test_names_that_become_equal_do_not_hide_a_jail(programs):
    programs.answers["fail2ban-client"] = (0, r"[{'a\n': ['b']}, {'a\r': []}]", "")
    with pytest.raises(StatusError, match="not recognized"):
        read_bans()


def test_not_installed(programs):
    programs.missing.add("fail2ban-client")
    with pytest.raises(NotInstalled, match="fail2ban is not installed"):
        read_bans()


@pytest.mark.parametrize(
    "message",
    [
        "Failed to access socket path: /x. Is fail2ban running?",
        "[[Errno 111] Connection refused] Unable to contact server. Is it running?",
    ],
    ids=["no socket", "socket left behind"],
)
def test_not_running_says_what_to_do(programs, message):
    programs.answers["fail2ban-client"] = (255, "", f"ERROR   {message}")
    with pytest.raises(NotRunning, match="systemctl start fail2ban"):
        read_bans()


@pytest.mark.parametrize(
    "message",
    [
        "Permission denied to socket: /x, (you must be root)",
        "Permission denied to socket: /[Errno 111]/x, (you must be root)",
        "[[Errno 104] Connection reset by peer] Unable to contact server. Is it running?",
    ],
)
def test_other_failures_are_not_reported_as_stopped(programs, message):
    programs.answers["fail2ban-client"] = (255, "", f"ERROR   {message}")
    with pytest.raises(StatusError, match="Could not read fail2ban") as error:
        read_bans()
    assert not isinstance(error.value, NotRunning)


def test_only_a_reading_command_runs(programs):
    programs.answers["fail2ban-client"] = (0, "[]", "")
    read_bans()
    assert programs.calls == [["fail2ban-client", "banned"]]
