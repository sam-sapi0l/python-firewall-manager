"""Scope: the bans read are the ones real fail2ban holds."""

import time

BANS = "fail2ban.read_bans()"


def test_bans_by_jail(desktop):
    desktop.run("fail2ban-client", "start")
    assert desktop.read(BANS) == {"sshd": [], "web": []}
    addresses = ["203.0.113.5", "2001:db8::7", "198.51.100.0/24"]
    desktop.run("fail2ban-client", "set", "sshd", "banip", *addresses)
    bans = desktop.read(BANS)
    assert sorted(bans["sshd"]) == sorted(addresses)
    assert bans["web"] == []
    desktop.run("fail2ban-client", "set", "sshd", "unbanip", addresses[0])
    assert sorted(desktop.read(BANS)["sshd"]) == sorted(addresses[1:])


def test_stopped_server(desktop):
    kind, message = desktop.read(BANS)
    assert kind == "NotRunning"
    assert "systemctl start fail2ban" in message


def test_server_that_died_and_left_its_socket(desktop):
    desktop.run("fail2ban-client", "start")
    state = desktop.root / "run" / "fail2ban"
    pid = (state / "fail2ban.pid").read_text().strip()
    desktop.run("kill", "-9", pid)
    deadline = time.monotonic() + 10
    while ") Z " not in desktop.run("cat", f"/proc/{pid}/stat"):
        assert time.monotonic() < deadline, "the server did not stop"
        time.sleep(0.1)
    assert (state / "fail2ban.sock").exists()
    assert desktop.read(BANS)[0] == "NotRunning"


def test_ban_that_is_not_an_address(desktop):
    desktop.run("fail2ban-client", "start")
    desktop.run("fail2ban-client", "set", "web", "banip", "user 'x'")
    assert desktop.read(BANS)["web"] == ["user 'x'"]
