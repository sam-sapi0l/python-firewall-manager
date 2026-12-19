"""Scope: the bans read are the ones real fail2ban holds."""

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
