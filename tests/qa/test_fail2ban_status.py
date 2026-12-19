"""Scope: what is read from fail2ban. Samples come from fail2ban 1.1.0."""

from firewall_manager.fail2ban import read_bans


def test_bans_by_jail(programs):
    programs.answers["fail2ban-client"] = (
        0,
        "[{'sshd': ['203.0.113.5', '2001:db8::7', '198.51.100.0/24']}, {'web': []}]\n",
        "",
    )
    assert read_bans() == {
        "sshd": ("203.0.113.5", "2001:db8::7", "198.51.100.0/24"),
        "web": (),
    }


def test_no_jails(programs):
    programs.answers["fail2ban-client"] = (0, "[]\n", "")
    assert read_bans() == {}
