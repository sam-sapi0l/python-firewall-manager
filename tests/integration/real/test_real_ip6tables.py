"""Scope: what real ip6tables does with the commands the CLI builds in IPv6 mode."""

INPUT, FORWARD, IPV6 = "1", "2", "8"


def ipv6(machine, *arguments):
    return machine.iptables(*arguments, program="ip6tables")


def test_every_filter_is_understood(machine):
    filters = ("2001:db8::1/32", "2001:DB8:0::7", "eth0", "docker0", "new,established")
    before = machine.iptables("-S")
    machine.cli(IPV6, "3", FORWARD, "tcp", "443", "ACCEPT", "f", *filters, "y")
    assert ipv6(machine, "-S", "FORWARD")[1:] == [
        (
            "-A FORWARD -s 2001:db8::/32 -d 2001:db8::7/128 -i eth0 -o docker0 -p tcp"
            " -m tcp --dport 443 -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT"
        )
    ]
    assert machine.iptables("-S") == before


def test_update_and_delete_change_only_the_chosen_rule(machine):
    for port in ("80", "81", "82"):
        ipv6(machine, "-A", "INPUT", "-p", "tcp", "--dport", port, "-j", "ACCEPT")
    machine.cli(IPV6, "4", INPUT, "2", "udp", "53", "DROP", "y")
    machine.cli(IPV6, "5", INPUT, "1", "y")
    assert ipv6(machine, "-S", "INPUT")[1:] == [
        "-A INPUT -p udp -m udp --dport 53 -j DROP",
        "-A INPUT -p tcp -m tcp --dport 82 -j ACCEPT",
    ]


def test_restore_changes_ipv6_and_leaves_ipv4_alone(machine):
    ipv6(machine, "-A", "INPUT", "-s", "2001:db8::9", "-j", "DROP")
    before = ipv6(machine, "-S")
    machine.cli(IPV6, "6")
    ipv6(machine, "-F")
    machine.iptables("-A", "INPUT", "-s", "192.0.2.9", "-j", "DROP")
    ipv4 = machine.iptables("-S")
    assert "Rules restored successfully." in machine.cli(IPV6, "7", "1", "y")
    assert ipv6(machine, "-S") == before
    assert machine.iptables("-S") == ipv4


def test_very_first_ipv6_change_can_be_undone(machine):
    """In a new namespace, where ip6tables has not created its tables yet."""
    create = ("3", INPUT, "tcp", "22", "DROP", "y")
    output = machine.fresh_cli(IPV6, *create, "1", "7", "1", "y", "1")
    changed, restored = output.split("Rules restored successfully.")
    assert "dpt:22" in changed
    assert "Chain INPUT (policy ACCEPT" in restored
    assert "dpt:22" not in restored
