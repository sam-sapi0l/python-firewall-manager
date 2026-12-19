"""Scope: optional filters. How address, interface and state reach the command."""

from firewall_manager import rules

NO_FILTERS = ("", "", "", "")


def rule_args(firewall):
    """The part of the applied command after the chain name."""
    [command] = firewall.changes()
    return command[5:]


def test_source_address(firewall):
    firewall.answer("1", "tcp", "22", "ACCEPT", "f", "192.0.2.7", "", "", "", "y")
    rules.create_rule()
    assert rule_args(firewall) == "-p tcp --dport 22 -s 192.0.2.7 -j ACCEPT".split()


def test_destination_network(firewall):
    firewall.answer("1", "tcp", "22", "DROP", "f", "", "198.51.100.0/24", "", "", "y")
    rules.create_rule()
    assert rule_args(firewall) == "-p tcp --dport 22 -d 198.51.100.0/24 -j DROP".split()


def test_network_is_shown_and_applied_without_host_bits(firewall, capsys):
    firewall.answer("1", "tcp", "22", "DROP", "f", "192.0.2.7/24", "", "", "", "y")
    rules.create_rule()
    assert "192.0.2.0/24" in rule_args(firewall)
    assert "-s 192.0.2.0/24" in capsys.readouterr().out


def test_input_chain_asks_only_for_the_input_interface(firewall):
    firewall.answer("1", "udp", "53", "ACCEPT", "f", "", "", "eth0", "", "y")
    rules.create_rule()
    assert rule_args(firewall) == "-p udp --dport 53 -i eth0 -j ACCEPT".split()


def test_output_chain_asks_only_for_the_output_interface(firewall):
    firewall.chains = "Chain OUTPUT (policy ACCEPT)\n"
    firewall.answer("1", "udp", "53", "ACCEPT", "f", "", "", "eth0", "", "y")
    rules.create_rule()
    assert rule_args(firewall) == "-p udp --dport 53 -o eth0 -j ACCEPT".split()


def test_forward_chain_accepts_both_interfaces(firewall):
    firewall.answer("2", "tcp", "80", "ACCEPT", "f", "", "", "eth0", "docker0", "", "y")
    rules.create_rule()
    assert (
        rule_args(firewall) == "-p tcp --dport 80 -i eth0 -o docker0 -j ACCEPT".split()
    )


def test_interface_prefix_is_accepted(firewall):
    firewall.answer("1", "tcp", "80", "ACCEPT", "f", "", "", "wg+", "", "y")
    rules.create_rule()
    assert "wg+" in rule_args(firewall)


def test_states_are_normalized(firewall):
    answers = ("", "", "", "related, established,RELATED")
    firewall.answer("1", "tcp", "80", "ACCEPT", "f", *answers, "y")
    rules.create_rule()
    assert rule_args(firewall) == (
        "-p tcp --dport 80 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT".split()
    )


def test_blank_filters_keep_the_simple_rule(firewall):
    firewall.answer("1", "tcp", "80", "ACCEPT", "f", *NO_FILTERS, "y")
    rules.create_rule()
    assert rule_args(firewall) == "-p tcp --dport 80 -j ACCEPT".split()


def test_any_protocol_blocks_a_whole_address(firewall):
    firewall.answer("1", "any", "DROP", "203.0.113.9", "", "", "", "y")
    rules.create_rule()
    assert rule_args(firewall) == "-s 203.0.113.9 -j DROP".split()


def test_filters_can_be_corrected_before_applying(firewall):
    first = ("f", "192.0.2.1", "", "", "")
    second = ("f", "192.0.2.2", "", "", "")
    firewall.answer("1", "tcp", "22", "DROP", *first, *second, "y")
    rules.create_rule()
    assert "192.0.2.2" in rule_args(firewall)
    assert "192.0.2.1" not in rule_args(firewall)


def test_update_accepts_filters(firewall):
    firewall.answer("1", "3", "tcp", "22", "DROP", "f", "192.0.2.7", "", "", "", "y")
    rules.update_rule()
    [command] = firewall.changes()
    assert command[3:] == "-R INPUT 3 -p tcp --dport 22 -s 192.0.2.7 -j DROP".split()


def test_log_records_every_filter(firewall):
    answers = ("192.0.2.7", "198.51.100.0/24", "eth0", "new")
    firewall.answer("1", "tcp", "22", "ACCEPT", "f", *answers, "y")
    rules.create_rule()
    assert (
        firewall.log.read_text()
        .splitlines()[-1]
        .endswith(
            " CREATE chain=INPUT protocol=tcp port=22 source=192.0.2.7"
            " destination=198.51.100.0/24 in_interface=eth0 states=NEW action=ACCEPT"
        )
    )
