"""Scope: rules.py. Which iptables command each menu action builds and runs."""

from firewall_manager import rules


def test_chains_are_read_from_iptables_output_in_order(firewall):
    assert rules.get_available_chains() == ["INPUT", "FORWARD", "DOCKER-USER"]


def test_chain_lookup_failure_yields_no_chains(firewall):
    firewall.fail = "iptables -w 5 -L"
    assert rules.get_available_chains() == []


def test_malformed_chain_header_is_ignored(firewall):
    firewall.chains = "Chain \nChain OUTPUT (policy ACCEPT)\n"
    assert rules.get_available_chains() == ["OUTPUT"]


def test_chain_is_selected_by_its_displayed_number(firewall):
    firewall.answer("3")
    assert rules.get_chain() == "DOCKER-USER"


def test_listing_all_rules_asks_for_numbers_and_numeric_output(firewall, capsys):
    rules.list_rules()
    assert firewall.calls == [
        ["iptables", "-w", "5", "-L", "-n", "-v", "--line-numbers"]
    ]
    assert "Chain FORWARD (policy DROP)" in capsys.readouterr().out


def test_listing_one_chain_limits_the_command_to_it(firewall):
    rules.list_rules("INPUT")
    assert firewall.calls[-1] == [
        "iptables",
        "-w",
        "5",
        "-L",
        "INPUT",
        "-n",
        "-v",
        "--line-numbers",
    ]


def test_listing_failure_shows_the_iptables_error(firewall, capsys):
    firewall.fail = "iptables -w 5 -L"
    rules.list_rules()
    assert "simulated failure" in capsys.readouterr().out


def test_list_chains_numbers_each_chain(firewall, capsys):
    rules.list_chains()
    assert "2 - FORWARD" in capsys.readouterr().out


def test_create_appends_the_requested_rule(firewall):
    firewall.answer("1", "tcp", "443", "ACCEPT", "y")
    rules.create_rule()
    assert firewall.changes() == [
        [
            "iptables",
            "-w",
            "5",
            "-A",
            "INPUT",
            "-p",
            "tcp",
            "--dport",
            "443",
            "-j",
            "ACCEPT",
        ]
    ]


def test_create_normalizes_the_case_of_protocol_and_action(firewall):
    firewall.answer("2", "UDP", "53", "drop", "Y")
    rules.create_rule()
    assert firewall.changes() == [
        [
            "iptables",
            "-w",
            "5",
            "-A",
            "FORWARD",
            "-p",
            "udp",
            "--dport",
            "53",
            "-j",
            "DROP",
        ]
    ]


def test_create_accepts_the_lowest_port(firewall):
    firewall.answer("1", "tcp", "1", "DROP", "y")
    rules.create_rule()
    assert "1" in firewall.changes()[0]


def test_create_accepts_the_highest_port(firewall):
    firewall.answer("1", "tcp", "65535", "DROP", "y")
    rules.create_rule()
    assert "65535" in firewall.changes()[0]


def test_update_replaces_the_rule_at_the_given_number(firewall):
    firewall.answer("1", "2", "tcp", "8443", "DROP", "y")
    rules.update_rule()
    assert firewall.changes() == [
        [
            "iptables",
            "-w",
            "5",
            "-R",
            "INPUT",
            "2",
            "-p",
            "tcp",
            "--dport",
            "8443",
            "-j",
            "DROP",
        ]
    ]


def test_update_lists_the_changed_chain_afterwards(firewall):
    firewall.answer("1", "2", "tcp", "8443", "DROP", "y")
    rules.update_rule()
    assert firewall.calls[-1][:5] == ["iptables", "-w", "5", "-L", "INPUT"]


def test_delete_removes_the_rule_at_the_given_number(firewall):
    firewall.answer("3", "4", "y")
    rules.delete_rule()
    assert firewall.changes() == [["iptables", "-w", "5", "-D", "DOCKER-USER", "4"]]


def test_failed_create_reports_the_error_and_not_success(firewall, capsys):
    firewall.fail = "iptables -w 5 -A"
    firewall.answer("1", "tcp", "443", "ACCEPT", "y")
    rules.create_rule()
    output = capsys.readouterr().out
    assert "simulated failure" in output
    assert "successfully" not in output.split("Failed to create rule.")[1]


def test_failed_delete_reports_the_error(firewall, capsys):
    firewall.fail = "iptables -w 5 -D"
    firewall.answer("1", "9", "y")
    rules.delete_rule()
    assert "Failed to delete rule." in capsys.readouterr().out
