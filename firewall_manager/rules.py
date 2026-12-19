import re

from firewall_manager.audit import write_audit_log
from firewall_manager.backup import backup_rules
from firewall_manager.commands import IPV4, run_command
from firewall_manager.prompt import read_number
from firewall_manager.rule import (
    ACTIONS,
    PROTOCOLS,
    STATES,
    Rule,
    parse_address,
    parse_interface,
    parse_states,
)
from firewall_manager.text import has_broken_line, printable, split_lines

# "Chain INPUT (policy ACCEPT)" or "Chain NAME (2 references)"
CHAIN = re.compile(r"Chain ([^ ]+) \(")


def get_available_chains(family=IPV4):
    success, output = run_command([
        *family.command,
        "-L",
        "-n"
    ])

    if not success:
        print("Failed to retrieve available chains.")
        return []

    chains = []

    for line in split_lines(output):
        if match := CHAIN.match(line):
            chains.append(match[1])

    return chains


def get_chain(family=IPV4):
    chains = get_available_chains(family)

    if not chains:
        print("No chains available.")
        return None

    print("\n===== AVAILABLE CHAINS =====")

    for index, chain_name in enumerate(chains, start=1):
        print(f"{index} - {printable(chain_name)}")

    try:
        choice = read_number("Select chain: ")
    except ValueError:
        print("Selection must be an integer.")
        return None

    if choice < 1 or choice > len(chains):
        print("Invalid chain number.")
        return None

    return chains[choice - 1]


def list_chains(family=IPV4):
     chains = get_available_chains(family)

     if not chains:
         print("No chains available.")
         return

     print("\n===== AVAILABLE CHAINS =====")

     for index, chain_name in enumerate(chains, start=1):
         print(f"{index} - {printable(chain_name)}")

def list_rules(chain=None, family=IPV4):
    command = [
        *family.command,
        "-L"
    ]

    if chain is not None:
        available_chains = get_available_chains(family)

        if chain not in available_chains:
            print("Chain does not exist.")
            return

        command.append(chain)

    command.extend([
        "-n",
        "-v",
        "--line-numbers"
    ])

    success, output = run_command(command)

    if success:
        print("\n".join(printable(line) for line in split_lines(output)))
    else:
        print("Failed to list rules.")
        print(output)


def read_rules(chain, family):
    """Return the rules of a chain as iptables stores them, or None."""
    success, output = run_command([*family.command, "-S", chain])

    if not success:
        print("Failed to read the current rules.")
        print(output)
        return None

    lines = split_lines(output)

    if has_broken_line(lines):
        print("A rule has a line break or a stray quote, so counting rules is not safe.")
        return None

    return [line for line in lines if line.startswith("-A ")]


def is_rule(chain, rule_number, rule, family):
    """Let iptables count too. Unusual names and comments can make the text ambiguous."""
    success, output = run_command([*family.command, "-S", chain, str(rule_number)])
    return success and split_lines(output) == [rule]


def ask_rule_number(chain, current_rules, family):
    try:
        rule_number = read_number("Rule number: ")
    except ValueError:
        print("Rule number must be an integer.")
        return None

    if rule_number < 1:
        print("Rule number must be greater than zero.")
        return None

    if rule_number > len(current_rules):
        print(f"Rule {rule_number} does not exist.")
        return None

    rule = current_rules[rule_number - 1]

    if not is_rule(chain, rule_number, rule, family):
        print(f"Rule {rule_number} cannot be identified safely.")
        return None

    print(f"Current rule: {printable(rule)}")
    return rule_number


def rules_moved(chain, rule_number, seen_rules, entry, family):
    """Check, right before a change, that rule numbers still mean the same."""
    same_rule = is_rule(chain, rule_number, seen_rules[rule_number - 1], family)
    rules_now = read_rules(chain, family)

    if same_rule and rules_now == seen_rules:
        return False

    if rules_now == seen_rules:
        print(f"Rule {rule_number} could not be confirmed.")
    elif rules_now is not None:
        print("The rules were changed by another program.")

    print("Nothing was done.")
    write_audit_log(f"FAILED {entry}")
    return True


def ask_filters(rule, version):
    """Ask for the optional filters. Blank means any. Raises ValueError."""

    def ask(prompt, parse):
        text = input(prompt).strip()
        return parse(text) if text else None

    def parse_ip(text):
        return parse_address(text, version)

    print("\nLeave a filter blank to match anything.")

    source = ask("Source address: ", parse_ip)
    destination = ask("Destination address: ", parse_ip)
    in_interface = out_interface = None

    # iptables has no output interface in INPUT, nor an input one in OUTPUT.
    if rule["chain"] != "OUTPUT":
        in_interface = ask("Input interface: ", parse_interface)

    if rule["chain"] != "INPUT":
        out_interface = ask("Output interface: ", parse_interface)

    states = ask(f"States ({', '.join(STATES)}): ", parse_states)

    return Rule(
        **rule,
        source=source,
        destination=destination,
        in_interface=in_interface,
        out_interface=out_interface,
        states=states or (),
    )


def ask_rule(chain, version):
    """Ask for the basic fields. Returns them with the rule, or None if invalid."""
    protocol = input("Protocol (tcp/udp/any): ").lower()

    if protocol not in PROTOCOLS:
        print("Invalid protocol. Please enter tcp, udp or any.")
        return None

    port = None

    if protocol != "any":
        try:
            port = read_number("Port: ")
        except ValueError:
            print("Port must be an integer.")
            return None

        if port < 1 or port > 65535:
            print("Port must be between 1 and 65535.")
            return None

    action = input("Action (ACCEPT/DROP): ").upper()

    if action not in ACTIONS:
        print("Invalid action. Please enter either ACCEPT or DROP.")
        return None

    basic = {"chain": chain, "protocol": protocol, "port": port, "action": action}

    try:
        # Without a port, a rule needs a filter, or it would match everything.
        return basic, ask_filters(basic, version) if protocol == "any" else Rule(**basic)
    except ValueError as error:
        print(error)
        return None


def confirm_rule(position, chain, family):
    """Ask for a rule, show the command and confirm. Returns (rule, command) or None."""
    answers = ask_rule(chain, family.version)

    if answers is None:
        return None

    basic, rule = answers

    while True:
        command = [*family.command, *position, *rule.arguments()]

        print("\nCommand to be executed:")
        print(printable(" ".join(command)))

        confirm = input("Apply this rule? (y/n, f to set filters): ").lower()

        if confirm == "y":
            return rule, command

        if confirm != "f":
            print("Operation cancelled.")
            return None

        try:
            rule = ask_filters(basic, family.version)
        except ValueError as error:
            print(error)
            return None


def create_rule(family=IPV4):
    chain = get_chain(family)

    if chain is None:
        return

    confirmed = confirm_rule(["-A", chain], chain, family)

    if confirmed is None:
        return

    rule, command = confirmed

    if not backup_rules(family):
        print("Rule creation aborted because backup failed.")
        return

    entry = f"CREATE{family.log_field} chain={chain} {rule.describe()}"
    success, output = run_command(command)

    if success:
        print("Rule created successfully.")
        write_audit_log(entry)
    else:
        print("Failed to create rule.")
        write_audit_log(f"FAILED {entry}")

    if output:
        print(output)


def update_rule(family=IPV4):
    chain = get_chain(family)

    if chain is None:
        return

    current_rules = read_rules(chain, family)

    if current_rules is None:
        return

    rule_number = ask_rule_number(chain, current_rules, family)

    if rule_number is None:
        return

    confirmed = confirm_rule(["-R", chain, str(rule_number)], chain, family)

    if confirmed is None:
        return

    rule, command = confirmed

    if not backup_rules(family):
        print("Rule update aborted because backup failed.")
        return

    entry = f"UPDATE{family.log_field} chain={chain} rule_number={rule_number} {rule.describe()}"

    if rules_moved(chain, rule_number, current_rules, entry, family):
        return

    success, output = run_command(command)

    if success:
        print("Rule updated successfully.")
        write_audit_log(entry)
        list_rules(chain, family)
    else:
        print("Failed to update rule.")
        write_audit_log(f"FAILED {entry}")

        if output:
            print(output)


def delete_rule(family=IPV4):
    chain = get_chain(family)

    if chain is None:
        return

    current_rules = read_rules(chain, family)

    if current_rules is None:
        return

    rule_number = ask_rule_number(chain, current_rules, family)

    if rule_number is None:
        return

    command = [
        *family.command,
        "-D",
        chain,
        str(rule_number)
    ]

    print("\n===== RULE PREVIEW =====")
    print(printable(" ".join(command)))

    confirm = input("Apply this rule? (y/n): ").lower()

    if confirm != "y":
        print("Operation cancelled.")
        return

    if not backup_rules(family):
        print("Rule deletion aborted because backup failed.")
        return
    
    entry = f"DELETE{family.log_field} chain={chain} rule_number={rule_number}"

    if rules_moved(chain, rule_number, current_rules, entry, family):
        return

    success, output = run_command(command)


    if success:
        print("Rule deleted successfully.")

        write_audit_log(entry)

        list_rules(chain, family)

    else:
        print("Failed to delete rule.")
        write_audit_log(f"FAILED {entry}")
        print(output)
