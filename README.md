# Python Firewall Manager

A small interactive CLI for managing `iptables` rules on Linux. Before it adds,
replaces or deletes a rule, it shows the exact command, asks for confirmation
and saves the current rules.

I built it to practice Python automation and Linux firewall administration. It
is a learning project and has not been validated for production.

## What it does

- Lists rules and chains in the `filter` table
- Adds and replaces rules by chain, protocol, destination port and action (ACCEPT
  or DROP)
- Deletes rules by number
- Shows the current rule before replacing or deleting it, and checks right before
  the change that the chain is still the same
- Narrows a rule by source or destination address, network interface and
  connection state
- Backs up with `iptables-save` before every change, or on demand
- Restores a backup you choose from a list, after testing it with
  `iptables-restore --test`
- Logs changes, backups and failures to `logs/iptables_manager.log`. If the
  log cannot be written, no change is started

## Usage

Requires Linux, Python 3.10 or newer, `iptables` and root. There are no Python dependencies.

```bash
git clone https://github.com/sam-sapi0l/python-firewall-manager.git
cd python-firewall-manager
sudo python3 firewall-manager.py
```

```text
===== IPTABLES MANAGER =====
1 - List rules
2 - List chains
3 - Create rule
4 - Update rule
5 - Delete rule
6 - Backup rules
7 - Restore rules
0 - Exit
```

Backups and logs are stored in the project folder and only root can read them.

To add filters, answer `f` when the tool asks for confirmation. Protocol `any`
needs at least one filter, so a rule cannot match all traffic by accident.

Try it in a VM first. A wrong rule can lock you out of a remote machine.

## Limitations

- IPv4 only
- Updating replaces the whole rule, including any match the tool cannot set
- Another program can still change the rules in the instant between the last check
  and the change
- Cannot create or remove chains
- Changes do not persist across reboots

## Roadmap

Planned, not available yet:

1. IPv6
2. A desktop app for Ubuntu that brings routine tasks into one window: see the
   current rules, open or block a port, back up and restore. The window itself
   will not run as root.

## License

[MIT](LICENSE)
