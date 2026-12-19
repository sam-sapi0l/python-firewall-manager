# Python Firewall Manager

A small interactive CLI for managing `iptables` and `ip6tables` rules on Linux.
Before it adds, replaces or deletes a rule, it shows the exact command, asks for
confirmation and saves the current rules.

I built it to practice Python automation and Linux firewall administration. It
is a learning project and has not been validated for production.

## What it does

- Lists rules and chains in the `filter` table
- Manages IPv4 and IPv6 rules, one at a time. The menu title shows which
- Adds and replaces rules by chain, protocol, destination port and action (ACCEPT
  or DROP)
- Deletes rules by number
- Shows the current rule before replacing or deleting it, and checks right before
  the change that the rules of that chain are still the same
- Narrows a rule by source or destination address, network interface and
  connection state
- Backs up with `iptables-save` before every change, or on demand
- Restores a backup you choose from a list, after testing it with
  `iptables-restore --test`. IPv6 uses the `ip6tables` versions of both commands
- Logs changes, backups and failures to `logs/iptables_manager.log`. If the
  log cannot be written, no change is started

## Usage

Requires Linux, Python 3.10 or newer, `iptables` (`ip6tables` for IPv6) and root.
There are no Python dependencies.

```bash
git clone https://github.com/sam-sapi0l/python-firewall-manager.git
cd python-firewall-manager
sudo python3 firewall-manager.py
```

```text
===== IPTABLES MANAGER (IPv4) =====
1 - List rules
2 - List chains
3 - Create rule
4 - Update rule
5 - Delete rule
6 - Backup rules
7 - Restore rules
8 - Switch to IPv6
0 - Exit
```

Backups and logs are stored in the project folder and only root can read them.

To add filters, answer `f` when the tool asks for confirmation. Protocol `any`
needs at least one filter, so a rule cannot match all traffic by accident.

Try it in a VM first. A wrong rule can lock you out of a remote machine.

## Limitations

- A rule covers one IP version. A port blocked for IPv4 can still be open for
  IPv6, so check both
- Updating replaces the whole rule, including any match the tool cannot set
- Another program can still change the rules in the instant between the last check
  and the change
- Refuses every change while a rule in any table contains a line break or a stray
  quote. Remove that rule with `iptables` first
- Cannot create or remove chains
- Changes do not persist across reboots

## Roadmap

Planned, not available yet:

- A desktop app for Ubuntu that shows the firewall in one window: open or block a
  port with UFW, and see, block or release the addresses banned by fail2ban. The
  window itself will not run as root.

Once the app starts, the CLI will only get fixes.

## License

[MIT](LICENSE)
