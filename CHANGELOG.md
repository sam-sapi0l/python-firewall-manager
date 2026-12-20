# Changelog

## Unreleased

- Updating and deleting no longer blame another program when `iptables` fails to
  confirm the rule.
- Added the code that reads UFW rules, fail2ban bans and the state of
  three other firewall services, for the desktop app. The menu does not use it.
- Added the helper that reads this state as root for the desktop app. It accepts
  one request. polkit asks for an administrator password, and can keep the
  permission for a few minutes.
- Added the window of the desktop app, read-only: an overview, the UFW rules and the
  addresses banned by fail2ban. Start it with `python3 -m firewall_manager.window`.
  Tested in Ubuntu 24.04 and 26.04, Debian 13 and Fedora 43.

## 0.4.0 - 2026-12-19

### Added and changed

- IPv6 rules, through `ip6tables`. Option 8 of the menu switches between IPv4 and
  IPv6. Each one has its own backups, and the log marks IPv6 operations.
- A backup made for one IP version is refused by the other, even if renamed.

### Fixed

- Rule numbers when a comment contains a Unicode line separator. The tool
  counted a rule that did not exist, so it could show and change the wrong one.
- No change, backup or restore is done if a rule in any table contains a line
  break or a stray quote, because the rules cannot be read safely.
- A backup file appears in the list only after it is completely written.

## 0.3.0 - 2026-12-19

### Added and changed

- Rules can match source and destination address, input and output interface, and
  connection state. Answer `f` at the confirmation to set them.
- Protocol `any`, to allow or block an address on every port. It needs at least
  one filter.
- Updating and deleting show the current rule first, and stop if the chain
  changed by the time you confirm.
- The CLI is tested against real `iptables`, nft and legacy, in an isolated
  network.

### Fixed

- The first backup on a machine where `iptables` was never used. It was empty
  with the nft variant, so restoring it undid nothing.
- A change is stopped if the backup has no complete filter table, and such a file
  is not restored.
- No change is started if the log cannot be written.
- Backups and logs that are links, special files, or belong to another user are
  refused, and so are backups that other users can change.

## 0.2.1 - 2026-12-19

### Added and changed

- Rewrote the README. The old one gave a wrong install command.
- Added a license, a security policy and this changelog.
- Added the first automated tests and a CI workflow that runs on `main` and on
  pull requests.
- The tool can also be started with `python3 -m firewall_manager`.

### Fixed

- The tool now refuses to start without root. Earlier versions said they did but
  never ran the check.
- Backups made in the same second no longer overwrite each other.
- Backups and logs are readable only by their owner.
- A backup is tested with `iptables-restore --test` before it is applied.
- Failed operations are logged, and a line break in a file name cannot add a
  fake log entry.
- Commands stop after 30 seconds, and `iptables` waits up to 5 seconds for its
  lock.
- Number prompts accept only the digits 0 to 9.
- Ctrl-D and Ctrl-C exit without a traceback.

## 0.2.0 - 2026-09-02

- Split the original single script into the `firewall_manager` package.

## 0.1.0 - 2026-08-26

- First release. The tag contains no code; the script was committed right after
  it.
