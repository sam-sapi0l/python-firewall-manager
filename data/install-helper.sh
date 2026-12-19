#!/bin/sh
# Installs the helper and its permission. Used by the tests in CI and, later, to
# build the package. Usage: install-helper.sh [DESTDIR]
set -eu
umask 022
source=$(dirname "$0")
target=${1:-}
# Only what the helper loads. The code that changes rules is not installed.
modules="__init__ commands fail2ban helper programs services text ufw"

for module in $modules; do
    install -D -m 644 "$source/../firewall_manager/$module.py" \
        "$target/usr/lib/firewall-manager/firewall_manager/$module.py"
done

install -D -m 755 "$source/firewall-manager-helper" \
    "$target/usr/libexec/firewall-manager-helper"
policy=io.github.sam-sapi0l.firewall-manager.read.policy
install -D -m 644 "$source/$policy" "$target/usr/share/polkit-1/actions/$policy"
