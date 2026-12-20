#!/bin/sh
# Prepares a disposable container as a desktop: packages, a normal user and the helper.
# Runs as root inside it. Used by the workflow Distributions.
set -eu

. /etc/os-release
case "$ID" in
    debian | ubuntu)
        export DEBIAN_FRONTEND=noninteractive
        # Services start later, when the tests need them.
        printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
        chmod 755 /usr/sbin/policy-rc.d
        apt-get update -q
        # First the packages that the README asks for, then the ones of the tests.
        apt-get install -q -y --no-install-recommends python3-gi gir1.2-adw-1 pkexec
        apt-get install -q -y --no-install-recommends systemd systemd-sysv dbus dbus-user-session \
            polkitd sudo ufw fail2ban firewalld iptables mutter at-spi2-core gir1.2-atspi-2.0 \
            libgl1-mesa-dri libegl1 python3-venv python3-systemd kmod iproute2
        ;;
    fedora)
        dnf install -q -y python3-gobject libadwaita polkit
        dnf install -q -y systemd dbus-daemon sudo ufw fail2ban-server firewalld iptables-nft mutter \
            at-spi2-core mesa-dri-drivers mesa-libEGL python3-systemd kmod iproute procps-ng findutils
        ;;
    *)
        echo "unknown system: $ID" >&2
        exit 1
        ;;
esac

for service in ufw fail2ban firewalld; do
    systemctl disable "$service" 2> /dev/null || true
done

# The live tests change the firewall only where this file says that it is disposable.
echo "$IMAGE" > /etc/firewall-manager-disposable

useradd --create-home --shell /bin/bash runner
echo "runner ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/runner
chmod 440 /etc/sudoers.d/runner
