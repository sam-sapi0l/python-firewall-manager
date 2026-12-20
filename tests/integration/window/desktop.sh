#!/bin/sh
# Runs a command on a desktop of its own, without a screen: a new message bus, also
# used in place of the one of the system, and a temporary home. Uses mutter, or
# GNOME Shell if there is no mutter.
# Usage: desktop.sh command [arguments]
set -eu

if [ -z "${DESKTOP_HOME:-}" ]; then
    DESKTOP_HOME=$(mktemp -d)
    export DESKTOP_HOME
    chmod 700 "$DESKTOP_HOME"
    trap 'rm -rf "$DESKTOP_HOME" 2> /dev/null || true' EXIT
    env -u DISPLAY -u WAYLAND_DISPLAY -u DBUS_SESSION_BUS_ADDRESS \
        HOME="$DESKTOP_HOME" XDG_RUNTIME_DIR="$DESKTOP_HOME" \
        GSETTINGS_BACKEND=memory GVFS_DISABLE_FUSE=1 ADW_DISABLE_PORTAL=1 \
        dbus-run-session -- "$0" "$@"
    exit
fi

export DBUS_SYSTEM_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS"
compositor=$(command -v mutter || command -v gnome-shell)
"$compositor" --headless --no-x11 --virtual-monitor 1024x768 --wayland-display window-tests \
    > "$DESKTOP_HOME/compositor.log" 2>&1 &
pid=$!
trap 'kill $pid' EXIT

tries=0
until [ -S "$DESKTOP_HOME/window-tests" ]; do
    tries=$((tries + 1))
    if [ $tries -gt 60 ]; then
        cat "$DESKTOP_HOME/compositor.log" >&2
        exit 1
    fi
    sleep 0.5
done
sleep 2

if ! kill -0 $pid; then
    cat "$DESKTOP_HOME/compositor.log" >&2
    exit 1
fi

GDK_BACKEND=wayland WAYLAND_DISPLAY=window-tests WINDOW_TESTS=1 "$@"
