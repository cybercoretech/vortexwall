#!/bin/sh
# Before removing, not before an upgrade: .deb says "remove", .rpm says 0.
set -e

case "$1" in
    remove | 0) ;;
    *) exit 0 ;;
esac

if [ -d /run/systemd/system ]; then
    systemctl stop vortexwall-trial.timer 2>/dev/null || true
    systemctl disable --now vortexwall.service vortexwall-enforce.service \
        vortexwall-notify.service vortexwall-blocklists.timer \
        vortexwall-names.timer || true
fi
# Bans live in the firewall, not in the service: lift them too.
/usr/bin/vortexwall --teardown || true
