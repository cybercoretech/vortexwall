#!/bin/sh
# After installing or upgrading, for .deb ("configure", old version) and .rpm
# (how many versions are installed now).
set -e

running=no
if [ -d /run/systemd/system ]; then
    running=yes
    systemctl daemon-reload
fi

if [ "$1" = 2 ] || { [ "$1" = configure ] && [ -n "$2" ]; }; then
    # Only what is running already, in the mode it is in. Bans stay.
    if [ "$running" = yes ]; then
        systemctl try-restart vortexwall.service vortexwall-enforce.service \
            vortexwall-notify.service || true
    fi
else
    cat <<'TEXT'

VortexWall is installed, but not running yet. It asks a few questions and
starts without banning anyone:
  vortexwall --guided-setup

TEXT
fi

# Units in /etc win from the package's.
if [ -e /etc/systemd/system/vortexwall.service ] ||
    [ -e /etc/systemd/system/vortexwall-enforce.service ]; then
    echo "VortexWall was also installed by hand, and systemd uses that one. Remove"
    echo "these files, then run: systemctl daemon-reload"
    ls /etc/systemd/system/vortexwall*.service /etc/systemd/system/vortexwall*.timer \
        /usr/local/bin/vortexwall /usr/local/sbin/vortexwall-toggle 2>/dev/null || true
fi
