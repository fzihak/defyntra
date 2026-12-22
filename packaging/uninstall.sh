#!/bin/sh
# Removes the program. Snapshots and evidence stay, because they may be your only copy.
set -eu
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
if [ -e /var/lib/defyntra/freezes/current.json ]; then
	echo "The site is frozen. Run: defyntra release" >&2
	exit 1
fi
systemctl disable --now defyntra 2>/dev/null || true
rm -f /etc/systemd/system/defyntra.service /usr/local/sbin/defyntra
systemctl daemon-reload
echo "Removed. Still there: /etc/defyntra, /var/lib/defyntra, and any .defyntra-* folder next to your site."
