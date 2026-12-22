#!/bin/sh
# Installs a defyntra binary that you built or downloaded and verified yourself.
# Usage: sudo packaging/install.sh ./defyntra
set -eu
here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 1; }
if [ $# != 1 ] || [ ! -f "$1" ]; then
	echo "usage: $0 PATH-TO-DEFYNTRA-BINARY" >&2
	exit 1
fi
"$1" version >/dev/null
install -o root -g root -m 0755 "$1" /usr/local/sbin/defyntra
for unit in defyntra.service defyntra-backup.service defyntra-backup.timer; do
	install -o root -g root -m 0644 "$here/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload
echo "Installed. Next:"
echo "  defyntra init --site /var/www/your-site"
echo "  defyntra snapshot"
echo "  systemctl enable --now defyntra"
