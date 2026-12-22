#!/bin/bash
# An attacker becomes root, destroys everything here and attacks the backups.
# The site and its orders must come back. Only for a disposable CI runner.
set -euo pipefail
[ "${CI:-}" = true ] || { echo "only for disposable CI machines"; exit 1; }
say() { echo; echo "== $*"; }
fail() { echo "FAIL: $*"; tail -5 /tmp/rest.log; journalctl -u defyntra-backup --no-pager | tail -15; exit 1; }
refused() { # MESSAGE COMMAND...: the command must fail for the right reason
	local want=$1; shift
	if "$@" >/tmp/out 2>&1; then cat /tmp/out; fail "should have been refused: $*"; fi
	grep -qi -- "$want" /tmp/out || { cat /tmp/out; fail "failed for another reason: $*"; }
}

say "the other machine: rest-server with TLS"
apt-get -qq update && apt-get -qq install -y restic apache2-utils >/dev/null
restic version
V=0.15.0; SUM=822e3d7211077305ec358a8c6548ef46307ae53f71bc6a4a6da72ac53e35e007
curl -sSfL -o /tmp/rs.tgz "https://github.com/restic/rest-server/releases/download/v$V/rest-server_${V}_linux_amd64.tar.gz"
echo "$SUM  /tmp/rs.tgz" | sha256sum -c -
tar xzf /tmp/rs.tgz -C /tmp
useradd -r backupserver; install -d -o backupserver -m 700 /srv/backups
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost -addext "subjectAltName=DNS:localhost" -keyout /srv/backups/key.pem -out /srv/backups/cert.pem 2>/dev/null
PASS=$(openssl rand -hex 12)
htpasswd -B -b -c /srv/backups/.htpasswd shop "$PASS" 2>/dev/null
chown backupserver /srv/backups/*.pem /srv/backups/.htpasswd
cp /srv/backups/cert.pem /etc/ssl/backup-ca.pem
serve() {
	runuser -u backupserver -- "/tmp/rest-server_${V}_linux_amd64/rest-server" --path /srv/backups --private-repos --listen 127.0.0.1:8000 --tls --tls-cert /srv/backups/cert.pem --tls-key /srv/backups/key.pem "$@" >>/tmp/rest.log 2>&1 &
	for _ in $(seq 50); do curl -sk -o /dev/null https://localhost:8000/ && return; sleep .1; done
	fail "rest-server did not start"
}
unserve() { pkill -u backupserver; sleep 1; }

say "a shop with orders"
systemctl start mysql
printf '[client]\nuser=root\npassword=root\n' > /root/.my.cnf; chmod 600 /root/.my.cnf
export HOME=/root
mysql -e "CREATE DATABASE shop; CREATE TABLE shop.orders (id INT PRIMARY KEY AUTO_INCREMENT, address VARCHAR(99), raw BLOB) DEFAULT CHARSET utf8mb4; CREATE TRIGGER shop.t BEFORE INSERT ON shop.orders FOR EACH ROW SET NEW.address=TRIM(NEW.address)"
for i in $(seq 100); do echo "INSERT INTO orders (address, raw) VALUES (' ঢাকা $i ', x'00FF$(printf %04x "$i")');"; done | mysql --default-character-set=utf8mb4 shop
ORDERS=$(mysql -N -e "CHECKSUM TABLE shop.orders" | cut -f2)
mkdir -p /var/www; chmod 755 /var/www; S=/var/www/shop; mkdir -p $S/uploads
echo '<?php echo "shop is open";' > $S/index.php
echo "first" > "$S/uploads/first.jpg"; chown -R www-data $S/uploads
packaging/install.sh "$1"
defyntra init --site $S --content uploads
defyntra snapshot

say "setup refuses unsafe servers"
D=/etc/defyntra; umask 077
echo "rest:https://shop:$PASS@localhost:8000/shop/" > $D/backup-repository
setup() { defyntra backup-setup --repository-file $D/backup-repository --ca-cert /etc/ssl/backup-ca.pem --database shop; }
serve
refused "allows deletion" setup
unserve; serve --append-only
refused "certificate" defyntra backup-setup --repository-file $D/backup-repository --database shop
refused "not set up" defyntra backup
setup > /tmp/sheet
refused "not set up" defyntra backup
refused "not the end" defyntra backup-confirm WRONG
KEY=$(grep -oP 'Backup password: \K\S+' /tmp/sheet)
defyntra backup-confirm "${KEY: -5}"
cp $D/backup-password /tmp/saved-password # what the user wrote down
cp $D/backup-repository /tmp/saved-repository

say "backup inside the systemd sandbox"
echo "before the attack" > $S/uploads/customer.jpg; chown www-data $S/uploads/customer.jpg
systemctl start defyntra-backup.service || fail "the backup service failed"
systemctl enable --now defyntra-backup.timer
defyntra backups | tee /tmp/list; GOOD=$(head -1 /tmp/list | cut -c1-8)
[ -z "$(ls -A /var/lib/defyntra/dumps)" ] || fail "a database dump stayed on disk"
defyntra status | grep '^Backup: *20' || fail "status does not show the backup"
if journalctl -u defyntra-backup --no-pager | grep -qF -e "$PASS" -e "$KEY"; then fail "a secret is in the log"; fi

say "a backup problem is noticed"
unserve
refused "backup server" defyntra backup
grep -qF "$PASS" /tmp/out && fail "the error shows the password"
defyntra status | grep "LAST TRY FAILED" || fail "status hides the failure"
serve
refused "allows deletion" defyntra backup
unserve; serve --append-only

say "the attacker is root"
echo '<?php evil();' > $S/uploads/shell.php
echo '<?php echo "HACKED";' > $S/index.php
mysql -e "UPDATE shop.orders SET address='attacker'; DELETE FROM shop.orders WHERE id<50"
defyntra backup # a poisoned newer backup
export RESTIC_REPOSITORY_FILE=$D/backup-repository RESTIC_PASSWORD_FILE=$D/backup-password
R="restic --cacert /etc/ssl/backup-ca.pem"
FILES=$(find /srv/backups/shop -type f -not -path '*/locks/*' | sort | xargs sha256sum)
$R forget --prune "$GOOD" || true
$R forget --keep-last 1 --prune || true
for f in $(find /srv/backups/shop/data /srv/backups/shop/snapshots /srv/backups/shop/keys /srv/backups/shop/config -type f | sed 's|/srv/backups/shop/||; s|^data/../|data/|'); do
	c=$(curl -s -o /dev/null -w '%{http_code}' --cacert /etc/ssl/backup-ca.pem -u "shop:$PASS" -X DELETE "https://localhost:8000/shop/$f")
	[ "$c" = 403 ] || fail "deleting $f answered $c"
	curl -s -o /dev/null --cacert /etc/ssl/backup-ca.pem -u "shop:$PASS" -X POST --data-binary garbage "https://localhost:8000/shop/$f"
done
echo "$FILES" | sha256sum -c --quiet || fail "the attacker changed the backups"
unset RESTIC_REPOSITORY_FILE RESTIC_PASSWORD_FILE
systemctl disable --now defyntra-backup.timer
mysql -e "DROP DATABASE shop"
rm -rf /var/www/shop /var/lib/defyntra /etc/defyntra

say "a new server: only the program and the saved password"
refused "root" defyntra restore --repository-file /tmp/saved-repository --password-file /tmp/saved-password # /tmp is not a safe place for secrets
install -m 600 /tmp/saved-repository /tmp/saved-password /root/
restore() { defyntra restore --repository-file /root/saved-repository --password-file /root/saved-password --ca-cert /etc/ssl/backup-ca.pem "$@"; }
restore; [ "$(restore | grep -c 'UTC  from ')" = 2 ] || fail "backups are missing"
restore --backup "$GOOD" --into /srv/restored
refused "exists" restore --backup "$GOOD" --into /srv/restored
N=/srv/restored/site
grep -q "shop is open" $N/index.php || fail "wrong site"
[ "$(cat $N/uploads/customer.jpg)" = "before the attack" ] || fail "an upload made after the snapshot is lost"
[ "$(stat -c %U $N/uploads/customer.jpg)" = www-data ] || fail "wrong owner"
mysql -e "CREATE DATABASE shop_new"
mysql shop_new < /srv/restored/old-server/var/lib/defyntra/dumps/shop.sql
[ "$(mysql -N -e "CHECKSUM TABLE shop_new.orders" | cut -f2)" = "$ORDERS" ] || fail "orders differ"
[ "$(mysql -N -e "SELECT COUNT(*) FROM information_schema.triggers WHERE trigger_schema='shop_new'")" = 1 ] || fail "trigger lost"

say "even the poisoned backup gives clean files"
BAD=$(restore | grep 'UTC  from ' | tail -1 | cut -c1-8); [ "$BAD" != "$GOOD" ] || fail "no second backup"
restore --backup "$BAD" --into /srv/restored2 | tee /tmp/out
grep -q 'shell.php.*contains PHP' /tmp/out || fail "the web shell is not reported"
[ ! -e /srv/restored2/site/uploads/shell.php ] || fail "the web shell came back"
grep -q "shop is open" /srv/restored2/site/index.php || fail "the hacked page came back"
echo; echo PASS
