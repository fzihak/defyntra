#!/bin/bash
# Full incident on a real systemd machine. Changes the system, so it only runs
# on a disposable CI runner. Usage: sudo CI=true ci/e2e.sh ./defyntra
set -euo pipefail
[ "${CI:-}" = true ] || { echo "only for disposable CI machines"; exit 1; }
fail() { echo "FAIL: $*"; journalctl -u defyntra --no-pager | tail -20; exit 1; }
say() { echo; echo "== $*"; }

say "a PHP site"
apt-get -qq update && apt-get -qq install -y php-fpm nginx-light nftables >/dev/null
chmod 755 /var/www
FPM=$(basename "$(ls /lib/systemd/system/php*-fpm.service)")
SOCK=$(find /run/php -name "php*-fpm.sock" | head -1)
S=/var/www/shop; mkdir -p $S/uploads; chown www-data $S/uploads
echo '<?php echo "shop is open";' > $S/index.php
printf 'server { listen 8088; root %s; index index.php; location ~ \\.php$ { include snippets/fastcgi-php.conf; fastcgi_pass unix:%s; } }\n' $S "$SOCK" > /etc/nginx/conf.d/shop.conf
systemctl restart "$FPM" nginx
web() { curl -s -m 5 "http://127.0.0.1:8088/$1"; }
[ "$(web '')" = "shop is open" ] || fail "test site does not work"

say "install"
packaging/install.sh "$1"
defyntra init --site $S --content uploads --unit "$FPM"
defyntra snapshot
sed -i 's/"interval_seconds": 30/"interval_seconds": 5/' /etc/defyntra/config.json
systemctl enable --now defyntra

say "deploy is not an attack"
defyntra deploy -- sh -c "echo '<?php echo \"shop v2\";' > $S/index.php"
sleep 7; [ "$(defyntra incidents | wc -l)" = 0 ] || fail "a deploy raised an alarm"
defyntra deploy -- sh -c "echo '<?php echo \"new page\";' > $S/new.php"
[ "$(web new.php)" = "new page" ] || fail "the web server cannot read a file made by a deploy"

say "attack"
echo '<?php echo "HACKED";' > $S/index.php
echo '<?php exec("setsid sleep 987 >/dev/null 2>&1 &"); echo "shell";' > $S/uploads/shell.php
echo 'customer photo' > $S/uploads/photo.jpg
[ "$(web uploads/shell.php)" = shell ] || fail "the simulated shell does not run"
pgrep -f 'sleep 987' >/dev/null || fail "no background process"
for _ in $(seq 20); do [ "$(defyntra incidents | wc -l)" -gt 0 ] && break; sleep 1; done
defyntra incidents 1 | tee /tmp/incident; grep -q '\[high\] "uploads/shell.php"' /tmp/incident || fail "the service missed the web shell"

out() { runuser -u www-data -- curl -s -m 5 -o /dev/null https://github.com; }
out || fail "no internet before the freeze, so the next check would prove nothing"

say "freeze, while another command holds the lock"
flock /var/lib/defyntra/lock sleep 60 & LOCK=$!
timeout 20 defyntra freeze || fail "freeze was delayed or failed"
kill $LOCK; pkill -f '^sleep 60' || true
pgrep -f 'sleep 987' >/dev/null && fail "the attacker's process survived"
systemctl is-active --quiet "$FPM" && fail "PHP still runs"
out && fail "the web user can still connect out"
curl -s -m 10 -o /dev/null https://github.com || fail "root lost its connection too"
[ "$(web uploads/photo.jpg)" = "customer photo" ] || fail "nginx no longer answers visitors"
grep -q 'sleep' /var/lib/defyntra/freezes/current.json || fail "the process was not recorded as evidence"
defyntra status

say "a lost freeze is noticed"
defyntra rewind | tee /tmp/plan
nft delete table inet defyntra_freeze
defyntra rewind --apply "$(grep -oP -- '--apply \K\w+' /tmp/plan)" && fail "rewound while not really frozen"
defyntra freeze

say "rewind"
defyntra rewind --apply "$(grep -oP -- '--apply \K\w+' /tmp/plan)"
defyntra release
[ "$(web '')" = "shop v2" ] || fail "site is not back: $(web '')"
[ "$(web uploads/photo.jpg)" = "customer photo" ] || fail "customer photo lost"
[ -e $S/uploads/shell.php ] && fail "web shell is still there"
out || fail "release did not open the network"
OLD=$(ls -d /var/www/.defyntra-*)
[ -e "$OLD/uploads/shell.php" ] || fail "evidence is gone"
runuser -u www-data -- ls "$OLD" 2>/dev/null && fail "the web user can read the hacked copy"
sleep 7; [ "$(defyntra incidents | wc -l)" = 1 ] || fail "false alarm after the rewind"

say "uninstall"
packaging/uninstall.sh
[ "$(web '')" = "shop v2" ] || fail "uninstall broke the site"
[ -d /var/lib/defyntra/snapshots ] || fail "uninstall removed snapshots"
echo; echo PASS
