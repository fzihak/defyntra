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
sed -i 's/"interval_seconds": 30/"interval_seconds": 600/' /etc/defyntra/config.json # so only events can find things
systemctl enable --now defyntra
sleep 2; defyntra status | tee /tmp/status
grep -q 'file changes at once, programs at once' /tmp/status || fail "instant watching does not work"
count() { defyntra incidents | wc -l; }
found() { # PATTERN: wait until any incident contains it
	for _ in $(seq 60); do
		for n in $(defyntra incidents | cut -d' ' -f1); do defyntra incidents "$n"; done > /tmp/incidents
		grep -qE -- "$1" /tmp/incidents && return
		sleep 1
	done
	cat /tmp/incidents; fail "not reported: $1"
}

say "deploy is not an attack"
defyntra deploy -- sh -c "echo '<?php echo \"shop v2\";' > $S/index.php"
sleep 7; [ "$(count)" = 0 ] || fail "a deploy raised an alarm"
defyntra deploy -- sh -c "echo '<?php echo \"new page\";' > $S/new.php"
[ "$(web new.php)" = "new page" ] || fail "the web server cannot read a file made by a deploy"

say "normal helpers and restarts are not an attack"
cp /bin/true /usr/local/bin/convert; cp /bin/true /usr/local/bin/sendmail
defyntra deploy -- sh -c "echo '<?php exec(\"/usr/local/bin/convert a.jpg b.jpg 2>&1\"); mail(\"a@example.test\", \"s\", \"t\"); echo \"helped\";' > $S/help.php"
[ "$(web help.php)" = helped ] || fail "helper page does not work"
systemctl restart "$FPM"; sleep 33 # longer than the time programs are collected
[ "$(count)" = 0 ] || { defyntra incidents 1; fail "false alarm"; }

say "a web shell that lives for a moment"
echo '<?php exec("id"); unlink(__FILE__); echo "quick";' > $S/uploads/quick.php; chown www-data $S/uploads/quick.php
[ "$(web uploads/quick.php)" = quick ] || fail "the quick shell does not run"
[ -e $S/uploads/quick.php ] && fail "the quick shell did not remove itself"
found '^\[high\] "uploads/quick.php": contains PHP code, gone again'
found '^\[high\] program "sh": the site started a shell'
found '^\[high\] program "id"'
BEFORE=$(date +%s)

say "attack"
echo '<?php echo "HACKED";' > $S/index.php
echo '<?php exec("setsid sleep 987 >/dev/null 2>&1 &"); echo "shell";' > $S/uploads/shell.php
echo 'customer photo' > $S/uploads/photo.jpg
[ "$(web uploads/shell.php)" = shell ] || fail "the simulated shell does not run"
pgrep -f 'sleep 987' >/dev/null || fail "no background process"
found '^\[high\] "uploads/shell.php": contains PHP code in'
found '^\[medium\] "index.php"'
echo "file attack reported after $(($(date +%s) - BEFORE)) s"
found 'program "sleep"'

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
ALARMS=$(count)
defyntra release
[ "$(web '')" = "shop v2" ] || fail "site is not back: $(web '')"
[ "$(web uploads/photo.jpg)" = "customer photo" ] || fail "customer photo lost"
[ -e $S/uploads/shell.php ] && fail "web shell is still there"
out || fail "release did not open the network"
OLD=$(ls -d /var/www/.defyntra-*)
[ -e "$OLD/uploads/shell.php" ] || fail "evidence is gone"
runuser -u www-data -- ls "$OLD" 2>/dev/null && fail "the web user can read the hacked copy"
defyntra check
sleep 33; [ "$(count)" = "$ALARMS" ] || fail "false alarm after the rewind"

say "uninstall"
packaging/uninstall.sh
[ "$(web '')" = "shop v2" ] || fail "uninstall broke the site"
[ -d /var/lib/defyntra/snapshots ] || fail "uninstall removed snapshots"
echo; echo PASS
