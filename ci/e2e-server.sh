#!/bin/bash
# Ways back into a server, on a real systemd machine. Changes users, keys and
# services, so it only runs on a disposable CI runner.
# Usage: sudo CI=true ci/e2e-server.sh ./defyntra
set -euo pipefail
[ "${CI:-}" = true ] || { echo "only for disposable CI machines"; exit 1; }
fail() { echo "FAIL: $*"; defyntra server || true; journalctl -u defyntra --no-pager | tail -40; exit 1; }
say() { echo; echo "== $*"; }
count() { defyntra incidents | wc -l; }
found() { # PATTERN: wait until any incident contains it
	for _ in $(seq 40); do
		for n in $(defyntra incidents | cut -d' ' -f1); do defyntra incidents "$n"; done > /tmp/incidents
		grep -qF -- "$1" /tmp/incidents && { echo "found: $1"; return; }
		sleep 1
	done
	cat /tmp/incidents; fail "not reported: $1"
}

say "install"
apt-get -qq update && apt-get -qq install -y php-fpm nginx-light nftables cron >/dev/null
chmod 755 /var/www
FPM=$(basename "$(ls /lib/systemd/system/php*-fpm.service)")
S=/var/www/shop; mkdir -p $S/uploads; echo '<?php echo "ok";' > $S/index.php
useradd -m -s /bin/bash sam
ssh-keygen -q -t ed25519 -N '' -C sam@laptop -f /tmp/good; ssh-keygen -q -t ed25519 -N '' -C 'friendly name' -f /tmp/evil
install -d -o sam -m 700 /home/sam/.ssh; install -o sam -m 600 /tmp/good.pub /home/sam/.ssh/authorized_keys
packaging/install.sh "$1"
defyntra init --site $S --content uploads --unit "$FPM"
sed -i 's/"interval_seconds": 30/"interval_seconds": 5/' /etc/defyntra/config.json
defyntra snapshot
systemctl enable --now defyntra; systemctl restart "$FPM" nginx
defyntra status | grep "NOT WATCHED" || fail "status does not say that the server is not watched"

say "a person looks at the list and approves it"
defyntra server | tee /tmp/list
[ "$(wc -l < /tmp/list)" -lt 100 ] || fail "the list is too long to read"
grep -qF "$(ssh-keygen -lf /tmp/good.pub | cut -d' ' -f2) in /home/sam/.ssh/authorized_keys" /tmp/list || fail "the key is not listed as ssh-keygen shows it"
grep -q "sam" /tmp/list && grep -q "/etc/cron.d/" /tmp/list && grep -q "TCP 22 by root" /tmp/list || fail "list is incomplete"
ID=$(grep -oP -- '--accept \K\w+' /tmp/list)
echo "# late change" >> /etc/crontab
defyntra server --accept "$ID" && fail "approved something that was not shown"
defyntra server --accept "$(defyntra server | grep -oP -- '--accept \K\w+')"
defyntra status | grep "Server:    as it was" || fail "differs right after it was approved"

say "normal life is not an attack"
systemctl restart "$FPM" nginx; systemctl daemon-reload; apt-get -qq update
su - sam -c 'touch ~/.bash_history ~/notes'; runuser -u www-data -- php -r 'echo 1;' >/dev/null
timeout 2 python3 -m http.server 5555 >/dev/null 2>&1 || true
cp /etc/nginx/nginx.conf /tmp/n; echo "# certbot was here" >> /etc/nginx/nginx.conf; sleep 1; cp /tmp/n /etc/nginx/nginx.conf
sleep 20; [ "$(count)" = 0 ] || { defyntra incidents 1; fail "false alarm"; }

say "an attacker leaves ways back in"
mkdir -p /root/.ssh; cat /tmp/evil.pub >> /root/.ssh/authorized_keys
found "[high] SSH key \"$(ssh-keygen -lf /tmp/evil.pub | cut -d' ' -f2) in /root/.ssh/authorized_keys\" (friendly name): added"
useradd -o -u 0 -g 0 -M helper; found '[high] user "helper" (uid 0'
usermod -aG sudo sam; found '[high] member of a powerful group: "sam in sudo": added'
echo 'www-data ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/99-x; chmod 440 /etc/sudoers.d/99-x; found '[high] sudo rules "/etc/sudoers.d/99-x": added'
echo '* * * * * /bin/true' | crontab -u www-data -; found '[high] cron job "/var/spool/cron/crontabs/www-data": added'
printf '[Service]\nExecStart=/bin/sleep 9999\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/update-helper.service
systemctl enable --now update-helper; found 'service "/etc/systemd/system/update-helper.service": added'; found 'multi-user.target.wants/update-helper.service (link)'
runuser -u www-data -- setsid python3 -m http.server 4444 >/dev/null 2>&1 & found '[high] open port "TCP 4444 by www-data": added'
echo 'PermitRootLogin yes' > /etc/ssh/sshd_config.d/00-x.conf; found '[high] SSH settings "/etc/ssh/sshd_config.d/00-x.conf": added'
echo '/bin/true' >> /home/sam/.bashrc; found 'startup file "/home/sam/.bashrc": changed'
echo '# x' >> /etc/nginx/nginx.conf; found 'web server settings "/etc/nginx/nginx.conf": changed'

say "the evidence outlives the attacker's cleanup"
rm /etc/sudoers.d/99-x; found '"/etc/sudoers.d/99-x": removed'
grep -hF 'now sudo rules "/etc/sudoers.d/99-x"' /tmp/incidents | head -1 | sed 's/.*: //' | xargs cat | grep NOPASSWD || fail "no copy of the sudo rule"

say "a user cannot blind the watcher"
runuser -u sam -- sh -c 'rm ~/.ssh/authorized_keys; mkfifo ~/.ssh/authorized_keys; mkdir -p ~/.config/systemd; ln -s /dev/zero ~/.config/systemd/user'
found 'authorized_keys" (cannot be read: not a regular file): added'
found '/home/sam/.config/systemd/user" (cannot be read'
systemctl is-active --quiet defyntra || fail "the watcher stopped"

say "each change is reported once, also after a restart"
sleep 12; N=$(count); systemctl restart defyntra; sleep 12
[ "$(count)" = "$N" ] || fail "reported again"
defyntra status | grep -E "Server: .*DIFFERENCE" || fail "status hides the changes"
defyntra server
defyntra server --accept "$(defyntra server | grep -oP -- '--accept \K\w+')"
defyntra status | grep "Server:    as it was" || fail "not approved"
sleep 7; [ "$(count)" = "$N" ] || fail "alarm after approval"
systemctl show defyntra -p MemoryPeak -p CPUUsageNSec
echo; echo PASS
