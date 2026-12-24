#!/bin/bash
# A site in /home/alice/public_html with PHP running as alice. The attacker
# controls the whole home directory. Only for a disposable CI runner.
set -euo pipefail
[ "${CI:-}" = true ] || { echo "only for disposable CI machines"; exit 1; }
fail() { echo "FAIL: $*"; journalctl -u defyntra --no-pager | tail -20; exit 1; }
say() { echo; echo "== $*"; }

say "hosting for alice"
apt-get -qq update && apt-get -qq install -y php-fpm nginx-light nftables >/dev/null
FPM=$(basename "$(ls /lib/systemd/system/php*-fpm.service)"); V=${FPM#php}; V=${V%-fpm.service}
useradd -m -s /bin/bash alice; chmod 711 /home/alice; chown root:root /home; chmod 755 /home
S=/home/alice/public_html
runuser -u alice -- mkdir -p $S/uploads
runuser -u alice -- sh -c "echo '<?php echo get_current_user() . \" shop\";' > $S/index.php"
printf '[alice]\nuser=alice\ngroup=alice\nlisten=/run/php/alice.sock\nlisten.owner=www-data\npm=static\npm.max_children=2\n' > "/etc/php/$V/fpm/pool.d/alice.conf"
printf 'server { listen 8088; root %s; index index.php; location ~ \\.php$ { include snippets/fastcgi-php.conf; fastcgi_pass unix:/run/php/alice.sock; } }\n' $S > /etc/nginx/conf.d/alice.conf
systemctl restart "$FPM" nginx
web() { curl -s -m 5 "http://127.0.0.1:8088/$1"; }
[ "$(web '')" = "alice shop" ] || fail "test site does not work: $(web '')"

say "set up"
packaging/install.sh "$1"
defyntra init --site $S --content uploads --unit "$FPM" | tee /tmp/init
grep -q "web user: alice" /tmp/init || fail "did not notice that PHP runs as alice"
grep -q "authorized_keys" /tmp/init || fail "no warning about the rest of the home directory"
defyntra snapshot
sed -i 's/"interval_seconds": 30/"interval_seconds": 5/' /etc/defyntra/config.json
systemctl enable --now defyntra; sleep 2
ETC=$(stat -c '%a %U %G' /etc; find /etc -maxdepth 1 -printf '%p %m %u %g %y\n' | grep -v /etc/defyntra | sort | sha256sum)
etc_same() { [ "$ETC" = "$(stat -c '%a %U %G' /etc; find /etc -maxdepth 1 -printf '%p %m %u %g %y\n' | grep -v /etc/defyntra | sort | sha256sum)" ] || fail "/etc was changed"; }

say "attack 1: web shell"
runuser -u alice -- sh -c "echo photo > $S/uploads/p.jpg; echo '<?php echo \"HACKED\";' > $S/index.php"
defyntra freeze
runuser -u alice -- curl -s -m 5 -o /dev/null https://github.com && fail "alice can still connect out"
defyntra rewind > /tmp/plan; defyntra rewind --apply "$(grep -oP -- '--apply \K\w+' /tmp/plan)"; defyntra release
[ "$(web '')" = "alice shop" ] || fail "not healed: $(web '')"
[ "$(web uploads/p.jpg)" = photo ] || fail "photo lost"
[ "$(stat -c '%U %a' $S)" = "alice 755" ] || [ "$(stat -c '%U %a' $S)" = "alice 775" ] || fail "wrong owner: $(stat -c '%U %a' $S)"
runuser -u alice -- sh -c 'ls /home/.defyntra-*' 2>/dev/null && fail "alice can read the hacked copy"
runuser -u alice -- sh -c "echo '<?php echo 1;' > $S/new.php; rm $S/new.php" || fail "alice cannot work on the site any more"

say "attack 2: the site becomes a link to /etc"
cat > /tmp/evil.php <<'PHP'
<?php rename("/home/alice/public_html", "/home/alice/.hidden"); symlink("/etc", "/home/alice/public_html"); echo "moved";
PHP
chmod 644 /tmp/evil.php; runuser -u alice -- cp /tmp/evil.php $S/uploads/evil.php
[ "$(web uploads/evil.php)" = moved ] || fail "the attack does not work"
gone() { for n in $(defyntra incidents | cut -d' ' -f1); do defyntra incidents "$n"; done | grep "the site folder is missing or was replaced"; }
for _ in $(seq 20); do gone >/dev/null && break; sleep 1; done
gone || fail "no incident about the missing site folder"
defyntra status
defyntra freeze || fail "freeze does not work without the site folder"
defyntra rewind | tee /tmp/plan; grep -q "MISSING or was replaced" /tmp/plan || fail "the plan hides what happened"
defyntra rewind --apply "$(grep -oP -- '--apply \K\w+' /tmp/plan)"; defyntra release
[ "$(web '')" = "alice shop" ] || fail "not healed: $(web '')"
[ ! -L $S ] || fail "still a link"
[ -e /home/alice/.hidden/uploads/evil.php ] || fail "the moved folder is gone"
etc_same
sleep 12; defyntra status | grep "file changes at once" || fail "watching did not come back"

say "places that are refused"
packaging/uninstall.sh >/dev/null; rm -rf /etc/defyntra
ln -s /home/alice /srv/link; mkdir -m 777 /srv/open; mkdir /srv/open/site
for bad in /srv/link/public_html /srv/open/site; do
	defyntra() { /tmp/defyntra "$@"; }; cp "$1" /tmp/defyntra
	if defyntra init --site $bad; then fail "accepted $bad"; fi
done
etc_same
echo; echo PASS
