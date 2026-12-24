#!/bin/bash
# Records the demo of the README: a fresh WordPress is hacked and rewound. The
# attack is harmless and stays on this machine. Only for a disposable CI runner.
set -euo pipefail
[ "${CI:-}" = true ] || { echo "only for disposable CI machines"; exit 1; }
S=/var/www/shop
apt-get -qq update && apt-get -qq install -y php-fpm php-mysql nginx-light nftables >/dev/null
FPM=$(basename "$(ls /lib/systemd/system/php*-fpm.service)")
systemctl start mysql
mysql -uroot -proot -e "CREATE DATABASE shop; CREATE USER shop@localhost IDENTIFIED BY 'demo'; GRANT ALL ON shop.* TO shop@localhost" 2>/dev/null
mkdir -p $S; curl -fsS https://wordpress.org/latest.tar.gz | tar xz -C $S --strip-components=1
sed "s/database_name_here/shop/; s/username_here/shop/; s/password_here/demo/" $S/wp-config-sample.php > $S/wp-config.php
mkdir -p $S/wp-content/uploads; chown -R www-data:www-data $S
cat > /etc/nginx/conf.d/shop.conf <<NGINX
server { listen 8088; root $S; index index.php; location ~ \.php$ { include snippets/fastcgi-php.conf; fastcgi_pass unix:/run/php/${FPM%.service}.sock; } }
NGINX
systemctl restart "$FPM" nginx
runuser -u www-data -- php -r "define('WP_INSTALLING', true); \$_SERVER['HTTP_HOST'] = '127.0.0.1:8088'; require '$S/wp-load.php'; require ABSPATH . 'wp-admin/includes/upgrade.php'; wp_install('My Shop', 'admin', 'admin@example.test', false, '', 'demo-only');" >/dev/null
echo "FILES $(find $S -type f | wc -l)"

show() { # runs a command as a visitor of the README would see it
	echo "@@ $*"
	local t; t=$(date +%s%N)
	bash -c "$*" 2>&1
	echo "@@ took $((($(date +%s%N) - t) / 1000000)) ms"
}
title="curl -s http://127.0.0.1:8088 | grep -o '<title>.*</title>'"

packaging/install.sh "$1" >/dev/null
show "defyntra init --site $S"
show "defyntra snapshot"
systemctl enable --now defyntra 2>/dev/null; sleep 3
show "defyntra status"
show "$title"

echo "== a customer uploads a photo, then the attacker comes"
runuser -u www-data -- sh -c "mkdir -p $S/wp-content/uploads/2026/12; echo 'a customer photo' > $S/wp-content/uploads/2026/12/receipt.jpg"
T=$(date +%s%N)
runuser -u www-data -- sh -c "echo '<?php echo shell_exec(\"id\"); ?>' > $S/wp-content/uploads/2026/12/logo.php; echo '<title>HACKED</title>' > $S/index.php; rm $S/wp-login.php"
curl -s http://127.0.0.1:8088/wp-content/uploads/2026/12/logo.php
for _ in $(seq 400); do [ -n "$(defyntra incidents)" ] && break; sleep 0.05; done
echo "FIRST INCIDENT after $((($(date +%s%N) - T) / 1000000)) ms"
sleep 20
show "$title"
show "defyntra incidents"
for n in $(defyntra incidents | cut -d' ' -f1); do show "defyntra incidents $n"; done
show "defyntra freeze"
show "defyntra rewind" | tee /tmp/plan
show "defyntra rewind --apply $(grep -oP -- '--apply \K\w+' /tmp/plan)"
show "defyntra release"; sleep 1
show "$title"
show "cat $S/wp-content/uploads/2026/12/receipt.jpg"
show "ls $S/wp-content/uploads/2026/12"
curl -s -o /dev/null -w 'login page: %{http_code}\n' http://127.0.0.1:8088/wp-login.php
