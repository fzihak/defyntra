#!/bin/bash
# Download (needs network), then install offline. Stops if the template already exists.
set -e; T=/srv/wp-template; [ ! -e $T ] || { echo "$T already exists, stopping"; exit 1; }
export DEBIAN_FRONTEND=noninteractive; mkdir -p /opt/dl; cd /opt/dl
(apt-get install -y -qq --no-install-recommends php8.3-mbstring php8.3-xml php8.3-intl php8.3-opcache >/tmp/a.log 2>&1 || tail -3 /tmp/a.log) &
(curl -fsS -o wp.tgz https://wordpress.org/latest.tar.gz; curl -fsS https://wordpress.org/latest.tar.gz.sha1 -o wp.sha1) &
curl -fsSL -o wc.zip https://downloads.wordpress.org/plugin/woocommerce.latest-stable.zip & wait
echo "$(cat wp.sha1)  wp.tgz" | sha1sum -c; ls -la
mkdir -p $T/live; tar xzf wp.tgz -C $T; mv $T/wordpress $T/site
python3 -I -c "import zipfile;zipfile.ZipFile('/opt/dl/wc.zip').extractall('$T/site/wp-content/plugins')"
mkdir -p $T/site/wp-content/mu-plugins $T/site/wp-content/uploads; cp /opt/labwp/rid-mu-plugin.php $T/site/wp-content/mu-plugins/
cat > $T/site/wp-config.php <<'C'
<?php
define('DB_NAME','shop'); define('DB_USER','shop'); define('DB_PASSWORD','shop-lab');
define('DB_HOST','localhost:'.($_SERVER['DBSOCK'] ?? getenv('DBSOCK'))); define('DB_CHARSET','utf8mb4'); define('DB_COLLATE','');
foreach (['AUTH_KEY','SECURE_AUTH_KEY','LOGGED_IN_KEY','NONCE_KEY','AUTH_SALT','SECURE_AUTH_SALT','LOGGED_IN_SALT','NONCE_SALT'] as $k) define($k, "lab-$k-not-secret");
define('WP_HTTP_BLOCK_EXTERNAL', true); define('AUTOMATIC_UPDATER_DISABLED', true); define('WP_MEMORY_LIMIT','256M');
$table_prefix='wp_'; if (!defined('ABSPATH')) define('ABSPATH', __DIR__.'/'); require_once ABSPATH.'wp-settings.php';
C
chown -R www-data $T/site
cp -a /srv/mysql-template $T/live/data; chown mysql $T/live; chmod 755 $T $T/live
unshare -n bash /opt/labwp/setup-offline.sh
