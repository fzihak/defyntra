# Shared by lab runs: starts databases, PHP and nginx for run directory $W (no network namespace assumed offline)
T=/srv/wp-template
startdb() { mysqld --no-defaults --user=mysql --datadir=$W/$1/data --socket=$W/$1/s --pid-file=$W/$1/pid --skip-networking --mysqlx=OFF --log-bin=$W/$1/data/bl --server-id=1 --binlog-format=ROW --binlog-rows-query-log-events=ON --innodb-buffer-pool-size=96M --performance-schema=OFF --max-binlog-size=1G "${@:2}" 2>>$W/$1.log &
  for i in $(seq 150); do mysqladmin --no-defaults -uroot -S $W/$1/s ping >/dev/null 2>&1 && return; sleep .1; done; return 1; }
sql() { mysql --no-defaults -uroot -S $W/$1/s --default-character-set=utf8mb4 --binary-mode --comments "${@:2}"; }
dump() { mysqldump --no-defaults -uroot -S $W/live/s --default-character-set=utf8mb4 --single-transaction --skip-dump-date "$@" --databases shop 2>/dev/null; }
startweb() {
  cat > $W/fpm.conf <<C
[global]
error_log=$W/fpm.log
[www]
user=www-data
group=www-data
listen=$W/fpm.sock
listen.owner=www-data
pm=static
pm.max_children=8
php_admin_value[memory_limit]=256M
php_admin_value[opcache.enable]=1
php_admin_value[error_log]=$W/php.log
php_admin_flag[log_errors]=on
C
  cat > $W/nginx.conf <<C
user www-data; worker_processes 1; pid $W/nginx.pid; error_log $W/nginx.log; daemon off;
events { worker_connections 256; }
http { log_format j escape=json '{"rid":"\$request_id","t":"\$msec","rt":"\$request_time","ip":"\$remote_addr","m":"\$request_method","st":"\$status","uri":"\$request_uri"}'; access_log $W/access.log j;
 server { listen 127.0.0.1:8080; root $W/site; index index.php; client_max_body_size 8m;
  location / { try_files \$uri \$uri/ /index.php?\$args; }
  location ~ \.php\$ { fastcgi_pass unix:$W/fpm.sock; fastcgi_read_timeout 60; include /etc/nginx/fastcgi_params; fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name; fastcgi_param RID \$request_id; fastcgi_param DBSOCK $W/live/s; } } }
C
  php-fpm8.3 -F -y $W/fpm.conf 2>/dev/null & nginx -c $W/nginx.conf & sleep .7; }
newrun() { [ ! -e $W ] || { echo "$W exists, stopping"; exit 1; }; mkdir -p $W/live; chmod 755 $W $W/live; chown mysql $W/live; ip link set lo up
  cp -a $T/live/data $W/live/data; cp -a $T/site $W/site; startdb live
  sql live shop -e "REPLACE INTO wp_options (option_name,option_value,autoload) VALUES ('woocommerce_custom_orders_table_enabled','yes','yes'),('woocommerce_custom_orders_table_data_sync_enabled','no','yes')"; }
cleanup() { kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; }
