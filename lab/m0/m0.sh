#!/bin/bash
# Full M0 run inside the lab, no network. Usage: unshare -n m0.sh SEED [race]
set -eE; S=$1; RACE=$2; W=/srv/m0-$S$RACE; rm -rf $W; mkdir -p $W/run; chmod 755 $W; cd $W; ip link set lo up
trap 'echo "FAILED line $LINENO"; tail -5 $W/*.log 2>/dev/null' ERR
trap 'kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true' EXIT
db() { # name
  mkdir $W/$1; chown mysql $W/$1; cp -a /srv/mysql-template $W/$1/data
  mysqld --no-defaults --user=mysql --datadir=$W/$1/data --socket=$W/$1/s --pid-file=$W/$1/pid --skip-networking --mysqlx=OFF --log-bin=$W/$1/data/bl --server-id=1 --binlog-format=ROW --binlog-rows-query-log-events=ON --innodb-buffer-pool-size=64M --performance-schema=OFF 2>>$W/$1.log &
  for i in $(seq 150); do mysqladmin --no-defaults -uroot -S $W/$1/s ping >/dev/null 2>&1 && return; sleep .2; done; return 1; }
sql() { mysql --no-defaults -uroot -S $W/$1/s --default-character-set=utf8mb4 --binary-mode --comments; }
db live
sql live <<'Q'
CREATE DATABASE shop CHARACTER SET utf8mb4; USE shop;
CREATE TABLE products (id INT PRIMARY KEY, price INT, stock INT);
CREATE TABLE orders (id INT AUTO_INCREMENT PRIMARY KEY, uuid VARCHAR(40) UNIQUE, product_id INT, qty INT, total INT, address VARCHAR(200), created_at DATETIME);
CREATE TABLE users (id INT AUTO_INCREMENT PRIMARY KEY, email VARCHAR(100), is_admin INT);
INSERT INTO products VALUES (1,100,1000),(2,200,1000),(3,300,1000),(4,400,1000),(5,500,1000);
INSERT INTO users (email,is_admin) VALUES ('owner@example.test',1);
CREATE USER shop@localhost IDENTIFIED BY 'shop-lab'; GRANT SELECT,INSERT,UPDATE,DELETE ON shop.* TO shop@localhost;
Q
cp -r /opt/lab/shop site; chown -R www-data site
cat > fpm.conf <<C
[global]
error_log=$W/fpm.log
[www]
user=www-data
group=www-data
listen=$W/run/fpm
listen.owner=www-data
pm=static
pm.max_children=8
C
cat > nginx.conf <<C
user www-data; worker_processes 1; pid $W/run/nginx.pid; error_log $W/nginx.log; daemon off;
events { worker_connections 256; }
http { log_format j escape=json '{"rid":"\$request_id","t":"\$msec","rt":"\$request_time","ip":"\$remote_addr","st":"\$status","uri":"\$request_uri"}'; access_log $W/access.log j;
 server { listen 127.0.0.1:8080; root $W/site;
  location / { fastcgi_pass unix:$W/run/fpm; include /etc/nginx/fastcgi_params; fastcgi_param SCRIPT_FILENAME $W/site/index.php; fastcgi_param RID \$request_id; fastcgi_param DBSOCK $W/live/s; }
  location ~ ^/uploads/.*\.php\$ { fastcgi_pass unix:$W/run/fpm; include /etc/nginx/fastcgi_params; fastcgi_param SCRIPT_FILENAME \$document_root\$uri; fastcgi_param RID \$request_id; fastcgi_param DBSOCK $W/live/s; } } }
C
chmod 755 live; php-fpm8.3 -F -y fpm.conf 2>/dev/null & nginx -c $W/nginx.conf &
sleep 1
# clean snapshot, taken before any customer traffic
mysqldump --no-defaults -uroot -S live/s --single-transaction --source-data=2 --databases shop > snap.sql 2>/dev/null; cp -a site snap-site
POS=$(grep -oP "MASTER_LOG_POS=\K\d+|SOURCE_LOG_POS=\K\d+" snap.sql | head -1); BL=$(grep -oP "LOG_FILE='\K[^']+" snap.sql | head -1)
python3 /opt/lab/traffic.py $S truth.json "$RACE"
sleep .3; mysqldump --no-defaults -uroot -S live/s --skip-dump-date --databases shop > orig_before.sql
grep -q Hacked site/home.html && test -f site/uploads/shell.php || { echo "attack did not land"; exit 1; }
T0=$(date +%s.%N)
mysqlbinlog --no-defaults -vv --base64-output=DECODE-ROWS --start-position=$POS live/data/$BL > binlog.txt
python3 /opt/lab/rewind.py binlog.txt access.log replay.sql report.json
cp -a snap-site new-site; find site/uploads -type f ! -name '*.ph*' -exec cp --update=none {} new-site/uploads/ \;
db rewound; sql rewound < snap.sql
V="python3 /opt/lab/verify.py"; A="orig_before.sql orig_before.sql"
set +e; $V live/s truth.json report.json site $A >ctl1 || true; grep -q '"result": "FAIL"' ctl1 || { echo "CONTROL BROKEN: hacked site passed"; exit 1; }
$V rewound/s truth.json report.json snap-site $A >ctl2 || true; grep -q '"result": "FAIL"' ctl2 || { echo "CONTROL BROKEN: plain backup passed"; exit 1; }
echo "controls both FAIL as required; hacked site: $(grep orders_exact ctl1) plain backup: $(grep orders_exact ctl2)"
set -e; sql rewound < replay.sql
T1=$(date +%s.%N)
mysqldump --no-defaults -uroot -S live/s --skip-dump-date --databases shop > orig_after.sql
echo "seed $S $RACE rewind_seconds $(echo "$T1 $T0" | awk '{printf "%.1f",$1-$2}')"
python3 /opt/lab/verify.py $W/rewound/s truth.json report.json $W/new-site orig_before.sql orig_after.sql
