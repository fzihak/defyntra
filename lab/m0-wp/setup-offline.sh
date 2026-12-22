T=/srv/wp-template; ip link set lo up
mysqld --no-defaults --user=mysql --datadir=$T/live/data --socket=$T/live/s --pid-file=$T/live/pid --skip-networking --mysqlx=OFF --disable-log-bin --innodb-buffer-pool-size=64M --performance-schema=OFF 2>$T/my.log & M=$!
for i in $(seq 100); do mysqladmin --no-defaults -uroot -S $T/live/s ping >/dev/null 2>&1 && break; sleep .2; done
mysql --no-defaults -uroot -S $T/live/s -e "CREATE DATABASE shop CHARACTER SET utf8mb4; CREATE USER shop@localhost IDENTIFIED BY 'shop-lab'; GRANT ALL ON shop.* TO shop@localhost;"
export DBSOCK=$T/live/s
for s in core activate shop; do runuser -u www-data --preserve-environment -- php -d memory_limit=512M /opt/labwp/install.php $s 2>&1 | tail -8; done
echo "tables: $(mysql --no-defaults -uroot -S $T/live/s shop -N -e "select count(*) from information_schema.tables where table_schema='shop'")"
kill $M; wait $M
