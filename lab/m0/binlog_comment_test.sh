#!/bin/bash
# Runs inside the lab with no network. Usage: binlog_comment_test.sh mysql|mariadb
set -e; K=$1; W=/srv/ct-$K; rm -rf $W; mkdir -p $W; chown mysql $W
if [ $K = mysql ]; then
  mysqld --no-defaults --initialize-insecure --user=mysql --datadir=$W/data 2>$W/init.log
  mysqld --no-defaults --user=mysql --datadir=$W/data --socket=$W/s --pid-file=$W/pid --skip-networking --mysqlx=OFF --log-bin=$W/data/bl --server-id=1 --binlog-format=ROW --binlog-rows-query-log-events=ON --innodb-buffer-pool-size=64M --performance-schema=OFF 2>$W/err.log &
  READ="mysqlbinlog -vv --base64-output=DECODE-ROWS"
else
  B=/opt/mariadb/usr
  $B/bin/mariadb-install-db --no-defaults --basedir=$B --srcdir= --user=mysql --datadir=$W/data --auth-root-authentication-method=normal --skip-test-db >$W/init.log 2>&1 || { tail -5 $W/init.log; exit 1; }
  $B/sbin/mariadbd --no-defaults --basedir=$B --user=mysql --datadir=$W/data --socket=$W/s --pid-file=$W/pid --skip-networking --log-bin=$W/data/bl --server-id=1 --binlog-format=ROW --binlog-annotate-row-events=ON --innodb-buffer-pool-size=64M 2>$W/err.log &
  READ="$B/bin/mariadb-binlog -vv --base64-output=DECODE-ROWS"
fi
P=$!
for i in $(seq 100); do [ -S $W/s ] && php -r 'new PDO("mysql:unix_socket=$argv[1]","root","");' $W/s 2>/dev/null && break; sleep .2; done
php /opt/lab/binlog_comment_test.php $W/s
kill $P; wait $P || true
echo "=== $K: rid comments found in binlog"; $READ $W/data/bl.0* | grep -aoE "rid='[a-z-]+'" | sort | uniq -c
