#!/bin/bash
# Records one attacked shop. Usage: unshare -n capture.sh SEED [race]
. /opt/labwp/lib.sh; set -e; W=/srv/wp-$1$2; newrun; trap cleanup EXIT; cp /opt/labwp/lab-vulnerable-plugin.php $W/site/wp-content/mu-plugins/; startweb
python3 - <<'P'
import sys; sys.path.insert(0,'/opt/labwp'); import shopclient as s; s.req('127.0.9.1','GET',s.S+'/cart')
P
dump --source-data=2 > $W/snap.sql; cp -a $W/site $W/snap-site
S=$SECONDS; (cd /opt/labwp; python3 traffic.py $1 $W/truth.json "$2" $W/access.log); echo "$1$2: traffic $((SECONDS-S))s"
sleep 1; kill $(cat $W/nginx.pid); sleep 3   # stop the site first, WP-Cron keeps writing
sql live shop -N -e "select table_name from information_schema.columns where table_schema='shop' and extra like '%auto_increment%'" > $W/autoinc
ls -la $W/live/data/bl.0*; grep -c checkout $W/access.log; tail -3 $W/php.log 2>/dev/null || true
mysqladmin --no-defaults -uroot -S $W/live/s shutdown
