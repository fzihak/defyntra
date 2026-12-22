#!/bin/bash
# Rewinds a captured shop into a NEW database. Usage: [LEARN='report.json ...'] unshare -n replay.sh RUN
. /opt/labwp/lib.sh; set -eE; trap 'echo "stopped at line $LINENO"; tail -3 $W/*.log $W/$O/*.log 2>/dev/null' ERR; W=/srv/wp-$1; O=rw-$(date +%s); ip link set lo up; trap cleanup EXIT; cd $W
mkdir $O; chown mysql $O; chmod 755 $O; cp -a /srv/mysql-template $O/data; NB=$(ls live/data/bl.0* | wc -l); startdb live
startdb $O --skip-log-bin --innodb-flush-log-at-trx-commit=0 --innodb-doublewrite=OFF   # scratch copy: a crash means start over
POS=$(grep -oP "(MASTER|SOURCE)_LOG_POS=\K\d+" snap.sql | head -1); A=$(date +%s%N)
python3 /opt/labwp/rewind.py $(ls live/data/bl.0* | head -${NB:-99} | paste -sd,) $POS access.log autoinc $O/replay.sql $O/report.json $LEARN; B=$(date +%s%N)
sql $O < snap.sql; sql $O -e "CREATE USER shop@localhost IDENTIFIED BY 'shop-lab'; GRANT ALL ON shop.* TO shop@localhost"; python3 /opt/labwp/verify.py $W/$O/s truth.json $O/report.json $W/live/s > $O/ctl
sql $O < $O/replay.sql
cp -a snap-site $O/site; find site/wp-content/uploads -type f \( -name '*.jpg' -o -name '*.png' \) -exec cp --update=none {} $O/site/wp-content/uploads/ \;
DBSOCK=$W/$O/s runuser -u www-data --preserve-environment -- php /opt/labwp/rebuild.php $W/$O/site
sql $O -e 'SET GLOBAL innodb_flush_log_at_trx_commit=1; FLUSH LOGS'; C=$(date +%s%N)
echo "$1: decide $(((B-A)/1000000)) ms, restore+replay+control $(((C-B)/1000000)) ms; plain-backup control: $(grep -E 'result|orders_exact|orders_lost' $O/ctl | tr -d '\n')"
python3 /opt/labwp/verify.py $W/$O/s truth.json $O/report.json $W/live/s
# Does the healed shop really work? Serve it and place one more order.
R=$W; mkdir -p $R/$O/web; W=$R/$O/web; ln -s $R/$O/site $W/site; ln -s $R/$O $W/live; startweb
(cd /opt/labwp; python3 -c "import shopclient as s; r=s.checkout('127.0.5.1',12,1,'after rewind','after@example.test'); print('order on healed shop:', r['status'], r['totals']['total_price'] if 'totals' in r else '')")
mysql --no-defaults -uroot -S $R/$O/s shop -N -e "select 'charged', total_amount, 'expected 300' from wp_wc_orders order by id desc limit 1"
ls $R/$O/site/wp-content/uploads
