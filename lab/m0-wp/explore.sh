#!/bin/bash
. /opt/labwp/lib.sh; W=/srv/wpx-$1; newrun; trap cleanup EXIT; startweb; cd /opt/labwp
python3 - <<'P'
import time, shopclient as s
for i in range(3):
    t=time.time(); r=s.checkout('127.0.1.1',10+i,2,'মিরপুর "10"\nline2',f'u{i}@example.test'); print('order',r['order_id'],r['status'],round(time.time()-t,2),'s')
P
sleep 1; mysqlbinlog --no-defaults -vv --base64-output=DECODE-ROWS $W/live/data/bl.0* > $W/b.txt
python3 - $W <<'P'
import re,sys,json,collections
W=sys.argv[1]; R={}
for l in open(W+'/access.log'): r=json.loads(l); R[r['rid']]=r; print(r['m'],r['st'],r['rt'],r['uri'][:80])
g=collections.OrderedDict()
for l in open(W+'/b.txt',encoding='utf-8',errors='replace'):
    m=re.match(r'# ((?:INSERT|UPDATE|DELETE|REPLACE).*)',l)
    if m:
        q=m[1]; x=re.search(r'/\*rid=(\w+)\*/$',q); g.setdefault(x[1] if x else 'NONE',[]).append(q)
last=[k for k in g if k in R and 'checkout' in R[k]['uri']][-1]
for k in g: print(R.get(k,{}).get('uri',k)[:60],len(g[k]))
print('--- last checkout'); 
for q in g[last]: print(re.sub(r'\s+',' ',re.sub(r"'(?:[^'\\]|\\.)*'",'?',q))[:170])
print('--- untagged sample'); [print(q[:160]) for q in g.get('NONE',[])[:8]]
P
echo "multi-line statements: $(grep -aA1 'Rows_query' $W/b.txt | grep -cE '^# (INSERT|UPDATE|DELETE|REPLACE)') of $(grep -c Rows_query $W/b.txt)"; sql live shop -N -e "select id,status,total_amount from wp_wc_orders"; head -5 $W/php.log 2>/dev/null
