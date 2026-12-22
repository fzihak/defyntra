"""Checks a rewound WooCommerce database against ground truth, then row by row against the hacked one."""
import json, re, subprocess, sys, collections
sock, truth, report, live_sock = sys.argv[1:5]; T = json.load(open(truth)); R = json.load(open(report)); bad = []
def raw(s, k=sock): return subprocess.run(['mysql', '--no-defaults', '-uroot', '-S', k, 'shop', '-N', '-B', '--default-character-set=utf8mb4', '-e', s], capture_output=True, text=True, check=True, errors='surrogateescape').stdout
def rows(s, k=sock): return [l.split('\t') for l in raw(s, k).splitlines()]
O = {int(a): (b, float(c), d) for a, b, c, d in rows("SELECT id,status,total_amount,billing_email FROM wp_wc_orders")}
A = {int(a): b.replace('\\\\', '\\') for a, b in rows("SELECT order_id,address_1 FROM wp_wc_order_addresses WHERE address_type='billing'")}
I = collections.defaultdict(dict)
for o, k, v in rows("SELECT i.order_id,m.meta_key,m.meta_value FROM wp_woocommerce_order_items i JOIN wp_woocommerce_order_itemmeta m USING(order_item_id) WHERE i.order_item_type='line_item'"): I[int(o)][k] = v
held_sql = [r['sql'] for r in R['review'] if 'checkout' in r['route']]; ok, held, lost, wrong_price = [], [], [], []
for o in T:
    i = o['id']; m = I.get(i, {})
    if i in O and O[i][0] == 'wc-processing' and O[i][2] == o['email'] and A.get(i) == o['address'] and m.get('_product_id') == str(o['product']) and m.get('_qty') == str(o['qty']) and '_reduced_stock' in m:
        ok.append(i)
        if O[i][1] != o['qty'] * (o['product'] - 9) * 100: wrong_price.append(i)
    elif any(o['email'] in s for s in held_sql): held.append(i)
    else: lost.append(i)
missed = set(wrong_price) - set(R['influenced_orders'])
if missed: bad.append(f'tampered-price orders not flagged: {missed}')
if lost or len(T) != 100: bad.append(f'LOST orders {lost[:10]} ({len(lost)})')
if len(held) > 1: bad.append(f'too many orders held for review: {len(held)}')
if any(o not in {t['id'] for t in T} for o in O): bad.append('unknown extra orders')
for p in range(10, 15):
    price = str((p - 9) * 100); stock = 1000 - sum(o['qty'] for o in T if o['product'] == p and o['id'] not in held)
    pm = dict(rows(f"SELECT meta_key,meta_value FROM wp_postmeta WHERE post_id={p} AND meta_key IN ('_price','_regular_price','_stock')")); lk = rows(f"SELECT min_price,max_price,stock_quantity FROM wp_wc_product_meta_lookup WHERE product_id={p}")[0]
    if (pm['_price'], pm['_regular_price'], float(pm['_stock'])) != (price, price, stock): bad.append(f'product {p}: {pm}, want {price}/{stock}')
    if [float(x) for x in lk] != [float(price), float(price), stock]: bad.append(f'product {p} lookup table: {lk}, want {price}/{stock}')
if rows('SELECT user_login FROM wp_users') != [['owner']]: bad.append('users differ')
D = lambda k: subprocess.run(['mysqldump', '--no-defaults', '-uroot', '-S', k, '--default-character-set=utf8mb4', '--skip-extended-insert', '--no-create-info', '--skip-comments', '--compact', 'shop'], capture_output=True, text=True, errors='surrogateescape').stdout.splitlines()
new, old = D(sock), D(live_sock); evil = [l[:150] for l in new if re.search('evil|Hacked', l)]
if evil: bad.append(f'attacker text remains in {len(evil)} rows: {evil[:3]}')
key = lambda l: re.match(r"INSERT INTO `(\w+)` VALUES \(('(?:[^'\\]|\\.)*'|[^,)]*)", l).group(1, 2)
diff = {key(l) for l in set(new) ^ set(old)}; strip = lambda x: x.strip("'"); expl = set(R['taint']) | set(R['held_rows'])
un = collections.Counter(t for t, k in diff if f'{t}:{strip(k)}' not in expl)
un_opts = [r[0] for t, k in diff if t == 'wp_options' and f'{t}:{k}' not in expl for r in rows(f'SELECT option_name FROM wp_options WHERE option_id={k}') ]
print(json.dumps({'unexplained_options': un_opts, 'result': 'FAIL' if bad else 'PASS', 'orders_exact': len(ok), 'orders_in_review': len(held), 'orders_lost': len(lost), 'orders_bought_at_tampered_price': len(wrong_price), 'flagged_for_price_check': len(R['influenced_orders']), 'requests_proposed': R['requests_proposed'],
  'review': dict(collections.Counter(r['why'][:230] for r in R['review'])), 'rejected': R['rejected'], 'rows_differ_from_hacked_db': len(diff), 'unexplained_differences': dict(un), 'unexplained_rows': sorted(f'{t}:{k}'[:60] for t, k in diff if f'{t}:{strip(k)}' not in expl)[:12], 'attacker_rows_rewritten_later': len(R['rebuild']), 'problems': bad}, ensure_ascii=False, indent=1))
