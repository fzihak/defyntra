"""Compares the rewound shop with ground truth, field by field."""
import json, subprocess, sys, os
sock, truth, report, newroot, orig_before, orig_after = sys.argv[1:7]
T = json.load(open(truth)); R = json.load(open(report)); bad = []
def q(s):
    o = subprocess.run(['mysql', '--no-defaults', '-uroot', '-S', sock, 'shop', '-N', '-r', '--default-character-set=utf8mb4', '-e', s], capture_output=True, text=True, check=True).stdout.strip()
    return [] if o in ('', 'NULL') else json.loads(o)
rows = {r['uuid']: r for r in q("SELECT JSON_ARRAYAGG(JSON_OBJECT('uuid',uuid,'id',id,'product',product_id,'qty',qty,'total',total,'address',address)) FROM orders")}
review = ' '.join(s for t in R['review'] for s in t)
held = [o for o in T['orders'] if o['uuid'] not in rows and o['uuid'] in review]   # not lost: waiting for a human
exact = sum(1 for o in T['orders'] if o['uuid'] in rows and all(rows[o['uuid']][k] == o[k] for k in ('id', 'product', 'qty', 'total', 'address')))
extra = set(rows) - {o['uuid'] for o in T['orders']}
if exact + len(held) != 100 or len(held) > 1 or len(T['orders']) != 100: bad.append(f'orders {exact}/{len(T["orders"])}')
if extra: bad.append(f'attacker orders left: {extra}')
prod = {p['id']: p for p in q("SELECT JSON_ARRAYAGG(JSON_OBJECT('id',id,'price',price,'stock',stock)) FROM products")}
for i in range(1, 6):
    want = 1000 - sum(o['qty'] for o in T['orders'] if o not in held and o['product'] == i)
    if prod[i] != {'id': i, 'price': i * 100, 'stock': want}: bad.append(f'product {i}: {prod[i]} want stock {want}')
users = {(u['e'], u['a']) for u in q("SELECT JSON_ARRAYAGG(JSON_OBJECT('e',email,'a',is_admin)) FROM users")}
want = {(s, 0) for s in T['signups']} | {('owner@example.test', 1)}
if users != want: bad.append(f'users differ: {users ^ want}')
truly = {o['id'] for o in T['orders'] if o['total'] != o['qty'] * o['product'] * 100}; flagged = {w['order'] for w in R['check_price']}
if not truly <= flagged: bad.append(f'wrong-price orders not flagged: {truly - flagged}')
files = {os.path.relpath(os.path.join(d, f), newroot) for d, _, fs in os.walk(newroot) for f in fs}
if files != {'index.php', 'home.html', 'uploads/keep.txt', 'uploads/photo.jpg'}: bad.append(f'files: {files}')
if 'Hacked' in open(newroot + '/home.html').read(): bad.append('defacement still there')
if open(orig_before).read() != open(orig_after).read(): bad.append('ORIGINAL DATABASE CHANGED')
why = {}
for r in R['rejected']: why[r['why']] = why.get(r['why'], 0) + 1
print(json.dumps({'result': 'FAIL' if bad else 'PASS', 'orders_exact': exact, 'orders_in_review': len(held), 'forged_in_review': review.count("'evil-"), 'attacker_txns_rejected': len(R['rejected']), 'reasons': why, 'orders_with_wrong_price': len(truly), 'flagged_for_price_check': len(flagged), 'problems': bad}, ensure_ascii=False, indent=1))
sys.exit(bool(bad))
