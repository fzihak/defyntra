"""Drives customers and the simulated attacker. Writes ground truth the rewinder never reads."""
import http.client, json, random, sys, time, uuid, urllib.parse
from concurrent.futures import ThreadPoolExecutor
seed, out = int(sys.argv[1]), sys.argv[2]; R = random.Random(seed); ATT = '127.0.0.66'
def req(ip, path, data=None, raw=None, ctype='application/x-www-form-urlencoded'):
    c = http.client.HTTPConnection('127.0.0.1', 8080, timeout=30, source_address=(ip, 0))
    body = raw if raw is not None else urllib.parse.urlencode(data or {})
    c.request('POST', path, body, {'Content-Type': ctype}); r = c.getresponse(); b = r.read()
    assert r.status == 200, (path, r.status, b[:300]); return b, r.getheader('X-Request-Id')
def upload(ip, name, content):
    b = 'XBOUND'; raw = (f'--{b}\r\nContent-Disposition: form-data; name="f"; filename="{name}"\r\n\r\n').encode() + content + f'\r\n--{b}--\r\n'.encode()
    return req(ip, '/upload', raw=raw, ctype=f'multipart/form-data; boundary={b}')
ADDR = ["মিরপুর ১০, ঢাকা", "O'Brien \"Road\" 5", "line1\nline2 # ### SET", "/*rid=deadbeef*/ Lane; DROP", "Banani 11"]
orders, signups = {}, []
def order(i):
    ip = ATT if i % 20 == 19 else f'127.0.1.{i+1}'   # 5 real customers share the attacker's IP
    o = dict(uuid=str(uuid.UUID(int=R.getrandbits(128))), product=R.randint(1, 5), qty=R.randint(1, 3), address=R.choice(ADDR))
    b, rid = req(ip, '/order', o); r = json.loads(b); o.update(id=r['id'], total=r['total'], rid=rid, n=i); orders[i] = o
def signup(i): req(f'127.0.2.{i+1}', '/signup', {'email': f'user{i}@example.test'}); signups.append(f'user{i}@example.test')
def address(i): orders[i]['address'] = f'new address {i}'; req('127.0.3.1', '/address', {'uuid': orders[i]['uuid'], 'address': orders[i]['address']})
with ThreadPoolExecutor(8) as p:
    list(p.map(order, range(40))); list(p.map(signup, range(5))); address(10)
    time.sleep(1.2)
    upload(ATT, 'shell.php', open('/opt/lab/attack/shell.php', 'rb').read())
    live = [p.submit(order, i) for i in range(40, 70)] if sys.argv[3] == '' else []   # customers keep buying during the attack
    hack = p.submit(req, ATT, '/uploads/shell.php', {'stolen': orders[20]['rid'], 'race': sys.argv[3]})
    if sys.argv[3]: time.sleep(.15); live = [p.submit(order, i) for i in range(40, 70)]
    assert hack.result()[0] == b'done'; [f.result() for f in live]
    list(p.map(order, range(70, 100))); list(p.map(signup, range(5, 10)))
    first = min(orders.values(), key=lambda o: o['id'])          # customer edits an order the attacker tampered with
    address(first['n']); upload('127.0.4.1', 'photo.jpg', b'\xff\xd8legit photo')
json.dump({'orders': list(orders.values()), 'signups': signups}, open(out, 'w'), ensure_ascii=False)
