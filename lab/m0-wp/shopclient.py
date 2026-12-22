"""Real WooCommerce checkout over HTTP (Store API), like a headless storefront customer."""
import http.client, json, urllib.parse
def req(ip, method, path, body=None, headers=None, ok=(200, 201)):
    c = http.client.HTTPConnection('127.0.0.1', 8080, timeout=60, source_address=(ip, 0)); h = {'Host': '127.0.0.1:8080', **(headers or {})}
    if isinstance(body, dict): body = json.dumps(body); h['Content-Type'] = 'application/json'
    c.request(method, path, body, h); r = c.getresponse(); b = r.read()
    if r.status not in ok: raise RuntimeError((path, r.status, b[:400]))
    return b, r.headers
S = '/?rest_route=/wc/store/v1'
def checkout(ip, product, qty, address, email):
    _, h = req(ip, 'GET', S + '/cart'); tok = {'Cart-Token': h['Cart-Token'], 'Nonce': h.get('Nonce') or ''}
    req(ip, 'POST', S + '/cart/add-item', {'id': product, 'quantity': qty}, tok)
    a = dict(first_name='ক্রেতা', last_name="O'Test", address_1=address, city='Dhaka', state='BD-13', postcode='1216', country='BD', phone='01700000000')
    b, _ = req(ip, 'POST', S + '/checkout', {'billing_address': {**a, 'email': email}, 'payment_method': 'cod'}, tok)
    return json.loads(b)
