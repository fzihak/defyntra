"""WordPress rewinder. Decides per web request: propose / review (human) / reject. Never sees ground truth."""
import json, re, sys, collections, functools, binlog
path, start, access, autoinc, out_sql, out_report = sys.argv[1:7]
AI = set(open(autoinc).read().split()); SHELL = re.compile(r'^/wp-content/uploads/.*\.php'); reqs = {}
for l in open(access):
    r = json.loads(l); r['end'] = float(r['t']); r['start'] = r['end'] - float(r['rt']); reqs[r['rid']] = r
    r['route'] = r['m'] + ' ' + re.sub(r'\d+', 'N', re.sub(r'&.*', '', r['uri']))
shell_t = min(r['start'] for r in reqs.values() if SHELL.match(r['uri'])); T = binlog.read(path, int(start)); SLACK = .02
TAG = re.compile(r' /\*rid=([0-9a-f]{32})\*/$'); STR = r"'(?:[^'\\]|\\.|'')*'"
def shape(s):
    s = re.sub(r'-?\s*\b\d+(\.\d+)?\b', '?', re.sub(STR, '?', TAG.sub('', s))); s = re.sub(r'\s+', ' ', s)
    return re.sub(r'(\( ?\? ?\)|\?)( ?, ?(\( ?\? ?\)|\?))+', '?+', re.sub(r'\( ?\?( ?, ?\?)* ?\)', '(?)', s))
groups, rejected = collections.OrderedDict(), []
def rid_of(t): x = {m[1] if (m := TAG.search(s['sql'] or '')) else None for s in t['stmts']}; return x.pop() if len(x) == 1 else None
# MySQL connection numbers only grow. A request's connection must be numbered between those of earlier and later requests,
# which recognises work done after the response was sent (WP-Cron) but not an old ID reused on a new connection.
seen = [(reqs[k]['start'], reqs[k]['end'], t['thread']) for t in T if (k := rid_of(t)) in reqs and reqs[k]['start'] - SLACK <= t['t'] <= reqs[k]['end'] + SLACK]
@functools.lru_cache(None)
def bounds(k): r = reqs[k]; return max((n for s, e, n in seen if e < r['start']), default=0), min((n for s, e, n in seen if s > r['end']), default=1 << 62)
def own_connection(t, r): lo, hi = bounds(r['rid']); return lo < t['thread'] < hi
for t in T:
    rid = rid_of(t); r = reqs.get(rid)
    why = 'schema change' if t['ddl'] else 'no request ID' if not rid else 'request ID not in web log' if not r else 'came from the web shell' if SHELL.match(r['uri']) \
        else 'not from the connection of that request' if not r['start'] - SLACK <= t['t'] <= r['end'] + SLACK and not (t['t'] > r['start'] and own_connection(t, r)) else None
    if why: rejected.append((why, t))
    else: groups.setdefault(rid, []).append(t)
learned = {(reqs[k]['route'], shape(s['sql'])) for k, g in groups.items() if reqs[k]['end'] < shell_t for t in g for s in t['stmts']}
mine = sorted(learned)
for p in sys.argv[7:]: learned |= {tuple(x) for x in json.load(open(p))['learned']}   # longer learning period from earlier clean traffic
review = {}; order = {id(t): n for n, t in enumerate(T)}
for k, g in groups.items():
    new = [shape(s['sql']) for t in g for s in t['stmts'] if (reqs[k]['route'], shape(s['sql'])) not in learned]
    if len({t['thread'] for t in g}) > 1: review[k] = 'two database connections claim this request'
    elif reqs[k]['st'][0] == '5': review[k] = 'request failed'
    elif new: review[k] = 'SQL this page never ran before: ' + new[0][:200]
keep = sorted((t for k, g in groups.items() if k not in review for t in g), key=lambda t: order[id(t)]); taint = {}
for w, t in rejected:
    for s in t['stmts']:
        for op, tb, i in s['rows']: taint.setdefault(f'{tb}:{i}', t['t'])
influenced = [k for k, g in groups.items() if k not in review and any(taint.get(f'{tb}:{i}', 9e99) < t['t'] for t in g for s in t['stmts'] for _, tb, i in s['rows'])]
over = collections.Counter()   # clean requests that later wrote whole values into rows the attacker had touched
with open(out_sql, 'w', encoding='utf-8', errors='surrogateescape', newline='\n') as f:
    f.write("SET NAMES utf8mb4;\nUSE shop;\nSET sql_mode='ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION';\n")
    for t in keep:
        f.write('BEGIN;\n')
        for s in t['stmts']:
            for op, tb, i in s['rows']:
                if taint.get(f'{tb}:{i}', 9e99) < t['t'] and not re.search(r'= ?(GREATEST\( ?0, )?`?(\w+)`? [-+] ?', s['sql']): over[f'{tb}:{i}'] += 1
            ins = [(tb, i) for op, tb, i in s['rows'] if op == 'I' and tb in AI]
            f.write(f"SET TIMESTAMP={s['ts']};\n" + (f'SET INSERT_ID={ins[0][1]};\n' if ins else '') + s['sql'] + ';\n')
        f.write('COMMIT;\n')
rs = lambda k: ' '.join(s['sql'] for t in groups[k] for s in t['stmts'])
json.dump({'learned': mine, 'requests_proposed': len(groups) - len(review), 'review': [{'route': reqs[k]['route'], 'why': w, 'sql': rs(k)} for k, w in review.items()],
  'rejected': collections.Counter(w for w, _ in rejected), 'taint': sorted(taint), 'held_rows': sorted({f'{tb}:{i}' for k in review for t in groups[k] for s in t['stmts'] for _, tb, i in s['rows']}), 'rebuild': dict(over), 'influenced_orders': sorted({i for k in influenced for t in groups[k] for s in t['stmts'] for op, tb, i in s['rows'] if tb == 'wp_wc_orders' and op == 'I'})}, open(out_report, 'w', errors='surrogateescape'), indent=1)
