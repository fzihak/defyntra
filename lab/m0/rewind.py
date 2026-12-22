"""M0 rewinder. Inputs: binlog text, nginx log (root-owned), start time. Never sees ground truth.
Decision per DB transaction: propose / review (human decides) / reject. Everything not proposed is listed with a reason."""
import json, re, sys
binlog, access, out_sql, out_report = sys.argv[1:5]
reqs, shell_t = {}, None
for l in open(access):
    r = json.loads(l); end = float(r['t']); r['end'] = end; r['start'] = end - float(r['rt']); r['path'] = r['uri'].split('?')[0]; reqs[r['rid']] = r
    if re.match(r'/uploads/.*\.php$', r['path']): shell_t = min(shell_t or 9e99, r['start'])
txns, cur, stmt = [], None, None
for line in open(binlog, encoding='utf-8', errors='surrogateescape', newline='\n'):
    line = line.rstrip('\n')
    if m := re.match(r'# original_commit_timestamp=(\d+)', line): cur = {'t': int(m[1]) / 1e6, 'stmts': [], 'thread': None}; txns.append(cur); stmt = None
    elif cur is None: continue
    elif m := re.match(r'#\d{6} +\S+ server id \d+ .*\t(\w+)', line):
        kind = m[1]
        if kind == 'Rows_query': stmt = {'sql': None, 'rows': []}; cur['stmts'].append(stmt)
        if m2 := re.search(r'thread_id=(\d+)', line): cur['thread'] = int(m2[1])
    elif stmt is not None and stmt['sql'] is None and line.startswith('# '): stmt['sql'] = line[2:]
    elif stmt is not None and line.startswith('### '):
        if m := re.match(r'### (INSERT INTO|UPDATE|DELETE FROM) `(\w+)`\.`(\w+)`$', line): stmt['rows'].append({'op': m[1].split()[0], 'table': m[3], 'id': None})
        elif (m := re.match(r'###   @1=(\d+)', line)) and stmt['rows'][-1]['id'] is None: stmt['rows'][-1]['id'] = int(m[1])
    elif m := re.match(r'SET TIMESTAMP=(\d+)', line): cur['ts'] = int(m[1])
txns = [t for t in txns if t['stmts']]
STR = r"'(?:[^'\\]|\\.|'')*'"
def shape(s): return re.sub(r'\b\d+\b', '?', re.sub(STR, '?', re.sub(r' /\*rid=[0-9a-f]{32}\*/$', '', s)))
def rid_of(s): m = re.search(r' /\*rid=([0-9a-f]{32})\*/$', s or ''); return m[1] if m else None
for t in txns:
    ids = {rid_of(s['sql']) for s in t['stmts']}; t['rid'] = ids.pop() if len(ids) == 1 else None
    t['shape'] = tuple(shape(s['sql'] or '') for s in t['stmts'])
learned = {(reqs[t['rid']]['path'], t['shape']) for t in txns if t['rid'] in reqs and t['t'] < shell_t}
SLACK = 0.005; seen = {}
def judge(t):
    r = reqs.get(t['rid'])
    if t['rid'] is None: return 'no request ID'
    if r is None: return 'request ID not in web server log'
    if re.match(r'/uploads/.*\.php$', r['path']): return 'came from the web shell'
    if r['st'] != '200': return 'that request failed'
    if not r['start'] - SLACK <= t['t'] <= r['end'] + SLACK: return 'outside the time window of that request'
    if (r['path'], t['shape']) not in learned: return 'this page never ran such SQL before'
    seen.setdefault(t['rid'], []).append(t)
for t in txns: t['why'] = judge(t)
review = [t for g in seen.values() if len(g) > 1 for t in g]   # two claim one request: never guess
keep = [t for t in txns if not t['why'] and t not in review]; rejected = [t for t in txns if t['why']]
tainted = {}  # rows an attacker changed -> time; later orders referring to them need a human look
for t in rejected + review:
    for s in t['stmts']:
        for r in s['rows']: tainted.setdefault((r['table'], r['id']), t['t'])
warn = []
with open(out_sql, 'w', encoding='utf-8', errors='surrogateescape', newline='\n') as f:
    f.write('SET NAMES utf8mb4;\nUSE shop;\n')
    for t in keep:
        f.write(f"SET TIMESTAMP={t['ts']};\nBEGIN;\n")
        for s in t['stmts']:
            ins = [r['id'] for r in s['rows'] if r['op'] == 'INSERT']
            if ins: f.write(f'SET INSERT_ID={ins[0]};\n')
            f.write(s['sql'] + ';\n')
            m = re.search(r"VALUES \('([^']+)','?(\d+)'?", s['sql'])
            if ins and s['rows'][0]['table'] == 'orders' and m and t['t'] > tainted.get(('products', int(m[2])), 9e99): warn.append({'order': ins[0], 'product': int(m[2])})
        f.write('COMMIT;\n')
json.dump({'proposed_txns': len(keep), 'review': [[s['sql'] for s in t['stmts']] for t in review], 'rejected': [{'why': t['why'], 'sql': [s['sql'] for s in t['stmts']]} for t in rejected], 'check_price': warn}, open(out_report, 'w'), ensure_ascii=False, indent=1)
