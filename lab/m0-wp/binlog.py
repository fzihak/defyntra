"""Minimal binary binlog reader (MySQL 8.0, uncompressed). Text output is not used: multi-line SQL makes it ambiguous."""
import struct
def lenenc(b, i):
    v = b[i]
    return (v, i + 1) if v < 251 else (struct.unpack_from('<H', b, i + 1)[0], i + 3) if v == 252 else (int.from_bytes(b[i+1:i+4], 'little'), i + 4)
INT = {1: 1, 2: 2, 3: 4, 8: 8, 9: 3}; FIX = {4: 4, 5: 8, 10: 3, 13: 1}; ML = {4: 1, 5: 1, 15: 2, 252: 1, 254: 2, 246: 2, 18: 1, 17: 1, 19: 1, 245: 1, 255: 1, 16: 2}
DIG = [0, 1, 1, 2, 2, 3, 3, 4, 4, 4]
def width(b, i, t, m):
    """Bytes used by one column value at offset i."""
    if t in INT: return INT[t]
    if t in FIX: return FIX[t]
    if t in (17, 18, 19): return {17: 4, 18: 5, 19: 3}[t] + (m[0] + 1) // 2
    if t in (252, 245, 255): return m[0] + int.from_bytes(b[i:i+m[0]], 'little')
    if t == 246: p, s = m; n = p - s; return n // 9 * 4 + DIG[n % 9] + s // 9 * 4 + DIG[s % 9]
    if t == 15: n = 2 if m[0] | m[1] << 8 > 255 else 1; return n + int.from_bytes(b[i:i+n], 'little')
    if t == 254:
        if m[0] in (247, 248): return m[1]
        n = 2 if (m[1] | ((m[0] & 0x30) ^ 0x30) << 4) > 255 else 1; return n + int.from_bytes(b[i:i+n], 'little')
    raise ValueError(f'column type {t} not supported')
def ids(b, i, cols, images):
    """First-column value of EVERY row in a row event. Must consume the event exactly, otherwise fail loudly."""
    out, w = [], (len(cols) + 7) // 8
    while i < len(b):
        for img in range(images):
            nul = b[i:i+w]; i += w
            for c, (t, m) in enumerate(cols):
                if nul[c // 8] >> c % 8 & 1: v = None if c == 0 else 0; n = 0
                else:
                    n = width(b, i, t, m)
                    if c == 0: v = int.from_bytes(b[i:i+n], 'little') if t in INT else b[i+1:i+n].decode('utf-8', 'replace')
                if c == 0 and img == 0: out.append(v)
                i += n
    assert i == len(b), 'row event not fully parsed'; return out
def read(paths, start):
    return [t for n, p in enumerate(paths.split(',')) for t in read1(p, start if n == 0 else 4)]
def read1(path, start):
    d = open(path, 'rb').read(); assert d[:4] == b'\xfebin'; pos, tables, tx, out = start, {}, None, []
    while pos + 19 <= len(d):
        ts, typ, _, size, _, _ = struct.unpack_from('<IBIIIH', d, pos); b = d[pos+19:pos+size-4]; pos += size
        if typ in (33, 34):
            tx = {'t': None, 'thread': None, 'ts': ts, 'stmts': [], 'ddl': None}; out.append(tx)
            i = 1 + 16 + 8 + 1 + 16; v = int.from_bytes(b[i:i+7], 'little'); tx['t'] = (v & ~(1 << 55)) / 1e6
        elif typ == 2:
            thread, _, dbl, _, svl = struct.unpack_from('<IIBHH', b, 0); q = b[13+svl+dbl+1:]
            tx['thread'] = thread
            if q != b'BEGIN': tx['ddl'] = q.decode('utf-8', 'surrogateescape')
        elif typ == 29: tx['stmts'].append({'sql': b[1:].decode('utf-8', 'surrogateescape'), 'ts': ts, 'rows': []})
        elif typ == 19:
            i = 8; n = b[i]; i += n + 2; m = b[i]; name = b[i+1:i+1+m].decode(); i += m + 2; nc, i = lenenc(b, i); types = b[i:i+nc]; i += nc; _, i = lenenc(b, i); cols = []
            for t in types: cols.append((t, b[i:i+ML.get(t, 0)])); i += ML.get(t, 0)
            tables[b[:6]] = (name, cols)
        elif typ in (30, 31, 32):
            name, cols = tables[b[:6]]; nc = len(cols); i = 8 + struct.unpack_from('<H', b, 8)[0]; _, i = lenenc(b, i); w = (nc + 7) // 8; i += w * (2 if typ == 31 else 1)
            if not tx['stmts']: tx['stmts'].append({'sql': None, 'ts': ts, 'rows': []})
            tx['stmts'][-1]['rows'] += [({30: 'I', 31: 'U', 32: 'D'}[typ], name, v) for v in ids(b, i, cols, 2 if typ == 31 else 1)]
    return [t for t in out if t['stmts'] or t['ddl']]
