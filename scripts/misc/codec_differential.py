#!/usr/bin/env python3
"""codec_differential.py SUITE SEED N [MUT] > cases.jsonl

Differential cases for the codecs (src/codecs/): inputs, valid and mutated,
with what liblzma (Python's lzma, and the `xz` tool) or an independent
encoder says they decode to. `codec_differential.js cases.jsonl` decodes
each with Loupe's codecs in several slice sizes and reports any case whose
output differs, is not a prefix of the oracle's when both stop, depends on
the slice size, or is slow.

Suites (every one deterministic for a seed):
  lzma     raw LZMA, .lzma, raw LZMA2, xz (with a BCJ / Delta filter, checks,
           concatenated streams), N cases, MUT in tenths mutated (default 4).
  stitch   LZMA2 streams spliced from real chunks: resets, properties and
           sizes in orders an encoder does not write (oracle: xz).
  filters  each BCJ filter and Delta, at edge start offsets (oracle: liblzma's
           encoder; ARM64 through the xz tool).
  bcj2     BCJ2's four streams from an encoder in this file with random
           conversion choices (the decode must give the input back).
  lzenc    LZMA from a specification-level encoder in this file, lc up to 8,
           with and without an end marker (liblzma refuses lc + lp > 4).

Needs Python 3.9+ and the `xz` tool (lzma, stitch, filters). Benign
generated data only. Read-only apart from stdout.
"""
import base64
import hashlib
import json
import lzma
import random
import subprocess
import sys

b64 = lambda b: base64.b64encode(b).decode()


def emit(d):
    print(json.dumps(d))

# ── lzma: valid and mutated streams, liblzma / xz as the oracle ──────────────
def data_gen(rnd):
    k = rnd.randrange(9)
    n = rnd.choice([0, 1, 2, 5, 17, 100, 1000, 5000, 20000, 70000, 200000])
    if k == 0: return rnd.randbytes(n)
    if k == 1: return bytes([rnd.randrange(256)]) * n
    if k == 2:
        words = [rnd.randbytes(rnd.randrange(1, 12)) for _ in range(20)]
        out = bytearray()
        while len(out) < n: out += rnd.choice(words)
        return bytes(out[:n])
    if k == 3:  # periodic at 4096 / 4095 / 4097: matches at the dict size
        p = rnd.choice([4095, 4096, 4097, 8192, 65536])
        blk = rnd.randbytes(p); out = bytearray()
        while len(out) < n: out += blk
        return bytes(out[:n])
    if k == 4:  # mixture text + binary
        out = bytearray()
        while len(out) < n:
            if rnd.random() < .5: out += b'The quick brown fox %d jumps\n' % rnd.randrange(1000)
            else: out += rnd.randbytes(rnd.randrange(1, 300))
        return bytes(out[:n])
    if k == 5:  # x86-like with E8/E9
        out = bytearray()
        while len(out) < n:
            r = rnd.random()
            if r < .2: out += bytes([0xE8]) + rnd.randrange(1 << 32).to_bytes(4, 'little')
            elif r < .3: out += bytes([0xE9]) + rnd.choice([b'\x00\x00\x00\x00', b'\xff\xff\xff\xff', b'\x10\x00\x00\x00', b'\xf0\xff\xff\xff', b'\x00\x00\x00\xff'])
            elif r < .35: out += bytes([0x0F, 0x80 + rnd.randrange(16)]) + rnd.randbytes(4)
            else: out += rnd.randbytes(rnd.randrange(1, 8))
        return bytes(out[:n])
    if k == 6:  # repeat of earlier random blocks at long distance
        base = rnd.randbytes(rnd.randrange(1, 50000)); out = bytearray(base)
        while len(out) < n:
            a = rnd.randrange(len(out)); b = min(len(out), a + rnd.randrange(1, 3000))
            out += out[a:b] if rnd.random() < .8 else rnd.randbytes(50)
        return bytes(out[:n])
    if k == 7: return bytes(range(256)) * (n // 256 + 1)
    return b''

def mutate(rnd, b):
    b = bytearray(b)
    k = rnd.randrange(7)
    if not b: return bytes(b)
    if k == 0:
        for _ in range(rnd.randrange(1, 4)):
            i = rnd.randrange(len(b)); b[i] ^= 1 << rnd.randrange(8)
    elif k == 1:
        i = rnd.randrange(len(b)); b[i] = rnd.choice([0, 0xFF, 0x80, 1, 2, 0xE0, 0xC0, 0xA0, rnd.randrange(256)])
    elif k == 2: b = b[:rnd.randrange(len(b))]
    elif k == 3:
        i = rnd.randrange(len(b)); b[i:i] = rnd.randbytes(rnd.randrange(1, 8))
    elif k == 4:
        i = rnd.randrange(len(b)); del b[i:i + rnd.randrange(1, 8)]
    elif k == 5:
        b += rnd.randbytes(rnd.randrange(1, 20))
    else:
        i = rnd.randrange(len(b)); j = min(len(b), i + rnd.randrange(1, 64)); b[i:i] = b[i:j]
    return bytes(b)

def oracle(fmt, filters, inp, step):
    """decode with small output slices so bytes before an error are kept."""
    d = lzma.LZMADecompressor(format=fmt, filters=filters) if filters else lzma.LZMADecompressor(format=fmt)
    out = bytearray(); err = None
    ml = 1 if step else -1
    try:
        out += d.decompress(inp, ml)
        while not d.eof and d.needs_input is False:
            out += d.decompress(b'', ml)
    except lzma.LZMAError as e:
        err = str(e)
    return bytes(out), err, d.eof if err is None else False

def xz_multi(inp):
    # lzma.decompress semantics for FORMAT_XZ incl. concatenated streams
    try: return lzma.decompress(inp, format=lzma.FORMAT_XZ), None
    except lzma.LZMAError as e: return None, str(e)

def lzma_case(rnd, MUT):
    data = data_gen(rnd)
    kind = rnd.choice(['lzma1', 'lzma1', 'alone', 'lzma2', 'lzma2', 'xz', 'xzf'])
    lc = rnd.randrange(5); lp = rnd.randrange(5 - lc) if kind != 'lzma1x' else 0
    if kind in ('lzma2', 'xz', 'xzf'):
        lp = rnd.randrange(0, 5 - lc)
    pb = rnd.randrange(5)
    dic = rnd.choice([4096, 4096, 8192, 65536, 1 << 20, 3 << 20])
    opt = dict(lc=lc, lp=lp, pb=pb, dict_size=dic, mode=rnd.choice([lzma.MODE_FAST, lzma.MODE_NORMAL]),
               nice_len=rnd.choice([2, 8, 32, 273]), mf=rnd.choice([lzma.MF_HC3, lzma.MF_HC4, lzma.MF_BT2, lzma.MF_BT3, lzma.MF_BT4]))
    if opt['mode'] == lzma.MODE_FAST and opt['mf'] in (lzma.MF_BT2, lzma.MF_BT3, lzma.MF_BT4): pass
    c = {'kind': kind, 'lc': lc, 'lp': lp, 'pb': pb, 'dict': dic}
    if kind == 'lzma1':
        f = [dict(id=lzma.FILTER_LZMA1, **opt)]
        enc = lzma.compress(data, format=lzma.FORMAT_RAW, filters=f)
        c['fmt'] = lzma.FORMAT_RAW; c['filters'] = [dict(id=lzma.FILTER_LZMA1, lc=lc, lp=lp, pb=pb, dict_size=dic)]
        c['known'] = rnd.random() < .4
    elif kind == 'alone':
        enc = lzma.compress(data, format=lzma.FORMAT_ALONE, filters=[dict(id=lzma.FILTER_LZMA1, **opt)])
        c['fmt'] = lzma.FORMAT_ALONE; c['filters'] = None
    elif kind == 'lzma2':
        enc = lzma.compress(data, format=lzma.FORMAT_RAW, filters=[dict(id=lzma.FILTER_LZMA2, **opt)])
        c['fmt'] = lzma.FORMAT_RAW; c['filters'] = [dict(id=lzma.FILTER_LZMA2, dict_size=dic)]
    else:
        fl = []
        if kind == 'xzf':
            fid = rnd.choice([lzma.FILTER_X86, lzma.FILTER_POWERPC, lzma.FILTER_IA64, lzma.FILTER_ARM, lzma.FILTER_ARMTHUMB, lzma.FILTER_SPARC, lzma.FILTER_DELTA])
            if fid == lzma.FILTER_DELTA: fl.append(dict(id=fid, dist=rnd.choice([1, 2, 4, 7, 255, 256])))
            else:
                so = rnd.choice([0, 0, 4, 16, 0x1000, 0xFFFFFFF0])
                fl.append(dict(id=fid, start_offset=so) if so else dict(id=fid))
            c['xzfilters'] = [{k: v for k, v in x.items()} for x in fl]
        fl.append(dict(id=lzma.FILTER_LZMA2, **opt))
        check = rnd.choice([lzma.CHECK_NONE, lzma.CHECK_CRC32, lzma.CHECK_CRC64, lzma.CHECK_SHA256])
        try:
            enc = lzma.compress(data, format=lzma.FORMAT_XZ, check=check, filters=fl)
        except lzma.LZMAError:
            return None
        if rnd.random() < .3:  # concat + padding
            enc = enc + b'\0' * rnd.choice([0, 4, 8]) + lzma.compress(data[:100], format=lzma.FORMAT_XZ, check=check)
            data = data + data[:100]
        c['fmt'] = lzma.FORMAT_XZ; c['filters'] = None
    mutated = rnd.random() < MUT / 10
    if mutated: enc = mutate(rnd, enc)
    c['mutated'] = mutated
    if c['fmt'] == lzma.FORMAT_XZ:
        p = subprocess.run(['xz', '-dc', '-q', '-Q'], input=enc, capture_output=True)
        out = p.stdout; err = None if p.returncode == 0 else (p.stderr.decode()[:200] or 'rc%d' % p.returncode)
        c['eof'] = err is None
        if err is not None:
            # What liblzma hands out a byte at a time before it stops: the
            # xz tool's partial output on corrupt filtered data is not that.
            po, perr, peof = oracle(c['fmt'], None, enc, 1)
            c['pyout'] = base64.b64encode(po).decode() if len(po) < 400000 else None
    else:
        if kind == 'alone': args = ['--format=lzma']
        elif kind == 'lzma1': args = ['--format=raw', '--lzma1=lc=%d,lp=%d,pb=%d,dict=%d' % (lc, lp, pb, dic)]
        else: args = ['--format=raw', '--lzma2=dict=%d' % dic]
        p = subprocess.run(['xz', '-dc', '-q', '-Q', '--single-stream'] + args, input=enc, capture_output=True)
        out = p.stdout; err = None if p.returncode == 0 else (p.stderr.decode()[:200] or 'rc%d' % p.returncode)
        # python for the trailing-data question
        po, perr, peof = oracle(c["fmt"], c["filters"], enc, 0)
        c['pyerr'] = perr; c['pyeof'] = peof
        c['eof'] = err is None
    c['err'] = err
    c['outLen'] = len(out)
    c['out'] = base64.b64encode(out).decode() if len(out) < 400000 else None
    c['sha'] = hashlib.sha256(out).hexdigest()
    c['orig'] = len(data)
    if kind == 'lzma1' and c.get('known') and not mutated: c['outSize'] = len(data)
    c['inp'] = base64.b64encode(enc).decode()
    c['filters'] = None if c['filters'] is None else [{k: v for k, v in x.items()} for x in c['filters']]
    c['suite'] = 'lzma'
    return c


# ── stitch: LZMA2 chunks spliced in orders an encoder does not write ──────────
def chunks(s):
    i = 0; out = []
    while i < len(s):
        c = s[i]
        if c == 0: break
        if c in (1, 2):
            n = ((s[i+1] << 8) | s[i+2]) + 1; out.append(('S', s[i+3:i+3+n])); i += 3 + n
        else:
            u = ((c & 0x1F) << 16 | s[i+1] << 8 | s[i+2]) + 1; p = ((s[i+3] << 8) | s[i+4]) + 1
            h = 6 if c >= 0xC0 else 5
            props = s[i+5] if h == 6 else None
            out.append(('L', u, s[i+h:i+h+p], props)); i += h + p
    return out
def stitch_src(rnd):
    k = rnd.randrange(4); n = rnd.choice([100, 3000, 70000, 200000])
    if k == 0: d = rnd.randbytes(n)
    elif k == 1: d = (b'abcabcabd' * n)[:n]
    elif k == 2: d = bytes(rnd.choice(b'ab\x00') for _ in range(n))
    else: d = b''.join(rnd.randbytes(rnd.randrange(1, 30)) if rnd.random() < .3 else b'hello world ' for _ in range(n // 10))
    lc = rnd.randrange(4); lp = rnd.randrange(5 - lc - 1) if lc < 4 else 0
    return lzma.compress(d, format=lzma.FORMAT_RAW, filters=[{'id': lzma.FILTER_LZMA2, 'preset': rnd.choice([0, 6]), 'lc': lc, 'lp': lp, 'pb': rnd.randrange(5)}])
def stitch_cases(rnd, N):
  pool = []
  for _ in range(12): pool += chunks(stitch_src(rnd))
  for _ in range(N):
      seq = bytearray(); k = rnd.randrange(1, 6)
      first = True
      for j in range(k):
          ch = rnd.choice(pool)
          if ch[0] == 'S':
              seq += bytes([rnd.choice([1, 2] if not first else [1, 1, 2])]) + (len(ch[1]) - 1).to_bytes(2, 'big') + ch[1]
          else:
              _, u, data, props = ch
              mode = rnd.choice([0, 1, 2, 3, 3] if not first else [3, 3, 3, 2, 1, 0])
              if rnd.random() < .2: u = max(1, u + rnd.choice([-1, 1, -100, 1000]))
              c = 0x80 | (mode << 5) | ((u - 1) >> 16)
              pr = props if props is not None else rnd.choice([0x5D, 0x00, 0x24, 0x08])
              if rnd.random() < .05: pr = rnd.choice([225, 0x2D * 1 + 4 + 1, 9 * 3 + 2])  # lc+lp>4 or invalid
              hdr = bytes([c]) + ((u - 1) & 0xFFFF).to_bytes(2, 'big') + (len(data) - 1).to_bytes(2, 'big')
              if mode >= 2: hdr += bytes([pr])
              seq += hdr + data
          first = False
      if rnd.random() < .85: seq += b'\x00'
      dic = rnd.choice([1 << 20, 8 << 20])
      p = subprocess.run(['xz', '-dc', '-q', '-Q', '--single-stream', '--format=raw', '--lzma2=dict=%d' % dic], input=bytes(seq), capture_output=True)
      emit({'suite': 'lzma', 'kind': 'lzma2', 'dict': dic, 'lc': 0, 'lp': 0, 'pb': 0, 'mutated': True, 'inp': base64.b64encode(seq).decode(), 'out': base64.b64encode(p.stdout).decode() if len(p.stdout) < 400000 else None,
          'sha': __import__('hashlib').sha256(p.stdout).hexdigest(), 'outLen': len(p.stdout), 'err': None if p.returncode == 0 else p.stderr.decode()[:100], 'eof': p.returncode == 0, 'orig': -1})

# ── filters: BCJ and Delta at edge start offsets ──────────────────────────────
F = {'x86': lzma.FILTER_X86, 'powerpc': lzma.FILTER_POWERPC, 'ia64': lzma.FILTER_IA64, 'arm': lzma.FILTER_ARM, 'armThumb': lzma.FILTER_ARMTHUMB, 'sparc': lzma.FILTER_SPARC, 'arm64': None, 'delta': lzma.FILTER_DELTA}
def filter_data(rnd, name, n):
    out = bytearray()
    while len(out) < n:
        r = rnd.random()
        if r < 0.5: out += rnd.randbytes(rnd.randrange(1, 9))
        elif name == 'x86': out += bytes([rnd.choice([0xE8, 0xE9])]) + rnd.choice([rnd.randbytes(4), rnd.randbytes(3) + b'\x00', rnd.randbytes(3) + b'\xff', b'\xff\xff\xff\xff', b'\x00\x00\x00\x00'])
        elif name == 'powerpc': out += bytes([0x48 | rnd.randrange(4)]) + rnd.randbytes(2) + bytes([rnd.randrange(256) & ~3 | 1])
        elif name == 'arm': out += rnd.randbytes(3) + b'\xeb'
        elif name == 'armThumb': out += bytes([rnd.randrange(256), 0xF0 | rnd.randrange(8), rnd.randrange(256), 0xF8 | rnd.randrange(8)])
        elif name == 'sparc': out += rnd.choice([bytes([0x40, rnd.randrange(64)]), bytes([0x7F, 0xC0 | rnd.randrange(64)])]) + rnd.randbytes(2)
        elif name == 'ia64': out += bytes([rnd.choice([0x10, 0x11, 0x12, 0x16, 0x17, 0x18, 0x1C, 0x1D])]) + rnd.randbytes(15)
        elif name == 'arm64': out += rnd.choice([(0x94000000 | rnd.randrange(1 << 26)).to_bytes(4, 'little'), (0x90000000 | rnd.randrange(1 << 29) & 0x6000001F | (rnd.randrange(1 << 19) << 5) & 0x00FFFFE0 ).to_bytes(4, 'little')])
        else: out += rnd.randbytes(rnd.randrange(1, 40))
    if rnd.random() < .5: out = out[rnd.randrange(4):]  # misalign
    return bytes(out[:n])
def filter_cases(rnd, N):
  for _ in range(N):
      name = rnd.choice(list(F))
      n = rnd.choice([0, 1, 3, 4, 5, 15, 16, 17, 100, 4099, 70000, 300000])
      U = filter_data(rnd, name, n)
      start = rnd.choice([0, 0, 4, 16, 0x1000, 0x7FFFFFFC, 0x80000000, 0xFFFFFFF0, 0xFFFFFFFC, 0xFFFFFFFB, 0xFFFFFFFE, 0xFFFFFFFF, 1, 2, 3])
      dist = rnd.choice([1, 2, 3, 4, 7, 16, 255, 256])
      if name == 'arm64':
          p = subprocess.run(['xz', '--format=raw', '--arm64=start=%d' % start, '--lzma2=preset=0', '-c'], input=U, capture_output=True)
          if p.returncode: continue
          E = subprocess.run(['xz', '-d', '--format=raw', '--lzma2=preset=0', '-c'], input=p.stdout, capture_output=True).stdout
      else:
          f = {'id': F[name]}
          if name == 'delta': f['dist'] = dist
          elif start: f['start_offset'] = start
          try:
              c = lzma.compress(U, format=lzma.FORMAT_RAW, filters=[f, {'id': lzma.FILTER_LZMA2, 'preset': 0}])
          except lzma.LZMAError as e:
              continue
          E = lzma.decompress(c, format=lzma.FORMAT_RAW, filters=[{'id': lzma.FILTER_LZMA2, 'preset': 0}])
      emit({'suite': 'filter', 'name': name, 'start': start, 'dist': dist, 'U': base64.b64encode(U).decode(), 'E': base64.b64encode(E).decode()})

# ── bcj2: an encoder with random conversion choices ───────────────────────────
class BcjRC:
    def __init__(s): s.low=0; s.range=0xFFFFFFFF; s.cache=0; s.cs=1; s.out=bytearray()
    def shift(s):
        if s.low < 0xFF000000 or s.low >= 1 << 32:
            carry = s.low >> 32; t = s.cache
            while True:
                s.out.append((t + carry) & 0xFF); t = 0xFF; s.cs -= 1
                if s.cs == 0: break
            s.cache = (s.low >> 24) & 0xFF
        s.cs += 1; s.low = (s.low & 0x00FFFFFF) << 8
    def bit(s, P, i, b):
        p = P[i]; bound = (s.range >> 11) * p
        if b == 0: s.range = bound; P[i] = p + ((2048 - p) >> 5)
        else: s.low += bound; s.range -= bound; P[i] = p - (p >> 5)
        while s.range < (1 << 24): s.range = (s.range << 8) & 0xFFFFFFFF; s.shift()
    def flush(s):
        for _ in range(5): s.shift()
def isj(prev, b): return (b & 0xFE) == 0xE8 or (prev == 0x0F and (b & 0xF0) == 0x80)
def enc(data, rnd, pconv):
    P = [1024] * 258; rc = BcjRC(); main = bytearray(); call = bytearray(); jump = bytearray()
    prev = 0; i = 0; n = len(data)
    while i < n:
        b = data[i]; main.append(b); i += 1
        if not isj(prev, b): prev = b; continue
        if i == n: break
        pi = prev if b == 0xE8 else (256 if b == 0xE9 else 257)
        conv = (n - i >= 4) and rnd.random() < pconv
        rc.bit(P, pi, 1 if conv else 0)
        if not conv: prev = b; continue
        rel = int.from_bytes(data[i:i + 4], 'little')
        v = (rel + i + 4) & 0xFFFFFFFF
        (call if b == 0xE8 else jump).extend(v.to_bytes(4, 'big'))
        prev = data[i + 3]; i += 4
    rc.flush()
    return bytes(main), bytes(call), bytes(jump), bytes(rc.out)
def bcj2_cases(rnd, N):
  for _ in range(N):
      n = rnd.choice([0, 1, 4, 5, 6, 9, 100, 5000, 100000])
      k = rnd.randrange(4)
      if k == 0: data = rnd.randbytes(n)
      elif k == 1: data = bytes(rnd.choice([0xE8, 0xE9, 0x0F, 0x80, 0x85, 0x00, 0xFF]) for _ in range(n))
      elif k == 2: data = bytes([0xE8]) * n
      else: data = bytes(rnd.choice([0xE8, 0xE9, 0x0F, 0x8F, rnd.randrange(256)]) for _ in range(n))
      m, c, j, r = enc(data, rnd, rnd.choice([0, .5, 1]))
      emit(dict({k2: b64(v) for k2, v in dict(data=data, m=m, c=c, j=j, r=r).items()}, suite='bcj2'))

# ── lzenc: a specification-level LZMA encoder (lc up to 8) ────────────────────
class LzRC:
    def __init__(s): s.low=0; s.range=0xFFFFFFFF; s.cache=0; s.cs=1; s.out=bytearray()
    def shift(s):
        if s.low < 0xFF000000 or s.low >= 1 << 32:
            carry = s.low >> 32; t = s.cache
            while True:
                s.out.append((t + carry) & 0xFF); t = 0xFF; s.cs -= 1
                if s.cs == 0: break
            s.cache = (s.low >> 24) & 0xFF
        s.cs += 1; s.low = (s.low & 0x00FFFFFF) << 8
    def norm(s):
        while s.range < (1 << 24): s.range = (s.range << 8) & 0xFFFFFFFF; s.shift()
    def bit(s, P, i, b):
        p = P[i]; bound = (s.range >> 11) * p
        if b == 0: s.range = bound; P[i] = p + ((2048 - p) >> 5)
        else: s.low += bound; s.range -= bound; P[i] = p - (p >> 5)
        s.norm()
    def direct(s, v, n):
        for i in range(n - 1, -1, -1):
            s.range >>= 1
            if (v >> i) & 1: s.low += s.range
            s.norm()
    def flush(s):
        for _ in range(5): s.shift()
def tree(rc, P, base, nb, sym):
    m = 1
    for i in range(nb - 1, -1, -1):
        b = (sym >> i) & 1; rc.bit(P, base + m, b); m = (m << 1) | b
def rtree(rc, P, base, nb, sym):
    m = 1
    for i in range(nb):
        b = sym & 1; rc.bit(P, base + m, b); m = (m << 1) | b; sym >>= 1
IS_MATCH, IS_REP, IS_REP_G0, IS_REP_G1, IS_REP_G2, IS_REP0_LONG = 0, 192, 204, 216, 228, 240
POS_SLOT, SPEC_POS, ALIGN, LEN, REP_LEN, LIT = 432, 688, 803, 819, 1333, 1847
def enc_len(rc, P, base, l, ps):
    l -= 2
    if l < 8: rc.bit(P, base, 0); tree(rc, P, base + 2 + (ps << 3), 3, l)
    elif l < 16: rc.bit(P, base, 1); rc.bit(P, base + 1, 0); tree(rc, P, base + 130 + (ps << 3), 3, l - 8)
    else: rc.bit(P, base, 1); rc.bit(P, base + 1, 1); tree(rc, P, base + 258, 8, l - 16)
def slot_of(d):
    if d < 4: return d
    n = d.bit_length() - 1
    return 2 * n + ((d >> (n - 1)) & 1)
def enc_dist(rc, P, d, l):
    ls = min(l - 2, 3); s = slot_of(d); tree(rc, P, POS_SLOT + (ls << 6), 6, s)
    if s >= 4:
        nd = (s >> 1) - 1; base = (2 | (s & 1)) << nd; rem = d - base
        if s < 14: rtree(rc, P, SPEC_POS + base - s, nd, rem)
        else: rc.direct(rem >> 4, nd - 4); rtree(rc, P, ALIGN, 4, rem & 15)
def encode(data, lc, lp, pb, rnd, marker, dict_size):
    P = [1024] * (LIT + (0x300 << (lc + lp))); rc = LzRC()
    state = 0; reps = [0, 0, 0, 0]; pos = 0; n = len(data)
    def lit(pos, state):
        prev = data[pos - 1] if pos else 0
        base = LIT + 0x300 * (((pos & ((1 << lp) - 1)) << lc) + (prev >> (8 - lc)))
        b = data[pos]; sym = 1
        if state >= 7:
            mb = data[pos - reps[0] - 1]
            for i in range(7, -1, -1):
                mbit = (mb >> i) & 1; bit = (b >> i) & 1
                rc.bit(P, base + ((1 + mbit) << 8) + sym, bit); sym = (sym << 1) | bit
                if mbit != bit: break
            else:
                return
        while sym < 0x100:
            i = 7 - (sym.bit_length() - 1); bit = (b >> i) & 1
            rc.bit(P, base + sym, bit); sym = (sym << 1) | bit
    while pos < n:
        ps = pos & ((1 << pb) - 1)
        # candidate matches
        choice = None
        if pos > 0 and rnd.random() < 0.7:
            # rep matches
            for ri in range(4):
                d = reps[ri]
                if d < pos and d < dict_size:
                    l = 0
                    while pos + l < n and l < 273 and data[pos + l] == data[pos + l - d - 1]: l += 1
                    if l >= 2 and rnd.random() < 0.5: choice = ('rep', ri, l); break
                    if ri == 0 and l >= 1 and rnd.random() < 0.2: choice = ('short',); break
            if not choice:
                for _ in range(8):
                    d = rnd.randrange(min(pos, dict_size))
                    l = 0
                    while pos + l < n and l < 273 and data[pos + l] == data[pos + l - d - 1]: l += 1
                    if l >= 2: choice = ('match', d, rnd.randint(2, l)); break
        if not choice:
            rc.bit(P, IS_MATCH + (state << 4) + ps, 0); lit(pos, state)
            state = 0 if state < 4 else (state - 3 if state < 10 else state - 6); pos += 1; continue
        rc.bit(P, IS_MATCH + (state << 4) + ps, 1)
        if choice[0] == 'match':
            _, d, l = choice
            rc.bit(P, IS_REP + state, 0); enc_len(rc, P, LEN, l, ps); enc_dist(rc, P, d, l)
            reps = [d] + reps[:3]; state = 7 if state < 7 else 10; pos += l; continue
        rc.bit(P, IS_REP + state, 1)
        if choice[0] == 'short':
            rc.bit(P, IS_REP_G0 + state, 0); rc.bit(P, IS_REP0_LONG + (state << 4) + ps, 0)
            state = 9 if state < 7 else 11; pos += 1; continue
        _, ri, l = choice
        if ri == 0: rc.bit(P, IS_REP_G0 + state, 0); rc.bit(P, IS_REP0_LONG + (state << 4) + ps, 1)
        else:
            rc.bit(P, IS_REP_G0 + state, 1)
            if ri == 1: rc.bit(P, IS_REP_G1 + state, 0)
            else:
                rc.bit(P, IS_REP_G1 + state, 1); rc.bit(P, IS_REP_G2 + state, ri - 2)
            d = reps[ri]; del reps[ri]; reps.insert(0, d)
        enc_len(rc, P, REP_LEN, l, ps); state = 8 if state < 7 else 11; pos += l
    if marker:
        ps = pos & ((1 << pb) - 1)
        rc.bit(P, IS_MATCH + (state << 4) + ps, 1); rc.bit(P, IS_REP + state, 0); enc_len(rc, P, LEN, 2, ps); enc_dist(rc, P, 0xFFFFFFFF, 2)
    rc.flush(); return bytes(rc.out)
def lzenc_cases(rnd, N):
  for _ in range(N):
      lc = rnd.randrange(9); lp = rnd.randrange(5); pb = rnd.randrange(5)
      n = rnd.choice([0, 1, 2, 10, 300, 3000, 12000])
      k = rnd.randrange(3)
      if k == 0: data = rnd.randbytes(n)
      elif k == 1: data = bytes(rnd.choice(b'abc\x00\xff') for _ in range(n))
      else:
          w = [rnd.randbytes(rnd.randrange(1, 6)) for _ in range(10)]; data = b''.join(rnd.choice(w) for _ in range(n))[:n]
      dict_size = rnd.choice([4096, 1 << 16, 1 << 24])
      marker = rnd.random() < .5
      e = encode(data, lc, lp, pb, rnd, marker, dict_size)
      emit(dict(suite='lzenc', lc=lc, lp=lp, pb=pb, dict=dict_size, marker=marker, data=b64(data), enc=b64(e)))


def main():
    if len(sys.argv) < 4 or sys.argv[1] not in ('lzma', 'stitch', 'filters', 'bcj2', 'lzenc'):
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    suite, seed, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    rnd = random.Random(seed)
    if suite == 'lzma':
        mut = int(sys.argv[4]) if len(sys.argv) > 4 else 4
        for _ in range(n):
            c = lzma_case(rnd, mut)
            if c:
                emit(c)
    elif suite == 'stitch':
        stitch_cases(rnd, n)
    elif suite == 'filters':
        filter_cases(rnd, n)
    elif suite == 'bcj2':
        bcj2_cases(rnd, n)
    else:
        lzenc_cases(rnd, n)


if __name__ == '__main__':
    main()
