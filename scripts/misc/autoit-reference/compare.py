#!/usr/bin/env python3
"""Compare Loupe's decompiled AutoIt script with the published source.

For each source file given, every code line (comments, blank lines,
#include / #Region and editor directives dropped, continuations joined) is
turned into canonical tokens (identifiers upper-cased, strings by content,
numbers by value, `- N` as `+ -N`), and looked up among the canonical lines
of the decompiled script. Prints the share found and the first misses.
usage: python3 scripts/misc/autoit-reference/compare.py <out-dir>/<name>/script.au3 source.au3 [more sources...]

A line that is missed is not necessarily a reading error: Aut2Exe drops
comments and #include lines, and a build step (Au3Stripper) may inline
constants, rename names or drop unused functions; the release may also
have been built from another revision than the source compared.
"""
import re, sys

TOK = re.compile(r'''\s*(?:
  (?P<str>"(?:[^"]|"")*"|'(?:[^']|'')*')
 |(?P<num>0[xX][0-9A-Fa-f]+|\d+\.\d*(?:[eE][-+]?\d+)?|\.\d+(?:[eE][-+]?\d+)?|\d+(?:[eE][-+]?\d+)?)
 |(?P<var>\$\w+)
 |(?P<mac>@\w+)
 |(?P<dir>\#.*)
 |(?P<prop>\.\w+)
 |(?P<id>\w+)
 |(?P<op><>|>=|<=|==|\+=|-=|/=|\*=|&=|[-+*/&^=<>(),\[\]?:])
)''', re.X)

def strip_comment(line):
    out, q = [], None
    for ch in line:
        if q:
            out.append(ch)
            if ch == q: q = None
        elif ch in '"\'':
            q = ch; out.append(ch)
        elif ch == ';':
            break
        else:
            out.append(ch)
    return ''.join(out).rstrip()

def logical_lines(text):
    lines, buf, incs = [], '', 0
    for raw in text.splitlines():
        s = raw.strip()
        low = s.lower()
        if low.startswith(('#cs', '#comments-start')): incs += 1; continue
        if low.startswith(('#ce', '#comments-end')): incs = max(0, incs - 1); continue
        if incs: continue
        s = strip_comment(s)
        if not s: 
            if buf: lines.append(buf); buf = ''
            continue
        if re.search(r'(^|\s)_$', s):
            buf += s[:-1] + ' '
            continue
        lines.append(buf + s); buf = ''
    if buf: lines.append(buf)
    return lines

def num(v):
    try:
        if v.lower().startswith('0x'): return str(int(v, 16) if int(v,16) < 2**31 else int(v,16) - 2**32 if int(v,16) < 2**32 else int(v,16))
        f = float(v)
        return str(int(f)) if f.is_integer() and '.' not in v and 'e' not in v.lower() else repr(f)
    except Exception: return v

def canon(line):
    toks, p = [], 0
    while p < len(line):
        m = TOK.match(line, p)
        if not m or m.end() == p: return None
        p = m.end()
        k = m.lastgroup; v = m.group(k)
        if k == 'str': toks.append(('s', v[1:-1].replace(v[0]*2, v[0])))
        elif k == 'num': toks.append(('n', num(v)))
        elif k == 'dir': toks.append(('d', v.strip().upper()))
        else: toks.append((k[0], v.upper()))
    # sign folding: drop unary +, "- N" -> "+ -N", "-N" alone -> "-N"
    out = []
    for i, t in enumerate(toks):
        if t == ('o', '-') and i + 1 < len(toks) and toks[i+1][0] == 'n':
            prev = out[-1] if out else None
            operand = prev and (prev[0] in 'nsvmpi' and not (prev[0]=='i' and prev[1] in KW) or prev in (('o',')'),('o',']')))
            toks[i+1] = ('n', '-' + toks[i+1][1]) if not toks[i+1][1].startswith('-') else ('n', toks[i+1][1][1:])
            if operand: out.append(('o', '+'))
            continue
        if t == ('o', '+') and i + 1 < len(toks) and toks[i+1][0] == 'n' and toks[i+1][1].startswith('-'):
            prev = out[-1] if out else None
            operand = prev and (prev[0] in 'nsvmpi' and not (prev[0]=='i' and prev[1] in KW) or prev in (('o',')'),('o',']')))
            if not operand: continue
        out.append(t)
    return tuple(out)

KW = set('AND OR NOT IF THEN ELSE ELSEIF ENDIF WHILE WEND DO UNTIL FOR NEXT TO STEP IN EXITLOOP CONTINUELOOP SELECT CASE ENDSELECT SWITCH ENDSWITCH CONTINUECASE DIM REDIM LOCAL GLOBAL CONST STATIC FUNC ENDFUNC RETURN EXIT BYREF WITH ENDWITH TRUE FALSE DEFAULT NULL VOLATILE ENUM'.split())
SKIP = re.compile(r'^#(include|region|endregion|autoit3wrapper|au3check|tidy|obfuscator|au3stripper_(?!ignore)|pragma|forceref|forcedef|ignorefunc|cs\b|ce\b)', re.I)

def main():
    dec = open(sys.argv[1], encoding='utf-8', errors='replace').read()
    have = {}
    for L in logical_lines(dec):
        c = canon(L)
        if c: have[c] = have.get(c, 0) + 1
    tot = found = unparsed = 0
    miss = []
    for src in sys.argv[2:]:
        raw = open(src, 'rb').read()
        text = raw.decode('utf-16') if raw[:2] in (b'\xff\xfe', b'\xfe\xff') else raw.decode('utf-8-sig', errors='replace')
        for L in logical_lines(text):
            if SKIP.match(L): continue
            c = canon(L)
            if c is None: unparsed += 1; continue
            tot += 1
            if c in have: found += 1
            else: miss.append((src.split('/')[-1], L))
    print(f'{sys.argv[1].split("/")[-1]}: {found}/{tot} source lines found ({100*found/max(1,tot):.1f}%), {unparsed} not tokenised by this script')
    for s, L in miss[:int(__import__("os").environ.get("SHOW", "8"))]: print('   miss', s, '|', L[:150])

main()
