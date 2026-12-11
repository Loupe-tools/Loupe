#!/usr/bin/env python3
"""Inno Setup's setup data layouts, from Inno Setup's own Shared.Struct.pas.

Writes src/renderers/inno-layouts.js: for each setup data id ("Inno Setup
Setup Data (6.7.0)", with " (u)" for a Unicode build of 5.x and 6.0 to 6.2),
the records the setup data holds, as the Delphi compiler lays them out:
how many String and AnsiString fields come first (Setup reads each as a
32-bit length and its bytes), then each fixed field's offset and size, an
enumeration's names in order, a set's members in bit order. Setup reads the
fixed part of a record as one block (Shared.SetupEntFunc.pas,
SECompressedBlockRead), so a record is read whole from its layout.

Input: a directory of Struct.pas files, one per Inno Setup release, named
after its git tag in jrsoftware/issrc (is-6_7_0.pas; Projects/Struct.pas
before 6.4, Projects/Src/Shared.Struct.pas since). Inno Setup is under the
Inno Setup License (Jordan Russell, Martijn Laan); what is taken from it is
the layout of its records, credited in the generated file.

    python3 scripts/misc/gen_inno_layouts.py DIR [--check]

A release whose layout differs from another's under the same id makes the id
ambiguous: its layouts are listed in release order (the reader says which it
took and that it is not known). Previews (four-part tags) are left out.

Delphi rules applied (32-bit build, packed records): Integer, Longint,
Cardinal, LongWord, DWORD, UInt32, Int32, HKEY 4; Word, Smallint 2; Byte,
Boolean, an enumeration 1; Int64, Integer64, TFileTime 8; TGUID 16; digests
16 / 20 / 32; a set of N members ceil(N / 8) bytes, 3 bytes taken as 4; a
non-packed record field (TSetupEncryptionNonce) by its own aligned size.
"""
import json
import os
import re
import sys

SIZES = {
    'integer': 4, 'longint': 4, 'cardinal': 4, 'longword': 4, 'dword': 4, 'uint32': 4, 'int32': 4,
    'hkey': 4, 'word': 2, 'smallint': 2, 'byte': 1, 'boolean': 1, 'int64': 8, 'integer64': 8,
    'tfiletime': 8, 'tguid': 16, 'tmd5digest': 16, 'tsha1digest': 20, 'tsha256digest': 32,
    'tsetupsalt': 8, 'tsetupkdfsalt': 16, 'tsetupencryptionnonce': 24,
}
# The fixed fields the reader uses, by record (the others are read past by
# the record's size).
KEEP = {
    'Header': ('CompiledCodeVersion', 'CompressMethod', 'PrivilegesRequired', 'Options',
               'ArchitecturesAllowed', 'ArchitecturesInstallIn64BitMode'),
    'LanguageEntry': ('LanguageID', 'LanguageCodePage'),
    'CustomMessageEntry': ('LangIndex',),
    'TaskEntry': ('Options',),
    'FileEntry': ('LocationEntry', 'Options', 'FileType', 'ExternalSize', 'Bitness'),
    'IconEntry': ('Options',),
    'IniEntry': ('Options',),
    'RegistryEntry': ('RootKey', 'Typ', 'Options', 'Bitness'),
    'DeleteEntry': ('DeleteType',),
    'RunEntry': ('ShowCmd', 'Wait', 'Options', 'Bitness'),
    'FileLocationEntry': ('FirstSlice', 'LastSlice', 'StartOffset', 'ChunkSuboffset', 'OriginalSize',
                          'ChunkCompressedSize', 'SHA1Sum', 'SHA256Sum', 'MD5Sum', 'CRC', 'Flags'),
    'EncryptionHeader': ('EncryptionUse',),
}
RECORDS = ['TSetupHeader', 'TSetupLanguageEntry', 'TSetupCustomMessageEntry', 'TSetupPermissionEntry',
           'TSetupTypeEntry', 'TSetupComponentEntry', 'TSetupTaskEntry', 'TSetupDirEntry',
           'TSetupISSigKeyEntry', 'TSetupFileEntry', 'TSetupIconEntry', 'TSetupIniEntry',
           'TSetupRegistryEntry', 'TSetupDeleteEntry', 'TSetupRunEntry', 'TSetupFileLocationEntry',
           'TSetupEncryptionHeader']


def strip_comments(s):
    out, i, n = [], 0, len(s)
    while i < n:
        if s.startswith('{$', i):
            j = s.find('}', i)
            out.append(s[i:j + 1])
            i = j + 1
        elif s[i] == '{':
            i = s.find('}', i) + 1
        elif s.startswith('(*', i):
            i = s.find('*)', i) + 2
        elif s.startswith('//', i):
            j = s.find('\n', i)
            i = n if j < 0 else j
        elif s[i] == "'":
            j = s.find("'", i + 1)
            out.append(s[i:j + 1])
            i = j + 1
        else:
            out.append(s[i])
            i += 1
    return ''.join(out)


def preprocess(s, unicode):
    """Keeps the text a build with or without UNICODE compiles."""
    out, stack = [], []
    pos = 0
    for m in re.finditer(r'\{\$(IFDEF|IFNDEF|ELSE|ENDIF)\s*([A-Za-z0-9_]*)\}', s):
        if all(stack):
            out.append(s[pos:m.start()])
        kind, name = m.group(1), m.group(2).upper()
        if kind in ('IFDEF', 'IFNDEF'):
            defined = unicode if name == 'UNICODE' else False
            stack.append(defined if kind == 'IFDEF' else not defined)
        elif kind == 'ELSE':
            stack[-1] = not stack[-1]
        else:
            stack.pop()
        pos = m.end()
    if all(stack):
        out.append(s[pos:])
    return re.sub(r'\{\$[^}]*\}', '', ''.join(out))


def parse(text):
    """Enumerations, sets and records declared in the type sections."""
    enums, sets, records, consts = {}, {}, {}, {}
    for m in re.finditer(r'\b(Setup\w+Strings)\s*=\s*(\d+)\s*;', text):
        consts[m.group(1)] = int(m.group(2))
    for m in re.finditer(r'\b(T\w+)\s*=\s*\(([^()]*)\)\s*;', text):
        enums[m.group(1)] = [x.strip().split('=')[0].strip() for x in m.group(2).split(',') if x.strip()]
        vals = [x for x in m.group(2).split(',') if '=' in x]
        if vals:
            # An explicit value (padding): members up to it.
            hi = max(int(x.split('=')[1]) for x in vals)
            enums[m.group(1)] = enums[m.group(1)][:-1] + ['_pad%d' % k for k in range(len(enums[m.group(1)]) - 1, hi + 1)]
    for m in re.finditer(r'\b(T\w+)\s*=\s*(?:packed\s+)?set\s+of\s+(\w+)\s*;', text):
        sets[m.group(1)] = m.group(2)
    for m in re.finditer(r'\b(T\w+)\s*=\s*(packed\s+)?record\b(.*?)\bend\s*;', text, re.S):
        records[m.group(1)] = m.group(3)
    return enums, sets, records, consts


def set_bytes(n):
    b = (n + 7) // 8
    return 4 if b == 3 else b


def layout(body, enums, sets, unicode):
    strings, ansi, fields = [], [], []
    off = 0
    for decl in [d.strip() for d in body.split(';') if d.strip()]:
        if ':' not in decl:
            continue
        names, typ = decl.split(':', 1)
        names = [x.strip() for x in names.split(',') if x.strip()]
        typ = ' '.join(typ.split())
        tl = typ.lower()
        for name in names:
            if tl == 'string':
                strings.append(name)
                continue
            if tl == 'ansistring':
                ansi.append(name)
                continue
            f = {'name': name}
            if tl.startswith('set of ('):
                members = [x.strip() for x in typ[typ.index('(') + 1:typ.rindex(')')].split(',') if x.strip()]
                f.update(size=set_bytes(len(members)), set=members)
            elif tl.startswith('('):
                f.update(size=1, enum=[x.strip() for x in typ[1:typ.rindex(')')].split(',') if x.strip()])
            elif tl == 'set of ansichar':
                f.update(size=32)
            elif tl.startswith('set of '):
                e = enums[typ.split()[-1]]
                f.update(size=set_bytes(len(e)), set=e)
            elif typ in sets:
                e = enums[sets[typ]]
                f.update(size=set_bytes(len(e)), set=e)
            elif typ in enums:
                f.update(size=1, enum=enums[typ])
            elif tl == 'tsetupversiondata':
                f.update(size=10)
            elif tl == 'tsetupfileverification':
                # A packed record: an AnsiString (read with the strings), a
                # SHA-256 digest, a type.
                f.update(size=33, sub=[['Hash', 0, 32], ['Typ', 32, 1]])
            elif tl in SIZES:
                f.update(size=SIZES[tl], int=tl)
            elif tl.startswith('array['):
                lo, hi = re.match(r'array\[(\d+)\.\.(\d+)\]', tl).groups()
                el = tl.split(' of ')[-1]
                f.update(size=(int(hi) - int(lo) + 1) * SIZES.get(el, 1))
            else:
                raise ValueError('unknown type %r of %s' % (typ, name))
            f['off'] = off
            off += f['size']
            fields.append(f)
    return {'strings': strings, 'ansi': ansi, 'fields': fields, 'size': off}


def build(path, unicode):
    text = preprocess(strip_comments(open(path, encoding='utf-8', errors='replace').read()), unicode)
    enums, sets, records, consts = parse(text)
    sid = re.search(r"SetupID\s*:\s*TSetupID\s*=\s*'([^']*)'(\s*\+\s*' \(u\)')?", text)
    ident = sid.group(1) + (' (u)' if sid.group(2) else '')
    out = {}
    for r in RECORDS:
        if r not in records:
            continue
        lay = layout(records[r], enums, sets, unicode)
        # TSetupFileVerification's AnsiString is read with the record's
        # AnsiStrings (it is the first field after the strings).
        if r == 'TSetupFileEntry' and any(f.get('sub') for f in lay['fields']):
            lay['ansi'] = lay['ansi'] + ['ISSigAllowedKeys']
        key = r[len('TSetup'):]
        n = consts.get('Setup%sStrings' % key)
        a = consts.get('Setup%sAnsiStrings' % key)
        if n is not None and n != len(lay['strings']):
            raise ValueError('%s %s: %d strings declared, %d found' % (path, r, n, len(lay['strings'])))
        if a is not None and a != len(lay['ansi']):
            raise ValueError('%s %s: %d AnsiStrings declared, %d found' % (path, r, a, len(lay['ansi'])))
        out[key] = lay
    for e in ('TSetupCompressMethod', 'TSetupProcessorArchitecture'):
        if e in enums:
            out['_' + e[len('TSetup'):]] = enums[e]
    return ident, out


def main():
    d = sys.argv[1]
    tags = sorted((f[:-4] for f in os.listdir(d) if re.match(r'is-\d+_\d+_\d+\.pas$', f)),
                  key=lambda t: [int(x) for x in t[3:].split('_')])
    ids = {}
    for t in tags:
        major = int(t[3:].split('_')[0])
        for uni in ((True, False) if major < 6 else (True,)):
            ident, lay = build(os.path.join(d, t + '.pas'), uni)
            blob = json.dumps(lay, sort_keys=True)
            lst = ids.setdefault(ident, [])
            if not any(x['blob'] == blob for x in lst):
                lst.append({'blob': blob, 'tags': [t], 'unicode': uni})
            else:
                next(x for x in lst if x['blob'] == blob)['tags'].append(t)
    layouts, table = [], {}
    for ident, lst in ids.items():
        refs = []
        for x in lst:
            if x['blob'] not in layouts:
                layouts.append(x['blob'])
            refs.append({'layout': layouts.index(x['blob']), 'releases': [t[3:].replace('_', '.') for t in x['tags']], 'unicode': x['unicode']})
        table[ident] = refs
    # Each name list and each record layout once.
    lists, records = [], []

    def li(names):
        k = json.dumps(names)
        if k not in lists:
            lists.append(k)
        return lists.index(k)

    def rec(r, name):
        fields = []
        keep = KEEP.get(name, ())
        for f in r['fields']:
            if f['name'] not in keep and not (name == 'Header' and f['name'].startswith('Num')):
                continue
            kind = 'set' if 'set' in f else 'enum' if 'enum' in f else ''
            fields.append([f['name'], f['off'], f['size'], kind, li(f[kind]) if kind else -1])
        k = json.dumps([li(r['strings']), li(r['ansi']), r['size'], fields])
        if k not in records:
            records.append(k)
        return records.index(k)

    compact = []
    for b in layouts:
        lay = json.loads(b)
        compact.append({k: (rec(v, k) if not k.startswith('_') else li(v)) for k, v in sorted(lay.items())})
    data = {'ids': table, 'layouts': compact, 'records': [json.loads(r) for r in records], 'lists': [json.loads(x) for x in lists]}
    if '--check' in sys.argv:
        for ident, refs in table.items():
            print(ident, [(r['layout'], r['releases']) for r in refs])
        return
    js = ['\'use strict\';',
          '// inno-layouts.js — generated by scripts/misc/gen_inno_layouts.py; do not edit.',
          '// The records of Inno Setup\'s setup data, laid out as Inno Setup\'s own',
          '// Shared.Struct.pas declares them in each release (Inno Setup, Copyright (C)',
          '// 1997-2026 Jordan Russell, portions by Martijn Laan; the Inno Setup License).',
          '// INNO_LAYOUTS.ids: setup data id → [{ layout, releases, unicode }] (more',
          '// than one: the id is ambiguous); .layouts[n]: record name → index in',
          '// .records (a name starting with _: an enumeration, index in .lists);',
          '// .records[k]: [strings, ansi strings (indexes in .lists: their names),',
          '// fixed size, [[field, offset, size, \'set\' | \'enum\' | \'\', names (index in',
          '// .lists) or -1]]].',
          'const INNO_LAYOUTS = Object.freeze(' + json.dumps(data, separators=(',', ':'), sort_keys=True) + ');',
          'if (typeof window !== \'undefined\') window.INNO_LAYOUTS = INNO_LAYOUTS;', '']
    open(os.path.join(os.path.dirname(__file__), '..', '..', 'src', 'renderers', 'inno-layouts.js'), 'w').write('\n'.join(js))


if __name__ == '__main__':
    main()
