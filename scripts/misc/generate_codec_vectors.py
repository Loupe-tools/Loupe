#!/usr/bin/env python3
"""generate_codec_vectors.py — writes tests/fixtures/codecs/: small LZMA, LZMA2
and xz streams made with Python's lzma (liblzma) and, for ARM64 and
multi-block xz, the xz command (same library); bzip2 streams made with
Python's bz2 (libbzip2) and the bzip2 command; with the size and SHA-256
of what each decodes to in vectors.json. tests/unit/codecs.test.js and
codecs-bzip2.test.js check Loupe's codecs against them.

NSIS's bzip2 (no header, no CRCs) has no Python oracle: with MAKENSIS set
to a makensis binary (and NSISDIR to its data, when not installed), two
installers of known files are built (solid and not) and the data after
their first header is kept; the test checks the files come out of it.
Without MAKENSIS the NSIS rows already in vectors.json are kept.

Deterministic: the data comes from seeded generators; liblzma's output for
a given input and options does not change between runs of one version.
Re-run after changing the set:  python3 scripts/misc/generate_codec_vectors.py
"""
import bz2
import hashlib
import json
import lzma
import os
import random
import struct
import subprocess
import zlib

from codec_differential import bz_randomised, bz_rnums

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, 'tests', 'fixtures', 'codecs')
os.makedirs(OUT, exist_ok=True)
vectors = []


def sha(b):
    return hashlib.sha256(b).hexdigest()


def put(name, data, plain, **meta):
    with open(os.path.join(OUT, name), 'wb') as f:
        f.write(data)
    row = {'file': name, 'size': len(plain), 'sha256': sha(plain)}
    row.update(meta)
    vectors.append(row)


# ── Inputs ──────────────────────────────────────────────────────────────────
r = random.Random(7)
WORDS = ('the quick brown fox jumps over lazy dog archive stream window match literal '
         'decoder encoder range coder probability dictionary filter branch call jump').split()
text = ' '.join(r.choice(WORDS) for _ in range(9000)).encode()[:24 * 1024]
rand = bytes(r.randrange(256) for _ in range(5 * 1024))


def code_like(n, seed):
    """Bytes with the branch shapes every BCJ filter converts planted in."""
    g = random.Random(seed)
    # Mostly a few opcode-like bytes, so it compresses as code does.
    b = bytearray(g.choice((0x00, 0x8B, 0x89, 0x48, 0xFF, 0x0F, 0x83, 0xC3)) if g.random() < 0.8 else g.randrange(256)
                  for _ in range(n))
    for i in range(0, n - 16, 16):
        k = g.randrange(9)
        if k == 0:    # x86 CALL / JMP rel32 with a small offset
            b[i] = g.choice((0xE8, 0xE9)); b[i + 1] = g.randrange(256); b[i + 2] = g.randrange(256)
            b[i + 3] = 0; b[i + 4] = g.choice((0x00, 0xFF))
        elif k == 1:  # ARM BL (little-endian, condition AL)
            b[i + 3] = 0xEB
        elif k == 2:  # ARM-Thumb BL pair
            b[i + 1] = 0xF0 | g.randrange(8); b[i + 3] = 0xF8 | g.randrange(8)
        elif k == 3:  # PowerPC bl
            b[i] = 0x48 | g.randrange(4); b[i + 3] = (b[i + 3] & ~3) | 1
        elif k == 4:  # SPARC call
            b[i] = 0x40; b[i + 1] &= 0x3F
        elif k == 5:  # ARM64 BL
            b[i + 3] = 0x94 | g.randrange(4)
        elif k == 6:  # ARM64 ADRP with a small page offset
            v = 0x90000000 | (g.randrange(4) << 29) | (g.randrange(0x8000) << 5) | g.randrange(32)
            b[i:i + 4] = struct.pack('<I', v)
        elif k == 7:  # IA-64 bundle with branch slots
            b[i] = 0x10 | g.randrange(14)
    return bytes(b)


code = code_like(12 * 1024, 11)
big = b''.join(b'%06d ' % k + text[(k * 37) % 4000:(k * 37) % 4000 + 120] for k in range(24000))[:2600 * 1024]
samples = bytes((int(120 * (1 + ((k % 97) / 97.0))) + (k // 4) % 7) & 0xFF for k in range(16 * 1024))


def lzma1(lc, lp, pb, dict_size, preset=6):
    return {'id': lzma.FILTER_LZMA1, 'lc': lc, 'lp': lp, 'pb': pb, 'dict_size': dict_size, 'preset': preset}


def props(f):
    return bytes([(f['pb'] * 5 + f['lp']) * 9 + f['lc']]) + struct.pack('<I', f['dict_size'])


# ── .lzma (alone) ───────────────────────────────────────────────────────────
put('alone-text.lzma', lzma.compress(text, format=lzma.FORMAT_ALONE), text, kind='alone')
f = lzma1(3, 0, 2, 1 << 16)
rawstream = lzma.compress(text, format=lzma.FORMAT_RAW, filters=[f])
put('alone-known-size.lzma', props(f) + struct.pack('<Q', len(text)) + rawstream, text, kind='alone',
    note='declared size, end marker after it')

# ── Raw LZMA (7z / ZIP coder): the lc / lp / pb space ───────────────────────
mix = text[:6000] + code[:4000] + text[6000:9000]
for lc, lp, pb, d in ((3, 0, 2, 1 << 20), (0, 2, 0, 4096), (4, 0, 4, 1 << 16), (0, 4, 4, 1 << 16), (1, 3, 1, 1 << 18)):
    f = lzma1(lc, lp, pb, d)
    put('raw-lc%dlp%dpb%d.lzma1' % (lc, lp, pb), lzma.compress(mix, format=lzma.FORMAT_RAW, filters=[f]), mix,
        kind='lzma1', props=props(f).hex(), note='ends with an end marker')

# ── Raw LZMA2: LZMA chunks, stored chunks, the 2 MiB chunk limit ────────────
l2 = text[:8000] + rand + big + rand[:3000]
put('raw-multichunk.lzma2', lzma.compress(l2, format=lzma.FORMAT_RAW, filters=[{'id': lzma.FILTER_LZMA2, 'preset': 6}]),
    l2, kind='lzma2', dictSize=8 << 20)

# ── .xz: checks, filters, blocks, concatenation ─────────────────────────────
for name, check in (('none', lzma.CHECK_NONE), ('crc32', lzma.CHECK_CRC32), ('crc64', lzma.CHECK_CRC64), ('sha256', lzma.CHECK_SHA256)):
    put('xz-check-%s.xz' % name, lzma.compress(text, format=lzma.FORMAT_XZ, check=check), text, kind='xz')
for name, fid in (('x86', lzma.FILTER_X86), ('powerpc', lzma.FILTER_POWERPC), ('ia64', lzma.FILTER_IA64),
                  ('arm', lzma.FILTER_ARM), ('armthumb', lzma.FILTER_ARMTHUMB), ('sparc', lzma.FILTER_SPARC)):
    put('xz-%s.xz' % name, lzma.compress(code, format=lzma.FORMAT_XZ, filters=[{'id': fid}, {'id': lzma.FILTER_LZMA2, 'preset': 6}]),
        code, kind='xz')
put('xz-x86-start.xz', lzma.compress(code, format=lzma.FORMAT_XZ,
    filters=[{'id': lzma.FILTER_X86, 'start_offset': 0x1000}, {'id': lzma.FILTER_LZMA2}]), code, kind='xz')
put('xz-delta4.xz', lzma.compress(samples, format=lzma.FORMAT_XZ,
    filters=[{'id': lzma.FILTER_DELTA, 'dist': 4}, {'id': lzma.FILTER_LZMA2}]), samples, kind='xz')
arm64 = subprocess.run(['xz', '--format=xz', '--arm64', '--lzma2=preset=6', '-c'], input=code, capture_output=True, check=True).stdout
put('xz-arm64.xz', arm64, code, kind='xz', note='xz --arm64')
blocks = subprocess.run(['xz', '--format=xz', '--block-size=4KiB', '-c'], input=text, capture_output=True, check=True).stdout
put('xz-blocks.xz', blocks, text, kind='xz', note='xz --block-size=4KiB')
concat = lzma.compress(text[:3000], format=lzma.FORMAT_XZ) + b'\0' * 4 + lzma.compress(code[:2000], format=lzma.FORMAT_XZ, check=lzma.CHECK_SHA256)
put('xz-concat.xz', concat, text[:3000] + code[:2000], kind='xz', note='two streams, four bytes of padding')

# ── 7z encoded headers: an inner header, compressed four ways ───────────────
names = ['readme.txt', 'bin/tool.exe', 'docs/notes.md']
nm = b'\0' + b''.join(n.encode('utf-16-le') + b'\0\0' for n in names)
inner = bytes([0x01, 0x05, len(names), 0x0E, 1, 0xE0, 0x11, len(nm)]) + nm + bytes([0x00, 0x00])
with open(os.path.join(OUT, '7z-inner-header.bin'), 'wb') as fh:
    fh.write(inner)
f = lzma1(3, 0, 2, 1 << 16)
put('7z-hdr.lzma1', lzma.compress(inner, format=lzma.FORMAT_RAW, filters=[f]), inner, kind='7z-header',
    coders=[{'id': '030101', 'props': props(f).hex()}])
put('7z-hdr.lzma2', lzma.compress(inner, format=lzma.FORMAT_RAW, filters=[{'id': lzma.FILTER_LZMA2, 'dict_size': 1 << 16}]),
    inner, kind='7z-header', coders=[{'id': '21', 'props': '10'}])
put('7z-hdr-bcj.lzma2', lzma.compress(inner, format=lzma.FORMAT_RAW, filters=[{'id': lzma.FILTER_X86}, {'id': lzma.FILTER_LZMA2, 'dict_size': 1 << 16}]),
    inner, kind='7z-header', coders=[{'id': '03030103', 'props': ''}, {'id': '21', 'props': '10'}])
put('7z-hdr-delta.lzma1', lzma.compress(inner, format=lzma.FORMAT_RAW, filters=[{'id': lzma.FILTER_DELTA, 'dist': 2}, f]),
    inner, kind='7z-header', coders=[{'id': '03', 'props': '01'}, {'id': '030101', 'props': props(f).hex()}])

# ── bzip2: Python's bz2 (libbzip2) and the bzip2 command ───────────────────
def bz_runs():
    """Runs at the lengths bzip2's first stage treats differently: 1-3, 4,
    5, 255, 256, 259, 260 and long ones, of a few byte values."""
    g = random.Random(13)
    out = bytearray()
    for n in (1, 2, 3, 4, 5, 255, 256, 259, 260, 1000, 4, 4, 3, 251, 252):
        out += bytes([0x41 + len(out) % 3]) * n
    while len(out) < 20000:
        out += bytes([g.choice(b'ABC')]) * g.choice((1, 3, 4, 5, 8, 254, 255, 256, 600))
    return bytes(out)


bzbig = big[:330 * 1024]
put('bz2-level9-text.bz2', bz2.compress(text, 9), text, kind='bz2')
put('bz2-level1-blocks.bz2', bz2.compress(bzbig, 1), bzbig, kind='bz2', note='level 1: four blocks')
runs = bz_runs()
put('bz2-runs.bz2', bz2.compress(runs, 9), runs, kind='bz2')
put('bz2-noise.bz2', bz2.compress(rand, 9), rand, kind='bz2', note='every byte value')
put('bz2-empty.bz2', bz2.compress(b''), b'', kind='bz2')
put('bz2-concat.bz2', bz2.compress(text[:3000], 1) + bz2.compress(code[:2000], 9), text[:3000] + code[:2000],
    kind='bz2', note='two streams, levels 1 and 9')
put('bz2-trailing.bz2', bz2.compress(text[:2000]) + b'not bzip2\0', text[:2000], kind='bz2', trailing=10,
    note='ten bytes after the stream that are not one')
# Randomised blocks (bzip2 0.9.0's form): libbzip2's stream with the flag
# set and the CRCs made to match (bz_randomised, codec_differential.py; the
# table is read from libbzip2). Two streams, so the flips start over.
rn = bz_randomised(runs[:4000] + text[:8000], 9, bz_rnums())
rn2 = bz_randomised(rand, 1, bz_rnums())
put('bz2-randomised.bz2', rn[0] + rn2[0], rn[1] + rn2[1], kind='bz2',
    note='two streams of one randomised block each, levels 9 and 1')
tool = subprocess.run(['bzip2', '-c', '-3'], input=code, capture_output=True, check=True).stdout
put('bz2-tool.bz2', tool, code, kind='bz2', note='bzip2 -3')
put('7z-hdr.bzip2', bz2.compress(inner), inner, kind='7z-header', coders=[{'id': '040202', 'props': ''}])
# BCJ applied by liblzma's encoder, its LZMA2 stage then undone: the BCJ output, coded by bzip2.
bcj = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[{'id': lzma.FILTER_LZMA2}]).decompress(
    lzma.compress(inner, format=lzma.FORMAT_RAW, filters=[{'id': lzma.FILTER_X86}, {'id': lzma.FILTER_LZMA2}]))
put('7z-hdr-bcj.bzip2', bz2.compress(bcj), inner, kind='7z-header', coders=[{'id': '03030103', 'props': ''}, {'id': '040202', 'props': ''}])


def nsis_rows():
    """Two NSIS installers of known files, with bzip2 (solid and not): the
    data after the first header, and what the files are."""
    import shutil
    import tempfile
    mk = os.environ.get('MAKENSIS')
    if not mk:
        old = os.path.join(OUT, 'vectors.json')
        return [v for v in json.load(open(old)) if v.get('kind', '').startswith('nsis')] if os.path.exists(old) else []
    files = {'payload.txt': text[:3000], 'data.bin': rand[:1500]}
    rows = []
    with tempfile.TemporaryDirectory(dir=os.path.expanduser('~')) as d:
        for name, b in files.items():
            open(os.path.join(d, name), 'wb').write(b)
        for solid in (True, False):
            nsi = os.path.join(d, 't.nsi')
            open(nsi, 'w').write('SetCompressor %sbzip2\nOutFile "t.exe"\nInstallDir "$TEMP\\t"\nSection\nSetOutPath $INSTDIR\n'
                                 'File payload.txt\nFile data.bin\nSectionEnd\n' % ('/SOLID ' if solid else ''))
            subprocess.run([mk, '-V1', nsi], check=True, cwd=d, capture_output=True)
            exe = open(os.path.join(d, 't.exe'), 'rb').read()
            fh = exe.find(b'NullsoftInst') - 8
            header_len = struct.unpack_from('<I', exe, fh + 20)[0]
            data = exe[fh + 28:]
            name = 'nsis-%s.bzip2' % ('solid' if solid else 'blocks')
            with open(os.path.join(OUT, name), 'wb') as out:
                out.write(data)
            rows.append({'file': name, 'kind': 'nsis-solid' if solid else 'nsis-blocks', 'headerSize': header_len,
                         'files': [{'size': len(b), 'sha256': sha(b)} for b in files.values()],
                         'note': 'makensis %s, bzip2%s: the data after the first header' % (
                             subprocess.run([mk, '-VERSION'], capture_output=True, text=True).stdout.strip(), ' /SOLID' if solid else '')})
    return rows


vectors.extend(nsis_rows())

# ── A compression bomb: 1 GiB of zeros in 339 bytes (LZMA of LZMA) ──────────
bf = {'id': lzma.FILTER_LZMA1, 'dict_size': 1 << 20, 'lc': 0, 'lp': 0, 'pb': 0, 'nice_len': 273}
stage1 = lzma.compress(bytes(1 << 30), format=lzma.FORMAT_RAW, filters=[bf])
stage2 = lzma.compress(stage1, format=lzma.FORMAT_RAW, filters=[bf])
with open(os.path.join(OUT, 'bomb-1gib.lzma1x2'), 'wb') as fh:
    fh.write(stage2)
vectors.append({'file': 'bomb-1gib.lzma1x2', 'kind': 'bomb', 'props': props(dict(bf, lc=0, lp=0, pb=0)).hex(),
                'stage1Size': len(stage1), 'stage1Sha256': sha(stage1), 'size': 1 << 30})

# ── BCJ2: no Python tool writes it; libarchive's test archive (BSD-2, see
#    README.md here) is checked in, and its folder checked by the CRC the
#    archive gives (codec_oracle.py reads the folder). ────────────────────────
BCJ2 = 'libarchive-7zip-bcj2-lzma1.7z'
rows = subprocess.run(['python3', os.path.join(ROOT, 'scripts', 'misc', 'codec_oracle.py'), '--folders', os.path.join(OUT, BCJ2)],
                      capture_output=True, check=True, text=True).stdout.splitlines()
folder = [json.loads(x) for x in rows if '"7z-folder"' in x][0]
vectors.append({'file': BCJ2, 'kind': '7z-folder', 'coders': folder['coders'], 'bindPairs': folder['bindPairs'],
                'packed': folder['packed'], 'packs': folder['packs'], 'unpackSizes': folder['unpackSizes'],
                'subs': folder['subs'], 'size': sum(x[0] for x in folder['subs'])})

with open(os.path.join(OUT, 'vectors.json'), 'w') as fh:
    json.dump(vectors, fh, indent=1, sort_keys=True)
    fh.write('\n')
print('%d vectors, %d bytes' % (len(vectors), sum(os.path.getsize(os.path.join(OUT, v['file'])) for v in vectors)))
