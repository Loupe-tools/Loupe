#!/usr/bin/env python3
"""codec_oracle.py FILE... > streams.jsonl

The oracle for `codec_check.js`: every LZMA, LZMA2, xz and bzip2 stream
found in the given files, with what Python's `lzma` (liblzma) or `bz2`
(libbzip2) decodes it to.

Found in each file:
  - .lzma ("alone"), .xz and .bz2 streams at offset 0 (`kind: alone`,
    `xz`, `bz2`); a .bz2 is decoded stream after stream as the bzip2 tool
    does (`bz2_tool`): bytes after a stream that are not a stream's magic
    are trailing data, a magic cut short is a stream cut short;
  - ZIP entries of method 14 (LZMA), 95 (xz) and 12 (bzip2) (`zip-lzma`,
    `zip-xz`, `zip-bzip2`);
  - every 7-Zip archive (signature with a valid start-header CRC, at any
    offset: SFX stubs and installers carry them after a stub). For each,
    the folder of an encoded header (`role: header`) and, with
    `--folders`, every folder of the archive (`role: main`), with the
    coders, bind pairs, packed streams (absolute offsets), unpack sizes and
    the CRCs the archive gives. Each LZMA / LZMA2 / BZip2 coder whose
    input is a packed stream is also a `7z-coder` row of its own.

`expect` is `{size, sha256}` of what liblzma decodes (raw LZMA1 / LZMA2
with Python's filters for a linear chain), or absent when Python cannot
decode the chain (BCJ2, ARM64, RISC-V, Deflate, ...): `codec_check.js`
then checks the archive's own CRCs. Read-only; benign files only.
"""
import bz2
import hashlib
import json
import lzma
import struct
import sys
import zlib

FOLDERS = '--folders' in sys.argv
FILES = [a for a in sys.argv[1:] if not a.startswith('--')]

PY_FILTERS = {
    '03030103': lzma.FILTER_X86, '04': lzma.FILTER_X86,
    '03030205': lzma.FILTER_POWERPC, '05': lzma.FILTER_POWERPC,
    '03030401': lzma.FILTER_IA64, '06': lzma.FILTER_IA64,
    '03030501': lzma.FILTER_ARM, '07': lzma.FILTER_ARM,
    '03030701': lzma.FILTER_ARMTHUMB, '08': lzma.FILTER_ARMTHUMB,
    '03030805': lzma.FILTER_SPARC, '09': lzma.FILTER_SPARC,
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def emit(row):
    print(json.dumps(row, sort_keys=True))


def lzma1_filter(props):
    d = props[0]
    return {'id': lzma.FILTER_LZMA1, 'lc': d % 9, 'lp': (d // 9) % 5, 'pb': d // 45,
            'dict_size': max(4096, struct.unpack_from('<I', props, 1)[0])}


def lzma2_dict(p):
    if p >= 40:
        return 0xFFFFFFFF
    return (2 | (p & 1)) << (p // 2 + 11)


def bz2_tool(b):
    """A .bz2 decoded as the bzip2 tool decodes it: stream after stream;
    after a stream, bytes that are not 'BZh1'..'BZh9' are trailing data
    (ignored), and the start of a magic cut short is an error. Returns
    (output, trailing); raises on a stream that does not decode."""
    out = bytearray()
    pos = 0
    while True:
        d = bz2.BZ2Decompressor()
        out += d.decompress(b[pos:])
        if not d.eof:
            raise ValueError('Compressed data ended before the end-of-stream marker was reached')
        rest = d.unused_data
        pos = len(b) - len(rest)
        if not rest:
            return bytes(out), 0
        if len(rest) >= 4 and rest[:3] == b'BZh' and 0x31 <= rest[3] <= 0x39:
            continue
        if len(rest) < 4 and b'BZh'.startswith(rest):
            raise ValueError('a stream header is cut short')
        return bytes(out), len(rest)


def raw_decode(filters, data, size):
    d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filters)
    out = d.decompress(data, size)
    if len(out) != size:
        raise ValueError('liblzma gave %d of %d bytes' % (len(out), size))
    return out


class R:
    def __init__(s, b):
        s.b = b
        s.p = 0

    def byte(s):
        if s.p >= len(s.b):
            raise ValueError('header ends early')
        v = s.b[s.p]
        s.p += 1
        return v

    def take(s, n):
        if s.p + n > len(s.b):
            raise ValueError('header ends early')
        v = s.b[s.p:s.p + n]
        s.p += n
        return v

    def num(s):
        f = s.byte()
        m = 0x80
        v = 0
        for i in range(8):
            if not f & m:
                return v | ((f & (m - 1)) << (8 * i))
            v |= s.byte() << (8 * i)
            m >>= 1
        return v


def digests(r, n):
    alld = r.byte()
    if alld:
        defined = [True] * n
    else:
        defined = []
        mask = 0
        cur = 0
        for _ in range(n):
            if mask == 0:
                cur = r.byte()
                mask = 0x80
            defined.append(bool(cur & mask))
            mask >>= 1
    return [struct.unpack('<I', r.take(4))[0] if d else None for d in defined]


def read_folder(r):
    coders = []
    nin = nout = 0
    for _ in range(r.num()):
        fl = r.byte()
        cid = r.take(fl & 0xF).hex()
        ni = no = 1
        if fl & 0x10:
            ni = r.num()
            no = r.num()
        props = r.take(r.num()).hex() if fl & 0x20 else ''
        coders.append({'id': cid, 'props': props, 'nIn': ni, 'nOut': no})
        nin += ni
        nout += no
    binds = [[r.num(), r.num()] for _ in range(nout - 1)]
    npacked = nin - len(binds)
    if npacked == 1:
        bound = {b[0] for b in binds}
        packed = [i for i in range(nin) if i not in bound][:1]
    else:
        packed = [r.num() for _ in range(npacked)]
    return {'coders': coders, 'bindPairs': binds, 'packed': packed, 'nOut': nout}


def streams_info(r):
    info = {'packPos': 0, 'packSizes': [], 'folders': [], 'subs': None}
    while True:
        t = r.byte()
        if t == 0:
            return info
        if t == 6:
            info['packPos'] = r.num()
            n = r.num()
            info['packSizes'] = [0] * n
            while True:
                tt = r.byte()
                if tt == 0:
                    break
                if tt == 9:
                    info['packSizes'] = [r.num() for _ in range(n)]
                elif tt == 10:
                    digests(r, n)
                else:
                    raise ValueError('pack info property %d' % tt)
        elif t == 7:
            if r.byte() != 0x0B:
                raise ValueError('no folder list')
            nf = r.num()
            if r.byte() != 0:
                raise ValueError('external folders')
            fs = [read_folder(r) for _ in range(nf)]
            if r.byte() != 0x0C:
                raise ValueError('no unpack sizes')
            for f in fs:
                f['unpackSizes'] = [r.num() for _ in range(f['nOut'])]
                f['crc'] = None
            tt = r.byte()
            if tt == 10:
                for f, c in zip(fs, digests(r, nf)):
                    f['crc'] = c
                tt = r.byte()
            if tt != 0:
                raise ValueError('coders info property %d' % tt)
            info['folders'] = fs
        elif t == 8:
            fs = info['folders']
            counts = [1] * len(fs)
            sizes = None
            crcs = None
            while True:
                tt = r.byte()
                if tt == 0:
                    break
                if tt == 13:
                    counts = [r.num() for _ in fs]
                elif tt == 9:
                    sizes = []
                    for f, c in zip(fs, counts):
                        if c == 0:
                            continue
                        got = [r.num() for _ in range(c - 1)]
                        sizes.append(got + [main_size(f) - sum(got)])
                elif tt == 10:
                    unknown = sum(c for f, c in zip(fs, counts) if not (c == 1 and f['crc'] is not None))
                    crcs = digests(r, unknown)
                else:
                    raise ValueError('substreams property %d' % tt)
            if sizes is None:
                sizes = [[main_size(f)] for f, c in zip(fs, counts) if c]
            it = iter(crcs or [])
            subs = []
            si = iter(sizes)
            for f, c in zip(fs, counts):
                if c == 0:
                    subs.append([])
                    continue
                sz = next(si)
                if c == 1 and f['crc'] is not None:
                    subs.append([[sz[0], f['crc']]])
                else:
                    subs.append([[s, next(it, None)] for s in sz])
            info['subs'] = subs
        else:
            raise ValueError('streams info property %d' % t)


def main_out(f):
    bound = {b[1] for b in f['bindPairs']}
    return [i for i in range(f['nOut']) if i not in bound][0]


def main_size(f):
    return f['unpackSizes'][main_out(f)]


def linear_chain(f):
    """The coders from the main output down to the packed stream, or None."""
    if any(c['nIn'] != 1 or c['nOut'] != 1 for c in f['coders']):
        return None
    order = []
    ci = main_out(f)
    seen = set()
    while True:
        if ci in seen:
            return None
        seen.add(ci)
        order.append(ci)
        nxt = [b[1] for b in f['bindPairs'] if b[0] == ci]
        if not nxt:
            break
        ci = nxt[0]
    return order


def out_size(f, ci):
    return f['unpackSizes'][sum(x['nOut'] for x in f['coders'][:ci])]


def py_stage(c):
    """The liblzma filter for one coder, or None when Python has none."""
    p = bytes.fromhex(c['props'])
    if c['id'] == '030101':
        return lzma1_filter(p)
    if c['id'] == '21':
        return {'id': lzma.FILTER_LZMA2, 'dict_size': lzma2_dict(p[0])}
    if c['id'] == '03':
        return {'id': lzma.FILTER_DELTA, 'dist': p[0] + 1}
    if c['id'] in PY_FILTERS:
        flt = {'id': PY_FILTERS[c['id']]}
        if len(p) == 4:
            flt['start_offset'] = struct.unpack('<I', p)[0]
        return flt
    if c['id'] == '00':
        return {'id': 'copy'}
    if c['id'] == '040202':
        return {'id': 'bzip2'}
    return None


def py_chain(f, order):
    """Decodes a linear chain stage by stage, from the packed stream out.
    liblzma holds back a filter's last bytes until it sees the end of its
    input, and a raw LZMA1 stream without an end marker never ends; so a
    filter stage is run on the previous stage's output re-packed as LZMA2
    (which ends), giving the filter its whole input."""
    stages = [(py_stage(f['coders'][ci]), out_size(f, ci)) for ci in reversed(order)]
    if any(s is None for s, _ in stages):
        return None
    if not stages or stages[0][0]['id'] not in (lzma.FILTER_LZMA1, lzma.FILTER_LZMA2, 'bzip2'):
        return None

    def run(data):
        for flt, size in stages:
            if flt['id'] == 'copy':
                data = data[:size]
            elif flt['id'] == 'bzip2':
                data = bz2_tool(data)[0]
                if len(data) != size:
                    raise ValueError('bzip2 gave %d of %d bytes' % (len(data), size))
            elif flt['id'] in (lzma.FILTER_LZMA1, lzma.FILTER_LZMA2):
                data = raw_decode([flt], data, size)
            else:
                l2 = [{'id': lzma.FILTER_LZMA2, 'preset': 0}]
                packed = lzma.compress(data, format=lzma.FORMAT_RAW, filters=l2)
                data = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[flt] + l2).decompress(packed)
                if len(data) != size:
                    raise ValueError('filter gave %d of %d bytes' % (len(data), size))
        return data
    return run


def folder_rows(b, base, si, role, name, archive_off):
    pack_at = base + 32 + si['packPos']
    offs = []
    for s in si['packSizes']:
        offs.append([pack_at, s])
        pack_at += s
    pi = 0
    for fi, f in enumerate(si['folders']):
        packs = offs[pi:pi + len(f['packed'])]
        pi += len(f['packed'])
        row = {'file': name, 'kind': '7z-folder', 'role': role, 'archive': archive_off, 'folder': fi,
               'coders': f['coders'], 'bindPairs': f['bindPairs'], 'packed': f['packed'], 'packs': packs,
               'unpackSizes': f['unpackSizes'], 'crc': f['crc'],
               'subs': (si['subs'][fi] if si.get('subs') else None)}
        size = main_size(f)
        order = linear_chain(f)
        run = py_chain(f, order) if order else None
        if run and len(packs) == 1 and packs[0][0] + packs[0][1] <= len(b) and size <= 256 * 1024 * 1024:
            try:
                out = run(b[packs[0][0]:packs[0][0] + packs[0][1]])
                row['expect'] = {'size': len(out), 'sha256': sha(out)}
            except Exception as e:  # noqa: BLE001 — the row says what liblzma said
                row['pyError'] = str(e)[:120]
        emit(row)
        # Each LZMA / LZMA2 coder fed straight by a packed stream, alone.
        nin_base = 0
        for ci, c in enumerate(f['coders']):
            if c['id'] in ('030101', '21', '040202') and c['nIn'] == 1 and nin_base in f['packed']:
                k = f['packed'].index(nin_base)
                off, ln = packs[k]
                out_index = sum(x['nOut'] for x in f['coders'][:ci])
                usize = f['unpackSizes'][out_index]
                p = bytes.fromhex(c['props'])
                cr = {'file': name, 'kind': '7z-coder', 'role': role, 'archive': archive_off, 'folder': fi,
                      'coder': ci, 'id': c['id'], 'props': c['props'], 'off': off, 'len': ln, 'outSize': usize}
                try:
                    if c['id'] == '040202':
                        out = bz2_tool(b[off:off + ln])[0]
                        cr['expect'] = {'size': len(out), 'sha256': sha(out)}
                        emit(cr)
                        nin_base += c['nIn']
                        continue
                    flt = [lzma1_filter(p)] if c['id'] == '030101' else [{'id': lzma.FILTER_LZMA2, 'dict_size': lzma2_dict(p[0])}]
                    if usize > 64 * 1024 * 1024:
                        cr['expect'] = stream_hash(flt, b[off:off + ln], usize)
                    else:
                        out = raw_decode(flt, b[off:off + ln], usize)
                        cr['expect'] = {'size': len(out), 'sha256': sha(out)}
                except Exception as e:  # noqa: BLE001
                    cr['pyError'] = str(e)[:120]
                emit(cr)
            nin_base += c['nIn']


def stream_hash(flt, data, size):
    d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=flt)
    h = hashlib.sha256()
    n = 0
    chunk = data
    while n < size:
        out = d.decompress(chunk, min(16 << 20, size - n))
        chunk = b''
        if not out:
            break
        h.update(out)
        n += len(out)
    if n != size:
        raise ValueError('liblzma gave %d of %d bytes' % (n, size))
    return {'size': n, 'sha256': h.hexdigest()}


def scan_7z(b, name):
    i = 0
    while True:
        i = b.find(b'7z\xbc\xaf\x27\x1c', i)
        if i < 0:
            return
        if i + 32 <= len(b) and zlib.crc32(b[i + 12:i + 32]) == struct.unpack_from('<I', b, i + 8)[0]:
            nho, nhs = struct.unpack_from('<QQ', b, i + 12)
            h = i + 32 + nho
            row = {'file': name, 'kind': '7z-archive', 'archive': i, 'headerSize': nhs}
            try:
                if nhs == 0:
                    row['header'] = 'empty'
                elif h + nhs > len(b):
                    row['header'] = 'out of bounds'
                else:
                    r = R(b[h:h + nhs])
                    t = r.byte()
                    if t == 0x17:
                        row['header'] = 'encoded'
                        si = streams_info(r)
                        folder_rows(b, i, si, 'header', name, i)
                        f = si['folders'][0]
                        order = linear_chain(f)
                        run = py_chain(f, order) if order else None
                        if not run:
                            raise ValueError('header coders not decodable by Python')
                        off = i + 32 + si['packPos']
                        hdr = run(b[off:off + si['packSizes'][0]])
                        row['headerSha256'] = sha(hdr)
                        r = R(hdr)
                        t = r.byte()
                    else:
                        row['header'] = 'plain'
                    if t != 1:
                        raise ValueError('header marker %d' % t)
                    if FOLDERS:
                        tt = r.byte()
                        if tt == 2:
                            while r.byte() != 0:
                                r.take(r.num())
                            tt = r.byte()
                        if tt == 3:
                            streams_info(r)
                            tt = r.byte()
                        if tt == 4:
                            folder_rows(b, i, streams_info(r), 'main', name, i)
            except Exception as e:  # noqa: BLE001
                row['err'] = str(e)[:120]
            emit(row)
        i += 1


def scan_zip(b, name):
    import io
    import zipfile
    try:
        z = zipfile.ZipFile(io.BytesIO(b))
    except Exception:  # noqa: BLE001 — not a ZIP Python reads
        return
    for zi in z.infolist():
        if zi.compress_type not in (12, 14, 95):
            continue
        kind = {12: 'zip-bzip2', 14: 'zip-lzma', 95: 'zip-xz'}[zi.compress_type]
        row = {'file': name, 'kind': kind, 'entry': zi.filename[:80],
               'outSize': zi.file_size, 'flags': zi.flag_bits}
        try:
            lh = zi.header_offset
            if b[lh:lh + 4] != b'PK\x03\x04':
                raise ValueError('no local header')
            nlen, xlen = struct.unpack_from('<HH', b, lh + 26)
            off = lh + 30 + nlen + xlen
            row['off'] = off
            row['len'] = zi.compress_size
            data = b[off:off + zi.compress_size]
            if zi.compress_type == 14:
                psize = struct.unpack_from('<H', data, 2)[0]
                props = data[4:4 + psize]
                row['props'] = props.hex()
                row['off'] = off + 4 + psize
                row['len'] = zi.compress_size - 4 - psize
                out = raw_decode([lzma1_filter(props)], data[4 + psize:], zi.file_size)
            elif zi.compress_type == 12:
                out = bz2_tool(data)[0]
            else:
                out = lzma.decompress(data, format=lzma.FORMAT_XZ)
            row['expect'] = {'size': len(out), 'sha256': sha(out)}
        except Exception as e:  # noqa: BLE001
            row['pyError'] = str(e)[:120]
        emit(row)


def main():
    for f in FILES:
        b = open(f, 'rb').read()
        name = f
        if b[:6] == b'\xfd7zXZ\x00':
            row = {'file': name, 'kind': 'xz'}
            try:
                out = lzma.decompress(b, format=lzma.FORMAT_XZ)
                row['expect'] = {'size': len(out), 'sha256': sha(out)}
            except Exception as e:  # noqa: BLE001
                row['pyError'] = str(e)[:120]
            emit(row)
        elif len(b) >= 13 and b[0] < 225 and f.endswith(('.lzma', '.tlz')):
            row = {'file': name, 'kind': 'alone'}
            try:
                out = lzma.decompress(b, format=lzma.FORMAT_ALONE)
                row['expect'] = {'size': len(out), 'sha256': sha(out)}
            except Exception as e:  # noqa: BLE001
                row['pyError'] = str(e)[:120]
            emit(row)
        if len(b) >= 4 and b[:3] == b'BZh' and 0x31 <= b[3] <= 0x39:
            row = {'file': name, 'kind': 'bz2'}
            try:
                out, trailing = bz2_tool(b)
                row['expect'] = {'size': len(out), 'sha256': sha(out)}
                row['trailing'] = trailing
            except Exception as e:  # noqa: BLE001
                row['pyError'] = str(e)[:120]
            emit(row)
        if b[:4] == b'PK\x03\x04' or b'PK\x05\x06' in b[-70000:]:
            scan_zip(b, name)
        scan_7z(b, name)


if __name__ == '__main__':
    main()
