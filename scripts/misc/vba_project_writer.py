"""Build a VBA project (vbaProject.bin) for test fixtures.

Writes a CFB (MS-CFB v3) file holding the storages and streams Office uses
for macros (MS-OVBA):

    PROJECT                 text project stream
    VBA/dir                 compressed module table
    VBA/_VBA_PROJECT        version header
    VBA/<module>            p-code bytes, then the compressed source

Module source is compressed with MS-OVBA's container format (greedy
matching, copy tokens as in §2.4.1.3). Each module's `pcode` bytes go
before its source; a stomped module has code in `pcode` and no code in
`source`.

Output is deterministic: no timestamps or random IDs.
"""
import struct

SECTOR = 512
FREE, END_OF_CHAIN, FAT_SECT, NO_STREAM = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFF


def _compress_chunk(chunk: bytes) -> bytes:
    body = bytearray()
    heads = {}                                  # 3-byte prefix -> positions
    i = 0
    while i < len(chunk):
        flag_at = len(body)
        body.append(0)
        for bit in range(8):
            if i >= len(chunk):
                break
            bit_count = 4
            while (1 << bit_count) < i:
                bit_count += 1
            max_len = (0xFFFF >> bit_count) + 3
            max_off = 1 << (16 - bit_count)
            best_len = best_off = 0
            for cand in reversed(heads.get(chunk[i:i + 3], [])):
                if i - cand > max_off:
                    break
                n = 0
                while n < max_len and i + n < len(chunk) and chunk[cand + n] == chunk[i + n]:
                    n += 1
                if n > best_len:
                    best_len, best_off = n, i - cand
            if best_len >= 3:
                token = ((best_off - 1) << (16 - bit_count)) | (best_len - 3)
                body += struct.pack('<H', token)
                body[flag_at] |= 1 << bit
                step = best_len
            else:
                body.append(chunk[i])
                step = 1
            for k in range(i, i + step):
                heads.setdefault(chunk[k:k + 3], []).append(k)
            i += step
    return bytes(body)


def compress(data: bytes) -> bytes:
    """MS-OVBA CompressedContainer."""
    out = bytearray(b'\x01')
    for off in range(0, len(data), 4096):
        part = data[off:off + 4096]
        body = _compress_chunk(part)
        if len(body) > 4096 - 2:
            # Doesn't fit: raw chunk. The format only allows that for a full
            # 4096 bytes; fixture text always compresses, so a short final
            # chunk never gets here.
            assert len(part) == 4096, 'incompressible final chunk'
            out += struct.pack('<H', 0x3FFF) + part
        else:
            out += struct.pack('<H', 0xB000 | (len(body) + 2 - 3)) + body
    return bytes(out)


def _rec(rid: int, data: bytes) -> bytes:
    return struct.pack('<HI', rid, len(data)) + data


def _dir_stream(project_name: str, modules, code_page: int = 1252) -> bytes:
    d = bytearray()
    d += _rec(0x0001, struct.pack('<I', 1))                 # PROJECTSYSKIND: win32
    d += _rec(0x0003, struct.pack('<H', code_page))         # PROJECTCODEPAGE
    d += _rec(0x0004, project_name.encode('latin-1'))       # PROJECTNAME
    d += _rec(0x000F, struct.pack('<H', len(modules)))      # PROJECTMODULES
    d += _rec(0x0013, struct.pack('<H', 0xFFFF))            # PROJECTCOOKIE
    for m in modules:
        name = m['name'].encode('latin-1')
        d += _rec(0x0019, name)                             # MODULENAME
        d += _rec(0x001A, name)                             # MODULESTREAMNAME
        d += _rec(0x0032, m['name'].encode('utf-16-le'))
        d += _rec(0x0031, struct.pack('<I', len(m['pcode']))) # MODULEOFFSET
        d += _rec(0x0021 if m.get('document') else 0x0022, b'')  # MODULETYPE
        d += _rec(0x002B, b'')                              # module terminator
    d += _rec(0x0010, b'')                                  # end of dir
    return compress(bytes(d))


def _cfb(entries) -> bytes:
    """entries: list of (name, type, data, child, rsib) — index 0 is the root.
    type 5 = root, 1 = storage, 2 = stream. Mini-stream cutoff is 0, so every
    stream uses regular sectors."""
    sectors, starts = [], []
    for _, typ, data, _, _ in entries:
        if typ != 2 or not data:
            starts.append(END_OF_CHAIN)
            continue
        starts.append(len(sectors))
        for o in range(0, len(data), SECTOR):
            sectors.append(data[o:o + SECTOR].ljust(SECTOR, b'\0'))
    dir_sectors = (len(entries) * 128 + SECTOR - 1) // SECTOR
    data_base = 1 + dir_sectors                     # sector 0 is the FAT
    if 1 + dir_sectors + len(sectors) > SECTOR // 4:
        raise ValueError('fixture too large for a one-sector FAT')
    fat = [FREE] * (SECTOR // 4)
    fat[0] = FAT_SECT
    for i in range(dir_sectors):
        fat[1 + i] = 2 + i if i + 1 < dir_sectors else END_OF_CHAIN
    for k, (_, typ, data, _, _) in enumerate(entries):
        if starts[k] == END_OF_CHAIN:
            continue
        n = (len(data) + SECTOR - 1) // SECTOR
        for j in range(n):
            fat[data_base + starts[k] + j] = data_base + starts[k] + j + 1 if j + 1 < n else END_OF_CHAIN
    header = bytearray(SECTOR)
    header[0:8] = b'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1'
    struct.pack_into('<HHHHH', header, 0x18, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into('<I', header, 0x2C, 1)                 # FAT sectors
    struct.pack_into('<I', header, 0x30, 1)                 # first dir sector
    struct.pack_into('<I', header, 0x38, 0)                 # mini-stream cutoff
    struct.pack_into('<I', header, 0x3C, END_OF_CHAIN)      # no mini FAT
    struct.pack_into('<I', header, 0x44, END_OF_CHAIN)      # no DIFAT
    for i in range(109):
        struct.pack_into('<I', header, 0x4C + i * 4, 0 if i == 0 else FREE)
    dirb = bytearray(dir_sectors * SECTOR)
    for k, (name, typ, data, child, rsib) in enumerate(entries):
        o = k * 128
        nm = (name + '\0').encode('utf-16-le')
        dirb[o:o + len(nm)] = nm
        struct.pack_into('<HBB', dirb, o + 64, len(nm), typ, 1)
        struct.pack_into('<III', dirb, o + 68, NO_STREAM, rsib, child)
        start = data_base + starts[k] if starts[k] != END_OF_CHAIN else END_OF_CHAIN
        struct.pack_into('<II', dirb, o + 116, start, len(data) if typ == 2 else 0)
    return bytes(header) + struct.pack('<%dI' % len(fat), *fat) + bytes(dirb) + b''.join(sectors)


def build(modules, project_name: str = 'Project') -> bytes:
    """modules: [{'name', 'source' (str), 'pcode' (bytes), 'document' (bool)}]."""
    project_text = 'ID="{00000000-0000-0000-0000-000000000000}"\r\n'
    for m in modules:
        project_text += ('Document=%s/&H00000000\r\n' % m['name']) if m.get('document') else ('Module=%s\r\n' % m['name'])
    project_text += 'Name="%s"\r\n' % project_name
    vba_streams = [('dir', _dir_stream(project_name, modules)),
                   ('_VBA_PROJECT', b'\xCC\x61\xFF\xFF\x00\x00\x00')]
    for m in modules:
        vba_streams.append((m['name'], m['pcode'] + compress(m['source'].encode('latin-1'))))
    # 0 Root → child 1 (VBA storage); VBA's right sibling is 2 (PROJECT);
    # VBA's children are 3.. chained through right siblings.
    entries = [('Root Entry', 5, b'', 1, NO_STREAM),
               ('VBA', 1, b'', 3, 2),
               ('PROJECT', 2, project_text.encode('latin-1'), NO_STREAM, NO_STREAM)]
    for i, (name, data) in enumerate(vba_streams):
        rsib = 3 + i + 1 if i + 1 < len(vba_streams) else NO_STREAM
        entries.append((name, 2, data, NO_STREAM, rsib))
    return _cfb(entries)


def pcode_with_strings(*strings: str) -> bytes:
    """Stand-in p-code: opaque bytes with the string literals real p-code
    keeps for the code it was compiled from."""
    out = bytearray(b'\x01\x16\x03\x00' + b'\xCC' * 60)
    for s in strings:
        out += struct.pack('<H', len(s)) + s.encode('latin-1') + b'\0\0'
    return bytes(out + b'\xCC' * 32)
