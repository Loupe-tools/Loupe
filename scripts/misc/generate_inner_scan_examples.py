#!/usr/bin/env python3
# scripts/misc/generate_inner_scan_examples.py — inert samples for the
# contents scan: containers whose own analysis rates them lower than a file
# they carry, so the container's verdict comes from that file.
#
#   examples/pdf/attachment-dropper.pdf        a PDF with an attached .vbs
#   examples/office/packaged-docm.rtf          an RTF whose OLE Package holds
#                                              a macro document
#   examples/onenote/embedded-docm.one         a OneNote file with the same
#                                              document embedded
#   examples/windows-installers/custom-action.msi
#                                              an MSI whose Binary table holds
#                                              a batch script, and an embedded
#                                              cabinet (the installed program)
#   examples/java/bundled-script.jar           a JAR that ships a PowerShell
#                                              script beside its class
#   examples/macos-system/postinstall.pkg      a flat PKG whose postinstall
#                                              is an obfuscated shell script
#
# The carried files are copies of inert examples already in examples/
# (they only echo, and every host is .invalid or example.com), so a
# change to one of those shows up here when this is re-run. Output is
# deterministic (fixed zip dates, zlib level 9).
#
# Run from the repo root:
#     python scripts/misc/generate_inner_scan_examples.py
import io, pathlib, struct, sys, uuid, zipfile, zlib

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
EX = ROOT / 'examples'
sys.path.insert(0, str(HERE))
from generate_rtf_threat_example import ole1_embedded, hexdump  # noqa: E402
from generate_ole_embedding_examples import cfb_tree  # noqa: E402

VBS = (EX / 'windows-scripts' / 'example.vbs').read_bytes()
CMD = (EX / 'windows-scripts' / 'example.cmd').read_bytes()
PS1 = (EX / 'windows-scripts' / 'ps-obfuscation.ps1').read_bytes()
SH = (EX / 'encoded-payloads' / 'bash-obfuscation-suite.sh').read_bytes()
DOCM = (EX / 'office' / 'macro-dropper.docm').read_bytes()
CLASS = (EX / 'java' / 'Example.class').read_bytes()


def write(rel: str, data: bytes) -> None:
    out = EX / rel
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    sys.stdout.write(f'Wrote examples/{rel}  ({len(data)} bytes)\n')


# ── PDF with an attachment ──────────────────────────────────────────────────

def make_pdf() -> bytes:
    content = b'BT /F1 12 Tf 20 60 Td (Loupe sample - see the attachment) Tj ET'
    objs = {
        1: b'<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles 6 0 R >> >>',
        2: b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        3: (b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 120] /Contents 4 0 R '
            b'/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> >>'),
        4: b'<< /Length %d >>\nstream\n' % len(content) + content + b'\nendstream',
        5: b'<< /Type /EmbeddedFile /Length %d >>\nstream\n' % len(VBS) + VBS + b'\nendstream',
        6: b'<< /Names [(invoice.vbs) 7 0 R] >>',
        7: b'<< /Type /Filespec /F (invoice.vbs) /UF (invoice.vbs) /EF << /F 5 0 R >> >>',
    }
    out = bytearray(b'%PDF-1.7\n%\xe2\xe3\xcf\xd3\n')
    offsets = {}
    for num, body in objs.items():
        offsets[num] = len(out)
        out += b'%d 0 obj\n' % num + body + b'\nendobj\n'
    xref = len(out)
    out += b'xref\n0 %d\n0000000000 65535 f \n' % (len(objs) + 1)
    for num in sorted(objs):
        out += b'%010d 00000 n \n' % offsets[num]
    out += b'trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n' % (len(objs) + 1, xref)
    return bytes(out)


# ── RTF with a packaged document ────────────────────────────────────────────

def make_rtf() -> bytes:
    name = b'invoice.docm'
    tmp = b'C:\\Users\\Public\\AppData\\Local\\Temp\\invoice.docm\0'
    native = (struct.pack('<H', 2) + name + b'\0' + b'C:\\Users\\Public\\Documents\\invoice.docm\0'
              + struct.pack('<II', 0x00030000, len(tmp)) + tmp + struct.pack('<I', len(DOCM)) + DOCM)
    obj = ('{\\object\\objemb{\\*\\objclass Package}\\objw1440\\objh480'
           '{\\*\\objdata ' + hexdump(ole1_embedded('Package', native)) + '}}')
    rtf = ('{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Calibri;}}\r\n'
           '{\\info{\\title Invoice 2024-0207}{\\author Accounts Payable}}\r\n'
           '\\pard\\f0\\fs22 The invoice is attached below.\\par\r\n'
           + obj + '\\par\r\n}\r\n')
    return rtf.encode('latin-1')


# ── OneNote with an embedded document ───────────────────────────────────────

ONE_MAGIC = bytes([0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D,
                   0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3])
FDS_HEADER = bytes([0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45,
                    0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC])
FDS_FOOTER = bytes([0x22, 0xA7, 0xFB, 0x71, 0x79, 0x0F, 0x0B, 0x4A,
                    0xBB, 0x13, 0x89, 0x92, 0x56, 0x42, 0x6B, 0x24])


def make_one() -> bytes:
    # The file name sits before the object, in UTF-16LE, as OneNote
    # stores it in the surrounding property set.
    prelude = b'\x00' * 32 + 'invoice.docm'.encode('utf-16-le') + b'\x00' * 16
    pad = (-len(DOCM)) & 7
    fds = (FDS_HEADER + struct.pack('<Q', len(DOCM)) + struct.pack('<I', 0) + struct.pack('<Q', 0)
           + DOCM + b'\x00' * pad + FDS_FOOTER)
    return ONE_MAGIC + prelude + fds


# ── MSI with a Binary-table script and an embedded cabinet ──────────────────

MSI_CLSID = '000C1084-0000-0000-C000-000000000046'


def msi_name(name: str, table: bool = False) -> str:
    """Windows Installer stream-name packing: two characters per code unit
    (first in the low six bits), U+4840 in front of a table name."""
    digits = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._'
    out = '\u4840' if table else ''
    i = 0
    while i < len(name):
        a = digits.index(name[i])
        if i + 1 < len(name):
            out += chr(0x3800 + a + (digits.index(name[i + 1]) << 6))
            i += 2
        else:
            out += chr(0x4800 + a)
            i += 1
    return out


def make_msi() -> bytes:
    # A cabinet header only: the scan lists it as the installed program
    # and does not read it.
    cab = b'MSCF' + b'\0' * 4 + struct.pack('<I', 64) + b'\0' * 52
    return cfb_tree([
        (msi_name('Binary', True), b'\0' * 16),
        (msi_name('Binary.Setup'), CMD),
        (msi_name('product.cab'), cab),
    ], MSI_CLSID)


# ── JAR with a bundled script ───────────────────────────────────────────────

def zip_bytes(files) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        for name, data in files:
            info = zipfile.ZipInfo(name, date_time=(2024, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data, compresslevel=9)
    return buf.getvalue()


def make_jar() -> bytes:
    manifest = b'Manifest-Version: 1.0\r\nCreated-By: Loupe sample\r\n\r\n'
    return zip_bytes([('META-INF/MANIFEST.MF', manifest), ('com/example/Example.class', CLASS),
                      ('scripts/install.ps1', PS1)])


# ── Flat PKG (xar) with a postinstall script ────────────────────────────────

def make_pkg() -> bytes:
    dist = (b'<?xml version="1.0" encoding="utf-8"?>\n'
            b'<installer-gui-script minSpecVersion="2">\n'
            b'  <title>Loupe sample</title>\n'
            b'  <pkg-ref id="com.example.loupe-sample" version="1.0">#app.pkg</pkg-ref>\n'
            b'</installer-gui-script>\n')
    members = [('Distribution', zlib.compress(dist, 9), len(dist)),
               ('postinstall', zlib.compress(SH, 9), len(SH))]
    heap, entries, fid = b'', [], 1
    for name, packed, size in members:
        entries.append((fid, name, len(heap), len(packed), size))
        heap += packed
        fid += 1

    def file_xml(fid, name, off, length, size):
        return (f'<file id="{fid}"><data><length>{length}</length><offset>{off}</offset>'
                f'<size>{size}</size><encoding style="application/x-gzip"/></data>'
                f'<type>file</type><name>{name}</name></file>')
    dist_e, post_e = entries
    toc = ('<?xml version="1.0" encoding="UTF-8"?>\n<xar><toc>'
           '<creation-time>2024-01-01T00:00:00</creation-time>'
           + file_xml(*dist_e)
           + '<file id="9"><type>directory</type><name>Scripts</name>'
           + file_xml(*post_e)
           + '</file></toc></xar>\n').encode()
    toc_z = zlib.compress(toc, 9)
    header = b'xar!' + struct.pack('>HHQQI', 28, 1, len(toc_z), len(toc), 0)
    return header + toc_z + heap


def main() -> None:
    write('pdf/attachment-dropper.pdf', make_pdf())
    write('office/packaged-docm.rtf', make_rtf())
    write('onenote/embedded-docm.one', make_one())
    write('windows-installers/custom-action.msi', make_msi())
    write('java/bundled-script.jar', make_jar())
    write('macos-system/postinstall.pkg', make_pkg())


if __name__ == '__main__':
    main()
