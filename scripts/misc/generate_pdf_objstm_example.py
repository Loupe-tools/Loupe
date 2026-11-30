#!/usr/bin/env python3
# scripts/misc/generate_pdf_objstm_example.py — inert sample for
# examples/pdf/objstm-javascript.pdf.
#
# A PDF 1.5 file whose catalog, page tree and /OpenAction JavaScript action
# live only inside a compressed object stream (/Type /ObjStm), with a
# cross-reference stream — the layout most current PDF producers write.
# None of /OpenAction, /JavaScript or /JS appears in the raw bytes, so
# this checks that Loupe decompresses object streams for its scans and
# YARA. The script asks to launch an attachment that doesn't exist.
#
# Run from the repo root:
#     python scripts/misc/generate_pdf_objstm_example.py
import pathlib, struct, sys, zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
OUT = ROOT / 'examples' / 'pdf' / 'objstm-javascript.pdf'

JS = (b'app.alert\\("Loupe sample: JavaScript stored in an object stream."\\); '
      b'this.exportDataObject\\({ cName: "invoice-details.txt", nLaunch: 2 }\\);')

PACKED = {
    1: b'<< /Type /Catalog /Pages 2 0 R /OpenAction 5 0 R >>',
    2: b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    3: b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 120] /Contents 4 0 R '
       b'/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> >>',
    5: b'<< /Type /Action /S /JavaScript /JS (' + JS + b') >>',
}
CONTENT = b'BT /F1 12 Tf 20 60 Td (Loupe sample - open the sidebar) Tj ET'


def main() -> None:
    # Object stream 6: "num offset" pairs, then the objects.
    bodies, header, off = b'', b'', 0
    for num, body in PACKED.items():
        header += b'%d %d ' % (num, off)
        bodies += body + b'\n'
        off += len(body) + 1
    objstm_data = zlib.compress(header + bodies)
    first = len(header)

    out = bytearray(b'%PDF-1.5\n%\xe2\xe3\xcf\xd3\n')
    offsets = {}
    offsets[4] = len(out)
    out += b'4 0 obj\n<< /Length %d >>\nstream\n' % len(CONTENT) + CONTENT + b'\nendstream\nendobj\n'
    offsets[6] = len(out)
    out += (b'6 0 obj\n<< /Type /ObjStm /N %d /First %d /Filter /FlateDecode /Length %d >>\nstream\n'
            % (len(PACKED), first, len(objstm_data))) + objstm_data + b'\nendstream\nendobj\n'

    # Cross-reference stream 7. /W [1 4 2]: type, field 2, field 3.
    offsets[7] = len(out)
    rows = [struct.pack('>BIH', 0, 0, 0xFFFF)]
    index_in_stm = {num: i for i, num in enumerate(PACKED)}
    for num in range(1, 8):
        if num in PACKED:
            rows.append(struct.pack('>BIH', 2, 6, index_in_stm[num]))
        else:
            rows.append(struct.pack('>BIH', 1, offsets[num], 0))
    xref = zlib.compress(b''.join(rows))
    out += (b'7 0 obj\n<< /Type /XRef /Size 8 /W [1 4 2] /Root 1 0 R /Filter /FlateDecode /Length %d >>\nstream\n'
            % len(xref)) + xref + b'\nendstream\nendobj\n'
    out += b'startxref\n%d\n%%%%EOF\n' % offsets[7]

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(bytes(out))
    sys.stdout.write(f'Wrote {OUT}  ({len(out)} bytes)\n')


if __name__ == '__main__':
    main()
