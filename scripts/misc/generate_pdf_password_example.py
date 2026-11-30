#!/usr/bin/env python3
# scripts/misc/generate_pdf_password_example.py — inert sample for
# examples/pdf/password-protected.pdf.
#
# A one-page PDF encrypted with the standard security handler (revision 2,
# 40-bit RC4) and a user password, so it cannot be opened without the
# password "invoice2024". Phishing mails use this to keep gateways from
# reading the PDF, and give the password in the message body.
#
# Run from the repo root:
#     python scripts/misc/generate_pdf_password_example.py
import hashlib, pathlib, struct, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
OUT = ROOT / 'examples' / 'pdf' / 'password-protected.pdf'
USER_PW, OWNER_PW = b'invoice2024', b'loupe-owner'
FILE_ID = bytes.fromhex('6c6f7570652d73616d706c652d706466')   # "loupe-sample-pdf"
PERMS = -4
PAD = bytes.fromhex('28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a')


def rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256)); j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF; s[i], s[j] = s[j], s[i]
    out, i, j = bytearray(), 0, 0
    for b in data:
        i = (i + 1) & 0xFF; j = (j + s[i]) & 0xFF; s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def pad(pw: bytes) -> bytes:
    return (pw + PAD)[:32]


def main() -> None:
    o_entry = rc4(hashlib.md5(pad(OWNER_PW)).digest()[:5], pad(USER_PW))                  # algorithm 3
    key = hashlib.md5(pad(USER_PW) + o_entry + struct.pack('<i', PERMS) + FILE_ID).digest()[:5]  # algorithm 2
    u_entry = rc4(key, PAD)                                                                # algorithm 4

    def obj_key(num: int) -> bytes:
        return hashlib.md5(key + struct.pack('<I', num)[:3] + b'\x00\x00').digest()[:10]

    content = rc4(obj_key(4), b'BT /F1 14 Tf 20 60 Td (Invoice - enter the password from the email) Tj ET')
    objs = {
        1: b'<< /Type /Catalog /Pages 2 0 R >>',
        2: b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        3: b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 360 120] /Contents 4 0 R '
           b'/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> >>',
        4: b'<< /Length %d >>\nstream\n' % len(content) + content + b'\nendstream',
        5: b'<< /Filter /Standard /V 1 /R 2 /O <' + o_entry.hex().encode() + b'> /U <' + u_entry.hex().encode()
           + b'> /P %d >>' % PERMS,
    }
    out = bytearray(b'%PDF-1.4\n%\xe2\xe3\xcf\xd3\n')
    offsets = {}
    for num, body in objs.items():
        offsets[num] = len(out)
        out += b'%d 0 obj\n' % num + body + b'\nendobj\n'
    xref = len(out)
    out += b'xref\n0 6\n0000000000 65535 f \n'
    for num in range(1, 6):
        out += b'%010d 00000 n \n' % offsets[num]
    out += (b'trailer\n<< /Size 6 /Root 1 0 R /Encrypt 5 0 R /ID [<' + FILE_ID.hex().encode() + b'> <'
            + FILE_ID.hex().encode() + b'>] >>\nstartxref\n%d\n%%%%EOF\n' % xref)
    OUT.write_bytes(bytes(out))
    sys.stdout.write(f'Wrote {OUT}  ({len(out)} bytes)\n')


if __name__ == '__main__':
    main()
