#!/usr/bin/env python3
# scripts/misc/generate_nested_attachment_example.py — inert sample for
# examples/email/invoice-zip-attachment.eml.
#
# A plain "overdue invoice" email whose only attachment is a ZIP holding a
# macro document and a text file. Nothing in the message itself is
# alarming: the payload is two levels down (email -> ZIP -> .docm), which
# is how such mail usually arrives. The document is
# examples/office/macro-dropper.docm (inert macros). Addresses are .example.
#
# The output is byte-for-byte reproducible: fixed ZIP timestamps, a fixed
# MIME boundary and fixed dates.
#
# Run from the repo root:
#     python scripts/misc/generate_nested_attachment_example.py
import base64
import io
import pathlib
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
DOC = ROOT / 'examples' / 'office' / 'macro-dropper.docm'
OUT = ROOT / 'examples' / 'email' / 'invoice-zip-attachment.eml'

STAMP = (2025, 3, 3, 9, 14, 0)
README = (
    'Northwind Supplies Ltd\r\n'
    'Invoice INV-2291 is enclosed as a Word document.\r\n'
    'Enable editing and content to view the invoice.\r\n'
)


def build_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        for name, data in (('INV-2291.docm', DOC.read_bytes()), ('README.txt', README.encode('ascii'))):
            info = zipfile.ZipInfo(name, date_time=STAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, data, compresslevel=9)
    return buf.getvalue()


def main() -> None:
    b64 = base64.b64encode(build_zip()).decode('ascii')
    wrapped = '\n'.join(b64[i:i + 76] for i in range(0, len(b64), 76))
    boundary = '=_loupe_example_boundary_2291'
    # LF line endings, like the other .eml examples: the repository
    # normalises text files to LF, and the file must survive that unchanged.
    eml = '\n'.join([
        'From: "Accounts Receivable" <accounts@northwind-supplies.example>',
        'To: ap@contoso.example',
        'Subject: Overdue invoice INV-2291',
        'Date: Mon, 03 Mar 2025 09:15:00 +0000',
        'Message-ID: <inv-2291@northwind-supplies.example>',
        'MIME-Version: 1.0',
        f'Content-Type: multipart/mixed; boundary="{boundary}"',
        '',
        f'--{boundary}',
        'Content-Type: text/plain; charset="utf-8"',
        'Content-Transfer-Encoding: 7bit',
        '',
        'Hello,',
        '',
        'Our records show invoice INV-2291 is 14 days overdue. A copy is attached.',
        'Please arrange payment this week to avoid a late fee.',
        '',
        'Regards,',
        'Accounts Receivable',
        'Northwind Supplies Ltd',
        '',
        f'--{boundary}',
        'Content-Type: application/zip; name="INV-2291.zip"',
        'Content-Disposition: attachment; filename="INV-2291.zip"',
        'Content-Transfer-Encoding: base64',
        '',
        wrapped,
        f'--{boundary}--',
        '',
    ])
    OUT.write_bytes(eml.encode('ascii'))
    print(f'wrote {OUT.relative_to(ROOT)} ({OUT.stat().st_size} bytes)')


if __name__ == '__main__':
    main()
