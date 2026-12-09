#!/usr/bin/env python3
"""Sound 7z archives written by 7-Zip itself, for the end-of-folder check.

At a folder's declared size Loupe asks each of its coders whether it is
done (src/renderers/sevenz-members.js `_atEnd`); an archive 7-Zip writes
must never be said not to be. These are 7-Zip's own archives of a few
lines of text written here and of one repo program
(examples/pe/tls-callback.exe), in every method and filter Loupe reads,
BCJ2 with empty sub-streams under each coder, and a solid folder with
empty first and last files:

  tests/fixtures/codecs/7z-end-methods.7z         one folder a method
  tests/fixtures/codecs/7z-end-bcj2-lzma.7z       BCJ2, its CALL and JUMP
                                                  streams empty LZMA streams
  tests/fixtures/codecs/7z-end-bcj2-lzma-eos.7z   the same with end markers
  tests/fixtures/codecs/7z-end-bcj2-mixed.7z      BCJ2 over LZMA2, BZip2, Deflate
  tests/fixtures/codecs/7z-end-mx9-program.7z     `-mx=9` on a program
                                                  (LZMA2, LZMA, BCJ2)

Needs 7-Zip's `7z` (written with 7-Zip 26.00, Linux x64):
  python3 scripts/misc/generate_7z_end_vectors.py [path/to/7z]
Times are left out and one thread used, so the same 7-Zip writes the same
bytes on every run. tests/unit/sevenz-sfx.test.js reads them.
"""
import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(REPO, 'tests', 'fixtures', 'codecs')
COMMON = ['-t7z', '-mhc=off', '-mtm=off', '-mtc=off', '-mta=off', '-mmt=1', '-bd', '-bso0', '-bsp0']
BCJ2 = ['-m0=BCJ2', '-mb0:1', '-mb0s1:2', '-mb0s2:3']
# One folder each, appended in turn: (file, methods).
METHODS = [
    ('Copy', ['-m0=Copy']), ('LZMA', ['-m0=LZMA']), ('LZMA_eos', ['-m0=LZMA:eos']),
    ('LZMA2', ['-m0=LZMA2']), ('BZip2', ['-m0=BZip2']), ('Deflate', ['-m0=Deflate']),
    ('PPMd', ['-m0=PPMd']), ('BCJ', ['-m0=BCJ', '-m1=LZMA']), ('ARM64', ['-m0=ARM64', '-m1=Copy']),
    ('Delta_4', ['-m0=Delta:4', '-m1=LZMA2']), ('SPARC', ['-m0=SPARC', '-m1=Deflate']),
    ('ARMT', ['-m0=ARMT', '-m1=BZip2']),
]


def main():
    z = sys.argv[1] if len(sys.argv) > 1 else (shutil.which('7z') or '7z')
    work = tempfile.mkdtemp(prefix='loupe-7z-end-')
    try:
        def put(name, data):
            p = os.path.join(work, name)
            with open(p, 'wb') as f:
                f.write(data)
            os.chmod(p, 0o600)   # 7-Zip records the mode: one fixed mode, the same bytes
            return name

        def seven(arc, names, args):
            subprocess.run([z, 'a'] + COMMON + args + [arc, '--'] + names, cwd=work, check=True)

        made = {}
        arc = os.path.join(work, 'methods.7z')
        for i, (tag, args) in enumerate(METHODS, 1):
            n = put('f%02d-%s.txt' % (i, tag), b'File %d, packed with %s by 7-Zip.\r\n' % (i, tag.encode()))
            seven(arc, [n], args + ['-ms=on'])
        names = [put('00-empty.txt', b''), put('s1.txt', b'first of two\r\n'),
                 put('s2.txt', b'second of two\r\n'), put('zz-empty.txt', b'')]
        seven(arc, names, ['-m0=LZMA', '-ms=on'])
        made['7z-end-methods.7z'] = arc

        text = put('a.txt', b'A text file with no call or jump opcode in it, for BCJ2.\r\n')
        for name, args in [
            ('7z-end-bcj2-lzma.7z', ['-m1=LZMA', '-m2=LZMA', '-m3=LZMA']),
            ('7z-end-bcj2-lzma-eos.7z', ['-m1=LZMA', '-m2=LZMA:eos', '-m3=LZMA:eos']),
            ('7z-end-bcj2-mixed.7z', ['-m1=LZMA2', '-m2=BZip2', '-m3=Deflate']),
        ]:
            seven(os.path.join(work, name), [text], BCJ2 + args)
            made[name] = os.path.join(work, name)

        with open(os.path.join(REPO, 'examples', 'pe', 'tls-callback.exe'), 'rb') as f:
            prog = put('tls-callback.exe', f.read())
        seven(os.path.join(work, 'mx9.7z'), [prog], ['-mx=9'])
        made['7z-end-mx9-program.7z'] = os.path.join(work, 'mx9.7z')

        for name, src in sorted(made.items()):
            subprocess.run([z, 't', '-bso0', '-bsp0', src], check=True)
            shutil.copyfile(src, os.path.join(OUT, name))
            print(name, os.path.getsize(src))
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    main()
