#!/usr/bin/env python3
# scripts/misc/generate_jar_threat_example.py — inert sample for
# examples/java/stealer-loader.jar.
#
# A JAR shaped like a Java info-stealer / loader: one class whose constant
# pool names browser password stores, a Discord token store and a crypto
# wallet; one that points URLClassLoader at a second-stage JAR; one that
# runs a shell. The classes have no methods, so there is nothing to run —
# they only carry the constant-pool strings the Java rules read. Entries
# are deflated as in any real JAR.
#
# Run from the repo root:
#     python scripts/misc/generate_jar_threat_example.py
import io, pathlib, struct, sys, zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
OUT = ROOT / 'examples' / 'java' / 'stealer-loader.jar'


def class_file(name: str, strings) -> bytes:
    """Java 8 class file: constant pool of UTF-8 strings plus this/super."""
    pool = [b'\x01' + struct.pack('>H', len(s.encode())) + s.encode() for s in [name, 'java/lang/Object'] + list(strings)]
    this_idx, super_idx = len(pool) + 1, len(pool) + 2
    pool.append(b'\x07' + struct.pack('>H', 1))   # Class -> name
    pool.append(b'\x07' + struct.pack('>H', 2))   # Class -> java/lang/Object
    body = struct.pack('>IHHH', 0xCAFEBABE, 0, 52, len(pool) + 1) + b''.join(pool)
    body += struct.pack('>HHHHHHH', 0x0021, this_idx, super_idx, 0, 0, 0, 0)
    return body


CLASSES = {
    'com/example/sample/Collector.class': class_file('com/example/sample/Collector', [
        'Google/Chrome/User Data/Default/Login Data', 'Mozilla/Firefox/Profiles', 'logins.json', 'key4.db',
        'Local State', 'os_crypt', 'encrypted_key', 'discord/Local Storage/leveldb', 'wallet.dat',
        'user.home', 'user.name', 'os.name', 'java/net/HttpURLConnection', 'setDoOutput', 'POST',
    ]),
    'com/example/sample/Loader.class': class_file('com/example/sample/Loader', [
        'java/net/URLClassLoader', 'https://cdn.example.invalid/update/stage2.jar', 'loadClass', 'com.example.Stage2',
    ]),
    'com/example/sample/Shell.class': class_file('com/example/sample/Shell', [
        'java/lang/Runtime', 'getRuntime', 'exec', '/bin/sh -c', 'java/lang/ProcessBuilder',
    ]),
}
MANIFEST = b'Manifest-Version: 1.0\r\nMain-Class: com.example.sample.Loader\r\nCreated-By: Loupe sample (inert)\r\n\r\n'


def main() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as zf:
        for name, data in [('META-INF/MANIFEST.MF', MANIFEST)] + list(CLASSES.items()):
            zi = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, data)
    OUT.write_bytes(buf.getvalue())
    sys.stdout.write(f'Wrote {OUT}  ({len(buf.getvalue())} bytes)\n')


if __name__ == '__main__':
    main()
