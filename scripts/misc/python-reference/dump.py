#!/usr/bin/env python3
"""dump.py <dir> [--xdis] — what CPython reads from every .pyc under <dir>.

Writes one JSON line per file: its path and, per code object in
depth-first order, the name, file, first line, names (co_names), string
constants, bytes constant sizes, imports (IMPORT_NAME operands, from dis)
and how many code objects it holds. Run it with the interpreter the
.pyc's were compiled by (it skips the others); with --xdis it reads them
with xdis instead (`pip install xdis`), for versions no longer installed
(Python 2.7, 3.4).
"""
import importlib.util
import json
import marshal
import os
import sys


def walk_consts(consts, strs, byts, kids):
    for x in consts:
        if type(x).__name__ == 'UnicodeForPython3':
            # xdis's Python 2 `unicode`: the UTF-8 it was read from.
            strs.append(x.value.decode('utf-8', 'replace'))
        elif isinstance(x, str):
            strs.append(x)
        elif isinstance(x, (bytes, bytearray)):
            byts.append(len(x))
        elif isinstance(x, (tuple, list, frozenset, set)):
            walk_consts(list(x), strs, byts, kids)
        elif isinstance(x, slice):
            walk_consts([x.start, x.stop, x.step], strs, byts, kids)
        elif hasattr(x, 'co_code'):
            kids.append(x)


def dump_code(co, imports_of, out, py2=False):
    strs, byts, kids = [], [], []
    walk_consts(co.co_consts, strs, byts, kids)
    if py2:
        # A Python 2 `str` constant is text in a byte string.
        strs += [b.decode('utf-8', 'replace') for b in [x for x in _py2_bytes(co.co_consts)]]
        byts = []
    name = co.co_name.decode('utf-8', 'replace') if isinstance(co.co_name, bytes) else co.co_name
    fn = co.co_filename.decode('utf-8', 'replace') if isinstance(co.co_filename, bytes) else co.co_filename
    names = [n.decode('utf-8', 'replace') if isinstance(n, bytes) else n for n in co.co_names]
    out.append({'name': name, 'file': fn, 'line': co.co_firstlineno, 'names': names,
                'strings': sorted(strs), 'bytes': sorted(byts), 'imports': sorted(set(i for i in imports_of(co) if i)), 'kids': len(kids)})
    for k in kids:
        dump_code(k, imports_of, out, py2)


def _py2_bytes(consts):
    for x in consts:
        if isinstance(x, (bytes, bytearray)):
            yield x
        elif isinstance(x, (tuple, list, frozenset, set)):
            yield from _py2_bytes(list(x))


def _xdis_imports(version):
    # IMPORT_NAME operands by xdis's opcode table for the version, walking
    # the bytecode (two-byte words from 3.6, one or three bytes before).
    from xdis.op_imports import get_opcode_module
    try:
        from xdis.version_info import PythonImplementation
        opc = get_opcode_module(tuple(version[:2]), PythonImplementation.CPython)
    except ImportError:
        opc = get_opcode_module(tuple(version[:2]))
    imp, ext, have = opc.opmap['IMPORT_NAME'], opc.opmap['EXTENDED_ARG'], opc.HAVE_ARGUMENT
    word = tuple(version[:2]) >= (3, 6)

    def walk(co):
        b = bytes(co.co_code) if not isinstance(co.co_code, str) else co.co_code.encode('latin-1')
        out, i, x = [], 0, 0
        names = [n.decode('utf-8', 'replace') if isinstance(n, bytes) else n for n in co.co_names]
        while i < len(b):
            op = b[i]
            if word:
                arg = b[i + 1] | x
                i += 2
            elif op >= have:
                arg = (b[i + 1] | (b[i + 2] << 8)) + x * 65536
                i += 3
            else:
                arg = 0
                i += 1
            if op == ext:
                x = arg << 8 if word else arg
                continue
            x = 0
            if op == imp and arg < len(names):
                out.append(names[arg])
        return out
    return walk


def main():
    root = sys.argv[1]
    use_xdis = '--xdis' in sys.argv
    mine = importlib.util.MAGIC_NUMBER
    if use_xdis:
        from xdis.load import load_module
        from xdis.op_imports import get_opcode_module  # noqa: F401
    import dis
    for dirpath, _dirs, files in sorted(os.walk(root)):
        for f in sorted(files):
            if not f.endswith('.pyc'):
                continue
            p = os.path.join(dirpath, f)
            rel = os.path.relpath(p, root)
            rec = {'path': rel}
            try:
                if use_xdis:
                    loaded = load_module(p)
                    version, co = loaded[0], loaded[3]
                    imports_of = _xdis_imports(version)
                    rec['version'] = '.'.join(map(str, version[:2]))
                    out = []
                    if isinstance(co, (list, tuple)):
                        for c in co:
                            dump_code(c, imports_of, out, version[0] == 2)
                    else:
                        dump_code(co, imports_of, out, version[0] == 2)
                    rec['codes'] = out
                else:
                    data = open(p, 'rb').read()
                    if data[:4] != mine:
                        continue
                    co = marshal.loads(data[16:])
                    imports_of = lambda c: [i.argval for i in dis.get_instructions(c) if i.opname == 'IMPORT_NAME']
                    out = []
                    for c in (co if isinstance(co, (list, tuple)) else [co]):
                        dump_code(c, imports_of, out)
                    rec['codes'] = out
                    rec['version'] = '%d.%d' % sys.version_info[:2]
            except Exception as e:  # noqa: BLE001 — a file the reference cannot read is a record too
                rec['error'] = '%s: %s' % (type(e).__name__, e)
            print(json.dumps(rec))


if __name__ == '__main__':
    main()
