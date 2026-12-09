# Codec test vectors

Made by `scripts/misc/generate_codec_vectors.py` with Python's `lzma`
(liblzma) and the `xz` command, Python's `bz2` (libbzip2) and the `bzip2`
command; `vectors.json` gives the size and SHA-256 each decodes to.
`tests/unit/codecs.test.js`, `codecs-hostile.test.js` and
`codecs-bzip2.test.js` read them.

`bz2-randomised.bz2` is two of libbzip2's streams with the randomised flag
set on their one block and the CRCs made to match, so that they decode as
the blocks old versions of bzip2 randomised do (`bz_randomised` in
`codec_differential.py`; the table is read from libbzip2, and Python's
`bz2` checks the result).

`nsis-solid.bzip2` and `nsis-blocks.bzip2` are the data after the first
header of two NSIS installers built by makensis 3.10 with bzip2 (solid,
and one stream per item), from two files the script makes; the stub is not
kept. `vectors.json` gives the header's size and the files' SHA-256.

The `7z-bcj2-*.7z` archives hold BCJ2 streams written by 7-Zip 26.00
(Linux x64); `codecs-bzip2-hostile.test.js` reads them. The first three are
7-Zip's archives of one file dated 2020-01-01 (`touch -d`), made with
`7z a -t7z -mhc=off -ms=off -mtm=off -mtc=off -mta=off` and these methods:

- `7z-bcj2-e8x10.7z`: ten `0xE8` bytes, `-m0=BCJ2`.
- `7z-bcj2-bzip2-e8x24.7z`: 24 `0xE8` bytes, `-m0=BCJ2 -m1=BZip2 -mb0:1`
  (BCJ2's main input through BZip2).
- `7z-bcj2-x86-jcc-end.7z`: 255 bytes of x86-like code (12 times
  `55 89 E5`, a call, `90 90`, a jump, a `0F 84`; then `C3 0F 85`; the
  test builds the same bytes), `-m0=BCJ2`; its calls and jumps are
  converted and it ends in a Jcc.
- `7z-bcj2-mtimes.7z`: a file list (files `a`, `b`, `c`) whose times are an
  additional stream in a BCJ2 folder. The four BCJ2 streams are 7-Zip's
  own, from `-m0=BCJ2` on 24 `0xE8` bytes; the plain header around them
  was written by a script from one 7-Zip wrote for the three files (its
  `kMTime` made external, data index 0), as 7-Zip writes no BCJ2 file list.
  7-Zip 26 lists it with no error.

In each the data ends in a jump opcode, whose bit 7-Zip codes and reads.

The `7z-end-*.7z` archives are sound archives written by 7-Zip 26.00
(Linux x64) with `scripts/misc/generate_7z_end_vectors.py`, from a few
lines of text it writes and from `examples/pe/tls-callback.exe`:

- `7z-end-methods.7z`: one folder a method (Copy, LZMA, LZMA with an end
  marker, LZMA2, BZip2, Deflate, PPMd, and BCJ, ARM64, Delta, SPARC, ARMT
  over a coder), and a solid folder with empty first and last files.
- `7z-end-bcj2-lzma.7z`, `7z-end-bcj2-lzma-eos.7z`: BCJ2 over LZMA, its
  CALL and JUMP streams empty (five bytes each; ten with end markers).
- `7z-end-bcj2-mixed.7z`: BCJ2 over LZMA2, BZip2 and Deflate.
- `7z-end-mx9-program.7z`: `-mx=9` on the program, which 7-Zip packs
  with LZMA2, LZMA and BCJ2.

`tests/unit/sevenz-sfx.test.js` checks that none is said to have a coder
not done at its folder's end, and builds its broken cases from them.

`libarchive-7zip-bcj2-lzma1.7z` is `test_read_format_7zip_bcj2_lzma1_2.7z`
from libarchive's test suite (commit
`d8f47bcb67378c00ec2000e5f2fd092dcd52351d`, `libarchive/test/`), kept as
the BCJ2 vector because no tool on hand writes BCJ2. Its folder is
checked against the CRC32 the archive gives. Licence:

```
Copyright (c) 2011 Michihiro NAKAJIMA
Copyright (c) 2003-2018 Tim Kientzle
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:
1. Redistributions of source code must retain the above copyright
   notice, this list of conditions and the following disclaimer
   in this position and unchanged.
2. Redistributions in binary form must reproduce the above copyright
   notice, this list of conditions and the following disclaimer in the
   documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE AUTHOR(S) ``AS IS'' AND ANY EXPRESS OR
IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
