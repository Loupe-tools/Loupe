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
