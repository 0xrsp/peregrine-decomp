# Decompression-bomb vectors for tests/test_hd_bomb.cpp (docs/notes/mg-harden.md): 200 MiB of zeros as an LZMA
# "alone" stream and as bzip2. Both are tiny (a few KiB) and committed in tests/data; rerun to regenerate:
#   python -I tools/gen_bomb_vectors.py
import bz2
import lzma
import os

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "data")
SIZE = 200 * 1024 * 1024
CHUNK = 8 * 1024 * 1024

def compress(c):
    out = []
    zero = bytes(CHUNK)
    assert SIZE % CHUNK == 0
    for _ in range(SIZE // CHUNK):
        out.append(c.compress(zero))
    out.append(c.flush())
    return b"".join(out)

def main():
    alone = compress(lzma.LZMACompressor(format=lzma.FORMAT_ALONE, preset=9))
    with open(os.path.join(OUT, "hd_zero200m.lzma"), "wb") as f:
        f.write(alone)
    bz = compress(bz2.BZ2Compressor(9))
    with open(os.path.join(OUT, "hd_zero200m.bz2"), "wb") as f:
        f.write(bz)
    print("lzma %d bytes, bzip2 %d bytes" % (len(alone), len(bz)))

if __name__ == "__main__":
    main()
