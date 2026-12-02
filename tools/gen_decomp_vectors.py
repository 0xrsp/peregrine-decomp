# Generates the committed test vectors of the managed-format decompressors (tests/data/vec_mg_*; docs/MANAGED.md
# section 2.9): bzip2 (Python bz2), NSIS bzip2 streams (makensis 2.46 / 3.x), CAB folders with MSZIP and LZX
# (Windows makecab.exe). One-off tooling, never run by the build. Run from the repo root:
#   python -I tools/gen_decomp_vectors.py tests/data [--makensis2 PATH] [--makensis3 PATH]
# The makensis paths default to the portable NSIS in .toolchains/nsis (tools/toolchains.ps1). The plaintexts come
# from gen_text() (same as tools/gen_test_vectors.py and test_gen_text() in tests/test_decompress.cpp) and
# mg_big_text() below, mirrored in tests/test_decomp_bzip2.cpp.
import bz2
import os
import shutil
import struct
import subprocess
import sys
import tempfile

WORDS = [b"peregrine", b"falcon", b"firmware", b"volume", b"section", b"deflate", b"inflate", b"huffman",
         b"window", b"match", b"literal", b"x86", b"segment", b"vector", b"reset", b"0123456789"]


def gen_text(n, seed):
    """xorshift32 word salad with some random bytes: compressible but not trivial."""
    s = seed & 0xFFFFFFFF
    out = bytearray()
    while len(out) < n:
        s ^= (s << 13) & 0xFFFFFFFF
        s ^= s >> 17
        s ^= (s << 5) & 0xFFFFFFFF
        if s % 7 == 0:
            out.append((s >> 8) & 0xFF)
        else:
            out += WORDS[(s >> 4) % 16] + b" "
    return bytes(out[:n])


def mg_big_text():
    """Several bzip2 blocks at level 1 with long runs (RLE1 counts, long RUNA / RUNB runs) and every byte value."""
    return (gen_text(40000, 0xB21) + b"\0" * 100000 + gen_text(30000, 0xB22) + bytes(range(256)) * 200 +
            b"ab" * 5000)


def x86_like(n, seed):
    """Text with E8 xx xx xx xx call-like sequences mixed in (exercises LZX E8 translation)."""
    s = seed & 0xFFFFFFFF
    out = bytearray()
    txt = gen_text(n, seed ^ 0x5A5A)
    i = 0
    while len(out) < n:
        s ^= (s << 13) & 0xFFFFFFFF
        s ^= s >> 17
        s ^= (s << 5) & 0xFFFFFFFF
        if s % 5 == 0:
            out += b"\xE8" + struct.pack("<i", (s >> 3) % 300000 - 1000)
        else:
            k = 3 + s % 29
            out += txt[i:i + k]
            i = (i + k) % (n - 64)
    return bytes(out[:n])


def write(out_dir, name, data):
    with open(os.path.join(out_dir, name), "wb") as f:
        f.write(data)
    print(f"{name}: {len(data)} bytes")


# ---- bzip2 ----

def gen_bzip2(out_dir):
    write(out_dir, "vec_mg_text.bz2", bz2.compress(gen_text(6000, 0x1234567), 9) + bz2.compress(gen_text(300, 99), 1))
    write(out_dir, "vec_mg_big.bz2", bz2.compress(mg_big_text(), 1))
    write(out_dir, "vec_mg_empty.bz2", bz2.compress(b"", 9))


# ---- NSIS (bzip2 without stream header / CRCs) ----

NSI = """Name "pgbz"
OutFile "{out}"
SetCompressor {solid}bzip2
RequestExecutionLevel user
Section
SetOutPath $TEMP\\pgbz
File "{payload}"
SectionEnd
"""


def nsis_data(exe):
    """Bytes after the NSIS firstheader (flags, 0xDEADBEEF, 'NullsoftInst', header size, data size)."""
    off = 0
    while off + 28 <= len(exe):
        if exe[off + 4:off + 20] == b"\xEF\xBE\xAD\xDENullsoftInst":
            total = struct.unpack_from("<I", exe, off + 24)[0]
            return exe[off + 28:off + total]
        off += 512
    raise RuntimeError("no NSIS firstheader")


def gen_nsis(out_dir, makensis2, makensis3):
    payload = gen_text(50000, 0x5151)
    tmp = tempfile.mkdtemp(prefix="pg_nsis_")
    try:
        pay = os.path.join(tmp, "payload.txt")
        with open(pay, "wb") as f:
            f.write(payload)
        for tag, exe in (("nsis2", makensis2), ("nsis3", makensis3)):
            if not exe or not os.path.exists(exe):
                print(f"skipping {tag}: no makensis")
                continue
            for solid in (True, False):
                out = os.path.join(tmp, f"{tag}_{int(solid)}.exe")
                nsi = os.path.join(tmp, f"{tag}_{int(solid)}.nsi")
                with open(nsi, "w") as f:
                    f.write(NSI.format(out=out, solid="/SOLID " if solid else "", payload=pay))
                subprocess.run([exe, "/V1", nsi], check=True)
                with open(out, "rb") as f:
                    data = nsis_data(f.read())
                write(out_dir, f"vec_mg_{tag}_{'solid' if solid else 'blocks'}.bin", data)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    args = sys.argv[1:]
    out_dir = args[0]
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    tc = os.path.join(root, ".toolchains", "nsis")
    makensis2 = os.path.join(tc, "2.46", "makensis.exe")
    makensis3 = os.path.join(tc, "3.11", "makensis.exe")
    i = 1
    while i < len(args):
        if args[i] == "--makensis2":
            makensis2 = args[i + 1]
            i += 2
        elif args[i] == "--makensis3":
            makensis3 = args[i + 1]
            i += 2
        else:
            raise SystemExit(f"unknown argument {args[i]}")
    gen_bzip2(out_dir)
    gen_nsis(out_dir, makensis2, makensis3)


if __name__ == "__main__":
    main()
