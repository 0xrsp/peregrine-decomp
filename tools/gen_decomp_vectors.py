# Generates the committed test vectors of the managed-format decompressors (tests/data/vec_mg_*; docs/MANAGED.md
# section 2.9): bzip2 (Python bz2), NSIS bzip2 streams (makensis 2.46 / 3.x), CAB folders with MSZIP and LZX
# (Windows makecab.exe). One-off tooling, never run by the build. Run from the repo root:
#   python -I tools/gen_decomp_vectors.py tests/data [--only bzip2|nsis|cab|brotli] [--makensis2 PATH]
#       [--makensis3 PATH] [--node PATH]
# Brotli vectors come from google/brotli through Node's zlib (tools/brotli_compress.js; Bun works too).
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


# ---- CAB (makecab.exe: LZX with 2^21 and 2^15 windows, MSZIP) ----

def noise(n, seed):
    s = seed & 0xFFFFFFFF
    out = bytearray()
    for _ in range(n):
        s ^= (s << 13) & 0xFFFFFFFF
        s ^= s >> 17
        s ^= (s << 5) & 0xFFFFFFFF
        out.append((s >> 11) & 0xFF)
    return bytes(out)


def records(n, seed):
    """16-byte records drawn from a small set (match offsets are multiples of 16: LZX aligned-offset blocks)."""
    pool = [noise(16, seed + k) for k in range(61)]
    s = seed & 0xFFFFFFFF
    out = bytearray()
    while len(out) < n:
        s ^= (s << 13) & 0xFFFFFFFF
        s ^= s >> 17
        s ^= (s << 5) & 0xFFFFFFFF
        out += pool[s % 61]
    return bytes(out[:n])


def cab_files():
    """Files of every CAB vector, in folder order (their SHA-256 digests are checked by tests/test_decomp_lzx.cpp)."""
    return [("calls.bin", x86_like(70000, 0xE8E8)), ("text.txt", gen_text(40000, 0xCAB)),
            ("noise.bin", noise(9000, 0x7777)), ("tiny.txt", b"tiny\n"),
            ("records.bin", records(48000, 0x8888)), ("noise2.bin", noise(15001, 0x9999))]


def gen_cab(out_dir):
    """Every vector holds the first five files; vec_mg_lzxraw.cab holds a short text + noise2.bin (incompressible:
    an LZX uncompressed block of odd length)."""
    import hashlib
    tmp = tempfile.mkdtemp(prefix="pg_cab_")
    try:
        for name, data in cab_files():
            with open(os.path.join(tmp, name), "wb") as f:
                f.write(data)
            print(f"  {name}: {len(data)} bytes sha256 {hashlib.sha256(data).hexdigest()}")
        main_set = [n for n, _ in cab_files()][:5]
        for tag, ctype, mem, names in (("lzx21", "LZX", 21, main_set), ("lzx15", "LZX", 15, main_set),
                                       ("lzx16", "LZX", 16, main_set), ("mszip", "MSZIP", 0, main_set),
                                       ("lzxraw", "LZX", 17, ["tiny.txt", "noise2.bin"])):
            ddf = os.path.join(tmp, tag + ".ddf")
            lines = [".OPTION EXPLICIT", f".Set CabinetNameTemplate={tag}.cab", f".Set DiskDirectoryTemplate={tmp}",
                     f".Set CompressionType={ctype}", ".Set Cabinet=on", ".Set Compress=on", ".Set MaxDiskSize=0",
                     ".Set UniqueFiles=off", ".Set RptFileName=nul", ".Set InfFileName=nul"]
            if mem:
                lines.append(f".Set CompressionMemory={mem}")
            lines += [f'"{os.path.join(tmp, n)}" "{n}"' for n in names]
            with open(ddf, "w") as f:
                f.write("\n".join(lines) + "\n")
            subprocess.run(["makecab.exe", "/F", ddf], check=True, cwd=tmp, stdout=subprocess.DEVNULL)
            with open(os.path.join(tmp, tag + ".cab"), "rb") as f:
                write(out_dir, f"vec_mg_{tag}.cab", f.read())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---- Brotli (google/brotli through Node's zlib: tools/brotli_compress.js) ----

PROSE = """The peregrine falcon is the fastest member of the animal kingdom. When it dives from a great height to
catch a pigeon or a duck, the bird folds its wings and reaches more than three hundred kilometres per hour. It
lives on every continent except Antarctica, and in many cities it now nests on the ledges of tall buildings, on
bridges and on the towers of cathedrals. This is the story of how a nearly extinct species came back.

In the middle of the twentieth century the population collapsed. Pesticides such as DDT made the shells of the
eggs thin, so that they broke under the weight of the parents. After the use of these chemicals was restricted,
people started to breed falcons in captivity and to release the young birds into the wild. The programme was a
success: today there are more peregrines than at any time since records began.

<html><head><title>Peregrine Falcon - Facts and Information</title></head>
<body><div class="article" id="main"><h1>Peregrine Falcon</h1>
<p>For more information, see <a href="https://www.example.com/birds/falcon">the falcon page</a> or the
<a href="https://www.example.org/">home page</a>.</p><ul><li>Length: 34-58 cm</li><li>Wingspan: 74-120 cm</li>
<li>Weight: 330-1500 g</li></ul></div></body></html>

Falken: Der Wanderfalke ist der schnellste Vogel der Welt. Le faucon pèlerin est un oiseau rapide et élégant.
Сапсан — самая быстрая птица на Земле. Он живёт почти на всех континентах.
शाहीन बाज़ दुनिया का सबसे तेज़ पक्षी है। यह लगभग हर महाद्वीप पर पाया जाता है।
游隼是世界上飞得最快的鸟类之一。它们生活在除南极洲以外的各大洲。
ハヤブサは世界で最も速い鳥です。
"""


def gen_brotli(out_dir, node):
    import hashlib
    js = os.path.join(os.path.dirname(os.path.abspath(__file__)), "brotli_compress.js")
    prose = PROSE.encode("utf-8")
    cases = [  # name, plaintext, quality, lgwin, mode
        ("text_q11", gen_text(6000, 0x1234567), 11, 22, "generic"),
        ("prose_q11", prose * 3, 11, 22, "text"),
        ("prose_q5", prose, 5, 18, "text"),
        ("bin_q11", records(30000, 0x8888) + x86_like(20000, 0xE8E8), 11, 20, "generic"),
        ("bin_q9", x86_like(30000, 0xE8E9), 9, 16, "generic"),
        ("fast_q0", mg_big_text()[:120000], 0, 16, "generic"),
        ("fast_q2", mg_big_text()[:120000], 2, 18, "generic"),
        ("noise_q11", gen_text(3000, 5) + noise(6000, 0x4444) + gen_text(3000, 6), 11, 22, "generic"),
        ("far_q5", gen_text(70000, 0xFA) * 2, 5, 24, "generic"),
        ("small_w10", gen_text(5000, 0x10), 7, 10, "generic"),
        ("font_q11", records(8000, 0x1234), 11, 16, "font"),
        ("empty", b"", 11, 22, "generic"),
    ]
    tmp = tempfile.mkdtemp(prefix="pg_br_")
    try:
        for name, data, q, w, mode in cases:
            src = os.path.join(tmp, name + ".bin")
            dst = os.path.join(tmp, name + ".br")
            with open(src, "wb") as f:
                f.write(data)
            subprocess.run([node, js, src, dst, str(q), str(w), mode], check=True)
            with open(dst, "rb") as f:
                write(out_dir, f"vec_mg_{name}.br", f.read())
            print(f'    {{ "vec_mg_{name}.br", {len(data)}, "{hashlib.sha256(data).hexdigest()}" }},')
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def gen_brotli_crafted(out_dir, node):
    """tools/brotli_craft.py streams; google/brotli (Node) must decode each to exactly the predicted bytes."""
    import hashlib
    import brotli_craft
    here = os.path.dirname(os.path.abspath(__file__))
    dic = brotli_craft.load_dict(os.path.join(here, "..", "src", "core", "brotli_dict.inc"))
    js = os.path.join(here, "brotli_compress.js")
    tmp = tempfile.mkdtemp(prefix="pg_brc_")
    try:
        for which in ("dict", "transforms", "modes"):
            stream, want = brotli_craft.build(dic, which)
            src = os.path.join(tmp, which + ".br")
            dst = os.path.join(tmp, which + ".out")
            with open(src, "wb") as f:
                f.write(stream)
            subprocess.run([node, js, "--decode", src, dst], check=True)
            with open(dst, "rb") as f:
                got = f.read()
            if got != want:
                raise SystemExit(f"crafted brotli '{which}': reference decoder output differs from the prediction")
            write(out_dir, f"vec_mg_craft_{which}.br", stream)
            print(f'    {{ "vec_mg_craft_{which}.br", {len(want)}, "{hashlib.sha256(want).hexdigest()}" }},')
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    args = sys.argv[1:]
    out_dir = args[0]
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    tc = os.path.join(root, ".toolchains", "nsis")
    makensis2 = os.path.join(tc, "2.46", "makensis.exe")
    makensis3 = os.path.join(tc, "3.11", "makensis.exe")
    node = shutil.which("node") or "node"
    only = None
    i = 1
    while i < len(args):
        if args[i] == "--only":
            only = args[i + 1]
            i += 2
        elif args[i] == "--node":
            node = args[i + 1]
            i += 2
        elif args[i] == "--makensis2":
            makensis2 = args[i + 1]
            i += 2
        elif args[i] == "--makensis3":
            makensis3 = args[i + 1]
            i += 2
        else:
            raise SystemExit(f"unknown argument {args[i]}")
    if only in (None, "bzip2"):
        gen_bzip2(out_dir)
    if only in (None, "nsis"):
        gen_nsis(out_dir, makensis2, makensis3)
    if only in (None, "cab"):
        gen_cab(out_dir)
    if only in (None, "brotli"):
        gen_brotli(out_dir, node)
        gen_brotli_crafted(out_dir, node)


if __name__ == "__main__":
    main()
