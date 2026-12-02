"""Committed copies of the large wrapper / AOT fixtures (tests/fixtures/managed/SLIM.md).

The generators (tools/gen_managed_fixtures_b.ps1, gen_managed_fixtures.ps1, gen_aot_fixtures.ps1) write fixtures over
the commit cap to the uncommitted corpus (%PEREGRINE_CORPUS%, default <main checkout>/.corpus). This script makes
the copies that are committed under tests/fixtures/managed/<rel> (same relative path as in the corpus):

  copy   the file as it is (<= 6 MiB)
  zst    <rel>.zst: the whole file, zstd-compressed
  slim   <rel>.zst: the file with the runtime's own machine code zero-filled, then zstd-compressed. Zeroed: the raw
         data of every section of the outer PE not named in `keep` (headers, kept sections and the overlay stay
         byte-identical, file size and offsets unchanged) and, with `embedded`, the executable sections of every
         uncompressed PE image found inside the kept bytes (DLLs stored in a payload); their headers stay.

Every output is scrubbed of the generating user's name (profile directory name and its 8.3 form, ASCII and UTF-16,
replaced by 'x' of the same length); `copy` refuses a file that contains it. tests/fixtures/managed/slim.tsv lists
each committed copy: path, mode, size + SHA-256 of the corpus file, size + SHA-256 of the committed content
(inflated), bytes zeroed, scrubbed occurrences. The tests read <rel>.zst transparently (mfb_fixture_path,
tests/test_managed_fixtures_b.cpp). Deterministic: same corpus file, same output.

  python -I tools/slim_fixtures.py [--corpus DIR] [--only SUBSTR,...] [--dry]

Needs Python 3.14 (compression.zstd), e.g. tools\\toolchains.ps1 -Python 3.14 python -I tools/slim_fixtures.py.
"""
import ctypes
import hashlib
import os
import struct
import sys
from compression import zstd

MIB = 1 << 20
COPY_CAP = 6 * MIB

# rel, mode, options. keep: outer-PE sections whose bytes stay; embedded: zero code of uncompressed PEs inside.
FIXTURES = [
    # NativeAOT (tools/gen_aot_fixtures.ps1): as built.
    ("aot/nao_net8_st.exe", "copy", {}),
    ("aot/nao_net8_nost.exe", "copy", {}),
    ("aot/nao_net9_st.exe", "copy", {}),
    ("aot/nao_net9_nost.exe", "copy", {}),
    ("aot/nao_net10_st.exe", "copy", {}),
    ("aot/nao_net10_nost.exe", "copy", {}),
    # GraalVM: 25 with -g (image + PDB, compressed together so the PDB sits next to the image) and 21 without.
    ("graal/gvm25_g.exe", "zst", {}),
    ("graal/gvm25_g.pdb", "zst", {}),
    ("graal/gvm21_plain.exe", "zst", {}),
    # .NET self-contained single-file: the host's code / read-only data zeroed; .data holds the bundle marker.
    ("dotnet/sdk/sf-sc/hello.exe", "slim", {"keep": [".data", ".rsrc"]}),
    ("dotnet/sdk/sf-sc-compressed/hello.exe", "slim", {"keep": [".data", ".rsrc"]}),
    # Inno Setup: the loader stub's code zeroed; setup.e32, headers and file data are in the overlay.
    ("inno/inno559_lzma2_solid.exe", "slim", {"keep": [".rsrc", ".data", ".idata", ".rdata", ".edata"]}),
    ("inno/inno559_zip.exe", "slim", {"keep": [".rsrc", ".data", ".idata", ".rdata", ".edata"]}),
    ("inno/inno561_bzip.exe", "slim", {"keep": [".rsrc", ".data", ".idata", ".rdata", ".edata"]}),
    ("inno/inno561_lzma2_solid.exe", "slim", {"keep": [".rsrc", ".data", ".idata", ".rdata", ".edata"]}),
    ("inno/inno561_zip.exe", "slim", {"keep": [".rsrc", ".data", ".idata", ".rdata", ".edata"]}),
    ("inno/inno605_lzma.exe", "slim", {"keep": [".rsrc", ".data", ".idata", ".rdata", ".edata", ".didata"]}),
    ("inno/inno605_lzma2_solid.exe", "slim", {"keep": [".rsrc", ".data", ".idata", ".rdata", ".edata", ".didata"]}),
    ("inno/inno605_zip.exe", "slim", {"keep": [".rsrc", ".data", ".idata", ".rdata", ".edata", ".didata"]}),
    ("inno/inno605_callfilter.exe", "slim", {"keep": [".rsrc", ".data", ".idata", ".rdata", ".edata", ".didata"]}),
    # Node runtimes: payload in a resource (SEA), a section (.bun, Deno's) or the overlay (pkg, nexe).
    ("node_sea/sea.exe", "slim", {"keep": [".rsrc", ".data"]}),
    ("node_sea/sea_codecache.exe", "slim", {"keep": [".rsrc", ".data"]}),
    ("pkg/pkg_source_gzip.exe", "slim", {"keep": [".rsrc", ".data"]}),
    ("pkg/pkg_source_brotli.exe", "slim", {"keep": [".rsrc", ".data"]}),
    ("pkg/pkg_bytecode.exe", "slim", {"keep": [".rsrc", ".data"]}),
    ("nexe/nexe.exe", "slim", {"keep": [".rsrc", ".data"]}),
    ("bun/bun_compile.exe", "slim", {"keep": [".rsrc", ".data", ".bun"]}),
    ("deno/deno_compile.exe", "slim", {"keep": [".rsrc", ".data", ".pedata"]}),
    # Perl / Ruby: stub + embedded perl / ruby runtime DLLs (code zeroed) + payload.
    ("par/par_app.exe", "slim", {"keep": [".rsrc", ".data", ".rdata", ".idata"], "embedded": True}),
    ("ocran/ocran_nolzma.exe", "slim", {"keep": [".rsrc", ".data", ".rdata", ".idata"], "embedded": True}),
    ("ocran/ocran_lzma.exe", "copy", {}),
    # Python: py2exe appends the library zip (pycs) to a small stub; the stub reads nothing else.
    ("py2exe/py2exe_appended/py2exe_app.exe", "zst", {}),
    ("nuitka/nuitka_onefile.exe", "copy", {}),
    # PyOxidizer: the packed resources are in .rdata (Rust's panic strings there carry the cargo home: scrubbed).
    ("pyoxidizer/pyox_app.exe", "slim", {"keep": [".rdata", ".data", ".rsrc"]}),
    ("cx_freeze/cxfreeze_app/cxfreeze_app.exe", "copy", {}),
    ("cx_freeze/cxfreeze_app/lib/library.zip", "copy", {}),
    ("pyinstaller/pyi6_onedir/pyi6_onedir.exe", "copy", {}),
]


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def pe_sections(d, base=0):
    """[(name, raw_off, raw_size, characteristics)] of the PE at d[base:], or None. Offsets are absolute."""
    if d[base:base + 2] != b"MZ" or base + 0x40 > len(d):
        return None
    lfanew = struct.unpack_from("<I", d, base + 0x3C)[0]
    pe = base + lfanew
    if lfanew < 0x40 or lfanew > 0x1000 or pe + 24 > len(d) or d[pe:pe + 4] != b"PE\0\0":
        return None
    n, = struct.unpack_from("<H", d, pe + 6)
    opt, = struct.unpack_from("<H", d, pe + 20)
    so = pe + 24 + opt
    if n == 0 or n > 96 or so + 40 * n > len(d):
        return None
    out = []
    for i in range(n):
        name, vsize, va, rsize, rptr = struct.unpack_from("<8sIIII", d, so + 40 * i)
        ch, = struct.unpack_from("<I", d, so + 40 * i + 36)
        if rsize and (rptr == 0 or base + rptr + rsize > len(d)):
            return None
        out.append((name.rstrip(b"\0").decode("latin1"), base + rptr, rsize, ch))
    return out


def zero(b, off, n):
    b[off:off + n] = bytes(n)
    return n


def slim(d, keep, embedded):
    b = bytearray(d)
    secs = pe_sections(d)
    if secs is None:
        raise SystemExit("not a PE")
    zeroed = 0
    kept = []                                   # absolute ranges whose bytes stay
    end = 0
    for name, off, size, ch in secs:
        end = max(end, off + size)
        if name in keep:
            kept.append((off, off + size))
        elif size:
            zeroed += zero(b, off, size)
    kept.append((end, len(d)))                  # overlay
    if embedded:
        for lo, hi in kept:
            p = d.find(b"MZ", lo, hi)
            while p != -1:
                s = pe_sections(d, p)
                if s and all(o + n <= hi for _, o, n, _ in s):
                    for name, off, size, ch in s:
                        if ch & 0x20000020 and size:         # IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE
                            zeroed += zero(b, off, size)
                p = d.find(b"MZ", p + 2, hi)
    return bytes(b), zeroed


def user_tokens():
    prof = os.environ.get("USERPROFILE", "")
    toks = set()
    if prof:
        toks.add(os.path.basename(prof.rstrip("\\/")))
        buf = ctypes.create_unicode_buffer(1024)
        if ctypes.windll.kernel32.GetShortPathNameW(prof, buf, 1024):
            toks.add(os.path.basename(buf.value.rstrip("\\/")))
    return sorted(t for t in toks if len(t) >= 4)


def scrub(d, toks):
    """Replaces every case-insensitive occurrence of a token (ASCII and UTF-16LE) by 'x's of the same length."""
    b = bytearray(d)
    low = bytes(b).lower()
    count = 0
    for t in toks:
        for pat, rep in ((t.lower().encode("ascii"), b"x" * len(t)), (t.lower().encode("utf-16-le"), "x".encode("utf-16-le") * len(t))):
            p = low.find(pat)
            while p != -1:
                b[p:p + len(pat)] = rep
                count += 1
                p = low.find(pat, p + len(pat))
        low = bytes(b).lower()
    return bytes(b), count


def compress(d):
    # Window 2^27 = the decoder's limit (core/decompress.h: zstd_decode).
    opts = {zstd.CompressionParameter.compression_level: 19, zstd.CompressionParameter.window_log: 27,
            zstd.CompressionParameter.checksum_flag: 1, zstd.CompressionParameter.content_size_flag: 1}
    return zstd.compress(d, options=opts)


def main():
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    corpus = os.environ.get("PEREGRINE_CORPUS", "")
    only, dry = [], False
    a = sys.argv[1:]
    while a:
        x = a.pop(0)
        if x == "--corpus":
            corpus = a.pop(0)
        elif x == "--only":
            only = [s for s in a.pop(0).split(",") if s]
        elif x == "--dry":
            dry = True
        else:
            raise SystemExit(__doc__)
    if not corpus:
        raise SystemExit("set PEREGRINE_CORPUS or pass --corpus")
    out_root = os.path.join(root, "tests", "fixtures", "managed")
    index = os.path.join(out_root, "slim.tsv")
    rows = {}
    if os.path.exists(index):
        for line in open(index, encoding="utf-8"):
            if line.strip() and not line.startswith("#") and not line.startswith("path\t"):
                rows[line.split("\t")[0]] = line.rstrip("\n")
    toks = user_tokens()
    total = 0
    for rel, mode, opt in FIXTURES:
        if only and not any(s in rel for s in only):
            continue
        src = os.path.join(corpus, rel)
        if not os.path.exists(src):
            print("missing %s" % src)
            continue
        d = open(src, "rb").read()
        zeroed = 0
        if mode == "slim":
            body, zeroed = slim(d, set(opt.get("keep", [])), opt.get("embedded", False))
        else:
            body = d
        body, scrubbed = scrub(body, toks)
        if mode == "copy":
            if scrubbed:
                raise SystemExit("%s contains the user name: rebuild it from a neutral directory" % rel)
            if len(d) > COPY_CAP:
                raise SystemExit("%s: %d bytes is over the copy cap" % (rel, len(d)))
            blob, dst = body, os.path.join(out_root, rel)
        else:
            blob, dst = compress(body), os.path.join(out_root, rel + ".zst")
        total += len(blob)
        print("%-45s %-5s %10d -> %9d  zeroed %9d  scrubbed %d" % (rel, mode, len(d), len(blob), zeroed, scrubbed))
        rows[rel] = "\t".join([rel, mode, str(len(d)), sha256(d), str(len(body)), sha256(body), str(zeroed), str(scrubbed)])
        if not dry:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            other = dst[:-4] if dst.endswith(".zst") else dst + ".zst"
            if os.path.exists(other):
                os.remove(other)
            with open(dst, "wb") as f:
                f.write(blob)
    print("total %d bytes" % total)
    if not dry:
        with open(index, "w", encoding="utf-8", newline="\n") as f:
            f.write("# committed copies of corpus fixtures (tools/slim_fixtures.py): path, mode (copy | zst | slim), corpus size, "
                    "corpus sha256, committed size, committed sha256 (after zero-fill / scrub, before zstd), bytes zeroed, scrubbed\n")
            f.write("path\tmode\tsize\tsha256\tslim_size\tslim_sha256\tzeroed\tscrubbed\n")
            for k in sorted(rows):
                f.write(rows[k] + "\n")


if __name__ == "__main__":
    main()
