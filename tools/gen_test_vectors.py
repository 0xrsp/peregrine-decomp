# Generates the committed test vectors in tests/data/ (decompressors, zip, UEFI firmware volume + capsule).
# One-off tooling, never run by the build (DESIGN.md §11). Needs Python 3.14+ (compression.zstd, zipfile zstd) and the
# two UEFI fixture modules built from tests/fixtures/uefi_app.c (commands in that file):
#   python -I tools/gen_test_vectors.py tests/data app64.efi app32.efi
# The plaintext of every decompressor vector comes from gen_text(), mirrored by gen_text() in tests/test_decompress.cpp.
import lzma
import os
import struct
import sys
import zipfile
import zlib
from compression import zstd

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


# ---- EFI / Tiano compressor (UEFI spec compression format, simple greedy LZ77 + static Huffman per block) ----

class BitWriter:
    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.n = 0

    def put(self, nbits, value):
        for i in range(nbits - 1, -1, -1):
            self.acc = (self.acc << 1) | ((value >> i) & 1)
            self.n += 1
            if self.n == 8:
                self.out.append(self.acc)
                self.acc = 0
                self.n = 0

    def flush(self):
        if self.n:
            self.out.append(self.acc << (8 - self.n))
            self.acc = 0
            self.n = 0
        return bytes(self.out)


def huff_lengths(freq, limit=16):
    import heapq
    syms = [i for i, f in enumerate(freq) if f]
    lens = [0] * len(freq)
    if len(syms) < 2:
        return lens
    heap = [(freq[i], i, (i,)) for i in syms]
    heapq.heapify(heap)
    uid = len(freq)
    while len(heap) > 1:
        f1, _, a = heapq.heappop(heap)
        f2, _, b = heapq.heappop(heap)
        for s in a + b:
            lens[s] += 1
        heapq.heappush(heap, (f1 + f2, uid, a + b))
        uid += 1
    assert max(lens) <= limit, "length limit exceeded (inputs here never need it)"
    return lens


def canon_codes(lens):
    codes = [0] * len(lens)
    code = 0
    for L in range(1, 17):
        for s in range(len(lens)):
            if lens[s] == L:
                codes[s] = code
                code += 1
        code <<= 1
    return codes


NC, NT, CBIT, TBIT = 510, 19, 9, 5


def write_pt(bw, lens, nbit, special, single):
    n = len(lens)
    while n and lens[n - 1] == 0:
        n -= 1
    if n == 0 or sum(1 for x in lens if x) < 2:
        bw.put(nbit, 0)
        bw.put(nbit, single)
        return
    bw.put(nbit, n)
    i = 0
    while i < n:
        L = lens[i]
        if L <= 6:
            bw.put(3, L)
        else:
            bw.put(3, 7)
            bw.put(L - 7, (1 << (L - 7)) - 1)
            bw.put(1, 0)
        i += 1
        if i == special:
            k = 0
            while k < 3 and i + k < n and lens[i + k] == 0:
                k += 1
            bw.put(2, k)
            i += k


def c_len_tokens(c_len):
    n = len(c_len)
    while n and c_len[n - 1] == 0:
        n -= 1
    toks = []
    i = 0
    while i < n:
        if c_len[i] == 0:
            r = 0
            while i + r < n and c_len[i + r] == 0:
                r += 1
            i += r
            if r <= 2:
                toks += [(0, 0, 0)] * r
            elif r <= 18:
                toks.append((1, 4, r - 3))
            elif r == 19:
                toks.append((0, 0, 0))
                toks.append((1, 4, 15))
            else:
                toks.append((2, CBIT, r - 20))
        else:
            toks.append((c_len[i] + 2, 0, 0))
            i += 1
    return n, toks


def efi_compress(data, pbit):
    window = 8192
    syms = []
    heads = {}
    i = 0
    while i < len(data):
        best_len, best_pos = 0, 0
        if i + 3 <= len(data):
            key = data[i:i + 3]
            for j in reversed(heads.get(key, [])[-32:]):
                if i - j > window:
                    break
                L = 0
                while L < 256 and i + L < len(data) and data[j + L] == data[i + L]:
                    L += 1
                if L > best_len:
                    best_len, best_pos = L, i - j - 1
        if best_len >= 3:
            syms.append((best_len + 253, best_pos))
            step = best_len
        else:
            syms.append((data[i], None))
            step = 1
        for k in range(i, i + step):
            if k + 3 <= len(data):
                heads.setdefault(data[k:k + 3], []).append(k)
        i += step
    bw = BitWriter()
    np_ = (1 << pbit) - 1
    for b in range(0, len(syms), 3000):
        blk = syms[b:b + 3000]
        cf, pf = [0] * NC, [0] * np_
        for c, p in blk:
            cf[c] += 1
            if p is not None:
                pf[p.bit_length()] += 1
        c_len = huff_lengths(cf)
        p_len = huff_lengths(pf)
        n, toks = c_len_tokens(c_len)
        tf = [0] * NT
        for t, _, _ in toks:
            tf[t] += 1
        t_len = huff_lengths(tf)
        bw.put(16, len(blk))
        c_used = [i for i, f in enumerate(cf) if f]
        if len(c_used) < 2:
            write_pt(bw, [0] * NT, TBIT, 3, 0)
            bw.put(CBIT, 0)
            bw.put(CBIT, c_used[0])
        else:
            write_pt(bw, t_len, TBIT, 3, [i for i, f in enumerate(tf) if f][0])
            t_codes = canon_codes(t_len)
            bw.put(CBIT, n)
            for t, eb, ev in toks:
                bw.put(t_len[t], t_codes[t])
                if eb:
                    bw.put(eb, ev)
        p_used = [i for i, f in enumerate(pf) if f]
        write_pt(bw, p_len, pbit, -1, p_used[0] if p_used else 0)
        c_codes, p_codes = canon_codes(c_len), canon_codes(p_len)
        for c, p in blk:
            bw.put(c_len[c], c_codes[c])
            if p is not None:
                v = p.bit_length()
                bw.put(p_len[v], p_codes[v])
                if v > 1:
                    bw.put(v - 1, p - (1 << (v - 1)))
    body = bw.flush()
    return struct.pack("<II", len(body), len(data)) + body


# ---- UEFI firmware volume builder ----

def guid(s):
    a, b, c, d, e = s.split("-")
    return struct.pack("<IHH", int(a, 16), int(b, 16), int(c, 16)) + bytes.fromhex(d + e)


FFS2 = guid("8C8CE578-8A3D-4F1C-9935-896185C32DD3")
FFS3 = guid("5473C07A-3DCB-4DCA-BD6F-1E9689E7349A")
LZMA_GUID = guid("EE4E5898-3914-4259-9D6E-DC7BD79403CF")
LZMA_F86_GUID = guid("D42AE6BD-1352-4BFB-909A-CA72A6EAE889")
TIANO_GUID = guid("A31280AD-481E-41B6-95E8-127F4C984779")
CRC32_GUID = guid("FC1BCDB0-7D31-49AA-936A-A4600D9DD083")
CAPSULE_GUID = guid("3B6686BD-0D76-4030-B70E-B5519E2FC5A0")


def align(b, a, fill=b"\x00"):
    return b + fill * ((-len(b)) % a)


def section(stype, body):
    size = 4 + len(body)
    return struct.pack("<I", size)[:3] + bytes([stype]) + body


def ui(name):
    return section(0x15, (name + "\0").encode("utf-16-le"))


def sections(*secs):
    out = b""
    for s in secs:
        out = align(out, 4) + s
    return out


def guided(g, body, crc=False):
    hdr = 4 + 16 + 4 + (4 if crc else 0)
    extra = struct.pack("<I", zlib.crc32(body)) if crc else b""
    attrs = 0x02 if crc else 0x01            # AUTH_STATUS_VALID / PROCESSING_REQUIRED
    return section(0x02, g + struct.pack("<HH", hdr, attrs) + extra + body)


def ffs_file(name_guid, ftype, body, large=False):
    if large:
        size = 32 + len(body)
        hdr = bytearray(name_guid + struct.pack("<BBBB", 0, 0, ftype, 0x01) + b"\x00\x00\x00" + b"\x00"
                        + struct.pack("<Q", size))
    else:
        size = 24 + len(body)
        hdr = bytearray(name_guid + struct.pack("<BBBB", 0, 0, ftype, 0) + struct.pack("<I", size)[:3] + b"\x00")
    hdr[16] = (-sum(hdr)) & 0xFF            # header checksum with State and File checksum = 0
    hdr[17] = 0xAA                          # no file checksum
    hdr[23] = 0xF8                          # erase polarity 1: header + data valid
    return bytes(hdr) + body


def volume(fs_guid, files, name_guid, total=None):
    body = b""
    for f in files:
        body = align(body, 8, b"\xFF") + f
    ext = name_guid + struct.pack("<I", 20)
    hdr_len = 0x48
    content = ext + b"\xFF" * ((-len(ext)) % 8) + align(body, 8, b"\xFF")
    length = hdr_len + len(content)
    if total:
        length = total
    length = (length + 0xFFF) & ~0xFFF
    attrs = 0x0004FEFF                      # read / write status, ERASE_POLARITY, alignment caps
    hdr = bytearray(b"\x00" * 16 + fs_guid + struct.pack("<Q", length) + b"_FVH"
                    + struct.pack("<IHHHBB", attrs, hdr_len, 0, hdr_len, 0, 2)
                    + struct.pack("<II", length // 0x1000, 0x1000) + struct.pack("<II", 0, 0))
    assert len(hdr) == hdr_len
    s = sum(struct.unpack("<%dH" % (hdr_len // 2), bytes(hdr))) & 0xFFFF
    struct.pack_into("<H", hdr, 0x32, (-s) & 0xFFFF)
    fv = bytes(hdr) + content
    return fv + b"\xFF" * (length - len(fv))


def pe_to_te(pe):
    """Strips the DOS / PE / optional headers into an EFI_TE_IMAGE_HEADER (PI spec volume 1)."""
    e_lfanew = struct.unpack_from("<I", pe, 0x3C)[0]
    machine, nsec, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", pe, e_lfanew + 4)
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", pe, opt)[0]
    entry, base_of_code = struct.unpack_from("<II", pe, opt + 16)
    image_base = struct.unpack_from("<I", pe, opt + 28)[0] if magic == 0x10B else struct.unpack_from("<Q", pe, opt + 24)[0]
    subsystem = struct.unpack_from("<H", pe, opt + 68)[0]
    dirs = opt + (96 if magic == 0x10B else 112)
    reloc = struct.unpack_from("<II", pe, dirs + 5 * 8)
    debug = struct.unpack_from("<II", pe, dirs + 6 * 8)
    sec_table = opt + opt_size
    # StrippedSize = bytes removed from the PE: everything before the section table. A section's TE file offset is
    # PointerToRawData + 40 - StrippedSize, and the TE header sits at image offset StrippedSize - 40.
    strip = sec_table
    te = b"VZ" + struct.pack("<HBBHIIQ", machine, nsec, subsystem, strip, entry, base_of_code, image_base)
    te += struct.pack("<IIII", *reloc, *debug)
    assert len(te) == 40
    return te + pe[sec_table:], strip


def main():
    out_dir, app64_path, app32_path = sys.argv[1], sys.argv[2], sys.argv[3]
    os.makedirs(out_dir, exist_ok=True)

    def w(name, data):
        with open(os.path.join(out_dir, name), "wb") as f:
            f.write(data)

    text = gen_text(6000, 0x1234567)
    small = gen_text(300, 99)
    w("vec_text.zlib", zlib.compress(text, 9))
    w("vec_text_stored.zlib", zlib.compress(text, 0))
    w("vec_small.zlib", zlib.compress(small, 9))            # short input: fixed Huffman block
    co = zlib.compressobj(6, zlib.DEFLATED, -15)
    w("vec_text.deflate", co.compress(text) + co.flush())
    import gzip
    w("vec_text.gz", gzip.compress(text, 9, mtime=0) + gzip.compress(small, 1, mtime=0))   # two members
    alone = bytearray(lzma.compress(text, format=lzma.FORMAT_ALONE, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16}]))
    struct.pack_into("<Q", alone, 5, len(text))
    w("vec_text.lzma", bytes(alone))
    w("vec_text_eos.lzma", lzma.compress(text, format=lzma.FORMAT_ALONE, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16}]))
    w("vec_text.lzma2", lzma.compress(text, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}]))
    w("vec_text.zst", zstd.compress(text, 9) + zstd.compress(small, 1))
    w("vec_text.efi", efi_compress(text, 4))
    w("vec_text.tiano", efi_compress(text, 5))
    w("vec_small.efi", efi_compress(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 4))   # single-code sets

    # zip: stored, deflated, lzma, zstd members + a directory; fixed timestamps for reproducible bytes.
    import io
    zb = io.BytesIO()
    with zipfile.ZipFile(zb, "w") as z:
        def add(name, data, method):
            zi = zipfile.ZipInfo(name, date_time=(2026, 12, 1, 0, 0, 0))
            zi.compress_type = method
            z.writestr(zi, data)
        add("dir/", b"", zipfile.ZIP_STORED)
        add("dir/stored.txt", small, zipfile.ZIP_STORED)
        add("dir/deflated.txt", text, zipfile.ZIP_DEFLATED)
        add("lzma.txt", text, zipfile.ZIP_LZMA)
        add("zstd.txt", text, zipfile.ZIP_ZSTANDARD)
        add("app64.efi", open(app64_path, "rb").read(), zipfile.ZIP_DEFLATED)
    w("test.zip", zb.getvalue())

    # Firmware volume: LZMA GUID-defined PE32 (DXE driver), EFI-compressed TE (PEIM), nested FFS3 volume with a
    # Tiano GUID-defined application and a CRC32 GUID-defined freeform file, a large (FFS3) raw file, pad.
    app64 = open(app64_path, "rb").read()
    app32 = open(app32_path, "rb").read()
    te, _ = pe_to_te(app32)
    w("app32.te", te)
    inner_dxe = sections(section(0x10, app64), ui("PeregrineDxe"), section(0x14, struct.pack("<H", 7) + "1.0\0".encode("utf-16-le")))
    lz = bytearray(lzma.compress(inner_dxe, format=lzma.FORMAT_ALONE, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16}]))
    struct.pack_into("<Q", lz, 5, len(inner_dxe))
    dxe = ffs_file(guid("11111111-2222-3333-4444-555555555555"), 0x07,
                   sections(guided(LZMA_GUID, bytes(lz)), section(0x13, b"\x08")))   # + DXE_DEPEX (END)
    inner_pei = sections(section(0x12, te), ui("PeregrinePei"))
    pei = ffs_file(guid("22222222-3333-4444-5555-666666666666"), 0x06,
                   section(0x01, struct.pack("<IB", len(inner_pei), 1) + efi_compress(inner_pei, 4)))
    inner_app = sections(section(0x10, app64), ui("PeregrineTiano"))
    app = ffs_file(guid("33333333-4444-5555-6666-777777777777"), 0x09,
                   guided(TIANO_GUID, efi_compress(inner_app, 5)))
    free = ffs_file(guid("44444444-5555-6666-7777-888888888888"), 0x02,
                    guided(CRC32_GUID, sections(section(0x19, b"crc-protected raw data")), crc=True))
    nested = volume(FFS3, [app, free], guid("55555555-6666-7777-8888-999999999999"))
    fvfile = ffs_file(guid("66666666-7777-8888-9999-AAAAAAAAAAAA"), 0x0B, section(0x17, nested))
    big = ffs_file(guid("77777777-8888-9999-AAAA-BBBBBBBBBBBB"), 0x01, b"large-file-body" * 4, large=True)
    pad = ffs_file(b"\xFF" * 16, 0xF0, b"\xFF" * 40)
    # LZMA + x86 BCJ (EDK2 LzmaF86Compress): BCJ-filtered raw LZMA behind an LZMA-alone header with the real size.
    inner_f86 = sections(section(0x10, app64), ui("PeregrineF86"))
    raw = lzma.compress(inner_f86, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_X86},
                        {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16, "lc": 3, "lp": 0, "pb": 2}])
    f86 = ffs_file(guid("99999999-AAAA-BBBB-CCCC-DDDDDDDDDDDD"), 0x07,
                   guided(LZMA_F86_GUID, bytes([0x5D]) + struct.pack("<IQ", 1 << 16, len(inner_f86)) + raw))
    fv = volume(FFS3, [dxe, pei, fvfile, big, f86, pad], guid("88888888-9999-AAAA-BBBB-CCCCCCCCCCCC"))
    w("uefi_test.fv", fv)
    cap = CAPSULE_GUID + struct.pack("<III", 28, 0x00010000, 28 + len(fv)) + fv
    w("uefi_test.cap", cap)
    print("fv %d bytes" % len(fv))


main()
