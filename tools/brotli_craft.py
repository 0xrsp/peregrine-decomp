# Hand-built Brotli streams (RFC 7932) for features a real encoder rarely emits: every static-dictionary word
# (identity transform), all 121 transforms (incl. FermentAll / OmitFirst on multi-byte UTF-8 words), uncompressed and
# metadata meta-blocks, the MSB6 / LSB6 literal context modes with a context map. Used by tools/gen_decomp_vectors.py,
# which has every stream decoded by google/brotli (Node) and compares that with predict() before writing it.
#
# Layout: WBITS = 10 (window 1008), a 1100-byte uncompressed meta-block first, so that from then on the largest
# backward distance is the window and a dictionary reference is distance = 1009 + word_id. Each compressed
# meta-block uses one-symbol (0-bit) prefix codes: one copy length and one distance code per meta-block, the exact
# distance in the distance code's extra bits.
import os
import re
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import brotli_transforms  # noqa: E402

NDBITS = [0, 0, 0, 0, 10, 10, 11, 11, 10, 10, 10, 10, 10, 9, 9, 8, 7, 7, 8, 7, 7, 6, 6, 5, 5]
DOFF = [0] * 26
for _l in range(4, 25):
    DOFF[_l + 1] = DOFF[_l] + _l * (1 << NDBITS[_l])
WINDOW = (1 << 10) - 16


def load_dict(inc_path):
    """The dictionary from the generated src/core/brotli_dict.inc (raw deflate array)."""
    text = open(inc_path, encoding="utf-8").read()
    body = text[text.index("BR_DICT_Z[BR_DICT_ZSIZE] = {") + 28:]
    body = body[:body.index("};")]
    z = bytes(int(x) for x in re.findall(r"\d+", body))
    return zlib.decompress(z, -15)


class Bits:
    def __init__(self):
        self.out = bytearray()
        self.acc = 0
        self.n = 0

    def put(self, nbits, v):
        assert 0 <= v < (1 << nbits) or nbits == 0
        for i in range(nbits):
            self.acc |= ((v >> i) & 1) << self.n
            self.n += 1
            if self.n == 8:
                self.out.append(self.acc)
                self.acc = 0
                self.n = 0

    def align(self):
        if self.n:
            self.out.append(self.acc)
            self.acc = 0
            self.n = 0

    def raw(self, data):
        self.align()
        self.out += data

    def done(self):
        self.align()
        return bytes(self.out)


def alpha_bits(size):
    b = 0
    while (1 << b) < size:
        b += 1
    return b


def simple_code(w, alpha, syms, select=0):
    w.put(2, 1)
    w.put(2, len(syms) - 1)
    for s in syms:
        w.put(alpha_bits(alpha), s)
    if len(syms) == 4:
        w.put(1, select)


def header(w, wbits_code):
    w.put(1, 1)          # WBITS = 10: 1, 000, 010
    w.put(3, 0)
    w.put(3, wbits_code)


def mlen(w, n, last=False):
    w.put(1, 1 if last else 0)
    if last:
        w.put(1, 0)      # ISLASTEMPTY
    if n <= 65536:
        w.put(2, 0)
        w.put(16, n - 1)
    else:
        w.put(2, 1)
        w.put(20, n - 1)


def raw_block(w, data):
    mlen(w, len(data))
    w.put(1, 1)          # ISUNCOMPRESSED
    w.raw(data)


def metadata_block(w, data):
    w.put(1, 0)
    w.put(2, 3)
    w.put(1, 0)
    w.put(2, 1)
    w.put(8, len(data) - 1)
    w.raw(data)


def copy_code(length):
    for code, (base, extra) in enumerate([(2, 0), (3, 0), (4, 0), (5, 0), (6, 0), (7, 0), (8, 0), (9, 0), (10, 1),
                                          (12, 1), (14, 2), (18, 2), (22, 3)]):
        if base <= length < base + (1 << extra):
            return code, length - base, extra
    raise ValueError(length)


def dist_code(d):
    """NPOSTFIX 0 / NDIRECT 0: (code, extra value, extra bits)."""
    for x in range(0, 48):
        nb = 1 + (x >> 1)
        off = ((2 + (x & 1)) << nb) - 4
        if off + 1 <= d <= off + (1 << nb):
            return 16 + x, d - off - 1, nb
    raise ValueError(d)


def transform(dic, length, idx, tr):
    p, t, s = brotli_transforms.TRANSFORMS[tr]
    w = bytearray(dic[DOFF[length] + idx * length:DOFF[length] + (idx + 1) * length])

    def ferment(pos):
        if w[pos] < 192:
            if 97 <= w[pos] <= 122:
                w[pos] ^= 32
            return 1
        if w[pos] < 224:
            if pos + 1 < len(w):
                w[pos + 1] ^= 32
            return 2
        if pos + 2 < len(w):
            w[pos + 2] ^= 5
        return 3

    if t == 1:
        ferment(0)
    elif t == 2:
        pos = 0
        while pos < len(w):
            pos += ferment(pos)
    elif 3 <= t <= 11:
        w = w[min(t - 2, len(w)):]
    elif t >= 12:
        w = w[:max(len(w) - (t - 11), 0)]
    return p.encode("utf-8") + bytes(w) + s.encode("utf-8")


def dict_blocks(w, dic, refs, out):
    """refs: (length, idx, tr) in output order. Meta-blocks per run of equal (length, distance code)."""
    groups = []
    for length, idx, tr in refs:
        d = WINDOW + 1 + (idx | (tr << NDBITS[length]))
        key = (length, dist_code(d)[0])
        if groups and groups[-1][0] == key:
            groups[-1][1].append((length, idx, tr, d))
        else:
            groups.append((key, [(length, idx, tr, d)]))
    for (length, dcode), cmds in groups:
        data = b"".join(transform(dic, l, i, t) for l, i, t, _ in cmds)
        mlen(w, len(data))
        w.put(1, 0)                          # compressed
        for _ in range(3):
            w.put(1, 0)                      # NBLTYPES = 1
        w.put(2, 0)                          # NPOSTFIX
        w.put(4, 0)                          # NDIRECT
        w.put(2, 0)                          # context mode
        w.put(1, 0)                          # NTREESL = 1
        w.put(1, 0)                          # NTREESD = 1
        simple_code(w, 256, [ord("a")])
        cc, cextra, cbits = copy_code(length)
        simple_code(w, 704, [128 + cc if cc < 8 else 192 + cc - 8])
        simple_code(w, 64, [dcode])
        for l, i, t, d in cmds:
            w.put(cbits, cextra)
            code, extra, nb = dist_code(d)
            assert code == dcode
            w.put(nb, extra)
        out += data


def literal_block(w, out, mode, n):
    """n literals from two one-symbol trees ('x' / 'y') picked by context parity through a context map."""
    w.put(1, 0)
    w.put(2, 0)
    w.put(16, n - 1)
    w.put(1, 0)
    for _ in range(3):
        w.put(1, 0)
    w.put(2, 0)
    w.put(4, 0)
    w.put(2, mode)
    w.put(1, 1)                              # NTREESL = 2: VarLenUint8 1 = '1' + '000'
    w.put(3, 0)
    w.put(1, 0)                              # RLEMAX = 0
    simple_code(w, 2, [0, 1])                # context map symbols 0 / 1, one bit each
    for ctx in range(64):
        w.put(1, ctx & 1)
    w.put(1, 0)                              # no IMTF
    w.put(1, 0)                              # NTREESD = 1
    simple_code(w, 256, [ord("x")])
    simple_code(w, 256, [ord("y")])
    # One insert-only command: insert code with base <= n, copy part ignored at the meta-block end.
    ins = [(0, 0), (1, 0), (2, 0), (3, 0), (4, 0), (5, 0), (6, 1), (8, 1), (10, 2), (14, 2), (18, 3), (26, 3),
           (34, 4), (50, 4), (66, 5), (98, 5), (130, 6)]
    icode = next(c for c, (b, e) in enumerate(ins) if b <= n < b + (1 << e))
    assert 8 <= icode < 16
    simple_code(w, 704, [256 + ((icode - 8) << 3)])
    simple_code(w, 64, [16])
    w.put(ins[icode][1], n - ins[icode][0])
    for _ in range(n):
        p1 = out[-1] if out else 0
        ctx = (p1 & 0x3F) if mode == 0 else (p1 >> 2)
        out.append(ord("y") if ctx & 1 else ord("x"))


def first_words(dic, length, lo, hi, count):
    found = []
    for i in range(1 << NDBITS[length]):
        b = dic[DOFF[length] + i * length]
        if lo <= b < hi:
            found.append(i)
            if len(found) == count:
                break
    return found


def build(dic, which):
    """Returns (stream, predicted output) for 'dict' (every word, identity) or 'transforms' / 'modes'."""
    w = Bits()
    out = bytearray()
    header(w, 2)
    pre = bytes((i * 37 + 11) & 0x7F for i in range(1100))
    raw_block(w, pre)
    out += pre
    metadata_block(w, b"peregrine metadata block")
    if which == "dict":
        refs = [(l, i, 0) for l in range(4, 25) for i in range(1 << NDBITS[l])]
        dict_blocks(w, dic, refs, out)
    elif which == "transforms":
        words = [(4, 0), (9, 3), (6, 7)]
        for l, lo, hi in ((6, 0xC0, 0xE0), (9, 0xE0, 0x100), (7, 0xC0, 0xE0)):
            words += [(l, i) for i in first_words(dic, l, lo, hi, 2)]
        refs = [(l, i, t) for t in range(121) for l, i in words if transform(dic, l, i, t)]   # no empty words
        dict_blocks(w, dic, refs, out)
    else:
        literal_block(w, out, 1, 100)        # MSB6
        literal_block(w, out, 0, 120)        # LSB6
        raw_block(w, b"tail of the stream")
        out += b"tail of the stream"
    w.put(1, 1)                              # ISLAST, ISLASTEMPTY
    w.put(1, 1)
    return w.done(), bytes(out)
