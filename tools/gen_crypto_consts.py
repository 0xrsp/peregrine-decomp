# Generates the crypto constant signatures (src/analysis/crypto_sigs.inc) and the literal tables of the crypto
# fixture (tests/fixtures/crypto_tables.h). One-off tooling, never run by the build:
#   python -I tools/gen_crypto_consts.py src/analysis/crypto_sigs.inc tests/fixtures/crypto_tables.h
# Every table is computed from its definition (GF(2^8) arithmetic, polynomials, digits of pi, integer roots) and
# checked against known-answer test vectors (FIPS-197, the classic DES vector, hashlib, CRC check values) before
# anything is written.
import hashlib
import struct
import sys

M32 = 0xFFFFFFFF
M64 = (1 << 64) - 1


# ---- AES ----

def gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ 0x11B) if a & 0x80 else a << 1
        b >>= 1
    return r & 0xFF


def aes_tables():
    inv = [0] * 256
    for x in range(1, 256):
        for y in range(1, 256):
            if gmul(x, y) == 1:
                inv[x] = y
                break
    sbox = []
    for x in range(256):
        b = inv[x]
        s = b
        for k in range(1, 5):
            s ^= ((b << k) | (b >> (8 - k))) & 0xFF
        sbox.append(s ^ 0x63)
    isbox = [0] * 256
    for x, s in enumerate(sbox):
        isbox[s] = x
    te = [[], [], [], []]
    td = [[], [], [], []]
    for x in range(256):
        s = sbox[x]
        w = gmul(s, 2) << 24 | s << 16 | s << 8 | gmul(s, 3)
        i = isbox[x]
        v = gmul(i, 14) << 24 | gmul(i, 9) << 16 | gmul(i, 13) << 8 | gmul(i, 11)
        for r in range(4):
            te[r].append(((w >> (8 * r)) | (w << (32 - 8 * r))) & M32)
            td[r].append(((v >> (8 * r)) | (v << (32 - 8 * r))) & M32)
    rcon = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]
    return sbox, isbox, te, td, rcon


def aes128_encrypt(key, pt, sbox, te, rcon):
    w = [int.from_bytes(key[4 * i:4 * i + 4], "big") for i in range(4)]
    for i in range(4, 44):
        t = w[i - 1]
        if i % 4 == 0:
            t = ((t << 8) | (t >> 24)) & M32
            t = sbox[t >> 24] << 24 | sbox[(t >> 16) & 255] << 16 | sbox[(t >> 8) & 255] << 8 | sbox[t & 255]
            t ^= rcon[i // 4 - 1] << 24
        w.append(w[i - 4] ^ t)
    s = [int.from_bytes(pt[4 * i:4 * i + 4], "big") ^ w[i] for i in range(4)]
    for r in range(1, 10):
        s = [te[0][s[i] >> 24] ^ te[1][(s[(i + 1) % 4] >> 16) & 255] ^ te[2][(s[(i + 2) % 4] >> 8) & 255] ^
             te[3][s[(i + 3) % 4] & 255] ^ w[4 * r + i] for i in range(4)]
    out = b""
    for i in range(4):
        v = (sbox[s[i] >> 24] << 24 | sbox[(s[(i + 1) % 4] >> 16) & 255] << 16 |
             sbox[(s[(i + 2) % 4] >> 8) & 255] << 8 | sbox[s[(i + 3) % 4] & 255]) ^ w[40 + i]
        out += v.to_bytes(4, "big")
    return out


# ---- DES (FIPS 46-3) ----

DES_S = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
]
DES_IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40,
          32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5,
          63, 55, 47, 39, 31, 23, 15, 7]
DES_E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20,
         21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]
DES_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11,
         4, 25]
DES_PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
           63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]
DES_PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47,
           55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]
DES_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]


def perm(v, table, nin):
    out = 0
    for p in table:
        out = (out << 1) | ((v >> (nin - p)) & 1)
    return out


def des_encrypt(key, block):
    k = perm(key, DES_PC1, 64)
    c, d = k >> 28, k & 0xFFFFFFF
    subkeys = []
    for s in DES_SHIFTS:
        c = ((c << s) | (c >> (28 - s))) & 0xFFFFFFF
        d = ((d << s) | (d >> (28 - s))) & 0xFFFFFFF
        subkeys.append(perm(c << 28 | d, DES_PC2, 56))
    b = perm(block, DES_IP, 64)
    l, r = b >> 32, b & M32
    for sk in subkeys:
        x = perm(r, DES_E, 32) ^ sk
        o = 0
        for i in range(8):
            six = (x >> (42 - 6 * i)) & 63
            row = (six & 0x20) >> 4 | (six & 1)
            o = (o << 4) | DES_S[i][row * 16 + ((six >> 1) & 15)]
        l, r = r, l ^ perm(o, DES_P, 32)
    pre = r << 32 | l
    fp = [0] * 64
    for i, p in enumerate(DES_IP):
        fp[p - 1] = i + 1
    return perm(pre, fp, 64)


# ---- pi digits (Blowfish) ----

def pi_hex_words(nwords):
    bits = nwords * 32 + 64
    one = 1 << bits

    def arctan_inv(x):
        total, term, n, sign = 0, one // x, 1, 1
        x2 = x * x
        while term:
            total += sign * (term // n)
            term //= x2
            n += 2
            sign = -sign
        return total
    pi = 16 * arctan_inv(5) - 4 * arctan_inv(239)
    frac = pi - 3 * one
    return [(frac >> (bits - 32 * (i + 1))) & M32 for i in range(nwords)]


# ---- hashes ----

def primes(n):
    out, k = [], 2
    while len(out) < n:
        if all(k % p for p in out):
            out.append(k)
        k += 1
    return out


def iroot(v, n):
    lo, hi = 0, 1 << ((v.bit_length() + n - 1) // n + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** n <= v:
            lo = mid
        else:
            hi = mid - 1
    return lo


def frac_root_bits(p, n, bits):
    return iroot(p << (bits * n), n) & ((1 << bits) - 1)


def md5_t():
    import math
    return [int(abs(math.sin(i + 1)) * 2 ** 32) & M32 for i in range(64)]


def md5(msg, T):
    S = [7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4 + [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    m = msg + b"\x80" + b"\x00" * ((55 - len(msg)) % 64) + struct.pack("<Q", 8 * len(msg))
    for off in range(0, len(m), 64):
        X = struct.unpack("<16I", m[off:off + 64])
        a, b, c, d = h
        for i in range(64):
            if i < 16:
                f, g = (b & c) | (~b & d), i
            elif i < 32:
                f, g = (d & b) | (~d & c), (5 * i + 1) % 16
            elif i < 48:
                f, g = b ^ c ^ d, (3 * i + 5) % 16
            else:
                f, g = c ^ (b | (~d & M32)), (7 * i) % 16
            f = (f + a + T[i] + X[g]) & M32
            a, d, c = d, c, b
            b = (b + ((f << S[i]) | (f >> (32 - S[i])))) & M32
        h = [(x + y) & M32 for x, y in zip(h, [a, b, c, d])]
    return struct.pack("<4I", *h)


def sha2(msg, K, H, bits):
    mask = (1 << bits) - 1
    rot = (lambda x, n: ((x >> n) | (x << (bits - n))) & mask)
    bs = 64 if bits == 32 else 128
    fmt = ">16I" if bits == 32 else ">16Q"
    if bits == 32:
        s0r, s1r, S0r, S1r = (7, 18, 3), (17, 19, 10), (2, 13, 22), (6, 11, 25)
    else:
        s0r, s1r, S0r, S1r = (1, 8, 7), (19, 61, 6), (28, 34, 39), (14, 18, 41)
    lenfmt = ">Q" if bits == 32 else ">QQ"
    lenb = struct.pack(lenfmt, 8 * len(msg)) if bits == 32 else struct.pack(lenfmt, 0, 8 * len(msg))
    m = msg + b"\x80" + b"\x00" * ((bs - len(lenb) - 1 - len(msg)) % bs) + lenb
    h = list(H)
    for off in range(0, len(m), bs):
        w = list(struct.unpack(fmt, m[off:off + bs]))
        for i in range(16, len(K)):
            s0 = rot(w[i - 15], s0r[0]) ^ rot(w[i - 15], s0r[1]) ^ (w[i - 15] >> s0r[2])
            s1 = rot(w[i - 2], s1r[0]) ^ rot(w[i - 2], s1r[1]) ^ (w[i - 2] >> s1r[2])
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & mask)
        a, b, c, d, e, f, g, hh = h
        for i in range(len(K)):
            t1 = (hh + (rot(e, S1r[0]) ^ rot(e, S1r[1]) ^ rot(e, S1r[2])) + ((e & f) ^ (~e & g)) + K[i] + w[i]) & mask
            t2 = ((rot(a, S0r[0]) ^ rot(a, S0r[1]) ^ rot(a, S0r[2])) + ((a & b) ^ (a & c) ^ (b & c))) & mask
            hh, g, f, e, d, c, b, a = g, f, e, (d + t1) & mask, c, b, a, (t1 + t2) & mask
        h = [(x + y) & mask for x, y in zip(h, [a, b, c, d, e, f, g, hh])]
    return b"".join(x.to_bytes(bits // 8, "big") for x in h)


def keccak_rc():
    def rc(t):
        if t % 255 == 0:
            return 1
        r = 1
        for _ in range(t % 255):
            r <<= 1
            if r & 0x100:
                r ^= 0x171
        return r & 1
    out = []
    for i in range(24):
        v = 0
        for j in range(7):
            if rc(j + 7 * i):
                v |= 1 << ((1 << j) - 1)
        out.append(v)
    return out


# ---- CRCs ----

def crc_table_reflected(poly, width):
    out = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ poly if c & 1 else c >> 1
        out.append(c)
    return out


def crc_table_msb(poly, width):
    top, mask = 1 << (width - 1), (1 << width) - 1
    out = []
    for i in range(256):
        c = i << (width - 8)
        for _ in range(8):
            c = ((c << 1) ^ poly) & mask if c & top else (c << 1) & mask
        out.append(c)
    return out


def crc_reflected(table, data, init, xorout, width):
    c = init
    for b in data:
        c = table[(c ^ b) & 0xFF] ^ (c >> 8)
    return c ^ xorout


def crc_msb(table, data, init, xorout, width):
    mask = (1 << width) - 1
    c = init
    for b in data:
        c = ((c << 8) & mask) ^ table[((c >> (width - 8)) ^ b) & 0xFF]
    return c ^ xorout


def main():
    sbox, isbox, te, td, rcon = aes_tables()
    key = bytes(range(16))
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert aes128_encrypt(key, pt, sbox, te, rcon).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a", "AES"
    assert te[0][0] == 0xC66363A5 and td[0][0] == 0x51F4A750, "AES T"
    assert des_encrypt(0x133457799BBCDFF1, 0x0123456789ABCDEF) == 0x85E813540F0AB405, "DES"
    pi = pi_hex_words(18 + 1024)
    assert pi[0] == 0x243F6A88 and pi[17] == 0x8979FB1B and pi[18] == 0xD1310BA6, "pi"
    P = primes(80)
    k512 = [frac_root_bits(p, 3, 64) for p in P]
    k256 = [k >> 32 for k in k512[:64]]
    iv256 = [frac_root_bits(p, 2, 32) for p in P[:8]]
    iv512 = [frac_root_bits(p, 2, 64) for p in P[:8]]
    iv384 = [frac_root_bits(p, 2, 64) for p in P[8:16]]
    iv224 = [v & M32 for v in iv384]
    T = md5_t()
    msg = b"peregrine crypto constants"
    assert md5(msg, T) == hashlib.md5(msg).digest(), "MD5"
    assert sha2(msg, k256, iv256, 32) == hashlib.sha256(msg).digest(), "SHA-256"
    assert sha2(msg, k256, iv224, 32)[:28] == hashlib.sha224(msg).digest(), "SHA-224"
    assert sha2(msg, k512, iv512, 64) == hashlib.sha512(msg).digest(), "SHA-512"
    assert sha2(msg, k512, iv384, 64)[:48] == hashlib.sha384(msg).digest(), "SHA-384"
    rc = keccak_rc()
    assert rc[0] == 1 and rc[1] == 0x8082 and rc[2] == 0x800000000000808A and rc[23] == 0x8000000080008008, "Keccak"
    chk = b"123456789"
    crc32 = crc_table_reflected(0xEDB88320, 32)
    crc32c = crc_table_reflected(0x82F63B78, 32)
    crc32m = crc_table_msb(0x04C11DB7, 32)
    crc64 = crc_table_reflected(0xC96C5795D7870F42, 64)
    crc16c = crc_table_msb(0x1021, 16)
    crc16 = crc_table_reflected(0xA001, 16)
    assert crc_reflected(crc32, chk, M32, M32, 32) == 0xCBF43926
    assert crc_reflected(crc32c, chk, M32, M32, 32) == 0xE3069283
    assert crc_msb(crc32m, chk, M32, M32, 32) == 0xFC891918          # CRC-32/BZIP2
    assert crc_reflected(crc64, chk, M64, M64, 64) == 0x995DC9BBDF1939FA   # CRC-64/XZ
    assert crc_msb(crc16c, chk, 0xFFFF, 0, 16) == 0x29B1                # CRC-16/CCITT-FALSE
    assert crc_reflected(crc16, chk, 0, 0, 16) == 0xBB3D                # CRC-16/ARC
    zlib_lbase = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163,
                  195, 227, 258]
    zlib_dbase = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049,
                  3073, 4097, 6145, 8193, 12289, 16385, 24577]
    zlib_order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]
    b64 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    b64url = b64[:62] + b"-_"

    # Data signatures: (label, algorithm, width, values, flags). Flags: W = also wider little-endian encodings for
    # small values (u8 -> u16 / u32, u16 -> u32), B = also big-endian (width > 1).
    sigs = [
        ("aes_sbox", "AES", 1, sbox, "W"), ("aes_inv_sbox", "AES", 1, isbox, "W"),
        ("aes_te0", "AES", 4, te[0], "B"), ("aes_te1", "AES", 4, te[1], "B"),
        ("aes_te2", "AES", 4, te[2], "B"), ("aes_te3", "AES", 4, te[3], "B"),
        ("aes_td0", "AES", 4, td[0], "B"), ("aes_td1", "AES", 4, td[1], "B"),
        ("aes_td2", "AES", 4, td[2], "B"), ("aes_td3", "AES", 4, td[3], "B"),
        ("aes_rcon", "AES", 4, [r << 24 for r in rcon], "B"),
        ("des_sbox", "DES", 1, [v for s in DES_S for v in s], "W"),
        ("blowfish_p", "Blowfish", 4, pi[:18], "B"),
        ("blowfish_s0", "Blowfish", 4, pi[18:18 + 256], "B"), ("blowfish_s1", "Blowfish", 4, pi[274:530], "B"),
        ("blowfish_s2", "Blowfish", 4, pi[530:786], "B"), ("blowfish_s3", "Blowfish", 4, pi[786:1042], "B"),
        ("md5_t", "MD5", 4, T, "B"), ("md5_iv", "MD5", 4, [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476], "B"),
        ("sha1_iv", "SHA-1", 4, [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0], "B"),
        ("sha1_k", "SHA-1", 4, [0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6], "B"),
        ("sha256_k", "SHA-256", 4, k256, "B"), ("sha256_iv", "SHA-256", 4, iv256, "B"),
        ("sha224_iv", "SHA-224", 4, iv224, "B"),
        ("sha512_k", "SHA-512", 8, k512, "B"), ("sha512_iv", "SHA-512", 8, iv512, "B"),
        ("sha384_iv", "SHA-384", 8, iv384, "B"),
        ("keccak_rc", "SHA-3 / Keccak", 8, rc, "B"),
        ("crc32_table", "CRC-32", 4, crc32, "B"), ("crc32c_table", "CRC-32C", 4, crc32c, "B"),
        ("crc32_msb_table", "CRC-32 (MSB-first)", 4, crc32m, "B"), ("crc64_table", "CRC-64/XZ", 8, crc64, "B"),
        ("crc16_ccitt_table", "CRC-16/CCITT", 2, crc16c, "B"), ("crc16_table", "CRC-16/ARC", 2, crc16, "B"),
        ("chacha_sigma", "ChaCha / Salsa20", 1, list(b"expand 32-byte k"), ""),
        ("chacha_tau", "ChaCha / Salsa20", 1, list(b"expand 16-byte k"), ""),
        ("base64_alphabet", "Base64", 1, list(b64), ""), ("base64url_alphabet", "Base64url", 1, list(b64url), ""),
        ("zlib_length_base", "deflate", 2, zlib_lbase, "W"), ("zlib_dist_base", "deflate", 2, zlib_dbase, "W"),
        ("zlib_clen_order", "deflate", 1, zlib_order, "W"),
    ]
    # Code constants: (value, group, strong). Group hits need two distinct constants of the group in one function,
    # or one strong constant.
    consts = []
    consts += [(v, "MD5", False) for v in T + [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]]
    consts += [(v, "SHA-1", False) for v in [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0,
                                             0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6]]
    consts += [(v, "SHA-256", False) for v in k256 + iv256 + iv224]
    consts += [(v, "SHA-512", False) for v in k512 + iv512 + iv384]
    consts += [(0x9E3779B9, "TEA", False), (0xC6EF3720, "TEA", False)]
    consts += [(0xB7E15163, "RC5 / RC6", True), (0x9E3779B9, "RC5 / RC6", False)]
    consts += [(v, "ChaCha / Salsa20", False) for v in [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574, 0x3120646E, 0x79622D36]]
    consts += [(0xEDB88320, "CRC-32", True), (0x82F63B78, "CRC-32C", True), (0x04C11DB7, "CRC-32 (MSB-first)", True),
               (0xC96C5795D7870F42, "CRC-64/XZ", True), (0x42F0E1EBA9EA3693, "CRC-64/ECMA", True)]
    consts += [(v, "Blowfish", False) for v in pi[:18]]
    consts += [(v, "MurmurHash3", False) for v in [0xCC9E2D51, 0x1B873593, 0xE6546B64, 0x85EBCA6B, 0xC2B2AE35]]
    consts += [(v, "xxHash", False) for v in [0x9E3779B1, 0x85EBCA77, 0xC2B2AE3D, 0x27D4EB2F, 0x165667B1]]
    consts += [(0x811C9DC5, "FNV-1", False), (0x01000193, "FNV-1", False),
               (0xCBF29CE484222325, "FNV-1 (64)", True), (0x100000001B3, "FNV-1 (64)", False)]
    consts += [(v, "SipHash", False) for v in [0x736F6D6570736575, 0x646F72616E646F6D, 0x6C7967656E657261, 0x7465646279746573]]
    consts += [(v, "SHA-3 / Keccak", False) for v in rc if v > 0xFFFF]

    ctype = {1: "u8", 2: "u16", 4: "u32", 8: "u64"}
    with open(sys.argv[1], "w", encoding="utf-8", newline="\n") as f:
        f.write("// Generated by tools/gen_crypto_consts.py (tables computed from their definitions and checked against\n")
        f.write("// known-answer vectors). Do not edit.\n")
        for name, alg, w, vals, fl in sigs:
            digits = 2 * w
            items = ["0x%0*X" % (digits, v) for v in vals]
            f.write("static const %s D_%s[%d] = {\n" % (ctype[w], name, len(vals)))
            for i in range(0, len(items), 8 if w >= 4 else 16):
                f.write("    " + ", ".join(items[i:i + (8 if w >= 4 else 16)]) + ",\n")
            f.write("};\n")
        f.write("static const CryptoSig SIGS[] = {\n")
        for name, alg, w, vals, fl in sigs:
            flags = " | ".join(["CS_WIDEN"] * ("W" in fl) + ["CS_BIG_ENDIAN"] * ("B" in fl)) or "0"
            f.write('    { "%s", "%s", %d, %d, D_%s, %s },\n' % (name, alg, w, len(vals), name, flags))
        f.write("};\n")
        f.write("static const CryptoConst CONSTS[] = {\n")
        for v, g, strong in sorted(consts):
            f.write('    { 0x%XULL, "%s", %s },\n' % (v, g, "true" if strong else "false"))
        f.write("};\n")

    # Fixture tables (a subset, several encodings).
    def carr(ty, name, vals, digits):
        items = ["0x%0*X" % (digits, v) for v in vals]
        lines = [", ".join(items[i:i + 8]) for i in range(0, len(items), 8)]
        return "const %s %s[%d] = {\n    %s\n};\n" % (ty, name, len(vals), ",\n    ".join(lines))
    with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as f:
        f.write("// Generated by tools/gen_crypto_consts.py: tables for tests/fixtures/crypto.c. Do not edit.\n")
        f.write("typedef unsigned char u8_t;\ntypedef unsigned short u16_t;\ntypedef unsigned int u32_t;\n")
        f.write("typedef unsigned long long u64_t;\n")
        f.write(carr("u8_t", "fx_aes_sbox", sbox, 2))
        f.write(carr("u32_t", "fx_aes_te0", te[0], 8))
        f.write(carr("u8_t", "fx_aes_td0_be", [b for v in td[0] for b in v.to_bytes(4, "big")], 2))
        f.write(carr("u32_t", "fx_crc32_table", crc32, 8))
        f.write(carr("u64_t", "fx_crc64_table", crc64, 16))
        f.write(carr("u32_t", "fx_sha256_k", k256, 8))
        f.write(carr("u64_t", "fx_sha512_k", k512, 16))
        f.write(carr("u32_t", "fx_md5_t", T, 8))
        f.write(carr("u32_t", "fx_blowfish_p", pi[:18], 8))
        f.write(carr("u32_t", "fx_des_sbox", [v for s in DES_S for v in s], 2))
        f.write(carr("u16_t", "fx_zlib_lbase", zlib_lbase, 4))
        f.write(carr("u64_t", "fx_keccak_rc", rc, 16))
        f.write('const char fx_base64[] = "%s";\n' % b64.decode())
    print("%d signatures, %d constants" % (len(sigs), len(consts)))


main()
