// AES-NI / VAES, VPCLMULQDQ and GFNI (legacy SSE, VEX and EVEX forms; DESIGN.md §6.18). Portable software: T-table
// AES rounds, a 4-bit-window carry-less multiply and GF(2^8) log / exp / inverse tables, all built at compile time,
// so the emulator runs these on hosts without the instructions. Legacy pclmulqdq lives in ops_sse_int.cpp.
//
// Every 128-bit lane is independent (VAES / VPCLMULQDQ widen per lane). Legacy forms: dst = src1 = op[0], m128
// sources 16-byte aligned (#GP), bits above 127 kept; VEX / EVEX: dst op[0], sources op[1] / op[2], upper bits
// zeroed. Only GFNI's EVEX forms take {k} / {z} / {1to8}; VAES and VPCLMULQDQ have none.
#include "emu/ops_vec.h"

namespace {

// ---- GF(2^8) mod x^8 + x^4 + x^3 + x + 1 (0x11B: AES and GFNI) ----

constexpr u8 gf_xtime(u8 x) { return (u8)((x << 1) ^ ((x & 0x80) ? 0x1B : 0)); }
constexpr u8 gf_mul_slow(u8 a, u8 b) {
    u8 r = 0;
    while (b) {
        if (b & 1) r ^= a;
        a = gf_xtime(a);
        b >>= 1;
    }
    return r;
}
constexpr u8 rotl8(u8 x, u32 n) { return (u8)((x << n) | (x >> (8 - n))); }

struct CryptoTables {
    u8 exp[512];            // 3^i (doubled: exp[log a + log b] needs no modulo)
    u8 log[256];            // log[0] unused
    u8 inv[256];            // multiplicative inverse, inv[0] = 0
    u8 sbox[256], isbox[256];
    u32 te[256];            // encryption round: bytes (2s, s, s, 3s) of s = sbox[x]
    u32 td[256];            // decryption round: bytes (14s, 9s, 13s, 11s) of s = isbox[x]
    u32 tm[256];            // InvMixColumns alone (aesimc): bytes (14x, 9x, 13x, 11x)
};

constexpr u32 col4(u8 b0, u8 b1, u8 b2, u8 b3) { return b0 | (u32)b1 << 8 | (u32)b2 << 16 | (u32)b3 << 24; }

constexpr CryptoTables make_tables() {
    CryptoTables t = {};
    u8 p = 1;
    for (u32 i = 0; i < 255; ++i) {
        t.exp[i] = t.exp[i + 255] = p;
        t.log[p] = (u8)i;
        p ^= gf_xtime(p);                       // * 3, a generator
    }
    t.exp[510] = t.exp[0];
    t.exp[511] = t.exp[1];
    for (u32 x = 1; x < 256; ++x) t.inv[x] = t.exp[(255 - t.log[x]) % 255];
    for (u32 x = 0; x < 256; ++x) {
        const u8 v = t.inv[x];
        const u8 s = (u8)(v ^ rotl8(v, 1) ^ rotl8(v, 2) ^ rotl8(v, 3) ^ rotl8(v, 4) ^ 0x63);
        t.sbox[x] = s;
        t.isbox[s] = (u8)x;
    }
    for (u32 x = 0; x < 256; ++x) {
        const u8 s = t.sbox[x], si = t.isbox[x], m = (u8)x;
        t.te[x] = col4(gf_mul_slow(s, 2), s, s, gf_mul_slow(s, 3));
        t.td[x] = col4(gf_mul_slow(si, 14), gf_mul_slow(si, 9), gf_mul_slow(si, 13), gf_mul_slow(si, 11));
        t.tm[x] = col4(gf_mul_slow(m, 14), gf_mul_slow(m, 9), gf_mul_slow(m, 13), gf_mul_slow(m, 11));
    }
    return t;
}
constexpr CryptoTables s_ct = make_tables();
static_assert(s_ct.sbox[0] == 0x63 && s_ct.sbox[0x53] == 0xED && s_ct.isbox[0x63] == 0, "AES S-box");

inline u32 rotl32(u32 x, u32 n) { return (x << n) | (x >> (32 - n)); }

// ---- AES rounds on one 128-bit lane (state byte 4c + r = row r of column c, as FIPS-197 lays out the input) ----

// Byte i of the result after ShiftRows / InvShiftRows takes byte s_shift[i] / s_ishift[i] of the state.
constexpr u8 s_shift[16] = { 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11 };
constexpr u8 s_ishift[16] = { 0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3 };

// Column c of a full round = T[a0] ^ rotl(T[a1], 8) ^ rotl(T[a2], 16) ^ rotl(T[a3], 24) over the shifted bytes.
inline void aes_round(const u32* tab, const u8* shift, const EmuXmm& st, const EmuXmm& key, EmuXmm& r) {
    for (u32 c = 0; c < 4; ++c) {
        const u8* sh = shift + 4 * c;
        r.d[c] = tab[st.b[sh[0]]] ^ rotl32(tab[st.b[sh[1]]], 8) ^ rotl32(tab[st.b[sh[2]]], 16) ^
                 rotl32(tab[st.b[sh[3]]], 24) ^ key.d[c];
    }
}
inline void aes_last(const u8* box, const u8* shift, const EmuXmm& st, const EmuXmm& key, EmuXmm& r) {
    for (u32 i = 0; i < 16; ++i) r.b[i] = (u8)(box[st.b[shift[i]]] ^ key.b[i]);
}

enum : u32 { AES_ENC, AES_ENCLAST, AES_DEC, AES_DECLAST };

void aes_lane(u32 kind, const EmuXmm& st, const EmuXmm& key, EmuXmm& r) {
    switch (kind) {
        case AES_ENC: aes_round(s_ct.te, s_shift, st, key, r); break;
        case AES_ENCLAST: aes_last(s_ct.sbox, s_shift, st, key, r); break;
        case AES_DEC: aes_round(s_ct.td, s_ishift, st, key, r); break;
        default: aes_last(s_ct.isbox, s_ishift, st, key, r); break;
    }
}

// ---- operands shared by the handlers ----

// Two-source forms: legacy op0 (state / dst) + op1 (m128 aligned), VEX / EVEX op1 + op2. Only the low emu_vlen
// bytes matter.
u32 rd2(Emu* e, const EmuInsn* in, EmuZmm* a, EmuZmm* b) {
    if (in->enc == EMU_ENC_LEGACY) {
        emu_vreg_get(&e->cpu, in->op[0].reg, a);
        return emu_sse_rd(e, &in->op[1], &b->x[0]);
    }
    u32 r = emu_vrd(e, in, &in->op[1], a);
    if (r == EMU_EX_NEXT) r = emu_vrd(e, in, &in->op[2], b);
    return r;
}
// One-source forms (aesimc / aeskeygenassist): op1 in every encoding.
u32 rd1(Emu* e, const EmuInsn* in, EmuZmm* a) {
    if (in->enc == EMU_ENC_LEGACY) return emu_sse_rd(e, &in->op[1], &a->x[0]);
    return emu_vrd(e, in, &in->op[1], a);
}
// Legacy: the xmm part only (bits above 127 kept); VEX / EVEX: emu_vlen bytes, the rest zeroed.
u32 wr_all(Emu* e, const EmuInsn* in, const EmuZmm& r) {
    if (in->enc == EMU_ENC_LEGACY) return emu_sse_wr(e, &in->op[0], &r.x[0]);
    return emu_vwr_all(e, in, &in->op[0], &r, emu_vlen(in));
}

// ---- AES ----

// aesenc / aesenclast / aesdec / aesdeclast and their v forms (aux = AES_*): per lane, state = src1, key = src2.
u32 op_aes(Emu* e, const EmuInsn* in) {
    EmuZmm a, b, r;
    const u32 rr = rd2(e, in, &a, &b);
    if (rr != EMU_EX_NEXT) return rr;
    for (u32 l = 0; l < in->vl; ++l) aes_lane(in->aux, a.x[l], b.x[l], r.x[l]);
    return wr_all(e, in, r);
}

// aesimc / vaesimc: InvMixColumns.
u32 op_aesimc(Emu* e, const EmuInsn* in) {
    EmuZmm a, r;
    const u32 rr = rd1(e, in, &a);
    if (rr != EMU_EX_NEXT) return rr;
    for (u32 c = 0; c < 4; ++c) {
        const u32 w = a.x[0].d[c];
        r.x[0].d[c] = s_ct.tm[w & 0xFF] ^ rotl32(s_ct.tm[(w >> 8) & 0xFF], 8) ^ rotl32(s_ct.tm[(w >> 16) & 0xFF], 16) ^
                      rotl32(s_ct.tm[w >> 24], 24);
    }
    return wr_all(e, in, r);
}

inline u32 sub_word(u32 w) {
    return s_ct.sbox[w & 0xFF] | (u32)s_ct.sbox[(w >> 8) & 0xFF] << 8 | (u32)s_ct.sbox[(w >> 16) & 0xFF] << 16 |
           (u32)s_ct.sbox[w >> 24] << 24;
}

// aeskeygenassist / vaeskeygenassist: SubWord / RotWord of dwords 1 and 3, RCON = imm8.
u32 op_aeskeygen(Emu* e, const EmuInsn* in) {
    EmuZmm a, r;
    const u32 rr = rd1(e, in, &a);
    if (rr != EMU_EX_NEXT) return rr;
    const u32 rcon = emu_sse_imm(in);
    const u32 x1 = sub_word(a.x[0].d[1]), x3 = sub_word(a.x[0].d[3]);
    r.x[0].d[0] = x1;
    r.x[0].d[1] = ((x1 >> 8) | (x1 << 24)) ^ rcon;
    r.x[0].d[2] = x3;
    r.x[0].d[3] = ((x3 >> 8) | (x3 << 24)) ^ rcon;
    return wr_all(e, in, r);
}

// ---- carry-less multiplication ----

// 64 x 64 -> 128 bits, four bits of y per step over a table of x * 0..15 (products up to 67 bits).
void clmul64(u64 x, u64 y, u64* lo, u64* hi) {
    u64 tl[16], th[16];
    tl[0] = th[0] = 0;
    tl[1] = x;
    th[1] = 0;
    for (u32 i = 2; i < 16; i += 2) {
        tl[i] = tl[i / 2] << 1;
        th[i] = (th[i / 2] << 1) | (tl[i / 2] >> 63);
        tl[i + 1] = tl[i] ^ x;
        th[i + 1] = th[i];
    }
    u64 l = 0, h = 0;
    for (i32 s = 60; s >= 0; s -= 4) {
        h = (h << 4) | (l >> 60);
        l <<= 4;
        const u32 n = (u32)(y >> s) & 15;
        l ^= tl[n];
        h ^= th[n];
    }
    *lo = l;
    *hi = h;
}

// vpclmulqdq: per lane, src1 qword imm[0] x src2 qword imm[4].
u32 op_vpclmulqdq(Emu* e, const EmuInsn* in) {
    EmuZmm a, b, r;
    const u32 rr = rd2(e, in, &a, &b);
    if (rr != EMU_EX_NEXT) return rr;
    const u32 imm = emu_sse_imm(in), sa = imm & 1, sb = (imm >> 4) & 1;
    for (u32 l = 0; l < in->vl; ++l) clmul64(a.q[2 * l + sa], b.q[2 * l + sb], &r.q[2 * l], &r.q[2 * l + 1]);
    return wr_all(e, in, r);
}

// ---- GFNI ----

constexpr u64 BYTES_1 = 0x0101010101010101ull;

// Affine transform of the 8 bytes of x by the 8x8 bit matrix m (byte 7 - i of m = row of result bit i):
// result bit i of each byte = parity(m.byte[7 - i] & x.byte) ^ imm bit i.
inline u64 gf_affine8(u64 m, u64 x, u32 imm) {
    u64 r = 0;
    for (u32 i = 0; i < 8; ++i) {
        u64 t = x & (((m >> (8 * (7 - i))) & 0xFF) * BYTES_1);
        t ^= t >> 4;                            // fold each byte's parity into its bit 0
        t ^= t >> 2;
        t ^= t >> 1;
        r |= (t & BYTES_1) << i;
    }
    return r ^ ((u64)(imm & 0xFF) * BYTES_1);
}

inline u64 gf_inv8(u64 x) {
    u64 r = 0;
    for (u32 k = 0; k < 8; ++k) r |= (u64)s_ct.inv[(x >> (8 * k)) & 0xFF] << (8 * k);
    return r;
}

// Sources and write of the GFNI forms: legacy / VEX as rd2 / wr_all; EVEX writes bytes under {k} / {z}. Memory
// fault suppression follows the SDM exception class (measured on Zen 4): vgf2p8mulb (E4, byte elements under a byte
// mask) skips disabled bytes; the affine forms (E4NF: qword matrix elements under a byte mask) read the whole operand /
// the broadcast qword whatever the mask, even k = 0. VAES / VPCLMULQDQ have no EVEX masking (plain reads).
u32 gf_rd(Emu* e, const EmuInsn* in, EmuZmm* a, EmuZmm* b, bool suppress, u64 bmask) {
    if (in->enc != EMU_ENC_EVEX) return rd2(e, in, a, b);
    u32 r = emu_vrd(e, in, &in->op[1], a);
    if (r != EMU_EX_NEXT) return r;
    return suppress ? emu_vrd_masked(e, in, &in->op[2], b, 1, bmask) : emu_vrd(e, in, &in->op[2], b);
}
u32 gf_wr(Emu* e, const EmuInsn* in, const EmuZmm& r, u64 bmask) {
    if (in->enc != EMU_ENC_EVEX) return wr_all(e, in, r);
    return emu_vwr(e, in, &in->op[0], &r, emu_vlen(in), 1, bmask);
}

enum : u32 { GF_AFFINE, GF_AFFINEINV };

// gf2p8affineqb / gf2p8affineinvqb (aux = GF_*) and the v forms: x = src1 bytes, matrix = src2 qwords, imm8.
u32 op_gf2p8affine(Emu* e, const EmuInsn* in) {
    const u32 bytes = emu_vlen(in);
    const u64 bm = emu_kmask(e, in, bytes);
    EmuZmm x, m, r;
    const u32 rr = gf_rd(e, in, &x, &m, false, bm);
    if (rr != EMU_EX_NEXT) return rr;
    const u32 imm = emu_sse_imm(in);
    for (u32 j = 0; j < bytes / 8; ++j)
        r.q[j] = gf_affine8(m.q[j], in->aux == GF_AFFINEINV ? gf_inv8(x.q[j]) : x.q[j], imm);
    return gf_wr(e, in, r, bm);
}

// gf2p8mulb / vgf2p8mulb: bytewise product mod 0x11B.
u32 op_gf2p8mulb(Emu* e, const EmuInsn* in) {
    const u32 bytes = emu_vlen(in);
    const u64 bm = emu_kmask(e, in, bytes);
    EmuZmm a, b, r;
    const u32 rr = gf_rd(e, in, &a, &b, true, bm);
    if (rr != EMU_EX_NEXT) return rr;
    for (u32 i = 0; i < bytes; ++i) {
        const u8 x = a.b[i], y = b.b[i];
        r.b[i] = (x && y) ? s_ct.exp[s_ct.log[x] + s_ct.log[y]] : 0;
    }
    return gf_wr(e, in, r, bm);
}

const EmuOpRow s_crypto_rows[] = {
    { ZYDIS_MNEMONIC_AESENC, op_aes, AES_ENC },
    { ZYDIS_MNEMONIC_AESENCLAST, op_aes, AES_ENCLAST },
    { ZYDIS_MNEMONIC_AESDEC, op_aes, AES_DEC },
    { ZYDIS_MNEMONIC_AESDECLAST, op_aes, AES_DECLAST },
    { ZYDIS_MNEMONIC_VAESENC, op_aes, AES_ENC },
    { ZYDIS_MNEMONIC_VAESENCLAST, op_aes, AES_ENCLAST },
    { ZYDIS_MNEMONIC_VAESDEC, op_aes, AES_DEC },
    { ZYDIS_MNEMONIC_VAESDECLAST, op_aes, AES_DECLAST },
    { ZYDIS_MNEMONIC_AESIMC, op_aesimc },
    { ZYDIS_MNEMONIC_VAESIMC, op_aesimc },
    { ZYDIS_MNEMONIC_AESKEYGENASSIST, op_aeskeygen },
    { ZYDIS_MNEMONIC_VAESKEYGENASSIST, op_aeskeygen },
    { ZYDIS_MNEMONIC_VPCLMULQDQ, op_vpclmulqdq },
    { ZYDIS_MNEMONIC_GF2P8AFFINEQB, op_gf2p8affine, GF_AFFINE },
    { ZYDIS_MNEMONIC_GF2P8AFFINEINVQB, op_gf2p8affine, GF_AFFINEINV },
    { ZYDIS_MNEMONIC_VGF2P8AFFINEQB, op_gf2p8affine, GF_AFFINE },
    { ZYDIS_MNEMONIC_VGF2P8AFFINEINVQB, op_gf2p8affine, GF_AFFINEINV },
    { ZYDIS_MNEMONIC_GF2P8MULB, op_gf2p8mulb },
    { ZYDIS_MNEMONIC_VGF2P8MULB, op_gf2p8mulb },
};

}  // namespace

EMU_OPS_REGISTER(s_crypto_rows);
