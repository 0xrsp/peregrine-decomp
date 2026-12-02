// Crypto / bit-field extensions of the emulator (src/emu/ops_crypto*.cpp, ops_sse4a.cpp): AES-NI / VAES, PCLMULQDQ /
// VPCLMULQDQ, SHA, GFNI, SSE4a. Differential forms against the host CPU (tests/emu_diff.h) and known-answer tests
// that run on any host (FIPS-197 AES-128, SHA-1 / SHA-256 of "abc" through the round instructions, the GCM GHASH
// vector through carry-less multiplies, the AES S-box through gf2p8affineinvqb).
#include "emu_diff.h"
#include "test.h"
#include "arch/asm.h"
#include "emu/cpuid.h"
#include "emu/emu.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 A = ED_ALIGN16;                       // legacy m128: mostly aligned (misaligned: #GP compared)
constexpr u32 X = ED_CROSS;                         // page-straddling memory operands (faults / split accesses)

const EdForm s_crypto_forms[] = {
    // ---- AES-NI (legacy) ----
    { "aesenc xmm1, xmm2" }, { "aesenc xmm9, xmmword ptr [rbx]", A }, { "aesenclast xmm1, xmm2" },
    { "aesenclast xmm1, xmmword ptr [rbx]", A }, { "aesdec xmm1, xmm2" }, { "aesdec xmm1, xmmword ptr [rbx]", A },
    { "aesdeclast xmm14, xmm2" }, { "aesdeclast xmm1, xmmword ptr [rbx]", A }, { "aesenc xmm3, xmm3" },
    { "aesimc xmm1, xmm2" }, { "aesimc xmm1, xmmword ptr [rbx]", A }, { "aesimc xmm1, xmm1" },
    { "aeskeygenassist xmm1, xmm2, 0x01" }, { "aeskeygenassist xmm1, xmm2, 0x36" },
    { "aeskeygenassist xmm1, xmm2, 0x80" }, { "aeskeygenassist xmm1, xmm2, 0x00" },
    { "aeskeygenassist xmm1, xmm2, 0xFF" }, { "aeskeygenassist xmm10, xmmword ptr [rbx], 0x1B", A },

    // ---- AES VEX.128 (AVX + AES) / VEX.256 (VAES) ----
    { "vaesenc xmm1, xmm2, xmm3" }, { "vaesenc xmm1, xmm2, xmmword ptr [rbx]", X },
    { "vaesenclast xmm1, xmm2, xmm3" }, { "vaesenclast xmm1, xmm2, xmmword ptr [rbx]" },
    { "vaesdec xmm1, xmm2, xmm3" }, { "vaesdec xmm1, xmm2, xmmword ptr [rbx]" },
    { "vaesdeclast xmm1, xmm2, xmm3" }, { "vaesdeclast xmm1, xmm2, xmmword ptr [rbx]" },
    { "vaesenc ymm1, ymm2, ymm3" }, { "vaesenc ymm1, ymm2, ymmword ptr [rbx]", X },
    { "vaesenclast ymm1, ymm2, ymm3" }, { "vaesenclast ymm8, ymm2, ymmword ptr [rbx]" },
    { "vaesdec ymm1, ymm2, ymm3" }, { "vaesdec ymm1, ymm12, ymmword ptr [rbx]" },
    { "vaesdeclast ymm1, ymm2, ymm3" }, { "vaesdeclast ymm1, ymm2, ymmword ptr [rbx]" },
    { "vaesimc xmm1, xmm2" }, { "vaesimc xmm1, xmmword ptr [rbx]", X },
    { "vaeskeygenassist xmm1, xmm2, 0x01" }, { "vaeskeygenassist xmm1, xmm2, 0x6C" },
    { "vaeskeygenassist xmm1, xmmword ptr [rbx], 0x80" },
    // ---- AES EVEX.128 / 256 / 512 (VAES + AVX-512VL / F) ----
    { "vaesenc xmm17, xmm18, xmm19" }, { "vaesenc xmm17, xmm2, xmmword ptr [rbx]" },
    { "vaesenc ymm20, ymm21, ymm22" }, { "vaesenc ymm20, ymm1, ymmword ptr [rbx]" },
    { "vaesenc zmm1, zmm2, zmm3" }, { "vaesenc zmm25, zmm26, zmmword ptr [rbx]", X },
    { "vaesenclast xmm16, xmm17, xmm31" }, { "vaesenclast ymm16, ymm17, ymm31" },
    { "vaesenclast zmm1, zmm2, zmm3" }, { "vaesenclast zmm1, zmm2, zmmword ptr [rbx]" },
    { "vaesdec xmm30, xmm29, xmm28" }, { "vaesdec ymm30, ymm29, ymmword ptr [rbx]" },
    { "vaesdec zmm1, zmm2, zmm3" }, { "vaesdec zmm1, zmm2, zmmword ptr [rbx]" },
    { "vaesdeclast xmm16, xmm1, xmm2" }, { "vaesdeclast ymm16, ymm1, ymm2" },
    { "vaesdeclast zmm1, zmm2, zmm3" }, { "vaesdeclast zmm31, zmm2, zmmword ptr [rbx]", X },

    // ---- PCLMULQDQ (legacy handler in ops_sse_int.cpp: extra selectors / junk bits / memory) ----
    { "pclmulqdq xmm1, xmm2, 0x01" }, { "pclmulqdq xmm1, xmm2, 0xEE" }, { "pclmulqdq xmm1, xmmword ptr [rbx], 0x10", A },
    // ---- VPCLMULQDQ VEX.128 (AVX + PCLMULQDQ) / VEX.256 / EVEX ----
    { "vpclmulqdq xmm1, xmm2, xmm3, 0x00" }, { "vpclmulqdq xmm1, xmm2, xmm3, 0x01" },
    { "vpclmulqdq xmm1, xmm2, xmm3, 0x10" }, { "vpclmulqdq xmm1, xmm2, xmm3, 0x11" },
    { "vpclmulqdq xmm1, xmm2, xmm3, 0xEE" }, { "vpclmulqdq xmm1, xmm2, xmmword ptr [rbx], 0x01", X },
    { "vpclmulqdq ymm1, ymm2, ymm3, 0x00" }, { "vpclmulqdq ymm1, ymm2, ymm3, 0x11" },
    { "vpclmulqdq ymm1, ymm2, ymm3, 0x10" }, { "vpclmulqdq ymm1, ymm2, ymmword ptr [rbx], 0x01" },
    { "vpclmulqdq xmm17, xmm18, xmm19, 0x01" }, { "vpclmulqdq xmm17, xmm18, xmmword ptr [rbx], 0x10" },
    { "vpclmulqdq ymm20, ymm21, ymm22, 0x11" }, { "vpclmulqdq ymm20, ymm1, ymmword ptr [rbx], 0x00" },
    { "vpclmulqdq zmm1, zmm2, zmm3, 0x00" }, { "vpclmulqdq zmm1, zmm2, zmm3, 0x01" },
    { "vpclmulqdq zmm1, zmm2, zmm3, 0x10" }, { "vpclmulqdq zmm1, zmm2, zmm3, 0x11" },
    { "vpclmulqdq zmm30, zmm31, zmmword ptr [rbx], 0x7F", X },

    // ---- SHA ----
    { "sha1rnds4 xmm1, xmm2, 0" }, { "sha1rnds4 xmm1, xmm2, 1" }, { "sha1rnds4 xmm1, xmm2, 2" },
    { "sha1rnds4 xmm1, xmm2, 3" }, { "sha1rnds4 xmm1, xmm2, 0xFE" }, { "sha1rnds4 xmm1, xmm1, 0" },
    { "sha1rnds4 xmm12, xmmword ptr [rbx], 2", A },
    { "sha1nexte xmm1, xmm2" }, { "sha1nexte xmm1, xmmword ptr [rbx]", A },
    { "sha1msg1 xmm1, xmm2" }, { "sha1msg1 xmm1, xmmword ptr [rbx]", A },
    { "sha1msg2 xmm1, xmm2" }, { "sha1msg2 xmm1, xmmword ptr [rbx]", A },
    // sha256rnds2 xmm1, xmm2 / xmm0, xmm2 / xmm1, [rbx] (implicit xmm0)
    { "db 0x0F, 0x38, 0xCB, 0xCA" }, { "db 0x0F, 0x38, 0xCB, 0xC2" }, { "db 0x0F, 0x38, 0xCB, 0x0B", A },
    { "db 0x44, 0x0F, 0x38, 0xCB, 0xF9" },          // sha256rnds2 xmm15, xmm1
    { "sha256msg1 xmm1, xmm2" }, { "sha256msg1 xmm1, xmmword ptr [rbx]", A },
    { "sha256msg2 xmm1, xmm2" }, { "sha256msg2 xmm1, xmmword ptr [rbx]", A },

    // ---- GFNI (legacy) ----
    { "gf2p8affineqb xmm1, xmm2, 0" }, { "gf2p8affineqb xmm1, xmm2, 0x63" }, { "gf2p8affineqb xmm1, xmm1, 0xFF" },
    { "gf2p8affineqb xmm1, xmmword ptr [rbx], 0x5A", A },
    { "gf2p8affineinvqb xmm1, xmm2, 0" }, { "gf2p8affineinvqb xmm1, xmm2, 0x63" },
    { "gf2p8affineinvqb xmm11, xmmword ptr [rbx], 0xA5", A },
    { "gf2p8mulb xmm1, xmm2" }, { "gf2p8mulb xmm1, xmm1" }, { "gf2p8mulb xmm1, xmmword ptr [rbx]", A },
    // ---- GFNI VEX.128 / 256 ----
    { "vgf2p8affineqb xmm1, xmm2, xmm3, 0x11" }, { "vgf2p8affineqb ymm1, ymm2, ymmword ptr [rbx], 0x63", X },
    { "vgf2p8affineinvqb xmm1, xmm2, xmmword ptr [rbx], 0" }, { "vgf2p8affineinvqb ymm1, ymm2, ymm3, 0x63" },
    { "vgf2p8mulb xmm1, xmm2, xmm3" }, { "vgf2p8mulb ymm1, ymm2, ymm3" }, { "vgf2p8mulb ymm1, ymm2, ymmword ptr [rbx]" },
    // ---- GFNI EVEX: {k} merge / {z}, {1to8} broadcast, xmm16-31 ----
    { "vgf2p8affineqb zmm1, zmm2, zmm3, 0x63" }, { "vgf2p8affineqb zmm1 {k1}, zmm2, zmm3, 0" },
    { "vgf2p8affineqb zmm1 {k2}{z}, zmm2, zmmword ptr [rbx], 0x7E", X },
    { "vgf2p8affineqb zmm1, zmm2, qword ptr [rbx]{1to8}, 0x01" },
    { "vgf2p8affineqb zmm1 {k3}, zmm2, qword ptr [rbx]{1to8}, 0x01", X },
    { "vgf2p8affineqb xmm17 {k1}, xmm18, xmm19, 0x63" }, { "vgf2p8affineqb ymm20 {k4}{z}, ymm21, ymm22, 0xC3" },
    { "vgf2p8affineqb ymm20, ymm21, qword ptr [rbx]{1to4}, 0" },
    { "vgf2p8affineqb xmm16, xmm17, qword ptr [rbx]{1to2}, 0x10" },
    { "vgf2p8affineinvqb zmm1, zmm2, zmm3, 0x63" }, { "vgf2p8affineinvqb zmm1 {k5}{z}, zmm2, zmm3, 0" },
    { "vgf2p8affineinvqb zmm1 {k1}, zmm2, zmmword ptr [rbx], 0x63", X },
    { "vgf2p8affineinvqb zmm29, zmm30, qword ptr [rbx]{1to8}, 0x63" },
    { "vgf2p8affineinvqb xmm17 {k6}, xmm18, xmmword ptr [rbx], 0x05" }, { "vgf2p8affineinvqb ymm24, ymm25, ymm26, 0" },
    { "vgf2p8mulb zmm1, zmm2, zmm3" }, { "vgf2p8mulb zmm1 {k1}, zmm2, zmm3" }, { "vgf2p8mulb zmm1 {k7}{z}, zmm2, zmm3" },
    { "vgf2p8mulb zmm1, zmm2, zmmword ptr [rbx]", X }, { "vgf2p8mulb zmm1 {k2}, zmm2, zmmword ptr [rbx]", X },
    { "vgf2p8mulb xmm17, xmm18, xmm19" }, { "vgf2p8mulb ymm17 {k3}{z}, ymm18, ymmword ptr [rbx]", X },
    // masked memory forms across the guard page: vgf2p8mulb (class E4) suppresses faults per byte, the affine forms
    // (E4NF) read the whole source even with k = 0; VAES / VPCLMULQDQ have no EVEX masking
    { "vgf2p8mulb xmm17 {k1}, xmm18, xmmword ptr [rbx]", X }, { "vgf2p8mulb zmm1 {k5}{z}, zmm2, zmmword ptr [rbx]", X },
    { "vgf2p8affineqb ymm20 {k1}, ymm21, ymmword ptr [rbx], 0x0F", X },
    { "vgf2p8affineqb xmm16 {k7}, xmm17, xmmword ptr [rbx], 0", X },
    { "vgf2p8affineinvqb ymm20 {k2}{z}, ymm21, qword ptr [rbx]{1to4}, 0x63", X },
    { "vgf2p8affineinvqb zmm3 {k4}{z}, zmm4, qword ptr [rbx]{1to8}, 0x63", X },

    // ---- SSE4a (AMD; #UD on both sides on hosts without it) ----
    { "extrq xmm1, 8, 4" }, { "extrq xmm1, 0, 0" }, { "extrq xmm1, 0, 17" }, { "extrq xmm1, 32, 32" },
    { "extrq xmm1, 60, 10" }, { "extrq xmm1, 0x3F, 0x3F" }, { "extrq xmm1, 0xFF, 0xC1" }, { "extrq xmm9, 1, 63" },
    { "extrq xmm1, xmm2" }, { "extrq xmm1, xmm1" }, { "extrq xmm14, xmm3" },
    { "insertq xmm1, xmm2, 8, 4" }, { "insertq xmm1, xmm2, 0, 0" }, { "insertq xmm1, xmm2, 0, 9" },
    { "insertq xmm1, xmm2, 40, 30" }, { "insertq xmm1, xmm2, 0x3F, 0x3F" }, { "insertq xmm1, xmm2, 0xC5, 0xFF" },
    { "insertq xmm1, xmm1, 16, 8" }, { "insertq xmm1, xmm2" }, { "insertq xmm1, xmm1" }, { "insertq xmm13, xmm4" },
    { "movntss dword ptr [rbx], xmm1", X }, { "movntsd qword ptr [rbx], xmm2", X }, { "movntsd qword ptr [rbx + 3], xmm12" },
};

// ---- machine for known-answer tests (full CPUID model: AES / SHA / GFNI / VAES / SSE4a on any host) ----

constexpr u64 CODE = 0x10000, DATA = 0x20000;

bool kat_machine(Emu* e) {
    if (!emu_init(e, nullptr)) return false;
    e->cpuid = emu_cpuid_full();
    if (emu_mem_map(&e->mem, CODE, 0x1000, EMU_PROT_RX) != EMU_MEM_OK) return false;
    return emu_mem_map(&e->mem, DATA, 0x2000, EMU_PROT_RW) == EMU_MEM_OK;
}

// One instruction at CODE; false (with a message) when it doesn't retire.
bool kat_step(Emu* e, const char* text) {
    u8 buf[16];
    char err[128];
    const u32 n = asm_one(ARCH_X64, CODE, text, buf, sizeof(buf), err, sizeof(err));
    if (!n) {
        CHECKF(false, "asm '%s': %s", text, err);
        return false;
    }
    emu_mem_poke(&e->mem, CODE, buf, n);
    e->cpu.rip = CODE;
    const u8 why = emu_step(e);
    CHECKF(why == EMU_STOP_INSN_LIMIT, "'%s': %s", text, e->stop.msg);
    return why == EMU_STOP_INSN_LIMIT;
}

// xmm1 = op(xmm1 = a, xmm2 = b) with xmm0 = x0: the instruction-as-function view the known-answer tests use.
EmuXmm kat2(Emu* e, const char* text, const EmuXmm& a, const EmuXmm& b, const EmuXmm& x0 = {}) {
    e->cpu.xmm[0] = x0;
    e->cpu.xmm[1] = a;
    e->cpu.xmm[2] = b;
    kat_step(e, text);
    return e->cpu.xmm[1];
}

EmuXmm xmm_hex(const char* hex) {           // 32 hex digits in memory byte order
    EmuXmm v = {};
    for (u32 i = 0; i < 16; ++i) {
        u32 x = 0;
        sscanf(hex + 2 * i, "%2x", &x);
        v.b[i] = (u8)x;
    }
    return v;
}
EmuXmm xmm_d(u32 d3, u32 d2, u32 d1, u32 d0) {
    EmuXmm v;
    v.d[0] = d0;
    v.d[1] = d1;
    v.d[2] = d2;
    v.d[3] = d3;
    return v;
}
EmuXmm xmm_add32(const EmuXmm& a, const EmuXmm& b) {
    EmuXmm r;
    for (u32 i = 0; i < 4; ++i) r.d[i] = a.d[i] + b.d[i];
    return r;
}
EmuXmm xmm_xor(const EmuXmm& a, const EmuXmm& b) {
    EmuXmm r;
    r.q[0] = a.q[0] ^ b.q[0];
    r.q[1] = a.q[1] ^ b.q[1];
    return r;
}
bool xmm_eq(const EmuXmm& a, const EmuXmm& b) { return !memcmp(&a, &b, 16); }
u32 be32(const u8* p) { return (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3]; }

// Bit-serial reference carry-less multiply.
void clmul_ref(u64 x, u64 y, u64* lo, u64* hi) {
    *lo = *hi = 0;
    for (u32 i = 0; i < 64; ++i)
        if ((y >> i) & 1) {
            *lo ^= x << i;
            if (i) *hi ^= x >> (64 - i);
        }
}

struct KatRng {
    u64 s;
    u64 next() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s;
    }
};

}  // namespace

EMU_DIFF_REGISTER(s_crypto_forms);

// FIPS-197 appendix C.1: AES-128 key expansion with aeskeygenassist, encryption with aesenc / aesenclast, the
// equivalent inverse cipher with aesimc / aesdec / aesdeclast; then the same rounds through vaesenc / vaesdec on four
// zmm lanes (each lane its own block) against the legacy results.
TEST(test_emu_crypto_aes, "emu: AES-128 FIPS-197 vector through aeskeygenassist / aesenc / aesdec / VAES") {
    Emu e;
    CHECK(kat_machine(&e));
    const EmuXmm key = xmm_hex("000102030405060708090a0b0c0d0e0f");
    const EmuXmm pt = xmm_hex("00112233445566778899aabbccddeeff");
    const EmuXmm ct = xmm_hex("69c4e0d86a7b0430d8cdb78070b4c55a");
    static const u8 rcon[10] = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36 };
    EmuXmm rk[11];
    rk[0] = key;
    for (u32 i = 1; i <= 10; ++i) {
        char t[64];
        snprintf(t, sizeof(t), "aeskeygenassist xmm1, xmm2, 0x%02X", rcon[i - 1]);
        const EmuXmm ka = kat2(&e, t, {}, rk[i - 1]);
        u32 w = ka.d[3];                    // RotWord(SubWord(w3)) ^ rcon, then w[j] = w[j-4] ^ w[j-1]
        for (u32 j = 0; j < 4; ++j) rk[i].d[j] = w = w ^ rk[i - 1].d[j];
    }
    CHECK(xmm_eq(rk[10], xmm_hex("13111d7fe3944a17f307a78b4d2b30c5")));    // FIPS-197 A.1 w[40..43]
    EmuXmm s = xmm_xor(pt, rk[0]);
    for (u32 i = 1; i < 10; ++i) s = kat2(&e, "aesenc xmm1, xmm2", s, rk[i]);
    s = kat2(&e, "aesenclast xmm1, xmm2", s, rk[10]);
    CHECKF(xmm_eq(s, ct), "aes-128 ct %016llX%016llX", (unsigned long long)s.q[1], (unsigned long long)s.q[0]);
    EmuXmm d = xmm_xor(ct, rk[10]);
    for (u32 i = 9; i >= 1; --i) d = kat2(&e, "aesdec xmm1, xmm2", d, kat2(&e, "aesimc xmm1, xmm2", {}, rk[i]));
    d = kat2(&e, "aesdeclast xmm1, xmm2", d, rk[0]);
    CHECK(xmm_eq(d, pt));

    // VAES: four lanes, each its own state and key, against the legacy instruction lane by lane
    KatRng rng = { 0x9E3779B97F4A7C15ull };
    static const char* const ops[4][2] = { { "aesenc xmm1, xmm2", "vaesenc zmm1, zmm2, zmm3" },
                                           { "aesenclast xmm1, xmm2", "vaesenclast zmm1, zmm2, zmm3" },
                                           { "aesdec xmm1, xmm2", "vaesdec zmm1, zmm2, zmm3" },
                                           { "aesdeclast xmm1, xmm2", "vaesdeclast zmm1, zmm2, zmm3" } };
    for (u32 k = 0; k < 4; ++k) {
        EmuZmm st, kk;
        for (u32 i = 0; i < 8; ++i) {
            st.q[i] = rng.next();
            kk.q[i] = rng.next();
        }
        EmuXmm want[4];
        for (u32 l = 0; l < 4; ++l) want[l] = kat2(&e, ops[k][0], st.x[l], kk.x[l]);
        emu_vreg_put(&e.cpu, 2, &st, 64);
        emu_vreg_put(&e.cpu, 3, &kk, 64);
        kat_step(&e, ops[k][1]);
        EmuZmm got;
        emu_vreg_get(&e.cpu, 1, &got);
        for (u32 l = 0; l < 4; ++l) CHECKF(xmm_eq(got.x[l], want[l]), "%s lane %u", ops[k][1], l);
    }
    emu_free(&e);
}

// SHA-1 and SHA-256 of "abc" (one padded block) with the SHA instructions doing the rounds and the message schedule
// (the round / schedule structure of the usual SHA-NI code; plain C for the adds / shuffles in between).
TEST(test_emu_crypto_sha, "emu: SHA-1 / SHA-256 of \"abc\" through the SHA instructions") {
    Emu e;
    CHECK(kat_machine(&e));
    u8 block[64] = { 'a', 'b', 'c', 0x80 };
    block[63] = 24;                         // bit length

    // ---- SHA-1: groups hold W[4g .. 4g+3] in dwords 3..0; ABCD with A in dword 3, E in dword 3 ----
    {
        static const u32 h[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
        EmuXmm w[20];
        for (u32 g = 0; g < 4; ++g) w[g] = xmm_d(be32(block + 16 * g), be32(block + 16 * g + 4), be32(block + 16 * g + 8),
                                                  be32(block + 16 * g + 12));
        for (u32 g = 4; g < 20; ++g) {   // W[t] = rol1(W[t-3] ^ W[t-8] ^ W[t-14] ^ W[t-16])
            const EmuXmm m1 = kat2(&e, "sha1msg1 xmm1, xmm2", w[g - 4], w[g - 3]);
            w[g] = kat2(&e, "sha1msg2 xmm1, xmm2", xmm_xor(m1, w[g - 2]), w[g - 1]);
        }
        const EmuXmm abcd0 = xmm_d(h[0], h[1], h[2], h[3]), e0 = xmm_d(h[4], 0, 0, 0);
        EmuXmm abcd = abcd0, prev = {};
        for (u32 g = 0; g < 20; ++g) {
            const EmuXmm ew = g == 0 ? xmm_add32(e0, w[0]) : kat2(&e, "sha1nexte xmm1, xmm2", prev, w[g]);
            prev = abcd;
            char t[48];
            snprintf(t, sizeof(t), "sha1rnds4 xmm1, xmm2, %u", g / 5);
            abcd = kat2(&e, t, abcd, ew);
        }
        const EmuXmm efin = kat2(&e, "sha1nexte xmm1, xmm2", prev, e0);
        abcd = xmm_add32(abcd, abcd0);
        const u32 got[5] = { abcd.d[3], abcd.d[2], abcd.d[1], abcd.d[0], efin.d[3] };
        static const u32 want[5] = { 0xA9993E36, 0x4706816A, 0xBA3E2571, 0x7850C26C, 0x9CD0D89D };
        CHECKF(!memcmp(got, want, sizeof(want)), "sha1 %08X %08X %08X %08X %08X", got[0], got[1], got[2], got[3], got[4]);
    }

    // ---- SHA-256: groups hold W[4g .. 4g+3] in dwords 0..3; state as ABEF / CDGH (A in dword 3) ----
    {
        static const u32 k[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        };
        static const u32 h[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
        u32 wf[64];
        EmuXmm w[16];
        for (u32 t = 0; t < 16; ++t) wf[t] = be32(block + 4 * t);
        for (u32 g = 0; g < 4; ++g) w[g] = xmm_d(wf[4 * g + 3], wf[4 * g + 2], wf[4 * g + 1], wf[4 * g]);
        for (u32 g = 4; g < 16; ++g) {   // W[t] = s1(W[t-2]) + W[t-7] + s0(W[t-15]) + W[t-16]
            EmuXmm m = kat2(&e, "sha256msg1 xmm1, xmm2", w[g - 4], w[g - 3]);
            for (u32 j = 0; j < 4; ++j) m.d[j] += wf[4 * g + j - 7];
            w[g] = kat2(&e, "sha256msg2 xmm1, xmm2", m, w[g - 1]);
            for (u32 j = 0; j < 4; ++j) wf[4 * g + j] = w[g].d[j];
        }
        const EmuXmm abef0 = xmm_d(h[0], h[1], h[4], h[5]), cdgh0 = xmm_d(h[2], h[3], h[6], h[7]);
        EmuXmm abef = abef0, cdgh = cdgh0;
        for (u32 g = 0; g < 16; ++g) {
            const EmuXmm wk = xmm_add32(w[g], xmm_d(k[4 * g + 3], k[4 * g + 2], k[4 * g + 1], k[4 * g]));
            EmuXmm wk_hi = {};
            wk_hi.q[0] = wk.q[1];
            cdgh = kat2(&e, "sha256rnds2 xmm1, xmm2", cdgh, abef, wk);       // rounds 4g, 4g+1
            abef = kat2(&e, "sha256rnds2 xmm1, xmm2", abef, cdgh, wk_hi);    // rounds 4g+2, 4g+3
        }
        abef = xmm_add32(abef, abef0);
        cdgh = xmm_add32(cdgh, cdgh0);
        const u32 got[8] = { abef.d[3], abef.d[2], cdgh.d[3], cdgh.d[2], abef.d[1], abef.d[0], cdgh.d[1], cdgh.d[0] };
        static const u32 want[8] = { 0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223,
                                     0xb00361a3, 0x96177a9c, 0xb410ff61, 0xf20015ad };
        CHECKF(!memcmp(got, want, sizeof(want)), "sha256 %08X %08X %08X %08X %08X %08X %08X %08X", got[0], got[1], got[2],
               got[3], got[4], got[5], got[6], got[7]);
    }
    emu_free(&e);
}

namespace {

// GF(2^128) multiply of two GCM blocks (byte-reversed into xmm values) with four carry-less multiplies, the 256-bit
// product shifted left by one (bit-reflected operands) and reduced mod x^128 + x^7 + x^2 + x + 1 (Intel's gfmul).
EmuXmm ghash_mul(Emu* e, const char* clmul_fmt, const EmuXmm& a, const EmuXmm& b) {
    EmuXmm p[4];
    static const u32 sel[4] = { 0x00, 0x10, 0x01, 0x11 };
    for (u32 i = 0; i < 4; ++i) {
        char t[64];
        snprintf(t, sizeof(t), clmul_fmt, sel[i]);
        p[i] = kat2(e, t, a, b);
    }
    u64 lo0 = p[0].q[0], lo1 = p[0].q[1] ^ p[1].q[0] ^ p[2].q[0];
    u64 hi0 = p[3].q[0] ^ p[1].q[1] ^ p[2].q[1], hi1 = p[3].q[1];
    // << 1 over 256 bits
    hi1 = (hi1 << 1) | (hi0 >> 63);
    hi0 = (hi0 << 1) | (lo1 >> 63);
    lo1 = (lo1 << 1) | (lo0 >> 63);
    lo0 <<= 1;
    // The low half L stands for L(x) * x^128 = L(x) * (x^7 + x^2 + x + 1); multiplying by x^s is a right shift by s
    // in reflected form. Terms shifted out below bit 0 wrap once more: X = L ^ L << 127 ^ L << 126 ^ L << 121, then
    // high ^= X ^ X >> 1 ^ X >> 2 ^ X >> 7 (128-bit shifts).
    const u64 x0 = lo0, x1 = lo1 ^ (lo0 << 63) ^ (lo0 << 62) ^ (lo0 << 57);
    const u64 r0 = x0 ^ ((x0 >> 1) | (x1 << 63)) ^ ((x0 >> 2) | (x1 << 62)) ^ ((x0 >> 7) | (x1 << 57));
    const u64 r1 = x1 ^ (x1 >> 1) ^ (x1 >> 2) ^ (x1 >> 7);
    EmuXmm r;
    r.q[0] = hi0 ^ r0;
    r.q[1] = hi1 ^ r1;
    return r;
}

EmuXmm bswap128(const EmuXmm& v) {
    EmuXmm r;
    for (u32 i = 0; i < 16; ++i) r.b[i] = v.b[15 - i];
    return r;
}

}  // namespace

// Carry-less multiplies: random operands vs a bit-serial reference for every selector (pclmulqdq, VEX / EVEX
// vpclmulqdq on four lanes), then the GCM spec test case 2 GHASH (H = E(0, 0), one ciphertext block + length block).
TEST(test_emu_crypto_clmul, "emu: pclmulqdq / vpclmulqdq vs reference, GCM GHASH vector") {
    Emu e;
    CHECK(kat_machine(&e));
    KatRng rng = { 0x2545F4914F6CDD1Dull };
    for (u32 it = 0; it < 64; ++it) {
        EmuZmm a, b;
        for (u32 i = 0; i < 8; ++i) {
            a.q[i] = rng.next();
            b.q[i] = rng.next();
        }
        if (it == 0) a.q[0] = b.q[0] = ~0ull;
        const u32 imm = (u32)rng.next() & 0xFF;
        char t[64];
        snprintf(t, sizeof(t), "pclmulqdq xmm1, xmm2, 0x%02X", imm);
        const EmuXmm r = kat2(&e, t, a.x[0], b.x[0]);
        u64 lo, hi;
        clmul_ref(a.q[imm & 1], b.q[(imm >> 4) & 1], &lo, &hi);
        CHECKF(r.q[0] == lo && r.q[1] == hi, "pclmulqdq imm %02X", imm);
        emu_vreg_put(&e.cpu, 2, &a, 64);
        emu_vreg_put(&e.cpu, 3, &b, 64);
        snprintf(t, sizeof(t), "vpclmulqdq zmm1, zmm2, zmm3, 0x%02X", imm);
        kat_step(&e, t);
        EmuZmm z;
        emu_vreg_get(&e.cpu, 1, &z);
        for (u32 l = 0; l < 4; ++l) {
            clmul_ref(a.q[2 * l + (imm & 1)], b.q[2 * l + ((imm >> 4) & 1)], &lo, &hi);
            CHECKF(z.q[2 * l] == lo && z.q[2 * l + 1] == hi, "vpclmulqdq zmm imm %02X lane %u", imm, l);
        }
    }
    // GCM test case 2: GHASH(H, {}, C) = ((C * H) ^ len) * H
    const EmuXmm h = bswap128(xmm_hex("66e94bd4ef8a2c3b884cfa59ca342b2e"));
    const EmuXmm c = bswap128(xmm_hex("0388dace60b6a392f328c2b971b2fe78"));
    const EmuXmm len = bswap128(xmm_hex("00000000000000000000000000000080"));
    const char* const fmts[2] = { "pclmulqdq xmm1, xmm2, 0x%02X", "vpclmulqdq xmm1, xmm1, xmm2, 0x%02X" };
    for (u32 f = 0; f < 2; ++f) {
        const EmuXmm x1 = ghash_mul(&e, fmts[f], c, h);
        CHECK(xmm_eq(bswap128(x1), xmm_hex("5e2ec746917062882c85b0685353deb7")));
        const EmuXmm g = bswap128(ghash_mul(&e, fmts[f], xmm_xor(x1, len), h));
        CHECKF(xmm_eq(g, xmm_hex("f38cbb1ad69223dcc3457ae5b6b0f885")), "ghash (%s) %016llX%016llX", fmts[f],
               (unsigned long long)g.q[1], (unsigned long long)g.q[0]);
    }
    emu_free(&e);
}

// GFNI: gf2p8affineinvqb with the AES affine matrix is the AES S-box (all 256 bytes, legacy and EVEX zmm), FIPS-197
// products through gf2p8mulb, the identity matrix through gf2p8affineqb, and {k}{z} on the EVEX form.
TEST(test_emu_crypto_gfni, "emu: GFNI S-box / products / masking") {
    Emu e;
    CHECK(kat_machine(&e));
    static const u8 sbox_head[16] = { 0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
                                      0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76 };
    EmuXmm m;
    m.q[0] = m.q[1] = 0xF1E3C78F1F3E7CF8ull;
    EmuXmm id;
    id.q[0] = id.q[1] = 0x0102040810204080ull;
    u8 sb[256];
    for (u32 blk = 0; blk < 16; ++blk) {
        EmuXmm x;
        for (u32 i = 0; i < 16; ++i) x.b[i] = (u8)(blk * 16 + i);
        const EmuXmm r = kat2(&e, "gf2p8affineinvqb xmm1, xmm2, 0x63", x, m);
        memcpy(sb + blk * 16, &r, 16);
        CHECK(xmm_eq(kat2(&e, "gf2p8affineqb xmm1, xmm2, 0", x, id), x));
    }
    CHECK(!memcmp(sb, sbox_head, 16) && sb[0x53] == 0xED && sb[0xFF] == 0x16);
    // the S-box is a permutation
    u8 seen[256] = {};
    for (u32 i = 0; i < 256; ++i) seen[sb[i]] = 1;
    u32 distinct = 0;
    for (u32 i = 0; i < 256; ++i) distinct += seen[i];
    CHECK(distinct == 256);
    // EVEX zmm with broadcast matrix and {k1}{z}: enabled bytes = S-box, the others zero
    EmuZmm x;
    for (u32 i = 0; i < 64; ++i) x.b[i] = (u8)(i * 7 + 3);
    emu_vreg_put(&e.cpu, 2, &x, 64);
    u64 mq = 0xF1E3C78F1F3E7CF8ull;
    emu_mem_poke(&e.mem, DATA, &mq, 8);
    e.cpu.gpr[EMU_RBX] = DATA;
    e.cpu.k[1] = 0xF0F0F0F0F0F0F0F1ull;
    kat_step(&e, "vgf2p8affineinvqb zmm1 {k1}{z}, zmm2, qword ptr [rbx]{1to8}, 0x63");
    EmuZmm z;
    emu_vreg_get(&e.cpu, 1, &z);
    bool ok = true;
    for (u32 i = 0; i < 64; ++i) ok &= z.b[i] == (((e.cpu.k[1] >> i) & 1) ? sb[x.b[i]] : 0);
    CHECK(ok);
    // FIPS-197 4.2: {57} * {83} = {c1}, {53} * {ca} = {01}; x * 0 = 0; x * 1 = x
    EmuXmm a = {}, b = {};
    a.b[0] = 0x57; b.b[0] = 0x83;
    a.b[1] = 0x53; b.b[1] = 0xCA;
    a.b[2] = 0xAB; b.b[2] = 0x00;
    a.b[3] = 0xAB; b.b[3] = 0x01;
    a.b[4] = 0x02; b.b[4] = 0x80;
    const EmuXmm p = kat2(&e, "gf2p8mulb xmm1, xmm2", a, b);
    CHECK(p.b[0] == 0xC1 && p.b[1] == 0x01 && p.b[2] == 0 && p.b[3] == 0xAB && p.b[4] == 0x1B);
    emu_free(&e);
}

// SSE4a field extraction / insertion on known values (hosts without SSE4a #UD the differential forms).
TEST(test_emu_crypto_sse4a, "emu: SSE4a extrq / insertq / movntsd known values") {
    Emu e;
    CHECK(kat_machine(&e));
    EmuXmm a = {}, b = {};
    a.q[0] = 0x0123456789ABCDEFull;
    a.q[1] = 0x1111222233334444ull;
    CHECK(kat2(&e, "extrq xmm1, 8, 4", a, b).q[0] == 0xDE);
    CHECK(kat2(&e, "extrq xmm1, 0, 0", a, b).q[0] == a.q[0]);                // length 0 = 64
    CHECK(kat2(&e, "extrq xmm1, 16, 48", a, b).q[0] == 0x0123);
    b.q[0] = 0x0C08;                                                        // index 12, length 8
    CHECK(kat2(&e, "extrq xmm1, xmm2", a, b).q[0] == 0xBC);
    b.q[0] = 0xFFFFFFFFFFFFFFFFull;
    b.q[1] = 0;
    CHECK(kat2(&e, "insertq xmm1, xmm2, 8, 16", a, b).q[0] == 0x0123456789FFCDEFull);
    b.q[0] = 0x5A;
    b.q[1] = 0x3804;                                                        // index 56, length 4
    CHECK(kat2(&e, "insertq xmm1, xmm2", a, b).q[0] == 0x0A23456789ABCDEFull);
    e.cpu.gpr[EMU_RBX] = DATA + 0x101;
    e.cpu.xmm[3].q[0] = 0x8877665544332211ull;
    CHECK(kat_step(&e, "movntsd qword ptr [rbx], xmm3"));
    u64 v = 0;
    emu_mem_peek(&e.mem, DATA + 0x101, &v, 8);
    CHECK(v == 0x8877665544332211ull);
    emu_free(&e);
}

// Throughput of the software rounds (AES-128 block: 10 rounds; SHA-256: 32 rnds2 + schedule).
TEST(test_emu_crypto_speed, "emu: crypto interpreter speed") {
    Emu e;
    CHECK(kat_machine(&e));
    u8 buf[512];
    AsmOpts o;
    o.va = CODE;
    AsmResult r;
    const char* text = "l: aesenc xmm1, xmm2\naesenc xmm1, xmm3\naesenc xmm1, xmm4\naesenclast xmm1, xmm5\n"
                       "vaesenc zmm6, zmm6, zmm7\nvpclmulqdq zmm8, zmm8, zmm9, 0x11\nsha256rnds2 xmm10, xmm11\n"
                       "gf2p8affineqb xmm12, xmm13, 0x63\ndec rcx\njnz l\nint3";
    if (!asm_assemble(&o, text, buf, sizeof(buf), &r)) {
        CHECKF(false, "asm line %u: %s", r.err_line, r.err);
        emu_free(&e);
        return;
    }
    emu_mem_poke(&e.mem, CODE, buf, r.size);
    e.cpu.rip = CODE;
    e.cpu.gpr[EMU_RCX] = 200000;
    LARGE_INTEGER f, t0, t1;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    const u8 why = emu_run(&e, nullptr);
    QueryPerformanceCounter(&t1);
    CHECKF(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_BP, "speed: %s", e.stop.msg);
    const f64 s = (f64)(t1.QuadPart - t0.QuadPart) / (f64)f.QuadPart;
    printf("  crypto mix: %llu instructions in %.0f ms: %.0f M instructions/s\n", (unsigned long long)e.icount, s * 1000,
           (f64)e.icount / s / 1e6);
    emu_free(&e);
}
