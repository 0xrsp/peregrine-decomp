// SHA extensions: sha1rnds4 / sha1nexte / sha1msg1 / sha1msg2, sha256rnds2 / sha256msg1 / sha256msg2 (legacy SSE
// encodings only; DESIGN.md §6.18). Plain integer software after the SDM pseudocode: dst = src1 = op[0], src2 = op[1]
// (xmm or m128), sha256rnds2 reads xmm0 implicitly. Dwords are named from the top (A = bits 127..96). The m128 source
// has no alignment check: measured on Zen 4 (the SDM lists the legacy-SSE #GP; Intel hosts may differ).
#include "emu/ops_sse.h"

namespace {

inline u32 rol(u32 x, u32 n) { return (x << n) | (x >> (32 - n)); }
inline u32 ror(u32 x, u32 n) { return (x >> n) | (x << (32 - n)); }

enum : u32 { SHA1RNDS4, SHA1NEXTE, SHA1MSG1, SHA1MSG2, SHA256RNDS2, SHA256MSG1, SHA256MSG2 };

inline u32 sha1_f(u32 fn, u32 b, u32 c, u32 d) {
    switch (fn) {
        case 0: return (b & c) ^ (~b & d);
        case 1: return b ^ c ^ d;
        case 2: return (b & c) ^ (b & d) ^ (c & d);
        default: return b ^ c ^ d;
    }
}
constexpr u32 s_sha1_k[4] = { 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6 };

inline u32 sig0(u32 x) { return ror(x, 7) ^ ror(x, 18) ^ (x >> 3); }
inline u32 sig1(u32 x) { return ror(x, 17) ^ ror(x, 19) ^ (x >> 10); }
inline u32 big0(u32 x) { return ror(x, 2) ^ ror(x, 13) ^ ror(x, 22); }
inline u32 big1(u32 x) { return ror(x, 6) ^ ror(x, 11) ^ ror(x, 25); }

// a = src1 (destination), b = src2, wk = xmm0.
void sha(u32 kind, const EmuXmm& a, const EmuXmm& b, const EmuXmm& wk, u32 imm, EmuXmm& r) {
    switch (kind) {
        case SHA1RNDS4: {
            const u32 fn = imm & 3, k = s_sha1_k[fn];
            u32 A = a.d[3], B = a.d[2], C = a.d[1], D = a.d[0], E = 0;
            for (u32 i = 0; i < 4; ++i) {           // W0 + E (sha1nexte folded E in), W1, W2, W3
                const u32 t = sha1_f(fn, B, C, D) + rol(A, 5) + b.d[3 - i] + E + k;
                E = D;
                D = C;
                C = rol(B, 30);
                B = A;
                A = t;
            }
            r.d[3] = A;
            r.d[2] = B;
            r.d[1] = C;
            r.d[0] = D;
            break;
        }
        case SHA1NEXTE:
            r = b;
            r.d[3] = b.d[3] + rol(a.d[3], 30);
            break;
        case SHA1MSG1:
            r.d[3] = a.d[1] ^ a.d[3];
            r.d[2] = a.d[0] ^ a.d[2];
            r.d[1] = b.d[3] ^ a.d[1];
            r.d[0] = b.d[2] ^ a.d[0];
            break;
        case SHA1MSG2: {
            const u32 w16 = rol(a.d[3] ^ b.d[2], 1), w17 = rol(a.d[2] ^ b.d[1], 1), w18 = rol(a.d[1] ^ b.d[0], 1);
            r.d[3] = w16;
            r.d[2] = w17;
            r.d[1] = w18;
            r.d[0] = rol(a.d[0] ^ w16, 1);
            break;
        }
        case SHA256RNDS2: {
            u32 A = b.d[3], B = b.d[2], C = a.d[3], D = a.d[2], E = b.d[1], F = b.d[0], G = a.d[1], H = a.d[0];
            for (u32 i = 0; i < 2; ++i) {
                const u32 t1 = ((E & F) ^ (~E & G)) + big1(E) + wk.d[i] + H;
                const u32 maj = (A & B) ^ (A & C) ^ (B & C);
                H = G;
                G = F;
                F = E;
                E = t1 + D;
                D = C;
                C = B;
                B = A;
                A = t1 + maj + big0(A);
            }
            r.d[3] = A;
            r.d[2] = B;
            r.d[1] = E;
            r.d[0] = F;
            break;
        }
        case SHA256MSG1:
            r.d[3] = a.d[3] + sig0(b.d[0]);
            r.d[2] = a.d[2] + sig0(a.d[3]);
            r.d[1] = a.d[1] + sig0(a.d[2]);
            r.d[0] = a.d[0] + sig0(a.d[1]);
            break;
        default: {                                  // SHA256MSG2
            const u32 w16 = a.d[0] + sig1(b.d[2]), w17 = a.d[1] + sig1(b.d[3]);
            r.d[0] = w16;
            r.d[1] = w17;
            r.d[2] = a.d[2] + sig1(w16);
            r.d[3] = a.d[3] + sig1(w17);
            break;
        }
    }
}

u32 op_sha(Emu* e, const EmuInsn* in) {
    EmuXmm b, r;
    SSE_RDU(&in->op[1], b);
    sha(in->aux, *emu_xmm(e, &in->op[0]), b, e->cpu.xmm[0], emu_sse_imm(in), r);
    *emu_xmm(e, &in->op[0]) = r;
    return EMU_EX_NEXT;
}

const EmuOpRow s_sha_rows[] = {
    { ZYDIS_MNEMONIC_SHA1RNDS4, op_sha, SHA1RNDS4 },
    { ZYDIS_MNEMONIC_SHA1NEXTE, op_sha, SHA1NEXTE },
    { ZYDIS_MNEMONIC_SHA1MSG1, op_sha, SHA1MSG1 },
    { ZYDIS_MNEMONIC_SHA1MSG2, op_sha, SHA1MSG2 },
    { ZYDIS_MNEMONIC_SHA256RNDS2, op_sha, SHA256RNDS2 },
    { ZYDIS_MNEMONIC_SHA256MSG1, op_sha, SHA256MSG1 },
    { ZYDIS_MNEMONIC_SHA256MSG2, op_sha, SHA256MSG2 },
};

}  // namespace

EMU_OPS_REGISTER(s_sha_rows);
