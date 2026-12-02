#pragma once
// One-lane packed-integer kernels shared by the legacy SSE rows (ops_sse_int.cpp) and the VEX / EVEX rows
// (ops_avx_int.cpp, which run them once per 128-bit lane). Include only from src/emu/**.cpp.
#include "emu/cpu.h"

// Operation kinds (EmuOpRow.aux of the legacy rows). Every one computes r = f(a, b, imm) on 16 bytes: a = destination
// (legacy) / first source (VEX / EVEX), b = source (unary kinds: pabs* / pmovzx* / phminposuw read b only; shifts: the
// count in b.q[0]).
enum EmuSseIntKind : u32 {
    SI_AND, SI_ANDN, SI_OR, SI_XOR,
    SI_PADDB, SI_PADDW, SI_PADDD, SI_PADDQ, SI_PSUBB, SI_PSUBW, SI_PSUBD, SI_PSUBQ,
    SI_PADDSB, SI_PADDSW, SI_PADDUSB, SI_PADDUSW, SI_PSUBSB, SI_PSUBSW, SI_PSUBUSB, SI_PSUBUSW,
    SI_PCMPEQB, SI_PCMPEQW, SI_PCMPEQD, SI_PCMPEQQ, SI_PCMPGTB, SI_PCMPGTW, SI_PCMPGTD, SI_PCMPGTQ,
    SI_PMULLW, SI_PMULHW, SI_PMULHUW, SI_PMULUDQ, SI_PMULLD, SI_PMULDQ, SI_PMADDWD, SI_PMADDUBSW, SI_PMULHRSW,
    SI_PSADBW, SI_PAVGB, SI_PAVGW,
    SI_PMINUB, SI_PMAXUB, SI_PMINSW, SI_PMAXSW, SI_PMINSB, SI_PMAXSB, SI_PMINUW, SI_PMAXUW, SI_PMINSD, SI_PMAXSD,
    SI_PMINUD, SI_PMAXUD,
    SI_PABSB, SI_PABSW, SI_PABSD, SI_PSIGNB, SI_PSIGNW, SI_PSIGND,
    SI_PHADDW, SI_PHADDD, SI_PHADDSW, SI_PHSUBW, SI_PHSUBD, SI_PHSUBSW,
    SI_PSLLW, SI_PSLLD, SI_PSLLQ, SI_PSRLW, SI_PSRLD, SI_PSRLQ, SI_PSRAW, SI_PSRAD, SI_PSLLDQ, SI_PSRLDQ,
    SI_PACKSSWB, SI_PACKSSDW, SI_PACKUSWB, SI_PACKUSDW,
    SI_UNPCKLBW, SI_UNPCKLWD, SI_UNPCKLDQ, SI_UNPCKLQDQ, SI_UNPCKHBW, SI_UNPCKHWD, SI_UNPCKHDQ, SI_UNPCKHQDQ,
    SI_PSHUFD, SI_PSHUFHW, SI_PSHUFLW, SI_PSHUFB, SI_PALIGNR, SI_SHUFPS, SI_SHUFPD,
    SI_BLENDPS, SI_BLENDPD, SI_PBLENDW, SI_BLENDVPS, SI_BLENDVPD, SI_PBLENDVB,
    SI_PMOVSXBW, SI_PMOVSXBD, SI_PMOVSXBQ, SI_PMOVSXWD, SI_PMOVSXWQ, SI_PMOVSXDQ,
    SI_PMOVZXBW, SI_PMOVZXBD, SI_PMOVZXBQ, SI_PMOVZXWD, SI_PMOVZXWQ, SI_PMOVZXDQ,
    SI_PHMINPOSUW, SI_MPSADBW, SI_PCLMULQDQ, SI_INSERTPS,
    SI_COUNT,
};

// r = kind(a, b, imm) on one 128-bit lane. x0: the blendv* selector (xmm0); src_mem: insertps reads a memory source.
void emu_sse_int_lane(u32 kind, const EmuXmm& a, const EmuXmm& b, u32 imm, const EmuXmm& x0, bool src_mem, EmuXmm& r);
