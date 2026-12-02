// SSE .. SSE4.2 instructions of the emulator (src/emu/ops_sse*.cpp): differential forms against the host CPU
// (tests/emu_diff.h) and unit tests for what the harness can't run (fxsave / fxrstor, string-compare corner cases,
// unmasked exceptions as #XM records).
#include "emu_diff.h"
#include "test.h"
#include "emu/emu.h"
#include <string.h>

namespace {

constexpr u32 A = ED_ALIGN16;                                   // m128 forms: mostly aligned addresses
constexpr u32 F = ED_FLOAT | ED_MXCSR | ED_MXCSR_EXC;           // float specials, rounding / DAZ / FTZ, unmasked exc.
constexpr u32 FA = F | A;

const EdForm s_sse_forms[] = {
    // ---- moves ----
    { "movaps xmm1, xmm2" }, { "movaps xmm3, xmmword ptr [rbx]", A }, { "movaps xmmword ptr [rbx], xmm4", A },
    { "movapd xmm9, xmm10" }, { "movapd xmm1, xmmword ptr [rsi + 0x20]", A },
    { "movdqa xmm1, xmm15" }, { "movdqa xmm8, xmmword ptr [rcx]", A }, { "movdqa xmmword ptr [rdi], xmm2", A },
    { "movups xmm1, xmmword ptr [rbx]" }, { "movups xmmword ptr [rbx + 3], xmm5" }, { "movupd xmm2, xmmword ptr [rcx]" },
    { "movdqu xmm7, xmmword ptr [rdx + 1]" }, { "movdqu xmmword ptr [rbx], xmm12" }, { "lddqu xmm1, xmmword ptr [rbx]" },
    { "movntps xmmword ptr [rbx], xmm1", A }, { "movntpd xmmword ptr [rbx], xmm1", A }, { "movntdq xmmword ptr [rbx], xmm3", A },
    { "movntdqa xmm1, xmmword ptr [rbx]", A }, { "movnti dword ptr [rbx], eax" }, { "movnti qword ptr [rbx], r9" },
    { "movss xmm1, xmm2" }, { "movss xmm1, dword ptr [rbx]" }, { "movss dword ptr [rbx], xmm3" },
    { "movsd xmm1, xmm2" }, { "movsd xmm11, qword ptr [rbx]" }, { "movsd qword ptr [rbx], xmm3" },
    { "movd xmm1, eax" }, { "movd xmm1, dword ptr [rbx]" }, { "movd eax, xmm2" }, { "movd dword ptr [rbx], xmm2" },
    { "movd r10d, xmm14" },
    { "movq xmm1, rax" }, { "movq xmm1, qword ptr [rbx]" }, { "movq rax, xmm2" }, { "movq qword ptr [rbx], xmm2" },
    { "movq xmm1, xmm2" }, { "movq r15, xmm9" },
    { "movhps xmm1, qword ptr [rbx]" }, { "movhps qword ptr [rbx], xmm1" }, { "movhpd xmm1, qword ptr [rbx]" },
    { "movhpd qword ptr [rbx], xmm1" }, { "movlps xmm1, qword ptr [rbx]" }, { "movlps qword ptr [rbx], xmm1" },
    { "movlpd xmm1, qword ptr [rbx]" }, { "movlpd qword ptr [rbx], xmm1" },
    { "movhlps xmm1, xmm2" }, { "movlhps xmm1, xmm2" },
    { "movddup xmm1, xmm2" }, { "movddup xmm1, qword ptr [rbx]" }, { "movsldup xmm1, xmm2" },
    { "movshdup xmm1, xmm2" }, { "movshdup xmm1, xmmword ptr [rbx]", A },
    { "movmskps eax, xmm1" }, { "movmskpd ecx, xmm2" }, { "pmovmskb edx, xmm3" }, { "pmovmskb r11d, xmm13" },
    { "maskmovdqu xmm1, xmm2", ED_NO_FAULTS },
    { "ldmxcsr dword ptr [rbx]" }, { "stmxcsr dword ptr [rbx]", ED_MXCSR },

    // ---- logical ----
    { "pand xmm1, xmm2" }, { "pandn xmm1, xmm2" }, { "por xmm1, xmmword ptr [rbx]", A }, { "pxor xmm1, xmm1" },
    { "andps xmm1, xmm2" }, { "andnps xmm1, xmm2" }, { "orps xmm1, xmm2" }, { "xorps xmm1, xmmword ptr [rbx]", A },
    { "andpd xmm1, xmm2" }, { "andnpd xmm1, xmm2" }, { "orpd xmm1, xmm2" }, { "xorpd xmm1, xmm2" },

    // ---- packed integer arithmetic ----
    { "paddb xmm1, xmm2" }, { "paddw xmm1, xmm2" }, { "paddd xmm1, xmm2" }, { "paddq xmm1, xmmword ptr [rbx]", A },
    { "psubb xmm1, xmm2" }, { "psubw xmm1, xmm2" }, { "psubd xmm1, xmm2" }, { "psubq xmm1, xmm2" },
    { "paddsb xmm1, xmm2" }, { "paddsw xmm1, xmm2" }, { "paddusb xmm1, xmm2" }, { "paddusw xmm1, xmm2" },
    { "psubsb xmm1, xmm2" }, { "psubsw xmm1, xmm2" }, { "psubusb xmm1, xmm2" }, { "psubusw xmm1, xmm2" },
    { "pcmpeqb xmm1, xmm2" }, { "pcmpeqw xmm1, xmm2" }, { "pcmpeqd xmm1, xmm2" }, { "pcmpeqq xmm1, xmm2" },
    { "pcmpeqb xmm1, xmm1" }, { "pcmpgtb xmm1, xmm2" }, { "pcmpgtw xmm1, xmm2" }, { "pcmpgtd xmm1, xmm2" },
    { "pcmpgtq xmm1, xmm2" },
    { "pmullw xmm1, xmm2" }, { "pmulhw xmm1, xmm2" }, { "pmulhuw xmm1, xmm2" }, { "pmuludq xmm1, xmm2" },
    { "pmulld xmm1, xmm2" }, { "pmuldq xmm1, xmm2" }, { "pmaddwd xmm1, xmm2" }, { "pmaddubsw xmm1, xmm2" },
    { "pmulhrsw xmm1, xmm2" }, { "psadbw xmm1, xmm2" }, { "pavgb xmm1, xmm2" }, { "pavgw xmm1, xmm2" },
    { "pminub xmm1, xmm2" }, { "pmaxub xmm1, xmm2" }, { "pminsw xmm1, xmm2" }, { "pmaxsw xmm1, xmm2" },
    { "pminsb xmm1, xmm2" }, { "pmaxsb xmm1, xmm2" }, { "pminuw xmm1, xmm2" }, { "pmaxuw xmm1, xmm2" },
    { "pminsd xmm1, xmm2" }, { "pmaxsd xmm1, xmm2" }, { "pminud xmm1, xmm2" }, { "pmaxud xmm1, xmm2" },
    { "pabsb xmm1, xmm2" }, { "pabsw xmm1, xmm2" }, { "pabsd xmm1, xmm2" },
    { "psignb xmm1, xmm2" }, { "psignw xmm1, xmm2" }, { "psignd xmm1, xmm2" },
    { "phaddw xmm1, xmm2" }, { "phaddd xmm1, xmm2" }, { "phaddsw xmm1, xmm2" },
    { "phsubw xmm1, xmm2" }, { "phsubd xmm1, xmm2" }, { "phsubsw xmm1, xmm2" },
    { "phminposuw xmm1, xmm2" }, { "phminposuw xmm1, xmmword ptr [rbx]", A },
    { "mpsadbw xmm1, xmm2, 0" }, { "mpsadbw xmm1, xmm2, 5" }, { "mpsadbw xmm1, xmm2, 7" },
    { "pclmulqdq xmm1, xmm2, 0x00" }, { "pclmulqdq xmm1, xmm2, 0x11" }, { "pclmulqdq xmm1, xmm2, 0x10" },

    // ---- shifts ----
    { "psllw xmm1, xmm2" }, { "pslld xmm1, xmm2" }, { "psllq xmm1, xmm2" }, { "psrlw xmm1, xmm2" },
    { "psrld xmm1, xmm2" }, { "psrlq xmm1, xmm2" }, { "psraw xmm1, xmm2" }, { "psrad xmm1, xmm2" },
    { "psllw xmm1, xmmword ptr [rbx]", A },
    { "psllw xmm1, 3" }, { "psllw xmm1, 16" }, { "pslld xmm1, 31" }, { "psllq xmm1, 63" }, { "psllq xmm1, 200" },
    { "psrlw xmm1, 1" }, { "psrld xmm1, 32" }, { "psrlq xmm1, 7" }, { "psraw xmm1, 15" }, { "psraw xmm1, 99" },
    { "psrad xmm1, 5" }, { "psrad xmm1, 40" },
    { "pslldq xmm1, 0" }, { "pslldq xmm1, 5" }, { "pslldq xmm1, 16" }, { "psrldq xmm1, 3" }, { "psrldq xmm1, 15" },
    { "psrldq xmm1, 0xFF" },

    // ---- pack / unpack / shuffle / blend ----
    { "packsswb xmm1, xmm2" }, { "packssdw xmm1, xmm2" }, { "packuswb xmm1, xmm2" }, { "packusdw xmm1, xmm2" },
    { "punpcklbw xmm1, xmm2" }, { "punpcklwd xmm1, xmm2" }, { "punpckldq xmm1, xmm2" }, { "punpcklqdq xmm1, xmm2" },
    { "punpckhbw xmm1, xmm2" }, { "punpckhwd xmm1, xmm2" }, { "punpckhdq xmm1, xmm2" }, { "punpckhqdq xmm1, xmm2" },
    { "unpcklps xmm1, xmm2" }, { "unpckhps xmm1, xmm2" }, { "unpcklpd xmm1, xmm2" }, { "unpckhpd xmm1, xmm2" },
    { "pshufd xmm1, xmm2, 0x1B" }, { "pshufd xmm1, xmmword ptr [rbx], 0xE4", A }, { "pshufhw xmm1, xmm2, 0x93" },
    { "pshuflw xmm1, xmm2, 0x4E" }, { "pshufb xmm1, xmm2" }, { "pshufb xmm1, xmm1" },
    { "palignr xmm1, xmm2, 0" }, { "palignr xmm1, xmm2, 7" }, { "palignr xmm1, xmm2, 16" }, { "palignr xmm1, xmm2, 21" },
    { "palignr xmm1, xmm2, 40" },
    { "shufps xmm1, xmm2, 0x1B" }, { "shufps xmm1, xmm1, 0xB1" }, { "shufpd xmm1, xmm2, 1" }, { "shufpd xmm1, xmm2, 2" },
    { "blendps xmm1, xmm2, 5" }, { "blendpd xmm1, xmm2, 2" }, { "pblendw xmm1, xmm2, 0xA5" },
    // blendvps / blendvpd / pblendvb xmm1, xmm2, <xmm0> (the assembler has no form with the implicit xmm0)
    { "db 0x66, 0x0F, 0x38, 0x14, 0xCA" }, { "db 0x66, 0x0F, 0x38, 0x15, 0xCA" }, { "db 0x66, 0x0F, 0x38, 0x10, 0xCA" },
    { "db 0x66, 0x0F, 0x38, 0x10, 0xC2" }, { "db 0x66, 0x0F, 0x38, 0x10, 0x0B", A },     // pblendvb xmm0, xmm2 / xmm1, [rbx]
    { "insertps xmm1, xmm2, 0x00" }, { "insertps xmm1, xmm2, 0xD9" }, { "insertps xmm1, dword ptr [rbx], 0x6A" },
    { "pinsrb xmm1, eax, 9" }, { "pinsrb xmm1, byte ptr [rbx], 0" }, { "pinsrw xmm1, eax, 3" },
    { "pinsrw xmm1, word ptr [rbx], 7" }, { "pinsrd xmm1, ecx, 2" }, { "pinsrd xmm1, dword ptr [rbx], 1" },
    { "pinsrq xmm1, rcx, 1" }, { "pinsrq xmm1, qword ptr [rbx], 0" },
    { "pextrb eax, xmm1, 13" }, { "pextrb byte ptr [rbx], xmm1, 2" }, { "pextrw eax, xmm1, 5" },
    { "pextrw word ptr [rbx], xmm1, 1" }, { "pextrd ecx, xmm1, 3" }, { "pextrd dword ptr [rbx], xmm1, 0" },
    { "pextrq rcx, xmm1, 1" }, { "pextrq qword ptr [rbx], xmm1, 0" }, { "extractps eax, xmm1, 2" },
    { "extractps dword ptr [rbx], xmm1, 3" },
    { "pmovsxbw xmm1, xmm2" }, { "pmovsxbd xmm1, xmm2" }, { "pmovsxbq xmm1, xmm2" }, { "pmovsxwd xmm1, xmm2" },
    { "pmovsxwq xmm1, xmm2" }, { "pmovsxdq xmm1, xmm2" }, { "pmovzxbw xmm1, xmm2" }, { "pmovzxbd xmm1, xmm2" },
    { "pmovzxbq xmm1, xmm2" }, { "pmovzxwd xmm1, xmm2" }, { "pmovzxwq xmm1, xmm2" }, { "pmovzxdq xmm1, xmm2" },
    { "pmovzxbw xmm1, qword ptr [rbx]" }, { "pmovsxbd xmm1, dword ptr [rbx]" }, { "pmovzxbq xmm1, word ptr [rbx]" },
    { "ptest xmm1, xmm2" }, { "ptest xmm1, xmm1" }, { "ptest xmm1, xmmword ptr [rbx]", A },

    // ---- floating point arithmetic ----
    { "addps xmm1, xmm2", F }, { "addss xmm1, xmm2", F }, { "addpd xmm1, xmm2", F }, { "addsd xmm1, xmm2", F },
    { "subps xmm1, xmm2", F }, { "subss xmm1, xmm2", F }, { "subpd xmm1, xmm2", F }, { "subsd xmm1, xmm2", F },
    { "mulps xmm1, xmm2", F }, { "mulss xmm1, xmm2", F }, { "mulpd xmm1, xmm2", F }, { "mulsd xmm1, xmm2", F },
    { "divps xmm1, xmm2", F }, { "divss xmm1, xmm2", F }, { "divpd xmm1, xmm2", F }, { "divsd xmm1, xmm2", F },
    { "minps xmm1, xmm2", F }, { "minss xmm1, xmm2", F }, { "minpd xmm1, xmm2", F }, { "minsd xmm1, xmm2", F },
    { "maxps xmm1, xmm2", F }, { "maxss xmm1, xmm2", F }, { "maxpd xmm1, xmm2", F }, { "maxsd xmm1, xmm2", F },
    { "sqrtps xmm1, xmm2", F }, { "sqrtss xmm1, xmm2", F }, { "sqrtpd xmm1, xmm2", F }, { "sqrtsd xmm1, xmm2", F },
    { "rcpps xmm1, xmm2", F }, { "rcpss xmm1, xmm2", F }, { "rsqrtps xmm1, xmm2", F }, { "rsqrtss xmm1, xmm2", F },
    { "haddps xmm1, xmm2", F }, { "haddpd xmm1, xmm2", F }, { "hsubps xmm1, xmm2", F }, { "hsubpd xmm1, xmm2", F },
    { "addsubps xmm1, xmm2", F }, { "addsubpd xmm1, xmm2", F },
    { "addps xmm1, xmmword ptr [rbx]", FA }, { "addss xmm1, dword ptr [rbx]", F }, { "mulsd xmm1, qword ptr [rbx]", F },
    { "divpd xmm1, xmmword ptr [rbx]", FA }, { "sqrtss xmm1, dword ptr [rbx]", F }, { "maxsd xmm3, qword ptr [rbx]", F },
    { "dpps xmm1, xmm2, 0xFF", F }, { "dpps xmm1, xmm2, 0x71", F }, { "dpps xmm1, xmm2, 0xA6", F },
    { "dpps xmm1, xmm2, 0x0F", F }, { "dppd xmm1, xmm2, 0x33", F }, { "dppd xmm1, xmm2, 0x12", F },
    { "dppd xmm1, xmm2, 0x21", F },

    // ---- compares ----
    { "cmpps xmm1, xmm2, 0", F }, { "cmpps xmm1, xmm2, 1", F }, { "cmpps xmm1, xmm2, 2", F }, { "cmpps xmm1, xmm2, 3", F },
    { "cmpps xmm1, xmm2, 4", F }, { "cmpps xmm1, xmm2, 5", F }, { "cmpps xmm1, xmm2, 6", F }, { "cmpps xmm1, xmm2, 7", F },
    { "cmpss xmm1, xmm2, 1", F }, { "cmpss xmm1, xmm2, 3", F }, { "cmpss xmm1, dword ptr [rbx], 6", F },
    { "cmppd xmm1, xmm2, 0", F }, { "cmppd xmm1, xmm2, 2", F }, { "cmppd xmm1, xmm2, 5", F },
    { "cmpsd xmm1, xmm2, 1", F }, { "cmpsd xmm1, xmm2, 4", F }, { "cmpsd xmm1, qword ptr [rbx], 7", F },
    { "comiss xmm1, xmm2", F }, { "ucomiss xmm1, xmm2", F }, { "comisd xmm1, xmm2", F }, { "ucomisd xmm1, xmm2", F },
    { "comiss xmm1, dword ptr [rbx]", F }, { "ucomisd xmm1, qword ptr [rbx]", F },

    // ---- conversions ----
    { "cvtsi2ss xmm1, eax", F }, { "cvtsi2ss xmm1, rax", F }, { "cvtsi2sd xmm1, eax", F }, { "cvtsi2sd xmm1, rax", F },
    { "cvtsi2ss xmm1, dword ptr [rbx]", F }, { "cvtsi2sd xmm1, qword ptr [rbx]", F },
    { "cvtss2si eax, xmm1", F }, { "cvtss2si rax, xmm1", F }, { "cvttss2si eax, xmm1", F }, { "cvttss2si rax, xmm1", F },
    { "cvtsd2si eax, xmm1", F }, { "cvtsd2si rax, xmm1", F }, { "cvttsd2si eax, xmm1", F }, { "cvttsd2si rax, xmm1", F },
    { "cvtss2si eax, dword ptr [rbx]", F }, { "cvttsd2si rax, qword ptr [rbx]", F },
    { "cvtps2pd xmm1, xmm2", F }, { "cvtps2pd xmm1, qword ptr [rbx]", F }, { "cvtpd2ps xmm1, xmm2", F },
    { "cvtdq2ps xmm1, xmm2", F }, { "cvtps2dq xmm1, xmm2", F }, { "cvttps2dq xmm1, xmm2", F },
    { "cvtdq2pd xmm1, xmm2", F }, { "cvtpd2dq xmm1, xmm2", F }, { "cvttpd2dq xmm1, xmm2", F },
    { "cvtss2sd xmm1, xmm2", F }, { "cvtsd2ss xmm1, xmm2", F }, { "cvtss2sd xmm1, dword ptr [rbx]", F },
    { "cvtpd2ps xmm1, xmmword ptr [rbx]", FA },

    // ---- rounding ----
    { "roundps xmm1, xmm2, 0", F }, { "roundps xmm1, xmm2, 1", F }, { "roundps xmm1, xmm2, 2", F },
    { "roundps xmm1, xmm2, 3", F }, { "roundps xmm1, xmm2, 4", F }, { "roundps xmm1, xmm2, 8", F },
    { "roundps xmm1, xmm2, 0xB", F }, { "roundpd xmm1, xmm2, 0", F }, { "roundpd xmm1, xmm2, 0xC", F },
    { "roundss xmm1, xmm2, 1", F }, { "roundss xmm1, xmm2, 0xA", F }, { "roundsd xmm1, xmm2, 2", F },
    { "roundsd xmm1, xmm2, 0xF", F }, { "roundsd xmm1, qword ptr [rbx], 4", F },

    // ---- string compares (SSE4.2): every aggregation x polarity x format x index / mask kind ----
    { "pcmpistri xmm1, xmm2, 0x00" }, { "pcmpistri xmm1, xmm2, 0x04" }, { "pcmpistri xmm1, xmm2, 0x08" },
    { "pcmpistri xmm1, xmm2, 0x0C" }, { "pcmpistri xmm1, xmm2, 0x1A" }, { "pcmpistri xmm1, xmm2, 0x3A" },
    { "pcmpistri xmm1, xmm2, 0x4D" }, { "pcmpistri xmm1, xmm2, 0x2B" }, { "pcmpistri xmm1, xmm2, 0x75" },
    { "pcmpistri xmm1, xmmword ptr [rbx], 0x18" },
    { "pcmpistrm xmm1, xmm2, 0x00" }, { "pcmpistrm xmm1, xmm2, 0x44" }, { "pcmpistrm xmm1, xmm2, 0x09" },
    { "pcmpistrm xmm1, xmm2, 0x7E" }, { "pcmpistrm xmm1, xmmword ptr [rbx], 0x4C" },
    { "pcmpestri xmm1, xmm2, 0x00", ED_SMALL_RCX }, { "pcmpestri xmm1, xmm2, 0x05" }, { "pcmpestri xmm1, xmm2, 0x0C" },
    { "pcmpestri xmm1, xmm2, 0x1A" }, { "pcmpestri xmm1, xmm2, 0x38" }, { "pcmpestri xmm1, xmm2, 0x4F" },
    { "pcmpestri xmm3, xmmword ptr [rbx], 0x0C" },
    { "pcmpestrm xmm1, xmm2, 0x00" }, { "pcmpestrm xmm1, xmm2, 0x45" }, { "pcmpestrm xmm1, xmm2, 0x3A" },
    { "pcmpestrm xmm1, xmm2, 0x6B" },
    { "db 0x66, 0x48, 0x0F, 0x3A, 0x61, 0xCA, 0x0C" },     // pcmpestri xmm1, xmm2, 0x0C with REX.W (rax / rdx lengths)
    { "db 0x66, 0x48, 0x0F, 0x3A, 0x60, 0xCA, 0x45" },     // pcmpestrm, REX.W
};

}  // namespace

EMU_DIFF_REGISTER(s_sse_forms);
