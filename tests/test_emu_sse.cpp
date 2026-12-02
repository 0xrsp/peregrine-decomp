// SSE .. SSE4.2 instructions of the emulator (src/emu/ops_sse*.cpp): differential forms against the host CPU
// (tests/emu_diff.h) and unit tests for what the harness can't run (fxsave / fxrstor, string-compare corner cases,
// unmasked exceptions as #XM records).
#include "emu_diff.h"
#include "test.h"
#include "arch/asm.h"
#include "emu/emu.h"
#include <nmmintrin.h>
#include <windows.h>
#include <stdio.h>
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

// ---- machine for unit tests ----

constexpr u64 CODE = 0x10000, DATA = 0x20000;

bool sse_machine(Emu* e) {
    if (!emu_init(e, nullptr)) return false;
    if (emu_mem_map(&e->mem, CODE, 0x1000, EMU_PROT_RX) != EMU_MEM_OK) return false;
    return emu_mem_map(&e->mem, DATA, 0x2000, EMU_PROT_RW) == EMU_MEM_OK;
}

// Places one instruction at CODE and executes it.
u8 sse_step(Emu* e, const u8* code, u32 len) {
    emu_mem_poke(&e->mem, CODE, code, len);
    e->cpu.rip = CODE;
    return emu_step(e);
}

u8 sse_step_asm(Emu* e, const char* text) {
    u8 buf[16];
    char err[128];
    const u32 n = asm_one(ARCH_X64, CODE, text, buf, sizeof(buf), err, sizeof(err));
    if (!n) {
        printf("  asm '%s': %s\n", text, err);
        return EMU_STOP_ERROR;
    }
    return sse_step(e, buf, n);
}

// ---- pcmpXstrX against the host with structured strings (random xmm data rarely holds zeros or matches) ----

struct StrRes {
    u32 istri, estri;
    u32 iflags, eflags;     // C Z S O as EMU_CF EMU_ZF EMU_SF EMU_OF
    __m128i istrm, estrm;
};

template <int I>
void host_str(__m128i a, __m128i b, int la, int lb, StrRes* r) {
    r->istri = (u32)_mm_cmpistri(a, b, I);
    r->iflags = (_mm_cmpistrc(a, b, I) ? (u32)EMU_CF : 0) | (_mm_cmpistrz(a, b, I) ? (u32)EMU_ZF : 0) |
                (_mm_cmpistrs(a, b, I) ? (u32)EMU_SF : 0) | (_mm_cmpistro(a, b, I) ? (u32)EMU_OF : 0);
    r->istrm = _mm_cmpistrm(a, b, I);
    r->estri = (u32)_mm_cmpestri(a, la, b, lb, I);
    r->eflags = (_mm_cmpestrc(a, la, b, lb, I) ? (u32)EMU_CF : 0) | (_mm_cmpestrz(a, la, b, lb, I) ? (u32)EMU_ZF : 0) |
                (_mm_cmpestrs(a, la, b, lb, I) ? (u32)EMU_SF : 0) | (_mm_cmpestro(a, la, b, lb, I) ? (u32)EMU_OF : 0);
    r->estrm = _mm_cmpestrm(a, la, b, lb, I);
}

typedef void (*HostStrFn)(__m128i, __m128i, int, int, StrRes*);
#define HS4(n) host_str<n>, host_str<n + 1>, host_str<n + 2>, host_str<n + 3>
#define HS16(n) HS4(n), HS4(n + 4), HS4(n + 8), HS4(n + 12)
const HostStrFn s_host_str[128] = { HS16(0), HS16(16), HS16(32), HS16(48), HS16(64), HS16(80), HS16(96), HS16(112) };

struct StrRng {
    u64 s;
    u32 next() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return (u32)(s >> 16);
    }
};

// Elements from a small alphabet (zeros, letters, sign boundaries), sometimes with a's prefix copied into b.
void str_inputs(StrRng* r, bool words, EmuXmm* a, EmuXmm* b) {
    static const u8 bytes[] = { 0, 1, 'a', 'b', 'c', 'z', 0x7F, 0x80, 0xFF, 'a', 'b' };
    static const u16 wordv[] = { 0, 1, 'a', 'b', 0x7FFF, 0x8000, 0xFFFF, 0x161, 'a', 'b' };
    EmuXmm* v[2] = { a, b };
    for (u32 k = 0; k < 2; ++k) {
        const u32 zero_odds = 4 + r->next() % 28;
        for (u32 i = 0; i < (words ? 8u : 16u); ++i) {
            const u32 x = r->next();
            if (words) v[k]->w[i] = (x % zero_odds == 0) ? 0 : wordv[1 + x / 64 % (ARRAY_COUNT(wordv) - 1)];
            else v[k]->b[i] = (x % zero_odds == 0) ? 0 : bytes[1 + x / 64 % (ARRAY_COUNT(bytes) - 1)];
        }
    }
    if (r->next() % 3 == 0) {
        const u32 off = r->next() % 16, len = 1 + r->next() % 6;
        for (u32 i = 0; i < len && off + i < 16; ++i) b->b[off + i] = a->b[i];
    }
}

int str_len(StrRng* r) {
    const u32 x = r->next();
    switch (x % 8) {
        case 0: return (int)(x >> 8);                   // large: saturates
        case 1: return -(int)(r->next() % 24);
        case 2: return (int)0x80000000u;
        default: return (int)(r->next() % 20);
    }
}

u64 xmm_lo(__m128i v) {
    u64 q[2];
    memcpy(q, &v, 16);
    return q[0];
}

}  // namespace

EMU_DIFF_REGISTER(s_sse_forms);

TEST(test_emu_sse_pcmpstr, "emu: pcmpXstrX vs host (all imm8 modes, structured strings)") {
    Emu e;
    CHECK(sse_machine(&e));
    StrRng rng = { 0x5EED1234ABCDull };
    u32 bad = 0;
    for (u32 imm = 0; imm < 128; ++imm) {
        // pcmpistri / pcmpistrm / pcmpestri / pcmpestrm xmm1, xmm2, imm
        const u8 ops[4] = { 0x63, 0x62, 0x61, 0x60 };
        for (u32 it = 0; it < 150; ++it) {
            EmuXmm a = {}, b = {};
            str_inputs(&rng, (imm & 1) != 0, &a, &b);
            const int la = str_len(&rng), lb = str_len(&rng);
            __m128i ha, hb;
            memcpy(&ha, &a, 16);
            memcpy(&hb, &b, 16);
            StrRes want;
            s_host_str[imm](ha, hb, la, lb, &want);
            for (u32 k = 0; k < 4; ++k) {
                const u8 code[6] = { 0x66, 0x0F, 0x3A, ops[k], 0xCA, (u8)imm };
                emu_cpu_reset(&e.cpu);
                e.cpu.xmm[1] = a;
                e.cpu.xmm[2] = b;
                e.cpu.gpr[EMU_RAX] = (u64)(i64)la;              // 32-bit forms read eax / edx only
                e.cpu.gpr[EMU_RDX] = (u64)(u32)lb | 0xDEAD00000000ull;
                e.cpu.gpr[EMU_RCX] = ~0ull;
                if (sse_step(&e, code, sizeof(code)) != EMU_STOP_INSN_LIMIT) {
                    CHECKF(false, "pcmpstr %02X imm %02X: %s", ops[k], imm, e.stop.msg);
                    ++bad;
                    continue;
                }
                const bool expl = k >= 2, mask = (k & 1) != 0;
                const u32 flags = (u32)(e.cpu.rflags & (EMU_CF | EMU_ZF | EMU_SF | EMU_OF | EMU_AF | EMU_PF));
                const u32 wflags = expl ? want.eflags : want.iflags;
                bool ok = flags == wflags;
                if (mask) {
                    const __m128i wm = expl ? want.estrm : want.istrm;
                    ok = ok && !memcmp(&wm, &e.cpu.xmm[0], 16);
                } else {
                    ok = ok && e.cpu.gpr[EMU_RCX] == (expl ? want.estri : want.istri);
                }
                if (!ok && bad < 8) {
                    const __m128i wm = expl ? want.estrm : want.istrm;
                    CHECKF(false,
                           "pcmpstr %02X imm %02X la %d lb %d a %016llX%016llX b %016llX%016llX: rcx %llX flags %X xmm0 %llX, "
                           "host idx %X flags %X mask %llX",
                           ops[k], imm, la, lb, (unsigned long long)a.q[1], (unsigned long long)a.q[0],
                           (unsigned long long)b.q[1], (unsigned long long)b.q[0], (unsigned long long)e.cpu.gpr[EMU_RCX],
                           flags, (unsigned long long)e.cpu.xmm[0].q[0], expl ? want.estri : want.istri, wflags,
                           (unsigned long long)xmm_lo(wm));
                }
                if (!ok) ++bad;
            }
        }
    }
    CHECKF(bad == 0, "pcmpstr: %u mismatches", bad);
    emu_free(&e);
}

TEST(test_emu_sse_fxsave, "emu: fxsave / fxrstor") {
    Emu e;
    CHECK(sse_machine(&e));
    u8 fill[0x2000];
    memset(fill, 0xAB, sizeof(fill));
    emu_mem_poke(&e.mem, DATA, fill, sizeof(fill));
    for (u32 i = 0; i < 16; ++i)
        for (u32 j = 0; j < 16; ++j) e.cpu.xmm[i].b[j] = (u8)(i * 16 + j);
    e.cpu.mxcsr = 0x3F80 | 0x21;
    e.cpu.fcw = 0x027F;
    e.cpu.fsw = 0x1234;
    e.cpu.ftw = 0x81;
    for (u32 j = 0; j < 10; ++j) e.cpu.st[3][j] = (u8)(0xC0 + j);
    e.cpu.gpr[EMU_RBX] = DATA + 0x100;
    CHECK(sse_step_asm(&e, "fxsave64 [rbx]") == EMU_STOP_INSN_LIMIT);
    u8 a[512];
    emu_mem_peek(&e.mem, DATA + 0x100, a, sizeof(a));
    u16 w;
    u32 d;
    memcpy(&w, a + 0, 2);
    CHECK(w == 0x027F);
    memcpy(&w, a + 2, 2);
    CHECK(w == 0x1234);
    CHECK(a[4] == 0x81);
    memcpy(&d, a + 24, 4);
    CHECK(d == 0x3FA1);
    memcpy(&d, a + 28, 4);
    CHECK(d == 0xFFFF);                                 // MXCSR_MASK
    CHECK(a[32 + 3 * 16] == 0xC0 && a[32 + 3 * 16 + 9] == 0xC9 && a[32 + 3 * 16 + 10] == 0);
    CHECK(!memcmp(a + 160, e.cpu.xmm, 256));
    CHECK(a[416] == 0xAB && a[511] == 0xAB);           // reserved / software area untouched

    // restore a modified image
    a[160 + 5 * 16] = 0x55;
    d = 0x1F80 | 0x6000;
    memcpy(a + 24, &d, 4);
    w = 0x037F;
    memcpy(a + 0, &w, 2);
    emu_mem_poke(&e.mem, DATA + 0x100, a, sizeof(a));
    memset(e.cpu.xmm, 0, sizeof(e.cpu.xmm));
    CHECK(sse_step_asm(&e, "fxrstor64 [rbx]") == EMU_STOP_INSN_LIMIT);
    CHECK(e.cpu.mxcsr == 0x7F80 && e.cpu.fcw == 0x037F && e.cpu.ftw == 0x81);
    CHECK(e.cpu.xmm[5].b[0] == 0x55 && e.cpu.xmm[5].b[1] == 0x51 && e.cpu.xmm[15].b[15] == 0xFF);
    CHECK(e.cpu.st[3][9] == 0xC9);

    // 32-bit format: FIP / FDP as 32-bit offsets; the FCS / FDS selectors beside them are 0 (deprecated; found by
    // the lockstep harness: the host stores zeros where the emulator stored cs = 0x33 / ds = 0x2B)
    e.cpu.fip = 0x1122334455667788ull;
    e.cpu.fdp = 0x99AABBCCull;
    CHECK(sse_step_asm(&e, "fxsave [rbx]") == EMU_STOP_INSN_LIMIT);
    emu_mem_peek(&e.mem, DATA + 0x100, a, 32);
    memcpy(&d, a + 8, 4);
    CHECK(d == 0x55667788);
    memcpy(&w, a + 12, 2);
    CHECK(w == 0);
    memcpy(&d, a + 16, 4);
    CHECK(d == 0x99AABBCC);
    memcpy(&w, a + 20, 2);
    CHECK(w == 0);

    // misaligned: #GP, nothing written
    e.cpu.gpr[EMU_RBX] = DATA + 0x408;
    CHECK(sse_step_asm(&e, "fxsave64 [rbx]") == EMU_STOP_EXCEPTION);
    CHECK(e.stop.exc.vector == EMU_EXC_GP && e.cpu.rip == CODE);
    CHECK(sse_step_asm(&e, "fxrstor64 [rbx]") == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_GP);

    // reserved MXCSR bits in the image: #GP, state unchanged
    e.cpu.gpr[EMU_RBX] = DATA + 0x100;
    d = 0x10000;
    emu_mem_poke(&e.mem, DATA + 0x100 + 24, &d, 4);
    const u32 mx = e.cpu.mxcsr;
    CHECK(sse_step_asm(&e, "fxrstor64 [rbx]") == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_GP);
    CHECK(e.cpu.mxcsr == mx && e.cpu.xmm[5].b[0] == 0x55);

    // area running into an unmapped page: #PF (write), nothing written to the mapped part
    e.cpu.gpr[EMU_RBX] = DATA + 0x2000 - 0x100;
    memset(a, 0xAB, sizeof(a));
    emu_mem_poke(&e.mem, DATA + 0x2000 - 0x100, a, 0x100);
    CHECK(sse_step_asm(&e, "fxsave64 [rbx]") == EMU_STOP_EXCEPTION);
    CHECK(e.stop.exc.vector == EMU_EXC_PF && e.stop.exc.access == EMU_ACC_WRITE && e.stop.exc.va == DATA + 0x2000);
    emu_mem_peek(&e.mem, DATA + 0x2000 - 0x100, a, 0x100);
    CHECK(a[0] == 0xAB && a[0xFF] == 0xAB);
    emu_free(&e);
}

TEST(test_emu_sse_misc, "emu: SSE unit checks") {
    Emu e;
    CHECK(sse_machine(&e));
    const u32 host_csr = _mm_getcsr();
    // unmasked exception: #XM with the flags, destination unchanged (divide by zero, masks cleared for ZE)
    e.cpu.mxcsr = 0x1F80 & ~0x200u;
    e.cpu.xmm[1].f[0] = 1.0f;
    e.cpu.xmm[2].f[0] = 0.0f;
    CHECK(sse_step_asm(&e, "divss xmm1, xmm2") == EMU_STOP_EXCEPTION);
    CHECK(e.stop.exc.vector == EMU_EXC_XM && (e.stop.exc.code & 0x04) && (e.cpu.mxcsr & 0x04));
    CHECK(e.cpu.xmm[1].f[0] == 1.0f && e.cpu.rip == CODE);
    // the host MXCSR survives guest rounding modes / unmasked faults
    CHECK(_mm_getcsr() == host_csr);
    // masked: inf, ZE flag
    e.cpu.mxcsr = 0x1F80;
    CHECK(sse_step_asm(&e, "divss xmm1, xmm2") == EMU_STOP_INSN_LIMIT);
    CHECK(e.cpu.xmm[1].d[0] == 0x7F800000u && e.cpu.mxcsr == 0x1F84);
    // round toward zero through the guest MXCSR
    e.cpu.mxcsr = 0x7F80;
    e.cpu.xmm[1].f[0] = 1.0f;
    e.cpu.xmm[2].f[0] = 3.0f;
    CHECK(sse_step_asm(&e, "divss xmm1, xmm2") == EMU_STOP_INSN_LIMIT);
    CHECK(e.cpu.xmm[1].d[0] == 0x3EAAAAAAu && (e.cpu.mxcsr & 0x20));
    CHECK(_mm_getcsr() == host_csr);
    // movaps from a misaligned address: #GP before the page fault
    e.cpu.gpr[EMU_RBX] = 0x7000008;
    CHECK(sse_step_asm(&e, "movaps xmm0, [rbx]") == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_GP);
    e.cpu.gpr[EMU_RBX] = 0x7000000;
    CHECK(sse_step_asm(&e, "movaps xmm0, [rbx]") == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_PF);
    // MMX register forms run on their own rows (ops_mmx.cpp), not the xmm handler
    CHECK(sse_step_asm(&e, "paddb mm0, mm1") == EMU_STOP_INSN_LIMIT && e.cpu.ftw == 0xFF);
    // emms empties the tag word
    CHECK(sse_step_asm(&e, "emms") == EMU_STOP_INSN_LIMIT);
    emu_free(&e);
}

namespace {

// Runs `text` (a loop counted down in rcx, ending in int3) and prints the instruction rate.
void sse_speed(const char* label, const char* text, u64 iterations) {
    Emu e;
    CHECK(sse_machine(&e));
    u8 buf[512];
    AsmOpts o;
    o.va = CODE;
    AsmResult r;
    if (!asm_assemble(&o, text, buf, sizeof(buf), &r)) {
        CHECKF(false, "asm line %u: %s", r.err_line, r.err);
        emu_free(&e);
        return;
    }
    emu_mem_poke(&e.mem, CODE, buf, r.size);
    e.cpu.rip = CODE;
    e.cpu.gpr[EMU_RBX] = DATA;
    e.cpu.gpr[EMU_RCX] = iterations;
    for (u32 i = 0; i < 16; ++i)
        for (u32 j = 0; j < 4; ++j) e.cpu.xmm[i].f[j] = 1.0f + (f32)i;
    LARGE_INTEGER f, t0, t1;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    const u8 why = emu_run(&e, nullptr);
    QueryPerformanceCounter(&t1);
    CHECKF(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_BP, "%s: %s", label, e.stop.msg);
    const f64 s = (f64)(t1.QuadPart - t0.QuadPart) / (f64)f.QuadPart;
    printf("  %s: %llu instructions in %.0f ms: %.0f M instructions/s\n", label, (unsigned long long)e.icount, s * 1000,
           (f64)e.icount / s / 1e6);
    emu_free(&e);
}

}  // namespace

TEST(test_emu_sse_speed, "emu: SSE interpreter speed") {
    // strlen-style scan: load, compare, mask, or, store, test, loop (8 instructions per iteration)
    sse_speed("integer", "l: movdqa xmm1, [rbx]\npcmpeqb xmm1, xmm0\npmovmskb eax, xmm1\npor xmm2, xmm1\n"
                         "movdqa [rbx + 16], xmm2\ntest eax, eax\ndec rcx\njnz l\nint3", 1000000);
    // float kernel: packed multiply / add / min, scalar sqrt, conversion (7 instructions per iteration)
    sse_speed("float", "l: mulps xmm1, xmm2\naddps xmm1, xmm3\nsqrtss xmm4, xmm1\ncvttss2si eax, xmm4\nminps xmm1, xmm5\n"
                       "dec rcx\njnz l\nint3", 1000000);
}
