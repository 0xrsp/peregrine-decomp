// MMX instructions of the emulator (src/emu/ops_mmx*.cpp): every form with an mm operand against the host CPU
// (tests/emu_diff.h), from random x87 / MMX state (TOP, tags, register contents: the x87 -> MMX transition and the
// 0xFFFF exponent bytes are compared), plus snippets mixing x87 and MMX on the shared register file.
#include "emu_diff.h"
#include "test.h"
#include "arch/asm.h"
#include "emu/emu.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 X = ED_X87;                                       // random x87 state: the transition is exact
constexpr u32 XM = ED_X87 | ED_CROSS;                           // memory operands across page boundaries too
constexpr u32 F = ED_X87 | ED_FLOAT | ED_MXCSR | ED_MXCSR_EXC;  // conversions: specials, rounding, unmasked #XM

// mm, mm / mm, m64 forms of a two-operand mnemonic.
#define MM2(mn) { mn " mm1, mm2", X }, { mn " mm0, mm7", X }, { mn " mm5, mm5", X }, { mn " mm3, qword ptr [rbx]", XM }

const EdForm s_mmx_forms[] = {
    // ---- moves ----
    { "movd mm1, eax", X }, { "movd mm7, r10d", X }, { "movd mm2, dword ptr [rbx]", XM }, { "movd eax, mm2", X },
    { "movd r11d, mm6", X }, { "movd dword ptr [rbx], mm3", XM },
    { "movq mm1, rax", X }, { "movq mm0, r15", X }, { "movq rax, mm2", X }, { "movq r9, mm7", X },
    { "movq mm1, mm2", X }, { "movq mm4, mm4", X }, { "movq mm1, qword ptr [rbx]", XM },
    { "movq qword ptr [rbx], mm2", XM },
    { "db 0x48, 0x0F, 0x6E, 0x0B", XM },               // movq mm1, qword ptr [rbx] (REX.W 0F 6E)
    { "db 0x48, 0x0F, 0x7E, 0x13", XM },               // movq qword ptr [rbx], mm2 (REX.W 0F 7E)
    { "db 0x0F, 0x7F, 0xCA", X },                      // movq mm2, mm1 (0F 7F store form)
    { "movq2dq xmm1, mm2", X }, { "movq2dq xmm15, mm7", X }, { "movdq2q mm1, xmm2", X }, { "movdq2q mm6, xmm14", X },
    { "movntq qword ptr [rbx], mm3", XM },
    { "maskmovq mm1, mm2", X | ED_NO_FAULTS }, { "maskmovq mm4, mm4", X | ED_NO_FAULTS },
    { "pmovmskb eax, mm1", X }, { "pmovmskb r12d, mm7", X },
    { "pextrw eax, mm1, 0", X }, { "pextrw ecx, mm2, 3", X }, { "pextrw r8d, mm3, 6", X },
    { "pinsrw mm1, eax, 0", X }, { "pinsrw mm2, ecx, 3", X }, { "pinsrw mm3, r9d, 5", X },
    { "pinsrw mm4, word ptr [rbx], 2", XM },

    // ---- logical / arithmetic ----
    MM2("pand"), MM2("pandn"), MM2("por"), MM2("pxor"),
    MM2("paddb"), MM2("paddw"), MM2("paddd"), MM2("paddq"), MM2("psubb"), MM2("psubw"), MM2("psubd"), MM2("psubq"),
    MM2("paddsb"), MM2("paddsw"), MM2("paddusb"), MM2("paddusw"),
    MM2("psubsb"), MM2("psubsw"), MM2("psubusb"), MM2("psubusw"),
    MM2("pcmpeqb"), MM2("pcmpeqw"), MM2("pcmpeqd"), MM2("pcmpgtb"), MM2("pcmpgtw"), MM2("pcmpgtd"),
    MM2("pmullw"), MM2("pmulhw"), MM2("pmulhuw"), MM2("pmuludq"), MM2("pmaddwd"),
    MM2("psadbw"), MM2("pavgb"), MM2("pavgw"), MM2("pminub"), MM2("pmaxub"), MM2("pminsw"), MM2("pmaxsw"),
    // SSSE3
    MM2("pmaddubsw"), MM2("pmulhrsw"), MM2("pshufb"),
    MM2("pabsb"), MM2("pabsw"), MM2("pabsd"), MM2("psignb"), MM2("psignw"), MM2("psignd"),
    MM2("phaddw"), MM2("phaddd"), MM2("phaddsw"), MM2("phsubw"), MM2("phsubd"), MM2("phsubsw"),

    // ---- shifts: mm / m64 count (whole quadword), imm8 ----
    MM2("psllw"), MM2("pslld"), MM2("psllq"), MM2("psrlw"), MM2("psrld"), MM2("psrlq"), MM2("psraw"), MM2("psrad"),
    { "psllw mm1, 3", X }, { "psllw mm1, 16", X }, { "pslld mm2, 31", X }, { "pslld mm2, 32", X },
    { "psllq mm3, 63", X }, { "psllq mm3, 200", X }, { "psrlw mm4, 1", X }, { "psrlw mm4, 0xFF", X },
    { "psrld mm5, 7", X }, { "psrld mm5, 33", X }, { "psrlq mm6, 9", X }, { "psrlq mm6, 64", X },
    { "psraw mm7, 15", X }, { "psraw mm7, 99", X }, { "psrad mm0, 5", X }, { "psrad mm0, 40", X },

    // ---- pack / unpack / shuffle ----
    MM2("packsswb"), MM2("packssdw"), MM2("packuswb"),
    MM2("punpckhbw"), MM2("punpckhwd"), MM2("punpckhdq"),
    { "punpcklbw mm1, mm2", X }, { "punpcklwd mm1, mm2", X }, { "punpckldq mm1, mm2", X }, { "punpcklbw mm6, mm6", X },
    { "punpcklbw mm1, dword ptr [rbx]", XM }, { "punpcklwd mm1, dword ptr [rbx]", XM },     // low forms read m32
    { "punpckldq mm1, dword ptr [rbx]", XM },
    { "pshufw mm1, mm2, 0x1B", X }, { "pshufw mm1, mm1, 0xE4", X }, { "pshufw mm3, qword ptr [rbx], 0x4E", XM },
    { "palignr mm1, mm2, 0", X }, { "palignr mm1, mm2, 3", X }, { "palignr mm1, mm2, 8", X },
    { "palignr mm1, mm2, 13", X }, { "palignr mm1, mm2, 16", X }, { "palignr mm1, mm2, 0xFF", X },
    { "palignr mm1, qword ptr [rbx], 5", XM },

    // ---- conversions (MXCSR rounding / flags, unmasked #XM) ----
    { "cvtpi2ps xmm1, mm2", F }, { "cvtpi2ps xmm9, mm0", F }, { "cvtpi2ps xmm1, qword ptr [rbx]", F | ED_CROSS },
    { "cvtps2pi mm1, xmm2", F }, { "cvtps2pi mm7, xmm12", F }, { "cvtps2pi mm1, qword ptr [rbx]", F | ED_CROSS },
    { "cvttps2pi mm1, xmm2", F }, { "cvttps2pi mm1, qword ptr [rbx]", F | ED_CROSS },
    { "cvtpi2pd xmm1, mm2", F }, { "cvtpi2pd xmm10, mm5", F }, { "cvtpi2pd xmm1, qword ptr [rbx]", F | ED_CROSS },
    { "cvtpd2pi mm1, xmm2", F }, { "cvtpd2pi mm1, xmmword ptr [rbx]", F | ED_ALIGN16 },
    { "cvttpd2pi mm1, xmm2", F }, { "cvttpd2pi mm6, xmm13", F }, { "cvttpd2pi mm1, xmmword ptr [rbx]", F | ED_ALIGN16 },
};

// x87 and MMX on the shared register file. r15 = data buffer base (page aligned), rbx / rsi / rdi inside it.
struct MmxSnippet {
    const char* text;
    u32 flags;
};
const MmxSnippet s_snippets[] = {
    // x87 pushes, then MMX reads of physical registers (mm i = R_i whatever TOP was)
    { "fld1\nfldpi\nmovq rax, mm0\nmovq rcx, mm1\nmovq rdx, mm6\nmovq rsi, mm7", X },
    { "fld qword ptr [rbx]\npaddb mm0, mm1\nemms\nfld qword ptr [rbx + 8]\nfstp tbyte ptr [rbx + 16]", X },
    // after an MMX op every tag is valid: a push overflows the stack (masked: indefinite; unmasked: pending -> #MF)
    { "paddw mm2, mm3\nfld dword ptr [rbx]", X },
    { "paddw mm2, mm3\nfld dword ptr [rbx]\npaddb mm1, mm1", X },
    // pops after MMX: the 80-bit values with 0xFFFF exponents
    { "movq mm0, rax\nmovq mm1, rcx\nfstp tbyte ptr [rbx]\nfstp tbyte ptr [rbx + 16]", X },
    { "fld1\nfld1\npsubd mm0, mm1\nfstp tbyte ptr [rbx]\nfstp tbyte ptr [rbx + 16]", X },
    { "movq mm3, rax\nemms\nfld1\nfstp qword ptr [rbx]\nmovq rdx, mm3", X },
    // fxsave image after MMX state (abridged tag word, TOP, register slots)
    // (MXCSR_MASK cleared afterwards: Zen 4 stores 0x2FFFF, the emulator's fxsave 0xFFFF; not an MMX matter)
    { "pxor mm5, mm6\nfxsave64 [r15 + 0x200]\nmov dword ptr [r15 + 0x21C], 0", X },
    { "fld1\nemms\nfxsave64 [r15 + 0x200]\nmov dword ptr [r15 + 0x21C], 0", X },
    // pending unmasked x87 exception: every mm form and emms raise #MF first (cvtpi2pd / cvtpi2ps from m64 do not)
    { "mov word ptr [r15], 0x37E\nfldcw word ptr [r15]\nmov dword ptr [r15 + 4], 0x7F800001\nfld dword ptr [r15 + 4]\n"
      "emms" },
    { "mov word ptr [r15], 0x37E\nfldcw word ptr [r15]\nmov dword ptr [r15 + 4], 0x7F800001\nfld dword ptr [r15 + 4]\n"
      "paddb mm0, mm1" },
    { "mov word ptr [r15], 0x37E\nfldcw word ptr [r15]\nmov dword ptr [r15 + 4], 0x7F800001\nfld dword ptr [r15 + 4]\n"
      "movq rax, mm3" },
    { "mov word ptr [r15], 0x37E\nfldcw word ptr [r15]\nmov dword ptr [r15 + 4], 0x7F800001\nfld dword ptr [r15 + 4]\n"
      "cvtpi2ps xmm1, mm2" },
    { "mov word ptr [r15], 0x37E\nfldcw word ptr [r15]\nmov dword ptr [r15 + 4], 0x7F800001\nfld dword ptr [r15 + 4]\n"
      "cvtpi2ps xmm1, qword ptr [rbx]" },
    { "mov word ptr [r15], 0x37E\nfldcw word ptr [r15]\nmov dword ptr [r15 + 4], 0x7F800001\nfld dword ptr [r15 + 4]\n"
      "cvtpi2pd xmm1, qword ptr [rbx]" },
    { "mov word ptr [r15], 0x37E\nfldcw word ptr [r15]\nmov dword ptr [r15 + 4], 0x7F800001\nfld dword ptr [r15 + 4]\n"
      "cvtps2pi mm1, xmm2" },
};

}  // namespace

EMU_DIFF_REGISTER(s_mmx_forms);

TEST(test_emu_mmx_snippets, "emu: x87 / MMX shared register file snippets vs host") {
    for (u32 i = 0; i < ARRAY_COUNT(s_snippets); ++i) {
        const u32 before = g_failures;
        const u32 fails = emu_diff_snippet(s_snippets[i].text, 48, s_snippets[i].flags);
        if (fails || g_failures != before) printf("  mmx snippet %u: %u mismatching\n", i, fails);
    }
}

// ---- x87 state after a page fault (the differential harness compares only GPRs after #PF) ----

namespace {

constexpr u64 MX_CODE = 0x10000, MX_BAD = 0x50000;

struct MxProbe {
    const char* text;       // emulator form; the memory operand is [rbx] = an unmapped / no-access page
};
const MxProbe s_pf_probes[] = {
    { "paddb mm0, qword ptr [rbx]" }, { "movq mm0, qword ptr [rbx]" }, { "movq qword ptr [rbx], mm0" },
    { "punpcklbw mm0, dword ptr [rbx]" }, { "cvtps2pi mm0, qword ptr [rbx]" }, { "cvtpi2ps xmm0, qword ptr [rbx]" },
};

// The same forms natively (AT&T), faulting on `bad`.
__declspec(noinline) void mx_native(u32 i, const void* bad) {
    switch (i) {
        case 0: __asm__ volatile("paddb (%0), %%mm0" ::"r"(bad) : "memory"); break;
        case 1: __asm__ volatile("movq (%0), %%mm0" ::"r"(bad) : "memory"); break;
        case 2: __asm__ volatile("movq %%mm0, (%0)" ::"r"(bad) : "memory"); break;
        case 3: __asm__ volatile("punpcklbw (%0), %%mm0" ::"r"(bad) : "memory"); break;
        case 4: __asm__ volatile("cvtps2pi (%0), %%mm0" ::"r"(bad) : "memory"); break;
        default: __asm__ volatile("cvtpi2ps (%0), %%xmm0" ::"r"(bad) : "memory", "xmm0"); break;
    }
}

// Runs probe i natively from TOP = 5 with ST0-2 valid; returns fsw / abridged ftw after the fault.
bool mx_native_state(u32 i, const void* bad, u16* fsw, u8* ftw) {
    alignas(16) u8 fx[512];
    u16 cw = 0;
    bool faulted = false;
    __asm__ volatile("fnstcw %0\n\tfninit\n\tfld1\n\tfld1\n\tfld1" : "=m"(cw));
    __try {
        mx_native(i, bad);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        faulted = true;
    }
    __asm__ volatile("fxsave64 %0\n\temms\n\tfninit\n\tfldcw %1" : "=m"(fx) : "m"(cw));
    memcpy(fsw, fx + 2, 2);
    *ftw = fx[4];
    return faulted;
}

}  // namespace

TEST(test_emu_mmx_fault_state, "emu: MMX x87 state after a page fault vs host") {
    void* bad = VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad != nullptr);
    if (!bad) return;
    Emu e;
    CHECK(emu_init(&e, nullptr));
    CHECK(emu_mem_map(&e.mem, MX_CODE, 0x1000, EMU_PROT_RX) == EMU_MEM_OK);
    for (u32 i = 0; i < ARRAY_COUNT(s_pf_probes); ++i) {
        u16 nsw = 0;
        u8 ntw = 0;
        CHECKF(mx_native_state(i, bad, &nsw, &ntw), "%s: no native fault", s_pf_probes[i].text);
        u8 code[16];
        char err[128];
        const u32 n = asm_one(ARCH_X64, MX_CODE, s_pf_probes[i].text, code, sizeof(code), err, sizeof(err));
        CHECKF(n != 0, "asm '%s': %s", s_pf_probes[i].text, err);
        emu_cpu_reset(&e.cpu);
        e.cpu.fcw = 0x37F;
        e.cpu.fsw = 5 << 11;
        e.cpu.ftw = 0xE0;
        e.cpu.gpr[EMU_RBX] = MX_BAD;
        emu_mem_poke(&e.mem, MX_CODE, code, n);
        e.cpu.rip = MX_CODE;
        CHECK(emu_step(&e) == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_PF);
        CHECKF(e.cpu.fsw == nsw && e.cpu.ftw == ntw, "%s: fsw / ftw native %04X %02X vs emulator %04X %02X",
               s_pf_probes[i].text, nsw, ntw, e.cpu.fsw, e.cpu.ftw);
    }
    emu_free(&e);
    VirtualFree(bad, 0, MEM_RELEASE);
}
