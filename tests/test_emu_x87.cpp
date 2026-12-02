// x87 FPU vs the host (src/emu/ops_x87.cpp): every mnemonic and operand form as a single-instruction differential
// form under a random x87 state (ED_X87: control word, TOP, tags, special values, sometimes unmasked exceptions), and
// sequences as snippets: environment round trips (fnstenv / fldenv / fnsave / frstor, 32- and 16-bit formats, with
// the FIP / FDP / FOP pointers they store), #MF delivery, transcendental argument ranges, BCD, fxsave pointer policy.
#include "emu_diff.h"
#include "test.h"
#include "emu/cpuid.h"
#include "emu/emu.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 X = ED_X87;

const EdForm s_x87_forms[] = {
    // loads / stores
    { "fld dword ptr [rbx]", X }, { "fld qword ptr [rbx]", X }, { "fld tbyte ptr [rbx]", X | ED_CROSS },
    { "fld st0", X }, { "fld st5", X },
    { "fild word ptr [rbx]", X }, { "fild dword ptr [rbx]", X }, { "fild qword ptr [rbx]", X },
    { "fbld tbyte ptr [rbx]", X | ED_CROSS },
    { "fst dword ptr [rbx]", X }, { "fst qword ptr [rbx]", X }, { "fst st0", X }, { "fst st4", X },
    { "fstp dword ptr [rbx]", X }, { "fstp qword ptr [rbx]", X }, { "fstp tbyte ptr [rbx]", X | ED_CROSS },
    { "fstp st0", X }, { "fstp st1", X }, { "fstp st7", X },
    { "fist word ptr [rbx]", X }, { "fist dword ptr [rbx]", X },
    { "fistp word ptr [rbx]", X }, { "fistp dword ptr [rbx]", X }, { "fistp qword ptr [rbx]", X },
    { "fisttp word ptr [rbx]", X }, { "fisttp dword ptr [rbx]", X }, { "fisttp qword ptr [rbx]", X },
    { "fbstp tbyte ptr [rbx]", X | ED_CROSS },
    { "fxch st1", X }, { "fxch st6", X }, { "fxch st0", X },
    // aliases (fstp1 / fstp8 / fstp9, fxch4 / fxch7, fcom2, fcomp3 / fcomp5, ffreep)
    { "db 0xD9, 0xDB", X }, { "db 0xDF, 0xD2", X }, { "db 0xDF, 0xDE", X }, { "db 0xDD, 0xCB", X },
    { "db 0xDF, 0xCD", X }, { "db 0xDC, 0xD3", X }, { "db 0xDC, 0xDE", X }, { "db 0xDE, 0xD1", X },
    { "db 0xDF, 0xC3", X },
    // conditional moves (flags random)
    { "fcmovb st0, st1", X }, { "fcmove st0, st2", X }, { "fcmovbe st0, st3", X }, { "fcmovu st0, st4", X },
    { "fcmovnb st0, st5", X }, { "fcmovne st0, st6", X }, { "fcmovnbe st0, st7", X }, { "fcmovnu st0, st0", X },
    // arithmetic: m32 / m64 / m16int / m32int, st0 op st(i), st(i) op st0, pop forms
    { "fadd dword ptr [rbx]", X }, { "fadd qword ptr [rbx]", X }, { "fiadd word ptr [rbx]", X },
    { "fiadd dword ptr [rbx]", X }, { "fadd st0, st0", X }, { "fadd st0, st3", X }, { "fadd st5, st0", X },
    { "faddp st1, st0", X }, { "faddp st7, st0", X },
    { "fsub dword ptr [rbx]", X }, { "fsub qword ptr [rbx]", X }, { "fisub word ptr [rbx]", X },
    { "fisub dword ptr [rbx]", X }, { "fsub st0, st2", X }, { "fsub st3, st0", X }, { "fsubp st1, st0", X },
    { "fsubp st4, st0", X },
    { "fsubr dword ptr [rbx]", X }, { "fsubr qword ptr [rbx]", X }, { "fisubr word ptr [rbx]", X },
    { "fisubr dword ptr [rbx]", X }, { "fsubr st0, st6", X }, { "fsubr st2, st0", X }, { "fsubrp st1, st0", X },
    { "fsubrp st5, st0", X },
    { "fmul dword ptr [rbx]", X }, { "fmul qword ptr [rbx]", X }, { "fimul word ptr [rbx]", X },
    { "fimul dword ptr [rbx]", X }, { "fmul st0, st1", X }, { "fmul st7, st0", X }, { "fmulp st1, st0", X },
    { "fmulp st3, st0", X },
    { "fdiv dword ptr [rbx]", X }, { "fdiv qword ptr [rbx]", X }, { "fidiv word ptr [rbx]", X },
    { "fidiv dword ptr [rbx]", X }, { "fdiv st0, st4", X }, { "fdiv st1, st0", X }, { "fdivp st1, st0", X },
    { "fdivp st6, st0", X },
    { "fdivr dword ptr [rbx]", X }, { "fdivr qword ptr [rbx]", X }, { "fidivr word ptr [rbx]", X },
    { "fidivr dword ptr [rbx]", X }, { "fdivr st0, st5", X }, { "fdivr st4, st0", X }, { "fdivrp st1, st0", X },
    { "fdivrp st2, st0", X },
    { "fprem", X }, { "fprem1", X }, { "fabs", X }, { "fchs", X }, { "frndint", X }, { "fscale", X }, { "fsqrt", X },
    { "fxtract", X },
    // comparisons
    { "fcom dword ptr [rbx]", X }, { "fcom qword ptr [rbx]", X }, { "fcom st1", X }, { "fcom st5", X },
    { "fcomp dword ptr [rbx]", X }, { "fcomp qword ptr [rbx]", X }, { "fcomp st1", X }, { "fcomp st3", X },
    { "fcompp", X }, { "fucom st1", X }, { "fucom st6", X }, { "fucompp", X },
    { "db 0xDD, 0xE9", X }, { "db 0xDD, 0xEA", X },     // fucomp st1 / st2 (the assembler has no encoding for them)
    { "ficom word ptr [rbx]", X }, { "ficom dword ptr [rbx]", X }, { "ficomp word ptr [rbx]", X },
    { "ficomp dword ptr [rbx]", X },
    { "fcomi st0, st1", X }, { "fcomi st0, st4", X }, { "fcomip st0, st1", X }, { "fcomip st0, st7", X },
    { "fucomi st0, st1", X }, { "fucomi st0, st3", X }, { "fucomip st0, st1", X }, { "fucomip st0, st5", X },
    { "ftst", X }, { "fxam", X },
    // transcendental
    { "fsin", X }, { "fcos", X }, { "fsincos", X }, { "fptan", X }, { "fpatan", X }, { "fyl2x", X }, { "fyl2xp1", X },
    { "f2xm1", X },
    // constants
    { "fldz", X }, { "fld1", X }, { "fldpi", X }, { "fldl2t", X }, { "fldl2e", X }, { "fldlg2", X }, { "fldln2", X },
    // stack / registers
    { "ffree st0", X }, { "ffree st3", X }, { "fincstp", X }, { "fdecstp", X }, { "fnop", X },
    // control (8087 / 287 nops: fdisi feni fsetpm)
    { "fninit", X }, { "fnclex", X }, { "fldcw word ptr [rbx]", X }, { "fnstcw word ptr [rbx]", X },
    { "fnstsw ax", X }, { "fnstsw word ptr [rbx]", X }, { "fwait", X },
    { "fnstenv [rbx]", X | ED_CROSS }, { "fldenv [rbx]", X | ED_CROSS }, { "fnsave [rbx]", X | ED_CROSS },
    { "frstor [rbx]", X | ED_CROSS },
    { "db 0x66, 0xD9, 0x33", X | ED_CROSS }, { "db 0x66, 0xD9, 0x23", X | ED_CROSS },
    { "db 0x66, 0xDD, 0x33", X | ED_CROSS }, { "db 0x66, 0xDD, 0x23", X | ED_CROSS },
    { "db 0xDB, 0xE1", X }, { "db 0xDB, 0xE0", X }, { "db 0xDB, 0xE4", X },
};

}  // namespace

EMU_DIFF_REGISTER(s_x87_forms);

namespace {

// fninit with the harness' control word kept (random precision / rounding / masks from ED_X87 do not apply here:
// snippets start from the Windows state), then an fcw from the data buffer when a snippet wants a random one.
#define START "fnstcw word ptr [r15 + 0x18]\nfninit\nfldcw word ptr [r15 + 0x18]\n"
// random precision / rounding from [rbx + 40], exceptions masked
#define RND_CW "mov ax, word ptr [rbx + 40]\nand ax, 0x0F00\nor ax, 0x7F\nmov word ptr [r15 + 0x12], ax\nfldcw word ptr [r15 + 0x12]\n"
// the same with random masks (some exceptions unmasked)
#define RND_CW_EXC "mov ax, word ptr [rbx + 40]\nand ax, 0x0F3F\nor ax, 0x40\nmov word ptr [r15 + 0x12], ax\nfldcw word ptr [r15 + 0x12]\n"
#define END "\nfnstenv [rsi + 0x200]\nfninit\nfldcw word ptr [r15 + 0x18]"

const char* const s_snippets[] = {
    // pointers after memory / register operations, kept by control instructions; fldenv brings them back
    START "fld qword ptr [rbx]\nfadd qword ptr [rbx + 8]\nfnstenv [rsi]\nfld1\nfxch st1\nfnstcw word ptr [rsi + 0x40]\n"
          "fldcw word ptr [rsi + 0x40]\nfnstenv [rsi + 0x20]\nfldenv [rsi]\nfnstenv [rsi + 0x60]\nfnop\nfnstenv [rsi + 0x80]"
          "\nffree st3\nfnclex\nfwait\nfnstenv [rsi + 0xA0]" END,
    // fnsave / frstor round trip (fnsave reinitializes), 16-bit formats
    START RND_CW "fld tbyte ptr [rbx]\nfld qword ptr [rbx + 16]\nfmul st0, st1\nfnsave [rsi]\nfnstenv [rsi + 0x70]\n"
          "frstor [rsi]\nfsub dword ptr [rbx + 24]\nfnsave [rsi + 0x100]\nfrstor [rsi]\nfnstsw ax" END,
    START "fild dword ptr [rbx]\nfidiv word ptr [rbx + 4]\ndb 0x66, 0xD9, 0x36\nfld1\ndb 0x66, 0xD9, 0x26\n"
          "fnstenv [rsi + 0x20]\ndb 0x66, 0xDD, 0x76, 0x40\nfldz\ndb 0x66, 0xDD, 0x66, 0x40\nfnsave [rsi + 0x100]\nfrstor [rsi + 0x100]" END,
    // an environment / save image from the buffer: random fcw / fsw / tags / pointers, then an operation
    START "fldenv [rbx]\nfnstenv [rsi]\nfnstsw ax\nfnclex\nfldcw word ptr [r15 + 0x18]\nfld1\nfnstenv [rsi + 0x20]" END,
    START "frstor [rbx]\nfnclex\nfldcw word ptr [r15 + 0x18]\nfadd st0, st1\nfnsave [rsi]" END,
    // unmasked exceptions: the result / destination rules, ES / B, the pointers fnstenv keeps (non-waiting)
    START RND_CW_EXC "fld qword ptr [rbx]\nfld qword ptr [rbx + 8]\nfdiv st0, st1\nfnstsw ax\nfnstenv [rsi]\nfnclex\n"
          "fmul qword ptr [rbx + 16]\nfnstsw word ptr [rsi + 0x20]\nfnclex\nfst dword ptr [rsi + 0x24]\nfnclex\n"
          "fistp word ptr [rsi + 0x28]\nfnclex\nfsqrt\nfnclex\nfstp st0" END,
    // #MF: the next waiting instruction faults (fwait, an arithmetic op, fldcw), the CONTEXT is compared
    START "mov word ptr [r15 + 0x10], 0x37E\nfldcw word ptr [r15 + 0x10]\nfld1\nfchs\nfsqrt\nfnstsw ax\nfwait\nfld1",
    START "mov word ptr [r15 + 0x10], 0x37B\nfldcw word ptr [r15 + 0x10]\nfld1\nfldz\nfdivp st1, st0\nfnstenv [rsi]\nfldenv [rsi]\nfadd st0, st0",
    START "mov word ptr [r15 + 0x10], 0x377\nfldcw word ptr [r15 + 0x10]\nfld qword ptr [rbx]\nfmul st0, st0\nfmul st0, st0\nfldcw word ptr [r15 + 0x18]",
    START "fld1\nfld1\nfld1\nfld1\nfld1\nfld1\nfld1\nfld1\nmov word ptr [r15 + 0x10], 0x37E\nfldcw word ptr [r15 + 0x10]\nfld1\nfnop",
    START "mov word ptr [r15 + 0x10], 0x37E\nfldcw word ptr [r15 + 0x10]\nfstp st0\nfnclex\nfstp st0\nfnsave [rsi]\nfwait",
    // transcendentals: random 80-bit arguments (huge exponents: C2 = 1, operand unchanged) and doubles
    START RND_CW "fld tbyte ptr [rbx]\nfsin\nfnstsw ax\nfstp tbyte ptr [rsi]\nfld tbyte ptr [rbx + 10]\nfcos\nfnstsw word ptr [rsi + 10]\n"
          "fstp tbyte ptr [rsi + 12]\nfld tbyte ptr [rbx + 20]\nfsincos\nfstp tbyte ptr [rsi + 22]\nfstp tbyte ptr [rsi + 32]\n"
          "fld tbyte ptr [rbx + 30]\nfptan\nfnstsw word ptr [rsi + 42]\nfstp tbyte ptr [rsi + 44]\nfstp tbyte ptr [rsi + 54]" END,
    START RND_CW "fld qword ptr [rbx]\nfsin\nfld qword ptr [rbx + 8]\nfcos\nfld qword ptr [rbx + 16]\nfptan\nfld qword ptr [rbx + 24]\n"
          "fsincos\nfnstsw ax\nfnsave [rsi]" END,
    START RND_CW "fld qword ptr [rbx]\nfld qword ptr [rbx + 8]\nfpatan\nfld qword ptr [rbx + 16]\nfld qword ptr [rbx + 24]\nfyl2x\n"
          "fld qword ptr [rbx + 32]\nfld qword ptr [rbx + 40]\nfyl2xp1\nfld qword ptr [rbx + 48]\nf2xm1\nfld1\nfscale\nfxtract\nfnsave [rsi]" END,
    // small arguments: reduce a random value into [-1, 1] first (f2xm1 / fyl2xp1 domains)
    START RND_CW "fild word ptr [rbx]\nfild word ptr [rbx + 2]\nfprem\nfdiv st0, st1\nfld st0\nf2xm1\nfld st1\nfld1\nfyl2xp1\n"
          "fld st2\nfsin\nfld st3\nfcos\nfld1\nfld st5\nfpatan\nfnsave [rsi]" END,
    // BCD: random (mostly invalid) digits, and valid ones from fbstp of an integer
    START "fbld tbyte ptr [rbx]\nfst qword ptr [rsi]\nfbstp tbyte ptr [rsi + 8]\nfild qword ptr [rbx + 16]\nfbstp tbyte ptr [rsi + 20]\n"
          "fbld tbyte ptr [rsi + 20]\nfbstp tbyte ptr [rsi + 32]\nfild dword ptr [rbx + 24]\nfbstp tbyte ptr [rsi + 44]\n"
          "fbld tbyte ptr [rsi + 44]\nfistp qword ptr [rsi + 56]\nfnstsw ax" END,
    // comparisons into flags and condition codes, fcmov on them
    START RND_CW "fld qword ptr [rbx]\nfld qword ptr [rbx + 8]\nfcomi st0, st1\nfcmovb st0, st1\nfucomi st0, st1\nfcmovnbe st0, st1\n"
          "fcom st1\nfnstsw ax\nsahf\nfcmovu st0, st1\nftst\nfxam\nfnstsw word ptr [rsi]\nfucomip st0, st1\nfcomip st0, st0\nfnsave [rsi + 2]" END,
    // REX-prefixed memory operand and rsp-based memory operand: FIP includes REX, FOP ignores REX, FDS uses SS
    START "mov r8, rbx\nfld qword ptr [r8]\nfnstenv [rsi]\nfadd qword ptr [r8 + 8]\nfnstenv [rsi + 0x20]\n"
          "sub rsp, 16\nmov rax, qword ptr [rbx + 16]\nmov qword ptr [rsp + 8], rax\nfmul qword ptr [rsp + 8]\n"
          "fnstenv [rsi + 0x40]\nadd rsp, 16" END,
    // fxsave pointers: zero without a pending exception (AMD), the instruction / operand with one (images away from
    // rsi / rbx; MXCSR_MASK cleared: the vendor's)
    START "fld qword ptr [rbx]\nfadd qword ptr [rbx + 8]\nfxsave64 [r15 + 0x1000]\nfxsave [r15 + 0x1200]\nfnclex\n"
          "mov word ptr [r15 + 0x10], 0x37E\nfldcw word ptr [r15 + 0x10]\nfld1\nfchs\nfsqrt\nfxsave64 [r15 + 0x1400]\n"
          "fxsave [r15 + 0x1600]\nfnstenv [r15 + 0x300]\nfninit\nfxrstor64 [r15 + 0x1400]\nfnstenv [r15 + 0x320]\nfninit\n"
          "fxrstor [r15 + 0x1600]\nfnstenv [r15 + 0x340]\nfninit\nmov dword ptr [r15 + 0x101C], 0\n"
          "mov dword ptr [r15 + 0x121C], 0\nmov dword ptr [r15 + 0x141C], 0\nmov dword ptr [r15 + 0x161C], 0\n"
          "fldcw word ptr [r15 + 0x18]",
};

}  // namespace

TEST(test_emu_x87_snippets, "emu: x87 sequences vs host (environment, #MF, transcendentals, BCD, pointers)") {
    for (u32 i = 0; i < ARRAY_COUNT(s_snippets); ++i) {
        const u32 fails = emu_diff_snippet(s_snippets[i], 100);
        if (fails) printf("  x87 snippet %u: %u / 100 mismatching\n", i, fails);
    }
}

// The vendor policy for fxsave's pointers on the built-in (Intel) model: always stored; an AMD-like model hides them
// without a pending exception (the AMD side is also covered by the host snippets above).
TEST(test_emu_x87_ptrs, "emu: x87 FIP / FDP / FOP tracking and fxsave policy") {
    Emu e;
    emu_init(&e, nullptr);
    const u64 code = 0x10000, data = 0x20000;
    emu_mem_map(&e.mem, code, 0x1000, EMU_PROT_RX);
    emu_mem_map(&e.mem, data, 0x1000, EMU_PROT_RW);
    // fld qword [rbx + 8]; fadd st0, st0; fnstcw [rbx]; fxsave64 [rbx + 0x100]
    const u8 prog[] = { 0xDD, 0x43, 0x08, 0xD8, 0xC0, 0xD9, 0x3B, 0x48, 0x0F, 0xAE, 0x83, 0x00, 0x01, 0x00, 0x00 };
    emu_mem_poke(&e.mem, code, prog, sizeof(prog));
    const double one = 1.0;
    emu_mem_poke(&e.mem, data + 8, &one, 8);
    e.cpu.rip = code;
    e.cpu.gpr[EMU_RBX] = data;
    e.cpu.gpr[EMU_RSP] = data + 0x800;
    EmuRunOpts o = {};
    o.max_insns = 4;
    CHECK(emu_run(&e, &o) == EMU_STOP_INSN_LIMIT);
    CHECK(e.cpu.fip == code + 3 && e.cpu.fop == 0x0C0 && e.cpu.fdp == data + 8);     // fadd: register, FDP kept
    CHECK(e.cpu.fcs == 0x33 && e.cpu.fds == 0x2B);
    u8 a[32];
    emu_mem_peek(&e.mem, data + 0x100, a, sizeof(a));
    u16 fop;
    u64 fip, fdp;
    memcpy(&fop, a + 6, 2);
    memcpy(&fip, a + 8, 8);
    memcpy(&fdp, a + 16, 8);
    CHECK(fop == 0x0C0 && fip == code + 3 && fdp == data + 8);                         // Intel model: always stored

    // an unmasked invalid operation: ES / B set, the next waiting instruction raises #MF (code: the unmasked flags)
    const u8 prog2[] = { 0xD9, 0xE8, 0xD9, 0xE0, 0xD9, 0xFA, 0x9B };                   // fld1 fchs fsqrt fwait
    emu_mem_poke(&e.mem, code + 0x100, prog2, sizeof(prog2));
    e.cpu.fcw = 0x37E;
    e.cpu.rip = code + 0x100;
    o.max_insns = 3;
    CHECK(emu_run(&e, &o) == EMU_STOP_INSN_LIMIT);
    CHECK((e.cpu.fsw & 0x80FF) == 0x8081 && e.cpu.fip == code + 0x104 && e.cpu.fop == 0x1FA);
    CHECK(emu_run(&e, &o) == EMU_STOP_EXCEPTION);
    CHECK(e.stop.exc.vector == EMU_EXC_MF && e.stop.exc.code == 1 && e.stop.exc.rip == code + 0x106);
    emu_free(&e);
}
