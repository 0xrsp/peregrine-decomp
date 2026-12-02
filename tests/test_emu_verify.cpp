// Emulator verification sweep (docs/notes/emu-verify.md): generated differential forms (random operand registers incl.
// ah..bh, every addressing form, redundant / ignored / meaning-changing prefixes, lock, page-crossing operands),
// self-modifying and overlapping code against the host, fetch faults across pages, kernel-half addresses, the system
// DLL mnemonic coverage report, and interpreter speed on function-mode code.
#include "emu_diff.h"
#include "test.h"
#include "arch/asm.h"
#include "arch/x86.h"
#include "core/file.h"
#include "emu/emu.h"
#include "emu/func.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u64 CF = 1ull << 0, PF = 1ull << 2, AF = 1ull << 4, ZF = 1ull << 6, SF = 1ull << 7, OF = 1ull << 11;

struct VfRng {
    u64 s;
    u64 next() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s * 0x2545F4914F6CDD1Dull;
    }
    u32 below(u32 n) { return (u32)(next() % n); }
};

// ---- registers ----

const char* const R8[16] = { "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
                             "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b" };
const char* const R8H[4] = { "ah", "ch", "dh", "bh" };
const char* const R16[16] = { "ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
                              "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w" };
const char* const R32[16] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
                              "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d" };
const char* const R64[16] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                              "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };

// A random general register of `size` bytes; rsp rarely (writes to it are fine in the stub), ah..bh for bytes.
const char* rnd_reg(VfRng* g, u32 size) {
    u32 r = g->below(16);
    if (r == 4 && g->below(4)) r = g->below(4);
    switch (size) {
        case 1: return g->below(5) == 0 ? R8H[g->below(4)] : R8[r];
        case 2: return R16[r];
        case 4: return R32[r];
        default: return R64[r];
    }
}

const char* ptr_name(u32 size) {
    switch (size) {
        case 1: return "byte ptr ";
        case 2: return "word ptr ";
        case 4: return "dword ptr ";
        case 8: return "qword ptr ";
        case 16: return "xmmword ptr ";
        default: return "";
    }
}

// A memory operand with a random addressing form: base / index / scale / disp8 / disp32, rbp / r13 (mod 1 with a zero
// displacement), rsp / r12 (SIB), base == index, index without base. `size` 0: no size (lea).
void rnd_mem(VfRng* g, u32 size, char* out, u32 cap) {
    u32 base = g->below(16), index = 16;
    const u32 kind = g->below(10);
    if (kind == 0) base = 16;                           // [index * scale + disp32]
    else if (kind == 1) base = 4;                       // [rsp + disp]: the stack window, no index
    if (base == 4 && kind != 1) base = 12;              // r12 (SIB) instead
    if (base != 4 && (base == 16 || g->below(2))) {
        index = g->below(8) == 0 && base < 16 ? base : g->below(16);
        if (index == 4) index = 13;
    }
    const u32 scale = 1u << g->below(4);
    i64 disp;
    switch (g->below(3)) {
        case 0: disp = 0; break;
        case 1: disp = (i64)g->below(256) - 128; break;
        default: disp = (i64)(i32)g->next(); break;
    }
    if (base == 4) disp = (i64)g->below(384) - 192;     // inside the compared stack window
    char d[32] = "";
    if (disp) snprintf(d, sizeof(d), " %c 0x%llX", disp < 0 ? '-' : '+', (unsigned long long)(disp < 0 ? -disp : disp));
    else if (base == 16) snprintf(d, sizeof(d), " + 0x10");
    if (base == 16) snprintf(out, cap, "%s[%s*%u%s]", ptr_name(size), R64[index], scale, d);
    else if (index == 16) snprintf(out, cap, "%s[%s%s]", ptr_name(size), R64[base], d);
    else snprintf(out, cap, "%s[%s + %s*%u%s]", ptr_name(size), R64[base], R64[index], scale, d);
}

void rnd_imm(VfRng* g, u32 size, char* out, u32 cap) {
    u64 v;
    switch (g->below(4)) {
        case 0: v = g->below(4); break;
        case 1: v = (u64)-(i64)g->below(130); break;
        case 2: v = 0x7F + g->below(3); break;
        default: v = g->next(); break;
    }
    if (size == 1) v &= 0xFF;
    else if (size == 2) v &= 0xFFFF;
    else v = (u64)(i64)(i32)v;          // imm32 sign-extended for 32 / 64
    if (size == 8) snprintf(out, cap, "%lld", (long long)(i64)v);
    else snprintf(out, cap, "0x%llX", (unsigned long long)v);
}

// ---- instruction templates ----

enum VfShape : u8 {
    SH_RM,          // op r, r/m
    SH_MR,          // op r/m, r
    SH_MI,          // op r/m, imm
    SH_M,           // op r/m
    SH_SHIFT,       // op r/m, 1 | cl | imm8
    SH_RMI,         // op r, r/m, imm (imul)
    SH_SHD,         // op r/m, r, imm8 | cl (shld / shrd)
    SH_MOVX,        // op r16/32/64, r/m8 | r/m16
    SH_MOVSXD,      // op r64, r/m32
    SH_LEA,         // op r, m
    SH_SET,         // op r/m8
    SH_R,           // op r (bswap)
    SH_NONE,        // no operands
    SH_BTI,         // op r/m, imm8 (bt family)
    SH_M_ONLY,      // op m (cmpxchg8b / 16b, size from the template)
    SH_MOVBE,       // op r, m | m, r
    SH_CRC,         // crc32 r32, r/m8/16/32 | r64, r/m8/64
    SH_RRM,         // op r, r, r/m (andn, pdep, pext, mulx)
    SH_RMR,         // op r, r/m, r (bextr, bzhi, sarx, shlx, shrx)
    SH_RMI8,        // op r, r/m, imm8 (rorx)
    SH_BLS,         // op r, r/m (blsi blsr blsmsk)
    SH_XRM,         // op xmm, xmm/m (memory size from the template)
    SH_XRMI,        // op xmm, xmm/m, imm8
    SH_XI,          // op xmm, imm8 (shifts by immediate)
    SH_RX,          // op r32, xmm (pmovmskb movmskps)
    SH_XG,          // op xmm, r/m32 | r/m64 (cvtsi2sd ...)
    SH_GX,          // op r32 | r64, xmm/m (cvttsd2si ...)
    SH_PUSHM,       // push r/m16 | r/m64
    SH_POPM,        // pop r/m16 | r/m64
};

enum VfTplFlags : u8 {
    TF_LOCK = 1,    // memory-destination forms may take lock
    TF_NOREG = 2,   // r/m is memory only
    TF_FLOAT = 4,   // SSE: float specials, random rounding (ED_FLOAT | ED_MXCSR)
    TF_ALIGN = 8,   // SSE: legacy m128 alignment (ED_ALIGN16)
};

struct VfTpl {
    const char* mn;
    u8 shape;
    u8 sizes;       // operand sizes: 1 = 8-bit, 2 = 16, 4 = 32, 8 = 64 (SSE: memory operand bytes)
    u8 flags;       // VfTplFlags
    u64 undef;      // undefined flags (SDM), complete mask (ED_OWN_UNDEF)
};

constexpr u8 S_ALL = 1 | 2 | 4 | 8, S_WIDE = 2 | 4 | 8, S_DQ = 4 | 8;
constexpr u64 U_MUL = SF | ZF | AF | PF, U_DIV = CF | OF | SF | ZF | AF | PF, U_BT = OF | SF | AF | PF;
constexpr u64 U_BSF = CF | OF | SF | AF | PF, U_CNT = OF | SF | AF | PF;

const VfTpl s_tpl[] = {
    { "add", SH_RM, S_ALL, 0, 0 }, { "add", SH_MR, S_ALL, TF_LOCK, 0 }, { "add", SH_MI, S_ALL, TF_LOCK, 0 },
    { "or", SH_RM, S_ALL, 0, 0 }, { "or", SH_MR, S_ALL, TF_LOCK, 0 }, { "or", SH_MI, S_ALL, TF_LOCK, 0 },
    { "adc", SH_RM, S_ALL, 0, 0 }, { "adc", SH_MR, S_ALL, TF_LOCK, 0 }, { "adc", SH_MI, S_ALL, TF_LOCK, 0 },
    { "sbb", SH_RM, S_ALL, 0, 0 }, { "sbb", SH_MR, S_ALL, TF_LOCK, 0 }, { "sbb", SH_MI, S_ALL, TF_LOCK, 0 },
    { "and", SH_RM, S_ALL, 0, 0 }, { "and", SH_MR, S_ALL, TF_LOCK, 0 }, { "and", SH_MI, S_ALL, TF_LOCK, 0 },
    { "sub", SH_RM, S_ALL, 0, 0 }, { "sub", SH_MR, S_ALL, TF_LOCK, 0 }, { "sub", SH_MI, S_ALL, TF_LOCK, 0 },
    { "xor", SH_RM, S_ALL, 0, 0 }, { "xor", SH_MR, S_ALL, TF_LOCK, 0 }, { "xor", SH_MI, S_ALL, TF_LOCK, 0 },
    { "cmp", SH_RM, S_ALL, 0, 0 }, { "cmp", SH_MR, S_ALL, 0, 0 }, { "cmp", SH_MI, S_ALL, 0, 0 },
    { "test", SH_MR, S_ALL, 0, 0 }, { "test", SH_MI, S_ALL, 0, 0 },
    { "mov", SH_RM, S_ALL, 0, 0 }, { "mov", SH_MR, S_ALL, 0, 0 }, { "mov", SH_MI, S_ALL, 0, 0 },
    { "xchg", SH_MR, S_ALL, TF_LOCK, 0 }, { "xadd", SH_MR, S_ALL, TF_LOCK, 0 }, { "cmpxchg", SH_MR, S_ALL, TF_LOCK, 0 },
    { "inc", SH_M, S_ALL, TF_LOCK, 0 }, { "dec", SH_M, S_ALL, TF_LOCK, 0 }, { "neg", SH_M, S_ALL, TF_LOCK, 0 },
    { "not", SH_M, S_ALL, TF_LOCK, 0 },
    { "mul", SH_M, S_ALL, 0, U_MUL }, { "imul", SH_M, S_ALL, 0, U_MUL }, { "div", SH_M, S_ALL, 0, U_DIV },
    { "idiv", SH_M, S_ALL, 0, U_DIV }, { "imul", SH_RM, S_WIDE, 0, U_MUL }, { "imul", SH_RMI, S_WIDE, 0, U_MUL },
    { "shl", SH_SHIFT, S_ALL, 0, 0 }, { "shr", SH_SHIFT, S_ALL, 0, 0 }, { "sar", SH_SHIFT, S_ALL, 0, 0 },
    { "rol", SH_SHIFT, S_ALL, 0, 0 }, { "ror", SH_SHIFT, S_ALL, 0, 0 }, { "rcl", SH_SHIFT, S_ALL, 0, 0 },
    { "rcr", SH_SHIFT, S_ALL, 0, 0 }, { "shld", SH_SHD, S_DQ, 0, 0 }, { "shrd", SH_SHD, S_DQ, 0, 0 },
    { "bt", SH_MR, S_WIDE, 0, U_BT }, { "bts", SH_MR, S_WIDE, TF_LOCK, U_BT }, { "btr", SH_MR, S_WIDE, TF_LOCK, U_BT },
    { "btc", SH_MR, S_WIDE, TF_LOCK, U_BT }, { "bt", SH_BTI, S_WIDE, 0, U_BT }, { "bts", SH_BTI, S_WIDE, TF_LOCK, U_BT },
    { "btr", SH_BTI, S_WIDE, TF_LOCK, U_BT }, { "btc", SH_BTI, S_WIDE, TF_LOCK, U_BT },
    { "bsf", SH_RM, S_WIDE, 0, U_BSF }, { "bsr", SH_RM, S_WIDE, 0, U_BSF }, { "tzcnt", SH_RM, S_WIDE, 0, U_CNT },
    { "lzcnt", SH_RM, S_WIDE, 0, U_CNT }, { "popcnt", SH_RM, S_WIDE, 0, 0 },
    { "cmovo", SH_RM, S_WIDE, 0, 0 }, { "cmovno", SH_RM, S_WIDE, 0, 0 }, { "cmovb", SH_RM, S_WIDE, 0, 0 },
    { "cmovnb", SH_RM, S_WIDE, 0, 0 }, { "cmovz", SH_RM, S_WIDE, 0, 0 }, { "cmovnz", SH_RM, S_WIDE, 0, 0 },
    { "cmovbe", SH_RM, S_WIDE, 0, 0 }, { "cmovnbe", SH_RM, S_WIDE, 0, 0 }, { "cmovs", SH_RM, S_WIDE, 0, 0 },
    { "cmovns", SH_RM, S_WIDE, 0, 0 }, { "cmovp", SH_RM, S_WIDE, 0, 0 }, { "cmovnp", SH_RM, S_WIDE, 0, 0 },
    { "cmovl", SH_RM, S_WIDE, 0, 0 }, { "cmovnl", SH_RM, S_WIDE, 0, 0 }, { "cmovle", SH_RM, S_WIDE, 0, 0 },
    { "cmovnle", SH_RM, S_WIDE, 0, 0 },
    { "seto", SH_SET, 1, 0, 0 }, { "setb", SH_SET, 1, 0, 0 }, { "setz", SH_SET, 1, 0, 0 }, { "setbe", SH_SET, 1, 0, 0 },
    { "sets", SH_SET, 1, 0, 0 }, { "setp", SH_SET, 1, 0, 0 }, { "setl", SH_SET, 1, 0, 0 }, { "setle", SH_SET, 1, 0, 0 },
    { "setnle", SH_SET, 1, 0, 0 }, { "setnz", SH_SET, 1, 0, 0 },
    { "movzx", SH_MOVX, 0, 0, 0 }, { "movsx", SH_MOVX, 0, 0, 0 }, { "movsxd", SH_MOVSXD, 0, 0, 0 },
    { "lea", SH_LEA, S_WIDE, 0, 0 }, { "bswap", SH_R, S_DQ, 0, 0 },
    { "cbw", SH_NONE, 0, 0, 0 }, { "cwde", SH_NONE, 0, 0, 0 }, { "cdqe", SH_NONE, 0, 0, 0 }, { "cwd", SH_NONE, 0, 0, 0 },
    { "cdq", SH_NONE, 0, 0, 0 }, { "cqo", SH_NONE, 0, 0, 0 }, { "clc", SH_NONE, 0, 0, 0 }, { "stc", SH_NONE, 0, 0, 0 },
    { "cmc", SH_NONE, 0, 0, 0 }, { "lahf", SH_NONE, 0, 0, 0 }, { "sahf", SH_NONE, 0, 0, 0 }, { "nop", SH_NONE, 0, 0, 0 },
    { "nop", SH_M, S_WIDE, 0, 0 },
    { "cmpxchg8b", SH_M_ONLY, 8, TF_LOCK, 0 }, { "cmpxchg16b", SH_M_ONLY, 16, TF_LOCK, 0 },
    { "movbe", SH_MOVBE, S_WIDE, 0, 0 }, { "crc32", SH_CRC, 0, 0, 0 },
    { "adcx", SH_RM, S_DQ, 0, 0 }, { "adox", SH_RM, S_DQ, 0, 0 },
    { "andn", SH_RRM, S_DQ, 0, AF | PF }, { "pdep", SH_RRM, S_DQ, 0, 0 }, { "pext", SH_RRM, S_DQ, 0, 0 },
    { "mulx", SH_RRM, S_DQ, 0, 0 }, { "bextr", SH_RMR, S_DQ, 0, AF | SF | PF }, { "bzhi", SH_RMR, S_DQ, 0, AF | PF },
    { "sarx", SH_RMR, S_DQ, 0, 0 }, { "shlx", SH_RMR, S_DQ, 0, 0 }, { "shrx", SH_RMR, S_DQ, 0, 0 },
    { "rorx", SH_RMI8, S_DQ, 0, 0 }, { "blsi", SH_BLS, S_DQ, 0, AF | PF }, { "blsr", SH_BLS, S_DQ, 0, AF | PF },
    { "blsmsk", SH_BLS, S_DQ, 0, AF | PF },
    { "push", SH_PUSHM, 2 | 8, 0, 0 }, { "pop", SH_POPM, 2 | 8, 0, 0 },

    // SSE (memory operand size in `sizes`)
    { "movaps", SH_XRM, 16, TF_ALIGN, 0 }, { "movups", SH_XRM, 16, 0, 0 }, { "movdqa", SH_XRM, 16, TF_ALIGN, 0 },
    { "movdqu", SH_XRM, 16, 0, 0 }, { "movss", SH_XRM, 4, 0, 0 }, { "movsd", SH_XRM, 8, 0, 0 }, { "movq", SH_XRM, 8, 0, 0 },
    { "movd", SH_XG, 4, 0, 0 }, { "movq", SH_XG, 8, 0, 0 }, { "movhps", SH_XRM, 8, TF_NOREG, 0 },
    { "movlpd", SH_XRM, 8, TF_NOREG, 0 },
    { "pxor", SH_XRM, 16, TF_ALIGN, 0 }, { "pand", SH_XRM, 16, TF_ALIGN, 0 }, { "por", SH_XRM, 16, TF_ALIGN, 0 },
    { "paddb", SH_XRM, 16, TF_ALIGN, 0 }, { "paddd", SH_XRM, 16, TF_ALIGN, 0 }, { "paddq", SH_XRM, 16, TF_ALIGN, 0 },
    { "psubw", SH_XRM, 16, TF_ALIGN, 0 }, { "pcmpeqb", SH_XRM, 16, TF_ALIGN, 0 }, { "pcmpeqd", SH_XRM, 16, TF_ALIGN, 0 },
    { "pcmpgtb", SH_XRM, 16, TF_ALIGN, 0 }, { "pminub", SH_XRM, 16, TF_ALIGN, 0 }, { "pmaxsw", SH_XRM, 16, TF_ALIGN, 0 },
    { "pshufb", SH_XRM, 16, TF_ALIGN, 0 }, { "punpcklbw", SH_XRM, 16, TF_ALIGN, 0 }, { "punpckhqdq", SH_XRM, 16, TF_ALIGN, 0 },
    { "pmullw", SH_XRM, 16, TF_ALIGN, 0 }, { "pmuludq", SH_XRM, 16, TF_ALIGN, 0 }, { "psadbw", SH_XRM, 16, TF_ALIGN, 0 },
    { "pshufd", SH_XRMI, 16, TF_ALIGN, 0 }, { "palignr", SH_XRMI, 16, TF_ALIGN, 0 }, { "pblendw", SH_XRMI, 16, TF_ALIGN, 0 },
    { "shufps", SH_XRMI, 16, TF_ALIGN, 0 }, { "pslldq", SH_XI, 16, 0, 0 }, { "psrldq", SH_XI, 16, 0, 0 },
    { "psrlw", SH_XI, 16, 0, 0 }, { "psrad", SH_XI, 16, 0, 0 }, { "psllq", SH_XI, 16, 0, 0 },
    { "pmovmskb", SH_RX, 16, 0, 0 }, { "movmskps", SH_RX, 16, 0, 0 }, { "ptest", SH_XRM, 16, TF_ALIGN, 0 },
    { "pmovzxbw", SH_XRM, 8, 0, 0 }, { "pmovsxwd", SH_XRM, 8, 0, 0 }, { "pcmpeqq", SH_XRM, 16, TF_ALIGN, 0 },
    { "addps", SH_XRM, 16, TF_ALIGN | TF_FLOAT, 0 }, { "mulpd", SH_XRM, 16, TF_ALIGN | TF_FLOAT, 0 },
    { "addsd", SH_XRM, 8, TF_FLOAT, 0 }, { "subss", SH_XRM, 4, TF_FLOAT, 0 }, { "divsd", SH_XRM, 8, TF_FLOAT, 0 },
    { "minps", SH_XRM, 16, TF_ALIGN | TF_FLOAT, 0 }, { "maxsd", SH_XRM, 8, TF_FLOAT, 0 },
    { "sqrtsd", SH_XRM, 8, TF_FLOAT, 0 }, { "cvtsd2ss", SH_XRM, 8, TF_FLOAT, 0 }, { "cvtps2pd", SH_XRM, 8, TF_FLOAT, 0 },
    { "cvtdq2ps", SH_XRM, 16, TF_ALIGN | TF_FLOAT, 0 }, { "ucomisd", SH_XRM, 8, TF_FLOAT, 0 },
    { "comiss", SH_XRM, 4, TF_FLOAT, 0 }, { "andps", SH_XRM, 16, TF_ALIGN, 0 }, { "xorpd", SH_XRM, 16, TF_ALIGN, 0 },
    { "unpcklps", SH_XRM, 16, TF_ALIGN, 0 }, { "cmpps", SH_XRMI, 16, TF_ALIGN | TF_FLOAT, 0 },
    { "roundsd", SH_XRMI, 8, TF_FLOAT, 0 }, { "cvtsi2sd", SH_XG, 0, TF_FLOAT, 0 }, { "cvtsi2ss", SH_XG, 0, TF_FLOAT, 0 },
    { "cvttsd2si", SH_GX, 8, TF_FLOAT, 0 }, { "cvtss2si", SH_GX, 4, TF_FLOAT, 0 },
};

u32 pick_size(VfRng* g, u8 mask) {
    u32 sizes[4], n = 0;
    for (u32 b = 0; b < 4; ++b)
        if (mask & (1u << b)) sizes[n++] = 1u << b;
    return n ? sizes[g->below(n)] : 4;
}

// r/m operand: a register of `size` or a memory operand.
void rnd_rm(VfRng* g, u32 size, bool mem, char* out, u32 cap) {
    if (mem) rnd_mem(g, size, out, cap);
    else snprintf(out, cap, "%s", rnd_reg(g, size));
}

const char* rnd_xmm(VfRng* g) {
    static const char* const X[16] = { "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7",
                                       "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15" };
    return X[g->below(16)];
}

// Generated instruction text of template `t`. `*undef` gets the shape-specific undefined-flag mask.
// bt / bts / btr / btc with a memory operand and a register bit offset reach anything (ea + offset / 8): the offset
// is rcx (the harness keeps it in [0, 32] with ED_SMALL_RCX) and the address registers are never rcx.
void gen_text(VfRng* g, const VfTpl* t, char* out, u32 cap, u64* undef, bool* has_mem, bool* bit_offset) {
    char a[96], b[96], c[32];
    const bool mem = (t->flags & TF_NOREG) || g->below(2);
    *has_mem = mem;
    *undef = t->undef;
    *bit_offset = false;
    const u32 size = pick_size(g, t->sizes);
    const char* lock = (t->flags & TF_LOCK) && mem && g->below(3) == 0 ? "lock " : "";
    if (t->shape == SH_MR && mem && !strncmp(t->mn, "bt", 2)) {
        do rnd_mem(g, size, a, sizeof(a));
        while (strstr(a, "rcx"));
        *bit_offset = true;
        snprintf(out, cap, "%s%s %s, %s", lock, t->mn, a, size == 2 ? "cx" : size == 4 ? "ecx" : "rcx");
        return;
    }
    switch (t->shape) {
        case SH_RM: rnd_rm(g, size, mem, b, sizeof(b)); snprintf(out, cap, "%s %s, %s", t->mn, rnd_reg(g, size), b); return;
        case SH_MR:
            rnd_rm(g, size, mem, a, sizeof(a));
            snprintf(out, cap, "%s%s %s, %s", lock, t->mn, a, rnd_reg(g, size));
            return;
        case SH_MI:
            rnd_rm(g, size, mem, a, sizeof(a));
            rnd_imm(g, size, c, sizeof(c));
            snprintf(out, cap, "%s%s %s, %s", lock, t->mn, a, c);
            return;
        case SH_M:
            rnd_rm(g, size, mem, a, sizeof(a));
            snprintf(out, cap, "%s%s %s", lock, t->mn, a);
            return;
        case SH_SHIFT: {
            rnd_rm(g, size, mem, a, sizeof(a));
            const u32 k = g->below(3);
            const bool rot = t->mn[0] == 'r';
            if (k == 0) {
                snprintf(out, cap, "%s %s, 1", t->mn, a);
                *undef = rot ? 0 : AF;
            } else {
                if (k == 1) snprintf(out, cap, "%s %s, cl", t->mn, a);
                else snprintf(out, cap, "%s %s, %u", t->mn, a, g->below(4) ? g->below(70) : g->below(256));
                // OF only defined for count 1; shl / shr of 8 / 16-bit operands: CF undefined for counts >= width
                *undef = rot ? OF : !strcmp(t->mn, "sar") || size >= 4 ? OF | AF : OF | AF | CF;
            }
            return;
        }
        case SH_RMI:
            rnd_rm(g, size, mem, b, sizeof(b));
            rnd_imm(g, size == 8 ? 4 : size, c, sizeof(c));
            snprintf(out, cap, "%s %s, %s, %s", t->mn, rnd_reg(g, size), b, c);
            return;
        case SH_SHD:
            rnd_rm(g, size, mem, a, sizeof(a));
            if (g->below(2)) snprintf(out, cap, "%s %s, %s, cl", t->mn, a, rnd_reg(g, size));
            else snprintf(out, cap, "%s %s, %s, %u", t->mn, a, rnd_reg(g, size), g->below(80));
            *undef = OF | AF;
            return;
        case SH_MOVX: {
            const u32 src = g->below(2) ? 1 : 2;
            const u32 dst = src == 1 ? pick_size(g, S_WIDE) : pick_size(g, S_DQ);
            rnd_rm(g, src, mem, b, sizeof(b));
            snprintf(out, cap, "%s %s, %s", t->mn, rnd_reg(g, dst), b);
            return;
        }
        case SH_MOVSXD: rnd_rm(g, 4, mem, b, sizeof(b)); snprintf(out, cap, "%s %s, %s", t->mn, rnd_reg(g, 8), b); return;
        case SH_LEA:
            rnd_mem(g, 0, b, sizeof(b));
            *has_mem = true;
            snprintf(out, cap, "%s %s, %s", t->mn, rnd_reg(g, size), b);
            return;
        case SH_SET: rnd_rm(g, 1, mem, a, sizeof(a)); snprintf(out, cap, "%s %s", t->mn, a); return;
        case SH_R: *has_mem = false; snprintf(out, cap, "%s %s", t->mn, rnd_reg(g, size)); return;
        case SH_NONE: *has_mem = false; snprintf(out, cap, "%s", t->mn); return;
        case SH_BTI:
            rnd_rm(g, size, mem, a, sizeof(a));
            snprintf(out, cap, "%s%s %s, %u", lock, t->mn, a, g->below(256));
            return;
        case SH_M_ONLY: rnd_mem(g, t->sizes, a, sizeof(a)); *has_mem = true; snprintf(out, cap, "%s%s %s", lock, t->mn, a); return;
        case SH_MOVBE:
            rnd_mem(g, size, a, sizeof(a));
            *has_mem = true;
            if (g->below(2)) snprintf(out, cap, "%s %s, %s", t->mn, rnd_reg(g, size), a);
            else snprintf(out, cap, "%s %s, %s", t->mn, a, rnd_reg(g, size));
            return;
        case SH_CRC: {
            const bool q = g->below(2) != 0;
            const u32 src = q ? (g->below(2) ? 1 : 8) : pick_size(g, 1 | 2 | 4);
            rnd_rm(g, src, mem, b, sizeof(b));
            snprintf(out, cap, "%s %s, %s", t->mn, rnd_reg(g, q ? 8 : 4), b);
            return;
        }
        case SH_RRM: case SH_RMR: case SH_BLS: case SH_RMI8: {
            rnd_rm(g, size, mem, b, sizeof(b));
            const char* r1 = rnd_reg(g, size);
            const char* r2 = rnd_reg(g, size);
            if (t->shape == SH_RRM) snprintf(out, cap, "%s %s, %s, %s", t->mn, r1, r2, b);
            else if (t->shape == SH_RMR) snprintf(out, cap, "%s %s, %s, %s", t->mn, r1, b, r2);
            else if (t->shape == SH_BLS) snprintf(out, cap, "%s %s, %s", t->mn, r1, b);
            else snprintf(out, cap, "%s %s, %s, %u", t->mn, r1, b, g->below(256));
            return;
        }
        case SH_XRM: case SH_XRMI: {
            if (mem) rnd_mem(g, t->sizes, b, sizeof(b));
            else snprintf(b, sizeof(b), "%s", rnd_xmm(g));
            const bool store = mem && g->below(3) == 0 &&
                               (!strncmp(t->mn, "mov", 3) && strcmp(t->mn, "movshdup") && strcmp(t->mn, "movddup"));
            if (store) snprintf(out, cap, "%s %s, %s", t->mn, b, rnd_xmm(g));
            else if (t->shape == SH_XRM) snprintf(out, cap, "%s %s, %s", t->mn, rnd_xmm(g), b);
            else snprintf(out, cap, "%s %s, %s, %u", t->mn, rnd_xmm(g), b, g->below(256));
            return;
        }
        case SH_XI: *has_mem = false; snprintf(out, cap, "%s %s, %u", t->mn, rnd_xmm(g), g->below(4) ? g->below(20) : g->below(256)); return;
        case SH_RX: *has_mem = false; snprintf(out, cap, "%s %s, %s", t->mn, rnd_reg(g, 4), rnd_xmm(g)); return;
        case SH_XG: {
            const u32 gs = t->sizes ? t->sizes : pick_size(g, S_DQ);
            rnd_rm(g, gs, mem, b, sizeof(b));
            if (t->sizes && g->below(2)) snprintf(out, cap, "%s %s, %s", t->mn, b, rnd_xmm(g));     // movd / movq out
            else snprintf(out, cap, "%s %s, %s", t->mn, rnd_xmm(g), b);
            return;
        }
        case SH_GX:
            if (mem) rnd_mem(g, t->sizes, b, sizeof(b));
            else snprintf(b, sizeof(b), "%s", rnd_xmm(g));
            snprintf(out, cap, "%s %s, %s", t->mn, rnd_reg(g, pick_size(g, S_DQ)), b);
            return;
        case SH_PUSHM: case SH_POPM:
            rnd_rm(g, size, mem, a, sizeof(a));
            snprintf(out, cap, "%s %s", t->mn, a);
            return;
    }
    snprintf(out, cap, "nop");
}

// ---- prefix mutations ----

// Inserts 1..3 prefixes in front of the encoding: redundant / ignored ones (66 on byte ops, REX.W + 66, segment
// prefixes in 64-bit mode, a REX that a later legacy prefix makes ignored) and meaning-changing ones (66 / F2 / F3
// select other SSE forms; F3 0F BC is tzcnt; a REX in front of the opcode picks other registers).
u32 mutate(VfRng* g, const u8* in, u32 len, u8* out) {
    static const u8 legacy[] = { 0x66, 0x66, 0xF2, 0xF3, 0x2E, 0x3E, 0x26, 0x36, 0x67 };
    u32 n = 0;
    const u32 k = 1 + g->below(3);
    for (u32 i = 0; i < k; ++i) {
        if (g->below(4) == 0) out[n++] = (u8)(0x40 | g->below(16));     // REX (ignored unless last before opcode)
        else out[n++] = legacy[g->below(ARRAY_COUNT(legacy))];
    }
    memcpy(out + n, in, len);
    return n + len;
}

// ---- running generated forms ----

u8 s_allowed[2048];         // mnemonics of the templates (ZydisMnemonic < 2048)

void build_allowed() {
    if (s_allowed[0]) return;
    s_allowed[0] = 1;
    for (u32 i = 0; i < ARRAY_COUNT(s_tpl); ++i) {
        const u16 m = emu_mnemonic_find(s_tpl[i].mn);
        if (m && m < ARRAY_COUNT(s_allowed)) s_allowed[m] = 2;
    }
}

// Safe to run natively and comparable by the harness: a template mnemonic, implemented, no branch, memory operands
// the harness can aim (never a base + index it would leave random), no fs / gs / addr32 / rip-relative operand.
bool runnable(const EmuInsnInfo& info, bool unmutated) {
    if (info.mnemonic >= ARRAY_COUNT(s_allowed) || s_allowed[info.mnemonic] != 2) return false;
    if (!info.handled || info.writes_rip) return false;
    const char* mn = emu_mnemonic_name(info.mnemonic);
    if (info.mem_count && (!_stricmp(mn, "bt") || !_stricmp(mn, "bts") || !_stricmp(mn, "btr") || !_stricmp(mn, "btc")) &&
        !unmutated)
        return false;
    for (u32 i = 0; i < info.mem_count; ++i) {
        const EmuMemOpInfo& m = info.mem[i];
        if (m.seg != EMU_NOSEG || m.addr32 || m.riprel) return false;
        if (m.base == EMU_RSP && m.index != EMU_NOREG) return false;
        if (m.base == EMU_NOREG && m.index == EMU_NOREG) return false;
    }
    return true;
}

struct VfStats {
    u32 forms, failing, skipped, mutated;
};

// One generated form: text (or its prefix-mutated bytes) through the harness. Returns the mismatching iterations.
u32 run_generated(VfRng* g, u32 iterations, VfStats* st) {
    const VfTpl* t = &s_tpl[g->below(ARRAY_COUNT(s_tpl))];
    char text[256], err[192];
    u64 undef;
    bool has_mem, bit_offset;
    gen_text(g, t, text, sizeof(text), &undef, &has_mem, &bit_offset);
    u8 code[32], mut[48];
    const u64 va = 0x10000;
    u32 len = asm_one(ARCH_X64, va, text, code, sizeof(code), err, sizeof(err));
    if (!len) { ++st->skipped; return 0; }          // not encodable (ah with a REX register ...)
    const u16 want = emu_mnemonic_find(t->mn);
    const u8* bytes = code;
    bool mutated = false;
    if (!bit_offset && g->below(4) == 0) {         // (a REX could make the bit offset another, random register)
        len = mutate(g, code, len, mut);
        bytes = mut;
        mutated = true;
    }
    EmuInsnInfo info;
    if (len > 15 || !emu_insn_info(bytes, len, va, &info) || info.len != len || !runnable(info, !mutated)) { ++st->skipped; return 0; }
    u32 flags = ED_OWN_UNDEF | (bit_offset ? ED_SMALL_RCX : 0);
    if (info.mnemonic != want) { flags = 0; undef = 0; }       // a prefix made it another instruction: Zydis' table
    if (t->flags & TF_FLOAT) flags |= ED_FLOAT | ED_MXCSR;
    if ((t->flags & TF_ALIGN) && g->below(4)) flags |= ED_ALIGN16;
    else if (info.mem_count && g->below(3) == 0) flags |= ED_CROSS;
    char run[256];
    if (mutated) {
        u32 n = (u32)snprintf(run, sizeof(run), "db ");
        for (u32 i = 0; i < len; ++i) n += (u32)snprintf(run + n, sizeof(run) - n, "%s0x%02X", i ? ", " : "", bytes[i]);
        ++st->mutated;
    } else {
        snprintf(run, sizeof(run), "%s", text);
    }
    ++st->forms;
    const u32 bad = emu_diff_check(run, iterations, flags, undef, g->next());
    if (bad) {
        ++st->failing;
        char dis[160] = "";
        x86_format(ARCH_X64, bytes, len, va, dis, sizeof(dis), nullptr, nullptr);
        printf("    generated '%s' = %s: %u / %u mismatching\n", run, dis, bad, iterations);
    }
    return bad;
}

}  // namespace

TEST(test_emu_verify_gen, "emu-verify: generated operand / addressing / prefix forms vs host") {
    build_allowed();
    VfRng g = { 0xE11E5EEDull };
    VfStats st = {};
    for (u32 i = 0; i < 1500; ++i) run_generated(&g, 12, &st);
    CHECKF(st.forms > 1000, "only %u generated forms ran (%u skipped)", st.forms, st.skipped);
    if (g_verbose) printf("  %u forms (%u mutated, %u skipped), %u failing\n", st.forms, st.mutated, st.skipped, st.failing);
}

// ---- lsl / lar against the host's GDT ----

namespace {

struct SegProbe {
    u32 lsl, lar;
    bool lsl_ok, lar_ok;
};

SegProbe native_seg(u32 sel) {
    SegProbe p = { 0xDEADBEEF, 0xDEADBEEF, false, false };
    u8 z1, z2;
    __asm__ volatile("lsl %[s], %[v]\n\tsetz %[z]" : [v] "+r"(p.lsl), [z] "=r"(z1) : [s] "r"(sel) : "cc");
    __asm__ volatile("lar %[s], %[v]\n\tsetz %[z]" : [v] "+r"(p.lar), [z] "=r"(z2) : [s] "r"(sel) : "cc");
    p.lsl_ok = z1 != 0;
    p.lar_ok = z2 != 0;
    return p;
}

// ---- emulator-only machines ----

constexpr u64 CODE = 0x10000, DATA = 0x40000, STACK = 0x80000;

// Code at `at` (default CODE) in `code_pages` pages of `prot`, data and stack pages RW. False on assembly errors.
bool vm_setup(Emu* e, const char* text, u8 prot = EMU_PROT_RX, u64 at = CODE, u32 code_pages = 1) {
    if (!emu_init(e, nullptr)) return false;
    u8 buf[4096];
    AsmOpts o;
    o.va = at;
    AsmResult r;
    if (!asm_assemble(&o, text, buf, sizeof(buf), &r)) {
        CHECKF(false, "asm error line %u: %s", r.err_line, r.err);
        emu_free(e);
        return false;
    }
    const u64 page = emu_page_down(at);
    CHECK(emu_mem_map(&e->mem, page, code_pages * EMU_PAGE, EMU_PROT_RWX) == EMU_MEM_OK);
    CHECK(emu_mem_poke(&e->mem, at, buf, r.size) == r.size);
    CHECK(emu_mem_protect(&e->mem, page, code_pages * EMU_PAGE, prot, nullptr) == EMU_MEM_OK);
    CHECK(emu_mem_map(&e->mem, DATA, 0x2000, EMU_PROT_RW) == EMU_MEM_OK);
    CHECK(emu_mem_map(&e->mem, STACK, 0x10000, EMU_PROT_RW) == EMU_MEM_OK);
    e->cpu.rip = at;
    e->cpu.gpr[EMU_RSP] = STACK + 0x10000 - 0x100;
    return true;
}

}  // namespace

TEST(test_emu_verify_seg, "emu-verify: lsl / lar vs the host GDT") {
    // processor number bits of selector 0x53 (limit bits 14.. and lar's limit 19:16) vary on the host
    for (u32 sel = 0; sel < 0x70; ++sel) {
        const SegProbe p = native_seg(sel);
        if (g_verbose && (p.lsl_ok || p.lar_ok))
            printf("  host sel %02X: lsl %s %08X  lar %s %08X  (cpu %lu)\n", sel, p.lsl_ok ? "ok" : "--", p.lsl,
                   p.lar_ok ? "ok" : "--", p.lar, GetCurrentProcessorNumber());
        for (u32 k = 0; k < 2; ++k) {
            Emu e;
            if (!vm_setup(&e, k ? "lar eax, ecx\nsetz bl\nint3" : "lsl eax, ecx\nsetz bl\nint3")) return;
            e.cpu.gpr[EMU_RAX] = 0xDEADBEEF;
            e.cpu.gpr[EMU_RCX] = sel;
            emu_run(&e, nullptr);
            const bool ok = (e.cpu.gpr[EMU_RBX] & 1) != 0;
            const u32 want = k ? p.lar : p.lsl;
            const u32 mask = (sel & ~7u) == 0x50 ? (k ? 0xFFF0FFFFu : 0x3FFFu) : ~0u;
            CHECKF(ok == (k ? p.lar_ok : p.lsl_ok) && ((u32)e.cpu.gpr[EMU_RAX] & mask) == (want & mask),
                   "%s selector 0x%X: emulator %s %08X, host %s %08X", k ? "lar" : "lsl", sel, ok ? "ok" : "--",
                   (u32)e.cpu.gpr[EMU_RAX], (k ? p.lar_ok : p.lsl_ok) ? "ok" : "--", want);
            emu_free(&e);
        }
    }
    // processor 0 of group 0: what ntdll's RtlGetCurrentProcessorNumberEx decodes
    Emu e;
    if (!vm_setup(&e, "mov eax, 0x53\nlsl eax, eax\nmov edx, eax\nand edx, 0x3FF\nshr eax, 14\nint3")) return;
    emu_run(&e, nullptr);
    CHECK(e.cpu.gpr[EMU_RAX] == 0 && e.cpu.gpr[EMU_RDX] == 0);
    emu_free(&e);
}

TEST(test_emu_verify_cet, "emu-verify: CET and monitorx without support") {
    Emu e;
    // rdssp is a NOP without shadow stacks: software tests for a zero result
    if (!vm_setup(&e, "xor eax, eax\nrdsspq rax\nmov ecx, 5\nrdsspd ecx\nint3")) return;
    emu_run(&e, nullptr);
    CHECKF(e.stop.exc.vector == EMU_EXC_BP && e.cpu.gpr[EMU_RAX] == 0 && e.cpu.gpr[EMU_RCX] == 5, "%s", e.stop.msg);
    emu_free(&e);
    const char* const ud[] = { "incsspq rax", "saveprevssp", "rstorssp qword ptr [rax]", "setssbsy", "monitorx", "mwaitx" };
    for (u32 i = 0; i < ARRAY_COUNT(ud); ++i) {
        if (!vm_setup(&e, ud[i])) return;
        emu_run(&e, nullptr);
        CHECKF(e.stop.reason == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_UD && e.cpu.rip == CODE, "%s: %s", ud[i],
               e.stop.msg);
        emu_free(&e);
    }
}

// The legacy mnemonics `--emu-coverage` found in Windows 11 26300's ntdll / kernelbase / ucrtbase / vcruntime140 that
// no group had implemented: they must stay registered (the report itself depends on the host's Windows build).
TEST(test_emu_verify_dll_mnemonics, "emu-verify: mnemonics the system DLLs need are registered") {
    const char* const need[] = { "fld", "fstp", "fprem", "fprem1", "lsl", "rdsspq", "rdsspd", "rstorssp", "saveprevssp",
                                 "monitorx", "mwaitx", "fnstsw", "fnclex", "fldcw", "fnstcw", "fxsave", "fxrstor" };
    for (u32 i = 0; i < ARRAY_COUNT(need); ++i) CHECKF(emu_ops_has(emu_mnemonic_find(need[i])), "%s has no handler", need[i]);
}

// ---- snippets vs the host: self-modifying code, overlapping instructions, x87 ----

namespace {

struct VfSnippet {
    const char* text;
    u32 flags;
};

const VfSnippet s_smc_snippets[] = {
    // patch the immediate of the next instruction (same block)
    { "lea rax, [p1]\nmov byte ptr [rax + 1], dl\np1: mov ecx, 0x11111111", ED_RWX },
    // patch an instruction that already ran, inside a loop
    { "lea rdx, [p2]\nmov byte ptr [rdx + 2], 1\nxor eax, eax\nmov ecx, 4\n"
      "l2: \np2: add eax, 1\nmov byte ptr [rdx + 2], cl\ndec ecx\njnz l2", ED_RWX },
    // replace the next 8 bytes with instructions of other lengths (or restore them), no branch in between
    { "lea rdx, [p3]\nmov rax, 0x90909012345678B8\nmov rcx, 0x90909090C0FFC031\ntest bl, 1\ncmovnz rax, rcx\n"
      "mov qword ptr [rdx], rax\np3: mov eax, 0x12345678\nnop\nnop\nnop", ED_RWX },
    // rep stosb over the next instruction (0 or 2 bytes)
    { "lea rdi, [p4]\nmov word ptr [rdi], 0xC0FF\nmov ecx, ebx\nand ecx, 2\nmov al, 0x90\nrep stosb\np4: inc eax", ED_RWX },
    // a 16-byte SSE store over the next five instructions
    { "jmp s5\nt5n: db 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90\n"
      "t5o: db 0x83, 0xC0, 0x01, 0x83, 0xC0, 0x01, 0x83, 0xC0, 0x01, 0x83, 0xC0, 0x01, 0x83, 0xC0, 0x01, 0x90\n"
      "s5: lea rdx, [p5]\nmovups xmm1, xmmword ptr [t5o]\nmovups xmm2, xmmword ptr [t5n]\ntest bl, 4\njz w5\n"
      "movaps xmm1, xmm2\nw5: movups xmmword ptr [rdx], xmm1\n"
      "p5: db 0x83, 0xC0, 0x01, 0x83, 0xC0, 0x01, 0x83, 0xC0, 0x01, 0x83, 0xC0, 0x01, 0x83, 0xC0, 0x01, 0x90", ED_RWX },
    // xchg / cmpxchg as the writing instruction
    { "lea rdx, [p6]\nmov eax, 0x05\nxchg byte ptr [rdx + 1], al\np6: mov ecx, 0x22222222", ED_RWX },
    { "lea rdx, [p7]\nmov al, byte ptr [rdx + 1]\nmov cl, bl\nlock cmpxchg byte ptr [rdx + 1], cl\np7: mov esi, 0x33333333", ED_RWX },
    // jump into the middle of an instruction (both decodings of the same bytes run, alternately)
    { "mov ecx, 6\nl8: test cl, 1\njz a8\ndb 0xEB, 0x01\na8: db 0xB8, 0x31, 0xC0, 0x90, 0x90\nadd edx, eax\ndec ecx\njnz l8", 0 },
    // jmp -1: the jump's own displacement byte starts the next instruction (FF C0 = inc eax)
    { "mov ecx, 3\nl9: db 0xEB, 0xFF, 0xC0\ndec ecx\njnz l9", 0 },
    // skip a 66 prefix: add ax, imm16 becomes add eax, imm32 over the following nops
    { "test bl, 1\njz f10\ndb 0xEB, 0x01\nf10: db 0x66, 0x05, 0x34, 0x12, 0x90, 0x90", 0 },
};

// x87 (the stack is balanced at the end: the native side runs on the host's own x87 state). Each starts with fninit
// under the side's own control word: the condition codes are not cleared by fnclex and many instructions leave them
// undefined (unchanged), so both sides need the same starting status word.
#define X87_START "fnstcw word ptr [r15 + 0x18]\nfninit\nfldcw word ptr [r15 + 0x18]\n"
const VfSnippet s_x87_snippets[] = {
    // ucrtbase fmod / remainder
    { X87_START "fld qword ptr [rbx + 8]\nfld qword ptr [rbx]\nl1: fprem\nfnstsw ax\ntest ah, 4\njnz l1\n"
      "fstp qword ptr [rsi]\nfstp qword ptr [rsi + 8]\nfnstsw ax", 0 },
    { X87_START "fld qword ptr [rbx + 8]\nfld qword ptr [rbx]\nl2: fprem1\nfnstsw ax\ntest ah, 4\njnz l2\n"
      "fstp qword ptr [rsi]\nfstp qword ptr [rsi + 8]\nfnstsw ax", 0 },
    { X87_START "fld tbyte ptr [rbx + 16]\nfld tbyte ptr [rbx]\nl3: fprem\nfnstsw ax\ntest ah, 4\njnz l3\n"
      "fstp tbyte ptr [rsi]\nfstp tbyte ptr [rsi + 16]\nfnstsw ax", 0 },
    // conversions under a random precision / rounding control (exceptions masked)
    { X87_START "fnstcw word ptr [r15 + 0x10]\nmov ax, word ptr [rbx + 40]\nand ax, 0x0F00\nor ax, 0x7F\nmov word ptr [r15 + 0x12], ax\n"
      "fldcw word ptr [r15 + 0x12]\nfnclex\nfld qword ptr [rbx]\nfst dword ptr [rsi]\nfist dword ptr [rsi + 4]\n"
      "fnstsw word ptr [rsi + 60]\nfld dword ptr [rbx + 8]\nfxch st1\nfistp qword ptr [rsi + 8]\nfisttp word ptr [rsi + 16]\n"
      "fild word ptr [rbx + 24]\nfild dword ptr [rbx + 28]\nfild qword ptr [rbx + 32]\nfchs\nfstp tbyte ptr [rsi + 32]\n"
      "fabs\nfstp qword ptr [rsi + 48]\nfist word ptr [rsi + 18]\nfstp st0\nfnstsw ax\nfldcw word ptr [r15 + 0x10]", 0 },
    // small integers that fit (fist / fisttp results rather than the indefinite value)
    { X87_START "mov eax, dword ptr [rbx]\nand eax, 0xFFFFF\nmov dword ptr [rsi + 40], eax\nfild dword ptr [rsi + 40]\n"
      "fld1\nfld st1\nfstp qword ptr [rsi]\nfstp dword ptr [rsi + 8]\nfistp word ptr [rsi + 12]\nfnstsw ax", 0 },
    // constants and register moves, rounding control random
    { X87_START "fnstcw word ptr [r15 + 0x10]\nmov ax, word ptr [rbx]\nand ax, 0x0F00\nor ax, 0x7F\nmov word ptr [r15 + 0x12], ax\n"
      "fldcw word ptr [r15 + 0x12]\nfnclex\nfld1\nfldpi\nfldl2e\nfldl2t\nfldlg2\nfldln2\nfldz\nfld st4\nfxch st3\n"
      "fstp tbyte ptr [rsi]\nfstp tbyte ptr [rsi + 10]\nfstp tbyte ptr [rsi + 20]\nfst qword ptr [rsi + 30]\nfstp st2\n"
      "fstp tbyte ptr [rsi + 40]\nfstp tbyte ptr [rsi + 50]\nfstp tbyte ptr [rsi + 60]\nfstp tbyte ptr [rsi + 70]\n"
      "fnstsw ax\nfldcw word ptr [r15 + 0x10]", 0 },
    // stack underflow and overflow (masked: the indefinite value), TOP restored with fdecstp / fincstp
    { X87_START "fstp qword ptr [rsi]\nfnstsw word ptr [rsi + 8]\nfdecstp\nfnclex\nfld1\nfld1\nfld1\nfld1\nfld1\nfld1\nfld1\n"
      "fld1\nfld qword ptr [rbx]\nfnstsw word ptr [rsi + 10]\nfstp qword ptr [rsi + 16]\nfstp st0\nfstp st0\nfstp st0\n"
      "fstp st0\nfstp st0\nfstp st0\nfstp st0\nfincstp\nfnstsw ax", 0 },
    { X87_START "fld qword ptr [rbx]\nffree st0\nfld st0\nfnstsw word ptr [rsi]\nfstp qword ptr [rsi + 8]\nfincstp\nfnstsw ax", 0 },
};

u32 run_snippets(const VfSnippet* s, u32 n, u32 iters) {
    u32 bad = 0;
    for (u32 i = 0; i < n; ++i) {
        if (g_verbose) {
            printf("  snippet %u\n", i);
            fflush(stdout);
        }
        const u32 fails = emu_diff_snippet(s[i].text, iters, s[i].flags);
        if (fails) {
            ++bad;
            printf("  snippet %u: %u / %u mismatching\n", i, fails, iters);
        }
    }
    return bad;
}

}  // namespace

TEST(test_emu_verify_smc, "emu-verify: self-modifying and overlapping code vs host") {
    run_snippets(s_smc_snippets, ARRAY_COUNT(s_smc_snippets), 64);
}

TEST(test_emu_verify_x87, "emu-verify: x87 loads / stores / fprem vs host") {
    run_snippets(s_x87_snippets, ARRAY_COUNT(s_x87_snippets), 200);
}

// ---- fetch faults, protection changes, canonical addresses ----

namespace {

struct NativeFault {
    u32 code;
    u64 info0, info1, at;   // at: ExceptionAddress
};
NativeFault g_nf;

int nf_filter(EXCEPTION_POINTERS* ep) {
    g_nf.code = ep->ExceptionRecord->ExceptionCode;
    g_nf.info0 = ep->ExceptionRecord->NumberParameters > 0 ? ep->ExceptionRecord->ExceptionInformation[0] : 0;
    g_nf.info1 = ep->ExceptionRecord->NumberParameters > 1 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
    g_nf.at = (u64)ep->ExceptionRecord->ExceptionAddress;
    return EXCEPTION_EXECUTE_HANDLER;
}

// The faulting instructions sit in their own noinline functions: clang's SEH catches faults inside calls made in a
// __try block (no asynchronous exceptions within the block's own code).
__declspec(noinline) void read_at(u64 va) {
    u64 v;
    __asm__ volatile("movq (%1), %0" : "=r"(v) : "r"(va) : "memory");
}

// A call rather than a jmp: when the fault is at the target, [rsp] is a return address into this function, so the
// unwinder (which treats the faulting rip as a leaf) finds a frame with unwind data in every build mode.
volatile u64 g_jmp_at;
__declspec(noinline) void jump_to(u64 target) {
    __asm__ volatile("leaq 0f(%%rip), %%rax\n\tmovq %%rax, %0\n0:\n\tcall *%1" : "=m"(g_jmp_at) : "r"(target)
                     : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory");
}

__declspec(noinline) NativeFault native_read(u64 va) {
    g_nf = {};
    __try {
        read_at(va);
    } __except (nf_filter(GetExceptionInformation())) {
    }
    return g_nf;
}

// call to `target`; `*jmp_at` gets the call's own address.
__declspec(noinline) NativeFault native_jump(u64 target, u64* jmp_at) {
    g_nf = {};
    __try {
        jump_to(target);
    } __except (nf_filter(GetExceptionInformation())) {
    }
    *jmp_at = g_jmp_at;
    return g_nf;
}

}  // namespace

// What the host reports for the upper canonical half (kernel space: #PF, Windows gives the address) and for
// non-canonical addresses (#GP, Windows gives -1), as data accesses and as jump targets (a non-canonical target
// faults on the jump itself, rip unchanged; a kernel-half target faults on the fetch there).
TEST(test_emu_verify_canonical, "emu-verify: kernel-half and non-canonical addresses vs host") {
    const u64 kernel = 0xFFFF800000001000ull, noncanon = 0x0000800000001000ull, noncanon2 = 0x8000000000001000ull;
    const u64 addrs[3] = { kernel, noncanon, noncanon2 };
    for (u32 i = 0; i < 3; ++i) {
        const NativeFault n = native_read(addrs[i]);
        Emu e;
        if (!vm_setup(&e, "mov rax, qword ptr [rcx]\nint3")) return;
        e.cpu.gpr[EMU_RCX] = addrs[i];
        emu_run(&e, nullptr);
        const EmuException& x = e.stop.exc;
        // the Windows view of the emulator's exception (emu/win/except.cpp maps #GP from a non-canonical access to -1)
        const u64 info1 = x.vector == EMU_EXC_GP ? ~0ull : x.va;
        if (g_verbose)
            printf("  read %016llX: host code %X info %llX %llX; emulator vector %u va %llX\n", (unsigned long long)addrs[i],
                   n.code, (unsigned long long)n.info0, (unsigned long long)n.info1, x.vector, (unsigned long long)x.va);
        CHECKF(n.code == EXCEPTION_ACCESS_VIOLATION && x.vector == (n.info1 == ~0ull ? EMU_EXC_GP : EMU_EXC_PF) &&
                   info1 == n.info1 && e.cpu.rip == CODE,
               "read of %llX: host info1 %llX, emulator vector %u va %llX", (unsigned long long)addrs[i],
               (unsigned long long)n.info1, x.vector, (unsigned long long)x.va);
        emu_free(&e);

        u64 jmp_at = 0;
        const NativeFault j = native_jump(addrs[i], &jmp_at);
        if (!vm_setup(&e, "call rcx")) return;
        e.cpu.gpr[EMU_RCX] = addrs[i];
        emu_run(&e, nullptr);
        const bool host_at_jmp = j.at == jmp_at;
        if (g_verbose)
            printf("  call %016llX: host code %X at %s info %llX %llX; emulator vector %u rip %llX va %llX\n",
                   (unsigned long long)addrs[i], j.code, host_at_jmp ? "the call" : "the target", (unsigned long long)j.info0,
                   (unsigned long long)j.info1, x.vector, (unsigned long long)e.cpu.rip, (unsigned long long)x.va);
        const u64 einfo1 = x.vector == EMU_EXC_GP ? ~0ull : x.va;
        CHECKF(j.code == EXCEPTION_ACCESS_VIOLATION && (e.cpu.rip == CODE) == host_at_jmp && einfo1 == j.info1,
               "call to %llX: host fault at %s info1 %llX; emulator vector %u rip %llX va %llX", (unsigned long long)addrs[i],
               host_at_jmp ? "the call" : "the target", (unsigned long long)j.info1, x.vector, (unsigned long long)e.cpu.rip,
               (unsigned long long)x.va);
        emu_free(&e);
    }
    // call / ret to a non-canonical target: a fault, so rsp keeps its value
    const char* const branches[] = { "call rcx", "push rcx\nret" };
    for (u32 i = 0; i < ARRAY_COUNT(branches); ++i) {
        Emu e;
        if (!vm_setup(&e, branches[i])) return;
        e.cpu.gpr[EMU_RCX] = noncanon2;
        const u64 sp = e.cpu.gpr[EMU_RSP];
        emu_run(&e, nullptr);
        const u64 want_sp = i == 1 ? sp - 8 : sp;
        CHECKF(e.stop.exc.vector == EMU_EXC_GP && e.cpu.gpr[EMU_RSP] == want_sp && e.stop.exc.rip == e.cpu.rip &&
                   e.cpu.rip != noncanon2,
               "%s: %s (rsp %llX rcx %llX)", branches[i], e.stop.msg, (unsigned long long)e.cpu.gpr[EMU_RSP],
               (unsigned long long)e.cpu.gpr[EMU_RCX]);
        emu_free(&e);
    }
}

TEST(test_emu_verify_fetch, "emu-verify: instruction fetch across pages") {
    Emu e;
    // mov eax, imm32 starting 2 bytes before the end of the only code page: #PF on the execute access of the next
    // page, rip at the instruction, the nops before it retired
    {
        char text[256];
        snprintf(text, sizeof(text), "nop\nnop\nnop\nnop\nnop\nnop\nnop\nnop\nnop\nnop\nnop\nnop\nnop\nnop\nmov eax, 0x12345678");
        if (!vm_setup(&e, text, EMU_PROT_RX, CODE + 0xFF0, 2)) return;
        CHECK(emu_mem_protect(&e.mem, CODE + 0x1000, 0x1000, EMU_PROT_RW, nullptr) == EMU_MEM_OK);
        // the next page readable but not executable: a protection fault (P | U | I/D)
        emu_run(&e, nullptr);
        CHECKF(e.stop.reason == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_PF && e.stop.exc.access == EMU_ACC_EXEC &&
                   e.stop.exc.va == CODE + 0x1000 && e.cpu.rip == CODE + 0xFFE && e.icount == 14,
               "%s (rip %llX, icount %llu)", e.stop.msg, (unsigned long long)e.cpu.rip, (unsigned long long)e.icount);
        CHECKF(e.stop.exc.vector == EMU_EXC_PF && e.stop.exc.va == CODE + 0x1000 && e.stop.exc.fault_kind == EMU_FAULT_PROT &&
                   e.stop.exc.code == (1u | 4u | 16u) && e.cpu.rip == CODE + 0xFFE,
               "%s", e.stop.msg);
        // made executable: the instruction completes and runs into the zeros after it (add [rax], al)
        CHECK(emu_mem_protect(&e.mem, CODE + 0x1000, 0x1000, EMU_PROT_RX, nullptr) == EMU_MEM_OK);
        EmuRunOpts o = {};
        o.max_insns = 1;
        emu_run(&e, &o);
        CHECK(e.cpu.gpr[EMU_RAX] == 0x12345678 && e.cpu.rip == CODE + 0x1003);
        // the second page gone: an unmapped fault at its first byte
        CHECK(emu_mem_decommit(&e.mem, CODE + 0x1000, 0x1000) == EMU_MEM_OK);
        e.cpu.rip = CODE + 0xFF0;
        emu_run(&e, nullptr);
        CHECK(e.stop.exc.vector == EMU_EXC_PF && e.stop.exc.va == CODE + 0x1000 && e.stop.exc.fault_kind == EMU_FAULT_UNMAPPED &&
              e.cpu.rip == CODE + 0xFFE);
        emu_free(&e);
    }
    // an instruction ending exactly at the page end: the fault comes from the next fetch, at the next page
    if (!vm_setup(&e, "nop\nnop", EMU_PROT_RX, CODE + 0xFFE)) return;
    emu_run(&e, nullptr);
    CHECK(e.stop.exc.vector == EMU_EXC_PF && e.stop.exc.va == CODE + 0x1000 && e.cpu.rip == CODE + 0x1000 && e.icount == 2);
    emu_free(&e);

    // a cached block that crosses into a second page: writing the second page drops it
    if (!vm_setup(&e, "mov ecx, 0x11111111\nint3", EMU_PROT_RWX, CODE + 0xFFD, 2)) return;
    emu_run(&e, nullptr);
    CHECK(e.cpu.gpr[EMU_RCX] == 0x11111111);
    const u8 patch = 0x22;
    CHECK(emu_mem_poke(&e.mem, CODE + 0x1001, &patch, 1) == 1);         // the immediate's last byte, second page
    e.cpu.rip = CODE + 0xFFD;
    emu_run(&e, nullptr);
    CHECKF(e.cpu.gpr[EMU_RCX] == 0x22111111, "rcx %llX", (unsigned long long)e.cpu.gpr[EMU_RCX]);
    // removing execute permission from a page with cached blocks: the next run faults instead of using them
    CHECK(emu_mem_protect(&e.mem, CODE, 0x1000, EMU_PROT_RW, nullptr) == EMU_MEM_OK);
    e.cpu.rip = CODE + 0xFFD;
    emu_run(&e, nullptr);
    CHECK(e.stop.exc.vector == EMU_EXC_PF && e.stop.exc.access == EMU_ACC_EXEC && e.stop.exc.va == CODE + 0xFFD);
    emu_free(&e);

    // a guest store into the second page of the block that is running (the immediate of the next instruction)
    if (!vm_setup(&e, "mov byte ptr [rip + 3], 0x44\nmov ecx, 0x11111111\nint3", EMU_PROT_RWX, CODE + 0xFF6, 2)) return;
    emu_run(&e, nullptr);
    CHECKF(e.cpu.gpr[EMU_RCX] == 0x11441111, "rcx %llX", (unsigned long long)e.cpu.gpr[EMU_RCX]);  // byte at 0x1000
    emu_free(&e);
}

// ---- system DLL mnemonic coverage ----

namespace {

struct CovRow {
    u32 total;              // instructions with this mnemonic (all DLLs)
    u32 missing;            // of those, operand forms without a handler
    u32 dlls;               // bit per DLL where a form is missing (VEX rows: where it occurs)
};

const char* const COV_DLLS[] = { "ntdll.dll", "kernelbase.dll", "kernel32.dll", "ucrtbase.dll", "vcruntime140.dll",
                                 "msvcrt.dll", "user32.dll", "advapi32.dll" };

struct CovDll {
    u32 insns, vex, missing;
};

// Counts every analysed instruction of `path` (re-decoded: the emulator's operand-form lookup decides).
bool cov_dll(const char* path, u32 bit, CovRow* rows, CovRow* vex_rows, u32 row_cap, CovDll* out) {
    memset(out, 0, sizeof(*out));
    wchar_t wpath[1024];
    wide_from_utf8(wpath, 1024, path);
    LoadOptions lo = {};
    lo.no_debug_info = true;
    lo.no_pdb = true;
    Program p = {};
    char err[256];
    if (!program_open(&p, wpath, err, sizeof(err), &lo)) return false;
    Analysis a = {};
    if (p.img.arch != ARCH_X64 || !analysis_run(&p, &a, nullptr)) {
        program_close(&p);
        return false;
    }
    const Image* img = &p.img;
    for (u32 i = 0; i < a.insn_count; ++i) {
        const Insn& in = a.insns[i];
        if (in.rva >= img->mem_size) continue;
        const u32 avail = img->mem_size - in.rva < 15 ? img->mem_size - in.rva : 15;
        EmuInsnInfo info;
        if (!emu_insn_info(img->mem + in.rva, avail, img->base + in.rva, &info) || info.mnemonic >= row_cap) continue;
        ++out->insns;
        if (info.vex) {
            ++out->vex;
            ++vex_rows[info.mnemonic].total;
            vex_rows[info.mnemonic].dlls |= bit;
            if (!info.handled) ++vex_rows[info.mnemonic].missing;
            continue;
        }
        CovRow& r = rows[info.mnemonic];
        ++r.total;
        if (!info.handled) {
            ++r.missing;
            r.dlls |= bit;
            ++out->missing;
            if (g_verbose) {
                char text[160], fn[128];
                x86_format(ARCH_X64, img->mem + in.rva, avail, img->base + in.rva, text, sizeof(text), nullptr, nullptr);
                const u32 f = an_func_containing(&a, in.rva);
                printf("    %s+0x%X  %-40s in %s\n", strrchr(path, '\\') ? strrchr(path, '\\') + 1 : path, in.rva, text,
                       f == NONE ? "?" : an_func_name(&a, f, fn, sizeof(fn)));
            }
        }
    }
    analysis_free(&a);
    program_close(&p);
    return true;
}

void cov_print(const CovRow* rows, u32 n_rows, bool missing_only) {
    static u32 order[2048];
    u32 n = 0;
    for (u32 m = 0; m < n_rows && n < ARRAY_COUNT(order); ++m)
        if (missing_only ? rows[m].missing : rows[m].total) order[n++] = m;
    for (u32 i = 1; i < n; ++i)         // most used first
        for (u32 j = i; j > 0 && rows[order[j]].total > rows[order[j - 1]].total; --j) {
            const u32 t = order[j];
            order[j] = order[j - 1];
            order[j - 1] = t;
        }
    for (u32 i = 0; i < n; ++i) {
        const CovRow& r = rows[order[i]];
        printf("  %-14s %7u / %-7u", emu_mnemonic_name((u16)order[i]), r.missing, r.total);
        for (u32 k = 0; k < ARRAY_COUNT(COV_DLLS); ++k)
            if (r.dlls & (1u << k)) printf(" %s", COV_DLLS[k]);
        printf("\n");
    }
}

}  // namespace

u32 run_emu_coverage(const char* dll_dir) {
    char dir[512];
    if (dll_dir) snprintf(dir, sizeof(dir), "%s", dll_dir);
    else GetSystemDirectoryA(dir, sizeof(dir));
    static CovRow rows[2048], vex_rows[2048];
    memset(rows, 0, sizeof(rows));
    memset(vex_rows, 0, sizeof(vex_rows));
    printf("emu-coverage: %s (instructions of the analysed code, re-decoded)\n", dir);
    for (u32 i = 0; i < ARRAY_COUNT(COV_DLLS); ++i) {
        char path[768];
        snprintf(path, sizeof(path), "%s\\%s", dir, COV_DLLS[i]);
        CovDll d;
        if (!cov_dll(path, 1u << i, rows, vex_rows, ARRAY_COUNT(rows), &d)) {
            printf("  %-18s (not loaded)\n", COV_DLLS[i]);
            continue;
        }
        const u32 legacy = d.insns - d.vex;
        printf("  %-18s %8u instructions, %6u VEX / EVEX, %6u of %u legacy without a handler (%.3f%%)\n", COV_DLLS[i],
               d.insns, d.vex, d.missing, legacy, legacy ? 100.0 * d.missing / legacy : 0.0);
    }
    u32 n = 0;
    for (u32 m = 0; m < 2048; ++m) n += rows[m].missing != 0;
    printf("legacy mnemonics with unimplemented forms (%u): missing / total, DLLs missing them\n", n);
    cov_print(rows, 2048, true);
    u32 vn = 0, vtotal = 0;
    for (u32 m = 0; m < 2048; ++m)
        if (vex_rows[m].total) { ++vn; vtotal += vex_rows[m].total; }
    printf("VEX / EVEX: %u mnemonics, %u instructions (not in the CPUID model: reached only behind feature checks)\n",
           vn, vtotal);
    if (g_verbose) cov_print(vex_rows, 2048, false);
    return n;
}

// ---- interpreter speed on compiled code (function mode) ----

namespace {

struct SpeedRow {
    const char* fn;
    u32 argc;
    u64 args[3];            // args[0] = 0: a buffer of args[1] bytes
};

// Calls fn of the fixture `exe` `reps` times and prints M instructions/s. Returns the rate (0 on failure).
f64 speed_run(const char* exe, const SpeedRow* row, u32 reps, u64 want) {
    char path[512], map_path[512], err[256] = "";
    fixture_path(exe, path, sizeof(path));
    snprintf(map_path, sizeof(map_path), "%s", path);
    char* dot = strrchr(map_path, '.');
    if (dot) snprintf(dot, 5, ".map");
    MapFile mf = {};
    if (!map_load(&mf, map_path)) {
        CHECKF(false, "%s: no map", map_path);
        return 0;
    }
    const Rva rva = map_find(&mf, row->fn);
    map_free(&mf);
    wchar_t wpath[1024];
    wide_from_utf8(wpath, 1024, path);
    LoadOptions lo = {};
    lo.no_debug_info = true;
    Program p = {};
    if (rva == RVA_NONE || !program_open(&p, wpath, err, sizeof(err), &lo)) {
        CHECKF(false, "%s %s: %s", exe, row->fn, err);
        return 0;
    }
    Emu e;
    EmuConfig cfg = {};
    cfg.max_insns = 2000000000ull;
    cfg.time_ms = 60000;
    f64 rate = 0;
    EmuFunc f;
    if (emu_init(&e, &cfg) && emu_func_init(&f, &e, &p.img, 0, err, sizeof(err))) {
        EmuCallArgs a = {};
        a.argc = row->argc;
        memcpy(a.args, row->args, sizeof(row->args));
        if (!row->args[0]) {
            a.args[0] = emu_func_alloc(&f, row->args[1], EMU_PROT_RW);
            for (u64 i = 0; i < row->args[1]; i += 8) {
                const u64 v = i * 0x9E3779B97F4A7C15ull;
                emu_mem_poke(&e.mem, a.args[0] + i, &v, 8);
            }
        }
        LARGE_INTEGER fq, t0, t1;
        QueryPerformanceFrequency(&fq);
        u64 insns = 0;
        EmuCallResult r = {};
        QueryPerformanceCounter(&t0);
        for (u32 i = 0; i < reps; ++i) {
            emu_func_call(&f, f.base + rva, &a, &r);
            insns += r.insns;
            if (r.stop != EMU_STOP_RETURNED) break;
        }
        QueryPerformanceCounter(&t1);
        CHECKF(r.stop == EMU_STOP_RETURNED && (want == ~0ull || (u32)r.ret == (u32)want), "%s %s: stop %s ret %llX (%s)", exe,
               row->fn, emu_stop_name(r.stop), (unsigned long long)r.ret, e.stop.msg);
        const f64 s = (f64)(t1.QuadPart - t0.QuadPart) / (f64)fq.QuadPart;
        rate = (f64)insns / s / 1e6;
        printf("  %-20s %-10s %10llu instructions in %5.0f ms: %5.0f M instructions/s\n", exe, row->fn,
               (unsigned long long)insns, s * 1000, rate);
        emu_func_free(&f);
    } else {
        CHECKF(false, "emu_func_init: %s", err);
    }
    emu_free(&e);
    program_close(&p);
    return rate;
}

}  // namespace

TEST(test_emu_verify_speed, "emu-verify: interpreter speed on compiled code") {
    const SpeedRow crc = { "crc32_buf", 2, { 0, 256 * 1024, 0 } };
    const SpeedRow fib = { "fib", 1, { 24, 0, 0 } };
    const SpeedRow xr = { "xor_buf", 3, { 0, 1024 * 1024, 0x5A } };
    speed_run("emu_func_x64_o2.exe", &crc, 4, ~0ull);
    speed_run("emu_func_x64_od.exe", &crc, 2, ~0ull);
    speed_run("emu_func_x64_o2.exe", &fib, 4, 46368);
    speed_run("emu_func_x64_od.exe", &fib, 2, 46368);
    speed_run("emu_func_x64_o2.exe", &xr, 4, ~0ull);
}

// ---- fixed-form handlers vs the generic ones ----

namespace {

// Registers random programs may use: rbx (data base) and rsi (index 0..15) stay fixed, rsp is the stack.
const u8 FREE_REGS[] = { EMU_RAX, EMU_RCX, EMU_RDX, EMU_RBP, EMU_RDI, EMU_R8, EMU_R9, EMU_R10, EMU_R11, EMU_R12,
                         EMU_R13, EMU_R14, EMU_R15 };

const char* free_reg(VfRng* g, u32 size) {
    const u8 r = FREE_REGS[g->below(ARRAY_COUNT(FREE_REGS))];
    return size == 8 ? R64[r] : size == 4 ? R32[r] : size == 2 ? R16[r] : R8[r];
}

void prog_mem(VfRng* g, u32 size, char* out, u32 cap) {
    switch (g->below(4)) {
        case 0: snprintf(out, cap, "%s[rbx + 0x%X]", ptr_name(size), g->below(0x700)); break;
        case 1: snprintf(out, cap, "%s[rbx + rsi*%u + 0x%X]", ptr_name(size), 1u << g->below(4), g->below(0x600)); break;
        case 2: snprintf(out, cap, "%s[rip - 0x%X]", ptr_name(size), 16 + g->below(64)); break;    // code bytes (read)
        default: snprintf(out, cap, "%s[rbx - 0x%X]", ptr_name(size), 8 + g->below(0x700)); break;
    }
}

// One random instruction of the forms ops_fast.cpp specializes (and their 8 / 16-bit neighbours, which stay generic).
void prog_insn(VfRng* g, u32 idx, char* out, u32 cap) {
    static const char* const alu[] = { "add", "sub", "and", "or", "xor", "cmp", "test" };
    static const char* const sh[] = { "shl", "shr", "sar" };
    static const char* const jcc[] = { "jo", "jno", "jb", "jnb", "jz", "jnz", "jbe", "jnbe", "js", "jns", "jp", "jnp",
                                       "jl", "jnl", "jle", "jnle" };
    const u32 size = g->below(8) == 0 ? (g->below(2) ? 1 : 2) : g->below(2) ? 4 : 8;
    char m[96], i[32];
    rnd_imm(g, size, i, sizeof(i));
    switch (g->below(11)) {
        case 0: snprintf(out, cap, "mov %s, %s", free_reg(g, size), free_reg(g, size)); return;
        case 1: snprintf(out, cap, "mov %s, %s", free_reg(g, size), i); return;
        case 2:
            prog_mem(g, size, m, sizeof(m));
            if (g->below(2) || strstr(m, "rip")) snprintf(out, cap, "mov %s, %s", free_reg(g, size), m);
            else snprintf(out, cap, "mov %s, %s", m, g->below(2) ? free_reg(g, size) : i);
            return;
        case 3: {
            const char* op = alu[g->below(ARRAY_COUNT(alu))];
            prog_mem(g, size, m, sizeof(m));
            const u32 k = g->below(5);
            if (k == 0) snprintf(out, cap, "%s %s, %s", op, free_reg(g, size), free_reg(g, size));
            else if (k == 1) snprintf(out, cap, "%s %s, %s", op, free_reg(g, size), i);
            else if (k == 2 && strcmp(op, "test")) snprintf(out, cap, "%s %s, %s", op, free_reg(g, size), m);
            else if (strstr(m, "rip")) snprintf(out, cap, "%s %s, %s", op, free_reg(g, size), i);
            else snprintf(out, cap, "%s %s, %s", op, m, k == 3 ? free_reg(g, size) : i);
            return;
        }
        case 4: snprintf(out, cap, "%s %s", g->below(2) ? "inc" : "dec", free_reg(g, size)); return;
        case 5: snprintf(out, cap, "%s %s, %u", sh[g->below(3)], free_reg(g, size), g->below(4) ? g->below(70) : 1); return;
        case 6:
            prog_mem(g, 0, m, sizeof(m));
            snprintf(out, cap, "lea %s, %s", free_reg(g, size == 1 ? 8 : size), m);
            return;
        case 7:
            prog_mem(g, g->below(2) ? 1 : 2, m, sizeof(m));
            if (g->below(2)) snprintf(out, cap, "movzx %s, %s", free_reg(g, g->below(2) ? 4 : 8), m);
            else snprintf(out, cap, "movzx %s, %s", free_reg(g, g->below(2) ? 4 : 8), free_reg(g, g->below(2) ? 1 : 2));
            return;
        case 8: {
            const char* r = free_reg(g, 8);
            snprintf(out, cap, "push %s\npop %s", r, g->below(2) ? r : free_reg(g, 8));
            return;
        }
        case 9: snprintf(out, cap, "%s s%u", jcc[g->below(16)], idx); return;       // skips the next instruction
        default: snprintf(out, cap, "%s %s, %s", alu[g->below(5)], free_reg(g, size), free_reg(g, size)); return;
    }
}

struct ProgState {
    EmuCpu cpu;
    u8 data[0x2000];
    u8 stop;
    u8 vector;
    u64 icount;
};

void prog_run(const char* text, const EmuCpu* start, bool fast, ProgState* out) {
    Emu e;
    memset(out, 0, sizeof(*out));
    if (!vm_setup(&e, text)) return;
    e.no_fast_paths = !fast;
    e.cpu = *start;
    e.cpu.rip = CODE;
    u8 init[0x2000];
    for (u32 i = 0; i < sizeof(init); ++i) init[i] = (u8)(i * 37 + 11);
    emu_mem_poke(&e.mem, DATA, init, sizeof(init));
    EmuRunOpts o = {};
    o.max_insns = 100000;
    out->stop = emu_run(&e, &o);
    out->vector = e.stop.exc.vector;
    out->cpu = e.cpu;
    out->icount = e.icount;
    emu_mem_peek(&e.mem, DATA, out->data, sizeof(out->data));
    emu_free(&e);
}

}  // namespace

TEST(test_emu_verify_fastpath, "emu-verify: fixed-form handlers vs generic handlers (random programs)") {
    VfRng g = { 0xFA57FA57ull };
    u32 bad = 0;
    static char text[32768];
    static ProgState a, b;
    for (u32 p = 0; p < 150; ++p) {
        u32 len = 0;
        for (u32 k = 0; k < 80; ++k) len += (u32)snprintf(text + len, sizeof(text) - len, "nop\n");     // [rip - x] stays in code
        const u32 n = 60 + g.below(60);
        for (u32 k = 0; k < n; ++k) {
            char one[160];
            prog_insn(&g, k, one, sizeof(one));
            len += (u32)snprintf(text + len, sizeof(text) - len, "%s\nnop\ns%u:\n", one, k);
        }
        snprintf(text + len, sizeof(text) - len, "int3\n");
        EmuCpu start;
        emu_cpu_reset(&start);
        for (u32 r = 0; r < 16; ++r) start.gpr[r] = g.below(3) ? g.next() : (u64)(i64)((i32)g.below(512) - 256);
        start.gpr[EMU_RBX] = DATA + 0x800;
        start.gpr[EMU_RSI] = g.below(16);
        start.gpr[EMU_RSP] = STACK + 0x8000;
        start.rflags = EMU_FLAGS_INIT | (g.next() & EMU_STATUS_FLAGS);
        prog_run(text, &start, true, &a);
        prog_run(text, &start, false, &b);
        const bool same = a.stop == b.stop && a.vector == b.vector && a.icount == b.icount &&
                          !memcmp(a.cpu.gpr, b.cpu.gpr, sizeof(a.cpu.gpr)) && a.cpu.rip == b.cpu.rip &&
                          (a.cpu.rflags & EMU_STATUS_FLAGS) == (b.cpu.rflags & EMU_STATUS_FLAGS) &&
                          !memcmp(a.data, b.data, sizeof(a.data));
        if (!same && bad++ < 3)
            CHECKF(false, "program %u: fast %s at %llX (icount %llu) vs generic %s at %llX (icount %llu)", p,
                   emu_stop_name(a.stop), (unsigned long long)a.cpu.rip, (unsigned long long)a.icount,
                   emu_stop_name(b.stop), (unsigned long long)b.cpu.rip, (unsigned long long)b.icount);
        CHECKF(a.stop == EMU_STOP_EXCEPTION && a.vector == EMU_EXC_BP, "program %u stopped: %s", p, emu_stop_name(a.stop));
    }
}

// ---- long mode (peregrine-tests --emu-fuzz N [seed]) ----

u32 run_emu_fuzz(u32 forms, u64 seed) {
    build_allowed();
    VfRng g = { seed ? seed : 1 };
    VfStats st = {};
    for (u32 i = 0; i < forms; ++i) run_generated(&g, 48, &st);
    printf("emu-fuzz: %u generated forms (%u with mutated prefixes, %u skipped) x 48 states, %u failing (seed %llu)\n",
           st.forms, st.mutated, st.skipped, st.failing, (unsigned long long)seed);
    const u32 iters = forms / 10 > 64 ? forms / 10 : 64;
    const u32 smc = run_snippets(s_smc_snippets, ARRAY_COUNT(s_smc_snippets), iters);
    const u32 x87 = run_snippets(s_x87_snippets, ARRAY_COUNT(s_x87_snippets), iters);
    printf("emu-fuzz: %u self-modifying / overlapping and %u x87 snippets x %u states, %u failing\n",
           (u32)ARRAY_COUNT(s_smc_snippets), (u32)ARRAY_COUNT(s_x87_snippets), iters, smc + x87);
    return st.failing + smc + x87;
}
