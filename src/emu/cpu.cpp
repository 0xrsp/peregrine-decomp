// CPU state reset and the register table (cpu.h).
#include "emu/cpu.h"
#include <stddef.h>
#include <string.h>

namespace {

#define GPR(n, i) { n, (u16)(offsetof(EmuCpu, gpr) + (i) * 8), 8, EMU_REGK_GPR }
#define XMM(n, i) { n, (u16)(offsetof(EmuCpu, xmm) + (i) * 16), 16, EMU_REGK_VEC }
#define XMMH(n, i) { n, (u16)(offsetof(EmuCpu, hi16) + (i) * 64), 16, EMU_REGK_VEC }
#define KREG(n, i) { n, (u16)(offsetof(EmuCpu, k) + (i) * 8), 8, EMU_REGK_MASK }
#define SEG(n, i) { n, (u16)(offsetof(EmuCpu, seg) + (i) * 2), 2, EMU_REGK_SEG }

const EmuRegDesc s_regs[] = {
    GPR("rax", 0), GPR("rcx", 1), GPR("rdx", 2), GPR("rbx", 3), GPR("rsp", 4), GPR("rbp", 5), GPR("rsi", 6), GPR("rdi", 7),
    GPR("r8", 8), GPR("r9", 9), GPR("r10", 10), GPR("r11", 11), GPR("r12", 12), GPR("r13", 13), GPR("r14", 14),
    GPR("r15", 15),
    { "rip", (u16)offsetof(EmuCpu, rip), 8, EMU_REGK_IP },
    { "rflags", (u16)offsetof(EmuCpu, rflags), 8, EMU_REGK_FLAGS },
    SEG("es", 0), SEG("cs", 1), SEG("ss", 2), SEG("ds", 3), SEG("fs", 4), SEG("gs", 5),
    { "fs_base", (u16)offsetof(EmuCpu, fs_base), 8, EMU_REGK_BASE },
    { "gs_base", (u16)offsetof(EmuCpu, gs_base), 8, EMU_REGK_BASE },
    { "mxcsr", (u16)offsetof(EmuCpu, mxcsr), 4, EMU_REGK_CTRL },
    { "fcw", (u16)offsetof(EmuCpu, fcw), 2, EMU_REGK_CTRL },
    { "fsw", (u16)offsetof(EmuCpu, fsw), 2, EMU_REGK_CTRL },
    XMM("xmm0", 0), XMM("xmm1", 1), XMM("xmm2", 2), XMM("xmm3", 3), XMM("xmm4", 4), XMM("xmm5", 5), XMM("xmm6", 6),
    XMM("xmm7", 7), XMM("xmm8", 8), XMM("xmm9", 9), XMM("xmm10", 10), XMM("xmm11", 11), XMM("xmm12", 12),
    XMM("xmm13", 13), XMM("xmm14", 14), XMM("xmm15", 15),
    XMMH("xmm16", 0), XMMH("xmm17", 1), XMMH("xmm18", 2), XMMH("xmm19", 3), XMMH("xmm20", 4), XMMH("xmm21", 5),
    XMMH("xmm22", 6), XMMH("xmm23", 7), XMMH("xmm24", 8), XMMH("xmm25", 9), XMMH("xmm26", 10), XMMH("xmm27", 11),
    XMMH("xmm28", 12), XMMH("xmm29", 13), XMMH("xmm30", 14), XMMH("xmm31", 15),
    KREG("k0", 0), KREG("k1", 1), KREG("k2", 2), KREG("k3", 3), KREG("k4", 4), KREG("k5", 5), KREG("k6", 6),
    KREG("k7", 7),
};

// Sub-registers: found by name, not enumerated.
#define SUB(n, i, sz, byte) { n, (u16)(offsetof(EmuCpu, gpr) + (i) * 8 + (byte)), sz, EMU_REGK_GPR }
const EmuRegDesc s_subregs[] = {
    SUB("eax", 0, 4, 0), SUB("ecx", 1, 4, 0), SUB("edx", 2, 4, 0), SUB("ebx", 3, 4, 0), SUB("esp", 4, 4, 0),
    SUB("ebp", 5, 4, 0), SUB("esi", 6, 4, 0), SUB("edi", 7, 4, 0), SUB("r8d", 8, 4, 0), SUB("r9d", 9, 4, 0),
    SUB("r10d", 10, 4, 0), SUB("r11d", 11, 4, 0), SUB("r12d", 12, 4, 0), SUB("r13d", 13, 4, 0), SUB("r14d", 14, 4, 0),
    SUB("r15d", 15, 4, 0),
    SUB("ax", 0, 2, 0), SUB("cx", 1, 2, 0), SUB("dx", 2, 2, 0), SUB("bx", 3, 2, 0), SUB("sp", 4, 2, 0), SUB("bp", 5, 2, 0),
    SUB("si", 6, 2, 0), SUB("di", 7, 2, 0), SUB("r8w", 8, 2, 0), SUB("r9w", 9, 2, 0), SUB("r10w", 10, 2, 0),
    SUB("r11w", 11, 2, 0), SUB("r12w", 12, 2, 0), SUB("r13w", 13, 2, 0), SUB("r14w", 14, 2, 0), SUB("r15w", 15, 2, 0),
    SUB("al", 0, 1, 0), SUB("cl", 1, 1, 0), SUB("dl", 2, 1, 0), SUB("bl", 3, 1, 0), SUB("spl", 4, 1, 0),
    SUB("bpl", 5, 1, 0), SUB("sil", 6, 1, 0), SUB("dil", 7, 1, 0), SUB("r8b", 8, 1, 0), SUB("r9b", 9, 1, 0),
    SUB("r10b", 10, 1, 0), SUB("r11b", 11, 1, 0), SUB("r12b", 12, 1, 0), SUB("r13b", 13, 1, 0), SUB("r14b", 14, 1, 0),
    SUB("r15b", 15, 1, 0),
    SUB("ah", 0, 1, 1), SUB("ch", 1, 1, 1), SUB("dh", 2, 1, 1), SUB("bh", 3, 1, 1),
    { "eflags", (u16)offsetof(EmuCpu, rflags), 4, EMU_REGK_FLAGS },
    { "eip", (u16)offsetof(EmuCpu, rip), 4, EMU_REGK_IP },
};

bool name_eq(const char* a, const char* b) {
    for (;; ++a, ++b) {
        char x = *a, y = *b;
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y) return false;
        if (!x) return true;
    }
}

}  // namespace

void emu_cpu_reset(EmuCpu* c) {
    memset(c, 0, sizeof(*c));
    c->rflags = EMU_FLAGS_INIT;
    c->mxcsr = 0x1F80;
    c->fcw = 0x27F;                     // Windows x64 initial x87 control word (53-bit precision, all masked)
    // Windows x64 user mode selectors.
    c->seg[EMU_CS] = 0x33;
    c->seg[EMU_SS] = c->seg[EMU_DS] = c->seg[EMU_ES] = c->seg[EMU_GS] = 0x2B;
    c->seg[EMU_FS] = 0x53;
}

u32 emu_reg_count() { return ARRAY_COUNT(s_regs); }

const EmuRegDesc* emu_reg_at(u32 i) { return i < ARRAY_COUNT(s_regs) ? &s_regs[i] : nullptr; }

const EmuRegDesc* emu_reg_find(const char* name) {
    if (!name) return nullptr;
    for (u32 i = 0; i < ARRAY_COUNT(s_regs); ++i)
        if (name_eq(s_regs[i].name, name)) return &s_regs[i];
    for (u32 i = 0; i < ARRAY_COUNT(s_subregs); ++i)
        if (name_eq(s_subregs[i].name, name)) return &s_subregs[i];
    return nullptr;
}

void emu_reg_get(const EmuCpu* c, const EmuRegDesc* d, void* out) {
    memcpy(out, (const u8*)c + d->offset, d->size);
}

void emu_reg_set(EmuCpu* c, const EmuRegDesc* d, const void* in) {
    u8* p = (u8*)c + d->offset;
    if (d->kind == EMU_REGK_GPR && d->size == 4) {
        u64 v = 0;
        memcpy(&v, in, 4);
        memcpy(p, &v, 8);
        return;
    }
    memcpy(p, in, d->size);
    if (d->kind == EMU_REGK_FLAGS) c->rflags = (c->rflags | EMU_FLAGS_FIXED) & ~(u64)0x8028;   // reserved bits 3 5 15 read 0
    else if (d->offset == offsetof(EmuCpu, mxcsr)) c->mxcsr &= 0xFFFF;
}
