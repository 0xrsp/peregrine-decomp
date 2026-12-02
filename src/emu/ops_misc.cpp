// Instructions the system DLLs use that no other group covers (docs/notes/emu-verify.md "coverage"): CET shadow-stack
// instructions as on a CPU / OS without shadow stacks, AMD monitorx / mwaitx (not reported by CPUID: #UD), and
// lsl / lar against the Windows x64 user-visible GDT (ntdll's RtlGetCurrentProcessorNumber reads the processor
// number from the limit of selector 0x53).
#include "emu/emu_ops.h"

namespace {

u32 op_nop_cet(Emu*, const EmuInsn*) { return EMU_EX_NEXT; }
u32 op_ud_cet(Emu* e, const EmuInsn*) { return emu_raise(e, EMU_EXC_UD); }

// ---- lsl / lar ----

// Descriptors user code can see in the Windows x64 GDT (measured on Windows 11 with lsl / lar from CPL 3). Selector
// 0x50 (KGDT64_R3_CMTEB) carries the processor: limit = group | 0x3C00 | number << 14; the emulated machine is
// processor 0 of group 0. Kernel (DPL 0) and system descriptors fail the privilege check: ZF = 0, as on the host.
struct WinGdtEntry {
    u16 index;              // selector & ~7
    u32 limit;              // byte-granular limit as lsl returns it
    u32 rights;             // lar result (32-bit operand)
};
const WinGdtEntry GDT[] = {
    { 0x20, 0xFFFFFFFFu, 0x00CFFB00u },     // KGDT64_R3_CMCODE: 32-bit code
    { 0x28, 0xFFFFFFFFu, 0x00CFF300u },     // KGDT64_R3_DATA
    { 0x30, 0x00000000u, 0x0020FB00u },     // KGDT64_R3_CODE: 64-bit code
    { 0x50, 0x00003C00u, 0x0040F300u },     // KGDT64_R3_CMTEB: processor number in the limit
};

u32 op_lsl_lar(Emu* e, const EmuInsn* in) {
    u64 sel;
    EMU_RD(&in->op[1], sel);
    sel &= 0xFFFF;
    const WinGdtEntry* d = nullptr;
    if (!(sel & 4))                                     // TI = 1: no LDT
        for (u32 i = 0; i < ARRAY_COUNT(GDT); ++i)
            if (GDT[i].index == (sel & ~7ull)) d = &GDT[i];
    if (!d) {
        emu_flags_put(&e->cpu, EMU_ZF, 0);
        return EMU_EX_NEXT;
    }
    u64 v = in->mnemonic == ZYDIS_MNEMONIC_LSL ? d->limit : d->rights;
    if (in->op[0].size == 2 && in->mnemonic == ZYDIS_MNEMONIC_LAR) v &= 0xFF00;
    EMU_WR(&in->op[0], v);
    emu_flags_put(&e->cpu, EMU_ZF, EMU_ZF);
    return EMU_EX_NEXT;
}

const EmuOpRow s_misc_rows[] = {
    // CET: rdssp is a NOP without shadow stacks (destination unchanged, how software detects them); the rest #UD
    { ZYDIS_MNEMONIC_RDSSPD, op_nop_cet }, { ZYDIS_MNEMONIC_RDSSPQ, op_nop_cet },
    { ZYDIS_MNEMONIC_INCSSPD, op_ud_cet }, { ZYDIS_MNEMONIC_INCSSPQ, op_ud_cet },
    { ZYDIS_MNEMONIC_SAVEPREVSSP, op_ud_cet }, { ZYDIS_MNEMONIC_RSTORSSP, op_ud_cet },
    { ZYDIS_MNEMONIC_WRSSD, op_ud_cet }, { ZYDIS_MNEMONIC_WRSSQ, op_ud_cet },
    { ZYDIS_MNEMONIC_WRUSSD, op_ud_cet }, { ZYDIS_MNEMONIC_WRUSSQ, op_ud_cet },
    { ZYDIS_MNEMONIC_SETSSBSY, op_ud_cet }, { ZYDIS_MNEMONIC_CLRSSBSY, op_ud_cet },
    // AMD MONITORX (CPUID 0x80000001 ECX bit 29) is not reported
    { ZYDIS_MNEMONIC_MONITORX, op_ud_cet }, { ZYDIS_MNEMONIC_MWAITX, op_ud_cet },
    { ZYDIS_MNEMONIC_LSL, op_lsl_lar }, { ZYDIS_MNEMONIC_LAR, op_lsl_lar },
};

}  // namespace

EMU_OPS_REGISTER(s_misc_rows);
