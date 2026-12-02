#pragma once
// Shared helpers of the SSE handler files (ops_sse_*.cpp; DESIGN.md §6.18). Include only from src/emu/ops_sse*.cpp.
//
// Legacy (non-VEX) SSE .. SSE4.2 on xmm registers. MMX-register forms of the same mnemonics decode with EMU_OPK_MMX
// operands and have their own predicate rows (emu_has_mmx); VEX / EVEX forms have their own mnemonics (vaddps ...,
// ops_vec.h).
#include "emu/emu_ops.h"
#include <string.h>

enum : u32 {
    EMU_MXCSR_IE = 0x01,            // invalid operation
    EMU_MXCSR_DE = 0x02,            // denormal operand
    EMU_MXCSR_ZE = 0x04,            // divide by zero
    EMU_MXCSR_OE = 0x08,            // overflow
    EMU_MXCSR_UE = 0x10,            // underflow
    EMU_MXCSR_PE = 0x20,            // precision
    EMU_MXCSR_FLAGS = 0x3F,
    EMU_MXCSR_DAZ = 0x40,
    EMU_MXCSR_MASKS = 0x1F80,       // exception masks (flag bit << 7)
    EMU_MXCSR_RC = 0x6000,
    EMU_MXCSR_FZ = 0x8000,
    EMU_MXCSR_WRITABLE = 0xFFFF,    // MXCSR_MASK (fxsave): every defined bit, DAZ included; others #GP on ldmxcsr
};

inline EmuXmm* emu_xmm(Emu* e, const EmuOp* o) { return &e->cpu.xmm[o->reg]; }

// Legacy SSE: 16-byte memory operands must be 16-byte aligned (#GP, checked before any page fault) except for the
// few unaligned forms (movups / movupd / movdqu / lddqu / pcmpXstrX), which pass `unaligned`.
inline bool emu_sse_misaligned(Emu* e, const EmuOp* o) {
    return o->kind == EMU_OPK_MEM && o->size == 16 && (emu_ea(e, o) & 15);
}

// Vector read (xmm, memory of o->size bytes zero-extended, or a GPR in q[0]). EMU_EX_NEXT or the fault to return.
inline u32 emu_sse_rd(Emu* e, const EmuOp* o, EmuXmm* v, bool unaligned = false) {
    if (!unaligned && emu_sse_misaligned(e, o)) return emu_raise(e, EMU_EXC_GP);
    if (!emu_rd_vec(e, o, v)) return emu_fault_mem(e);
    return EMU_EX_NEXT;
}
// Vector write (xmm: all 16 bytes; memory: o->size bytes; GPR: q[0] with the x86 size rule).
inline u32 emu_sse_wr(Emu* e, const EmuOp* o, const EmuXmm* v, bool unaligned = false) {
    if (!unaligned && emu_sse_misaligned(e, o)) return emu_raise(e, EMU_EXC_GP);
    if (!emu_wr_vec(e, o, v)) return emu_fault_mem(e);
    return EMU_EX_NEXT;
}

#define SSE_RD(op, var)                                             \
    do {                                                            \
        const u32 r_ = emu_sse_rd(e, (op), &(var));                 \
        if (r_ != EMU_EX_NEXT) return r_;                           \
    } while (0)
#define SSE_RDU(op, var)                                            \
    do {                                                            \
        const u32 r_ = emu_sse_rd(e, (op), &(var), true);           \
        if (r_ != EMU_EX_NEXT) return r_;                           \
    } while (0)

// The instruction's imm8 (last operand), or 0.
inline u32 emu_sse_imm(const EmuInsn* in) {
    return in->opcount && in->op[in->opcount - 1].kind == EMU_OPK_IMM ? (u32)(u8)in->op[in->opcount - 1].val : 0;
}

// Operand-form predicate: some operand is an xmm register (movsd / cmpsd share their mnemonic with the string ops).
inline bool emu_sse_has_xmm(const ZydisDecodedInstruction* zi, const ZydisDecodedOperand* zo) {
    for (u32 i = 0; i < zi->operand_count_visible; ++i)
        if (zo[i].type == ZYDIS_OPERAND_TYPE_REGISTER && zo[i].reg.value >= ZYDIS_REGISTER_XMM0 &&
            zo[i].reg.value <= ZYDIS_REGISTER_XMM15)
            return true;
    return false;
}
