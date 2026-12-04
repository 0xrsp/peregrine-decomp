// ARM32 (A32) and Thumb / Thumb-2 (T16/T32) function decoding, lazy-flag liveness, abstract stack/FP/constant
// tracking, callee-saved spill detection, and callee summaries.
#include "ir/arm32_code.h"
#include <string.h>

namespace {

constexpr u8 A32_ARG_TOP = 0xFE;
constexpr u8 A32_ARG_UNK = 0xFF;
constexpr i32 A32_ARG_EXT_MAX = 4096;

struct A32PtrState {
    u8 arg;     // 0..3 = entry int arg k, A32_ARG_TOP, A32_ARG_UNK
    i32 off;    // constant byte offset from entry arg k
};

struct A32BlkPtr {
    A32PtrState r[16];
};

inline u32 popcnt16(u16 m) {
    u32 c = 0;
    while (m) { m &= (u16)(m - 1u); ++c; }
    return c;
}

inline u32 rd32_img(const Image* img, Rva rva, bool* ok) {
    if (rva == RVA_NONE || rva >= img->mem_size || img->mem_size - rva < 4u) {
        *ok = false;
        return 0;
    }
    u32 v = 0;
    memcpy(&v, img->mem + rva, 4);
    *ok = true;
    return v;
}

inline u8 cond_flags(u8 cond) {
    switch (cond) {
        case A32C_EQ: case A32C_NE: return A32F_Z;
        case A32C_CS: case A32C_CC: return A32F_C;
        case A32C_MI: case A32C_PL: return A32F_N;
        case A32C_VS: case A32C_VC: return A32F_V;
        case A32C_HI: case A32C_LS: return A32F_C | A32F_Z;
        case A32C_GE: case A32C_LT: return A32F_N | A32F_V;
        case A32C_GT: case A32C_LE: return A32F_N | A32F_Z | A32F_V;
        default: return 0;
    }
}

inline u64 reg_mask_of(u8 reg_class, u8 reg) {
    switch (reg_class) {
        case A32R_GPR: return reg < 15u ? (1ull << reg) : 0ull;
        case A32R_D: return reg < 32u ? (1ull << (A32_D0 + reg)) : 0ull;
        case A32R_S: return reg < 32u ? (1ull << (A32_D0 + (reg >> 1))) : 0ull;
        case A32R_Q:
            if (reg < 16u) return (3ull << (A32_D0 + reg * 2u));
            return 0ull;
        default: return 0ull;
    }
}

inline u64 reglist_mask(const Arm32Operand& o) {
    if (o.reg_class == A32R_GPR) return (u64)((u16)o.imm & 0x7FFFu);  // R0..R14 (exclude PC)
    if (o.reg_class == A32R_D) {
        u64 m = 0;
        for (u32 i = 0; i < o.shift_amt && o.reg + i < 32u; ++i) m |= 1ull << (A32_D0 + o.reg + i);
        return m;
    }
    if (o.reg_class == A32R_S) {
        u64 m = 0;
        for (u32 i = 0; i < o.shift_amt && o.reg + i < 32u; ++i) m |= 1ull << (A32_D0 + ((o.reg + i) >> 1));
        return m;
    }
    return 0;
}

inline bool is_callee_saved_gpr(u8 r) {
    return (r >= 4u && r <= 11u) || r == A32_LR;
}

inline bool is_callee_saved_dreg(u8 d) {
    return d >= 8u && d <= 15u;
}

inline bool is_a32_reg_shift(const Arm32Insn& in) {
    return !in.thumb && ((in.raw >> 25) & 7u) == 0u && ((in.raw >> 4) & 1u) != 0u && ((in.raw >> 7) & 1u) == 0u;
}

// Architectural VFP VCVT register decode from raw instruction word (matches ARMv7-A VFPv3/v4 encoding).
inline void decode_vcvt_regs(u32 raw, u8* dst_cls, u8* dst_reg, u8* src_cls, u8* src_reg) {
    const u32 opc2 = (raw >> 16) & 0xFu;
    const bool sz = ((raw >> 8) & 1u) != 0u;  // 1 = cp11 (F64), 0 = cp10 (F32)
    const u8 vd4 = (u8)((raw >> 12) & 0xFu);
    const u8 dbit = (u8)((raw >> 22) & 1u);
    const u8 vm4 = (u8)(raw & 0xFu);
    const u8 mbit = (u8)((raw >> 5) & 1u);
    const u8 d_vd = (u8)((dbit << 4) | vd4);
    const u8 s_vd = (u8)((vd4 << 1) | dbit);
    const u8 d_vm = (u8)((mbit << 4) | vm4);
    const u8 s_vm = (u8)((vm4 << 1) | mbit);
    if (opc2 == 7u) {
        // Double <-> Single
        if (sz) { *dst_cls = A32R_S; *dst_reg = s_vd; *src_cls = A32R_D; *src_reg = d_vm; }
        else    { *dst_cls = A32R_D; *dst_reg = d_vd; *src_cls = A32R_S; *src_reg = s_vm; }
    } else if (opc2 == 8u) {
        // Int (S32/U32 in Sm) -> Float (Sd or Dd)
        *src_cls = A32R_S; *src_reg = s_vm;
        if (sz) { *dst_cls = A32R_D; *dst_reg = d_vd; }
        else    { *dst_cls = A32R_S; *dst_reg = s_vd; }
    } else {
        // Float (Sm or Dm) -> Int (S32/U32 in Sd)
        *dst_cls = A32R_S; *dst_reg = s_vd;
        if (sz) { *src_cls = A32R_D; *src_reg = d_vm; }
        else    { *src_cls = A32R_S; *src_reg = s_vm; }
    }
}

// NEON / VFP scalar lane transfer `VMOV.32 Rt, Dn[lane]` or `VMOV.32 Dn[lane], Rt`.
inline bool decode_neon_vmov32(const Arm32Insn& in, bool* to_gpr, u8* rt, u8* dn, u8* lane) {
    if (in.len != 4u) return false;
    const u32 w = in.raw;
    if (((w >> 24) & 0xFu) != 0xEu || ((w >> 8) & 0xFu) != 0xBu || ((w >> 4) & 1u) != 1u) return false;
    if (((w >> 23) & 1u) != 0u) return false;
    const u32 opc1 = (w >> 21) & 3u;
    if (opc1 > 1u) return false;
    *to_gpr = ((w >> 20) & 1u) != 0u;
    *rt = (u8)((w >> 12) & 0xFu);
    *dn = (u8)((((w >> 7) & 1u) << 4) | ((w >> 16) & 0xFu));
    *lane = (u8)opc1;
    return *rt < 15u && *dn < 32u;
}

inline bool is_predicated_ret(const Arm32Insn& in) {
    if (in.cond == A32C_AL) return false;
    if (in.op == A32_BX && in.nops >= 1 && in.ops[0].kind == A32O_REG &&
        in.ops[0].reg_class == A32R_GPR && in.ops[0].reg == A32_LR)
        return true;
    if ((in.op == A32_POP || in.op == A32_LDM) && (in.reglist & (1u << 15))) return true;
    if (in.op == A32_MOV && in.nops >= 2 && in.ops[0].kind == A32O_REG && in.ops[0].reg_class == A32R_GPR &&
        in.ops[0].reg == A32_PC && in.ops[1].kind == A32O_REG && in.ops[1].reg_class == A32R_GPR &&
        in.ops[1].reg == A32_LR && in.ops[1].shift == A32SH_NONE)
        return true;
    return false;
}

void classify_insn(Arm32DInsn* d) {
    d->fl_read = d->fl_write = d->live_after = 0;
    d->use = d->def = d->wr = 0;
    if (!d->ok) return;
    const Arm32Insn& in = d->in;
    const bool pred = in.cond != A32C_AL;
    if (pred) d->fl_read |= cond_flags(in.cond);

    u64 rd = 0, wr = 0;
    auto add_mem_rd = [&](const Arm32Operand& o) {
        if (o.kind != A32O_MEM) return;
        if (o.addr_mode == A32M_LITERAL) return;
        if (o.reg < 15u) rd |= 1ull << o.reg;
        if (o.idx_reg < 15u) rd |= 1ull << o.idx_reg;
        if (o.addr_mode == A32M_PRE || o.addr_mode == A32M_POST) {
            if (o.reg < 15u) wr |= 1ull << o.reg;
        }
    };
    auto add_op_rd = [&](const Arm32Operand& o, bool reg_shift = false) {
        if (o.kind == A32O_REG) {
            rd |= reg_mask_of(o.reg_class, o.reg);
            if (reg_shift && o.shift != A32SH_NONE && o.shift_amt < 15u) rd |= 1ull << o.shift_amt;
        } else if (o.kind == A32O_MEM) {
            add_mem_rd(o);
        }
    };
    auto add_op_wr = [&](const Arm32Operand& o) {
        if (o.kind == A32O_REG) wr |= reg_mask_of(o.reg_class, o.reg);
    };

    const bool rsh = is_a32_reg_shift(in);

    switch (in.op) {
        case A32_NOP: case A32_HINT: case A32_IT: case A32_PLD:
        case A32_DMB: case A32_DSB: case A32_ISB: case A32_CLREX:
        case A32_BKPT: case A32_UDF: case A32_HLT: case A32_SVC:
            break;

        case A32_B:
            break;

        case A32_BL:
            if (!pred) d->fl_write = A32F_ALL;
            break;

        case A32_BLX:
            if (in.nops >= 1 && in.ops[0].kind == A32O_REG) add_op_rd(in.ops[0]);
            if (!pred) d->fl_write = A32F_ALL;
            break;

        case A32_BX: case A32_BXJ:
            if (in.nops >= 1 && in.ops[0].kind == A32O_REG && in.ops[0].reg != A32_LR)
                add_op_rd(in.ops[0]);
            break;

        case A32_CBZ: case A32_CBNZ:
            if (in.nops >= 1) add_op_rd(in.ops[0]);
            break;

        case A32_TBB: case A32_TBH:
            if (in.nops >= 1) add_mem_rd(in.ops[0]);
            break;

        case A32_ADR: case A32_MOVW:
            if (in.nops >= 1) add_op_wr(in.ops[0]);
            break;

        case A32_MOVT:
            if (in.nops >= 1) { add_op_rd(in.ops[0]); add_op_wr(in.ops[0]); }
            break;

        case A32_MOV: case A32_MVN:
            if (in.nops >= 1) add_op_wr(in.ops[0]);
            if (in.nops >= 2) add_op_rd(in.ops[1], rsh);
            if (in.setflags) d->fl_write = A32F_ALL;
            break;

        case A32_CMP: case A32_CMN: case A32_TST: case A32_TEQ:
            if (in.nops >= 1) add_op_rd(in.ops[0]);
            if (in.nops >= 2) add_op_rd(in.ops[1], rsh);
            d->fl_write = A32F_ALL;
            break;

        case A32_ADD: case A32_SUB: case A32_RSB:
        case A32_AND: case A32_ORR: case A32_ORN: case A32_EOR: case A32_BIC:
        case A32_LSL: case A32_LSR: case A32_ASR: case A32_ROR:
        case A32_MUL: case A32_SDIV: case A32_UDIV:
            if (in.nops >= 3) {
                add_op_wr(in.ops[0]);
                add_op_rd(in.ops[1]);
                add_op_rd(in.ops[2], rsh);
            } else if (in.nops == 2) {
                add_op_rd(in.ops[0]);
                add_op_wr(in.ops[0]);
                add_op_rd(in.ops[1]);
            }
            if (in.setflags) d->fl_write = A32F_ALL;
            break;

        case A32_ADC: case A32_SBC: case A32_RSC:
            d->fl_read |= A32F_C;
            if (in.nops >= 3) {
                add_op_wr(in.ops[0]);
                add_op_rd(in.ops[1]);
                add_op_rd(in.ops[2], rsh);
            } else if (in.nops == 2) {
                add_op_rd(in.ops[0]);
                add_op_wr(in.ops[0]);
                add_op_rd(in.ops[1]);
            }
            if (in.setflags) d->fl_write = A32F_ALL;
            break;

        case A32_RRX:
            d->fl_read |= A32F_C;
            if (in.nops >= 1) add_op_wr(in.ops[0]);
            if (in.nops >= 2) add_op_rd(in.ops[1]);
            if (in.setflags) d->fl_write = A32F_ALL;
            break;

        case A32_MLA: case A32_MLS:
            if (in.nops >= 4) {
                add_op_wr(in.ops[0]);
                add_op_rd(in.ops[1]);
                add_op_rd(in.ops[2]);
                add_op_rd(in.ops[3]);
            }
            if (in.setflags) d->fl_write = A32F_ALL;
            break;

        case A32_SMULL: case A32_UMULL:
            if (in.nops >= 4) {
                add_op_wr(in.ops[0]);
                add_op_wr(in.ops[1]);
                add_op_rd(in.ops[2]);
                add_op_rd(in.ops[3]);
            }
            if (in.setflags) d->fl_write = A32F_ALL;
            break;

        case A32_SMLAL: case A32_UMLAL:
            if (in.nops >= 4) {
                add_op_rd(in.ops[0]); add_op_wr(in.ops[0]);
                add_op_rd(in.ops[1]); add_op_wr(in.ops[1]);
                add_op_rd(in.ops[2]);
                add_op_rd(in.ops[3]);
            }
            if (in.setflags) d->fl_write = A32F_ALL;
            break;

        case A32_UBFX: case A32_SBFX:
        case A32_SXTB: case A32_SXTH: case A32_UXTB: case A32_UXTH:
        case A32_SXTB16: case A32_UXTB16:
        case A32_CLZ: case A32_RBIT: case A32_REV: case A32_REV16: case A32_REVSH:
            if (in.nops >= 1) add_op_wr(in.ops[0]);
            if (in.nops >= 2) add_op_rd(in.ops[1]);
            break;

        case A32_BFI:
            if (in.nops >= 2) {
                add_op_rd(in.ops[0]); add_op_wr(in.ops[0]);
                add_op_rd(in.ops[1]);
            }
            break;

        case A32_BFC:
            if (in.nops >= 1) { add_op_rd(in.ops[0]); add_op_wr(in.ops[0]); }
            break;

        case A32_LDR: case A32_LDRB: case A32_LDRH: case A32_LDRSB: case A32_LDRSH:
        case A32_LDREX: case A32_LDREXB: case A32_LDREXH:
        case A32_VLDR:
            if (in.nops >= 1) add_op_wr(in.ops[0]);
            if (in.nops >= 2) add_mem_rd(in.ops[1]);
            break;

        case A32_LDRD: case A32_LDREXD:
            if (in.nops >= 3) {
                add_op_wr(in.ops[0]);
                add_op_wr(in.ops[1]);
                add_mem_rd(in.ops[2]);
            } else if (in.nops == 2) {
                add_op_wr(in.ops[0]);
                if (in.ops[0].kind == A32O_REG && in.ops[0].reg + 1u < 15u)
                    wr |= 1ull << (in.ops[0].reg + 1u);
                add_mem_rd(in.ops[1]);
            }
            break;

        case A32_STR: case A32_STRB: case A32_STRH: case A32_VSTR:
            if (in.nops >= 1) add_op_rd(in.ops[0]);
            if (in.nops >= 2) add_mem_rd(in.ops[1]);
            break;

        case A32_STRD:
            if (in.nops >= 3) {
                add_op_rd(in.ops[0]);
                add_op_rd(in.ops[1]);
                add_mem_rd(in.ops[2]);
            } else if (in.nops == 2) {
                add_op_rd(in.ops[0]);
                if (in.ops[0].kind == A32O_REG && in.ops[0].reg + 1u < 15u)
                    rd |= 1ull << (in.ops[0].reg + 1u);
                add_mem_rd(in.ops[1]);
            }
            break;

        case A32_STREX: case A32_STREXB: case A32_STREXH: case A32_STREXD:
            if (in.nops >= 1) add_op_wr(in.ops[0]);
            if (in.nops >= 2) add_op_rd(in.ops[1]);
            if (in.nops >= 3) add_mem_rd(in.ops[2]);
            break;

        case A32_PUSH:
            rd |= (1ull << A32_SP) | ((u64)(in.reglist & 0x7FFFu));
            wr |= 1ull << A32_SP;
            break;

        case A32_POP:
            rd |= 1ull << A32_SP;
            wr |= (1ull << A32_SP) | ((u64)(in.reglist & 0x7FFFu));
            break;

        case A32_STM:
            if (in.nops >= 1 && in.ops[0].reg < 15u) {
                rd |= 1ull << in.ops[0].reg;
                if (in.writeback) wr |= 1ull << in.ops[0].reg;
            }
            rd |= (u64)(in.reglist & 0x7FFFu);
            break;

        case A32_LDM:
            if (in.nops >= 1 && in.ops[0].reg < 15u) {
                rd |= 1ull << in.ops[0].reg;
                if (in.writeback) wr |= 1ull << in.ops[0].reg;
            }
            wr |= (u64)(in.reglist & 0x7FFFu);
            break;

        case A32_VPUSH:
            rd |= 1ull << A32_SP;
            if (in.nops >= 1) rd |= reglist_mask(in.ops[0]);
            wr |= 1ull << A32_SP;
            break;

        case A32_VPOP:
            rd |= 1ull << A32_SP;
            wr |= 1ull << A32_SP;
            if (in.nops >= 1) wr |= reglist_mask(in.ops[0]);
            break;

        case A32_VSTM:
            if (in.nops >= 1 && in.ops[0].reg < 15u) {
                rd |= 1ull << in.ops[0].reg;
                if (in.writeback) wr |= 1ull << in.ops[0].reg;
            }
            if (in.nops >= 2) rd |= reglist_mask(in.ops[1]);
            break;

        case A32_VLDM:
            if (in.nops >= 1 && in.ops[0].reg < 15u) {
                rd |= 1ull << in.ops[0].reg;
                if (in.writeback) wr |= 1ull << in.ops[0].reg;
            }
            if (in.nops >= 2) wr |= reglist_mask(in.ops[1]);
            break;

        case A32_VMOV:
            if (in.nops == 3) {
                if (in.ops[0].reg_class == A32R_GPR) {
                    add_op_wr(in.ops[0]); add_op_wr(in.ops[1]); add_op_rd(in.ops[2]);
                } else {
                    add_op_wr(in.ops[0]); add_op_rd(in.ops[1]); add_op_rd(in.ops[2]);
                }
            } else if (in.nops >= 2) {
                add_op_wr(in.ops[0]);
                add_op_rd(in.ops[1]);
            }
            break;

        case A32_VADD: case A32_VSUB: case A32_VMUL: case A32_VDIV:
            if (in.nops >= 3) { add_op_wr(in.ops[0]); add_op_rd(in.ops[1]); add_op_rd(in.ops[2]); }
            break;

        case A32_VMLA: case A32_VMLS:
            if (in.nops >= 3) {
                add_op_rd(in.ops[0]); add_op_wr(in.ops[0]);
                add_op_rd(in.ops[1]); add_op_rd(in.ops[2]);
            }
            break;

        case A32_VNEG: case A32_VABS: case A32_VSQRT:
            if (in.nops >= 2) { add_op_wr(in.ops[0]); add_op_rd(in.ops[1]); }
            break;

        case A32_VCMP: case A32_VCMPE:
            if (in.nops >= 1) add_op_rd(in.ops[0]);
            if (in.nops >= 2) add_op_rd(in.ops[1]);
            break;

        case A32_VMRS:
            if (in.nops >= 1 && in.ops[0].reg_class == A32R_SYS) d->fl_write = A32F_ALL;
            else if (in.nops >= 1) add_op_wr(in.ops[0]);
            break;

        case A32_VCVT: {
            u8 dc = 0, dr = 0, sc = 0, sr = 0;
            decode_vcvt_regs(in.raw, &dc, &dr, &sc, &sr);
            wr |= reg_mask_of(dc, dr);
            rd |= reg_mask_of(sc, sr);
            break;
        }

        case A32_MRS:
            if (in.nops >= 1) add_op_wr(in.ops[0]);
            break;

        case A32_MSR:
            if (in.nops >= 2) add_op_rd(in.ops[1]);
            break;

        case A32_UNKNOWN: case A32_SIMD: {
            bool to_gpr = false;
            u8 rt = 0, dn = 0, lane = 0;
            if (decode_neon_vmov32(in, &to_gpr, &rt, &dn, &lane)) {
                if (to_gpr) { rd |= 1ull << (A32_D0 + dn); wr |= 1ull << rt; }
                else        { rd |= 1ull << rt; wr |= 1ull << (A32_D0 + dn); }
            }
            break;
        }

        default: break;
    }

    // A write to a single 32-bit VFP S-register does not overwrite the sibling S-register in the same D-register.
    // Keep S-reg writes out of unconditional `def` only if it's an odd S-reg (even S-reg defines the low half).
    u64 full_def = pred ? 0ull : wr;
    if (!pred && in.op == A32_VCVT) {
        u8 dc = 0, dr = 0, sc = 0, sr = 0;
        decode_vcvt_regs(in.raw, &dc, &dr, &sc, &sr);
        if (dc == A32R_S && (dr & 1u)) full_def &= ~(1ull << (A32_D0 + (dr >> 1)));
    } else if (!pred && in.nops >= 1 && in.ops[0].kind == A32O_REG && in.ops[0].reg_class == A32R_S && (in.ops[0].reg & 1u)) {
        full_def &= ~(1ull << (A32_D0 + (in.ops[0].reg >> 1)));
    }

    d->use = rd & ~(1ull << A32_SP);
    d->wr = wr;
    d->def = full_def & ~(1ull << A32_SP);
}

bool track_join(Arm32Track* dst, const Arm32Track& src, u32* conflicts) {
    if (!dst->valid) {
        *dst = src;
        dst->valid = 1;
        return true;
    }
    bool changed = false;
    for (u32 i = 0; i < 16; ++i) {
        if (dst->r[i].kind == A32V_UNK) continue;
        if (src.r[i].kind != dst->r[i].kind || src.r[i].v != dst->r[i].v) {
            if (i == A32_SP && dst->r[i].kind == A32V_SP && src.r[i].kind == A32V_SP && conflicts) ++(*conflicts);
            dst->r[i] = { 0, A32V_UNK };
            changed = true;
        }
    }
    return changed;
}

void add_save(Arm32Save* s, i64 off, u8 reg, u8 size) {
    if (off >= 0 || off <= -0x1000000) return;
    const i32 o32 = (i32)off;
    for (u32 i = 0; i < s->n; ++i)
        if (s->off[i] == o32 && s->reg[i] == reg) return;
    if (s->n >= ARRAY_COUNT(s->off)) return;
    s->off[s->n] = o32;
    s->reg[s->n] = reg;
    s->size[s->n] = size;
    ++s->n;
    if (reg < 16u) s->saved_gprs |= (u16)(1u << reg);
    else if (reg >= A32_D0 && reg < A32_D0 + 32u) s->saved_dregs |= 1u << (reg - A32_D0);
}

// Compute the starting offset for a block transfer (`STM`/`LDM`) relative to base value `base_v`.
inline i64 ldm_stm_start(i64 base_v, u8 addr_mode, u32 count, u32 elem_sz) {
    const i64 bytes = (i64)count * (i64)elem_sz;
    switch (addr_mode) {
        case A32M_IA: return base_v;
        case A32M_IB: return base_v + (i64)elem_sz;
        case A32M_DA: return base_v - bytes + (i64)elem_sz;
        case A32M_DB: return base_v - bytes;
        default: return base_v;
    }
}

bool ptr_meet(A32PtrState* dst, const A32PtrState& src) {
    if (src.arg == A32_ARG_TOP) return false;
    if (dst->arg == A32_ARG_TOP) { *dst = src; return true; }
    if (dst->arg == A32_ARG_UNK) return false;
    if (src.arg == A32_ARG_UNK || dst->arg != src.arg || dst->off != src.off) {
        dst->arg = A32_ARG_UNK;
        dst->off = 0;
        return true;
    }
    return false;
}

void rec_extent(u16 ext[8], u8 arg, i64 total, u32 sz) {
    if (arg >= 4u || !sz || total < 0 || total >= A32_ARG_EXT_MAX) return;
    const i64 end = total + (i64)sz;
    if (end <= 0 || end > A32_ARG_EXT_MAX) return;
    if ((u16)end > ext[arg]) ext[arg] = (u16)end;
}

// Classify call / tail-jump target for summary computation.
u32 call_target_func(const Decompiler* dc, const Arm32DInsn& d, Rva* out_rva) {
    *out_rva = d.target;
    if (d.target == RVA_NONE) return NONE;
    return an_func_at(dc->an, d.target);
}

u64 proto_arg_mask(Decompiler* dc, Rva target) {
    const DecompProto* p = decomp_proto_ref(dc, target);
    if (!p || p->nargs == 0xFF) return 0;
    const CallConvDesc* cc = abi_cc(dc->cc);
    u64 m = 0;
    u32 ni = 0, nf = 0;
    for (u32 i = 0; i < p->nargs && i < 16u; ++i) {
        if (p->arg_kind[i] == ARGK_FLOAT) {
            if (nf < cc->float_arg_count) m |= 1ull << cc->float_args[nf];
            ++nf;
        } else {
            if (ni < cc->int_arg_count) m |= 1ull << cc->int_args[ni];
            ++ni;
        }
    }
    return m;
}

}  // namespace

bool arm32_is_save_slot(const Arm32Save* s, i64 off, u8 reg, u8 size) {
    for (u32 i = 0; i < s->n; ++i) {
        if ((i64)s->off[i] == off && s->size[i] == size &&
            (s->reg[i] == reg || (reg == A32_PC && s->reg[i] == A32_LR)))
            return true;
    }
    return false;
}

bool arm32_is_save_offset(const Arm32Save* s, i64 off) {
    for (u32 i = 0; i < s->n; ++i)
        if ((i64)s->off[i] == off) return true;
    return false;
}

void arm32_track_step(const Decompiler* dc, Arm32Track* t, const Arm32DInsn* d) {
    if (!d->ok || !t->valid) return;
    const Arm32Insn& in = d->in;
    const Image* img = &dc->an->prog->img;
    const u64 va = img->base + d->rva;
    const u32 pc_val = (u32)(va + (in.thumb ? 4u : 8u));

    if (in.op == A32_IT) {
        t->it_state = in.it_state;
        return;
    }
    if (in.thumb) t->it_state = in.it_state;

    // Predicated instructions: on the fall-through path past a predicated return (`BXEQ lr` / `POPEQ {..., pc}`),
    // the return did NOT execute so SP and registers remain unchanged. For other predicated instructions,
    // any conditionally written register becomes unknown.
    if (in.cond != A32C_AL) {
        if (is_predicated_ret(in)) return;
        for (u32 r = 0; r < 15u; ++r) {
            if ((d->wr >> r) & 1u) t->r[r] = { 0, A32V_UNK };
        }
        return;
    }

    auto& sp = t->r[A32_SP];

    switch (in.op) {
        case A32_PUSH: {
            const u32 cnt = popcnt16(in.reglist);
            if (sp.kind == A32V_SP) sp.v -= (i64)cnt * 4;
            return;
        }
        case A32_POP: {
            const u32 cnt = popcnt16(in.reglist);
            if (sp.kind == A32V_SP) sp.v += (i64)cnt * 4;
            for (u32 r = 0; r < 15u; ++r) {
                if (in.reglist & (1u << r)) {
                    if (r == A32_SP) sp = { 0, A32V_UNK };
                    else t->r[r] = { 0, A32V_UNK };
                }
            }
            return;
        }
        case A32_VPUSH: {
            if (in.nops >= 1) {
                const u32 esz = in.ops[0].reg_class == A32R_D ? 8u : 4u;
                if (sp.kind == A32V_SP) sp.v -= (i64)in.ops[0].shift_amt * (i64)esz;
            }
            return;
        }
        case A32_VPOP: {
            if (in.nops >= 1) {
                const u32 esz = in.ops[0].reg_class == A32R_D ? 8u : 4u;
                if (sp.kind == A32V_SP) sp.v += (i64)in.ops[0].shift_amt * (i64)esz;
            }
            return;
        }
        case A32_STM: case A32_LDM: {
            const u32 cnt = popcnt16(in.reglist);
            if (in.writeback && in.nops >= 1 && in.ops[0].reg < 15u) {
                const u8 rn = in.ops[0].reg;
                const i64 delta = (i64)cnt * 4;
                if (t->r[rn].kind == A32V_SP || t->r[rn].kind == A32V_CONST) {
                    if (in.ops[0].addr_mode == A32M_IA || in.ops[0].addr_mode == A32M_IB) t->r[rn].v += delta;
                    else t->r[rn].v -= delta;
                }
            }
            if (in.op == A32_LDM) {
                for (u32 r = 0; r < 15u; ++r)
                    if (in.reglist & (1u << r)) t->r[r] = { 0, A32V_UNK };
            }
            return;
        }
        case A32_VSTM: case A32_VLDM: {
            if (in.writeback && in.nops >= 2 && in.ops[0].reg < 15u) {
                const u8 rn = in.ops[0].reg;
                const u32 esz = in.ops[1].reg_class == A32R_D ? 8u : 4u;
                const i64 delta = (i64)in.ops[1].shift_amt * (i64)esz;
                if (t->r[rn].kind == A32V_SP || t->r[rn].kind == A32V_CONST) {
                    const bool inc = ((in.raw >> 23) & 1u) != 0u;  // U bit
                    t->r[rn].v += inc ? delta : -delta;
                }
            }
            return;
        }
        case A32_BL: case A32_BLX: {
            for (u32 r = 0; r < 4u; ++r) t->r[r] = { 0, A32V_UNK };
            t->r[A32_IP] = { 0, A32V_UNK };
            t->r[A32_LR] = { 0, A32V_UNK };
            return;
        }
        case A32_MOVW: {
            if (in.nops >= 2 && in.ops[0].kind == A32O_REG && in.ops[0].reg_class == A32R_GPR && in.ops[0].reg < 15u &&
                in.ops[1].kind == A32O_IMM) {
                t->r[in.ops[0].reg] = { (i64)((u32)in.ops[1].imm & 0xFFFFu), A32V_MOVW };
            }
            return;
        }
        case A32_MOVT: {
            if (in.nops >= 2 && in.ops[0].kind == A32O_REG && in.ops[0].reg_class == A32R_GPR && in.ops[0].reg < 15u &&
                in.ops[1].kind == A32O_IMM) {
                const u8 rd = in.ops[0].reg;
                if (t->r[rd].kind == A32V_MOVW || t->r[rd].kind == A32V_CONST) {
                    const u32 full = ((u32)t->r[rd].v & 0xFFFFu) | (((u32)in.ops[1].imm & 0xFFFFu) << 16);
                    t->r[rd] = { (i64)full, A32V_CONST };
                } else {
                    t->r[rd] = { 0, A32V_UNK };
                }
            }
            return;
        }
        case A32_ADR: {
            if (in.nops >= 2 && in.ops[0].kind == A32O_REG && in.ops[0].reg_class == A32R_GPR && in.ops[0].reg < 15u) {
                const u32 target_va = in.target != ~0ull ? (u32)in.target : (u32)in.ops[1].imm;
                t->r[in.ops[0].reg] = { (i64)target_va, A32V_CONST };
            }
            return;
        }
        case A32_MOV: {
            if (in.nops >= 2 && in.ops[0].kind == A32O_REG && in.ops[0].reg_class == A32R_GPR && in.ops[0].reg < 15u) {
                const u8 rd = in.ops[0].reg;
                if (in.ops[1].kind == A32O_IMM) {
                    t->r[rd] = { (i64)(u32)in.ops[1].imm, A32V_CONST };
                } else if (in.ops[1].kind == A32O_REG && in.ops[1].reg_class == A32R_GPR &&
                           in.ops[1].shift == A32SH_NONE) {
                    if (in.ops[1].reg < 15u) t->r[rd] = t->r[in.ops[1].reg];
                    else t->r[rd] = { (i64)pc_val, A32V_CONST };
                } else {
                    t->r[rd] = { 0, A32V_UNK };
                }
            }
            return;
        }
        case A32_MVN: {
            if (in.nops >= 2 && in.ops[0].kind == A32O_REG && in.ops[0].reg_class == A32R_GPR && in.ops[0].reg < 15u) {
                const u8 rd = in.ops[0].reg;
                if (in.ops[1].kind == A32O_IMM) t->r[rd] = { (i64)(u32)(~(u32)in.ops[1].imm), A32V_CONST };
                else t->r[rd] = { 0, A32V_UNK };
            }
            return;
        }
        case A32_ADD: case A32_SUB: {
            if (in.nops < 2 || in.ops[0].kind != A32O_REG || in.ops[0].reg_class != A32R_GPR || in.ops[0].reg >= 15u) return;
            const u8 rd = in.ops[0].reg;
            const Arm32Operand& s1 = in.nops >= 3 ? in.ops[1] : in.ops[0];
            const Arm32Operand& s2 = in.nops >= 3 ? in.ops[2] : in.ops[1];
            const bool is_add = in.op == A32_ADD;
            Arm32AbsVal a = { 0, A32V_UNK };
            Arm32AbsVal b = { 0, A32V_UNK };
            if (s1.kind == A32O_REG && s1.reg_class == A32R_GPR) {
                if (s1.reg == A32_PC) a = { (i64)pc_val, A32V_CONST };
                else if (s1.reg < 15u) a = t->r[s1.reg];
            }
            if (s2.kind == A32O_IMM) {
                b = { s2.imm, A32V_CONST };
            } else if (s2.kind == A32O_REG && s2.reg_class == A32R_GPR && s2.shift == A32SH_NONE) {
                if (s2.reg == A32_PC) b = { (i64)pc_val, A32V_CONST };
                else if (s2.reg < 15u) b = t->r[s2.reg];
            }
            if (a.kind == A32V_MOVW) a.kind = A32V_CONST;
            if (b.kind == A32V_MOVW) b.kind = A32V_CONST;
            if (a.kind == A32V_SP && b.kind == A32V_CONST) {
                t->r[rd] = { is_add ? a.v + b.v : a.v - b.v, A32V_SP };
            } else if (is_add && b.kind == A32V_SP && a.kind == A32V_CONST) {
                t->r[rd] = { b.v + a.v, A32V_SP };
            } else if (a.kind == A32V_CONST && b.kind == A32V_CONST) {
                const u32 r = is_add ? (u32)a.v + (u32)b.v : (u32)a.v - (u32)b.v;
                t->r[rd] = { (i64)r, A32V_CONST };
            } else if (!is_add && s1.kind == A32O_REG && s2.kind == A32O_REG && s1.reg == s2.reg &&
                       s2.shift == A32SH_NONE) {
                t->r[rd] = { 0, A32V_CONST };
            } else {
                t->r[rd] = { 0, A32V_UNK };
            }
            return;
        }
        case A32_BIC: case A32_AND: {
            if (in.nops >= 2 && in.ops[0].kind == A32O_REG && in.ops[0].reg_class == A32R_GPR && in.ops[0].reg < 15u) {
                const u8 rd = in.ops[0].reg;
                const Arm32Operand& s1 = in.nops >= 3 ? in.ops[1] : in.ops[0];
                const Arm32Operand& s2 = in.nops >= 3 ? in.ops[2] : in.ops[1];
                // Stack realignment (`bic sp, sp, #7` / `and sp, sp, #-8`): preserve SP tracking.
                if (rd == A32_SP && s1.kind == A32O_REG && s1.reg == A32_SP && t->r[A32_SP].kind == A32V_SP &&
                    s2.kind == A32O_IMM) {
                    const i64 mask = in.op == A32_BIC ? ~(i64)(u32)s2.imm : (i64)(i32)(u32)s2.imm;
                    t->r[A32_SP] = { t->r[A32_SP].v & mask, A32V_SP };
                    return;
                }
                t->r[rd] = { 0, A32V_UNK };
            }
            return;
        }
        case A32_LDR: case A32_LDRB: case A32_LDRH: case A32_LDRSB: case A32_LDRSH: case A32_LDRD:
        case A32_STR: case A32_STRB: case A32_STRH: case A32_STRD: {
            // Update pre/post-indexed base register writeback.
            const int mi = (in.op == A32_LDRD || in.op == A32_STRD) && in.nops >= 3 ? 2 : 1;
            if (mi < (int)in.nops && in.ops[mi].kind == A32O_MEM) {
                const Arm32Operand& m = in.ops[mi];
                if ((m.addr_mode == A32M_PRE || m.addr_mode == A32M_POST) && m.reg < 15u) {
                    if (m.idx_reg == 0xFFu && (t->r[m.reg].kind == A32V_SP || t->r[m.reg].kind == A32V_CONST)) {
                        t->r[m.reg].v += m.imm;
                    } else {
                        t->r[m.reg] = { 0, A32V_UNK };
                    }
                }
                // Literal-pool `LDR Rt, [pc, #imm]`: read constant word from image.
                if (in.op == A32_LDR && m.addr_mode == A32M_LITERAL && in.nops >= 1 &&
                    in.ops[0].kind == A32O_REG && in.ops[0].reg_class == A32R_GPR && in.ops[0].reg < 15u) {
                    const u64 lit_va = in.target != ~0ull ? in.target : (u64)m.imm;
                    const Rva lit_rva = image_rva(img, lit_va);
                    bool ok = false;
                    const u32 word = rd32_img(img, lit_rva, &ok);
                    if (ok) {
                        t->r[in.ops[0].reg] = { (i64)word, A32V_CONST };
                        return;
                    }
                }
            }
            if (in.mem_access == MEM_READ) {
                if (in.nops >= 1 && in.ops[0].kind == A32O_REG && in.ops[0].reg < 15u)
                    t->r[in.ops[0].reg] = { 0, A32V_UNK };
                if (in.op == A32_LDRD) {
                    if (in.nops >= 3 && in.ops[1].kind == A32O_REG && in.ops[1].reg < 15u)
                        t->r[in.ops[1].reg] = { 0, A32V_UNK };
                    else if (in.nops == 2 && in.ops[0].kind == A32O_REG && in.ops[0].reg + 1u < 15u)
                        t->r[in.ops[0].reg + 1u] = { 0, A32V_UNK };
                }
            }
            return;
        }
        default:
            break;
    }

    for (u32 r = 0; r < 15u; ++r)
        if ((d->wr >> r) & 1u) t->r[r] = { 0, A32V_UNK };
}

void arm32_find_saves(const Decompiler* dc, const Arm32FuncCode* c, Arm32Save* out) {
    memset(out, 0, sizeof(*out));
    const Analysis* a = dc->an;
    const u32 n = c->nblocks;
    if (!n) return;
    const u32 entry = a->funcs[c->func].entry_block - c->first_block;
    if (entry >= n) return;

    // Forward pass: registers possibly modified on some path from function entry before each block.
    const u64 mark = dc->arena.used;
    u64* mod_in = arena_push_array<u64>(&const_cast<Decompiler*>(dc)->arena, n);
    if (!mod_in) return;
    memset(mod_in, 0, n * sizeof(u64));
    for (u32 iter = 0; iter < 64; ++iter) {
        bool changed = false;
        for (u32 b = 0; b < n; ++b) {
            u64 m = mod_in[b];
            for (u32 i = c->blk_insn[b]; i < c->blk_insn[b + 1]; ++i) m |= c->insns[i].wr;
            const Block& blk = a->blocks[c->first_block + b];
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                if (to < n && (mod_in[to] | m) != mod_in[to]) { mod_in[to] |= m; changed = true; }
            }
        }
        if (!changed) break;
    }

    // Track candidate dummy alignment pushes (`push {r3, lr}` where r0..r3 is pushed solely for 8-byte alignment).
    i64 align_off[4] = {};
    u8 align_reg[4] = {};
    u32 nalign = 0;
    i64 min_addr_taken = 1 << 20;

    for (u32 b = 0; b < n; ++b) {
        if (!c->entry[b].valid) continue;
        Arm32Track t = c->entry[b];
        u64 m = mod_in[b];
        for (u32 i = c->blk_insn[b]; i < c->blk_insn[b + 1]; ++i) {
            const Arm32DInsn& d = c->insns[i];
            const Arm32Insn& in = d.in;
            if (!d.ok) continue;

            // Detect stack address taken (`ADD Rd, sp_reg, #imm`) so variadic register saves are never mistaken for alignment pushes.
            if (in.op == A32_ADD && in.cond == A32C_AL && in.nops >= 2 &&
                in.ops[0].kind == A32O_REG && in.ops[0].reg != A32_SP) {
                const Arm32Operand& s1 = in.nops >= 3 ? in.ops[1] : in.ops[0];
                const Arm32Operand& s2 = in.nops >= 3 ? in.ops[2] : in.ops[1];
                if (s1.kind == A32O_REG && s1.reg < 15u && t.r[s1.reg].kind == A32V_SP && s2.kind == A32O_IMM) {
                    const i64 ao = t.r[s1.reg].v + s2.imm;
                    if (ao < min_addr_taken) min_addr_taken = ao;
                }
            }

            if (in.cond == A32C_AL) {
                if (in.op == A32_PUSH && t.r[A32_SP].kind == A32V_SP) {
                    const u32 cnt = popcnt16(in.reglist);
                    const i64 base = t.r[A32_SP].v - (i64)cnt * 4;
                    const bool has_saved = (in.reglist & ((1u << A32_LR) | 0x0FF0u)) != 0u;
                    u32 idx = 0;
                    for (u8 r = 0; r < 16u; ++r) {
                        if (!(in.reglist & (1u << r))) continue;
                        const i64 slot = base + (i64)idx * 4;
                        ++idx;
                        if (is_callee_saved_gpr(r) && !((m >> r) & 1u)) {
                            add_save(out, slot, r, 4);
                        } else if (b == entry && r < 4u && has_saved && !((m >> r) & 1u) && nalign < 4u &&
                                   t.r[A32_SP].v <= 0) {
                            align_off[nalign] = slot;
                            align_reg[nalign] = r;
                            ++nalign;
                        }
                    }
                } else if (in.op == A32_STM && in.nops >= 1 && in.ops[0].reg < 15u &&
                           t.r[in.ops[0].reg].kind == A32V_SP) {
                    const u32 cnt = popcnt16(in.reglist);
                    const i64 base = ldm_stm_start(t.r[in.ops[0].reg].v, in.ops[0].addr_mode, cnt, 4);
                    u32 idx = 0;
                    for (u8 r = 0; r < 16u; ++r) {
                        if (!(in.reglist & (1u << r))) continue;
                        const i64 slot = base + (i64)idx * 4;
                        ++idx;
                        if (is_callee_saved_gpr(r) && !((m >> r) & 1u)) add_save(out, slot, r, 4);
                    }
                } else if (in.op == A32_VPUSH && in.nops >= 1 && t.r[A32_SP].kind == A32V_SP) {
                    const u32 esz = in.ops[0].reg_class == A32R_D ? 8u : 4u;
                    const i64 base = t.r[A32_SP].v - (i64)in.ops[0].shift_amt * (i64)esz;
                    for (u32 j = 0; j < in.ops[0].shift_amt; ++j) {
                        const u8 dr = in.ops[0].reg_class == A32R_D ? (u8)(in.ops[0].reg + j)
                                                                    : (u8)((in.ops[0].reg + j) >> 1);
                        if (is_callee_saved_dreg(dr) && !((m >> (A32_D0 + dr)) & 1u))
                            add_save(out, base + (i64)j * (i64)esz, (u8)(A32_D0 + dr), (u8)esz);
                    }
                } else if (in.op == A32_STR && in.nops >= 2 && in.ops[0].kind == A32O_REG &&
                           in.ops[1].kind == A32O_MEM && in.ops[1].idx_reg == 0xFFu &&
                           in.ops[1].reg < 15u && t.r[in.ops[1].reg].kind == A32V_SP) {
                    const u8 r = in.ops[0].reg;
                    const i64 slot = t.r[in.ops[1].reg].v + (in.ops[1].addr_mode == A32M_POST ? 0 : in.ops[1].imm);
                    if (is_callee_saved_gpr(r) && !((m >> r) & 1u)) add_save(out, slot, r, 4);
                } else if (in.op == A32_STRD && in.nops >= 2) {
                    const int mi = in.nops >= 3 ? 2 : 1;
                    if (in.ops[mi].kind == A32O_MEM && in.ops[mi].idx_reg == 0xFFu &&
                        in.ops[mi].reg < 15u && t.r[in.ops[mi].reg].kind == A32V_SP) {
                        const u8 r0 = in.ops[0].reg;
                        const u8 r1 = in.nops >= 3 ? in.ops[1].reg : (u8)(r0 + 1u);
                        const i64 slot = t.r[in.ops[mi].reg].v + (in.ops[mi].addr_mode == A32M_POST ? 0 : in.ops[mi].imm);
                        if (is_callee_saved_gpr(r0) && !((m >> r0) & 1u)) add_save(out, slot, r0, 4);
                        if (is_callee_saved_gpr(r1) && !((m >> r1) & 1u)) add_save(out, slot + 4, r1, 4);
                    }
                } else if (in.op == A32_VSTR && in.nops >= 2 && in.ops[0].kind == A32O_REG &&
                           in.ops[0].reg_class == A32R_D && in.ops[1].kind == A32O_MEM &&
                           in.ops[1].idx_reg == 0xFFu && in.ops[1].reg < 15u &&
                           t.r[in.ops[1].reg].kind == A32V_SP) {
                    const u8 dr = in.ops[0].reg;
                    const i64 slot = t.r[in.ops[1].reg].v + in.ops[1].imm;
                    if (is_callee_saved_dreg(dr) && !((m >> (A32_D0 + dr)) & 1u))
                        add_save(out, slot, (u8)(A32_D0 + dr), 8);
                }
            }
            m |= d.wr;
            arm32_track_step(dc, &t, &d);
        }
    }

    // Confirm dummy alignment pushes: never read directly via LDR/LDM and no stack address taken at/below the slot.
    if (nalign > 0) {
        bool slot_used[4] = {};
        for (u32 k = 0; k < nalign; ++k) {
            if (min_addr_taken <= align_off[k]) slot_used[k] = true;
        }
        for (u32 b = 0; b < n; ++b) {
            if (!c->entry[b].valid) continue;
            Arm32Track t = c->entry[b];
            for (u32 i = c->blk_insn[b]; i < c->blk_insn[b + 1]; ++i) {
                const Arm32DInsn& d = c->insns[i];
                const Arm32Insn& in = d.in;
                if (!d.ok) continue;
                if (in.mem_access == MEM_READ && in.op != A32_POP) {
                    const int mi = (in.op == A32_LDRD && in.nops >= 3) ? 2 : 1;
                    if (mi < (int)in.nops && in.ops[mi].kind == A32O_MEM && in.ops[mi].idx_reg == 0xFFu &&
                        in.ops[mi].reg < 15u && t.r[in.ops[mi].reg].kind == A32V_SP) {
                        const i64 lo = t.r[in.ops[mi].reg].v + (in.ops[mi].addr_mode == A32M_POST ? 0 : in.ops[mi].imm);
                        const i64 hi = lo + (in.mem_size ? (i64)in.mem_size : 4);
                        for (u32 k = 0; k < nalign; ++k)
                            if (lo < align_off[k] + 4 && hi > align_off[k]) slot_used[k] = true;
                    }
                }
                arm32_track_step(dc, &t, &d);
            }
        }
        for (u32 k = 0; k < nalign; ++k) {
            if (!slot_used[k]) add_save(out, align_off[k], align_reg[k], 4);
        }
    }

    const_cast<Decompiler*>(dc)->arena.used = mark;
}

bool arm32_code_load(Decompiler* dc, u32 func, Arm32FuncCode* c) {
    memset(c, 0, sizeof(*c));
    const Analysis* a = dc->an;
    if (func >= a->func_count) return false;
    const Func& fn = a->funcs[func];
    const Image* img = &a->prog->img;
    c->func = func;
    c->first_block = fn.first_block;
    c->nblocks = fn.block_count;
    if (!c->nblocks) return true;

    u32 total = 0;
    for (u32 b = 0; b < c->nblocks; ++b) total += a->blocks[c->first_block + b].insn_count;

    c->insns = arena_push_array<Arm32DInsn>(&dc->arena, total ? total : 1u);
    c->blk_insn = arena_push_array<u32>(&dc->arena, c->nblocks + 1u);
    c->entry = arena_push_array<Arm32Track>(&dc->arena, c->nblocks);
    c->blk_fp_flags = arena_push_array<u8>(&dc->arena, c->nblocks);
    if (!c->insns || !c->blk_insn || !c->entry || !c->blk_fp_flags) return false;

    // 1. Decode every instruction per block using per-instruction ISA (`an_isa_at`) and Thumb IT state.
    u32 pos = 0;
    for (u32 b = 0; b < c->nblocks; ++b) {
        c->blk_insn[b] = pos;
        const Block& blk = a->blocks[c->first_block + b];
        u8 it_state = 0;
        u8 prev_isa = ISA_COUNT;
        for (u32 k = 0; k < blk.insn_count; ++k) {
            const Insn& ain = a->insns[blk.first_insn + k];
            Arm32DInsn& di = c->insns[pos++];
            memset(&di, 0, sizeof(di));
            di.rva = ain.rva;
            di.target = ain.target;
            di.flow = ain.flow;
            const u8 isa = an_isa_at(a, ain.rva);
            const bool thumb = isa == ISA_THUMB;
            di.isa = isa;
            if (isa != prev_isa) it_state = 0;
            prev_isa = isa;
            if (ain.rva < img->mem_size) {
                const u32 left = img->mem_size - ain.rva;
                const u32 avail = left < 4u ? left : 4u;
                const u32 len = arm32_decode_full(img->mem + ain.rva, avail, img->base + ain.rva,
                                                  thumb, &di.in, thumb ? &it_state : nullptr);
                di.ok = len != 0;
            }
            classify_insn(&di);
        }
    }
    c->blk_insn[c->nblocks] = pos;
    c->count = pos;

    // 2. Backward flag liveness pass.
    const u64 mark = dc->arena.used;
    u8* fl_in = arena_push_array<u8>(&dc->arena, c->nblocks);
    u8* fl_out = arena_push_array<u8>(&dc->arena, c->nblocks);
    if (fl_in && fl_out) {
        for (u32 iter = 0; iter < 64; ++iter) {
            bool changed = false;
            for (u32 b = c->nblocks; b-- > 0;) {
                const Block& blk = a->blocks[c->first_block + b];
                u8 live = 0;
                for (u32 e = 0; e < blk.edge_count; ++e) {
                    const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                    if (to < c->nblocks) live |= fl_in[to];
                }
                fl_out[b] = live;
                for (u32 i = c->blk_insn[b + 1]; i-- > c->blk_insn[b];) {
                    const Arm32DInsn& di = c->insns[i];
                    live = (u8)((live & ~di.fl_write) | di.fl_read);
                }
                if (live != fl_in[b]) { fl_in[b] = live; changed = true; }
            }
            if (!changed) break;
        }
        for (u32 b = 0; b < c->nblocks; ++b) {
            u8 live = fl_out[b];
            for (u32 i = c->blk_insn[b + 1]; i-- > c->blk_insn[b];) {
                Arm32DInsn& di = c->insns[i];
                di.live_after = live;
                live = (u8)((live & ~di.fl_write) | di.fl_read);
            }
        }
    }

    // 3. Forward FP-flags propagation (`VMRS APSR_nzcv, FPSCR` vs integer flag writers).
    {
        u8* fp_out = arena_push_array<u8>(&dc->arena, c->nblocks);
        if (fp_out) {
            for (u32 iter = 0; iter < 32; ++iter) {
                bool changed = false;
                for (u32 b = 0; b < c->nblocks; ++b) {
                    u8 fp = c->blk_fp_flags[b];
                    for (u32 i = c->blk_insn[b]; i < c->blk_insn[b + 1]; ++i) {
                        const Arm32DInsn& di = c->insns[i];
                        if (!di.ok) continue;
                        if (di.in.op == A32_VMRS && di.in.nops >= 1 && di.in.ops[0].reg_class == A32R_SYS) fp = 1;
                        else if (di.fl_write) fp = 0;
                    }
                    fp_out[b] = fp;
                    const Block& blk = a->blocks[c->first_block + b];
                    for (u32 e = 0; e < blk.edge_count; ++e) {
                        const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                        if (to < c->nblocks && (c->blk_fp_flags[to] | fp) != c->blk_fp_flags[to]) {
                            c->blk_fp_flags[to] |= fp;
                            changed = true;
                        }
                    }
                }
                if (!changed) break;
            }
        }
    }

    // 4. Forward abstract stack / FP / constant tracking.
    const u32 entry_b = fn.entry_block - c->first_block;
    if (entry_b < c->nblocks) {
        u32* wl = arena_push_array_raw<u32>(&dc->arena, c->nblocks);
        u8* in_wl = arena_push_array<u8>(&dc->arena, c->nblocks);
        if (wl && in_wl) {
            Arm32Track init = {};
            init.valid = 1;
            init.r[A32_SP] = { 0, A32V_SP };
            c->entry[entry_b] = init;
            u32 qh = 0, qt = 0, qcnt = 0;
            wl[qt] = entry_b;
            qt = (qt + 1u) % c->nblocks;
            ++qcnt;
            in_wl[entry_b] = 1;
            u32 steps = 0;
            const u32 max_steps = c->nblocks * 16u + 64u;
            while (qcnt && steps++ < max_steps) {
                const u32 b = wl[qh];
                qh = (qh + 1u) % c->nblocks;
                --qcnt;
                in_wl[b] = 0;
                Arm32Track t = c->entry[b];
                const u32 end = c->blk_insn[b + 1];
                for (u32 i = c->blk_insn[b]; i < end; ++i) arm32_track_step(dc, &t, &c->insns[i]);
                const Block& blk = a->blocks[c->first_block + b];
                if ((blk.flags & BLK_RET) && t.r[A32_SP].kind == A32V_SP && t.r[A32_SP].v != 0) ++c->bad_rets;
                for (u32 e = 0; e < blk.edge_count; ++e) {
                    const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                    if (to >= c->nblocks) continue;
                    if (track_join(&c->entry[to], t, &c->conflicts) && !in_wl[to] && qcnt < c->nblocks) {
                        wl[qt] = to;
                        qt = (qt + 1u) % c->nblocks;
                        ++qcnt;
                        in_wl[to] = 1;
                    }
                }
            }
        }
    }

    dc->arena.used = mark;

    // 5. Callee-saved register spill detection.
    arm32_find_saves(dc, c, &c->saves);
    return true;
}

void arm32_summarize(Decompiler* d, u32 func, FuncSummary* out) {
    const Analysis* a = d->an;
    const CallConvDesc* cc = abi_cc(d->cc);
    if (func >= a->func_count) return;
    const u64 mark = d->arena.used;

    Arm32FuncCode c;
    if (!arm32_code_load(d, func, &c)) {
        d->arena.used = mark;
        return;
    }

    const u32 n = c.nblocks;
    const u32 n1 = n ? n : 1u;
    const u32 entry = a->funcs[func].entry_block - c.first_block;

    u64* use = arena_push_array<u64>(&d->arena, n1);
    u64* def = arena_push_array<u64>(&d->arena, n1);
    u64* live = arena_push_array<u64>(&d->arena, n1);
    u8* r0_out = arena_push_array<u8>(&d->arena, n1);
    u8* r1_out = arena_push_array<u8>(&d->arena, n1);
    u8* d0_out = arena_push_array<u8>(&d->arena, n1);
    u8* ret_blk = arena_push_array<u8>(&d->arena, n1);
    u8* tail_ret = arena_push_array<u8>(&d->arena, n1);
    u8* tail_ret_sz = arena_push_array<u8>(&d->arena, n1);
    if (!use || !def || !live || !r0_out || !r1_out || !d0_out || !ret_blk || !tail_ret || !tail_ret_sz) {
        d->arena.used = mark;
        return;
    }

    u64 written = 0;
    u32 stack_args = 0;
    u8 va_spilled = 0;      // bits 0..3: unmodified R0..R3 stored at [-4*(4-k)]
    bool va_addr = false;
    i64 va_addr_min = 1 << 20;

    // 1. Per-block use/def, stack args, variadic spill detection, written mask, and return register state.
    for (u32 b = 0; b < n; ++b) {
        const Block& ab = a->blocks[c.first_block + b];
        if (ab.flags & BLK_INDIRECT) written = ~0ull;
        u64 bu = 0, bd = 0;
        u8 r0s = 0, r1s = 0, d0s = 0;
        Arm32Track t = c.entry[b];
        const u32 end = c.blk_insn[b + 1];
        for (u32 i = c.blk_insn[b]; i < end; ++i) {
            const Arm32DInsn& di = c.insns[i];
            const Arm32Insn& in = di.in;
            if (!di.ok) { written = ~0ull; continue; }

            // Direct / indirect calls and tail jumps.
            const bool is_call = di.flow == FLOW_CALL || di.flow == FLOW_CALL_IND || di.flow == FLOW_CALL_NORET;
            const bool is_tail_br = (di.flow == FLOW_JMP && (ab.flags & BLK_TAILCALL)) ||
                                    (di.flow == FLOW_JMP_IND && !(ab.flags & BLK_SWITCH) && !ab.edge_count);
            if (is_call || is_tail_br) {
                u64 cu = 0;
                u64 cw = cc->volatile_mask;
                Rva trva = RVA_NONE;
                const u32 cfn = call_target_func(d, di, &trva);
                if (in.ops[0].kind == A32O_REG && in.ops[0].reg < 15u) cu |= 1ull << in.ops[0].reg;
                if (cfn != NONE && cfn != func) {
                    const FuncSummary* cs = decomp_summary(d, cfn);
                    if (cs && cs->state == 2) {
                        const u32 named = cs->va_fixed ? cs->va_fixed : 1u;
                        const u32 na = cs->variadic && cs->int_args > named ? named : cs->int_args;
                        for (u32 k = 0; k < na && k < cc->int_arg_count; ++k)
                            if ((cs->int_mask >> k) & 1u) cu |= 1ull << cc->int_args[k];
                        for (u32 k = 0; k < cc->float_arg_count && k < 8u; ++k)
                            if ((cs->float_mask >> k) & 1u) cu |= 1ull << cc->float_args[k];
                        cw = cs->written;
                        if (is_tail_br) {
                            ret_blk[b] = 1;
                            tail_ret[b] = cs->ret;
                            tail_ret_sz[b] = cs->ret_size;
                            if (t.valid && t.r[A32_SP].kind == A32V_SP && t.r[A32_SP].v == 0 && cs->stack_args > stack_args) {
                                stack_args = cs->stack_args;
                                for (u32 sl = 0; sl < 16u; ++sl)
                                    if (out->stack_width[sl] < cs->stack_width[sl]) out->stack_width[sl] = cs->stack_width[sl];
                            }
                        }
                    }
                    cu |= proto_arg_mask(d, a->funcs[cfn].start);
                } else if (trva != RVA_NONE) {
                    cu |= proto_arg_mask(d, trva);
                    if (is_tail_br) {
                        const DecompProto* p = decomp_proto_ref(d, trva);
                        ret_blk[b] = 1;
                        if (p && p->ret != RET_UNKNOWN) {
                            tail_ret[b] = p->ret;
                            tail_ret_sz[b] = p->ret_size;
                        }
                    }
                } else if (is_tail_br) {
                    // Indirect tail call (`bx r3`): forwards untouched earlier arg regs and returns whatever callee returns.
                    ret_blk[b] = 1;
                    r0s = 3;
                    r1s = 2;
                    d0s = 2;
                }
                if (is_tail_br && tail_ret[b] == RET_UNKNOWN) {
                    r1s = 2;
                }
                bu |= cu & ~bd;
                if (is_call && in.cond == A32C_AL) bd |= cw & cc->volatile_mask;
                written |= cw;
                if (is_call) {
                    if (cfn != NONE && cfn != func) {
                        const FuncSummary* cs = decomp_summary(d, cfn);
                        if (cs && cs->state == 2) {
                            if (cs->written & (1ull << A32_R0)) r0s = cs->ret == RET_INT ? 3 : 2;
                            if (cs->written & (1ull << A32_R1)) r1s = (cs->ret == RET_INT && cs->ret_size == 8) ? 1 : 2;
                            if (cs->written & (1ull << A32_D0)) d0s = cs->ret == RET_FLOAT ? 3 : 2;
                        } else {
                            r0s = 2; r1s = 2; d0s = 2;
                        }
                    } else {
                        const DecompProto* p = trva != RVA_NONE ? decomp_proto_ref(d, trva) : nullptr;
                        if (p && p->ret != RET_UNKNOWN) {
                            r0s = p->ret == RET_INT ? 3 : 2;
                            r1s = (p->ret == RET_INT && p->ret_size == 8) ? 1 : 2;
                            d0s = p->ret == RET_FLOAT ? 3 : 2;
                        } else {
                            r0s = 2; r1s = 2; d0s = 2;
                        }
                    }
                }
                arm32_track_step(d, &t, &di);
                continue;
            }

            // Filter out callee-saved spill saves/restores from `iu` so saves never pollute liveness.
            u64 iu = di.use;
            u64 id = di.def;
            if (in.op == A32_PUSH && t.valid && t.r[A32_SP].kind == A32V_SP) {
                const u32 cnt = popcnt16(in.reglist);
                const i64 base = t.r[A32_SP].v - (i64)cnt * 4;
                u32 idx = 0;
                for (u8 r = 0; r < 16u; ++r) {
                    if (!(in.reglist & (1u << r))) continue;
                    const i64 slot = base + (i64)idx * 4;
                    ++idx;
                    if (arm32_is_save_slot(&c.saves, slot, r, 4)) iu &= ~(1ull << r);
                    // Variadic push of trailing arg reg `r` to `-4 * (4 - r)`.
                    if (r < 4u && slot == -4 * (i64)(4 - r) && !((bd >> r) & 1u)) va_spilled |= (u8)(1u << r);
                }
            } else if (in.op == A32_STM && t.valid && in.nops >= 1 && in.ops[0].reg < 15u &&
                       t.r[in.ops[0].reg].kind == A32V_SP) {
                const u32 cnt = popcnt16(in.reglist);
                const i64 base = ldm_stm_start(t.r[in.ops[0].reg].v, in.ops[0].addr_mode, cnt, 4);
                u32 idx = 0;
                for (u8 r = 0; r < 16u; ++r) {
                    if (!(in.reglist & (1u << r))) continue;
                    const i64 slot = base + (i64)idx * 4;
                    ++idx;
                    if (arm32_is_save_slot(&c.saves, slot, r, 4)) iu &= ~(1ull << r);
                    if (r < 4u && slot == -4 * (i64)(4 - r) && !((bd >> r) & 1u)) va_spilled |= (u8)(1u << r);
                }
            } else if (in.op == A32_VPUSH && t.valid && in.nops >= 1 && t.r[A32_SP].kind == A32V_SP) {
                const u32 esz = in.ops[0].reg_class == A32R_D ? 8u : 4u;
                const i64 base = t.r[A32_SP].v - (i64)in.ops[0].shift_amt * (i64)esz;
                for (u32 j = 0; j < in.ops[0].shift_amt; ++j) {
                    const u8 dr = in.ops[0].reg_class == A32R_D ? (u8)(in.ops[0].reg + j)
                                                                : (u8)((in.ops[0].reg + j) >> 1);
                    if (arm32_is_save_slot(&c.saves, base + (i64)j * (i64)esz, (u8)(A32_D0 + dr), (u8)esz))
                        iu &= ~(1ull << (A32_D0 + dr));
                }
            } else if (in.op == A32_STR && t.valid && in.nops >= 2 && in.ops[0].kind == A32O_REG &&
                       in.ops[1].kind == A32O_MEM && in.ops[1].idx_reg == 0xFFu &&
                       in.ops[1].reg < 15u && t.r[in.ops[1].reg].kind == A32V_SP) {
                const u8 r = in.ops[0].reg;
                const i64 slot = t.r[in.ops[1].reg].v + (in.ops[1].addr_mode == A32M_POST ? 0 : in.ops[1].imm);
                if (arm32_is_save_slot(&c.saves, slot, r, 4)) iu &= ~(1ull << r);
                if (r < 4u && slot == -4 * (i64)(4 - r) && !((bd >> r) & 1u)) va_spilled |= (u8)(1u << r);
            } else if (in.op == A32_VSTR && t.valid && in.nops >= 2 && in.ops[0].kind == A32O_REG &&
                       in.ops[0].reg_class == A32R_D && in.ops[1].kind == A32O_MEM &&
                       in.ops[1].idx_reg == 0xFFu && in.ops[1].reg < 15u &&
                       t.r[in.ops[1].reg].kind == A32V_SP) {
                const u8 dr = in.ops[0].reg;
                const i64 slot = t.r[in.ops[1].reg].v + in.ops[1].imm;
                if (arm32_is_save_slot(&c.saves, slot, (u8)(A32_D0 + dr), 8)) iu &= ~(1ull << (A32_D0 + dr));
            }

            // Detect `va_start` stack address computation (`ADD Rd, sp_reg, #imm`).
            if (t.valid && in.op == A32_ADD && in.nops >= 2 && in.ops[0].kind == A32O_REG && in.ops[0].reg != A32_SP) {
                const Arm32Operand& s1 = in.nops >= 3 ? in.ops[1] : in.ops[0];
                const Arm32Operand& s2 = in.nops >= 3 ? in.ops[2] : in.ops[1];
                if (s1.kind == A32O_REG && s1.reg < 15u && t.r[s1.reg].kind == A32V_SP && s2.kind == A32O_IMM) {
                    const i64 so = t.r[s1.reg].v + s2.imm;
                    if (so >= -16 && so < 0x400 && (so & 3) == 0) {
                        va_addr = true;
                        if (so < va_addr_min) va_addr_min = so;
                    }
                }
            }

            // Detect stack arguments at `entry_sp + off` (`off >= 0` on ARM32 since `stack_arg_offset == 0`).
            if (t.valid && (in.mem_access == MEM_READ || in.mem_access == MEM_WRITE) &&
                in.op != A32_PUSH && in.op != A32_POP && in.op != A32_VPUSH && in.op != A32_VPOP) {
                int mi = -1;
                for (u32 k = 0; k < in.nops && k < 5u; ++k)
                    if (in.ops[k].kind == A32O_MEM) { mi = (int)k; break; }
                if (mi >= 0 && in.ops[mi].idx_reg == 0xFFu && in.ops[mi].reg < 15u &&
                    t.r[in.ops[mi].reg].kind == A32V_SP) {
                    const i64 so = t.r[in.ops[mi].reg].v + (in.ops[mi].addr_mode == A32M_POST ? 0 : in.ops[mi].imm);
                    const u32 w = in.mem_size ? in.mem_size : 4u;
                    if (so >= 0 && so < 0x400) {
                        const u32 k2 = (u32)((so + (i64)w + 3) / 4);
                        if (k2 > stack_args) stack_args = k2;
                        for (u32 sl = (u32)(so / 4); sl < k2 && sl < 16u; ++sl) {
                            const u32 sw = (i64)sl * 4 == so && w < 4u ? w : 4u;
                            if (out->stack_width[sl] < sw) out->stack_width[sl] = (u8)sw;
                        }
                    }
                }
            }

            // Return register tracking.
            if (r0s == 3 && ((iu >> A32_R0) & 1u)) r0s = 2;
            if (d0s == 3 && ((iu >> A32_D0) & 1u)) d0s = 2;
            if ((di.wr >> A32_R0) & 1u) {
                if (!(in.op == A32_POP && arm32_is_save_slot(&c.saves, t.r[A32_SP].v, A32_R0, 4))) r0s = 1;
            }
            if ((di.wr >> A32_D0) & 1u) d0s = 1;
            if ((di.wr >> A32_R1) & 1u) {
                if (in.op == A32_POP) r1s = 2;
                else r1s = 1;
            } else if (((iu >> A32_R1) & 1u) && r1s == 1) {
                r1s = 2;
            }

            if (di.flow == FLOW_RET || is_predicated_ret(in)) ret_blk[b] = 1;

            bu |= iu & ~bd;
            bd |= id;
            written |= di.wr & ~(1ull << A32_SP);
            arm32_track_step(d, &t, &di);
        }
        use[b] = bu;
        def[b] = bd;
        r0_out[b] = r0s;
        r1_out[b] = r1s;
        d0_out[b] = d0s;
    }

    // 2. Finalize variadic detection before liveness (trailing contiguous arg spills + address taken).
    if (va_addr) {
        for (u32 k = 0; k < 4u; ++k) {
            const u8 need = (u8)(((1u << 4) - 1u) & ~((1u << k) - 1u));
            const i64 expected_off = -4 * (i64)(4u - k);
            if ((va_spilled & need) == need && va_addr_min == expected_off) {
                out->variadic = 1;
                out->va_fixed = (u8)k;
                break;
            }
        }
        if (!out->variadic && va_addr_min == 0) {
            out->variadic = 1;
            out->va_fixed = 4;
        }
    }

    // 3. Backward register liveness across blocks.
    for (u32 b = 0; b < n; ++b) live[b] = use[b];
    for (u32 iter = 0; iter < 64; ++iter) {
        bool changed = false;
        for (u32 b = n; b-- > 0;) {
            const Block& blk = a->blocks[c.first_block + b];
            u64 out_l = 0;
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - c.first_block;
                if (to < n) out_l |= live[to];
            }
            const u64 in_l = use[b] | (out_l & ~def[b]);
            if (in_l != live[b]) { live[b] = in_l; changed = true; }
        }
        if (!changed) break;
    }

    const u64 in_entry = entry < n ? live[entry] : 0ull;
    out->int_args = 0;
    out->int_mask = 0;
    for (u32 k = 0; k < cc->int_arg_count && k < 8u; ++k) {
        if ((in_entry >> cc->int_args[k]) & 1u) {
            out->int_args = (u8)(k + 1u);
            out->int_mask |= (u8)(1u << k);
        }
    }
    out->float_mask = 0;
    for (u32 k = 0; k < cc->float_arg_count && k < 8u; ++k) {
        if ((in_entry >> cc->float_args[k]) & 1u) out->float_mask |= (u8)(1u << k);
    }

    // 4. Integer argument widths (1, 2, or 4 bytes) for live entry args R0..R3.
    if (entry < n && out->int_mask) {
        u64* held = arena_push_array<u64>(&d->arena, n1);
        if (held) {
            u64 am = 0;
            for (u32 k = 0; k < 4u; ++k)
                if ((out->int_mask >> k) & 1u) am |= 1ull << k;
            held[entry] = am;
            for (u32 iter = 0; iter < 64; ++iter) {
                bool changed = false;
                for (u32 b = 0; b < n; ++b) {
                    const u64 ho = held[b] & ~def[b];
                    if (!ho) continue;
                    const Block& blk = a->blocks[c.first_block + b];
                    for (u32 e = 0; e < blk.edge_count; ++e) {
                        const u32 to = a->edges[blk.first_edge + e].to - c.first_block;
                        if (to < n && (held[to] | ho) != held[to]) { held[to] |= ho; changed = true; }
                    }
                }
                if (!changed) break;
            }
            for (u32 b = 0; b < n; ++b) {
                u64 m = held[b];
                for (u32 i = c.blk_insn[b]; i < c.blk_insn[b + 1] && m; ++i) {
                    const Arm32DInsn& di = c.insns[i];
                    const Arm32Insn& in = di.in;
                    if (!di.ok) break;
                    if (di.use & m) {
                        u8 w = 4;
                        if (in.op == A32_UXTB || in.op == A32_SXTB || in.op == A32_STRB) w = 1;
                        else if (in.op == A32_UXTH || in.op == A32_SXTH || in.op == A32_STRH) w = 2;
                        for (u32 k = 0; k < 4u; ++k) {
                            if (!((di.use & m) & (1ull << k))) continue;
                            // For STRB/STRH, base register still needs full 4-byte pointer width.
                            u8 rk_w = w;
                            if ((in.op == A32_STRB || in.op == A32_STRH) && in.nops >= 2 &&
                                in.ops[1].kind == A32O_MEM && (in.ops[1].reg == k || in.ops[1].idx_reg == k))
                                rk_w = 4;
                            if (out->int_width[k] < rk_w) out->int_width[k] = rk_w;
                        }
                    }
                    if (di.flow == FLOW_CALL || di.flow == FLOW_CALL_IND || di.flow == FLOW_CALL_NORET) {
                        Rva trva = RVA_NONE;
                        const u32 cfn = call_target_func(d, di, &trva);
                        const FuncSummary* cs = (cfn != NONE && cfn != func) ? decomp_summary(d, cfn) : nullptr;
                        if (cs && cs->state == 2) {
                            for (u32 k = 0; k < 4u; ++k)
                                if (((m >> k) & 1u) && cs->int_width[k] > out->int_width[k])
                                    out->int_width[k] = cs->int_width[k];
                        }
                        m &= ~cc->volatile_mask;
                    } else {
                        m &= ~di.def;
                    }
                }
            }
            for (u32 k = 0; k < 4u; ++k) {
                if (((out->int_mask >> k) & 1u) && !out->int_width[k]) out->int_width[k] = 4;
            }
        }
    }

    // 5. Pointer-argument byte extents (`arg_extent[0..3]`).
    if (entry < n && out->int_args) {
        A32BlkPtr* pin = arena_push_array_raw<A32BlkPtr>(&d->arena, n);
        u8* dirty = arena_push_array<u8>(&d->arena, n);
        u8* reached = arena_push_array<u8>(&d->arena, n);
        if (pin && dirty && reached) {
            for (u32 b = 0; b < n; ++b)
                for (u32 g = 0; g < 16u; ++g) pin[b].r[g] = { A32_ARG_TOP, 0 };
            for (u32 g = 0; g < 16u; ++g) pin[entry].r[g] = { A32_ARG_UNK, 0 };
            for (u32 k = 0; k < out->int_args && k < 4u; ++k) pin[entry].r[k] = { (u8)k, 0 };
            reached[entry] = 1;
            dirty[entry] = 1;

            auto step_ptr = [&](u32 b, A32BlkPtr* cur, u16* ext) {
                for (u32 i = c.blk_insn[b]; i < c.blk_insn[b + 1]; ++i) {
                    const Arm32DInsn& di = c.insns[i];
                    const Arm32Insn& in = di.in;
                    if (!di.ok) {
                        for (u32 g = 0; g < 15u; ++g) cur->r[g] = { A32_ARG_UNK, 0 };
                        continue;
                    }
                    if (ext) {
                        if (in.op == A32_LDM || in.op == A32_STM) {
                            if (in.nops >= 1 && in.ops[0].reg < 15u && cur->r[in.ops[0].reg].arg < 4u) {
                                const u32 cnt = popcnt16(in.reglist);
                                const i64 st = ldm_stm_start(cur->r[in.ops[0].reg].off, in.ops[0].addr_mode, cnt, 4);
                                if (cnt) rec_extent(ext, cur->r[in.ops[0].reg].arg, st, cnt * 4u);
                            }
                        } else if (in.op == A32_VLDM || in.op == A32_VSTM) {
                            if (in.nops >= 2 && in.ops[0].reg < 15u && cur->r[in.ops[0].reg].arg < 4u) {
                                const u32 esz = in.ops[1].reg_class == A32R_D ? 8u : 4u;
                                const u32 bytes = in.ops[1].shift_amt * esz;
                                if (bytes) rec_extent(ext, cur->r[in.ops[0].reg].arg, cur->r[in.ops[0].reg].off, bytes);
                            }
                        } else if (in.mem_access == MEM_READ || in.mem_access == MEM_WRITE) {
                            for (u32 k = 0; k < in.nops && k < 5u; ++k) {
                                const Arm32Operand& o = in.ops[k];
                                if (o.kind != A32O_MEM || o.idx_reg != 0xFFu || o.addr_mode == A32M_LITERAL) continue;
                                if (o.reg < 15u && cur->r[o.reg].arg < 4u) {
                                    const i64 off = (i64)cur->r[o.reg].off + (o.addr_mode == A32M_POST ? 0 : o.imm);
                                    rec_extent(ext, cur->r[o.reg].arg, off, in.mem_size ? in.mem_size : 4u);
                                }
                            }
                        }
                        if (di.flow == FLOW_CALL || (di.flow == FLOW_JMP && (a->blocks[c.first_block + b].flags & BLK_TAILCALL))) {
                            Rva trva = RVA_NONE;
                            const u32 cfn = call_target_func(d, di, &trva);
                            if (cfn != NONE && cfn != func) {
                                const FuncSummary* cs = decomp_summary(d, cfn);
                                if (cs && cs->state == 2) {
                                    for (u32 k = 0; k < 4u; ++k)
                                        if (cur->r[k].arg < 4u && cs->arg_extent[k] > 0)
                                            rec_extent(ext, cur->r[k].arg, cur->r[k].off, cs->arg_extent[k]);
                                }
                            }
                        }
                    }
                    // Transition
                    if (di.flow == FLOW_CALL || di.flow == FLOW_CALL_IND || di.flow == FLOW_CALL_NORET) {
                        for (u32 g = 0; g < 15u; ++g)
                            if ((cc->volatile_mask >> g) & 1u) cur->r[g] = { A32_ARG_UNK, 0 };
                        continue;
                    }
                    bool handled = false;
                    if (in.cond == A32C_AL) {
                        if (in.op == A32_MOV && in.nops >= 2 && in.ops[0].kind == A32O_REG &&
                            in.ops[0].reg_class == A32R_GPR && in.ops[0].reg < 15u &&
                            in.ops[1].kind == A32O_REG && in.ops[1].reg_class == A32R_GPR &&
                            in.ops[1].reg < 15u && in.ops[1].shift == A32SH_NONE) {
                            cur->r[in.ops[0].reg] = cur->r[in.ops[1].reg];
                            handled = true;
                        } else if ((in.op == A32_ADD || in.op == A32_SUB) && in.nops >= 2 &&
                                   in.ops[0].kind == A32O_REG && in.ops[0].reg_class == A32R_GPR && in.ops[0].reg < 15u) {
                            const Arm32Operand& s1 = in.nops >= 3 ? in.ops[1] : in.ops[0];
                            const Arm32Operand& s2 = in.nops >= 3 ? in.ops[2] : in.ops[1];
                            if (s1.kind == A32O_REG && s1.reg_class == A32R_GPR && s1.reg < 15u && s2.kind == A32O_IMM) {
                                const A32PtrState src = cur->r[s1.reg];
                                if (src.arg < 4u) {
                                    const i64 noff = in.op == A32_ADD ? (i64)src.off + s2.imm : (i64)src.off - s2.imm;
                                    if (noff >= -A32_ARG_EXT_MAX && noff <= A32_ARG_EXT_MAX)
                                        cur->r[in.ops[0].reg] = { src.arg, (i32)noff };
                                    else
                                        cur->r[in.ops[0].reg] = { A32_ARG_UNK, 0 };
                                } else {
                                    cur->r[in.ops[0].reg] = { A32_ARG_UNK, 0 };
                                }
                                handled = true;
                            }
                        }
                    }
                    if (!handled) {
                        for (u32 m = (u32)(di.wr & 0x7FFFu); m; m &= m - 1u)
                            cur->r[__builtin_ctz(m)] = { A32_ARG_UNK, 0 };
                    }
                }
            };

            for (u32 iter = 0; iter < 32; ++iter) {
                bool changed = false;
                for (u32 b = 0; b < n; ++b) {
                    if (!reached[b] || !dirty[b]) continue;
                    dirty[b] = 0;
                    A32BlkPtr cur = pin[b];
                    step_ptr(b, &cur, nullptr);
                    const Block& blk = a->blocks[c.first_block + b];
                    for (u32 e = 0; e < blk.edge_count; ++e) {
                        const u32 to = a->edges[blk.first_edge + e].to - c.first_block;
                        if (to >= n) continue;
                        bool ech = false;
                        if (!reached[to]) { reached[to] = 1; ech = true; }
                        for (u32 g = 0; g < 15u; ++g)
                            if (ptr_meet(&pin[to].r[g], cur.r[g])) ech = true;
                        if (ech) { dirty[to] = 1; changed = true; }
                    }
                }
                if (!changed) break;
            }
            u16 ext[8] = {};
            for (u32 b = 0; b < n; ++b) {
                if (!reached[b]) continue;
                A32BlkPtr cur = pin[b];
                step_ptr(b, &cur, ext);
            }
            for (u32 k = 0; k < 4u; ++k)
                out->arg_extent[k] = ((out->int_mask >> k) & 1u) ? ext[k] : 0;
        }
    }

    // 6. Return kind (`RET_INT` / `RET_FLOAT` / `RET_VOID` / `RET_UNKNOWN`) and 8-byte `R1:R0` return detection.
    {
        u8* r0_in = arena_push_array<u8>(&d->arena, n1);
        u8* r1_in = arena_push_array<u8>(&d->arena, n1);
        u8* d0_in = arena_push_array<u8>(&d->arena, n1);
        bool ret_int = false, ret_flt = false, ret_r1 = false;
        bool r0_all = true, d0_all = true, r1_all = true, any_ret = false;
        if (r0_in && r1_in && d0_in) {
            if (entry < n) { r0_in[entry] = 2; r1_in[entry] = 2; d0_in[entry] = 2; }
            for (u32 iter = 0; iter < 64; ++iter) {
                bool changed = false;
                for (u32 b = 0; b < n; ++b) {
                    const u8 o0 = r0_out[b] ? r0_out[b] : r0_in[b];
                    const u8 o1 = r1_out[b] ? r1_out[b] : r1_in[b];
                    const u8 od = d0_out[b] ? d0_out[b] : d0_in[b];
                    const Block& blk = a->blocks[c.first_block + b];
                    for (u32 e = 0; e < blk.edge_count; ++e) {
                        const u32 to = a->edges[blk.first_edge + e].to - c.first_block;
                        if (to >= n) continue;
                        if ((r0_in[to] | o0) != r0_in[to]) { r0_in[to] |= o0; changed = true; }
                        if ((r1_in[to] | o1) != r1_in[to]) { r1_in[to] |= o1; changed = true; }
                        if ((d0_in[to] | od) != d0_in[to]) { d0_in[to] |= od; changed = true; }
                    }
                }
                if (!changed) break;
            }
            for (u32 b = 0; b < n; ++b) {
                if (!ret_blk[b]) continue;
                any_ret = true;
                if (tail_ret[b] != RET_UNKNOWN) {
                    if (tail_ret[b] == RET_INT) {
                        ret_int = true;
                        d0_all = false;
                        if (tail_ret_sz[b] != 8) r1_all = false;
                    } else if (tail_ret[b] == RET_FLOAT) {
                        ret_flt = true;
                        r0_all = false;
                        r1_all = false;
                    } else {
                        r0_all = false; d0_all = false; r1_all = false;
                    }
                    continue;
                }
                const u8 v0 = r0_out[b] ? r0_out[b] : r0_in[b];
                const u8 v1 = r1_out[b] ? r1_out[b] : r1_in[b];
                const u8 vd = d0_out[b] ? d0_out[b] : d0_in[b];
                const bool iok = (v0 & 1u) != 0u;
                const bool fok = (vd & 1u) != 0u;
                if (iok) ret_int = true; else r0_all = false;
                if (fok) ret_flt = true; else d0_all = false;
                if (v1 != 1u) r1_all = false;
            }
            ret_r1 = any_ret && ret_int && r1_all;
        }
        if (ret_flt && d0_all && !r0_all) out->ret = RET_FLOAT;
        else if (ret_int) out->ret = RET_INT;
        else if (ret_flt) out->ret = RET_FLOAT;
        else out->ret = any_ret ? RET_VOID : RET_UNKNOWN;
        out->ret_size = (out->ret == RET_INT && ret_r1) ? 8 : 0;
    }

    out->stack_args = (u8)(stack_args > 32u ? 32u : stack_args);
    out->written = written;
    out->noreturn = (a->funcs[func].flags & FN_NORETURN) ? 1 : 0;

    d->arena.used = mark;
}
