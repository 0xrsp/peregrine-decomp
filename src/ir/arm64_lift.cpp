// AArch64 (ARM64) -> PIR pre-SSA lifter (Phase B.3). Mirrors src/ir/lift.cpp cleanly without any x86/Zydis
// or VIXL header dependencies: uses pure-POD Arm64Insn + Arm64Code (SP/FP/ADRP tracking, lazy NZCV, saves).
#include "ir/arm64_code.h"
#include "analysis/dynimport.h"
#include <stdio.h>
#include <string.h>

namespace {

struct A64SlotKey {
    i32 off;
    u32 size;
    u32 loc;
    bool read;
};

struct A64PendingStub {
    u32 block;
    Rva target;
    Arm64Track t;
};

struct A64Group {
    i32 lo, hi;
    u32 loc;
    bool escaped;
};

struct A64CallSite {
    u8 kind;                        // Arm64CalleeKind
    u32 func;
    const Import* imp;
    Rva target;                     // function start / import slot / RVA_NONE
    u32 tval;                       // target value
    bool noreturn;
};

struct A64Lift {
    PirFunc* f;
    Decompiler* dc;
    Arm64Code* c;
    Arm64Track t;
    const Arm64DInsn* d;
    u32 blk;
    u32 mem;                        // V_LOC value of memory
    u32 flags;                      // V_LOC value of NZCV flags
    Vec<A64SlotKey> slots;          // provisional stack slots (off, size)
    Vec<u32> slot_ops;              // COPY ops touching provisional slots (group_slots rewrites them)
    i32 written[32];                // stack offsets written since last call in this block
    u8 wsize[32];                   // store sizes
    u32 nwritten;
    u64 wmask;                      // PIR registers (0..62) written since last call in this block
    bool blk_call;                  // this block contains a call
    u8 kept_ret;                    // since last call: 1 = X0, 2 = V0 kept through a call that never wrote them
    bool last_flags_fp;             // true when most recent flag setter in this block was FCMP/FCCMP
    // Intra-block CCMP / CCMN / FCCMP chain state for exact short-circuit boolean reconstruction.
    bool ccmp_active;
    u8 ccmp_nzcv;
    u32 ccmp_guard;                 // 1-byte boolean condition guarding the conditional compare
    Vec<A64PendingStub> stubs;
};

// ---- emitting helpers ----

u32 place(A64Lift* L, u32 op) {
    if (op == NONE) return NONE;
    PirFunc* f = L->f;
    PirOp& o = f->ops.data[op];
    o.block = L->blk;
    o.addr = L->d ? L->d->rva : RVA_NONE;
    vec_push(&f->order, op);
    ++f->blocks.data[L->blk].count;
    if (o.dst != NONE && f->vals.data[o.dst].kind == V_SSA) f->vals.data[o.dst].def = op;
    return op;
}

u32 emit(A64Lift* L, u16 kind, u8 size, u32 dst, u32 n, u32 a = NONE, u32 b = NONE, u32 c = NONE) {
    const u32 s[3] = { a, b, c };
    return place(L, pir_op(L->f, kind, size, dst, s, n));
}

u32 tmp(A64Lift* L, u16 kind, u8 size, u32 n, u32 a = NONE, u32 b = NONE, u32 c = NONE) {
    const u32 dst = pir_new_val(L->f, V_SSA, size, NONE);
    emit(L, kind, size, dst, n, a, b, c);
    return dst;
}

u32 tmp_aux(A64Lift* L, u16 kind, u8 size, u8 aux, u16 aux2, u32 n, u32 a = NONE, u32 b = NONE, u32 c = NONE) {
    const u32 dst = pir_new_val(L->f, V_SSA, size, NONE);
    const u32 op = emit(L, kind, size, dst, n, a, b, c);
    if (op != NONE) {
        L->f->ops.data[op].aux = aux;
        L->f->ops.data[op].aux2 = aux2;
    }
    return dst;
}

u32 cst(A64Lift* L, u64 c, u32 size) { return pir_const(L->f, c, (u8)size); }
u32 vsize(const A64Lift* L, u32 v) { return L->f->vals.data[v].size; }
u32 stack_const(A64Lift* L, i64 off) { return pir_stack_const(L->f, off, 8); }
u32 undef(A64Lift* L, u32 size) { return tmp(L, P_UNDEF, (u8)size, 0); }

u32 trunc(A64Lift* L, u32 v, u32 size, u32 off = 0) {
    if (vsize(L, v) == size && !off) return v;
    if (pir_is_int(L->f, v)) return cst(L, off >= 8 ? 0 : (pir_cval(L->f, v) >> (off * 8)), size);
    return tmp_aux(L, P_TRUNC, (u8)size, 0, (u16)off, 1, v);
}

u32 zext(A64Lift* L, u32 v, u32 size) {
    if (vsize(L, v) == size) return v;
    if (vsize(L, v) > size) return trunc(L, v, size);
    if (pir_is_int(L->f, v)) return cst(L, pir_cval(L->f, v), size);
    return tmp(L, P_ZEXT, (u8)size, 1, v);
}

u32 sext(A64Lift* L, u32 v, u32 size) {
    if (vsize(L, v) == size) return v;
    if (vsize(L, v) > size) return trunc(L, v, size);
    if (pir_is_int(L->f, v)) return cst(L, (u64)pir_sext(pir_cval(L->f, v), vsize(L, v)), size);
    return tmp(L, P_SEXT, (u8)size, 1, v);
}

u32 bin(A64Lift* L, u16 kind, u32 a, u32 b) { return tmp(L, kind, (u8)vsize(L, a), 2, a, b); }

u32 loc_val(A64Lift* L, u16 reg) {
    const u32 loc = pir_reg_loc(L->f, reg);
    return loc == NONE ? NONE : L->f->locs.data[loc].val;
}

u32 reg_loc_size(A64Lift* L, u16 reg) {
    const u32 loc = pir_reg_loc(L->f, reg);
    return loc == NONE ? 8u : L->f->locs.data[loc].size;
}

// ---- registers ----

u32 rd_gpr(A64Lift* L, u8 reg, u32 size, bool is_sp) {
    if (is_sp) {
        if (L->t.sp_known) return size == 8 ? stack_const(L, L->t.sp_delta) : trunc(L, stack_const(L, L->t.sp_delta), size);
        return trunc(L, loc_val(L, A64_SP), size);
    }
    if (reg == 31) return cst(L, 0, size);  // XZR / WZR
    if (size == 8 && L->t.r[reg].kind == A64V_SP) return stack_const(L, L->t.r[reg].v);
    return trunc(L, loc_val(L, reg), size);
}

u32 rd_reg_op(A64Lift* L, const Arm64Operand& o) {
    switch (o.reg_class) {
        case A64R_X:   return rd_gpr(L, o.reg, 8, false);
        case A64R_W:   return rd_gpr(L, o.reg, 4, false);
        case A64R_SP:  return rd_gpr(L, 31, 8, true);
        case A64R_WSP: return rd_gpr(L, 31, 4, true);
        case A64R_B:   return trunc(L, loc_val(L, (u16)(A64_V0 + (o.reg & 31u))), 1);
        case A64R_H:   return trunc(L, loc_val(L, (u16)(A64_V0 + (o.reg & 31u))), 2);
        case A64R_S:   return trunc(L, loc_val(L, (u16)(A64_V0 + (o.reg & 31u))), 4);
        case A64R_D:   return trunc(L, loc_val(L, (u16)(A64_V0 + (o.reg & 31u))), 8);
        case A64R_Q:
        case A64R_V:   return trunc(L, loc_val(L, (u16)(A64_V0 + (o.reg & 31u))), 16);
        default:       return undef(L, 8);
    }
}

void wr_gpr(A64Lift* L, u8 reg, u32 size, bool is_sp, u32 v) {
    if (is_sp) return;                      // SP is tracked via Arm64Track, not emitted as a register
    if (reg >= 31) return;                  // XZR / WZR writes are discarded
    const u32 lv = loc_val(L, reg);
    L->wmask |= 1ull << reg;
    if (size == 4) {
        // AArch64 32-bit W writes ALWAYS zero-extend to full 64-bit X!
        v = vsize(L, v) == 4 ? v : (vsize(L, v) > 4 ? trunc(L, v, 4) : zext(L, v, 4));
        emit(L, P_ZEXT, 8, lv, 1, v);
    } else {
        v = vsize(L, v) == 8 ? v : zext(L, v, 8);
        emit(L, P_COPY, 8, lv, 1, v);
    }
}

void wr_vec(A64Lift* L, u8 reg, u32 width, u32 v) {
    const u16 pr = (u16)(A64_V0 + (reg & 31u));
    const u32 lv = loc_val(L, pr);
    const u32 full = reg_loc_size(L, pr);
    L->wmask |= 1ull << pr;
    if (vsize(L, v) != width) v = vsize(L, v) > width ? trunc(L, v, width) : zext(L, v, width);
    if (width > full) v = trunc(L, v, full);
    if (vsize(L, v) == full) emit(L, P_COPY, (u8)full, lv, 1, v);
    else emit(L, P_ZEXT, (u8)full, lv, 1, v);
}

void wr_reg_op(A64Lift* L, const Arm64Operand& o, u32 v) {
    if (o.kind != A64O_REG) return;
    switch (o.reg_class) {
        case A64R_X:   wr_gpr(L, o.reg, 8, false, v); return;
        case A64R_W:   wr_gpr(L, o.reg, 4, false, v); return;
        case A64R_SP:
        case A64R_WSP: wr_gpr(L, 31, 8, true, v); return;
        case A64R_B:   wr_vec(L, o.reg, 1, v); return;
        case A64R_H:   wr_vec(L, o.reg, 2, v); return;
        case A64R_S:   wr_vec(L, o.reg, 4, v); return;
        case A64R_D:   wr_vec(L, o.reg, 8, v); return;
        case A64R_Q:
        case A64R_V:   wr_vec(L, o.reg, 16, v); return;
        default:       return;
    }
}

// ---- shifted / extended operand evaluation ----

u32 eval_fimm(A64Lift* L, u64 f64_bits, u32 dst_size) {
    if (dst_size == 8) return cst(L, f64_bits, 8);
    if (dst_size == 4) {
        f64 dv = 0.0;
        memcpy(&dv, &f64_bits, 8);
        const f32 fv = (f32)dv;
        u32 fb = 0;
        memcpy(&fb, &fv, 4);
        return cst(L, fb, 4);
    }
    return cst(L, f64_bits, dst_size);
}

u32 eval_operand(A64Lift* L, u32 op_idx, u32 dst_size) {
    const Arm64Operand& o = L->d->in.ops[op_idx];
    if (o.kind == A64O_IMM) {
        u64 val = (u64)o.imm;
        if (o.shift == A64SH_LSL && o.shift_amt < 64) val <<= o.shift_amt;
        const u32 c = cst(L, val, dst_size);
        if (c != NONE) {
            L->f->vals.data[c].var = L->d->rva;
            L->f->vals.data[c].ver = (u16)op_idx;
        }
        return c;
    }
    if (o.kind == A64O_FIMM) return eval_fimm(L, (u64)o.imm, dst_size);
    if (o.kind == A64O_ADDR) return cst(L, (u64)o.imm, 8);
    if (o.kind != A64O_REG) return undef(L, dst_size);

    u32 v = rd_reg_op(L, o);
    const u32 sh = o.shift_amt & 63u;
    switch (o.shift) {
        case A64SH_NONE:
            if (vsize(L, v) != dst_size) v = vsize(L, v) > dst_size ? trunc(L, v, dst_size) : zext(L, v, dst_size);
            return v;
        case A64SH_LSL:
            if (vsize(L, v) != dst_size) v = vsize(L, v) > dst_size ? trunc(L, v, dst_size) : zext(L, v, dst_size);
            return sh ? tmp(L, P_SHL, (u8)dst_size, 2, v, cst(L, sh, 1)) : v;
        case A64SH_LSR:
            if (vsize(L, v) != dst_size) v = vsize(L, v) > dst_size ? trunc(L, v, dst_size) : zext(L, v, dst_size);
            return sh ? tmp(L, P_SHR, (u8)dst_size, 2, v, cst(L, sh, 1)) : v;
        case A64SH_ASR:
            if (vsize(L, v) != dst_size) v = vsize(L, v) > dst_size ? trunc(L, v, dst_size) : sext(L, v, dst_size);
            return sh ? tmp(L, P_SAR, (u8)dst_size, 2, v, cst(L, sh, 1)) : v;
        case A64SH_ROR:
            if (vsize(L, v) != dst_size) v = vsize(L, v) > dst_size ? trunc(L, v, dst_size) : zext(L, v, dst_size);
            return sh ? tmp(L, P_ROR, (u8)dst_size, 2, v, cst(L, sh, 1)) : v;
        case A64SH_UXTB: v = zext(L, trunc(L, v, 1), dst_size); break;
        case A64SH_UXTH: v = zext(L, trunc(L, v, 2), dst_size); break;
        case A64SH_UXTW: v = zext(L, trunc(L, v, 4), dst_size); break;
        case A64SH_UXTX: v = zext(L, v, dst_size); break;
        case A64SH_SXTB: v = sext(L, trunc(L, v, 1), dst_size); break;
        case A64SH_SXTH: v = sext(L, trunc(L, v, 2), dst_size); break;
        case A64SH_SXTW: v = sext(L, trunc(L, v, 4), dst_size); break;
        case A64SH_SXTX: v = sext(L, v, dst_size); break;
        default:
            if (vsize(L, v) != dst_size) v = zext(L, v, dst_size);
            return v;
    }
    return sh ? tmp(L, P_SHL, (u8)dst_size, 2, v, cst(L, sh, 1)) : v;
}

// ---- stack slots ----

A64SlotKey* slot_of(A64Lift* L, i32 off, u32 size) {
    for (u32 i = L->slots.count; i-- > 0;)
        if (L->slots.data[i].off == off && L->slots.data[i].size == size) return &L->slots.data[i];
    const u32 loc = pir_loc(L->f, LS_STACK, 0, size, off);
    return vec_push(&L->slots, A64SlotKey{ off, size, loc, false }) ? &L->slots.data[L->slots.count - 1] : nullptr;
}

bool slot_ok(i64 off, u32 size) { return off > -0x1000000 && off < 0x1000000 && size && size <= 64; }

u32 rd_stack(A64Lift* L, i64 off, u32 size) {
    if (!slot_ok(off, size)) return tmp(L, P_LOAD, (u8)size, 2, stack_const(L, off), L->mem);
    A64SlotKey* k = slot_of(L, (i32)off, size);
    if (!k) return undef(L, size);
    k->read = true;
    const u32 v = tmp(L, P_COPY, (u8)size, 1, L->f->locs.data[k->loc].val);
    if (v != NONE && L->f->vals.data[v].def != NONE) vec_push(&L->slot_ops, L->f->vals.data[v].def);
    return v;
}

void wr_stack(A64Lift* L, i64 off, u32 size, u32 v) {
    if (!slot_ok(off, size)) { emit(L, P_STORE, (u8)size, L->mem, 3, stack_const(L, off), v, L->mem); return; }
    const A64SlotKey* k = slot_of(L, (i32)off, size);
    if (!k) return;
    const u32 op = emit(L, P_COPY, (u8)size, L->f->locs.data[k->loc].val, 1, v);
    if (op != NONE) vec_push(&L->slot_ops, op);
    if (L->nwritten < ARRAY_COUNT(L->written)) {
        L->wsize[L->nwritten] = (u8)size;
        L->written[L->nwritten++] = (i32)off;
    }
}

// ---- memory addressing & writeback ----

// Computes effective address of memory operand `m`. Sets `*stack = true` and `*soff` for tracked stack accesses.
u32 mem_addr(A64Lift* L, const Arm64Operand& m, bool* stack, i64* soff) {
    *stack = false;
    *soff = 0;
    const Image* img = &L->dc->an->prog->img;
    if (m.addr_mode == A64M_LITERAL) {
        return cst(L, (u64)m.imm, 8);
    }
    // Resolved ADRP+LDR / ADRP+STR target from arm_pcrel.cpp.
    if (L->d->target != RVA_NONE && m.idx_reg == 0xFF && m.addr_mode == A64M_OFFSET &&
        (m.reg_class == A64R_X && m.reg < 31 && L->t.r[m.reg].kind != A64V_SP)) {
        return cst(L, img->base + L->d->target, 8);
    }
    // Cross-block ADRP page tracked in Arm64Track.
    if (m.idx_reg == 0xFF && m.addr_mode == A64M_OFFSET && m.reg_class == A64R_X && m.reg < 31 && L->t.adrp_valid[m.reg]) {
        return cst(L, L->t.adrp_page[m.reg] + (u64)m.imm, 8);
    }
    // Stack-relative addressing through SP or a tracked frame register (X29 / copied SP).
    if (m.idx_reg == 0xFF) {
        const i64 disp = m.addr_mode == A64M_POST ? 0 : m.imm;
        if ((m.reg_class == A64R_SP || m.reg_class == A64R_WSP) && L->t.sp_known) {
            *stack = true;
            *soff = L->t.sp_delta + disp;
            return stack_const(L, *soff);
        }
        if (m.reg_class == A64R_X && m.reg < 31 && L->t.r[m.reg].kind == A64V_SP) {
            *stack = true;
            *soff = L->t.r[m.reg].v + disp;
            return stack_const(L, *soff);
        }
    }

    // General register (+ index / + disp) addressing.
    u32 base = (m.reg_class == A64R_SP || m.reg_class == A64R_WSP) ? rd_gpr(L, 31, 8, true) : rd_gpr(L, m.reg, 8, false);
    if (m.idx_reg != 0xFF) {
        u32 idx = rd_gpr(L, m.idx_reg, m.idx_class == A64R_W ? 4 : 8, false);
        switch (m.shift) {
            case A64SH_UXTW: idx = zext(L, trunc(L, idx, 4), 8); break;
            case A64SH_SXTW: idx = sext(L, trunc(L, idx, 4), 8); break;
            case A64SH_SXTX: idx = sext(L, idx, 8); break;
            default:         idx = zext(L, idx, 8); break;
        }
        if (m.shift_amt) idx = tmp(L, P_SHL, 8, 2, idx, cst(L, m.shift_amt, 1));
        base = bin(L, P_ADD, base, idx);
    } else {
        const i64 disp = m.addr_mode == A64M_POST ? 0 : m.imm;
        if (disp) base = bin(L, P_ADD, base, cst(L, (u64)disp, 8));
    }
    return base;
}

// Emits base-register writeback for A64M_PRE / A64M_POST when base is a non-SP register.
void emit_writeback(A64Lift* L, const Arm64Operand& m) {
    if (m.kind != A64O_MEM || (m.addr_mode != A64M_PRE && m.addr_mode != A64M_POST) || !m.imm) return;
    if (m.reg_class == A64R_SP || m.reg_class == A64R_WSP) return;  // SP tracked by Arm64Track
    if (m.reg_class == A64R_X && m.reg < 31) {
        if (L->t.r[m.reg].kind == A64V_SP) return;                  // tracked stack pointer register
        const u32 old_b = rd_gpr(L, m.reg, 8, false);
        const u32 new_b = bin(L, P_ADD, old_b, cst(L, (u64)m.imm, 8));
        wr_gpr(L, m.reg, 8, false, new_b);
    }
}

// ---- flags & ARM64 conditions ----

u8 arm64_cond_to_pir(u8 a64_cond, bool is_fp) {
    if (is_fp) {
        // After FCMP/FCMPE (FK_FCMP): map ARM64 NZCV FP conditions to FK_FCMP CondCodes in opt.cpp.
        switch (a64_cond & 15u) {
            case A64C_EQ: return CC_E;
            case A64C_NE: return CC_NE;
            case A64C_MI: case A64C_LT: case A64C_CC: return CC_B;
            case A64C_PL: case A64C_GE: case A64C_CS: return CC_AE;
            case A64C_GT: case A64C_HI: return CC_A;
            case A64C_LE: case A64C_LS: return CC_BE;
            case A64C_VS: return CC_P;
            case A64C_VC: return CC_NP;
            default:      return CC_E;
        }
    }
    // Integer ARM64 NZCV conditions with ARM carry polarity (CS/HS = no borrow = CC_AE, CC/LO = borrow = CC_B).
    switch (a64_cond & 15u) {
        case A64C_EQ: return CC_E;
        case A64C_NE: return CC_NE;
        case A64C_CS: return CC_AE;
        case A64C_CC: return CC_B;
        case A64C_MI: return CC_S;
        case A64C_PL: return CC_NS;
        case A64C_VS: return CC_O;
        case A64C_VC: return CC_NO;
        case A64C_HI: return CC_A;
        case A64C_LS: return CC_BE;
        case A64C_GE: return CC_GE;
        case A64C_LT: return CC_L;
        case A64C_GT: return CC_G;
        case A64C_LE: return CC_LE;
        default:      return CC_E;
    }
}

bool eval_nzcv_const(u8 a64_cond, u8 nzcv) {
    const bool n = ((nzcv >> 3) & 1u) != 0;
    const bool z = ((nzcv >> 2) & 1u) != 0;
    const bool c = ((nzcv >> 1) & 1u) != 0;
    const bool v = (nzcv & 1u) != 0;
    switch (a64_cond & 15u) {
        case A64C_EQ: return z;
        case A64C_NE: return !z;
        case A64C_CS: return c;
        case A64C_CC: return !c;
        case A64C_MI: return n;
        case A64C_PL: return !n;
        case A64C_VS: return v;
        case A64C_VC: return !v;
        case A64C_HI: return c && !z;
        case A64C_LS: return !c || z;
        case A64C_GE: return n == v;
        case A64C_LT: return n != v;
        case A64C_GT: return !z && (n == v);
        case A64C_LE: return z || (n != v);
        default:      return true;
    }
}

void set_flags(A64Lift* L, u8 kind, u32 a, u32 b = NONE, u32 c = NONE) {
    L->ccmp_active = false;
    L->last_flags_fp = (kind == FK_FCMP);
    if (!L->d->fl_live_after) return;
    const bool partial = kind == FK_ADC || kind == FK_SBB || kind == FK_ARM_SBC;
    const u32 op = emit(L, P_FLAGS, a != NONE ? (u8)vsize(L, a) : 1, L->flags, 3, a, b, partial ? L->flags : c);
    if (op != NONE) L->f->ops.data[op].aux = kind;
}

u32 eval_cond(A64Lift* L, u8 a64_cond) {
    if (a64_cond >= A64C_AL) return cst(L, 1, 1);
    const u8 cc = arm64_cond_to_pir(a64_cond, L->last_flags_fp);
    const u32 base_c = tmp_aux(L, P_COND, 1, cc, 0, 1, L->flags);
    if (!L->ccmp_active) return base_c;
    // Short-circuit expansion of CCMP / CCMN / FCCMP:
    //   if (guard) flags = cmp(a, b); else flags = nzcv_const;
    //   cond(flags) == fallback ? (!guard || rhs) : (guard && rhs)
    const bool fallback = eval_nzcv_const(a64_cond, L->ccmp_nzcv);
    if (fallback) return tmp(L, P_LOR, 1, 2, tmp(L, P_LNOT, 1, 1, L->ccmp_guard), base_c);
    return tmp(L, P_LAND, 1, 2, L->ccmp_guard, base_c);
}

// ---- intrinsics ----

void intrin_side(A64Lift* L, const char* name, u32 n, const u32* args) {
    u32 a[8];
    if (n > 7) n = 7;
    for (u32 i = 0; i < n; ++i) a[i] = args[i];
    a[n++] = L->mem;
    const u32 op = place(L, pir_op(L->f, P_INTRIN, 0, L->mem, a, n));
    if (op != NONE) {
        L->f->ops.data[op].aux2 = (u16)pir_name(L->f, name);
        L->f->ops.data[op].flags |= OPF_SIDE;
    }
}

u32 mem_intrin(A64Lift* L, const char* name, u32 rsize, u32 msize, u32 addr, u32 n, const u32* args, bool writes) {
    PirFunc* f = L->f;
    u32 a[6] = { addr };
    if (n > 4) n = 4;
    for (u32 i = 0; i < n; ++i) a[i + 1] = args[i];
    a[n + 1] = L->mem;
    const u16 nid = (u16)pir_name(f, name);
    const u32 old = pir_new_val(f, V_SSA, (u8)rsize, NONE);
    u32 op = place(L, pir_op(f, P_INTRIN, (u8)rsize, old, a, n + 2));
    if (op != NONE) {
        f->ops.data[op].aux2 = nid;
        f->ops.data[op].aux = (u8)msize;
        f->ops.data[op].flags |= OPF_SIDE | OPF_MEMARG;
    }
    if (writes) {
        const u32 m[2] = { addr, L->mem };
        op = place(L, pir_op(f, P_INTRIN, 0, L->mem, m, 2));
        if (op != NONE) {
            f->ops.data[op].aux2 = nid;
            f->ops.data[op].flags |= OPF_SIDE | OPF_HIDE;
        }
    }
    return old;
}

const char* format_fallback_name(A64Lift* L) {
    const Image* img = &L->dc->an->prog->img;
    char dis[128];
    dis[0] = 0;
    if (L->d->rva < img->mem_size && img->mem_size - L->d->rva >= 4) {
        arm64_format(img->mem + L->d->rva, 4, img->base + L->d->rva, dis, sizeof(dis), nullptr, nullptr);
    }
    char buf[64];
    u32 n = 0;
    buf[n++] = '_';
    buf[n++] = '_';
    if (dis[0] && dis[0] != '?' && strncmp(dis, "dd ", 3) != 0) {
        for (const char* p = dis; *p && *p != ' ' && *p != '\t' && n + 1 < sizeof(buf); ++p) {
            char ch = *p;
            if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
            else if (ch == '.') ch = '_';
            buf[n++] = ch;
        }
    } else {
        const char* mn = arm64_mnemonic_name(L->d->in.op);
        for (const char* p = mn; *p && n + 1 < sizeof(buf); ++p) buf[n++] = *p;
    }
    buf[n] = 0;
    return arena_strdup(&L->dc->arena, buf, n);
}

void lift_fallback_intrin(A64Lift* L) {
    const char* name = format_fallback_name(L);
    const u32 raw = cst(L, L->d->in.raw, 4);
    intrin_side(L, name, 1, &raw);
}

// ---- escape range checks (forward decl for call_stack_args) ----

bool escaped_range(A64Lift* L, i64 lo, i64 hi);

// ---- calls & returns ----

void lift_ret(A64Lift* L) {
    PirFunc* f = L->f;
    const CallConvDesc* cc = f->cc;
    const u32 s[3] = {
        loc_val(L, cc->ret_int),
        cc->ret_float < PR_COUNT ? loc_val(L, cc->ret_float) : NONE,
        NONE,
    };
    const u32 op = place(L, pir_op(f, P_RET, 0, NONE, s, 3));
    u8 stale = 0;
    if (L->blk_call) {
        if ((L->kept_ret & 1) && !((L->wmask >> cc->ret_int) & 1)) stale |= 1;
        if ((L->kept_ret & 2) && cc->ret_float < 64 && !((L->wmask >> cc->ret_float) & 1)) stale |= 2;
    }
    if (op != NONE) f->ops.data[op].aux = stale;
}

u32 call_stack_args(A64Lift* L, i64 sp, u32 min, bool extend, u32* args, u32* n, const u8* widths = nullptr) {
    u32 added = 0;
    for (u32 k = 0; k < 16 && *n < 44; ++k) {
        const i64 off = sp + (i64)k * 8;
        u32 wsz = 0;
        for (u32 j = 0; j < L->nwritten; ++j)
            if (L->written[j] == (i32)off && L->wsize[j] > wsz) wsz = L->wsize[j];
        u32 sz = (wsz && wsz < 8) ? wsz : 8;
        if (widths && widths[k] && widths[k] < sz && sz <= 8) sz = widths[k];
        if (k >= min && (!(extend && wsz) || escaped_range(L, off, off + sz))) break;
        args[(*n)++] = rd_stack(L, off, sz);
        ++added;
    }
    return added;
}

void lift_call_site(A64Lift* L, const A64CallSite& cs, bool tail) {
    PirFunc* f = L->f;
    Decompiler* dc = L->dc;
    const CallConvDesc* cc = f->cc;
    const DecompProto* proto = decomp_proto_ref(dc, cs.target);
    const bool has_proto = proto && proto->nargs != 0xFF && !proto->variadic;
    const FuncSummary* sum = cs.kind == A64_CALLEE_FUNC ? decomp_summary(dc, cs.func) : nullptr;
    if (sum && sum->state != 2) sum = nullptr;
    const CallConvDesc* ccc = has_proto && proto->cc != ACC_DEFAULT ? abi_cc((AbiCc)proto->cc) : cc;

    u32 args[48];
    u32 n = 0;
    args[n++] = cs.tval;
    args[n++] = L->mem;
    u32 nreg = 0, nstack = 0;
    const bool sp_ok = L->t.sp_known != 0;
    const i64 sp = sp_ok ? L->t.sp_delta : 0;   // ARM64: BL puts return address in LR, stack args start at [sp + 0]
    const u32 niregs = ccc->int_arg_count < 8 ? ccc->int_arg_count : 8u;
    const u32 nfregs = ccc->float_arg_count < 8 ? ccc->float_arg_count : 8u;
    const u32 sum_nr = !sum ? 0 : (sum->int_args < niregs ? sum->int_args : niregs);

    // Check AAPCS64 X8 indirect result (sret) pointer: caller explicitly loaded a stack buffer address into X8.
    const bool has_sret = ccc->indirect_ret_reg == A64_X8 && L->t.r[A64_X8].kind == A64V_SP &&
                          ((L->wmask >> A64_X8) & 1);

    if (has_proto) {
        u32 regi = 0, flti = 0;
        for (u32 i = 0; i < proto->nargs && n < 42; ++i) {
            const bool fl = proto->arg_kind[i] == ARGK_FLOAT;
            const u32 sz = proto->arg_size[i] ? proto->arg_size[i] : 8u;
            if (fl && flti < nfregs) {
                args[n++] = trunc(L, loc_val(L, ccc->float_args[flti++]), sz > 8 ? 8 : sz);
            } else if (!fl && regi < niregs) {
                args[n++] = trunc(L, loc_val(L, ccc->int_args[regi++]), sz > 8 ? 8 : sz);
            } else {
                args[n++] = sp_ok ? rd_stack(L, sp + (i64)nstack * 8, sz <= 4 ? 4 : 8) : undef(L, sz > 8 ? 8 : sz);
                ++nstack;
            }
        }
        if ((proto->ret_size > 16 || has_sret) && ccc->indirect_ret_reg == A64_X8 && n < 44) {
            args[n++] = loc_val(L, A64_X8);
        }
    } else if (sum) {
        for (u32 i = 0; i < sum_nr && n < 42; ++i) {
            const u32 w = (sum->int_width[i] && sum->int_width[i] < 8) ? sum->int_width[i] : 8u;
            args[n++] = trunc(L, loc_val(L, ccc->int_args[i]), w);
        }
        for (u32 i = 0; i < nfregs && n < 42; ++i)
            if ((sum->float_mask >> i) & 1) args[n++] = trunc(L, loc_val(L, ccc->float_args[i]), 8);
        if (sp_ok) nstack = call_stack_args(L, sp, sum->stack_args, sum->variadic != 0, args, &n, sum->stack_width);
        if (has_sret && n < 44) args[n++] = loc_val(L, A64_X8);
    } else {
        for (u32 i = 0; i < niregs && n < 42; ++i) args[n++] = loc_val(L, ccc->int_args[i]);
        nreg = niregs;
        for (u32 i = 0; i < nfregs && n < 42; ++i) args[n++] = loc_val(L, ccc->float_args[i]);
        if (sp_ok) nstack = call_stack_args(L, sp, 0, true, args, &n);
        if (has_sret && n < 44) {
            args[n++] = loc_val(L, A64_X8);
            ++nstack;
        }
    }

    const u32 op = place(L, pir_op(f, P_CALL, 0, L->mem, args, n));
    vec_push(&f->call_masks, (u64)op);
    vec_push(&f->call_masks, L->wmask);
    L->wmask = 0;
    L->blk_call = true;
    L->nwritten = 0;
    L->ccmp_active = false;
    L->last_flags_fp = false;

    if (op != NONE) {
        PirOp& o = f->ops.data[op];
        o.aux = has_proto ? 0x80 : sum ? 0x81 : (u8)nreg;
        o.aux2 = (u16)(has_proto ? 0 : sum ? sum_nr : nfregs | (nstack << 8));
        if (cs.noreturn) o.flags |= OPF_NORET;
        if (tail) o.flags |= OPF_TAIL;
    }
    if (cs.noreturn) return;

    // Outputs and volatile clobbers.
    const bool known_ret = proto && proto->nargs != 0xFF && proto->ret != RET_UNKNOWN;
    const u64 keep = sum ? ccc->volatile_mask & ~sum->written : 0;
    const u8 rint = ccc->ret_int;
    const u8 rhi = ccc->ret_int_hi;
    const u8 rflt = ccc->ret_float;
    L->kept_ret = (u8)((!known_ret && ((keep >> rint) & 1) ? 1 : 0) |
                       (rflt < 64 && !known_ret && ((keep >> rflt) & 1) ? 2 : 0));

    // X0 (CO_INT)
    if (!known_ret && ((keep >> rint) & 1)) {
        // untouched across call
    } else if (known_ret && proto->ret != RET_INT) {
        emit(L, P_UNDEF, 8, loc_val(L, rint), 0);
    } else if (known_ret && proto->ret_size && proto->ret_size < 8) {
        const u32 r = tmp_aux(L, P_CALLOUT, proto->ret_size, CO_INT, 0, 1, L->mem);
        emit(L, P_ZEXT, 8, loc_val(L, rint), 1, r);
    } else {
        const u32 r = tmp_aux(L, P_CALLOUT, 8, CO_INT, 0, 1, L->mem);
        emit(L, P_COPY, 8, loc_val(L, rint), 1, r);
    }

    // X1 (CO_INT_HI for 128-bit / 16-byte struct returns)
    if (rhi < 63) {
        if (!known_ret && ((keep >> rhi) & 1)) {
            // untouched
        } else if (known_ret && (proto->ret != RET_INT || proto->ret_size <= 8)) {
            emit(L, P_UNDEF, 8, loc_val(L, rhi), 0);
        } else {
            const u32 r = tmp_aux(L, P_CALLOUT, 8, CO_INT_HI, 0, 1, L->mem);
            emit(L, P_COPY, 8, loc_val(L, rhi), 1, r);
        }
    }

    // V0 (CO_FLOAT)
    if (rflt < 63) {
        const u32 vfull = reg_loc_size(L, rflt);
        const u32 vlv = loc_val(L, rflt);
        if (known_ret && proto->ret != RET_FLOAT) {
            emit(L, P_UNDEF, (u8)vfull, vlv, 0);
        } else if (!(!known_ret && ((keep >> rflt) & 1))) {
            const u32 csz = vfull < 16 ? vfull : 16u;
            const u32 r = tmp_aux(L, P_CALLOUT, (u8)csz, CO_FLOAT, 0, 1, L->mem);
            if (csz == vfull) emit(L, P_COPY, (u8)vfull, vlv, 1, r);
            else emit(L, P_ZEXT, (u8)vfull, vlv, 1, r);
        }
    }

    // Clobber remaining volatile registers (skip SP = 63).
    for (u32 i = 0; i < 63; ++i) {
        if (!abi_is_volatile(ccc, (u8)i) || i == rint || i == rhi || i == rflt || ((keep >> i) & 1)) continue;
        const u32 lv = loc_val(L, (u16)i);
        emit(L, P_UNDEF, (u8)f->vals.data[lv].size, lv, 0);
    }
    if (tail) lift_ret(L);
}

void lift_call(A64Lift* L, bool tail) {
    const Arm64DInsn* d = L->d;
    const Analysis* a = L->dc->an;
    const Image* img = &a->prog->img;
    A64CallSite cs = {};
    cs.kind = arm64_callee_of(L->dc, d, &cs.func, &cs.imp);
    cs.target = RVA_NONE;

    if (cs.kind == A64_CALLEE_CHKSTK) return;
    if (cs.kind == A64_CALLEE_COOKIE && !L->dc->opt.no_idioms) return;

    if (cs.kind == A64_CALLEE_IMPORT && cs.imp) {
        cs.target = cs.imp->iat;
        cs.tval = tmp(L, P_LOAD, 8, 2, cst(L, img->base + cs.target, 8), L->mem);
    } else if (cs.kind == A64_CALLEE_FUNC) {
        cs.target = a->funcs[cs.func].start;
        cs.tval = cst(L, img->base + cs.target, 8);
    } else if ((d->in.op == A64_BL || d->in.op == A64_B) && d->target != RVA_NONE) {
        cs.target = d->target;
        cs.tval = cst(L, img->base + d->target, 8);
    } else if ((d->in.op == A64_BL || d->in.op == A64_B) && d->in.target != ~0ull) {
        cs.target = image_rva(img, d->in.target);
        cs.tval = cst(L, d->in.target, 8);
    } else if (d->in.nops >= 1) {
        cs.tval = zext(L, rd_reg_op(L, d->in.ops[0]), 8);
    } else {
        cs.tval = undef(L, 8);
    }

    cs.noreturn = d->flow == FLOW_CALL_NORET;
    if (cs.kind == A64_CALLEE_FUNC && (a->funcs[cs.func].flags & FN_NORETURN)) cs.noreturn = true;
    if (const DecompProto* p = decomp_proto_ref(L->dc, cs.target))
        if (p->noreturn) cs.noreturn = true;
    if (tail) cs.noreturn = false;
    lift_call_site(L, cs, tail);
}

// ---- bitfield helpers ----

void lift_ubfx_sbfx(A64Lift* L, bool is_signed, u32 sz, u32 lsb, u32 width) {
    const Arm64Insn& ai = L->d->in;
    const u32 bits = sz * 8u;
    if (!width || lsb >= bits) { wr_reg_op(L, ai.ops[0], cst(L, 0, sz)); return; }
    if (width > bits - lsb) width = bits - lsb;
    u32 v = eval_operand(L, 1, sz);
    if (is_signed) {
        const u32 lsh = bits - (lsb + width);
        const u32 rsh = bits - width;
        if (lsh) v = tmp(L, P_SHL, (u8)sz, 2, v, cst(L, lsh, 1));
        if (rsh) v = tmp(L, P_SAR, (u8)sz, 2, v, cst(L, rsh, 1));
    } else {
        if (lsb) v = tmp(L, P_SHR, (u8)sz, 2, v, cst(L, lsb, 1));
        if (width < bits) {
            const u64 mask = width >= 64 ? ~0ull : ((1ull << width) - 1ull);
            v = tmp(L, P_AND, (u8)sz, 2, v, cst(L, mask, sz));
        }
    }
    wr_reg_op(L, ai.ops[0], v);
}

void lift_bfi(A64Lift* L, u32 sz, u32 lsb, u32 width) {
    const Arm64Insn& ai = L->d->in;
    const u32 bits = sz * 8u;
    if (!width || lsb >= bits) return;
    if (width > bits - lsb) width = bits - lsb;
    const u64 wmask = width >= 64 ? ~0ull : ((1ull << width) - 1ull);
    const u64 fmask = (wmask << lsb) & pir_mask(sz);
    u32 dst = rd_reg_op(L, ai.ops[0]);
    if (vsize(L, dst) != sz) dst = zext(L, dst, sz);
    const u32 cleared = tmp(L, P_AND, (u8)sz, 2, dst, cst(L, ~fmask & pir_mask(sz), sz));
    if (arm64_opnd_is_zr(ai.ops[1])) {
        // BFC (bitfield clear): Rn == ZR
        wr_reg_op(L, ai.ops[0], cleared);
        return;
    }
    u32 src = eval_operand(L, 1, sz);
    if (width < bits) src = tmp(L, P_AND, (u8)sz, 2, src, cst(L, wmask, sz));
    if (lsb) src = tmp(L, P_SHL, (u8)sz, 2, src, cst(L, lsb, 1));
    wr_reg_op(L, ai.ops[0], tmp(L, P_OR, (u8)sz, 2, cleared, src));
}

void lift_bfxil(A64Lift* L, u32 sz, u32 lsb, u32 width) {
    const Arm64Insn& ai = L->d->in;
    const u32 bits = sz * 8u;
    if (!width || lsb >= bits) return;
    if (width > bits - lsb) width = bits - lsb;
    const u64 wmask = width >= 64 ? ~0ull : ((1ull << width) - 1ull);
    u32 dst = rd_reg_op(L, ai.ops[0]);
    if (vsize(L, dst) != sz) dst = zext(L, dst, sz);
    const u32 cleared = tmp(L, P_AND, (u8)sz, 2, dst, cst(L, ~wmask & pir_mask(sz), sz));
    u32 src = eval_operand(L, 1, sz);
    if (lsb) src = tmp(L, P_SHR, (u8)sz, 2, src, cst(L, lsb, 1));
    if (width < bits) src = tmp(L, P_AND, (u8)sz, 2, src, cst(L, wmask, sz));
    wr_reg_op(L, ai.ops[0], tmp(L, P_OR, (u8)sz, 2, cleared, src));
}

// ---- memory & atomic lifting ----

void lift_load_single(A64Lift* L, bool sign_ext) {
    const Arm64Insn& ai = L->d->in;
    if (ai.nops < 2) return;
    const u32 msz = ai.mem_size ? (u32)ai.mem_size : (u32)ai.size;
    bool stack = false;
    i64 soff = 0;
    const u32 addr = mem_addr(L, ai.ops[1], &stack, &soff);

    const int dreg = arm64_opnd_reg(ai.ops[0]);
    const bool suppressed = stack && dreg >= 0 && dreg < 63 && arm64_is_restore_op(&L->c->saves, L->d->rva, soff, (u8)dreg);
    if (!suppressed) {
        u32 val = stack ? rd_stack(L, soff, msz) : tmp(L, P_LOAD, (u8)msz, 2, addr, L->mem);
        const u32 dsz = arm64_reg_width(ai.ops[0].reg_class);
        if (dsz && msz < dsz) val = sign_ext ? sext(L, val, dsz) : zext(L, val, dsz);
        wr_reg_op(L, ai.ops[0], val);
    }
    emit_writeback(L, ai.ops[1]);
}

void lift_store_single(A64Lift* L) {
    const Arm64Insn& ai = L->d->in;
    if (ai.nops < 2) return;
    const u32 msz = ai.mem_size ? (u32)ai.mem_size : (u32)ai.size;
    bool stack = false;
    i64 soff = 0;
    const u32 addr = mem_addr(L, ai.ops[1], &stack, &soff);

    const int sreg = arm64_opnd_reg(ai.ops[0]);
    const bool suppressed = stack && sreg >= 0 && sreg < 63 && arm64_is_save_op(&L->c->saves, L->d->rva, soff, (u8)sreg);
    if (!suppressed) {
        u32 val = rd_reg_op(L, ai.ops[0]);
        if (vsize(L, val) != msz) val = vsize(L, val) > msz ? trunc(L, val, msz) : zext(L, val, msz);
        if (stack) wr_stack(L, soff, msz, val);
        else emit(L, P_STORE, (u8)msz, L->mem, 3, addr, val, L->mem);
    }
    emit_writeback(L, ai.ops[1]);
}

void lift_load_pair(A64Lift* L, bool sign_ext) {
    const Arm64Insn& ai = L->d->in;
    if (ai.nops < 3) return;
    const u32 esz = ai.mem_size ? (u32)(ai.mem_size / 2) : (u32)ai.size;
    bool stack = false;
    i64 soff = 0;
    const u32 addr = mem_addr(L, ai.ops[2], &stack, &soff);

    const int r0 = arm64_opnd_reg(ai.ops[0]);
    const int r1 = arm64_opnd_reg(ai.ops[1]);
    const bool sup0 = stack && r0 >= 0 && r0 < 63 && arm64_is_restore_op(&L->c->saves, L->d->rva, soff, (u8)r0);
    const bool sup1 = stack && r1 >= 0 && r1 < 63 && arm64_is_restore_op(&L->c->saves, L->d->rva, soff + (i64)esz, (u8)r1);

    // Read both elements before writing either destination (handles `LDP X0, X1, [X0]`).
    u32 v0 = NONE, v1 = NONE;
    if (!sup0) {
        v0 = stack ? rd_stack(L, soff, esz) : tmp(L, P_LOAD, (u8)esz, 2, addr, L->mem);
        const u32 d0 = arm64_reg_width(ai.ops[0].reg_class);
        if (d0 && esz < d0) v0 = sign_ext ? sext(L, v0, d0) : zext(L, v0, d0);
    }
    if (!sup1) {
        v1 = stack ? rd_stack(L, soff + (i64)esz, esz)
                   : tmp(L, P_LOAD, (u8)esz, 2, bin(L, P_ADD, addr, cst(L, esz, 8)), L->mem);
        const u32 d1 = arm64_reg_width(ai.ops[1].reg_class);
        if (d1 && esz < d1) v1 = sign_ext ? sext(L, v1, d1) : zext(L, v1, d1);
    }
    if (!sup0 && v0 != NONE) wr_reg_op(L, ai.ops[0], v0);
    if (!sup1 && v1 != NONE) wr_reg_op(L, ai.ops[1], v1);
    emit_writeback(L, ai.ops[2]);
}

void lift_store_pair(A64Lift* L) {
    const Arm64Insn& ai = L->d->in;
    if (ai.nops < 3) return;
    const u32 esz = ai.mem_size ? (u32)(ai.mem_size / 2) : (u32)ai.size;
    bool stack = false;
    i64 soff = 0;
    const u32 addr = mem_addr(L, ai.ops[2], &stack, &soff);

    const int r0 = arm64_opnd_reg(ai.ops[0]);
    const int r1 = arm64_opnd_reg(ai.ops[1]);
    const bool sup0 = stack && r0 >= 0 && r0 < 63 && arm64_is_save_op(&L->c->saves, L->d->rva, soff, (u8)r0);
    const bool sup1 = stack && r1 >= 0 && r1 < 63 && arm64_is_save_op(&L->c->saves, L->d->rva, soff + (i64)esz, (u8)r1);

    if (!sup0) {
        u32 v0 = rd_reg_op(L, ai.ops[0]);
        if (vsize(L, v0) != esz) v0 = vsize(L, v0) > esz ? trunc(L, v0, esz) : zext(L, v0, esz);
        if (stack) wr_stack(L, soff, esz, v0);
        else emit(L, P_STORE, (u8)esz, L->mem, 3, addr, v0, L->mem);
    }
    if (!sup1) {
        u32 v1 = rd_reg_op(L, ai.ops[1]);
        if (vsize(L, v1) != esz) v1 = vsize(L, v1) > esz ? trunc(L, v1, esz) : zext(L, v1, esz);
        if (stack) wr_stack(L, soff + (i64)esz, esz, v1);
        else emit(L, P_STORE, (u8)esz, L->mem, 3, bin(L, P_ADD, addr, cst(L, esz, 8)), v1, L->mem);
    }
    emit_writeback(L, ai.ops[2]);
}

void lift_atomic(A64Lift* L) {
    const Arm64Insn& ai = L->d->in;
    const u32 msz = ai.mem_size ? (u32)ai.mem_size : (u32)ai.size;
    bool stack = false;
    i64 soff = 0;
    switch (ai.op) {
        case A64_LDAR: case A64_LDARB: case A64_LDARH:
        case A64_LDXR: case A64_LDXRB: case A64_LDXRH:
        case A64_LDAXR: case A64_LDAXRB: case A64_LDAXRH: {
            if (ai.nops < 2) return;
            const u32 addr = mem_addr(L, ai.ops[1], &stack, &soff);
            const char* nm = (ai.op == A64_LDAR || ai.op == A64_LDARB || ai.op == A64_LDARH) ? "__atomic_load_acq"
                           : (ai.op == A64_LDXR || ai.op == A64_LDXRB || ai.op == A64_LDXRH) ? "__ldxr"
                                                                                              : "__ldaxr";
            u32 old = mem_intrin(L, nm, msz, msz, addr, 0, nullptr, false);
            const u32 dsz = arm64_reg_width(ai.ops[0].reg_class);
            if (dsz && msz < dsz) old = zext(L, old, dsz);
            wr_reg_op(L, ai.ops[0], old);
            return;
        }
        case A64_STLR: case A64_STLRB: case A64_STLRH: {
            if (ai.nops < 2) return;
            const u32 addr = mem_addr(L, ai.ops[1], &stack, &soff);
            u32 val = rd_reg_op(L, ai.ops[0]);
            if (vsize(L, val) != msz) val = trunc(L, val, msz);
            const u32 a[2] = { addr, val };
            intrin_side(L, "__atomic_store_rel", 2, a);
            return;
        }
        case A64_STXR: case A64_STXRB: case A64_STXRH:
        case A64_STLXR: case A64_STLXRB: case A64_STLXRH: {
            if (ai.nops < 3) return;
            const u32 addr = mem_addr(L, ai.ops[2], &stack, &soff);
            u32 val = rd_reg_op(L, ai.ops[1]);
            if (vsize(L, val) != msz) val = trunc(L, val, msz);
            const char* nm = (ai.op == A64_STXR || ai.op == A64_STXRB || ai.op == A64_STXRH) ? "__stxr" : "__stlxr";
            const u32 st = mem_intrin(L, nm, 4, msz, addr, 1, &val, true);
            wr_reg_op(L, ai.ops[0], st);
            return;
        }
        case A64_CAS: case A64_CASB: case A64_CASH: {
            if (ai.nops < 3) return;
            const u32 addr = mem_addr(L, ai.ops[2], &stack, &soff);
            u32 cmpv = rd_reg_op(L, ai.ops[0]);
            u32 newv = rd_reg_op(L, ai.ops[1]);
            if (vsize(L, cmpv) != msz) cmpv = trunc(L, cmpv, msz);
            if (vsize(L, newv) != msz) newv = trunc(L, newv, msz);
            const char* nm = msz == 8 ? "_InterlockedCompareExchange64"
                           : msz == 4 ? "_InterlockedCompareExchange"
                           : msz == 2 ? "_InterlockedCompareExchange16"
                                      : "_InterlockedCompareExchange8";
            const u32 a[2] = { newv, cmpv };
            u32 old = mem_intrin(L, nm, msz, msz, addr, 2, a, true);
            const u32 dsz = arm64_reg_width(ai.ops[0].reg_class);
            if (dsz && msz < dsz) old = zext(L, old, dsz);
            wr_reg_op(L, ai.ops[0], old);
            return;
        }
        case A64_CASP: {
            if (ai.nops < 5) return;
            const u32 addr = mem_addr(L, ai.ops[4], &stack, &soff);
            const u32 esz = ai.size;
            const u32 c0 = rd_reg_op(L, ai.ops[0]), c1 = rd_reg_op(L, ai.ops[1]);
            const u32 n0 = rd_reg_op(L, ai.ops[2]), n1 = rd_reg_op(L, ai.ops[3]);
            const u32 a[4] = { n0, n1, c0, c1 };
            const u32 res = mem_intrin(L, esz == 8 ? "__atomic_casp128" : "__atomic_casp64", esz * 2, esz * 2, addr, 4, a, true);
            wr_reg_op(L, ai.ops[0], trunc(L, res, esz, 0));
            wr_reg_op(L, ai.ops[1], trunc(L, res, esz, esz));
            return;
        }
        case A64_SWP: case A64_SWPB: case A64_SWPH:
        case A64_LDADD: case A64_LDADDB: case A64_LDADDH:
        case A64_LDCLR: case A64_LDEOR: case A64_LDSET:
        case A64_LDSMAX: case A64_LDSMIN: case A64_LDUMAX: case A64_LDUMIN: {
            if (ai.nops < 3) return;
            const u32 addr = mem_addr(L, ai.ops[2], &stack, &soff);
            u32 val = rd_reg_op(L, ai.ops[0]);
            if (vsize(L, val) != msz) val = trunc(L, val, msz);
            const char* nm = "__atomic_rmw";
            switch (ai.op) {
                case A64_SWP: case A64_SWPB: case A64_SWPH:
                    nm = msz == 8 ? "_InterlockedExchange64" : msz == 4 ? "_InterlockedExchange"
                       : msz == 2 ? "_InterlockedExchange16" : "_InterlockedExchange8";
                    break;
                case A64_LDADD: case A64_LDADDB: case A64_LDADDH:
                    nm = msz == 8 ? "_InterlockedExchangeAdd64" : msz == 4 ? "_InterlockedExchangeAdd"
                       : msz == 2 ? "_InterlockedExchangeAdd16" : "_InterlockedExchangeAdd8";
                    break;
                case A64_LDCLR:
                    val = tmp(L, P_NOT, (u8)msz, 1, val);
                    nm = msz == 8 ? "_InterlockedAnd64" : msz == 4 ? "_InterlockedAnd" : "__atomic_fetch_and";
                    break;
                case A64_LDEOR:
                    nm = msz == 8 ? "_InterlockedXor64" : msz == 4 ? "_InterlockedXor" : "__atomic_fetch_xor";
                    break;
                case A64_LDSET:
                    nm = msz == 8 ? "_InterlockedOr64" : msz == 4 ? "_InterlockedOr" : "__atomic_fetch_or";
                    break;
                case A64_LDSMAX: nm = "__atomic_fetch_smax"; break;
                case A64_LDSMIN: nm = "__atomic_fetch_smin"; break;
                case A64_LDUMAX: nm = "__atomic_fetch_umax"; break;
                case A64_LDUMIN: nm = "__atomic_fetch_umin"; break;
                default: break;
            }
            u32 old = mem_intrin(L, nm, msz, msz, addr, 1, &val, true);
            const u32 dsz = arm64_reg_width(ai.ops[1].reg_class);
            if (dsz && msz < dsz) old = zext(L, old, dsz);
            wr_reg_op(L, ai.ops[1], old);
            return;
        }
        default:
            lift_fallback_intrin(L);
            return;
    }
}

// ---- scalar FP lifting ----

void lift_scalar_fp(A64Lift* L) {
    const Arm64Insn& ai = L->d->in;
    const u32 sz = ai.size;
    // Half-precision (16-bit FP) falls back to clean intrinsics.
    if (sz != 4 && sz != 8 && ai.op != A64_FCVT && ai.op != A64_FMOV) {
        lift_fallback_intrin(L);
        return;
    }
    switch (ai.op) {
        case A64_FMOV: {
            if (ai.nops < 2) return;
            const u32 dsz = arm64_reg_width(ai.ops[0].reg_class);
            const u32 val = eval_operand(L, 1, dsz ? dsz : sz);
            wr_reg_op(L, ai.ops[0], val);
            return;
        }
        case A64_FADD: case A64_FSUB: case A64_FMUL: case A64_FDIV:
        case A64_FMAX: case A64_FMIN: case A64_FMAXNM: case A64_FMINNM: {
            if (ai.nops < 3) return;
            u16 pk = P_FADD;
            switch (ai.op) {
                case A64_FADD: pk = P_FADD; break;
                case A64_FSUB: pk = P_FSUB; break;
                case A64_FMUL: pk = P_FMUL; break;
                case A64_FDIV: pk = P_FDIV; break;
                case A64_FMAX: case A64_FMAXNM: pk = P_FMAX; break;
                case A64_FMIN: case A64_FMINNM: pk = P_FMIN; break;
                default: break;
            }
            const u32 a = rd_reg_op(L, ai.ops[1]);
            const u32 b = rd_reg_op(L, ai.ops[2]);
            wr_reg_op(L, ai.ops[0], tmp(L, pk, (u8)sz, 2, a, b));
            return;
        }
        case A64_FNEG: case A64_FABS: case A64_FSQRT: {
            if (ai.nops < 2) return;
            const u16 pk = ai.op == A64_FNEG ? P_FNEG : ai.op == A64_FABS ? P_FABS : P_FSQRT;
            wr_reg_op(L, ai.ops[0], tmp(L, pk, (u8)sz, 1, rd_reg_op(L, ai.ops[1])));
            return;
        }
        case A64_FMADD: case A64_FMSUB: case A64_FNMADD: case A64_FNMSUB: {
            if (ai.nops < 4) return;
            u32 n = rd_reg_op(L, ai.ops[1]);
            const u32 m = rd_reg_op(L, ai.ops[2]);
            u32 a = rd_reg_op(L, ai.ops[3]);
            // FMADD: a + n*m, FMSUB: a - n*m, FNMADD: -(a + n*m), FNMSUB: n*m - a
            if (ai.op == A64_FMSUB || ai.op == A64_FNMADD) n = tmp(L, P_FNEG, (u8)sz, 1, n);
            if (ai.op == A64_FNMADD || ai.op == A64_FNMSUB) a = tmp(L, P_FNEG, (u8)sz, 1, a);
            const u16 nid = (u16)pir_name(L->f, sz == 4 ? "fmaf" : "fma");
            wr_reg_op(L, ai.ops[0], tmp_aux(L, P_INTRIN, (u8)sz, 0, nid, 3, n, m, a));
            return;
        }
        case A64_FCMP: case A64_FCMPE: {
            if (ai.nops < 2) return;
            const u32 a = rd_reg_op(L, ai.ops[0]);
            const u32 b = eval_operand(L, 1, sz);
            set_flags(L, FK_FCMP, a, b);
            return;
        }
        case A64_FCCMP: case A64_FCCMPE: {
            if (ai.nops < 4) return;
            if (!L->d->fl_live_after) { L->ccmp_active = false; L->last_flags_fp = true; return; }
            const u32 guard = eval_cond(L, ai.cond);
            const u32 a = rd_reg_op(L, ai.ops[0]);
            const u32 b = rd_reg_op(L, ai.ops[1]);
            set_flags(L, FK_FCMP, a, b);
            L->ccmp_active = true;
            L->ccmp_guard = guard;
            L->ccmp_nzcv = (u8)(ai.ops[2].imm & 0xFu);
            return;
        }
        case A64_FCSEL: {
            if (ai.nops < 4) return;
            const u32 c = eval_cond(L, ai.cond);
            wr_reg_op(L, ai.ops[0], tmp(L, P_SELECT, (u8)sz, 3, c, rd_reg_op(L, ai.ops[1]), rd_reg_op(L, ai.ops[2])));
            return;
        }
        case A64_FCVT: {
            if (ai.nops < 2) return;
            const u32 dsz = arm64_reg_width(ai.ops[0].reg_class);
            const u32 ssz = arm64_reg_width(ai.ops[1].reg_class);
            if ((dsz != 4 && dsz != 8) || (ssz != 4 && ssz != 8)) { lift_fallback_intrin(L); return; }
            wr_reg_op(L, ai.ops[0], tmp(L, P_F2F, (u8)dsz, 1, rd_reg_op(L, ai.ops[1])));
            return;
        }
        case A64_FCVTZS: case A64_FCVTZU: {
            if (ai.nops < 2) return;
            const u32 ssz = arm64_reg_width(ai.ops[1].reg_class);
            if (ssz != 4 && ssz != 8) { lift_fallback_intrin(L); return; }
            const u32 dsz = arm64_reg_width(ai.ops[0].reg_class);
            const u32 res = tmp_aux(L, P_F2I, (u8)dsz, ai.op == A64_FCVTZU ? PIR_CVT_UNSIGNED : 0, 0, 1, rd_reg_op(L, ai.ops[1]));
            wr_reg_op(L, ai.ops[0], res);
            return;
        }
        case A64_FCVTNS: case A64_FCVTNU: case A64_FCVTMS: case A64_FCVTPS: case A64_FCVTAS: {
            if (ai.nops < 2) return;
            const u32 ssz = arm64_reg_width(ai.ops[1].reg_class);
            if (ssz != 4 && ssz != 8) { lift_fallback_intrin(L); return; }
            const u32 dsz = arm64_reg_width(ai.ops[0].reg_class);
            const u32 res = tmp_aux(L, P_F2IR, (u8)dsz, ai.op == A64_FCVTNU ? PIR_CVT_UNSIGNED : 0, 0, 1, rd_reg_op(L, ai.ops[1]));
            wr_reg_op(L, ai.ops[0], res);
            return;
        }
        case A64_SCVTF: case A64_UCVTF: {
            if (ai.nops < 2) return;
            const u32 dsz = arm64_reg_width(ai.ops[0].reg_class);
            if (dsz != 4 && dsz != 8) { lift_fallback_intrin(L); return; }
            const u32 res = tmp_aux(L, P_I2F, (u8)dsz, ai.op == A64_UCVTF ? PIR_CVT_UNSIGNED : 0, 0, 1, rd_reg_op(L, ai.ops[1]));
            wr_reg_op(L, ai.ops[0], res);
            return;
        }
        case A64_FRINTN: case A64_FRINTP: case A64_FRINTM: case A64_FRINTZ:
        case A64_FRINTA: case A64_FRINTX: case A64_FRINTI: {
            if (ai.nops < 2) return;
            const char* nm = nullptr;
            switch (ai.op) {
                case A64_FRINTP: nm = sz == 4 ? "ceilf" : "ceil"; break;
                case A64_FRINTM: nm = sz == 4 ? "floorf" : "floor"; break;
                case A64_FRINTZ: nm = sz == 4 ? "truncf" : "trunc"; break;
                case A64_FRINTA: nm = sz == 4 ? "roundf" : "round"; break;
                case A64_FRINTI: nm = sz == 4 ? "nearbyintf" : "nearbyint"; break;
                default:         nm = sz == 4 ? "rintf" : "rint"; break;
            }
            const u16 nid = (u16)pir_name(L->f, nm);
            wr_reg_op(L, ai.ops[0], tmp_aux(L, P_INTRIN, (u8)sz, 0, nid, 1, rd_reg_op(L, ai.ops[1])));
            return;
        }
        default:
            lift_fallback_intrin(L);
            return;
    }
}

// ---- main instruction lifter ----

void lift_insn(A64Lift* L) {
    const Arm64DInsn* d = L->d;
    if (!d || !d->ok) return;
    const Arm64Insn& ai = d->in;
    const Image* img = &L->dc->an->prog->img;
    const u32 sz = ai.size ? (u32)ai.size : 8u;

    switch (ai.op) {
        // ---- NOP / Hints / PAC / BTI ----
        case A64_NOP: case A64_HINT: case A64_BTI:
        case A64_PACIASP: case A64_PACIBSP: case A64_AUTIASP: case A64_AUTIBSP:
        case A64_XPACI: case A64_XPACD: case A64_PRFM:
            return;

        // ---- Calls ----
        case A64_BL: case A64_BLR: case A64_BLRAA: case A64_BLRAB:
            lift_call(L, false);
            return;

        // ---- Traps & System ----
        case A64_SVC: case A64_HVC: case A64_SMC:
        case A64_BRK: case A64_HLT: case A64_UDF:
        case A64_DMB: case A64_DSB: case A64_ISB: case A64_CLREX: {
            const char* nm = nullptr;
            switch (ai.op) {
                case A64_SVC: nm = "__svc"; break;
                case A64_HVC: nm = "__hvc"; break;
                case A64_SMC: nm = "__smc"; break;
                case A64_BRK: nm = (ai.nops >= 1 && ai.ops[0].imm == 0xF000) ? "__fastfail" : "__debugbreak"; break;
                case A64_HLT: nm = "__hlt"; break;
                case A64_UDF: nm = "__ud2"; break;
                case A64_DMB: nm = "__dmb"; break;
                case A64_DSB: nm = "__dsb"; break;
                case A64_ISB: nm = "__isb"; break;
                default:      nm = "__clrex"; break;
            }
            if (ai.nops >= 1 && ai.ops[0].kind == A64O_IMM) {
                const u32 imm = cst(L, (u64)ai.ops[0].imm, 4);
                intrin_side(L, nm, 1, &imm);
            } else {
                intrin_side(L, nm, 0, nullptr);
            }
            return;
        }
        case A64_MRS: {
            if (ai.nops < 2) return;
            const bool tpidr = ai.ops[1].imm == 0xDE82;
            const u32 a[2] = { tpidr ? L->mem : cst(L, (u64)ai.ops[1].imm, 4), L->mem };
            const u32 dst = pir_new_val(L->f, V_SSA, 8, NONE);
            const u32 op = place(L, pir_op(L->f, P_INTRIN, 8, dst, a, tpidr ? 1u : 2u));
            if (op != NONE) {
                L->f->ops.data[op].aux2 = (u16)pir_name(L->f, tpidr ? "__read_tpidr_el0" : "__mrs");
                L->f->ops.data[op].flags |= OPF_SIDE;
            }
            wr_reg_op(L, ai.ops[0], dst);
            return;
        }
        case A64_MSR: case A64_SYS: {
            u32 a[2];
            u32 n = 0;
            if (ai.nops >= 1) a[n++] = cst(L, (u64)ai.ops[0].imm, 4);
            if (ai.nops >= 2) a[n++] = eval_operand(L, 1, 8);
            intrin_side(L, ai.op == A64_MSR ? "__msr" : "__sys", n, a);
            return;
        }

        // ---- PC-relative & Moves ----
        case A64_ADR: case A64_ADRP: {
            if (ai.nops < 2) return;
            const u64 va = ai.target != ~0ull ? ai.target : (u64)ai.ops[1].imm;
            wr_reg_op(L, ai.ops[0], cst(L, va, 8));
            return;
        }
        case A64_MOV: {
            if (ai.nops < 2) return;
            if (arm64_opnd_is_sp(ai.ops[0])) return;
            wr_reg_op(L, ai.ops[0], eval_operand(L, 1, sz));
            return;
        }
        case A64_MOVZ: {
            if (ai.nops < 2) return;
            const u32 sh = ai.ops[1].shift_amt & 63u;
            const u64 val = ((u64)(u16)ai.ops[1].imm << sh) & pir_mask(sz);
            wr_reg_op(L, ai.ops[0], cst(L, val, sz));
            return;
        }
        case A64_MOVN: {
            if (ai.nops < 2) return;
            const u32 sh = ai.ops[1].shift_amt & 63u;
            const u64 val = (~((u64)(u16)ai.ops[1].imm << sh)) & pir_mask(sz);
            wr_reg_op(L, ai.ops[0], cst(L, val, sz));
            return;
        }
        case A64_MOVK: {
            if (ai.nops < 2) return;
            const u32 sh = ai.ops[1].shift_amt & 63u;
            const u16 imm16 = (u16)ai.ops[1].imm;
            // Fold full constant chains (MOVZ/MOVN + MOVK...) using Arm64Track.
            if (ai.ops[0].kind == A64O_REG &&
                (ai.ops[0].reg_class == A64R_X || ai.ops[0].reg_class == A64R_W) &&
                ai.ops[0].reg < 31 && L->t.r[ai.ops[0].reg].kind == A64V_CONST) {
                const u64 cur = (u64)L->t.r[ai.ops[0].reg].v;
                const u64 nv = ((cur & ~(0xFFFFull << sh)) | ((u64)imm16 << sh)) & pir_mask(sz);
                wr_reg_op(L, ai.ops[0], cst(L, nv, sz));
                return;
            }
            const u32 cur = rd_reg_op(L, ai.ops[0]);
            const u32 ins = tmp_aux(L, P_INSERT, (u8)sz, 0, (u16)(sh / 8u), 2, cur, cst(L, imm16, 2));
            wr_reg_op(L, ai.ops[0], ins);
            return;
        }

        // ---- Arithmetic & Compare ----
        case A64_ADD: case A64_ADDS: case A64_SUB: case A64_SUBS: {
            if (ai.nops < 3) return;
            const bool is_sub = ai.op == A64_SUB || ai.op == A64_SUBS;
            const bool setf = ai.op == A64_ADDS || ai.op == A64_SUBS;
            if (arm64_opnd_is_sp(ai.ops[0]) && !setf) return;
            // Fold ADRP+ADD resolved by arm_pcrel.cpp or tracked in Arm64Track.
            if (!is_sub && !setf && sz == 8 && ai.ops[2].kind == A64O_IMM) {
                if (d->target != RVA_NONE && ai.ops[1].kind == A64O_REG &&
                    ai.ops[1].reg_class == A64R_X && ai.ops[1].reg < 31 && L->t.r[ai.ops[1].reg].kind != A64V_SP) {
                    wr_reg_op(L, ai.ops[0], cst(L, img->base + d->target, 8));
                    return;
                }
                if (ai.ops[1].kind == A64O_REG && ai.ops[1].reg_class == A64R_X &&
                    ai.ops[1].reg < 31 && L->t.adrp_valid[ai.ops[1].reg]) {
                    wr_reg_op(L, ai.ops[0], cst(L, L->t.adrp_page[ai.ops[1].reg] + (u64)ai.ops[2].imm, 8));
                    return;
                }
            }
            const u32 a = rd_reg_op(L, ai.ops[1]);
            const u32 b = eval_operand(L, 2, sz);
            // Fold SP/FP + imm directly to a stack_const so pir_find_escapes tracks escaped locals cleanly.
            u32 r;
            if (sz == 8 && pir_is_stack_const(L->f, a) && pir_is_int(L->f, b)) {
                const i64 off = (i64)pir_cval(L->f, a);
                const i64 delta = (i64)pir_cval(L->f, b);
                r = stack_const(L, is_sub ? off - delta : off + delta);
            } else {
                r = tmp(L, is_sub ? P_SUB : P_ADD, (u8)sz, 2, a, b);
            }
            if (setf) set_flags(L, is_sub ? FK_SUB : FK_ADD, a, b);
            wr_reg_op(L, ai.ops[0], r);
            return;
        }
        case A64_CMP: case A64_CMN: {
            if (ai.nops < 2) return;
            const u32 a = rd_reg_op(L, ai.ops[0]);
            const u32 b = eval_operand(L, 1, sz);
            set_flags(L, ai.op == A64_CMP ? FK_SUB : FK_ADD, a, b);
            return;
        }
        case A64_NEG: case A64_NEGS: {
            if (ai.nops < 2) return;
            const u32 b = eval_operand(L, 1, sz);
            const u32 r = tmp(L, P_NEG, (u8)sz, 1, b);
            if (ai.op == A64_NEGS) set_flags(L, FK_SUB, cst(L, 0, sz), b);
            wr_reg_op(L, ai.ops[0], r);
            return;
        }
        case A64_ADC: case A64_ADCS: case A64_SBC: case A64_SBCS: {
            if (ai.nops < 3) return;
            const bool is_sub = ai.op == A64_SBC || ai.op == A64_SBCS;
            const bool setf = ai.op == A64_ADCS || ai.op == A64_SBCS;
            const u32 a = rd_reg_op(L, ai.ops[1]);
            const u32 b = rd_reg_op(L, ai.ops[2]);
            // Carry/borrow in: CC_B on FK_ADD is carry-out (1 if wrapped), CC_B on FK_SUB is borrow (1 if a < b = !C).
            const u32 cf = zext(L, tmp_aux(L, P_COND, 1, CC_B, 0, 1, L->flags), sz);
            const u16 pk = is_sub ? P_SUB : P_ADD;
            const u32 r = tmp(L, pk, (u8)sz, 2, tmp(L, pk, (u8)sz, 2, a, b), cf);
            if (setf) set_flags(L, is_sub ? FK_ARM_SBC : FK_ADC, a, b);
            wr_reg_op(L, ai.ops[0], r);
            return;
        }
        case A64_NGC: {
            if (ai.nops < 2) return;
            const u32 b = rd_reg_op(L, ai.ops[1]);
            const u32 cf = zext(L, tmp_aux(L, P_COND, 1, CC_B, 0, 1, L->flags), sz);
            const u32 r = tmp(L, P_SUB, (u8)sz, 2, tmp(L, P_NEG, (u8)sz, 1, b), cf);
            wr_reg_op(L, ai.ops[0], r);
            return;
        }
        case A64_MUL: {
            if (ai.nops < 3) return;
            wr_reg_op(L, ai.ops[0], tmp(L, P_MUL, (u8)sz, 2, rd_reg_op(L, ai.ops[1]), rd_reg_op(L, ai.ops[2])));
            return;
        }
        case A64_MNEG: {
            if (ai.nops < 3) return;
            const u32 p = tmp(L, P_MUL, (u8)sz, 2, rd_reg_op(L, ai.ops[1]), rd_reg_op(L, ai.ops[2]));
            wr_reg_op(L, ai.ops[0], tmp(L, P_NEG, (u8)sz, 1, p));
            return;
        }
        case A64_MADD: case A64_MSUB: {
            if (ai.nops < 4) return;
            const u32 p = tmp(L, P_MUL, (u8)sz, 2, rd_reg_op(L, ai.ops[1]), rd_reg_op(L, ai.ops[2]));
            const u32 a = rd_reg_op(L, ai.ops[3]);
            wr_reg_op(L, ai.ops[0], tmp(L, ai.op == A64_MADD ? P_ADD : P_SUB, (u8)sz, 2, a, p));
            return;
        }
        case A64_SMULL: case A64_UMULL: {
            if (ai.nops < 3) return;
            const bool is_s = ai.op == A64_SMULL;
            const u32 n = is_s ? sext(L, rd_reg_op(L, ai.ops[1]), 8) : zext(L, rd_reg_op(L, ai.ops[1]), 8);
            const u32 m = is_s ? sext(L, rd_reg_op(L, ai.ops[2]), 8) : zext(L, rd_reg_op(L, ai.ops[2]), 8);
            wr_reg_op(L, ai.ops[0], tmp(L, P_MUL, 8, 2, n, m));
            return;
        }
        case A64_SMADDL: case A64_SMSUBL: case A64_UMADDL: case A64_UMSUBL: {
            if (ai.nops < 4) return;
            const bool is_s = ai.op == A64_SMADDL || ai.op == A64_SMSUBL;
            const bool is_sub = ai.op == A64_SMSUBL || ai.op == A64_UMSUBL;
            const u32 n = is_s ? sext(L, rd_reg_op(L, ai.ops[1]), 8) : zext(L, rd_reg_op(L, ai.ops[1]), 8);
            const u32 m = is_s ? sext(L, rd_reg_op(L, ai.ops[2]), 8) : zext(L, rd_reg_op(L, ai.ops[2]), 8);
            const u32 p = tmp(L, P_MUL, 8, 2, n, m);
            const u32 a = rd_reg_op(L, ai.ops[3]);
            wr_reg_op(L, ai.ops[0], tmp(L, is_sub ? P_SUB : P_ADD, 8, 2, a, p));
            return;
        }
        case A64_SMULH: case A64_UMULH: {
            if (ai.nops < 3) return;
            const bool is_s = ai.op == A64_SMULH;
            const u32 n = is_s ? sext(L, rd_reg_op(L, ai.ops[1]), 16) : zext(L, rd_reg_op(L, ai.ops[1]), 16);
            const u32 m = is_s ? sext(L, rd_reg_op(L, ai.ops[2]), 16) : zext(L, rd_reg_op(L, ai.ops[2]), 16);
            const u32 p = tmp(L, P_MUL, 16, 2, n, m);
            wr_reg_op(L, ai.ops[0], trunc(L, p, 8, 8));
            return;
        }
        case A64_SDIV: case A64_UDIV: {
            if (ai.nops < 3) return;
            wr_reg_op(L, ai.ops[0], tmp(L, ai.op == A64_SDIV ? P_SDIV : P_UDIV, (u8)sz, 2,
                                        rd_reg_op(L, ai.ops[1]), rd_reg_op(L, ai.ops[2])));
            return;
        }

        // ---- Logical ----
        case A64_AND: case A64_ANDS: case A64_ORR: case A64_ORN:
        case A64_EOR: case A64_EON: case A64_BIC: case A64_BICS: {
            if (ai.nops < 3) return;
            const u32 a = rd_reg_op(L, ai.ops[1]);
            u32 b = eval_operand(L, 2, sz);
            if (ai.op == A64_BIC || ai.op == A64_BICS || ai.op == A64_ORN || ai.op == A64_EON)
                b = tmp(L, P_NOT, (u8)sz, 1, b);
            const u16 pk = (ai.op == A64_ORR || ai.op == A64_ORN) ? P_OR
                         : (ai.op == A64_EOR || ai.op == A64_EON) ? P_XOR
                                                                  : P_AND;
            const u32 r = tmp(L, pk, (u8)sz, 2, a, b);
            if (ai.op == A64_ANDS || ai.op == A64_BICS) set_flags(L, FK_LOGIC, r);
            wr_reg_op(L, ai.ops[0], r);
            return;
        }
        case A64_TST: {
            if (ai.nops < 2) return;
            const u32 a = rd_reg_op(L, ai.ops[0]);
            const u32 b = eval_operand(L, 1, sz);
            set_flags(L, FK_LOGIC, tmp(L, P_AND, (u8)sz, 2, a, b));
            return;
        }
        case A64_MVN: {
            if (ai.nops < 2) return;
            wr_reg_op(L, ai.ops[0], tmp(L, P_NOT, (u8)sz, 1, eval_operand(L, 1, sz)));
            return;
        }

        // ---- Shifts & Extract ----
        case A64_LSL: case A64_LSR: case A64_ASR: case A64_ROR: {
            if (ai.nops < 3) return;
            const u32 a = rd_reg_op(L, ai.ops[1]);
            const u32 mask = sz * 8u - 1u;
            u32 n = eval_operand(L, 2, sz);
            n = pir_is_int(L->f, n) ? cst(L, pir_cval(L->f, n) & mask, 1)
                                    : trunc(L, tmp(L, P_AND, (u8)sz, 2, n, cst(L, mask, sz)), 1);
            const u16 pk = ai.op == A64_LSL ? P_SHL : ai.op == A64_LSR ? P_SHR : ai.op == A64_ASR ? P_SAR : P_ROR;
            wr_reg_op(L, ai.ops[0], tmp(L, pk, (u8)sz, 2, a, n));
            return;
        }
        case A64_EXTR: {
            if (ai.nops < 4) return;
            const u32 bits = sz * 8u;
            const u32 lsb = (u32)ai.ops[3].imm & (bits - 1u);
            const u32 hi = rd_reg_op(L, ai.ops[1]);
            const u32 lo = rd_reg_op(L, ai.ops[2]);
            if (!lsb) { wr_reg_op(L, ai.ops[0], lo); return; }
            const u32 p0 = tmp(L, P_SHR, (u8)sz, 2, lo, cst(L, lsb, 1));
            const u32 p1 = tmp(L, P_SHL, (u8)sz, 2, hi, cst(L, bits - lsb, 1));
            wr_reg_op(L, ai.ops[0], tmp(L, P_OR, (u8)sz, 2, p0, p1));
            return;
        }

        // ---- Bitfields & Sign/Zero Extensions ----
        case A64_SXTB: if (ai.nops >= 2) wr_reg_op(L, ai.ops[0], sext(L, trunc(L, rd_reg_op(L, ai.ops[1]), 1), sz)); return;
        case A64_SXTH: if (ai.nops >= 2) wr_reg_op(L, ai.ops[0], sext(L, trunc(L, rd_reg_op(L, ai.ops[1]), 2), sz)); return;
        case A64_SXTW: if (ai.nops >= 2) wr_reg_op(L, ai.ops[0], sext(L, trunc(L, rd_reg_op(L, ai.ops[1]), 4), sz)); return;
        case A64_UXTB: if (ai.nops >= 2) wr_reg_op(L, ai.ops[0], zext(L, trunc(L, rd_reg_op(L, ai.ops[1]), 1), sz)); return;
        case A64_UXTH: if (ai.nops >= 2) wr_reg_op(L, ai.ops[0], zext(L, trunc(L, rd_reg_op(L, ai.ops[1]), 2), sz)); return;
        case A64_UBFX: if (ai.nops >= 4) lift_ubfx_sbfx(L, false, sz, (u32)ai.ops[2].imm, (u32)ai.ops[3].imm); return;
        case A64_SBFX: if (ai.nops >= 4) lift_ubfx_sbfx(L, true, sz, (u32)ai.ops[2].imm, (u32)ai.ops[3].imm); return;
        case A64_BFI:  if (ai.nops >= 4) lift_bfi(L, sz, (u32)ai.ops[2].imm, (u32)ai.ops[3].imm); return;
        case A64_BFXIL: if (ai.nops >= 4) lift_bfxil(L, sz, (u32)ai.ops[2].imm, (u32)ai.ops[3].imm); return;
        case A64_UBFM: case A64_SBFM: case A64_BFM: {
            if (ai.nops < 4) return;
            const u32 bits = sz * 8u;
            const u32 r = (u32)ai.ops[2].imm & (bits - 1u);
            const u32 s = (u32)ai.ops[3].imm & (bits - 1u);
            if (s >= r) {
                const u32 w = s - r + 1u;
                if (ai.op == A64_BFM) lift_bfxil(L, sz, r, w);
                else lift_ubfx_sbfx(L, ai.op == A64_SBFM, sz, r, w);
            } else {
                const u32 lsb = (bits - r) & (bits - 1u);
                const u32 w = s + 1u;
                if (ai.op == A64_BFM) {
                    lift_bfi(L, sz, lsb, w);
                } else {
                    u32 v = rd_reg_op(L, ai.ops[1]);
                    if (vsize(L, v) != sz) v = zext(L, v, sz);
                    if (ai.op == A64_SBFM) {
                        const u32 sh = bits - w;
                        if (sh) v = tmp(L, P_SAR, (u8)sz, 2, tmp(L, P_SHL, (u8)sz, 2, v, cst(L, sh, 1)), cst(L, sh, 1));
                    } else if (w < bits) {
                        const u64 wmask = w >= 64 ? ~0ull : ((1ull << w) - 1ull);
                        v = tmp(L, P_AND, (u8)sz, 2, v, cst(L, wmask, sz));
                    }
                    if (lsb) v = tmp(L, P_SHL, (u8)sz, 2, v, cst(L, lsb, 1));
                    wr_reg_op(L, ai.ops[0], v);
                }
            }
            return;
        }

        // ---- Bit Manipulation Intrinsics ----
        case A64_CLZ: case A64_CLS: case A64_RBIT: case A64_REV: case A64_REV16: case A64_REV32: {
            if (ai.nops < 2) return;
            const char* nm = nullptr;
            switch (ai.op) {
                case A64_CLZ:   nm = "__clz"; break;
                case A64_CLS:   nm = "__cls"; break;
                case A64_RBIT:  nm = "__rbit"; break;
                case A64_REV:   nm = sz == 8 ? "_byteswap_uint64" : "_byteswap_ulong"; break;
                case A64_REV16: nm = "__rev16"; break;
                default:        nm = "__rev32"; break;
            }
            const u16 nid = (u16)pir_name(L->f, nm);
            wr_reg_op(L, ai.ops[0], tmp_aux(L, P_INTRIN, (u8)sz, 0, nid, 1, rd_reg_op(L, ai.ops[1])));
            return;
        }

        // ---- Conditional Select & Conditional Compare ----
        case A64_CSEL: case A64_CSINC: case A64_CSINV: case A64_CSNEG: {
            if (ai.nops < 4) return;
            const u32 c = eval_cond(L, ai.cond);
            const u32 tv = rd_reg_op(L, ai.ops[1]);
            u32 fv = rd_reg_op(L, ai.ops[2]);
            if (ai.op == A64_CSINC) fv = tmp(L, P_ADD, (u8)sz, 2, fv, cst(L, 1, sz));
            else if (ai.op == A64_CSINV) fv = tmp(L, P_NOT, (u8)sz, 1, fv);
            else if (ai.op == A64_CSNEG) fv = tmp(L, P_NEG, (u8)sz, 1, fv);
            wr_reg_op(L, ai.ops[0], tmp(L, P_SELECT, (u8)sz, 3, c, tv, fv));
            return;
        }
        case A64_CSET: case A64_CSETM: {
            if (ai.nops < 2) return;
            const u32 c = eval_cond(L, ai.cond);
            if (ai.op == A64_CSET) wr_reg_op(L, ai.ops[0], zext(L, c, sz));
            else wr_reg_op(L, ai.ops[0], tmp(L, P_SELECT, (u8)sz, 3, c, cst(L, ~0ull, sz), cst(L, 0, sz)));
            return;
        }
        case A64_CINC: case A64_CINV: case A64_CNEG: {
            if (ai.nops < 3) return;
            const u32 c = eval_cond(L, ai.cond);
            const u32 src = rd_reg_op(L, ai.ops[1]);
            const u32 tv = ai.op == A64_CINC ? tmp(L, P_ADD, (u8)sz, 2, src, cst(L, 1, sz))
                         : ai.op == A64_CINV ? tmp(L, P_NOT, (u8)sz, 1, src)
                                             : tmp(L, P_NEG, (u8)sz, 1, src);
            wr_reg_op(L, ai.ops[0], tmp(L, P_SELECT, (u8)sz, 3, c, tv, src));
            return;
        }
        case A64_CCMP: case A64_CCMN: {
            if (ai.nops < 4) return;
            if (!L->d->fl_live_after) { L->ccmp_active = false; L->last_flags_fp = false; return; }
            const u32 guard = eval_cond(L, ai.cond);
            const u32 a = rd_reg_op(L, ai.ops[0]);
            const u32 b = eval_operand(L, 1, sz);
            set_flags(L, ai.op == A64_CCMP ? FK_SUB : FK_ADD, a, b);
            L->ccmp_active = true;
            L->ccmp_guard = guard;
            L->ccmp_nzcv = (u8)(ai.ops[2].imm & 0xFu);
            return;
        }

        // ---- Loads & Stores ----
        case A64_LDR: case A64_LDRB: case A64_LDRH:
        case A64_LDUR: case A64_LDURB: case A64_LDURH:
            lift_load_single(L, false);
            return;
        case A64_LDRSB: case A64_LDRSH: case A64_LDRSW:
        case A64_LDURSB: case A64_LDURSH: case A64_LDURSW:
            lift_load_single(L, true);
            return;
        case A64_STR: case A64_STRB: case A64_STRH:
        case A64_STUR: case A64_STURB: case A64_STURH:
            lift_store_single(L);
            return;
        case A64_LDP: case A64_LDNP:
            lift_load_pair(L, false);
            return;
        case A64_LDPSW:
            lift_load_pair(L, true);
            return;
        case A64_STP: case A64_STNP:
            lift_store_pair(L);
            return;

        // ---- Exclusives & LSE Atomics ----
        case A64_LDAR: case A64_LDARB: case A64_LDARH:
        case A64_LDAXR: case A64_LDAXRB: case A64_LDAXRH:
        case A64_LDXR: case A64_LDXRB: case A64_LDXRH:
        case A64_STLR: case A64_STLRB: case A64_STLRH:
        case A64_STLXR: case A64_STLXRB: case A64_STLXRH:
        case A64_STXR: case A64_STXRB: case A64_STXRH:
        case A64_CAS: case A64_CASB: case A64_CASH: case A64_CASP:
        case A64_SWP: case A64_SWPB: case A64_SWPH:
        case A64_LDADD: case A64_LDADDB: case A64_LDADDH:
        case A64_LDCLR: case A64_LDEOR: case A64_LDSET:
        case A64_LDSMAX: case A64_LDSMIN: case A64_LDUMAX: case A64_LDUMIN:
            lift_atomic(L);
            return;

        // ---- Scalar Floating-Point ----
        case A64_FMOV: case A64_FADD: case A64_FSUB: case A64_FMUL: case A64_FDIV:
        case A64_FNEG: case A64_FABS: case A64_FSQRT:
        case A64_FMAX: case A64_FMIN: case A64_FMAXNM: case A64_FMINNM:
        case A64_FMADD: case A64_FMSUB: case A64_FNMADD: case A64_FNMSUB:
        case A64_FCMP: case A64_FCMPE: case A64_FCCMP: case A64_FCCMPE: case A64_FCSEL:
        case A64_FCVT: case A64_FCVTZS: case A64_FCVTZU:
        case A64_FCVTNS: case A64_FCVTNU: case A64_FCVTMS: case A64_FCVTPS: case A64_FCVTAS:
        case A64_SCVTF: case A64_UCVTF:
        case A64_FRINTN: case A64_FRINTP: case A64_FRINTM: case A64_FRINTZ:
        case A64_FRINTA: case A64_FRINTX: case A64_FRINTI:
            lift_scalar_fp(L);
            return;

        // ---- Terminators (lifted in lift_terminator) ----
        case A64_B: case A64_B_COND: case A64_CBZ: case A64_CBNZ: case A64_TBZ: case A64_TBNZ:
        case A64_BR: case A64_BRAA: case A64_BRAB: case A64_RET: case A64_RETAA: case A64_RETAB: case A64_ERET:
            return;

        // ---- NEON / Unknown ----
        default:
            lift_fallback_intrin(L);
            return;
    }
}

// ---- block terminators ----

void add_succ(A64Lift* L, u32 b) {
    vec_push(&L->f->succs, b);
    ++L->f->blocks.data[L->blk].nsucc;
}

u32 stub_block(A64Lift* L, Rva target) {
    PirFunc* f = L->f;
    for (u32 i = 0; i < L->stubs.count; ++i)
        if (L->stubs.data[i].target == target) return L->stubs.data[i].block;
    PirBlock* b = vec_push(&f->blocks);
    if (!b) return NONE;
    b->start = RVA_NONE;
    b->flags = PB_SYNTH;
    vec_push(&L->stubs, A64PendingStub{ f->blocks.count - 1, target, L->t });
    return f->blocks.count - 1;
}

u32 edge_target(A64Lift* L, u32 lb, u8 kind) {
    const Analysis* a = L->dc->an;
    const Block& blk = a->blocks[L->c->first_block + lb];
    for (u32 e = 0; e < blk.edge_count; ++e) {
        const Edge& ed = a->edges[blk.first_edge + e];
        if (ed.kind == kind && ed.to - L->c->first_block < L->c->nblocks) return ed.to - L->c->first_block;
    }
    return NONE;
}

// Scans backwards in block `lb` for the indexed table load feeding `BR` to extract the switch index register.
u32 find_switch_index(A64Lift* L, u32 lb) {
    const u32 start = L->c->blk_insn[lb];
    const u32 end = L->c->blk_insn[lb + 1];
    if (end <= start + 1) return NONE;
    for (u32 i = end - 1; i-- > start;) {
        const Arm64Insn& ai = L->c->insns[i].in;
        if (!L->c->insns[i].ok) continue;
        for (u32 k = 0; k < ai.nops && k < 5; ++k) {
            const Arm64Operand& m = ai.ops[k];
            if (m.kind == A64O_MEM && m.idx_reg != 0xFF && m.idx_reg < 31) {
                return rd_gpr(L, m.idx_reg, m.idx_class == A64R_W ? 4 : 8, false);
            }
        }
    }
    return NONE;
}

void lift_terminator(A64Lift* L, u32 lb, const Arm64DInsn* last) {
    PirFunc* f = L->f;
    const Analysis* a = L->dc->an;
    const Block& blk = a->blocks[L->c->first_block + lb];
    PirBlock& pb = f->blocks.data[L->blk];
    pb.succ = f->succs.count;

    if (!last || !last->ok) {
        const u32 fall = edge_target(L, lb, EDGE_FALL);
        if (fall != NONE) { emit(L, P_BRANCH, 0, NONE, 0); add_succ(L, fall); }
        return;
    }

    const Arm64Insn& ai = last->in;
    if (last->flow == FLOW_JCC || ai.op == A64_B_COND || ai.op == A64_CBZ || ai.op == A64_CBNZ ||
        ai.op == A64_TBZ || ai.op == A64_TBNZ) {
        u32 c = NONE;
        if (ai.op == A64_B_COND) {
            if (ai.cond >= A64C_AL) {
                const u32 to = edge_target(L, lb, EDGE_COND_TAKEN);
                const u32 dst = to != NONE ? to : edge_target(L, lb, EDGE_JUMP);
                if (dst != NONE) { emit(L, P_BRANCH, 0, NONE, 0); add_succ(L, dst); }
                return;
            }
            c = eval_cond(L, ai.cond);
        } else if (ai.op == A64_CBZ || ai.op == A64_CBNZ) {
            const u32 x = rd_reg_op(L, ai.ops[0]);
            c = tmp(L, ai.op == A64_CBZ ? P_EQ : P_NE, 1, 2, x, cst(L, 0, vsize(L, x)));
        } else if (ai.op == A64_TBZ || ai.op == A64_TBNZ) {
            const u32 x = rd_reg_op(L, ai.ops[0]);
            const u32 bpos = (u32)ai.ops[1].imm & 63u;
            const u32 xsz = vsize(L, x);
            const u32 masked = tmp(L, P_AND, (u8)xsz, 2, x, cst(L, 1ull << (bpos & (xsz * 8u - 1u)), xsz));
            c = tmp(L, ai.op == A64_TBZ ? P_EQ : P_NE, 1, 2, masked, cst(L, 0, xsz));
        } else {
            c = eval_cond(L, ai.cond);
        }

        u32 taken = edge_target(L, lb, EDGE_COND_TAKEN);
        const u32 fall = edge_target(L, lb, EDGE_COND_FALL);
        if (taken == NONE && last->target != RVA_NONE && an_func_at(a, last->target) != NONE)
            taken = stub_block(L, last->target);
        if (taken == NONE) taken = edge_target(L, lb, EDGE_JUMP);
        if (taken != NONE && fall != NONE) {
            emit(L, P_CBRANCH, 0, NONE, 1, c);
            add_succ(L, taken);
            add_succ(L, fall);
        } else if (taken != NONE || fall != NONE) {
            emit(L, P_BRANCH, 0, NONE, 0);
            add_succ(L, taken != NONE ? taken : fall);
        }
        return;
    }

    if (last->flow == FLOW_RET || ai.op == A64_RET || ai.op == A64_RETAA || ai.op == A64_RETAB || ai.op == A64_ERET) {
        lift_ret(L);
        return;
    }

    if (last->flow == FLOW_JMP || ai.op == A64_B) {
        const u32 to = edge_target(L, lb, EDGE_JUMP);
        if (to != NONE && !(blk.flags & BLK_TAILCALL)) {
            emit(L, P_BRANCH, 0, NONE, 0);
            add_succ(L, to);
            return;
        }
        lift_call(L, true);
        return;
    }

    if (last->flow == FLOW_JMP_IND || last->flow == FLOW_JMP_TABLE ||
        ai.op == A64_BR || ai.op == A64_BRAA || ai.op == A64_BRAB) {
        const SwitchTable* swt = an_switch_at(a, last->rva);
        const bool is_sw = swt != nullptr || (blk.flags & BLK_SWITCH) != 0;
        if (is_sw) {
            const u32 target = ai.nops >= 1 ? zext(L, rd_reg_op(L, ai.ops[0]), 8) : undef(L, 8);
            const u32 index = find_switch_index(L, lb);
            emit(L, P_SWITCH, 0, NONE, index != NONE ? 2 : 1, target, index);
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const Edge& ed = a->edges[blk.first_edge + e];
                const u32 to = ed.to - L->c->first_block;
                if (to < L->c->nblocks) add_succ(L, to);
            }
            return;
        }
        // Indirect tail-call through GOT/IAT, function pointer, or dynamic import.
        if ((blk.flags & BLK_TAILCALL) ||
            (last->target != RVA_NONE && (arm64_import_at(a, last->target) != nullptr || an_func_at(a, last->target) != NONE)) ||
            (!blk.edge_count && a->dynimport_count && an_dynimport_use(a, last->rva))) {
            lift_call(L, true);
            return;
        }
        const u32 target = ai.nops >= 1 ? zext(L, rd_reg_op(L, ai.ops[0]), 8) : undef(L, 8);
        emit(L, P_JMPIND, 0, NONE, 1, target);
        for (u32 e = 0; e < blk.edge_count; ++e) {
            const Edge& ed = a->edges[blk.first_edge + e];
            const u32 to = ed.to - L->c->first_block;
            if (to < L->c->nblocks) add_succ(L, to);
        }
        return;
    }

    if (last->flow == FLOW_TRAP || last->flow == FLOW_CALL_NORET || last->flow == FLOW_INVALID) return;
    const u32 fall = edge_target(L, lb, EDGE_FALL);
    if (fall != NONE) { emit(L, P_BRANCH, 0, NONE, 0); add_succ(L, fall); }
}

// ---- stack slot grouping & escape bounds (mirrors src/ir/lift.cpp) ----

i64 save_bound(const A64Lift* L, i64 x) {
    if (x >= 0) return 0x1000000;
    const Arm64Save& sv = L->c->saves;
    for (u32 i = 0; i < sv.nslots; ++i)
        if (sv.slots[i].off == x) return x;
    i64 end = 0;
    if (const u32 z = sp_zone_of(x)) end = sp_zone_base(z) + SP_ZONE_GAP / 2;
    for (u32 i = 0; i < sv.nslots; ++i)
        if (sv.slots[i].off > x && sv.slots[i].off < end) end = sv.slots[i].off;
    return end;
}

i64 esc_obj_end(const A64Lift* L, const PirEscObj& o) {
    const i64 lim = save_bound(L, o.off);
    const i64 hi = (i64)o.off + (i64)o.size;
    return hi < lim ? hi : lim;
}

i64 extent_end(A64Lift* L, i64 x) {
    if (x >= 0) {
        i64 end = x + 8;
        for (u32 i = 0; i < L->f->esc_objs.count; ++i) {
            const PirEscObj& o = L->f->esc_objs.data[i];
            const i64 ohi = esc_obj_end(L, o);
            if (o.off <= x && x < ohi && ohi > end) end = ohi;
        }
        return end;
    }
    const i64 save_end = save_bound(L, x);
    if (save_end == x) return x;
    i64 min_end = x;
    for (u32 i = 0; i < L->f->esc_objs.count; ++i) {
        const PirEscObj& o = L->f->esc_objs.data[i];
        const i64 ohi = esc_obj_end(L, o);
        if (o.off <= x && x < ohi) {
            const i64 cap = ohi < save_end ? ohi : save_end;
            if (cap > min_end) min_end = cap;
        }
    }
    if (min_end > x) {
        bool grew = true;
        while (grew) {
            grew = false;
            for (u32 i = 0; i < L->f->esc_objs.count; ++i) {
                const PirEscObj& o = L->f->esc_objs.data[i];
                const i64 ohi = esc_obj_end(L, o);
                if (o.off < min_end && ohi > min_end) {
                    const i64 cap = ohi < save_end ? ohi : save_end;
                    if (cap > min_end) { min_end = cap; grew = true; }
                }
            }
        }
    }
    i64 end = save_end;
    for (u32 i = 0; i < L->f->escapes.count; ++i) {
        const i64 y = L->f->escapes.data[i];
        if (y > x && y < end && y >= min_end) end = y;
    }
    return end;
}

bool escaped_range(A64Lift* L, i64 lo, i64 hi) {
    for (u32 i = 0; i < L->f->escapes.count; ++i) {
        const i64 x = L->f->escapes.data[i];
        if (lo < extent_end(L, x) && hi > x) return true;
    }
    for (u32 i = 0; i < L->f->esc_objs.count; ++i) {
        const PirEscObj& o = L->f->esc_objs.data[i];
        const i64 ohi = esc_obj_end(L, o);
        if (ohi > o.off && lo < ohi && hi > o.off) return true;
    }
    return false;
}

void normalize_esc_objs(A64Lift* L, const A64Group* g0, u32 ng0) {
    PirFunc* f = L->f;
    if (!f->esc_objs.count) return;
    u32 kept = 0;
    for (u32 i = 0; i < f->esc_objs.count; ++i) {
        const PirEscObj o = f->esc_objs.data[i];
        const i64 lo = o.off;
        const i64 lim = save_bound(L, lo);
        i64 hi = lo + (i64)o.size;
        if (hi > lim) hi = lim;
        if (hi <= lo) continue;
        for (u32 k = 0; k < ng0; ++k) {
            if ((i64)g0[k].lo < hi && (i64)g0[k].hi > lo) {
                const i64 nhi = (i64)g0[k].hi < lim ? (i64)g0[k].hi : lim;
                if (nhi > hi) hi = nhi;
            }
        }
        f->esc_objs.data[kept++] = PirEscObj{ (i32)lo, (u32)(hi - lo) };
    }
    f->esc_objs.count = kept;
    if (!kept) return;
    for (u32 i = 1; i < kept; ++i) {
        const PirEscObj x = f->esc_objs.data[i];
        u32 j = i;
        while (j > 0 && (f->esc_objs.data[j - 1].off > x.off ||
                         (f->esc_objs.data[j - 1].off == x.off && f->esc_objs.data[j - 1].size < x.size))) {
            f->esc_objs.data[j] = f->esc_objs.data[j - 1];
            --j;
        }
        f->esc_objs.data[j] = x;
    }
    u32 out_n = 0;
    for (u32 i = 0; i < kept; ++i) {
        const PirEscObj cur = f->esc_objs.data[i];
        if (out_n) {
            PirEscObj& prev = f->esc_objs.data[out_n - 1];
            const i64 prev_hi = (i64)prev.off + (i64)prev.size;
            if ((i64)cur.off < prev_hi) {
                const i64 cur_hi = (i64)cur.off + (i64)cur.size;
                const i64 lim = save_bound(L, prev.off);
                const i64 nhi = cur_hi < lim ? cur_hi : lim;
                if (nhi > prev_hi) prev.size = (u32)(nhi - prev.off);
                continue;
            }
        }
        f->esc_objs.data[out_n++] = cur;
    }
    f->esc_objs.count = out_n;
    for (u32 i = 0; i < out_n; ++i) {
        const PirEscObj& o = f->esc_objs.data[i];
        vec_push(&f->esc_ranges, o.off);
        vec_push(&f->esc_ranges, (i32)((i64)o.off + (i64)o.size));
    }
}

void write_piece(A64Lift* L, u32 anchor, u32 v, i32 voff, i32 lo, i32 hi, const A64Group& gr, bool reuse) {
    PirFunc* f = L->f;
    const u32 t = pir_new_op_before(f, anchor, P_TRUNC, (u8)(hi - lo), &v, 1);
    if (t == NONE) return;
    f->ops.data[f->vals.data[t].def].aux2 = (u16)(lo - voff);
    const PirLoc gl = f->locs.data[gr.loc];
    const bool whole = gl.off == lo && (i32)gl.size == hi - lo;
    u32 w = anchor;
    if (!reuse) {
        const u32 srcs[2] = { gl.val, t };
        const u32 d = whole ? pir_new_op_before(f, anchor, P_COPY, (u8)gl.size, &t, 1)
                            : pir_new_op_before(f, anchor, P_INSERT, (u8)gl.size, srcs, 2);
        if (d == NONE) return;
        w = f->vals.data[d].def;
    }
    PirOp* op = &f->ops.data[w];
    op->kind = whole ? P_COPY : P_INSERT;
    op->nsrc = whole ? 1 : 2;
    op->src[0] = whole ? t : gl.val;
    op->src[1] = whole ? NONE : t;
    op->aux2 = whole ? 0 : (u16)(lo - gl.off);
    op->size = (u8)gl.size;
    op->dst = gl.val;
}

void group_slots(A64Lift* L) {
    PirFunc* f = L->f;
    for (u32 i = 0; i < f->escapes.count; ++i)
        if (f->escapes.data[i] < 0 && extent_end(L, f->escapes.data[i]) == f->escapes.data[i])
            vec_push(&f->end_addrs, f->escapes.data[i]);
    const u32 n = L->slots.count;
    if (!n) {
        normalize_esc_objs(L, nullptr, 0);
        return;
    }
    A64SlotKey* s = arena_push_array<A64SlotKey>(&L->dc->arena, n);
    u32* group_of = arena_push_array<u32>(&L->dc->arena, n);
    A64Group* g = arena_push_array<A64Group>(&L->dc->arena, 2 * n);
    A64Group* g0 = arena_push_array<A64Group>(&L->dc->arena, n);
    i32* pts = arena_push_array<i32>(&L->dc->arena, 2 * n);
    const u32 nprov = f->locs.count;
    u32* prov = arena_push_array<u32>(&L->dc->arena, nprov);
    if (!s || !group_of || !g || !g0 || !pts || !prov) {
        normalize_esc_objs(L, nullptr, 0);
        return;
    }
    memcpy(s, L->slots.data, n * sizeof(A64SlotKey));
    for (u32 i = 1; i < n; ++i) {
        const A64SlotKey k = s[i];
        u32 j = i;
        while (j > 0 && (s[j - 1].off > k.off || (s[j - 1].off == k.off && s[j - 1].size < k.size))) {
            s[j] = s[j - 1];
            --j;
        }
        s[j] = k;
    }
    u32 ng0 = 0;
    for (u32 i = 0; i < n; ++i) {
        const i32 lo = s[i].off, hi = s[i].off + (i32)s[i].size;
        if (ng0 && lo < g0[ng0 - 1].hi) {
            if (hi > g0[ng0 - 1].hi) g0[ng0 - 1].hi = hi;
        } else {
            g0[ng0++] = A64Group{ lo, hi, NONE, false };
        }
    }
    normalize_esc_objs(L, g0, ng0);
    u32 ng = 0;
    for (u32 i = 0, first = 0; i < ng0; ++i) {
        u32 last = first;
        while (last < n && s[last].off < g0[i].hi) ++last;
        const bool esc = g0[i].hi - g0[i].lo > 64 || escaped_range(L, g0[i].lo, g0[i].hi);
        u32 np = 0;
        for (u32 j = first; j < last && !esc; ++j) {
            const i32 b[2] = { s[j].off, s[j].off + (i32)s[j].size };
            for (u32 q = 0; q < 2; ++q) {
                const i32 p = b[q];
                if (p <= g0[i].lo || p >= g0[i].hi) continue;
                bool ok = true;
                for (u32 r = first; r < last && ok; ++r)
                    ok = !(s[r].read && s[r].off < p && p < s[r].off + (i32)s[r].size);
                for (u32 r = 0; r < np && ok; ++r) ok = pts[r] != p;
                if (ok) pts[np++] = p;
            }
        }
        for (u32 a = 1; a < np; ++a) {
            const i32 x = pts[a];
            u32 b = a;
            while (b && pts[b - 1] > x) { pts[b] = pts[b - 1]; --b; }
            pts[b] = x;
        }
        i32 lo = g0[i].lo;
        for (u32 q = 0; q <= np; ++q) {
            const i32 hi = q < np ? pts[q] : g0[i].hi;
            if (ng < 2 * n) g[ng++] = A64Group{ lo, hi, NONE, esc };
            lo = hi;
        }
        for (u32 j = first; j < last; ++j) {
            u32 k = ng - 1;
            while (k > 0 && g[k].lo > s[j].off) --k;
            group_of[j] = k;
        }
        first = last;
    }
    for (u32 i = 0; i < nprov; ++i) prov[i] = NONE;
    for (u32 i = 0; i < n; ++i) prov[s[i].loc] = group_of[i];
    for (u32 i = 0; i < ng; ++i) {
        if (!g[i].escaped) g[i].loc = pir_loc(f, LS_STACK, 0, (u32)(g[i].hi - g[i].lo), g[i].lo);
        else { vec_push(&f->esc_ranges, g[i].lo); vec_push(&f->esc_ranges, g[i].hi); }
    }
    for (u32 q = 0; q < L->slot_ops.count; ++q) {
        const u32 k = L->slot_ops.data[q];
        PirOp* op = &f->ops.data[k];
        if (op->kind != P_COPY) continue;
        const u32 sv = op->src[0], dv = op->dst;
        const u32 sl = f->vals.data[sv].kind == V_LOC ? f->vals.data[sv].loc : NONE;
        const u32 dl = f->vals.data[dv].kind == V_LOC ? f->vals.data[dv].loc : NONE;
        if (sl != NONE && sl < nprov && prov[sl] != NONE) {
            const PirLoc pl = f->locs.data[sl];
            const A64Group& gr = g[prov[sl]];
            if (gr.escaped) {
                const u32 a = stack_const(L, pl.off);
                op = &f->ops.data[k];
                op->kind = P_LOAD;
                op->nsrc = 2;
                op->src[0] = a;
                op->src[1] = L->mem;
            } else {
                const PirLoc& gl = f->locs.data[gr.loc];
                op->src[0] = gl.val;
                if (gl.size != pl.size || gl.off != pl.off) {
                    op->kind = P_TRUNC;
                    op->aux2 = (u16)(pl.off - gl.off);
                }
            }
        } else if (dl != NONE && dl < nprov && prov[dl] != NONE) {
            const PirLoc pl = f->locs.data[dl];
            const u32 gi = prov[dl];
            const A64Group gr = g[gi];
            const i32 end = pl.off + (i32)pl.size;
            if (gr.escaped) {
                const u32 a = stack_const(L, pl.off);
                op = &f->ops.data[k];
                op->kind = P_STORE;
                op->nsrc = 3;
                op->src[2] = L->mem;
                op->src[1] = op->src[0];
                op->src[0] = a;
                op->dst = L->mem;
            } else if (end > gr.hi) {
                const u32 v = op->src[0];
                for (u32 gj = gi + 1; gj < ng && g[gj].lo < end; ++gj)
                    write_piece(L, k, v, pl.off, g[gj].lo, end < g[gj].hi ? end : g[gj].hi, g[gj], false);
                write_piece(L, k, v, pl.off, pl.off, gr.hi, gr, true);
            } else {
                const PirLoc& gl = f->locs.data[gr.loc];
                if (gl.size != pl.size || gl.off != pl.off) {
                    op->kind = P_INSERT;
                    op->nsrc = 2;
                    op->src[1] = op->src[0];
                    op->src[0] = gl.val;
                    op->aux2 = (u16)(pl.off - gl.off);
                    op->size = (u8)gl.size;
                }
                op->dst = gl.val;
            }
        }
    }
    pir_apply_inserts(f);
}

}  // namespace

// ---- public entry point (declared in src/ir/pir.h) ----

bool pir_lift_arm64(PirFunc* f, Decompiler* dc, u32 func) {
    const Analysis* a = dc->an;
    if (func >= a->func_count) return false;
    const Image* img = &a->prog->img;
    pir_reset(f);
    f->an = a;
    f->prog = a->prog;
    f->dc = dc;
    f->func = func;
    f->arch = ARCH_ARM64;
    f->ptr = 8;
    f->cc = abi_cc(abi_default_cc(img->abi, ARCH_ARM64));
    f->mem_loc = pir_loc(f, LS_MEM, 0, 0, 0);
    f->flags_loc = pir_loc(f, LS_FLAGS, 0, 1, 0);
    if (f->mem_loc == NONE || f->flags_loc == NONE) return false;

    Arm64Code* c = arena_push_array<Arm64Code>(&dc->arena, 1);
    if (!c || !arm64_code_load(dc, func, c)) return false;

    A64Lift L = {};
    L.f = f;
    L.dc = dc;
    L.c = c;
    L.mem = f->locs.data[f->mem_loc].val;
    L.flags = f->locs.data[f->flags_loc].val;

    if (!vec_reserve(&f->blocks, c->nblocks + 8)) return false;
    for (u32 b = 0; b < c->nblocks; ++b) {
        PirBlock* pb = vec_push(&f->blocks);
        if (!pb) return false;
        pb->start = a->blocks[c->first_block + b].start;
    }
    const u32 eb = a->funcs[func].entry_block - c->first_block;
    f->entry = eb < c->nblocks ? eb : 0;
    if (c->conflicts) pir_warn(f, "stack delta differs at %u joins", c->conflicts);
    if (c->bad_rets) pir_warn(f, "stack not balanced at %u returns", c->bad_rets);

    for (u32 b = 0; b < c->nblocks; ++b) {
        L.blk = b;
        f->blocks.data[b].first = f->order.count;
        L.t = c->entry[b];
        if (!L.t.valid) memset(&L.t, 0, sizeof(L.t));
        L.nwritten = 0;
        L.wmask = 0;
        L.blk_call = false;
        L.kept_ret = 0;
        L.last_flags_fp = false;
        L.ccmp_active = false;
        L.ccmp_nzcv = 0;
        L.ccmp_guard = NONE;

        const u32 end = c->blk_insn[b + 1];
        const Arm64DInsn* last = nullptr;
        for (u32 i = c->blk_insn[b]; i < end; ++i) {
            L.d = &c->insns[i];
            last = L.d;
            const bool is_term = i + 1 == end && flow_ends_block(L.d->flow) &&
                                 L.d->flow != FLOW_TRAP && L.d->flow != FLOW_INVALID && L.d->flow != FLOW_CALL_NORET;
            if (!is_term) {
                lift_insn(&L);
                arm64_track_step(dc, c, &L.t, L.d);
            }
        }
        L.d = last;
        lift_terminator(&L, b, last);
        vec_push(&f->blk_wmask, PirBlkMask{ L.wmask, L.blk_call ? (u8)1 : (u8)0 });
    }

    // Pad blk_wmask for synthetic tail-call stubs.
    while (f->blk_wmask.count < f->blocks.count)
        vec_push(&f->blk_wmask, PirBlkMask{ 0, 1 });

    // Lift tail-call stubs for conditional branches targeting other functions.
    for (u32 i = 0; i < L.stubs.count; ++i) {
        const A64PendingStub ps = L.stubs.data[i];
        L.blk = ps.block;
        L.t = ps.t;
        L.nwritten = 0;
        L.wmask = 0;
        L.blk_call = false;
        L.kept_ret = 0;
        L.last_flags_fp = false;
        L.ccmp_active = false;
        f->blocks.data[ps.block].first = f->order.count;
        f->blocks.data[ps.block].succ = f->succs.count;
        L.d = nullptr;
        A64CallSite cs = {};
        cs.func = an_func_at(a, ps.target);
        cs.kind = cs.func != NONE ? A64_CALLEE_FUNC : A64_CALLEE_UNKNOWN;
        cs.target = ps.target;
        cs.tval = cst(&L, img->base + ps.target, 8);
        lift_call_site(&L, cs, true);
    }

    group_slots(&L);
    vec_free(&L.slots);
    vec_free(&L.slot_ops);
    vec_free(&L.stubs);
    return true;
}
