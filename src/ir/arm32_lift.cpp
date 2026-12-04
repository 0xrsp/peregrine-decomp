// ARM32 (A32) and Thumb / Thumb-2 (T16/T32) -> pre-SSA PIR lifter (`pir_lift_arm32`).
// Mirrors src/ir/lift.cpp's PIR conventions: full 32-bit GPRs (R0..R14), VFP D0..D31 (S0..S31 as 4-byte halves),
// provisional stack slots grouped into disjoint locals / escaped memory ranges, lazy flags with ARM carry polarity,
// P_SELECT for predicated ALU/moves/loads, clean synthetic mini-diamonds for predicated stores/calls/returns/setflags,
// PC-relative & literal-pool folding, TBB/TBH & PC-indexed switches, and AAPCS32 / Win32-ARM calls.
#include "ir/arm32_code.h"
#include "analysis/dynimport.h"
#include <stdio.h>
#include <string.h>

namespace {

struct A32SlotKey {
    i32 off;
    u32 size;
    u32 loc;
    bool read;
};

struct A32PendingStub {
    u32 block;
    Rva target;
    Arm32Track t;
};

struct A32Group {
    i32 lo, hi;
    u32 loc;
    bool escaped;
};

struct A32Lift {
    PirFunc* f;
    Decompiler* dc;
    Arm32FuncCode* c;
    Arm32Track t;
    const Arm32DInsn* d;
    u32 blk;                        // current PirBlock id being emitted into
    u32 mem;                        // V_LOC value of memory
    u32 flags;                      // V_LOC value of APSR flags
    bool flags_is_fp;               // true when current APSR flags came from VCMP + VMRS
    bool flags_is_add;              // true when current APSR flags came from ADDS / CMN / ADC
    u32 fp_a, fp_b;                 // SSA copies of operands from last VCMP / VCMPE
    Vec<A32SlotKey> slots;          // provisional stack slots
    Vec<u32> slot_ops;              // COPY ops touching provisional slots
    i32 written[32];                // stack offsets written since the last call in this block
    u8 wsize[32];
    u32 nwritten;
    u64 wmask;                      // registers written since the last call in this block
    bool blk_call;                  // this block has a call
    u8 kept_ret;                    // 1 = r0, 2 = d0, 4 = r1 survived last call untouched
    u8 r1_state;                    // 0 = untouched in block, 1 = written not read after, 2 = read after write
    Vec<A32PendingStub> stubs;      // synthetic tail-call stubs for conditional branches to other functions
};

// ---- low-level PIR emit helpers ----

u32 a32_place(A32Lift* L, u32 op) {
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

u32 a32_emit(A32Lift* L, u16 kind, u8 size, u32 dst, u32 n, u32 a = NONE, u32 b = NONE, u32 c = NONE) {
    const u32 s[3] = { a, b, c };
    return a32_place(L, pir_op(L->f, kind, size, dst, s, n));
}

u32 a32_tmp(A32Lift* L, u16 kind, u8 size, u32 n, u32 a = NONE, u32 b = NONE, u32 c = NONE) {
    const u32 dst = pir_new_val(L->f, V_SSA, size, NONE);
    a32_emit(L, kind, size, dst, n, a, b, c);
    return dst;
}

u32 a32_tmp_aux(A32Lift* L, u16 kind, u8 size, u8 aux, u16 aux2, u32 n, u32 a = NONE, u32 b = NONE, u32 c = NONE) {
    const u32 dst = pir_new_val(L->f, V_SSA, size, NONE);
    const u32 op = a32_emit(L, kind, size, dst, n, a, b, c);
    if (op != NONE) {
        L->f->ops.data[op].aux = aux;
        L->f->ops.data[op].aux2 = aux2;
    }
    return dst;
}

inline u32 a32_cst(A32Lift* L, u64 c, u32 size) { return pir_const(L->f, c, (u8)size); }
inline u32 a32_vsize(A32Lift* L, u32 v) { return L->f->vals.data[v].size; }
inline u32 a32_stack_const(A32Lift* L, i64 off) { return pir_stack_const(L->f, off, 4); }
inline u32 a32_undef(A32Lift* L, u32 size) { return a32_tmp(L, P_UNDEF, (u8)size, 0); }

u32 a32_trunc(A32Lift* L, u32 v, u32 size, u32 off = 0) {
    if (a32_vsize(L, v) == size && !off) return v;
    if (pir_is_const(L->f, v)) return a32_cst(L, pir_cval(L->f, v) >> (off * 8u), size);
    return a32_tmp_aux(L, P_TRUNC, (u8)size, 0, (u16)off, 1, v);
}

u32 a32_zext(A32Lift* L, u32 v, u32 size) {
    if (a32_vsize(L, v) == size) return v;
    if (a32_vsize(L, v) > size) return a32_trunc(L, v, size);
    return a32_tmp(L, P_ZEXT, (u8)size, 1, v);
}

u32 a32_sext(A32Lift* L, u32 v, u32 size) {
    if (a32_vsize(L, v) == size) return v;
    if (a32_vsize(L, v) > size) return a32_trunc(L, v, size);
    return a32_tmp(L, P_SEXT, (u8)size, 1, v);
}

u32 a32_bin(A32Lift* L, u16 kind, u32 a, u32 b) { return a32_tmp(L, kind, (u8)a32_vsize(L, a), 2, a, b); }

u32 a32_loc_val(A32Lift* L, u16 reg) {
    const u32 loc = pir_reg_loc(L->f, reg);
    return loc == NONE ? NONE : L->f->locs.data[loc].val;
}

void a32_set_blk_mask(A32Lift* L, u32 blk, u64 regs, bool has_call) {
    PirFunc* f = L->f;
    while (f->blk_wmask.count <= blk) vec_push(&f->blk_wmask, PirBlkMask{ 0, 0 });
    f->blk_wmask.data[blk] = PirBlkMask{ regs, (u8)(has_call ? 1 : 0) };
}

u32 a32_new_synth_block(A32Lift* L) {
    PirBlock* pb = vec_push(&L->f->blocks);
    if (!pb) return NONE;
    pb->start = RVA_NONE;
    pb->flags = PB_SYNTH;
    return L->f->blocks.count - 1u;
}

void a32_add_succ(A32Lift* L, u32 to) {
    vec_push(&L->f->succs, to);
    ++L->f->blocks.data[L->blk].nsucc;
}

inline u32 popcnt16(u16 m) {
    u32 c = 0;
    while (m) { m &= (u16)(m - 1u); ++c; }
    return c;
}

inline bool is_a32_reg_shift(const Arm32Insn& in) {
    return !in.thumb && ((in.raw >> 25) & 7u) == 0u && ((in.raw >> 4) & 1u) != 0u && ((in.raw >> 7) & 1u) == 0u;
}

inline u64 a32_pc_va(const A32Lift* L) {
    const Image* img = &L->dc->an->prog->img;
    return img->base + L->d->rva + (L->d->in.thumb ? 4u : 8u);
}

// ---- VFP immediate expansion & architectural VCVT decode ----

u32 expand_vfp_imm32(u32 imm8) {
    const u32 sign = (imm8 >> 7) & 1u;
    const u32 b = (imm8 >> 6) & 1u;
    const u32 not_b = b ^ 1u;
    const u32 b_rep = b ? 0x1Fu : 0u;
    const u32 exp = (not_b << 7) | (b_rep << 2) | ((imm8 >> 4) & 3u);
    const u32 frac = (imm8 & 0xFu) << 19;
    return (sign << 31) | (exp << 23) | frac;
}

u64 expand_vfp_imm64(u32 imm8) {
    const u64 sign = (u64)((imm8 >> 7) & 1u);
    const u64 b = (u64)((imm8 >> 6) & 1u);
    const u64 not_b = b ^ 1ull;
    const u64 b_rep = b ? 0xFFull : 0ull;
    const u64 exp = (not_b << 10) | (b_rep << 2) | (u64)((imm8 >> 4) & 3u);
    const u64 frac = (u64)(imm8 & 0xFu) << 48;
    return (sign << 63) | (exp << 52) | frac;
}

bool decode_neon_vmov32(const Arm32Insn& in, bool* to_gpr, u8* rt, u8* dn, u8* lane) {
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

// ---- registers & VFP ----

u32 rd_gpr(A32Lift* L, u8 reg) {
    if (reg == A32_PC) return a32_cst(L, a32_pc_va(L), 4);
    if (reg == A32_SP) {
        if (L->t.valid && L->t.r[A32_SP].kind == A32V_SP) return a32_stack_const(L, L->t.r[A32_SP].v);
        return a32_loc_val(L, A32_SP);
    }
    if (reg == A32_R1 && L->r1_state == 1) L->r1_state = 2;
    return a32_loc_val(L, reg);
}

void wr_gpr(A32Lift* L, u8 reg, u32 v, bool pred = false, u32 pred_cond = NONE) {
    if (reg == A32_SP || reg == A32_PC) return;
    if (a32_vsize(L, v) != 4) v = a32_zext(L, v, 4);
    const u32 lv = a32_loc_val(L, reg);
    if (pred && pred_cond != NONE) v = a32_tmp(L, P_SELECT, 4, 3, pred_cond, v, lv);
    a32_emit(L, P_COPY, 4, lv, 1, v);
    L->wmask |= 1ull << reg;
    if (reg == A32_R1) L->r1_state = 1;
}

u32 rd_vfp_d(A32Lift* L, u8 dn) {
    if (dn >= 32u) return a32_undef(L, 8);
    return a32_trunc(L, a32_loc_val(L, (u16)(A32_D0 + dn)), 8, 0);
}

u32 rd_vfp_s(A32Lift* L, u8 sn) {
    if (sn >= 32u) return a32_undef(L, 4);
    return a32_trunc(L, a32_loc_val(L, (u16)(A32_D0 + (sn >> 1))), 4, (sn & 1u) * 4u);
}

u32 rd_vfp(A32Lift* L, u8 reg_class, u8 reg) {
    return reg_class == A32R_D ? rd_vfp_d(L, reg) : rd_vfp_s(L, reg);
}

void wr_vfp_d(A32Lift* L, u8 dn, u32 v, bool pred = false, u32 pred_cond = NONE) {
    if (dn >= 32u) return;
    if (a32_vsize(L, v) != 8) v = a32_zext(L, v, 8);
    const u16 preg = (u16)(A32_D0 + dn);
    const u32 loc = pir_reg_loc(L->f, preg);
    if (loc == NONE) return;
    const u32 lv = L->f->locs.data[loc].val;
    const u32 full = L->f->locs.data[loc].size;
    if (pred && pred_cond != NONE) v = a32_tmp(L, P_SELECT, 8, 3, pred_cond, v, rd_vfp_d(L, dn));
    if (full == 8) a32_emit(L, P_COPY, 8, lv, 1, v);
    else if (full > 8) a32_emit(L, P_ZEXT, (u8)full, lv, 1, v);
    else a32_emit(L, P_COPY, (u8)full, lv, 1, a32_trunc(L, v, full));
    L->wmask |= 1ull << preg;
}

void wr_vfp_s(A32Lift* L, u8 sn, u32 v, bool pred = false, u32 pred_cond = NONE) {
    if (sn >= 32u) return;
    if (a32_vsize(L, v) != 4) v = a32_zext(L, v, 4);
    const u16 preg = (u16)(A32_D0 + (sn >> 1));
    const u32 loc = pir_reg_loc(L->f, preg);
    if (loc == NONE) return;
    const u32 lv = L->f->locs.data[loc].val;
    const u32 full = L->f->locs.data[loc].size;
    if (pred && pred_cond != NONE) v = a32_tmp(L, P_SELECT, 4, 3, pred_cond, v, rd_vfp_s(L, sn));
    const u32 op = a32_emit(L, P_INSERT, (u8)full, lv, 2, lv, v);
    if (op != NONE) L->f->ops.data[op].aux2 = (u16)((sn & 1u) * 4u);
    L->wmask |= 1ull << preg;
}

void wr_vfp(A32Lift* L, u8 reg_class, u8 reg, u32 v, bool pred = false, u32 pred_cond = NONE) {
    if (reg_class == A32R_D) wr_vfp_d(L, reg, v, pred, pred_cond);
    else wr_vfp_s(L, reg, v, pred, pred_cond);
}

// ---- flags & conditions ----

void a32_set_flags(A32Lift* L, u8 kind, u32 a, u32 b = NONE, u32 c = NONE) {
    L->flags_is_fp = false;
    L->flags_is_add = (kind == FK_ADD || kind == FK_ADC);
    if (!(L->d->fl_write & L->d->live_after)) return;
    const bool partial = kind == FK_ADC || kind == FK_ARM_SBC || kind == FK_SBB;
    const u32 op = a32_emit(L, P_FLAGS, a != NONE ? (u8)a32_vsize(L, a) : 1, L->flags, 3, a, b, partial ? L->flags : c);
    if (op != NONE) L->f->ops.data[op].aux = kind;
}

u32 a32_cond_raw(A32Lift* L, u8 cc) {
    return a32_tmp_aux(L, P_COND, 1, cc, 0, 1, L->flags);
}

u8 arm32_int_cond_to_pir(u8 cond, bool is_add) {
    switch (cond) {
        case A32C_EQ: return CC_E;
        case A32C_NE: return CC_NE;
        case A32C_CS: return is_add ? CC_B : CC_AE;   // ARM C=1: unsigned >= after SUB/CMP; carry=1 after ADD/CMN
        case A32C_CC: return is_add ? CC_AE : CC_B;   // ARM C=0: unsigned < after SUB/CMP; carry=0 after ADD/CMN
        case A32C_MI: return CC_S;
        case A32C_PL: return CC_NS;
        case A32C_VS: return CC_O;
        case A32C_VC: return CC_NO;
        case A32C_HI: return CC_A;
        case A32C_LS: return CC_BE;
        case A32C_GE: return CC_GE;
        case A32C_LT: return CC_L;
        case A32C_GT: return CC_G;
        case A32C_LE: return CC_LE;
        default: return CC_E;
    }
}

u32 a32_cond_val(A32Lift* L, u8 cond) {
    if (L->flags_is_fp) {
        // ARM VFP VCMP + VMRS APSR_nzcv, FPSCR -> map to FK_FCMP conditions handled by opt.cpp.
        switch (cond) {
            case A32C_EQ: return a32_cond_raw(L, CC_E);
            case A32C_NE: return a32_cond_raw(L, CC_NE);
            case A32C_GT: return a32_cond_raw(L, CC_A);
            case A32C_GE: return a32_cond_raw(L, CC_AE);
            case A32C_MI: case A32C_CC: return a32_cond_raw(L, CC_B);
            case A32C_LS: return a32_cond_raw(L, CC_BE);
            case A32C_CS: return a32_cond_raw(L, CC_AE);
            case A32C_VS: return a32_cond_raw(L, CC_P);
            case A32C_VC: return a32_cond_raw(L, CC_NP);
            case A32C_LT: return a32_tmp(L, P_LNOT, 1, 1, a32_cond_raw(L, CC_AE));
            case A32C_LE: return a32_tmp(L, P_LNOT, 1, 1, a32_cond_raw(L, CC_A));
            case A32C_PL: return a32_tmp(L, P_LNOT, 1, 1, a32_cond_raw(L, CC_B));
            case A32C_HI: return a32_tmp(L, P_LNOT, 1, 1, a32_cond_raw(L, CC_BE));
            default: return a32_cst(L, 1, 1);
        }
    }
    return a32_cond_raw(L, arm32_int_cond_to_pir(cond, L->flags_is_add));
}

// ---- shifted operand evaluation ----

u32 apply_shift(A32Lift* L, u32 val, u8 shift, u8 shift_amt, bool reg_shift) {
    if (shift == A32SH_NONE) return val;
    if (shift == A32SH_RRX) {
        const u32 c = a32_zext(L, a32_cond_raw(L, L->flags_is_add ? CC_B : CC_AE), 4);
        return a32_bin(L, P_OR, a32_bin(L, P_SHR, val, a32_cst(L, 1, 1)), a32_bin(L, P_SHL, c, a32_cst(L, 31, 1)));
    }
    u32 amt;
    if (reg_shift) {
        amt = a32_bin(L, P_AND, rd_gpr(L, shift_amt), a32_cst(L, 31, 4));
    } else {
        if (shift_amt == 0) return val;
        if (shift_amt >= 32) {
            if (shift == A32SH_LSR || shift == A32SH_LSL) return a32_cst(L, 0, 4);
            if (shift == A32SH_ASR) return a32_bin(L, P_SAR, val, a32_cst(L, 31, 1));
            return val;
        }
        amt = a32_cst(L, shift_amt, 1);
    }
    switch (shift) {
        case A32SH_LSL: return a32_bin(L, P_SHL, val, amt);
        case A32SH_LSR: return a32_bin(L, P_SHR, val, amt);
        case A32SH_ASR: return a32_bin(L, P_SAR, val, amt);
        case A32SH_ROR: return a32_bin(L, P_ROR, val, amt);
        default: return val;
    }
}

u32 rd_op(A32Lift* L, const Arm32Operand& o, u32 op_idx, bool reg_shift = false) {
    if (o.kind == A32O_IMM) {
        const u32 c = a32_cst(L, (u32)o.imm, 4);
        L->f->vals.data[c].var = L->d->rva;
        L->f->vals.data[c].ver = (u16)op_idx;
        return c;
    }
    if (o.kind == A32O_ADDR) return a32_cst(L, (u32)o.imm, 4);
    if (o.kind == A32O_REG) {
        if (o.reg_class == A32R_GPR) {
            const u32 v = rd_gpr(L, o.reg);
            return apply_shift(L, v, o.shift, o.shift_amt, reg_shift);
        }
        return rd_vfp(L, o.reg_class, o.reg);
    }
    return a32_undef(L, 4);
}

// ---- provisional stack slots ----

A32SlotKey* a32_slot_of(A32Lift* L, i32 off, u32 size) {
    for (u32 i = L->slots.count; i-- > 0;)
        if (L->slots.data[i].off == off && L->slots.data[i].size == size) return &L->slots.data[i];
    const u32 loc = pir_loc(L->f, LS_STACK, 0, size, off);
    return vec_push(&L->slots, A32SlotKey{ off, size, loc, false }) ? &L->slots.data[L->slots.count - 1u] : nullptr;
}

inline bool a32_slot_ok(i64 off, u32 size) {
    return off > -0x1000000 && off < 0x1000000 && size && size <= 64u;
}

u32 rd_stack(A32Lift* L, i64 off, u32 size) {
    if (!a32_slot_ok(off, size)) return a32_tmp(L, P_LOAD, (u8)size, 2, a32_stack_const(L, off), L->mem);
    A32SlotKey* k = a32_slot_of(L, (i32)off, size);
    if (!k) return a32_undef(L, size);
    k->read = true;
    const u32 v = a32_tmp(L, P_COPY, (u8)size, 1, L->f->locs.data[k->loc].val);
    if (v != NONE && L->f->vals.data[v].def != NONE) vec_push(&L->slot_ops, L->f->vals.data[v].def);
    return v;
}

void wr_stack(A32Lift* L, i64 off, u32 size, u32 v) {
    if (!a32_slot_ok(off, size)) {
        a32_emit(L, P_STORE, (u8)size, L->mem, 3, a32_stack_const(L, off), v, L->mem);
        return;
    }
    const A32SlotKey* k = a32_slot_of(L, (i32)off, size);
    if (!k) return;
    const u32 op = a32_emit(L, P_COPY, (u8)size, L->f->locs.data[k->loc].val, 1, v);
    if (op != NONE) vec_push(&L->slot_ops, op);
    if (L->nwritten < ARRAY_COUNT(L->written)) {
        L->wsize[L->nwritten] = (u8)size;
        L->written[L->nwritten++] = (i32)off;
    }
}

// ---- memory address computation & literal pool reading ----

bool read_lit_bytes(const Image* img, u64 lit_va, u32 size, u64* out) {
    const Rva rva = image_rva(img, lit_va);
    if (rva == RVA_NONE || size > 8u || rva >= img->mem_size || img->mem_size - rva < size) return false;
    u64 v = 0;
    memcpy(&v, img->mem + rva, size);
    *out = v;
    return true;
}

// Computes effective address of a memory operand. Sets *is_stack / *soff when stack-relative.
// Sets *wb_val to the updated base value when addr_mode is PRE or POST (NONE otherwise).
u32 mem_ea(A32Lift* L, const Arm32Operand& m, bool* is_stack, i64* soff, u32* wb_val) {
    *is_stack = false;
    *soff = 0;
    *wb_val = NONE;
    if (m.addr_mode == A32M_LITERAL) {
        const u64 lit_va = L->d->in.target != ~0ull ? L->d->in.target : (u64)m.imm;
        return a32_cst(L, (u32)lit_va, 4);
    }

    const bool has_idx = m.idx_reg != 0xFFu && m.idx_reg < 15u;
    const bool is_post = m.addr_mode == A32M_POST;
    const bool is_pre = m.addr_mode == A32M_PRE;

    // Fast path: known SP-relative base with immediate displacement.
    if (!has_idx && m.reg < 15u && L->t.valid && L->t.r[m.reg].kind == A32V_SP) {
        const i64 base_off = L->t.r[m.reg].v;
        const i64 acc_off = is_post ? base_off : base_off + m.imm;
        *is_stack = true;
        *soff = acc_off;
        if ((is_pre || is_post) && m.reg != A32_SP) *wb_val = a32_stack_const(L, base_off + m.imm);
        return a32_stack_const(L, acc_off);
    }

    u32 base = rd_gpr(L, m.reg);
    u32 delta = NONE;
    if (has_idx) {
        delta = apply_shift(L, rd_gpr(L, m.idx_reg), m.shift, m.shift_amt, false);
    } else if (m.imm != 0) {
        delta = a32_cst(L, (u32)(m.imm < 0 ? -m.imm : m.imm), 4);
    }
    const bool sub = has_idx ? (m.neg_idx != 0) : (m.imm < 0);
    const u32 updated = delta == NONE ? base : a32_bin(L, sub ? P_SUB : P_ADD, base, delta);
    if (is_pre || is_post) *wb_val = updated;
    return is_post ? base : updated;
}

// ---- escape / save bounds & group_slots (mirrors lift.cpp) ----

i64 a32_save_bound(const A32Lift* L, i64 x) {
    if (x >= 0) return 0x1000000;
    const Arm32Save& s = L->c->saves;
    for (u32 i = 0; i < s.n; ++i)
        if ((i64)s.off[i] == x) return x;
    i64 end = 0;
    for (u32 i = 0; i < s.n; ++i)
        if ((i64)s.off[i] > x && (i64)s.off[i] < end) end = s.off[i];
    return end;
}

i64 a32_esc_obj_end(const A32Lift* L, const PirEscObj& o) {
    const i64 lim = a32_save_bound(L, o.off);
    const i64 hi = (i64)o.off + (i64)o.size;
    return hi < lim ? hi : lim;
}

i64 a32_extent_end(A32Lift* L, i64 x) {
    if (x >= 0) {
        i64 end = x + 4;
        for (u32 i = 0; i < L->f->esc_objs.count; ++i) {
            const PirEscObj& o = L->f->esc_objs.data[i];
            const i64 ohi = a32_esc_obj_end(L, o);
            if (o.off <= x && x < ohi && ohi > end) end = ohi;
        }
        return end;
    }
    const i64 save_end = a32_save_bound(L, x);
    if (save_end == x) return x;
    i64 min_end = x;
    for (u32 i = 0; i < L->f->esc_objs.count; ++i) {
        const PirEscObj& o = L->f->esc_objs.data[i];
        const i64 ohi = a32_esc_obj_end(L, o);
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
                const i64 ohi = a32_esc_obj_end(L, o);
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

bool a32_escaped_range(A32Lift* L, i64 lo, i64 hi) {
    for (u32 i = 0; i < L->f->escapes.count; ++i) {
        const i64 x = L->f->escapes.data[i];
        if (lo < a32_extent_end(L, x) && hi > x) return true;
    }
    for (u32 i = 0; i < L->f->esc_objs.count; ++i) {
        const PirEscObj& o = L->f->esc_objs.data[i];
        const i64 ohi = a32_esc_obj_end(L, o);
        if (ohi > o.off && lo < ohi && hi > o.off) return true;
    }
    return false;
}

void a32_normalize_esc_objs(A32Lift* L, const A32Group* g0, u32 ng0) {
    PirFunc* f = L->f;
    if (!f->esc_objs.count) return;
    u32 kept = 0;
    for (u32 i = 0; i < f->esc_objs.count; ++i) {
        const PirEscObj o = f->esc_objs.data[i];
        const i64 lo = o.off;
        const i64 lim = a32_save_bound(L, lo);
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
                const i64 lim = a32_save_bound(L, prev.off);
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

void a32_write_piece(A32Lift* L, u32 anchor, u32 v, i32 voff, i32 lo, i32 hi, const A32Group& gr, bool reuse) {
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

void a32_group_slots(A32Lift* L) {
    PirFunc* f = L->f;
    for (u32 i = 0; i < f->escapes.count; ++i)
        if (f->escapes.data[i] < 0 && a32_extent_end(L, f->escapes.data[i]) == f->escapes.data[i])
            vec_push(&f->end_addrs, f->escapes.data[i]);
    const u32 n = L->slots.count;
    if (!n) {
        a32_normalize_esc_objs(L, nullptr, 0);
        return;
    }
    A32SlotKey* s = arena_push_array<A32SlotKey>(&L->dc->arena, n);
    u32* group_of = arena_push_array<u32>(&L->dc->arena, n);
    A32Group* g = arena_push_array<A32Group>(&L->dc->arena, 2u * n);
    A32Group* g0 = arena_push_array<A32Group>(&L->dc->arena, n);
    i32* pts = arena_push_array<i32>(&L->dc->arena, 2u * n);
    const u32 nprov = f->locs.count;
    u32* prov = arena_push_array<u32>(&L->dc->arena, nprov);
    if (!s || !group_of || !g || !g0 || !pts || !prov) {
        a32_normalize_esc_objs(L, nullptr, 0);
        return;
    }
    memcpy(s, L->slots.data, n * sizeof(A32SlotKey));
    for (u32 i = 1; i < n; ++i) {
        const A32SlotKey k = s[i];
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
            g0[ng0++] = A32Group{ lo, hi, NONE, false };
        }
    }
    a32_normalize_esc_objs(L, g0, ng0);
    u32 ng = 0;
    for (u32 i = 0, first = 0; i < ng0; ++i) {
        u32 last = first;
        while (last < n && s[last].off < g0[i].hi) ++last;
        const bool esc = g0[i].hi - g0[i].lo > 64 || a32_escaped_range(L, g0[i].lo, g0[i].hi);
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
            if (ng < 2u * n) g[ng++] = A32Group{ lo, hi, NONE, esc };
            lo = hi;
        }
        for (u32 j = first; j < last; ++j) {
            u32 k = ng - 1u;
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
            const A32Group& gr = g[prov[sl]];
            if (gr.escaped) {
                const u32 a = a32_stack_const(L, pl.off);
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
            const A32Group gr = g[gi];
            const i32 end = pl.off + (i32)pl.size;
            if (gr.escaped) {
                const u32 a = a32_stack_const(L, pl.off);
                op = &f->ops.data[k];
                op->kind = P_STORE;
                op->nsrc = 3;
                op->src[2] = L->mem;
                op->src[1] = op->src[0];
                op->src[0] = a;
                op->dst = L->mem;
            } else if (end > gr.hi) {
                const u32 v = op->src[0];
                for (u32 gj = gi + 1u; gj < ng && g[gj].lo < end; ++gj)
                    a32_write_piece(L, k, v, pl.off, g[gj].lo, end < g[gj].hi ? end : g[gj].hi, g[gj], false);
                a32_write_piece(L, k, v, pl.off, pl.off, gr.hi, gr, true);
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

// ---- calls & returns ----

void lift_ret(A32Lift* L) {
    PirFunc* f = L->f;
    u32 s[4];
    s[0] = a32_loc_val(L, A32_R0);
    s[1] = f->cc->ret_float != AR_ST0 ? a32_loc_val(L, f->cc->ret_float) : NONE;
    s[2] = NONE;
    s[3] = a32_loc_val(L, A32_R1);
    const u32 op = a32_place(L, pir_op(f, P_RET, 0, NONE, s, 4));
    u8 stale = 0;
    if (L->blk_call) {
        if ((L->kept_ret & 1u) && !((L->wmask >> A32_R0) & 1u)) stale |= 1;
        if ((L->kept_ret & 2u) && !((L->wmask >> f->cc->ret_float) & 1u)) stale |= 2;
        if ((L->kept_ret & 4u) && !((L->wmask >> A32_R1) & 1u)) stale |= 4;
    }
    if (L->r1_state == 2) stale |= 8;
    else if (L->r1_state == 1) stale |= 16;
    if (op != NONE) f->ops.data[op].aux = stale;
}

u32 a32_call_stack_args(A32Lift* L, const CallConvDesc* cc, i64 sp, u32 min, bool extend,
                        u32* args, u32* n, const u8* widths = nullptr) {
    u32 added = 0;
    for (u32 k = 0; k < 16u && *n < 44u;) {
        const i64 off = sp + (i64)cc->home_space + (i64)k * 4;
        u32 wsz = 0;
        for (u32 j = 0; j < L->nwritten; ++j)
            if (L->written[j] == (i32)off && L->wsize[j] > wsz) wsz = L->wsize[j];
        u32 sz = wsz > 4u && wsz <= 8u ? wsz : (wsz && wsz < 4u ? wsz : 4u);
        if (widths && widths[k] && widths[k] < sz && sz <= 4u) sz = widths[k];
        if (k >= min && (!(extend && wsz) || a32_escaped_range(L, off, off + (i64)sz))) break;
        args[(*n)++] = rd_stack(L, off, sz);
        ++added;
        k += sz > 4u ? sz / 4u : 1u;
    }
    return added;
}

void lift_call_target(A32Lift* L, u32 tval, Rva target_rva, bool tail, bool force_noret) {
    PirFunc* f = L->f;
    Decompiler* dc = L->dc;
    const Analysis* a = dc->an;
    const CallConvDesc* cc = f->cc;
    const u32 cfunc = target_rva != RVA_NONE ? an_func_at(a, target_rva) : NONE;
    const DecompProto* proto = target_rva != RVA_NONE ? decomp_proto_ref(dc, target_rva) : nullptr;
    const bool has_proto = proto && proto->nargs != 0xFF && !proto->variadic;
    const FuncSummary* sum = cfunc != NONE ? decomp_summary(dc, cfunc) : nullptr;
    if (sum && sum->state != 2) sum = nullptr;
    const CallConvDesc* ccc = has_proto && proto->cc != ACC_DEFAULT ? abi_cc((AbiCc)proto->cc) : cc;

    u32 args[48];
    u32 n = 0;
    args[n++] = tval;
    args[n++] = L->mem;
    u32 nreg = 0, nstack = 0;
    const bool sp_ok = L->t.valid && L->t.r[A32_SP].kind == A32V_SP;
    const i64 sp = sp_ok ? L->t.r[A32_SP].v : 0;
    const u8* iregs = ccc->int_args;
    const u32 niregs = ccc->int_arg_count;
    const u32 sum_nr = !sum ? 0u : (sum->int_args < niregs ? sum->int_args : niregs);

    if (has_proto) {
        u32 regi = 0, flti = 0;
        for (u32 i = 0; i < proto->nargs && n < 40u; ++i) {
            const bool fl = proto->arg_kind[i] == ARGK_FLOAT;
            const u32 sz = proto->arg_size[i] ? proto->arg_size[i] : 4u;
            if (fl && flti < ccc->float_arg_count) {
                args[n++] = a32_trunc(L, a32_loc_val(L, ccc->float_args[flti++]), sz > 8u ? 8u : sz);
            } else if (!fl && regi < niregs) {
                args[n++] = a32_trunc(L, a32_loc_val(L, iregs[regi++]), sz > 4u ? 4u : sz);
            } else {
                args[n++] = sp_ok ? rd_stack(L, sp + (i64)nstack * 4, sz <= 4u ? 4u : sz) : a32_undef(L, sz);
                nstack += sz > 4u ? sz / 4u : 1u;
            }
        }
    } else if (sum) {
        for (u32 i = 0; i < sum_nr; ++i) {
            const u32 w = sum->int_width[i] && sum->int_width[i] < 4u ? sum->int_width[i] : 4u;
            args[n++] = a32_trunc(L, a32_loc_val(L, iregs[i]), w);
        }
        for (u32 i = 0; i < ccc->float_arg_count && i < 8u; ++i)
            if ((sum->float_mask >> i) & 1u) args[n++] = a32_trunc(L, a32_loc_val(L, ccc->float_args[i]), 8);
        if (sp_ok) nstack = a32_call_stack_args(L, ccc, sp, sum->stack_args, sum->variadic != 0, args, &n, sum->stack_width);
    } else {
        for (u32 i = 0; i < niregs; ++i) args[n++] = a32_loc_val(L, iregs[i]);
        nreg = niregs;
        for (u32 i = 0; i < ccc->float_arg_count; ++i) args[n++] = a32_loc_val(L, ccc->float_args[i]);
        if (sp_ok) nstack = a32_call_stack_args(L, ccc, sp, 0, true, args, &n);
    }

    bool noreturn = force_noret;
    if (cfunc != NONE && (a->funcs[cfunc].flags & FN_NORETURN)) noreturn = true;
    if (proto && proto->noreturn) noreturn = true;
    if (tail) noreturn = false;

    const u32 op = a32_place(L, pir_op(f, P_CALL, 0, L->mem, args, n));
    vec_push(&f->call_masks, (u64)op);
    vec_push(&f->call_masks, L->wmask);
    L->wmask = 0;
    L->blk_call = true;
    L->nwritten = 0;
    L->flags_is_fp = false;
    L->flags_is_add = false;

    if (op != NONE) {
        PirOp& o = f->ops.data[op];
        o.aux = has_proto ? 0x80 : sum ? 0x81 : (u8)nreg;
        o.aux2 = (u16)(has_proto ? 0u : sum ? sum_nr : (ccc->float_arg_count | (nstack << 8)));
        if (noreturn) o.flags |= OPF_NORET;
        if (tail) o.flags |= OPF_TAIL;
    }
    if (noreturn) return;

    const bool known_ret = proto && proto->nargs != 0xFF && proto->ret != RET_UNKNOWN;
    const u64 keep = sum ? ccc->volatile_mask & ~sum->written : 0ull;
    L->kept_ret = (u8)((!known_ret && ((keep >> A32_R0) & 1u) ? 1u : 0u) |
                       (ccc->ret_float != AR_ST0 && !known_ret && ((keep >> ccc->ret_float) & 1u) ? 2u : 0u) |
                       (!known_ret && ((keep >> A32_R1) & 1u) ? 4u : 0u));

    if (!known_ret && ((keep >> A32_R0) & 1u)) {
        // R0 untouched
    } else if (known_ret && proto->ret != RET_INT) {
        a32_emit(L, P_UNDEF, 4, a32_loc_val(L, A32_R0), 0);
    } else if (known_ret && proto->ret_size && proto->ret_size < 4u) {
        const u32 r = a32_tmp_aux(L, P_CALLOUT, proto->ret_size, CO_INT, 0, 1, L->mem);
        a32_emit(L, P_ZEXT, 4, a32_loc_val(L, A32_R0), 1, r);
    } else {
        const u32 r = a32_tmp_aux(L, P_CALLOUT, 4, CO_INT, 0, 1, L->mem);
        a32_emit(L, P_COPY, 4, a32_loc_val(L, A32_R0), 1, r);
    }

    if (!((keep >> A32_R1) & 1u)) {
        const u32 r = a32_tmp_aux(L, P_CALLOUT, 4, CO_INT_HI, 0, 1, L->mem);
        a32_emit(L, P_COPY, 4, a32_loc_val(L, A32_R1), 1, r);
        L->r1_state = 0;
    }

    if (ccc->ret_float != AR_ST0) {
        if (known_ret && proto->ret != RET_FLOAT) {
            const u32 lv = a32_loc_val(L, ccc->ret_float);
            a32_emit(L, P_UNDEF, (u8)L->f->vals.data[lv].size, lv, 0);
        } else if (!(!known_ret && ((keep >> ccc->ret_float) & 1u))) {
            const u32 r = a32_tmp_aux(L, P_CALLOUT, 8, CO_FLOAT, 0, 1, L->mem);
            wr_vfp_d(L, (u8)(ccc->ret_float - A32_D0), r);
            L->wmask &= ~(1ull << ccc->ret_float);
        }
    }

    for (u32 i = 0; i < 48u; ++i) {
        if (!abi_is_volatile(ccc, (u8)i) || i == A32_R0 || i == A32_R1 || i == ccc->ret_float || ((keep >> i) & 1u))
            continue;
        const u32 lv = a32_loc_val(L, (u16)i);
        a32_emit(L, P_UNDEF, (u8)L->f->vals.data[lv].size, lv, 0);
    }

    if (tail) lift_ret(L);
}

void lift_call_insn(A32Lift* L, bool tail) {
    const Arm32DInsn* d = L->d;
    const Arm32Insn& in = d->in;
    const Image* img = &L->dc->an->prog->img;
    Rva target_rva = d->target;
    u32 tval = NONE;
    if (in.nops >= 1 && in.ops[0].kind == A32O_ADDR) {
        const u64 tva = in.target != ~0ull ? in.target : (u64)in.ops[0].imm;
        if (target_rva == RVA_NONE) target_rva = image_rva(img, tva);
        tval = a32_cst(L, (u32)tva, 4);
    } else if (in.nops >= 1 && in.ops[0].kind == A32O_REG) {
        if (target_rva != RVA_NONE && an_func_at(L->dc->an, target_rva) != NONE) {
            tval = a32_cst(L, (u32)(img->base + target_rva), 4);
        } else {
            tval = a32_bin(L, P_AND, rd_gpr(L, in.ops[0].reg), a32_cst(L, 0xFFFFFFFEu, 4));
        }
    } else if (target_rva != RVA_NONE) {
        tval = a32_cst(L, (u32)(img->base + target_rva), 4);
    } else {
        tval = a32_undef(L, 4);
    }
    lift_call_target(L, tval, target_rva, tail, d->flow == FLOW_CALL_NORET);
}

// ---- intrinsic helper ----

void a32_intrin_side(A32Lift* L, const char* name, u32 n, const u32* args) {
    u32 a[8];
    for (u32 i = 0; i < n && i < 7u; ++i) a[i] = args[i];
    const u32 m = n < 7u ? n : 7u;
    a[m] = L->mem;
    const u32 op = a32_place(L, pir_op(L->f, P_INTRIN, 0, L->mem, a, m + 1u));
    if (op != NONE) {
        L->f->ops.data[op].aux2 = (u16)pir_name(L->f, name);
        L->f->ops.data[op].flags |= OPF_SIDE;
    }
}

// ---- instruction lifting ----

bool is_predicated_ret_insn(const Arm32Insn& in) {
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

bool needs_pred_diamond(const Arm32Insn& in) {
    if (is_predicated_ret_insn(in)) return true;
    if (in.setflags || in.writeback) return true;
    if (in.nops >= 1 && in.ops[0].kind == A32O_REG && in.ops[0].reg_class == A32R_GPR && in.ops[0].reg == A32_PC)
        return true;
    switch (in.op) {
        case A32_BL: case A32_BLX: case A32_BX: case A32_BXJ:
        case A32_STR: case A32_STRB: case A32_STRH: case A32_STRD: case A32_VSTR:
        case A32_PUSH: case A32_POP: case A32_STM: case A32_LDM:
        case A32_VPUSH: case A32_VPOP: case A32_VSTM: case A32_VLDM:
        case A32_LDRD: case A32_LDREX: case A32_LDREXB: case A32_LDREXH: case A32_LDREXD:
        case A32_STREX: case A32_STREXB: case A32_STREXH: case A32_STREXD:
        case A32_CMP: case A32_CMN: case A32_TST: case A32_TEQ:
        case A32_VCMP: case A32_VCMPE: case A32_VMRS:
        case A32_SMULL: case A32_UMULL: case A32_SMLAL: case A32_UMLAL:
        case A32_SVC: case A32_BKPT: case A32_UDF: case A32_HLT:
        case A32_DMB: case A32_DSB: case A32_ISB: case A32_CLREX: case A32_MRS: case A32_MSR:
        case A32_SIMD: case A32_UNKNOWN:
            return true;
        default:
            return false;
    }
}

void lift_pop_regs(A32Lift* L, const Arm32Insn& in) {
    const bool sp_ok = L->t.valid && L->t.r[A32_SP].kind == A32V_SP;
    const i64 sp_base = sp_ok ? L->t.r[A32_SP].v : 0;
    const u32 sp_val = sp_ok ? NONE : rd_gpr(L, A32_SP);
    u32 idx = 0;
    for (u8 r = 0; r < 16u; ++r) {
        if (!(in.reglist & (1u << r))) continue;
        const i64 off = sp_base + (i64)idx * 4;
        ++idx;
        if (r == A32_PC) continue;
        if (sp_ok && arm32_is_save_slot(&L->c->saves, off, r, 4)) continue;
        const u32 v = sp_ok ? rd_stack(L, off, 4)
                            : a32_tmp(L, P_LOAD, 4, 2,
                                      idx == 1 ? sp_val : a32_bin(L, P_ADD, sp_val, a32_cst(L, (idx - 1u) * 4u, 4)),
                                      L->mem);
        wr_gpr(L, r, v);
    }
}

void lift_insn_body(A32Lift* L, bool pred, u32 pred_cond) {
    const Arm32DInsn* d = L->d;
    const Arm32Insn& in = d->in;
    const Image* img = &L->dc->an->prog->img;
    const bool rsh = is_a32_reg_shift(in);

    auto get_alu2 = [&](u32* out_a, u32* out_b) {
        if (in.nops >= 3) {
            *out_a = rd_op(L, in.ops[1], 1);
            *out_b = rd_op(L, in.ops[2], 2, rsh);
        } else {
            *out_a = rd_op(L, in.ops[0], 0);
            *out_b = rd_op(L, in.ops[1], 1);
        }
    };

    switch (in.op) {
        case A32_NOP: case A32_HINT: case A32_IT: case A32_PLD:
            return;

        case A32_BL: case A32_BLX:
            lift_call_insn(L, false);
            return;

        case A32_ADR: {
            const u64 tva = d->target != RVA_NONE ? (img->base + d->target)
                          : in.target != ~0ull    ? in.target
                                                  : (u64)in.ops[1].imm;
            wr_gpr(L, in.ops[0].reg, a32_cst(L, (u32)tva, 4), pred, pred_cond);
            return;
        }

        case A32_MOVW: {
            wr_gpr(L, in.ops[0].reg, a32_cst(L, (u32)in.ops[1].imm & 0xFFFFu, 4), pred, pred_cond);
            return;
        }

        case A32_MOVT: {
            const u8 rd = in.ops[0].reg;
            const u32 hi = ((u32)in.ops[1].imm & 0xFFFFu) << 16;
            if (!pred && L->t.valid && (L->t.r[rd].kind == A32V_MOVW || L->t.r[rd].kind == A32V_CONST)) {
                const u32 full = d->target != RVA_NONE ? (u32)(img->base + d->target)
                                                       : (((u32)L->t.r[rd].v & 0xFFFFu) | hi);
                wr_gpr(L, rd, a32_cst(L, full, 4));
            } else {
                const u32 lo = a32_bin(L, P_AND, rd_gpr(L, rd), a32_cst(L, 0xFFFFu, 4));
                wr_gpr(L, rd, a32_bin(L, P_OR, lo, a32_cst(L, hi, 4)), pred, pred_cond);
            }
            return;
        }

        case A32_MOV: case A32_MVN: {
            const u8 rd = in.ops[0].reg;
            u32 v = rd_op(L, in.ops[1], 1, rsh);
            if (in.op == A32_MVN) v = a32_tmp(L, P_NOT, 4, 1, v);
            wr_gpr(L, rd, v, pred, pred_cond);
            if (in.setflags) a32_set_flags(L, FK_LOGIC, v);
            return;
        }

        case A32_ADD: case A32_SUB: {
            const u8 rd = in.ops[0].reg;
            const Arm32Operand& s1 = in.nops >= 3 ? in.ops[1] : in.ops[0];
            const Arm32Operand& s2 = in.nops >= 3 ? in.ops[2] : in.ops[1];
            // Fold resolved PC-relative PIC `ADD Rd, Rn, pc` / `ADD Rd, pc, Rn` / `ADD Rd, pc, #imm` directly to VA const.
            if (!pred && in.op == A32_ADD && !in.setflags && rd != A32_SP) {
                const bool s1_pc = s1.kind == A32O_REG && s1.reg_class == A32R_GPR && s1.reg == A32_PC;
                const bool s2_pc = s2.kind == A32O_REG && s2.reg_class == A32R_GPR && s2.reg == A32_PC;
                if (s1_pc || s2_pc) {
                    if (d->target != RVA_NONE) {
                        wr_gpr(L, rd, a32_cst(L, (u32)(img->base + d->target), 4));
                        return;
                    }
                    const u32 pc_v = (u32)a32_pc_va(L);
                    if (s1_pc && s2.kind == A32O_IMM) {
                        wr_gpr(L, rd, a32_cst(L, pc_v + (u32)s2.imm, 4));
                        return;
                    }
                    const u8 other = s1_pc ? s2.reg : s1.reg;
                    if (other < 15u && L->t.valid && L->t.r[other].kind == A32V_CONST) {
                        wr_gpr(L, rd, a32_cst(L, (u32)L->t.r[other].v + pc_v, 4));
                        return;
                    }
                }
            }
            // Fold `ADD/SUB Rd, sp_reg, #imm` directly into a stack constant (`P_STACKADDR` via `pir_stack_const`).
            if (!pred && rd != A32_SP && s1.kind == A32O_REG && s1.reg < 15u &&
                L->t.valid && L->t.r[s1.reg].kind == A32V_SP && s2.kind == A32O_IMM && !in.setflags) {
                const i64 off = in.op == A32_ADD ? L->t.r[s1.reg].v + s2.imm : L->t.r[s1.reg].v - s2.imm;
                wr_gpr(L, rd, a32_stack_const(L, off));
                return;
            }
            u32 a = NONE, b = NONE;
            get_alu2(&a, &b);
            if (rd != A32_SP) {
                const u32 r = a32_bin(L, in.op == A32_ADD ? P_ADD : P_SUB, a, b);
                wr_gpr(L, rd, r, pred, pred_cond);
            }
            if (in.setflags) a32_set_flags(L, in.op == A32_ADD ? FK_ADD : FK_SUB, a, b);
            return;
        }

        case A32_RSB: {
            u32 a = NONE, b = NONE;
            get_alu2(&a, &b);
            const bool is_neg = pir_is_int(L->f, b) && pir_cval(L->f, b) == 0;
            const u32 r = is_neg ? a32_tmp(L, P_NEG, 4, 1, a) : a32_bin(L, P_SUB, b, a);
            wr_gpr(L, in.ops[0].reg, r, pred, pred_cond);
            if (in.setflags) {
                if (is_neg) a32_set_flags(L, FK_NEG, a);
                else a32_set_flags(L, FK_SUB, b, a);
            }
            return;
        }

        case A32_ADC: {
            u32 a = NONE, b = NONE;
            get_alu2(&a, &b);
            const u32 cin = a32_zext(L, a32_cond_raw(L, L->flags_is_add ? CC_B : CC_AE), 4);
            const u32 r = a32_bin(L, P_ADD, a32_bin(L, P_ADD, a, b), cin);
            wr_gpr(L, in.ops[0].reg, r, pred, pred_cond);
            if (in.setflags) a32_set_flags(L, FK_ADC, a, b);
            return;
        }

        case A32_SBC: case A32_RSC: {
            u32 a = NONE, b = NONE;
            get_alu2(&a, &b);
            if (in.op == A32_RSC) { const u32 t = a; a = b; b = t; }
            const u32 borrow = a32_zext(L, a32_cond_raw(L, CC_B), 4);
            const u32 r = a32_bin(L, P_SUB, a32_bin(L, P_SUB, a, b), borrow);
            wr_gpr(L, in.ops[0].reg, r, pred, pred_cond);
            if (in.setflags) a32_set_flags(L, FK_ARM_SBC, a, b);
            return;
        }

        case A32_AND: case A32_ORR: case A32_ORN: case A32_EOR: case A32_BIC: {
            u32 a = NONE, b = NONE;
            get_alu2(&a, &b);
            if (in.op == A32_BIC || in.op == A32_ORN) b = a32_tmp(L, P_NOT, 4, 1, b);
            const u16 k = (in.op == A32_AND || in.op == A32_BIC) ? P_AND
                        : (in.op == A32_ORR || in.op == A32_ORN) ? P_OR
                                                                 : P_XOR;
            const u32 r = a32_bin(L, k, a, b);
            wr_gpr(L, in.ops[0].reg, r, pred, pred_cond);
            if (in.setflags) a32_set_flags(L, FK_LOGIC, r);
            return;
        }

        case A32_CMP: case A32_CMN: case A32_TST: case A32_TEQ: {
            const u32 a = rd_op(L, in.ops[0], 0);
            const u32 b = rd_op(L, in.ops[1], 1, rsh);
            if (in.op == A32_CMP) a32_set_flags(L, FK_SUB, a, b);
            else if (in.op == A32_CMN) a32_set_flags(L, FK_ADD, a, b);
            else if (in.op == A32_TST) a32_set_flags(L, FK_LOGIC, a32_bin(L, P_AND, a, b));
            else a32_set_flags(L, FK_LOGIC, a32_bin(L, P_XOR, a, b));
            return;
        }

        case A32_LSL: case A32_LSR: case A32_ASR: case A32_ROR: {
            u32 a = NONE, b = NONE;
            get_alu2(&a, &b);
            u32 amt = b;
            if (pir_is_int(L->f, b)) {
                const u64 c = pir_cval(L->f, b);
                if (c >= 32) {
                    const u32 r = in.op == A32_ASR ? a32_bin(L, P_SAR, a, a32_cst(L, 31, 1))
                                : in.op == A32_ROR ? a
                                                   : a32_cst(L, 0, 4);
                    wr_gpr(L, in.ops[0].reg, r, pred, pred_cond);
                    if (in.setflags) a32_set_flags(L, FK_RESULT, r);
                    return;
                }
                amt = a32_cst(L, c, 1);
            } else {
                amt = a32_bin(L, P_AND, b, a32_cst(L, 31, 4));
            }
            const u16 k = in.op == A32_LSL ? P_SHL : in.op == A32_LSR ? P_SHR : in.op == A32_ASR ? P_SAR : P_ROR;
            const u32 r = a32_bin(L, k, a, amt);
            wr_gpr(L, in.ops[0].reg, r, pred, pred_cond);
            if (in.setflags) a32_set_flags(L, FK_RESULT, r);
            return;
        }

        case A32_RRX: {
            const u32 a = rd_op(L, in.ops[1], 1);
            const u32 r = apply_shift(L, a, A32SH_RRX, 1, false);
            wr_gpr(L, in.ops[0].reg, r, pred, pred_cond);
            if (in.setflags) a32_set_flags(L, FK_RESULT, r);
            return;
        }

        case A32_MUL: {
            u32 a = NONE, b = NONE;
            get_alu2(&a, &b);
            const u32 r = a32_bin(L, P_MUL, a, b);
            wr_gpr(L, in.ops[0].reg, r, pred, pred_cond);
            if (in.setflags) a32_set_flags(L, FK_RESULT, r);
            return;
        }

        case A32_MLA: case A32_MLS: {
            const u32 p = a32_bin(L, P_MUL, rd_op(L, in.ops[1], 1), rd_op(L, in.ops[2], 2));
            const u32 acc = rd_op(L, in.ops[3], 3);
            const u32 r = in.op == A32_MLA ? a32_bin(L, P_ADD, p, acc) : a32_bin(L, P_SUB, acc, p);
            wr_gpr(L, in.ops[0].reg, r, pred, pred_cond);
            if (in.setflags) a32_set_flags(L, FK_RESULT, r);
            return;
        }

        case A32_SMULL: case A32_UMULL: case A32_SMLAL: case A32_UMLAL: {
            const bool is_s = in.op == A32_SMULL || in.op == A32_SMLAL;
            const bool is_acc = in.op == A32_SMLAL || in.op == A32_UMLAL;
            const u32 a = is_s ? a32_sext(L, rd_op(L, in.ops[2], 2), 8) : a32_zext(L, rd_op(L, in.ops[2], 2), 8);
            const u32 b = is_s ? a32_sext(L, rd_op(L, in.ops[3], 3), 8) : a32_zext(L, rd_op(L, in.ops[3], 3), 8);
            u32 prod = a32_bin(L, P_MUL, a, b);
            if (is_acc) {
                const u32 acc = a32_tmp(L, P_CONCAT, 8, 2, rd_gpr(L, in.ops[1].reg), rd_gpr(L, in.ops[0].reg));
                prod = a32_bin(L, P_ADD, prod, acc);
            }
            wr_gpr(L, in.ops[0].reg, a32_trunc(L, prod, 4, 0));
            wr_gpr(L, in.ops[1].reg, a32_trunc(L, prod, 4, 4));
            if (in.setflags) a32_set_flags(L, FK_RESULT, prod);
            return;
        }

        case A32_SDIV: case A32_UDIV: {
            const u32 a = rd_op(L, in.ops[1], 1);
            const u32 b = rd_op(L, in.ops[2], 2);
            const u32 r = a32_bin(L, in.op == A32_SDIV ? P_SDIV : P_UDIV, a, b);
            wr_gpr(L, in.ops[0].reg, r, pred, pred_cond);
            return;
        }

        case A32_UBFX: case A32_SBFX: {
            const u32 src = rd_op(L, in.ops[1], 1);
            const u32 lsb = (u32)in.ops[2].imm & 31u;
            const u32 width = (u32)in.ops[3].imm;
            u32 r = src;
            if (in.op == A32_UBFX) {
                if (lsb == 0 && width == 8) r = a32_zext(L, a32_trunc(L, src, 1), 4);
                else if (lsb == 0 && width == 16) r = a32_zext(L, a32_trunc(L, src, 2), 4);
                else {
                    if (lsb) r = a32_bin(L, P_SHR, r, a32_cst(L, lsb, 1));
                    if (width < 32) r = a32_bin(L, P_AND, r, a32_cst(L, (1ull << width) - 1ull, 4));
                }
            } else {
                if (lsb == 0 && width == 8) r = a32_sext(L, a32_trunc(L, src, 1), 4);
                else if (lsb == 0 && width == 16) r = a32_sext(L, a32_trunc(L, src, 2), 4);
                else if (width > 0 && width < 32) {
                    const u32 shl = 32u - lsb - width;
                    if (shl > 0 && shl < 32u) r = a32_bin(L, P_SHL, r, a32_cst(L, shl, 1));
                    r = a32_bin(L, P_SAR, r, a32_cst(L, 32u - width, 1));
                }
            }
            wr_gpr(L, in.ops[0].reg, r, pred, pred_cond);
            return;
        }

        case A32_BFI: case A32_BFC: {
            const u8 rd = in.ops[0].reg;
            const bool is_bfi = in.op == A32_BFI;
            const u32 lsb = (u32)in.ops[is_bfi ? 2 : 1].imm & 31u;
            const u32 width = (u32)in.ops[is_bfi ? 3 : 2].imm;
            const u32 wmask = width >= 32u ? 0xFFFFFFFFu : (u32)((1ull << width) - 1ull);
            const u32 clear_mask = ~(wmask << lsb);
            u32 r = a32_bin(L, P_AND, rd_gpr(L, rd), a32_cst(L, clear_mask, 4));
            if (is_bfi && width > 0) {
                u32 ins = a32_bin(L, P_AND, rd_op(L, in.ops[1], 1), a32_cst(L, wmask, 4));
                if (lsb) ins = a32_bin(L, P_SHL, ins, a32_cst(L, lsb, 1));
                r = a32_bin(L, P_OR, r, ins);
            }
            wr_gpr(L, rd, r, pred, pred_cond);
            return;
        }

        case A32_SXTB: case A32_SXTH: case A32_UXTB: case A32_UXTH: {
            const u32 src = rd_op(L, in.ops[1], 1);
            const u32 sz = (in.op == A32_SXTB || in.op == A32_UXTB) ? 1u : 2u;
            const bool is_s = in.op == A32_SXTB || in.op == A32_SXTH;
            const u32 t = a32_trunc(L, src, sz);
            wr_gpr(L, in.ops[0].reg, is_s ? a32_sext(L, t, 4) : a32_zext(L, t, 4), pred, pred_cond);
            return;
        }

        case A32_CLZ: case A32_RBIT: case A32_REV: case A32_REV16: case A32_REVSH: {
            const u32 src = rd_op(L, in.ops[1], 1);
            const char* nm = in.op == A32_CLZ   ? "__clz"
                           : in.op == A32_RBIT  ? "__rbit"
                           : in.op == A32_REV   ? "_byteswap_ulong"
                           : in.op == A32_REV16 ? "__rev16"
                                                : "_byteswap_ushort";
            u32 r;
            if (in.op == A32_REVSH) {
                const u32 sw = a32_tmp_aux(L, P_INTRIN, 2, 0, (u16)pir_name(L->f, nm), 1, a32_trunc(L, src, 2));
                r = a32_sext(L, sw, 4);
            } else {
                r = a32_tmp_aux(L, P_INTRIN, 4, 0, (u16)pir_name(L->f, nm), 1, src);
            }
            wr_gpr(L, in.ops[0].reg, r, pred, pred_cond);
            return;
        }

        case A32_LDR: case A32_LDRB: case A32_LDRH: case A32_LDRSB: case A32_LDRSH:
        case A32_LDREX: case A32_LDREXB: case A32_LDREXH: {
            const u8 rt = in.ops[0].reg;
            const Arm32Operand& m = in.ops[1];
            const u32 sz = (in.op == A32_LDRB || in.op == A32_LDRSB || in.op == A32_LDREXB) ? 1u
                         : (in.op == A32_LDRH || in.op == A32_LDRSH || in.op == A32_LDREXH) ? 2u
                                                                                            : 4u;
            const bool is_sext = in.op == A32_LDRSB || in.op == A32_LDRSH;
            // Literal-pool load: read constant directly from image!
            if (m.addr_mode == A32M_LITERAL) {
                const u64 lit_va = in.target != ~0ull ? in.target : (u64)m.imm;
                u64 val = 0;
                if (read_lit_bytes(img, lit_va, sz, &val)) {
                    if (is_sext) val = (u64)pir_sext(val, sz) & 0xFFFFFFFFull;
                    wr_gpr(L, rt, a32_cst(L, val, 4), pred, pred_cond);
                    return;
                }
            }
            bool is_stack = false;
            i64 soff = 0;
            u32 wb = NONE;
            const u32 ea = mem_ea(L, m, &is_stack, &soff, &wb);
            if (is_stack && sz == 4u && arm32_is_save_slot(&L->c->saves, soff, rt, 4)) {
                if (wb != NONE && m.reg != A32_SP) wr_gpr(L, m.reg, wb);
                return;
            }
            u32 v = is_stack ? rd_stack(L, soff, sz) : a32_tmp(L, P_LOAD, (u8)sz, 2, ea, L->mem);
            if (sz < 4u) v = is_sext ? a32_sext(L, v, 4) : a32_zext(L, v, 4);
            wr_gpr(L, rt, v, pred, pred_cond);
            if (wb != NONE && m.reg != A32_SP && m.reg != rt) wr_gpr(L, m.reg, wb);
            return;
        }

        case A32_LDRD: case A32_LDREXD: {
            const u8 rt = in.ops[0].reg;
            const u8 rt2 = in.nops >= 3 ? in.ops[1].reg : (u8)(rt + 1u);
            const Arm32Operand& m = in.ops[in.nops >= 3 ? 2 : 1];
            if (m.addr_mode == A32M_LITERAL) {
                const u64 lit_va = in.target != ~0ull ? in.target : (u64)m.imm;
                u64 val = 0;
                if (read_lit_bytes(img, lit_va, 8, &val)) {
                    wr_gpr(L, rt, a32_cst(L, (u32)val, 4));
                    wr_gpr(L, rt2, a32_cst(L, (u32)(val >> 32), 4));
                    return;
                }
            }
            bool is_stack = false;
            i64 soff = 0;
            u32 wb = NONE;
            const u32 ea = mem_ea(L, m, &is_stack, &soff, &wb);
            if (is_stack) {
                if (!arm32_is_save_slot(&L->c->saves, soff, rt, 4)) wr_gpr(L, rt, rd_stack(L, soff, 4));
                if (!arm32_is_save_slot(&L->c->saves, soff + 4, rt2, 4)) wr_gpr(L, rt2, rd_stack(L, soff + 4, 4));
            } else {
                const u32 v0 = a32_tmp(L, P_LOAD, 4, 2, ea, L->mem);
                const u32 v1 = a32_tmp(L, P_LOAD, 4, 2, a32_bin(L, P_ADD, ea, a32_cst(L, 4, 4)), L->mem);
                wr_gpr(L, rt, v0);
                wr_gpr(L, rt2, v1);
            }
            if (wb != NONE && m.reg != A32_SP && m.reg != rt && m.reg != rt2) wr_gpr(L, m.reg, wb);
            return;
        }

        case A32_STR: case A32_STRB: case A32_STRH: {
            const u8 rt = in.ops[0].reg;
            const Arm32Operand& m = in.ops[1];
            const u32 sz = in.op == A32_STRB ? 1u : in.op == A32_STRH ? 2u : 4u;
            bool is_stack = false;
            i64 soff = 0;
            u32 wb = NONE;
            const u32 ea = mem_ea(L, m, &is_stack, &soff, &wb);
            if (is_stack && sz == 4u && arm32_is_save_slot(&L->c->saves, soff, rt, 4)) {
                if (wb != NONE && m.reg != A32_SP) wr_gpr(L, m.reg, wb);
                return;
            }
            const u32 v = a32_trunc(L, rd_gpr(L, rt), sz);
            if (is_stack) wr_stack(L, soff, sz, v);
            else a32_emit(L, P_STORE, (u8)sz, L->mem, 3, ea, v, L->mem);
            if (wb != NONE && m.reg != A32_SP) wr_gpr(L, m.reg, wb);
            return;
        }

        case A32_STRD: {
            const u8 rt = in.ops[0].reg;
            const u8 rt2 = in.nops >= 3 ? in.ops[1].reg : (u8)(rt + 1u);
            const Arm32Operand& m = in.ops[in.nops >= 3 ? 2 : 1];
            bool is_stack = false;
            i64 soff = 0;
            u32 wb = NONE;
            const u32 ea = mem_ea(L, m, &is_stack, &soff, &wb);
            if (is_stack) {
                if (!arm32_is_save_slot(&L->c->saves, soff, rt, 4)) wr_stack(L, soff, 4, rd_gpr(L, rt));
                if (!arm32_is_save_slot(&L->c->saves, soff + 4, rt2, 4)) wr_stack(L, soff + 4, 4, rd_gpr(L, rt2));
            } else {
                a32_emit(L, P_STORE, 4, L->mem, 3, ea, rd_gpr(L, rt), L->mem);
                a32_emit(L, P_STORE, 4, L->mem, 3, a32_bin(L, P_ADD, ea, a32_cst(L, 4, 4)), rd_gpr(L, rt2), L->mem);
            }
            if (wb != NONE && m.reg != A32_SP) wr_gpr(L, m.reg, wb);
            return;
        }

        case A32_STREX: case A32_STREXB: case A32_STREXH: case A32_STREXD: {
            const u8 rd_status = in.ops[0].reg;
            const u8 rt = in.ops[1].reg;
            const Arm32Operand& m = in.ops[2];
            const u32 sz = in.op == A32_STREXB ? 1u : in.op == A32_STREXH ? 2u : 4u;
            bool is_stack = false;
            i64 soff = 0;
            u32 wb = NONE;
            const u32 ea = mem_ea(L, m, &is_stack, &soff, &wb);
            const u32 v = a32_trunc(L, rd_gpr(L, rt), sz);
            if (is_stack) wr_stack(L, soff, sz, v);
            else a32_emit(L, P_STORE, (u8)sz, L->mem, 3, ea, v, L->mem);
            wr_gpr(L, rd_status, a32_cst(L, 0, 4));
            return;
        }

        case A32_PUSH: {
            const u32 cnt = popcnt16(in.reglist);
            const bool sp_ok = L->t.valid && L->t.r[A32_SP].kind == A32V_SP;
            const i64 base = sp_ok ? L->t.r[A32_SP].v - (i64)cnt * 4 : 0;
            const u32 sp_val = sp_ok ? NONE : a32_bin(L, P_SUB, rd_gpr(L, A32_SP), a32_cst(L, cnt * 4u, 4));
            u32 idx = 0;
            for (u8 r = 0; r < 16u; ++r) {
                if (!(in.reglist & (1u << r))) continue;
                const i64 off = base + (i64)idx * 4;
                ++idx;
                if (sp_ok && arm32_is_save_slot(&L->c->saves, off, r, 4)) continue;
                const u32 v = rd_gpr(L, r);
                if (sp_ok) {
                    wr_stack(L, off, 4, v);
                } else {
                    const u32 a = idx == 1 ? sp_val : a32_bin(L, P_ADD, sp_val, a32_cst(L, (idx - 1u) * 4u, 4));
                    a32_emit(L, P_STORE, 4, L->mem, 3, a, v, L->mem);
                }
            }
            return;
        }

        case A32_POP:
            lift_pop_regs(L, in);
            return;

        case A32_STM: case A32_LDM: {
            const u8 rn = in.ops[0].reg;
            const u8 amode = in.ops[0].addr_mode;
            const u32 cnt = popcnt16(in.reglist);
            const i64 bytes = (i64)cnt * 4;
            const bool is_ld = in.op == A32_LDM;
            const bool sp_ok = rn < 15u && L->t.valid && L->t.r[rn].kind == A32V_SP;
            if (sp_ok) {
                const i64 bval = L->t.r[rn].v;
                const i64 start = amode == A32M_IA ? bval
                                : amode == A32M_IB ? bval + 4
                                : amode == A32M_DA ? bval - bytes + 4
                                                   : bval - bytes;
                u32 idx = 0;
                for (u8 r = 0; r < 16u; ++r) {
                    if (!(in.reglist & (1u << r))) continue;
                    const i64 off = start + (i64)idx * 4;
                    ++idx;
                    if (is_ld && r == A32_PC) continue;
                    if (arm32_is_save_slot(&L->c->saves, off, r, 4)) continue;
                    if (is_ld) wr_gpr(L, r, rd_stack(L, off, 4));
                    else wr_stack(L, off, 4, rd_gpr(L, r));
                }
                if (in.writeback && rn != A32_SP && !(is_ld && (in.reglist & (1u << rn)))) {
                    const i64 nb = (amode == A32M_IA || amode == A32M_IB) ? bval + bytes : bval - bytes;
                    wr_gpr(L, rn, a32_stack_const(L, nb));
                }
                return;
            }
            const u32 base = rd_gpr(L, rn);
            i64 start_delta = amode == A32M_IA ? 0 : amode == A32M_IB ? 4 : amode == A32M_DA ? -(bytes - 4) : -bytes;
            u32 idx = 0;
            for (u8 r = 0; r < 16u; ++r) {
                if (!(in.reglist & (1u << r))) continue;
                const i64 d_off = start_delta + (i64)idx * 4;
                ++idx;
                if (is_ld && r == A32_PC) continue;
                const u32 ea = d_off == 0 ? base
                             : d_off > 0  ? a32_bin(L, P_ADD, base, a32_cst(L, (u32)d_off, 4))
                                          : a32_bin(L, P_SUB, base, a32_cst(L, (u32)(-d_off), 4));
                if (is_ld) wr_gpr(L, r, a32_tmp(L, P_LOAD, 4, 2, ea, L->mem));
                else a32_emit(L, P_STORE, 4, L->mem, 3, ea, rd_gpr(L, r), L->mem);
            }
            if (in.writeback && rn != A32_SP && !(is_ld && (in.reglist & (1u << rn)))) {
                const bool inc = amode == A32M_IA || amode == A32M_IB;
                wr_gpr(L, rn, a32_bin(L, inc ? P_ADD : P_SUB, base, a32_cst(L, (u32)bytes, 4)));
            }
            return;
        }

        case A32_VPUSH: case A32_VPOP: {
            const Arm32Operand& rl = in.ops[0];
            const u32 esz = rl.reg_class == A32R_D ? 8u : 4u;
            const bool is_pop = in.op == A32_VPOP;
            const bool sp_ok = L->t.valid && L->t.r[A32_SP].kind == A32V_SP;
            const i64 base = sp_ok ? (is_pop ? L->t.r[A32_SP].v : L->t.r[A32_SP].v - (i64)rl.shift_amt * (i64)esz) : 0;
            for (u32 j = 0; j < rl.shift_amt; ++j) {
                const i64 off = base + (i64)j * (i64)esz;
                const u8 vr = (u8)(rl.reg + j);
                const u8 dr = rl.reg_class == A32R_D ? vr : (u8)(vr >> 1);
                if (sp_ok && arm32_is_save_slot(&L->c->saves, off, (u8)(A32_D0 + dr), (u8)esz)) continue;
                if (is_pop) {
                    const u32 v = sp_ok ? rd_stack(L, off, esz) : a32_undef(L, esz);
                    wr_vfp(L, rl.reg_class, vr, v);
                } else if (sp_ok) {
                    wr_stack(L, off, esz, rd_vfp(L, rl.reg_class, vr));
                }
            }
            return;
        }

        case A32_VSTM: case A32_VLDM: {
            const u8 rn = in.ops[0].reg;
            const Arm32Operand& rl = in.ops[1];
            const u32 esz = rl.reg_class == A32R_D ? 8u : 4u;
            const bool is_ld = in.op == A32_VLDM;
            const bool inc = ((in.raw >> 23) & 1u) != 0u;
            const i64 bytes = (i64)rl.shift_amt * (i64)esz;
            const bool sp_ok = rn < 15u && L->t.valid && L->t.r[rn].kind == A32V_SP;
            if (sp_ok) {
                const i64 start = inc ? L->t.r[rn].v : L->t.r[rn].v - bytes;
                for (u32 j = 0; j < rl.shift_amt; ++j) {
                    const i64 off = start + (i64)j * (i64)esz;
                    const u8 vr = (u8)(rl.reg + j);
                    const u8 dr = rl.reg_class == A32R_D ? vr : (u8)(vr >> 1);
                    if (arm32_is_save_slot(&L->c->saves, off, (u8)(A32_D0 + dr), (u8)esz)) continue;
                    if (is_ld) wr_vfp(L, rl.reg_class, vr, rd_stack(L, off, esz));
                    else wr_stack(L, off, esz, rd_vfp(L, rl.reg_class, vr));
                }
                if (in.writeback && rn != A32_SP)
                    wr_gpr(L, rn, a32_stack_const(L, L->t.r[rn].v + (inc ? bytes : -bytes)));
                return;
            }
            const u32 base = rd_gpr(L, rn);
            const i64 sd = inc ? 0 : -bytes;
            for (u32 j = 0; j < rl.shift_amt; ++j) {
                const i64 d_off = sd + (i64)j * (i64)esz;
                const u32 ea = d_off == 0 ? base
                             : d_off > 0  ? a32_bin(L, P_ADD, base, a32_cst(L, (u32)d_off, 4))
                                          : a32_bin(L, P_SUB, base, a32_cst(L, (u32)(-d_off), 4));
                const u8 vr = (u8)(rl.reg + j);
                if (is_ld) wr_vfp(L, rl.reg_class, vr, a32_tmp(L, P_LOAD, (u8)esz, 2, ea, L->mem));
                else a32_emit(L, P_STORE, (u8)esz, L->mem, 3, ea, rd_vfp(L, rl.reg_class, vr), L->mem);
            }
            if (in.writeback && rn != A32_SP)
                wr_gpr(L, rn, a32_bin(L, inc ? P_ADD : P_SUB, base, a32_cst(L, (u32)bytes, 4)));
            return;
        }

        // ---- VFP scalar floating-point ----

        case A32_VMOV: {
            if (in.nops == 3) {
                if (in.ops[0].reg_class == A32R_GPR) {
                    // VMOV Rt, Rt2, Dm (or Sm, Sm+1)
                    if (in.ops[2].reg_class == A32R_D) {
                        const u32 dv = rd_vfp_d(L, in.ops[2].reg);
                        wr_gpr(L, in.ops[0].reg, a32_trunc(L, dv, 4, 0), pred, pred_cond);
                        wr_gpr(L, in.ops[1].reg, a32_trunc(L, dv, 4, 4), pred, pred_cond);
                    } else {
                        wr_gpr(L, in.ops[0].reg, rd_vfp_s(L, in.ops[2].reg), pred, pred_cond);
                        wr_gpr(L, in.ops[1].reg, rd_vfp_s(L, (u8)(in.ops[2].reg + 1u)), pred, pred_cond);
                    }
                } else {
                    // VMOV Dm (or Sm, Sm+1), Rt, Rt2
                    const u32 lo = rd_gpr(L, in.ops[1].reg);
                    const u32 hi = rd_gpr(L, in.ops[2].reg);
                    if (in.ops[0].reg_class == A32R_D) {
                        wr_vfp_d(L, in.ops[0].reg, a32_tmp(L, P_CONCAT, 8, 2, hi, lo), pred, pred_cond);
                    } else {
                        wr_vfp_s(L, in.ops[0].reg, lo, pred, pred_cond);
                        wr_vfp_s(L, (u8)(in.ops[0].reg + 1u), hi, pred, pred_cond);
                    }
                }
                return;
            }
            if (in.nops >= 2) {
                if (in.ops[1].kind == A32O_IMM) {
                    const u32 imm8 = (u32)in.ops[1].imm & 0xFFu;
                    if (in.ops[0].reg_class == A32R_D)
                        wr_vfp_d(L, in.ops[0].reg, a32_cst(L, expand_vfp_imm64(imm8), 8), pred, pred_cond);
                    else
                        wr_vfp_s(L, in.ops[0].reg, a32_cst(L, expand_vfp_imm32(imm8), 4), pred, pred_cond);
                } else if (in.ops[0].reg_class == A32R_GPR) {
                    wr_gpr(L, in.ops[0].reg, rd_vfp_s(L, in.ops[1].reg), pred, pred_cond);
                } else if (in.ops[1].reg_class == A32R_GPR) {
                    wr_vfp_s(L, in.ops[0].reg, rd_gpr(L, in.ops[1].reg), pred, pred_cond);
                } else {
                    const u32 v = rd_vfp(L, in.ops[1].reg_class, in.ops[1].reg);
                    wr_vfp(L, in.ops[0].reg_class, in.ops[0].reg, v, pred, pred_cond);
                }
            }
            return;
        }

        case A32_VLDR: {
            const u8 rc = in.ops[0].reg_class;
            const u8 vr = in.ops[0].reg;
            const u32 sz = rc == A32R_D ? 8u : 4u;
            const Arm32Operand& m = in.ops[1];
            if (m.addr_mode == A32M_LITERAL) {
                const u64 lit_va = in.target != ~0ull ? in.target : (u64)m.imm;
                u64 val = 0;
                if (read_lit_bytes(img, lit_va, sz, &val)) {
                    wr_vfp(L, rc, vr, a32_cst(L, val, sz), pred, pred_cond);
                    return;
                }
            }
            bool is_stack = false;
            i64 soff = 0;
            u32 wb = NONE;
            const u32 ea = mem_ea(L, m, &is_stack, &soff, &wb);
            if (is_stack && rc == A32R_D && arm32_is_save_slot(&L->c->saves, soff, (u8)(A32_D0 + vr), 8)) return;
            const u32 v = is_stack ? rd_stack(L, soff, sz) : a32_tmp(L, P_LOAD, (u8)sz, 2, ea, L->mem);
            wr_vfp(L, rc, vr, v, pred, pred_cond);
            return;
        }

        case A32_VSTR: {
            const u8 rc = in.ops[0].reg_class;
            const u8 vr = in.ops[0].reg;
            const u32 sz = rc == A32R_D ? 8u : 4u;
            bool is_stack = false;
            i64 soff = 0;
            u32 wb = NONE;
            const u32 ea = mem_ea(L, in.ops[1], &is_stack, &soff, &wb);
            if (is_stack && rc == A32R_D && arm32_is_save_slot(&L->c->saves, soff, (u8)(A32_D0 + vr), 8)) return;
            const u32 v = rd_vfp(L, rc, vr);
            if (is_stack) wr_stack(L, soff, sz, v);
            else a32_emit(L, P_STORE, (u8)sz, L->mem, 3, ea, v, L->mem);
            return;
        }

        case A32_VADD: case A32_VSUB: case A32_VMUL: case A32_VDIV: {
            const u8 rc = in.ops[0].reg_class;
            const u8 sz = rc == A32R_D ? 8 : 4;
            const u16 k = in.op == A32_VADD ? P_FADD : in.op == A32_VSUB ? P_FSUB : in.op == A32_VMUL ? P_FMUL : P_FDIV;
            const u32 a = rd_vfp(L, in.ops[1].reg_class, in.ops[1].reg);
            const u32 b = rd_vfp(L, in.ops[2].reg_class, in.ops[2].reg);
            wr_vfp(L, rc, in.ops[0].reg, a32_tmp(L, k, sz, 2, a, b), pred, pred_cond);
            return;
        }

        case A32_VMLA: case A32_VMLS: {
            const u8 rc = in.ops[0].reg_class;
            const u8 sz = rc == A32R_D ? 8 : 4;
            const u32 cur = rd_vfp(L, rc, in.ops[0].reg);
            const u32 a = rd_vfp(L, in.ops[1].reg_class, in.ops[1].reg);
            const u32 b = rd_vfp(L, in.ops[2].reg_class, in.ops[2].reg);
            const u32 prod = a32_tmp(L, P_FMUL, sz, 2, a, b);
            const u32 r = a32_tmp(L, in.op == A32_VMLA ? P_FADD : P_FSUB, sz, 2, cur, prod);
            wr_vfp(L, rc, in.ops[0].reg, r, pred, pred_cond);
            return;
        }

        case A32_VNEG: case A32_VABS: case A32_VSQRT: {
            const u8 rc = in.ops[0].reg_class;
            const u8 sz = rc == A32R_D ? 8 : 4;
            const u16 k = in.op == A32_VNEG ? P_FNEG : in.op == A32_VABS ? P_FABS : P_FSQRT;
            const u32 a = rd_vfp(L, in.ops[1].reg_class, in.ops[1].reg);
            wr_vfp(L, rc, in.ops[0].reg, a32_tmp(L, k, sz, 1, a), pred, pred_cond);
            return;
        }

        case A32_VCMP: case A32_VCMPE: {
            const u8 rc = in.ops[0].reg_class;
            const u8 sz = rc == A32R_D ? 8 : 4;
            const u32 a = rd_vfp(L, rc, in.ops[0].reg);
            const u32 b = in.ops[1].kind == A32O_IMM ? a32_cst(L, 0, sz) : rd_vfp(L, in.ops[1].reg_class, in.ops[1].reg);
            // Snapshot both operands into SSA temps so intervening VFP moves before `VMRS` cannot clobber them.
            L->fp_a = a32_tmp(L, P_COPY, sz, 1, a);
            L->fp_b = a32_tmp(L, P_COPY, sz, 1, b);
            return;
        }

        case A32_VMRS: {
            if (in.nops >= 1 && in.ops[0].reg_class == A32R_SYS) {
                L->flags_is_fp = true;
                L->flags_is_add = false;
                if (L->fp_a != NONE && L->fp_b != NONE) {
                    const u32 op = a32_emit(L, P_FLAGS, (u8)a32_vsize(L, L->fp_a), L->flags, 3, L->fp_a, L->fp_b, NONE);
                    if (op != NONE) L->f->ops.data[op].aux = FK_FCMP;
                } else if (L->d->fl_write & L->d->live_after) {
                    const u32 op = a32_emit(L, P_FLAGS, 1, L->flags, 3, NONE, NONE, NONE);
                    if (op != NONE) L->f->ops.data[op].aux = FK_UNKNOWN;
                }
            } else if (in.nops >= 1 && in.ops[0].reg_class == A32R_GPR) {
                const u32 v = a32_tmp_aux(L, P_INTRIN, 4, 0, (u16)pir_name(L->f, "__vmrs_fpscr"), 1, L->mem);
                L->f->ops.data[L->f->vals.data[v].def].flags |= OPF_SIDE;
                wr_gpr(L, in.ops[0].reg, v);
            }
            return;
        }

        case A32_VCVT: {
            const u32 raw = in.raw;
            const u32 opc2 = (raw >> 16) & 0xFu;
            const bool sz = ((raw >> 8) & 1u) != 0u;
            const bool opbit = ((raw >> 7) & 1u) != 0u;
            const u8 vd4 = (u8)((raw >> 12) & 0xFu);
            const u8 dbit = (u8)((raw >> 22) & 1u);
            const u8 vm4 = (u8)(raw & 0xFu);
            const u8 mbit = (u8)((raw >> 5) & 1u);
            const u8 d_vd = (u8)((dbit << 4) | vd4);
            const u8 s_vd = (u8)((vd4 << 1) | dbit);
            const u8 d_vm = (u8)((mbit << 4) | vm4);
            const u8 s_vm = (u8)((vm4 << 1) | mbit);
            if (opc2 == 7u) {
                // Float <-> Double
                if (sz) {
                    const u32 r = a32_tmp(L, P_F2F, 4, 1, rd_vfp_d(L, d_vm));
                    wr_vfp_s(L, s_vd, r, pred, pred_cond);
                } else {
                    const u32 r = a32_tmp(L, P_F2F, 8, 1, rd_vfp_s(L, s_vm));
                    wr_vfp_d(L, d_vd, r, pred, pred_cond);
                }
            } else if (opc2 == 8u) {
                // Int32 -> Float/Double (`opbit == 1`: signed, `0`: unsigned)
                const u8 aux = opbit ? 0u : PIR_CVT_UNSIGNED;
                const u32 src = rd_vfp_s(L, s_vm);
                if (sz) {
                    const u32 r = a32_tmp_aux(L, P_I2F, 8, aux, 0, 1, src);
                    wr_vfp_d(L, d_vd, r, pred, pred_cond);
                } else {
                    const u32 r = a32_tmp_aux(L, P_I2F, 4, aux, 0, 1, src);
                    wr_vfp_s(L, s_vd, r, pred, pred_cond);
                }
            } else {
                // Float/Double -> Int32 (`opc2 == 13`: signed, `12`: unsigned; `opbit == 1`: truncating)
                const u8 aux = opc2 == 13u ? 0u : PIR_CVT_UNSIGNED;
                const u16 k = opbit ? P_F2I : P_F2IR;
                const u32 src = sz ? rd_vfp_d(L, d_vm) : rd_vfp_s(L, s_vm);
                const u32 r = a32_tmp_aux(L, k, 4, aux, 0, 1, src);
                wr_vfp_s(L, s_vd, r, pred, pred_cond);
            }
            return;
        }

        // ---- system / barriers / traps / SIMD ----

        case A32_DMB: a32_intrin_side(L, "__dmb", 0, nullptr); return;
        case A32_DSB: a32_intrin_side(L, "__dsb", 0, nullptr); return;
        case A32_ISB: a32_intrin_side(L, "__isb", 0, nullptr); return;
        case A32_CLREX: a32_intrin_side(L, "__clrex", 0, nullptr); return;
        case A32_BKPT: a32_intrin_side(L, "__debugbreak", 0, nullptr); return;
        case A32_UDF: a32_intrin_side(L, "__udf", 0, nullptr); return;
        case A32_HLT: a32_intrin_side(L, "__halt", 0, nullptr); return;
        case A32_SVC: {
            const u32 imm = in.nops >= 1 ? a32_cst(L, (u32)in.ops[0].imm, 4) : a32_cst(L, 0, 4);
            a32_intrin_side(L, "__svc", 1, &imm);
            return;
        }
        case A32_MRS: {
            const u32 v = a32_tmp_aux(L, P_INTRIN, 4, 0, (u16)pir_name(L->f, "__mrs"), 1, L->mem);
            L->f->ops.data[L->f->vals.data[v].def].flags |= OPF_SIDE;
            if (in.nops >= 1) wr_gpr(L, in.ops[0].reg, v);
            return;
        }
        case A32_MSR: {
            const u32 v = in.nops >= 2 ? rd_op(L, in.ops[1], 1) : a32_cst(L, 0, 4);
            a32_intrin_side(L, "__msr", 1, &v);
            return;
        }

        case A32_UNKNOWN: case A32_SIMD: {
            bool to_gpr = false;
            u8 rt = 0, dn = 0, lane = 0;
            if (decode_neon_vmov32(in, &to_gpr, &rt, &dn, &lane)) {
                if (to_gpr) {
                    const u32 v = a32_trunc(L, rd_vfp_d(L, dn), 4, lane * 4u);
                    wr_gpr(L, rt, v, pred, pred_cond);
                } else {
                    const u16 preg = (u16)(A32_D0 + dn);
                    const u32 loc = pir_reg_loc(L->f, preg);
                    if (loc != NONE) {
                        const u32 lv = L->f->locs.data[loc].val;
                        const u32 op = a32_emit(L, P_INSERT, (u8)L->f->locs.data[loc].size, lv, 2, lv, rd_gpr(L, rt));
                        if (op != NONE) L->f->ops.data[op].aux2 = (u16)(lane * 4u);
                        L->wmask |= 1ull << preg;
                    }
                }
                return;
            }
            const u32 raw_c = a32_cst(L, in.raw, 4);
            a32_intrin_side(L, in.op == A32_SIMD ? "__arm_simd" : "__arm_insn", 1, &raw_c);
            return;
        }

        default:
            break;
    }
}

void lift_insn(A32Lift* L) {
    const Arm32DInsn* d = L->d;
    if (!d->ok) {
        a32_intrin_side(L, "__arm_invalid", 0, nullptr);
        return;
    }
    const Arm32Insn& in = d->in;
    if (in.op == A32_IT || in.op == A32_NOP || in.op == A32_HINT || in.op == A32_PLD) return;

    if (in.cond == A32C_AL) {
        lift_insn_body(L, false, NONE);
        return;
    }

    // Predicated execution (`in.cond != A32C_AL`):
    // Pure ALU / moves / shifts / bitfields / non-writeback loads lift as `P_SELECT(cond, new_val, old_val)`.
    const u32 c = a32_cond_val(L, in.cond);
    if (!needs_pred_diamond(in)) {
        lift_insn_body(L, true, c);
        return;
    }

    // Predicated returns (`BXEQ lr` / `POPEQ {..., pc}` / `MOVEQ pc, lr`), stores, calls, setflags (`CMPLO`),
    // or multi-register ops: split a clean synthetic mini-diamond `if (cond) { body } -> cont`.
    const bool pred_ret = is_predicated_ret_insn(in);
    const u32 body_blk = a32_new_synth_block(L);
    const u32 cont_blk = a32_new_synth_block(L);
    if (body_blk == NONE || cont_blk == NONE) return;

    const u32 cur_blk = L->blk;
    const bool saved_fp = L->flags_is_fp;
    const bool saved_add = L->flags_is_add;

    // Finish current block with P_CBRANCH -> [body_blk, cont_blk].
    a32_emit(L, P_CBRANCH, 0, NONE, 1, c);
    L->f->blocks.data[cur_blk].succ = L->f->succs.count;
    a32_add_succ(L, body_blk);
    a32_add_succ(L, cont_blk);
    a32_set_blk_mask(L, cur_blk, L->wmask, L->blk_call);

    // Emit synthetic body block.
    L->blk = body_blk;
    L->f->blocks.data[body_blk].first = L->f->order.count;
    L->wmask = 0;
    L->blk_call = false;
    const u32 saved_nwritten = L->nwritten;
    if (pred_ret) {
        if (in.op == A32_POP) lift_pop_regs(L, in);
        else if (in.op == A32_LDM) lift_insn_body(L, false, NONE);
        lift_ret(L);
        L->f->blocks.data[body_blk].succ = L->f->succs.count;
    } else {
        lift_insn_body(L, false, NONE);
        const bool body_noret = (in.op == A32_BL || in.op == A32_BLX) && d->flow == FLOW_CALL_NORET;
        L->f->blocks.data[body_blk].succ = L->f->succs.count;
        if (!body_noret) {
            a32_emit(L, P_BRANCH, 0, NONE, 0);
            a32_add_succ(L, cont_blk);
        }
    }
    a32_set_blk_mask(L, body_blk, L->wmask, L->blk_call);

    // Resume lifting the remainder of the original block in `cont_blk`.
    L->blk = cont_blk;
    L->f->blocks.data[cont_blk].first = L->f->order.count;
    L->wmask = 0;
    L->blk_call = false;
    L->nwritten = saved_nwritten;
    // If body didn't alter flags (e.g., predicated ret/store), keep original flag classification.
    if (!in.setflags) {
        L->flags_is_fp = saved_fp;
        L->flags_is_add = saved_add;
    }
}

// ---- block terminators & switches ----

u32 a32_edge_target(A32Lift* L, u32 lb, u8 kind) {
    const Analysis* a = L->dc->an;
    const Block& blk = a->blocks[L->c->first_block + lb];
    for (u32 e = 0; e < blk.edge_count; ++e) {
        const Edge& ed = a->edges[blk.first_edge + e];
        if (ed.kind == kind && ed.to - L->c->first_block < L->c->nblocks) return ed.to - L->c->first_block;
    }
    return NONE;
}

u32 a32_stub_block(A32Lift* L, Rva target) {
    for (u32 i = 0; i < L->stubs.count; ++i)
        if (L->stubs.data[i].target == target) return L->stubs.data[i].block;
    const u32 b = a32_new_synth_block(L);
    if (b == NONE) return NONE;
    vec_push(&L->stubs, A32PendingStub{ b, target, L->t });
    return b;
}

void compute_switch_target(A32Lift* L, const Arm32DInsn* last, u32* out_target, u32* out_index) {
    const Arm32Insn& in = last->in;
    const Image* img = &L->dc->an->prog->img;
    const u64 va = img->base + last->rva;
    *out_index = NONE;

    // Thumb-2 TBB [Rn, Rm] / TBH [Rn, Rm, LSL #1]: target = (va + 4) + 2 * *(u8/u16*)(base + Rm * esz)
    if (in.op == A32_TBB || in.op == A32_TBH) {
        const bool is_h = in.op == A32_TBH;
        const u8 esz = is_h ? 2 : 1;
        u8 base_reg = 15, idx_reg = 0;
        if (in.nops >= 1 && in.ops[0].kind == A32O_MEM) {
            base_reg = in.ops[0].reg;
            idx_reg = in.ops[0].idx_reg;
        }
        const u32 base = base_reg == A32_PC ? a32_cst(L, (u32)(va + 4u), 4) : rd_gpr(L, base_reg);
        const u32 idx = idx_reg < 15u ? rd_gpr(L, idx_reg) : a32_undef(L, 4);
        const u32 off = is_h ? a32_bin(L, P_SHL, idx, a32_cst(L, 1, 1)) : idx;
        const u32 entry = a32_zext(L, a32_tmp(L, P_LOAD, esz, 2, a32_bin(L, P_ADD, base, off), L->mem), 4);
        *out_target = a32_bin(L, P_ADD, a32_cst(L, (u32)(va + 4u), 4), a32_bin(L, P_SHL, entry, a32_cst(L, 1, 1)));
        *out_index = idx;
        return;
    }

    // ARM32 `ADD<cond> pc, pc, Rm, LSL #2`
    if (in.op == A32_ADD && in.nops >= 3 && in.ops[0].reg == A32_PC && in.ops[2].kind == A32O_REG) {
        const u32 idx = rd_gpr(L, in.ops[2].reg);
        const u32 scaled = apply_shift(L, idx, in.ops[2].shift, in.ops[2].shift_amt, false);
        *out_target = a32_bin(L, P_ADD, a32_cst(L, (u32)(va + 8u), 4), scaled);
        *out_index = idx;
        return;
    }

    // ARM32 / Thumb-2 `LDR<cond> pc, [Rn, Rm, LSL #2]`
    if (in.op == A32_LDR && in.nops >= 2 && in.ops[1].kind == A32O_MEM) {
        const Arm32Operand& m = in.ops[1];
        u32 base;
        if (m.reg == A32_PC) {
            const u64 pc_base = in.thumb ? ((va + 4u) & ~3ull) : (va + 8u);
            base = a32_cst(L, (u32)pc_base, 4);
        } else {
            base = rd_gpr(L, m.reg);
        }
        u32 ea = base;
        if (m.idx_reg < 15u) {
            const u32 idx = rd_gpr(L, m.idx_reg);
            const u32 scaled = apply_shift(L, idx, m.shift, m.shift_amt, false);
            ea = a32_bin(L, m.neg_idx ? P_SUB : P_ADD, base, scaled);
            *out_index = idx;
        } else if (m.imm != 0) {
            ea = a32_bin(L, m.imm > 0 ? P_ADD : P_SUB, base, a32_cst(L, (u32)(m.imm < 0 ? -m.imm : m.imm), 4));
        }
        const u32 loaded = a32_tmp(L, P_LOAD, 4, 2, ea, L->mem);
        *out_target = a32_bin(L, P_AND, loaded, a32_cst(L, 0xFFFFFFFEu, 4));
        return;
    }

    // `BX Rm` / `MOV pc, Rm`
    if (in.nops >= 1 && in.ops[in.op == A32_MOV ? 1 : 0].kind == A32O_REG) {
        const u32 v = rd_gpr(L, in.ops[in.op == A32_MOV ? 1 : 0].reg);
        *out_target = a32_bin(L, P_AND, v, a32_cst(L, 0xFFFFFFFEu, 4));
        return;
    }

    *out_target = a32_undef(L, 4);
}

void lift_terminator(A32Lift* L, u32 lb, const Arm32DInsn* last) {
    PirFunc* f = L->f;
    const Analysis* a = L->dc->an;
    const Block& blk = a->blocks[L->c->first_block + lb];
    f->blocks.data[L->blk].succ = f->succs.count;

    if (!last || !last->ok) {
        const u32 fall = a32_edge_target(L, lb, EDGE_FALL);
        if (fall != NONE) { a32_emit(L, P_BRANCH, 0, NONE, 0); a32_add_succ(L, fall); }
        return;
    }

    const Arm32Insn& in = last->in;

    // Conditional branch (`B.cc`, `CBZ`, `CBNZ`).
    if (last->flow == FLOW_JCC) {
        u32 c;
        if (in.op == A32_CBZ || in.op == A32_CBNZ) {
            const u32 x = rd_gpr(L, in.ops[0].reg);
            c = a32_tmp(L, in.op == A32_CBZ ? P_EQ : P_NE, 1, 2, x, a32_cst(L, 0, 4));
        } else {
            c = a32_cond_val(L, in.cond);
        }
        u32 taken = a32_edge_target(L, lb, EDGE_COND_TAKEN);
        u32 fall = a32_edge_target(L, lb, EDGE_COND_FALL);
        if (taken == NONE && last->target != RVA_NONE && an_func_at(a, last->target) != NONE)
            taken = a32_stub_block(L, last->target);
        if (taken == NONE) taken = a32_edge_target(L, lb, EDGE_JUMP);
        if (taken != NONE && fall != NONE) {
            a32_emit(L, P_CBRANCH, 0, NONE, 1, c);
            a32_add_succ(L, taken);
            a32_add_succ(L, fall);
        } else if (taken != NONE || fall != NONE) {
            a32_emit(L, P_BRANCH, 0, NONE, 0);
            a32_add_succ(L, taken != NONE ? taken : fall);
        }
        return;
    }

    // Return (`BX lr`, `MOV pc, lr`, `POP {..., pc}`, `LDM ..., {..., pc}`).
    if (last->flow == FLOW_RET) {
        if (in.op == A32_POP) lift_pop_regs(L, in);
        else if (in.op == A32_LDM) lift_insn_body(L, false, NONE);
        lift_ret(L);
        return;
    }

    // Unconditional direct jump or tail call.
    if (last->flow == FLOW_JMP) {
        const u32 to = a32_edge_target(L, lb, EDGE_JUMP);
        if (to != NONE && !(blk.flags & BLK_TAILCALL)) {
            a32_emit(L, P_BRANCH, 0, NONE, 0);
            a32_add_succ(L, to);
            return;
        }
        lift_call_insn(L, true);
        return;
    }

    // Switch jump table or indirect jump / indirect tail call.
    if (last->flow == FLOW_JMP_TABLE || last->flow == FLOW_JMP_IND) {
        const bool sw = (blk.flags & BLK_SWITCH) != 0;
        if (!sw && ((blk.flags & BLK_TAILCALL) || !blk.edge_count ||
                    (last->target != RVA_NONE && an_func_at(a, last->target) != NONE))) {
            lift_call_insn(L, true);
            return;
        }

        // Predicated ARM32 switch (`LDRLS pc, [pc, r0, lsl #2]` / `ADDLS pc, pc, r0, lsl #2`):
        // Split a synthetic switch block so the dominating `P_CBRANCH` exposes the index bound to `pir_vsa`!
        const u32 fall = sw && in.cond != A32C_AL ? a32_edge_target(L, lb, EDGE_FALL) : NONE;
        if (sw && in.cond != A32C_AL && fall != NONE) {
            const u32 sw_blk = a32_new_synth_block(L);
            if (sw_blk != NONE) {
                const u32 cur_blk = L->blk;
                const u32 c = a32_cond_val(L, in.cond);
                a32_emit(L, P_CBRANCH, 0, NONE, 1, c);
                f->blocks.data[cur_blk].succ = f->succs.count;
                a32_add_succ(L, sw_blk);
                a32_add_succ(L, fall);
                a32_set_blk_mask(L, cur_blk, L->wmask, L->blk_call);

                L->blk = sw_blk;
                f->blocks.data[sw_blk].first = f->order.count;
                f->blocks.data[sw_blk].succ = f->succs.count;
                L->wmask = 0;
                L->blk_call = false;
                u32 target = NONE, index = NONE;
                compute_switch_target(L, last, &target, &index);
                a32_emit(L, P_SWITCH, 0, NONE, index != NONE ? 2u : 1u, target, index);
                for (u32 e = 0; e < blk.edge_count; ++e) {
                    const Edge& ed = a->edges[blk.first_edge + e];
                    if (ed.kind != EDGE_SWITCH) continue;
                    const u32 to = ed.to - L->c->first_block;
                    if (to < L->c->nblocks) a32_add_succ(L, to);
                }
                return;
            }
        }

        u32 target = NONE, index = NONE;
        compute_switch_target(L, last, &target, &index);
        a32_emit(L, sw ? P_SWITCH : P_JMPIND, 0, NONE, index != NONE ? 2u : 1u, target, index);
        for (u32 e = 0; e < blk.edge_count; ++e) {
            const Edge& ed = a->edges[blk.first_edge + e];
            const u32 to = ed.to - L->c->first_block;
            if (to < L->c->nblocks) a32_add_succ(L, to);
        }
        return;
    }

    if (last->flow == FLOW_TRAP || last->flow == FLOW_CALL_NORET || last->flow == FLOW_INVALID) return;
    const u32 fall = a32_edge_target(L, lb, EDGE_FALL);
    if (fall != NONE) { a32_emit(L, P_BRANCH, 0, NONE, 0); a32_add_succ(L, fall); }
}

}  // namespace

bool pir_lift_arm32(PirFunc* f, Decompiler* dc, u32 func) {
    const Analysis* a = dc->an;
    const Image* img = &a->prog->img;
    if (func >= a->func_count || img->arch != ARCH_ARM32) return false;

    pir_reset(f);
    f->an = a;
    f->prog = a->prog;
    f->dc = dc;
    f->func = func;
    f->arch = ARCH_ARM32;
    f->ptr = 4;
    f->cc = abi_cc(abi_default_cc(img->abi, ARCH_ARM32));

    Arm32FuncCode* c = arena_push_array<Arm32FuncCode>(&dc->arena, 1);
    if (!c || !arm32_code_load(dc, func, c)) return false;

    A32Lift L = {};
    L.f = f;
    L.dc = dc;
    L.c = c;
    f->mem_loc = pir_loc(f, LS_MEM, 0, 0, 0);
    f->flags_loc = pir_loc(f, LS_FLAGS, 0, 1, 0);
    L.mem = f->locs.data[f->mem_loc].val;
    L.flags = f->locs.data[f->flags_loc].val;

    if (!vec_reserve(&f->blocks, c->nblocks + 16u)) return false;
    for (u32 b = 0; b < c->nblocks; ++b) {
        PirBlock* pb = vec_push(&f->blocks);
        pb->start = a->blocks[c->first_block + b].start;
    }
    f->entry = a->funcs[func].entry_block - c->first_block;
    if (f->entry >= c->nblocks) f->entry = 0;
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
        L.r1_state = 0;
        L.flags_is_fp = c->blk_fp_flags[b] != 0;
        L.flags_is_add = false;
        L.fp_a = L.fp_b = NONE;

        const u32 end = c->blk_insn[b + 1];
        const Arm32DInsn* last = nullptr;
        for (u32 i = c->blk_insn[b]; i < end; ++i) {
            L.d = &c->insns[i];
            last = L.d;
            const bool is_term = i + 1 == end && flow_ends_block(L.d->flow) && L.d->flow != FLOW_TRAP &&
                                 L.d->flow != FLOW_INVALID && L.d->flow != FLOW_CALL_NORET;
            if (!is_term) {
                lift_insn(&L);
                arm32_track_step(dc, &L.t, L.d);
            }
        }
        L.d = last;
        lift_terminator(&L, b, last);
        a32_set_blk_mask(&L, L.blk, L.wmask, L.blk_call);
    }

    // Tail-call stubs for conditional branches to other functions.
    for (u32 i = 0; i < L.stubs.count; ++i) {
        const A32PendingStub ps = L.stubs.data[i];
        L.blk = ps.block;
        L.t = ps.t;
        L.wmask = 0;
        L.blk_call = false;
        L.nwritten = 0;
        L.kept_ret = 0;
        L.r1_state = 0;
        f->blocks.data[ps.block].first = f->order.count;
        f->blocks.data[ps.block].succ = f->succs.count;
        L.d = nullptr;
        lift_call_target(&L, a32_cst(&L, (u32)(img->base + ps.target), 4), ps.target, true, false);
        a32_set_blk_mask(&L, ps.block, L.wmask, true);
    }

    while (f->blk_wmask.count < f->blocks.count) vec_push(&f->blk_wmask, PirBlkMask{ 0, 1 });

    a32_group_slots(&L);
    vec_free(&L.slots);
    vec_free(&L.slot_ops);
    vec_free(&L.stubs);
    return true;
}
