// ARM64 (AArch64) per-function instruction decoding, NZCV lazy-flag liveness, SP / FP (X29) / ADRP / constant
// abstract tracking, callee-saved spill/restore detection, and callee summarizer (arm64_summarize).
#include "ir/arm64_code.h"
#include <string.h>

namespace {

constexpr u8 A64_ARG_TOP = 0xFE;
constexpr u8 A64_ARG_UNK = 0xFF;
constexpr i32 A64_EXT_MAX = 4096;
constexpr u32 A64_EXT_SPILLS = 8;

struct A64ArgPtr {
    u8 arg;                         // 0..7 = entry int arg k, A64_ARG_TOP, A64_ARG_UNK
    i32 off;                        // constant byte offset from entry arg k
};

struct A64ArgBlk {
    A64ArgPtr r[31];                // X0..X30
    A64ArgPtr sp[A64_EXT_SPILLS];   // tracked stack spill slots
};

bool a64_name_has(const char* name, const char* part) {
    return name && strstr(name, part) != nullptr;
}

const char* a64_func_or_sym_name(const Analysis* a, Rva rva) {
    if (rva == RVA_NONE) return nullptr;
    if (const Symbol* s = program_symbol_at(a->prog, rva))
        if (s->name && s->name[0]) return s->name;
    const u32 fi = an_func_at(a, rva);
    if (fi != NONE && a->funcs[fi].name && a->funcs[fi].name[0]) return a->funcs[fi].name;
    return nullptr;
}

bool a64_is_call_op(u16 op) {
    return op == A64_BL || op == A64_BLR || op == A64_BLRAA || op == A64_BLRAB;
}

bool a64_is_uncond_br_op(u16 op) {
    return op == A64_B || op == A64_BR || op == A64_BRAA || op == A64_BRAB;
}

bool a64_is_cond_br_op(u16 op) {
    return op == A64_B_COND || op == A64_CBZ || op == A64_CBNZ || op == A64_TBZ || op == A64_TBNZ;
}

bool a64_is_ret_op(u16 op) {
    return op == A64_RET || op == A64_RETAA || op == A64_RETAB || op == A64_ERET;
}

bool a64_is_store_op(u16 op) {
    switch (op) {
        case A64_STR: case A64_STRB: case A64_STRH:
        case A64_STUR: case A64_STURB: case A64_STURH:
        case A64_STP: case A64_STNP:
        case A64_STLR: case A64_STLRB: case A64_STLRH:
            return true;
        default:
            return false;
    }
}

bool a64_is_status_store_op(u16 op) {
    switch (op) {
        case A64_STXR: case A64_STXRB: case A64_STXRH:
        case A64_STLXR: case A64_STLXRB: case A64_STLXRH:
            return true;
        default:
            return false;
    }
}

bool a64_is_pair_load_op(u16 op) {
    return op == A64_LDP || op == A64_LDPSW || op == A64_LDNP;
}

bool a64_is_pair_store_op(u16 op) {
    return op == A64_STP || op == A64_STNP;
}

bool a64_is_lse_op(u16 op) {
    switch (op) {
        case A64_SWP: case A64_SWPB: case A64_SWPH:
        case A64_LDADD: case A64_LDADDB: case A64_LDADDH:
        case A64_LDCLR: case A64_LDEOR: case A64_LDSET:
        case A64_LDSMAX: case A64_LDSMIN: case A64_LDUMAX: case A64_LDUMIN:
            return true;
        default:
            return false;
    }
}

bool a64_is_no_dst_op(u16 op) {
    switch (op) {
        case A64_B: case A64_BL: case A64_B_COND: case A64_CBZ: case A64_CBNZ: case A64_TBZ: case A64_TBNZ:
        case A64_BR: case A64_BLR: case A64_RET: case A64_ERET:
        case A64_BRAA: case A64_BRAB: case A64_BLRAA: case A64_BLRAB: case A64_RETAA: case A64_RETAB:
        case A64_SVC: case A64_HVC: case A64_SMC: case A64_BRK: case A64_HLT: case A64_UDF:
        case A64_NOP: case A64_HINT: case A64_BTI: case A64_PACIASP: case A64_PACIBSP:
        case A64_AUTIASP: case A64_AUTIBSP: case A64_DMB: case A64_DSB: case A64_ISB: case A64_CLREX:
        case A64_MSR: case A64_SYS: case A64_CMP: case A64_CMN: case A64_TST:
        case A64_CCMP: case A64_CCMN: case A64_PRFM:
        case A64_FCMP: case A64_FCMPE: case A64_FCCMP: case A64_FCCMPE:
            return true;
        default:
            return a64_is_store_op(op);
    }
}

bool a64_reads_flags(const Arm64Insn& ai) {
    switch (ai.op) {
        case A64_B_COND:
            return ai.cond < A64C_AL;
        case A64_CSEL: case A64_CSINC: case A64_CSINV: case A64_CSNEG:
        case A64_CSET: case A64_CSETM: case A64_CINC: case A64_CINV: case A64_CNEG:
        case A64_FCSEL:
        case A64_CCMP: case A64_CCMN: case A64_FCCMP: case A64_FCCMPE:
        case A64_ADC: case A64_ADCS: case A64_SBC: case A64_SBCS: case A64_NGC:
            return true;
        default:
            return false;
    }
}

bool a64_zero_idiom(const Arm64Insn& ai) {
    if (ai.op != A64_EOR && ai.op != A64_SUB && ai.op != A64_SUBS) return false;
    if (ai.nops < 3) return false;
    const Arm64Operand& a = ai.ops[1];
    const Arm64Operand& b = ai.ops[2];
    if (a.kind != A64O_REG || b.kind != A64O_REG) return false;
    if (b.shift != A64SH_NONE && b.shift_amt != 0) return false;
    if (a.reg_class != b.reg_class || a.reg != b.reg) return false;
    return a.reg_class == A64R_X || a.reg_class == A64R_W;
}

int a64_mem_base_reg(const Arm64Operand& m) {
    if (m.kind != A64O_MEM || m.addr_mode == A64M_LITERAL) return -1;
    if (m.reg_class == A64R_SP || m.reg_class == A64R_WSP) return A64_SP;
    if (m.reg_class == A64R_X && m.reg < 31) return (int)m.reg;
    return -1;
}

int a64_mem_idx_reg(const Arm64Operand& m) {
    if (m.kind != A64O_MEM || m.idx_reg == 0xFF || m.idx_reg >= 31) return -1;
    if (m.idx_class == A64R_X || m.idx_class == A64R_W) return (int)m.idx_reg;
    return -1;
}

void a64_add_mem_regs(const Arm64Operand& m, u64* use, u64* def, u64* wr) {
    const int base = a64_mem_base_reg(m);
    if (base >= 0) {
        const u64 bit = 1ull << base;
        *use |= bit;
        if (m.addr_mode == A64M_PRE || m.addr_mode == A64M_POST) {
            *def |= bit;
            *wr |= bit;
        }
    }
    const int idx = a64_mem_idx_reg(m);
    if (idx >= 0) *use |= 1ull << idx;
}

void a64_classify_regs(Arm64DInsn* d) {
    d->use = d->def = d->wr = 0;
    d->fl_read = d->fl_write = 0;
    if (!d->ok) return;
    const Arm64Insn& ai = d->in;
    d->fl_read = a64_reads_flags(ai) ? 1 : 0;
    d->fl_write = (ai.setflags || a64_is_call_op(ai.op)) ? 1 : 0;

    if (ai.op == A64_SIMD || ai.op == A64_UNKNOWN || ai.op == A64_INVALID) return;
    if (a64_is_call_op(ai.op)) {
        // Indirect call reads target register (and optional PAC modifier).
        if (ai.op != A64_BL) {
            for (u32 k = 0; k < ai.nops && k < 5; ++k) {
                const int r = arm64_opnd_reg(ai.ops[k]);
                if (r >= 0) d->use |= 1ull << r;
            }
        }
        return;
    }

    auto mark_use = [&](u32 k) {
        if (k >= ai.nops || k >= 5) return;
        const Arm64Operand& o = ai.ops[k];
        if (o.kind == A64O_REG) {
            const int r = arm64_opnd_reg(o);
            if (r >= 0) d->use |= 1ull << r;
        } else if (o.kind == A64O_MEM) {
            a64_add_mem_regs(o, &d->use, &d->def, &d->wr);
        }
    };
    auto mark_def = [&](u32 k) {
        if (k >= ai.nops || k >= 5) return;
        const int r = arm64_opnd_reg(ai.ops[k]);
        if (r >= 0) {
            d->def |= 1ull << r;
            d->wr |= 1ull << r;
        }
    };

    if (a64_is_no_dst_op(ai.op)) {
        for (u32 k = 0; k < ai.nops && k < 5; ++k) mark_use(k);
        return;
    }
    if (a64_is_pair_load_op(ai.op)) {
        mark_def(0);
        mark_def(1);
        mark_use(2);
        return;
    }
    if (a64_is_status_store_op(ai.op)) {
        mark_def(0);
        mark_use(1);
        mark_use(2);
        return;
    }
    if (a64_is_lse_op(ai.op)) {
        mark_use(0);
        mark_def(1);
        mark_use(2);
        return;
    }
    if (ai.op == A64_CAS || ai.op == A64_CASB || ai.op == A64_CASH) {
        mark_use(0);
        mark_def(0);
        mark_use(1);
        mark_use(2);
        return;
    }
    if (ai.op == A64_CASP) {
        mark_use(0); mark_def(0);
        mark_use(1); mark_def(1);
        mark_use(2); mark_use(3);
        mark_use(4);
        return;
    }
    if (ai.op == A64_MOVK || ai.op == A64_BFI || ai.op == A64_BFXIL || ai.op == A64_BFM ||
        ai.op == A64_XPACI || ai.op == A64_XPACD) {
        mark_use(0);
        mark_def(0);
        for (u32 k = 1; k < ai.nops && k < 5; ++k) mark_use(k);
        return;
    }

    // Standard instructions: ops[0] is written, ops[1..nops-1] are read.
    mark_def(0);
    if (!a64_zero_idiom(ai)) {
        for (u32 k = 1; k < ai.nops && k < 5; ++k) mark_use(k);
    }
}

void sync_mirrors(Arm64Track* t) {
    t->fp_known = (t->r[A64_FP].kind == A64V_SP) ? 1 : 0;
    t->fp_delta = t->fp_known ? t->r[A64_FP].v : 0;
    for (u32 k = 0; k < 31; ++k) {
        if (t->r[k].kind == A64V_PAGE) {
            t->adrp_valid[k] = 1;
            t->adrp_page[k] = (u64)t->r[k].v;
        } else {
            t->adrp_valid[k] = 0;
            t->adrp_page[k] = 0;
        }
    }
}

u64 apply_const_shift_ext(u64 val, u8 src_cls, u8 shift, u8 shift_amt, bool is64) {
    if (src_cls == A64R_W) val &= 0xFFFFFFFFull;
    const u32 sh = shift_amt & 63u;
    switch (shift) {
        case A64SH_NONE: break;
        case A64SH_LSL:  val = is64 ? (val << sh) : ((u64)((u32)val << (sh & 31u))); break;
        case A64SH_LSR:  val = is64 ? (val >> sh) : ((u64)((u32)val >> (sh & 31u))); break;
        case A64SH_ASR:
            val = is64 ? (u64)((i64)val >> sh) : (u64)(u32)((i32)(u32)val >> (sh & 31u));
            break;
        case A64SH_ROR: {
            const u32 w = is64 ? 64u : 32u;
            const u32 r = sh & (w - 1u);
            if (r) val = is64 ? ((val >> r) | (val << (64u - r)))
                              : (u64)(((u32)val >> r) | ((u32)val << (32u - r)));
            break;
        }
        case A64SH_UXTB: val = (val & 0xFFull) << sh; break;
        case A64SH_UXTH: val = (val & 0xFFFFull) << sh; break;
        case A64SH_UXTW: val = (val & 0xFFFFFFFFull) << sh; break;
        case A64SH_UXTX: val = val << sh; break;
        case A64SH_SXTB: val = (u64)(i64)(i8)(val & 0xFFull) << sh; break;
        case A64SH_SXTH: val = (u64)(i64)(i16)(val & 0xFFFFull) << sh; break;
        case A64SH_SXTW: val = (u64)(i64)(i32)(val & 0xFFFFFFFFull) << sh; break;
        case A64SH_SXTX: val = val << sh; break;
        default: break;
    }
    if (!is64) val &= 0xFFFFFFFFull;
    return val;
}

bool eval_track_operand(const Arm64Track* t, const Arm64Operand& o, bool is64, Arm64AbsVal* out) {
    *out = { 0, A64V_UNK };
    if (o.kind == A64O_IMM) {
        u64 v = (u64)o.imm;
        if (o.shift == A64SH_LSL && o.shift_amt < 64) v <<= o.shift_amt;
        if (!is64) v &= 0xFFFFFFFFull;
        *out = { (i64)v, A64V_CONST };
        return true;
    }
    if (o.kind == A64O_ADDR) {
        *out = { o.imm, A64V_CONST };
        return true;
    }
    if (o.kind != A64O_REG) return false;
    if (arm64_opnd_is_zr(o)) {
        *out = { 0, A64V_CONST };
        return true;
    }
    if (arm64_opnd_is_sp(o)) {
        if (is64 && t->sp_known && o.shift == A64SH_NONE) {
            *out = { t->sp_delta, A64V_SP };
            return true;
        }
        return false;
    }
    if ((o.reg_class == A64R_X || o.reg_class == A64R_W) && o.reg < 31) {
        const Arm64AbsVal& cur = t->r[o.reg];
        if (cur.kind == A64V_UNK) return false;
        if (cur.kind == A64V_CONST) {
            const u64 v = apply_const_shift_ext((u64)cur.v, o.reg_class, o.shift, o.shift_amt, is64);
            *out = { (i64)v, A64V_CONST };
            return true;
        }
        if (is64 && o.reg_class == A64R_X && (o.shift == A64SH_NONE || (o.shift == A64SH_UXTX && o.shift_amt == 0))) {
            *out = cur;
            return true;
        }
    }
    return false;
}

bool track_join(Arm64Track* dst, const Arm64Track& src, u32* conflicts) {
    if (!dst->valid) {
        *dst = src;
        dst->valid = 1;
        return true;
    }
    bool ch = false;
    if (dst->sp_known) {
        if (!src.sp_known || dst->sp_delta != src.sp_delta) {
            if (src.sp_known && dst->sp_delta != src.sp_delta && conflicts) ++(*conflicts);
            dst->sp_known = 0;
            dst->sp_delta = 0;
            ch = true;
        }
    }
    for (u32 k = 0; k < 31; ++k) {
        if (dst->r[k].kind != A64V_UNK &&
            (dst->r[k].kind != src.r[k].kind || dst->r[k].v != src.r[k].v)) {
            dst->r[k] = { 0, A64V_UNK };
            ch = true;
        }
    }
    if (ch) sync_mirrors(dst);
    return ch;
}

bool stack_off_of_mem(const Arm64Track* t, const Arm64Operand& m, i64* out_off) {
    if (m.kind != A64O_MEM || m.addr_mode == A64M_LITERAL || m.idx_reg != 0xFF) return false;
    i64 base = 0;
    if (m.reg_class == A64R_SP || m.reg_class == A64R_WSP) {
        if (!t->sp_known) return false;
        base = t->sp_delta;
    } else if (m.reg_class == A64R_X && m.reg < 31) {
        if (t->r[m.reg].kind != A64V_SP) return false;
        base = t->r[m.reg].v;
    } else {
        return false;
    }
    *out_off = m.addr_mode == A64M_POST ? base : base + m.imm;
    return true;
}

void find_saves(Decompiler* dc, Arm64Code* c) {
    const Analysis* a = dc->an;
    const u32 n = c->nblocks;
    memset(&c->saves, 0, sizeof(c->saves));
    if (!n) return;

    const u64 mark = dc->arena.used;
    u64* mod_in = arena_push_array<u64>(&dc->arena, n);
    if (!mod_in) return;
    memset(mod_in, 0, n * sizeof(u64));

    // Forward fixpoint of registers modified on any path from entry.
    for (u32 iter = 0; iter < 64; ++iter) {
        bool changed = false;
        for (u32 b = 0; b < n; ++b) {
            u64 m = mod_in[b];
            for (u32 i = c->blk_insn[b]; i < c->blk_insn[b + 1]; ++i) {
                const Arm64DInsn& d = c->insns[i];
                if (!d.ok) continue;
                if (a64_is_call_op(d.in.op)) {
                    m |= abi_cc(dc->cc)->volatile_mask;
                } else {
                    m |= d.wr & ~(1ull << A64_SP);
                }
            }
            const Block& blk = a->blocks[c->first_block + b];
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                if (to < n && (mod_in[to] | m) != mod_in[to]) {
                    mod_in[to] |= m;
                    changed = true;
                }
            }
        }
        if (!changed) break;
    }

    Arm64Save* sv = &c->saves;
    auto add_cand = [&](Rva rva, i64 off, u8 reg, u8 sz) {
        if (off >= 0 || off <= -0x100000 || !arm64_is_callee_saved(reg)) return;
        const i32 o32 = (i32)off;
        bool exists = false;
        for (u32 k = 0; k < sv->nslots; ++k) {
            if (sv->slots[k].off == o32 && sv->slots[k].reg == reg) { exists = true; break; }
        }
        if (!exists && sv->nslots < ARRAY_COUNT(sv->slots)) {
            sv->slots[sv->nslots++] = Arm64SaveSlot{ o32, reg, sz };
        }
        for (u32 k = 0; k < sv->nsaves; ++k) {
            if (sv->saves[k].rva == rva && sv->saves[k].off == o32 && sv->saves[k].reg == reg) return;
        }
        if (sv->nsaves < ARRAY_COUNT(sv->saves)) {
            sv->saves[sv->nsaves++] = Arm64SaveOp{ rva, o32, reg };
        }
    };

    // Pass 1: find stores of unmodified callee-saved registers to negative stack slots.
    for (u32 b = 0; b < n; ++b) {
        if (!c->entry[b].valid) continue;
        Arm64Track t = c->entry[b];
        u64 m = mod_in[b];
        for (u32 i = c->blk_insn[b]; i < c->blk_insn[b + 1]; ++i) {
            const Arm64DInsn& d = c->insns[i];
            if (d.ok) {
                const Arm64Insn& ai = d.in;
                if (ai.op == A64_STP || ai.op == A64_STNP) {
                    i64 off = 0;
                    if (ai.nops >= 3 && stack_off_of_mem(&t, ai.ops[2], &off)) {
                        const u8 esz = ai.mem_size ? (u8)(ai.mem_size / 2) : 8;
                        const int r0 = arm64_opnd_reg(ai.ops[0]);
                        const int r1 = arm64_opnd_reg(ai.ops[1]);
                        if (r0 >= 0 && r0 < 63 && esz >= 8 && !((m >> r0) & 1)) add_cand(d.rva, off, (u8)r0, esz);
                        if (r1 >= 0 && r1 < 63 && esz >= 8 && !((m >> r1) & 1)) add_cand(d.rva, off + esz, (u8)r1, esz);
                    }
                } else if (ai.op == A64_STR || ai.op == A64_STUR) {
                    i64 off = 0;
                    if (ai.nops >= 2 && stack_off_of_mem(&t, ai.ops[1], &off)) {
                        const int r0 = arm64_opnd_reg(ai.ops[0]);
                        const u8 sz = ai.mem_size ? ai.mem_size : 8;
                        if (r0 >= 0 && r0 < 63 && sz >= 8 && !((m >> r0) & 1)) add_cand(d.rva, off, (u8)r0, sz);
                    }
                }
                if (a64_is_call_op(ai.op)) m |= abi_cc(dc->cc)->volatile_mask;
                else m |= d.wr & ~(1ull << A64_SP);
                arm64_track_step(dc, c, &t, &d);
            }
        }
    }

    if (!sv->nslots) {
        dc->arena.used = mark;
        return;
    }

    // Pass 2: invalidate any candidate save slot overwritten by a non-save store.
    u8 valid_slot[48];
    memset(valid_slot, 1, sv->nslots);
    for (u32 b = 0; b < n; ++b) {
        if (!c->entry[b].valid) continue;
        Arm64Track t = c->entry[b];
        for (u32 i = c->blk_insn[b]; i < c->blk_insn[b + 1]; ++i) {
            const Arm64DInsn& d = c->insns[i];
            if (!d.ok) continue;
            const Arm64Insn& ai = d.in;
            if (a64_is_store_op(ai.op)) {
                const u32 mi = a64_is_pair_store_op(ai.op) ? 2u : 1u;
                i64 off = 0;
                if (mi < ai.nops && stack_off_of_mem(&t, ai.ops[mi], &off)) {
                    if (a64_is_pair_store_op(ai.op)) {
                        const u8 esz = ai.mem_size ? (u8)(ai.mem_size / 2) : 8;
                        const int rs[2] = { arm64_opnd_reg(ai.ops[0]), arm64_opnd_reg(ai.ops[1]) };
                        for (u32 p = 0; p < 2; ++p) {
                            const i64 po = off + (i64)p * esz;
                            if (rs[p] >= 0 && arm64_is_save_op(sv, d.rva, po, (u8)rs[p])) continue;
                            for (u32 s = 0; s < sv->nslots; ++s) {
                                if (po < (i64)sv->slots[s].off + sv->slots[s].size &&
                                    (i64)sv->slots[s].off < po + esz)
                                    valid_slot[s] = 0;
                            }
                        }
                    } else {
                        const u8 sz = ai.mem_size ? ai.mem_size : 8;
                        const int r0 = arm64_opnd_reg(ai.ops[0]);
                        if (!(r0 >= 0 && arm64_is_save_op(sv, d.rva, off, (u8)r0))) {
                            for (u32 s = 0; s < sv->nslots; ++s) {
                                if (off < (i64)sv->slots[s].off + sv->slots[s].size &&
                                    (i64)sv->slots[s].off < off + sz)
                                    valid_slot[s] = 0;
                            }
                        }
                    }
                }
            }
            arm64_track_step(dc, c, &t, &d);
        }
    }

    // Compact valid slots & saves.
    u32 kept_slots = 0;
    for (u32 s = 0; s < sv->nslots; ++s) {
        if (valid_slot[s]) sv->slots[kept_slots++] = sv->slots[s];
    }
    sv->nslots = kept_slots;

    auto slot_matches = [&](i64 off, u8 reg) -> bool {
        for (u32 s = 0; s < sv->nslots; ++s)
            if (sv->slots[s].off == off && sv->slots[s].reg == reg) return true;
        return false;
    };

    u32 kept_saves = 0;
    for (u32 k = 0; k < sv->nsaves; ++k) {
        if (slot_matches(sv->saves[k].off, sv->saves[k].reg))
            sv->saves[kept_saves++] = sv->saves[k];
    }
    sv->nsaves = kept_saves;

    // Pass 3: find epilogue restores (loads from verified save slots into the matching register where the register
    // is not subsequently read before a return / tail-call).
    auto reaches_epilogue_unread = [&](u32 b, u32 next_i, u8 reg) -> bool {
        const u64 bit = 1ull << reg;
        const u32 end = c->blk_insn[b + 1];
        for (u32 j = next_i; j < end; ++j) {
            const Arm64DInsn& dj = c->insns[j];
            if (!dj.ok) return false;
            // RET X30 reads X30 only as return address, not a value.
            if (a64_is_ret_op(dj.in.op)) return true;
            if (a64_is_call_op(dj.in.op)) return false;
            if (dj.use & bit) return false;
            if (dj.def & bit) return false;
        }
        const Block& blk = a->blocks[c->first_block + b];
        if (blk.flags & (BLK_RET | BLK_TAILCALL)) return true;
        if (!blk.edge_count) return true;
        // Allow 1-hop jump to a shared epilogue block (e.g. `b .Lret` where .Lret pops fp/lr and returns).
        if (blk.edge_count == 1) {
            const u32 to = a->edges[blk.first_edge].to - c->first_block;
            if (to < n && to != b) {
                const Block& tb = a->blocks[c->first_block + to];
                for (u32 j = c->blk_insn[to]; j < c->blk_insn[to + 1]; ++j) {
                    const Arm64DInsn& dj = c->insns[j];
                    if (!dj.ok) return false;
                    if (a64_is_ret_op(dj.in.op)) return true;
                    if (a64_is_call_op(dj.in.op)) return false;
                    if (dj.use & bit) return false;
                }
                if (tb.flags & (BLK_RET | BLK_TAILCALL)) return true;
            }
        }
        return false;
    };

    auto add_restore = [&](Rva rva, i64 off, u8 reg) {
        const i32 o32 = (i32)off;
        for (u32 k = 0; k < sv->nrestores; ++k)
            if (sv->restores[k].rva == rva && sv->restores[k].off == o32 && sv->restores[k].reg == reg) return;
        if (sv->nrestores < ARRAY_COUNT(sv->restores))
            sv->restores[sv->nrestores++] = Arm64SaveOp{ rva, o32, reg };
    };

    for (u32 b = 0; b < n; ++b) {
        if (!c->entry[b].valid) continue;
        Arm64Track t = c->entry[b];
        for (u32 i = c->blk_insn[b]; i < c->blk_insn[b + 1]; ++i) {
            const Arm64DInsn& d = c->insns[i];
            if (d.ok) {
                const Arm64Insn& ai = d.in;
                if (ai.op == A64_LDP || ai.op == A64_LDNP) {
                    i64 off = 0;
                    if (ai.nops >= 3 && stack_off_of_mem(&t, ai.ops[2], &off)) {
                        const u8 esz = ai.mem_size ? (u8)(ai.mem_size / 2) : 8;
                        const int r0 = arm64_opnd_reg(ai.ops[0]);
                        const int r1 = arm64_opnd_reg(ai.ops[1]);
                        if (r0 >= 0 && r0 < 63 && slot_matches(off, (u8)r0) && reaches_epilogue_unread(b, i + 1, (u8)r0))
                            add_restore(d.rva, off, (u8)r0);
                        if (r1 >= 0 && r1 < 63 && slot_matches(off + esz, (u8)r1) && reaches_epilogue_unread(b, i + 1, (u8)r1))
                            add_restore(d.rva, off + esz, (u8)r1);
                    }
                } else if (ai.op == A64_LDR || ai.op == A64_LDUR) {
                    i64 off = 0;
                    if (ai.nops >= 2 && stack_off_of_mem(&t, ai.ops[1], &off)) {
                        const int r0 = arm64_opnd_reg(ai.ops[0]);
                        if (r0 >= 0 && r0 < 63 && slot_matches(off, (u8)r0) && reaches_epilogue_unread(b, i + 1, (u8)r0))
                            add_restore(d.rva, off, (u8)r0);
                    }
                }
                arm64_track_step(dc, c, &t, &d);
            }
        }
    }

    dc->arena.used = mark;
}

// ---- summarizer helpers ----

u64 a64_proto_uses(Decompiler* dc, Rva target) {
    const DecompProto* p = decomp_proto_ref(dc, target);
    if (!p || p->nargs == 0xFF) return 0;
    const CallConvDesc* cc = abi_cc(dc->cc);
    u64 u = 0;
    u32 ni = 0, nf = 0;
    for (u32 i = 0; i < p->nargs && i < 16; ++i) {
        const bool fl = p->arg_kind[i] == ARGK_FLOAT;
        if (fl) {
            if (nf < cc->float_arg_count) u |= 1ull << cc->float_args[nf];
            ++nf;
        } else {
            if (ni < cc->int_arg_count) u |= 1ull << cc->int_args[ni];
            ++ni;
        }
    }
    return u;
}

u64 a64_callee_writes(Decompiler* dc, u8 kind, u32 fn) {
    const CallConvDesc* cc = abi_cc(dc->cc);
    if (kind == A64_CALLEE_COOKIE) return 0;
    if (kind == A64_CALLEE_CHKSTK) return (1ull << A64_X16) | (1ull << A64_X17) | (1ull << A64_LR);
    if (kind == A64_CALLEE_FUNC) {
        const FuncSummary* s = decomp_summary(dc, fn);
        if (s && s->state == 2) return s->written;
    }
    return cc->volatile_mask;
}

void a64_use_def(Decompiler* dc, const Arm64Code* c, const Arm64DInsn& d, u64* use, u64* def, u32 self) {
    *use = *def = 0;
    if (!d.ok) return;
    const Arm64Insn& ai = d.in;
    const CallConvDesc* cc = abi_cc(dc->cc);
    const bool call = a64_is_call_op(ai.op);
    const bool cond = a64_is_cond_br_op(ai.op);
    const bool uncond = a64_is_uncond_br_op(ai.op);

    if (cond) {
        // CBZ/CBNZ/TBZ/TBNZ always read their tested register!
        u64 reg_read = d.use & ~(1ull << A64_SP);
        u32 fn;
        const Import* imp;
        if (self != NONE && arm64_callee_of(dc, &d, &fn, &imp) == A64_CALLEE_FUNC && fn != self) {
            const FuncSummary* s = decomp_summary(dc, fn);
            if (s && s->state == 2) {
                const u32 named = s->va_fixed ? s->va_fixed : 1u;
                const u32 na = s->variadic && s->int_args > named ? named : s->int_args;
                for (u32 i = 0; i < na && i < cc->int_arg_count; ++i)
                    if ((s->int_mask >> i) & 1) reg_read |= 1ull << cc->int_args[i];
                for (u32 i = 0; i < 8 && i < cc->float_arg_count; ++i)
                    if ((s->float_mask >> i) & 1) reg_read |= 1ull << cc->float_args[i];
            }
            reg_read |= a64_proto_uses(dc, dc->an->funcs[fn].start);
        }
        *use = reg_read;
        return;
    }

    if (call || uncond) {
        u32 fn;
        const Import* imp;
        const u8 kind = arm64_callee_of(dc, &d, &fn, &imp);
        if (kind == A64_CALLEE_CHKSTK) {
            *use = 1ull << 15;
            *def = (1ull << A64_X16) | (1ull << A64_X17) | (1ull << A64_LR);
            return;
        }
        if (kind == A64_CALLEE_COOKIE) {
            *use = 1ull << A64_X0;
            return;
        }
        if (kind == A64_CALLEE_FUNC) {
            const FuncSummary* s = decomp_summary(dc, fn);
            if (s && s->state == 2) {
                const u32 named = s->va_fixed ? s->va_fixed : 1u;
                const u32 na = s->variadic && s->int_args > named ? named : s->int_args;
                for (u32 i = 0; i < na && i < cc->int_arg_count; ++i)
                    if ((s->int_mask >> i) & 1) *use |= 1ull << cc->int_args[i];
                for (u32 i = 0; i < 8 && i < cc->float_arg_count; ++i)
                    if ((s->float_mask >> i) & 1) *use |= 1ull << cc->float_args[i];
            }
            *use |= a64_proto_uses(dc, dc->an->funcs[fn].start);
        } else if (kind == A64_CALLEE_IMPORT && imp) {
            *use |= a64_proto_uses(dc, imp->iat);
        }
        if (call) {
            *use |= d.use & ~(1ull << A64_SP);
            *def = a64_callee_writes(dc, kind, fn) & cc->volatile_mask & ~(1ull << A64_SP);
            return;
        }
        if ((kind == A64_CALLEE_FUNC && fn != self) || kind == A64_CALLEE_IMPORT) {
            *use |= d.use & ~(1ull << A64_SP);
            return;
        }
        // Internal branch: only indirect BR reads its target register.
        *use = d.use & ~(1ull << A64_SP);
        return;
    }

    // RET reads nothing as an argument (X30 is return address, X0/V0 are outputs).
    if (a64_is_ret_op(ai.op)) return;

    // Suppress prologue callee-saved register spills from use set.
    u64 u = d.use & ~(1ull << A64_SP);
    if (c && c->saves.nsaves) {
        for (u32 k = 0; k < c->saves.nsaves; ++k) {
            if (c->saves.saves[k].rva == d.rva) u &= ~(1ull << c->saves.saves[k].reg);
        }
    }
    *use = u;
    *def = d.def & ~(1ull << A64_SP);
}

void a64_callee_widths(Decompiler* dc, const Arm64DInsn& d, u8 w[8]) {
    memset(w, 0, 8);
    if (!d.ok) return;
    if (!a64_is_call_op(d.in.op) && !a64_is_uncond_br_op(d.in.op) && !a64_is_cond_br_op(d.in.op)) return;
    u32 fn;
    const Import* imp;
    const u8 kind = arm64_callee_of(dc, &d, &fn, &imp);
    if (kind != A64_CALLEE_FUNC && kind != A64_CALLEE_IMPORT) return;
    const CallConvDesc* cc = abi_cc(dc->cc);
    const DecompProto* p = decomp_proto_ref(dc, kind == A64_CALLEE_FUNC ? dc->an->funcs[fn].start : imp->iat);
    if (p && p->nargs != 0xFF) {
        u32 ni = 0;
        for (u32 i = 0; i < p->nargs && i < 16; ++i) {
            if (p->arg_kind[i] == ARGK_FLOAT) continue;
            if (ni < 8 && ni < cc->int_arg_count) w[ni] = p->arg_size[i] ? p->arg_size[i] : 8;
            ++ni;
        }
        return;
    }
    if (kind != A64_CALLEE_FUNC) return;
    const FuncSummary* s = decomp_summary(dc, fn);
    if (s && s->state == 2)
        for (u32 i = 0; i < 8; ++i) w[i] = s->int_width[i];
}

u8 a64_mem_intrinsic_kind(const char* name) {
    if (!name) return 0;
    if (name[0] == 'j' && name[1] == '_') name += 2;
    while (*name == '_') ++name;
    if (!strcmp(name, "memcpy") || !strcmp(name, "memmove") || !strcmp(name, "memcmp") ||
        !strcmp(name, "RtlCopyMemory") || !strcmp(name, "RtlMoveMemory"))
        return 1;
    if (!strcmp(name, "memset") || !strcmp(name, "RtlFillMemory")) return 2;
    if (!strcmp(name, "RtlZeroMemory") || !strcmp(name, "ZeroMemory") || !strcmp(name, "RtlSecureZeroMemory")) return 3;
    return 0;
}

bool a64_arg_meet(A64ArgPtr* dst, const A64ArgPtr& src) {
    if (src.arg == A64_ARG_TOP) return false;
    if (dst->arg == A64_ARG_TOP) { *dst = src; return true; }
    if (dst->arg == A64_ARG_UNK) return false;
    if (src.arg == A64_ARG_UNK || dst->arg != src.arg || dst->off != src.off) {
        dst->arg = A64_ARG_UNK;
        dst->off = 0;
        return true;
    }
    return false;
}

void a64_record_extent(u16 ext[8], u8 arg, i64 total, u32 sz) {
    if (arg >= 8 || !sz) return;
    if (total < 0 || total >= A64_EXT_MAX) return;
    const i64 end = total + (i64)sz;
    if (end <= 0 || end > A64_EXT_MAX) return;
    if ((u16)end > ext[arg]) ext[arg] = (u16)end;
}

void a64_arg_ext_step_block(Decompiler* dc, const Arm64Code* c, u32 b, u32 entry,
                            A64ArgBlk* cur, A64ArgBlk* in, u8* dirty,
                            i32 spill_off[A64_EXT_SPILLS], u32* nspills, bool* changed,
                            u16* ext) {
    const Analysis* a = dc->an;
    const CallConvDesc* cc = abi_cc(dc->cc);
    Arm64Track t = c->entry[b];
    const u32 end = c->blk_insn[b + 1];
    for (u32 i = c->blk_insn[b]; i < end; ++i) {
        const Arm64DInsn& d = c->insns[i];
        if (!d.ok) {
            for (u32 g = 0; g < 31; ++g) cur->r[g] = { A64_ARG_UNK, 0 };
            continue;
        }
        const Arm64Insn& ai = d.in;
        // Recording pass: inspect memory accesses and calls before mutating registers.
        if (ext) {
            if (ai.mem_access == MEM_READ || ai.mem_access == MEM_WRITE) {
                for (u32 k = 0; k < ai.nops && k < 5; ++k) {
                    const Arm64Operand& m = ai.ops[k];
                    if (m.kind != A64O_MEM || m.addr_mode == A64M_LITERAL || m.idx_reg != 0xFF) continue;
                    if (m.reg_class != A64R_X || m.reg >= 31) continue;
                    if (cur->r[m.reg].arg < 8) {
                        const i64 disp = m.addr_mode == A64M_POST ? 0 : m.imm;
                        const i64 total = (i64)cur->r[m.reg].off + disp;
                        const u32 sz = ai.mem_size ? (u32)ai.mem_size : 1u;
                        a64_record_extent(ext, cur->r[m.reg].arg, total, sz);
                    }
                }
            }
            if (a64_is_call_op(ai.op) || a64_is_uncond_br_op(ai.op) || a64_is_cond_br_op(ai.op)) {
                u32 fn;
                const Import* imp;
                const u8 kind = arm64_callee_of(dc, &d, &fn, &imp);
                if (kind == A64_CALLEE_FUNC && fn != c->func) {
                    const FuncSummary* cs = decomp_summary(dc, fn);
                    if (cs && cs->state == 2) {
                        for (u32 m = 0; m < 8 && m < cc->int_arg_count; ++m) {
                            const u8 reg = cc->int_args[m];
                            if (reg < 31 && cur->r[reg].arg < 8 && cs->arg_extent[m] > 0)
                                a64_record_extent(ext, cur->r[reg].arg, cur->r[reg].off, cs->arg_extent[m]);
                        }
                    }
                }
                if (t.valid && ((kind == A64_CALLEE_FUNC && fn != c->func) || kind == A64_CALLEE_IMPORT)) {
                    const char* cname = nullptr;
                    if (kind == A64_CALLEE_IMPORT && imp) cname = imp->name;
                    else if (kind == A64_CALLEE_FUNC) cname = a64_func_or_sym_name(a, a->funcs[fn].start);
                    const u8 mik = a64_mem_intrinsic_kind(cname);
                    if (mik == 1 || mik == 2) {
                        if (t.r[A64_X2].kind == A64V_CONST && t.r[A64_X2].v > 0 && t.r[A64_X2].v <= A64_EXT_MAX) {
                            const u32 sz = (u32)t.r[A64_X2].v;
                            if (cur->r[A64_X0].arg < 8) a64_record_extent(ext, cur->r[A64_X0].arg, cur->r[A64_X0].off, sz);
                            if (mik == 1 && cur->r[A64_X1].arg < 8)
                                a64_record_extent(ext, cur->r[A64_X1].arg, cur->r[A64_X1].off, sz);
                        }
                    } else if (mik == 3) {
                        if (t.r[A64_X1].kind == A64V_CONST && t.r[A64_X1].v > 0 && t.r[A64_X1].v <= A64_EXT_MAX) {
                            if (cur->r[A64_X0].arg < 8)
                                a64_record_extent(ext, cur->r[A64_X0].arg, cur->r[A64_X0].off, (u32)t.r[A64_X1].v);
                        }
                    }
                }
            }
        }

        // State transition.
        if (a64_is_call_op(ai.op)) {
            u32 fn;
            const Import* imp;
            const u8 kind = arm64_callee_of(dc, &d, &fn, &imp);
            const u64 clob = a64_callee_writes(dc, kind, fn) & cc->volatile_mask;
            for (u32 g = 0; g < 31; ++g)
                if ((clob >> g) & 1) cur->r[g] = { A64_ARG_UNK, 0 };
            if (t.valid) arm64_track_step(dc, c, &t, &d);
            continue;
        }
        if (a64_is_uncond_br_op(ai.op) || a64_is_cond_br_op(ai.op) || a64_is_ret_op(ai.op)) {
            if (t.valid) arm64_track_step(dc, c, &t, &d);
            continue;
        }

        // Pre/post-index writeback on base register holding an arg pointer.
        for (u32 k = 0; k < ai.nops && k < 5; ++k) {
            const Arm64Operand& m = ai.ops[k];
            if (m.kind == A64O_MEM && (m.addr_mode == A64M_PRE || m.addr_mode == A64M_POST) &&
                m.reg_class == A64R_X && m.reg < 31 && cur->r[m.reg].arg < 8) {
                const i64 noff = (i64)cur->r[m.reg].off + m.imm;
                if (noff >= -A64_EXT_MAX && noff <= A64_EXT_MAX) cur->r[m.reg].off = (i32)noff;
                else cur->r[m.reg] = { A64_ARG_UNK, 0 };
            }
        }

        // Track stack spill stores (STR/STUR/STP of 8-byte arg pointer) and invalidations.
        if (t.valid && a64_is_store_op(ai.op)) {
            const u32 mi = a64_is_pair_store_op(ai.op) ? 2u : 1u;
            i64 so = 0;
            if (mi < ai.nops && stack_off_of_mem(&t, ai.ops[mi], &so)) {
                auto handle_spill = [&](const Arm64Operand& ro, i64 slot_off, u8 sz) {
                    const bool is_x = ro.kind == A64O_REG && ro.reg_class == A64R_X && ro.reg < 31 && sz == 8;
                    u32 match = A64_EXT_SPILLS;
                    for (u32 si = 0; si < *nspills; ++si) {
                        if (spill_off[si] == slot_off && is_x) match = si;
                        else if (slot_off < (i64)spill_off[si] + 8 && (i64)spill_off[si] < slot_off + sz)
                            cur->sp[si] = { A64_ARG_UNK, 0 };
                    }
                    if (!is_x) return;
                    const A64ArgPtr sv = cur->r[ro.reg].arg < 8 ? cur->r[ro.reg] : A64ArgPtr{ A64_ARG_UNK, 0 };
                    if (match < *nspills) {
                        cur->sp[match] = sv;
                    } else if (!ext && sv.arg < 8 && *nspills < A64_EXT_SPILLS &&
                               slot_off >= -0x100000 && slot_off <= 0x100000) {
                        const u32 si = (*nspills)++;
                        spill_off[si] = (i32)slot_off;
                        in[entry].sp[si] = { A64_ARG_UNK, 0 };
                        if (b != entry) { dirty[entry] = 1; *changed = true; }
                        cur->sp[si] = sv;
                    }
                };
                if (a64_is_pair_store_op(ai.op)) {
                    const u8 esz = ai.mem_size ? (u8)(ai.mem_size / 2) : 8;
                    handle_spill(ai.ops[0], so, esz);
                    handle_spill(ai.ops[1], so + esz, esz);
                } else {
                    handle_spill(ai.ops[0], so, ai.mem_size ? ai.mem_size : 8);
                }
            }
        }

        // GPR transfers.
        bool handled = false;
        if (ai.nops >= 2 && ai.ops[0].kind == A64O_REG && ai.ops[0].reg_class == A64R_X && ai.ops[0].reg < 31) {
            const u8 gd = ai.ops[0].reg;
            if (ai.op == A64_MOV && ai.ops[1].kind == A64O_REG && ai.ops[1].reg_class == A64R_X && ai.ops[1].reg < 31) {
                cur->r[gd] = cur->r[ai.ops[1].reg];
                handled = true;
            } else if ((ai.op == A64_ADD || ai.op == A64_SUB) && ai.nops >= 3 &&
                       ai.ops[1].kind == A64O_REG && ai.ops[1].reg_class == A64R_X && ai.ops[1].reg < 31 &&
                       ai.ops[2].kind == A64O_IMM) {
                const u8 gn = ai.ops[1].reg;
                const i64 iv = ai.ops[2].imm;
                if (cur->r[gn].arg < 8 && iv >= -A64_EXT_MAX * 2 && iv <= A64_EXT_MAX * 2) {
                    const i64 noff = ai.op == A64_ADD ? (i64)cur->r[gn].off + iv : (i64)cur->r[gn].off - iv;
                    if (noff >= -A64_EXT_MAX && noff <= A64_EXT_MAX) cur->r[gd] = { cur->r[gn].arg, (i32)noff };
                    else cur->r[gd] = { A64_ARG_UNK, 0 };
                } else {
                    cur->r[gd] = { A64_ARG_UNK, 0 };
                }
                handled = true;
            } else if ((ai.op == A64_LDR || ai.op == A64_LDUR) && t.valid && *nspills && ai.mem_size == 8) {
                i64 so = 0;
                if (stack_off_of_mem(&t, ai.ops[1], &so)) {
                    for (u32 si = 0; si < *nspills; ++si) {
                        if (spill_off[si] == so) {
                            cur->r[gd] = cur->sp[si].arg < 8 ? cur->sp[si] : A64ArgPtr{ A64_ARG_UNK, 0 };
                            handled = true;
                            break;
                        }
                    }
                }
            }
        }
        if (!handled) {
            for (u32 m = (u32)(d.wr & 0x7FFFFFFFu); m; m &= m - 1) {
                const u32 g = (u32)__builtin_ctz(m);
                // Don't clobber base reg if already updated by PRE/POST above.
                bool is_wb_only = false;
                if (a64_is_store_op(ai.op)) {
                    const u32 mi = a64_is_pair_store_op(ai.op) ? 2u : 1u;
                    if (mi < ai.nops && ai.ops[mi].kind == A64O_MEM &&
                        (ai.ops[mi].addr_mode == A64M_PRE || ai.ops[mi].addr_mode == A64M_POST) &&
                        ai.ops[mi].reg_class == A64R_X && ai.ops[mi].reg == g)
                        is_wb_only = true;
                }
                if (!is_wb_only) cur->r[g] = { A64_ARG_UNK, 0 };
            }
        }
        if (t.valid) arm64_track_step(dc, c, &t, &d);
    }
}

bool a64_arg_extents(Decompiler* dc, const Arm64Code* c, u32 entry, FuncSummary* s) {
    const Analysis* a = dc->an;
    const u32 n = c->nblocks;
    if (!n || entry >= n || !s->int_args) return true;
    const u64 mark = dc->arena.used;
    A64ArgBlk* in = arena_push_array_raw<A64ArgBlk>(&dc->arena, n);
    u8* dirty = arena_push_array<u8>(&dc->arena, n);
    u8* reached = arena_push_array<u8>(&dc->arena, n);
    if (!in || !dirty || !reached) {
        dc->arena.used = mark;
        return false;
    }
    for (u32 b = 0; b < n; ++b) {
        for (u32 g = 0; g < 31; ++g) in[b].r[g] = { A64_ARG_TOP, 0 };
        for (u32 si = 0; si < A64_EXT_SPILLS; ++si) in[b].sp[si] = { A64_ARG_TOP, 0 };
    }
    for (u32 g = 0; g < 31; ++g) in[entry].r[g] = { A64_ARG_UNK, 0 };
    for (u32 k = 0; k < 8 && k < s->int_args; ++k) in[entry].r[k] = { (u8)k, 0 };
    reached[entry] = 1;
    dirty[entry] = 1;
    i32 spill_off[A64_EXT_SPILLS] = {};
    u32 nspills = 0;
    for (u32 iter = 0; iter < 32; ++iter) {
        bool changed = false;
        for (u32 b = 0; b < n; ++b) {
            if (!reached[b] || !dirty[b]) continue;
            dirty[b] = 0;
            A64ArgBlk cur = in[b];
            a64_arg_ext_step_block(dc, c, b, entry, &cur, in, dirty, spill_off, &nspills, &changed, nullptr);
            const Block& blk = a->blocks[c->first_block + b];
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                if (to >= n) continue;
                bool edge_ch = false;
                if (!reached[to]) { reached[to] = 1; edge_ch = true; }
                for (u32 g = 0; g < 31; ++g)
                    if (a64_arg_meet(&in[to].r[g], cur.r[g])) edge_ch = true;
                for (u32 si = 0; si < nspills; ++si)
                    if (a64_arg_meet(&in[to].sp[si], cur.sp[si])) edge_ch = true;
                if (edge_ch) { dirty[to] = 1; changed = true; }
            }
        }
        if (!changed) break;
    }
    u16 ext[8] = {};
    for (u32 b = 0; b < n; ++b) {
        if (!reached[b]) continue;
        A64ArgBlk cur = in[b];
        a64_arg_ext_step_block(dc, c, b, entry, &cur, in, dirty, spill_off, &nspills, nullptr, ext);
    }
    for (u32 k = 0; k < 8; ++k) s->arg_extent[k] = ((s->int_mask >> k) & 1) ? ext[k] : 0;
    dc->arena.used = mark;
    return true;
}

bool a64_arg_widths(Decompiler* dc, const Arm64Code* c, const u64* def, u32 entry, FuncSummary* s) {
    const Analysis* a = dc->an;
    const u32 n = c->nblocks;
    if (!n || entry >= n) return true;
    const u64 mark = dc->arena.used;
    u64* held = arena_push_array<u64>(&dc->arena, n);
    if (!held) { dc->arena.used = mark; return false; }
    held[entry] = 0xFFull;  // X0..X7
    for (u32 iter = 0; iter < 64; ++iter) {
        bool changed = false;
        for (u32 b = 0; b < n; ++b) {
            const u64 out = held[b] & ~def[b];
            if (!out) continue;
            const Block& blk = a->blocks[c->first_block + b];
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                if (to < n && (held[to] | out) != held[to]) { held[to] |= out; changed = true; }
            }
        }
        if (!changed) break;
    }
    for (u32 b = 0; b < n; ++b) {
        u64 m = held[b];
        for (u32 i = c->blk_insn[b]; i < c->blk_insn[b + 1] && m; ++i) {
            const Arm64DInsn& d = c->insns[i];
            if (!d.ok) continue;
            const Arm64Insn& ai = d.in;
            if ((d.use & m) && !a64_zero_idiom(ai) && !a64_is_ret_op(ai.op)) {
                const bool no_dst = a64_is_no_dst_op(ai.op);
                const bool rmw0 = ai.op == A64_MOVK || ai.op == A64_BFI || ai.op == A64_BFXIL || ai.op == A64_BFM ||
                                  ai.op == A64_CAS || ai.op == A64_CASB || ai.op == A64_CASH || ai.op == A64_CASP;
                for (u32 k = 0; k < ai.nops && k < 5; ++k) {
                    const Arm64Operand& o = ai.ops[k];
                    if (o.kind == A64O_MEM) {
                        const int base = a64_mem_base_reg(o);
                        if (base >= 0 && base < 8 && ((m >> base) & 1)) s->int_width[base] = 8;
                        const int idx = a64_mem_idx_reg(o);
                        if (idx >= 0 && idx < 8 && ((m >> idx) & 1)) {
                            const u8 sz = o.idx_class == A64R_W ? 4 : 8;
                            if (s->int_width[idx] < sz) s->int_width[idx] = sz;
                        }
                        continue;
                    }
                    if (o.kind != A64O_REG) continue;
                    // Skip pure destination operand(s).
                    if (!no_dst && !rmw0) {
                        if (a64_is_pair_load_op(ai.op) && (k == 0 || k == 1)) continue;
                        if (a64_is_lse_op(ai.op) && k == 1) continue;
                        if (!a64_is_pair_load_op(ai.op) && !a64_is_lse_op(ai.op) && k == 0) continue;
                    }
                    const int r = arm64_opnd_reg(o);
                    if (r >= 0 && r < 8 && ((m >> r) & 1)) {
                        const u8 sz = o.reg_class == A64R_W ? 4 : 8;
                        if (s->int_width[r] < sz) s->int_width[r] = sz;
                    }
                }
            }
            if (a64_is_call_op(ai.op) || a64_is_uncond_br_op(ai.op) || a64_is_cond_br_op(ai.op)) {
                u8 cw[8];
                a64_callee_widths(dc, d, cw);
                for (u32 r = 0; r < 8; ++r)
                    if (cw[r] && ((m >> r) & 1) && s->int_width[r] < cw[r]) s->int_width[r] = cw[r];
                u64 iu, id;
                a64_use_def(dc, c, d, &iu, &id, c->func);
                m &= ~id;
            } else {
                m &= ~d.def;
            }
        }
    }
    dc->arena.used = mark;
    return true;
}

u32 a64_tail_stack_args(Decompiler* dc, const Arm64DInsn& d, u32 self, FuncSummary* s, bool widths) {
    if (!a64_is_uncond_br_op(d.in.op) && !a64_is_cond_br_op(d.in.op)) return 0;
    u32 fn;
    const Import* imp;
    const u8 kind = arm64_callee_of(dc, &d, &fn, &imp);
    if ((kind != A64_CALLEE_FUNC || fn == self) && kind != A64_CALLEE_IMPORT) return 0;
    const DecompProto* p = decomp_proto_ref(dc, kind == A64_CALLEE_FUNC ? dc->an->funcs[fn].start : imp->iat);
    if (p && p->nargs != 0xFF) {
        if (p->variadic) return 0;
        const CallConvDesc* cc = abi_cc(dc->cc);
        u32 ni = 0, nf = 0, slots = 0;
        for (u32 i = 0; i < p->nargs && i < 16; ++i) {
            const bool fl = p->arg_kind[i] == ARGK_FLOAT;
            if (fl) { if (nf < cc->float_arg_count) { ++nf; continue; } }
            else    { if (ni < cc->int_arg_count) { ++ni; continue; } }
            const u32 sz = p->arg_size[i] ? p->arg_size[i] : 8;
            if (widths && slots < 16) {
                const u8 w = (u8)(sz < 8 ? sz : 8);
                if (s->stack_width[slots] < w) s->stack_width[slots] = w;
            }
            ++slots;
        }
        return slots;
    }
    if (kind != A64_CALLEE_FUNC) return 0;
    const FuncSummary* t = decomp_summary(dc, fn);
    if (!t || t->state != 2) return 0;
    if (widths)
        for (u32 i = 0; i < 16; ++i)
            if (s->stack_width[i] < t->stack_width[i]) s->stack_width[i] = t->stack_width[i];
    return t->stack_args;
}

u8 a64_call_ret_state(Decompiler* dc, const Arm64DInsn& d, bool want_float, u8* width_out) {
    *width_out = 0;
    u32 fn;
    const Import* imp;
    const u8 kind = arm64_callee_of(dc, &d, &fn, &imp);
    if (kind == A64_CALLEE_CHKSTK || kind == A64_CALLEE_COOKIE) return 0;
    if (kind != A64_CALLEE_FUNC && kind != A64_CALLEE_IMPORT) return 2;
    const DecompProto* p = decomp_proto_ref(dc, kind == A64_CALLEE_FUNC ? dc->an->funcs[fn].start : imp->iat);
    if (p && p->ret != RET_UNKNOWN) {
        const bool match = want_float ? (p->ret == RET_FLOAT) : (p->ret == RET_INT);
        if (match) *width_out = p->ret_size ? p->ret_size : 8;
        return match ? 3 : 2;
    }
    if (kind != A64_CALLEE_FUNC) return 2;
    const FuncSummary* t = decomp_summary(dc, fn);
    if (!t || t->state != 2) return 2;
    const u32 bit = want_float ? A64_V0 : A64_X0;
    if (!((t->written >> bit) & 1)) return 0;
    const bool match = want_float ? (t->ret == RET_FLOAT) : (t->ret == RET_INT);
    if (match) *width_out = t->ret_size ? t->ret_size : 8;
    return match ? 3 : 2;
}

}  // namespace

// ---- public API ----

const Import* arm64_import_at(const Analysis* a, Rva slot) {
    if (!a || slot == RVA_NONE) return nullptr;
    const Image* img = &a->prog->img;
    if (!img->import_count) return nullptr;
    bool maybe = img->iat_size == 0 || (slot >= img->iat_rva && slot - img->iat_rva < img->iat_size);
    if (!maybe) {
        const Symbol* s = program_symbol_at(a->prog, slot);
        if (s && s->kind == SYM_IMPORT) maybe = true;
    }
    if (!maybe) return nullptr;
    for (u32 i = 0; i < img->import_count; ++i)
        if (img->imports[i].iat == slot) return &img->imports[i];
    return nullptr;
}

u8 arm64_callee_of(Decompiler* dc, const Arm64DInsn* d, u32* func, const Import** imp) {
    *func = NONE;
    *imp = nullptr;
    if (!d || !d->ok) return A64_CALLEE_UNKNOWN;
    const Analysis* a = dc->an;
    const Image* img = &a->prog->img;
    if (d->callee == 0xFF) {
        Arm64DInsn* m = (Arm64DInsn*)d;
        m->callee = A64_CALLEE_UNKNOWN;
        m->cfunc = NONE;
        Rva target = d->target;
        if (target == RVA_NONE && d->in.target != ~0ull) target = image_rva(img, d->in.target);
        if (target != RVA_NONE) {
            if (const char* nm = a64_func_or_sym_name(a, target)) {
                if (a64_name_has(nm, "chkstk")) { m->callee = A64_CALLEE_CHKSTK; return m->callee; }
                if (a64_name_has(nm, "security_check_cookie")) { m->callee = A64_CALLEE_COOKIE; return m->callee; }
            }
            if (const Import* im = arm64_import_at(a, target)) {
                m->callee = A64_CALLEE_IMPORT;
                m->cfunc = (u32)(im - img->imports);
                *imp = im;
                return m->callee;
            }
            const u32 fi = an_func_at(a, target);
            if (fi != NONE) {
                m->callee = A64_CALLEE_FUNC;
                m->cfunc = fi;
                *func = fi;
                return m->callee;
            }
        }
        return m->callee;
    }
    switch (d->callee) {
        case A64_CALLEE_FUNC:
            *func = d->cfunc;
            return A64_CALLEE_FUNC;
        case A64_CALLEE_IMPORT:
            if (d->cfunc < img->import_count) *imp = &img->imports[d->cfunc];
            return A64_CALLEE_IMPORT;
        default:
            return d->callee;
    }
}

void arm64_track_step(Decompiler* dc, const Arm64Code* c, Arm64Track* t, const Arm64DInsn* d) {
    (void)c;
    if (!d || !d->ok) return;
    const Arm64Insn& ai = d->in;
    const Image* img = &dc->an->prog->img;
    const bool is64 = ai.size == 8;

    auto set_reg = [&](const Arm64Operand& dst, Arm64AbsVal nv) {
        if (dst.kind != A64O_REG) return;
        if (arm64_opnd_is_sp(dst)) {
            if (dst.reg_class == A64R_SP && nv.kind == A64V_SP) {
                t->sp_known = 1;
                t->sp_delta = nv.v;
            } else {
                t->sp_known = 0;
                t->sp_delta = 0;
            }
            return;
        }
        if ((dst.reg_class == A64R_X || dst.reg_class == A64R_W) && dst.reg < 31) {
            if (dst.reg_class == A64R_W) {
                if (nv.kind == A64V_CONST) nv.v = (i64)(u32)nv.v;
                else nv = { 0, A64V_UNK };
            }
            t->r[dst.reg] = nv;
        }
    };

    switch (ai.op) {
        case A64_ADRP: {
            if (ai.nops >= 2) {
                const u64 page = ai.target != ~0ull ? ai.target : (u64)ai.ops[1].imm;
                set_reg(ai.ops[0], { (i64)page, A64V_PAGE });
            }
            sync_mirrors(t);
            return;
        }
        case A64_ADR: {
            if (ai.nops >= 2) {
                const u64 va = ai.target != ~0ull ? ai.target : (u64)ai.ops[1].imm;
                set_reg(ai.ops[0], { (i64)va, A64V_CONST });
            }
            sync_mirrors(t);
            return;
        }
        case A64_MOVZ: {
            if (ai.nops >= 2 && ai.ops[1].kind == A64O_IMM) {
                const u32 sh = ai.ops[1].shift_amt & 63u;
                u64 v = (u64)(u16)ai.ops[1].imm << sh;
                if (!is64) v &= 0xFFFFFFFFull;
                set_reg(ai.ops[0], { (i64)v, A64V_CONST });
            }
            sync_mirrors(t);
            return;
        }
        case A64_MOVN: {
            if (ai.nops >= 2 && ai.ops[1].kind == A64O_IMM) {
                const u32 sh = ai.ops[1].shift_amt & 63u;
                u64 v = ~((u64)(u16)ai.ops[1].imm << sh);
                if (!is64) v &= 0xFFFFFFFFull;
                set_reg(ai.ops[0], { (i64)v, A64V_CONST });
            }
            sync_mirrors(t);
            return;
        }
        case A64_MOVK: {
            if (ai.nops >= 2 && ai.ops[0].kind == A64O_REG &&
                (ai.ops[0].reg_class == A64R_X || ai.ops[0].reg_class == A64R_W) && ai.ops[0].reg < 31 &&
                ai.ops[1].kind == A64O_IMM) {
                const u8 rd = ai.ops[0].reg;
                if (t->r[rd].kind == A64V_CONST) {
                    const u32 sh = ai.ops[1].shift_amt & 63u;
                    u64 v = ((u64)t->r[rd].v & ~(0xFFFFull << sh)) | ((u64)(u16)ai.ops[1].imm << sh);
                    if (!is64) v &= 0xFFFFFFFFull;
                    t->r[rd] = { (i64)v, A64V_CONST };
                } else {
                    t->r[rd] = { 0, A64V_UNK };
                }
            }
            sync_mirrors(t);
            return;
        }
        case A64_MOV: {
            if (ai.nops >= 2) {
                Arm64AbsVal src;
                eval_track_operand(t, ai.ops[1], is64, &src);
                set_reg(ai.ops[0], src);
            }
            sync_mirrors(t);
            return;
        }
        case A64_ADD: case A64_ADDS: case A64_SUB: case A64_SUBS: {
            if (ai.nops >= 3) {
                const bool is_sub = ai.op == A64_SUB || ai.op == A64_SUBS;
                Arm64AbsVal a, b;
                eval_track_operand(t, ai.ops[1], is64, &a);
                eval_track_operand(t, ai.ops[2], is64, &b);
                Arm64AbsVal nv = { 0, A64V_UNK };
                if (a64_zero_idiom(ai)) {
                    nv = { 0, A64V_CONST };
                } else if (a.kind == A64V_SP && b.kind == A64V_CONST && is64) {
                    nv = { is_sub ? a.v - b.v : a.v + b.v, A64V_SP };
                } else if (a.kind == A64V_PAGE && b.kind == A64V_CONST && is64) {
                    nv = { is_sub ? a.v - b.v : a.v + b.v, A64V_CONST };
                } else if (a.kind == A64V_CONST && b.kind == A64V_CONST) {
                    u64 r = is_sub ? (u64)a.v - (u64)b.v : (u64)a.v + (u64)b.v;
                    if (!is64) r &= 0xFFFFFFFFull;
                    nv = { (i64)r, A64V_CONST };
                } else if (!is_sub && is64 && d->target != RVA_NONE && ai.ops[2].kind == A64O_IMM) {
                    nv = { (i64)(img->base + d->target), A64V_CONST };
                }
                set_reg(ai.ops[0], nv);
            }
            sync_mirrors(t);
            return;
        }
        case A64_AND: case A64_ANDS: {
            if (ai.nops >= 3) {
                Arm64AbsVal a, b;
                eval_track_operand(t, ai.ops[1], is64, &a);
                eval_track_operand(t, ai.ops[2], is64, &b);
                Arm64AbsVal nv = { 0, A64V_UNK };
                if (a.kind == A64V_CONST && b.kind == A64V_CONST) {
                    u64 r = (u64)a.v & (u64)b.v;
                    if (!is64) r &= 0xFFFFFFFFull;
                    nv = { (i64)r, A64V_CONST };
                } else if (a.kind == A64V_SP && b.kind == A64V_CONST && is64 && arm64_opnd_is_sp(ai.ops[0])) {
                    // Stack realignment (e.g. `and sp, x9, #-16`): preserve SP tracking.
                    nv = { a.v & b.v, A64V_SP };
                }
                set_reg(ai.ops[0], nv);
            }
            sync_mirrors(t);
            return;
        }
        case A64_ORR: case A64_EOR: {
            if (ai.nops >= 3) {
                Arm64AbsVal nv = { 0, A64V_UNK };
                if (a64_zero_idiom(ai)) {
                    nv = { 0, A64V_CONST };
                } else {
                    Arm64AbsVal a, b;
                    eval_track_operand(t, ai.ops[1], is64, &a);
                    eval_track_operand(t, ai.ops[2], is64, &b);
                    if (a.kind == A64V_CONST && b.kind == A64V_CONST) {
                        u64 r = ai.op == A64_ORR ? ((u64)a.v | (u64)b.v) : ((u64)a.v ^ (u64)b.v);
                        if (!is64) r &= 0xFFFFFFFFull;
                        nv = { (i64)r, A64V_CONST };
                    }
                }
                set_reg(ai.ops[0], nv);
            }
            sync_mirrors(t);
            return;
        }
        case A64_BL: case A64_BLR: case A64_BLRAA: case A64_BLRAB: {
            u32 fn;
            const Import* imp;
            const u8 kind = arm64_callee_of(dc, d, &fn, &imp);
            if (kind == A64_CALLEE_CHKSTK) {
                // Windows ARM64 __chkstk only clobbers X16, X17, LR and preserves X15 & SP.
                t->r[A64_X16] = { 0, A64V_UNK };
                t->r[A64_X17] = { 0, A64V_UNK };
                t->r[A64_LR] = { 0, A64V_UNK };
                sync_mirrors(t);
                return;
            }
            if (kind == A64_CALLEE_COOKIE) return;
            const u64 vol = dc->f.cc ? dc->f.cc->volatile_mask : abi_cc(dc->cc)->volatile_mask;
            for (u32 k = 0; k < 31; ++k)
                if ((vol >> k) & 1) t->r[k] = { 0, A64V_UNK };
            sync_mirrors(t);
            return;
        }
        default:
            break;
    }

    // Handle pre/post-index base writeback and invalidate written GPRs.
    i32 wb_reg = -1;
    i64 wb_disp = 0;
    for (u32 k = 0; k < ai.nops && k < 5; ++k) {
        const Arm64Operand& m = ai.ops[k];
        if (m.kind == A64O_MEM && (m.addr_mode == A64M_PRE || m.addr_mode == A64M_POST)) {
            wb_reg = a64_mem_base_reg(m);
            wb_disp = m.imm;
            break;
        }
    }

    // Invalidate all non-writeback destination GPRs first.
    for (u32 m = (u32)(d->wr & 0x7FFFFFFFu); m; m &= m - 1) {
        const u32 g = (u32)__builtin_ctz(m);
        if ((i32)g == wb_reg && a64_is_store_op(ai.op)) continue;
        t->r[g] = { 0, A64V_UNK };
    }

    // Apply pre/post-index writeback.
    if (wb_reg == A64_SP) {
        if (t->sp_known) t->sp_delta += wb_disp;
    } else if (wb_reg >= 0 && wb_reg < 31) {
        if (t->r[wb_reg].kind == A64V_SP || t->r[wb_reg].kind == A64V_CONST)
            t->r[wb_reg].v += wb_disp;
    }
    sync_mirrors(t);
}

bool arm64_is_save_op(const Arm64Save* sv, Rva rva, i64 off, u8 reg) {
    if (!sv) return false;
    for (u32 k = 0; k < sv->nsaves; ++k)
        if (sv->saves[k].rva == rva && sv->saves[k].off == (i32)off && sv->saves[k].reg == reg) return true;
    return false;
}

bool arm64_is_restore_op(const Arm64Save* sv, Rva rva, i64 off, u8 reg) {
    if (!sv) return false;
    for (u32 k = 0; k < sv->nrestores; ++k)
        if (sv->restores[k].rva == rva && sv->restores[k].off == (i32)off && sv->restores[k].reg == reg) return true;
    return false;
}

bool arm64_code_load(Decompiler* dc, u32 func, Arm64Code* c) {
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
    c->blk_insn = arena_push_array<u32>(&dc->arena, (u64)c->nblocks + 1);
    c->insns = arena_push_array<Arm64DInsn>(&dc->arena, total ? (u64)total : 1ull);
    c->entry = arena_push_array<Arm64Track>(&dc->arena, c->nblocks);
    if (!c->blk_insn || !c->insns || !c->entry) return false;

    u32 idx = 0;
    for (u32 b = 0; b < c->nblocks; ++b) {
        c->blk_insn[b] = idx;
        const Block& blk = a->blocks[c->first_block + b];
        for (u32 i = 0; i < blk.insn_count; ++i) {
            const Insn& ain = a->insns[blk.first_insn + i];
            Arm64DInsn& d = c->insns[idx++];
            memset(&d, 0, sizeof(d));
            d.rva = ain.rva;
            d.target = ain.target;
            d.flow = ain.flow;
            d.callee = 0xFF;
            d.cfunc = NONE;
            if (ain.rva < img->mem_size && img->mem_size - ain.rva >= 4) {
                d.ok = arm64_decode_full(img->mem + ain.rva, 4, img->base + ain.rva, &d.in) != 0 ? 1 : 0;
            }
            a64_classify_regs(&d);
        }
    }
    c->blk_insn[c->nblocks] = idx;
    c->count = idx;

    // 1. Lazy NZCV flag liveness (backward fixpoint).
    const u64 mark_fl = dc->arena.used;
    u8* fl_in = arena_push_array<u8>(&dc->arena, c->nblocks);
    if (fl_in) {
        memset(fl_in, 0, c->nblocks);
        for (u32 iter = 0; iter < 64; ++iter) {
            bool changed = false;
            for (u32 b = c->nblocks; b-- > 0;) {
                const Block& blk = a->blocks[c->first_block + b];
                u8 live = 0;
                for (u32 e = 0; e < blk.edge_count; ++e) {
                    const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                    if (to < c->nblocks) live |= fl_in[to];
                }
                for (u32 i = c->blk_insn[b + 1]; i-- > c->blk_insn[b];) {
                    Arm64DInsn& d = c->insns[i];
                    d.fl_live_after = live;
                    live = (u8)((live & ~d.fl_write) | d.fl_read);
                }
                if (live != fl_in[b]) { fl_in[b] = live; changed = true; }
            }
            if (!changed) break;
        }
    }
    dc->arena.used = mark_fl;

    // 2. Abstract SP / FP / ADRP / constant tracking (forward worklist).
    const u32 eb = fn.entry_block - c->first_block;
    const u32 entry = eb < c->nblocks ? eb : 0;
    const u64 mark_wl = dc->arena.used;
    u32* wl = arena_push_array_raw<u32>(&dc->arena, c->nblocks);
    u8* in_wl = arena_push_array<u8>(&dc->arena, c->nblocks);
    if (wl && in_wl) {
        memset(c->entry, 0, c->nblocks * sizeof(Arm64Track));
        c->entry[entry].valid = 1;
        c->entry[entry].sp_known = 1;
        c->entry[entry].sp_delta = 0;
        u32 qh = 0, qt = 0, qcnt = 0;
        wl[qt] = entry;
        qt = (qt + 1) % c->nblocks;
        ++qcnt;
        in_wl[entry] = 1;
        u32 steps = 0;
        const u32 max_steps = c->nblocks * 16 + 64;
        while (qcnt && steps++ < max_steps) {
            const u32 b = wl[qh];
            qh = (qh + 1) % c->nblocks;
            --qcnt;
            in_wl[b] = 0;
            Arm64Track t = c->entry[b];
            for (u32 i = c->blk_insn[b]; i < c->blk_insn[b + 1]; ++i)
                arm64_track_step(dc, c, &t, &c->insns[i]);
            const Block& blk = a->blocks[c->first_block + b];
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                if (to >= c->nblocks) continue;
                if (track_join(&c->entry[to], t, &c->conflicts) && !in_wl[to] && qcnt < c->nblocks) {
                    wl[qt] = to;
                    qt = (qt + 1) % c->nblocks;
                    ++qcnt;
                    in_wl[to] = 1;
                }
            }
        }
        // Check stack balance at return instructions.
        for (u32 b = 0; b < c->nblocks; ++b) {
            if (!c->entry[b].valid) continue;
            Arm64Track t = c->entry[b];
            for (u32 i = c->blk_insn[b]; i < c->blk_insn[b + 1]; ++i) {
                const Arm64DInsn& d = c->insns[i];
                if (d.ok && a64_is_ret_op(d.in.op) && t.sp_known && t.sp_delta != 0) ++c->bad_rets;
                arm64_track_step(dc, c, &t, &d);
            }
        }
    }
    dc->arena.used = mark_wl;

    // 3. Detect callee-saved register spills and epilogue restores.
    find_saves(dc, c);
    return true;
}

void arm64_summarize(Decompiler* d, u32 func, FuncSummary* out) {
    if (!d || !out || func >= d->an->func_count) return;
    const u8 saved_state = out->state;
    memset(out, 0, sizeof(*out));
    out->state = saved_state;
    out->noreturn = (d->an->funcs[func].flags & FN_NORETURN) ? 1 : 0;

    const u64 mark = d->arena.used;
    Arm64Code c;
    if (!arm64_code_load(d, func, &c) || !c.nblocks) {
        out->written = ~0ull;
        d->arena.used = mark;
        return;
    }

    const Analysis* a = d->an;
    const CallConvDesc* cc = abi_cc(d->cc);
    const u32 n = c.nblocks;
    const u32 eb = a->funcs[func].entry_block - c.first_block;
    const u32 entry = eb < n ? eb : 0;

    u64* live = arena_push_array<u64>(&d->arena, n);
    u64* use = arena_push_array<u64>(&d->arena, n);
    u64* def = arena_push_array<u64>(&d->arena, n);
    u8* x0_out = arena_push_array<u8>(&d->arena, n);
    u8* x0_w = arena_push_array<u8>(&d->arena, n);
    u8* v0_out = arena_push_array<u8>(&d->arena, n);
    u8* v0_w = arena_push_array<u8>(&d->arena, n);
    u8* has_ret = arena_push_array<u8>(&d->arena, n);
    if (!live || !use || !def || !x0_out || !x0_w || !v0_out || !v0_w || !has_ret) {
        out->written = ~0ull;
        d->arena.used = mark;
        return;
    }

    u32 stack_args = 0;
    u64 written = 0;

    // Variadic (AAPCS64 / Win64 ARM64 / Darwin ARM64) detection state.
    u8 gp_spilled = 0;
    i64 gp_spill_off[8] = {};
    u8 fp_spilled = 0;
    u8 named_read = 0;
    u64 entry_wr = 0;
    bool va_stack_addr = false;

    for (u32 b = 0; b < n; ++b) {
        const Block& ab = a->blocks[c.first_block + b];
        if (ab.flags & BLK_INDIRECT) written = ~0ull;
        u64 bu = 0, bd = 0;
        u8 x0s = 0, x0sz = 0, v0s = 0, v0sz = 0;
        Arm64Track t = c.entry[b];
        const u32 end = c.blk_insn[b + 1];

        for (u32 i = c.blk_insn[b]; i < end; ++i) {
            const Arm64DInsn& d_in = c.insns[i];
            if (!d_in.ok) {
                written = ~0ull;
                continue;
            }
            const Arm64Insn& ai = d_in.in;
            u64 iu, id;
            a64_use_def(d, &c, d_in, &iu, &id, func);

            // Detect entry-block spills of X0..X7 / V0..V7 to negative stack slots (AAPCS64 __va_list).
            bool va_spill_insn = false;
            if (b == entry && t.valid && a64_is_store_op(ai.op)) {
                const u32 mi = a64_is_pair_store_op(ai.op) ? 2u : 1u;
                i64 so = 0;
                if (mi < ai.nops && stack_off_of_mem(&t, ai.ops[mi], &so) && so < 0) {
                    auto check_va_reg = [&](const Arm64Operand& ro, i64 off, u8 esz) {
                        const int r = arm64_opnd_reg(ro);
                        if (r >= 0 && r < 8 && esz == 8 && !((entry_wr >> r) & 1)) {
                            gp_spilled |= (u8)(1u << r);
                            gp_spill_off[r] = off;
                            va_spill_insn = true;
                        } else if (r >= A64_V0 && r < A64_V0 + 8 && esz >= 8 && !((entry_wr >> r) & 1)) {
                            fp_spilled |= (u8)(1u << (r - A64_V0));
                            va_spill_insn = true;
                        }
                    };
                    if (a64_is_pair_store_op(ai.op)) {
                        const u8 esz = ai.mem_size ? (u8)(ai.mem_size / 2) : 8;
                        check_va_reg(ai.ops[0], so, esz);
                        check_va_reg(ai.ops[1], so + esz, esz);
                    } else {
                        check_va_reg(ai.ops[0], so, ai.mem_size ? ai.mem_size : 8);
                    }
                }
            }
            if (b == entry && !va_spill_insn) {
                for (u32 k = 0; k < 8; ++k)
                    if (((iu >> k) & 1) && !((entry_wr >> k) & 1)) named_read |= (u8)(1u << k);
            }
            if (b == entry) entry_wr |= id;

            // Detect stack-argument address taking (`add Xd, sp/x29, #imm` yielding >= 0): Darwin/AAPCS64 va_start.
            if (t.valid && (ai.op == A64_ADD || ai.op == A64_SUB) && ai.nops >= 3 &&
                ai.ops[0].kind == A64O_REG && ai.ops[0].reg_class == A64R_X && ai.ops[0].reg < 31 &&
                ai.ops[2].kind == A64O_IMM) {
                Arm64AbsVal base_v;
                if (eval_track_operand(&t, ai.ops[1], true, &base_v) && base_v.kind == A64V_SP) {
                    const i64 addr_off = ai.op == A64_ADD ? base_v.v + ai.ops[2].imm : base_v.v - ai.ops[2].imm;
                    if (addr_off >= 0 && addr_off < 0x400) {
                        va_stack_addr = true;
                        const u32 sl = (u32)(addr_off / 8);
                        if (sl < 16) out->stack_width[sl] = 8;
                    }
                }
            }

            bu |= iu & ~bd;
            bd |= id;

            // Track written registers (excluding SP and verified prologue/epilogue callee-save traffic).
            if (a64_is_call_op(ai.op)) {
                u32 cfn;
                const Import* cimp;
                const u8 ck = arm64_callee_of(d, &d_in, &cfn, &cimp);
                written |= a64_callee_writes(d, ck, cfn);
            } else if (a64_is_uncond_br_op(ai.op) || a64_is_cond_br_op(ai.op)) {
                u32 cfn;
                const Import* cimp;
                const u8 ck = arm64_callee_of(d, &d_in, &cfn, &cimp);
                if ((ck == A64_CALLEE_FUNC && cfn != func) || ck == A64_CALLEE_IMPORT)
                    written |= a64_callee_writes(d, ck, cfn);
                else if (a64_is_uncond_br_op(ai.op) && ai.op != A64_B && !(ab.flags & BLK_SWITCH))
                    written |= cc->volatile_mask;
            } else {
                u64 w = d_in.wr & ~(1ull << A64_SP);
                // Ignore epilogue restores of callee-saved regs.
                for (u32 k = 0; k < c.saves.nrestores; ++k)
                    if (c.saves.restores[k].rva == d_in.rva) w &= ~(1ull << c.saves.restores[k].reg);
                written |= w;
            }

            // Track X0 / V0 return value state & width.
            if (a64_is_call_op(ai.op)) {
                u8 cw = 0;
                if (const u8 rx = a64_call_ret_state(d, d_in, false, &cw)) { x0s = rx; x0sz = cw; }
                u8 fw = 0;
                if (const u8 rv = a64_call_ret_state(d, d_in, true, &fw)) { v0s = rv; v0sz = fw; }
            } else if (a64_is_uncond_br_op(ai.op)) {
                u32 cfn;
                const Import* cimp;
                const u8 ck = arm64_callee_of(d, &d_in, &cfn, &cimp);
                if ((ck == A64_CALLEE_FUNC && cfn != func) || ck == A64_CALLEE_IMPORT) {
                    u8 cw = 0, fw = 0;
                    const u8 rx = a64_call_ret_state(d, d_in, false, &cw);
                    const u8 rv = a64_call_ret_state(d, d_in, true, &fw);
                    if (rx == 3) { x0s = 1; x0sz = cw; has_ret[b] = 1; }
                    if (rv == 3) { v0s = 1; v0sz = fw; has_ret[b] = 1; }
                }
            } else {
                // If X0 held a call's return value and is consumed here without being rewritten, it was scratch.
                if (x0s == 3 && ((d_in.use >> A64_X0) & 1) && !((d_in.wr >> A64_X0) & 1)) x0s = 2;
                if (v0s == 3 && ((d_in.use >> A64_V0) & 1) && !((d_in.wr >> A64_V0) & 1)) v0s = 2;
                if ((d_in.wr >> A64_X0) & 1) {
                    x0s = 1;
                    // Check written width (W0 -> 4, X0 -> 8).
                    u8 w = 8;
                    for (u32 k = 0; k < ai.nops && k < 2; ++k) {
                        if (ai.ops[k].kind == A64O_REG && ai.ops[k].reg == 0) {
                            if (ai.ops[k].reg_class == A64R_W) w = 4;
                            else if (ai.ops[k].reg_class == A64R_X) w = 8;
                        }
                    }
                    x0sz = w;
                }
                if ((d_in.wr >> A64_V0) & 1) {
                    v0s = 1;
                    u8 w = 8;
                    for (u32 k = 0; k < ai.nops && k < 2; ++k) {
                        if (ai.ops[k].kind == A64O_REG && arm64_is_fp_class(ai.ops[k].reg_class) && ai.ops[k].reg == 0) {
                            w = arm64_reg_width(ai.ops[k].reg_class);
                            if (w < 4) w = 4;
                        }
                    }
                    v0sz = w;
                }
            }
            if (a64_is_ret_op(ai.op)) has_ret[b] = 1;

            // Tail-call stack argument forwarding.
            if (t.valid && t.sp_known && t.sp_delta >= 0 && t.sp_delta < 0x400) {
                const u32 ts = a64_tail_stack_args(d, d_in, func, out, t.sp_delta == 0);
                const u32 k2 = ts ? (u32)((t.sp_delta + (i64)ts * 8 + 7) / 8) : 0;
                if (k2 > stack_args) stack_args = k2;
            }

            // Stack argument reads ([sp + off] / [x29 + off] with off >= 0).
            if (t.valid && (ai.mem_access == MEM_READ || ai.mem_access == MEM_WRITE)) {
                for (u32 k = 0; k < ai.nops && k < 5; ++k) {
                    if (ai.ops[k].kind != A64O_MEM) continue;
                    i64 so = 0;
                    if (!stack_off_of_mem(&t, ai.ops[k], &so)) continue;
                    if (so >= 0 && so < 0x400) {
                        const u32 w = ai.mem_size ? (u32)ai.mem_size : 8u;
                        const u32 k2 = (u32)((so + (i64)w + 7) / 8);
                        if (k2 > stack_args) stack_args = k2;
                        for (u32 sl = (u32)(so / 8); sl < k2 && sl < 16; ++sl) {
                            const u8 sw = (u8)((i64)sl * 8 == so && w < 8 ? w : 8);
                            if (out->stack_width[sl] < sw) out->stack_width[sl] = sw;
                        }
                    }
                }
            }

            arm64_track_step(d, &c, &t, &d_in);
        }
        use[b] = bu;
        def[b] = bd;
        x0_out[b] = x0s;
        x0_w[b] = x0sz;
        v0_out[b] = v0s;
        v0_w[b] = v0sz;
    }

    // Finalize variadic / va_fixed detection.
    {
        bool is_va = false;
        u8 va_fixed = 0;
        for (u32 k = 0; k < 7; ++k) {
            const u8 smask = (u8)(0xFFu & ~((1u << k) - 1u));
            if ((gp_spilled & smask) != smask) continue;
            if (named_read & smask) continue;
            bool contig = true;
            for (u32 j = k + 1; j < 8 && contig; ++j)
                if (gp_spill_off[j] != gp_spill_off[k] + (i64)(j - k) * 8) contig = false;
            if (contig && (k >= 1 || fp_spilled == 0xFF || va_stack_addr)) {
                is_va = true;
                va_fixed = (u8)k;
                break;
            }
        }
        if (!is_va && va_stack_addr) {
            is_va = true;
            va_fixed = 0;
        }
        if (is_va) {
            out->variadic = 1;
            out->va_fixed = va_fixed;
        }
    }

    // Backward liveness for entry live-in registers.
    for (u32 b = 0; b < n; ++b) live[b] = use[b];
    for (u32 iter = 0; iter < 64; ++iter) {
        bool changed = false;
        for (u32 b = n; b-- > 0;) {
            const Block& blk = a->blocks[c.first_block + b];
            u64 lout = 0;
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - c.first_block;
                if (to < n) lout |= live[to];
            }
            const u64 lin = use[b] | (lout & ~def[b]);
            if (lin != live[b]) { live[b] = lin; changed = true; }
        }
        if (!changed) break;
    }

    const u64 entry_live = live[entry];
    out->int_mask = 0;
    out->int_args = 0;
    for (u32 i = 0; i < 8; ++i) {
        if ((entry_live >> i) & 1) {
            out->int_args = (u8)(i + 1);
            out->int_mask |= (u8)(1u << i);
        }
    }
    out->float_mask = 0;
    for (u32 i = 0; i < 8; ++i) {
        if ((entry_live >> (A64_V0 + i)) & 1) out->float_mask |= (u8)(1u << i);
    }

    // Argument widths (X0..X7) & pointer extents.
    a64_arg_widths(d, &c, def, entry, out);
    for (u32 k = 0; k < 8; ++k)
        if (!((out->int_mask >> k) & 1)) out->int_width[k] = 0;
    a64_arg_extents(d, &c, entry, out);

    out->stack_args = (u8)(stack_args > 32 ? 32 : stack_args);
    out->ret_pop = 0;

    // Exclude verified callee-saved registers that were saved & restored from `written`.
    for (u32 s = 0; s < c.saves.nslots; ++s) {
        const u8 reg = c.saves.slots[s].reg;
        bool restored = false;
        for (u32 r = 0; r < c.saves.nrestores; ++r)
            if (c.saves.restores[r].reg == reg) { restored = true; break; }
        if (restored && reg < 63) written &= ~(1ull << reg);
    }
    out->written = written;

    // Propagate X0 / V0 return value availability across blocks to return sites.
    u8* xin = arena_push_array<u8>(&d->arena, n);
    u8* xwin = arena_push_array<u8>(&d->arena, n);
    u8* vin = arena_push_array<u8>(&d->arena, n);
    u8* vwin = arena_push_array<u8>(&d->arena, n);
    bool ret_int = false, ret_flt = false;
    u8 max_x0_w = 0, max_v0_w = 0;
    if (xin && xwin && vin && vwin) {
        memset(xin, 0, n); memset(xwin, 0, n);
        memset(vin, 0, n); memset(vwin, 0, n);
        xin[entry] = 2;
        vin[entry] = 2;
        for (u32 iter = 0; iter < 64; ++iter) {
            bool changed = false;
            for (u32 b = 0; b < n; ++b) {
                const u8 xo = x0_out[b] ? x0_out[b] : xin[b];
                const u8 xw = x0_out[b] ? x0_w[b] : xwin[b];
                const u8 vo = v0_out[b] ? v0_out[b] : vin[b];
                const u8 vw = v0_out[b] ? v0_w[b] : vwin[b];
                const Block& blk = a->blocks[c.first_block + b];
                for (u32 e = 0; e < blk.edge_count; ++e) {
                    const u32 to = a->edges[blk.first_edge + e].to - c.first_block;
                    if (to >= n) continue;
                    if ((xin[to] | xo) != xin[to]) { xin[to] |= xo; changed = true; }
                    if (xw > xwin[to]) { xwin[to] = xw; changed = true; }
                    if ((vin[to] | vo) != vin[to]) { vin[to] |= vo; changed = true; }
                    if (vw > vwin[to]) { vwin[to] = vw; changed = true; }
                }
            }
            if (!changed) break;
        }
        for (u32 b = 0; b < n; ++b) {
            if (!has_ret[b]) continue;
            const u8 xo = x0_out[b] ? x0_out[b] : xin[b];
            const u8 xw = x0_out[b] ? x0_w[b] : xwin[b];
            const u8 vo = v0_out[b] ? v0_out[b] : vin[b];
            const u8 vw = v0_out[b] ? v0_w[b] : vwin[b];
            if (xo & 1) {
                ret_int = true;
                if (xw > max_x0_w) max_x0_w = xw;
            }
            if (vo & 1) {
                ret_flt = true;
                if (vw > max_v0_w) max_v0_w = vw;
            }
        }
    }
    if (ret_int) {
        out->ret = RET_INT;
        out->ret_size = max_x0_w ? max_x0_w : 8;
    } else if (ret_flt) {
        out->ret = RET_FLOAT;
        out->ret_size = max_v0_w ? max_v0_w : 8;
    } else {
        out->ret = RET_VOID;
        out->ret_size = 0;
    }

    d->arena.used = mark;
}
