// PIR tables: construction helpers and per-kind properties.
#include "ir/pir.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

void pir_reset(PirFunc* f) {
    f->blocks.count = f->succs.count = f->preds.count = f->order.count = f->rpo.count = 0;
    f->ops.count = f->vals.count = f->locs.count = f->ext.count = f->names.count = 0;
    f->indirect.count = f->ind_targets.count = 0;
    f->esc_ranges.count = f->end_addrs.count = f->pending.count = f->call_masks.count = f->blk_wmask.count = 0;
    f->ret_kind = 0;
    f->ret_size = 0;
    f->vm = nullptr;
    for (u32 i = 0; i < PR_COUNT; ++i) f->reg_loc[i] = NONE;
    f->flags_loc = f->mem_loc = NONE;
    f->entry = 0;
    f->ssa = false;
    f->warnings = 0;
    f->warn[0] = 0;
    pir_opt_reset(f);
}

void pir_free(PirFunc* f) {
    vec_free(&f->blocks); vec_free(&f->succs); vec_free(&f->preds); vec_free(&f->order); vec_free(&f->rpo);
    vec_free(&f->ops); vec_free(&f->vals); vec_free(&f->locs); vec_free(&f->ext); vec_free(&f->names);
    vec_free(&f->indirect); vec_free(&f->ind_targets); vec_free(&f->escapes);
    vec_free(&f->esc_ranges); vec_free(&f->end_addrs); vec_free(&f->pending); vec_free(&f->call_masks); vec_free(&f->blk_wmask);
    PirOptState& o = f->opt;
    vec_free(&o.snap); vec_free(&o.snap_ext); vec_free(&o.mark); vec_free(&o.uhead); vec_free(&o.unode); vec_free(&o.seq);
    vec_free(&o.seq_blk); vec_free(&o.seq_key); vec_free(&o.pos); vec_free(&o.ckey); vec_free(&o.logep);
    vec_free(&o.clog); vec_free(&o.kset);
    vec_free(&o.rcop); vec_free(&o.rcval); vec_free(&o.susp); vec_free(&o.copies); vec_free(&o.in_copies);
    vec_free(&o.dvis); vec_free(&o.dstack); vec_free(&o.dmet); vec_free(&o.note_srcs); vec_free(&o.tmp); vec_free(&o.flag);
}

u32 pir_new_val(PirFunc* f, u8 kind, u8 size, u32 loc) {
    PirVal* v = vec_push(&f->vals);
    if (!v) return NONE;
    v->kind = kind;
    v->size = size;
    v->loc = loc;
    v->def = NONE;
    v->var = NONE;
    return f->vals.count - 1;
}

u32 pir_const(PirFunc* f, u64 c, u8 size) {
    const u32 v = pir_new_val(f, V_CONST, size, NONE);
    if (v != NONE) f->vals.data[v].c = c & pir_mask(size);
    return v;
}

u32 pir_stack_const(PirFunc* f, i64 off, u8 size) {
    const u32 v = pir_new_val(f, V_CONST, size, NONE);
    if (v != NONE) {
        f->vals.data[v].c = (u64)off;
        f->vals.data[v].vf = VF_STACK;
    }
    return v;
}

u32 pir_loc(PirFunc* f, u8 space, u16 reg, u32 size, i32 off) {
    PirLoc* l = vec_push(&f->locs);
    if (!l) return NONE;
    const u32 id = f->locs.count - 1;
    l->space = space;
    l->reg = reg;
    l->size = size;
    l->off = off;
    l->val = pir_new_val(f, V_LOC, (u8)(size > 255 ? 255 : size), id);
    return id;
}

static u32 reg_size(const PirFunc* f, u16 reg) {
    if (reg < 16) return f->ptr;
    if (reg < PR_ST0) return 64;
    if (reg < PR_MM0) return 8;
    if (reg < PR_K0) return 8;
    if (reg < PR_SEG) return 8;
    return 2;
}

u32 pir_reg_loc(PirFunc* f, u16 reg) {
    if (reg >= PR_COUNT) return NONE;
    if (f->reg_loc[reg] == NONE) f->reg_loc[reg] = pir_loc(f, LS_REG, reg, reg_size(f, reg), 0);
    return f->reg_loc[reg];
}

u32 pir_name(PirFunc* f, const char* name) {
    for (u32 i = 0; i < f->names.count; ++i)
        if (f->names.data[i] == name || !strcmp(f->names.data[i], name)) return i;
    vec_push(&f->names, name);
    return f->names.count - 1;
}

u32 pir_op(PirFunc* f, u16 kind, u8 size, u32 dst, const u32* srcs, u32 nsrc) {
    PirOp* op = vec_push(&f->ops);
    if (!op) return NONE;
    const u32 id = f->ops.count - 1;
    op->kind = kind;
    op->size = size;
    op->dst = dst;
    op->src[0] = op->src[1] = op->src[2] = NONE;
    op->block = NONE;
    op->addr = RVA_NONE;
    pir_set_srcs(f, id, srcs, nsrc);
    return id;
}

void pir_set_srcs(PirFunc* f, u32 id, const u32* srcs, u32 nsrc) {
    PirOp* op = &f->ops.data[id];
    if (nsrc > 255) nsrc = 255;
    op->nsrc = (u8)nsrc;
    if (nsrc <= 3) {
        u32 tmp[3] = { NONE, NONE, NONE };
        for (u32 i = 0; i < nsrc; ++i) tmp[i] = srcs[i];
        op->src[0] = tmp[0]; op->src[1] = tmp[1]; op->src[2] = tmp[2];
        return;
    }
    const u32 first = f->ext.count;
    const bool inside = f->ext.data && srcs >= f->ext.data && srcs < f->ext.data + f->ext.cap;
    const size_t at = inside ? (size_t)(srcs - f->ext.data) : 0;
    if (!vec_reserve(&f->ext, first + nsrc)) { op->nsrc = 0; return; }
    if (inside) srcs = f->ext.data + at;                         // srcs may point into ext itself
    memmove(f->ext.data + first, srcs, nsrc * sizeof(u32));
    f->ext.count += nsrc;
    op->src[0] = first;
}

const u32* pir_srcs(const PirFunc* f, const PirOp* op) { return op->nsrc <= 3 ? op->src : f->ext.data + op->src[0]; }
u32* pir_srcs_mut(PirFunc* f, PirOp* op) { return op->nsrc <= 3 ? op->src : f->ext.data + op->src[0]; }

void pir_warn(PirFunc* f, const char* fmt, ...) {
    ++f->warnings;
    const u32 n = (u32)strlen(f->warn);
    if (n + 8 >= sizeof(f->warn)) return;
    va_list ap;
    va_start(ap, fmt);
    if (n) { f->warn[n] = ';'; f->warn[n + 1] = ' '; f->warn[n + 2] = 0; }
    vsnprintf(f->warn + strlen(f->warn), sizeof(f->warn) - strlen(f->warn), fmt, ap);
    va_end(ap);
}

static const char* const s_kind_names[P_KIND_COUNT] = {
    "nop", "copy", "load", "store", "add", "sub", "mul", "udiv", "sdiv", "urem", "srem",
    "and", "or", "xor", "shl", "shr", "sar", "rol", "ror", "neg", "not", "zext", "sext", "trunc", "insert",
    "concat", "eq", "ne", "ult", "ule", "ugt", "uge", "slt", "sle", "sgt", "sge", "lnot", "land", "lor", "select",
    "fadd", "fsub", "fmul", "fdiv", "fneg", "fabs", "fsqrt", "fmin", "fmax", "feq", "fne", "flt", "fle", "funord",
    "i2f", "f2i", "f2ir", "f2f", "flags", "cond", "stackaddr", "phi", "call", "callout", "undef", "intrin",
    "branch", "cbranch", "switch", "jmpind", "ret",
    "mcall", "new", "fload", "fstore", "aload", "astore", "alen", "cast", "instof", "box", "unbox", "throw", "monitor",
};

const char* pir_kind_name(u16 kind) { return kind < P_KIND_COUNT ? s_kind_names[kind] : "?"; }

bool pir_is_compare(u16 k) {
    return (k >= P_EQ && k <= P_SGE) || (k >= P_FEQ && k <= P_FUNORD);
}

bool pir_is_float_op(u16 k) {
    return (k >= P_FADD && k <= P_FMAX) || k == P_I2F || k == P_F2F;
}

bool pir_is_terminator(u16 k) { return k >= P_BRANCH && k <= P_RET; }

bool pir_has_side_effects(const PirOp* op) {
    switch (op->kind) {
        case P_STORE: case P_CALL: case P_BRANCH: case P_CBRANCH: case P_SWITCH: case P_JMPIND: case P_RET:
        case P_MCALL: case P_NEW: case P_FSTORE: case P_ASTORE: case P_THROW: case P_MONITOR:
            return true;
        case P_INTRIN: return (op->flags & OPF_SIDE) != 0;
        case P_SDIV: case P_UDIV: case P_SREM: case P_UREM: return (op->flags & OPF_SIDE) != 0;    // bytecode: may throw
        default: return false;
    }
}

const char* pir_cond_name(u8 cc) {
    static const char* const n[16] = { "o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g" };
    return n[cc & 15];
}

u8 pir_cond_negate(u8 cc) { return cc ^ 1; }

const char* pir_flag_name(u8 kind) {
    static const char* const n[] = { "sub", "add", "logic", "inc", "dec", "neg", "fcmp", "cf", "result", "umul", "smul",
                                     "adc", "sbb", "zero", "cmpstr", "unknown" };
    static_assert(ARRAY_COUNT(n) == FK_UNKNOWN + 1, "one name per FlagKind");
    return kind < ARRAY_COUNT(n) ? n[kind] : "x";
}
