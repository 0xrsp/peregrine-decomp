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
    vec_free(&f->indirect); vec_free(&f->ind_targets); vec_free(&f->escapes); vec_free(&f->esc_objs);
    vec_free(&f->esc_ranges); vec_free(&f->end_addrs); vec_free(&f->pending); vec_free(&f->call_masks); vec_free(&f->blk_wmask);
    PirOptState& o = f->opt;
    vec_free(&o.snap); vec_free(&o.snap_ext); vec_free(&o.meta); vec_free(&o.unode); vec_free(&o.seq);
    vec_free(&o.seq_blk); vec_free(&o.seq_key); vec_free(&o.ckey);
    vec_free(&o.clog); vec_free(&o.kset);
    vec_free(&o.dce); vec_free(&o.rcval); vec_free(&o.susp); vec_free(&o.copies); vec_free(&o.in_copies);
    vec_free(&o.dstack); vec_free(&o.dmet); vec_free(&o.note_srcs); vec_free(&o.tmp); vec_free(&o.flag);
}

u32 pir_new_val(PirFunc* f, u8 kind, u8 size, u32 loc) {
    PirVal* v = vec_push(&f->vals);
    if (!v) return NONE;
    v->kind = kind;
    v->vf = 0;
    v->size = size;
    if (kind == V_CONST) {
        v->c = 0;
        v->var = NONE;
    } else {
        v->loc = loc;
        v->def = NONE;
        v->uses = 0;
    }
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
    if (f->arch == ARCH_ARM64) {
        if (reg <= 30 || reg == A64_SP) return 8;
        if (reg >= A64_V0 && reg < A64_V0 + 32) return 16;
        return 8;
    }
    if (f->arch == ARCH_ARM32) {
        if (reg < 16) return 4;
        if (reg >= A32_D0 && reg < A32_D0 + 32) return 8;
        return 4;
    }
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
    op->block = NONE;
    op->addr = RVA_NONE;
    if (nsrc <= 3) {
        op->nsrc = (u8)nsrc;
        op->src[0] = nsrc > 0 ? srcs[0] : NONE;
        op->src[1] = nsrc > 1 ? srcs[1] : NONE;
        op->src[2] = nsrc > 2 ? srcs[2] : NONE;
        return id;
    }
    op->src[0] = op->src[1] = op->src[2] = NONE;
    pir_set_srcs(f, id, srcs, nsrc);
    return id;
}

void pir_set_srcs(PirFunc* f, u32 id, const u32* srcs, u32 nsrc) {
    PirOp* op = &f->ops.data[id];
    if (nsrc > 255) nsrc = 255;
    op->nsrc = (u8)nsrc;
    if (nsrc <= 3) {
        const u32 s0 = nsrc > 0 ? srcs[0] : NONE;
        const u32 s1 = nsrc > 1 ? srcs[1] : NONE;
        const u32 s2 = nsrc > 2 ? srcs[2] : NONE;
        op->src[0] = s0; op->src[1] = s1; op->src[2] = s2;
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

static constexpr u8 make_kind_flags(u16 k) {
    u8 f = 0;
    if (k == P_STORE || k == P_CALL || k == P_BRANCH || k == P_CBRANCH || k == P_SWITCH || k == P_JMPIND || k == P_RET ||
        k == P_MCALL || k == P_NEW || k == P_FSTORE || k == P_ASTORE || k == P_THROW || k == P_MONITOR)
        f |= PKF_SIDE | PKF_NO_CSE;
    if (k == P_INTRIN || k == P_SDIV || k == P_UDIV || k == P_SREM || k == P_UREM)
        f |= PKF_SIDE_FLAG;
    if (k == P_UNDEF || k == P_PHI || k == P_NOP || k == P_BOX)
        f |= PKF_NO_CSE;
    if (k == P_LOAD || k == P_COND || k == P_TRUNC || k == P_EQ || k == P_NE)
        f |= PKF_ALWAYS;
    return f;
}

template <u16... Is>
struct KindFlagTable {
    u8 v[sizeof...(Is)];
};
static constexpr auto make_kind_table() {
    struct Tbl { u8 v[P_KIND_COUNT]; } t = {};
    for (u16 i = 0; i < P_KIND_COUNT; ++i) t.v[i] = make_kind_flags(i);
    return t;
}
static constexpr auto s_kind_flags_tbl = make_kind_table();
const u8 g_pir_kind_flags[P_KIND_COUNT] = {
    s_kind_flags_tbl.v[0],  s_kind_flags_tbl.v[1],  s_kind_flags_tbl.v[2],  s_kind_flags_tbl.v[3],
    s_kind_flags_tbl.v[4],  s_kind_flags_tbl.v[5],  s_kind_flags_tbl.v[6],  s_kind_flags_tbl.v[7],
    s_kind_flags_tbl.v[8],  s_kind_flags_tbl.v[9],  s_kind_flags_tbl.v[10], s_kind_flags_tbl.v[11],
    s_kind_flags_tbl.v[12], s_kind_flags_tbl.v[13], s_kind_flags_tbl.v[14], s_kind_flags_tbl.v[15],
    s_kind_flags_tbl.v[16], s_kind_flags_tbl.v[17], s_kind_flags_tbl.v[18], s_kind_flags_tbl.v[19],
    s_kind_flags_tbl.v[20], s_kind_flags_tbl.v[21], s_kind_flags_tbl.v[22], s_kind_flags_tbl.v[23],
    s_kind_flags_tbl.v[24], s_kind_flags_tbl.v[25], s_kind_flags_tbl.v[26], s_kind_flags_tbl.v[27],
    s_kind_flags_tbl.v[28], s_kind_flags_tbl.v[29], s_kind_flags_tbl.v[30], s_kind_flags_tbl.v[31],
    s_kind_flags_tbl.v[32], s_kind_flags_tbl.v[33], s_kind_flags_tbl.v[34], s_kind_flags_tbl.v[35],
    s_kind_flags_tbl.v[36], s_kind_flags_tbl.v[37], s_kind_flags_tbl.v[38], s_kind_flags_tbl.v[39],
    s_kind_flags_tbl.v[40], s_kind_flags_tbl.v[41], s_kind_flags_tbl.v[42], s_kind_flags_tbl.v[43],
    s_kind_flags_tbl.v[44], s_kind_flags_tbl.v[45], s_kind_flags_tbl.v[46], s_kind_flags_tbl.v[47],
    s_kind_flags_tbl.v[48], s_kind_flags_tbl.v[49], s_kind_flags_tbl.v[50], s_kind_flags_tbl.v[51],
    s_kind_flags_tbl.v[52], s_kind_flags_tbl.v[53], s_kind_flags_tbl.v[54], s_kind_flags_tbl.v[55],
    s_kind_flags_tbl.v[56], s_kind_flags_tbl.v[57], s_kind_flags_tbl.v[58], s_kind_flags_tbl.v[59],
    s_kind_flags_tbl.v[60], s_kind_flags_tbl.v[61], s_kind_flags_tbl.v[62], s_kind_flags_tbl.v[63],
    s_kind_flags_tbl.v[64], s_kind_flags_tbl.v[65], s_kind_flags_tbl.v[66], s_kind_flags_tbl.v[67],
    s_kind_flags_tbl.v[68], s_kind_flags_tbl.v[69], s_kind_flags_tbl.v[70], s_kind_flags_tbl.v[71],
    s_kind_flags_tbl.v[72], s_kind_flags_tbl.v[73], s_kind_flags_tbl.v[74], s_kind_flags_tbl.v[75],
    s_kind_flags_tbl.v[76], s_kind_flags_tbl.v[77], s_kind_flags_tbl.v[78], s_kind_flags_tbl.v[79],
    s_kind_flags_tbl.v[80], s_kind_flags_tbl.v[81], s_kind_flags_tbl.v[82], s_kind_flags_tbl.v[83],
};
static_assert(P_KIND_COUNT == 84, "update g_pir_kind_flags initializer when PirKind changes");

const char* pir_kind_name(u16 kind) { return kind < P_KIND_COUNT ? s_kind_names[kind] : "?"; }

const char* pir_cond_name(u8 cc) {
    static const char* const n[16] = { "o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g" };
    return n[cc & 15];
}

u8 pir_cond_negate(u8 cc) { return cc ^ 1; }

const char* pir_flag_name(u8 kind) {
    static const char* const n[] = { "sub", "add", "logic", "inc", "dec", "neg", "fcmp", "cf", "result", "umul", "smul",
                                     "adc", "sbb", "arm_sbc", "zero", "zf", "cmpstr", "unknown" };
    static_assert(ARRAY_COUNT(n) == FK_UNKNOWN + 1, "one name per FlagKind");
    return kind < ARRAY_COUNT(n) ? n[kind] : "x";
}
