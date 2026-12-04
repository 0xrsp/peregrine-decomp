// Bytecode lifting: front-end registry, dispatch and the PIR builder helpers the front ends share (ir/vl.h).
#include "ir/vl.h"
#include "fmt/vm/module.h"
#include <string.h>

namespace {
VlReg* g_vl_regs;
}  // namespace

void vl_register(VlReg* r) {
    r->next = g_vl_regs;
    g_vl_regs = r;
}

const VlLifterDesc* vl_lifter(u8 isa) {
    for (VlReg* r = g_vl_regs; r; r = r->next)
        if (r->desc->isa == isa) return r->desc;
    return nullptr;
}

const CallConvDesc* vl_cc(u8 ptr_size) {
    // No argument registers or stack: parameters are LS_VAR locations, call arguments exact lists.
    static const CallConvDesc cc4 = { "", 4, {}, 0, {}, 0, true, 0, 0, false, AR_AX, AR_DX, AR_XMM0, 0, AR_SP, AR_BP, AR_NONE, AR_NONE };
    static const CallConvDesc cc8 = { "", 8, {}, 0, {}, 0, true, 0, 0, false, AR_AX, AR_DX, AR_XMM0, 0, AR_SP, AR_BP, AR_NONE, AR_NONE };
    return ptr_size == 8 ? &cc8 : &cc4;
}

// A branch back to the first instruction (a loop at the function start, a tail call turned into a jump): SSA takes
// the entry block's variables as the incoming values, so the entry must have no predecessors. A synthetic block that
// branches to the old entry becomes the entry.
static void split_entry(PirFunc* f) {
    const u32 nb = f->blocks.count, old = f->entry;
    bool pred = false;
    for (u32 b = 0; b < nb && !pred; ++b)
        for (u32 k = 0; k < f->blocks.data[b].nsucc; ++k) pred |= f->succs.data[f->blocks.data[b].succ + k] == old;
    if (!pred || old >= nb) return;
    PirBlock* nbk = vec_push(&f->blocks);
    if (!nbk) return;
    *nbk = {};
    nbk->start = RVA_NONE;
    VlBuild b = {};
    b.f = f;
    b.at = f->blocks.data[old].start;
    vb_begin_block(&b, nb);
    vb_branch(&b);
    vb_succs(&b, nb, &old, 1);
    f->entry = nb;
}

bool vl_lift(PirFunc* f, Decompiler* dc, u32 func) {
    const Analysis* a = dc->an;
    if (func >= a->func_count) return false;
    const VlLifterDesc* row = vl_lifter(a->funcs[func].isa);
    pir_reset(f);
    f->an = a;
    f->prog = a->prog;
    f->dc = dc;
    f->func = func;
    f->arch = a->prog->img.arch;
    f->ptr = arch_is_64(a->prog->img.arch) ? 8 : 4;
    f->cc = vl_cc(f->ptr);
    if (!row) {
        pir_warn(f, "no lifter for this bytecode");
        return false;
    }
    if (!row->lift(f, dc, func)) return false;
    split_entry(f);
    for (u32 b = 0; b < f->blocks.count; ++b) vec_push(&f->blk_wmask, PirBlkMask{ 0, 1 });
    return true;
}

bool vl_proto_first(const Analysis* a, Rva target) {
    const Image* img = &a->prog->img;
    if (!img->vm || target == RVA_NONE) return false;
    u8 isa = img->vm->isa;
    const u32 fn = an_func_at(a, target);
    if (fn != NONE) isa = a->funcs[fn].isa;
    const VlLifterDesc* row = isa_is_native(isa) ? nullptr : vl_lifter(isa);
    return row && row->proto_first;
}

bool vl_proto(const Analysis* a, Rva target, DecompProto* out) {
    const Image* img = &a->prog->img;
    if (!img->vm || target == RVA_NONE) return false;
    u8 isa = img->vm->isa;
    const u32 fn = an_func_at(a, target);
    if (fn != NONE) isa = a->funcs[fn].isa;
    if (isa_is_native(isa)) return false;
    const VlLifterDesc* row = vl_lifter(isa);
    return row && row->proto && row->proto(a, target, out);
}

bool vl_call_proto(const PirFunc* f, Rva insn, DecompProto* out) {
    if (!f || !f->an || f->func >= f->an->func_count || insn == RVA_NONE) return false;
    const u8 isa = f->an->funcs[f->func].isa;
    if (isa_is_native(isa)) return false;
    const VlLifterDesc* row = vl_lifter(isa);
    return row && row->call_proto && row->call_proto(f, insn, out);
}

u32 vl_block_at(const Analysis* a, u32 func, Rva rva) {
    const Func& fn = a->funcs[func];
    u32 lo = 0, hi = fn.block_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->blocks[fn.first_block + mid].start < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < fn.block_count && a->blocks[fn.first_block + lo].start == rva ? lo : NONE;
}

// ---- builder ----

void vb_init(VlBuild* b, PirFunc* f) {
    *b = {};
    b->f = f;
    b->at = RVA_NONE;
    f->mem_loc = pir_loc(f, LS_MEM, 0, 0, 0);
    b->mem = f->locs.data[f->mem_loc].val;
}

u32 vb_place(VlBuild* b, u32 op) {
    if (op == NONE) return NONE;
    PirFunc* f = b->f;
    PirOp& o = f->ops.data[op];
    o.block = b->blk;
    o.addr = b->at;
    vec_push(&f->order, op);
    ++f->blocks.data[b->blk].count;
    if (o.dst != NONE && f->vals.data[o.dst].kind == V_SSA) f->vals.data[o.dst].def = op;
    return op;
}

u32 vb_tmp_aux(VlBuild* b, u16 kind, u8 size, u8 aux, u16 aux2, u32 n, u32 a, u32 c, u32 d) {
    const u32 s[3] = { a, c, d };
    const u32 dst = pir_new_val(b->f, V_SSA, size, NONE);
    const u32 op = vb_place(b, pir_op(b->f, kind, size, dst, s, n));
    if (op != NONE) {
        b->f->ops.data[op].aux = aux;
        b->f->ops.data[op].aux2 = aux2;
    }
    return dst;
}

u32 vb_tmp(VlBuild* b, u16 kind, u8 size, u32 n, u32 a, u32 c, u32 d) { return vb_tmp_aux(b, kind, size, 0, 0, n, a, c, d); }

void vb_copy_to(VlBuild* b, u32 dst_loc_val, u32 src) {
    const PirVal& d = b->f->vals.data[dst_loc_val];
    const u32 s[1] = { src };
    vb_place(b, pir_op(b->f, P_COPY, d.size, dst_loc_val, s, 1));
}

u32 vb_read(VlBuild* b, u32 loc) {
    const u32 lv = b->f->locs.data[loc].val;
    return vb_tmp(b, P_COPY, b->f->vals.data[lv].size, 1, lv);
}

u32 vb_const(VlBuild* b, u64 c, u8 size) { return pir_const(b->f, c, size); }

u32 vb_const_flag(VlBuild* b, u64 c, u8 size, u8 vf) {
    const u32 v = pir_const(b->f, c, size);
    if (v != NONE) b->f->vals.data[v].vf = vf;
    return v;
}

u32 vb_resize(VlBuild* b, u32 v, u8 size, bool sign) {
    if (v == NONE) return v;
    const u8 have = b->f->vals.data[v].size;
    if (have == size) return v;
    if (have > size) return vb_tmp(b, P_TRUNC, size, 1, v);
    return vb_tmp(b, sign ? P_SEXT : P_ZEXT, size, 1, v);
}

u32 vb_intrin(VlBuild* b, const char* name, u8 size, const u32* args, u32 n, bool side) {
    PirFunc* f = b->f;
    u32 a[16];
    u32 m = 0;
    for (u32 i = 0; i < n && m < 15; ++i) a[m++] = args[i];
    if (side) a[m++] = b->mem;
    const u32 dst = pir_new_val(f, V_SSA, size, NONE);
    const u32 op = vb_place(b, pir_op(f, P_INTRIN, size, dst, a, m));
    if (op != NONE) {
        f->ops.data[op].aux2 = (u16)pir_name(f, name);
        if (side) f->ops.data[op].flags |= OPF_SIDE;
    }
    return dst;
}

void vb_intrin_void(VlBuild* b, const char* name, const u32* args, u32 n) {
    PirFunc* f = b->f;
    u32 a[16];
    u32 m = 0;
    for (u32 i = 0; i < n && m < 15; ++i) a[m++] = args[i];
    a[m++] = b->mem;
    const u32 op = vb_place(b, pir_op(f, P_INTRIN, 0, b->mem, a, m));
    if (op != NONE) {
        f->ops.data[op].aux2 = (u16)pir_name(f, name);
        f->ops.data[op].flags |= OPF_SIDE;
    }
}

u32 vb_call(VlBuild* b, u32 target, const u32* args, u32 n, u8 ret_size, bool ret_float, bool noret) {
    PirFunc* f = b->f;
    u32 a[64];
    u32 m = 0;
    a[m++] = target;
    a[m++] = b->mem;
    for (u32 i = 0; i < n && m < 64; ++i) a[m++] = args[i];
    const u32 op = vb_place(b, pir_op(f, P_CALL, 0, b->mem, a, m));
    if (op == NONE) return NONE;
    f->ops.data[op].aux = 0x80;                     // exact arguments (callargs.cpp convention)
    if (noret) f->ops.data[op].flags |= OPF_NORET;
    if (!ret_size || noret) return NONE;
    return vb_tmp_aux(b, P_CALLOUT, ret_size, ret_float ? CO_FLOAT : CO_INT, 0, 1, b->mem);
}

void vb_begin_block(VlBuild* b, u32 blk) {
    b->blk = blk;
    b->f->blocks.data[blk].first = b->f->order.count;
    b->f->blocks.data[blk].count = 0;
}

void vb_succs(VlBuild* b, u32 blk, const u32* succ, u32 n) {
    PirFunc* f = b->f;
    f->blocks.data[blk].succ = f->succs.count;
    f->blocks.data[blk].nsucc = 0;
    for (u32 i = 0; i < n; ++i) {
        if (succ[i] == NONE) continue;
        vec_push(&f->succs, succ[i]);
        ++f->blocks.data[blk].nsucc;
    }
}

void vb_ret(VlBuild* b, u32 v) {
    const u32 s[1] = { v };
    vb_place(b, pir_op(b->f, P_RET, 0, NONE, s, v == NONE ? 0 : 1));
}

void vb_branch(VlBuild* b) { vb_place(b, pir_op(b->f, P_BRANCH, 0, NONE, nullptr, 0)); }

void vb_cbranch(VlBuild* b, u32 cond) {
    u32 c = cond;
    const PirOp* d = pir_def(b->f, cond);
    if (b->f->vals.data[cond].size != 1 || !d || !pir_is_compare(d->kind))
        c = vb_tmp(b, P_NE, 1, 2, cond, vb_const(b, 0, b->f->vals.data[cond].size));
    const u32 s[1] = { c };
    vb_place(b, pir_op(b->f, P_CBRANCH, 0, NONE, s, 1));
}

void vb_switch(VlBuild* b, u32 index, const Rva* targets, u32 n, Rva dflt, i64 case_base) {
    PirFunc* f = b->f;
    const u32 s[1] = { index };
    vb_place(b, pir_op(f, P_SWITCH, 0, NONE, s, 1));
    PirIndirect r = {};
    r.site = b->at;
    r.first = f->ind_targets.count;
    r.count = n;
    r.is_table = 1;
    r.index = NONE;
    r.has_dflt = dflt != RVA_NONE;
    r.dflt = dflt;
    r.case_base = case_base;
    for (u32 i = 0; i < n; ++i) vec_push(&f->ind_targets, targets[i]);
    vec_push(&f->indirect, r);
}

u32 desc_param_letters(const char* d, char* buf, u32 cap) {
    if (!cap) return 0;
    u32 n = 0;
    if (*d == '(') ++d;
    while (*d && *d != ')' && n + 1 < cap) {
        const char c = *d;
        while (*d == '[') ++d;
        if (*d == 'L') { while (*d && *d != ';') ++d; if (*d) ++d; }
        else if (*d) ++d;
        buf[n++] = c == '[' ? 'L' : c;
    }
    buf[n] = 0;
    return n;
}

u32 vl_prologue_begin(VlBuild* b, const Analysis* a, u32 func, u32 entry) {
    const Func& fn = a->funcs[func];
    bool target = false;
    for (u32 i = 0; i < fn.block_count && !target; ++i) {
        const Block& blk = a->blocks[fn.first_block + i];
        for (u32 e = blk.first_edge; e < (u32)blk.first_edge + blk.edge_count && !target; ++e)
            target = a->edges[e].to == fn.first_block + entry;
    }
    if (!target) return NONE;
    PirFunc* f = b->f;
    PirBlock* pb = vec_push(&f->blocks);
    if (!pb) return NONE;
    pb->start = RVA_NONE;
    pb->flags = PB_SYNTH;
    const u32 pro = f->blocks.count - 1;
    vb_begin_block(b, pro);
    b->at = fn.start;
    return pro;
}

void vl_prologue_end(VlBuild* b, u32 pro, u32 entry) {
    if (pro == NONE) return;
    vb_branch(b);
    vb_succs(b, pro, &entry, 1);
    b->f->entry = pro;
}

u32 vb_cmp3(VlBuild* b, u32 x, u32 y, bool fl, bool nan_greater) {
    u32 gt, lt;
    if (!fl) {
        gt = vb_tmp(b, P_SGT, 1, 2, x, y);
        lt = vb_tmp(b, P_SLT, 1, 2, x, y);
    } else if (nan_greater) {
        gt = vb_tmp(b, P_LNOT, 1, 1, vb_tmp(b, P_FLE, 1, 2, x, y));     // !(x <= y): greater or unordered
        lt = vb_tmp(b, P_FLT, 1, 2, x, y);
    } else {
        gt = vb_tmp(b, P_FLT, 1, 2, y, x);
        lt = vb_tmp(b, P_LNOT, 1, 1, vb_tmp(b, P_FLE, 1, 2, y, x));     // !(y <= x): less or unordered
    }
    return vb_tmp(b, P_SUB, 4, 2, vb_tmp(b, P_ZEXT, 4, 1, gt), vb_tmp(b, P_ZEXT, 4, 1, lt));
}

void vl_fix_switches(PirFunc* f) {
    for (u32 i = 0; i < f->indirect.count; ++i) {
        PirIndirect& r = f->indirect.data[i];
        for (u32 o = 0; o < f->ops.count; ++o) {
            const PirOp& op = f->ops.data[o];
            if (op.kind == P_SWITCH && op.addr == r.site && !(op.flags & OPF_DEAD) && op.nsrc) r.index = op.src[0];
        }
    }
}
