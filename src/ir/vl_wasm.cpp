// WebAssembly front end of the decompiler (docs/MANAGED.md §2.8). One linear pass over the
// function in analysis block order, as the wasm validation algorithm does it: an operand stack of PIR temporaries and
// a control stack of frames (function / block / loop / if / try). Locals are LS_VAR locations (parameters first,
// declared locals zero-initialized at entry); values a branch carries to a label (block results, loop parameters) go
// through LS_VAR slot locations per (stack depth, value type), written before the branch and read at the label, so
// SSA builds the phis. Linear memory is the LS_MEM chain with raw linear addresses (constants that the decoder marks
// as data addresses are VF_MEM: the emitter names them through the .memory segment); globals are loads / stores of
// their .globals / .extern slots. Exception handlers are not lifted (their code is unreachable in PIR); SIMD, atomics
// and GC instructions make the function fail with a warning.
#include "ir/vl.h"
#include "dbg/dwarf/dwarf.h"
#include "fmt/vm/isa.h"
#include "fmt/vm/reader.h"
#include "fmt/vm/wasm.h"
#include <stdio.h>
#include <string.h>

namespace {

enum WTy : u8 { WT_I32, WT_I64, WT_F32, WT_F64, WT_V128, WT_REF, WT_COUNT };
constexpr u32 MAX_LOCALS = 50000;
constexpr u32 MAX_STACK = 1u << 16;
constexpr u32 MAX_CTRL = 1u << 14;

u8 wty(WasmVal v) {
    switch (wv_code(v)) {
        case 0x7F: return WT_I32;
        case 0x7E: return WT_I64;
        case 0x7D: return WT_F32;
        case 0x7C: return WT_F64;
        case 0x7B: return WT_V128;
        default: return WT_REF;
    }
}
u8 wty_size(u8 t) {
    static const u8 s[WT_COUNT] = { 4, 8, 4, 8, 16, 4 };
    return t < WT_COUNT ? s[t] : 4;
}
bool wty_float(u8 t) { return t == WT_F32 || t == WT_F64; }

struct Ent {
    u32 v;
    u8 t;
};

struct Frame {
    u8 op;                          // 0 = function, 0x02 block, 0x03 loop, 0x04 if, 0x06 try, 0x1F try_table
    u8 dead;                        // entered in unreachable code
    u8 else_seen;
    u32 height;                     // operand stack height below the frame's parameters
    u32 tfirst;                     // WL.types: params then results
    u16 np, nr;
    u32 pfirst;                     // WL.params_saved: an if's parameter values (for its else arm)
};

struct WL {
    VlBuild b;
    PirFunc* f;
    const Analysis* a;
    const Image* img;
    const VmModule* mod;
    const WasmInfo* w;
    const WasmFunc* wf;
    u32 func, wfunc;
    const Func* fn;
    IsaCtx ictx;
    Vec<Ent> stk;
    Vec<Frame> ctrl;
    Vec<u8> types;
    Vec<u32> saved;
    Vec<u32> slots;                 // (depth * WT_COUNT + type) -> LS_VAR location, NONE
    u32* local_loc;
    u8* local_ty;
    u32 nlocals;                    // params + declared
    u32 nparams;
    bool unreach;
    // shadow stack (clang / LLVM's `__stack_pointer` global): its value as a frame offset while it is known
    u32 sp_global;              // global index of __stack_pointer, VM_NONE
    u32 sp_val;                 // current value: a VF_STACK constant (offset from the value at entry), NONE = unknown
    i64 min_sp_off;             // lowest known shadow-stack offset reached in prologue (for DWARF fbreg)
    u32* lstack;                // per local: the VF_STACK constant it holds (set once at function level), NONE
    u8* lsets;                  // per local: local.set / tee count in the function (saturating)
    bool has_pending_catch;     // legacy catch / catch_all: push __exception_arg at the start of the handler block
    u32 pending_catch_tag;
    bool ok;
    u8 ptr;                         // address size (8: memory64)
};

struct WlGuard {
    WL* L;
    ~WlGuard() {
        vec_free(&L->stk);
        vec_free(&L->ctrl);
        vec_free(&L->types);
        vec_free(&L->saved);
        vec_free(&L->slots);
    }
};

void fail(WL* L, const char* fmt, const char* what, Rva at) {
    if (!L->ok) return;
    L->ok = false;
    char buf[160];
    snprintf(buf, sizeof(buf), fmt, what);
    pir_warn(L->f, "%s at %llX", buf, (unsigned long long)(L->img->base + at));
}

// ---- operand stack ----

u32 cur_height(WL* L) { return L->ctrl.count ? L->ctrl.data[L->ctrl.count - 1].height : 0; }

void push(WL* L, u32 v, u8 t) {
    if (L->unreach) return;
    if (L->stk.count >= MAX_STACK) { L->ok = false; return; }
    vec_push(&L->stk, Ent{ v, t });
}

// Pops a value of type t; in unreachable code (polymorphic stack) or on underflow, a zero of that type.
u32 pop(WL* L, u8 t) {
    if (L->stk.count > cur_height(L)) {
        const Ent e = L->stk.data[--L->stk.count];
        if (L->f->vals.data[e.v].size != wty_size(t)) return vb_resize(&L->b, e.v, wty_size(t), false);
        return e.v;
    }
    if (!L->unreach && L->ok) pir_warn(L->f, "operand stack underflow at %llX", (unsigned long long)(L->img->base + L->b.at));
    return vb_const(&L->b, 0, wty_size(t));
}

Ent peek(WL* L, u32 k) {   // k-th from the top (0 = top)
    if (L->stk.count > cur_height(L) + k) return L->stk.data[L->stk.count - 1 - k];
    return Ent{ NONE, WT_I32 };
}

// ---- locations ----

u32 slot_loc(WL* L, u32 depth, u8 t) {
    const u32 key = depth * WT_COUNT + t;
    if (depth > MAX_STACK) return NONE;
    while (L->slots.count <= key) vec_push(&L->slots, NONE);
    if (L->slots.data[key] == NONE) L->slots.data[key] = pir_loc(L->f, LS_VAR, 0, wty_size(t), (i32)(L->nlocals + key));
    return L->slots.data[key];
}

// Writes the top n values into the label slots of frame fr (at depth fr.height + i), keeping them on the stack.
void spill(WL* L, const Frame& fr, bool loop_label) {
    if (L->unreach) return;
    const u32 n = loop_label ? fr.np : fr.nr;
    const u32 tf = loop_label ? fr.tfirst : fr.tfirst + fr.np;
    for (u32 i = 0; i < n; ++i) {
        const Ent e = peek(L, n - 1 - i);
        if (e.v == NONE) continue;
        const u8 t = tf + i < L->types.count ? L->types.data[tf + i] : e.t;
        const u32 loc = slot_loc(L, fr.height + i, t);
        if (loc == NONE) continue;
        vb_copy_to(&L->b, L->f->locs.data[loc].val, vb_resize(&L->b, e.v, wty_size(t), false));
    }
}

// Pushes temporaries holding the label slots of fr (results, or loop parameters at the loop head).
void reload(WL* L, const Frame& fr, bool loop_label) {
    const u32 n = loop_label ? fr.np : fr.nr;
    const u32 tf = loop_label ? fr.tfirst : fr.tfirst + fr.np;
    for (u32 i = 0; i < n; ++i) {
        const u8 t = tf + i < L->types.count ? L->types.data[tf + i] : WT_I32;
        const u32 loc = slot_loc(L, fr.height + i, t);
        push(L, loc != NONE ? vb_read(&L->b, loc) : vb_const(&L->b, 0, wty_size(t)), t);
    }
}

// Block type -> parameter / result types appended to L->types.
bool block_types(WL* L, const WasmOp& op, u16* np, u16* nr, u32* first) {
    *first = L->types.count;
    *np = *nr = 0;
    if (op.bt == -64) return true;
    if (op.bt < 0) {
        vec_push(&L->types, wty(op.bt_val));
        *nr = 1;
        return true;
    }
    if ((u64)op.bt >= L->w->type_count) return false;
    const WasmType& ty = L->w->types[op.bt];
    if (ty.form != WTF_FUNC || (u64)ty.first + ty.params + ty.results > L->w->val_count) return false;
    for (u32 i = 0; i < (u32)ty.params + ty.results; ++i) vec_push(&L->types, wty(L->w->vals[ty.first + i]));
    *np = ty.params;
    *nr = ty.results;
    return true;
}

void push_frame(WL* L, u8 opc, const WasmOp& op) {
    Frame fr = {};
    fr.op = opc;
    fr.dead = L->unreach;
    if (!block_types(L, op, &fr.np, &fr.nr, &fr.tfirst)) fail(L, "bad block type%s", "", L->b.at);
    const u32 base = L->stk.count >= cur_height(L) + fr.np ? L->stk.count - fr.np : cur_height(L);
    fr.height = L->unreach ? L->stk.count : base;
    fr.pfirst = L->saved.count;
    if (opc == 0x04 && !L->unreach)
        for (u32 i = 0; i < fr.np; ++i) vec_push(&L->saved, peek(L, fr.np - 1 - i).v);
    if (L->ctrl.count >= MAX_CTRL) { L->ok = false; return; }
    vec_push(&L->ctrl, fr);
}

// ---- address / memory helpers ----

u8 mem_ty(WL* L, u64 midx) {
    if (midx < L->w->mem_count) return (L->w->mems[midx].lim.flags & 4) ? WT_I64 : WT_I32;
    return L->ptr == 8 ? WT_I64 : WT_I32;
}

u32 mem_addr(WL* L, u32 base, u64 offset, bool off_is_addr) {
    PirFunc* f = L->f;
    const bool mapped = L->w->mem_base != RVA_NONE;
    if (pir_is_int(f, base)) {
        const u64 c = (f->vals.data[base].c + offset) & pir_mask(L->ptr);
        return vb_const_flag(&L->b, c, L->ptr, mapped ? VF_MEM : 0);
    }
    if (pir_is_stack_const(f, base)) return pir_stack_const(f, (i64)f->vals.data[base].c + (i64)offset, L->ptr);   // frame slot
    if (!offset) return base;
    const u32 o = vb_const_flag(&L->b, offset, L->ptr, mapped && off_is_addr ? VF_MEM : 0);
    return vb_tmp(&L->b, P_ADD, L->ptr, 2, base, o);
}

u32 mem_addr_n(WL* L, u64 midx, u32 base, u64 offset) {
    PirFunc* f = L->f;
    const u8 asz = wty_size(mem_ty(L, midx));
    const WasmMemMap* mm = L->w->mem_maps && midx < L->w->mem_count ? &L->w->mem_maps[midx] : nullptr;
    if (pir_is_int(f, base)) {
        const u64 c = (f->vals.data[base].c + offset) & pir_mask(asz);
        if (mm && mm->base != RVA_NONE && c < mm->mapped)
            return vb_const_flag(&L->b, L->img->base + mm->base + c, L->ptr, VF_RVA);
        return vb_const(&L->b, c, asz);
    }
    if (!offset) return base;
    return vb_tmp(&L->b, P_ADD, asz, 2, base, vb_const(&L->b, offset, asz));
}

void load(WL* L, const WasmOp& op, u8 size, u8 rt, bool sign, bool off_is_addr) {
    const u32 base = pop(L, L->ptr == 8 ? WT_I64 : WT_I32);
    const u32 addr = mem_addr(L, base, op.b, off_is_addr);
    u32 v = vb_tmp(&L->b, P_LOAD, size, 2, addr, L->b.mem);
    if (wty_float(rt)) L->f->vals.data[v].vf |= VF_FLOAT;
    if (size < wty_size(rt)) v = vb_resize(&L->b, v, wty_size(rt), sign);
    push(L, v, rt);
}

void store(WL* L, const WasmOp& op, u8 size, u8 vt, bool off_is_addr) {
    const u32 val = pop(L, vt);
    const u32 base = pop(L, L->ptr == 8 ? WT_I64 : WT_I32);
    const u32 addr = mem_addr(L, base, op.b, off_is_addr);
    const u32 s[3] = { addr, vb_resize(&L->b, val, size, false), L->b.mem };
    vb_place(&L->b, pir_op(L->f, P_STORE, size, L->b.mem, s, 3));
}

void global_access(WL* L, u32 index, bool set) {
    const WasmInfo* w = L->w;
    if (index >= w->global_count) { fail(L, "bad global%s", "", L->b.at); return; }
    if (index == L->sp_global && L->sp_val != NONE) {
        // the shadow stack pointer as frame offsets: reads give the current offset, writes of a known offset move it
        // (no store: like a native prologue / epilogue), anything else makes it unknown again
        if (!set) {
            push(L, pir_stack_const(L->f, (i64)L->f->vals.data[L->sp_val].c, L->ptr), L->ptr == 8 ? WT_I64 : WT_I32);
            return;
        }
        const Ent e = peek(L, 0);
        if (e.v != NONE && pir_is_stack_const(L->f, e.v)) {
            L->sp_val = pop(L, e.t);
            const i64 off = (i64)L->f->vals.data[L->sp_val].c;
            if (off < L->min_sp_off) L->min_sp_off = off;
            return;
        }
        L->sp_val = NONE;
    }
    const WasmGlobal& g = w->globals[index];
    const u8 t = wty(g.type);
    Rva slot = g.slot;
    if (g.ref != VM_NONE && g.ref < L->mod->ref_count) slot = L->mod->refs[g.ref].slot;     // imported: its .extern slot
    const u32 addr = slot != RVA_NONE ? vb_const_flag(&L->b, L->img->base + slot, L->ptr, VF_RVA) : NONE;
    if (addr == NONE) { fail(L, "global without a slot%s", "", L->b.at); return; }
    if (set) {
        const u32 v = pop(L, t);
        const u32 s[3] = { addr, v, L->b.mem };
        vb_place(&L->b, pir_op(L->f, P_STORE, wty_size(t), L->b.mem, s, 3));
    } else {
        const u32 v = vb_tmp(&L->b, P_LOAD, wty_size(t), 2, addr, L->b.mem);
        if (wty_float(t)) L->f->vals.data[v].vf |= VF_FLOAT;
        push(L, v, t);
    }
}

// ---- calls ----

// Function type `type` -> pops its arguments (in order into args), returns the result count; types appended.
u32 pop_args(WL* L, u32 type, u32* args, u32 cap, u32* nargs, u8* rtypes, u32 rcap) {
    const WasmInfo* w = L->w;
    *nargs = 0;
    if (type >= w->type_count) return 0;
    const WasmType& ty = w->types[type];
    if (ty.form != WTF_FUNC || (u64)ty.first + ty.params + ty.results > w->val_count) return 0;
    const u32 n = ty.params < cap ? ty.params : cap;
    for (u32 i = ty.params; i-- > 0;) {
        const u32 v = pop(L, wty(w->vals[ty.first + i]));
        if (i < n) args[i] = v;
    }
    *nargs = n;
    for (u32 i = 0; i < ty.results && i < rcap; ++i) rtypes[i] = wty(w->vals[ty.first + ty.params + i]);
    return ty.results;
}

void push_results(WL* L, u32 ret, u32 nres, const u8* rt) {
    if (!nres) return;
    push(L, ret != NONE ? ret : vb_const(&L->b, 0, wty_size(rt[0])), rt[0]);
    for (u32 i = 1; i < nres && i < 8; ++i) {
        // multi-value results: only the first comes out of P_CALLOUT
        static const char* const names[WT_COUNT] = { "__result_i32", "__result_i64", "__result_f32", "__result_f64",
                                                     "__result_v128", "__result_ref" };
        const u32 a[1] = { vb_const(&L->b, i, 4) };
        push(L, vb_intrin(&L->b, names[rt[i] < WT_COUNT ? rt[i] : WT_I32], wty_size(rt[i]), a, 1, true), rt[i]);
    }
}

void call_direct(WL* L, u32 fidx, Rva target, bool tail) {
    const WasmInfo* w = L->w;
    if (fidx >= w->func_count) { fail(L, "bad function index%s", "", L->b.at); return; }
    u32 args[48];
    u32 nargs;
    u8 rt[8];
    const u32 nres = pop_args(L, w->funcs[fidx].type, args, 48, &nargs, rt, 8);
    if (target == RVA_NONE) { fail(L, "call target unknown%s", "", L->b.at); return; }
    const u32 t = vb_const_flag(&L->b, L->img->base + target, L->ptr, VF_RVA);
    const u32 r = vb_call(&L->b, t, args, nargs, nres ? wty_size(rt[0]) : 0, nres && wty_float(rt[0]), false);
    if (tail) {
        if (nres > 1) pir_warn(L->f, "multi-value results: only the first is returned");
        vb_ret(&L->b, nres ? r : NONE);
        L->unreach = true;
        return;
    }
    push_results(L, r, nres, rt);
}

Rva func_rva(const WL* L, u32 fidx) {
    if (fidx >= L->w->func_count) return RVA_NONE;
    const WasmFunc& wf = L->w->funcs[fidx];
    if (wf.ref != VM_NONE && wf.ref < L->mod->ref_count) return L->mod->refs[wf.ref].slot;
    if (wf.method != VM_NONE && wf.method < L->mod->method_count) return L->mod->methods[wf.method].code;
    return RVA_NONE;
}

void call_indirect(WL* L, u32 type, u32 table, bool tail) {
    const u32 idx = pop(L, WT_I32);
    // Constant table slot resolved from active element segments -> direct call.
    if (pir_is_int(L->f, idx)) {
        const u32 fi = wasm_table_func(L->w, table, pir_cval(L->f, idx));
        if (fi != VM_NONE && fi < L->w->func_count && wasm_types_equal(L->w, L->w->funcs[fi].type, type)) {
            const Rva tr = func_rva(L, fi);
            if (tr != RVA_NONE) {
                call_direct(L, fi, tr, tail);
                return;
            }
        }
    }
    u32 args[48];
    u32 nargs;
    u8 rt[8];
    const u32 nres = pop_args(L, type, args, 48, &nargs, rt, 8);
    // Record type-compatible table targets for indirect call analysis / decompilation.
    if (L->w->table_maps && table < L->w->table_count) {
        const WasmTableMap& tm = L->w->table_maps[table];
        const u32 first = L->f->ind_targets.count;
        for (u32 s = 0; s < tm.count && tm.first + s < L->w->table_func_count && L->f->ind_targets.count - first < 64; ++s) {
            const u32 fi = L->w->table_funcs[tm.first + s];
            if (fi == VM_NONE || fi >= L->w->func_count || !wasm_types_equal(L->w, L->w->funcs[fi].type, type)) continue;
            const Rva tr = func_rva(L, fi);
            if (tr == RVA_NONE) continue;
            bool dup = false;
            for (u32 k = first; k < L->f->ind_targets.count && !dup; ++k) dup = L->f->ind_targets.data[k] == tr;
            if (!dup) vec_push(&L->f->ind_targets, tr);
        }
        if (L->f->ind_targets.count > first) {
            PirIndirect ind = {};
            ind.site = L->b.at;
            ind.first = first;
            ind.count = L->f->ind_targets.count - first;
            ind.is_call = 1;
            ind.index = NONE;
            vec_push(&L->f->indirect, ind);
        }
    }
    const u32 ta[2] = { vb_const(&L->b, table, 4), idx };
    const u32 target = vb_intrin(&L->b, "__table_get", L->ptr, ta, 2, false);
    const u32 r = vb_call(&L->b, target, args, nargs, nres ? wty_size(rt[0]) : 0, nres && wty_float(rt[0]), false);
    if (tail) {
        vb_ret(&L->b, nres ? r : NONE);
        L->unreach = true;
        return;
    }
    push_results(L, r, nres, rt);
}

// ---- numeric ops ----

void bin(WL* L, u8 t, u16 kind) {
    const u32 b = pop(L, t), a = pop(L, t);
    PirFunc* f = L->f;
    // `cmp & 1` (clang -O0 materializes booleans): the comparison itself
    if (kind == P_AND && pir_is_int(f, b) && f->vals.data[b].c == 1)
        if (const PirOp* d = pir_def(f, a))
            if (d->kind == P_ZEXT)
                if (const PirOp* c = pir_def(f, d->src[0]))
                    if (pir_is_compare(c->kind)) {
                        push(L, a, t);
                        return;
                    }
    // frame address arithmetic (shadow stack): stack offset +/- constant stays a stack offset
    if ((kind == P_ADD || kind == P_SUB) && pir_is_int(f, b) && pir_is_stack_const(f, a)) {
        const i64 k = pir_sext(f->vals.data[b].c, wty_size(t));
        push(L, pir_stack_const(f, (i64)f->vals.data[a].c + (kind == P_ADD ? k : -k), wty_size(t)), t);
        return;
    }
    push(L, vb_tmp(&L->b, kind, wty_size(t), 2, a, b), t);
}

void cmp(WL* L, u8 t, u16 kind) {
    const u32 b = pop(L, t), a = pop(L, t);
    push(L, vb_tmp(&L->b, P_ZEXT, 4, 1, vb_tmp(&L->b, kind, 1, 2, a, b)), WT_I32);
}

void eqz(WL* L, u8 t) {
    const u32 a = pop(L, t);
    push(L, vb_tmp(&L->b, P_ZEXT, 4, 1, vb_tmp(&L->b, P_EQ, 1, 2, a, vb_const(&L->b, 0, wty_size(t)))), WT_I32);
}

void un(WL* L, u8 t, u16 kind) {
    const u32 a = pop(L, t);
    push(L, vb_tmp(&L->b, kind, wty_size(t), 1, a), t);
}

void intrin1(WL* L, u8 t, u8 rt, const char* name) {
    const u32 a[1] = { pop(L, t) };
    push(L, vb_intrin(&L->b, name, wty_size(rt), a, 1, false), rt);
}

void intrin2(WL* L, u8 t, const char* name) {
    const u32 b = pop(L, t), a0 = pop(L, t);
    const u32 a[2] = { a0, b };
    push(L, vb_intrin(&L->b, name, wty_size(t), a, 2, false), t);
}

void convert(WL* L, u8 from, u8 to, u16 kind) {
    const u32 a = pop(L, from);
    push(L, vb_tmp(&L->b, kind, wty_size(to), 1, a), to);
}

// unsigned integer -> float: zero-extend 32-bit sources to 64 bits first (P_I2F is signed)
void convert_u(WL* L, u8 from, u8 to) {
    u32 a = pop(L, from);
    if (from == WT_I32) a = vb_tmp(&L->b, P_ZEXT, 8, 1, a);
    else {
        const u32 x[1] = { a };
        push(L, vb_intrin(&L->b, to == WT_F32 ? "__u64_to_f32" : "__u64_to_f64", wty_size(to), x, 1, false), to);
        return;
    }
    push(L, vb_tmp(&L->b, P_I2F, wty_size(to), 1, a), to);
}

// float -> unsigned 32-bit: truncate to 64 bits, keep the low half
void trunc_u32(WL* L, u8 from) {
    const u32 a = pop(L, from);
    push(L, vb_tmp(&L->b, P_TRUNC, 4, 1, vb_tmp(&L->b, P_F2I, 8, 1, a)), WT_I32);
}

void sext_from(WL* L, u8 t, u8 bytes) {
    const u32 a = pop(L, t);
    push(L, vb_tmp(&L->b, P_SEXT, wty_size(t), 1, vb_tmp(&L->b, P_TRUNC, bytes, 1, a)), t);
}

bool numeric(WL* L, u16 op) {
    switch (op) {
        case 0x45: eqz(L, WT_I32); return true;
        case 0x46: cmp(L, WT_I32, P_EQ); return true;
        case 0x47: cmp(L, WT_I32, P_NE); return true;
        case 0x48: cmp(L, WT_I32, P_SLT); return true;
        case 0x49: cmp(L, WT_I32, P_ULT); return true;
        case 0x4A: cmp(L, WT_I32, P_SGT); return true;
        case 0x4B: cmp(L, WT_I32, P_UGT); return true;
        case 0x4C: cmp(L, WT_I32, P_SLE); return true;
        case 0x4D: cmp(L, WT_I32, P_ULE); return true;
        case 0x4E: cmp(L, WT_I32, P_SGE); return true;
        case 0x4F: cmp(L, WT_I32, P_UGE); return true;
        case 0x50: eqz(L, WT_I64); return true;
        case 0x51: cmp(L, WT_I64, P_EQ); return true;
        case 0x52: cmp(L, WT_I64, P_NE); return true;
        case 0x53: cmp(L, WT_I64, P_SLT); return true;
        case 0x54: cmp(L, WT_I64, P_ULT); return true;
        case 0x55: cmp(L, WT_I64, P_SGT); return true;
        case 0x56: cmp(L, WT_I64, P_UGT); return true;
        case 0x57: cmp(L, WT_I64, P_SLE); return true;
        case 0x58: cmp(L, WT_I64, P_ULE); return true;
        case 0x59: cmp(L, WT_I64, P_SGE); return true;
        case 0x5A: cmp(L, WT_I64, P_UGE); return true;
        case 0x5B: cmp(L, WT_F32, P_FEQ); return true;
        case 0x5C: cmp(L, WT_F32, P_FNE); return true;
        case 0x5D: cmp(L, WT_F32, P_FLT); return true;
        case 0x5F: cmp(L, WT_F32, P_FLE); return true;
        case 0x61: cmp(L, WT_F64, P_FEQ); return true;
        case 0x62: cmp(L, WT_F64, P_FNE); return true;
        case 0x63: cmp(L, WT_F64, P_FLT); return true;
        case 0x65: cmp(L, WT_F64, P_FLE); return true;
        case 0x5E: case 0x60: case 0x64: case 0x66: {          // gt / ge: swapped lt / le
            const u8 t = op <= 0x60 ? WT_F32 : WT_F64;
            const u32 b = pop(L, t), a = pop(L, t);
            const u16 k = op == 0x5E || op == 0x64 ? P_FLT : P_FLE;
            push(L, vb_tmp(&L->b, P_ZEXT, 4, 1, vb_tmp(&L->b, k, 1, 2, b, a)), WT_I32);
            return true;
        }
        case 0x67: intrin1(L, WT_I32, WT_I32, "__builtin_clz"); return true;
        case 0x68: intrin1(L, WT_I32, WT_I32, "__builtin_ctz"); return true;
        case 0x69: intrin1(L, WT_I32, WT_I32, "__builtin_popcount"); return true;
        case 0x6A: bin(L, WT_I32, P_ADD); return true;
        case 0x6B: bin(L, WT_I32, P_SUB); return true;
        case 0x6C: bin(L, WT_I32, P_MUL); return true;
        case 0x6D: bin(L, WT_I32, P_SDIV); return true;
        case 0x6E: bin(L, WT_I32, P_UDIV); return true;
        case 0x6F: bin(L, WT_I32, P_SREM); return true;
        case 0x70: bin(L, WT_I32, P_UREM); return true;
        case 0x71: bin(L, WT_I32, P_AND); return true;
        case 0x72: bin(L, WT_I32, P_OR); return true;
        case 0x73: bin(L, WT_I32, P_XOR); return true;
        case 0x74: bin(L, WT_I32, P_SHL); return true;
        case 0x75: bin(L, WT_I32, P_SAR); return true;
        case 0x76: bin(L, WT_I32, P_SHR); return true;
        case 0x77: bin(L, WT_I32, P_ROL); return true;
        case 0x78: bin(L, WT_I32, P_ROR); return true;
        case 0x79: intrin1(L, WT_I64, WT_I64, "__builtin_clzll"); return true;
        case 0x7A: intrin1(L, WT_I64, WT_I64, "__builtin_ctzll"); return true;
        case 0x7B: intrin1(L, WT_I64, WT_I64, "__builtin_popcountll"); return true;
        case 0x7C: bin(L, WT_I64, P_ADD); return true;
        case 0x7D: bin(L, WT_I64, P_SUB); return true;
        case 0x7E: bin(L, WT_I64, P_MUL); return true;
        case 0x7F: bin(L, WT_I64, P_SDIV); return true;
        case 0x80: bin(L, WT_I64, P_UDIV); return true;
        case 0x81: bin(L, WT_I64, P_SREM); return true;
        case 0x82: bin(L, WT_I64, P_UREM); return true;
        case 0x83: bin(L, WT_I64, P_AND); return true;
        case 0x84: bin(L, WT_I64, P_OR); return true;
        case 0x85: bin(L, WT_I64, P_XOR); return true;
        case 0x86: bin(L, WT_I64, P_SHL); return true;
        case 0x87: bin(L, WT_I64, P_SAR); return true;
        case 0x88: bin(L, WT_I64, P_SHR); return true;
        case 0x89: bin(L, WT_I64, P_ROL); return true;
        case 0x8A: bin(L, WT_I64, P_ROR); return true;
        case 0x8B: un(L, WT_F32, P_FABS); return true;
        case 0x8C: un(L, WT_F32, P_FNEG); return true;
        case 0x8D: intrin1(L, WT_F32, WT_F32, "ceilf"); return true;
        case 0x8E: intrin1(L, WT_F32, WT_F32, "floorf"); return true;
        case 0x8F: intrin1(L, WT_F32, WT_F32, "truncf"); return true;
        case 0x90: intrin1(L, WT_F32, WT_F32, "nearbyintf"); return true;
        case 0x91: un(L, WT_F32, P_FSQRT); return true;
        case 0x92: bin(L, WT_F32, P_FADD); return true;
        case 0x93: bin(L, WT_F32, P_FSUB); return true;
        case 0x94: bin(L, WT_F32, P_FMUL); return true;
        case 0x95: bin(L, WT_F32, P_FDIV); return true;
        case 0x96: bin(L, WT_F32, P_FMIN); return true;
        case 0x97: bin(L, WT_F32, P_FMAX); return true;
        case 0x98: intrin2(L, WT_F32, "copysignf"); return true;
        case 0x99: un(L, WT_F64, P_FABS); return true;
        case 0x9A: un(L, WT_F64, P_FNEG); return true;
        case 0x9B: intrin1(L, WT_F64, WT_F64, "ceil"); return true;
        case 0x9C: intrin1(L, WT_F64, WT_F64, "floor"); return true;
        case 0x9D: intrin1(L, WT_F64, WT_F64, "trunc"); return true;
        case 0x9E: intrin1(L, WT_F64, WT_F64, "nearbyint"); return true;
        case 0x9F: un(L, WT_F64, P_FSQRT); return true;
        case 0xA0: bin(L, WT_F64, P_FADD); return true;
        case 0xA1: bin(L, WT_F64, P_FSUB); return true;
        case 0xA2: bin(L, WT_F64, P_FMUL); return true;
        case 0xA3: bin(L, WT_F64, P_FDIV); return true;
        case 0xA4: bin(L, WT_F64, P_FMIN); return true;
        case 0xA5: bin(L, WT_F64, P_FMAX); return true;
        case 0xA6: intrin2(L, WT_F64, "copysign"); return true;
        case 0xA7: convert(L, WT_I64, WT_I32, P_TRUNC); return true;
        case 0xA8: convert(L, WT_F32, WT_I32, P_F2I); return true;
        case 0xA9: trunc_u32(L, WT_F32); return true;
        case 0xAA: convert(L, WT_F64, WT_I32, P_F2I); return true;
        case 0xAB: trunc_u32(L, WT_F64); return true;
        case 0xAC: convert(L, WT_I32, WT_I64, P_SEXT); return true;
        case 0xAD: convert(L, WT_I32, WT_I64, P_ZEXT); return true;
        case 0xAE: case 0xAF: convert(L, WT_F32, WT_I64, P_F2I); return true;
        case 0xB0: case 0xB1: convert(L, WT_F64, WT_I64, P_F2I); return true;
        case 0xB2: convert(L, WT_I32, WT_F32, P_I2F); return true;
        case 0xB3: convert_u(L, WT_I32, WT_F32); return true;
        case 0xB4: convert(L, WT_I64, WT_F32, P_I2F); return true;
        case 0xB5: convert_u(L, WT_I64, WT_F32); return true;
        case 0xB6: convert(L, WT_F64, WT_F32, P_F2F); return true;
        case 0xB7: convert(L, WT_I32, WT_F64, P_I2F); return true;
        case 0xB8: convert_u(L, WT_I32, WT_F64); return true;
        case 0xB9: convert(L, WT_I64, WT_F64, P_I2F); return true;
        case 0xBA: convert_u(L, WT_I64, WT_F64); return true;
        case 0xBB: convert(L, WT_F32, WT_F64, P_F2F); return true;
        // reinterpret: the same bits as the other type. A plain copy would let the float value flow into integer ops
        // and print as arithmetic on the float itself (`a1 >> 16` of a float parameter).
        case 0xBC: intrin1(L, WT_F32, WT_I32, "__float_as_int"); return true;
        case 0xBD: intrin1(L, WT_F64, WT_I64, "__double_as_longlong"); return true;
        case 0xBE: intrin1(L, WT_I32, WT_F32, "__int_as_float"); return true;
        case 0xBF: intrin1(L, WT_I64, WT_F64, "__longlong_as_double"); return true;
        case 0xC0: sext_from(L, WT_I32, 1); return true;
        case 0xC1: sext_from(L, WT_I32, 2); return true;
        case 0xC2: sext_from(L, WT_I64, 1); return true;
        case 0xC3: sext_from(L, WT_I64, 2); return true;
        case 0xC4: sext_from(L, WT_I64, 4); return true;
        // saturating truncations (0xFC 0..7): same as the trapping ones for display
        case WOP_FC + 0: convert(L, WT_F32, WT_I32, P_F2I); return true;
        case WOP_FC + 1: trunc_u32(L, WT_F32); return true;
        case WOP_FC + 2: convert(L, WT_F64, WT_I32, P_F2I); return true;
        case WOP_FC + 3: trunc_u32(L, WT_F64); return true;
        case WOP_FC + 4: case WOP_FC + 5: convert(L, WT_F32, WT_I64, P_F2I); return true;
        case WOP_FC + 6: case WOP_FC + 7: convert(L, WT_F64, WT_I64, P_F2I); return true;
        default: return false;
    }
}

// Memory instructions 0x28..0x3E: (size, value type, signed)
bool memory_op(WL* L, const WasmOp& op, bool off_is_addr) {
    struct M { u8 size, t, sign, st; };
    static const M rows[] = {
        { 4, WT_I32, 0, 0 }, { 8, WT_I64, 0, 0 }, { 4, WT_F32, 0, 0 }, { 8, WT_F64, 0, 0 },      // 28..2B
        { 1, WT_I32, 1, 0 }, { 1, WT_I32, 0, 0 }, { 2, WT_I32, 1, 0 }, { 2, WT_I32, 0, 0 },      // 2C..2F
        { 1, WT_I64, 1, 0 }, { 1, WT_I64, 0, 0 }, { 2, WT_I64, 1, 0 }, { 2, WT_I64, 0, 0 },      // 30..33
        { 4, WT_I64, 1, 0 }, { 4, WT_I64, 0, 0 },                                                  // 34..35
        { 4, WT_I32, 0, 1 }, { 8, WT_I64, 0, 1 }, { 4, WT_F32, 0, 1 }, { 8, WT_F64, 0, 1 },      // 36..39
        { 1, WT_I32, 0, 1 }, { 2, WT_I32, 0, 1 }, { 1, WT_I64, 0, 1 }, { 2, WT_I64, 0, 1 }, { 4, WT_I64, 0, 1 },  // 3A..3E
    };
    if (op.op < 0x28 || op.op > 0x3E) return false;
    const M& m = rows[op.op - 0x28];
    if (op.c) {                                         // another memory (multi-memory): __memory_load(mem, addr)
        const u8 at = mem_ty(L, op.c);
        if (m.st) {
            const u32 val = pop(L, m.t), base = pop(L, at);
            const u32 a[3] = { vb_const(&L->b, op.c, 4), mem_addr_n(L, op.c, base, op.b), vb_resize(&L->b, val, m.size, false) };
            vb_intrin_void(&L->b, "__memory_store", a, 3);
        } else {
            const u32 base = pop(L, at);
            const u32 a[2] = { vb_const(&L->b, op.c, 4), mem_addr_n(L, op.c, base, op.b) };
            const u32 v = vb_intrin(&L->b, "__memory_load", m.size, a, 2, true);
            if (wty_float(m.t)) L->f->vals.data[v].vf |= VF_FLOAT;
            push(L, m.size < wty_size(m.t) ? vb_resize(&L->b, v, wty_size(m.t), m.sign != 0) : v, m.t);
        }
        return true;
    }
    if (m.st) store(L, op, m.size, m.t, off_is_addr);
    else load(L, op, m.size, m.t, m.sign != 0, off_is_addr);
    return true;
}

// Threads proposal (0xFE): atomic loads / stores as plain accesses, read-modify-write and compare-exchange as
// __atomic_* intrinsics returning the old value, wait / notify / fence as intrinsics.
bool atomic_op(WL* L, const WasmOp& op) {
    const u32 k = op.op - WOP_FE;
    const u8 at = L->ptr == 8 ? WT_I64 : WT_I32;
    struct V { u8 size, t; };
    static const V var7[7] = { { 4, WT_I32 }, { 8, WT_I64 }, { 1, WT_I32 }, { 2, WT_I32 }, { 1, WT_I64 }, { 2, WT_I64 }, { 4, WT_I64 } };
    if (k == 0x03) { vb_intrin_void(&L->b, "__atomic_fence", nullptr, 0); return true; }
    if (k <= 0x02) {
        const u32 timeout = k ? pop(L, WT_I64) : NONE;
        const u32 x = pop(L, k == 0x02 ? WT_I64 : WT_I32);
        const u32 addr = mem_addr(L, pop(L, at), op.b, false);
        const u32 a[3] = { addr, x, timeout };
        static const char* const names[3] = { "__builtin_wasm_memory_atomic_notify", "__builtin_wasm_memory_atomic_wait32",
                                              "__builtin_wasm_memory_atomic_wait64" };
        push(L, vb_intrin(&L->b, names[k], 4, a, k ? 3 : 2, true), WT_I32);
        return true;
    }
    if (k >= 0x10 && k <= 0x16) {                       // atomic loads: i32, i64, i32 8u, i32 16u, i64 8u / 16u / 32u
        static const V ld[7] = { { 4, WT_I32 }, { 8, WT_I64 }, { 1, WT_I32 }, { 2, WT_I32 }, { 1, WT_I64 }, { 2, WT_I64 }, { 4, WT_I64 } };
        load(L, op, ld[k - 0x10].size, ld[k - 0x10].t, false, false);
        return true;
    }
    if (k >= 0x17 && k <= 0x1D) {
        const V& v = var7[k - 0x17];
        store(L, op, v.size, v.t, false);
        return true;
    }
    if (k >= 0x1E && k <= 0x4E) {
        const u32 grp = (k - 0x1E) / 7;
        const V& v = var7[(k - 0x1E) % 7];
        static const char* const names[7] = { "__atomic_fetch_add", "__atomic_fetch_sub", "__atomic_fetch_and", "__atomic_fetch_or",
                                              "__atomic_fetch_xor", "__atomic_exchange", "__atomic_compare_exchange" };
        u32 a[3];
        u32 n;
        if (grp == 6) {                                 // cmpxchg: addr expected replacement -> old
            const u32 rep = pop(L, v.t), exp = pop(L, v.t);
            a[1] = vb_resize(&L->b, exp, v.size, false);
            a[2] = vb_resize(&L->b, rep, v.size, false);
            n = 3;
        } else {
            a[1] = vb_resize(&L->b, pop(L, v.t), v.size, false);
            n = 2;
        }
        a[0] = mem_addr(L, pop(L, at), op.b, false);
        const u32 r = vb_intrin(&L->b, names[grp], v.size, a, n, true);
        push(L, v.size < wty_size(v.t) ? vb_resize(&L->b, r, wty_size(v.t), false) : r, v.t);
        return true;
    }
    return false;
}

// SIMD (0xFD): each instruction is an intrinsic named after it (`i32x4.add(a, b)`), its operand / result types from
// the name: shape prefix (v128 / i8x16 ... f64x2) and operation (load / store / splat / extract_lane / replace_lane /
// shifts / tests / unary / binary / ternary).
bool simd_op(WL* L, const WasmOp& op, const u8* p) {
    const char* name = wasm_op_name(op.op);
    if (!name) return false;
    const char* dot = strchr(name, '.');
    if (!dot) return false;
    const char* o = dot + 1;
    auto starts = [&](const char* s) { return !strncmp(o, s, strlen(s)); };
    auto has = [&](const char* s) { return strstr(o, s) != nullptr; };
    // scalar type of a lane of the shape
    u8 lane = WT_I32;
    if (!strncmp(name, "i64x2", 5)) lane = WT_I64;
    else if (!strncmp(name, "f32x4", 5)) lane = WT_F32;
    else if (!strncmp(name, "f64x2", 5)) lane = WT_F64;
    const u8 at = L->ptr == 8 ? WT_I64 : WT_I32;
    if (starts("load") || starts("store")) {
        const bool store = starts("store");
        const bool lane_op = has("_lane");
        u32 v = NONE;
        if (store || lane_op) v = pop(L, WT_V128);
        const u32 addr = mem_addr(L, pop(L, at), op.b, false);
        u32 a[3] = { addr, v, vb_const(&L->b, (u64)op.bt, 4) };
        const u32 n = lane_op ? 3 : (v != NONE ? 2 : 1);
        if (store) vb_intrin_void(&L->b, name, a, n);
        else push(L, vb_intrin(&L->b, name, 16, a, n, true), WT_V128);
        return true;
    }
    if (starts("const") || starts("shuffle")) {
        u64 lo = 0, hi = 0;
        if (op.vec_off + 16 <= op.len) { memcpy(&lo, p + op.vec_off, 8); memcpy(&hi, p + op.vec_off + 8, 8); }
        if (starts("const")) {
            const u32 a[2] = { vb_const(&L->b, lo, 8), vb_const(&L->b, hi, 8) };
            push(L, vb_intrin(&L->b, name, 16, a, 2, false), WT_V128);
            return true;
        }
        const u32 b = pop(L, WT_V128), a0 = pop(L, WT_V128);
        const u32 a[4] = { a0, b, vb_const(&L->b, lo, 8), vb_const(&L->b, hi, 8) };
        push(L, vb_intrin(&L->b, name, 16, a, 4, false), WT_V128);
        return true;
    }
    if (starts("splat")) {
        const u32 a[1] = { pop(L, lane) };
        push(L, vb_intrin(&L->b, name, 16, a, 1, false), WT_V128);
        return true;
    }
    if (starts("extract_lane")) {
        const u32 a[2] = { pop(L, WT_V128), vb_const(&L->b, op.a, 4) };
        push(L, vb_intrin(&L->b, name, wty_size(lane), a, 2, false), lane);
        return true;
    }
    if (starts("replace_lane")) {
        const u32 x = pop(L, lane), v = pop(L, WT_V128);
        const u32 a[3] = { v, vb_const(&L->b, op.a, 4), x };
        push(L, vb_intrin(&L->b, name, 16, a, 3, false), WT_V128);
        return true;
    }
    if (starts("any_true") || starts("all_true") || starts("bitmask")) {
        const u32 a[1] = { pop(L, WT_V128) };
        push(L, vb_intrin(&L->b, name, 4, a, 1, false), WT_I32);
        return true;
    }
    if (starts("shl") || starts("shr_")) {
        const u32 c = pop(L, WT_I32), v = pop(L, WT_V128);
        const u32 a[2] = { v, c };
        push(L, vb_intrin(&L->b, name, 16, a, 2, false), WT_V128);
        return true;
    }
    const bool ternary = starts("bitselect") || has("madd") || has("nmadd") || has("laneselect") || has("_add");
    const bool unary = !ternary && (starts("not") || starts("abs") || starts("neg") || starts("popcnt") || starts("sqrt") ||
                                    starts("ceil") || starts("floor") || starts("trunc") || starts("nearest") ||
                                    starts("extend") || starts("convert") || starts("demote") || starts("promote") ||
                                    starts("extadd") || starts("relaxed_trunc"));
    const u32 n = ternary ? 3 : unary ? 1 : 2;
    u32 a[3];
    for (u32 i = n; i-- > 0;) a[i] = pop(L, WT_V128);
    push(L, vb_intrin(&L->b, name, 16, a, n, false), WT_V128);
    return true;
}

// ---- control ----

// Branch to label depth `depth`: spills the values it carries.
void spill_to_label(WL* L, u64 depth) {
    if (depth >= L->ctrl.count) return;
    const Frame& fr = L->ctrl.data[L->ctrl.count - 1 - depth];
    spill(L, fr, fr.op == 0x03);
}

// `end` / `else` / `catch` of the innermost frame: the arm's results into the frame's label slots.
void end_arm(WL* L) {
    if (!L->ctrl.count) return;
    const Frame& fr = L->ctrl.data[L->ctrl.count - 1];
    if (fr.op != 0x03) spill(L, fr, false);
}

void lift_end(WL* L, bool block_start) {
    if (!L->ctrl.count) return;
    Frame fr = L->ctrl.data[L->ctrl.count - 1];
    if (fr.op == 0) {                                  // function end: return
        if (!L->unreach) {
            u32 v = NONE;
            if (fr.nr) {
                const u8 t = fr.tfirst + fr.np < L->types.count ? L->types.data[fr.tfirst + fr.np] : WT_I32;
                if (fr.nr > 1) pir_warn(L->f, "multi-value results: only the first is returned");
                // the first result sits deepest
                const Ent e = peek(L, fr.nr - 1);
                v = e.v != NONE ? vb_resize(&L->b, e.v, wty_size(t), false) : vb_const(&L->b, 0, wty_size(t));
            }
            vb_ret(&L->b, v);
        }
        L->unreach = true;
        --L->ctrl.count;
        return;
    }
    // When `end` starts a block, any falling-through predecessor already spilled its arm results before the merge.
    if (!block_start) end_arm(L);
    L->stk.count = fr.height < L->stk.count ? fr.height : L->stk.count;
    L->saved.count = fr.pfirst;
    --L->ctrl.count;
    L->unreach = fr.dead;
    if (fr.op == 0x03) {                               // loop end: its results stay as they are (no label here)
        reload(L, fr, false);
        return;
    }
    reload(L, fr, false);
}

void lift_else(WL* L, bool is_catch, u32 tag) {
    if (!L->ctrl.count) return;
    end_arm(L);
    Frame& fr = L->ctrl.data[L->ctrl.count - 1];
    L->stk.count = fr.height < L->stk.count ? fr.height : L->stk.count;
    L->unreach = fr.dead;
    fr.else_seen = 1;
    if (!is_catch) {
        for (u32 i = 0; i < fr.np && fr.pfirst + i < L->saved.count; ++i) {
            const u32 v = L->saved.data[fr.pfirst + i];
            push(L, v != NONE ? v : vb_const(&L->b, 0, 4), fr.tfirst + i < L->types.count ? L->types.data[fr.tfirst + i] : WT_I32);
        }
        return;
    }
    // Legacy catch / catch_all: defer emitting __exception_arg to the start of the handler block (next block) so
    // the values dominate the handler instead of being emitted in the catch jump block.
    L->has_pending_catch = true;
    L->pending_catch_tag = tag;
}

void push_pending_catch(WL* L) {
    if (!L->has_pending_catch) return;
    const u32 tag = L->pending_catch_tag;
    L->has_pending_catch = false;
    L->pending_catch_tag = VM_NONE;
    if (tag == VM_NONE || tag >= L->w->tag_count) return;
    const u32 ty = L->w->tags[tag].type;
    if (ty >= L->w->type_count || L->w->types[ty].form != WTF_FUNC) return;
    const WasmType& t = L->w->types[ty];
    for (u32 i = 0; i < t.params && (u64)t.first + i < L->w->val_count; ++i) {
        const u8 vt = wty(L->w->vals[t.first + i]);
        const u32 a[1] = { vb_const(&L->b, i, 4) };
        push(L, vb_intrin(&L->b, "__exception_arg", wty_size(vt), a, 1, true), vt);
    }
}

void lift_try_table(WL* L, const WasmOp& op, const u8* p) {
    // Decode catch clauses (kind, tag, label) and spill tag payload (+ exnref for kinds 1/3) into target label's
    // slot_loc before pushing the try_table frame (labels are relative to enclosing frames outside try_table).
    if (!L->unreach) {
        VmReader r = vr_make(p, op.len, op.vec_off);
        for (u32 i = 0; i < op.vec_count && !r.bad; ++i) {
            const u8 kind = vr_u8(&r);
            const u32 tag = kind < 2 ? vr_uleb32(&r) : 0;
            const u32 label = vr_uleb32(&r);
            if (r.bad || label >= L->ctrl.count) continue;
            const Frame& tfr = L->ctrl.data[L->ctrl.count - 1 - label];
            const bool loop_lbl = tfr.op == 0x03;
            const u32 tn = loop_lbl ? tfr.np : tfr.nr;
            const u32 tf = loop_lbl ? tfr.tfirst : tfr.tfirst + tfr.np;
            u32 slot_i = 0;
            if (kind < 2 && tag < L->w->tag_count) {
                const u32 ty = L->w->tags[tag].type;
                if (ty < L->w->type_count && L->w->types[ty].form == WTF_FUNC) {
                    const WasmType& wt = L->w->types[ty];
                    for (u32 k = 0; k < wt.params && slot_i < tn && (u64)wt.first + k < L->w->val_count; ++k, ++slot_i) {
                        const u8 vt = tf + slot_i < L->types.count ? L->types.data[tf + slot_i] : wty(L->w->vals[wt.first + k]);
                        const u32 loc = slot_loc(L, tfr.height + slot_i, vt);
                        if (loc == NONE) continue;
                        const u32 a[1] = { vb_const(&L->b, k, 4) };
                        vb_copy_to(&L->b, L->f->locs.data[loc].val, vb_intrin(&L->b, "__exception_arg", wty_size(vt), a, 1, true));
                    }
                }
            }
            if ((kind == 1 || kind == 3) && slot_i < tn) {
                const u8 vt = tf + slot_i < L->types.count ? L->types.data[tf + slot_i] : WT_REF;
                const u32 loc = slot_loc(L, tfr.height + slot_i, vt);
                if (loc != NONE)
                    vb_copy_to(&L->b, L->f->locs.data[loc].val, vb_intrin(&L->b, "__exception_ref", wty_size(vt), nullptr, 0, true));
            }
        }
    }
    push_frame(L, 0x1F, op);
}

// br_table: label depths -> target rvas (default last), spilling into every distinct label.
void lift_br_table(WL* L, const WasmOp& op, const u8* p) {
    const u32 idx = pop(L, WT_I32);
    VmReader r = vr_make(p, op.len, op.vec_off);
    const u32 n = op.vec_count < 4096 ? op.vec_count : 4096;
    Rva* targets = arena_push_array<Rva>(&L->f->dc->arena, n + 1);
    u64* depths = arena_push_array<u64>(&L->f->dc->arena, n + 1);
    if (!targets || !depths) { L->ok = false; return; }
    for (u32 i = 0; i <= n; ++i) {
        depths[i] = i < n ? vr_uleb32(&r) : op.a;
        targets[i] = wasm_branch_target(L->w, L->wf, L->b.at, depths[i]);
        bool seen = false;
        for (u32 k = 0; k < i && !seen; ++k) seen = depths[k] == depths[i];
        if (!seen) spill_to_label(L, depths[i]);
    }
    vb_switch(&L->b, idx, targets, n, targets[n]);
    L->unreach = true;
}

// ---- one instruction ----

// The structured block starting at rva has an `else` (if) / handler (try).
bool has_mid(WL* L, Rva rva) {
    const WasmInfo* w = L->w;
    const WasmFunc* wf = L->wf;
    if (!wf->blk_count || (u64)wf->first_blk + wf->blk_count > w->blk_count) return false;
    u32 lo = 1, hi = wf->blk_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (w->blks[wf->first_blk + mid].start < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < wf->blk_count && w->blks[wf->first_blk + lo].start == rva && w->blks[wf->first_blk + lo].mid != RVA_NONE;
}

void lift_insn(WL* L, Rva rva, u32 avail, u8 flow, bool block_start) {
    const u8* p = L->img->mem + rva;
    WasmOp op;
    if (!wasm_decode_op(p, avail, &op)) { fail(L, "undecodable instruction%s", "", rva); return; }
    L->b.at = rva;
    // control instructions keep the control stack even in unreachable code
    switch (op.op) {
        case 0x02: case 0x03: case 0x06:               // block / loop / try
            push_frame(L, (u8)op.op, op);
            if (op.op == 0x03 && !L->unreach && L->ctrl.data[L->ctrl.count - 1].np) {
                // loop parameters: written before the head (at the end of the previous block when the loop starts a
                // block, else here), read at the head
                const Frame fr = L->ctrl.data[L->ctrl.count - 1];
                if (!block_start) spill(L, fr, true);
                L->stk.count = fr.height;
                reload(L, fr, true);
            }
            return;
        case 0x1F: lift_try_table(L, op, p); return;
        case 0x04: {                                   // if
            const u32 c = L->unreach ? NONE : pop(L, WT_I32);
            push_frame(L, 0x04, op);
            if (L->unreach) return;
            const Frame& fr = L->ctrl.data[L->ctrl.count - 1];
            if (flow == FLOW_JCC) {
                // taken = condition false (to else + 1 / end); without an else the parameters are the results
                if (fr.nr && !has_mid(L, rva)) spill(L, fr, false);
                vb_cbranch(&L->b, vb_tmp(&L->b, P_EQ, 1, 2, c, vb_const(&L->b, 0, 4)));
            }
            return;
        }
        case 0x05: lift_else(L, false, VM_NONE); return;
        case 0x07: lift_else(L, true, (u32)op.a); return;
        case 0x19: lift_else(L, true, VM_NONE); return;
        case 0x0B: case 0x18: lift_end(L, block_start); return;    // end / delegate
        default: break;
    }
    if (L->unreach) return;
    switch (op.op) {
        case 0x00: {                                   // unreachable
            vb_intrin_void(&L->b, "__builtin_trap", nullptr, 0);
            L->unreach = true;
            return;
        }
        case 0x01: return;                             // nop
        case 0x08: {                                   // throw tag (arguments = the tag's parameters)
            u32 args[16];
            u32 n = 0;
            u8 rt[1];
            if (op.a < L->w->tag_count) pop_args(L, L->w->tags[op.a].type, args + 1, 14, &n, rt, 0);
            args[0] = vb_const(&L->b, op.a, 4);
            vb_intrin_void(&L->b, "__wasm_throw", args, n + 1);
            L->unreach = true;
            return;
        }
        case 0x09: case 0x0A: {                        // rethrow / throw_ref
            if (op.op == 0x0A) pop(L, WT_REF);
            vb_intrin_void(&L->b, "__wasm_rethrow", nullptr, 0);
            L->unreach = true;
            return;
        }
        case 0x0C:                                     // br
            spill_to_label(L, op.a);
            if (flow == FLOW_JMP) vb_branch(&L->b);
            L->unreach = true;
            return;
        case 0x0D: {                                   // br_if
            const u32 c = pop(L, WT_I32);
            spill_to_label(L, op.a);
            if (flow == FLOW_JCC) vb_cbranch(&L->b, c);
            return;
        }
        case 0x0E: lift_br_table(L, op, p); return;
        case 0x0F: {                                   // return
            const Frame& fn = L->ctrl.data[0];
            u32 v = NONE;
            if (fn.nr) {
                const u8 t = fn.tfirst + fn.np < L->types.count ? L->types.data[fn.tfirst + fn.np] : WT_I32;
                const Ent e = peek(L, fn.nr - 1);
                v = e.v != NONE ? vb_resize(&L->b, e.v, wty_size(t), false) : vb_const(&L->b, 0, wty_size(t));
            }
            vb_ret(&L->b, v);
            L->unreach = true;
            return;
        }
        case 0x10: case 0x12: {                        // call / return_call
            VmInsn vi;
            const Rva target = isa_decode(&L->ictx, ISA_WASM, rva, &vi) ? vi.target : RVA_NONE;
            call_direct(L, (u32)op.a, target, op.op == 0x12);
            return;
        }
        case 0x11: case 0x13: call_indirect(L, (u32)op.a, (u32)op.b, op.op == 0x13); return;
        case 0x1A: pop(L, peek(L, 0).t); return;      // drop
        case 0x1B: case 0x1C: {                        // select
            const u32 c = pop(L, WT_I32);
            const u8 t = peek(L, 0).t;
            const u32 b = pop(L, t), a = pop(L, t);
            const u32 cb = vb_tmp(&L->b, P_NE, 1, 2, c, vb_const(&L->b, 0, 4));
            push(L, vb_tmp(&L->b, P_SELECT, wty_size(t), 3, cb, a, b), t);
            return;
        }
        case 0x20: case 0x21: case 0x22: {             // local.get / set / tee
            if (op.a >= L->nlocals) { fail(L, "bad local%s", "", rva); return; }
            const u32 loc = L->local_loc[op.a];
            const u8 t = L->local_ty[op.a];
            if (op.op == 0x20) {
                if (L->lstack[op.a] != NONE) { push(L, pir_stack_const(L->f, (i64)L->f->vals.data[L->lstack[op.a]].c, wty_size(t)), t); return; }
                push(L, vb_read(&L->b, loc), t);
                return;
            }
            const u32 v = pop(L, t);
            // a frame pointer: set once, at function level (dominates everything after it), to a stack offset; its
            // reads become that offset, so the local itself is never written (no frame address in a variable)
            L->lstack[op.a] = L->lsets[op.a] == 1 && L->ctrl.count == 1 && pir_is_stack_const(L->f, v) ? v : NONE;
            if (L->lstack[op.a] == NONE) vb_copy_to(&L->b, L->f->locs.data[loc].val, v);
            if (op.op == 0x22) push(L, v, t);
            return;
        }
        case 0x23: global_access(L, (u32)op.a, false); return;
        case 0x24: global_access(L, (u32)op.a, true); return;
        case 0x25: {                                   // table.get
            const u32 a[2] = { vb_const(&L->b, op.a, 4), pop(L, WT_I32) };
            push(L, vb_intrin(&L->b, "__table_get", 4, a, 2, true), WT_REF);
            return;
        }
        case 0x26: {                                   // table.set
            const u32 v = pop(L, WT_REF), i = pop(L, WT_I32);
            const u32 a[3] = { vb_const(&L->b, op.a, 4), i, v };
            vb_intrin_void(&L->b, "__table_set", a, 3);
            return;
        }
        case 0x3F: {                                   // memory.size
            const u8 mt = mem_ty(L, op.a);
            const u32 a[1] = { vb_const(&L->b, op.a, 4) };
            push(L, vb_intrin(&L->b, "__builtin_wasm_memory_size", wty_size(mt), a, 1, true), mt);
            return;
        }
        case 0x40: {                                   // memory.grow
            const u8 mt = mem_ty(L, op.a);
            const u32 n = pop(L, mt);
            const u32 a[2] = { vb_const(&L->b, op.a, 4), n };
            push(L, vb_intrin(&L->b, "__builtin_wasm_memory_grow", wty_size(mt), a, 2, true), mt);
            return;
        }
        case 0x41: case 0x42: {                        // i32 / i64.const (data addresses flagged by the decoder)
            VmInsn vi;
            const bool addr = L->w->mem_base != RVA_NONE && isa_decode(&L->ictx, ISA_WASM, rva, &vi) && vi.ref != RVA_NONE &&
                              vi.ref_kind == VACC_OFFSET;
            const u8 t = op.op == 0x41 ? WT_I32 : WT_I64;
            push(L, vb_const_flag(&L->b, op.a, wty_size(t), addr ? VF_MEM : 0), t);
            return;
        }
        case 0x43: push(L, vb_const_flag(&L->b, op.a, 4, VF_FLOAT), WT_F32); return;
        case 0x44: push(L, vb_const_flag(&L->b, op.a, 8, VF_FLOAT), WT_F64); return;
        case 0xD0: push(L, vb_const(&L->b, 0, 4), WT_REF); return;    // ref.null
        case 0xD1: {                                   // ref.is_null
            const u32 a = pop(L, WT_REF);
            push(L, vb_tmp(&L->b, P_ZEXT, 4, 1, vb_tmp(&L->b, P_EQ, 1, 2, a, vb_const(&L->b, 0, 4))), WT_I32);
            return;
        }
        case 0xD2: {                                   // ref.func
            const WasmInfo* w = L->w;
            Rva code = RVA_NONE;
            if (op.a < w->func_count && w->funcs[op.a].method != VM_NONE && w->funcs[op.a].method < L->mod->method_count)
                code = L->mod->methods[w->funcs[op.a].method].code;
            push(L, code != RVA_NONE ? vb_const_flag(&L->b, L->img->base + code, 4, VF_RVA) : vb_const(&L->b, op.a, 4), WT_REF);
            return;
        }
        case WOP_FC + 8: {                             // memory.init data, mem
            const u8 dt = mem_ty(L, op.b);
            const u32 n = pop(L, WT_I32), s = pop(L, WT_I32), d = pop(L, dt);
            const u32 a[4] = { d, vb_const(&L->b, op.a, 4), s, n };
            vb_intrin_void(&L->b, "__builtin_wasm_memory_init", a, 4);
            return;
        }
        case WOP_FC + 9: {                             // data.drop
            const u32 a[1] = { vb_const(&L->b, op.a, 4) };
            vb_intrin_void(&L->b, "__builtin_wasm_data_drop", a, 1);
            return;
        }
        case WOP_FC + 10: {                            // memory.copy dst_mem, src_mem: dst src n
            const u8 dt = mem_ty(L, op.a), st = mem_ty(L, op.b);
            const u8 nt = (dt == WT_I64 && st == WT_I64) ? WT_I64 : WT_I32;
            const u32 n = pop(L, nt), s = pop(L, st), d = pop(L, dt);
            const u32 a[3] = { d, s, n };
            vb_intrin_void(&L->b, "memmove", a, 3);
            return;
        }
        case WOP_FC + 11: {                            // memory.fill mem: dst val n
            const u8 at = mem_ty(L, op.a);
            const u32 n = pop(L, at), v = pop(L, WT_I32), d = pop(L, at);
            const u32 a[3] = { d, v, n };
            vb_intrin_void(&L->b, "memset", a, 3);
            return;
        }
        case WOP_FC + 12: case WOP_FC + 14: {          // table.init elem table / table.copy dst src: d s n
            const u32 n = pop(L, WT_I32), sr = pop(L, WT_I32), d = pop(L, WT_I32);
            const u32 a[5] = { vb_const(&L->b, op.a, 4), vb_const(&L->b, op.b, 4), d, sr, n };
            vb_intrin_void(&L->b, op.op == WOP_FC + 12 ? "__table_init" : "__table_copy", a, 5);
            return;
        }
        case WOP_FC + 13: {                            // elem.drop
            const u32 a[1] = { vb_const(&L->b, op.a, 4) };
            vb_intrin_void(&L->b, "__elem_drop", a, 1);
            return;
        }
        case WOP_FC + 17: {                            // table.fill table: i val n
            const u32 n = pop(L, WT_I32), v = pop(L, WT_REF), i = pop(L, WT_I32);
            const u32 a[4] = { vb_const(&L->b, op.a, 4), i, v, n };
            vb_intrin_void(&L->b, "__table_fill", a, 4);
            return;
        }
        case WOP_FC + 15: {                            // table.grow
            const u32 n = pop(L, WT_I32), v = pop(L, WT_REF);
            const u32 a[3] = { vb_const(&L->b, op.a, 4), v, n };
            push(L, vb_intrin(&L->b, "__table_grow", 4, a, 3, true), WT_I32);
            return;
        }
        case WOP_FC + 16: {                            // table.size
            const u32 a[1] = { vb_const(&L->b, op.a, 4) };
            push(L, vb_intrin(&L->b, "__table_size", 4, a, 1, true), WT_I32);
            return;
        }
        default: break;
    }
    if (op.op >= 0x28 && op.op <= 0x3E) {
        VmInsn vi;
        const bool addr = isa_decode(&L->ictx, ISA_WASM, rva, &vi) && vi.ref != RVA_NONE;
        memory_op(L, op, addr);
        return;
    }
    if (numeric(L, op.op)) return;
    if (op.op >= WOP_FE && op.op < WOP_FE + 0x50 && atomic_op(L, op)) return;
    if (op.op >= WOP_FD && op.op < WOP_FD + WOP_FD_MAX && simd_op(L, op, p)) return;
    const char* name = wasm_op_name(op.op);
    fail(L, "unsupported instruction %s", name ? name : "?", rva);
}

// Locals: parameters from the type, then the declared runs.
bool read_locals(WL* L, const WasmType& ty) {
    const WasmInfo* w = L->w;
    const WasmFunc* wf = L->wf;
    u32 declared = 0;
    VmReader r = vr_make(L->img->mem, L->img->mem_size, wf->local_decl);
    const u32 runs = vr_uleb32(&r);
    struct Run { u32 n; u8 t; };
    Run* rs = arena_push_array<Run>(&L->f->dc->arena, runs < 4096 ? runs + 1 : 4097);
    if (!rs || r.bad || runs > 4096) return false;
    for (u32 i = 0; i < runs; ++i) {
        rs[i].n = vr_uleb32(&r);
        WasmVal v;
        if (!wasm_read_val(&r, &v) || r.bad) return false;
        rs[i].t = wty(v);
        if (rs[i].n > MAX_LOCALS - declared) return false;
        declared += rs[i].n;
    }
    if (ty.params > MAX_LOCALS || declared > MAX_LOCALS - ty.params) return false;
    L->nparams = ty.params;
    L->nlocals = ty.params + declared;
    L->local_loc = arena_push_array<u32>(&L->f->dc->arena, L->nlocals + 1);
    L->local_ty = arena_push_array<u8>(&L->f->dc->arena, L->nlocals + 1);
    if (!L->local_loc || !L->local_ty) return false;
    u32 k = 0;
    for (u32 i = 0; i < ty.params; ++i, ++k) L->local_ty[k] = wty(w->vals[ty.first + i]);
    for (u32 i = 0; i < runs; ++i)
        for (u32 j = 0; j < rs[i].n; ++j) L->local_ty[k++] = rs[i].t;
    for (u32 i = 0; i < L->nlocals; ++i) L->local_loc[i] = pir_loc(L->f, LS_VAR, 0, wty_size(L->local_ty[i]), (i32)i);
    return true;
}

// The function's wasm type, or null.
const WasmType* func_type(const WasmInfo* w, u32 fidx) {
    if (!w || fidx >= w->func_count) return nullptr;
    const u32 t = w->funcs[fidx].type;
    if (t >= w->type_count) return nullptr;
    const WasmType& ty = w->types[t];
    if (ty.form != WTF_FUNC || (u64)ty.first + ty.params + ty.results > w->val_count) return nullptr;
    return &ty;
}

const char* c_type(u8 t) {
    switch (t) {
        case WT_I32: return "int";
        case WT_I64: return "__int64";
        case WT_F32: return "float";
        case WT_F64: return "double";
        case WT_V128: return "v128_t";
        default: return "void *";
    }
}

struct FbVar {
    i32 off;
    const char* name;
    const char* type;
    u32 size;
};

// Canonical C type name for a DWARF type so emit.cpp's int_type_text() recognizes signedness and width
// (typedefs like `u32`/`i32` and top-level qualifiers are peeled to standard C names).
bool dwarf_wasm_type(const Dwarf* dw, u32 tid, u32 ptr_size, u32* out_size, bool* out_float, char* buf, u32 cap,
                     u32 depth = 0) {
    if (!dw || depth > 16 || !cap) return false;
    buf[0] = 0;
    if (out_size) *out_size = 0;
    if (out_float) *out_float = false;
    for (u32 guard = 0; guard < 32 && tid != DW_NONE && tid < dw->type_count; ++guard) {
        const DwType& dt = dw->types[tid];
        if (dt.kind == DWT_CONST || dt.kind == DWT_VOLATILE || dt.kind == DWT_RESTRICT ||
            dt.kind == DWT_ATOMIC || dt.kind == DWT_TYPEDEF) {
            tid = dt.target;
            continue;
        }
        break;
    }
    if (tid == DW_NONE || tid >= dw->type_count) return false;
    const DwType& dt = dw->types[tid];
    switch (dt.kind) {
        case DWT_BASE: {
            // DWARF DW_ATE_*: 2 boolean, 4 float, 5 signed, 6 signed_char, 7 unsigned, 8 unsigned_char
            const char* name = nullptr;
            if (dt.encoding == 4) {
                if (dt.size == 4) name = "float";
                else if (dt.size == 8) name = "double";
                if (out_float) *out_float = true;
            } else if (dt.encoding == 2 && dt.size == 1) {
                name = "bool";
            } else {
                const bool uns = dt.encoding == 7 || dt.encoding == 8;
                switch (dt.size) {
                    case 1: name = uns ? "unsigned __int8" : "char"; break;
                    case 2: name = uns ? "unsigned __int16" : "__int16"; break;
                    case 4: name = uns ? "unsigned int" : "int"; break;
                    case 8: name = uns ? "unsigned __int64" : "__int64"; break;
                    default: break;
                }
            }
            if (!name) return false;
            if (out_size) *out_size = (u32)dt.size;
            snprintf(buf, cap, "%s", name);
            return true;
        }
        case DWT_ENUM: {
            if (dt.target != DW_NONE && dwarf_wasm_type(dw, dt.target, ptr_size, out_size, out_float, buf, cap, depth + 1))
                return true;
            const bool uns = dt.encoding == 7;
            const char* name = dt.size == 1 ? (uns ? "unsigned __int8" : "char")
                             : dt.size == 2 ? (uns ? "unsigned __int16" : "__int16")
                             : dt.size == 4 ? (uns ? "unsigned int" : "int")
                             : dt.size == 8 ? (uns ? "unsigned __int64" : "__int64") : nullptr;
            if (!name) return false;
            if (out_size) *out_size = (u32)dt.size;
            snprintf(buf, cap, "%s", name);
            return true;
        }
        case DWT_POINTER: {
            char inner[96];
            u32 isz = 0;
            bool isf = false;
            bool is_const = false;
            u32 pt = dt.target;
            for (u32 guard = 0; guard < 16 && pt != DW_NONE && pt < dw->type_count; ++guard) {
                const u8 pk = dw->types[pt].kind;
                if (pk == DWT_CONST) { is_const = true; pt = dw->types[pt].target; continue; }
                if (pk == DWT_VOLATILE || pk == DWT_RESTRICT || pk == DWT_ATOMIC || pk == DWT_TYPEDEF) {
                    pt = dw->types[pt].target;
                    continue;
                }
                break;
            }
            if (pt == DW_NONE || !dwarf_wasm_type(dw, pt, ptr_size, &isz, &isf, inner, sizeof(inner), depth + 1))
                snprintf(inner, sizeof(inner), "void");
            if (out_size) *out_size = dt.size ? (u32)dt.size : ptr_size;
            snprintf(buf, cap, "%s%s *", is_const ? "const " : "", inner);
            return true;
        }
        default: {
            dwarf_type_name(dw, tid, buf, cap);
            if (!buf[0] || !strcmp(buf, "void")) return false;
            if (out_size) *out_size = (u32)dt.size;
            return true;
        }
    }
}

void frame_slots_to_locations(PirFunc* f, PirVmInfo* vm, u32 var_base, const FbVar* fb_vars, u32 fb_count);

// True when `blk_start` lies inside a legacy `try ... delegate d` whose target is strictly outer to `try_start`
// (or the function body), meaning the `try` at `try_start` is bypassed by the `delegate`.
bool delegate_bypasses(const WasmInfo* w, const WasmFunc* wf, const u8* mem, u32 mem_size, Rva blk_start, Rva try_start) {
    u32 k = wasm_blk_at(w, wf, blk_start);
    for (u32 guard = 0; guard < 1024 && k != VM_NONE && k != wf->first_blk; ++guard) {
        const WasmBlk& b = w->blks[k];
        if (b.op == 0x06 && b.mid == RVA_NONE && b.end != RVA_NONE && b.end < mem_size && mem[b.end] == 0x18 &&
            blk_start > b.start && blk_start < b.end) {
            WasmOp dop;
            if (wasm_decode_op(mem + b.end, mem_size - b.end, &dop) && dop.op == 0x18) {
                u32 tgt = b.parent;
                for (u64 d = 0; d < dop.a && tgt != VM_NONE; ++d) tgt = w->blks[tgt].parent;
                if (tgt == VM_NONE || tgt == wf->first_blk) return true;
                if (try_start > w->blks[tgt].start) return true;
            }
        }
        k = b.parent;
    }
    return false;
}

bool wasm_lift(PirFunc* f, Decompiler* dc, u32 func) {
    const Analysis* a = dc->an;
    WL L = {};
    const WlGuard guard = { &L };
    L.f = f;
    L.a = a;
    L.img = &a->prog->img;
    L.mod = L.img->vm;
    L.w = wasm_info(L.mod);
    L.fn = &a->funcs[func];
    L.func = func;
    L.ok = true;
    L.pending_catch_tag = VM_NONE;
    if (!L.w) { pir_warn(f, "no wasm module"); return false; }
    const u32 method = vm_method_starting(L.mod, L.fn->start);
    if (method == VM_NONE) { pir_warn(f, "no wasm method at function start"); return false; }
    L.wfunc = wasm_func_of_method(L.w, method);
    const WasmType* ty = func_type(L.w, L.wfunc);
    if (!ty) { pir_warn(f, "function type unknown"); return false; }
    L.wf = &L.w->funcs[L.wfunc];
    L.ptr = L.w->addr64 ? 8 : 4;
    f->ptr = L.ptr;
    f->cc = vl_cc(L.ptr);
    L.ictx.img = L.img;
    L.ictx.mod = L.mod;
    L.ictx.method = method;
    L.ictx.func = L.fn->start;
    L.ictx.func_size = L.fn->end - L.fn->start;
    L.ictx.cs_base = X86_CS_UNKNOWN;
    L.ictx.version = L.mod->version;

    vb_init(&L.b, f);
    if (!read_locals(&L, *ty)) { pir_warn(f, "bad locals declaration"); return false; }
    // shadow stack: detected __stack_pointer global (named or stripped heuristic) and per-local set counts
    L.sp_global = L.w->sp_global;
    L.sp_val = L.sp_global != VM_NONE ? pir_stack_const(f, 0, L.ptr) : NONE;
    L.min_sp_off = 0;
    L.lstack = arena_push_array<u32>(&dc->arena, L.nlocals + 1);
    L.lsets = arena_push_array<u8>(&dc->arena, L.nlocals + 1);
    if (!L.lstack || !L.lsets) return false;
    for (u32 i = 0; i <= L.nlocals; ++i) { L.lstack[i] = NONE; L.lsets[i] = 0; }
    for (u32 b = 0; b < L.fn->block_count; ++b) {
        const Block& blk = a->blocks[L.fn->first_block + b];
        for (u32 k = 0; k < blk.insn_count; ++k) {
            const Insn& in = a->insns[blk.first_insn + k];
            if (in.mnemonic != 0x21 && in.mnemonic != 0x22) continue;
            WasmOp op;
            if (wasm_decode_op(L.img->mem + in.rva, L.fn->end - in.rva, &op) && op.a < L.nlocals && L.lsets[op.a] < 255) ++L.lsets[op.a];
        }
    }

    // Blocks = the analysis blocks.
    const u32 nb = L.fn->block_count;
    if (!nb) { pir_warn(f, "no blocks"); return false; }
    if (!vec_reserve(&f->blocks, nb + 2)) return false;
    for (u32 b = 0; b < nb; ++b) {
        PirBlock* pb = vec_push(&f->blocks);
        memset(pb, 0, sizeof(*pb));
        pb->start = a->blocks[L.fn->first_block + b].start;
    }
    const u32 orig_entry = L.fn->entry_block - L.fn->first_block < nb ? L.fn->entry_block - L.fn->first_block : 0;
    f->entry = orig_entry;

    // Entry local zero-inits: if a branch jumps back to the entry block (loop at instruction 0), place them in a
    // synthetic prologue block before orig_entry so they run once.
    const u32 pro = vl_prologue_begin(&L.b, a, func, orig_entry);
    if (pro != NONE) {
        for (u32 i = L.nparams; i < L.nlocals; ++i)
            vb_copy_to(&L.b, f->locs.data[L.local_loc[i]].val, vb_const(&L.b, 0, wty_size(L.local_ty[i])));
        vl_prologue_end(&L.b, pro, orig_entry);
    }

    // PirVmInfo: parameter / local names from the name section, parameter types from the signature.
    PirVmInfo* vm = arena_push_array<PirVmInfo>(&dc->arena, 1);
    const char** names = arena_push_array<const char*>(&dc->arena, L.nlocals + 1);
    const char** types = arena_push_array<const char*>(&dc->arena, L.nlocals + 1);
    if (!vm || !names || !types) return false;
    memset(vm, 0, sizeof(*vm));
    for (u32 i = 0; i < L.nlocals; ++i) {
        const u32 id = wasm_local_name(L.w, L.wfunc, i);
        names[i] = id ? vm_str(L.mod, id) : nullptr;
        types[i] = wty_float(L.local_ty[i]) || L.local_ty[i] == WT_V128 ? c_type(L.local_ty[i]) : nullptr;
    }
    vm->types = types;
    vm->nparams = L.nparams;
    vm->nvars = L.nlocals;
    vm->names = names;
    vm->mem_bias = L.w->mem_base != RVA_NONE ? (i64)L.w->mem_base : 0;
    vm->isa = ISA_WASM;
    f->vm = vm;
    if (ty->results) {
        const u8 rt = wty(L.w->vals[ty->first + ty->params]);
        f->ret_kind = wty_float(rt) ? RET_FLOAT : RET_INT;
        f->ret_size = wty_size(rt);
    } else {
        f->ret_kind = RET_VOID;
    }

    // EH edges from VmModule.ehs: every block inside [h.try_start, h.try_end) gets an exception edge to h.handler
    // (respecting legacy `delegate` bypassing intermediate tries).
    struct EhEdge { u32 from, to; };
    Vec<EhEdge> eh_edges = {};
    if (method < L.mod->method_count) {
        const VmMethod& vmeth = L.mod->methods[method];
        for (u32 e = vmeth.first_eh; e < (u32)vmeth.first_eh + vmeth.eh_count && e < L.mod->eh_count; ++e) {
            const VmEh& h = L.mod->ehs[e];
            if (h.handler == RVA_NONE || h.try_start == RVA_NONE || h.try_end <= h.try_start) continue;
            const u32 hb = vl_block_at(a, func, h.handler);
            if (hb == NONE || hb >= nb) continue;
            for (u32 b = 0; b < nb; ++b) {
                const Rva s = a->blocks[L.fn->first_block + b].start;
                if (s < h.try_start || s >= h.try_end) continue;
                if (delegate_bypasses(L.w, L.wf, L.img->mem, L.img->mem_size, s, h.try_start)) continue;
                bool dup = false;
                for (u32 k = 0; k < eh_edges.count && !dup; ++k)
                    dup = eh_edges.data[k].from == b && eh_edges.data[k].to == hb;
                if (!dup) vec_push(&eh_edges, EhEdge{ b, hb });
            }
        }
    }

    // Function frame.
    Frame top = {};
    top.op = 0;
    top.tfirst = L.types.count;
    for (u32 i = 0; i < (u32)ty->params + ty->results; ++i) vec_push(&L.types, wty(L.w->vals[ty->first + i]));
    top.np = ty->params;
    top.nr = ty->results;
    // the function's own parameters are locals, not stack values
    top.np = 0;
    top.tfirst = L.types.count - ty->results;
    vec_push(&L.ctrl, top);

    for (u32 b = 0; b < nb && L.ok; ++b) {
        const Block& blk = a->blocks[L.fn->first_block + b];
        vb_begin_block(&L.b, b);
        L.b.at = blk.start;
        if (b == orig_entry && pro == NONE)             // declared locals start at zero
            for (u32 i = L.nparams; i < L.nlocals; ++i)
                vb_copy_to(&L.b, f->locs.data[L.local_loc[i]].val, vb_const(&L.b, 0, wty_size(L.local_ty[i])));
        push_pending_catch(&L);
        u8 last_flow = FLOW_NONE;
        for (u32 k = 0; k < blk.insn_count && L.ok; ++k) {
            const Insn& in = a->insns[blk.first_insn + k];
            const u32 avail = L.fn->end > in.rva ? L.fn->end - in.rva : 0;
            lift_insn(&L, in.rva, avail, in.flow, k == 0);
            last_flow = in.flow;
        }
        // Before the next block: loop parameters or arm results entering by fall-through go into the frame's slots here.
        if (b + 1 < nb && !L.unreach && L.ok && last_flow != FLOW_JMP && last_flow != FLOW_RET && last_flow != FLOW_TRAP) {
            const Block& nx = a->blocks[L.fn->first_block + b + 1];
            WasmOp nop;
            const u32 avail = L.fn->end > nx.start ? L.fn->end - nx.start : 0;
            if (nx.start < L.img->mem_size && wasm_decode_op(L.img->mem + nx.start, avail, &nop)) {
                const PirBlock& pb0 = f->blocks.data[b];
                const bool ended_cbranch = pb0.count && f->ops.data[f->order.data[pb0.first + pb0.count - 1]].kind == P_CBRANCH;
                const u32 term_pos = ended_cbranch ? pb0.first + pb0.count - 1 : NONE;
                if (nop.op == 0x03 && nop.bt >= 0) {
                    Frame tmp = {};
                    u16 np, nr;
                    u32 first;
                    if (block_types(&L, nop, &np, &nr, &first) && np) {
                        tmp.np = np;
                        tmp.tfirst = first;
                        tmp.height = L.stk.count >= cur_height(&L) + np ? L.stk.count - np : cur_height(&L);
                        spill(&L, tmp, true);
                    }
                } else if ((nop.op == 0x0B || nop.op == 0x18) && L.ctrl.count > 1) {
                    end_arm(&L);
                }
                // Keep P_CBRANCH as the last op of block b if fall-through spills were appended after it.
                const PirBlock& pb1 = f->blocks.data[b];
                if (term_pos != NONE && pb1.first + pb1.count - 1 > term_pos) {
                    const u32 last_pos = pb1.first + pb1.count - 1;
                    const u32 term_oi = f->order.data[term_pos];
                    memmove(f->order.data + term_pos, f->order.data + term_pos + 1, (size_t)(last_pos - term_pos) * sizeof(u32));
                    f->order.data[last_pos] = term_oi;
                }
            }
        }
        // Successors from the bytecode CFG (conditional: taken first), followed by EH edges.
        u32 succ[600];
        u32 ns = 0;
        for (u32 pass = 0; pass < 2; ++pass)
            for (u32 e = blk.first_edge; e < (u32)blk.first_edge + blk.edge_count && ns < 512; ++e) {
                const Edge& ed = a->edges[e];
                const bool taken = ed.kind == EDGE_COND_TAKEN;
                if ((pass == 0) != taken) continue;
                if (ed.to < L.fn->first_block || ed.to - L.fn->first_block >= nb) continue;
                succ[ns++] = ed.to - L.fn->first_block;
            }
        const u32 normal = ns;
        for (u32 i = 0; i < eh_edges.count && ns < 600; ++i)
            if (eh_edges.data[i].from == b) succ[ns++] = eh_edges.data[i].to;
        if (ns > normal) {
            const PirBlock& pb = f->blocks.data[b];
            const bool has_term = pb.count && pir_is_terminator(f->ops.data[f->order.data[pb.first + pb.count - 1]].kind);
            if (!has_term && normal == 1) vb_branch(&L.b);
        }
        vb_succs(&L.b, b, succ, ns);
        f->blocks.data[b].neh = (u16)(ns - normal);
    }
    vec_free(&eh_edges);

    // Apply DWARF local variable names / types (DWL_WASM_LOCAL and DWL_FBREG) when DWARF info is attached.
    Vec<FbVar> fb_vars = {};
    if (L.ok && a->prog->dwarf) {
        const Dwarf* dw = a->prog->dwarf;
        u32 dfi = DW_NONE;
        if (L.fn->start >= L.w->code_off) dfi = dwarf_func_at(dw, L.fn->start - L.w->code_off);
        if (dfi == DW_NONE && L.wf->body >= L.w->code_off) dfi = dwarf_func_at(dw, L.wf->body - L.w->code_off);
        if (dfi != DW_NONE && dfi < dw->func_count) {
            const DwFunc& df = dw->funcs[dfi];
            bool have_fb = false;
            i64 fb_off = 0;
            if (df.frame_base_count && df.frame_base < dw->loc_count) {
                const DwLoc& fb = dw->locs[df.frame_base];
                if (fb.kind == DWL_WASM_LOCAL) {
                    if (fb.reg == 0 && (u64)fb.value < L.nlocals && L.lstack[fb.value] != NONE) {
                        fb_off = (i64)f->vals.data[L.lstack[fb.value]].c + fb.offset;
                        have_fb = true;
                    } else if ((fb.reg == 1 || fb.reg == 3) && (u64)fb.value == L.sp_global) {
                        fb_off = L.min_sp_off + fb.offset;
                        have_fb = true;
                    }
                }
            }
            Vec<PirVmScope> scopes = {};
            for (u32 vi = df.first_var; vi < df.first_var + df.var_count && vi < dw->var_count; ++vi) {
                const DwVar& dv = dw->vars[vi];
                if (dv.func != dfi || !dv.name || !dv.loc_count || dv.first_loc >= dw->loc_count) continue;
                const char* vname = dwarf_str(dw, dv.name);
                if (!vname[0]) continue;
                const char* vtype = nullptr;
                u32 vtype_size = 0;
                bool vtype_float = false;
                if (dv.type != DW_NONE && dv.type < dw->type_count) {
                    char tbuf[128];
                    if (dwarf_wasm_type(dw, dv.type, L.ptr, &vtype_size, &vtype_float, tbuf, sizeof(tbuf)) && tbuf[0])
                        vtype = arena_strdup(&dc->arena, tbuf, strlen(tbuf));
                }
                for (u32 li = dv.first_loc; li < dv.first_loc + dv.loc_count && li < dw->loc_count; ++li) {
                    const DwLoc& loc = dw->locs[li];
                    if (loc.kind == DWL_WASM_LOCAL && loc.reg == 0 && loc.offset == 0) {
                        const u64 idx = (u64)loc.value;
                        if (idx >= L.nlocals) continue;
                        const bool ty_ok = vtype && vtype_size == wty_size(L.local_ty[idx]) &&
                                           vtype_float == wty_float(L.local_ty[idx]);
                        const char* lt = ty_ok ? vtype : nullptr;
                        const bool whole = loc.lo == 0 && loc.hi == ~0ull;
                        if (whole || idx < L.nparams) {
                            if (!names[idx]) names[idx] = vname;
                            if (lt && !types[idx]) types[idx] = lt;
                        }
                        if (!whole && idx >= L.nparams && loc.lo < loc.hi && loc.lo <= 0xFFFFFFFFull - L.w->code_off) {
                            const Rva rlo = (Rva)(L.w->code_off + loc.lo);
                            const Rva rhi = loc.hi <= 0xFFFFFFFFull - L.w->code_off ? (Rva)(L.w->code_off + loc.hi) : L.fn->end;
                            vec_push(&scopes, PirVmScope{ (u32)idx, rlo, rhi, vname, lt });
                        }
                    } else if (loc.kind == DWL_FBREG && have_fb) {
                        vec_push(&fb_vars, FbVar{ (i32)(fb_off + loc.value), vname, vtype, vtype_size });
                    } else if (loc.kind == DWL_WASM_LOCAL && loc.reg == 0 && loc.offset != 0 &&
                               (u64)loc.value < L.nlocals && L.lstack[loc.value] != NONE) {
                        const i32 off = (i32)((i64)f->vals.data[L.lstack[loc.value]].c + loc.offset);
                        vec_push(&fb_vars, FbVar{ off, vname, vtype, vtype_size });
                    }
                }
            }
            if (scopes.count) {
                PirVmScope* sc = arena_push_array<PirVmScope>(&dc->arena, scopes.count);
                if (sc) {
                    for (u32 i = 0; i < scopes.count; ++i) {
                        u32 j = i;
                        while (j && sc[j - 1].lo > scopes.data[i].lo) { sc[j] = sc[j - 1]; --j; }
                        sc[j] = scopes.data[i];
                    }
                    vm->scopes = sc;
                    vm->nscopes = scopes.count;
                }
            }
            vec_free(&scopes);
        }
    }

    if (L.ok) frame_slots_to_locations(f, vm, L.nlocals + L.slots.count, fb_vars.data, fb_vars.count);
    vec_free(&fb_vars);
    return L.ok;
}

// Shadow-stack frame slots whose address never leaves a load / store (no `&slot` passed or stored anywhere) are
// plain variables: their loads / stores become copies of LS_STACK (or DWARF-named LS_VAR) locations, so SSA and
// dead-store elimination see through them. Any escaping frame address keeps the whole frame in memory (an array's
// extent is unknown).
void frame_slots_to_locations(PirFunc* f, PirVmInfo* vm, u32 var_base, const FbVar* fb_vars, u32 fb_count) {
    struct Slot { i32 off; u32 size, loc; };
    Vec<Slot> slots = {};
    bool escaped = false;
    for (u32 oi = 0; oi < f->ops.count && !escaped; ++oi) {
        const PirOp& op = f->ops.data[oi];
        const u32* s = pir_srcs(f, &op);
        for (u32 k = 0; k < op.nsrc && !escaped; ++k) {
            if (!pir_is_stack_const(f, s[k])) continue;
            const bool addr = k == 0 && (op.kind == P_LOAD || op.kind == P_STORE);
            if (!addr) { escaped = true; break; }
            const i32 off = (i32)(i64)f->vals.data[s[k]].c;
            const u32 size = op.kind == P_LOAD ? op.size : f->vals.data[s[1]].size;
            bool found = false;
            for (u32 i = 0; i < slots.count && !found; ++i) {
                const Slot& x = slots.data[i];
                if (x.off == off && x.size == size) found = true;
                else if (off < x.off + (i32)x.size && x.off < off + (i32)size) escaped = true;     // overlapping views
            }
            if (!found) vec_push(&slots, Slot{ off, size, NONE });
        }
    }
    if (!escaped) {
        u32 named_slots = 0;
        for (u32 i = 0; i < slots.count; ++i)
            for (u32 k = 0; k < fb_count; ++k)
                if (fb_vars[k].off == slots.data[i].off) { ++named_slots; break; }
        const char** ext_names = nullptr;
        const char** ext_types = nullptr;
        if (named_slots && vm) {
            const u32 new_n = var_base + named_slots;
            ext_names = arena_push_array<const char*>(&f->dc->arena, new_n + 1);
            ext_types = arena_push_array<const char*>(&f->dc->arena, new_n + 1);
            if (ext_names && ext_types) {
                memset(ext_names, 0, (size_t)(new_n + 1) * sizeof(const char*));
                memset(ext_types, 0, (size_t)(new_n + 1) * sizeof(const char*));
                for (u32 i = 0; i < vm->nvars; ++i) {
                    ext_names[i] = vm->names[i];
                    ext_types[i] = vm->types[i];
                }
                vm->names = ext_names;
                vm->types = ext_types;
                vm->nvars = new_n;
            }
        }
        u32 next_var = var_base;
        for (u32 i = 0; i < slots.count; ++i) {
            const FbVar* match = nullptr;
            for (u32 k = 0; k < fb_count && !match; ++k)
                if (fb_vars[k].off == slots.data[i].off) match = &fb_vars[k];
            if (match && ext_names && ext_types && next_var < vm->nvars) {
                ext_names[next_var] = match->name;
                ext_types[next_var] = (!match->size || match->size == slots.data[i].size) ? match->type : nullptr;
                slots.data[i].loc = pir_loc(f, LS_VAR, 0, slots.data[i].size, (i32)next_var);
                ++next_var;
            } else {
                slots.data[i].loc = pir_loc(f, LS_STACK, 0, slots.data[i].size, slots.data[i].off);
            }
        }
        for (u32 oi = 0; oi < f->ops.count; ++oi) {
            PirOp* op = &f->ops.data[oi];
            if ((op->kind != P_LOAD && op->kind != P_STORE) || !pir_is_stack_const(f, op->src[0])) continue;
            const i32 off = (i32)(i64)f->vals.data[op->src[0]].c;
            const u32 size = op->kind == P_LOAD ? op->size : f->vals.data[op->src[1]].size;
            u32 loc = NONE;
            for (u32 i = 0; i < slots.count && loc == NONE; ++i)
                if (slots.data[i].off == off && slots.data[i].size == size) loc = slots.data[i].loc;
            if (loc == NONE) continue;
            const u32 lv = f->locs.data[loc].val;
            if (op->kind == P_LOAD) {               // dst = slot
                op->kind = P_COPY;
                op->src[0] = lv;
                op->src[1] = NONE;
                op->nsrc = 1;
            } else {                                // slot = value (the memory chain no longer passes through it)
                const u32 v = op->src[1];
                op->kind = P_COPY;
                op->src[0] = v;
                op->src[1] = op->src[2] = NONE;
                op->nsrc = 1;
                op->dst = lv;
                op->size = (u8)size;
            }
        }
    }
    vec_free(&slots);
}

// ---- post-SSA SIMD folding & constant call_indirect resolution (wasm_post_ssa) ----

u32 peel_copy(PirFunc* f, u32 v) {
    for (u32 guard = 0; guard < 16 && v != NONE; ++guard) {
        const PirOp* d = pir_def(f, v);
        if (!d || d->kind != P_COPY || d->nsrc != 1) break;
        v = d->src[0];
    }
    return v;
}

const char* intrin_name_of(const PirFunc* f, const PirOp* op) {
    if (!op || op->kind != P_INTRIN || op->aux2 >= f->names.count) return nullptr;
    return f->names.data[op->aux2];
}

bool read_v128_const(PirFunc* f, u32 v, u8 bytes[16]) {
    v = peel_copy(f, v);
    const PirOp* d = pir_def(f, v);
    const char* nm = intrin_name_of(f, d);
    if (!nm || strcmp(nm, "v128.const") || d->nsrc != 2) return false;
    const u32* s = pir_srcs(f, d);
    const u32 s0 = peel_copy(f, s[0]), s1 = peel_copy(f, s[1]);
    if (!pir_is_int(f, s0) || !pir_is_int(f, s1)) return false;
    const u64 lo = pir_cval(f, s0), hi = pir_cval(f, s1);
    memcpy(bytes, &lo, 8);
    memcpy(bytes + 8, &hi, 8);
    return true;
}

void set_v128_const_op(PirFunc* f, u32 oi, const u8 bytes[16]) {
    u64 lo = 0, hi = 0;
    memcpy(&lo, bytes, 8);
    memcpy(&hi, bytes + 8, 8);
    const u32 s[2] = { pir_const(f, lo, 8), pir_const(f, hi, 8) };
    pir_set_srcs(f, oi, s, 2);
    PirOp& op = f->ops.data[oi];
    op.kind = P_INTRIN;
    op.aux2 = (u16)pir_name(f, "v128.const");
    op.flags &= ~OPF_SIDE;
}

void set_copy_op(PirFunc* f, u32 oi, u32 val) {
    const u32 s[1] = { val };
    pir_set_srcs(f, oi, s, 1);
    PirOp& op = f->ops.data[oi];
    op.kind = P_COPY;
    op.aux = 0;
    op.aux2 = 0;
    op.flags &= ~OPF_SIDE;
}

struct AddrBase {
    u32 base;
    i64 off;
    u8 vf;
};

AddrBase split_addr(PirFunc* f, u32 v) {
    v = peel_copy(f, v);
    if (pir_is_const(f, v)) return { NONE, (i64)pir_cval(f, v), f->vals.data[v].vf };
    const PirOp* d = pir_def(f, v);
    if (d && (d->kind == P_ADD || d->kind == P_SUB) && d->nsrc == 2) {
        const u32 a = peel_copy(f, d->src[0]), b = peel_copy(f, d->src[1]);
        if (pir_is_int(f, b)) {
            const i64 k = pir_sext(pir_cval(f, b), f->vals.data[b].size);
            AddrBase ab = split_addr(f, a);
            ab.off += d->kind == P_ADD ? k : -k;
            return ab;
        }
        if (d->kind == P_ADD && pir_is_int(f, a)) {
            const i64 k = pir_sext(pir_cval(f, a), f->vals.data[a].size);
            AddrBase ab = split_addr(f, b);
            ab.off += k;
            return ab;
        }
    }
    return { v, 0, 0 };
}

bool same_addr_val(PirFunc* f, u32 a, u32 b) {
    const AddrBase x = split_addr(f, a), y = split_addr(f, b);
    if (x.base != y.base || x.off != y.off) return false;
    return x.base != NONE || (x.vf & VF_STACK) == (y.vf & VF_STACK);
}

bool addr_delta_eq(PirFunc* f, u32 a, u32 b, i64 want) {
    const AddrBase x = split_addr(f, a), y = split_addr(f, b);
    if (x.base != y.base) return false;
    if (x.base == NONE && (x.vf & VF_STACK) != (y.vf & VF_STACK)) return false;
    return y.off - x.off == want;
}

bool fold_simd_extract(PirFunc* f, u32 oi, const char* name) {
    const PirOp& op = f->ops.data[oi];
    if (op.nsrc != 2) return false;
    const u32* s = pir_srcs(f, &op);
    const u32 k_val = peel_copy(f, s[1]);
    if (!pir_is_int(f, k_val)) return false;
    u32 lane_bytes = 0, max_lanes = 0;
    bool sign = false, is_float = false;
    if (!strncmp(name, "i8x16.", 6)) { lane_bytes = 1; max_lanes = 16; sign = strstr(name, "_s") != nullptr; }
    else if (!strncmp(name, "i16x8.", 6)) { lane_bytes = 2; max_lanes = 8; sign = strstr(name, "_s") != nullptr; }
    else if (!strncmp(name, "i32x4.", 6)) { lane_bytes = 4; max_lanes = 4; }
    else if (!strncmp(name, "i64x2.", 6)) { lane_bytes = 8; max_lanes = 2; }
    else if (!strncmp(name, "f32x4.", 6)) { lane_bytes = 4; max_lanes = 4; is_float = true; }
    else if (!strncmp(name, "f64x2.", 6)) { lane_bytes = 8; max_lanes = 2; is_float = true; }
    else return false;

    const u64 k = pir_cval(f, k_val);
    if (k >= max_lanes) return false;

    auto fold_scalar = [&](u32 x) -> bool {
        x = peel_copy(f, x);
        if (lane_bytes >= 4) {
            if (f->vals.data[x].size == op.size) {
                set_copy_op(f, oi, x);
                return true;
            }
            return false;
        }
        if (pir_is_int(f, x)) {
            u64 v = pir_cval(f, x) & ((1ull << (lane_bytes * 8)) - 1);
            if (sign) v = lane_bytes == 1 ? (u64)(u32)(i32)(i8)v : (u64)(u32)(i32)(i16)v;
            set_copy_op(f, oi, pir_const(f, v, op.size));
            return true;
        }
        if (!sign && f->vals.data[x].size == op.size) {
            const u32 mask = pir_const(f, lane_bytes == 1 ? 0xFFu : 0xFFFFu, op.size);
            const u32 ns[2] = { x, mask };
            pir_set_srcs(f, oi, ns, 2);
            f->ops.data[oi].kind = P_AND;
            f->ops.data[oi].aux = 0;
            f->ops.data[oi].aux2 = 0;
            f->ops.data[oi].flags &= ~OPF_SIDE;
            return true;
        }
        return false;
    };

    u32 cur = peel_copy(f, s[0]);
    for (u32 depth = 0; depth < 16; ++depth) {
        u8 bytes[16];
        if (read_v128_const(f, cur, bytes)) {
            u64 v = 0;
            memcpy(&v, bytes + k * lane_bytes, lane_bytes);
            if (lane_bytes == 1 && sign) v = (u64)(u32)(i32)(i8)v;
            else if (lane_bytes == 2 && sign) v = (u64)(u32)(i32)(i16)v;
            const u32 cv = pir_const(f, v, op.size);
            if (is_float && cv != NONE) f->vals.data[cv].vf |= VF_FLOAT;
            set_copy_op(f, oi, cv);
            return true;
        }
        const PirOp* d = pir_def(f, cur);
        const char* dn = intrin_name_of(f, d);
        if (!dn || strncmp(dn, name, 6)) return false;
        if (!strcmp(dn + 6, "splat") && d->nsrc == 1) {
            return fold_scalar(pir_srcs(f, d)[0]);
        }
        if (!strcmp(dn + 6, "replace_lane") && d->nsrc == 3) {
            const u32* ds = pir_srcs(f, d);
            const u32 j_val = peel_copy(f, ds[1]);
            if (!pir_is_int(f, j_val)) return false;
            if (pir_cval(f, j_val) == k) return fold_scalar(ds[2]);
            cur = peel_copy(f, ds[0]);
            continue;
        }
        return false;
    }
    return false;
}

bool fold_simd_const_op(PirFunc* f, u32 oi, const char* name) {
    const PirOp& op = f->ops.data[oi];
    const u32* s = pir_srcs(f, &op);
    u8 a[16], b[16], out[16];
    if (!strcmp(name, "v128.not") && op.nsrc == 1) {
        if (!read_v128_const(f, s[0], a)) return false;
        for (u32 i = 0; i < 16; ++i) out[i] = (u8)~a[i];
        set_v128_const_op(f, oi, out);
        return true;
    }
    if ((!strcmp(name, "v128.and") || !strcmp(name, "v128.andnot") || !strcmp(name, "v128.or") || !strcmp(name, "v128.xor")) &&
        op.nsrc == 2) {
        if (!read_v128_const(f, s[0], a) || !read_v128_const(f, s[1], b)) return false;
        for (u32 i = 0; i < 16; ++i) {
            if (name[5] == 'a' && name[8] == 'n') out[i] = (u8)(a[i] & ~b[i]);
            else if (name[5] == 'a') out[i] = (u8)(a[i] & b[i]);
            else if (name[5] == 'o') out[i] = (u8)(a[i] | b[i]);
            else out[i] = (u8)(a[i] ^ b[i]);
        }
        set_v128_const_op(f, oi, out);
        return true;
    }
    if ((!strcmp(name, "i32x4.add") || !strcmp(name, "i32x4.sub")) && op.nsrc == 2) {
        if (!read_v128_const(f, s[0], a) || !read_v128_const(f, s[1], b)) return false;
        const bool is_add = name[6] == 'a';
        for (u32 i = 0; i < 4; ++i) {
            u32 x, y;
            memcpy(&x, a + i * 4, 4);
            memcpy(&y, b + i * 4, 4);
            const u32 r = is_add ? x + y : x - y;
            memcpy(out + i * 4, &r, 4);
        }
        set_v128_const_op(f, oi, out);
        return true;
    }
    if (!strcmp(name, "i8x16.swizzle") && op.nsrc == 2) {
        if (!read_v128_const(f, s[0], a) || !read_v128_const(f, s[1], b)) return false;
        for (u32 i = 0; i < 16; ++i) out[i] = b[i] < 16 ? a[b[i]] : 0;
        set_v128_const_op(f, oi, out);
        return true;
    }
    if (!strcmp(name, "i8x16.shuffle") && op.nsrc == 4) {
        if (!read_v128_const(f, s[0], a) || !read_v128_const(f, s[1], b)) return false;
        const u32 m0 = peel_copy(f, s[2]), m1 = peel_copy(f, s[3]);
        if (!pir_is_int(f, m0) || !pir_is_int(f, m1)) return false;
        u8 mask[16];
        const u64 lo = pir_cval(f, m0), hi = pir_cval(f, m1);
        memcpy(mask, &lo, 8);
        memcpy(mask + 8, &hi, 8);
        for (u32 i = 0; i < 16; ++i) out[i] = mask[i] < 16 ? a[mask[i]] : mask[i] < 32 ? b[mask[i] - 16] : 0;
        set_v128_const_op(f, oi, out);
        return true;
    }
    return false;
}

bool fold_simd_mem_block(PirFunc* f, u32 bi) {
    bool changed = false;
    const PirBlock& blk = f->blocks.data[bi];
    // 1. Store-to-load forwarding & redundant v128.load elimination across disjoint stores.
    struct KnownV128 { u32 addr; u32 val; };
    KnownV128 known[16];
    u32 nknown = 0;
    for (u32 p = 0; p < blk.count; ++p) {
        const u32 oi = f->order.data[blk.first + p];
        const PirOp& op = f->ops.data[oi];
        if (op.flags & OPF_DEAD) continue;
        const char* nm = intrin_name_of(f, &op);
        if (nm && !strcmp(nm, "v128.load") && op.nsrc == 2) {
            const u32 addr = pir_srcs(f, &op)[0];
            u32 hit = NONE;
            for (u32 k = 0; k < nknown && hit == NONE; ++k)
                if (same_addr_val(f, known[k].addr, addr)) hit = known[k].val;
            if (hit != NONE) {
                set_copy_op(f, oi, hit);
                changed = true;
            } else if (nknown < ARRAY_COUNT(known)) {
                known[nknown++] = { addr, op.dst };
            }
            continue;
        }
        if (nm && !strcmp(nm, "v128.store") && op.nsrc == 3) {
            const u32* s = pir_srcs(f, &op);
            const u32 addr = s[0], val = s[1];
            u32 w = 0;
            for (u32 k = 0; k < nknown; ++k)
                if (pir_disjoint(f, known[k].addr, 16, addr, 16)) known[w++] = known[k];
            nknown = w;
            if (nknown < ARRAY_COUNT(known)) known[nknown++] = { addr, val };
            continue;
        }
        if (op.kind == P_STORE && op.nsrc >= 2) {
            const u32* s = pir_srcs(f, &op);
            const u32 sz = f->vals.data[s[1]].size;
            u32 w = 0;
            for (u32 k = 0; k < nknown; ++k)
                if (pir_disjoint(f, known[k].addr, 16, s[0], sz)) known[w++] = known[k];
            nknown = w;
            continue;
        }
        if (pir_is_call(op.kind) || (op.kind == P_INTRIN && (op.flags & OPF_SIDE))) nknown = 0;
    }

    // 2. Adjacent non-aliasing single-use v128.load(src) + v128.store(dst, v) pairs -> memcpy(dst, src, 16 * k).
    pir_count_uses(f);
    struct CopyPair { u32 ld_oi; u32 st_oi; u32 src; u32 dst; u32 mem_in; u32 mem_out; };
    for (u32 p = 0; p < blk.count; ++p) {
        const u32 st_oi = f->order.data[blk.first + p];
        const PirOp& st = f->ops.data[st_oi];
        if (st.flags & OPF_DEAD) continue;
        const char* snm = intrin_name_of(f, &st);
        if (!snm || strcmp(snm, "v128.store") || st.nsrc != 3) continue;
        const u32* ss = pir_srcs(f, &st);
        const u32 v = peel_copy(f, ss[1]);
        if (v != ss[1]) continue;
        const PirOp* ld = pir_def(f, v);
        const char* lnm = intrin_name_of(f, ld);
        if (!lnm || strcmp(lnm, "v128.load") || ld->nsrc != 2 || ld->block != bi) continue;
        if (f->vals.data[v].uses != 1) continue;
        const u32 src0 = pir_srcs(f, ld)[0], dst0 = ss[0];
        if (!pir_disjoint(f, src0, 16, dst0, 16)) continue;
        // Verify no intervening side-effecting op between load and store could alias src0.
        const u32 ld_oi = f->vals.data[v].def;
        bool safe = false;
        for (u32 q = p; q-- > 0;) {
            const u32 mid_oi = f->order.data[blk.first + q];
            if (mid_oi == ld_oi) { safe = true; break; }
            const PirOp& mop = f->ops.data[mid_oi];
            if (mop.flags & OPF_DEAD) continue;
            if (mop.kind == P_STORE && mop.nsrc >= 2) {
                const u32* ms = pir_srcs(f, &mop);
                if (!pir_disjoint(f, src0, 16, ms[0], f->vals.data[ms[1]].size)) break;
            } else if (pir_is_call(mop.kind) || (mop.kind == P_INTRIN && (mop.flags & OPF_SIDE))) {
                const char* mnm = intrin_name_of(f, &mop);
                if (mnm && !strcmp(mnm, "v128.load")) continue;
                if (mnm && !strcmp(mnm, "v128.store") && mop.nsrc == 3 &&
                    pir_disjoint(f, src0, 16, pir_srcs(f, &mop)[0], 16))
                    continue;
                break;
            }
        }
        if (!safe) continue;

        CopyPair run[16];
        u32 nrun = 0;
        run[nrun++] = { ld_oi, st_oi, src0, dst0, ss[2], st.dst };
        // Extend run with immediately following consecutive +16 pairs.
        u32 q = p + 1;
        while (q < blk.count && nrun < ARRAY_COUNT(run)) {
            u32 next_st = NONE;
            bool blocked = false;
            for (; q < blk.count; ++q) {
                const u32 oi2 = f->order.data[blk.first + q];
                const PirOp& op2 = f->ops.data[oi2];
                if (op2.flags & OPF_DEAD) continue;
                const char* nm2 = intrin_name_of(f, &op2);
                if (nm2 && !strcmp(nm2, "v128.store") && op2.nsrc == 3) { next_st = oi2; break; }
                if (nm2 && !strcmp(nm2, "v128.load")) continue;
                if (pir_has_side_effects(&op2) || op2.kind == P_LOAD || op2.kind == P_STORE) { blocked = true; break; }
            }
            if (blocked || next_st == NONE) break;
            const PirOp& st2 = f->ops.data[next_st];
            const u32* s2 = pir_srcs(f, &st2);
            const u32 v2 = peel_copy(f, s2[1]);
            if (v2 != s2[1]) break;
            const PirOp* ld2 = pir_def(f, v2);
            const char* lnm2 = intrin_name_of(f, ld2);
            if (!lnm2 || strcmp(lnm2, "v128.load") || ld2->nsrc != 2 || ld2->block != bi || f->vals.data[v2].uses != 1)
                break;
            const u32 src2 = pir_srcs(f, ld2)[0], dst2 = s2[0];
            if (s2[2] != run[nrun - 1].mem_out || !pir_disjoint(f, src2, 16, dst2, 16) ||
                !addr_delta_eq(f, run[nrun - 1].src, src2, 16) || !addr_delta_eq(f, run[nrun - 1].dst, dst2, 16))
                break;
            run[nrun++] = { f->vals.data[v2].def, next_st, src2, dst2, s2[2], st2.dst };
            p = q;
            ++q;
        }
        // Rewrite the run into one memcpy(dst0, src0, 16 * nrun, mem_in0) at the last store.
        for (u32 k = 0; k < nrun; ++k) f->ops.data[run[k].ld_oi].flags |= OPF_DEAD;
        for (u32 k = 0; k + 1 < nrun; ++k) set_copy_op(f, run[k].st_oi, run[0].mem_in);
        const u32 last_oi = run[nrun - 1].st_oi;
        const u32 margs[4] = { run[0].dst, run[0].src, pir_const(f, (u64)nrun * 16, f->ptr), run[0].mem_in };
        pir_set_srcs(f, last_oi, margs, 4);
        PirOp& lop = f->ops.data[last_oi];
        lop.kind = P_INTRIN;
        lop.aux2 = (u16)pir_name(f, "memcpy");
        lop.flags |= OPF_SIDE;
        changed = true;
    }
    return changed;
}

void wasm_post_ssa(PirFunc* f) {
    bool any_changed = false;
    const Image* img = &f->prog->img;
    const VmModule* mod = img->vm;
    const WasmInfo* w = wasm_info(mod);

    for (u32 iter = 0; iter < 8; ++iter) {
        bool changed = false;
        for (u32 r = 0; r < f->rpo.count; ++r) {
            const u32 bi = f->rpo.data[r];
            const PirBlock& blk = f->blocks.data[bi];
            for (u32 p = 0; p < blk.count; ++p) {
                const u32 oi = f->order.data[blk.first + p];
                const PirOp& op = f->ops.data[oi];
                if (op.flags & OPF_DEAD) continue;
                // Post-SSA constant call_indirect resolution: P_CALL(__table_get(const_tbl, const_idx), ...)
                if (op.kind == P_CALL && w && w->table_maps && op.nsrc >= 2) {
                    const u32 tgt = peel_copy(f, pir_srcs(f, &op)[0]);
                    const PirOp* td = pir_def(f, tgt);
                    const char* tn = intrin_name_of(f, td);
                    if (tn && !strcmp(tn, "__table_get") && td->nsrc == 2) {
                        const u32* ts = pir_srcs(f, td);
                        const u32 tv = peel_copy(f, ts[0]), iv = peel_copy(f, ts[1]);
                        if (pir_is_int(f, tv) && pir_is_int(f, iv)) {
                            const u32 fi = wasm_table_func(w, (u32)pir_cval(f, tv), pir_cval(f, iv));
                            WasmOp wop;
                            const bool tok = op.addr < img->mem_size &&
                                             wasm_decode_op(img->mem + op.addr, img->mem_size - op.addr, &wop) &&
                                             (wop.op == 0x11 || wop.op == 0x13);
                            if (tok && fi != VM_NONE && fi < w->func_count && wasm_types_equal(w, w->funcs[fi].type, (u32)wop.a)) {
                                Rva tr = RVA_NONE;
                                const WasmFunc& wf = w->funcs[fi];
                                if (wf.ref != VM_NONE && wf.ref < mod->ref_count) tr = mod->refs[wf.ref].slot;
                                else if (wf.method != VM_NONE && wf.method < mod->method_count) tr = mod->methods[wf.method].code;
                                if (tr != RVA_NONE) {
                                    const u32 cv = pir_const(f, img->base + tr, f->ptr);
                                    if (cv != NONE) {
                                        f->vals.data[cv].vf = VF_RVA;
                                        pir_srcs_mut(f, &f->ops.data[oi])[0] = cv;
                                        changed = true;
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
                const char* nm = intrin_name_of(f, &op);
                if (!nm) continue;
                const char* dot = strchr(nm, '.');
                if (!dot) continue;
                if (!strncmp(dot + 1, "extract_lane", 12)) {
                    if (fold_simd_extract(f, oi, nm)) changed = true;
                } else {
                    if (fold_simd_const_op(f, oi, nm)) changed = true;
                }
            }
            if (fold_simd_mem_block(f, bi)) changed = true;
        }
        if (!changed) break;
        any_changed = true;
    }
    if (any_changed) pir_opt_reset(f);
}

// Prototype of a function (code start) or an imported function (its .extern slot).
bool wasm_proto(const Analysis* a, Rva target, DecompProto* out) {
    const Image* img = &a->prog->img;
    const VmModule* mod = img->vm;
    const WasmInfo* w = wasm_info(mod);
    if (!w) return false;
    u32 fidx = VM_NONE;
    const u32 m = vm_method_starting(mod, target);
    if (m != VM_NONE) fidx = wasm_func_of_method(w, m);
    else
        for (u32 r = 0; r < mod->ref_count && fidx == VM_NONE; ++r)
            if (mod->refs[r].slot == target && mod->refs[r].kind == VREF_FUNC)
                for (u32 i = 0; i < w->func_imports && i < w->func_count; ++i)
                    if (w->funcs[i].ref == r) { fidx = i; break; }
    const WasmType* ty = func_type(w, fidx);
    if (!ty) return false;
    memset(out, 0, sizeof(*out));
    out->stack_pop = 0xFFFF;
    out->nargs = (u8)(ty->params < 16 ? ty->params : 16);
    for (u32 i = 0; i < out->nargs; ++i) {
        const u8 t = wty(w->vals[ty->first + i]);
        out->arg_kind[i] = wty_float(t) ? ARGK_FLOAT : ARGK_INT;
        out->arg_size[i] = wty_size(t);
        snprintf(out->arg_type[i], sizeof(out->arg_type[i]), "%s", c_type(t));
        const u32 nm = m != VM_NONE ? wasm_local_name(w, fidx, i) : 0;
        out->arg_names[i] = nm ? vm_str(mod, nm) : nullptr;
    }
    if (!ty->results) {
        out->ret = RET_VOID;
    } else {
        const u8 t = wty(w->vals[ty->first + ty->params]);
        out->ret = wty_float(t) ? RET_FLOAT : RET_INT;
        out->ret_size = wty_size(t);
        snprintf(out->ret_type, sizeof(out->ret_type), "%s", c_type(t));
    }
    return true;
}

const VlLifterDesc s_vl_wasm = { ISA_WASM, "wasm", wasm_lift, wasm_proto, wasm_post_ssa, false, nullptr };
VL_LIFTER_REGISTER(s_vl_wasm);

}  // namespace
