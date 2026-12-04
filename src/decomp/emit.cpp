// Out of SSA and C emission (DESIGN.md §6.6 steps 6 + 8). Phi webs are coalesced into variables where their live ranges
// don't interfere (otherwise copies go on the CFG edges); single-use values are inlined into their user when nothing
// in between could change their result; variables get names (params a1.., locals v1.., stack var_X) and C types by
// size / float use / signedness votes. Structuring (if / else, loops, switch, try) builds a statement tree whose
// expressions are token runs (ctree.h); the readability passes, declaration placement and the printer run on it.
// Calls of inlinable callees print the callee's text with the arguments substituted (inline.cpp prepares callees).
#include "decomp/internal.h"
#include "decomp/cil_idioms.h"
#include "decomp/ctree.h"
#include "decomp/java_idioms.h"
#include "decomp/order.h"
#include "ir/vl.h"
#include "ir/x86_code.h"
#include "analysis/depth.h"
#include "analysis/dynimport.h"
#include "analysis/graalvm.h"
#include "analysis/objc.h"
#include "dbg/dwarf/dwarf.h"
#include "fmt/il2cpp/il2.h"
#include "fmt/vm/module.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool is_float_reg(Arch arch, u16 reg) {
    if (arch == ARCH_ARM64) return reg >= A64_V0 && reg < A64_V0 + 32;
    if (arch == ARCH_ARM32) return reg >= A32_D0 && reg < A32_D0 + 32;
    return reg >= AR_XMM0 && reg < AR_XMM0 + 32;
}

enum VarKind : u8 { VK_LOCAL, VK_PARAM, VK_STACK, VK_INPUT, VK_TEMP, VK_ESC };

namespace {
constexpr u32 EX_MAX_DEPTH = 96;
constexpr u32 EMIT_MAX_DEPTH = 128;

struct OutVar {
    u32 name;                       // offset into OutState.names
    u32 size;
    u8 kind;                        // VarKind
    u8 isf;
    u8 uns;
    u8 arr;                         // escaped address-only slot: declared as char[size]
    u8 predecl;                     // declared by spliced text (an inlined callee's local)
    u8 tyinf;                       // tytext was inferred interprocedurally (no prototype): a guess struct proposals may replace
    u32 tytext;                     // C type text from a prototype (offset into OutState.names), NONE = by size
    u32 strct;                      // struct proposal this variable points to, NONE
    Rva vtable;                     // concrete primary vtable stored into [var + 0], RVA_NONE if unknown / polymorphic
    u32 rtti_cls;                   // joined RTTI class from vptr stores into [var + 0], NONE if unknown
    u32 key;                        // stable key (offset into OutState.names), NONE for temporaries
    i32 off;                        // stack offset (VK_STACK / VK_ESC)
    i32 vmvar;                      // bytecode: LS_VAR index of the variable (PirVmInfo names / types), -1
};

struct EdgeCopy {
    u32 pred, succ;
    u32 dst_root;
    u32 src;
    u32 next;                       // next copy from the same predecessor, NONE
};

struct SField {                     // field of a struct proposal
    u32 off, size;
    u8 isf, uns;
    u32 name;                       // names offset (a table's function), NONE: field_<off>
};

struct SProp {                      // struct recovered from [var + const] accesses
    u32 var;
    u32 first, count;               // OutState.sfields
    u32 size;
};

enum TryKind : u8 { TRY_EXCEPT, TRY_FINALLY, TRY_CXX, TRY_ITANIUM, TRY_VM /* bytecode: handlers are blocks of the function */ };

struct VmHandler {                  // one clause of a bytecode try region (TRY_VM)
    u32 block;                      // PIR block of the handler entry, NONE
    u32 filter;                     // PIR block of the filter, NONE
    u32 hstart, hend;               // order range where this handler was first emitted (NONE if shared / not yet)
    u32 var;                        // caught exception variable (saved for multi-run TRY_VM)
    u8 var_inl;                     // caught exception was printed inline as `ex`
    u8 saved;                       // hstart / hend / var already recorded from first emission
    u8 kind;                        // VmEhKind
    char type[64];                  // caught type (short name), "" = any
};

struct TryReg {                     // guarded region from the EH metadata, printed as try / __try blocks
    Rva lo, hi;                     // address range (SEH scopes, Itanium call sites), or
    Rva xlo[23], xhi[23];           // more ranges of the same __try / Dalvik try (cold code / d8 split ranges)
    u8 nx;
    i32 state_lo, state_hi;         // C++ try state range (lo == RVA_NONE)
    i32 seh_level;                  // x86 SEH3/SEH4 try level (OutState.seh_mask bit), -1 if not x86 try-level
    Rva handler, filter;
    i32 filter_const;
    u32 first_catch, catch_count;   // a->eh.catches
    u8 kind;                        // TryKind
    u8 open;                        // being emitted (nested emit_range must not reopen it)
    u8 done;                        // printed as a block: no comment marker
    u32 vm_first, vm_count;         // TRY_VM: OutState.vmh
};

struct VarNameSlot {
    u32 hash;
    u32 var;                        // index into OutState.vars, NONE = empty
};

struct StackSpan {
    i64 lo, hi;                     // half-open frame byte range [lo, hi)
    u32 var;                        // index into OutState.vars
};
}  // namespace

struct OutState {
    PirFunc* f;
    Decompiler* dc;
    DecompOut* out;
    bool il;
    bool types_only;                // DF_TYPES_ONLY: the text is thrown away
    bool no_names;                  // ... and nothing prints: variables need no names
    u32 nvals;
    Vec<u32> live;                  // ops that count (live_op), in id order
    Vec<u32> inputs;                // used SSA values without a definition (assign_vars)
    Vec<StackSpan> slots;           // frame byte spans of stack variables, sorted (tree_vars)
    Vec<u32> es_size, es_ause;      // elem_types scratch
    Vec<u8> es_bad, es_uns, es_isf;
    Vec<u8> has_stmts;              // per block: block_has_statements, 0xFF = not known yet
    Vec<u32> flow;                  // the TRUNC / COPY / PHI / SELECT ops among them
    Vec<u8> alive;                  // per op: listed in `live`
    Vec<u8> addr_only;              // per value: only ever used as the address of a load / store / memory operand
    Vec<u32> term;                  // per block: its terminator op, NONE
    Vec<i8> cbranch;                // per block: const_branch
    Vec<u32> copy_first;            // per block: first edge copy from it (EdgeCopy.next chains them in order), NONE
    Vec<u32> last_member;           // per web root: the end of its member list
    bool widths_stale;              // webs linked since web_widths ran
    Vec<u32> parent, next_member, webn, rootvar, user, width;
    Vec<u8> inl, isf;
    Vec<i32> sign;
    Vec<u32> pos, callout;
    Vec<OutVar> vars;
    Vec<char> names;
    Vec<VarNameSlot> vnhash;        // open-addressed name lookup over vars[0..vars.count), active size = vn_cap
    u32 vn_cap;
    Vec<EdgeCopy> copies;
    Vec<u32> cand, cand_of;
    Vec<u32> loc_names;             // webs named after each stack location so far
    Vec<SField> sfields;            // struct proposals: fields, grouped per struct
    Vec<SProp> sprops;
    Vec<TryReg> tries;              // EH regions of the function (collect_tries)
    Vec<VmHandler> vmh;             // TRY_VM handlers
    Vec<u64> seh_mask;              // per PIR block: active x86 SEH3/SEH4 scope bitmask (including enclosing)
    Rva line_lo, line_hi;           // instruction range of the statement being built
    u32 insn_hint;                  // analysis instruction of the last note_addr (a guess for the next one)
    Vec<u64> live_in, live_out, live_up, live_df;
    u32 words;
    Vec<u8> need_label;
    Vec<u32> pos_of;                // block -> index in `order`
    u32 brk, cont;                  // innermost structured break / continue targets (blocks), NONE outside
    Vec<u32> order;                 // blocks in emission order
    u32 nparams;
    u32 param_var[32];
    u32 dll_reason_var;             // DllMain / _DllMainCRTStartup fdwReason parameter var id, NONE otherwise
    bool variadic;                  // function takes `...` (prototype or summary)
    u32 ntemp, nlocal, nflag;       // temporaries, v<n> and fl<n> names handed out
    Vec<u8> role;                   // per web root: VarRole (local_roles)
    u32 fold;                       // DecompFold bits that are on
    CTree T;                        // statement tree being built (ctree.h)
    Vec<u32> elem;                  // per variable: element size of a pointer variable (indexing), 0 = none
    Rva inl_note;                   // call site inlined into the statement being built (comment), RVA_NONE
    u32 inl_callee;
    u32 cmp_work;                   // compare-tree analysis steps so far (bounded per function)
    u32 ex_depth;                   // expression-printing recursion depth (capped at EX_MAX_DEPTH)
    Vec<u8> swroot;                 // per block: roots a compare tree that prints as a switch (emit_cmp_switch)
    u32 ret_bytes;                  // integer return type printed in the header: width (0 = not a plain integer)
    u8 ret_uns;                     // ... and signedness
    u8 ret_ref;                     // managed code returning a reference (a constant 0 is null)
    u8 ret_bool;                    // managed code returning boolean / bool (0/1 -> false/true)
    const char* deref_ty;           // next deref() falling back to `*(T *)p` loads this pointer type instead (pointer
    char deref_buf[64];             // variable assigned from memory: `v = *(struct struct_1 **)p`), nullptr = by size
    char ret_ty[sizeof(DecompProto::ret_type)];    // value_type_text: a prototype's return type
    char ret_enum[sizeof(DecompProto::ret_type)];  // declared IL2CPP enum return type ("" if none)
    // Reusable emit_function scratch (avoids per-function heap allocs).
    Vec<u32> ef_work, ef_group, ef_key;
    Vec<u8> ef_live;
};

OutState* out_new() { return (OutState*)calloc(1, sizeof(OutState)); }

void out_free(OutState* o) {
    if (!o) return;
    vec_free(&o->parent); vec_free(&o->next_member); vec_free(&o->webn); vec_free(&o->rootvar); vec_free(&o->user);
    vec_free(&o->width); vec_free(&o->inl); vec_free(&o->isf); vec_free(&o->sign); vec_free(&o->pos);
    vec_free(&o->callout); vec_free(&o->vars); vec_free(&o->names); vec_free(&o->vnhash); vec_free(&o->copies); vec_free(&o->cand);
    vec_free(&o->cand_of); vec_free(&o->loc_names); vec_free(&o->sfields); vec_free(&o->sprops); vec_free(&o->tries);
    vec_free(&o->vmh); vec_free(&o->seh_mask); vec_free(&o->live); vec_free(&o->last_member); vec_free(&o->inputs); vec_free(&o->slots); vec_free(&o->es_size); vec_free(&o->es_ause); vec_free(&o->es_bad);
    vec_free(&o->es_uns); vec_free(&o->es_isf); vec_free(&o->has_stmts); vec_free(&o->flow); vec_free(&o->alive); vec_free(&o->addr_only); vec_free(&o->term);
    vec_free(&o->cbranch); vec_free(&o->copy_first);
    vec_free(&o->live_in); vec_free(&o->live_out); vec_free(&o->live_up); vec_free(&o->live_df); vec_free(&o->need_label); vec_free(&o->order);
    vec_free(&o->pos_of); vec_free(&o->elem); vec_free(&o->swroot); vec_free(&o->role);
    vec_free(&o->ef_work); vec_free(&o->ef_group); vec_free(&o->ef_key); vec_free(&o->ef_live);
    ct_free(&o->T);
    free(o);
}

// ---- formatting ----

// printf for the conversions the emitter uses (%s %c %d %u %X, also with ll; no flags, widths or precision): written
// out here, the CRT's printf machinery was a large share of the emitter's time. Anything else goes to vsnprintf.
// Same result and return value as vsnprintf (the length of the whole text; truncated to cap - 1 bytes).
static bool fmt_simple(const char* f) {
    for (; *f; ++f) {
        if (*f != '%') continue;
        if (f[1] == 'l' && f[2] == 'l') f += 2;
        ++f;
        if (*f != 's' && *f != 'c' && *f != 'd' && *f != 'u' && *f != 'X' && *f != '%') return false;
    }
    return true;
}

static int vfmt(char* buf, size_t cap, const char* f, va_list ap) {
    if (!fmt_simple(f)) return vsnprintf(buf, cap, f, ap);
    size_t n = 0;
    auto put = [&](char c) {
        if (n + 1 < cap) buf[n] = c;
        ++n;
    };
    for (; *f; ++f) {
        if (*f != '%') { put(*f); continue; }
        const bool ll = f[1] == 'l' && f[2] == 'l';
        f += ll ? 3 : 1;
        char t[24];
        u32 k = 0;
        u64 u = 0;
        switch (*f) {
            case 's': {
                const char* x = va_arg(ap, const char*);
                for (x = x ? x : "(null)"; *x; ++x) put(*x);
                continue;
            }
            case 'c': put((char)va_arg(ap, int)); continue;
            case '%': put('%'); continue;
            case 'd': {
                const i64 v = ll ? (i64)va_arg(ap, long long) : (i64)va_arg(ap, int);
                if (v < 0) put('-');
                u = v < 0 ? 0 - (u64)v : (u64)v;
                do { t[k++] = (char)('0' + u % 10); u /= 10; } while (u);
                break;
            }
            case 'u':
                u = ll ? (u64)va_arg(ap, unsigned long long) : (u64)va_arg(ap, unsigned);
                do { t[k++] = (char)('0' + u % 10); u /= 10; } while (u);
                break;
            default:                                // 'X'
                u = ll ? (u64)va_arg(ap, unsigned long long) : (u64)va_arg(ap, unsigned);
                do { t[k++] = "0123456789ABCDEF"[u & 15]; u >>= 4; } while (u);
                break;
        }
        while (k) put(t[--k]);
    }
    if (cap) buf[n < cap ? n : cap - 1] = 0;
    return (int)n;
}

static int sfmt(char* buf, size_t cap, const char* f, ...) {
    va_list ap;
    va_start(ap, f);
    const int n = vfmt(buf, cap, f, ap);
    va_end(ap);
    return n;
}

template <class T> static bool vresize(Vec<T>* v, u32 n, u8 fill) {
    if (!vec_reserve(v, n + 1)) return false;
    v->count = n;
    memset(v->data, fill, (size_t)n * sizeof(T));
    return true;
}

// ---- small helpers ----

static FORCE_INLINE u32 vsz(const OutState* O, u32 v) { return O->f->vals.data[v].size; }
// Ops that count: not dead or hidden, in a reachable block (OutState.live lists them; only hide_op changes them while
// emitting).
static FORCE_INLINE bool live_op(const OutState* O, u32 oi) { return O->alive.data[oi] != 0; }
// Hides a statement the output says otherwise (`catch (T var)`, `catch when (cond)`): it no longer counts.
static void hide_op(OutState* O, u32 oi) {
    O->f->ops.data[oi].flags |= OPF_HIDE;
    if (!O->alive.data[oi]) return;
    O->alive.data[oi] = 0;
    u32 n = 0;
    for (u32 li = 0; li < O->live.count; ++li)
        if (O->live.data[li] != oi) O->live.data[n++] = O->live.data[li];
    O->live.count = n;
}
// The same test on the PIR as it is now (not as `prepare` saw it).
static FORCE_INLINE bool op_live_now(const PirFunc* f, u32 oi) {
    const PirOp& op = f->ops.data[oi];
    return !(op.flags & (OPF_DEAD | OPF_HIDE)) && op.block != NONE && f->blocks.data[op.block].rpo != NONE;
}
static FORCE_INLINE bool is_mem(const OutState* O, u32 v) {
    if (v == NONE || O->f->mem_loc == NONE) return false;
    const PirVal& x = O->f->vals.data[v];
    return x.kind != V_CONST && x.loc == O->f->mem_loc;
}
// Source k of op is the address of an intrinsic's memory operand (_InterlockedOr(&p->field, ...)), op.aux bytes.
static FORCE_INLINE bool mem_arg(const PirOp& op, u32 k) { return k == 0 && op.kind == P_INTRIN && (op.flags & OPF_MEMARG) && op.aux; }

static FORCE_INLINE u32 find(OutState* O, u32 v) {
    u32* p = O->parent.data;
    u32 r = p[v];
    if (r == v) return v;
    while (p[r] != r) r = p[r];
    while (p[v] != r) { const u32 n = p[v]; p[v] = r; v = n; }
    return r;
}

static FORCE_INLINE bool is_ssa(const OutState* O, u32 v) { return v < O->nvals && O->f->vals.data[v].kind == V_SSA; }
static FORCE_INLINE bool fold_on(const OutState* O, u32 bit) { return !O->il && (O->fold & bit) != 0; }

// ---- preparation: positions, users, callouts, float / sign hints ----

static bool float_producer(const PirOp& op) {
    return (op.kind >= P_FADD && op.kind <= P_FMAX) || op.kind == P_I2F || op.kind == P_F2F ||
           (op.kind == P_CALLOUT && (op.aux == CO_FLOAT || op.aux == CO_X87));
}

static void prepare(OutState* O) {
    PirFunc* f = O->f;
    const u32 nv = O->nvals = f->vals.count, no = f->ops.count;
    vresize(&O->pos, no, 0xFF);
    vresize(&O->callout, no, 0xFF);
    vresize(&O->user, nv, 0xFF);
    vresize(&O->isf, nv, 0);
    vresize(&O->sign, nv, 0);
    vresize(&O->inl, nv, 0);
    vresize(&O->addr_only, nv, 1);
    vresize(&O->alive, no, 0);
    vec_reserve(&O->live, no + 1);
    O->live.count = 0;
    for (u32 oi = 0; oi < no; ++oi) {
        const PirOp& op = f->ops.data[oi];
        if (!(op.flags & (OPF_DEAD | OPF_HIDE)) && op.block != NONE && f->blocks.data[op.block].rpo != NONE) {
            O->alive.data[oi] = 1;
            O->live.data[O->live.count++] = oi;
        }
    }
    const u32 nb = f->blocks.count;
    vresize(&O->term, nb, 0xFF);
    vresize(&O->has_stmts, nb, 0xFF);
    vec_reserve(&O->cbranch, nb + 1);
    O->cbranch.count = nb;
    for (u32 b = 0; b < nb; ++b) {
        const PirBlock& B = f->blocks.data[b];
        for (u32 k = 0; k < B.count; ++k) O->pos.data[f->order.data[B.first + k]] = k;
        for (u32 k = B.count; k-- > 0;) {
            const u32 oi = f->order.data[B.first + k];
            if (f->ops.data[oi].flags & OPF_DEAD) continue;
            if (pir_is_terminator(f->ops.data[oi].kind)) O->term.data[b] = oi;
            break;
        }
        const u32 t = O->term.data[b];
        const u32 c = t != NONE && f->ops.data[t].kind == P_CBRANCH && B.nsucc >= 2 ? f->ops.data[t].src[0] : NONE;
        O->cbranch.data[b] = (i8)(pir_is_int(f, c) ? (f->vals.data[c].c ? 0 : 1) : -1);
    }
    O->flow.count = 0;
    for (u32 li = 0; li < O->live.count; ++li) {
        const u32 oi = O->live.data[li];
        const PirOp& op = f->ops.data[oi];
        const u32* s = pir_srcs(f, &op);
        for (u32 k = 0; k < op.nsrc; ++k)
            if (s[k] != NONE && s[k] < nv) {
                O->user.data[s[k]] = oi;
                if (!(((op.kind == P_LOAD || op.kind == P_STORE) && k == 0) || mem_arg(op, k))) O->addr_only.data[s[k]] = 0;
            }
        if (op.kind == P_TRUNC || op.kind == P_COPY || op.kind == P_PHI || op.kind == P_SELECT) vec_push(&O->flow, oi);
        if (op.kind == P_CALLOUT && f->vals.data[op.dst].uses) {
            const PirVal& m = f->vals.data[op.src[0]];
            if (m.kind == V_SSA && m.def != NONE && pir_is_call(f->ops.data[m.def].kind) && O->callout.data[m.def] == NONE) O->callout.data[m.def] = oi;
        }
        if (op.dst != NONE && float_producer(op)) O->isf.data[op.dst] = 1;
        // float consumers
        if ((op.kind >= P_FADD && op.kind <= P_FUNORD) || op.kind == P_F2I || op.kind == P_F2IR || op.kind == P_F2F)
            for (u32 k = 0; k < op.nsrc && k < 2; ++k)
                if (s[k] != NONE) O->isf.data[s[k]] = 1;
        // C's fma / fmaf (scalar FMA instructions): float in, float out
        if (op.kind == P_INTRIN && op.dst != NONE && op.aux2 < f->names.count && op.nsrc == 3 &&
            (!strcmp(f->names.data[op.aux2], "fma") || !strcmp(f->names.data[op.aux2], "fmaf"))) {
            O->isf.data[op.dst] = 1;
            for (u32 k = 0; k < 3; ++k)
                if (s[k] != NONE && s[k] < nv) O->isf.data[s[k]] = 1;
        }
        // signedness votes
        auto vote = [&](u32 v, int d) { if (v != NONE && v < nv) O->sign.data[v] += d; };
        switch (op.kind) {
            case P_SLT: case P_SLE: case P_SGT: case P_SGE: case P_SDIV: case P_SREM: vote(s[0], 1); vote(s[1], 1); break;
            case P_ULT: case P_ULE: case P_UGT: case P_UGE: case P_UDIV: case P_UREM: vote(s[0], -1); vote(s[1], -1); break;
            case P_SAR: case P_SEXT: vote(s[0], 1); break;
            case P_SHR: if (!(f->vm && (f->vm->isa == ISA_JVM || f->vm->isa == ISA_DALVIK))) vote(s[0], -1); break;
            case P_ZEXT: vote(s[0], -1); break;
            case P_I2F: if (op.aux & PIR_CVT_UNSIGNED) vote(s[0], -1); break;
            default: break;
        }
        if (op.dst != NONE && op.dst < nv) {
            if ((op.kind == P_SHR && !(f->vm && (f->vm->isa == ISA_JVM || f->vm->isa == ISA_DALVIK))) ||
                op.kind == P_UDIV || op.kind == P_UREM || op.kind == P_ZEXT)
                O->sign.data[op.dst] -= 1;
            if (op.kind == P_F2I && (op.aux & PIR_CVT_UNSIGNED)) O->sign.data[op.dst] -= 1;
            if (op.kind == P_SAR || op.kind == P_SDIV || op.kind == P_SREM || op.kind == P_SEXT) O->sign.data[op.dst] += 1;
        }
    }
    // signedness of a low part counts for the whole register value (parameters are read through TRUNC)
    for (u32 li = O->flow.count; li-- > 0;) {
        const PirOp& op = f->ops.data[O->flow.data[li]];
        if ((op.kind == P_TRUNC && op.aux2 == 0) || op.kind == P_COPY)
            if (op.src[0] < nv && op.dst < nv) O->sign.data[op.src[0]] += O->sign.data[op.dst];
    }
    // bytecode: values the front end typed as floating point
    if (f->vm)
        for (u32 v = 0; v < nv; ++v)
            if (f->vals.data[v].vf & VF_FLOAT) O->isf.data[v] = 1;
    // bytecode with untyped registers (Dalvik): elements of double[] / float[] arrays and the double / float
    // arguments of calls are floating point (a const-wide stored there is a double, not its bits)
    if (f->vm && f->vm->managed && f->vm->insn_name)
        for (u32 oi = 0; oi < no; ++oi) {
            if (!op_live_now(f, oi)) continue;
            const PirOp& op = f->ops.data[oi];
            const u32* s = pir_srcs(f, &op);
            if (op.kind == P_MCALL || (op.kind == P_NEW && op.aux == VNEW_OBJECT)) {
                char pl[64];
                const u32 npl = f->vm->isa == ISA_JVM || f->vm->isa == ISA_DALVIK ? f->vm->insn_name(f, op.addr, VIN_PARAMS, pl, sizeof(pl)) : 0;
                const u32 first = op.kind == P_NEW || op.aux == VCK_STATIC ? 2 : 3;
                u32 k = 0;
                for (u32 i = first; i < op.nsrc && k < npl; ++i) {
                    if (s[i] == NONE || is_mem(O, s[i])) continue;
                    if ((pl[k] == 'D' || pl[k] == 'F') && s[i] < nv) O->isf.data[s[i]] = 1;
                    ++k;
                }
            } else if ((op.kind == P_ASTORE || op.kind == P_ALOAD) && op.nsrc >= 2) {
                // the array's type: what its defining instruction produces
                u32 a = s[0];
                const PirOp* d = pir_def(f, a);
                for (u32 g = 0; g < 4 && d && (d->kind == P_COPY || d->kind == P_PHI) && d->nsrc; ++g) d = pir_def(f, d->src[0]);
                if (!d) continue;
                const PirOp* src = d;
                if (d->kind == P_CALLOUT) src = pir_def(f, d->src[0]);
                if (!src || src->addr == RVA_NONE) continue;
                char tb[64];
                if (!f->vm->insn_name(f, src->addr, VIN_VTYPE, tb, sizeof(tb))) continue;
                if (strcmp(tb, "double[]") && strcmp(tb, "float[]")) continue;
                const u32 x = op.kind == P_ASTORE ? (op.nsrc > 2 ? s[2] : NONE) : op.dst;
                if (x != NONE && x < nv) O->isf.data[x] = 1;
            }
        }
    // Seed scalar float on XMM inputs read at <= 8 bytes unless used in integer bit-ops / vector ops,
    // and propagate float across P_CALL arguments typed ARGK_FLOAT (prototype or positional callee summary).
    if (!f->vm) {
        Vec<u8> xmm_bad = {};
        Vec<u8> xmm_maxw = {};
        if (vresize(&xmm_bad, nv, 0) && vresize(&xmm_maxw, nv, 0)) {
            auto is_xmm_in = [&](u32 v) -> bool {
                if (v >= nv) return false;
                const PirVal& x = f->vals.data[v];
                if (x.kind != V_SSA || x.def != NONE || !x.uses || x.loc == NONE) return false;
                const PirLoc& l = f->locs.data[x.loc];
                return l.space == LS_REG && is_float_reg(f->arch, l.reg);
            };
            auto is_int_bitop = [](const PirOp& op) -> bool {
                if ((op.kind >= P_ADD && op.kind <= P_NOT) || (op.kind >= P_ULT && op.kind <= P_SGE) ||
                    op.kind == P_I2F || op.kind == P_SEXT || op.kind == P_INSERT || op.kind == P_CONCAT)
                    return true;
                if (op.kind == P_INTRIN) return true;
                return false;
            };
            for (u32 li = 0; li < O->live.count; ++li) {
                const PirOp& op = f->ops.data[O->live.data[li]];
                const u32* s = pir_srcs(f, &op);
                if (op.kind == P_CALL && op.nsrc >= 2) {
                    Rva target = RVA_NONE;
                    if (pir_is_int(f, s[0])) target = image_rva(&f->prog->img, f->vals.data[s[0]].c);
                    else if (const PirOp* ld = pir_def(f, s[0]); ld && ld->kind == P_LOAD && pir_is_int(f, ld->src[0]))
                        target = image_rva(&f->prog->img, f->vals.data[ld->src[0]].c);
                    if (target != RVA_NONE) {
                        if (const DecompProto* p = decomp_proto_ref(O->dc, target); p && p->nargs != 0xFF) {
                            for (u32 k = 0; k + 2 < op.nsrc && k < p->nargs && k < 16; ++k)
                                if (p->arg_kind[k] == ARGK_FLOAT && s[2 + k] != NONE && s[2 + k] < nv)
                                    O->isf.data[s[2 + k]] = 1;
                        } else if (f->cc->positional) {
                            const u32 fn = an_func_at(f->an, target);
                            const FuncSummary* cs = fn != NONE ? decomp_summary(O->dc, fn) : nullptr;
                            if (cs && cs->state == 2 && cs->float_mask) {
                                for (u32 k = 0; k + 2 < op.nsrc && k < 8; ++k)
                                    if (((cs->float_mask >> k) & 1) && s[2 + k] != NONE && s[2 + k] < nv &&
                                        (vsz(O, s[2 + k]) == 4 || vsz(O, s[2 + k]) == 8))
                                        O->isf.data[s[2 + k]] = 1;
                            }
                        }
                    }
                }
                for (u32 k = 0; k < op.nsrc; ++k) {
                    const u32 sv = s[k];
                    if (sv == NONE || sv >= nv) continue;
                    // Direct use of XMM input or low TRUNC of XMM input
                    u32 root_in = NONE;
                    u32 use_w = vsz(O, sv);
                    if (is_xmm_in(sv)) {
                        root_in = sv;
                        if (op.kind == P_TRUNC && op.aux2 == 0) {
                            if (op.size > xmm_maxw.data[root_in]) xmm_maxw.data[root_in] = (u8)(op.size > 255 ? 255 : op.size);
                            continue;
                        }
                    } else if (const PirOp* d = pir_def(f, sv); d && d->kind == P_TRUNC && d->aux2 == 0 && is_xmm_in(d->src[0])) {
                        root_in = d->src[0];
                        use_w = d->size;
                    }
                    if (root_in == NONE) continue;
                    if (use_w > xmm_maxw.data[root_in]) xmm_maxw.data[root_in] = (u8)(use_w > 255 ? 255 : use_w);
                    const bool fma_ok = op.kind == P_INTRIN && op.aux2 < f->names.count &&
                                        (!strcmp(f->names.data[op.aux2], "fma") || !strcmp(f->names.data[op.aux2], "fmaf"));
                    if (!fma_ok && is_int_bitop(op)) xmm_bad.data[root_in] = 1;
                    if (op.kind == P_LOAD || (op.kind == P_STORE && k == 0)) xmm_bad.data[root_in] = 1;
                }
            }
            for (u32 v = 0; v < nv; ++v) {
                if (!is_xmm_in(v) || xmm_bad.data[v]) continue;
                const u32 mw = xmm_maxw.data[v] ? xmm_maxw.data[v] : vsz(O, v);
                if (mw == 4 || mw == 8) O->isf.data[v] = 1;
            }
            for (u32 li = 0; li < O->flow.count; ++li) {
                const PirOp& op = f->ops.data[O->flow.data[li]];
                if (op.kind == P_TRUNC && op.aux2 == 0 && (op.size == 4 || op.size == 8) && op.src[0] < nv &&
                    O->isf.data[op.src[0]] && op.dst < nv)
                    O->isf.data[op.dst] = 1;
            }
        }
        vec_free(&xmm_bad);
        vec_free(&xmm_maxw);
    }
    // float through copies / phis / selects (a sweep that changes nothing ends it: the next would not either)
    for (u32 iter = 0, changed = 1; iter < 3 && changed; ++iter) {
        changed = 0;
        for (u32 li = 0; li < O->flow.count; ++li) {
            const PirOp& op = f->ops.data[O->flow.data[li]];
            // a float read from the low part of a vector register: the register (web) holds that float
            if (op.kind == P_TRUNC) {
                if (op.aux2 == 0 && O->isf.data[op.dst] && op.src[0] < nv && !O->isf.data[op.src[0]]) { O->isf.data[op.src[0]] = 1; changed = 1; }
                continue;
            }
            const u32* s = pir_srcs(f, &op);
            const u32 from = op.kind == P_SELECT ? 1 : 0;
            bool any = O->isf.data[op.dst] != 0;
            for (u32 k = from; k < op.nsrc; ++k) any |= s[k] != NONE && O->isf.data[s[k]];
            if (!any) continue;
            changed |= !O->isf.data[op.dst];
            O->isf.data[op.dst] = 1;
            for (u32 k = from; k < op.nsrc; ++k)
                if (s[k] != NONE) { changed |= !O->isf.data[s[k]]; O->isf.data[s[k]] = 1; }
        }
    }
}

// ---- phi webs ----

// Ops of a block's leading phi group: phis, plus dead ops and copies the optimizer left in place of folded phis
// (a phi after them still belongs to the group).
static bool is_phi_prefix(const PirOp& op) { return op.kind == P_PHI || op.kind == P_COPY || (op.flags & OPF_DEAD); }

namespace {
struct DefPoint {
    u32 block;
    i32 pos;                        // -2 = function input, -1 = phi (block start)
};
}  // namespace

static DefPoint def_point(const OutState* O, u32 v) {
    const PirVal& x = O->f->vals.data[v];
    if (x.def == NONE) return DefPoint{ O->f->entry, -2 };
    const PirOp& op = O->f->ops.data[x.def];
    return DefPoint{ op.block, op.kind == P_PHI ? -1 : (i32)O->pos.data[x.def] };
}

static bool cand_live_out(const OutState* O, u32 v, u32 b) {
    const u32 c = O->cand_of.data[v];
    return c != NONE && (O->live_out.data[(size_t)b * O->words + c / 64] >> (c % 64)) & 1;
}

// Is `x` (defined at a point dominating `at`) live right after `at`?
static bool live_after(const OutState* O, u32 x, DefPoint at) {
    const PirFunc* f = O->f;
    if (cand_live_out(O, x, at.block)) return true;
    const PirBlock& B = f->blocks.data[at.block];
    for (u32 k = (u32)(at.pos + 1 > 0 ? at.pos + 1 : 0); k < B.count; ++k) {
        const u32 oi = f->order.data[B.first + k];
        const PirOp& op = f->ops.data[oi];
        if (op.kind == P_PHI || (op.flags & OPF_DEAD)) continue;
        const u32* s = pir_srcs(f, &op);
        for (u32 i = 0; i < op.nsrc; ++i)
            if (s[i] == x) return true;
    }
    return false;
}

static bool interferes(const OutState* O, u32 a, u32 b) {
    const DefPoint da = def_point(O, a), db = def_point(O, b);
    bool a_first;
    if (da.block == db.block) a_first = da.pos <= db.pos;
    else if (pir_dominates(O->f, da.block, db.block)) a_first = true;
    else if (pir_dominates(O->f, db.block, da.block)) a_first = false;
    else return false;
    return a_first ? live_after(O, a, db) : live_after(O, b, da);
}

static void liveness(OutState* O) {
    PirFunc* f = O->f;
    const u32 nb = f->blocks.count, nc = O->cand.count;
    O->words = (nc + 63) / 64;
    const size_t n = (size_t)nb * O->words;
    vec_reserve(&O->live_in, (u32)n + 1);
    vec_reserve(&O->live_out, (u32)n + 1);
    O->live_in.count = O->live_out.count = (u32)n;
    memset(O->live_in.data, 0, n * 8);
    memset(O->live_out.data, 0, n * 8);
    if (!nc || !vresize(&O->live_up, (u32)n, 0) || !vresize(&O->live_df, (u32)n, 0)) return;
    u64* up = O->live_up.data;
    u64* df = O->live_df.data;
    auto bit = [&](u64* set, u32 b, u32 c) { set[(size_t)b * O->words + c / 64] |= 1ull << (c % 64); };
    auto has = [&](const u64* set, u32 b, u32 c) { return (set[(size_t)b * O->words + c / 64] >> (c % 64)) & 1; };
    for (u32 b = 0; b < nb; ++b) {
        const PirBlock& B = f->blocks.data[b];
        if (B.rpo == NONE) continue;
        for (u32 k = 0; k < B.count; ++k) {
            const PirOp& op = f->ops.data[f->order.data[B.first + k]];
            if (op.flags & OPF_DEAD) continue;
            if (op.kind != P_PHI) {
                const u32* s = pir_srcs(f, &op);
                for (u32 i = 0; i < op.nsrc; ++i) {
                    if (s[i] == NONE || s[i] >= O->nvals) continue;
                    const u32 c = O->cand_of.data[s[i]];
                    if (c != NONE && !has(df, b, c)) bit(up, b, c);
                }
            }
            if (op.dst != NONE && op.dst < O->nvals && O->cand_of.data[op.dst] != NONE) bit(df, b, O->cand_of.data[op.dst]);
        }
    }
    if (nb == 1 && !f->blocks.data[0].nsucc) {
        memcpy(O->live_in.data, up, n * sizeof(u64));
        return;
    }
    // a phi argument is live out of the predecessor it comes from
    for (u32 r = 0; r < f->rpo.count; ++r) {
        const u32 b = f->rpo.data[r];
        const PirBlock& B = f->blocks.data[b];
        for (u32 i = 0; i < B.nsucc; ++i) {
            const PirBlock& S = f->blocks.data[f->succs.data[B.succ + i]];
            for (u32 p = 0; p < S.npred; ++p) {
                if (f->preds.data[S.pred + p] != b) continue;
                for (u32 k = 0; k < S.count; ++k) {
                    const PirOp& op = f->ops.data[f->order.data[S.first + k]];
                    if (!is_phi_prefix(op)) break;
                    if (op.kind != P_PHI || op.flags & OPF_DEAD || p >= op.nsrc) continue;
                    const u32 a = pir_srcs(f, &op)[p];
                    if (a != NONE && a < O->nvals && O->cand_of.data[a] != NONE) bit(O->live_out.data, b, O->cand_of.data[a]);
                }
            }
        }
    }
    if (O->words == 1) {
        u64* lin = O->live_in.data;
        u64* lout = O->live_out.data;
        const u32 nr = f->rpo.count;
        const u32* rpo = f->rpo.data;
        const PirBlock* blks = f->blocks.data;
        const u32* succs = f->succs.data;
        for (u32 iter = 0; iter < 100; ++iter) {
            bool changed = false;
            for (u32 r = nr; r-- > 0;) {
                const u32 b = rpo[r];
                const PirBlock& B = blks[b];
                u64 o = lout[b];
                const u32 s0 = B.succ, s1 = s0 + B.nsucc;
                for (u32 i = s0; i < s1; ++i) o |= lin[succs[i]];
                lout[b] = o;
                const u64 v = up[b] | (o & ~df[b]);
                if (v != lin[b]) { lin[b] = v; changed = true; }
            }
            if (!changed) break;
        }
        return;
    }
    for (u32 iter = 0; iter < 100; ++iter) {
        bool changed = false;
        for (u32 r = f->rpo.count; r-- > 0;) {
            const u32 b = f->rpo.data[r];
            const PirBlock& B = f->blocks.data[b];
            u64* out = O->live_out.data + (size_t)b * O->words;
            for (u32 i = 0; i < B.nsucc; ++i) {
                const u64* in = O->live_in.data + (size_t)f->succs.data[B.succ + i] * O->words;
                for (u32 w = 0; w < O->words; ++w) out[w] |= in[w];
            }
            u64* in = O->live_in.data + (size_t)b * O->words;
            for (u32 w = 0; w < O->words; ++w) {
                const u64 v = up[(size_t)b * O->words + w] | (out[w] & ~df[(size_t)b * O->words + w]);
                if (v != in[w]) { in[w] = v; changed = true; }
            }
        }
        if (!changed) break;
    }
}

static void web_widths(OutState* O);
static void detect_flag_webs(OutState* O);
static bool flag_mask(u16 kind, u64 c, u32 size);
static u32 const_src(const PirFunc* f, const PirOp* op);
static bool const_va(const OutState* O, u32 v, u64* va);

// Managed bytecode: constant value `v` is a VF_RVA string literal (including empty pool literals "").
static bool is_vm_string_lit(const OutState* O, u32 v) {
    const PirFunc* f = O->f;
    if (!f->vm || !f->vm->managed || v == NONE || !pir_is_int(f, v)) return false;
    if (!(f->vals.data[v].vf & VF_RVA)) return false;
    u64 va = 0;
    if (!const_va(O, v, &va) || va < f->prog->img.base || va - f->prog->img.base >= f->prog->img.mem_size) return false;
    const Rva rva = (Rva)(va - f->prog->img.base);
    if (an_string_at(f->an, rva) != NONE) return true;
    const VmModule* vm = f->prog->img.vm;
    const u32 si = vm ? vm_string_at(vm, rva) : VM_NONE;
    return si != VM_NONE && si < vm->string_count && !vm->strings[si].len;
}

// Managed bytecode: known value type text produced by op `oi` (from vl_call_proto / VIN_VTYPE / P_BOX / __exception).
static bool vm_op_vtype(const OutState* O, u32 oi, char* buf, u32 cap) {
    const PirFunc* f = O->f;
    if (!f->vm || !f->vm->managed || !cap || oi == NONE || oi >= f->ops.count) return false;
    buf[0] = 0;
    const PirOp& op = f->ops.data[oi];
    if (op.kind == P_CALLOUT) {
        const u32 src_op = f->vals.data[op.src[0]].def;
        if (src_op == NONE) return false;
        const PirOp& sop = f->ops.data[src_op];
        if (sop.kind != P_MCALL && sop.kind != P_NEW) return false;
        if (sop.addr != RVA_NONE) {
            DecompProto cp = {};
            if (vl_call_proto(f, sop.addr, &cp) && cp.nargs != 0xFF && cp.ret_type[0]) {
                sfmt(buf, cap, "%s", cp.ret_type);
                return buf[0] != 0;
            }
            if (f->vm->insn_name && f->vm->insn_name(f, sop.addr, VIN_VTYPE, buf, cap)) return buf[0] != 0;
        }
        return false;
    }
    if (op.kind == P_BOX) {
        sfmt(buf, cap, "%s", f->vm->isa == ISA_CIL ? "object" : "Object");
        return true;
    }
    if (!((op.kind == P_FLOAD || op.kind == P_ALOAD || op.kind == P_UNBOX) && !(op.aux & VFA_ADDR)) &&
        op.kind != P_CAST && op.kind != P_INSTOF && op.kind != P_INTRIN)
        return false;
    if (op.kind == P_INTRIN && op.aux2 < f->names.count && !strcmp(f->names.data[op.aux2], "__exception") &&
        (f->vm->isa == ISA_JVM || f->vm->isa == ISA_DALVIK)) {
        sfmt(buf, cap, "Throwable");
        return true;
    }
    return f->vm->insn_name && op.addr != RVA_NONE && f->vm->insn_name(f, op.addr, VIN_VTYPE, buf, cap) && buf[0] != 0;
}

// Known managed VIN_VTYPE / declared type across members of web `root` ("" if unknown, "*" if already mixed).
static void vm_web_known_vtype(const OutState* O, u32 root, char* buf, u32 cap) {
    buf[0] = 0;
    const PirFunc* f = O->f;
    if (!f->vm || !f->vm->managed || !cap) return;
    char tb[96];
    auto add_ty = [&](const char* t) {
        if (!t || !t[0]) return;
        if (!buf[0]) sfmt(buf, cap, "%s", t);
        else if (strcmp(buf, t) != 0) sfmt(buf, cap, "*");
    };
    for (u32 m = root; m != NONE && strcmp(buf, "*") != 0; m = O->next_member.data[m]) {
        const PirVal& mv = f->vals.data[m];
        if (mv.loc != NONE && mv.loc < f->locs.count) {
            const PirLoc& l = f->locs.data[mv.loc];
            if (l.space == LS_VAR && l.off >= 0 && (u32)l.off < f->vm->nvars && f->vm->types && f->vm->types[l.off] &&
                f->vm->types[l.off][0])
                add_ty(f->vm->types[l.off]);
        }
        if (mv.def != NONE) {
            const PirOp& d = f->ops.data[mv.def];
            if (vm_op_vtype(O, mv.def, tb, sizeof(tb))) add_ty(tb);
            else if (d.kind == P_COPY && d.nsrc >= 1 && is_vm_string_lit(O, d.src[0]))
                add_ty(f->vm->isa == ISA_CIL ? "string" : "String");
        }
    }
}

// rd's member list appended to ra's; ra stays the root.
static void link_webs(OutState* O, u32 ra, u32 rd) {
    O->next_member.data[O->last_member.data[ra]] = rd;
    O->last_member.data[ra] = O->last_member.data[rd];
    O->parent.data[rd] = ra;
    O->webn.data[ra] += O->webn.data[rd];
    O->widths_stale = true;
}

// COPY of the same size, or TRUNC to the low part: the destination may share the source's variable.
static bool coalesce_kind(const OutState* O, const PirOp& op) {
    if (op.dst == NONE || op.nsrc < 1 || !is_ssa(O, op.dst) || !is_ssa(O, op.src[0]) || is_mem(O, op.dst)) return false;
    if (op.kind == P_COPY) return vsz(O, op.dst) == vsz(O, op.src[0]);
    return op.kind == P_TRUNC && op.aux2 == 0 && vsz(O, op.src[0]) <= 8;
}

static bool flag_zext_kind(const OutState* O, const PirOp& op) {
    return op.kind == P_ZEXT && op.dst != NONE && op.nsrc >= 1 && is_ssa(O, op.dst) && is_ssa(O, op.src[0]) &&
           !is_mem(O, op.dst) && vsz(O, op.src[0]) <= 4 && op.size <= 8 && !O->isf.data[op.dst];
}

static void build_webs(OutState* O) {
    PirFunc* f = O->f;
    const u32 nv = O->nvals;
    vec_reserve(&O->parent, nv + 1);
    vec_reserve(&O->next_member, nv + 1);
    vec_reserve(&O->webn, nv + 1);
    O->parent.count = O->next_member.count = O->webn.count = nv;
    vec_reserve(&O->last_member, nv + 1);
    O->last_member.count = nv;
    memset(O->next_member.data, 0xFF, (size_t)nv * sizeof(u32));
    u32* par = O->parent.data;
    u32* lm = O->last_member.data;
    u32* wn = O->webn.data;
    for (u32 v = 0; v < nv; ++v) { par[v] = v; lm[v] = v; wn[v] = 1; }
    vresize(&O->cand_of, nv, 0xFF);
    O->cand.count = 0;
    auto add_cand = [&](u32 v) {
        if (!is_ssa(O, v) || O->cand_of.data[v] != NONE) return;
        O->cand_of.data[v] = O->cand.count;
        vec_push(&O->cand, v);
    };
    const PirOp* ops = f->ops.data;
    const u32* live = O->live.data;
    const u32 nlive = O->live.count;
    u32 flag_ops = 0;
    if (!f->vm && fold_on(O, DFO_NAMES)) {
        for (u32 li = 0; li < nlive && flag_ops < 2; ++li) {
            const PirOp& op = ops[live[li]];
            if (op.kind != P_AND && op.kind != P_OR && op.kind != P_XOR) continue;
            const u32 ci = const_src(f, &op);
            if (ci != 2 && flag_mask(op.kind, f->vals.data[pir_srcs(f, &op)[ci]].c, op.size)) ++flag_ops;
        }
    }
    bool has_phi = false, has_coal = false, has_trunc_coal = false, has_flag_zext = false;
    for (u32 li = 0; li < nlive; ++li) {
        const PirOp& op = ops[live[li]];
        if (op.kind == P_PHI) {
            if (is_mem(O, op.dst)) continue;
            has_phi = true;
            add_cand(op.dst);
            const u32* s = pir_srcs(f, &op);
            for (u32 k = 0; k < op.nsrc; ++k) add_cand(s[k]);
        } else if (coalesce_kind(O, op)) {
            has_coal = true;
            has_trunc_coal |= (op.kind == P_TRUNC);
            add_cand(op.dst);
            add_cand(op.src[0]);
        } else if (flag_ops >= 2 && flag_zext_kind(O, op)) {
            has_flag_zext = true;
            add_cand(op.dst);
            add_cand(op.src[0]);
        }
    }
    if (!O->cand.count) {
        O->words = 0;
        O->live_in.count = O->live_out.count = 0;
        O->widths_stale = true;
        O->copies.count = 0;
        vresize(&O->copy_first, f->blocks.count, 0xFF);
        return;
    }
    liveness(O);
    if (has_phi) {
        for (u32 r = 0; r < f->rpo.count; ++r) {
            const PirBlock& B = f->blocks.data[f->rpo.data[r]];
            for (u32 k = 0; k < B.count; ++k) {
                const u32 oi = f->order.data[B.first + k];
                const PirOp& op = ops[oi];
                if (!is_phi_prefix(op)) break;
                if (op.kind != P_PHI || !live_op(O, oi) || is_mem(O, op.dst)) continue;
                const u32* s = pir_srcs(f, &op);
                for (u32 i = 0; i < op.nsrc; ++i) {
                    const u32 a = s[i];
                    if (!is_ssa(O, a) || a == op.dst || vsz(O, a) != vsz(O, op.dst)) continue;
                    const u32 ra = find(O, a), rd = find(O, op.dst);
                    if (ra == rd) continue;
                    if (O->webn.data[ra] * O->webn.data[rd] > 400) continue;
                    bool clash = false;
                    for (u32 x = ra; x != NONE && !clash; x = O->next_member.data[x])
                        for (u32 y = rd; y != NONE && !clash; y = O->next_member.data[y])
                            clash = interferes(O, x, y);
                    if (clash) continue;
                    link_webs(O, ra, rd);
                }
            }
        }
    }
    // Copy coalescing: `d = s` (or `d = low part of s` when s is only ever read at that width) puts d into s's
    // variable when their live ranges don't interfere. Only compute web_widths here when a P_TRUNC coalesce exists.
    if (has_trunc_coal) web_widths(O);
    else O->widths_stale = true;
    if (has_coal) {
        for (u32 li = 0; li < nlive; ++li) {
            const PirOp& op = ops[live[li]];
            if (!coalesce_kind(O, op)) continue;
            const u32 ra = find(O, op.src[0]), rd = find(O, op.dst);
            if (ra == rd || O->webn.data[ra] * O->webn.data[rd] > 400) continue;
            if (op.kind == P_TRUNC && (O->width.data[ra] != op.size || O->width.data[rd] != op.size)) continue;
            if (op.kind == P_TRUNC && f->vm) {                  // a bytecode parameter keeps its declared width
                bool input = false;
                for (u32 x = ra; x != NONE && !input; x = O->next_member.data[x]) input = f->vals.data[x].def == NONE;
                if (input) continue;
            }
            if (op.kind == P_COPY && f->vm && f->vm->managed) { // avoid coalescing incompatible managed ref/value types
                char ta[96], td[96];
                vm_web_known_vtype(O, ra, ta, sizeof(ta));
                vm_web_known_vtype(O, rd, td, sizeof(td));
                if (ta[0] && td[0] && strcmp(ta, td) != 0) continue;
            }
            bool clash = false;
            for (u32 x = ra; x != NONE && !clash; x = O->next_member.data[x])
                for (u32 y = rd; y != NONE && !clash; y = O->next_member.data[y])
                    clash = interferes(O, x, y);
            if (!clash) link_webs(O, ra, rd);
        }
    }
    // Unify split-width flag words (`fl1`/`fl2` in x64 /O2 loops): allow non-interfering P_ZEXT / P_TRUNC coalescing
    // when both webs are flag words (or one is a flag word and the other only carries low flag bits).
    if (flag_ops >= 2 && (has_flag_zext || has_trunc_coal) && !f->vm && fold_on(O, DFO_NAMES)) {
        detect_flag_webs(O);
        for (u32 li = 0; li < nlive; ++li) {
            const PirOp& op = ops[live[li]];
            const bool is_zt = flag_zext_kind(O, op) ||
                               (op.kind == P_TRUNC && op.aux2 == 0 && coalesce_kind(O, op));
            if (!is_zt) continue;
            if (O->cand_of.data[op.src[0]] == NONE || O->cand_of.data[op.dst] == NONE) continue;
            const u32 ra = find(O, op.src[0]), rd = find(O, op.dst);
            if (ra == rd || O->webn.data[ra] * O->webn.data[rd] > 400) continue;
            // Neither web may be a function input parameter (keep parameter width/identity intact)
            bool has_in = false;
            for (u32 x = ra; x != NONE && !has_in; x = O->next_member.data[x]) has_in = f->vals.data[x].def == NONE;
            for (u32 y = rd; y != NONE && !has_in; y = O->next_member.data[y]) has_in = f->vals.data[y].def == NONE;
            if (has_in) continue;
            const u8 fra = O->role.data[ra], frd = O->role.data[rd];
            // Both classified as flag words (0x80), or one is VR_FLAGS and the other had flag ops without disqualifiers
            const bool both_flag = ((fra & 0x80) && (frd & 0x80)) ||
                                   ((fra & 0x80) && frd != 0x7F && frd >= 1) ||
                                   ((frd & 0x80) && fra != 0x7F && fra >= 1);
            if (!both_flag) continue;
            bool clash = false;
            for (u32 x = ra; x != NONE && !clash; x = O->next_member.data[x])
                for (u32 y = rd; y != NONE && !clash; y = O->next_member.data[y])
                    clash = interferes(O, x, y);
            if (!clash) {
                link_webs(O, ra, rd);
                O->role.data[ra] = 0x80;
            }
        }
    }
    // Edge copies for phi arguments left outside their phi's web (deduplicated per (pred, succ, dst_root)).
    O->copies.count = 0;
    vresize(&O->copy_first, f->blocks.count, 0xFF);
    if (has_phi) {
        for (u32 b = 0; b < f->blocks.count; ++b) {
            const PirBlock& B = f->blocks.data[b];
            if (B.rpo == NONE) continue;
            for (u32 k = 0; k < B.count; ++k) {
                const u32 oi = f->order.data[B.first + k];
                const PirOp& op = ops[oi];
                if (!is_phi_prefix(op)) break;
                if (op.kind != P_PHI || !live_op(O, oi) || is_mem(O, op.dst)) continue;
                const u32* s = pir_srcs(f, &op);
                const u32 dr = find(O, op.dst);
                for (u32 p = 0; p < op.nsrc && p < B.npred; ++p) {
                    const u32 a = s[p];
                    if (a == NONE || a == op.dst) continue;
                    if (is_ssa(O, a) && find(O, a) == dr) continue;
                    const u32 pred = f->preds.data[B.pred + p];
                    bool dup = false;
                    for (u32 ci = O->copy_first.data[pred]; ci != NONE && !dup; ci = O->copies.data[ci].next)
                        dup = O->copies.data[ci].succ == b && O->copies.data[ci].dst_root == dr;
                    if (dup) continue;
                    const u32 idx = O->copies.count;
                    if (vec_push(&O->copies, EdgeCopy{ pred, b, dr, a, O->copy_first.data[pred] }))
                        O->copy_first.data[pred] = idx;
                }
            }
        }
        // Rebuild copy_first in forward order so edge_copies emits in deterministic phi order.
        vresize(&O->copy_first, f->blocks.count, 0xFF);
        for (u32 i = O->copies.count; i-- > 0;) {
            EdgeCopy& c = O->copies.data[i];
            c.next = O->copy_first.data[c.pred];
            O->copy_first.data[c.pred] = i;
        }
    }
}

// ---- inlining ----

namespace {
struct TreeInfo {                   // (the arrays are only read up to their counts: not cleared)
    bool mem = false, side = false, vol = false;    // reads memory / has side effects / reads through a segment (volatile-like)
    u32 nodes = 0;
    u32 vars[32];
    u32 nvars = 0;
    u32 load_addr[8], load_size[8]; // the loads (alias checks), nloads > 8: too many to tell
    u32 nloads = 0;
};
}  // namespace

static void tree_walk(OutState* O, u32 v, TreeInfo* t, u32 depth);

static void tree_op(OutState* O, u32 oi, TreeInfo* t, u32 depth) {
    const PirFunc* f = O->f;
    const PirOp& op = f->ops.data[oi];
    ++t->nodes;
    if (op.kind == P_LOAD) {
        t->mem = true;
        if (op.aux) t->vol = true;
        if (t->nloads < ARRAY_COUNT(t->load_addr)) { t->load_addr[t->nloads] = op.src[0]; t->load_size[t->nloads] = op.size; }
        ++t->nloads;
    }
    if (pir_is_call(op.kind)) { t->side = true; t->mem = true; }
    if (op.kind == P_FLOAD || op.kind == P_ALOAD) { t->mem = true; t->vol = true; }   // object fields: no alias facts
    const u32* s = pir_srcs(f, &op);
    for (u32 k = 0; k < op.nsrc; ++k) tree_walk(O, s[k], t, depth + 1);
}

static void tree_walk(OutState* O, u32 v, TreeInfo* t, u32 depth) {
    if (v == NONE || depth > 40 || v >= O->nvals || is_mem(O, v)) return;
    const PirVal& x = O->f->vals.data[v];
    if (x.kind != V_SSA) return;
    if (O->inl.data[v] && x.def != NONE) {
        const PirOp& d = O->f->ops.data[x.def];
        if (d.kind == P_CALLOUT) {
            const u32 call = O->f->vals.data[d.src[0]].def;
            if (call != NONE) tree_op(O, call, t, depth);
            return;
        }
        tree_op(O, x.def, t, depth);
        return;
    }
    ++t->nodes;
    const u32 r = find(O, v);
    for (u32 i = 0; i < t->nvars; ++i)
        if (t->vars[i] == r) return;
    if (t->nvars < ARRAY_COUNT(t->vars)) t->vars[t->nvars++] = r;
    else t->side = true;            // too many to track: be conservative
}

static bool writes_var_in(OutState* O, const PirOp& x, const TreeInfo& t) {
    if (x.dst == NONE || !is_ssa(O, x.dst)) return false;
    const u32 r = find(O, x.dst);
    for (u32 i = 0; i < t.nvars; ++i)
        if (t.vars[i] == r) return true;
    return false;
}

static bool inlinable_kind(const PirOp& op) {
    switch (op.kind) {
        case P_PHI: case P_CALL: case P_UNDEF: case P_STORE: case P_FLAGS: case P_NOP: return false;
        case P_MCALL: case P_NEW: case P_FSTORE: case P_ASTORE: case P_THROW: case P_MONITOR: return false;
        case P_INTRIN: return !(op.flags & OPF_SIDE);
        default: return !pir_is_terminator(op.kind);
    }
}

static int const_branch(const OutState* O, u32 b);
static bool edge_live(const OutState* O, u32 p, u32 b);

// The one successor of block b (a jump or a constant branch), else NONE.
static u32 only_succ(const OutState* O, u32 b) {
    const PirFunc* f = O->f;
    const PirBlock& B = f->blocks.data[b];
    if (B.nsucc == 1) return f->succs.data[B.succ];
    const int cb = const_branch(O, b);
    return cb >= 0 ? f->succs.data[B.succ + cb] : NONE;
}

// The one reachable predecessor of block b with a live edge into it, else NONE.
static u32 only_pred(const OutState* O, u32 b) {
    const PirFunc* f = O->f;
    const PirBlock& B = f->blocks.data[b];
    u32 p = NONE;
    for (u32 k = 0; k < B.npred; ++k) {
        const u32 q = f->preds.data[B.pred + k];
        if (f->blocks.data[q].rpo == NONE || !edge_live(O, q, b)) continue;
        if (p != NONE && p != q) return NONE;
        p = q;
    }
    return p;
}

// DFO_TEMPS: the loads of a moved expression read the same values past op x (a store that provably writes elsewhere,
// or any store / call when they read read-only memory).
static bool loads_survive(OutState* O, const TreeInfo& t, const PirOp& x) {
    PirFunc* f = O->f;
    if (!fold_on(O, DFO_TEMPS) || t.vol || t.nloads > ARRAY_COUNT(t.load_addr)) return false;
    if (x.kind != P_STORE && !pir_is_call(x.kind)) return false;
    for (u32 i = 0; i < t.nloads; ++i) {
        if (pir_readonly(f, t.load_addr[i], t.load_size[i])) continue;
        if (pir_is_call(x.kind) || x.aux) return false;
        if (!pir_disjoint(f, t.load_addr[i], t.load_size[i], x.src[0], vsz(O, x.src[1]))) return false;
    }
    return true;
}

static bool stmt_inline_wanted(OutState* O, u32 call);

// A bytecode function with exception clauses.
static bool vm_has_eh(const PirFunc* f) {
    const VmModule* mod = f->vm ? f->prog->img.vm : nullptr;
    const u32 m = mod ? vm_method_starting(mod, f->an->funcs[f->func].start) : VM_NONE;
    return m != VM_NONE && m < mod->method_count && mod->methods[m].eh_count;
}

static void decide_inline(OutState* O) {
    PirFunc* f = O->f;
    for (u32 ri = 0; ri < f->rpo.count; ++ri) {
        const u32 b = f->rpo.data[ri];
        const PirBlock& B = f->blocks.data[b];
        if (B.rpo == NONE) continue;
        for (u32 k = 0; k < B.count; ++k) {
            const u32 oi = f->order.data[B.first + k];
            if (!live_op(O, oi)) continue;
            const PirOp& op = f->ops.data[oi];
            u32 v = op.dst;
            u32 d_op = oi;                                  // statement position of the definition
            if (op.kind == P_CALLOUT) continue;             // decided with its call
            if (pir_is_call(op.kind)) {
                const u32 co = O->callout.data[oi];
                if (co == NONE || stmt_inline_wanted(O, oi)) continue;     // a statement: `v = f(...)` (inline_stmt)
                v = f->ops.data[co].dst;
            } else if (!inlinable_kind(op)) {
                continue;
            }
            // TRUNC of a single-assignment variable declared at that width: the variable itself
            if (op.kind == P_TRUNC && op.aux2 == 0 && is_ssa(O, op.src[0]) && !O->inl.data[op.src[0]] &&
                O->webn.data[find(O, op.src[0])] == 1 && O->width.data[find(O, op.src[0])] == op.size && O->webn.data[find(O, v)] == 1) {
                O->inl.data[v] = 1;
                continue;
            }
            // var + const of a single-assignment pointer variable: an address expression, repeated where used
            if (op.kind == P_ADD && pir_is_int(f, op.src[1]) && is_ssa(O, op.src[0]) && !O->inl.data[op.src[0]] &&
                O->webn.data[find(O, op.src[0])] == 1 && vsz(O, op.src[0]) == f->ptr && !O->isf.data[op.src[0]] &&
                O->webn.data[find(O, v)] == 1 && f->vals.data[v].uses > 1) {
                if (O->addr_only.data[v]) { O->inl.data[v] = 1; continue; }
            }
            if (!is_ssa(O, v) || f->vals.data[v].uses != 1 || O->webn.data[find(O, v)] > 1) continue;
            if (O->isf.data[v] && vsz(O, v) > 8) continue;
            const u32 u = O->user.data[v];
            if (u == NONE) continue;
            const PirOp& U = f->ops.data[u];
            // the ops between the definition and its use: the rest of this block, or (DFO_TEMPS) a chain of blocks
            // each entered only from the one before
            u32 seg_b[5], seg_lo[5], seg_hi[5], nseg = 0;
            if (U.kind == P_PHI) {
                // the copy happens at the end of the predecessor this value comes from
                const PirBlock& S = f->blocks.data[U.block];
                const u32* s = pir_srcs(f, &U);
                bool from_here = false;
                for (u32 p = 0; p < U.nsrc && p < S.npred; ++p)
                    if (s[p] == v && f->preds.data[S.pred + p] == b) from_here = true;
                if (!from_here) continue;
                seg_b[0] = b; seg_lo[0] = O->pos.data[d_op] + 1; seg_hi[0] = B.count; nseg = 1;
            } else if (U.block == b) {
                if (O->pos.data[u] <= O->pos.data[d_op]) continue;
                seg_b[0] = b; seg_lo[0] = O->pos.data[d_op] + 1; seg_hi[0] = O->pos.data[u]; nseg = 1;
            } else {
                if (!fold_on(O, DFO_TEMPS)) continue;
                seg_b[0] = b; seg_lo[0] = O->pos.data[d_op] + 1; seg_hi[0] = B.count; nseg = 1;
                bool found = false;
                for (u32 cur = b; nseg < 5;) {
                    const u32 nx = only_succ(O, cur);
                    if (nx == NONE || nx == b || only_pred(O, nx) != cur) break;
                    seg_b[nseg] = nx;
                    seg_lo[nseg] = 0;
                    if (nx == U.block) { seg_hi[nseg++] = O->pos.data[u]; found = true; break; }
                    seg_hi[nseg++] = f->blocks.data[nx].count;
                    cur = nx;
                }
                if (!found) continue;
            }
            TreeInfo t;
            tree_op(O, d_op, &t, 0);
            if (t.nodes > 28) continue;
            // a call / load moved to another block could leave its try region (or enter one)
            if (nseg > 1 && (an_eh_of(f->an, f->an->funcs[f->func].start) || vm_has_eh(f))) continue;
            bool ok = true;
            for (u32 sg = 0; sg < nseg && ok; ++sg) {
                const PirBlock& SB = f->blocks.data[seg_b[sg]];
                for (u32 j = seg_lo[sg]; j < seg_hi[sg] && ok; ++j) {
                    const u32 xi = f->order.data[SB.first + j];
                    if (!live_op(O, xi)) continue;
                    const PirOp& x = f->ops.data[xi];
                    if (x.kind == P_CALLOUT && f->vals.data[x.src[0]].def == d_op) continue;
                    const bool x_side = pir_has_side_effects(&x) && !pir_is_terminator(x.kind);
                    if (t.side && x_side) ok = false;
                    else if (t.mem && x_side) ok = loads_survive(O, t, x);
                    else if (t.side && x.kind == P_LOAD && !O->inl.data[x.dst]) ok = false;
                    else if (writes_var_in(O, x, t)) ok = false;
                    else if (pir_is_call(x.kind) && O->callout.data[xi] != NONE && writes_var_in(O, f->ops.data[O->callout.data[xi]], t)) ok = false;
                }
            }
            if (ok) O->inl.data[v] = 1;
        }
    }
}

// ---- variables ----

static u32 add_name(OutState* O, const char* s) {
    const u32 at = O->names.count;
    const u32 n = (u32)strlen(s);
    if (!vec_reserve(&O->names, at + n + 1)) return 0;
    memcpy(O->names.data + at, s, n + 1);
    O->names.count += n + 1;
    return at;
}

static const char* var_name(const OutState* O, u32 var) { return O->names.data + O->vars.data[var].name; }

// Default name of a stack slot: var_18 / arg_8; below an alloca (zone z, pir.h) out_28 / out2_28 from the stack pointer.
static void stack_slot_name(char* nb, u32 cap, i64 off, u32 copy) {
    char base[32];
    if (const u32 z = sp_zone_of(off)) {
        const i64 d = off - sp_zone_base(z);
        if (z == 1) sfmt(base, sizeof(base), d < 0 ? "out_m%llX" : "out_%llX", (unsigned long long)(d < 0 ? -d : d));
        else sfmt(base, sizeof(base), d < 0 ? "out%u_m%llX" : "out%u_%llX", z, (unsigned long long)(d < 0 ? -d : d));
    } else {
        sfmt(base, sizeof(base), off < 0 ? "var_%llX" : "arg_%llX", (unsigned long long)(off < 0 ? -off : off));
    }
    if (copy > 1) sfmt(nb, cap, "%s_%u", base, copy);
    else sfmt(nb, cap, "%s", base);
}

static u32 str_hash32(const char* s) {
    u32 h = 2166136261u;
    for (const u8* p = (const u8*)s; *p; ++p) { h ^= *p; h *= 16777619u; }
    return h;
}

static void vnhash_reset(OutState* O, u32 min_cap = 64) {
    u32 cap = 64;
    while (cap < min_cap) cap *= 2;
    if (!vec_reserve(&O->vnhash, cap)) { O->vn_cap = 0; return; }
    memset(O->vnhash.data, 0xFF, (size_t)cap * sizeof(VarNameSlot));
    O->vn_cap = cap;
}

static bool vnhash_has(const OutState* O, const char* name, u32 h) {
    if (!O->vn_cap) {
        for (u32 i = 0; i < O->vars.count; ++i)
            if (!strcmp(O->names.data + O->vars.data[i].name, name)) return true;
        return false;
    }
    const u32 mask = O->vn_cap - 1;
    const VarNameSlot* ht = O->vnhash.data;
    const OutVar* vs = O->vars.data;
    const char* nm = O->names.data;
    u32 i = h & mask;
    while (ht[i].var != NONE) {
        if (ht[i].hash == h && !strcmp(nm + vs[ht[i].var].name, name)) return true;
        i = (i + 1) & mask;
    }
    return false;
}

static void vnhash_insert_raw(OutState* O, u32 var, u32 h) {
    const u32 mask = O->vn_cap - 1;
    VarNameSlot* ht = O->vnhash.data;
    u32 i = h & mask;
    while (ht[i].var != NONE) i = (i + 1) & mask;
    ht[i] = VarNameSlot{ h, var };
}

static void vnhash_rebuild(OutState* O) {
    vnhash_reset(O, O->vars.count * 2 + 16);
    if (!O->vn_cap) return;
    for (u32 i = 0; i < O->vars.count; ++i)
        vnhash_insert_raw(O, i, str_hash32(O->names.data + O->vars.data[i].name));
}

static void vnhash_add(OutState* O, u32 var, u32 h) {
    if (!O->vn_cap || (O->vars.count) * 2 >= O->vn_cap) {
        vnhash_rebuild(O);
        return;
    }
    vnhash_insert_raw(O, var, h);
}

// `key` identifies the variable across runs, with or without debug info (rename storage): "p<i>" parameter,
// "s<offset>" stack slot, "r<def rva>.<reg>" register value, "in.<reg>" register input.
static u32 new_var(OutState* O, const char* name, u32 size, u8 kind, const char* key = nullptr) {
    const DecompOptions& opt = O->dc->opt;
    bool user_named = false;
    if (opt.var_name && key)
        if (const char* user = opt.var_name(opt.user, O->f->an->funcs[O->f->func].start, key))
            if (user[0]) { name = user; user_named = true; }
    // a generated name another variable already has (a parameter called v1): the next free suffix
    u32 h = str_hash32(name);
    char base[128], uniq[160];
    if (!user_named && vnhash_has(O, name, h)) {
        const size_t blen = strlen(name);
        const size_t clen = blen < sizeof(base) - 1 ? blen : sizeof(base) - 1;
        memcpy(base, name, clen);
        base[clen] = 0;
        for (u32 n = 2; n < 1000; ++n) {
            sfmt(uniq, sizeof(uniq), "%s_%u", base, n);
            name = uniq;
            h = str_hash32(name);
            if (n + 1 >= 1000 || !vnhash_has(O, name, h)) break;
        }
    }
    const u32 koff = key ? add_name(O, key) : NONE;
    OutVar* v = vec_push(&O->vars);
    if (!v) return 0;
    v->name = add_name(O, name);
    v->size = size;
    v->kind = kind;
    v->tytext = v->strct = NONE;
    v->vtable = RVA_NONE;
    v->rtti_cls = NONE;
    v->key = koff;
    v->vmvar = -1;
    const u32 id = O->vars.count - 1;
    vnhash_add(O, id, h);
    return id;
}

// Narrowed width of each web: every use is TRUNC(member, 0, w) with one w.
static void web_widths(OutState* O) {
    O->widths_stale = false;
    PirFunc* f = O->f;
    const u32 nv = O->nvals;
    vresize(&O->width, nv, 0);
    const PirOp* ops = f->ops.data;
    const PirVal* vals = f->vals.data;
    u32* width = O->width.data;
    const u32* live = O->live.data;
    const u32 nlive = O->live.count;
    const u32* ext = f->ext.data;
    const u32* par = O->parent.data;
    for (u32 li = 0; li < nlive; ++li) {
        const PirOp& op = ops[live[li]];
        const u32 nsrc = op.nsrc;
        const u32* s = nsrc <= 3 ? op.src : ext + op.src[0];
        const bool is_phi = op.kind == P_PHI;
        const bool is_low_trunc = op.kind == P_TRUNC && op.aux2 == 0;
        const u32 phi_r = is_phi && op.dst < nv ? (par[op.dst] == op.dst ? op.dst : find(O, op.dst)) : NONE;
        for (u32 k = 0; k < nsrc; ++k) {
            const u32 v = s[k];
            if (v >= nv || vals[v].kind != V_SSA) continue;
            const u32 r = par[v] == v ? v : find(O, v);
            if (is_phi && phi_r == r) continue;
            u32& w = width[r];
            u32 use_w = 0xFFFF;
            if (is_low_trunc) use_w = op.size;
            else if (vals[v].size < vals[r].size) use_w = vals[v].size;      // a narrower member read whole (coalesced)
            w = w == 0 ? use_w : w == use_w ? w : 0xFFFF;
        }
    }
    for (u32 v = 0; v < nv; ++v) {
        if (par[v] != v) continue;
        u32& w = width[v];
        const u32 full = vals[v].size;
        if (w == 0 || w >= full) w = full;
        if (f->vm && w < full) {
            // Bytecode parameters and declared typed locals keep their declared width (no narrowing `char x` -> `sbyte`).
            bool keep_full = false;
            for (u32 m = v; m != NONE && !keep_full; m = O->next_member.data[m]) {
                const PirVal& mv = vals[m];
                if (mv.loc == NONE || mv.loc >= f->locs.count) continue;
                const PirLoc& l = f->locs.data[mv.loc];
                if (l.space != LS_VAR || l.off < 0) continue;
                const u32 idx = (u32)l.off;
                if (idx < f->vm->nparams ||
                    (f->vm->types && idx < f->vm->nvars && f->vm->types[idx] && f->vm->types[idx][0]))
                    keep_full = true;
            }
            if (keep_full) w = full;
        }
    }
}

static u32 web_width(OutState* O, u32 v) { return O->width.data[find(O, v)]; }

static int arg_position(const OutState* O, const PirLoc& l, u32 nreg_x86) {
    const CallConvDesc* cc = O->f->cc;
    if (l.space == LS_VAR) return O->f->vm && (u32)l.off < O->f->vm->nparams ? l.off : -1;     // bytecode parameter
    if (l.space == LS_REG) {
        const int i = abi_int_arg_index(cc, (u8)l.reg);
        if (i >= 0) return i;
        const int fi = abi_float_arg_index(cc, (u8)l.reg);
        if (fi >= 0) return cc->positional ? fi : cc->int_arg_count + fi;
        if (arch_is_x86(O->f->arch) && !cc->int_arg_count && (l.reg == AR_CX || l.reg == AR_DX))
            return l.reg == AR_CX ? 0 : 1;   // thiscall / fastcall
        return -1;
    }
    if (l.space == LS_STACK && l.off >= cc->stack_arg_offset) {
        const u32 base = cc->positional ? cc->int_arg_count : (cc->int_arg_count ? cc->int_arg_count : nreg_x86);
        return (int)(base + (u32)(l.off - cc->stack_arg_offset) / cc->ptr_size);
    }
    if (l.space == LS_STACK && cc->home_space && l.off >= (i32)cc->ptr_size && l.off < cc->stack_arg_offset)
        return (l.off - (i32)cc->ptr_size) / (i32)cc->ptr_size;
    return -1;
}

static void set_type_text(OutState* O, u32 var, const char* text, u32 size, bool inferred);

// `base`, or base_2, base_3, ... when another variable has that name already.
static void unique_var_name(const OutState* O, const char* base, char* out, u32 cap) {
    sfmt(out, cap, "%s", base);
    if (!vnhash_has(O, out, str_hash32(out))) return;
    for (u32 k = 2; k < 1000; ++k) {
        sfmt(out, cap, "%s_%u", base, k);
        if (k + 1 >= 1000 || !vnhash_has(O, out, str_hash32(out))) return;
    }
}

// The debug-info scope of LS_VAR `idx` that the web rooted at r belongs to: the one its first store (by address)
// opens (a store right before the scope's first instruction, or inside it), the latest such; nullptr.
static const PirVmScope* vm_scope_of(const OutState* O, u32 r, u32 idx) {
    const PirFunc* f = O->f;
    Rva first = RVA_NONE;
    for (u32 m = r; m != NONE; m = O->next_member.data[m]) {
        const u32 d = f->vals.data[m].def;
        if (d == NONE || f->ops.data[d].addr == RVA_NONE) continue;
        if (f->ops.data[d].addr < first) first = f->ops.data[d].addr;
    }
    if (first == RVA_NONE) return nullptr;
    // a scope the store lies in (the innermost: latest start), else one starting right after it (dex: up to 5 code
    // units of the storing instruction)
    const PirVmScope* in = nullptr;
    const PirVmScope* next = nullptr;
    for (u32 i = 0; i < f->vm->nscopes; ++i) {
        const PirVmScope& s = f->vm->scopes[i];
        if (s.var != idx || first >= s.hi) continue;
        if (s.lo <= first) { if (!in || s.lo > in->lo) in = &s; }
        else if (s.lo - first <= 10 && (!next || s.lo < next->lo)) next = &s;
    }
    return in ? in : next;
}

static bool vm_is_prim_type(const char* t) {
    return !strcmp(t, "boolean") || !strcmp(t, "byte") || !strcmp(t, "char") || !strcmp(t, "short") ||
           !strcmp(t, "int") || !strcmp(t, "long") || !strcmp(t, "float") || !strcmp(t, "double") || !strcmp(t, "void");
}

static bool vm_op_is_prim(u16 k) {
    switch (k) {
        case P_ADD: case P_SUB: case P_MUL: case P_UDIV: case P_SDIV: case P_UREM: case P_SREM:
        case P_AND: case P_OR: case P_XOR: case P_SHL: case P_SHR: case P_SAR: case P_ROL: case P_ROR:
        case P_NEG: case P_NOT: case P_ZEXT: case P_SEXT: case P_TRUNC:
        case P_ULT: case P_ULE: case P_UGT: case P_UGE: case P_SLT: case P_SLE: case P_SGT: case P_SGE:
        case P_FADD: case P_FSUB: case P_FMUL: case P_FDIV: case P_FNEG: case P_FABS: case P_FSQRT:
        case P_FMIN: case P_FMAX: case P_FEQ: case P_FNE: case P_FLT: case P_FLE: case P_FUNORD:
        case P_I2F: case P_F2I: case P_F2IR: case P_F2F: case P_ALEN:
            return true;
        default: return false;
    }
}

// True when a JVM/Dalvik web is demonstrably a primitive, so a reference scope_type from a reused slot cannot taint it.
static bool vm_web_is_primitive(const OutState* O, u32 r) {
    const PirFunc* f = O->f;
    if (O->role.data[r] != 0) return true;
    for (u32 m = r; m != NONE; m = O->next_member.data[m]) {
        if (O->isf.data[m]) return true;
        const u32 d = f->vals.data[m].def;
        if (d == NONE) continue;
        const PirOp& op = f->ops.data[d];
        if (vm_op_is_prim(op.kind)) return true;
        if (op.kind == P_PHI) {
            const u32* s = pir_srcs(f, &op);
            for (u32 k = 0; k < op.nsrc; ++k) {
                const u32 sv = s[k];
                if (sv != NONE && f->vals.data[sv].kind == V_CONST &&
                    !(f->vals.data[sv].vf & (VF_NULL | VF_RVA | VF_MEM)) && f->vals.data[sv].c != 0)
                    return true;
            }
        }
    }
    return false;
}

// ---- variable roles (DESIGN.md §6.6 "Output passes", role names) ----
//
// Locals (and unnamed non-escaped stack slots) classified by use pattern:
//   VR_FLAGS: word of bit flags (`v |= 0x10`, `v &= ~4`, `v & 8`) -> fl1, fl2, ...
//   VR_IDX:   counted loop induction variable starting at 0, +1 step -> i, j, k, idx, ...
//   VR_BOOL:  strictly boolean 0/1 predicate local -> flag, ok, b1, b2, ...
//   VR_LEN:   length / size from strlen/wcslen/array.length -> len, n, size, ...
namespace {
enum VarRole : u8 { VR_NONE = 0, VR_FLAGS = 0x80, VR_IDX = 1, VR_BOOL = 2, VR_LEN = 3 };
}  // namespace

// The web a source value stands for: through single-use copies / extensions / low truncations (printed inline).
static u32 role_root(OutState* O, u32 v) {
    PirFunc* f = O->f;
    for (u32 k = 0; k < 4; ++k) {
        const PirOp* d = pir_def(f, v);
        if (!d || f->vals.data[v].uses != 1 || O->webn.data[find(O, v)] != 1) break;
        if (d->kind != P_COPY && d->kind != P_ZEXT && d->kind != P_SEXT && !(d->kind == P_TRUNC && d->aux2 == 0)) break;
        if (!is_ssa(O, d->src[0])) break;
        v = d->src[0];
    }
    return find(O, v);
}

static bool single_bit(u64 c) { return c && !(c & (c - 1)); }
static bool low_mask(u64 c) { return c >= 3 && !(c & (c + 1)); }      // 0..0111: a truncation / remainder

// Constant `c` of an `op` (P_AND / P_OR / P_XOR, `size` bytes) that works on single bits: one or a few bits set or
// tested, all but a few kept, one toggled. Masks of low bits (& 0xFF, & 7) and alignment (& ~0xF) are not flags.
static bool flag_mask(u16 kind, u64 c, u32 size) {
    const u64 m = size >= 8 ? ~0ull : (1ull << (size * 8)) - 1;
    c &= m;
    if (!c || c == m) return false;
    if (kind == P_XOR) return single_bit(c);
    if (low_mask(c)) return false;
    return kind != P_AND || !low_mask(~c & m);
}

// Scores while detect_flag_webs runs (O->role): flag operations seen (low 7 bits; RS_BAD: not a flag word), RS_FLAGS
// once classified. Afterwards local_roles stores VarRole per web root.
enum : u8 { RS_COUNT = 0x7F, RS_BAD = 0x7F, RS_FLAGS = VR_FLAGS };

static u32 const_src(const PirFunc* f, const PirOp* op) {      // index of a constant source of a 2-source op, 2: none
    const u32* s = pir_srcs(f, op);
    if (op->nsrc != 2 || s[0] == NONE || s[1] == NONE) return 2;
    return f->vals.data[s[1]].kind == V_CONST ? 1 : f->vals.data[s[0]].kind == V_CONST ? 0 : 2;
}

// A value made from flag words: a classified web, a bit operation on one, or a choice between such values and
// constants (`c ? fl | 16 : fl`: what select / cmov make of `if (c) fl |= 16`).
static bool flagish(OutState* O, u32 v, u32 depth) {
    if (!is_ssa(O, v)) return false;
    if (O->role.data[role_root(O, v)] & RS_FLAGS) return true;
    const PirOp* d = pir_def(O->f, v);
    if (!d || !depth) return false;
    const u32* s = pir_srcs(O->f, d);
    if (d->kind == P_AND || d->kind == P_OR || d->kind == P_XOR) {
        const u32 ci = const_src(O->f, d);
        return ci != 2 && flag_mask(d->kind, O->f->vals.data[s[ci]].c, d->size) && flagish(O, s[1 - ci], depth - 1);
    }
    if (d->kind != P_SELECT || d->nsrc != 3) return false;
    bool any = false;
    for (u32 k = 1; k < 3; ++k) {
        if (s[k] == NONE) return false;
        if (O->f->vals.data[s[k]].kind == V_CONST) continue;
        if (!flagish(O, s[k], depth - 1)) return false;
        any = true;
    }
    return any;
}

// Computes raw flag-word scores in O->role (low 7 bits = hit count or RS_BAD; RS_FLAGS bit set when classified).
// Shared by build_webs (split-width flag coalescing) and local_roles.
static void detect_flag_webs(OutState* O) {
    PirFunc* f = O->f;
    vresize(&O->role, O->nvals, 0);
    u8* sc = O->role.data;
    auto hit = [&](u32 r) { if (sc[r] < RS_COUNT - 1) ++sc[r]; };
    auto bad = [&](u32 v) { if (is_ssa(O, v)) sc[role_root(O, v)] = RS_BAD; };
    const PirOp* ops = f->ops.data;
    const u32* live = O->live.data;
    const u32 nlive = O->live.count;
    bool has_select = false;
    for (u32 li = 0; li < nlive; ++li) {
        const PirOp& op = ops[live[li]];
        const u32* s = pir_srcs(f, &op);
        switch (op.kind) {
        case P_AND: case P_OR: case P_XOR: {
            const u32 ci = const_src(f, &op);
            if (ci == 2 || !is_ssa(O, s[1 - ci]) || !flag_mask(op.kind, f->vals.data[s[ci]].c, op.size)) break;
            const u32 r = role_root(O, s[1 - ci]);
            hit(r);
            if (is_ssa(O, op.dst) && find(O, op.dst) != r) hit(find(O, op.dst));   // v = x | 4: made as flags
            break;
        }
        case P_SELECT:
            has_select = true;
            break;
        case P_ADD: case P_SUB: case P_MUL: case P_UDIV: case P_SDIV: case P_UREM: case P_SREM: case P_NEG:
            bad(op.dst);                        // counted / computed
            for (u32 k = 0; k < op.nsrc; ++k) bad(s[k]);
            break;
        case P_SHL: case P_ULT: case P_ULE: case P_UGT: case P_UGE: case P_SLT: case P_SLE: case P_SGT: case P_SGE:
        case P_I2F:
            for (u32 k = 0; k < op.nsrc; ++k) bad(s[k]);
            break;
        case P_LOAD: case P_STORE: bad(s[0]); break;                 // an address
        case P_ALOAD: case P_ASTORE: if (op.nsrc > 1) bad(s[1]); break;   // an index
        default: break;
        }
    }
    bool has_one = false;
    for (u32 v = 0; v < O->nvals; ++v) {
        if (O->parent.data[v] != v) continue;
        if (sc[v] != RS_BAD && sc[v] >= 2) sc[v] |= RS_FLAGS;
        else if (sc[v] == 1) has_one = true;
    }
    // webs with one flag operation that a select makes from flag words (chains of them: a few rounds)
    if (has_select && has_one) {
        for (u32 round = 0; round < 4; ++round) {
            bool changed = false;
            for (u32 li = 0; li < nlive; ++li) {
                const PirOp& op = ops[live[li]];
                if (op.kind != P_SELECT || !is_ssa(O, op.dst)) continue;
                const u32 r = find(O, op.dst);
                if ((sc[r] & RS_FLAGS) || sc[r] == RS_BAD || !sc[r] || !flagish(O, op.dst, 4)) continue;
                sc[r] |= RS_FLAGS;
                changed = true;
            }
            if (!changed) break;
        }
    }
    for (u32 v = 0; v < O->nvals; ++v) {
        if (O->parent.data[v] != v) { sc[v] = 0; continue; }
        bool flt = vsz(O, v) > 8;
        for (u32 m = v; m != NONE && !flt; m = O->next_member.data[m]) flt = O->isf.data[m] != 0;
        if (flt) sc[v] = RS_BAD;
    }
}

static bool is_len_callee_name(const char* n) {
    if (!n || !n[0]) return false;
    if (n[0] == '_') ++n;
    static const char* const k[] = { "strlen", "wcslen", "strnlen", "wcsnlen", "lstrlenA", "lstrlenW", "mbslen", "tcslen" };
    for (const char* s : k)
        if (!strcmp(n, s)) return true;
    return false;
}

// O->role per web root: VR_FLAGS, VR_IDX, VR_BOOL, VR_LEN, or VR_NONE.
static void local_roles(OutState* O) {
    PirFunc* f = O->f;
    vresize(&O->role, O->nvals, 0);
    if (O->no_names || !fold_on(O, DFO_NAMES)) return;
    detect_flag_webs(O);
    u8* sc = O->role.data;
    for (u32 v = 0; v < O->nvals; ++v)
        sc[v] = (O->parent.data[v] == v && (sc[v] & RS_FLAGS)) ? VR_FLAGS : VR_NONE;

    // Secondary roles (VR_IDX, VR_BOOL, VR_LEN) on unclassified non-float webs.
    enum : u8 {
        IR_PTR = 1,          // used directly as a dereferenced base pointer
        IR_INDEXED = 2,      // used as an array index or loop-compared
        IR_BAD_BOOL = 4,     // used in arithmetic / ordered compare / non-bool op
        IR_BOOL_DEF = 8,     // has a boolean producer (compare / logical / cond)
        IR_LEN_DEF = 16,     // defined by strlen/wcslen/P_ALEN
    };
    Vec<u8> info = {};
    if (!vresize(&info, O->nvals, 0)) return;
    const PirOp* ops = f->ops.data;
    const u32* live = O->live.data;
    const u32 nlive = O->live.count;
    for (u32 li = 0; li < nlive; ++li) {
        const PirOp& op = ops[live[li]];
        const u32* s = pir_srcs(f, &op);
        switch (op.kind) {
            case P_LOAD: case P_STORE:
                if (is_ssa(O, s[0])) {
                    const u32 r = role_root(O, s[0]);
                    info.data[r] |= IR_PTR | IR_BAD_BOOL;
                    // Look through P_ADD(base, idx * stride) or P_ADD(base, idx) for array indexing
                    if (const PirOp* ad = pir_def(f, s[0]); ad && ad->kind == P_ADD && ad->nsrc == 2) {
                        for (u32 j = 0; j < 2; ++j) {
                            u32 idxv = ad->src[j];
                            if (const PirOp* sd = pir_def(f, idxv); sd && (sd->kind == P_MUL || sd->kind == P_SHL) && sd->nsrc == 2 && pir_is_int(f, sd->src[1]))
                                idxv = sd->src[0];
                            if (const PirOp* xd = pir_def(f, idxv); xd && (xd->kind == P_SEXT || xd->kind == P_ZEXT))
                                idxv = xd->src[0];
                            if (is_ssa(O, idxv)) info.data[role_root(O, idxv)] |= IR_INDEXED;
                        }
                    }
                }
                if (op.kind == P_LOAD && is_ssa(O, op.dst)) info.data[find(O, op.dst)] |= IR_BAD_BOOL;
                break;
            case P_ALOAD: case P_ASTORE:
                if (op.nsrc > 1 && is_ssa(O, s[1])) info.data[role_root(O, s[1])] |= IR_INDEXED | IR_BAD_BOOL;
                if (op.kind == P_ALOAD && is_ssa(O, op.dst)) info.data[find(O, op.dst)] |= IR_BAD_BOOL;
                break;
            case P_ALEN:
                if (is_ssa(O, op.dst)) info.data[find(O, op.dst)] |= IR_LEN_DEF | IR_BAD_BOOL;
                break;
            case P_CALLOUT:
                if (is_ssa(O, op.dst)) {
                    const u32 r = find(O, op.dst);
                    info.data[r] |= IR_BAD_BOOL;
                    if (op.aux == CO_INT) {
                        const PirOp* call = pir_def(f, s[0]);
                        if (call && call->kind == P_CALL && call->nsrc >= 1) {
                            const u32 ct = pir_srcs(f, call)[0];
                            Rva trva = RVA_NONE;
                            if (pir_is_int(f, ct)) trva = image_rva(&f->prog->img, f->vals.data[ct].c);
                            else if (const PirOp* ld = pir_def(f, ct); ld && ld->kind == P_LOAD && pir_is_int(f, ld->src[0]))
                                trva = image_rva(&f->prog->img, f->vals.data[ld->src[0]].c);
                            if (trva != RVA_NONE) {
                                char nb[128];
                                const char* cn = decomp_name(O->dc, trva, true, nb, sizeof(nb));
                                if (!cn) {
                                    if (const Import* imp = import_at(O->dc, trva)) cn = imp->name;
                                }
                                if (is_len_callee_name(cn)) info.data[r] |= IR_LEN_DEF;
                            }
                        }
                    }
                }
                break;
            case P_EQ: case P_NE: case P_ULT: case P_ULE: case P_UGT: case P_UGE:
            case P_SLT: case P_SLE: case P_SGT: case P_SGE: case P_FEQ: case P_FNE: case P_FLT: case P_FLE:
                if (is_ssa(O, op.dst)) info.data[find(O, op.dst)] |= IR_BOOL_DEF;
                for (u32 k = 0; k < op.nsrc; ++k) {
                    if (!is_ssa(O, s[k])) continue;
                    const u32 r = role_root(O, s[k]);
                    info.data[r] |= IR_INDEXED;
                    if (op.kind != P_EQ && op.kind != P_NE) info.data[r] |= IR_BAD_BOOL;
                    else if (op.nsrc == 2 && pir_is_int(f, s[1 - k]) && f->vals.data[s[1 - k]].c > 1) info.data[r] |= IR_BAD_BOOL;
                }
                break;
            case P_LNOT: case P_LAND: case P_LOR: case P_COND:
                if (is_ssa(O, op.dst)) info.data[find(O, op.dst)] |= IR_BOOL_DEF;
                break;
            case P_ZEXT:
                if (is_ssa(O, op.dst) && is_ssa(O, s[0]) && vsz(O, s[0]) == 1) {
                    if (const PirOp* sd = pir_def(f, s[0]); sd && (pir_is_compare(sd->kind) || sd->kind == P_LNOT || sd->kind == P_LAND || sd->kind == P_LOR || sd->kind == P_COND))
                        info.data[find(O, op.dst)] |= IR_BOOL_DEF;
                }
                break;
            case P_ADD: case P_SUB: case P_MUL: case P_UDIV: case P_SDIV: case P_UREM: case P_SREM:
            case P_SHL: case P_SHR: case P_SAR: case P_ROL: case P_ROR: case P_NEG: case P_NOT:
            case P_I2F: case P_F2I: case P_F2IR: case P_SEXT:
                if (is_ssa(O, op.dst)) info.data[find(O, op.dst)] |= IR_BAD_BOOL;
                for (u32 k = 0; k < op.nsrc; ++k)
                    if (is_ssa(O, s[k])) info.data[role_root(O, s[k])] |= IR_BAD_BOOL;
                break;
            case P_AND: case P_OR: case P_XOR: {
                const u32 ci = const_src(f, &op);
                const bool bool_xor = op.kind == P_XOR && ci != 2 && f->vals.data[s[ci]].c == 1;
                if (!bool_xor) {
                    if (is_ssa(O, op.dst)) info.data[find(O, op.dst)] |= IR_BAD_BOOL;
                    for (u32 k = 0; k < op.nsrc; ++k)
                        if (is_ssa(O, s[k])) info.data[role_root(O, s[k])] |= IR_BAD_BOOL;
                }
                break;
            }
            default: break;
        }
    }

    // Detect VR_IDX: loop-header P_PHI initialized to 0 and stepped unconditionally by +1 on back-edge(s).
    auto peel_idx_root = [&](u32 v) -> u32 {
        for (u32 step = 0; step < 4 && is_ssa(O, v); ++step) {
            if (find(O, v) == v) {
                const PirOp* d = pir_def(f, v);
                if (!d) break;
                if ((d->kind == P_COPY || d->kind == P_ZEXT || (d->kind == P_TRUNC && d->aux2 == 0)) && is_ssa(O, d->src[0])) {
                    v = d->src[0];
                    continue;
                }
                break;
            }
            const PirOp* d = pir_def(f, v);
            if (d && (d->kind == P_COPY || d->kind == P_ZEXT || (d->kind == P_TRUNC && d->aux2 == 0)) && is_ssa(O, d->src[0])) {
                v = d->src[0];
                continue;
            }
            break;
        }
        return is_ssa(O, v) ? find(O, v) : NONE;
    };
    auto is_step_plus1 = [&](u32 v, u32 r) -> bool {
        for (u32 step = 0; step < 4 && is_ssa(O, v); ++step) {
            const PirOp* d = pir_def(f, v);
            if (!d) return false;
            if (d->kind == P_COPY || d->kind == P_ZEXT || (d->kind == P_TRUNC && d->aux2 == 0)) { v = d->src[0]; continue; }
            if ((d->kind == P_ADD || d->kind == P_SUB) && d->nsrc == 2 && pir_is_int(f, d->src[1]) && is_ssa(O, d->src[0])) {
                const i64 k = pir_sext(f->vals.data[d->src[1]].c, vsz(O, d->src[1]));
                const i64 delta = d->kind == P_ADD ? k : -k;
                if (delta == 1 && (role_root(O, d->src[0]) == r || peel_idx_root(d->src[0]) == r)) return true;
            }
            return false;
        }
        return false;
    };
    for (u32 li = 0; li < nlive; ++li) {
        const PirOp& op = ops[live[li]];
        if (op.kind != P_PHI || !is_ssa(O, op.dst) || is_mem(O, op.dst)) continue;
        const u32 r = find(O, op.dst);
        if (sc[r] != VR_NONE || (info.data[r] & IR_PTR) || !(info.data[r] & IR_INDEXED)) continue;
        const u32 w = web_width(O, r);
        if (w != 4 && w != 8) continue;
        bool flt = false;
        for (u32 m = r; m != NONE && !flt; m = O->next_member.data[m]) flt = O->isf.data[m] != 0;
        if (flt) continue;
        const PirBlock& H = f->blocks.data[op.block];
        const u32* s = pir_srcs(f, &op);
        bool has_zero_init = false, has_back_inc = false, bad_back = false;
        for (u32 p = 0; p < op.nsrc && p < H.npred; ++p) {
            const u32 pb = f->preds.data[H.pred + p];
            if (pir_dominates(f, op.block, pb)) {
                if (is_step_plus1(s[p], r)) has_back_inc = true;
                else bad_back = true;
            } else if (pir_is_int(f, s[p]) && f->vals.data[s[p]].c == 0) {
                has_zero_init = true;
            }
        }
        if (has_zero_init && has_back_inc && !bad_back) sc[r] = VR_IDX;
    }

    // Detect VR_BOOL and VR_LEN on remaining unclassified webs.
    for (u32 r = 0; r < O->nvals; ++r) {
        if (O->parent.data[r] != r || sc[r] != VR_NONE) continue;
        bool flt = false, has_input = false;
        for (u32 m = r; m != NONE && !flt; m = O->next_member.data[m]) {
            flt = O->isf.data[m] != 0;
            has_input |= f->vals.data[m].def == NONE;
        }
        if (flt || has_input) continue;
        const u32 w = web_width(O, r);
        if ((info.data[r] & IR_LEN_DEF) && !(info.data[r] & IR_PTR) && (w == 4 || w == 8)) {
            sc[r] = VR_LEN;
            continue;
        }
        if (!(info.data[r] & IR_BAD_BOOL) && !(info.data[r] & IR_PTR) && w <= 4) {
            // Every non-phi/copy definition in the web must be strictly boolean (compare/logical/cond or 0/1 const)
            bool ok = true, any_bool = (info.data[r] & IR_BOOL_DEF) != 0;
            u32 c01 = 0;
            for (u32 m = r; m != NONE && ok; m = O->next_member.data[m]) {
                const PirOp* d = pir_def(f, m);
                if (!d) { ok = false; break; }
                if (d->kind == P_PHI) {
                    const u32* ps = pir_srcs(f, d);
                    for (u32 k = 0; k < d->nsrc && ok; ++k) {
                        if (pir_is_int(f, ps[k])) {
                            if (f->vals.data[ps[k]].c > 1) ok = false;
                            else ++c01;
                        } else if (is_ssa(O, ps[k]) && find(O, ps[k]) != r) {
                            const PirOp* ad = pir_def(f, ps[k]);
                            if (!ad || !(pir_is_compare(ad->kind) || ad->kind == P_LNOT || ad->kind == P_LAND ||
                                         ad->kind == P_LOR || ad->kind == P_COND || ad->kind == P_COPY))
                                ok = false;
                            else any_bool = true;
                        }
                    }
                } else if (d->kind == P_COPY) {
                    if (pir_is_int(f, d->src[0])) {
                        if (f->vals.data[d->src[0]].c > 1) ok = false;
                        else ++c01;
                    }
                } else if (pir_is_compare(d->kind) || d->kind == P_LNOT || d->kind == P_LAND || d->kind == P_LOR ||
                           d->kind == P_COND || (d->kind == P_ZEXT && (info.data[r] & IR_BOOL_DEF))) {
                    any_bool = true;
                } else if (d->kind == P_SELECT && d->nsrc == 3 &&
                           (!pir_is_int(f, d->src[1]) || f->vals.data[d->src[1]].c <= 1) &&
                           (!pir_is_int(f, d->src[2]) || f->vals.data[d->src[2]].c <= 1)) {
                    any_bool = true;
                } else {
                    ok = false;
                }
            }
            if (ok && (any_bool || (w == 1 && c01 >= 2))) sc[r] = VR_BOOL;
        }
    }
    vec_free(&info);
}

static bool is_dll_entry_name(const char* n) {
    if (!n || !n[0]) return false;
    return !strcmp(n, "DllMain") || !strcmp(n, "_DllMainCRTStartup") || !strcmp(n, "DllMainCRTStartup") ||
           !strcmp(n, "DllEntryPoint") || !strcmp(n, "dllmain_dispatch") || !strcmp(n, "__DllMainCRTStartup");
}

static bool is_dll_entry_func(OutState* O) {
    const PirFunc* f = O->f;
    if (f->vm || f->prog->img.format != FMT_PE) return false;
    const Rva start = f->an->funcs[f->func].start;
    if (f->prog->img.is_dll && start == f->prog->img.entry) return true;
    char buf[64];
    return is_dll_entry_name(decomp_name(O->dc, start, true, buf, sizeof(buf)));
}

static void assign_vars(OutState* O) {
    PirFunc* f = O->f;
    local_roles(O);
    O->vars.count = 0;
    O->names.count = 0;
    vnhash_reset(O);
    O->ntemp = 0;
    O->dll_reason_var = NONE;
    vresize(&O->rootvar, O->nvals, 0xFF);
    vresize(&O->loc_names, f->locs.count, 0);

    // function inputs (used SSA values without a definition), in value order
    O->inputs.count = 0;
    for (u32 v = 0; v < O->nvals; ++v) {
        const PirVal& x = f->vals.data[v];
        if (x.kind == V_SSA && x.def == NONE && x.uses) vec_push(&O->inputs, v);
    }
    // parameters: function inputs in argument locations
    u32 nreg_x86 = 0;
    if (arch_is_x86(f->arch) && !f->cc->int_arg_count) {
        for (u32 ii = 0; ii < O->inputs.count; ++ii) {
            const PirVal& x = f->vals.data[O->inputs.data[ii]];
            if (x.loc == NONE) continue;
            const PirLoc& l = f->locs.data[x.loc];
            if (l.space == LS_REG && l.reg == AR_DX) nreg_x86 = 2;
            else if (l.space == LS_REG && l.reg == AR_CX && nreg_x86 < 1) nreg_x86 = 1;
        }
    }
    u32 pv[32];
    u32 psize[32];
    for (u32 i = 0; i < 32; ++i) { pv[i] = NONE; psize[i] = 0; }
    O->nparams = 0;
    for (u32 ii = 0; ii < O->inputs.count; ++ii) {
        const u32 v = O->inputs.data[ii];
        const PirVal& x = f->vals.data[v];
        if (x.loc == NONE) continue;
        if (!f->cc->positional && f->locs.data[x.loc].space == LS_STACK) continue;     // below, by offset and width
        const int p = arg_position(O, f->locs.data[x.loc], nreg_x86);
        if (p < 0 || p >= 32) continue;
        // Win64 positions are shared by rcx.. and xmm0..: an integer register wins unless only the float one is read
        const bool is_int = f->locs.data[x.loc].space != LS_REG || !is_float_reg(f->arch, f->locs.data[x.loc].reg);
        if (pv[p] == NONE || (is_int && f->locs.data[f->vals.data[pv[p]].loc].space == LS_REG &&
                              is_float_reg(f->arch, f->locs.data[f->vals.data[pv[p]].loc].reg))) {
            pv[p] = v;
            psize[p] = f->vm ? f->locs.data[x.loc].size : web_width(O, v);   // bytecode: the declared width
        }
        if ((u32)p + 1 > O->nparams) O->nparams = (u32)p + 1;
    }
    if (!f->cc->positional) {
        // stack parameters in offset order; a double takes two slots, unused slots in between are unnamed params
        struct SP { i32 off; u32 v; };
        SP sps[32];
        u32 ns = 0;
        for (u32 ii = 0; ii < O->inputs.count && ns < 32; ++ii) {
            const u32 v = O->inputs.data[ii];
            const PirVal& x = f->vals.data[v];
            if (x.loc == NONE) continue;
            const PirLoc& l = f->locs.data[x.loc];
            if (l.space != LS_STACK || l.off < f->cc->stack_arg_offset) continue;
            u32 j = ns++;
            while (j && sps[j - 1].off > l.off) { sps[j] = sps[j - 1]; --j; }
            sps[j] = SP{ l.off, v };
        }
        u32 pos = f->cc->int_arg_count ? f->cc->int_arg_count : nreg_x86;
        if (O->nparams > pos) pos = O->nparams;
        i32 expect = f->cc->stack_arg_offset;
        const i32 slot = f->cc->ptr_size;
        for (u32 i = 0; i < ns && pos < 32; ++i) {
            while (expect + slot <= sps[i].off && pos < 31) { ++pos; expect += slot; }
            pv[pos] = sps[i].v;
            psize[pos] = web_width(O, sps[i].v);
            const u32 w = f->locs.data[f->vals.data[sps[i].v].loc].size;
            expect = sps[i].off + (i32)((w + slot - 1) / slot) * slot;
            ++pos;
        }
        if (pos > O->nparams && ns) O->nparams = pos;
    }
    const DecompProto* proto = decomp_proto_ref(O->dc, f->an->funcs[f->func].start);
    const bool has_proto = proto && proto->nargs != 0xFF;
    if (has_proto && proto->nargs <= 32 && proto->nargs > O->nparams) O->nparams = proto->nargs;
    // Win64: the registers the callers pass (the summary they use) are parameters even when only dead code reads them
    // (`mov [rsp+10h], dl` read by a filter funclet, debugger notification stores), so call sites and the signature
    // agree; variadic functions cap their fixed parameter count and print `...`.
    const FuncSummary* sum = !f->vm && !has_proto ? decomp_summary(O->dc, f->func) : nullptr;
    if (f->cc->positional && sum && sum->state == 2 && !sum->variadic) {
        const u32 want = sum->stack_args ? f->cc->int_arg_count + sum->stack_args : sum->int_args;
        if (want > O->nparams && want <= 32) O->nparams = want;
    }
    O->variadic = (has_proto && proto->variadic) || (sum && sum->state == 2 && sum->variadic);
    if (O->variadic) {
        const u32 fixed = has_proto ? proto->nargs : sum->va_fixed;
        if (has_proto && fixed <= 32) O->nparams = fixed;
        else if (!has_proto && fixed > 0 && fixed <= 32 && fixed < O->nparams) O->nparams = fixed;
    }
    // Debug-info names (PDB): parameters in declaration order, locals by their stack slot.
    DebugVar dv[64];
    u32 ndv = O->no_names ? 0 : decomp_debug_vars(O->dc, f->an->funcs[f->func].start, dv, 64);
    if (ndv > 64) ndv = 64;
    u32 ndv_params = 0;
    while (ndv_params < ndv && (dv[ndv_params].flags & DV_PARAM)) ++ndv_params;
    char buf[64];
    for (u32 i = 0; i < O->nparams; ++i) {
        if (O->no_names) buf[0] = 0;
        else if (has_proto && i < 16 && proto->arg_names[i]) sfmt(buf, sizeof(buf), "%s", proto->arg_names[i]);
        else if (f->vm && f->vm->names && i < f->vm->nparams && f->vm->names[i] && f->vm->names[i][0])
            sfmt(buf, sizeof(buf), "%s", f->vm->names[i]);
        else if (i < ndv_params && dv[i].name[0]) sfmt(buf, sizeof(buf), "%s", dv[i].name);
        else sfmt(buf, sizeof(buf), "a%u", i + 1);
        const u32 size = pv[i] != NONE                                 ? psize[i]
                         : has_proto && i < 16 && proto->arg_size[i]  ? proto->arg_size[i]
                         : sum && i < 8 && sum->int_width[i]          ? sum->int_width[i]
                                                                      : f->ptr;
        char key[16];
        if (!O->no_names) sfmt(key, sizeof(key), "p%u", i);
        const u32 var = new_var(O, buf, size, VK_PARAM, O->no_names ? nullptr : key);
        O->param_var[i] = var;
        if (pv[i] != NONE) {
            O->rootvar.data[find(O, pv[i])] = var;
            O->vars.data[var].isf = O->isf.data[pv[i]];
            O->vars.data[var].uns = O->sign.data[pv[i]] < 0;
        } else if (has_proto && i < 16 && proto->arg_kind[i] == ARGK_FLOAT) {
            O->vars.data[var].isf = 1;
        }
    }
    O->dll_reason_var = (O->nparams >= 2 && is_dll_entry_func(O)) ? O->param_var[1] : NONE;
    // everything else that is materialized, in block order
    u32 nlocal = 0, nflag = 0, nidx = 0, nbool = 0, nlen = 0;
    // an automatic name: v<n>, or role-based (fl<n> / i,j,k,idx / flag,ok,b<n> / len,n,size)
    auto pick_pool = [&](char* nb, u32 cap, const char* const* pool, u32 npool, u32& cur, const char* fallback) {
        for (;;) {
            if (cur < npool) sfmt(nb, cap, "%s", pool[cur++]);
            else sfmt(nb, cap, "%s%u", fallback, ++cur - npool);
            if (!vnhash_has(O, nb, str_hash32(nb)) || cur > npool + 100) return;
        }
    };
    auto auto_name = [&](char* nb, u32 cap, u32 r) {
        static const char* const IDX_NAMES[] = { "i", "j", "k", "idx" };
        static const char* const BOOL_NAMES[] = { "flag", "ok" };
        static const char* const LEN_NAMES[] = { "len", "n", "size" };
        switch (O->role.data[r]) {
            case VR_FLAGS: sfmt(nb, cap, "fl%u", ++nflag); break;
            case VR_IDX: pick_pool(nb, cap, IDX_NAMES, ARRAY_COUNT(IDX_NAMES), nidx, "idx"); break;
            case VR_BOOL: pick_pool(nb, cap, BOOL_NAMES, ARRAY_COUNT(BOOL_NAMES), nbool, "b"); break;
            case VR_LEN: pick_pool(nb, cap, LEN_NAMES, ARRAY_COUNT(LEN_NAMES), nlen, "len"); break;
            default: sfmt(nb, cap, "v%u", ++nlocal); break;
        }
    };
    auto var_for = [&](u32 v) {
        const u32 r = find(O, v);
        if (O->rootvar.data[r] != NONE) return;
        const PirVal& x = f->vals.data[r];
        char nb[128], key[48];
        nb[0] = 0;
        u8 kind = VK_LOCAL;
        u32 loc = x.loc;
        // name stack webs after their slot, unexpected register inputs after the register
        for (u32 m = r; m != NONE && loc == NONE; m = O->next_member.data[m]) loc = f->vals.data[m].loc;
        i32 vmvar = -1;
        const char* scope_type = nullptr;
        if (O->no_names) {
            if (loc != NONE && f->locs.data[loc].space == LS_VAR && f->vm) {
                vmvar = f->locs.data[loc].off;
                // no name is printed, but the debug-info scope's type is part of the types recorded
                if (f->vm->nscopes && (u32)vmvar >= f->vm->nparams)
                    if (const PirVmScope* s = vm_scope_of(O, r, (u32)vmvar)) scope_type = s->type;
            } else if (loc != NONE && f->locs.data[loc].space == LS_STACK) kind = VK_STACK;
            else if (x.def == NONE && loc != NONE) kind = VK_INPUT;
        } else if (loc != NONE && f->locs.data[loc].space == LS_VAR && f->vm) {
            // bytecode local: its name from the module (wasm name section, CIL / JVM debug info), else v<n> / l<index>
            const i32 idx = f->locs.data[loc].off;
            const u32 n = ++O->loc_names.data[loc];
            const char* nm = (u32)idx < f->vm->nvars && f->vm->names ? f->vm->names[idx] : nullptr;
            if (f->vm->nscopes && (u32)idx >= f->vm->nparams) {
                // debug-info scopes: the one the web's first store opens (a slot holds several variables)
                if (const PirVmScope* s = vm_scope_of(O, r, (u32)idx)) { nm = s->name; scope_type = s->type; }
            }
            if (nm) unique_var_name(O, nm, nb, sizeof(nb));
            else auto_name(nb, sizeof(nb), r);
            if (n == 1) sfmt(key, sizeof(key), "l%d", idx);
            else sfmt(key, sizeof(key), "l%d.%u", idx, n);
            vmvar = idx;
        } else if (loc != NONE && f->locs.data[loc].space == LS_STACK) {
            const i32 off = f->locs.data[loc].off;
            const u32 n = ++O->loc_names.data[loc];         // several webs of one slot: var_18, var_18_2, ...
            const char* debug = nullptr;                     // the PDB's name for this slot
            for (u32 k = 0; k < ndv && !debug; ++k)
                if ((dv[k].flags & DV_STACK) && dv[k].frame_off == off && dv[k].name[0]) debug = dv[k].name;
            bool is_input_web = false;
            for (u32 m = r; m != NONE && !is_input_web; m = O->next_member.data[m])
                is_input_web = f->vals.data[m].def == NONE;
            const bool home_local = off >= 0 && !sp_zone_of(off) &&
                (!is_input_web || (f->cc->home_space && off < f->cc->stack_arg_offset));
            if (debug) {
                if (n == 1) sfmt(nb, sizeof(nb), "%s", debug);
                else sfmt(nb, sizeof(nb), "%s_%u", debug, n);
            } else if (O->role.data[r] != VR_NONE && !f->locs.data[loc].escaped) {
                auto_name(nb, sizeof(nb), r);
            } else if (home_local) {
                auto_name(nb, sizeof(nb), r);
            } else {
                stack_slot_name(nb, sizeof(nb), off, n);
            }
            if (n == 1) sfmt(key, sizeof(key), "s%d", off);
            else sfmt(key, sizeof(key), "s%d.%u", off, n);
            kind = VK_STACK;
        } else if (x.def == NONE && loc != NONE) {
            const PirLoc& l = f->locs.data[loc];
            const u32 max_abi = arch_is_arm(f->arch) ? 64u : 48u;
            const u8 rsz = arch_is_arm(f->arch) ? (u8)(l.size > 255 ? 0 : l.size) : (u8)f->ptr;
            if (l.space == LS_REG && l.reg < max_abi) sfmt(nb, sizeof(nb), "in_%s", abi_reg_name(f->arch, (u8)l.reg, rsz));
            else sfmt(nb, sizeof(nb), "in_%u", loc);
            sfmt(key, sizeof(key), "in.%u", l.space == LS_REG ? l.reg : loc);
            kind = VK_INPUT;
        } else {
            auto_name(nb, sizeof(nb), r);
            // the first definition of the web: instruction address + register (stable across PDB / no PDB)
            Rva at = RVA_NONE;
            for (u32 m = r; m != NONE; m = O->next_member.data[m]) {
                const PirVal& mv = f->vals.data[m];
                if (mv.def != NONE && f->ops.data[mv.def].addr < at) at = f->ops.data[mv.def].addr;
            }
            const u32 reg = loc != NONE && f->locs.data[loc].space == LS_REG ? f->locs.data[loc].reg : 0xFFFF;
            sfmt(key, sizeof(key), "r%X.%u", at, reg);
        }
        const u32 var = new_var(O, nb, web_width(O, r), kind, O->no_names ? nullptr : key);
        O->vars.data[var].isf = O->isf.data[r];
        O->vars.data[var].off = loc != NONE ? f->locs.data[loc].off : 0;
        O->vars.data[var].vmvar = vmvar;
        if (scope_type && scope_type[0]) {
            const bool vm_ref_mismatch = f->vm && (f->vm->isa == ISA_JVM || f->vm->isa == ISA_DALVIK) &&
                                         !vm_is_prim_type(scope_type) && vm_web_is_primitive(O, r);
            if (!vm_ref_mismatch) set_type_text(O, var, scope_type, O->vars.data[var].size, false);
        }
        i32 sg = 0;
        for (u32 m = r; m != NONE; m = O->next_member.data[m]) {
            sg += O->sign.data[m];
            O->vars.data[var].isf |= O->isf.data[m];
        }
        O->vars.data[var].uns = sg < 0;
        O->rootvar.data[r] = var;
    };
    for (u32 ii = 0; ii < O->inputs.count; ++ii)
        if (!is_mem(O, O->inputs.data[ii])) var_for(O->inputs.data[ii]);
    for (u32 bi = 0; bi < f->blocks.count; ++bi) {
        const PirBlock& B = f->blocks.data[bi];
        if (B.rpo == NONE) continue;
        for (u32 k = 0; k < B.count; ++k) {
            const u32 oi = f->order.data[B.first + k];
            if (!live_op(O, oi)) continue;
            const PirOp& op = f->ops.data[oi];
            u32 v = op.dst;
            if (pir_is_call(op.kind)) {
                const u32 co = O->callout.data[oi];
                if (co == NONE) continue;
                v = f->ops.data[co].dst;
            }
            if (!is_ssa(O, v) || is_mem(O, v) || O->inl.data[v]) continue;
            if (!f->vals.data[v].uses && O->webn.data[find(O, v)] <= 1) continue;
            var_for(v);
        }
    }
    for (u32 i = 0; i < O->copies.count; ++i) var_for(O->copies.data[i].dst_root);
    O->nlocal = nlocal;
    O->nflag = nflag;
}

static u32 var_of(OutState* O, u32 v) {
    if (!is_ssa(O, v)) return NONE;
    return O->rootvar.data[find(O, v)];
}

// The 16-byte value of a cpuid (ir/lift.cpp lift_cpuid): its variable is an `int v[4]` that `__cpuid(ex)` fills.
static bool is_cpuid(const OutState* O, u32 v) {
    const PirOp* d = is_ssa(O, v) ? pir_def(O->f, v) : nullptr;
    return d && d->kind == P_INTRIN && d->size == 16 && d->aux2 < O->f->names.count && !strcmp(O->f->names.data[d->aux2], "__cpuidex");
}

// ---- token output ----

// Tokens go to the statement tree's buffer (expression runs); the printer lays them out (ctree.cpp).
static void tok(OutState* O, u8 kind, const char* s, u32 ref = NONE, Rva site = RVA_NONE) { ct_tok(&O->T, kind, s, ref, site); }

static void tokf(OutState* O, u8 kind, u32 ref, const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    const int n = vfmt(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    ct_tok_n(&O->T, kind, buf, n < 0 ? (u32)strlen(buf) : n < (int)sizeof(buf) ? (u32)n : (u32)sizeof(buf) - 1, ref);
}

static void sp(OutState* O) { tok(O, DTK_SPACE, " "); }
// Statement -> instruction range: everything printed for a statement widens its range (the line map).
static void note_addr(OutState* O, Rva a) {
    if (a == RVA_NONE) return;
    // statements come in address order mostly: the instruction after the last one looked up, else a search
    const Analysis* an = O->f->an;
    u32 ii = NONE;
    for (u32 h = O->insn_hint; h < an->insn_count && h < O->insn_hint + 4 && an->insns[h].rva <= a; ++h)
        if (an->insns[h].rva == a) { ii = h; break; }
    if (ii == NONE) ii = an_insn_at(an, a);
    if (ii != NONE) O->insn_hint = ii;
    const Rva end = ii != NONE ? a + O->f->an->insns[ii].len : a + 1;
    if (O->line_lo == RVA_NONE || a < O->line_lo) O->line_lo = a;
    if (end > O->line_hi) O->line_hi = end;
}

// A new statement node (last child of the current block); its range starts empty.
static u32 nbegin(OutState* O, u8 kind) {
    O->line_lo = RVA_NONE;
    O->line_hi = 0;
    O->inl_note = RVA_NONE;
    return ct_add(&O->T, kind);
}

// Takes the range noted since begin() into the node, and an "inlined from" comment for an inlined call.
static void nend(OutState* O, u32 n) {
    if (n == NONE) return;
    CNode& c = O->T.nodes.data[n];
    c.lo = O->line_lo;
    c.hi = O->line_lo == RVA_NONE ? 0 : O->line_hi;
    O->line_lo = RVA_NONE;
    O->line_hi = 0;
    if (O->inl_note != RVA_NONE) ++O->out->stats.inlined;
    if (O->inl_note != RVA_NONE && c.tail == NONE) {
        char nb[160], buf[220];
        const char* name = decomp_name(O->dc, O->f->an->funcs[O->inl_callee].start, true, nb, sizeof(nb));
        sfmt(buf, sizeof(buf), "// inlined from %s()", name ? name : "?");
        const u32 m = ct_mark(&O->T);
        tok(O, DTK_COMMENT, buf, O->f->an->funcs[O->inl_callee].start, O->inl_note);   // ref: the callee, site: the call
        O->T.nodes.data[n].tail = ct_run(&O->T, m);
    }
    O->inl_note = RVA_NONE;
}

// e[k] of node n = the tokens emitted by `fn` (a lambda).
template <class F> static void run_of(OutState* O, u32 n, u32 k, F fn) {
    const u32 m = ct_mark(&O->T);
    fn();
    const u32 r = ct_run(&O->T, m);
    if (n != NONE) O->T.nodes.data[n].e[k] = r;
}

static bool is_java_vm(const PirFunc* f) { return f->vm && (f->vm->isa == ISA_JVM || f->vm->isa == ISA_DALVIK); }
static bool is_cil_vm(const PirFunc* f) { return f->vm && f->vm->isa == ISA_CIL; }
// 1-byte type for byte-offset pointer casts and raw byte arrays (`char` is 16-bit UTF-16 in Java / C#).
static const char* byte_type_for(const PirFunc* f) { return (is_cil_vm(f) || is_java_vm(f)) ? "byte" : "char"; }

static const char* int_type_for(const PirFunc* f, u32 size, bool uns) {
    if (is_java_vm(f)) {
        switch (size) {
            case 1: return "byte";
            case 2: return uns ? "char" : "short";
            case 4: return "int";
            case 8: return "long";
            default: return "_UNKNOWN";
        }
    }
    if (is_cil_vm(f)) {
        switch (size) {
            case 1: return uns ? "byte" : "sbyte";
            case 2: return uns ? "ushort" : "short";
            case 4: return uns ? "uint" : "int";
            case 8: return uns ? "ulong" : "long";
            default: return "_UNKNOWN";
        }
    }
    switch (size) {
        case 1: return uns ? "unsigned __int8" : "char";
        case 2: return uns ? "unsigned __int16" : "__int16";
        case 4: return uns ? "unsigned int" : "int";
        case 8: return uns ? "unsigned __int64" : "__int64";
        case 16: return uns ? "unsigned __int128" : "__int128";
        default: return "_UNKNOWN";
    }
}

// A plain integer type text: its width, negative for unsigned types; 0 for anything else (pointers, handles, floats).
static int int_type_text(const PirFunc* f, const char* t) {
    if (is_java_vm(f)) {
        if (!strcmp(t, "boolean")) return -1;
        if (!strcmp(t, "byte")) return 1;
        if (!strcmp(t, "short")) return 2;
        if (!strcmp(t, "char")) return -2;
        if (!strcmp(t, "int")) return 4;
        if (!strcmp(t, "long")) return 8;
        return 0;
    }
    if (is_cil_vm(f)) {
        if (!strcmp(t, "bool")) return -1;
        if (!strcmp(t, "sbyte")) return 1;
        if (!strcmp(t, "byte")) return -1;
        if (!strcmp(t, "short")) return 2;
        if (!strcmp(t, "ushort")) return -2;
        if (!strcmp(t, "char")) return -2;
        if (!strcmp(t, "int")) return 4;
        if (!strcmp(t, "uint")) return -4;
        if (!strcmp(t, "long")) return 8;
        if (!strcmp(t, "ulong")) return -8;
        if (!strcmp(t, "nint")) return (int)f->ptr;
        if (!strcmp(t, "nuint")) return -(int)f->ptr;
        return 0;
    }
    static const struct { const char* name; i8 size; } k[] = {
        { "char", 1 }, { "signed char", 1 }, { "__int8", 1 }, { "unsigned char", -1 }, { "unsigned __int8", -1 }, { "BYTE", -1 },
        { "UCHAR", -1 }, { "bool", -1 }, { "BOOLEAN", -1 }, { "short", 2 }, { "__int16", 2 }, { "SHORT", 2 },
        { "unsigned short", -2 }, { "unsigned __int16", -2 }, { "WORD", -2 }, { "USHORT", -2 }, { "wchar_t", -2 },
        { "int", 4 }, { "long", 4 }, { "INT", 4 }, { "LONG", 4 }, { "BOOL", 4 }, { "HRESULT", 4 }, { "NTSTATUS", 4 },
        { "errno_t", 4 }, { "__int32", 4 }, { "int32_t", 4 }, { "unsigned int", -4 }, { "unsigned long", -4 },
        { "unsigned", -4 }, { "DWORD", -4 }, { "UINT", -4 }, { "ULONG", -4 }, { "uint32_t", -4 }, { "__int64", 8 },
        { "long long", 8 }, { "LONGLONG", 8 }, { "int64_t", 8 }, { "unsigned __int64", -8 }, { "unsigned long long", -8 },
        { "ULONGLONG", -8 }, { "DWORD64", -8 }, { "uint64_t", -8 },
    };
    for (const auto& e : k)
        if (!strcmp(t, e.name)) return e.size;
    return 0;
}

static const char* type_name(const PirFunc* f, u32 size, bool isf, bool uns) {
    if (isf) {
        if (size == 4) return "float";
        if (size == 8) return "double";
        if (size == 10) return "long double";
    }
    if (size == 16 && isf) return "__m128";
    if (size == 32) return "__m256";
    if (size == 64) return "__m512";
    return int_type_for(f, size, uns);
}

static void type_tok(OutState* O, u32 size, bool isf, bool uns) {
    const char* t = type_name(O->f, size, isf, uns);
    if (!strcmp(t, "_UNKNOWN")) tokf(O, DTK_TYPE, NONE, "_BYTE[%u]", size);
    else tok(O, DTK_TYPE, t);
}

static void cast_tok(OutState* O, u32 size, bool isf, bool uns) {
    tok(O, DTK_PUNCT, "(");
    type_tok(O, size, isf, uns);
    tok(O, DTK_PUNCT, ")");
}

// Declared type of a variable: struct proposal pointer, prototype type text, or by size.
static void var_type_tok(OutState* O, u32 var) {
    const OutVar& v = O->vars.data[var];
    if (v.strct != NONE) { tokf(O, DTK_TYPE, NONE, "struct struct_%u *", v.strct + 1); return; }
    if (v.tytext != NONE) { tok(O, DTK_TYPE, O->names.data + v.tytext); return; }
    type_tok(O, v.size, v.isf, v.uns);
}

// ---- types from prototypes, struct proposals ----

// addr = var + off for a materialized pointer-sized integer variable.
static bool base_offset(OutState* O, u32 addr, u32* var, i64* off);

static void set_type_text(OutState* O, u32 var, const char* text, u32 size, bool inferred = false) {
    if (var == NONE || !text || !text[0] || strlen(text) >= sizeof(DecompProto::ret_type) - 1) return;     // truncated / missing
    OutVar& v = O->vars.data[var];
    if (v.tytext != NONE || v.kind == VK_ESC || v.kind == VK_TEMP || (size && size != v.size)) return;
    const u32 t = add_name(O, text);
    OutVar& v2 = O->vars.data[var];
    v2.tytext = t;
    v2.tyinf = inferred;
    if (!strcmp(text, "float") || !strcmp(text, "double") || !strcmp(text, "long double")) {
        v2.isf = 1;
    } else {
        const int k = int_type_text(O->f, text);
        if (k && (u32)(k < 0 ? -k : k) == v2.size) v2.uns = k < 0;
    }
}

// Variables passed to (or returned by / declared in) a known prototype take its parameter types.
static bool typed_field(OutState* O, u32 var, i64 off, u32 size, char* path, u32 cap,
                        char* ftype = nullptr, u32 ftype_cap = 0);

static bool is_managed_ref_name(const PirFunc* f, const char* t) {
    if (!t || !t[0] || int_type_text(f, t)) return false;
    static const char* const PRIM[] = { "float", "double", "bool", "boolean", "char", "wchar_t", "byte", "sbyte",
                                        "short", "ushort", "int", "uint", "long", "ulong", "__int64", "nint", "nuint", "void" };
    for (const char* p : PRIM)
        if (!strcmp(t, p)) return false;
    return true;
}

// Resolves authoritative C type text of an address-base expression (materialized variable or inlined load chain).
static bool expr_authoritative_type(OutState* O, u32 v, char* buf, u32 cap, u32 depth) {
    PirFunc* f = O->f;
    if (!cap || depth > 4 || v == NONE) return false;
    buf[0] = 0;
    const u32 var = var_of(O, v);
    if (var != NONE) {
        const OutVar& ov = O->vars.data[var];
        if (ov.tytext != NONE && !ov.tyinf && ov.strct == NONE) {
            sfmt(buf, cap, "%s", O->names.data + ov.tytext);
            return buf[0] != 0;
        }
        return false;
    }
    if (!is_ssa(O, v)) return false;
    const PirOp* d = pir_def(f, v);
    if (!d) return false;
    if (d->kind == P_COPY && d->nsrc >= 1) return expr_authoritative_type(O, d->src[0], buf, cap, depth + 1);
    if (d->kind == P_LOAD && !d->aux) {
        u64 cva = 0;
        const DecompGlobalTypeFn gfn = O->dc->opt.data_type;
        if (gfn && pir_is_int(f, d->src[0]) && const_va(O, d->src[0], &cva)) {
            const Rva rva = image_rva(&f->prog->img, cva);
            if (rva != RVA_NONE && gfn(O->dc->opt.user, rva, buf, cap) && buf[0]) return true;
        }
        const DecompFieldFn ffn = O->dc->opt.field;
        if (!ffn) return false;
        u32 base = d->src[0];
        i64 off = 0;
        const PirOp* ad = is_ssa(O, base) ? pir_def(f, base) : nullptr;
        if (ad && ad->kind == P_ADD && ad->nsrc >= 2 && pir_is_int(f, ad->src[1])) {
            base = ad->src[0];
            off = pir_sext(f->vals.data[ad->src[1]].c, vsz(O, ad->src[1]));
        }
        if (off < 0 || off >= 0x100000) return false;
        char bty[sizeof(DecompProto::ret_type)];
        if (!expr_authoritative_type(O, base, bty, sizeof(bty), depth + 1)) return false;
        char path[128];
        return ffn(O->dc->opt.user, bty, (u32)off, d->size, path, sizeof(path), buf, cap) && buf[0];
    }
    return false;
}

static void proto_types(OutState* O) {
    PirFunc* f = O->f;
    if (f->vm && f->vm->types)                  // bytecode locals: their declared types (CIL local signature, ...)
        for (u32 i = 0; i < O->vars.count; ++i) {
            const i32 k = O->vars.data[i].vmvar;
            if (k >= 0 && (u32)k < f->vm->nvars && f->vm->types[k] && f->vm->types[k][0])
                set_type_text(O, i, f->vm->types[k], O->vars.data[i].size);
        }
    if (f->vm && f->vm->isa == ISA_WASM)        // wasm vectors
        for (u32 i = 0; i < O->vars.count; ++i)
            if (O->vars.data[i].size == 16 && O->vars.data[i].tytext == NONE) set_type_text(O, i, "v128_t", 16);
    // Managed bytecode: collect candidate types across ALL live producers, P_COPY / P_SELECT / P_PHI arms, and
    // O->copies in each web; propagate "string"/"String" from VF_RVA string literals; widen conflicting non-null
    // reference types to "object" (CIL) / "Object" (JVM / Dalvik).
    if (f->vm && f->vm->managed) {
        const char* str_ty = f->vm->isa == ISA_CIL ? "string" : "String";
        const char* obj_ty = f->vm->isa == ISA_CIL ? "object" : "Object";
        struct VmCand {
            char first[sizeof(DecompProto::ret_type)];
            u8 count;                           // 0 = none, 1 = unique, 2+ = conflict
            u8 any_ref;
            u8 any_prim;
            u8 bad_bool;                        // arithmetic or non-0/1 integer constant in web
        };
        Vec<VmCand> cands = {};
        if (vresize(&cands, O->vars.count, 0)) {
            auto add_cand = [&](u32 var, const char* ty) {
                if (var == NONE || var >= cands.count || !ty || !ty[0]) return;
                VmCand& c = cands.data[var];
                if (is_managed_ref_name(f, ty)) c.any_ref = 1;
                else c.any_prim = 1;
                if (!c.count) {
                    sfmt(c.first, sizeof(c.first), "%s", ty);
                    c.count = 1;
                } else if (strcmp(c.first, ty) != 0) {
                    if (c.count < 2) c.count = 2;
                }
            };
            auto add_val = [&](u32 dst_var, u32 val) {
                if (dst_var == NONE || dst_var >= cands.count || val == NONE) return;
                if (is_vm_string_lit(O, val)) { add_cand(dst_var, str_ty); return; }
                if (pir_is_int(f, val)) {
                    if (!(f->vals.data[val].vf & VF_NULL) && f->vals.data[val].c > 1) cands.data[dst_var].bad_bool = 1;
                    return;
                }
                if (!is_ssa(O, val)) return;
                const u32 sv = var_of(O, val);
                if (sv != NONE && sv != dst_var && O->vars.data[sv].tytext != NONE) {
                    add_cand(dst_var, O->names.data + O->vars.data[sv].tytext);
                    return;
                }
                const u32 d = f->vals.data[val].def;
                if (d != NONE) {
                    char tb[sizeof(DecompProto::ret_type)];
                    if (vm_op_vtype(O, d, tb, sizeof(tb))) add_cand(dst_var, tb);
                }
            };
            for (u32 pass = 0; pass < 2; ++pass) {
                memset(cands.data, 0, (size_t)cands.count * sizeof(VmCand));
                for (u32 li = 0; li < O->live.count; ++li) {
                    const u32 oi = O->live.data[li];
                    const PirOp& op = f->ops.data[oi];
                    if (op.dst == NONE || !is_ssa(O, op.dst)) continue;
                    const u32 var = var_of(O, op.dst);
                    if (var == NONE || var >= cands.count) continue;
                    char tb[sizeof(DecompProto::ret_type)];
                    if (vm_op_vtype(O, oi, tb, sizeof(tb))) {
                        add_cand(var, tb);
                        continue;
                    }
                    if ((op.kind >= P_ADD && op.kind <= P_NOT) || op.kind == P_CALLOUT)
                        cands.data[var].bad_bool = 1;
                    const u32* s = pir_srcs(f, &op);
                    if (op.kind == P_COPY && op.nsrc >= 1) {
                        add_val(var, s[0]);
                    } else if (op.kind == P_SELECT && op.nsrc >= 3) {
                        add_val(var, s[1]);
                        add_val(var, s[2]);
                    } else if (op.kind == P_PHI && !is_mem(O, op.dst)) {
                        for (u32 k = 0; k < op.nsrc; ++k) add_val(var, s[k]);
                    }
                }
                for (u32 ci = 0; ci < O->copies.count; ++ci) {
                    const EdgeCopy& ec = O->copies.data[ci];
                    const u32 dv = ec.dst_root < O->rootvar.count ? O->rootvar.data[ec.dst_root] : NONE;
                    if (dv != NONE && dv < cands.count) add_val(dv, ec.src);
                }
                bool any_set = false;
                for (u32 v = 0; v < O->vars.count; ++v) {
                    if (O->vars.data[v].tytext != NONE || O->vars.data[v].isf) continue;
                    const VmCand& c = cands.data[v];
                    if (!c.count) continue;
                    if (c.count == 1) {
                        if ((!strcmp(c.first, "bool") || !strcmp(c.first, "boolean")) && c.bad_bool) continue;
                        set_type_text(O, v, c.first, O->vars.data[v].size);
                        any_set |= O->vars.data[v].tytext != NONE;
                    } else if (c.any_ref && !c.any_prim) {
                        set_type_text(O, v, obj_ty, O->vars.data[v].size);
                        any_set |= O->vars.data[v].tytext != NONE;
                    }
                }
                if (!any_set) break;
            }
        }
        vec_free(&cands);
    }
    if (const DecompProto* p = decomp_proto_ref(O->dc, f->an->funcs[f->func].start); p && p->nargs != 0xFF)
        for (u32 i = 0; i < O->nparams && i < 16 && (i < p->nargs || p->arg_type[i][0]); ++i)
            set_type_text(O, O->param_var[i], p->arg_type[i], p->arg_size[i] ? p->arg_size[i] : f->ptr);
    for (u32 li = 0; li < O->live.count; ++li) {
        const u32 oi = O->live.data[li];
        if (!pir_is_call(f->ops.data[oi].kind)) continue;
        const PirOp& op = f->ops.data[oi];
        const u32* s = pir_srcs(f, &op);
        Rva target = RVA_NONE;
        if (pir_is_int(f, s[0])) target = image_rva(&f->prog->img, f->vals.data[s[0]].c);
        else if (const PirOp* d = pir_def(f, s[0]))
            if (d->kind == P_LOAD && pir_is_int(f, d->src[0])) target = image_rva(&f->prog->img, f->vals.data[d->src[0]].c);
        auto arg_var = [&](u32 k) {
            u32 v = s[2 + k];
            if (const PirOp* d = pir_def(f, v))                 // TRUNC alias of a narrower declared variable
                if (d->kind == P_TRUNC && d->aux2 == 0 && O->inl.data[v]) v = d->src[0];
            return var_of(O, v);
        };
        const u32 co = O->callout.data[oi];
        DecompProto cp = {};
        const DecompProto* p = nullptr;
        if (f->vm && op.addr != RVA_NONE && vl_call_proto(f, op.addr, &cp) && cp.nargs != 0xFF) p = &cp;
        else if (target != RVA_NONE) p = decomp_proto_ref(O->dc, target);
        if (p && p->nargs != 0xFF) {
            const u32 sh = op.kind == P_NEW ? 1 : 0;           // a constructor's `this` is not an argument of `new`
            if (op.kind == P_NEW && op.aux == VNEW_ARRAY) continue;
            for (u32 k = 0; k + 2 < op.nsrc && k + sh < p->nargs && k + sh < 16; ++k)
                set_type_text(O, arg_var(k), p->arg_type[k + sh], p->arg_size[k + sh] ? p->arg_size[k + sh] : f->ptr);
            if (co != NONE && p->ret == RET_INT) set_type_text(O, var_of(O, f->ops.data[co].dst), p->ret_type, 0);
            continue;
        }
        if (target == RVA_NONE) continue;
        // no prototype: types the callee settled on itself (interprocedural cache)
        const u32 fn = an_func_at(f->an, target);
        if (fn == NONE || !O->dc->opt.types) continue;
        for (u32 k = 0; k + 2 < op.nsrc && k < 8; ++k) {
            const u32 var = arg_var(k);
            const char* t = decomp_inferred_param(O->dc, fn, k);
            if (var != NONE && t[0] && (!strchr(t, '*') || O->vars.data[var].size == f->ptr)) set_type_text(O, var, t, 0, true);
        }
        if (co != NONE) {
            const u32 var = var_of(O, f->ops.data[co].dst);
            const char* t = decomp_inferred_ret(O->dc, fn);
            if (var != NONE && t[0] && (!strchr(t, '*') || O->vars.data[var].size == f->ptr)) set_type_text(O, var, t, 0, true);
        }
    }
    // Native field & global type propagation (3-iteration fixed-point): propagates authoritative field types from
    // `opt.field` and global data types from `opt.data_type` onto loaded locals (and through copies / phis).
    if (!f->vm && (O->dc->opt.field || O->dc->opt.data_type)) {
        const DecompFieldFn field_fn = O->dc->opt.field;
        const DecompGlobalTypeFn gtype_fn = O->dc->opt.data_type;
        auto apply_auth = [&](u32 dv, const char* ftype) -> bool {
            if (!ftype || !ftype[0]) return false;
            OutVar& ov = O->vars.data[dv];
            if (strchr(ftype, '*') && ov.size != f->ptr) return false;
            const u32 old_ty = ov.tytext;
            const u8 old_inf = ov.tyinf;
            ov.tytext = NONE;
            set_type_text(O, dv, ftype, 0, false);
            if (O->vars.data[dv].tytext == NONE) {
                O->vars.data[dv].tytext = old_ty;
                O->vars.data[dv].tyinf = old_inf;
                return false;
            }
            return true;
        };
        for (u32 iter = 0; iter < 3; ++iter) {
            bool changed = false;
            for (u32 li = 0; li < O->live.count; ++li) {
                const PirOp& op = f->ops.data[O->live.data[li]];
                if (op.dst == NONE || !is_ssa(O, op.dst)) continue;
                const u32 dv = var_of(O, op.dst);
                if (dv == NONE) continue;
                const OutVar& dst_v = O->vars.data[dv];
                if ((dst_v.tytext != NONE && !dst_v.tyinf) || dst_v.kind == VK_ESC || dst_v.kind == VK_TEMP) continue;
                char ftype[sizeof(DecompProto::ret_type)];
                ftype[0] = 0;
                if (op.kind == P_LOAD && !op.aux) {
                    u64 cva = 0;
                    if (gtype_fn && pir_is_int(f, op.src[0]) && const_va(O, op.src[0], &cva)) {
                        const Rva rva = image_rva(&f->prog->img, cva);
                        if (rva != RVA_NONE && gtype_fn(O->dc->opt.user, rva, ftype, sizeof(ftype)) && apply_auth(dv, ftype)) {
                            changed = true;
                            continue;
                        }
                    }
                    if (field_fn) {
                        u32 bv = NONE;
                        i64 bo = 0;
                        char path[128];
                        if (base_offset(O, op.src[0], &bv, &bo) && bo >= 0 && bo < 0x100000 &&
                            typed_field(O, bv, bo, op.size, path, sizeof(path), ftype, sizeof(ftype)) && apply_auth(dv, ftype)) {
                            changed = true;
                            continue;
                        }
                        // Handle loads whose base pointer itself is an inlined global/field load (e.g. TypeInfo->static_fields)
                        u32 base = op.src[0];
                        i64 off = 0;
                        const PirOp* ad = is_ssa(O, base) ? pir_def(f, base) : nullptr;
                        if (ad && ad->kind == P_ADD && ad->nsrc >= 2 && pir_is_int(f, ad->src[1])) {
                            base = ad->src[0];
                            off = pir_sext(f->vals.data[ad->src[1]].c, vsz(O, ad->src[1]));
                        }
                        char bty[sizeof(DecompProto::ret_type)];
                        if (off >= 0 && off < 0x100000 && expr_authoritative_type(O, base, bty, sizeof(bty), 0) &&
                            field_fn(O->dc->opt.user, bty, (u32)off, op.size, path, sizeof(path), ftype, sizeof(ftype)) &&
                            apply_auth(dv, ftype)) {
                            changed = true;
                            continue;
                        }
                    }
                } else if (op.kind == P_COPY && op.nsrc >= 1 && is_ssa(O, op.src[0])) {
                    const u32 sv = var_of(O, op.src[0]);
                    if (sv != NONE && sv != dv && O->vars.data[sv].tytext != NONE && !O->vars.data[sv].tyinf &&
                        O->vars.data[sv].size == dst_v.size) {
                        sfmt(ftype, sizeof(ftype), "%s", O->names.data + O->vars.data[sv].tytext);
                        if (apply_auth(dv, ftype)) changed = true;
                    }
                } else if (op.kind == P_PHI && !is_mem(O, op.dst)) {
                    const u32* ps = pir_srcs(f, &op);
                    const char* common = nullptr;
                    bool conflict = false;
                    for (u32 k = 0; k < op.nsrc && !conflict; ++k) {
                        if (ps[k] == NONE) continue;
                        if (pir_is_int(f, ps[k]) && f->vals.data[ps[k]].c == 0) continue;
                        const u32 sv = var_of(O, ps[k]);
                        if (sv == dv) continue;
                        if (sv == NONE || O->vars.data[sv].tytext == NONE || O->vars.data[sv].tyinf ||
                            O->vars.data[sv].size != dst_v.size) {
                            conflict = true;
                            break;
                        }
                        const char* sty = O->names.data + O->vars.data[sv].tytext;
                        if (!common) common = sty;
                        else if (strcmp(common, sty) != 0) conflict = true;
                    }
                    if (common && !conflict) {
                        sfmt(ftype, sizeof(ftype), "%s", common);
                        if (apply_auth(dv, ftype)) changed = true;
                    }
                }
            }
            if (!changed) break;
        }
    }
}

// Interprocedural cache: own parameters typed by the callers' arguments; afterwards what this function settled on
// (its parameter / return types, and the argument types it passes to each callee).
static void infer_own_params(OutState* O) {
    PirFunc* f = O->f;
    if (!O->dc->opt.types) return;
    for (u32 i = 0; i < O->nparams && i < 8; ++i) {
        const u32 var = O->param_var[i];
        if (O->vars.data[var].tytext != NONE) continue;
        const char* t = decomp_inferred_param(O->dc, f->func, i);
        if (t[0] && (!strchr(t, '*') || O->vars.data[var].size == f->ptr)) set_type_text(O, var, t, 0, true);
    }
}

// C type text of a value: its variable's declared type, a call's (prototype / inferred) return type, or that of the
// first operand of arithmetic with a constant (strlen(s) * 2 is a size_t). "" when unknown.
static const char* value_type_text(OutState* O, u32 v, u32 depth) {
    PirFunc* f = O->f;
    if (v == NONE || depth > 4 || !is_ssa(O, v)) return "";
    const u32 var = var_of(O, v);
    if (var != NONE) return O->vars.data[var].tytext != NONE ? O->names.data + O->vars.data[var].tytext : "";
    const PirOp* d = pir_def(f, v);
    if (!d) return "";
    if (d->kind == P_CALLOUT && d->aux == CO_INT) {
        const PirOp* call = pir_def(f, d->src[0]);
        if (!call || !pir_is_call(call->kind)) return "";
        DecompProto cp = {};
        const DecompProto* p = nullptr;
        Rva target = RVA_NONE;
        if (pir_is_int(f, pir_srcs(f, call)[0])) target = image_rva(&f->prog->img, f->vals.data[pir_srcs(f, call)[0]].c);
        if (f->vm && call->addr != RVA_NONE && vl_call_proto(f, call->addr, &cp) && cp.nargs != 0xFF) p = &cp;
        else if (target != RVA_NONE) p = decomp_proto_ref(O->dc, target);
        if (p && p->ret == RET_INT && p->ret_type[0]) {
            memcpy(O->ret_ty, p->ret_type, sizeof(O->ret_ty));     // the text must outlive this call
            return O->ret_ty;
        }
        if (target == RVA_NONE) return "";
        const u32 fn = an_func_at(f->an, target);
        return fn != NONE && O->dc->opt.types ? decomp_inferred_ret(O->dc, fn) : "";
    }
    switch (d->kind) {
        case P_ADD: case P_SUB: case P_MUL: case P_SHL: case P_AND: case P_OR: case P_ZEXT: case P_SEXT: case P_COPY:
            if (d->nsrc > 1 && !pir_is_int(f, d->src[1])) return "";
            return value_type_text(O, d->src[0], depth + 1);
        default: return "";
    }
}

// Common RTTI base class of two classes (returns `a` when equal or `a` is a base of `b`, etc.), or NONE.
static u32 rtti_common_cls(const Analysis* a, u32 c1, u32 c2) {
    if (c1 == NONE || c2 == NONE) return NONE;
    if (c1 == c2 || an_rtti_is_base(a, c2, c1)) return c1;
    if (an_rtti_is_base(a, c1, c2)) return c2;
    const RttiTables& r = a->rtti;
    if (c1 >= r.class_count || c2 >= r.class_count) return NONE;
    const RttiClass& k1 = r.classes[c1];
    for (u32 j = 1; j < k1.base_count && k1.first_base + j < r.base_count; ++j) {
        const u32 bc = r.bases[k1.first_base + j].cls;
        if (bc < r.class_count && an_rtti_is_base(a, c2, bc)) return bc;
    }
    return NONE;
}

static const char* ret_type_text(OutState* O) {
    PirFunc* f = O->f;
    // Prefer the function's own prototype pointer return type when declared (e.g. `struct FxShape * fx_make`).
    if (const DecompProto* own = decomp_proto_ref(O->dc, f->an->funcs[f->func].start); own && own->ret_type[0] && strchr(own->ret_type, '*')) {
        sfmt(O->ret_ty, sizeof(O->ret_ty), "%s", own->ret_type);
        return O->ret_ty;
    }
    // Factory functions without prototypes: when every return carries a known RTTI class (from vptr stores), infer their common base.
    if (f->an->rtti.vtable_count) {
        u32 common = NONE;
        bool ok = false;
        for (u32 li = 0; li < O->live.count; ++li) {
            const PirOp& op = f->ops.data[O->live.data[li]];
            if (op.kind != P_RET || !op.nsrc || op.src[0] == NONE) continue;
            const u32 var = var_of(O, op.src[0]);
            const u32 cls = var != NONE ? O->vars.data[var].rtti_cls : NONE;
            if (cls == NONE || cls >= f->an->rtti.class_count) { ok = false; break; }
            common = ok ? rtti_common_cls(f->an, common, cls) : cls;
            if (common == NONE) { ok = false; break; }
            ok = true;
        }
        if (ok && common < f->an->rtti.class_count) {
            const char* dn = f->an->rtti.classes[common].display;
            if (dn && dn[0] && strlen(dn) + 10 < sizeof(O->ret_ty)) {
                sfmt(O->ret_ty, sizeof(O->ret_ty), "struct %s *", dn);
                return O->ret_ty;
            }
        }
    }
    for (u32 li = 0; li < O->live.count; ++li) {
        const PirOp& op = f->ops.data[O->live.data[li]];
        if (op.kind != P_RET || !op.nsrc || op.src[0] == NONE) continue;
        const char* t = value_type_text(O, op.src[0], 0);
        if (t[0]) return t;
    }
    return "";
}

static void record_types(OutState* O) {
    PirFunc* f = O->f;
    if (!O->dc->opt.types) return;
    const char* pt[8] = {};
    for (u32 i = 0; i < O->nparams && i < 8; ++i) {
        const OutVar& v = O->vars.data[O->param_var[i]];
        pt[i] = v.tytext != NONE ? O->names.data + v.tytext : "";
    }
    const char* rt = ret_type_text(O);
    decomp_types_record(O->dc, f->func, O->nparams < 8 ? O->nparams : 8, pt, rt);
    for (u32 li = 0; li < O->live.count; ++li) {
        const u32 oi = O->live.data[li];
        if (!pir_is_call(f->ops.data[oi].kind)) continue;
        const PirOp& op = f->ops.data[oi];
        const u32* s = pir_srcs(f, &op);
        if (!pir_is_int(f, s[0])) continue;
        const u32 fn = an_func_at(f->an, image_rva(&f->prog->img, f->vals.data[s[0]].c));
        if (fn == NONE) continue;
        for (u32 k = 0; k + 2 < op.nsrc && k < 8; ++k) {
            const u32 var = var_of(O, s[2 + k]);
            if (var != NONE && O->vars.data[var].tytext != NONE) decomp_types_record_arg(O->dc, fn, k, O->names.data + O->vars.data[var].tytext);
        }
    }
}

static u32 pointee_size(const char* ty, u32 ptr);

// Function or import slot whose call result `v` is (copies and joins with null allowed), RVA_NONE.
static Rva result_of(OutState* O, u32 v, u32 depth = 0) {
    PirFunc* f = O->f;
    const PirOp* d = pir_def(f, v);
    if (!d || depth > 4) return RVA_NONE;
    if (d->kind == P_COPY) return result_of(O, d->src[0], depth + 1);
    if (d->kind == P_PHI) {
        const u32* s = pir_srcs(f, d);
        Rva r = RVA_NONE;
        for (u32 i = 0; i < d->nsrc; ++i) {
            if (pir_is_int(f, s[i]) && !f->vals.data[s[i]].c) continue;
            const Rva k = result_of(O, s[i], depth + 1);
            if (k == RVA_NONE || (r != RVA_NONE && r != k)) return RVA_NONE;
            r = k;
        }
        return r;
    }
    if (d->kind != P_CALLOUT || d->aux != CO_INT) return RVA_NONE;
    const PirOp* call = pir_def(f, d->src[0]);
    if (!call || !pir_is_call(call->kind) || call->kind == P_MCALL || call->kind == P_NEW || !call->nsrc) return RVA_NONE;
    const u32 t = pir_srcs(f, call)[0];
    if (pir_is_int(f, t)) return image_rva(&f->prog->img, f->vals.data[t].c);
    const PirOp* l = pir_def(f, t);             // call [import slot]
    return l && l->kind == P_LOAD && !l->aux && pir_is_int(f, l->src[0]) ? image_rva(&f->prog->img, f->vals.data[l->src[0]].c) : RVA_NONE;
}

// Name of the function pointer at [result of `target` + off].
static bool table_member(OutState* O, Rva target, u64 off, char* buf, u32 cap) {
    if (target == RVA_NONE || off >= 0x10000) return false;
    if (const DynImport* m = an_table_member(O->f->an, target, (u32)off)) {
        snprintf(buf, cap, "%s", m->name);
        return true;
    }
    const Analysis* an = O->f->an;              // a thunk: the import slot it jumps through
    const u32 fn = an_func_at(an, target);
    if (fn != NONE) {
        if (an->funcs[fn].insn_count != 1) return false;
        target = an->insns[an->blocks[an->funcs[fn].first_block].first_insn].target;
        if (target == RVA_NONE) return false;
    }
    const DecompOptions& o = O->dc->opt;
    return o.table && o.table(o.user, target, (u32)off, buf, cap);
}

// Fields of structs that are run-time import tables: named after the functions they point to.
static void name_table_fields(OutState* O) {
    PirFunc* f = O->f;
    for (u32 si = 0; si < O->sprops.count; ++si) {
        const SProp p = O->sprops.data[si];
        Rva t = RVA_NONE;
        bool ok = true;
        for (u32 oi = 0; oi < f->ops.count && ok; ++oi) {
            const PirOp& op = f->ops.data[oi];
            if (!op_live_now(f, oi) || !is_ssa(O, op.dst) || var_of(O, op.dst) != p.var) continue;
            const Rva k = result_of(O, op.dst);
            ok = k != RVA_NONE && (t == RVA_NONE || t == k);
            t = k;
        }
        if (!ok || t == RVA_NONE) continue;
        for (u32 k = 0; k < p.count; ++k) {
            char name[200];
            SField& fl = O->sfields.data[p.first + k];
            if (fl.size == f->ptr && table_member(O, t, fl.off, name, sizeof(name))) {
                const u32 n = add_name(O, name);
                O->sfields.data[p.first + k].name = n;
            }
        }
    }
}

static const char* field_name(const OutState* O, const SField& fl, char* buf, u32 cap) {
    if (fl.name != NONE) return O->names.data + fl.name;
    snprintf(buf, cap, "field_%X", fl.off);
    return buf;
}

// Struct proposals: a pointer variable dereferenced at two or more constant offsets (plus P_ADD(var, const) address
// offsets passed to calls / stored / returned so `&p->field_N` replaces `(char *)p + N`).
static void build_structs(OutState* O) {
    PirFunc* f = O->f;
    O->sprops.count = O->sfields.count = 0;
    if (O->dc->no_structs) return;
    struct Acc { u32 var; u32 off, size; u8 isf, uns; };
    struct AddrAcc { u32 var; u32 off; };
    Vec<Acc> acc = {};
    Vec<AddrAcc> addr_acc = {};
    for (u32 li = 0; li < O->live.count; ++li) {
        const u32 oi = O->live.data[li];
        const PirOp& op = f->ops.data[oi];
        const bool intrin = mem_arg(op, 0);
        if (((op.kind != P_LOAD && op.kind != P_STORE) || op.aux) && !intrin) {
            if ((op.kind == P_ADD || op.kind == P_SUB) && op.nsrc == 2 && pir_is_int(f, op.src[1]) &&
                op.dst != NONE && op.dst < O->nvals && !O->addr_only.data[op.dst] && f->vals.data[op.dst].uses) {
                const u32 bv = var_of(O, op.src[0]);
                if (bv != NONE) {
                    const OutVar& ov = O->vars.data[bv];
                    i64 off = pir_sext(f->vals.data[op.src[1]].c, vsz(O, op.src[1]));
                    if (op.kind == P_SUB) off = -off;
                    if (ov.size == f->ptr && !ov.isf && ov.kind != VK_ESC && off > 0 && off < 0x10000)
                        vec_push(&addr_acc, AddrAcc{ bv, (u32)off });
                }
            }
            continue;
        }
        u32 var;
        i64 off;
        if (!base_offset(O, op.src[0], &var, &off) || off < 0 || off >= 0x10000) continue;
        const u32 val = intrin ? NONE : op.kind == P_LOAD ? op.dst : op.src[1];
        const u32 size = intrin ? op.aux : op.kind == P_LOAD ? op.size : vsz(O, val);
        if (!size || size > 16) continue;
        vec_push(&acc, Acc{ var, (u32)off, size, (u8)(val < O->nvals && O->isf.data[val]), (u8)(val < O->nvals && O->sign.data[val] < 0) });
    }
    for (u32 i = 0; i < acc.count; ++i) {
        const u32 var = acc.data[i].var;
        if (O->vars.data[var].strct != NONE) continue;
        if (O->vars.data[var].tytext != NONE) {
            // an inferred `T *` (no prototype) that the accesses contradict (other sizes than T) gives way to a struct
            const u32 pz = O->vars.data[var].tyinf ? pointee_size(O->names.data + O->vars.data[var].tytext, f->ptr) : 0;
            bool other = false;
            for (u32 k = i; k < acc.count && pz && !other; ++k) other = acc.data[k].var == var && acc.data[k].size != pz;
            if (!other) { O->vars.data[var].strct = NONE - 1; continue; }     // checked: keeps its type
        }
        // fields of this variable, sorted by offset, de-duplicated; overlapping different-sized accesses reject
        const u32 first = O->sfields.count;
        bool bad = false;
        for (u32 k = i; k < acc.count && !bad; ++k) {
            if (acc.data[k].var != var) continue;
            const Acc& a = acc.data[k];
            u32 pos = first;
            while (pos < O->sfields.count && O->sfields.data[pos].off < a.off) ++pos;
            if (pos < O->sfields.count && O->sfields.data[pos].off == a.off) {
                if (O->sfields.data[pos].size != a.size) bad = true;
                continue;
            }
            if ((pos > first && O->sfields.data[pos - 1].off + O->sfields.data[pos - 1].size > a.off) ||
                (pos < O->sfields.count && a.off + a.size > O->sfields.data[pos].off)) { bad = true; continue; }
            vec_push(&O->sfields);
            memmove(O->sfields.data + pos + 1, O->sfields.data + pos, (O->sfields.count - 1 - pos) * sizeof(SField));
            O->sfields.data[pos] = SField{ a.off, a.size, a.isf, a.uns, NONE };
        }
        const u32 direct_count = O->sfields.count - first;
        u32 added_addr = 0;
        if (!bad && direct_count >= 1) {
            for (u32 k = 0; k < addr_acc.count; ++k) {
                if (addr_acc.data[k].var != var) continue;
                const u32 aoff = addr_acc.data[k].off;
                u32 pos = first;
                while (pos < O->sfields.count && O->sfields.data[pos].off < aoff) ++pos;
                if (pos < O->sfields.count && O->sfields.data[pos].off == aoff) continue;
                if (pos > first && O->sfields.data[pos - 1].off + O->sfields.data[pos - 1].size > aoff) continue;
                u32 max_sz = f->ptr;
                if (pos < O->sfields.count && O->sfields.data[pos].off - aoff < max_sz)
                    max_sz = O->sfields.data[pos].off - aoff;
                u32 sz = 1;
                if (max_sz >= 8 && (aoff % 8) == 0) sz = 8;
                else if (max_sz >= 4 && (aoff % 4) == 0) sz = 4;
                else if (max_sz >= 2 && (aoff % 2) == 0) sz = 2;
                vec_push(&O->sfields);
                memmove(O->sfields.data + pos + 1, O->sfields.data + pos, (O->sfields.count - 1 - pos) * sizeof(SField));
                O->sfields.data[pos] = SField{ aoff, sz, 0, 0, NONE };
                ++added_addr;
            }
        }
        const u32 count = O->sfields.count - first;
        if (bad || (direct_count < 2 && !(direct_count >= 1 && added_addr >= 2))) {
            O->sfields.count = first;
            O->vars.data[var].strct = NONE - 1;
            continue;
        }
        const SField& last = O->sfields.data[O->sfields.count - 1];
        O->vars.data[var].strct = O->sprops.count;
        O->vars.data[var].tytext = NONE;
        vec_push(&O->sprops, SProp{ var, first, count, last.off + last.size });
    }
    for (u32 v = 0; v < O->vars.count; ++v)
        if (O->vars.data[v].strct == NONE - 1) O->vars.data[v].strct = NONE;
    vec_free(&acc);
    vec_free(&addr_acc);
    name_table_fields(O);
    // Deduplicate identical struct proposals so repeated allocations of the same layout share one `struct_N`.
    if (O->sprops.count > 1) {
        auto same_struct = [&](const SProp& a, const SProp& b) -> bool {
            if (a.count != b.count || a.size != b.size) return false;
            for (u32 k = 0; k < a.count; ++k) {
                const SField& fa = O->sfields.data[a.first + k];
                const SField& fb = O->sfields.data[b.first + k];
                if (fa.off != fb.off || fa.size != fb.size || fa.isf != fb.isf || fa.uns != fb.uns) return false;
                if ((fa.name == NONE) != (fb.name == NONE)) return false;
                if (fa.name != NONE && fa.name != fb.name && strcmp(O->names.data + fa.name, O->names.data + fb.name) != 0)
                    return false;
            }
            return true;
        };
        Vec<u32> remap = {};
        if (vec_reserve(&remap, O->sprops.count)) {
            u32 kept = 0;
            for (u32 si = 0; si < O->sprops.count; ++si) {
                u32 match = NONE;
                for (u32 k = 0; k < kept; ++k) {
                    if (same_struct(O->sprops.data[k], O->sprops.data[si])) { match = k; break; }
                }
                if (match != NONE) {
                    vec_push(&remap, match);
                } else {
                    vec_push(&remap, kept);
                    if (kept != si) O->sprops.data[kept] = O->sprops.data[si];
                    ++kept;
                }
            }
            if (kept < O->sprops.count) {
                O->sprops.count = kept;
                for (u32 v = 0; v < O->vars.count; ++v) {
                    const u32 s = O->vars.data[v].strct;
                    if (s != NONE) O->vars.data[v].strct = remap.data[s];
                }
            }
        }
        vec_free(&remap);
    }
}

// sizeof the printed definition of struct proposal s (its size rounded up to the largest field alignment), 0 when a
// field is not at its natural alignment (the C layout would not match the offsets).
static u32 struct_csize(OutState* O, u32 s) {
    const SProp& p = O->sprops.data[s];
    u32 align = 1;
    for (u32 k = 0; k < p.count; ++k) {
        const SField& fl = O->sfields.data[p.first + k];
        const u32 a = fl.size == 1 || fl.size == 2 || fl.size == 4 || fl.size == 8 || fl.size == 16 ? fl.size : 0;
        if (!a || fl.off % a) return 0;
        if (a > align) align = a;
    }
    return (p.size + align - 1) / align * align;
}

static const SField* struct_field(OutState* O, u32 var, i64 off, u32 size) {
    const u32 s = O->vars.data[var].strct;
    if (s == NONE) return nullptr;
    const SProp& p = O->sprops.data[s];
    for (u32 k = 0; k < p.count; ++k) {
        const SField& fl = O->sfields.data[p.first + k];
        if ((i64)fl.off == off && fl.size == size) return &fl;
    }
    return nullptr;
}

// C definitions of the struct proposals: lines before the function, and plain text into DecompOut.structs.
static void struct_defs(OutState* O) {
    Vec<char>* txt = &O->out->structs;
    auto line = [&](const char* s) {
        const u32 n = (u32)strlen(s);
        if (vec_reserve(txt, txt->count + n + 2)) { memcpy(txt->data + txt->count, s, n); txt->count += n; txt->data[txt->count] = 0; }
    };
    auto raw = [&](u32 indent, auto fn) {
        const u32 n = ct_add(&O->T, CS_RAW);
        O->T.nodes.data[n].indent = indent;
        run_of(O, n, 0, fn);
        return n;
    };
    for (u32 si = 0; si < O->sprops.count; ++si) {
        const SProp& p = O->sprops.data[si];
        char buf[160];
        sfmt(buf, sizeof(buf), "struct struct_%u {   // from accesses through %s\n", si + 1, var_name(O, p.var));
        line(buf);
        raw(0, [&] {
            tok(O, DTK_KEYWORD, "struct");
            sp(O);
            tokf(O, DTK_TYPE, NONE, "struct_%u", si + 1);
            sp(O);
            tok(O, DTK_PUNCT, "{");
        });
        u32 at = 0;
        for (u32 k = 0; k < p.count; ++k) {
            const SField& fl = O->sfields.data[p.first + k];
            if (fl.off > at) {
                sfmt(buf, sizeof(buf), "    char gap_%X[%u];\n", at, fl.off - at);
                line(buf);
                raw(1, [&] {
                    tok(O, DTK_TYPE, "char");
                    sp(O);
                    tokf(O, DTK_VAR, NONE, "gap_%X", at);
                    tokf(O, DTK_PUNCT, NONE, "[%u];", fl.off - at);
                });
            }
            const char* ty = type_name(O->f, fl.size, fl.isf, fl.uns);
            char nb[32];
            sfmt(buf, sizeof(buf), "    %s %s;\n", ty, field_name(O, fl, nb, sizeof(nb)));
            line(buf);
            raw(1, [&] {
                tok(O, DTK_TYPE, ty);
                sp(O);
                tok(O, DTK_VAR, field_name(O, fl, nb, sizeof(nb)));
                tok(O, DTK_PUNCT, ";");
            });
            at = fl.off + fl.size;
        }
        line("};\n");
        raw(0, [&] { tok(O, DTK_PUNCT, "};"); });
        ct_add(&O->T, CS_RAW);          // blank line
    }
}

// ---- names of addresses ----

// The address an integer constant stands for: in native code the constant itself (a VA); in bytecode (PirVmInfo) only
// the constants the front end flagged (VF_RVA: a VA; VF_MEM: a wasm linear-memory address), so plain numbers never
// print as names in images whose addresses start at 0.
static bool const_va(const OutState* O, u32 v, u64* va) {
    const PirFunc* f = O->f;
    const PirVal& x = f->vals.data[v];
    *va = x.c;
    if (!f->vm || (x.vf & VF_RVA)) return true;
    if (x.vf & VF_MEM) {
        *va = f->prog->img.base + (u64)f->vm->mem_bias + x.c;
        return true;
    }
    return false;
}

// The import whose IAT slot is at rva (the root decompiler's slot index).
static const Import* import_slot(OutState* O, Rva rva) { return import_at(O->dc, rva); }

// An import as the listing shows it: C++ names demangled ("CMiniDumpComment::AppendComment"), others as they are.
static const char* import_display(const Program* p, const Import& imp) {
    if (imp.display && imp.display[0]) return imp.display;
    const Symbol* s = program_symbol_at(p, imp.iat);
    return s && s->kind == SYM_IMPORT && s->name == imp.name && s->display && s->display[0] ? s->display : imp.name;
}

static bool global_name(OutState* O, u64 va, char* buf, u32 cap, u8* kind, Rva* rva_out) {
    const PirFunc* f = O->f;
    const Rva rva = image_rva(&f->prog->img, va);
    *rva_out = rva;
    if (rva == RVA_NONE) return false;
    const u32 fn = an_func_at(f->an, rva);
    if (fn != NONE) {
        const char* n = decomp_name(O->dc, rva, true, buf, cap);
        if (!n) return false;
        if (n != buf) sfmt(buf, cap, "%s", n);
        *kind = DTK_FUNC;
        return true;
    }
    if (const Import* ip = import_slot(O, rva)) {
        const Import& imp = *ip;
        if (imp.name && f->vm) {                                         // bytecode import slot: the import itself
            const size_t dl = imp.dll ? strlen(imp.dll) : 0;            // without its module (wasm "env.")
            const bool strip = dl && !strncmp(imp.name, imp.dll, dl) && imp.name[dl] == '.' && imp.name[dl + 1];
            sfmt(buf, cap, "%s", strip ? imp.name + dl + 1 : imp.name);
        }
        else if (imp.name) sfmt(buf, cap, "__imp_%s", import_display(f->prog, imp));
        else sfmt(buf, cap, "__imp_%s_%u", imp.dll ? imp.dll : "ord", imp.ordinal);
        *kind = DTK_GLOBAL;
        return true;
    }
    const char* n = decomp_name(O->dc, rva, false, buf, cap);
    if (n) {
        if (n != buf) sfmt(buf, cap, "%s", n);
        *kind = DTK_GLOBAL;
        return true;
    }
    return false;
}

static const char* import_name(OutState* O, u64 slot_va) {
    const Rva rva = image_rva(&O->f->prog->img, slot_va);
    if (rva == RVA_NONE) return nullptr;
    if (const Import* imp = import_slot(O, rva)) return import_display(O->f->prog, *imp);
    if (const DynImport* d = an_dynimport_slot(O->f->an, rva))       // a GetProcAddress result kept in a global
        if (d->kind != DI_MODULE) {
            if (d->name) return d->name;
            if (d->flags & DIF_ORDINAL) {
                char buf[160];
                if (const char* s = an_dynimport_call_name(d, buf, sizeof(buf))) {
                    const u32 off = add_name(O, s);
                    return O->names.data + off;
                }
            }
        }
    return nullptr;
}

// The analysis' automatic labels of xref targets ("data_<va>", a segment start such as ".rodata") say nothing about
// the access: loads / stores of such a global print by size instead (`byte_<va>`, `dword_<va>[i]`), as unnamed ones do.
static bool auto_data_name(const char* name, u64 va) {
    if (name[0] == '.') return true;
    char buf[40];
    snprintf(buf, sizeof(buf), "data_%llX", (unsigned long long)va);
    return !strcmp(name, buf);
}

static const char* sized_prefix(u32 size) {
    switch (size) {
        case 1: return "byte";
        case 2: return "word";
        case 4: return "dword";
        case 8: return "qword";
        case 16: return "xmmword";
        default: return "unk";
    }
}

// ---- expressions ----

namespace {
enum Prec { PR_PRIMARY = 0, PR_UNARY = 2, PR_MUL = 3, PR_ADD = 4, PR_SHIFT = 5, PR_REL = 6, PR_EQ = 7, PR_BAND = 8,
            PR_BXOR = 9, PR_BOR = 10, PR_LAND = 11, PR_LOR = 12, PR_COND = 13, PR_ASSIGN = 14 };
}  // namespace

enum Want : u8 { W_ANY, W_SIGNED, W_UNSIGNED, W_BITS /* const_tok only: a flag mask */ };

static void ex(OutState* O, u32 v, int ctx, u8 want = W_ANY);
static void var_tok(OutState* O, u32 var);
static u32 plain_var(OutState* O, u32 v);
static bool inline_expr(OutState* O, u32 call, int ctx);
static bool has_call(OutState* O, u32 v);

// Signedness C gives an inlined expression as it is printed (operand types and the usual arithmetic conversions), not
// the signedness the variable-typing votes prefer: `a1 * 0x19660D + 0x3C6EF35F` with `int a1` is an int, so a logical
// shift of it needs `(unsigned int)(...) >> 8`. 1 unsigned, 0 signed, 2 a literal that takes the other side's type,
// -1 not known from the text (the votes decide).
static u32 elem_of(OutState* O, u32 var);

static int printed_uns(OutState* O, u32 v, u32 depth) {
    PirFunc* f = O->f;
    if (v == NONE || depth > 12) return -1;
    const u32 var = var_of(O, v);
    if (var != NONE) return O->vars.data[var].isf ? -1 : O->vars.data[var].uns ? 1 : 0;
    const PirVal& x = f->vals.data[v];
    if (x.kind == V_CONST) {
        if (x.vf & (VF_STACK | VF_RVA | VF_MEM | VF_FLOAT | VF_NULL) || x.size < 4 || x.size > 8) return -1;
        const u64 m = x.c & pir_mask(x.size);
        const i64 s = pir_sext(x.c, x.size);
        if (s < 0 && s > -4096) return 2;                       // printed as -n: int
        return m > (x.size == 4 ? 0x7FFFFFFFull : 0x7FFFFFFFFFFFFFFFull) ? 1 : 2;
    }
    if (x.kind != V_SSA || x.def == NONE || v >= O->nvals || !O->inl.data[v] || O->isf.data[v]) return -1;
    const PirOp& d = f->ops.data[x.def];
    const u32* s = pir_srcs(f, &d);
    switch (d.kind) {
        case P_ULT: case P_ULE: case P_UGT: case P_UGE: case P_SLT: case P_SLE: case P_SGT: case P_SGE: case P_EQ: case P_NE:
        case P_LAND: case P_LOR: case P_LNOT:
            return 0;                                           // int
        case P_UDIV: case P_UREM: return 1;                     // operands cast to unsigned as needed
        case P_SDIV: case P_SREM: case P_SAR: return 0;
        case P_SHR: return is_java_vm(O->f) ? 0 : 1;
        case P_SHL: {
            if (d.size < 4) return 0;
            const int l = printed_uns(O, s[0], depth + 1);
            return l == 2 ? 0 : l;
        }
        case P_NEG: case P_NOT: {
            if (d.size < 4) return 0;
            const int l = printed_uns(O, s[0], depth + 1);
            return l == 2 ? 0 : l;
        }
        case P_CALLOUT: {
            if (d.aux != CO_INT) return -1;
            if (d.size < 4) return 0;                           // promoted to int
            const PirOp* call = pir_def(f, s[0]);
            if (call && pir_is_call(call->kind)) {
                const u32* cs = pir_srcs(f, call);
                Rva target = RVA_NONE;
                if (pir_is_int(f, cs[0])) target = image_rva(&f->prog->img, f->vals.data[cs[0]].c);
                else if (const PirOp* ld = pir_def(f, cs[0]); ld && ld->kind == P_LOAD && pir_is_int(f, ld->src[0]))
                    target = image_rva(&f->prog->img, f->vals.data[ld->src[0]].c);
                if (target != RVA_NONE) {
                    if (const DecompProto* p = decomp_proto_ref(O->dc, target); p && p->ret == RET_INT && p->ret_type[0]) {
                        const int k = int_type_text(f, p->ret_type);
                        if (k) return k < 0 ? 1 : 0;
                    }
                    const u32 fn = an_func_at(f->an, target);
                    if (fn != NONE && O->dc->opt.types) {
                        const char* rt = decomp_inferred_ret(O->dc, fn);
                        if (rt && rt[0]) {
                            const int k = int_type_text(f, rt);
                            if (k) return k < 0 ? 1 : 0;
                        }
                    }
                }
            }
            return 0;                                           // default C return type is signed int / __int64
        }
        case P_LOAD: {
            // p[i] / *p through a typed pointer variable prints with the pointee's type (`int *` -> int)
            if (d.aux || d.size > 8) return -1;
            u32 pv = plain_var(O, s[0]);
            if (pv == NONE && is_ssa(O, s[0]) && O->inl.data[s[0]]) {
                const PirOp* ad = pir_def(f, s[0]);
                if (ad && ad->kind == P_ADD && ad->nsrc >= 2) {
                    pv = plain_var(O, ad->src[0]);
                    if (pv == NONE || !elem_of(O, pv)) pv = plain_var(O, ad->src[1]);
                }
            }
            if (pv != NONE && elem_of(O, pv) == d.size && O->vars.data[pv].tytext != NONE) {
                char t[64];
                snprintf(t, sizeof(t), "%s", O->names.data + O->vars.data[pv].tytext);
                size_t n = strlen(t);
                while (n && (t[n - 1] == '*' || t[n - 1] == ' ')) t[--n] = 0;
                const int k = int_type_text(O->f, t);
                return k == (int)d.size ? 0 : k == -(int)d.size ? 1 : -1;
            }
            u32 bv = NONE;
            i64 bo = 0;
            if (base_offset(O, s[0], &bv, &bo)) {
                if (const SField* fl = struct_field(O, bv, bo, d.size))
                    return fl->isf ? -1 : fl->uns ? 1 : 0;
            }
            // Untyped P_LOAD prints as `*(T *)addr` with signedness O->sign[op.dst] < 0
            return d.dst < O->nvals ? (O->sign.data[d.dst] < 0 ? 1 : 0) : -1;
        }
        case P_ADD: case P_SUB: case P_MUL: case P_AND: case P_OR: case P_XOR: {
            if (d.size < 4) return 0;                           // promoted to int
            if (d.nsrc < 2) return -1;
            const int l = printed_uns(O, s[0], depth + 1), r = printed_uns(O, s[1], depth + 1);
            if (l < 0 || r < 0) return -1;
            if (vsz(O, s[0]) != d.size || vsz(O, s[1]) != d.size) return -1;
            if (l == 1 || r == 1) return 1;
            return 0;
        }
        default: return -1;
    }
}

static bool value_uns(OutState* O, u32 v) {
    const u32 var = var_of(O, v);
    if (var != NONE) return O->vars.data[var].uns;
    if (v < O->nvals && is_ssa(O, v) && O->inl.data[v]) {
        const int p = printed_uns(O, v, 0);
        if (p == 0 || p == 1) return p == 1;
    }
    return v < O->nvals && O->sign.data[v] < 0;
}

// A stack offset whose address is the end of the object below it (PirFunc.end_addrs).
static bool is_end_addr(const PirFunc* f, i64 off) {
    for (u32 i = 0; i < f->end_addrs.count; ++i)
        if (f->end_addrs.data[i] == off) return true;
    return false;
}

// Exact escaped stack variable at `off`, or NONE.
static u32 find_esc_exact(const OutState* O, i64 off) {
    for (u32 i = 0; i < O->vars.count; ++i)
        if (O->vars.data[i].kind == VK_ESC && O->vars.data[i].off == off) return i;
    return NONE;
}

// Innermost escaped stack variable strictly enclosing `off` (`ev.off < off < ev.off + ev.size`), or NONE.
static u32 find_esc_enclosing(const OutState* O, i64 off) {
    const u32 z = sp_zone_of(off);
    u32 best = NONE;
    for (u32 i = 0; i < O->vars.count; ++i) {
        const OutVar& ev = O->vars.data[i];
        if (ev.kind != VK_ESC || !ev.size || sp_zone_of(ev.off) != z) continue;
        if ((i64)ev.off < off && off < (i64)ev.off + (i64)ev.size &&
            (best == NONE || ev.off > O->vars.data[best].off))
            best = i;
    }
    return best;
}

// A stack address constant printed as `&v` of a variable wider than a byte (const_tok): adding a byte offset to it
// needs a (char *) cast. Arrays and interior offsets print as char * and need none.
static bool wide_stack_addr(OutState* O, u32 v) {
    const PirFunc* f = O->f;
    if (v == NONE || !pir_is_stack_const(f, v)) return false;
    const u32 exact = find_esc_exact(O, (i64)f->vals.data[v].c);
    return exact != NONE && !O->vars.data[exact].arr && O->vars.data[exact].size > 1;
}

// as_size: print the constant at that (smaller) width, the low bytes in the signedness `want` asks for (a constant
// returned from an `int` function / assigned to a narrower variable: -1, not 0xFFFFFFFF).
static void const_tok(OutState* O, u32 v, u8 want, bool isf, u32 as_size = 0) {
    PirVal x = O->f->vals.data[v];
    if ((x.vf & VF_NULL) && !x.c) { tok(O, DTK_KEYWORD, "null"); return; }
    if (as_size && as_size < x.size && as_size <= 8 && !(x.vf & VF_STACK) && !isf) {
        x.c &= pir_mask(as_size);
        x.size = (u8)as_size;
    }
    if (x.vf & VF_STACK) {
        const i64 off = (i64)x.c;
        // address of an escaped stack variable
        const u32 exact = find_esc_exact(O, off);
        if (exact != NONE) {
            if (!O->vars.data[exact].arr) tok(O, DTK_PUNCT, "&");     // arrays decay to char *
            tok(O, DTK_VAR, var_name(O, exact), exact);
            return;
        }
        // one past the escaped array below (collect_escaped): `&a[n]`
        u32 below = NONE;
        for (u32 i = 0; i < O->vars.count && is_end_addr(O->f, off); ++i)
            if (O->vars.data[i].kind == VK_ESC && O->vars.data[i].off < off &&
                (below == NONE || O->vars.data[i].off > O->vars.data[below].off))
                below = i;
        if (below != NONE && O->vars.data[below].arr) {
            tok(O, DTK_PUNCT, "&");
            tok(O, DTK_VAR, var_name(O, below), below);
            tok(O, DTK_PUNCT, "[");
            tokf(O, DTK_NUMBER, NONE, "%lld", (long long)(off - O->vars.data[below].off));
            tok(O, DTK_PUNCT, "]");
            return;
        }
        // interior offset inside an enclosing escaped stack variable: `&a[delta]` or `((char *)&v + delta)`
        const u32 enc = find_esc_enclosing(O, off);
        if (enc != NONE) {
            const OutVar& ev = O->vars.data[enc];
            const i64 delta = off - ev.off;
            if (ev.arr) {
                tok(O, DTK_PUNCT, "&");
                tok(O, DTK_VAR, var_name(O, enc), enc);
                tok(O, DTK_PUNCT, "[");
                tokf(O, DTK_NUMBER, NONE, "%lld", (long long)delta);
                tok(O, DTK_PUNCT, "]");
            } else {
                tok(O, DTK_PUNCT, "((");
                tok(O, DTK_TYPE, byte_type_for(O->f));
                tok(O, DTK_PUNCT, " *)&");
                tok(O, DTK_VAR, var_name(O, enc), enc);
                sp(O); tok(O, DTK_PUNCT, "+"); sp(O);
                tokf(O, DTK_NUMBER, NONE, "%lld", (long long)delta);
                tok(O, DTK_PUNCT, ")");
            }
            return;
        }
        // inside a bytecode variable whose address is taken (collect_escaped): ((byte *)&x + n)
        const auto* vmi = O->f->vm;
        if (vmi && vmi->esc_stride && off < 0)
            for (u32 i = 0; i < O->vars.count; ++i) {
                const OutVar& ev = O->vars.data[i];
                if (ev.kind != VK_ESC || off <= ev.off || off >= ev.off + (i64)vmi->esc_stride) continue;
                tok(O, DTK_PUNCT, "((");
                tok(O, DTK_TYPE, byte_type_for(O->f));
                tok(O, DTK_PUNCT, " *)&");
                tok(O, DTK_VAR, var_name(O, i), i);
                sp(O); tok(O, DTK_PUNCT, "+"); sp(O);
                tokf(O, DTK_NUMBER, NONE, "%lld", (long long)(off - ev.off));
                tok(O, DTK_PUNCT, ")");
                return;
            }
        char nb[48];
        stack_slot_name(nb, sizeof(nb), off, 1);
        tokf(O, DTK_VAR, NONE, "&%s", nb);
        return;
    }
    if (isf && (x.size == 4 || x.size == 8)) {
        f64 d;
        if (x.size == 4) { f32 s; u32 b = (u32)x.c; memcpy(&s, &b, 4); d = s; }
        else memcpy(&d, &x.c, 8);
        char buf[64];
        // the shortest text that reads back as the same value (3.14159, not 3.1415899999999999; floats at float precision)
        for (int prec = 1; prec <= 17; ++prec) {
            snprintf(buf, sizeof(buf), "%.*g", prec, d);
            const f64 back = strtod(buf, nullptr);
            if (x.size == 4 ? (f32)back == (f32)d : back == d) break;
        }
        if (!strpbrk(buf, ".eEn")) strcat(buf, ".0");
        if (x.size == 4) strcat(buf, "f");
        tok(O, DTK_NUMBER, buf);
        return;
    }
    // address constants
    u64 xva = x.c;
    if (O->f->vm && !const_va(O, v, &xva)) xva = ~0ull;
    if ((x.size == O->f->ptr || O->f->vm) && xva >= O->f->prog->img.base && xva - O->f->prog->img.base < O->f->prog->img.mem_size) {
        const Rva rva = (Rva)(xva - O->f->prog->img.base);
        const u32 s = an_string_at(O->f->an, rva);
        if (s != NONE) {
            char buf[400];
            an_string_text(O->f->an, s, buf, sizeof(buf));
            const bool wide = O->f->an->strings[s].enc == STR_UTF16;
            tokf(O, DTK_STRING, rva, "%s\"%s\"", wide && !(O->f->vm && O->f->vm->managed) ? "L" : "", buf);
            return;
        }
        // GraalVM native-image heap constants (folded with VF_RVA, or uncompressed refs): String literals & DynamicHubs
        if (!O->f->vm && O->f->prog->gvm && ((x.vf & VF_RVA) || O->f->prog->gvm->uncompressed_refs)) {
            const GvmInfo* g = O->f->prog->gvm;
            if (const GvmString* gs = gvm_string_at(g, rva)) {
                const u8* mem = O->f->prog->img.mem;
                const u32 msz = O->f->prog->img.mem_size;
                const u32 stride = gs->utf16 ? 2u : 1u;
                char buf[400];
                u32 k = 0;
                buf[k++] = '"';
                const u32 max_chars = gs->len < 180 ? gs->len : 180;
                for (u32 i = 0; i < max_chars && k + 8 < sizeof(buf); ++i) {
                    const u64 off = (u64)gs->data + (u64)i * stride;
                    if (off + stride > msz) break;
                    const u32 ch = gs->utf16 ? (u32)mem[off] | ((u32)mem[off + 1] << 8) : (u32)mem[off];
                    if (ch == '"') { buf[k++] = '\\'; buf[k++] = '"'; }
                    else if (ch == '\\') { buf[k++] = '\\'; buf[k++] = '\\'; }
                    else if (ch == '\n') { buf[k++] = '\\'; buf[k++] = 'n'; }
                    else if (ch == '\r') { buf[k++] = '\\'; buf[k++] = 'r'; }
                    else if (ch == '\t') { buf[k++] = '\\'; buf[k++] = 't'; }
                    else if (ch >= 0x20 && ch < 0x7F) buf[k++] = (char)ch;
                    else k += (u32)sfmt(buf + k, sizeof(buf) - k, "\\x%02X", ch & 0xFF);
                }
                if (gs->len > max_chars && k + 5 < sizeof(buf)) { buf[k++] = '.'; buf[k++] = '.'; buf[k++] = '.'; }
                buf[k++] = '"';
                buf[k] = 0;
                tok(O, DTK_STRING, buf, rva);
                return;
            }
            if (const GvmHub* gh = gvm_hub_at(g, rva)) {
                char buf[200];
                if (gh->name && gh->name[0]) {
                    const char* dot = strrchr(gh->name, '.');
                    const char* base = dot ? dot + 1 : gh->name;
                    u32 k = (u32)sfmt(buf, sizeof(buf), "hub_");
                    for (const char* p = base; *p && k + 1 < sizeof(buf); ++p) {
                        const char ch = *p;
                        buf[k++] = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' ? ch : '_';
                    }
                    buf[k] = 0;
                } else {
                    sfmt(buf, sizeof(buf), "hub_%llX", (unsigned long long)xva);
                }
                tok(O, DTK_GLOBAL, buf, rva);
                return;
            }
        }
        // an empty literal of the module's pool (string analysis keeps no empty strings): ""
        const VmModule* vm = O->f->vm ? O->f->prog->img.vm : nullptr;
        const u32 si = vm ? vm_string_at(vm, rva) : VM_NONE;
        if (si != VM_NONE && si < vm->string_count && !vm->strings[si].len) { tok(O, DTK_STRING, "\"\"", rva); return; }
        char buf[512];
        u8 kind;
        Rva r;
        if (global_name(O, xva, buf, sizeof(buf), &kind, &r)) {
            if (kind != DTK_FUNC) tok(O, DTK_PUNCT, "&");
            tok(O, kind, buf, r);
            return;
        }
    }
    // the user's equate for this instruction operand (enum / #define name)
    const DecompOptions& opt = O->dc->opt;
    if (opt.const_name && x.var != NONE) {
        char nb[160];
        if (const char* n = opt.const_name(opt.const_user, x.var, (u8)x.ver, x.c, x.size, nb, sizeof(nb))) {
            tok(O, DTK_NUMBER, n, x.var);
            return;
        }
    }
    const i64 s = pir_sext(x.c, x.size);
    char buf[40];
    if (want == W_BITS) {               // a mask on a flag word: hex, `~0x10` for all bits but a few
        const u64 m = pir_mask(x.size), c = x.c & m, inv = ~c & m;
        if (__builtin_popcountll(inv) < __builtin_popcountll(c)) sfmt(buf, sizeof(buf), "~0x%llX", (unsigned long long)inv);
        else sfmt(buf, sizeof(buf), "0x%llX", (unsigned long long)c);
    // (managed code has signed integers: -100000 rather than 0xFFFE7960)
    } else if (want != W_UNSIGNED && s < 0 && s > (O->f->vm && O->f->vm->managed ? -0x100000 : -4096)) sfmt(buf, sizeof(buf), "%lld", (long long)s);
    else if (want == W_SIGNED && s < 0) sfmt(buf, sizeof(buf), "-0x%llX", (unsigned long long)(0 - (u64)s));    // a signed compare
    else if (x.c < 4096) sfmt(buf, sizeof(buf), "%llu", (unsigned long long)x.c);
    else sfmt(buf, sizeof(buf), "0x%llX", (unsigned long long)x.c);
    tok(O, DTK_NUMBER, buf, x.var);     // ref: the instruction of an immediate operand (GUI equate picker), else NONE
}

// 'c' for a printable character constant v (DFO_CHAR); false prints nothing.
static bool char_lit(OutState* O, u32 v) {
    if (!fold_on(O, DFO_CHAR) || !pir_is_int(O->f, v)) return false;
    const PirVal& x = O->f->vals.data[v];
    const u64 c = x.c & 0xFF;
    if (x.c != c) return false;
    char buf[8];
    if (c == '\'' || c == '\\') sfmt(buf, sizeof(buf), "'\\%c'", (char)c);
    else if (c >= 0x20 && c < 0x7F) sfmt(buf, sizeof(buf), "'%c'", (char)c);
    else if (c == '\n') sfmt(buf, sizeof(buf), "'\\n'");
    else if (c == '\t') sfmt(buf, sizeof(buf), "'\\t'");
    else if (c == '\r') sfmt(buf, sizeof(buf), "'\\r'");
    else return false;
    if (O->dc->opt.const_name && x.var != NONE) {         // the user's equate wins
        char nb[160];
        if (O->dc->opt.const_name(O->dc->opt.const_user, x.var, (u8)x.ver, x.c, x.size, nb, sizeof(nb))) return false;
    }
    tok(O, DTK_NUMBER, buf, x.var);
    return true;
}

static void char_const(OutState* O, u32 v) {
    if (!char_lit(O, v)) ex(O, v, PR_ASSIGN);
}

// IL2CPP enum constant naming: when `enum_ty` names an IL2CPP `enum <CName>` and `val` matches an enumerant in
// Il2Info, writes `<CName>_<Enumerant>` into `out` and returns true.
static bool il2_enum_format(const OutState* O, const char* enum_ty, i64 val, char* out, u32 cap) {
    const Il2Info* info = O->f->prog ? O->f->prog->il2 : nullptr;
    if (!info || !enum_ty || strncmp(enum_ty, "enum ", 5) != 0) return false;
    const char* cname = enum_ty + 5;
    if (!cname[0]) return false;
    const Il2Meta& m = info->meta;
    u32 td_match = ~0u;
    const size_t clen = strlen(cname);
    for (u32 td = 0; td < m.type_count; ++td) {
        if (!(m.types[td].bitfield & 2)) continue;
        char cbuf[320];
        il2_c_name(info, td, cbuf, sizeof(cbuf));
        if (!strcmp(cbuf, cname)) { td_match = td; break; }
        // Match disambiguated suffix `<base>_<N>` generated by il2_types.cpp if no exact hit exists yet.
        const size_t blen = strlen(cbuf);
        if (td_match == ~0u && clen > blen + 1 && !memcmp(cname, cbuf, blen) && cname[blen] == '_' &&
            cname[blen + 1] >= '0' && cname[blen + 1] <= '9')
            td_match = td;
    }
    if (td_match == ~0u) return false;
    const char* ename = il2_enum_const_name(info, td_match, val);
    if (!ename || !ename[0]) return false;
    sfmt(out, cap, "%s_%s", cname, ename);
    return true;
}

static bool il2_enum_lit(OutState* O, const char* enum_ty, u32 v) {
    if (!O->f->prog || !O->f->prog->il2 || !enum_ty || strncmp(enum_ty, "enum ", 5) != 0 || !pir_is_int(O->f, v))
        return false;
    const PirVal& x = O->f->vals.data[v];
    if (x.vf & (VF_STACK | VF_RVA | VF_MEM | VF_FLOAT | VF_NULL)) return false;
    if (O->dc->opt.const_name && x.var != NONE) {               // user equate wins
        char nb[160];
        if (O->dc->opt.const_name(O->dc->opt.const_user, x.var, (u8)x.ver, x.c, x.size, nb, sizeof(nb))) return false;
    }
    const i64 sv = pir_sext(x.c, x.size <= 8 ? x.size : 8);
    char buf[384];
    if (!il2_enum_format(O, enum_ty, sv, buf, sizeof(buf))) return false;
    tok(O, DTK_NUMBER, buf, x.var);
    return true;
}

// A value stored to memory: a character constant for a 1-byte store.
static bool var_float(OutState* O, u32 var);
static bool value_float(OutState* O, u32 v);

// The escaped stack variable a store to `addr` of `size` bytes prints as (deref: `var_4 = ...`), NONE.
static u32 esc_store_var(OutState* O, u32 addr, u32 size) {
    const PirFunc* f = O->f;
    if (!pir_is_stack_const(f, addr)) return NONE;
    const u32 exact = find_esc_exact(O, (i64)f->vals.data[addr].c);
    return exact != NONE && O->vars.data[exact].size == size && !O->vars.data[exact].arr ? exact : NONE;
}

static void store_value(OutState* O, u32 v, u32 size, u32 addr = NONE) {
    if (size == 1 && char_lit(O, v)) return;
    // a float's bits stored into an integer stack variable (type punning through memory): C would convert the value
    const u32 esc = addr != NONE && (size == 4 || size == 8) ? esc_store_var(O, addr, size) : NONE;
    if (esc != NONE && !var_float(O, esc) && value_float(O, v) && !pir_is_const(O->f, v)) {
        tok(O, DTK_FUNC, size == 4 ? "__float_as_int" : "__double_as_longlong");
        tok(O, DTK_PUNCT, "(");
        ex(O, v, PR_ASSIGN);
        tok(O, DTK_PUNCT, ")");
        return;
    }
    ex(O, v, PR_ASSIGN);
}

// Holds a character: a 1-byte value, the extension of one, or a variable whose every definition is one.
static bool charish(OutState* O, u32 v) {
    PirFunc* f = O->f;
    if (!is_ssa(O, v) || O->isf.data[v]) return false;
    if (vsz(O, v) == 1) {
        const PirOp* d = pir_def(f, v);
        return !d || !(pir_is_compare(d->kind) || d->kind == P_COND || d->kind == P_LNOT || d->kind == P_LAND || d->kind == P_LOR);
    }
    const PirOp* d = pir_def(f, v);
    if (d && (d->kind == P_ZEXT || d->kind == P_SEXT) && vsz(O, d->src[0]) == 1) return true;
    if (d && d->kind == P_TRUNC && d->aux2 == 0 && O->inl.data[v]) return charish(O, d->src[0]);
    if (O->inl.data[v] || var_of(O, v) == NONE) return false;
    u32 defs = 0;
    for (u32 m = find(O, v); m != NONE; m = O->next_member.data[m]) {
        const PirOp* md = pir_def(f, m);
        if (!md) return false;
        if (md->kind == P_PHI || md->kind == P_COPY || (md->kind == P_TRUNC && md->aux2 == 0)) continue;
        if ((md->kind != P_ZEXT && md->kind != P_SEXT) || vsz(O, md->src[0]) != 1) return false;
        ++defs;
    }
    return defs > 0;
}

// Win32 DllMain / _DllMainCRTStartup fdwReason values (winnt.h).
static const char* dll_reason_name(u64 v) {
    switch (v) {
        case 0: return "DLL_PROCESS_DETACH";
        case 1: return "DLL_PROCESS_ATTACH";
        case 2: return "DLL_THREAD_ATTACH";
        case 3: return "DLL_THREAD_DETACH";
        default: return nullptr;
    }
}

// Value carries the DllMain / _DllMainCRTStartup fdwReason parameter (directly, via copy / extension / truncation,
// or through a local variable whose every definition copies it).
static bool is_dll_reason(OutState* O, u32 v, u32 depth = 0) {
    if (O->dll_reason_var == NONE || v == NONE || depth > 4 || !is_ssa(O, v)) return false;
    PirFunc* f = O->f;
    if (O->isf.data[v]) return false;
    const u32 var = var_of(O, v);
    if (var == O->dll_reason_var) return true;
    const PirOp* d = pir_def(f, v);
    if (d && (d->kind == P_COPY || d->kind == P_ZEXT || d->kind == P_SEXT || (d->kind == P_TRUNC && d->aux2 == 0)))
        return is_dll_reason(O, d->src[0], depth + 1);
    if (!O->inl.data[v] && var != NONE) {
        u32 defs = 0;
        for (u32 m = find(O, v); m != NONE; m = O->next_member.data[m]) {
            const PirOp* md = pir_def(f, m);
            if (!md) return false;
            if (md->kind == P_PHI) continue;
            if (md->kind != P_COPY && md->kind != P_ZEXT && md->kind != P_SEXT && !(md->kind == P_TRUNC && md->aux2 == 0))
                return false;
            if (!is_dll_reason(O, md->src[0], depth + 1)) return false;
            ++defs;
        }
        return defs > 0;
    }
    return false;
}

// Emit DLL_PROCESS_ATTACH .. DLL_THREAD_DETACH for a constant v compared against fdwReason; false prints nothing.
static bool dll_reason_lit(OutState* O, u32 v) {
    if (O->dll_reason_var == NONE || !pir_is_int(O->f, v)) return false;
    const PirVal& x = O->f->vals.data[v];
    const char* name = dll_reason_name(x.c);
    if (!name) return false;
    if (O->dc->opt.const_name && x.var != NONE) {         // the user's equate wins
        char nb[160];
        if (O->dc->opt.const_name(O->dc->opt.const_user, x.var, (u8)x.ver, x.c, x.size, nb, sizeof(nb))) return false;
    }
    tok(O, DTK_NUMBER, name, x.var);
    return true;
}

// ---- element pointers (indexing) ----

// Pointee size of a pointer type text ("const char *" 1, "LPCWSTR" 2, "int **" pointer size), 0 = not known.
static u32 pointee_size(const char* ty, u32 ptr) {
    char b[48];
    sfmt(b, sizeof(b), "%s", ty);
    u32 n = (u32)strlen(b);
    while (n && b[n - 1] == ' ') b[--n] = 0;
    static const struct { const char* name; u8 size; } typedefs[] = {
        { "LPSTR", 1 }, { "LPCSTR", 1 }, { "PSTR", 1 }, { "PCSTR", 1 }, { "PCHAR", 1 }, { "PUCHAR", 1 }, { "PBYTE", 1 }, { "LPBYTE", 1 },
        { "LPWSTR", 2 }, { "LPCWSTR", 2 }, { "PWSTR", 2 }, { "PCWSTR", 2 }, { "PWCHAR", 2 }, { "PWORD", 2 }, { "PUSHORT", 2 },
        { "PDWORD", 4 }, { "LPDWORD", 4 }, { "PULONG", 4 }, { "PLONG", 4 }, { "PINT", 4 }, { "LPINT", 4 }, { "PUINT", 4 }, { "LPLONG", 4 },
        { "PULONGLONG", 8 }, { "PULONG64", 8 }, { "PDWORD64", 8 }, { "PLONGLONG", 8 }, { "PLONG64", 8 },
    };
    if (!n || b[n - 1] != '*') {
        for (const auto& t : typedefs)
            if (!strcmp(b, t.name)) return t.size;
        return 0;
    }
    b[--n] = 0;
    while (n && b[n - 1] == ' ') b[--n] = 0;
    if (n >= 6 && !strcmp(b + n - 6, " const")) { n -= 6; b[n] = 0; }
    if (n && b[n - 1] == '*') return ptr;
    const char* s = b;
    for (;;) {
        if (!strncmp(s, "const ", 6)) s += 6;
        else if (!strncmp(s, "volatile ", 9)) s += 9;
        else break;
    }
    static const struct { const char* name; u8 size; } base[] = {
        { "char", 1 }, { "signed char", 1 }, { "unsigned char", 1 }, { "BYTE", 1 }, { "UCHAR", 1 }, { "CHAR", 1 }, { "__int8", 1 },
        { "unsigned __int8", 1 }, { "bool", 1 }, { "_Bool", 1 }, { "BOOLEAN", 1 }, { "uint8_t", 1 }, { "int8_t", 1 },
        { "short", 2 }, { "unsigned short", 2 }, { "WORD", 2 }, { "USHORT", 2 }, { "SHORT", 2 }, { "wchar_t", 2 }, { "WCHAR", 2 },
        { "__int16", 2 }, { "unsigned __int16", 2 }, { "uint16_t", 2 }, { "int16_t", 2 },
        { "int", 4 }, { "unsigned int", 4 }, { "unsigned", 4 }, { "long", 4 }, { "unsigned long", 4 }, { "DWORD", 4 }, { "ULONG", 4 },
        { "LONG", 4 }, { "UINT", 4 }, { "INT", 4 }, { "BOOL", 4 }, { "float", 4 }, { "__int32", 4 }, { "uint32_t", 4 }, { "int32_t", 4 },
        { "__int64", 8 }, { "unsigned __int64", 8 }, { "long long", 8 }, { "unsigned long long", 8 }, { "ULONGLONG", 8 },
        { "LONGLONG", 8 }, { "DWORD64", 8 }, { "ULONG64", 8 }, { "QWORD", 8 }, { "double", 8 }, { "uint64_t", 8 }, { "int64_t", 8 },
    };
    for (const auto& t : base)
        if (!strcmp(s, t.name)) return t.size;
    if (!strcmp(s, "size_t") || !strcmp(s, "SIZE_T") || !strcmp(s, "ULONG_PTR") || !strcmp(s, "uintptr_t")) return ptr;
    return 0;
}

static u32 elem_of(OutState* O, u32 var) {
    if (var == NONE) return 0;
    if (var < O->elem.count && O->elem.data[var]) return O->elem.data[var];
    const OutVar& v = O->vars.data[var];
    if (v.strct != NONE || v.tytext == NONE || v.size != O->f->ptr) return 0;
    return pointee_size(O->names.data + v.tytext, O->f->ptr);
}

static u32 log2_exact(u64 x) {
    if (!x || (x & (x - 1))) return NONE;
    u32 n = 0;
    while (x > 1) { x >>= 1; ++n; }
    return n;
}

// off is an index scaled by `size`: writes the index value (or NONE with *c = the constant index). False otherwise.
static bool scaled_index(OutState* O, u32 off, u32 size, u32* idx, i64* c) {
    PirFunc* f = O->f;
    *idx = NONE;
    if (!size) return false;
    if (pir_is_int(f, off)) {
        // an address in the image is the base of a global table (index + &table), not an index
        u64 va;
        const bool addr = const_va(O, off, &va);
        if (addr && vsz(O, off) == f->ptr && va >= f->prog->img.base && va - f->prog->img.base < f->prog->img.mem_size) return false;
        const i64 k = pir_sext(f->vals.data[off].c, vsz(O, off));
        if (k % (i64)size) return false;
        *c = k / (i64)size;
        return true;
    }
    if (size == 1) { *idx = off; return true; }
    if (!is_ssa(O, off) || !O->inl.data[off]) return false;
    const PirOp* d = pir_def(f, off);
    if (!d || d->nsrc < 2 || !pir_is_int(f, d->src[1])) return false;
    const u64 k = f->vals.data[d->src[1]].c;
    if ((d->kind == P_MUL && k == size) || (d->kind == P_SHL && log2_exact(size) == k)) { *idx = d->src[0]; return true; }
    return false;
}

// An index operand without a widening cast (C converts it anyway).
static void index_tok(OutState* O, u32 idx) {
    const PirOp* d = is_ssa(O, idx) && O->inl.data[idx] ? pir_def(O->f, idx) : nullptr;
    if (d && (d->kind == P_SEXT || d->kind == P_ZEXT) && !O->isf.data[idx]) { ex(O, d->src[0], PR_ASSIGN); return; }
    ex(O, idx, PR_ASSIGN);
}

// p[i] / *p for an element pointer of this access size, arr[i] for a char array (DFO_INDEX). False: not this form.
static bool index_expr(OutState* O, u32 addr, u32 size) {
    PirFunc* f = O->f;
    if (!fold_on(O, DFO_INDEX) || !size) return false;
    const u32 pv = plain_var(O, addr);
    if (pv != NONE && elem_of(O, pv) == size) {
        tok(O, DTK_PUNCT, "*");
        var_tok(O, pv);
        return true;
    }
    if (!is_ssa(O, addr) || !O->inl.data[addr]) return false;
    const PirOp* d = pir_def(f, addr);
    if (!d || d->kind != P_ADD || d->nsrc < 2) return false;
    u32 base = d->src[0], off = d->src[1];
    u32 var = plain_var(O, base);
    bool arr = false;
    if (var == NONE && pir_is_stack_const(f, base) && size == 1) {
        const u32 exact = find_esc_exact(O, (i64)f->vals.data[base].c);
        if (exact != NONE && O->vars.data[exact].arr) { var = exact; arr = true; }
    }
    // table[i]: a table in the image indexed by a value (`i * size + &table`); unnamed tables by their access size
    // (`dword_140036EA0[i]`, like a direct access to an unnamed global)
    for (u32 k = 0; k < 2 && !arr && (size == 1 || size == 2 || size == 4 || size == 8); ++k) {
        const u32 g = k ? base : off, x = k ? off : base;
        if (!pir_is_int(f, g) || (f->vals.data[g].vf & VF_STACK) || vsz(O, g) != f->ptr || pir_is_const(f, x)) continue;
        u32 ix;
        i64 ic;
        if (!scaled_index(O, x, size, &ix, &ic) || ix == NONE) continue;
        const u32 xv = plain_var(O, ix);
        if (xv != NONE && (O->vars.data[xv].strct != NONE || elem_of(O, xv) ||
                           (O->vars.data[xv].tytext != NONE && strchr(O->names.data + O->vars.data[xv].tytext, '*')))) continue;
        u64 va;
        if (!const_va(O, g, &va)) continue;                // bytecode: only flagged constants are tables
        if (va < f->prog->img.base || va - f->prog->img.base >= f->prog->img.mem_size) continue;
        if (an_string_at(f->an, (Rva)(va - f->prog->img.base)) != NONE) continue;
        char buf[512];
        u8 kind;
        Rva r;
        if (!global_name(O, va, buf, sizeof(buf), &kind, &r) || kind == DTK_FUNC || auto_data_name(buf, va)) {
            sfmt(buf, sizeof(buf), "%s_%llX", sized_prefix(size), (unsigned long long)va);
            r = (Rva)(va - f->prog->img.base);
        }
        tok(O, DTK_GLOBAL, buf, r);
        tok(O, DTK_PUNCT, "[");
        index_tok(O, ix);
        tok(O, DTK_PUNCT, "]");
        return true;
    }
    if (var == NONE) {                                      // index + base
        const u32 v2 = plain_var(O, off);
        if (v2 == NONE || elem_of(O, v2) != size) return false;
        var = v2;
        off = base;
    }
    if (!arr && elem_of(O, var) != size) return false;
    u32 idx;
    i64 c;
    if (!scaled_index(O, off, size, &idx, &c)) return false;
    if (arr && idx == NONE && (c < 0 || (u64)c >= O->vars.data[var].size)) return false;
    var_tok(O, var);
    tok(O, DTK_PUNCT, "[");
    if (idx == NONE) tokf(O, DTK_NUMBER, NONE, "%lld", (long long)c);
    else index_tok(O, idx);
    tok(O, DTK_PUNCT, "]");
    return true;
}

// Untyped pointer-sized variables used only as array bases of one element size (loads / stores through var,
// var + c * size, var + i * size) or passed on as they are: typed `T *` so their accesses print as var[i].
static void elem_types(OutState* O) {
    PirFunc* f = O->f;
    vresize(&O->elem, O->vars.count, 0);
    if (!fold_on(O, DFO_INDEX)) return;
    Vec<u32>& size = O->es_size;
    Vec<u32>& ause = O->es_ause;
    Vec<u8>& bad = O->es_bad;
    Vec<u8>& uns = O->es_uns;
    Vec<u8>& isf = O->es_isf;
    // per value: the access size when every use is the address of a load / store of that size, ~0 otherwise
    vresize(&ause, O->nvals, 0);
    for (u32 li = 0; li < O->live.count; ++li) {
        const u32 oi = O->live.data[li];
        const PirOp& op = f->ops.data[oi];
        const u32* s = pir_srcs(f, &op);
        for (u32 k = 0; k < op.nsrc; ++k) {
            if (s[k] == NONE || s[k] >= O->nvals) continue;
            u32& a = ause.data[s[k]];
            if (((op.kind == P_LOAD || op.kind == P_STORE) && k == 0 && !op.aux) || mem_arg(op, k)) {
                const u32 z = mem_arg(op, k) ? op.aux : op.kind == P_LOAD ? op.size : vsz(O, s[1]);
                a = !a || a == z ? z : ~0u;
            } else {
                a = ~0u;
            }
        }
    }
    vresize(&size, O->vars.count, 0);
    vresize(&bad, O->vars.count, 0);
    vresize(&uns, O->vars.count, 0);
    vresize(&isf, O->vars.count, 0);
    for (u32 i = 0; i < O->vars.count; ++i) {
        const OutVar& v = O->vars.data[i];
        if (v.size != f->ptr || v.isf || v.tytext != NONE || v.strct != NONE || (v.kind != VK_LOCAL && v.kind != VK_PARAM && v.kind != VK_STACK))
            bad.data[i] = 1;
    }
    auto access = [&](u32 var, u32 s, u32 val) {
        if (!s || (size.data[var] && size.data[var] != s)) bad.data[var] = 1;
        size.data[var] = s;
        if (val != NONE && val < O->nvals) {
            uns.data[var] |= O->sign.data[val] < 0;
            isf.data[var] |= O->isf.data[val];
        }
    };
    for (u32 li = 0; li < O->live.count; ++li) {
        const u32 oi = O->live.data[li];
        const PirOp& op = f->ops.data[oi];
        const u32* s = pir_srcs(f, &op);
        for (u32 k = 0; k < op.nsrc; ++k) {
            const u32 var = plain_var(O, s[k]);
            if (var == NONE || var >= O->vars.count || bad.data[var]) continue;
            if (O->inl.data[s[k]]) { bad.data[var] = 1; continue; }        // read at another width
            const bool addr_use = (op.kind == P_LOAD || op.kind == P_STORE) && k == 0 && !op.aux;
            if (addr_use) { access(var, op.kind == P_LOAD ? op.size : vsz(O, s[1]), op.kind == P_LOAD ? op.dst : s[1]); continue; }
            if (mem_arg(op, k)) { access(var, op.aux, NONE); continue; }
            switch (op.kind) {
                case P_PHI: case P_COPY: case P_CALL: case P_RET: case P_EQ: case P_NE: continue;
                case P_MCALL: case P_NEW: case P_FSTORE: case P_ASTORE: case P_THROW: case P_MONITOR: continue;
                case P_STORE: if (k == 1) continue; break;
                case P_ADD: {
                    // an inlined address expression used only by loads / stores of one size
                    if (!is_ssa(O, op.dst) || !O->inl.data[op.dst] || k != 0) break;
                    const u32 asz = ause.data[op.dst];
                    u32 idx;
                    i64 c;
                    if (asz && asz != ~0u && scaled_index(O, s[1], asz, &idx, &c)) {
                        access(var, asz, NONE);
                        continue;
                    }
                    break;
                }
                default: break;
            }
            bad.data[var] = 1;
        }
    }
    for (u32 i = 0; i < O->vars.count; ++i) {
        if (bad.data[i] || !size.data[i]) continue;
        const u32 z = size.data[i];
        const char* t = isf.data[i] ? (z == 4 ? "float" : z == 8 ? "double" : nullptr) : (z <= 8 ? int_type_for(O->f, z, uns.data[i]) : nullptr);
        if (!t) continue;
        char buf[40];
        sfmt(buf, sizeof(buf), "%s *", t);
        O->elem.data[i] = z;
        O->vars.data[i].tytext = add_name(O, buf);
    }
}

// *(T *)addr, a global, or an escaped stack variable
static bool base_offset(OutState* O, u32 addr, u32* var, i64* off) {
    PirFunc* f = O->f;
    u32 v = var_of(O, addr);
    if (v != NONE) {
        *off = 0;
    } else {
        const PirOp* d = pir_def(f, addr);
        if (!d || d->kind != P_ADD || !pir_is_int(f, d->src[1]) || addr >= O->nvals || !O->inl.data[addr]) return false;
        v = var_of(O, d->src[0]);
        if (v == NONE) return false;
        *off = pir_sext(f->vals.data[d->src[1]].c, vsz(O, d->src[1]));
    }
    *var = v;
    const OutVar& ov = O->vars.data[v];
    return ov.size == f->ptr && !ov.isf && ov.kind != VK_ESC;
}

// A member of a variable whose declared type (a prototype's, not an inferred one) points at a known struct.
static bool typed_field(OutState* O, u32 var, i64 off, u32 size, char* path, u32 cap,
                        char* ftype, u32 ftype_cap) {
    if (ftype && ftype_cap) ftype[0] = 0;
    const DecompFieldFn fn = O->dc->opt.field;
    if (!fn || off < 0 || off >= 0x100000) return false;
    const OutVar& v = O->vars.data[var];
    if (v.tytext == NONE || v.tyinf || v.strct != NONE) return false;
    const char* ty = O->names.data + v.tytext;
    // Skip obvious primitive / void pointers before querying the database type table.
    if (pointee_size(ty, O->f->ptr)) return false;
    if (!strcmp(ty, "void *") || !strcmp(ty, "const void *") || !strcmp(ty, "HANDLE") ||
        !strcmp(ty, "PVOID") || !strcmp(ty, "LPVOID") || !strcmp(ty, "LPCVOID"))
        return false;
    const char* s = ty;
    while (!strncmp(s, "const ", 6) || !strncmp(s, "volatile ", 9)) s += s[0] == 'c' ? 6 : 9;
    const bool record_ptr = strchr(s, '*') && (!strncmp(s, "struct ", 7) || !strncmp(s, "union ", 6) || !strncmp(s, "class ", 6));
    const bool maybe_typedef = !strchr(s, ' ') && s[0];     // e.g. LPSECURITY_ATTRIBUTES / PFOO
    if (!record_ptr && !maybe_typedef && !strchr(s, '*')) return false;
    return fn(O->dc->opt.user, ty, (u32)off, size, path, cap, ftype, ftype_cap) && path[0];
}

static void deref(OutState* O, u32 addr, u32 size, u8 seg, bool isf, bool uns) {
    const PirFunc* f = O->f;
    char as_buf[64];                            // for this load only, not the ones in its address
    const char* as_ty = O->deref_ty ? (sfmt(as_buf, sizeof(as_buf), "%s", O->deref_ty), as_buf) : nullptr;
    O->deref_ty = nullptr;
    {
        u32 bv;
        i64 bo;
        char path[128];
        if (!seg && base_offset(O, addr, &bv, &bo) && typed_field(O, bv, bo, size, path, sizeof(path))) {
            tok(O, O->vars.data[bv].kind == VK_PARAM ? DTK_PARAM : DTK_VAR, var_name(O, bv), bv);
            tok(O, DTK_PUNCT, "->");
            tok(O, DTK_VAR, path);
            return;
        }
        if (!seg && base_offset(O, addr, &bv, &bo))
            if (const SField* fl = struct_field(O, bv, bo, size)) {
                tok(O, O->vars.data[bv].kind == VK_PARAM ? DTK_PARAM : DTK_VAR, var_name(O, bv), bv);
                tok(O, DTK_PUNCT, "->");
                tok(O, DTK_VAR, field_name(O, *fl, path, sizeof(path)));
                return;
            }
    }
    if (seg) {
        static const char* const sz[9] = { "", "byte", "word", "", "dword", "", "", "", "qword" };
        tokf(O, DTK_FUNC, NONE, "__read%s%s", seg == 'g' ? "gs" : "fs", size <= 8 ? sz[size] : "qword");
        tok(O, DTK_PUNCT, "(");
        ex(O, addr, PR_ASSIGN);
        tok(O, DTK_PUNCT, ")");
        return;
    }
    if (index_expr(O, addr, size)) return;
    if (pir_is_stack_const(f, addr)) {
        const i64 off = (i64)f->vals.data[addr].c;
        const u32 exact = find_esc_exact(O, off);
        if (exact != NONE) {
            const OutVar& ov = O->vars.data[exact];
            if (ov.size == size && !ov.arr) { tok(O, DTK_VAR, var_name(O, exact), exact); return; }
            const bool ptr_ty = as_ty && as_ty[0] && as_ty[strlen(as_ty) - 1] == '*';
            tok(O, DTK_PUNCT, "*");
            tok(O, DTK_PUNCT, "(");
            if (as_ty) tok(O, DTK_TYPE, as_ty);
            else type_tok(O, size, isf, uns);
            tok(O, DTK_PUNCT, ptr_ty ? "*)&" : " *)&");
            tok(O, DTK_VAR, var_name(O, exact), exact);
            return;
        }
        const u32 enc = find_esc_enclosing(O, off);
        if (enc != NONE) {
            const OutVar& ev = O->vars.data[enc];
            const i64 delta = off - ev.off;
            if (ev.arr && size == 1 && !isf && !uns && !as_ty) {
                tok(O, DTK_VAR, var_name(O, enc), enc);
                tok(O, DTK_PUNCT, "[");
                tokf(O, DTK_NUMBER, NONE, "%lld", (long long)delta);
                tok(O, DTK_PUNCT, "]");
                return;
            }
            if (!ev.arr && size == 1 && !isf && !uns && !as_ty) {
                tok(O, DTK_PUNCT, "*((");
                tok(O, DTK_TYPE, int_type_for(O->f, 1, false));
                tok(O, DTK_PUNCT, " *)&");
                tok(O, DTK_VAR, var_name(O, enc), enc);
                sp(O); tok(O, DTK_PUNCT, "+"); sp(O);
                tokf(O, DTK_NUMBER, NONE, "%lld", (long long)delta);
                tok(O, DTK_PUNCT, ")");
                return;
            }
            const bool ptr_ty = as_ty && as_ty[0] && as_ty[strlen(as_ty) - 1] == '*';
            tok(O, DTK_PUNCT, "*");
            tok(O, DTK_PUNCT, "(");
            if (as_ty) tok(O, DTK_TYPE, as_ty);
            else type_tok(O, size, isf, uns);
            if (ev.arr) {
                tok(O, DTK_PUNCT, ptr_ty ? "*)(" : " *)(");
                tok(O, DTK_VAR, var_name(O, enc), enc);
                sp(O); tok(O, DTK_PUNCT, "+"); sp(O);
                tokf(O, DTK_NUMBER, NONE, "%lld", (long long)delta);
                tok(O, DTK_PUNCT, ")");
            } else {
                tok(O, DTK_PUNCT, ptr_ty ? "*)((" : " *)((");
                tok(O, DTK_TYPE, byte_type_for(O->f));
                tok(O, DTK_PUNCT, " *)&");
                tok(O, DTK_VAR, var_name(O, enc), enc);
                sp(O); tok(O, DTK_PUNCT, "+"); sp(O);
                tokf(O, DTK_NUMBER, NONE, "%lld", (long long)delta);
                tok(O, DTK_PUNCT, ")");
            }
            return;
        }
    }
    u64 cva;
    if (pir_is_int(f, addr) && const_va(O, addr, &cva)) {
        char buf[512];
        u8 kind;
        Rva r;
        if (global_name(O, cva, buf, sizeof(buf), &kind, &r) && kind != DTK_FUNC && !auto_data_name(buf, cva)) {
            bool size_mismatch = false;
            if (const Dwarf* dw = f->prog->dwarf; dw && dw->global_count) {
                const u64 ga = f->vm && f->vm->isa == ISA_WASM ? (u64)r - (u64)f->vm->mem_bias : cva;
                u32 lo = 0, hi = dw->global_count;
                while (lo < hi) {
                    const u32 mid = (lo + hi) / 2;
                    if (dw->globals[mid].addr < ga) lo = mid + 1;
                    else hi = mid;
                }
                for (u32 gi = lo; gi < dw->global_count && dw->globals[gi].addr == ga; ++gi) {
                    u32 tid = dw->globals[gi].type;
                    for (u32 hop = 0; hop < 8 && tid < dw->type_count; ++hop) {
                        const DwType& dt = dw->types[tid];
                        if (dt.kind == DWT_CONST || dt.kind == DWT_VOLATILE || dt.kind == DWT_RESTRICT ||
                            dt.kind == DWT_ATOMIC || dt.kind == DWT_TYPEDEF) {
                            tid = dt.target;
                            continue;
                        }
                        if (dt.kind == DWT_ARRAY || dt.kind == DWT_STRUCT || dt.kind == DWT_UNION || dt.kind == DWT_CLASS ||
                            (dt.size && dt.size != size))
                            size_mismatch = true;
                        break;
                    }
                    if (size_mismatch) break;
                }
            }
            if (!size_mismatch) {
                tok(O, DTK_GLOBAL, buf, r);
                return;
            }
            tok(O, DTK_PUNCT, "*");
            tok(O, DTK_PUNCT, "(");
            if (as_ty) tok(O, DTK_TYPE, as_ty);
            else type_tok(O, size, isf, uns);
            tok(O, DTK_PUNCT, as_ty && as_ty[strlen(as_ty) - 1] == '*' ? "*)" : " *)");
            tok(O, DTK_PUNCT, "&");
            tok(O, DTK_GLOBAL, buf, r);
            return;
        }
        const Rva rva = image_rva(&f->prog->img, cva);
        if (rva != RVA_NONE) {
            tokf(O, DTK_GLOBAL, rva, "%s_%llX", sized_prefix(size), (unsigned long long)cva);
            return;
        }
    }
    const char* ty = as_ty ? as_ty : type_name(O->f, size, isf, uns);
    // *(T *)*(__int64 *)p: the inner load is a pointer to T, `**(T **)p`
    if (fold_on(O, DFO_INDEX) && strcmp(ty, "_UNKNOWN") && is_ssa(O, addr) && O->inl.data[addr] && !O->isf.data[addr] &&
        !has_call(O, addr)) {
        const PirOp* d = pir_def(O->f, addr);
        if (d && d->kind == P_LOAD && !d->aux && d->size == f->ptr) {
            CTree* T = &O->T;
            const u32 m = ct_mark(T);
            tok(O, DTK_PUNCT, "*");
            ex(O, addr, PR_UNARY);
            auto is = [&](u32 i, const char* s) { return i < T->toks.count && !strcmp(T->pool->data + T->toks.data[i].text, s); };
            u32 j = m + 1;                          // the inner `*` / `**` ... before its `(T *)`
            while (is(j, "*") && j < m + 8) ++j;
            if (j > m + 1 && is(j, "(") && j + 1 < T->toks.count && T->toks.data[j + 1].kind == DTK_TYPE &&
                (is(j + 2, " *)") || is(j + 2, "*)"))) {
                char buf[96];
                u32 blen = (u32)sfmt(buf, sizeof(buf), "%s%s", ty, ty[strlen(ty) - 1] == '*' ? "" : " ");
                for (u32 k = 0; k < j - m - 1 && blen + 1 < sizeof(buf); ++k) { buf[blen++] = '*'; buf[blen] = 0; }
                T->toks.data[j + 1].text = ct_text_n(T, buf, blen);
                T->toks.data[j + 1].len = blen < 0xFFFFu ? (u16)blen : 0xFFFFu;
                T->toks.data[j + 2].text = ct_text_n(T, "*)", 2);
                T->toks.data[j + 2].len = 2;
                return;
            }
            T->toks.count = m;
        }
    }
    tok(O, DTK_PUNCT, "*");
    tok(O, DTK_PUNCT, "(");
    if (as_ty) tok(O, DTK_TYPE, as_ty);
    else type_tok(O, size, isf, uns);
    tok(O, DTK_PUNCT, as_ty && as_ty[strlen(as_ty) - 1] == '*' ? "*)" : " *)");
    ex(O, addr, PR_UNARY);
}

// The address of an intrinsic's memory operand (mem_arg): &p->field, &global / &var, a `T *` variable, else (T *)addr.
static void addr_arg(OutState* O, u32 addr, u32 size) {
    PirFunc* f = O->f;
    u32 bv;
    i64 bo;
    char path[128];
    if (base_offset(O, addr, &bv, &bo) &&
        (typed_field(O, bv, bo, size, path, sizeof(path)) || struct_field(O, bv, bo, size))) {
        tok(O, DTK_PUNCT, "&");
        deref(O, addr, size, 0, false, false);
        return;
    }
    const u32 var = var_of(O, addr);
    if (pir_is_const(f, addr) || (var != NONE && var < O->elem.count && O->elem.data[var] == size)) { ex(O, addr, PR_ASSIGN); return; }
    tok(O, DTK_PUNCT, "(");
    type_tok(O, size, false, false);
    tok(O, DTK_PUNCT, " *)");
    ex(O, addr, PR_UNARY);
}

static const char* bin_op(const OutState* O, u16 k, int* prec) {
    switch (k) {
        case P_ADD: case P_FADD: *prec = PR_ADD; return "+";
        case P_SUB: case P_FSUB: *prec = PR_ADD; return "-";
        case P_MUL: case P_FMUL: *prec = PR_MUL; return "*";
        case P_UDIV: case P_SDIV: case P_FDIV: *prec = PR_MUL; return "/";
        case P_UREM: case P_SREM: *prec = PR_MUL; return "%";
        case P_AND: *prec = PR_BAND; return "&";
        case P_OR: *prec = PR_BOR; return "|";
        case P_XOR: *prec = PR_BXOR; return "^";
        case P_SHL: *prec = PR_SHIFT; return "<<";
        case P_SHR: *prec = PR_SHIFT; return is_java_vm(O->f) ? ">>>" : ">>";
        case P_SAR: *prec = PR_SHIFT; return ">>";
        case P_EQ: case P_FEQ: *prec = PR_EQ; return "==";
        case P_NE: case P_FNE: *prec = PR_EQ; return "!=";
        case P_ULT: case P_SLT: case P_FLT: *prec = PR_REL; return "<";
        case P_ULE: case P_SLE: case P_FLE: *prec = PR_REL; return "<=";
        case P_UGT: case P_SGT: *prec = PR_REL; return ">";
        case P_UGE: case P_SGE: *prec = PR_REL; return ">=";
        case P_LAND: *prec = PR_LAND; return "&&";
        case P_LOR: *prec = PR_LOR; return "||";
        default: *prec = PR_PRIMARY; return nullptr;
    }
}

static u8 want_of(const OutState* O, u16 k, bool left) {
    switch (k) {
        case P_ULT: case P_ULE: case P_UGT: case P_UGE: case P_UDIV: case P_UREM: return W_UNSIGNED;
        case P_SLT: case P_SLE: case P_SGT: case P_SGE: case P_SDIV: case P_SREM: return W_SIGNED;
        case P_SHR: return left && !is_java_vm(O->f) ? W_UNSIGNED : W_ANY;
        case P_SAR: return left ? W_SIGNED : W_ANY;
        default: return W_ANY;
    }
}

// want_of for the constant operand b of `a op b`: a mask on a flag word (local_roles) prints as bits.
static u8 want_right(OutState* O, const PirOp& op, u32 a, u32 b) {
    if ((op.kind != P_AND && op.kind != P_OR && op.kind != P_XOR) || !pir_is_int(O->f, b) || !fold_on(O, DFO_NAMES))
        return want_of(O, op.kind, false);
    return flag_mask(op.kind, O->f->vals.data[b].c, op.size) && flagish(O, a, 2) ? W_BITS : W_ANY;
}

static void open(OutState* O, bool p) { if (p) tok(O, DTK_PUNCT, "("); }
static void close(OutState* O, bool p) { if (p) tok(O, DTK_PUNCT, ")"); }

// The object whose vftable a call target reads: t = *(*(obj) + c), obj also the first argument. Sets *slot.
static u32 vcall_object(OutState* O, const PirOp& op, u32 t, u32* slot) {
    PirFunc* f = O->f;
    const PirOp* d = pir_def(f, t);
    if (!d || d->kind != P_LOAD || d->aux || t >= O->nvals || !O->inl.data[t] || op.nsrc < 3) return NONE;
    u32 a = d->src[0];
    u64 c = 0;
    const PirOp* da = pir_def(f, a);
    if (da && da->kind == P_ADD && pir_is_int(f, da->src[1])) {
        c = f->vals.data[da->src[1]].c;
        a = da->src[0];
        da = pir_def(f, a);
    }
    if (!da || da->kind != P_LOAD || da->aux || c % f->ptr || c >= 0x10000) return NONE;
    const u32 obj = da->src[0];
    const u32* s = pir_srcs(f, &op);
    const bool same = s[2] == obj || (var_of(O, s[2]) != NONE && var_of(O, s[2]) == var_of(O, obj));
    if (!same) return NONE;
    *slot = (u32)(c / f->ptr);
    return obj;
}

// Resolves a C++ virtual call on `obj` at vtable slot `slot` from either a locally stored concrete vtable
// (devirtualization) or `obj`'s declared class pointer type + RTTI hierarchy.
static bool resolve_vcall(OutState* O, u32 obj, u32 slot, RttiVcallInfo* out) {
    memset(out, 0, sizeof(*out));
    out->target = RVA_NONE;
    out->proto_rva = RVA_NONE;
    const Analysis* a = O->f->an;
    if (!a->rtti.vtable_count) return false;
    const u32 ov = var_of(O, obj);
    if (ov == NONE) return false;
    const OutVar& v = O->vars.data[ov];
    if (v.vtable != RVA_NONE) {
        const Vtable* vt = an_vtable_at(a, v.vtable);
        const Rva t = an_vtable_slot(a, vt, slot);
        if (t != RVA_NONE) {
            out->target = t;
            out->proto_rva = t;
            out->unique = true;
            an_rtti_method_name(a, t, out->method, sizeof(out->method));
            return out->method[0] != 0 || out->target != RVA_NONE;
        }
    }
    if (v.tytext != NONE)
        return an_rtti_vcall_resolve(a, O->names.data + v.tytext, 0, slot, out);
    if (v.rtti_cls != NONE && v.rtti_cls < a->rtti.class_count && a->rtti.classes[v.rtti_cls].display)
        return an_rtti_vcall_resolve(a, a->rtti.classes[v.rtti_cls].display, 0, slot, out);
    return false;
}

// Infers concrete class types from vptr stores (`*(obj + 0) = &Class::vftable`) and propagates return / argument
// types of resolved virtual calls. Runs after proto_types / infer_own_params and before build_structs.
static void infer_vptr_types(OutState* O) {
    PirFunc* f = O->f;
    const Analysis* a = f->an;
    if (!a->rtti.vtable_count) return;
    static constexpr Rva VT_CONFLICT = RVA_NONE - 1;
    static constexpr u32 CLS_CONFLICT = NONE - 1;
    // Block of the dominating vptr store per variable (NONE once multiple non-dominating branches have joined).
    Vec<u32> vptr_blk = {};
    vec_reserve(&vptr_blk, O->vars.count);
    for (u32 i = 0; i < O->vars.count; ++i) vec_push(&vptr_blk, NONE);
    for (u32 li = 0; li < O->live.count; ++li) {
        const PirOp& op = f->ops.data[O->live.data[li]];
        if (op.kind != P_STORE || op.aux || op.size != f->ptr) continue;
        u64 va = 0;
        if (!pir_is_int(f, op.src[1]) || !const_va(O, op.src[1], &va)) continue;
        const Rva vrva = image_rva(&f->prog->img, va);
        const Vtable* vt = vrva != RVA_NONE ? an_vtable_at(a, vrva) : nullptr;
        if (!vt || vt->offset != 0 || vt->cls == NONE || vt->cls >= a->rtti.class_count) continue;
        u32 bv = NONE;
        i64 bo = 0;
        if (!base_offset(O, op.src[0], &bv, &bo) || bo != 0) continue;
        OutVar& v = O->vars.data[bv];
        const u32 prev_blk = vptr_blk.data[bv];
        const bool prev_dom_cur = prev_blk != NONE && pir_dominates(f, prev_blk, op.block);
        const bool cur_dom_prev = prev_blk != NONE && pir_dominates(f, op.block, prev_blk);
        if (v.vtable == RVA_NONE && v.rtti_cls == NONE) {
            v.vtable = vt->rva;
            v.rtti_cls = vt->cls;
            vptr_blk.data[bv] = op.block;
            continue;
        }
        if (v.vtable != VT_CONFLICT && v.vtable != vt->rva) {
            const Vtable* cur = an_vtable_at(a, v.vtable);
            if (cur && cur->cls != NONE && prev_dom_cur && an_rtti_is_base(a, vt->cls, cur->cls)) {
                v.vtable = vt->rva;
            } else if (cur && cur->cls != NONE && cur_dom_prev && an_rtti_is_base(a, cur->cls, vt->cls)) {
                // earlier base store seen after derived store on the same path: keep derived
            } else {
                v.vtable = VT_CONFLICT;
            }
        }
        if (v.rtti_cls != CLS_CONFLICT && v.rtti_cls != vt->cls) {
            if (prev_dom_cur && an_rtti_is_base(a, vt->cls, v.rtti_cls)) {
                v.rtti_cls = vt->cls;               // constructor: derived overwrites dominating base
                vptr_blk.data[bv] = op.block;
            } else if (cur_dom_prev && an_rtti_is_base(a, v.rtti_cls, vt->cls)) {
                // keep the more derived class on the same path
            } else {
                const u32 cb = rtti_common_cls(a, v.rtti_cls, vt->cls);
                v.rtti_cls = cb != NONE ? cb : CLS_CONFLICT;
                vptr_blk.data[bv] = NONE;           // joined across branches: never upgrade back to a derived class
            }
        }
    }
    vec_free(&vptr_blk);
    const DecompFieldFn field_fn = O->dc->opt.field;
    for (u32 i = 0; i < O->vars.count; ++i) {
        OutVar& v = O->vars.data[i];
        if (v.vtable == VT_CONFLICT) v.vtable = RVA_NONE;
        if (v.rtti_cls == CLS_CONFLICT) v.rtti_cls = NONE;
        if (v.rtti_cls == NONE || v.kind == VK_ESC || v.kind == VK_TEMP || v.size != f->ptr) continue;
        if (v.rtti_cls >= a->rtti.class_count) continue;
        const char* cname = a->rtti.classes[v.rtti_cls].display;
        if (!cname || !cname[0]) continue;
        const bool replaceable = v.tytext == NONE || !strcmp(O->names.data + v.tytext, "void *") ||
                                 !strcmp(O->names.data + v.tytext, "const void *");
        if (!replaceable || !field_fn) continue;
        char tybuf[96], dummy[4];
        const int len = snprintf(tybuf, sizeof(tybuf), "struct %s *", cname);
        if (len > 0 && len < (int)sizeof(tybuf) && field_fn(O->dc->opt.user, tybuf, 0, 0, dummy, sizeof(dummy), nullptr, 0)) {
            O->vars.data[i].tytext = add_name(O, tybuf);
            O->vars.data[i].tyinf = 0;
        }
    }
    // Propagate prototypes from resolved virtual calls to call results and arguments.
    for (u32 li = 0; li < O->live.count; ++li) {
        const u32 oi = O->live.data[li];
        const PirOp& op = f->ops.data[oi];
        if (!pir_is_call(op.kind)) continue;
        const u32* s = pir_srcs(f, &op);
        u32 slot = 0;
        const u32 obj = vcall_object(O, op, s[0], &slot);
        if (obj == NONE) continue;
        RttiVcallInfo vc;
        if (!resolve_vcall(O, obj, slot, &vc) || vc.proto_rva == RVA_NONE) continue;
        const DecompProto* p = decomp_proto_ref(O->dc, vc.proto_rva);
        if (!p || p->nargs == 0xFF) continue;
        const u32 co = O->callout.data[oi];
        if (co != NONE && p->ret == RET_INT) set_type_text(O, var_of(O, f->ops.data[co].dst), p->ret_type, 0);
        for (u32 k = 1; k + 2 < op.nsrc && k < p->nargs && k < 16; ++k) {
            u32 av = s[2 + k];
            if (const PirOp* d = pir_def(f, av))
                if (d->kind == P_TRUNC && d->aux2 == 0 && O->inl.data[av]) av = d->src[0];
            set_type_text(O, var_of(O, av), p->arg_type[k], p->arg_size[k] ? p->arg_size[k] : f->ptr);
        }
    }
}

// [receiver sel:arg ...] for an objc_msgSend site with a known selector.
static bool objc_expr(OutState* O, const PirOp& op) {
    PirFunc* f = O->f;
    if (op.addr == RVA_NONE || op.nsrc < 4) return false;
    const ObjcSend* os = an_objc_send_at(f->an, op.addr);
    if (!os || !os->sel) return false;
    const u32* s = pir_srcs(f, &op);
    tok(O, DTK_PUNCT, "[");
    ex(O, s[2], PR_UNARY);
    const char* sel = os->sel;
    u32 arg = 4;
    if (!strchr(sel, ':')) { sp(O); tok(O, DTK_FUNC, sel); }
    while (*sel) {
        const char* colon = strchr(sel, ':');
        if (!colon) break;
        char piece[128];
        const u32 n = (u32)(colon - sel) < sizeof(piece) - 2 ? (u32)(colon - sel) : (u32)sizeof(piece) - 2;
        memcpy(piece, sel, n);
        piece[n] = ':';
        piece[n + 1] = 0;
        sp(O);
        tok(O, DTK_FUNC, piece);
        if (arg < op.nsrc && !is_mem(O, s[arg])) ex(O, s[arg], PR_UNARY);
        ++arg;
        sel = colon + 1;
    }
    tok(O, DTK_PUNCT, "]");
    return true;
}

// Run-time import name for an indirect call target: direct an_dynimport_use hit, repeated call through the result
// of a DI_PROC call (register/local), or reload from a field/slot `(base + off)` uniquely assigned a DI_PROC result.
// Formats ordinal imports (`di->name == nullptr && (di->flags & DIF_ORDINAL)`) via an_dynimport_call_name.
static const char* dyn_call_target_name(OutState* O, u32 call_idx, const PirOp& op, u32 t, char* buf, u32 cap) {
    PirFunc* f = O->f;
    if (!f->an->dynimport_count) return nullptr;
    auto fmt_di = [&](const DynImport* di, char* b, u32 c) -> const char* {
        if (!di) return nullptr;
        if (di->name) return di->name;
        if (di->flags & DIF_ORDINAL) return an_dynimport_call_name(di, b, c);
        return nullptr;
    };
    if (op.addr != RVA_NONE)
        if (const DynImport* di = an_dynimport_use(f->an, op.addr)) return fmt_di(di, buf, cap);
    auto peel = [&](u32 v) {
        for (u32 k = 0; k < 6 && v != NONE; ++k) {
            const PirOp* d = pir_def(f, v);
            if (!d || (d->kind != P_COPY && d->kind != P_ZEXT)) break;
            v = d->src[0];
        }
        return v;
    };
    auto callout_dyn = [&](u32 v, char* b, u32 c) -> const char* {
        v = peel(v);
        const PirOp* d = pir_def(f, v);
        if (!d || d->kind != P_CALLOUT || d->aux != CO_INT) return nullptr;
        const PirOp* c_op = pir_def(f, d->src[0]);
        if (!c_op || c_op->kind != P_CALL || c_op->addr == RVA_NONE) return nullptr;
        const DynImport* di = an_dynimport_at(f->an, c_op->addr);
        return di && di->kind == DI_PROC ? fmt_di(di, b, c) : nullptr;
    };
    if (const char* n = callout_dyn(t, buf, cap)) return n;
    const PirOp* ld = pir_def(f, peel(t));
    if (!ld || ld->kind != P_LOAD || ld->aux) return nullptr;
    auto split_addr = [&](u32 addr, u32* base, u64* off) {
        addr = peel(addr);
        *base = addr;
        *off = 0;
        if (const PirOp* a = pir_def(f, addr); a && a->kind == P_ADD && pir_is_int(f, a->src[1])) {
            *base = peel(a->src[0]);
            *off = f->vals.data[a->src[1]].c;
        }
    };
    auto before_in_block = [&](u32 blk, u32 a_op, u32 b_op) {
        const PirBlock& B = f->blocks.data[blk];
        for (u32 k = 0; k < B.count; ++k) {
            const u32 idx = f->order.data[B.first + k];
            if (idx == a_op) return true;
            if (idx == b_op) return false;
        }
        return false;
    };
    u32 lbase;
    u64 loff;
    split_addr(ld->src[0], &lbase, &loff);
    const u32 lvar = var_of(O, lbase);
    const bool lstack = pir_is_stack_const(f, lbase);
    char found_buf[160] = "";
    bool have = false;
    for (u32 i = 0; i < f->ops.count; ++i) {
        const PirOp& st = f->ops.data[i];
        if (st.kind != P_STORE || st.aux || (st.flags & OPF_DEAD)) continue;
        u32 sbase;
        u64 soff;
        split_addr(st.src[0], &sbase, &soff);
        if (soff != loff) continue;
        const bool same_base = sbase == lbase || (lvar != NONE && var_of(O, sbase) == lvar) ||
                               (lstack && pir_is_stack_const(f, sbase) && f->vals.data[sbase].c == f->vals.data[lbase].c);
        if (!same_base) continue;
        const bool dom = st.block == op.block ? before_in_block(op.block, i, call_idx)
                                              : pir_dominates(f, st.block, op.block);
        if (!dom) return nullptr;
        char tmp[160];
        const char* dn = callout_dyn(st.src[1], tmp, sizeof(tmp));
        if (!dn || (have && strcmp(found_buf, dn))) return nullptr;
        sfmt(found_buf, sizeof(found_buf), "%s", dn);
        have = true;
    }
    if (!have) return nullptr;
    sfmt(buf, cap, "%s", found_buf);
    return buf;
}

static void vm_call_expr(OutState* O, u32 call, int ctx);

static void call_expr(OutState* O, u32 call, int ctx = 0) {
    PirFunc* f = O->f;
    note_addr(O, f->ops.data[call].addr);
    const PirOp& op = f->ops.data[call];
    const u32* s = pir_srcs(f, &op);
    const u32 t = s[0];
    if (objc_expr(O, op)) return;
    if (inline_expr(O, call, ctx)) return;      // a trivial callee's expression instead of the call (inline.cpp)
    if (op.kind == P_MCALL || op.kind == P_NEW) { vm_call_expr(O, call, ctx); return; }
    bool named = false;
    u32 slot = 0;
    const u32 obj = vcall_object(O, op, t, &slot);
    if (obj != NONE) {
        // C++ virtual call: obj->__vftable->method(obj, ...) when resolved via RTTI, else obj->__vftable[slot](obj, ...)
        RttiVcallInfo vc;
        ex(O, obj, PR_PRIMARY);
        tok(O, DTK_PUNCT, "->");
        tok(O, DTK_VAR, "__vftable");
        if (resolve_vcall(O, obj, slot, &vc) && vc.method[0]) {
            tok(O, DTK_PUNCT, "->");
            tok(O, DTK_FUNC, vc.method, vc.unique ? vc.target : RVA_NONE, op.addr);
        } else {
            tokf(O, DTK_PUNCT, NONE, "[%u]", slot);
        }
        named = true;
    }
    if (const PirOp* d = named ? nullptr : pir_def(f, t); d && d->kind == P_LOAD && !d->aux) {
        // through a table of run-time imports another function returned: Plat_LoadSDL()->SDL_Init(...)
        u32 base = d->src[0];
        u64 off = 0;
        const PirOp* a = pir_def(f, base);
        if (a && a->kind == P_ADD && pir_is_int(f, a->src[1])) { off = f->vals.data[a->src[1]].c; base = a->src[0]; }
        char name[200];
        if (table_member(O, result_of(O, base), off, name, sizeof(name))) {
            tok(O, DTK_FUNC, name);
            named = true;
        }
    }
    if (!named && f->an->dynimport_count) {
        char dnbuf[160];
        if (const char* dn = dyn_call_target_name(O, call, op, t, dnbuf, sizeof(dnbuf))) {    // call right after GetProcAddress, or via field
            tok(O, DTK_FUNC, dn);
            named = true;
        }
    }
    if (named) {
    } else if (u64 tva; pir_is_int(f, t) && const_va(O, t, &tva)) {
        char buf[512];
        u8 kind;
        Rva r;
        if (global_name(O, tva, buf, sizeof(buf), &kind, &r)) { tok(O, DTK_FUNC, buf, r, op.addr); named = true; }
    } else if (const PirOp* d = pir_def(f, t)) {
        // A copy of a run-time import's global kept in a variable (unoptimised code) still calls that function.
        const bool dyn_copy = d->kind == P_LOAD && pir_is_int(f, d->src[0]) && !O->inl.data[t] && f->an->dynimport_count &&
                              an_dynimport_slot(f->an, image_rva(&f->prog->img, f->vals.data[d->src[0]].c));
        if (d->kind == P_LOAD && pir_is_int(f, d->src[0]) && (O->inl.data[t] || dyn_copy)) {
            if (const char* n = import_name(O, f->vals.data[d->src[0]].c)) {
                tok(O, DTK_FUNC, n, image_rva(&f->prog->img, f->vals.data[d->src[0]].c), op.addr);
                named = true;
            }
        }
    }
    if (!named) {
        tok(O, DTK_PUNCT, "(");
        ex(O, t, PR_UNARY);
        tok(O, DTK_PUNCT, ")");
    }
    // Look up callee prototype when IL2CPP is attached so integer enum arguments print as enumerant names.
    const DecompProto* cproto = nullptr;
    if (!f->vm && f->prog->il2) {
        Rva target = RVA_NONE;
        if (pir_is_int(f, t)) target = image_rva(&f->prog->img, f->vals.data[t].c);
        else if (const PirOp* ld = pir_def(f, t); ld && ld->kind == P_LOAD && pir_is_int(f, ld->src[0]))
            target = image_rva(&f->prog->img, f->vals.data[ld->src[0]].c);
        if (target != RVA_NONE) cproto = decomp_proto_ref(O->dc, target);
    }
    tok(O, DTK_PUNCT, "(");
    bool first = true;
    u32 argk = 0;
    for (u32 i = 2; i < op.nsrc; ++i) {
        if (s[i] == NONE || is_mem(O, s[i])) continue;
        if (!first) { tok(O, DTK_PUNCT, ","); sp(O); }
        first = false;
        const bool printed_enum = cproto && argk < cproto->nargs && argk < 16 &&
                                  !strncmp(cproto->arg_type[argk], "enum ", 5) &&
                                  il2_enum_lit(O, cproto->arg_type[argk], s[i]);
        if (!printed_enum) ex(O, s[i], PR_ASSIGN);
        ++argk;
    }
    tok(O, DTK_PUNCT, ")");
}

// ---- bytecode object model (P_MCALL / P_NEW / P_FLOAD ..., MANAGED.md §2.8): C-like text with managed member syntax ----

// Name of an object op's member / type from the front end (re-decoding its instruction); false when unknown.
static bool vm_name(OutState* O, const PirOp& op, u8 what, char* buf, u32 cap) {
    const PirFunc* f = O->f;
    buf[0] = 0;
    return f->vm && f->vm->insn_name && op.addr != RVA_NONE && f->vm->insn_name(f, op.addr, what, buf, cap) != 0;
}

// The member / type operand of an object op: its short name, else the address name of the identity constant.
static void vm_ident(OutState* O, const PirOp& op, u8 what, u8 kind) {
    char nb[160];
    const u32 id = op.nsrc ? pir_srcs(O->f, &op)[0] : NONE;
    u64 va = 0;
    const Rva rva = id != NONE && pir_is_int(O->f, id) && const_va(O, id, &va) ? image_rva(&O->f->prog->img, va) : RVA_NONE;
    if (vm_name(O, op, what, nb, sizeof(nb))) { tok(O, kind, nb, kind == DTK_TYPE ? NONE : rva, kind == DTK_FUNC ? op.addr : RVA_NONE); return; }
    u8 k;
    Rva r;
    if (rva != RVA_NONE && global_name(O, va, nb, sizeof(nb), &k, &r)) { tok(O, kind, nb, kind == DTK_TYPE ? NONE : r); return; }
    tok(O, kind, what == VIN_TYPE ? "T" : "member");
}

// An argument for a char / boolean parameter (the VM passes an int): 'c' / true / false for constants, a char cast
// for an int expression, so the overload it calls (append(char) vs append(int)) stays visible.
static void typed_vm_arg(OutState* O, u32 v, char letter) {
    PirFunc* f = O->f;
    if (letter == 'Z' && pir_is_int(f, v) && f->vals.data[v].c <= 1) { tok(O, DTK_KEYWORD, f->vals.data[v].c ? "true" : "false"); return; }
    if (letter == 'Z') {                                        // a truth value: as it is; a 0 / 1 number: x != 0
        u32 r = v;
        const PirOp* d = is_ssa(O, r) && O->inl.data[r] ? pir_def(f, r) : nullptr;
        while (d && d->kind == P_TRUNC && d->aux2 == 0 && is_ssa(O, d->src[0])) {
            r = d->src[0];
            d = O->inl.data[r] ? pir_def(f, r) : nullptr;
        }
        if (d && (pir_is_compare(d->kind) || d->kind == P_LNOT || d->kind == P_LAND || d->kind == P_LOR)) { ex(O, r, PR_ASSIGN); return; }
        ex(O, r, PR_EQ);
        sp(O); tok(O, DTK_PUNCT, "!="); sp(O);
        tok(O, DTK_NUMBER, "0");
        return;
    }
    if (letter != 'C') { ex(O, v, PR_ASSIGN); return; }
    if (char_lit(O, v)) return;
    const u32 var = var_of(O, v);
    const char* char_ty = is_java_vm(f) || is_cil_vm(f) ? "char" : "wchar_t";
    if (var != NONE && O->vars.data[var].tytext != NONE && !strcmp(O->names.data + O->vars.data[var].tytext, char_ty)) {
        ex(O, v, PR_ASSIGN);
        return;
    }
    if (is_ssa(O, v) && O->inl.data[v]) {                       // a call returning char: already one
        const PirOp* d = pir_def(f, v);
        char t[16];
        if (d && d->kind == P_CALLOUT && f->vm->insn_name(f, f->ops.data[f->vals.data[d->src[0]].def].addr, VIN_VTYPE, t, sizeof(t)) &&
            !strcmp(t, char_ty)) {
            ex(O, v, PR_ASSIGN);
            return;
        }
    }
    tok(O, DTK_PUNCT, "(");
    tok(O, DTK_TYPE, char_ty);
    tok(O, DTK_PUNCT, ")");
    ex(O, v, PR_UNARY);
}

static void vm_args(OutState* O, const PirOp& op, u32 first) {
    const u32* s = pir_srcs(O->f, &op);
    // the declared parameters (char / boolean ones print typed) when they match the arguments one to one
    char pl[64];
    // (JVM / Dalvik descriptors: the other VMs answer VIN_PARAMS with nothing they mean)
    const bool java = O->f->vm && O->f->vm->insn_name && (O->f->vm->isa == ISA_JVM || O->f->vm->isa == ISA_DALVIK);
    u32 npl = java ? O->f->vm->insn_name(O->f, op.addr, VIN_PARAMS, pl, sizeof(pl)) : 0;
    u32 nargs = 0;
    for (u32 i = first; i < op.nsrc; ++i) nargs += s[i] != NONE && !is_mem(O, s[i]);
    if (npl != nargs) npl = 0;
    tok(O, DTK_PUNCT, "(");
    bool any = false;
    u32 k = 0;
    for (u32 i = first; i < op.nsrc; ++i) {
        if (s[i] == NONE || is_mem(O, s[i])) continue;
        if (any) { tok(O, DTK_PUNCT, ","); sp(O); }
        any = true;
        const char letter = k < npl ? pl[k] : 0;
        ++k;
        if (letter == 'C' || letter == 'Z') typed_vm_arg(O, s[i], letter);
        else ex(O, s[i], PR_ASSIGN);
    }
    tok(O, DTK_PUNCT, ")");
}

// obj.Method(a), Type.Method(a), new T(a), new T[n]
static void vm_field(OutState* O, const PirOp& op, u32 obj);

// The receiver of a member access: a value-type receiver given by address (`&v`, `&obj.f`, `&a[i]`, an unboxed
// address) prints as the value itself, anything else as the expression.
static void vm_receiver(OutState* O, u32 v) {
    PirFunc* f = O->f;
    if (pir_is_stack_const(f, v)) {
        const u32 exact = find_esc_exact(O, (i64)f->vals.data[v].c);
        if (exact != NONE) { tok(O, DTK_VAR, var_name(O, exact), exact); return; }
    }
    if (is_ssa(O, v) && O->inl.data[v]) {
        const PirOp* d = pir_def(f, v);
        if (d && (d->kind == P_FLOAD || d->kind == P_ALOAD) && (d->aux & VFA_ADDR)) {
            PirOp copy = *d;
            copy.aux = (u8)(d->aux & ~VFA_ADDR);
            const u32* s = pir_srcs(f, d);
            if (copy.kind == P_FLOAD) vm_field(O, copy, d->nsrc > 1 ? s[1] : NONE);
            else { vm_receiver(O, s[0]); tok(O, DTK_PUNCT, "["); ex(O, s[1], PR_ASSIGN); tok(O, DTK_PUNCT, "]"); }
            return;
        }
    }
    ex(O, v, PR_PRIMARY);
}

// obj.Method(a), Type.Method(a), new T(a), new T[n]; accessor calls in property / indexer / event syntax:
// obj.get_X() -> obj.X, obj.set_X(v) -> obj.X = v, get_Item(i) -> obj[i], add_E(h) -> obj.E += h.
static void vm_call_expr(OutState* O, u32 call, int ctx) {
    const PirOp& op = O->f->ops.data[call];
    const u32* s = pir_srcs(O->f, &op);
    if (op.kind == P_NEW) {
        tok(O, DTK_KEYWORD, "new");
        sp(O);
        if (op.aux == VNEW_ARRAY) {
            vm_ident(O, op, VIN_TYPE, DTK_TYPE);
            tok(O, DTK_PUNCT, "[");
            if (op.nsrc > 2) ex(O, s[2], PR_ASSIGN);
            tok(O, DTK_PUNCT, "]");
            return;
        }
        vm_ident(O, op, VIN_OWNER, DTK_TYPE);
        vm_args(O, op, 2);
        return;
    }
    const bool inst = !(op.aux == VCK_STATIC || op.nsrc < 3);
    const u32 first = inst ? 3 : 2;
    u32 nargs = 0;
    for (u32 i = first; i < op.nsrc; ++i) nargs += s[i] != NONE && !is_mem(O, s[i]);
    char mn[160];
    const bool named = vm_name(O, op, VIN_MEMBER, mn, sizeof(mn));
    // constructor chain call on `this` (`this.init(...)` / `this.ctor(...)`) -> `super(...)` / `base(...)` / `this(...)`
    if (inst && named && (!strcmp(mn, "init") || !strcmp(mn, "ctor")) && O->f->vm && O->f->vm->managed) {
        const u32 rv = plain_var(O, s[2]);
        if (rv != NONE && !strcmp(var_name(O, rv), "this")) {
            char owner[160] = "", self[160] = "";
            vm_name(O, op, VIN_OWNER, owner, sizeof(owner));
            const VmModule* mod = O->f->prog->img.vm;
            const u32 vmm = mod ? vm_method_starting(mod, O->f->an->funcs[O->f->func].start) : VM_NONE;
            if (vmm != VM_NONE && mod->methods[vmm].type < mod->type_count) {
                char full[256];
                vm_type_display(mod, mod->methods[vmm].type, full, sizeof(full));
                const char* last = strrchr(full, '.');
                const char* sn = last ? last + 1 : full;
                const char* bt = is_cil_vm(O->f) ? strchr(sn, '`') : nullptr;
                sfmt(self, sizeof(self), "%.*s", bt ? (int)(bt - sn) : (int)strlen(sn), sn);
            }
            const bool same = owner[0] && self[0] && !strcmp(owner, self);
            u64 va = 0;
            const Rva rva = pir_is_int(O->f, s[0]) && const_va(O, s[0], &va) ? image_rva(&O->f->prog->img, va) : RVA_NONE;
            tok(O, DTK_KEYWORD, same ? "this" : is_cil_vm(O->f) ? "base" : "super", rva, op.addr);
            vm_args(O, op, first);
            return;
        }
    }
    // accessor kind: 1 get, 2 set, 3 add, 4 remove; indexer when the property is Item
    u8 acc = 0;
    if (named && fold_on(O, DFO_COMPOUND)) {
        if (!strncmp(mn, "get_", 4) && mn[4]) acc = 1;
        else if (!strncmp(mn, "set_", 4) && mn[4]) acc = 2;
        else if (!strncmp(mn, "add_", 4) && mn[4] && nargs == 1) acc = 3;
        else if (!strncmp(mn, "remove_", 7) && mn[7] && nargs == 1) acc = 4;
    }
    const char* prop = acc == 4 ? mn + 7 : mn + 4;
    const bool indexer = (acc == 1 || acc == 2) && !strcmp(prop, "Item");
    if ((acc == 1 && nargs != (indexer ? 1u : 0u)) || (acc == 2 && nargs != (indexer ? 2u : 1u))) acc = 0;
    const bool assign = acc >= 2;
    const bool p = assign && ctx < PR_ASSIGN;
    open(O, p);
    if (inst && op.aux == VCK_SPECIAL)                                  // Dalvik invoke-super, CIL `call` of a virtual on this
        tok(O, DTK_KEYWORD, O->f->an->funcs[O->f->func].isa == ISA_CIL ? "base" : "super");
    else if (inst) vm_receiver(O, s[2]);
    else vm_ident(O, op, VIN_OWNER, DTK_TYPE);
    if (!acc) {
        tok(O, DTK_PUNCT, ".");
        vm_ident(O, op, VIN_MEMBER, DTK_FUNC);
        vm_args(O, op, first);
        close(O, p);
        return;
    }
    // accessor arguments (indexer: the index first)
    u32 a[2] = { NONE, NONE };
    u32 na = 0;
    for (u32 i = first; i < op.nsrc && na < 2; ++i)
        if (s[i] != NONE && !is_mem(O, s[i])) a[na++] = s[i];
    u64 va = 0;
    const Rva rva = pir_is_int(O->f, s[0]) && const_va(O, s[0], &va) ? image_rva(&O->f->prog->img, va) : RVA_NONE;
    if (indexer) {
        tok(O, DTK_PUNCT, "[");
        ex(O, a[0], PR_ASSIGN);
        tok(O, DTK_PUNCT, "]");
    } else {
        tok(O, DTK_PUNCT, ".");
        tok(O, DTK_FUNC, prop, rva, op.addr);
    }
    if (assign) {
        sp(O);
        tok(O, DTK_PUNCT, acc == 2 ? "=" : acc == 3 ? "+=" : "-=");
        sp(O);
        ex(O, indexer ? a[1] : a[0], PR_ASSIGN);
    }
    close(O, p);
}

// obj.field / Type.field (VFA_ADDR: &...)
static void vm_field(OutState* O, const PirOp& op, u32 obj) {
    if (op.aux & VFA_ADDR) tok(O, DTK_PUNCT, "&");
    if (obj == NONE || (op.aux & VFA_STATIC)) vm_ident(O, op, VIN_OWNER, DTK_TYPE);
    else vm_receiver(O, obj);
    tok(O, DTK_PUNCT, ".");
    vm_ident(O, op, VIN_MEMBER, DTK_VAR);
}

static void vm_obj_expr(OutState* O, u32 oi, int ctx) {
    const PirOp& op = O->f->ops.data[oi];
    const u32* s = pir_srcs(O->f, &op);
    note_addr(O, op.addr);
    switch (op.kind) {
        case P_FLOAD: {
            const bool p = (op.aux & VFA_ADDR) && ctx < PR_UNARY;
            open(O, p);
            vm_field(O, op, op.nsrc > 1 ? s[1] : NONE);
            close(O, p);
            return;
        }
        case P_ALOAD: {
            const bool p = (op.aux & VFA_ADDR) && ctx < PR_UNARY;
            open(O, p);
            if (op.aux & VFA_ADDR) tok(O, DTK_PUNCT, "&");
            ex(O, s[0], PR_PRIMARY);
            tok(O, DTK_PUNCT, "[");
            ex(O, s[1], PR_ASSIGN);
            tok(O, DTK_PUNCT, "]");
            close(O, p);
            return;
        }
        case P_ALEN:
            ex(O, s[0], PR_PRIMARY);
            tok(O, DTK_PUNCT, ".");
            tok(O, DTK_VAR, is_java_vm(O->f) ? "length" : "Length");
            return;
        case P_CAST: case P_UNBOX: case P_BOX: {
            const bool p = ctx < PR_UNARY;
            open(O, p);
            if (op.kind == P_UNBOX && (op.aux & VFA_ADDR)) tok(O, DTK_PUNCT, "&");
            tok(O, DTK_PUNCT, "(");
            if (op.kind == P_BOX) tok(O, DTK_TYPE, "object");
            else vm_ident(O, op, VIN_TYPE, DTK_TYPE);
            tok(O, DTK_PUNCT, ")");
            // a boxed constant keeps its value type ((object)(__int64)7 is a boxed long, (object)7 a boxed int)
            if (op.kind == P_BOX && pir_is_const(O->f, s[1]) && !O->isf.data[s[1]]) {
                tok(O, DTK_PUNCT, "(");
                vm_ident(O, op, VIN_TYPE, DTK_TYPE);
                tok(O, DTK_PUNCT, ")");
            }
            ex(O, s[1], PR_UNARY);
            close(O, p);
            return;
        }
        case P_INSTOF: {
            const bool p = ctx < PR_REL;
            open(O, p);
            ex(O, s[1], PR_SHIFT);
            sp(O);
            tok(O, DTK_KEYWORD, op.aux == 1 ? "instanceof" : "as");    // aux 1: a boolean test (Java)
            sp(O);
            vm_ident(O, op, VIN_TYPE, DTK_TYPE);
            close(O, p);
            return;
        }
        default: tok(O, DTK_PUNCT, "?"); return;
    }
}

static void addr_prefix(OutState* O, u32 oi, u32 n);

// obj.field = v; arr[i] = v; throw x; __monitor_enter(x);
static void vm_obj_statement(OutState* O, u32 oi) {
    const PirOp& op = O->f->ops.data[oi];
    const u32* s = pir_srcs(O->f, &op);
    const u32 n = nbegin(O, CS_STMT);
    addr_prefix(O, oi, n);
    switch (op.kind) {
        case P_FSTORE:
            run_of(O, n, 0, [&] { vm_field(O, op, s[1]); });
            run_of(O, n, 1, [&] { sp(O); tok(O, DTK_PUNCT, "="); sp(O); });
            run_of(O, n, 2, [&] { ex(O, s[2], PR_ASSIGN); });
            break;
        case P_ASTORE:
            run_of(O, n, 0, [&] { ex(O, s[0], PR_PRIMARY); tok(O, DTK_PUNCT, "["); ex(O, s[1], PR_ASSIGN); tok(O, DTK_PUNCT, "]"); });
            run_of(O, n, 1, [&] { sp(O); tok(O, DTK_PUNCT, "="); sp(O); });
            run_of(O, n, 2, [&] { ex(O, s[2], PR_ASSIGN); });
            break;
        case P_THROW:
            run_of(O, n, 2, [&] {
                tok(O, DTK_KEYWORD, "throw");
                if (op.nsrc && s[0] != NONE && !is_mem(O, s[0])) { sp(O); ex(O, s[0], PR_ASSIGN); }
            });
            O->T.nodes.data[n].flags |= CSF_NORET;
            break;
        case P_MONITOR:
            run_of(O, n, 2, [&] {
                tok(O, DTK_FUNC, op.aux ? "__monitor_exit" : "__monitor_enter");
                tok(O, DTK_PUNCT, "(");
                ex(O, s[0], PR_ASSIGN);
                if (op.nsrc >= 3 && s[1] != NONE && !is_mem(O, s[1])) {
                    tok(O, DTK_PUNCT, ",");
                    sp(O);
                    ex(O, s[1], PR_ASSIGN);
                }
                tok(O, DTK_PUNCT, ")");
            });
            break;
        default: break;
    }
    O->T.nodes.data[n].flags |= CSF_IMPURE;
    nend(O, n);
}

static void op_expr(OutState* O, u32 oi, int ctx);

// A vector argument of an intrinsic built from a scalar: constants (zero-extended to the vector width) and scalars
// moved into the low lane (movd / movq / movss) print as the intrinsics that build them. False: print it as usual.
static bool vec_arg(OutState* O, u32 v) {
    PirFunc* f = O->f;
    const u32 z = vsz(O, v);
    if (z != 16 && z != 32) return false;
    if (pir_is_int(f, v) && !(f->vals.data[v].vf & VF_STACK)) {
        const u64 c = f->vals.data[v].c;
        if (!c) { tok(O, DTK_FUNC, z == 32 ? "_mm256_setzero_si256" : "_mm_setzero_si128"); tok(O, DTK_PUNCT, "()"); return true; }
        if (z != 16) return false;
        tok(O, DTK_FUNC, c >> 32 ? "_mm_cvtsi64_si128" : "_mm_cvtsi32_si128");
        tok(O, DTK_PUNCT, "(");
        if (c < 4096) tokf(O, DTK_NUMBER, NONE, "%llu", (unsigned long long)c);
        else tokf(O, DTK_NUMBER, NONE, "0x%llX", (unsigned long long)c);
        tok(O, DTK_PUNCT, ")");
        return true;
    }
    if (z != 16 || !is_ssa(O, v) || !O->inl.data[v]) return false;
    const PirOp* d = pir_def(f, v);
    if (!d || d->kind != P_ZEXT) return false;
    const u32 a = d->src[0], az = vsz(O, a);
    const bool fl = a < O->nvals && O->isf.data[a];
    const char* n = fl ? (az == 4 ? "_mm_set_ss" : az == 8 ? "_mm_set_sd" : nullptr)
                       : (az <= 4 ? "_mm_cvtsi32_si128" : az == 8 ? "_mm_cvtsi64_si128" : nullptr);
    if (!n) return false;
    tok(O, DTK_FUNC, n);
    tok(O, DTK_PUNCT, "(");
    ex(O, a, PR_ASSIGN, !fl && az < 4 ? W_UNSIGNED : W_ANY);     // a narrower value zero-extends: unsigned
    tok(O, DTK_PUNCT, ")");
    return true;
}

static bool low_bits_use(OutState* O, u32 v, u32 size, u32 depth);

// Operations whose C result (computed in int) can leave the range of a narrower operand type.
static bool promoting_op(u16 k) { return k == P_ADD || k == P_SUB || k == P_MUL || k == P_SHL || k == P_NEG || k == P_NOT; }

// The inlined narrow value v (`size` < 4 bytes) only matters through its low `size` bytes at its use: a narrowing, a
// store / argument / return of that width (C converts), or more wrapping arithmetic of that width.
static bool narrow_use_ok(OutState* O, u32 v, u32 size) {
    const u32 u = O->user.data[v];
    if (u == NONE) return true;
    const PirOp& p = O->f->ops.data[u];
    const u32* s = pir_srcs(O->f, &p);
    switch (p.kind) {
        case P_TRUNC: return p.aux2 == 0 && p.size <= size;
        case P_STORE: return p.nsrc > 1 && s[1] == v && s[0] != v;
        case P_ASTORE: case P_FSTORE: return p.nsrc > 2 && s[2] == v && s[0] != v && s[1] != v;
        case P_RET: case P_CALL: case P_MCALL: case P_NEW: return true;
        case P_ADD: case P_SUB: case P_MUL: case P_NEG: case P_NOT: case P_AND: case P_OR: case P_XOR: return p.size <= size;
        case P_SHL: return s[0] == v && p.size <= size;
        default: return low_bits_use(O, v, size, 0);
    }
}

// Signedness of the C type the inlined expression v prints with: int-or-wider arithmetic follows the usual arithmetic
// conversions of its operands (a constant takes the other operand's type), a shift its left operand (>> of a logical
// shift prints that operand unsigned); the sign votes otherwise.
static bool expr_uns(OutState* O, u32 v, u32 depth) {
    PirFunc* f = O->f;
    if (depth < 6 && is_ssa(O, v) && v < O->nvals && O->inl.data[v] && !O->isf.data[v]) {
        const PirOp* d = pir_def(f, v);
        if (d && d->size < 4) {
            // C integer promotion computes narrow arithmetic in signed int (e.g. `c - '0'` can be negative!)
            switch (d->kind) {
                case P_ADD: case P_SUB: case P_MUL: case P_AND: case P_OR: case P_XOR:
                case P_SHL: case P_NEG: case P_NOT: case P_SAR:
                    return false;
                default: break;
            }
        }
        if (d && d->size >= 4 && d->nsrc >= 1) {
            switch (d->kind) {
                case P_ADD: case P_SUB: case P_MUL: case P_AND: case P_OR: case P_XOR: {
                    if (d->nsrc != 2) break;
                    const u32 a = d->src[0], b = d->src[1];
                    const bool ac = pir_is_int(f, a), bc = pir_is_int(f, b);
                    if (ac && bc) break;
                    if (ac) return expr_uns(O, b, depth + 1);
                    if (bc) return expr_uns(O, a, depth + 1);
                    if (vsz(O, a) != d->size || vsz(O, b) != d->size) break;
                    return expr_uns(O, a, depth + 1) || expr_uns(O, b, depth + 1);
                }
                case P_SHR: return true;
                case P_SAR: return false;
                // Java values read from arrays / fields / calls print with their declared type: signed
                case P_ALOAD: case P_FLOAD: case P_CALLOUT:
                    if (f->vm && f->vm->managed && f->vm->isa != ISA_CIL) return false;
                    break;
                case P_SHL: case P_NEG: case P_NOT:
                    if (!pir_is_int(f, d->src[0]) && vsz(O, d->src[0]) == d->size) return expr_uns(O, d->src[0], depth + 1);
                    break;
                default: break;
            }
        }
    }
    return value_uns(O, v);
}

static void ex_impl(OutState* O, u32 v, int ctx, u8 want) {
    PirFunc* f = O->f;
    if (v == NONE) { tok(O, DTK_PUNCT, "?"); return; }
    const PirVal& x = f->vals.data[v];
    if (x.kind == V_CONST) { const_tok(O, v, want, v < O->nvals && O->isf.data[v]); return; }
    if (x.kind == V_SSA && x.def != NONE && v < O->nvals && O->inl.data[v]) {
        const PirOp& d = f->ops.data[x.def];
        if (d.kind == P_CALLOUT) {
            if (want != W_ANY && !O->isf.data[v] && (want == W_UNSIGNED) != expr_uns(O, v, 0)) {
                const bool p = ctx < PR_UNARY;
                open(O, p);
                cast_tok(O, x.size, false, want == W_UNSIGNED);
                call_expr(O, f->vals.data[d.src[0]].def, PR_UNARY);
                close(O, p);
                return;
            }
            call_expr(O, f->vals.data[d.src[0]].def, ctx);
            return;
        }
        // low part of a variable declared at that width: the variable itself
        if (d.kind == P_TRUNC && d.aux2 == 0) {
            const u32 sv = var_of(O, d.src[0]);
            if (sv != NONE && O->vars.data[sv].size == d.size && !is_cpuid(O, d.src[0])) { ex(O, d.src[0], ctx, want); return; }
        }
        // sign-sensitive use of an expression with the other signedness, or narrow arithmetic (C computes it in int)
        // whose user needs the wrapped value: cast
        if ((want != W_ANY && !O->isf.data[v] && (want == W_UNSIGNED) != expr_uns(O, v, 0))) {
            const bool p = ctx < PR_UNARY;
            open(O, p);
            cast_tok(O, x.size, false, want == W_UNSIGNED);
            op_expr(O, x.def, PR_UNARY);
            close(O, p);
            return;
        }
        // 8 / 16-bit wrapping arithmetic: C computes it in int, a use that needs the narrow value gets the cast
        if (!O->isf.data[v] && x.size < 4 && promoting_op(d.kind) && !narrow_use_ok(O, v, x.size)) {
            const bool p = ctx < PR_UNARY;
            open(O, p);
            cast_tok(O, x.size, false, want == W_UNSIGNED || (want == W_ANY && value_uns(O, v)));
            op_expr(O, x.def, PR_UNARY);
            close(O, p);
            return;
        }
        op_expr(O, x.def, ctx);
        return;
    }
    const u32 var = var_of(O, v);
    if (var == NONE) {
        if (x.kind == V_SSA && x.loc != NONE) {
            char nb[32];
            const PirLoc& l = f->locs.data[x.loc];
            const u32 max_abi = arch_is_arm(f->arch) ? 64u : 48u;
            const u8 rsz = arch_is_arm(f->arch) ? (u8)(l.size > 255 ? 0 : l.size) : (u8)f->ptr;
            if (l.space == LS_REG && l.reg < max_abi) sfmt(nb, sizeof(nb), "in_%s", abi_reg_name(f->arch, (u8)l.reg, rsz));
            else sfmt(nb, sizeof(nb), "in_%u", x.loc);
            tok(O, DTK_VAR, nb);
        } else {
            tokf(O, DTK_VAR, NONE, "t%u", v);
        }
        return;
    }
    const OutVar& ov = O->vars.data[var];
    if (want != W_ANY && !ov.isf && (want == W_UNSIGNED) != (ov.uns != 0)) {
        const bool p = ctx < PR_UNARY;
        open(O, p);
        cast_tok(O, ov.size, false, want == W_UNSIGNED);
        tok(O, ov.kind == VK_PARAM ? DTK_PARAM : DTK_VAR, var_name(O, var), var);
        close(O, p);
        return;
    }
    tok(O, ov.kind == VK_PARAM ? DTK_PARAM : DTK_VAR, var_name(O, var), var);
}

static void ex(OutState* O, u32 v, int ctx, u8 want) {
    if (O->ex_depth >= EX_MAX_DEPTH) { tok(O, DTK_PUNCT, "..."); return; }
    ++O->ex_depth;
    ex_impl(O, v, ctx, want);
    --O->ex_depth;
}

// ---- casts C makes implicitly ----

// Declared signedness of a plain integer variable read as value a: 1 unsigned, 0 signed, -1 not a plain integer of
// a's width (pointer / struct / float / unknown typedef).
static int plain_int_sign(OutState* O, u32 a) {
    if (a >= O->nvals || O->isf.data[a]) return -1;
    const u32 var = plain_var(O, a);
    if (var == NONE) return -1;
    const OutVar& v = O->vars.data[var];
    if (v.isf || v.strct != NONE || v.arr || v.size != vsz(O, a) || v.size > 8 || (var < O->elem.count && O->elem.data[var])) return -1;
    if (v.tytext != NONE) {
        const int k = int_type_text(O->f, O->names.data + v.tytext);
        return k && (u32)(k < 0 ? -k : k) == v.size ? k < 0 : -1;
    }
    return v.uns != 0;
}

// v prints with an integer C type of its own width: a plain integer variable, or arithmetic whose left operand is one
// (`x + 264`, `x >> 3`: C gives the result x's type).
static bool full_width_typed(OutState* O, u32 v, u32 depth) {
    if (plain_int_sign(O, v) >= 0) return true;
    if (depth > 2 || !is_ssa(O, v) || !O->inl.data[v] || O->isf.data[v]) return false;
    const PirOp* d = pir_def(O->f, v);
    if (!d || d->nsrc != 2 || d->size != vsz(O, v)) return false;
    switch (d->kind) {
        case P_ADD: case P_SUB: case P_MUL: case P_AND: case P_OR: case P_XOR: case P_SHL: case P_SHR: case P_SAR:
            return vsz(O, d->src[0]) == d->size && full_width_typed(O, d->src[0], depth + 1);
        default: return false;
    }
}

// The inlined extension v is an operand of arithmetic / a compare whose other operand is a plain integer variable
// of the full width: the usual arithmetic conversions widen v exactly like the extension (a variable of the other
// signedness keeps its cast to the narrow type: `x + (unsigned int)n`).
static bool wide_sibling(OutState* O, u32 v) {
    PirFunc* f = O->f;
    if (!is_ssa(O, v) || !O->inl.data[v]) return false;
    const u32 u = O->user.data[v];
    if (u == NONE) return false;
    const PirOp& p = f->ops.data[u];
    switch (p.kind) {
        case P_ADD: case P_SUB: case P_MUL: case P_AND: case P_OR: case P_XOR: case P_EQ: case P_NE: case P_ULT: case P_ULE:
        case P_UGT: case P_UGE: case P_SLT: case P_SLE: case P_SGT: case P_SGE: break;
        default: return false;
    }
    if (p.nsrc != 2) return false;
    const u32 other = p.src[0] == v ? p.src[1] : p.src[1] == v ? p.src[0] : NONE;
    return other != NONE && other != v && vsz(O, other) == vsz(O, v) && full_width_typed(O, other, 0);
}

// Pointer type text of a pointer-sized variable (struct proposal, `T *` from a prototype / element typing), else nullptr.
static const char* ptr_type_text(OutState* O, u32 var) {
    const OutVar& v = O->vars.data[var];
    if (v.size != O->f->ptr || v.isf || !fold_on(O, DFO_INDEX)) return nullptr;
    if (v.strct != NONE) {
        sfmt(O->deref_buf, sizeof(O->deref_buf), "struct struct_%u *", v.strct + 1);
        return O->deref_buf;
    }
    if (v.tytext != NONE && strchr(O->names.data + v.tytext, '*')) return O->names.data + v.tytext;
    return nullptr;
}

// var = zext / sext(a) with a plain integer variable a: `v = a` (`v = (unsigned int)a` for the other signedness), the
// assignment widens it the same way. Prints the source and returns true.
static bool widening_assign(OutState* O, u32 var, u32 a, bool zext) {
    const OutVar& v = O->vars.data[var];
    if (!fold_on(O, DFO_CONST) || v.isf || v.strct != NONE || v.size > 8 || (var < O->elem.count && O->elem.data[var])) return false;
    if (v.tytext != NONE && !int_type_text(O->f, O->names.data + v.tytext)) return false;
    if (plain_int_sign(O, a) < 0) return false;
    ex(O, a, PR_ASSIGN, zext ? W_UNSIGNED : W_SIGNED);         // (unsigned int)n when n is an int
    return true;
}

// v's use takes its value as a number: a wider C type of the same value changes nothing (an assignment, an argument,
// a compare, an extension / narrowing, a shift count, another mask).
static bool exact_use(OutState* O, u32 v, u32 depth) {
    PirFunc* f = O->f;
    if (depth > 4 || !is_ssa(O, v)) return false;
    if (!O->inl.data[v]) return var_of(O, v) != NONE;
    const u32 u = O->user.data[v];
    if (u == NONE) return false;
    const PirOp& p = f->ops.data[u];
    const u32* s = pir_srcs(f, &p);
    switch (p.kind) {
        case P_CALL: case P_MCALL: case P_NEW: case P_INTRIN: case P_ZEXT: case P_SEXT: case P_TRUNC: case P_RET: case P_EQ: case P_NE: case P_ULT:
        case P_ULE: case P_UGT: case P_UGE: case P_SLT: case P_SLE: case P_SGT: case P_SGE: return true;
        case P_STORE: return s[1] == v;
        case P_SHL: case P_SHR: case P_SAR: case P_ROL: case P_ROR: return p.nsrc > 1 && s[1] == v && s[0] != v;
        case P_AND: return p.nsrc == 2 && pir_is_int(f, s[0] == v ? s[1] : s[0]) && exact_use(O, p.dst, depth + 1);
        default: return false;
    }
}

// Only the low `size` bytes of v matter to its use: v (inlined) feeds `& mask` with a mask that fits a signed value of
// that width (the result is the same number in any width) taken as a number (exact_use), a narrowing, or wrapping
// arithmetic whose own result only matters that way. A narrowing cast of v's source can then go.
static bool low_bits_use(OutState* O, u32 v, u32 size, u32 depth) {
    PirFunc* f = O->f;
    if (depth > 4 || !is_ssa(O, v) || !O->inl.data[v] || O->isf.data[v]) return false;
    const u32 u = O->user.data[v];
    if (u == NONE) return false;
    const PirOp& p = f->ops.data[u];
    if (p.size > size || pir_is_float_op(p.kind)) return false;
    const u32* s = pir_srcs(f, &p);
    switch (p.kind) {
        case P_AND: {
            const u32 other = s[0] == v ? s[1] : s[0];
            if (pir_is_int(f, other) && f->vals.data[other].c <= pir_mask(p.size) >> 1) return exact_use(O, p.dst, depth + 1);
            return low_bits_use(O, p.dst, p.size, depth + 1);
        }
        case P_ADD: case P_SUB: case P_MUL: case P_OR: case P_XOR: case P_NEG: case P_NOT:
            return low_bits_use(O, p.dst, p.size, depth + 1);
        case P_SHL: return s[0] == v && low_bits_use(O, p.dst, p.size, depth + 1);
        case P_TRUNC: return p.aux2 == 0;
        default: return false;
    }
}

static void num_tok(OutState* O, u64 c, u32 size) {
    const i64 s = pir_sext(c & pir_mask(size), size);
    if (s < 0 && s > -4096) tokf(O, DTK_NUMBER, NONE, "%lld", (long long)s);
    else if ((c & pir_mask(size)) < 4096) tokf(O, DTK_NUMBER, NONE, "%llu", (unsigned long long)(c & pir_mask(size)));
    else tokf(O, DTK_NUMBER, NONE, "0x%llX", (unsigned long long)(c & pir_mask(size)));
}

// Emit `&var->arr[idx]` when `var` is a typed struct pointer with an array member starting at `base_off` of element size `esz`.
static bool typed_array_elem_addr(OutState* O, u32 var, i64 base_off, u32 idx_expr, int ctx) {
    if (base_off < 0 || base_off >= 0x100000) return false;
    static const u32 ESZS[4] = { 8, 4, 2, 1 };
    for (u32 esz : ESZS) {
        u32 idx = NONE;
        i64 ic = 0;
        if (!scaled_index(O, idx_expr, esz, &idx, &ic) || idx == NONE) continue;
        char p0[128], p1[128];
        if (!typed_field(O, var, base_off, esz, p0, sizeof(p0))) continue;
        if (!typed_field(O, var, base_off + (i64)esz, esz, p1, sizeof(p1))) continue;
        const size_t n0 = strlen(p0), n1 = strlen(p1);
        if (n0 < 4 || n1 < 4 || strcmp(p0 + n0 - 3, "[0]") || strcmp(p1 + n1 - 3, "[1]") ||
            n0 != n1 || memcmp(p0, p1, n0 - 3))
            continue;
        p0[n0 - 3] = 0;
        const bool p = PR_UNARY > ctx;
        open(O, p);
        tok(O, DTK_PUNCT, "&");
        var_tok(O, var);
        tok(O, DTK_PUNCT, "->");
        tok(O, DTK_VAR, p0);
        tok(O, DTK_PUNCT, "[");
        index_tok(O, idx);
        tok(O, DTK_PUNCT, "]");
        close(O, p);
        return true;
    }
    return false;
}

// p + c / p - c / p + i * size for a struct, typed record, or element pointer p, in C's own pointer arithmetic:
// `&p->field_10`, `&p->arr[idx]`, `p + 2`, `p + i`. False: not one of these (the caller prints `(char *)p + n`).
static bool ptr_offset(OutState* O, const PirOp& op, int ctx) {
    PirFunc* f = O->f;
    if (!fold_on(O, DFO_INDEX) || op.nsrc != 2) return false;
    // the address of an access of another size than the field / element keeps its byte offset: *(int *)((char *)p + 20)
    if (is_ssa(O, op.dst) && O->inl.data[op.dst]) {
        const u32 u = O->user.data[op.dst];
        const PirOp* up = u != NONE ? &f->ops.data[u] : nullptr;
        if (up && ((up->kind == P_LOAD || up->kind == P_STORE) && up->src[0] == op.dst) && !up->aux) return false;
        if (up && mem_arg(*up, 0) && up->src[0] == op.dst) return false;
    }
    const u32 a = op.src[0], b = op.src[1];
    u32 var = plain_var(O, a);
    // Interior array offset `(p + field_off) + idx * esz` -> `&p->arr[idx]`
    if (var == NONE && op.kind == P_ADD && is_ssa(O, a) && O->inl.data[a]) {
        const PirOp* da = pir_def(f, a);
        if (da && (da->kind == P_ADD || da->kind == P_SUB) && da->nsrc == 2 && pir_is_int(f, da->src[1])) {
            const u32 bv = plain_var(O, da->src[0]);
            if (bv != NONE && O->vars.data[bv].tytext != NONE && !O->vars.data[bv].tyinf && O->dc->opt.field) {
                i64 bo = pir_sext(f->vals.data[da->src[1]].c, vsz(O, da->src[1]));
                if (da->kind == P_SUB) bo = -bo;
                if (typed_array_elem_addr(O, bv, bo, b, ctx)) return true;
            }
        }
        return false;
    }
    if (var == NONE) return false;
    const u32 st = O->vars.data[var].strct, e = st == NONE ? elem_of(O, var) : 0;
    const bool has_ty = st == NONE && O->vars.data[var].tytext != NONE && !O->vars.data[var].tyinf && O->dc->opt.field != nullptr;
    if (st == NONE && e <= 1 && !has_ty) return false;
    if (pir_is_int(f, b)) {
        i64 k = pir_sext(f->vals.data[b].c, vsz(O, b));
        if (op.kind == P_SUB) k = -k;
        if (st != NONE) {
            const SProp& sp_ = O->sprops.data[st];
            const SField* fl = nullptr;
            for (u32 i = 0; i < sp_.count && !fl; ++i)
                if ((i64)O->sfields.data[sp_.first + i].off == k) fl = &O->sfields.data[sp_.first + i];
            if (!fl) return false;
            const bool p = PR_UNARY > ctx;
            open(O, p);
            tok(O, DTK_PUNCT, "&");
            var_tok(O, var);
            tok(O, DTK_PUNCT, "->");
            char nb[32];
            tok(O, DTK_VAR, field_name(O, *fl, nb, sizeof(nb)));
            close(O, p);
            return true;
        }
        if (has_ty && k >= 0) {
            char path[128];
            const u32 sizes[6] = { 0, f->ptr, 4, 8, 2, 1 };
            for (u32 sz : sizes) {
                if (!typed_field(O, var, k, sz, path, sizeof(path))) continue;
                const bool p = PR_UNARY > ctx;
                open(O, p);
                tok(O, DTK_PUNCT, "&");
                var_tok(O, var);
                tok(O, DTK_PUNCT, "->");
                tok(O, DTK_VAR, path);
                close(O, p);
                return true;
            }
            return false;
        }
        if (e <= 1 || k % (i64)e) return false;
        const i64 n = k / (i64)e;
        const bool p = PR_ADD > ctx;
        open(O, p);
        var_tok(O, var);
        sp(O); tok(O, DTK_PUNCT, n < 0 ? "-" : "+"); sp(O);
        tokf(O, DTK_NUMBER, NONE, "%lld", (long long)(n < 0 ? -n : n));
        close(O, p);
        return true;
    }
    if (op.kind != P_ADD) return false;
    if (has_ty) {
        // `p + (idx * esz + field_off)` or `p + idx * esz` (array at offset 0)
        if (is_ssa(O, b) && O->inl.data[b]) {
            const PirOp* db = pir_def(f, b);
            if (db && (db->kind == P_ADD || db->kind == P_SUB) && db->nsrc == 2) {
                if (pir_is_int(f, db->src[1])) {
                    i64 bo = pir_sext(f->vals.data[db->src[1]].c, vsz(O, db->src[1]));
                    if (db->kind == P_SUB) bo = -bo;
                    if (typed_array_elem_addr(O, var, bo, db->src[0], ctx)) return true;
                } else if (db->kind == P_ADD && pir_is_int(f, db->src[0])) {
                    const i64 bo = pir_sext(f->vals.data[db->src[0]].c, vsz(O, db->src[0]));
                    if (typed_array_elem_addr(O, var, bo, db->src[1], ctx)) return true;
                }
            }
        }
        if (typed_array_elem_addr(O, var, 0, b, ctx)) return true;
        return false;
    }
    if (e <= 1) return false;
    u32 idx;
    i64 c;
    if (!scaled_index(O, b, e, &idx, &c) || idx == NONE) return false;
    const bool p = PR_ADD > ctx;
    open(O, p);
    var_tok(O, var);
    sp(O); tok(O, DTK_PUNCT, "+"); sp(O);
    // the index without a widening C does itself
    const PirOp* d = is_ssa(O, idx) && O->inl.data[idx] ? pir_def(f, idx) : nullptr;
    if (d && (d->kind == P_SEXT || d->kind == P_ZEXT) && plain_int_sign(O, d->src[0]) >= 0)
        ex(O, d->src[0], PR_ADD - 1, d->kind == P_ZEXT ? W_UNSIGNED : W_SIGNED);
    else ex(O, idx, PR_ADD - 1);
    close(O, p);
    return true;
}

// The range trick of an unsigned compare that leaves out one or two values: `x - 1 <= 0xFFFFFFFFFFFFFFFD` (MSVC's
// test for a handle that is neither 0 nor -1) prints as `x != 0 && x != -1`, the inverse compare as `x == 0 || x == -1`.
// Only for a plain variable x (it is printed twice). False: not this form.
static bool excluded_values(OutState* O, const PirOp& op, int ctx) {
    PirFunc* f = O->f;
    if (op.kind != P_ULE && op.kind != P_UGT && op.kind != P_ULT && op.kind != P_UGE) return false;
    const u32 a = op.src[0], b = op.src[1];
    if (!pir_is_int(f, b) || !is_ssa(O, a) || !O->inl.data[a]) return false;
    const PirOp* d = pir_def(f, a);
    if (!d || d->kind != P_ADD || d->nsrc != 2 || !pir_is_int(f, d->src[1]) || plain_var(O, d->src[0]) == NONE) return false;
    const u32 sz = vsz(O, a);
    if (sz > 8 || O->isf.data[a]) return false;
    const u64 m = pir_mask(sz), k = f->vals.data[b].c & m, add = f->vals.data[d->src[1]].c & m;
    // values of x + add outside the "true" range of ULE / ULT: [lo, m]
    const u64 lo = op.kind == P_ULE || op.kind == P_UGT ? k + 1 : k;
    if (!lo || lo > m || m - lo > 1) return false;
    const bool eq = op.kind == P_UGT || op.kind == P_UGE;        // true exactly on those values
    u64 val[2] = { (lo - add) & m, (m - add) & m };
    const u32 n = lo == m ? 1 : 2;
    auto mag = [&](u64 x) { const i64 s = pir_sext(x, sz); return s < 0 ? (u64)-s : (u64)s; };
    if (n == 2 && mag(val[1]) < mag(val[0])) { const u64 t = val[0]; val[0] = val[1]; val[1] = t; }   // 0 before -1
    const int p = n == 1 ? PR_EQ : eq ? PR_LOR : PR_LAND;
    const bool par = p > ctx;
    open(O, par);
    for (u32 i = 0; i < n; ++i) {
        if (i) { sp(O); tok(O, DTK_PUNCT, eq ? "||" : "&&"); sp(O); }
        ex(O, d->src[0], PR_EQ);
        sp(O); tok(O, DTK_PUNCT, eq ? "==" : "!="); sp(O);
        num_tok(O, val[i], sz);
    }
    close(O, par);
    return true;
}

// A variable that prints as float / double: typed so by use, or by its prototype (a `float a1` parameter whose bits are
// used by integer code is still a float in the text).
static bool var_float(OutState* O, u32 var) {
    const OutVar& ov = O->vars.data[var];
    if (ov.isf) return true;
    if (ov.tytext == NONE) return false;
    const char* t = O->names.data + ov.tytext;
    return !strcmp(t, "float") || !strcmp(t, "double");
}

// A value that prints as a float: a float-typed variable, or an inlined float expression.
static bool value_float(OutState* O, u32 v) {
    if (v == NONE || v >= O->nvals) return false;
    const u32 var = var_of(O, v);
    if (var != NONE) return var_float(O, var);
    return O->isf.data[v] != 0;
}

// A float-typed value used by an integer operation (a float's bits reloaded through memory, movd): the operation reads
// its bits, so it prints as __float_as_int(x) / __double_as_longlong(x) instead of the float itself. True when printed.
static bool float_bits_operand(OutState* O, const PirOp& op, u32 v, u8 want) {
    if (v == NONE || v >= O->nvals || pir_is_const(O->f, v) || !value_float(O, v)) return false;
    if (op.kind < P_ADD || op.kind > P_SGE || op.kind == P_ZEXT || op.kind == P_SEXT || op.kind == P_TRUNC || op.kind == P_INSERT ||
        op.kind == P_CONCAT)
        return false;
    if (op.dst != NONE && op.dst < O->nvals && O->isf.data[op.dst]) return false;   // a float op on SSE registers (andps)
    const u32 sz = vsz(O, v);
    if (sz != 4 && sz != 8) return false;
    if (want == W_UNSIGNED) cast_tok(O, sz, false, true);      // the bits as an unsigned (>> logical, unsigned compares)
    tok(O, DTK_FUNC, sz == 4 ? "__float_as_int" : "__double_as_longlong");
    tok(O, DTK_PUNCT, "(");
    ex(O, v, PR_ASSIGN);
    tok(O, DTK_PUNCT, ")");
    return true;
}

static void op_expr_impl(OutState* O, u32 oi, int ctx) {
    PirFunc* f = O->f;
    note_addr(O, f->ops.data[oi].addr);
    const PirOp& op = f->ops.data[oi];
    const u32* s = pir_srcs(f, &op);
    const u32 a = op.nsrc > 0 ? s[0] : NONE, b = op.nsrc > 1 ? s[1] : NONE;
    const bool isf = op.dst != NONE && op.dst < O->nvals && O->isf.data[op.dst];
    int prec;
    if (const char* o = bin_op(O, op.kind, &prec)) {
        if (excluded_values(O, op, ctx)) return;
        if ((op.kind == P_ADD || op.kind == P_SUB) && ptr_offset(O, op, ctx)) return;
        // x + -c -> x - c
        if (op.kind == P_ADD && pir_is_int(f, b) && pir_sext(f->vals.data[b].c, f->vals.data[b].size) < 0 &&
            pir_sext(f->vals.data[b].c, f->vals.data[b].size) > -0x100000) {
            const bool p = prec > ctx;
            open(O, p);
            const u32 av = var_of(O, a);
            if ((av != NONE && (O->vars.data[av].strct != NONE || elem_of(O, av) > 1)) || wide_stack_addr(O, a)) {
                tok(O, DTK_PUNCT, "(");                     // byte offset from a typed pointer
                tok(O, DTK_TYPE, byte_type_for(O->f));
                tok(O, DTK_PUNCT, " *)");
            }
            ex(O, a, prec);
            sp(O); tok(O, DTK_PUNCT, "-"); sp(O);
            tokf(O, DTK_NUMBER, NONE, "%lld", (long long)-pir_sext(f->vals.data[b].c, f->vals.data[b].size));
            close(O, p);
            return;
        }
        // Java `a instanceof T == 0` -> `!(a instanceof T)`, `a instanceof T != 0` -> `a instanceof T`
        if (fold_on(O, DFO_BOOL) && (op.kind == P_EQ || op.kind == P_NE) && pir_is_int(f, b) && !f->vals.data[b].c) {
            const PirOp* ad = is_ssa(O, a) && O->inl.data[a] ? pir_def(f, a) : nullptr;
            if (ad && ad->kind == P_INSTOF && ad->aux == 1) {
                if (op.kind == P_NE) { ex(O, a, ctx); return; }
                const bool p = PR_UNARY > ctx;
                open(O, p);
                tok(O, DTK_PUNCT, "!");
                tok(O, DTK_PUNCT, "(");
                ex(O, a, PR_ASSIGN);
                tok(O, DTK_PUNCT, ")");
                close(O, p);
                return;
            }
        }
        // b != 0 of something that is already a truth value (a comparison, && / ||, !): itself
        if (fold_on(O, DFO_BOOL) && op.kind == P_NE && pir_is_int(f, b) && !f->vals.data[b].c) {
            CTree* T = &O->T;
            const u32 m = ct_mark(T);
            ex(O, a, PR_ASSIGN);
            const u32 r = ct_run(T, m);
            const int ap = ct_run_prec(T, r);
            const bool truth = r != NONE && (ap == PR_REL || ap == PR_EQ || ap == PR_LAND || ap == PR_LOR ||
                                             (ap == PR_UNARY && !strcmp(T->pool->data + T->toks.data[m].text, "!")));
            T->toks.count = m;
            if (truth) { ex(O, a, ctx); return; }
        }
        const bool p = prec > ctx;
        open(O, p);
        // byte offsets from a struct / element pointer or from the address of a wider stack variable (`&var_120` is an
        // int *): (char *)ptr + n
        if ((op.kind == P_ADD || op.kind == P_SUB) &&
            ((var_of(O, a) != NONE && (O->vars.data[var_of(O, a)].strct != NONE || elem_of(O, var_of(O, a)) > 1)) ||
             wide_stack_addr(O, a))) {
            tok(O, DTK_PUNCT, "(");
            tok(O, DTK_TYPE, byte_type_for(O->f));
            tok(O, DTK_PUNCT, " *)");
        }
        const bool lhs_reason = (op.kind == P_EQ || op.kind == P_NE) && pir_is_int(f, a) && is_dll_reason(O, b);
        if (!(lhs_reason && dll_reason_lit(O, a)) && !float_bits_operand(O, op, a, want_of(O, op.kind, true))) {
            const char* b_ety = (f->prog->il2 && pir_is_compare(op.kind) && pir_is_int(f, a)) ? value_type_text(O, b, 0) : "";
            if (!(b_ety[0] && il2_enum_lit(O, b_ety, a))) ex(O, a, prec, want_of(O, op.kind, true));
        }
        sp(O);
        tok(O, DTK_PUNCT, o);
        sp(O);
        // a character, IL2CPP enum, or DllMain reason compared with a constant: 'c' / Enum_Member / DLL_*
        if (pir_is_compare(op.kind) && pir_is_int(f, b)) {
            if (f->prog->il2) {
                const char* a_ety = value_type_text(O, a, 0);
                if (a_ety[0] && il2_enum_lit(O, a_ety, b)) { close(O, p); return; }
            }
            if (charish(O, a) && char_lit(O, b)) { close(O, p); return; }
            if ((op.kind == P_EQ || op.kind == P_NE) && is_dll_reason(O, a) && dll_reason_lit(O, b)) { close(O, p); return; }
        }
        if (!float_bits_operand(O, op, b, want_right(O, op, a, b))) ex(O, b, prec - 1, want_right(O, op, a, b));
        close(O, p);
        return;
    }
    switch (op.kind) {
        case P_COPY: ex(O, a, ctx); return;
        case P_LOAD: deref(O, a, op.size, op.aux, isf, op.dst < O->nvals && O->sign.data[op.dst] < 0); return;
        case P_NEG: case P_NOT: case P_LNOT: case P_FNEG: {
            const bool p = PR_UNARY > ctx;
            open(O, p);
            tok(O, DTK_PUNCT, op.kind == P_NOT ? "~" : op.kind == P_LNOT ? "!" : "-");
            ex(O, a, PR_UNARY);
            close(O, p);
            return;
        }
        case P_ZEXT: case P_SEXT: {
            // a float scalar in a vector register: just the scalar
            if (op.kind == P_ZEXT && a < O->nvals && (isf || O->isf.data[a]) && vsz(O, a) <= 8) { ex(O, a, ctx); return; }
            if (!isf && (op.kind == P_ZEXT && (f->vals.data[a].size == 1) && pir_def(f, a) &&
                         (pir_is_compare(pir_def(f, a)->kind) || pir_def(f, a)->kind == P_COND))) {
                ex(O, a, ctx);
                return;
            }
            // the other operand is as wide: C widens a the same way
            if (!isf && fold_on(O, DFO_CONST) && plain_int_sign(O, a) >= 0 && wide_sibling(O, op.dst)) {
                ex(O, a, ctx, op.kind == P_ZEXT ? W_UNSIGNED : W_SIGNED);
                return;
            }
            const bool p = PR_UNARY > ctx;
            open(O, p);
            cast_tok(O, op.size, false, op.kind == P_ZEXT);
            ex(O, a, PR_UNARY, op.kind == P_ZEXT ? W_UNSIGNED : W_SIGNED);
            close(O, p);
            return;
        }
        case P_TRUNC: {
            const u32 var = var_of(O, a);
            if (var != NONE && is_cpuid(O, a) && op.size <= 4 && op.aux2 % 4 + op.size <= 4) {
                // bytes of one element: (T)v[k], (T)(v[k] >> n); an unsigned use inlined reads (unsigned int)v[k]
                const u32 sh = op.aux2 % 4 * 8;
                const bool uns = op.dst < O->nvals && O->sign.data[op.dst] < 0;
                const bool cast = op.size < 4 || (uns && var_of(O, op.dst) == NONE);
                const bool p = (cast ? PR_UNARY : PR_PRIMARY) > ctx;
                open(O, p);
                if (cast) cast_tok(O, op.size, false, uns);
                if (sh) tok(O, DTK_PUNCT, "(");
                var_tok(O, var);
                tokf(O, DTK_PUNCT, NONE, "[%u]", op.aux2 / 4);
                if (sh) { sp(O); tok(O, DTK_PUNCT, ">>"); sp(O); tokf(O, DTK_NUMBER, NONE, "%u", sh); tok(O, DTK_PUNCT, ")"); }
                close(O, p);
                return;
            }
            if (var != NONE && op.aux2 == 0 && O->vars.data[var].size == op.size) { ex(O, a, ctx); return; }
            // (char)x & 63: only the low bytes matter, the mask keeps the value the same in x's width
            if (op.aux2 == 0 && !isf && fold_on(O, DFO_CONST) && plain_int_sign(O, a) >= 0 && low_bits_use(O, op.dst, op.size, 0)) {
                ex(O, a, ctx);
                return;
            }
            const bool p = PR_UNARY > ctx;
            open(O, p);
            cast_tok(O, op.size, isf, op.dst < O->nvals && O->sign.data[op.dst] < 0);
            if (op.aux2) {
                tok(O, DTK_PUNCT, "(");
                ex(O, a, PR_SHIFT, W_UNSIGNED);
                sp(O); tok(O, DTK_PUNCT, ">>"); sp(O);
                tokf(O, DTK_NUMBER, NONE, "%u", op.aux2 * 8);
                tok(O, DTK_PUNCT, ")");
            } else {
                ex(O, a, PR_UNARY);
            }
            close(O, p);
            return;
        }
        case P_INSERT:
            tok(O, DTK_FUNC, "__insert");
            tok(O, DTK_PUNCT, "(");
            ex(O, a, PR_ASSIGN); tok(O, DTK_PUNCT, ","); sp(O);
            ex(O, b, PR_ASSIGN); tok(O, DTK_PUNCT, ","); sp(O);
            tokf(O, DTK_NUMBER, NONE, "%u", op.aux2);
            tok(O, DTK_PUNCT, ")");
            return;
        case P_CONCAT: {
            const bool p = PR_BOR > ctx;
            open(O, p);
            tok(O, DTK_PUNCT, "(");
            cast_tok(O, op.size, false, true);
            ex(O, a, PR_UNARY);
            sp(O); tok(O, DTK_PUNCT, "<<"); sp(O);
            tokf(O, DTK_NUMBER, NONE, "%u", f->vals.data[b].size * 8);
            tok(O, DTK_PUNCT, ")");
            sp(O); tok(O, DTK_PUNCT, "|"); sp(O);
            ex(O, b, PR_BOR - 1, W_UNSIGNED);
            close(O, p);
            return;
        }
        case P_SELECT: {
            const bool p = PR_COND > ctx;
            open(O, p);
            ex(O, a, PR_COND - 1);
            sp(O); tok(O, DTK_PUNCT, "?"); sp(O);
            ex(O, b, PR_COND - 1);
            sp(O); tok(O, DTK_PUNCT, ":"); sp(O);
            ex(O, s[2], PR_COND);
            close(O, p);
            return;
        }
        case P_ROL: case P_ROR: case P_FABS: case P_FSQRT: case P_FMIN: case P_FMAX: case P_FUNORD: case P_F2IR: {
            const char* n = op.kind == P_ROL ? (op.size == 8 ? "_rotl64" : op.size == 2 ? "_rotl16" : op.size == 1 ? "_rotl8" : "_rotl")
                          : op.kind == P_ROR ? (op.size == 8 ? "_rotr64" : op.size == 2 ? "_rotr16" : op.size == 1 ? "_rotr8" : "_rotr")
                          : op.kind == P_FABS ? (op.size == 4 ? "fabsf" : "fabs")
                          : op.kind == P_FSQRT ? (op.size == 4 ? "sqrtf" : "sqrt")
                          : op.kind == P_FMIN ? "fmin" : op.kind == P_FMAX ? "fmax" : op.kind == P_FUNORD ? "isunordered" : "lrint";
            tok(O, DTK_FUNC, n);
            tok(O, DTK_PUNCT, "(");
            for (u32 i = 0; i < op.nsrc; ++i) {
                if (i) { tok(O, DTK_PUNCT, ","); sp(O); }
                ex(O, s[i], PR_ASSIGN);
            }
            tok(O, DTK_PUNCT, ")");
            return;
        }
        case P_I2F: case P_F2I: case P_F2F: {
            const bool p = PR_UNARY > ctx;
            open(O, p);
            const bool uns = (op.aux & PIR_CVT_UNSIGNED) != 0;
            cast_tok(O, op.size, op.kind != P_F2I, op.kind == P_F2I && uns);
            ex(O, a, PR_UNARY, op.kind == P_I2F ? (uns ? W_UNSIGNED : W_SIGNED) : W_ANY);
            close(O, p);
            return;
        }
        case P_COND:
            tokf(O, DTK_FUNC, NONE, "__flag_%s", pir_cond_name(op.aux));
            tok(O, DTK_PUNCT, "(");
            ex(O, a, PR_ASSIGN);
            tok(O, DTK_PUNCT, ")");
            return;
        case P_FLAGS: {
            tokf(O, DTK_FUNC, NONE, "__flags_%s", pir_flag_name(op.aux));
            tok(O, DTK_PUNCT, "(");
            bool first = true;
            for (u32 i = 0; i < op.nsrc; ++i) {
                if (s[i] == NONE) continue;
                if (!first) { tok(O, DTK_PUNCT, ","); sp(O); }
                first = false;
                ex(O, s[i], PR_ASSIGN);
            }
            tok(O, DTK_PUNCT, ")");
            return;
        }
        case P_INTRIN: {
            const char* name = op.aux2 < f->names.count ? f->names.data[op.aux2] : "__intrin";
            if (f->vm && !strcmp(name, "__exception")) { tok(O, DTK_VAR, "ex"); return; }   // the caught exception (vl_cil.cpp)
            if (f->vm && !strcmp(name, "__stobj") && op.nsrc >= 2 && s[0] != NONE && s[1] != NONE) {
                const u32 exact = pir_is_stack_const(f, s[0]) ? find_esc_exact(O, (i64)f->vals.data[s[0]].c) : NONE;
                if (exact != NONE && !O->vars.data[exact].arr) {
                    tok(O, DTK_VAR, var_name(O, exact), exact);
                } else {
                    tok(O, DTK_PUNCT, "*");
                    ex(O, s[0], PR_UNARY);
                }
                sp(O); tok(O, DTK_PUNCT, "="); sp(O);
                ex(O, s[1], PR_ASSIGN);
                return;
            }
            if (f->vm && !strcmp(name, "__initobj") && op.nsrc >= 1 && s[0] != NONE) {
                const u32 exact = pir_is_stack_const(f, s[0]) ? find_esc_exact(O, (i64)f->vals.data[s[0]].c) : NONE;
                if (exact != NONE && !O->vars.data[exact].arr) {
                    tok(O, DTK_VAR, var_name(O, exact), exact);
                } else {
                    tok(O, DTK_PUNCT, "*");
                    ex(O, s[0], PR_UNARY);
                }
                sp(O); tok(O, DTK_PUNCT, "="); sp(O);
                tok(O, DTK_KEYWORD, "default");
                tok(O, DTK_PUNCT, "(");
                char tb[160];
                if (f->vm->insn_name && op.addr != RVA_NONE && f->vm->insn_name(f, op.addr, VIN_TYPE, tb, sizeof(tb)))
                    tok(O, DTK_TYPE, tb);
                else tok(O, DTK_TYPE, "T");
                tok(O, DTK_PUNCT, ")");
                return;
            }
            tok(O, DTK_FUNC, name);
            tok(O, DTK_PUNCT, "(");
            // bytecode type operands (const-class, an object allocated apart from its constructor call): the type
            char tn[160];
            if (f->vm && f->vm->insn_name && (!strcmp(name, "__class") || !strcmp(name, "__alloc")) && op.nsrc >= 1 &&
                pir_is_int(f, s[0]) && f->vm->insn_name(f, op.addr, VIN_TYPE, tn, sizeof(tn))) {
                tok(O, DTK_TYPE, tn);
                tok(O, DTK_PUNCT, ")");
                return;
            }
            // fma(x, 0.5, c) rather than fma(0.5, x, c): the product does not depend on the order
            const bool swap = op.nsrc == 3 && (!strcmp(name, "fma") || !strcmp(name, "fmaf")) && pir_is_const(f, s[0]) && !pir_is_const(f, s[1]);
            bool first = true;
            for (u32 i = 0; i < op.nsrc; ++i) {
                const u32 x = swap && i < 2 ? s[1 - i] : s[i];
                if (x == NONE || is_mem(O, x)) continue;
                if (!first) { tok(O, DTK_PUNCT, ","); sp(O); }
                first = false;
                if (mem_arg(op, i)) addr_arg(O, x, op.aux);
                else if (f->vm && f->vm->managed && !strcmp(name, "__concat") && (vsz(O, x) == 1 || vsz(O, x) == 2) &&
                         x < O->nvals && !O->isf.data[x])
                    typed_vm_arg(O, x, vsz(O, x) == 2 ? 'C' : 'Z');     // char / boolean pieces (vl_jvm.cpp narrows them)
                else if (!vec_arg(O, x)) ex(O, x, PR_ASSIGN);
            }
            // a pattern switch's case labels after its operands: types, string literals, integers
            char lb[512];
            if (f->vm && f->vm->insn_name && (!strcmp(name, "__type_switch") || !strcmp(name, "__enum_switch")) &&
                f->vm->insn_name(f, op.addr, VIN_LABELS, lb, sizeof(lb))) {
                for (char* save = nullptr, *l = strtok_s(lb, ";", &save); l; l = strtok_s(nullptr, ";", &save)) {
                    if (!first) { tok(O, DTK_PUNCT, ","); sp(O); }
                    first = false;
                    if (l[0] == '#') tok(O, DTK_NUMBER, l + 1);
                    else if (l[0] == '@') {
                        const Rva at = (Rva)strtoul(l + 1, nullptr, 10);
                        const u32 si = an_string_at(f->an, at);
                        char sb[300];
                        if (si != NONE) an_string_text(f->an, si, sb, sizeof(sb));
                        else snprintf(sb, sizeof(sb), "?");
                        tokf(O, DTK_STRING, at, "\"%s\"", sb);
                    } else tok(O, DTK_TYPE, l);
                }
            }
            tok(O, DTK_PUNCT, ")");
            return;
        }
        case P_CALL: case P_MCALL: case P_NEW: call_expr(O, oi, ctx); return;
        case P_FLOAD: case P_ALOAD: case P_ALEN: case P_CAST: case P_INSTOF: case P_BOX: case P_UNBOX:
            vm_obj_expr(O, oi, ctx);
            return;
        case P_CALLOUT: tokf(O, DTK_FUNC, NONE, "__callout%u()", op.aux); return;
        case P_UNDEF: tok(O, DTK_VAR, "__undefined"); return;
        default:
            tokf(O, DTK_FUNC, NONE, "__%s", pir_kind_name(op.kind));
            tok(O, DTK_PUNCT, "(");
            for (u32 i = 0; i < op.nsrc; ++i) {
                if (i) { tok(O, DTK_PUNCT, ","); sp(O); }
                ex(O, s[i], PR_ASSIGN);
            }
            tok(O, DTK_PUNCT, ")");
            return;
    }
}

static void op_expr(OutState* O, u32 oi, int ctx) {
    if (O->ex_depth >= EX_MAX_DEPTH) { tok(O, DTK_PUNCT, "..."); return; }
    ++O->ex_depth;
    op_expr_impl(O, oi, ctx);
    --O->ex_depth;
}

// `v` is an inlined expression holding a call: printing only another part of its user would drop the call.
static bool has_call(OutState* O, u32 v) {
    TreeInfo t;
    tree_walk(O, v, &t, 0);
    return t.side;
}

// Right-hand side for an assignment to variable `var` (narrowed webs drop the extension / truncate).
// Managed code: a reference type text (a class, an array), not a primitive.
static bool ref_type_text(const OutState* O, u32 tytext) {
    if (!O->f->vm || !O->f->vm->managed || tytext == NONE) return false;
    const char* t = O->names.data + tytext;
    if (!t[0] || int_type_text(O->f, t)) return false;
    static const char* const PRIM[] = { "float", "double", "bool", "boolean", "char", "wchar_t", "byte", "sbyte",
                                        "short", "ushort", "int", "uint", "long", "ulong", "__int64", "nint", "nuint", "void" };
    for (const char* p : PRIM) if (!strcmp(t, p)) return false;
    return true;
}

static void rhs(OutState* O, u32 var, u32 v) {
    PirFunc* f = O->f;
    const OutVar& ov = O->vars.data[var];
    // Dalvik's const/4 v, 0 into a reference variable: null
    if (pir_is_int(f, v) && !f->vals.data[v].c && ref_type_text(O, ov.tytext)) { tok(O, DTK_KEYWORD, "null"); return; }
    if (f->prog->il2 && ov.tytext != NONE && il2_enum_lit(O, O->names.data + ov.tytext, v)) return;
    // a float's bits into an integer variable (a stack slot written as float, read as int): C would convert the value
    if (!var_float(O, var) && (ov.size == 4 || ov.size == 8) && vsz(O, v) == ov.size && value_float(O, v) && !pir_is_const(f, v)) {
        tok(O, DTK_FUNC, ov.size == 4 ? "__float_as_int" : "__double_as_longlong");
        tok(O, DTK_PUNCT, "(");
        ex(O, v, PR_ASSIGN);
        tok(O, DTK_PUNCT, ")");
        return;
    }
    if (vsz(O, v) == ov.size && is_ssa(O, v) && O->inl.data[v]) {
        const PirOp* d = pir_def(f, v);
        if (d && (d->kind == P_ZEXT || d->kind == P_SEXT) && widening_assign(O, var, d->src[0], d->kind == P_ZEXT)) return;
        if (d && d->kind == P_LOAD && !d->aux) {
            O->deref_ty = ptr_type_text(O, var);    // a pointer variable loaded from memory: `*(T **)p`
            ex(O, v, PR_ASSIGN);
            O->deref_ty = nullptr;
            return;
        }
    }
    if (vsz(O, v) == ov.size || ov.isf) { ex(O, v, PR_ASSIGN); return; }
    if (vsz(O, v) > ov.size) {
        const PirOp* d = O->inl.data[v] || var_of(O, v) == NONE ? pir_def(f, v) : nullptr;
        if (d && (d->kind == P_ZEXT || d->kind == P_SEXT) && vsz(O, d->src[0]) == ov.size) { ex(O, d->src[0], PR_ASSIGN); return; }
        if (d && (d->kind == P_ZEXT || d->kind == P_SEXT) && vsz(O, d->src[0]) < ov.size) {
            if (widening_assign(O, var, d->src[0], d->kind == P_ZEXT)) return;
            cast_tok(O, ov.size, false, d->kind == P_ZEXT);         // one widening cast, not widen + narrow
            ex(O, d->src[0], PR_UNARY, d->kind == P_ZEXT ? W_UNSIGNED : W_SIGNED);
            return;
        }
        if (d && d->kind == P_INSERT && d->aux2 == 0 && vsz(O, d->src[1]) == ov.size && !has_call(O, d->src[0])) {
            ex(O, d->src[1], PR_ASSIGN);
            return;
        }
        if (pir_is_int(f, v)) { const_tok(O, v, ov.uns ? W_UNSIGNED : W_ANY, false, ov.size); return; }
        cast_tok(O, ov.size, false, ov.uns);
        // narrowing an extension of something wider than the variable: narrow the source
        if (d && (d->kind == P_ZEXT || d->kind == P_SEXT) && !O->isf.data[d->src[0]] && fold_on(O, DFO_CONST)) ex(O, d->src[0], PR_UNARY);
        else ex(O, v, PR_UNARY);
        return;
    }
    ex(O, v, PR_ASSIGN);
}

static void var_tok(OutState* O, u32 var) {
    tok(O, O->vars.data[var].kind == VK_PARAM ? DTK_PARAM : DTK_VAR, var_name(O, var), var);
}

// lhs (the variable) and " = " of an assignment node.
static void set_lhs(OutState* O, u32 n, u32 var) {
    run_of(O, n, 0, [&] { var_tok(O, var); });
    run_of(O, n, 1, [&] { sp(O); tok(O, DTK_PUNCT, "="); sp(O); });
    O->T.nodes.data[n].var = var;
    O->T.nodes.data[n].flags |= CSF_SET;
}

// The variable a value is read from as is (a materialized value, or the TRUNC alias of one), else NONE.
static u32 plain_var(OutState* O, u32 v) {
    if (!is_ssa(O, v)) return NONE;
    if (O->inl.data[v]) {
        const PirOp* d = pir_def(O->f, v);
        if (d && d->kind == P_TRUNC && d->aux2 == 0) {
            const u32 sv = var_of(O, d->src[0]);
            if (sv != NONE && O->vars.data[sv].size == d->size) return sv;
        }
        return NONE;
    }
    return var_of(O, v);
}

static bool pointer_var(const OutState* O, u32 var) {
    const OutVar& v = O->vars.data[var];
    return v.strct != NONE || (v.tytext != NONE && strchr(O->names.data + v.tytext, '*')) ||
           (var < O->elem.count && O->elem.data[var]);
}

// `var op= x` / `var++` for an assignment var = var OP x (x OP var for commutative operators). False: not this form.
static bool compound(OutState* O, u32 n, u32 var, const PirOp& d) {
    PirFunc* f = O->f;
    if (!fold_on(O, DFO_COMPOUND) || d.nsrc < 2) return false;
    int prec;
    const char* o = bin_op(O, d.kind, &prec);
    if (!o || prec >= PR_REL) return false;
    const OutVar& ov = O->vars.data[var];
    const u32* s = pir_srcs(f, &d);
    if (pointer_var(O, var)) {
        // an element pointer stepped by whole elements: p++, p += n (C scales by the element size)
        const u32 e = ov.strct == NONE ? elem_of(O, var) : struct_csize(O, ov.strct);
        if (!e || (d.kind != P_ADD && d.kind != P_SUB) || d.size != ov.size || plain_var(O, s[0]) != var || !pir_is_int(f, s[1]))
            return false;
        i64 k = pir_sext(f->vals.data[s[1]].c, f->vals.data[s[1]].size);
        if (d.kind == P_SUB) k = -k;
        if (k % (i64)e || k / (i64)e <= -0x100000 || k / (i64)e >= 0x100000) return false;
        k /= (i64)e;
        run_of(O, n, 0, [&] { var_tok(O, var); });
        O->T.nodes.data[n].var = var;
        O->T.nodes.data[n].flags |= CSF_STEP;
        if (k == 1 || k == -1) { run_of(O, n, 1, [&] { tok(O, DTK_PUNCT, k == 1 ? "++" : "--"); }); return true; }
        run_of(O, n, 1, [&] { sp(O); tok(O, DTK_PUNCT, k < 0 ? "-=" : "+="); sp(O); });
        run_of(O, n, 2, [&] { tokf(O, DTK_NUMBER, NONE, "%lld", (long long)(k < 0 ? -k : k)); });
        return true;
    }
    if (d.size != ov.size || (pir_is_float_op(d.kind) != 0) != (ov.isf != 0)) return false;
    const bool comm = d.kind == P_ADD || d.kind == P_MUL || d.kind == P_AND || d.kind == P_OR || d.kind == P_XOR ||
                      d.kind == P_FADD || d.kind == P_FMUL;
    u32 other;
    if (plain_var(O, s[0]) == var) other = s[1];
    else if (comm && plain_var(O, s[1]) == var) other = s[0];
    else return false;
    if (other == NONE) return false;
    const u8 wl = want_of(O, d.kind, true);
    if (wl != W_ANY && (wl == W_UNSIGNED) != (ov.uns != 0)) return false;
    CNode* c = &O->T.nodes.data[n];
    run_of(O, n, 0, [&] { var_tok(O, var); });
    c = &O->T.nodes.data[n];
    c->var = var;
    if ((d.kind == P_ADD || d.kind == P_SUB) && other == s[1] && pir_is_int(f, other)) {
        i64 k = pir_sext(f->vals.data[other].c, f->vals.data[other].size);
        if (d.kind == P_SUB) k = -k;
        if (k > -0x100000 && k < 0x100000) {
            O->T.nodes.data[n].flags |= CSF_STEP;
            if (k == 1 || k == -1) {
                run_of(O, n, 1, [&] { tok(O, DTK_PUNCT, k == 1 ? "++" : "--"); });
                return true;
            }
            run_of(O, n, 1, [&] { sp(O); tok(O, DTK_PUNCT, k < 0 ? "-=" : "+="); sp(O); });
            run_of(O, n, 2, [&] { tokf(O, DTK_NUMBER, NONE, "%lld", (long long)(k < 0 ? -k : k)); });
            return true;
        }
    }
    char buf[8];
    sfmt(buf, sizeof(buf), "%s=", o);
    run_of(O, n, 1, [&] { sp(O); tok(O, DTK_PUNCT, buf); sp(O); });
    run_of(O, n, 2, [&] { ex(O, other, PR_ASSIGN, other == s[1] ? want_right(O, d, s[0], other) : want_of(O, d.kind, false)); });
    return true;
}

// compound() for an assignment of value v (an inlined expression, possibly widened from the variable's width).
static bool compound_value(OutState* O, u32 n, u32 var, u32 v) {
    if (!is_ssa(O, v) || !O->inl.data[v]) return false;
    const PirOp* d = pir_def(O->f, v);
    if (d && (d->kind == P_ZEXT || d->kind == P_SEXT) && vsz(O, d->src[0]) == O->vars.data[var].size && is_ssa(O, d->src[0]) &&
        O->inl.data[d->src[0]])
        d = pir_def(O->f, d->src[0]);
    return d && d->size == O->vars.data[var].size && compound(O, n, var, *d);
}

// *p = *p OP x (the load inlined into this store, same address and size): `*p op= x` / `*p++`. e1 / e2 of node n.
static bool store_compound(OutState* O, u32 n, const PirOp& st) {
    PirFunc* f = O->f;
    const u32* s = pir_srcs(f, &st);
    if (!fold_on(O, DFO_COMPOUND) || st.aux || !is_ssa(O, s[1]) || !O->inl.data[s[1]]) return false;
    const PirOp* d = pir_def(f, s[1]);
    int prec;
    const char* o = d ? bin_op(O, d->kind, &prec) : nullptr;
    if (!o || prec >= PR_REL || d->nsrc < 2 || pir_is_float_op(d->kind) || d->size != st.size) return false;
    const u32* ds = pir_srcs(f, d);
    auto same_load = [&](u32 v) {
        if (!is_ssa(O, v) || !O->inl.data[v]) return false;
        const PirOp* l = pir_def(f, v);
        if (!l || l->kind != P_LOAD || l->aux || l->size != st.size) return false;
        return l->src[0] == s[0] || (pir_is_const(f, l->src[0]) && pir_is_const(f, s[0]) && f->vals.data[l->src[0]].c == f->vals.data[s[0]].c &&
                                     f->vals.data[l->src[0]].vf == f->vals.data[s[0]].vf);
    };
    const bool comm = d->kind == P_ADD || d->kind == P_MUL || d->kind == P_AND || d->kind == P_OR || d->kind == P_XOR;
    u32 other;
    if (same_load(ds[0])) other = ds[1];
    else if (comm && same_load(ds[1])) other = ds[0];
    else return false;
    const u8 wl = want_of(O, d->kind, true);
    if (wl != W_ANY && (wl == W_UNSIGNED) != (O->sign.data[s[1]] < 0)) return false;
    // ++ / -- unless the lvalue is a dereference (`*p++` would increment p)
    const u32 lhs = O->T.nodes.data[n].e[0];
    const bool star = lhs != NONE && !strcmp(O->T.pool->data + O->T.toks.data[O->T.runs.data[lhs].t0].text, "*");
    if ((d->kind == P_ADD || d->kind == P_SUB) && other == ds[1] && pir_is_int(f, other) && !star) {
        i64 k = pir_sext(f->vals.data[other].c, f->vals.data[other].size);
        if (d->kind == P_SUB) k = -k;
        if (k == 1 || k == -1) {
            run_of(O, n, 1, [&] { tok(O, DTK_PUNCT, k == 1 ? "++" : "--"); });
            return true;
        }
    }
    char buf[8];
    sfmt(buf, sizeof(buf), "%s=", o);
    run_of(O, n, 1, [&] { sp(O); tok(O, DTK_PUNCT, buf); sp(O); });
    run_of(O, n, 2, [&] { ex(O, other, PR_ASSIGN, want_of(O, d->kind, false)); });
    return true;
}

static u32 assign(OutState* O, u32 var, u32 v) {
    const u32 n = nbegin(O, CS_STMT);
    if (!compound_value(O, n, var, v)) {
        set_lhs(O, n, var);
        run_of(O, n, 2, [&] { rhs(O, var, v); });
    }
    nend(O, n);
    return n;
}

// ---- statements ----

static void label_tok(OutState* O, u32 b) {
    const PirBlock& B = O->f->blocks.data[b];
    if (B.start != RVA_NONE) tokf(O, DTK_LABEL, B.start, "loc_%llX", (unsigned long long)(O->f->prog->img.base + B.start));
    else tokf(O, DTK_LABEL, NONE, "stub_%u", b);
}

static void addr_prefix(OutState* O, u32 oi, u32 n);
static void cond_tok(OutState* O, u32 term, bool negate);

// goto / break / continue node to block b; `term` (or NONE) is the jump op whose address the line gets.
static u32 gotoblk(OutState* O, u32 b, u32 term = NONE) {
    // inside structured loops / switches: the exit is `break`, the loop head `continue`
    const u8 kind = !O->il && b == O->brk ? CS_BREAK : !O->il && b == O->cont ? CS_CONTINUE : CS_GOTO;
    const u32 n = nbegin(O, kind);
    if (term != NONE) addr_prefix(O, term, n);
    if (kind == CS_GOTO) {
        O->T.nodes.data[n].target = b;
        run_of(O, n, 0, [&] { label_tok(O, b); });
    }
    nend(O, n);
    return n;
}

static void edge_copies(OutState* O, u32 p, u32 s, const u32* skip_dst = nullptr, const u32* skip_src = nullptr, u32 nskip = 0) {
    u32 idx[64];
    u32 n = 0;
    for (u32 i = O->copy_first.data[p]; i != NONE && n < 64; i = O->copies.data[i].next) {
        if (O->copies.data[i].succ != s) continue;
        bool skipped = false;
        for (u32 k = 0; k < nskip && !skipped; ++k)
            skipped = O->copies.data[i].dst_root == skip_dst[k] && O->copies.data[i].src == skip_src[k];
        if (!skipped) idx[n++] = i;
    }
    if (!n) return;
    // parallel copy: if a source reads a destination of another copy, go through temporaries
    bool clash = false;
    for (u32 i = 0; i < n && !clash; ++i) {
        TreeInfo t;
        tree_walk(O, O->copies.data[idx[i]].src, &t, 0);
        for (u32 j = 0; j < n && !clash; ++j) {
            if (i == j) continue;
            const u32 dr = O->copies.data[idx[j]].dst_root;
            for (u32 k = 0; k < t.nvars; ++k) clash |= t.vars[k] == dr;
        }
    }
    u32 tmpv[64];
    for (u32 i = 0; i < n; ++i) {
        const EdgeCopy& c = O->copies.data[idx[i]];
        const u32 dv = O->rootvar.data[c.dst_root];
        if (dv == NONE) continue;
        if (clash) {
            char nb[16];
            sfmt(nb, sizeof(nb), "t%u", ++O->ntemp);
            tmpv[i] = new_var(O, nb, O->vars.data[dv].size, VK_TEMP);
            O->vars.data[tmpv[i]].isf = O->vars.data[dv].isf;
            assign(O, tmpv[i], c.src);
        } else {
            assign(O, dv, c.src);
        }
    }
    if (clash)
        for (u32 i = 0; i < n; ++i) {
            const u32 dv = O->rootvar.data[O->copies.data[idx[i]].dst_root];
            if (dv == NONE) continue;
            const u32 nd = nbegin(O, CS_STMT);
            set_lhs(O, nd, dv);
            run_of(O, nd, 2, [&] { var_tok(O, tmpv[i]); });
            nend(O, nd);
        }
}

static bool has_copies(OutState* O, u32 p, u32 s) {
    for (u32 i = O->copy_first.data[p]; i != NONE; i = O->copies.data[i].next)
        if (O->copies.data[i].succ == s) return true;
    return false;
}

static void addr_prefix(OutState* O, u32 oi, u32 n) {
    note_addr(O, O->f->ops.data[oi].addr);           // the line map (C) / the address column (IL)
    if (O->il && n != NONE) O->T.nodes.data[n].il_addr = O->f->ops.data[oi].addr;
}

static void noret_tail(OutState* O, u32 n) {
    const u32 m = ct_mark(&O->T);
    tok(O, DTK_COMMENT, "// does not return");
    O->T.nodes.data[n].tail = ct_run(&O->T, m);
    O->T.nodes.data[n].flags |= CSF_NORET;
}

// What statement() prints for op oi: 0 nothing, 1 a statement.
static bool stmt_visible(OutState* O, u32 oi) {
    PirFunc* f = O->f;
    const PirOp& op = f->ops.data[oi];
    switch (op.kind) {
        case P_PHI: case P_UNDEF: case P_FLAGS: case P_NOP: case P_CALLOUT:
            if (op.kind == P_CALLOUT && f->vals.data[op.dst].uses && O->callout.data[f->vals.data[op.src[0]].def] != oi) break;
            if (op.kind == P_FLAGS && f->vals.data[op.dst].uses && !O->inl.data[op.dst]) break;
            return false;
        default: break;
    }
    if (pir_is_terminator(op.kind)) return false;
    if (op.kind == P_STORE || op.kind == P_FSTORE || op.kind == P_ASTORE || op.kind == P_THROW || op.kind == P_MONITOR) return true;
    if (pir_is_call(op.kind)) {
        const u32 co = O->callout.data[oi];
        return co == NONE || !O->inl.data[f->ops.data[co].dst];          // else printed at its use
    }
    if (op.kind == P_INTRIN && (op.flags & OPF_SIDE) && (op.dst == NONE || is_mem(O, op.dst) || !f->vals.data[op.dst].uses)) return true;
    if (pir_has_side_effects(&op) && op.dst != NONE && !f->vals.data[op.dst].uses) return true;    // bytecode: an unused a / b still throws
    if (op.dst == NONE || !is_ssa(O, op.dst) || O->inl.data[op.dst] || is_mem(O, op.dst)) return false;
    if (!f->vals.data[op.dst].uses) {
        if (O->webn.data[find(O, op.dst)] <= 1) return false;
        // a dead store: the value is never read (SSA), the expression has no side effects
        if (fold_on(O, DFO_DEAD) && !(op.kind == P_LOAD && op.aux) && op.kind != P_INTRIN) return false;
    }
    const u32 var = var_of(O, op.dst);
    if (var == NONE) return false;
    const u32* s = pir_srcs(f, &op);
    if ((op.kind == P_COPY || (op.kind == P_TRUNC && op.aux2 == 0) || op.kind == P_ZEXT) && var_of(O, s[0]) == var) return false;     // coalesced
    return true;
}

static bool inline_stmt(OutState* O, u32 call, u32 var, bool is_return);

static void statement(OutState* O, u32 oi) {
    PirFunc* f = O->f;
    if (!stmt_visible(O, oi)) return;
    const PirOp& op = f->ops.data[oi];
    const u32* s = pir_srcs(f, &op);
    if (op.kind == P_STORE) {
        const u32 n = nbegin(O, CS_STMT);
        addr_prefix(O, oi, n);
        run_of(O, n, 0, [&] { deref(O, s[0], op.size, op.aux, O->isf.data[s[1]], O->sign.data[s[1]] < 0); });
        if (!store_compound(O, n, op)) {
            run_of(O, n, 1, [&] { sp(O); tok(O, DTK_PUNCT, "="); sp(O); });
            run_of(O, n, 2, [&] {
                if (f->prog->il2 && !op.aux && pir_is_int(f, s[1])) {
                    u32 bv = NONE;
                    i64 bo = 0;
                    char path[128], ftype[sizeof(DecompProto::ret_type)];
                    if (base_offset(O, s[0], &bv, &bo) &&
                        typed_field(O, bv, bo, op.size, path, sizeof(path), ftype, sizeof(ftype)) &&
                        il2_enum_lit(O, ftype, s[1]))
                        return;
                }
                store_value(O, s[1], op.size, s[0]);
            });
        }
        nend(O, n);
        return;
    }
    if (op.kind == P_FSTORE || op.kind == P_ASTORE || op.kind == P_THROW || op.kind == P_MONITOR) {
        vm_obj_statement(O, oi);
        return;
    }
    if (pir_is_call(op.kind)) {
        const u32 co = O->callout.data[oi];
        const u32 var = co != NONE ? var_of(O, f->ops.data[co].dst) : NONE;
        if (inline_stmt(O, oi, var, false)) return;      // a small callee's body in place of the call
        const u32 n = nbegin(O, CS_STMT);
        addr_prefix(O, oi, n);
        if (var != NONE) {
            set_lhs(O, n, var);
            run_of(O, n, 2, [&] {
                const bool narrow = vsz(O, f->ops.data[co].dst) > O->vars.data[var].size;
                if (narrow) cast_tok(O, O->vars.data[var].size, O->vars.data[var].isf, O->vars.data[var].uns);
                call_expr(O, oi, narrow ? PR_UNARY : PR_ASSIGN);
            });
        } else {
            run_of(O, n, 2, [&] { call_expr(O, oi, PR_ASSIGN); });
        }
        CNode& c = O->T.nodes.data[n];
        if (ct_run_has_call(&O->T, c.e[2]) || O->inl_note == RVA_NONE) c.flags |= CSF_IMPURE;
        const bool effectless = var == NONE && O->inl_note != RVA_NONE && !(c.flags & CSF_IMPURE);
        nend(O, n);
        if (effectless) {
            // an inlined callee without effects whose result is unused: only the marker stays
            CNode& e = O->T.nodes.data[n];
            e.kind = CS_COMMENT;
            e.e[0] = e.tail;
            e.e[2] = e.tail = NONE;
            return;
        }
        if (op.flags & OPF_NORET) noret_tail(O, n);
        return;
    }
    if ((op.kind == P_INTRIN && (op.flags & OPF_SIDE) && (op.dst == NONE || is_mem(O, op.dst) || !f->vals.data[op.dst].uses)) ||
        (pir_has_side_effects(&op) && op.dst != NONE && !f->vals.data[op.dst].uses)) {
        const u32 n = nbegin(O, CS_STMT);
        addr_prefix(O, oi, n);
        run_of(O, n, 2, [&] { op_expr(O, oi, PR_ASSIGN); });
        O->T.nodes.data[n].flags |= CSF_IMPURE;
        nend(O, n);
        return;
    }
    const u32 var = var_of(O, op.dst);
    const u32 n = nbegin(O, CS_STMT);
    addr_prefix(O, oi, n);
    if (op.kind == P_INTRIN && is_cpuid(O, op.dst)) {
        // __cpuid(v, leaf) (MSVC's __cpuid clears ecx) / __cpuidex(v, leaf, subleaf)
        run_of(O, n, 2, [&] {
            const bool sub0 = pir_is_int(f, s[1]) && !(pir_cval(f, s[1]) & 0xFFFFFFFF);
            tok(O, DTK_FUNC, sub0 ? "__cpuid" : "__cpuidex");
            tok(O, DTK_PUNCT, "(");
            var_tok(O, var);
            tok(O, DTK_PUNCT, ","); sp(O);
            ex(O, s[0], PR_ASSIGN);
            if (!sub0) { tok(O, DTK_PUNCT, ","); sp(O); ex(O, s[1], PR_ASSIGN); }
            tok(O, DTK_PUNCT, ")");
        });
        O->T.nodes.data[n].flags |= CSF_IMPURE;
        nend(O, n);
        return;
    }
    if (vsz(O, op.dst) > O->vars.data[var].size && (!O->vars.data[var].isf || op.kind == P_ZEXT)) {
        if ((op.kind == P_ZEXT || op.kind == P_SEXT) && vsz(O, s[0]) == O->vars.data[var].size && compound_value(O, n, var, s[0])) {
            nend(O, n);
            return;
        }
        set_lhs(O, n, var);
        run_of(O, n, 2, [&] {
            if ((op.kind == P_ZEXT || op.kind == P_SEXT) && vsz(O, s[0]) == O->vars.data[var].size) ex(O, s[0], PR_ASSIGN);
            else if ((op.kind == P_ZEXT || op.kind == P_SEXT) && vsz(O, s[0]) < O->vars.data[var].size) {
                if (!widening_assign(O, var, s[0], op.kind == P_ZEXT)) {
                    cast_tok(O, O->vars.data[var].size, false, op.kind == P_ZEXT);
                    ex(O, s[0], PR_UNARY, op.kind == P_ZEXT ? W_UNSIGNED : W_SIGNED);
                }
            }
            else if (op.kind == P_INSERT && op.aux2 == 0 && vsz(O, s[1]) == O->vars.data[var].size && !has_call(O, s[0]))
                ex(O, s[1], PR_ASSIGN);
            else {
                cast_tok(O, O->vars.data[var].size, false, O->vars.data[var].uns);
                // narrowing an extension of something wider than the variable: narrow the source
                if ((op.kind == P_ZEXT || op.kind == P_SEXT) && !O->isf.data[s[0]] && fold_on(O, DFO_CONST)) ex(O, s[0], PR_UNARY);
                else op_expr(O, oi, PR_UNARY);
            }
        });
    } else if (!compound(O, n, var, op)) {
        set_lhs(O, n, var);
        run_of(O, n, 2, [&] {
            if (f->prog->il2 && O->vars.data[var].tytext != NONE && op.kind == P_COPY &&
                il2_enum_lit(O, O->names.data + O->vars.data[var].tytext, s[0]))
                return;
            if (O->vars.data[var].size == 1 && pir_is_int(f, op.kind == P_COPY ? s[0] : NONE)) char_const(O, s[0]);
            else if ((op.kind == P_ZEXT || op.kind == P_SEXT) && widening_assign(O, var, s[0], op.kind == P_ZEXT)) {}
            else {
                if (op.kind == P_LOAD && !op.aux && op.size == O->vars.data[var].size) O->deref_ty = ptr_type_text(O, var);
                op_expr(O, oi, PR_ASSIGN);
                O->deref_ty = nullptr;
            }
        });
    }
    nend(O, n);
}

// Terminator op of a block, or NONE (the last op that is not dead; prepare).
static u32 term_of(const OutState* O, u32 b) { return O->term.data[b]; }

// Conditional branch on a constant: the successor index always taken, else -1 (prepare).
static int const_branch(const OutState* O, u32 b) { return O->cbranch.data[b]; }

// The returned value; a constant at the width and signedness of the declared return type.
static void ret_value(OutState* O, u32 v) {
    if (O->ret_ref && pir_is_int(O->f, v) && !O->f->vals.data[v].c) { tok(O, DTK_KEYWORD, "null"); return; }   // (Dalvik 0)
    if (O->ret_bool && pir_is_int(O->f, v) && O->f->vals.data[v].c <= 1) {
        tok(O, DTK_KEYWORD, O->f->vals.data[v].c ? "true" : "false");
        return;
    }
    if (O->ret_enum[0] && il2_enum_lit(O, O->ret_enum, v)) return;
    if (O->ret_bytes && pir_is_int(O->f, v) && !(v < O->nvals && O->isf.data[v])) {
        const_tok(O, v, O->ret_uns ? W_UNSIGNED : W_ANY, false, O->ret_bytes);
        return;
    }
    ex(O, v, PR_ASSIGN);
}

static int cmp_u32(const void* a, const void* b) {
    const u32 x = *(const u32*)a, y = *(const u32*)b;
    return x < y ? -1 : x > y;
}

// The block that `default:` stands for in a jump-table switch (tgt[i] = block of index i, NONE: none): the one most
// indexes reach when it clearly dominates (a dense table of a sparse switch). The bound check before the table keeps
// every other value out, so the default only ever sees the indexes that would list it.
static u32 table_default(const u32* tgt, u32 n) {
    if (n < 6) return NONE;
    Vec<u32> s = {};
    if (!vec_reserve(&s, n)) return NONE;
    memcpy(s.data, tgt, (size_t)n * sizeof(u32));
    s.count = n;
    qsort(s.data, n, sizeof(u32), cmp_u32);
    u32 best = NONE, bc = 0, second = 0;
    for (u32 i = 0; i < n;) {
        u32 j = i;
        while (j < n && s.data[j] == s.data[i]) ++j;
        if (s.data[i] != NONE) {
            if (j - i > bc) { second = bc; bc = j - i; best = s.data[i]; }
            else if (j - i > second) second = j - i;
        }
        i = j;
    }
    vec_free(&s);
    return bc >= 4 && bc * 3 >= n && bc > second ? best : NONE;
}

// `default: // 1..64, 68, 70..80` (the case values going to `dflt`, shortened when long).
static void default_tok(OutState* O, const u32* tgt, u32 n, u32 dflt, i64 case_base = 0) {
    tok(O, DTK_KEYWORD, "default");
    tok(O, DTK_PUNCT, ":");
    sp(O);
    char buf[128];
    u32 len = (u32)sfmt(buf, sizeof(buf), "//");
    for (u32 i = 0; i < n;) {
        if (tgt[i] != dflt) { ++i; continue; }
        u32 j = i;
        while (j + 1 < n && tgt[j + 1] == dflt) ++j;
        if (len > 72) {
            sfmt(buf + len, sizeof(buf) - len, " ...");
            break;
        }
        const char* sep = len > 2 ? ", " : " ";
        const long long vi = (long long)(case_base + (i64)i), vj = (long long)(case_base + (i64)j);
        if (j == i) len += (u32)sfmt(buf + len, sizeof(buf) - len, "%s%lld", sep, vi);
        else if (j == i + 1) len += (u32)sfmt(buf + len, sizeof(buf) - len, "%s%lld, %lld", sep, vi, vj);
        else len += (u32)sfmt(buf + len, sizeof(buf) - len, "%s%lld..%lld", sep, vi, vj);
        i = j + 1;
    }
    if (len > 2) tok(O, DTK_COMMENT, buf);              // an explicit default (bytecode switch) no index goes to
}

// Unwraps native `index = x - base` (or `x + (-base)`) into `case_base` when `x` is safe to print at block `b`.
static void switch_index_base(OutState* O, u32 b, const PirIndirect* rec, u32* idx_out, i64* base_out) {
    u32 idx = rec->index;
    i64 base = rec->case_base;
    PirFunc* f = O->f;
    if (!f->vm && idx != NONE && is_ssa(O, idx)) {
        u32 cur = idx;
        const PirOp* d = pir_def(f, cur);
        if (d && (d->kind == P_ZEXT || d->kind == P_SEXT || (d->kind == P_TRUNC && d->aux2 == 0)) &&
            d->nsrc >= 1 && is_ssa(O, d->src[0]) && O->inl.data[cur]) {
            cur = d->src[0];
            d = pir_def(f, cur);
        }
        if (d && d->nsrc == 2 && (d->kind == P_SUB || d->kind == P_ADD) && pir_is_int(f, d->src[1]) &&
            is_ssa(O, d->src[0]) && vsz(O, d->src[0]) <= 8 && !O->isf.data[d->src[0]]) {
            const u32 sz = vsz(O, d->src[0]);
            const i64 c = pir_sext(f->vals.data[d->src[1]].c, sz);
            const i64 delta = d->kind == P_SUB ? c : -c;
            const u32 sv = var_of(O, d->src[0]);
            const bool safe_var = sv != NONE && (O->webn.data[find(O, d->src[0])] == 1 || d->block == b);
            const bool safe_inl = sv == NONE && O->inl.data[d->src[0]] && !has_call(O, d->src[0]) && d->block == b;
            if ((safe_var || safe_inl) && delta >= -0x1000000ll && delta <= 0x1000000ll) {
                bool clobbered = false;
                if (sv != NONE && O->webn.data[find(O, d->src[0])] > 1) {
                    const PirBlock& B = f->blocks.data[b];
                    for (u32 k = 0; k < B.count; ++k) {
                        const u32 oi = f->order.data[B.first + k];
                        if (!live_op(O, oi)) continue;
                        const PirOp& bo = f->ops.data[oi];
                        if (bo.dst != NONE && bo.dst != d->src[0] && var_of(O, bo.dst) == sv) { clobbered = true; break; }
                    }
                }
                if (!clobbered) {
                    idx = d->src[0];
                    base += delta;
                }
            }
        }
    }
    *idx_out = idx;
    *base_out = base;
}

static bool switch_copies(OutState* O, u32 b, bool emit, const u32* skip_dst = nullptr, const u32* skip_src = nullptr, u32 nskip = 0);
static u32 throw_term(OutState* O, u32 b);
static void exc_edge_copies(OutState* O, u32 b, u32* done_dst = nullptr, u32* done_src = nullptr, u32* ndone = nullptr);

static void terminator(OutState* O, u32 b, u32 next) {
    PirFunc* f = O->f;
    const PirBlock& B = f->blocks.data[b];
    u32 term = NONE;
    for (u32 k = B.count; k-- > 0;) {
        const u32 oi = f->order.data[B.first + k];
        if (f->ops.data[oi].flags & OPF_DEAD) continue;
        if (pir_is_terminator(f->ops.data[oi].kind)) term = oi;
        break;
    }
    const u32* succ = f->succs.data + B.succ;
    u32 eh_dst[64], eh_src[64], n_eh = 0;
    if (B.neh && throw_term(O, b) == NONE) exc_edge_copies(O, b, eh_dst, eh_src, &n_eh);       // a throw printed them before itself
    if (term == NONE) {
        if (B.nsucc >= 1 && B.nsucc == 1u + B.neh) {
            edge_copies(O, b, succ[0], eh_dst, eh_src, n_eh);
            if (succ[0] != next) gotoblk(O, succ[0]);
        }
        return;
    }
    const PirOp& op = f->ops.data[term];
    const u32* s = pir_srcs(f, &op);
    switch (op.kind) {
        case P_RET: {
            // return f(x): a small callee's body ending in its own return
            if (op.nsrc && s[0] != NONE && is_ssa(O, s[0]) && O->inl.data[s[0]]) {
                const PirOp* d = pir_def(f, s[0]);
                if (d && d->kind == P_CALLOUT && inline_stmt(O, f->vals.data[d->src[0]].def, NONE, true)) return;
            }
            const u32 n = nbegin(O, CS_RETURN);
            addr_prefix(O, term, n);
            if (op.nsrc && s[0] != NONE) run_of(O, n, 0, [&] { ret_value(O, s[0]); });
            nend(O, n);
            return;
        }
        case P_BRANCH:
            if (!B.nsucc) return;
            edge_copies(O, b, succ[0], eh_dst, eh_src, n_eh);
            if (succ[0] != next || O->il) gotoblk(O, succ[0], term);
            return;
        case P_CBRANCH: {
            if (B.nsucc < 2) return;
            const int cb = const_branch(O, b);
            if (cb >= 0) {
                edge_copies(O, b, succ[cb], eh_dst, eh_src, n_eh);
                if (succ[cb] != next || O->il) gotoblk(O, succ[cb], term);
                return;
            }
            const u32 t = succ[0], fl = succ[1];
            const bool tc = has_copies(O, b, t);
            const u32 n = nbegin(O, CS_IF);
            addr_prefix(O, term, n);
            if (t == next && !tc && !has_copies(O, b, fl) && !O->il) {
                // fall into the taken block: branch on the negated condition
                run_of(O, n, 0, [&] { cond_tok(O, term, true); });
                run_of(O, n, 1, [&] { cond_tok(O, term, false); });
                nend(O, n);
                ct_push(&O->T, n);
                gotoblk(O, fl);
                ct_pop(&O->T);
                return;
            }
            run_of(O, n, 0, [&] { ex(O, s[0], PR_ASSIGN); });
            run_of(O, n, 1, [&] { cond_tok(O, term, true); });
            nend(O, n);
            ct_push(&O->T, n);
            if (tc) edge_copies(O, b, t, eh_dst, eh_src, n_eh);
            gotoblk(O, t);
            ct_pop(&O->T);
            edge_copies(O, b, fl, eh_dst, eh_src, n_eh);
            if (fl != next || O->il) gotoblk(O, fl);
            return;
        }
        case P_SWITCH: case P_JMPIND: {
            // resolved tables: switch on the index
            const PirIndirect* ind_rec = nullptr;
            for (u32 i = 0; i < f->indirect.count; ++i)
                if (f->indirect.data[i].site == op.addr && f->indirect.data[i].is_table && f->indirect.data[i].index != NONE)
                    ind_rec = &f->indirect.data[i];
            if (ind_rec) {
                const bool hoisted = switch_copies(O, b, false, eh_dst, eh_src, n_eh); // phi copies before the switch, or per case
                if (hoisted) switch_copies(O, b, true, eh_dst, eh_src, n_eh);
                u32 sw_idx = ind_rec->index;
                i64 case_base = ind_rec->case_base;
                switch_index_base(O, b, ind_rec, &sw_idx, &case_base);
                const u32 sw = nbegin(O, CS_SWITCH);
                addr_prefix(O, term, sw);
                run_of(O, sw, 0, [&] { ex(O, sw_idx, PR_ASSIGN); });
                nend(O, sw);
                ct_push(&O->T, sw);
                // inside the switch `break` leaves it, to the block printed next (not an enclosing switch's exit)
                const u32 outer_brk = O->brk;
                O->brk = next;
                // indexes going to one block share a case group (in the order of their first index), the block most
                // of them reach is the default
                Vec<u32> tgt = {};
                for (u32 i = 0; i < ind_rec->count; ++i) {
                    const Rva to = f->ind_targets.data[ind_rec->first + i];
                    u32 tb = NONE;
                    for (u32 k = 0; k < B.nsucc; ++k)
                        if (f->blocks.data[succ[k]].start == to) tb = succ[k];
                    vec_push(&tgt, tb);
                }
                u32 dflt = tgt.count == ind_rec->count ? table_default(tgt.data, tgt.count) : NONE;
                bool dflt_case = true;
                if (ind_rec->has_dflt) {                // bytecode switch: its own default target
                    dflt = NONE;
                    for (u32 k = 0; k < B.nsucc; ++k)
                        if (f->blocks.data[succ[k]].start == ind_rec->dflt) dflt = succ[k];
                    dflt_case = dflt != next || (!hoisted && has_copies(O, b, dflt));     // leaving: no `default:`
                }
                if (!hoisted && dflt != NONE && has_copies(O, b, dflt)) dflt_case = true;
                const bool dll_reason = is_dll_reason(O, sw_idx);
                for (u32 i = 0; i < tgt.count; ++i) {
                    const u32 tb = tgt.data[i];
                    if (tb == dflt && tb != NONE) continue;
                    bool seen = false;
                    for (u32 k = 0; k < i && !seen && tb != NONE; ++k) seen = tgt.data[k] == tb;
                    if (seen) continue;
                    u32 cn = NONE;
                    for (u32 j = i; j < tgt.count; ++j) {
                        if (j != i && (tb == NONE || tgt.data[j] != tb)) continue;
                        cn = nbegin(O, CS_CASE);
                        const i64 case_val = case_base + (i64)j;
                        const char* rn = (dll_reason && case_val >= 0) ? dll_reason_name((u64)case_val) : nullptr;
                        run_of(O, cn, 0, [&] {
                            tok(O, DTK_KEYWORD, "case");
                            sp(O);
                            if (rn) tok(O, DTK_NUMBER, rn);
                            else tokf(O, DTK_NUMBER, NONE, "%lld", (long long)case_val);
                            tok(O, DTK_PUNCT, ":");
                        });
                        nend(O, cn);
                        if (tb == NONE) break;
                    }
                    if (hoisted || tb == NONE || !has_copies(O, b, tb)) O->T.nodes.data[cn].flags |= CSF_ONELINE;
                    ct_push(&O->T, cn);
                    if (tb != NONE && !hoisted) edge_copies(O, b, tb, eh_dst, eh_src, n_eh);
                    if (tb != NONE) gotoblk(O, tb);
                    else {
                        const Rva to = f->ind_targets.data[ind_rec->first + i];
                        const u32 g = nbegin(O, CS_GOTO);
                        run_of(O, g, 0, [&] { tokf(O, DTK_LABEL, to, "loc_%llX", (unsigned long long)(f->prog->img.base + to)); });
                        nend(O, g);
                    }
                    ct_pop(&O->T);
                }
                if (dflt != NONE && dflt_case) {
                    const u32 cn = nbegin(O, CS_CASE);
                    run_of(O, cn, 0, [&] { default_tok(O, tgt.data, tgt.count, dflt, case_base); });
                    nend(O, cn);
                    ct_push(&O->T, cn);
                    if (!hoisted) edge_copies(O, b, dflt, eh_dst, eh_src, n_eh);
                    gotoblk(O, dflt);
                    ct_pop(&O->T);
                }
                O->brk = outer_brk;
                vec_free(&tgt);
                ct_pop(&O->T);
                return;
            }
            const u32 n = nbegin(O, CS_STMT);
            addr_prefix(O, term, n);
            run_of(O, n, 2, [&] { tok(O, DTK_KEYWORD, "goto"); sp(O); tok(O, DTK_PUNCT, "*"); ex(O, s[0], PR_UNARY); });
            if (B.nsucc)
                O->T.nodes.data[n].tail = [&] {
                    const u32 m = ct_mark(&O->T);
                    tok(O, DTK_COMMENT, "//");
                    for (u32 i = 0; i < B.nsucc; ++i) { sp(O); label_tok(O, succ[i]); }
                    return ct_run(&O->T, m);
                }();
            O->T.nodes.data[n].flags |= CSF_NORET | CSF_IMPURE;
            nend(O, n);
            return;
        }
        default: return;
    }
}

// Escaped stack variables (accessed through memory): one per accessed / address-taken offset,
// coalescing interior offsets into enclosing PirEscObj or real escaped stack variables.
static void collect_escaped(OutState* O) {
    PirFunc* f = O->f;
    enum : u8 { EA_LOAD = 1, EA_STORE = 2, EA_NONZERO = 4, EA_ADDR = 8 };
    struct Acc { i32 off; u32 size; u32 load_dst; u8 flags; };
    Vec<Acc> acc = {};
    const PirOp* ops = f->ops.data;
    const PirVal* vals = f->vals.data;
    const u32* live = O->live.data;
    const u32 nlive = O->live.count;
    for (u32 li = 0; li < nlive; ++li) {
        const PirOp& op = ops[live[li]];
        const u32* s = pir_srcs(f, &op);
        for (u32 k = 0; k < op.nsrc; ++k) {
            if (!pir_is_stack_const(f, s[k])) continue;
            const i64 off = (i64)vals[s[k]].c;
            if (off < -0x1000000 || off > 0x1000000) continue;
            u32 size = 0;
            u32 ldst = NONE;
            u8 flags = 0;
            if (op.kind == P_LOAD && k == 0) {
                size = op.size;
                if (op.dst != NONE && op.dst < O->nvals) ldst = op.dst;
                flags = EA_LOAD;
            } else if (op.kind == P_STORE && k == 0) {
                size = vsz(O, s[1]);
                flags = EA_STORE;
                if (!(pir_is_int(f, s[1]) && vals[s[1]].c == 0)) flags |= EA_NONZERO;
            } else {
                flags = EA_ADDR;
            }
            vec_push(&acc, Acc{ (i32)off, size, ldst, flags });
        }
    }
    if (!acc.count) return;
    // Debug-info / user-renamed stack slots: never swallowed into an earlier escaped variable.
    DebugVar dv[64];
    u32 ndv = O->no_names ? 0 : decomp_debug_vars(O->dc, f->an->funcs[f->func].start, dv, 64);
    if (ndv > 64) ndv = 64;
    auto has_named_var = [&](i32 off) -> bool {
        for (u32 k = 0; k < ndv; ++k)
            if ((dv[k].flags & DV_STACK) && dv[k].frame_off == off && dv[k].name && dv[k].name[0]) return true;
        if (O->dc->opt.var_name) {
            char key[24];
            sfmt(key, sizeof(key), "s%d", off);
            const char* u = O->dc->opt.var_name(O->dc->opt.user, f->an->funcs[f->func].start, key);
            if (u && u[0]) return true;
        }
        return false;
    };
    auto find_esc_obj = [&](i32 off) -> const PirEscObj* {
        if (f->vm || !f->esc_objs.count) return nullptr;
        const u32 z = sp_zone_of(off);
        for (u32 k = 0; k < f->esc_objs.count; ++k) {
            const PirEscObj& o = f->esc_objs.data[k];
            if (!o.size || sp_zone_of(o.off) != z) continue;
            if (o.off <= off && (i64)off < (i64)o.off + (i64)o.size) return &o;
        }
        return nullptr;
    };
    // Ensure each active PirEscObj's base offset is present when only unnamed interior offsets were touched.
    if (!f->vm && f->esc_objs.count) {
        const u32 n0 = acc.count;
        for (u32 k = 0; k < f->esc_objs.count; ++k) {
            const PirEscObj& o = f->esc_objs.data[k];
            if (!o.size) continue;
            const u32 oz = sp_zone_of(o.off);
            bool has_start = false, has_unnamed_interior = false;
            for (u32 a = 0; a < n0; ++a) {
                const i32 aoff = acc.data[a].off;
                if (sp_zone_of(aoff) != oz) continue;
                if (aoff == o.off) { has_start = true; break; }
                if (o.off < aoff && (i64)aoff < (i64)o.off + (i64)o.size && !has_named_var(aoff))
                    has_unnamed_interior = true;
            }
            if (!has_start && has_unnamed_interior)
                vec_push(&acc, Acc{ o.off, 0, NONE, 0 });
        }
    }
    // sort by offset (insertion sort; small)
    for (u32 i = 1; i < acc.count; ++i) {
        const Acc x = acc.data[i];
        u32 j = i;
        while (j && acc.data[j - 1].off > x.off) { acc.data[j] = acc.data[j - 1]; --j; }
        acc.data[j] = x;
    }
    u32 prev_var = NONE;
    i32 prev_off = 0;
    u32 prev_size = 0;
    u32 prev_cross_size = 0;
    bool prev_real = false;
    for (u32 i = 0; i < acc.count;) {
        const i32 off = acc.data[i].off;
        u32 direct_size = 0;
        u32 cross_size = 0;
        bool had_addr = false;
        u32 j = i;
        while (j < acc.count && acc.data[j].off == off) {
            const Acc& a = acc.data[j];
            if (a.size > direct_size) direct_size = a.size;
            if ((a.flags & (EA_LOAD | EA_NONZERO)) && a.size > cross_size) cross_size = a.size;
            if (a.flags & EA_ADDR) had_addr = true;
            ++j;
        }
        const PirEscObj* obj = find_esc_obj(off);
        const bool at_obj_start = obj && obj->off == off;
        // Interior of a known escaped stack object (PirEscObj): suppressed unless named by debug info / user.
        if (obj && !at_obj_start && !has_named_var(off)) {
            i = j;
            continue;
        }
        // only the address of a register save slot: the end of the array below it (const_tok prints `&a[n]`)
        if (!direct_size && !at_obj_start && O->vars.count && O->vars.data[O->vars.count - 1].kind == VK_ESC &&
            O->vars.data[O->vars.count - 1].arr && is_end_addr(f, off)) {
            i = j;
            continue;
        }
        // bytecode: bytes inside the slot of a variable whose address is taken (`*((byte *)&x + 1)`) belong to it
        if (f->vm && f->vm->esc_stride && off < 0 && (-off) % f->vm->esc_stride) {
            const i32 st = (i32)f->vm->esc_stride, base = -(((-off) + st - 1) / st) * st;
            bool has_base = false;
            for (u32 k = 0; k < O->vars.count && !has_base; ++k) has_base = O->vars.data[k].kind == VK_ESC && O->vars.data[k].off == base;
            if (has_base) { i = j; continue; }
        }
        // Intraprocedural containment (even without f->esc_objs): suppress interior offsets inside the
        // previous real VK_ESC variable (from a direct load/store, not a guessed address-only array).
        if (!f->vm && !at_obj_start && prev_var != NONE && prev_real && sp_zone_of(off) == sp_zone_of(prev_off) &&
            prev_off < off && (i64)off < (i64)prev_off + (i64)prev_size && !has_named_var(off)) {
            const u32 delta = (u32)(off - prev_off);
            const bool zero_only = prev_size >= 8 && prev_cross_size <= delta;
            // Guardrail: a 16B/8B zeroing store (`movaps [p], xmm0` / `mov qword [p], 0`) may initialize
            // adjacent independent locals; keep aligned full-width or address-taken half-slots separate.
            const bool split_half = zero_only &&
                ((prev_size == 16 && (delta % 8 == 0) && (had_addr || direct_size == 8)) ||
                 (prev_size == 16 && (delta % 4 == 0) && had_addr && direct_size == 4) ||
                 (prev_size == 8 && delta == 4 && (had_addr || direct_size == 4)));
            if (!split_half &&
                (direct_size == 0 || (i64)off + (i64)direct_size <= (i64)prev_off + (i64)prev_size)) {
                i = j;
                continue;
            }
        }
        u32 size = direct_size;
        char nb[48];
        stack_slot_name(nb, sizeof(nb), off, 1);
        // bytecode: a variable whose address is taken (PirVmInfo.esc_stride): its own name and type
        i32 vmk = -1;
        if (f->vm && f->vm->esc_stride && off < 0 && (-off) % f->vm->esc_stride == 0) {
            vmk = -off / f->vm->esc_stride - 1;
            if ((u32)vmk >= f->vm->nvars) vmk = -1;
            else if (f->vm->names && f->vm->names[vmk] && (u32)vmk < f->vm->nparams) sfmt(nb, sizeof(nb), "%s_local", f->vm->names[vmk]);   // a parameter's copy in memory
            else if (f->vm->names && f->vm->names[vmk]) sfmt(nb, sizeof(nb), "%s", f->vm->names[vmk]);
            else sfmt(nb, sizeof(nb), "l%d", vmk);
            if (vmk >= 0 && !size) size = f->ptr;
        }
        bool arr = false;
        if (at_obj_start) {
            size = direct_size > obj->size ? direct_size : obj->size;
            bool has_interior = false;
            const u32 oz = sp_zone_of(off);
            for (u32 k = j; k < acc.count; ++k) {
                const i32 koff = acc.data[k].off;
                if (sp_zone_of(koff) != oz) continue;
                if ((i64)koff >= (i64)obj->off + (i64)obj->size) break;
                if (!has_named_var(koff)) { has_interior = true; break; }
            }
            if (!direct_size && !has_interior) {
                // Address-only buffer (e.g. char buf[64] passed to snprintf/strlen): obj->size is only a lower
                // bound on accessed bytes, so keep the stack gap to the next access when wider.
                const i32 next = j < acc.count ? acc.data[j].off : (off < 0 ? 0 : off + (i32)f->ptr);
                const u32 gap = (u32)(next - off);
                if (gap > size && gap <= 0x10000) size = gap;
            }
            if (!direct_size || has_interior) arr = true;
        } else if (!size) {
            const i32 next = j < acc.count ? acc.data[j].off : (off < 0 ? 0 : off + (i32)f->ptr);
            size = (u32)(next - off);
            if (size == 0 || size > 0x10000) size = f->ptr;
            arr = true;
        }
        char key[24];
        sfmt(key, sizeof(key), "s%d", off);
        const u32 var = new_var(O, nb, size, VK_ESC, key);
        O->vars.data[var].off = off;
        O->vars.data[var].arr = arr || (size != 1 && size != 2 && size != 4 && size != 8 && size != 16);
        // signedness from how its loads are used (computed in O(k) from acc[i..j) instead of scanning all f->ops)
        if (!O->vars.data[var].arr && size <= 8) {
            int vote = 0;
            for (u32 k = i; k < j; ++k)
                if (acc.data[k].load_dst != NONE && acc.data[k].size == size) vote += O->sign.data[acc.data[k].load_dst];
            if (vote < 0) O->vars.data[var].uns = 1;
        }
        if (vmk >= 0) {
            O->vars.data[var].arr = 0;
            const char* ty = f->vm->types ? f->vm->types[vmk] : nullptr;
            if (ty && ty[0] && strlen(ty) < 39) O->vars.data[var].tytext = add_name(O, ty);
        }
        prev_var = var;
        prev_off = off;
        prev_size = (at_obj_start && !direct_size) ? obj->size : size;
        prev_cross_size = cross_size;
        prev_real = direct_size > 0 || at_obj_start;
        i = j;
    }
    vec_free(&acc);
}

// Byte offset in a C type string right after `*` inside `(*)(...)` / `(__stdcall *)(...)` / etc., or NONE.
static u32 fnptr_splice_pos(const char* ty) {
    if (!ty) return NONE;
    for (const char* p = strchr(ty, '('); p; p = strchr(p + 1, '(')) {
        const char* q = p + 1;
        while (*q == ' ') ++q;
        if (!strncmp(q, "__cdecl", 7) || !strncmp(q, "__stdcall", 9) || !strncmp(q, "__fastcall", 10) ||
            !strncmp(q, "__thiscall", 10) || !strncmp(q, "__vectorcall", 12)) {
            while (*q && *q != ' ' && *q != '*' && *q != ')') ++q;
            while (*q == ' ') ++q;
        }
        if (*q != '*') continue;
        while (*q == '*') ++q;
        const char* after_star = q;
        while (*q == ' ') ++q;
        if (*q == ')' && (q[1] == '(' || (q[1] == ' ' && q[2] == '('))) return (u32)(after_star - ty);
    }
    return NONE;
}

// Emits a variable's declared type + name, splicing the name inside `(*name)(...)` for function-pointer types.
static void emit_decl_type_name(OutState* O, u32 var, bool is_param) {
    const OutVar& v = O->vars.data[var];
    const u8 nkind = is_param ? DTK_PARAM : DTK_VAR;
    if (v.strct == NONE && v.tytext != NONE) {
        const char* ty = O->names.data + v.tytext;
        const u32 pos = fnptr_splice_pos(ty);
        if (pos != NONE) {
            ct_tok_n(&O->T, DTK_TYPE, ty, pos);
            tok(O, nkind, var_name(O, var), var);
            tok(O, DTK_TYPE, ty + pos);
            return;
        }
    }
    var_type_tok(O, var);
    sp(O);
    tok(O, nkind, var_name(O, var), var);
}

static void header_toks(OutState* O);

// The signature line, then the body block that the structured statements go into.
static void header(OutState* O) {
    const u32 n = ct_add(&O->T, CS_RAW);
    run_of(O, n, 0, [&] { header_toks(O); });
    O->T.body = ct_add(&O->T, CS_BLOCK);
}

static void header_toks(OutState* O) {
    PirFunc* f = O->f;
    char buf[160];
    const char* name = decomp_name(O->dc, f->an->funcs[f->func].start, true, buf, sizeof(buf));
    if (!name) name = "?";
    char nb[160];
    if (f->vm && strchr(name, '(') && name[0] != '(') {      // JVM display names carry the parameter list: printed below
        sfmt(nb, sizeof(nb), "%.*s", (int)(strchr(name, '(') - name), name);
        name = nb;
    }
    const u8 rk = f->ret_kind;
    O->ret_bytes = 0;
    O->ret_ref = 0;
    O->ret_bool = 0;
    O->ret_enum[0] = 0;
    if (rk == RET_VOID || rk == RET_UNKNOWN) tok(O, DTK_TYPE, "void");
    else if (rk == RET_FLOAT || rk == RET_X87) type_tok(O, f->ret_size ? f->ret_size : 8, true, false);
    else {
        const u32 rs = f->ret_size ? f->ret_size : f->ptr;
        int votes = 0;
        bool has_neg_err = false, has_big_uns = false;
        auto check_ret_const = [&](u32 v) {
            if (!pir_is_int(f, v) || rs > 8 || (f->vals.data[v].vf & (VF_STACK | VF_RVA | VF_MEM | VF_FLOAT))) return;
            const u64 m = f->vals.data[v].c & pir_mask(rs);
            const i64 sk = pir_sext(m, rs);
            if (m == pir_mask(rs) || (rs == 4 && m == 0xFFFFFFFFull) || (sk < 0 && sk >= -4096)) has_neg_err = true;
            else if (sk < -4096) has_big_uns = true;
        };
        for (u32 li = 0; li < O->live.count; ++li) {
            const PirOp& op = f->ops.data[O->live.data[li]];
            if (op.kind != P_RET || !op.nsrc || op.src[0] == NONE) continue;
            // a small negative constant at the return width (-1 error results) says int
            const u32 v = op.src[0];
            check_ret_const(v);
            if (const PirOp* d = is_ssa(O, v) ? pir_def(f, v) : nullptr) {
                const u32* ds = pir_srcs(f, d);
                if (d->kind == P_PHI) {
                    for (u32 k = 0; k < d->nsrc; ++k) check_ret_const(ds[k]);
                } else if (d->kind == P_SELECT && d->nsrc >= 3) {
                    check_ret_const(ds[1]);
                    check_ret_const(ds[2]);
                }
            }
            const i64 k = pir_is_int(f, v) && rs <= 8 ? pir_sext(f->vals.data[v].c & pir_mask(rs), rs) : 0;
            votes += k < 0 && k > -4096 ? 2 : value_uns(O, v) ? -1 : 1;
        }
        if (has_neg_err && !has_big_uns && votes < 0) votes = 0;
        const char* rt = ret_type_text(O);       // prototype / interprocedural type of what is returned
        const DecompProto* own = decomp_proto_ref(O->dc, f->an->funcs[f->func].start);
        if (f->vm && own && own->ret_type[0]) rt = own->ret_type;
        if (rt[0] && (!strchr(rt, '*') || rs == f->ptr)) {
            tok(O, DTK_TYPE, rt);
            if (f->prog->il2 && !strncmp(rt, "enum ", 5)) sfmt(O->ret_enum, sizeof(O->ret_enum), "%s", rt);
            const int k = int_type_text(f, rt);
            if (k) { O->ret_bytes = (u32)(k < 0 ? -k : k); O->ret_uns = k < 0; }
            O->ret_bool = f->vm && f->vm->managed && (!strcmp(rt, "boolean") || !strcmp(rt, "bool"));
            O->ret_ref = !k && f->vm && f->vm->managed && strcmp(rt, "float") && strcmp(rt, "double") && strcmp(rt, "bool") &&
                         strcmp(rt, "boolean") && strcmp(rt, "char") && strcmp(rt, "wchar_t") && strcmp(rt, "__int64") &&
                         strcmp(rt, "long") && strcmp(rt, "ulong") && strcmp(rt, "nint") && strcmp(rt, "nuint");
        } else {
            type_tok(O, rs, false, votes < 0);
            if (rs <= 8) { O->ret_bytes = rs; O->ret_uns = votes < 0; }
        }
    }
    sp(O);
    if (f->cc->name[0]) { tok(O, DTK_KEYWORD, f->cc->name); sp(O); }
    tok(O, DTK_FUNC, name, f->an->funcs[f->func].start);
    tok(O, DTK_PUNCT, "(");
    const bool managed = f->vm && f->vm->managed;
    const u32 p0 = managed && O->nparams && !strcmp(var_name(O, O->param_var[0]), "this") ? 1u : 0u;
    for (u32 i = p0; i < O->nparams; ++i) {
        if (i > p0) { tok(O, DTK_PUNCT, ","); sp(O); }
        emit_decl_type_name(O, O->param_var[i], true);
    }
    if (O->variadic) {
        if (O->nparams > p0) { tok(O, DTK_PUNCT, ","); sp(O); }
        tok(O, DTK_PUNCT, "...");
    } else if (!O->nparams && !managed) {
        tok(O, DTK_TYPE, "void");
    }
    tok(O, DTK_PUNCT, ")");
}

static int cmp_stack_span(const void* a, const void* b) {
    const StackSpan* x = (const StackSpan*)a;
    const StackSpan* y = (const StackSpan*)b;
    if (x->lo != y->lo) return x->lo < y->lo ? -1 : 1;
    return x->hi < y->hi ? -1 : x->hi > y->hi;
}

// Marks CVF_SLOT on every stack variable (VK_STACK / VK_ESC) whose frame byte range overlaps another's.
static void mark_shared_slots(OutState* O) {
    O->slots.count = 0;
    for (u32 i = 0; i < O->vars.count; ++i) {
        const OutVar& v = O->vars.data[i];
        if (v.kind != VK_STACK && v.kind != VK_ESC) continue;
        const i64 lo = (i64)v.off;
        const i64 hi = lo + (v.size ? (i64)v.size : 1);
        vec_push(&O->slots, StackSpan{ lo, hi, i });
    }
    if (O->slots.count <= 1) return;
    qsort(O->slots.data, O->slots.count, sizeof(StackSpan), cmp_stack_span);
    CTree* T = &O->T;
    u32 max_idx = 0;
    i64 max_hi = O->slots.data[0].hi;
    for (u32 i = 1; i < O->slots.count; ++i) {
        const StackSpan& cur = O->slots.data[i];
        if (cur.lo < max_hi && sp_zone_of(cur.lo) == sp_zone_of(O->slots.data[max_idx].lo)) {
            if (cur.var < T->vars.count) T->vars.data[cur.var].flags |= CVF_SLOT;
            const u32 mv = O->slots.data[max_idx].var;
            if (mv < T->vars.count) T->vars.data[mv].flags |= CVF_SLOT;
        }
        if (cur.hi > max_hi || sp_zone_of(cur.lo) != sp_zone_of(O->slots.data[max_idx].lo)) {
            max_hi = cur.hi;
            max_idx = i;
        }
    }
}

// Declaration pieces of every variable for the tree (type, name, array suffix, stack comment) and the blocks where
// its web has a live phi (declaration placement keeps loop-carried variables outside the loop).
static void tree_vars(OutState* O) {
    CTree* T = &O->T;
    PirFunc* f = O->f;
    T->vars.count = 0;
    T->phi_blocks.count = 0;
    for (u32 i = 0; i < O->vars.count; ++i) {
        const OutVar& v = O->vars.data[i];
        CVar* cv = vec_push(&T->vars);
        if (!cv) return;
        memset(cv, 0, sizeof(*cv));
        cv->suffix = cv->cmt = NONE;
        cv->flags = v.kind == VK_PARAM ? CVF_PARAM : (v.kind == VK_ESC || v.arr) ? CVF_TOP : 0;
        if (v.predecl) cv->flags |= CVF_PREDECL;
        u32 fnpos = NONE;
        if (!v.arr && v.strct == NONE && v.tytext != NONE) fnpos = fnptr_splice_pos(O->names.data + v.tytext);
        u32 m = ct_mark(T);
        if (v.arr) tok(O, DTK_TYPE, byte_type_for(O->f));
        else if (fnpos != NONE) ct_tok_n(T, DTK_TYPE, O->names.data + v.tytext, fnpos);
        else var_type_tok(O, i);
        T->vars.data[i].type = ct_run(T, m);
        m = ct_mark(T);
        var_tok(O, i);
        T->vars.data[i].name = ct_run(T, m);
        if (v.arr) {
            m = ct_mark(T);
            tokf(O, DTK_PUNCT, NONE, "[%u]", v.size);
            T->vars.data[i].suffix = ct_run(T, m);
        } else if (fnpos != NONE) {
            T->vars.data[i].flags |= CVF_FNPTR;
            m = ct_mark(T);
            tok(O, DTK_TYPE, O->names.data + v.tytext + fnpos);
            T->vars.data[i].suffix = ct_run(T, m);
        }
        if ((v.kind == VK_STACK || v.kind == VK_ESC) && !f->vm) {      // bytecode has no frame offsets to show
            m = ct_mark(T);
            const u32 z = sp_zone_of(v.off);
            const i64 d = z ? v.off - sp_zone_base(z) : v.off;
            tokf(O, DTK_COMMENT, NONE, z ? "// [sp%c%llXh after _alloca]" : "// [sp%c%llXh]", d < 0 ? '-' : '+',
                 (unsigned long long)(d < 0 ? -d : d));
            T->vars.data[i].cmt = ct_run(T, m);
        }
    }
    mark_shared_slots(O);
    for (u32 li = 0; li < O->live.count; ++li) {
        const PirOp& op = f->ops.data[O->live.data[li]];
        if (op.kind != P_INTRIN || !is_cpuid(O, op.dst)) continue;
        const u32 var = var_of(O, op.dst);
        if (var == NONE || var >= T->vars.count) continue;
        u32 m = ct_mark(T);
        tok(O, DTK_TYPE, "int");
        T->vars.data[var].type = ct_run(T, m);
        m = ct_mark(T);
        tok(O, DTK_PUNCT, "[4]");
        T->vars.data[var].suffix = ct_run(T, m);
    }
    // (var, block) of every live phi, grouped per variable
    Vec<u32> pairs = {};
    for (u32 li = 0; li < O->live.count; ++li) {
        const PirOp& op = f->ops.data[O->live.data[li]];
        if (op.kind != P_PHI || !is_ssa(O, op.dst) || is_mem(O, op.dst)) continue;
        const u32 var = var_of(O, op.dst);
        if (var == NONE || var >= T->vars.count) continue;
        vec_push(&pairs, var);
        vec_push(&pairs, op.block);
    }
    for (u32 i = 0; i < pairs.count; i += 2) ++T->vars.data[pairs.data[i]].phi_count;
    u32 at = 0;
    for (u32 v = 0; v < T->vars.count; ++v) { T->vars.data[v].phi_first = at; at += T->vars.data[v].phi_count; T->vars.data[v].phi_count = 0; }
    vec_reserve(&T->phi_blocks, at + 1);
    T->phi_blocks.count = at;
    for (u32 i = 0; i < pairs.count; i += 2) {
        CVar& cv = T->vars.data[pairs.data[i]];
        T->phi_blocks.data[cv.phi_first + cv.phi_count++] = pairs.data[i + 1];
    }
    vec_free(&pairs);
}

// ---- structuring (a first step towards M8): if / else and loop regions over the block order, gotos otherwise ----

// The live op that ends block b when it is a throw (its exception-edge copies go before it), else NONE.
static u32 throw_term(OutState* O, u32 b) {
    const PirBlock& B = O->f->blocks.data[b];
    for (u32 k = B.count; k-- > 0;) {
        const u32 oi = O->f->order.data[B.first + k];
        if (!op_live_now(O->f, oi)) continue;
        return O->f->ops.data[oi].kind == P_THROW ? oi : NONE;
    }
    return NONE;
}

// Bytecode exception edges (try block -> handler): the handler's phi arguments as this block leaves them, so the
// handler sees the values of the last try block that ran.
static void eh_copies(OutState* O, u32 b, u32* done_dst = nullptr, u32* done_src = nullptr, u32* ndone = nullptr);

// (the copies whose variable no other successor needs: eh_copies)
static void exc_edge_copies(OutState* O, u32 b, u32* done_dst, u32* done_src, u32* ndone) {
    eh_copies(O, b, done_dst, done_src, ndone);
}

static void block_statements(OutState* O, u32 b) {
    const PirBlock& B = O->f->blocks.data[b];
    const u32 thr = B.neh ? throw_term(O, b) : NONE;
    for (u32 k = 0; k < B.count; ++k) {
        const u32 oi = O->f->order.data[B.first + k];
        if (oi == thr) exc_edge_copies(O, b);
        if (live_op(O, oi)) statement(O, oi);
    }
}

static bool succ_live(const OutState* O, u32 b, u32 k) {
    const PirBlock& B = O->f->blocks.data[b];
    if (B.neh && k + B.neh >= B.nsucc) return false;    // bytecode exception edge (try -> handler)
    const int cb = const_branch(O, b);
    return cb < 0 || (int)k == cb;
}

static bool edge_live(const OutState* O, u32 p, u32 b) {
    const PirFunc* f = O->f;
    const PirBlock& P = f->blocks.data[p];
    for (u32 k = 0; k < P.nsucc; ++k)
        if (f->succs.data[P.succ + k] == b && succ_live(O, p, k)) return true;
    return false;
}

static bool in_range(const OutState* O, u32 b, u32 lo, u32 hi) {
    const u32 p = O->pos_of.data[b];
    return p != NONE && p >= lo && p < hi;
}

// order[lo, hi) is a region: entered only at order[lo] (from `entry`, or from anywhere with `any_entry`) and left only
// towards `exit` or by returning.
static constexpr u32 ANY_EXIT = 0xFFFFFFFEu;     // region_ok: leaving towards any block is fine

static bool region_ok(OutState* O, u32 lo, u32 hi, u32 entry, u32 exit, bool any_entry) {
    const PirFunc* f = O->f;
    if (lo >= hi) return false;
    for (u32 i = lo; i < hi; ++i) {
        const u32 b = O->order.data[i];
        const PirBlock& B = f->blocks.data[b];
        for (u32 k = 0; k < B.npred; ++k) {
            const u32 p = f->preds.data[B.pred + k];
            if (O->pos_of.data[p] == NONE || !edge_live(O, p, b) || in_range(O, p, lo, hi)) continue;
            if (i == lo && (any_entry || p == entry)) continue;
            return false;
        }
        for (u32 k = 0; k < B.nsucc; ++k) {
            if (!succ_live(O, b, k)) continue;
            const u32 s = f->succs.data[B.succ + k];
            if (!in_range(O, s, lo, hi) && s != exit && exit != ANY_EXIT) return false;
        }
    }
    return true;
}

// A label for block b when something may jump to it (the printer drops labels no goto targets).
static void label_line(OutState* O, u32 b) {
    if (!O->need_label.data[b]) return;
    const u32 n = nbegin(O, CS_LABEL);
    O->T.nodes.data[n].target = b;
    run_of(O, n, 0, [&] { label_tok(O, b); });
    O->line_lo = RVA_NONE;
    nend(O, n);
}

// Condition of a conditional branch, optionally negated (integer comparisons print the inverse operator).
static void cond_tok(OutState* O, u32 term, bool negate) {
    PirFunc* f = O->f;
    note_addr(O, f->ops.data[term].addr);
    const u32 c = f->ops.data[term].src[0];
    PirOp* d = c < O->nvals && O->inl.data[c] ? pir_def(f, c) : nullptr;
    if (negate && d && ((d->kind >= P_EQ && d->kind <= P_SGE) || d->kind == P_FEQ || d->kind == P_FNE)) {
        // (float == / != are exact inverses also for NaN; < / <= are not)
        static const u16 inv[] = { P_NE, P_EQ, P_UGE, P_UGT, P_ULE, P_ULT, P_SGE, P_SGT, P_SLE, P_SLT };
        const u16 k = d->kind;
        d->kind = k == P_FEQ ? P_FNE : k == P_FNE ? P_FEQ : inv[k - P_EQ];
        ex(O, c, PR_ASSIGN);
        d->kind = k;
        return;
    }
    if (negate && d && d->kind == P_LNOT) {           // !!x in a condition: x != 0
        const u32 x = d->src[0];
        const PirOp* dx = is_ssa(O, x) && O->inl.data[x] ? pir_def(f, x) : nullptr;
        const bool truth = dx && (pir_is_compare(dx->kind) || dx->kind == P_LNOT || dx->kind == P_LAND || dx->kind == P_LOR);
        if (truth) { ex(O, x, PR_ASSIGN); return; }
        ex(O, x, PR_EQ);
        sp(O); tok(O, DTK_PUNCT, "!="); sp(O);
        tok(O, DTK_NUMBER, is_dll_reason(O, x) ? "DLL_PROCESS_DETACH" : "0");
        return;
    }
    if (negate) {
        tok(O, DTK_PUNCT, "!");
        ex(O, c, PR_UNARY);
        return;
    }
    ex(O, c, PR_ASSIGN);
}

// ---- exception handling regions ----

// Guarded regions of the function: x64 SEH scopes, C++ try state ranges (x64 ip-to-state map), Itanium call sites
// with catch clauses (call sites sharing a landing pad form one try).
static void collect_vm_tries(OutState* O);
static u32 native_handler_block(const OutState* O, Rva h);
static bool in_native_handler(const OutState* O, const TryReg& t, u32 b);

static void collect_x86_seh_tries(OutState* O, const EhFunc* e) {
    PirFunc* f = O->f;
    const Analysis* a = f->an;
    const u32 nb = f->blocks.count;
    if (!e->scope_count || !nb) return;
    const i32 none_lvl = e->kind == EHK_SEH4 ? -2 : -1;
    const u32 nscopes = e->scope_count < 64 ? e->scope_count : 64;

    auto is_lvl_const = [&](u32 v, i32* out) -> bool {
        if (!pir_is_int(f, v) || vsz(O, v) > 8) return false;
        const i64 sv = pir_sext(f->vals.data[v].c, vsz(O, v) <= 4 ? vsz(O, v) : 4);
        if (sv == none_lvl || (sv >= 0 && sv < (i64)e->scope_count)) {
            *out = (i32)sv;
            return true;
        }
        return false;
    };
    auto op_lvl_store = [&](const PirOp& op, i32 off, i32* out) -> bool {
        if (op.kind == P_STORE && !op.aux && op.nsrc >= 2 && vsz(O, op.src[1]) == 4 && pir_is_stack_const(f, op.src[0]) &&
            (i64)f->vals.data[op.src[0]].c == (i64)off)
            return is_lvl_const(op.src[1], out);
        if (op.kind == P_COPY && op.size == 4 && op.dst != NONE && is_ssa(O, op.dst)) {
            const u32 loc = f->vals.data[op.dst].loc;
            if (loc != NONE && f->locs.data[loc].space == LS_STACK && f->locs.data[loc].off == off)
                return is_lvl_const(op.src[0], out);
        }
        return false;
    };

    // Locate the SEH trylevel stack slot: canonically `[ebp - 4]` (entry-sp offset `frame_reg_offset - 4`, usually -8).
    const Frame* fr = an_frame_of(a, f->func);
    i32 trylevel_off = (fr && (fr->flags & FRF_FRAME_PTR)) ? fr->frame_reg_offset - 4 : -8;
    auto slot_has_try0 = [&](i32 off) -> bool {
        for (u32 li = 0; li < O->live.count; ++li) {
            i32 c = 0;
            if (op_lvl_store(f->ops.data[O->live.data[li]], off, &c) && c >= 0) return true;
        }
        return false;
    };
    if (!slot_has_try0(trylevel_off)) {
        // Fallback: scan 4-byte stack offsets near the frame pointer that receive 0 and none_lvl stores.
        i32 best_off = 0;
        bool found = false;
        for (u32 li = 0; li < O->live.count; ++li) {
            const PirOp& op = f->ops.data[O->live.data[li]];
            i32 off = 0;
            if (op.kind == P_STORE && !op.aux && op.nsrc >= 2 && vsz(O, op.src[1]) == 4 && pir_is_stack_const(f, op.src[0]))
                off = (i32)(i64)f->vals.data[op.src[0]].c;
            else if (op.kind == P_COPY && op.size == 4 && op.dst != NONE && is_ssa(O, op.dst) &&
                     f->vals.data[op.dst].loc != NONE && f->locs.data[f->vals.data[op.dst].loc].space == LS_STACK)
                off = f->locs.data[f->vals.data[op.dst].loc].off;
            else continue;
            if (off >= 0 || off < -64) continue;
            i32 c = 0;
            if (!op_lvl_store(op, off, &c) || c != 0) continue;
            // Verify this slot also sees `none_lvl` and no non-trylevel writes
            bool has_none = false, bad_write = false;
            for (u32 lj = 0; lj < O->live.count && !bad_write; ++lj) {
                const PirOp& o2 = f->ops.data[O->live.data[lj]];
                const bool writes_off =
                    (o2.kind == P_STORE && !o2.aux && pir_is_stack_const(f, o2.src[0]) && (i64)f->vals.data[o2.src[0]].c == (i64)off) ||
                    (o2.dst != NONE && is_ssa(O, o2.dst) && f->vals.data[o2.dst].loc != NONE &&
                     f->locs.data[f->vals.data[o2.dst].loc].space == LS_STACK && f->locs.data[f->vals.data[o2.dst].loc].off == off &&
                     o2.kind != P_PHI);
                if (!writes_off) continue;
                i32 c2 = 0;
                if (!op_lvl_store(o2, off, &c2)) bad_write = true;
                else if (c2 == none_lvl) has_none = true;
            }
            if (!bad_write && has_none && (!found || abs(off - trylevel_off) < abs(best_off - trylevel_off))) {
                best_off = off;
                found = true;
            }
        }
        if (!found) return;
        trylevel_off = best_off;
    }

    auto common_lvl = [&](i32 a_lvl, i32 b_lvl) -> i32 {
        if (a_lvl == b_lvl) return a_lvl;
        if (a_lvl < 0 || b_lvl < 0) return none_lvl;
        u64 anc = 0;
        for (i32 x = a_lvl, s = 0; x >= 0 && (u32)x < nscopes && s < 32; ++s) {
            anc |= 1ull << (u32)x;
            const u32 enc = a->eh.scopes[e->first_scope + (u32)x].enclosing;
            x = enc < e->scope_count ? (i32)enc : none_lvl;
        }
        for (i32 y = b_lvl, s = 0; y >= 0 && (u32)y < nscopes && s < 32; ++s) {
            if ((anc >> (u32)y) & 1) return y;
            const u32 enc = a->eh.scopes[e->first_scope + (u32)y].enclosing;
            y = enc < e->scope_count ? (i32)enc : none_lvl;
        }
        return none_lvl;
    };

    Vec<i32> blk_in = {}, blk_out = {};
    if (!vresize(&O->seh_mask, nb, 0) || !vec_reserve(&blk_in, nb + 1) || !vec_reserve(&blk_out, nb + 1)) {
        vec_free(&blk_in);
        vec_free(&blk_out);
        return;
    }
    blk_in.count = blk_out.count = nb;
    for (u32 b = 0; b < nb; ++b) blk_in.data[b] = blk_out.data[b] = INT32_MIN;
    blk_in.data[f->entry] = none_lvl;

    for (u32 pass = 0; pass < 8; ++pass) {
        bool changed = false;
        memset(O->seh_mask.data, 0, (size_t)nb * sizeof(u64));
        for (u32 ri = 0; ri < f->rpo.count; ++ri) {
            const u32 b = f->rpo.data[ri];
            if (blk_in.data[b] == INT32_MIN) continue;
            i32 cur = blk_in.data[b];
            u64 mask = 0;
            const PirBlock& B = f->blocks.data[b];
            for (u32 k = 0; k < B.count; ++k) {
                const u32 oi = f->order.data[B.first + k];
                if (!live_op(O, oi)) continue;
                const PirOp& op = f->ops.data[oi];
                i32 c = 0;
                if (op_lvl_store(op, trylevel_off, &c)) {
                    cur = c;
                    continue;
                }
                if (cur >= 0 && (u32)cur < nscopes && op.kind != P_PHI && op.kind != P_NOP && op.kind != P_UNDEF)
                    mask |= 1ull << (u32)cur;
            }
            O->seh_mask.data[b] = mask;
            blk_out.data[b] = cur;
            for (u32 k = 0; k < B.nsucc; ++k) {
                if (!succ_live(O, b, k)) continue;
                const u32 s = f->succs.data[B.succ + k];
                if (s >= nb) continue;
                const i32 next_in = blk_in.data[s] == INT32_MIN ? cur : common_lvl(blk_in.data[s], cur);
                if (next_in != blk_in.data[s]) { blk_in.data[s] = next_in; changed = true; }
            }
        }
        if (!changed) break;
    }
    vec_free(&blk_in);
    vec_free(&blk_out);

    // Expand enclosing ancestry bits so nested `__try` blocks also belong to their outer `__try`.
    u64 any_scope = 0;
    for (u32 b = 0; b < nb; ++b) {
        u64 m = O->seh_mask.data[b];
        if (!m) continue;
        u64 full = m;
        for (u32 k = 0; k < nscopes; ++k) {
            if (!((m >> k) & 1)) continue;
            for (u32 enc = a->eh.scopes[e->first_scope + k].enclosing, s = 0; enc < nscopes && s < 32; ++s) {
                full |= 1ull << enc;
                enc = a->eh.scopes[e->first_scope + enc].enclosing;
            }
        }
        O->seh_mask.data[b] = full;
        any_scope |= full;
    }
    if (!any_scope) { O->seh_mask.count = 0; return; }

    u32 added = 0;
    for (u32 k = 0; k < nscopes; ++k) {
        if (!((any_scope >> k) & 1)) continue;
        const EhScope& sc = a->eh.scopes[e->first_scope + k];
        TryReg r = {};
        r.lo = RVA_NONE;
        r.seh_level = (i32)k;
        r.handler = sc.handler;
        r.filter = sc.filter;
        r.filter_const = sc.filter_const;
        r.kind = sc.kind == EHS_FINALLY ? TRY_FINALLY : TRY_EXCEPT;
        vec_push(&O->tries, r);
        ++added;
    }
    if (!added) return;

    // Hide dead `trylevel = N` stores when the trylevel slot is never read by any live op.
    bool slot_read = false;
    for (u32 li = 0; li < O->live.count && !slot_read; ++li) {
        const PirOp& op = f->ops.data[O->live.data[li]];
        if (op.kind == P_LOAD && !op.aux && pir_is_stack_const(f, op.src[0]) &&
            (i64)f->vals.data[op.src[0]].c == (i64)trylevel_off) {
            slot_read = true;
            break;
        }
        const u32* s = pir_srcs(f, &op);
        for (u32 k = 0; k < op.nsrc; ++k) {
            if (s[k] != NONE && s[k] < O->nvals && is_ssa(O, s[k]) && f->vals.data[s[k]].loc != NONE &&
                f->locs.data[f->vals.data[s[k]].loc].space == LS_STACK &&
                f->locs.data[f->vals.data[s[k]].loc].off == trylevel_off && op.kind != P_PHI) {
                slot_read = true;
                break;
            }
        }
    }
    if (!slot_read) {
        Vec<u32> to_hide = {};
        for (u32 li = 0; li < O->live.count; ++li) {
            const u32 oi = O->live.data[li];
            i32 c = 0;
            if (op_lvl_store(f->ops.data[oi], trylevel_off, &c)) vec_push(&to_hide, oi);
        }
        for (u32 i = 0; i < to_hide.count; ++i) hide_op(O, to_hide.data[i]);
        vec_free(&to_hide);
    }
}

static void collect_tries(OutState* O) {
    PirFunc* f = O->f;
    const Analysis* a = f->an;
    O->tries.count = 0;
    O->vmh.count = 0;
    O->seh_mask.count = 0;
    if (f->vm) { collect_vm_tries(O); return; }
    const EhFunc* e = an_eh_of(a, a->funcs[f->func].start);
    if (!e) return;
    bool has_x86_levels = false;
    for (u32 k = 0; k < e->scope_count; ++k) {
        const EhScope& sc = a->eh.scopes[e->first_scope + k];
        if (sc.begin == RVA_NONE || sc.end <= sc.begin) {           // x86 try levels: no address range
            if (sc.begin == RVA_NONE && (e->kind == EHK_SEH3 || e->kind == EHK_SEH4)) has_x86_levels = true;
            continue;
        }
        // the same handler and filter: another piece of the same __try
        const u8 kind = sc.kind == EHS_FINALLY ? TRY_FINALLY : TRY_EXCEPT;
        bool merged = false;
        for (u32 i = 0; i < O->tries.count && !merged; ++i) {
            TryReg& q = O->tries.data[i];
            if (q.kind != kind || q.handler != sc.handler || q.filter != sc.filter || q.filter_const != sc.filter_const ||
                q.nx >= ARRAY_COUNT(q.xlo))
                continue;
            q.xlo[q.nx] = sc.begin;
            q.xhi[q.nx++] = sc.end;
            merged = true;
        }
        if (merged) continue;
        TryReg r = {};
        r.lo = sc.begin;
        r.hi = sc.end;
        r.seh_level = -1;
        r.handler = sc.handler;
        r.filter = sc.filter;
        r.filter_const = sc.filter_const;
        r.kind = sc.kind == EHS_FINALLY ? TRY_FINALLY : TRY_EXCEPT;
        vec_push(&O->tries, r);
    }
    if (has_x86_levels) collect_x86_seh_tries(O, e);
    if (e->ip_count)
        for (u32 t = 0; t < e->try_count; ++t) {
            const EhTry& tr = a->eh.tries[e->first_try + t];
            TryReg r = {};
            r.lo = RVA_NONE;
            r.seh_level = -1;
            r.state_lo = tr.try_low;
            r.state_hi = tr.try_high;
            r.first_catch = tr.first_catch;
            r.catch_count = tr.catch_count;
            r.kind = TRY_CXX;
            vec_push(&O->tries, r);
        }
    for (u32 k = 0; k < e->site_count; ++k) {
        const EhCallSite& cs = a->eh.sites[e->first_site + k];
        if (cs.landing_pad == RVA_NONE || !cs.catch_count) continue;         // cleanups only: no try
        bool merged = false;
        for (u32 i = 0; i < O->tries.count && !merged; ++i) {
            TryReg& r = O->tries.data[i];
            if (r.kind != TRY_ITANIUM || r.handler != cs.landing_pad) continue;
            if (cs.begin < r.lo) r.lo = cs.begin;
            if (cs.end > r.hi) r.hi = cs.end;
            merged = true;
        }
        if (merged) continue;
        TryReg r = {};
        r.lo = cs.begin;
        r.hi = cs.end;
        r.seh_level = -1;
        r.handler = cs.landing_pad;
        r.first_catch = cs.first_catch;
        r.catch_count = cs.catch_count;
        r.kind = TRY_ITANIUM;
        vec_push(&O->tries, r);
    }
}

// C++ state at an address (x64 ip-to-state map), -1 outside every state.
static i32 ip_state(const OutState* O, Rva at) {
    const Analysis* a = O->f->an;
    const EhFunc* e = an_eh_of(a, a->funcs[O->f->func].start);
    i32 st = -1;
    if (!e) return st;
    for (u32 i = 0; i < e->ip_count; ++i) {
        const EhIpState& ip = a->eh.ips[e->first_ip + i];
        if (ip.ip > at) break;
        st = ip.state;
    }
    return st;
}

static bool in_vm_handler(const OutState* O, const TryReg& t, u32 b);
static bool vm_handler_is_shared(const OutState* O, const VmHandler& h);

// A block belongs to a region when its code overlaps the guarded range (ranges often start inside a block: the
// prologue then shows inside the try, the closest block-level approximation).
static bool in_try(const OutState* O, const TryReg& r, u32 b) {
    if (r.seh_level >= 0)
        return b < O->seh_mask.count && r.seh_level < 64 && ((O->seh_mask.data[b] >> (u32)r.seh_level) & 1) != 0;
    const PirFunc* f = O->f;
    const PirBlock& B = f->blocks.data[b];
    if (r.kind != TRY_VM && in_native_handler(O, r, b)) return false;
    if (r.kind == TRY_VM && in_vm_handler(O, r, b)) return false;
    if (B.start != RVA_NONE && (B.flags & PB_PIECE) && r.lo != RVA_NONE) {     // a piece of a split block: its start
        for (u32 k = 0; k < r.nx; ++k)
            if (B.start >= r.xlo[k] && B.start < r.xhi[k]) return true;
        return B.start >= r.lo && B.start < r.hi;
    }
    if (B.start == RVA_NONE || (B.flags & PB_SYNTH)) return false;
    const Analysis* a = f->an;
    const Block& ab = a->blocks[a->funcs[f->func].first_block + b];
    const Rva end = ab.start + ab.size;
    if (r.lo != RVA_NONE) {
        for (u32 k = 0; k < r.nx; ++k)
            if (ab.start < r.xhi[k] && r.xlo[k] < end) return true;
        return ab.start < r.hi && r.lo < end;
    }
    const i32 st = ip_state(O, B.start);
    if (st >= r.state_lo && st <= r.state_hi) return true;
    const EhFunc* e = an_eh_of(a, a->funcs[f->func].start);
    for (u32 i = 0; e && i < e->ip_count; ++i) {
        const EhIpState& ip = a->eh.ips[e->first_ip + i];
        if (ip.ip >= ab.start && ip.ip < end && ip.state >= r.state_lo && ip.state <= r.state_hi) return true;
    }
    return false;
}

// "std::exception" from "class std::exception `RTTI Type Descriptor'" / "typeinfo for std::exception".
static void catch_type(const OutState* O, Rva td, char* out, u32 cap) {
    if (td == RVA_NONE) { sfmt(out, cap, "..."); return; }
    char nb[160];
    const char* n = an_name_at(O->f->an, td, nb, sizeof(nb));
    if (!n) { sfmt(out, cap, "type_%llX", (unsigned long long)(O->f->prog->img.base + td)); return; }
    static const char* const prefixes[] = { "typeinfo for ", "class ", "struct " };
    for (const char* pre : prefixes)
        if (!strncmp(n, pre, strlen(pre))) n += strlen(pre);
    sfmt(out, cap, "%s", n);
    if (char* tail = strstr(out, " `RTTI")) *tail = 0;
}

// A handler funclet inline_funclet() would decompile.
static u32 funclet_at(const OutState* O, Rva h) {
    const Analysis* a = O->f->an;
    const u32 fn = h != RVA_NONE && O->dc->nest < 2 ? an_func_at(a, h) : NONE;
    return fn == NONE || fn == O->f->func || a->funcs[fn].insn_count > 400 ? NONE : fn;
}

// Intra-function handler / landing-pad PIR block starting at `h` when `funclet_at` is NONE and `h` lives inside
// the current function (not the entry block, reachable in PIR).
static u32 native_handler_block(const OutState* O, Rva h) {
    if (h == RVA_NONE || funclet_at(O, h) != NONE) return NONE;
    const PirFunc* f = O->f;
    for (u32 b = 0; b < f->blocks.count; ++b) {
        const PirBlock& B = f->blocks.data[b];
        if (!(B.flags & PB_SYNTH) && B.start == h && B.rpo != NONE && b != f->entry) return b;
    }
    return NONE;
}

// Block b is owned by an intra-function native handler (dominated by the handler's entry block).
static bool in_native_handler(const OutState* O, const TryReg& t, u32 b) {
    if (t.kind == TRY_VM) return false;
    if (t.kind == TRY_CXX) {
        const Analysis* a = O->f->an;
        for (u32 c = 0; c < t.catch_count; ++c) {
            const u32 hb = native_handler_block(O, a->eh.catches[t.first_catch + c].handler);
            if (hb != NONE && pir_dominates(O->f, hb, b)) return true;
        }
        return false;
    }
    const u32 hb = native_handler_block(O, t.handler);
    return hb != NONE && pir_dominates(O->f, hb, b);
}

// Some guarded region has such a handler: printing the function decompiles it, which records types of its own.
static bool has_funclets(const OutState* O) {
    for (u32 r = 0; r < O->tries.count; ++r) {
        const TryReg& t = O->tries.data[r];
        if (t.kind == TRY_VM) continue;
        if (t.kind != TRY_CXX && funclet_at(O, t.handler) != NONE) return true;
        for (u32 c = 0; t.kind == TRY_CXX && c < t.catch_count; ++c)
            if (funclet_at(O, O->f->an->eh.catches[t.first_catch + c].handler) != NONE) return true;
    }
    return false;
}

// The body of a handler funclet (MSVC x64 catch / __finally / unwind funclets are functions of their own),
// decompiled with a nested decompiler and spliced in. False when it is not a funclet or too large / too deep.
static bool inline_funclet(OutState* O, Rva h, bool is_finally = false) {
    const u32 fn = funclet_at(O, h);
    if (fn == NONE) return false;
    const EhFunclet* ef = an_funclet_at(O->f->an, h);
    const bool force_void = is_finally || (ef && (ef->kind == EHF_FINALLY || ef->kind == EHF_UNWIND));
    Decompiler* nd = (Decompiler*)calloc(1, sizeof(Decompiler));
    if (!nd) return false;
    bool ok = false;
    DecompOut fo = {};
    if (decomp_init_nested(nd, O->dc, &O->dc->opt)) {
        const u32 dflags = (O->types_only ? DF_TYPES_ONLY : 0u) | (force_void ? DF_FORCE_VOID : 0u);
        ok = decomp_function(nd, fn, dflags, &fo);
    }
    // body = the lines between the function's opening "{" line and its closing "}" line
    auto only = [&](const DecompLine& ln, const char* s) {
        u32 n = 0;
        for (u32 k = 0; k < ln.tok_count; ++k) {
            const DcTok& t = fo.toks.data[ln.first_tok + k];
            if (t.kind == DTK_NEWLINE || t.kind == DTK_SPACE) continue;
            if (strcmp(fo.pool.data + t.text, s)) return false;
            ++n;
        }
        return n == 1;
    };
    u32 open = NONE, close = NONE;
    for (u32 i = 0; ok && i < fo.lines.count; ++i) {
        if (open == NONE && only(fo.lines.data[i], "{")) open = i;
        if (only(fo.lines.data[i], "}")) close = i;
    }
    ok = ok && open != NONE && close != NONE && close > open + 1;
    if (ok) {
        char nb[160], buf[220];
        sfmt(buf, sizeof(buf), "// %s (inlined; a1 = exception, a2 = the parent's frame)", decomp_name(O->dc, h, true, nb, sizeof(nb)));
        const u32 cn = nbegin(O, CS_COMMENT);
        run_of(O, cn, 0, [&] { tok(O, DTK_COMMENT, buf); });
        nend(O, cn);
        // a catch funclet ends returning the continuation address, a __finally / unwind funclet with a bare `return;`:
        // strip trailing bare `return;` unconditionally and continuation-address returns
        u32 last = close;
        while (last > open + 1) {
            const DecompLine& ln = fo.lines.data[last - 1];
            u32 kinds = 0, nret = 0, nnonws = 0;
            for (u32 k = 0; k < ln.tok_count; ++k) {
                const DcTok& t = fo.toks.data[ln.first_tok + k];
                if (t.kind == DTK_SPACE || t.kind == DTK_NEWLINE) continue;
                ++nnonws;
                if (t.kind == DTK_KEYWORD && !strcmp(fo.pool.data + t.text, "return")) ++nret;
                else if (t.kind == DTK_NUMBER || t.kind == DTK_LABEL || t.kind == DTK_FUNC) ++kinds;
                else if (strcmp(fo.pool.data + t.text, ";") && strcmp(fo.pool.data + t.text, "&")) kinds += 10;
            }
            if (nret == 1 && (nnonws == 2 || kinds <= 1)) --last;
            else break;
        }
        for (u32 i = open + 1; i < last; ++i) {
            const DecompLine& ln = fo.lines.data[i];
            u32 k = 0, depth = 0;
            while (k + 1 < ln.tok_count && fo.toks.data[ln.first_tok + k].kind == DTK_SPACE) { ++k; ++depth; }
            // In a void __finally / unwind funclet, turn any remaining `return f(...);` into `f(...);`
            if (force_void && k < ln.tok_count && fo.toks.data[ln.first_tok + k].kind == DTK_KEYWORD &&
                !strcmp(fo.pool.data + fo.toks.data[ln.first_tok + k].text, "return")) {
                bool has_call_tok = false;
                for (u32 q = k + 1; q < ln.tok_count && !has_call_tok; ++q)
                    has_call_tok = fo.toks.data[ln.first_tok + q].kind == DTK_FUNC;
                if (has_call_tok) {
                    ++k;
                    while (k < ln.tok_count && fo.toks.data[ln.first_tok + k].kind == DTK_SPACE) ++k;
                }
            }
            const u32 rn = ct_add(&O->T, CS_RAW);
            O->T.nodes.data[rn].indent = depth ? depth - 1 : 0;        // the funclet's own body indent
            O->T.nodes.data[rn].lo = ln.lo;
            O->T.nodes.data[rn].hi = ln.lo == RVA_NONE ? 0 : ln.hi;
            run_of(O, rn, 0, [&] {
                for (; k < ln.tok_count; ++k) {
                    const DcTok& t = fo.toks.data[ln.first_tok + k];
                    if (t.kind == DTK_NEWLINE) break;
                    // variable ids belong to the funclet's own table: keep addresses, drop variable refs
                    const bool addr_ref = t.kind == DTK_FUNC || t.kind == DTK_GLOBAL || t.kind == DTK_LABEL || t.kind == DTK_STRING;
                    tok(O, t.kind, fo.pool.data + t.text, addr_ref ? t.ref : NONE, t.site);
                }
            });
        }
    }
    decomp_out_free(&fo);
    decomp_free(nd);
    free(nd);
    return ok;
}

// Handler reference inside a catch / __except / __finally body: funclet name or address.
static void handler_ref(OutState* O, Rva h, bool is_finally = false) {
    if (inline_funclet(O, h, is_finally)) return;
    char nb[160], buf[220];
    const u32 fn = h != RVA_NONE ? an_func_at(O->f->an, h) : NONE;
    if (fn != NONE) sfmt(buf, sizeof(buf), "// handler: %s", decomp_name(O->dc, h, true, nb, sizeof(nb)));
    else sfmt(buf, sizeof(buf), "// handler: loc_%llX", (unsigned long long)(O->f->prog->img.base + h));
    const u32 n = nbegin(O, CS_COMMENT);
    run_of(O, n, 0, [&] { tok(O, DTK_COMMENT, buf); });
    nend(O, n);
}

static void emit_range(OutState* O, u32 lo, u32 hi, u32 follow, bool no_loop_at_lo, u32 depth);

static void handler_again(OutState* O) {
    const u32 n = nbegin(O, CS_COMMENT);
    run_of(O, n, 0, [&] { tok(O, DTK_COMMENT, "// the handler above (more code of the same guarded region)"); });
    nend(O, n);
}

// ---- bytecode try regions (TRY_VM): the handlers are blocks of the function, entered through exception edges ----

// PIR block starting at rva (bytecode blocks are the analysis blocks, in address order), NONE.
static u32 vm_block_at(const PirFunc* f, Rva rva) {
    u32 lo = 0, hi = f->blocks.count;
    while (hi && (f->blocks.data[hi - 1].flags & PB_SYNTH)) --hi;      // (synthetic blocks follow, unsorted)
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (f->blocks.data[mid].start < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < f->blocks.count && f->blocks.data[lo].start == rva ? lo : NONE;
}

// "Exception" from "System.Exception", "[mscorlib]System.IO.IOException", "java/lang/RuntimeException".
static void short_type(const char* s, char* out, u32 cap) {
    const char* b = s;
    for (const char* q = s; *q; ++q)
        if (*q == '.' || *q == '/' || *q == ']' || *q == '$') b = q + 1;
    u32 n = 0;
    for (; *b && *b != ';' && *b != '`' && n + 1 < cap; ++b) out[n++] = *b;
    out[n] = 0;
}

static bool in_vm_handler(const OutState* O, const TryReg& t, u32 b);

static void collect_vm_tries(OutState* O) {
    PirFunc* f = O->f;
    const VmModule* mod = f->prog->img.vm;
    if (!mod) return;
    const u32 m = vm_method_starting(mod, f->an->funcs[f->func].start);
    if (m == VM_NONE || m >= mod->method_count) return;
    const VmMethod& vm = mod->methods[m];
    // Each handler (block) guards the union of its clauses' ranges (javac / d8 split a range around code that cannot
    // throw or around a duplicated finally; javac's `any` of a finally also covers the catch blocks). Handlers with
    // the same ranges are one try (catch after catch, in table order); a handler guarding more (the finally's `any`
    // over try + catch blocks) is a try of its own around them: the table lists inner clauses first.
    const u32 first_try = O->tries.count;
    struct HGroup { VmHandler h; Rva lo[24], hi[24]; u32 n; bool used; };     // (24: TryReg lo + xlo[23])
    Vec<HGroup> hg = {};
    for (u32 e = vm.first_eh; e < (u32)vm.first_eh + vm.eh_count && e < mod->eh_count; ++e) {
        const VmEh& h = mod->ehs[e];
        if (h.try_start == RVA_NONE || h.try_end <= h.try_start) continue;
        VmHandler vh = {};
        vh.block = h.handler != RVA_NONE ? vm_block_at(f, h.handler) : NONE;
        vh.filter = h.filter != RVA_NONE ? vm_block_at(f, h.filter) : NONE;
        vh.hstart = vh.hend = vh.var = NONE;
        vh.kind = h.kind;
        if (f->vm->isa == ISA_JVM && vh.kind == VEH_FINALLY) vh.kind = VEH_CATCH;     // javac's `any`: catch (Throwable)
        if (f->vm->isa == ISA_WASM && vh.kind == VEH_FAULT) vh.kind = VEH_CATCH;      // wasm catch_all: catch (...)
        if (h.catch_type) short_type(vm_str(mod, h.catch_type), vh.type, sizeof(vh.type));
        if (vh.block == NONE || f->blocks.data[vh.block].rpo == NONE) continue;
        // Exclude the handler's own (self-dominated) blocks when a try range overlaps its own handler
        // (javac synchronized/finally self-guarding entries, d8 monitor-exit, and R8 handlers placed mid-range).
        Rva seg_lo[2], seg_hi[2];
        u32 nseg = 0;
        if (h.handler != RVA_NONE && h.handler >= h.try_start && h.handler < h.try_end && !vm_handler_is_shared(O, vh)) {
            if (h.handler > h.try_start) { seg_lo[nseg] = h.try_start; seg_hi[nseg++] = h.handler; }
            Rva after_h = h.handler;
            const Analysis* an = f->an;
            const u32 fb = an->funcs[f->func].first_block;
            const u32 nb_an = an->funcs[f->func].block_count;
            for (u32 b = 0; b < nb_an && b < f->blocks.count; ++b) {
                const Block& ab = an->blocks[fb + b];
                const Rva bend = ab.start + ab.size;
                if (bend <= h.handler || ab.start >= h.try_end) continue;
                if (f->blocks.data[b].rpo != NONE && pir_dominates(f, vh.block, b)) {
                    if (bend > after_h) after_h = bend;
                } else {
                    break;
                }
            }
            if (after_h > h.handler && after_h < h.try_end) { seg_lo[nseg] = after_h; seg_hi[nseg++] = h.try_end; }
        } else {
            seg_lo[nseg] = h.try_start; seg_hi[nseg++] = h.try_end;
        }
        if (!nseg) continue;
        HGroup* g = nullptr;
        for (u32 i = 0; i < hg.count && !g; ++i)
            if (hg.data[i].h.block == vh.block && hg.data[i].h.kind == vh.kind && hg.data[i].h.filter == vh.filter) g = &hg.data[i];
        if (!g) {
            g = vec_push(&hg);
            if (!g) break;
            *g = {};
            g->h = vh;
        } else if (f->vm->isa == ISA_WASM && (!vh.type[0] || !g->h.type[0])) {
            g->h.type[0] = 0;                                                         // catch_all subsumes tag N on same block
        } else if (vh.type[0] && g->h.type[0]) {
            // a multi-catch (javac `catch (A | B e)`): the same handler block under another type
            bool have = false;
            const size_t tl = strlen(vh.type);
            for (const char* p = strstr(g->h.type, vh.type); p && !have; p = strstr(p + 1, vh.type))
                have = (p == g->h.type || p[-1] == ' ') && (p[tl] == 0 || p[tl] == ' ');
            const size_t n = strlen(g->h.type);
            if (!have && n + tl + 4 < sizeof(g->h.type)) snprintf(g->h.type + n, sizeof(g->h.type) - n, " | %s", vh.type);
        }
        // Merge overlapping or directly adjacent ranges immediately to avoid exhausting HGroup slots.
        for (u32 si = 0; si < nseg; ++si) {
            Rva rlo = seg_lo[si], rhi = seg_hi[si];
            if (rhi <= rlo) continue;
            for (u32 k = 0; k < g->n;) {
                if (rlo <= g->hi[k] && rhi >= g->lo[k]) {
                    if (g->lo[k] < rlo) rlo = g->lo[k];
                    if (g->hi[k] > rhi) rhi = g->hi[k];
                    g->lo[k] = g->lo[g->n - 1];
                    g->hi[k] = g->hi[g->n - 1];
                    --g->n;
                    continue;
                }
                ++k;
            }
            if (g->n < ARRAY_COUNT(g->lo)) { g->lo[g->n] = rlo; g->hi[g->n++] = rhi; }
        }
    }
    auto same_ranges = [&](const HGroup& a, const HGroup& b) {
        if (a.n != b.n) return false;
        for (u32 i = 0; i < a.n; ++i) {
            bool found = false;
            for (u32 k = 0; k < b.n && !found; ++k) found = a.lo[i] == b.lo[k] && a.hi[i] == b.hi[k];
            if (!found) return false;
        }
        return true;
    };
    for (u32 i = 0; i < hg.count; ++i) {
        if (hg.data[i].used || !hg.data[i].n) continue;
        TryReg t = {};
        t.kind = TRY_VM;
        t.seh_level = -1;
        t.vm_first = O->vmh.count;
        t.lo = hg.data[i].lo[0];
        t.hi = hg.data[i].hi[0];
        for (u32 k = 1; k < hg.data[i].n && t.nx < ARRAY_COUNT(t.xlo); ++k) {
            t.xlo[t.nx] = hg.data[i].lo[k];
            t.xhi[t.nx++] = hg.data[i].hi[k];
        }
        for (u32 j = i; j < hg.count; ++j) {
            if (hg.data[j].used || !same_ranges(hg.data[i], hg.data[j])) continue;
            hg.data[j].used = true;
            vec_push(&O->vmh, hg.data[j].h);
            ++t.vm_count;
        }
        vec_push(&O->tries, t);
    }
    vec_free(&hg);
    // d8 guards only the instructions that can throw: several ranges with code between them that cannot (a switch,
    // moves, returns) or whose exceptions an inner catch-all / inner try-with-resources handler takes. Run up to 3
    // passes so inner tries merge before outer tries bridge across them.
    if (f->vm->isa == ISA_DALVIK && O->tries.count > first_try) {
        auto has_throw_op = [&](u32 b) -> bool {
            const PirBlock& B = f->blocks.data[b];
            for (u32 k = 0; k < B.count; ++k) {
                const u32 oi = f->order.data[B.first + k];
                if (op_live_now(f, oi) && f->ops.data[oi].kind == P_THROW) return true;
            }
            return false;
        };
        auto shares_handler = [&](const TryReg& a, const TryReg& b) -> bool {
            for (u32 i = 0; i < a.vm_count; ++i)
                for (u32 j = 0; j < b.vm_count; ++j)
                    if (O->vmh.data[a.vm_first + i].block == O->vmh.data[b.vm_first + j].block) return true;
            return false;
        };
        auto try_span_in = [&](const TryReg& o, Rva lo, Rva hi) -> bool {
            if (o.lo < lo || o.hi > hi) return false;
            for (u32 k = 0; k < o.nx; ++k)
                if (o.xlo[k] < lo || o.xhi[k] > hi) return false;
            return true;
        };
        for (u32 pass = 0; pass < 3; ++pass) {
            bool any_merged = false;
            for (u32 ri = first_try; ri < O->tries.count; ++ri) {
                TryReg& t = O->tries.data[ri];
                auto gap_safe = [&](Rva lo, Rva hi) -> bool {
                    for (u32 b = 0; b < f->blocks.count; ++b) {
                        const PirBlock& B = f->blocks.data[b];
                        if (B.start == RVA_NONE || B.start < lo || B.start >= hi || B.rpo == NONE) continue;
                        if (in_vm_handler(O, t, b)) return false;
                        bool covered = B.start >= t.lo && B.start < t.hi;
                        for (u32 k = 0; k < t.nx && !covered; ++k) covered = B.start >= t.xlo[k] && B.start < t.xhi[k];
                        for (u32 q = first_try; q < O->tries.count && !covered; ++q) {
                            const TryReg& o = O->tries.data[q];
                            if (q == ri) continue;
                            if (in_try(O, o, b)) {
                                for (u32 k = 0; k < o.vm_count && !covered; ++k) {
                                    const VmHandler& h = O->vmh.data[o.vm_first + k];
                                    covered = (h.kind == VEH_CATCH || h.kind == VEH_FINALLY) &&
                                              (!h.type[0] || !strcmp(h.type, "Throwable"));
                                }
                                if (!covered && t.vm_count > 0) {
                                    // Also covered if inner try `o` catches every specific type that `t` catches.
                                    bool all_caught = true;
                                    for (u32 tk = 0; tk < t.vm_count && all_caught; ++tk) {
                                        const char* tt = O->vmh.data[t.vm_first + tk].type;
                                        if (!tt[0] || !strcmp(tt, "Throwable")) { all_caught = false; break; }
                                        bool hit = false;
                                        for (u32 ok = 0; ok < o.vm_count && !hit; ++ok)
                                            hit = !strcmp(O->vmh.data[o.vm_first + ok].type, tt);
                                        all_caught = hit;
                                    }
                                    covered = all_caught;
                                }
                            } else if (!shares_handler(t, o) && try_span_in(o, lo, hi) && in_vm_handler(O, o, b) && !has_throw_op(b)) {
                                // Inner try's non-throwing handler (e.g. try-with-resources addSuppressed) lies between
                                // outer try's split ranges: bridge cleanly across it.
                                covered = true;
                            }
                        }
                        if (covered) continue;
                        for (u32 k = 0; k < B.count; ++k) {
                            const u32 oi = f->order.data[B.first + k];
                            if (!op_live_now(f, oi)) continue;
                            const PirOp& op = f->ops.data[oi];
                            switch (op.kind) {
                                case P_CALL: case P_MCALL: case P_NEW: case P_FLOAD: case P_FSTORE: case P_ALOAD: case P_ASTORE:
                                case P_ALEN: case P_CAST: case P_THROW: case P_MONITOR: case P_UNBOX:
                                    return false;
                                case P_INTRIN:                                  // (the caught exception: no throw)
                                    if (op.aux2 >= f->names.count || strcmp(f->names.data[op.aux2], "__exception")) return false;
                                    break;
                                case P_SDIV: case P_SREM: case P_UDIV: case P_UREM:
                                    if (!pir_is_int(f, op.src[1]) || !f->vals.data[op.src[1]].c) return false;
                                    break;
                                default: break;
                            }
                        }
                    }
                    return true;
                };
                if (t.nx) {
                    Rva lo = t.lo, hi = t.hi;
                    for (u32 k = 0; k < t.nx; ++k) { if (t.xlo[k] < lo) lo = t.xlo[k]; if (t.xhi[k] > hi) hi = t.xhi[k]; }
                    if (gap_safe(lo, hi)) {
                        t.lo = lo; t.hi = hi; t.nx = 0;
                        any_merged = true;
                    } else {
                        // Sort ranges ascending and merge any adjacent safe pairs to minimize fragmentation.
                        Rva rlo[24], rhi[24];
                        u32 rn = 1 + t.nx;
                        rlo[0] = t.lo; rhi[0] = t.hi;
                        for (u32 k = 0; k < t.nx; ++k) { rlo[1 + k] = t.xlo[k]; rhi[1 + k] = t.xhi[k]; }
                        for (u32 a = 1; a < rn; ++a)
                            for (u32 b = a; b > 0 && rlo[b] < rlo[b - 1]; --b) {
                                const Rva tl = rlo[b], th = rhi[b];
                                rlo[b] = rlo[b - 1]; rhi[b] = rhi[b - 1];
                                rlo[b - 1] = tl; rhi[b - 1] = th;
                            }
                        u32 out = 0;
                        for (u32 k = 0; k < rn; ++k) {
                            if (out && (rlo[k] <= rhi[out - 1] || gap_safe(rhi[out - 1], rlo[k]))) {
                                if (rhi[k] > rhi[out - 1]) rhi[out - 1] = rhi[k];
                                any_merged = true;
                            } else {
                                rlo[out] = rlo[k];
                                rhi[out++] = rhi[k];
                            }
                        }
                        if (out < rn) {
                            t.lo = rlo[0]; t.hi = rhi[0]; t.nx = (u8)(out - 1);
                            for (u32 k = 1; k < out; ++k) { t.xlo[k - 1] = rlo[k]; t.xhi[k - 1] = rhi[k]; }
                        }
                    }
                }
                if (!t.nx) {
                    // the entries' common dominator, when it precedes the range and nothing in between can throw
                    u32 dom = NONE, nentry = 0;
                    for (u32 b = 0; b < f->blocks.count; ++b) {
                        const PirBlock& B = f->blocks.data[b];
                        if (B.start == RVA_NONE || B.start < t.lo || B.start >= t.hi || B.rpo == NONE) continue;
                        for (u32 k = 0; k < B.npred; ++k) {
                            const u32 p = f->preds.data[B.pred + k];
                            const Rva ps = f->blocks.data[p].start;
                            if (ps != RVA_NONE && ps >= t.lo && ps < t.hi) continue;
                            ++nentry;
                            if (dom == NONE) dom = p;
                            while (dom != NONE && !pir_dominates(f, dom, p)) dom = f->blocks.data[dom].idom;
                        }
                    }
                    const Rva ds = dom != NONE ? f->blocks.data[dom].start : RVA_NONE;
                    if (nentry > 1 && ds != RVA_NONE && ds < t.lo && !(f->blocks.data[dom].flags & PB_SYNTH) && gap_safe(ds, t.lo)) {
                        t.lo = ds;
                        any_merged = true;
                    }
                }
            }
            if (!any_merged) break;
        }
    }
    // Sort TRY_VM regions outermost-first (descending covered block count, then descending address span) so outer
    // tries claim order.cpp group bits 0..15 first and open around inner tries in emit_try.
    const u32 nt = O->tries.count - first_try;
    if (nt > 1) {
        Vec<u32> cnt = {}, span = {};
        if (vec_reserve(&cnt, nt) && vec_reserve(&span, nt)) {
            for (u32 idx = 0; idx < nt; ++idx) {
                const TryReg& t = O->tries.data[first_try + idx];
                u32 c = 0;
                for (u32 b = 0; b < f->blocks.count; ++b)
                    if (f->blocks.data[b].rpo != NONE && in_try(O, t, b)) ++c;
                Rva lo = t.lo, hi = t.hi;
                for (u32 k = 0; k < t.nx; ++k) { if (t.xlo[k] < lo) lo = t.xlo[k]; if (t.xhi[k] > hi) hi = t.xhi[k]; }
                vec_push(&cnt, c);
                vec_push(&span, hi > lo ? (u32)(hi - lo) : 0u);
            }
            for (u32 a = 1; a < nt; ++a) {
                for (u32 b = a; b > 0; --b) {
                    const bool swap = cnt.data[b] > cnt.data[b - 1] ||
                                      (cnt.data[b] == cnt.data[b - 1] && span.data[b] > span.data[b - 1]);
                    if (!swap) break;
                    const TryReg tr = O->tries.data[first_try + b];
                    O->tries.data[first_try + b] = O->tries.data[first_try + b - 1];
                    O->tries.data[first_try + b - 1] = tr;
                    const u32 tc = cnt.data[b]; cnt.data[b] = cnt.data[b - 1]; cnt.data[b - 1] = tc;
                    const u32 ts = span.data[b]; span.data[b] = span.data[b - 1]; span.data[b - 1] = ts;
                }
            }
        }
        vec_free(&cnt);
        vec_free(&span);
    }
}

// True when block `b` is reached by normal (non-EH) control flow (including the function entry).
static bool vm_block_has_normal_pred(const OutState* O, u32 b) {
    const PirFunc* f = O->f;
    if (b == f->entry) return true;
    const PirBlock& HB = f->blocks.data[b];
    for (u32 p = 0; p < HB.npred; ++p) {
        const u32 pb = f->preds.data[HB.pred + p];
        if (f->blocks.data[pb].rpo == NONE) continue;
        const PirBlock& P = f->blocks.data[pb];
        for (u32 s = 0; s + P.neh < P.nsucc; ++s)
            if (f->succs.data[P.succ + s] == b && succ_live(O, pb, s)) return true;
    }
    return false;
}

// A non-CIL catch handler whose block is also ordinary normal-flow code (d8 empty catch, Wasm try_table catch label):
// must NOT be stolen into CS_HANDLER or marked as a handler group in order.cpp.
static bool vm_handler_is_shared(const OutState* O, const VmHandler& h) {
    return h.filter == NONE && h.kind == VEH_CATCH && O->f->vm && O->f->vm->isa != ISA_CIL &&
           h.block != NONE && vm_block_has_normal_pred(O, h.block);
}

// Block b belongs to a handler of try r: dominated by the handler's (or filter's) entry block.
static bool in_vm_handler(const OutState* O, const TryReg& t, u32 b) {
    if (t.kind != TRY_VM) return false;
    for (u32 k = 0; k < t.vm_count; ++k) {
        const VmHandler& h = O->vmh.data[t.vm_first + k];
        if (vm_handler_is_shared(O, h)) continue;
        if (h.block != NONE && pir_dominates(O->f, h.block, b)) return true;
        if (h.filter != NONE && pir_dominates(O->f, h.filter, b)) return true;
    }
    return false;
}

// The exception variable of a catch handler: the variable its first `__exception()` value lands in, NONE.
static u32 vm_catch_var(OutState* O, u32 hb, bool* inlined = nullptr) {
    PirFunc* f = O->f;
    const PirBlock& B = f->blocks.data[hb];
    if (inlined) *inlined = false;
    for (u32 k = 0; k < B.count; ++k) {
        const u32 oi = f->order.data[B.first + k];
        const PirOp& op = f->ops.data[oi];
        if (!live_op(O, oi) || op.kind != P_INTRIN || op.aux2 >= f->names.count || strcmp(f->names.data[op.aux2], "__exception")) continue;
        if (inlined) *inlined = O->inl.data[op.dst] && f->vals.data[op.dst].uses;
        const u32 var = O->inl.data[op.dst] ? NONE : var_of(O, op.dst);
        if (var != NONE) hide_op(O, oi);                        // `catch (T var)` says it: no `var = __exception();`
        return var;
    }
    return NONE;
}

// The condition of a one-block filter (the argument of its `__endfilter`, which is hidden), NONE when the filter does
// more than compute it.
static u32 vm_filter_cond(OutState* O, u32 fb) {
    PirFunc* f = O->f;
    const PirBlock& B = f->blocks.data[fb];
    u32 cond = NONE, at = NONE;
    for (u32 k = 0; k < B.count; ++k) {
        const u32 oi = f->order.data[B.first + k];
        if (!live_op(O, oi)) continue;
        const PirOp& op = f->ops.data[oi];
        if (op.kind == P_INTRIN && op.aux2 < f->names.count && !strcmp(f->names.data[op.aux2], "__endfilter")) {
            cond = op.src[0];
            at = oi;
            continue;
        }
        if (stmt_visible(O, oi) && !(op.kind == P_INTRIN && op.aux2 < f->names.count && !strcmp(f->names.data[op.aux2], "__exception")))
            return NONE;
    }
    if (at != NONE) hide_op(O, at);
    return cond;
}

// Multi-block exception filter reconstruction (A.3.5): analyzes a pure acyclic filter region [fstart, fend) ending in
// `__endfilter(val)` into a short-circuit `&&` / `||` / `?:` expression tree, optionally collapsing Roslyn's leading
// `isinst T; dup; brfalse; stloc e` into `catch (T e) when (cond)`.
namespace {
enum VmFNodeKind : u8 {
    VMF_FALSE = 0,
    VMF_TRUE,
    VMF_VAL,
    VMF_NOT,
    VMF_AND,
    VMF_OR,
    VMF_COND,
};

struct VmFNode {
    VmFNodeKind kind;
    u8 neg;
    u16 a, b, c;
    u32 val;
};

enum : u32 { VMF_MAX_BLKS = 32, VMF_MAX_NODES = 64, VMF_MAX_INL = 64 };

struct VmFilterPlan {
    bool ok;
    bool need_ex;
    u32 bound_var;
    char catch_type[128];
    VmFNode nodes[VMF_MAX_NODES];
    u16 nnodes;
    u16 root;
    u32 temp_inl[VMF_MAX_INL];
    u32 n_temp_inl;
};
} // namespace

static u16 vmf_add(VmFilterPlan* P, VmFNode n) {
    if (P->nnodes >= VMF_MAX_NODES) return 0xFFFF;
    const u16 id = P->nnodes++;
    P->nodes[id] = n;
    return id;
}

static bool vmf_eq(const VmFilterPlan* P, u16 a, u16 b, u32 depth = 0) {
    if (a == b) return true;
    if (a >= P->nnodes || b >= P->nnodes || depth > 16) return false;
    const VmFNode& x = P->nodes[a];
    const VmFNode& y = P->nodes[b];
    if (x.kind != y.kind || x.neg != y.neg || x.val != y.val) return false;
    switch (x.kind) {
        case VMF_FALSE: case VMF_TRUE: case VMF_VAL: return true;
        case VMF_NOT: return vmf_eq(P, x.a, y.a, depth + 1);
        case VMF_AND: case VMF_OR: return vmf_eq(P, x.a, y.a, depth + 1) && vmf_eq(P, x.b, y.b, depth + 1);
        case VMF_COND: return vmf_eq(P, x.a, y.a, depth + 1) && vmf_eq(P, x.b, y.b, depth + 1) && vmf_eq(P, x.c, y.c, depth + 1);
    }
    return false;
}

static u16 vmf_not(VmFilterPlan* P, u16 a) {
    if (a >= P->nnodes) return 0xFFFF;
    const VmFNode& x = P->nodes[a];
    if (x.kind == VMF_FALSE) return vmf_add(P, { VMF_TRUE, 0, 0, 0, 0, NONE });
    if (x.kind == VMF_TRUE) return vmf_add(P, { VMF_FALSE, 0, 0, 0, 0, NONE });
    if (x.kind == VMF_NOT) return x.a;
    if (x.kind == VMF_VAL) return vmf_add(P, { VMF_VAL, (u8)!x.neg, 0, 0, 0, x.val });
    return vmf_add(P, { VMF_NOT, 0, a, 0, 0, NONE });
}

static u16 vmf_cond(VmFilterPlan* P, u16 c, u16 t, u16 e) {
    if (c >= P->nnodes || t >= P->nnodes || e >= P->nnodes) return 0xFFFF;
    const VmFNodeKind ck = P->nodes[c].kind, tk = P->nodes[t].kind, ek = P->nodes[e].kind;
    if (ck == VMF_TRUE) return t;
    if (ck == VMF_FALSE) return e;
    if (vmf_eq(P, t, e)) return t;
    if (tk == VMF_TRUE && ek == VMF_FALSE) return c;
    if (tk == VMF_FALSE && ek == VMF_TRUE) return vmf_not(P, c);
    if (ek == VMF_FALSE) return vmf_add(P, { VMF_AND, 0, c, t, 0, NONE });
    if (tk == VMF_TRUE) return vmf_add(P, { VMF_OR, 0, c, e, 0, NONE });
    if (tk == VMF_FALSE) {
        const u16 nc = vmf_not(P, c);
        return nc == 0xFFFF ? 0xFFFF : vmf_add(P, { VMF_AND, 0, nc, e, 0, NONE });
    }
    if (ek == VMF_TRUE) {
        const u16 nc = vmf_not(P, c);
        return nc == 0xFFFF ? 0xFFFF : vmf_add(P, { VMF_OR, 0, nc, t, 0, NONE });
    }
    // Factor common arms from short-circuit diamonds: `A ? X : (B && X)` -> `(A || B) && X`, `A ? (B || X) : X` -> `(A && B) || X`
    if (ek == VMF_AND && vmf_eq(P, t, P->nodes[e].b)) {
        const u16 lhs = vmf_add(P, { VMF_OR, 0, c, P->nodes[e].a, 0, NONE });
        return lhs == 0xFFFF ? 0xFFFF : vmf_add(P, { VMF_AND, 0, lhs, t, 0, NONE });
    }
    if (tk == VMF_OR && vmf_eq(P, e, P->nodes[t].b)) {
        const u16 lhs = vmf_add(P, { VMF_AND, 0, c, P->nodes[t].a, 0, NONE });
        return lhs == 0xFFFF ? 0xFFFF : vmf_add(P, { VMF_OR, 0, lhs, e, 0, NONE });
    }
    return vmf_add(P, { VMF_COND, 0, c, t, e, NONE });
}

static bool vm_filter_analyze(OutState* O, const VmHandler& h, u32 fstart, u32 fend, u32 h_var, bool h_ex_inl, VmFilterPlan* plan) {
    *plan = {};
    plan->bound_var = NONE;
    plan->root = 0xFFFF;
    if (fend <= fstart || fend - fstart > VMF_MAX_BLKS) return false;
    PirFunc* f = O->f;
    const u32 nf = fend - fstart;
    auto pos_in_f = [&](u32 b) -> u32 {
        const u32 p = b < O->pos_of.count ? O->pos_of.data[b] : NONE;
        return p != NONE && p >= fstart && p < fend ? p - fstart : NONE;
    };
    auto is_intrin_named = [&](const PirOp& op, const char* nm) -> bool {
        return op.kind == P_INTRIN && op.aux2 < f->names.count && !strcmp(f->names.data[op.aux2], nm);
    };

    u32 ef_op[VMF_MAX_BLKS], ef_val[VMF_MAX_BLKS], term_op[VMF_MAX_BLKS];
    u32 succ0[VMF_MAX_BLKS], succ1[VMF_MAX_BLKS];
    u8 nsucc[VMF_MAX_BLKS];
    u32 any_ef = 0;
    for (u32 idx = 0; idx < nf; ++idx) {
        ef_op[idx] = ef_val[idx] = term_op[idx] = succ0[idx] = succ1[idx] = NONE;
        nsucc[idx] = 0;
        const u32 b = O->order.data[fstart + idx];
        const PirBlock& B = f->blocks.data[b];
        if (idx > 0) {
            for (u32 p = 0; p < B.npred; ++p) {
                const u32 pb = f->preds.data[B.pred + p];
                if (O->pos_of.data[pb] == NONE || !edge_live(O, pb, b)) continue;
                if (pos_in_f(pb) == NONE) return false;
            }
        }
        const int cb = const_branch(O, b);
        for (u32 k = 0; k + B.neh < B.nsucc; ++k) {
            if (cb >= 0 && (int)k != cb) continue;
            if (!succ_live(O, b, k)) continue;
            const u32 s = f->succs.data[B.succ + k];
            const u32 si = pos_in_f(s);
            if (si == NONE || si <= idx) return false;          // must stay inside F and be acyclic (strict forward DAG)
            if (nsucc[idx] == 0) succ0[idx] = si;
            else if (nsucc[idx] == 1) succ1[idx] = si;
            else return false;
            ++nsucc[idx];
        }
        for (u32 k = 0; k < B.count; ++k) {
            const u32 oi = f->order.data[B.first + k];
            if (!live_op(O, oi)) continue;
            const PirOp& op = f->ops.data[oi];
            if (is_intrin_named(op, "__endfilter")) {
                if (ef_op[idx] != NONE || op.nsrc < 1) return false;
                ef_op[idx] = oi;
                ef_val[idx] = op.src[0];
                ++any_ef;
                continue;
            }
            if (is_intrin_named(op, "__exception")) continue;
            switch (op.kind) {
                case P_NOP: case P_PHI: case P_BRANCH: break;
                case P_CBRANCH:
                    if (nsucc[idx] == 2) term_op[idx] = oi;
                    break;
                case P_STORE: case P_FSTORE: case P_ASTORE: case P_THROW: case P_MONITOR:
                case P_SWITCH: case P_JMPIND: case P_RET:
                    return false;
                case P_CALL: case P_MCALL: case P_NEW: case P_INTRIN:
                    if (op.dst == NONE || !f->vals.data[op.dst].uses) return false;
                    break;
                default: break;
            }
        }
        if (ef_op[idx] != NONE) {
            if (nsucc[idx] != 0) return false;
        } else {
            if (nsucc[idx] == 0 || (nsucc[idx] == 2 && term_op[idx] == NONE)) return false;
        }
    }
    if (!any_ef) return false;

    auto strip_copy_in_f = [&](u32 v) -> u32 {
        for (u32 hop = 0; hop < 8 && is_ssa(O, v); ++hop) {
            const PirOp* d = pir_def(f, v);
            if (!d || d->kind != P_COPY || pos_in_f(d->block) == NONE || d->nsrc < 1) break;
            v = d->src[0];
        }
        return v;
    };

    // Detect entry `__exception()` and optional Roslyn `isinst T; dup; brfalse; stloc e`
    const u32 fb = O->order.data[fstart];
    u32 v_exc = NONE, exc_var = NONE;
    {
        const PirBlock& FB = f->blocks.data[fb];
        for (u32 k = 0; k < FB.count; ++k) {
            const u32 oi = f->order.data[FB.first + k];
            if (!live_op(O, oi)) continue;
            const PirOp& op = f->ops.data[oi];
            if (is_intrin_named(op, "__exception") && op.dst != NONE) {
                v_exc = op.dst;
                if (!O->inl.data[v_exc]) exc_var = var_of(O, v_exc);
                break;
            }
        }
        if (v_exc != NONE && exc_var == NONE) {
            for (u32 k = 0; k < FB.count; ++k) {
                const u32 oi = f->order.data[FB.first + k];
                if (!live_op(O, oi)) continue;
                const PirOp& op = f->ops.data[oi];
                if (op.kind == P_COPY && op.dst != NONE && !O->inl.data[op.dst] && strip_copy_in_f(op.src[0]) == v_exc) {
                    exc_var = var_of(O, op.dst);
                    if (exc_var != NONE) break;
                }
            }
        }
    }

    bool has_isinst = false;
    u32 isinst_val = NONE, isinst_var = NONE, isinst_nonnull = NONE, isinst_null = NONE;
    char isinst_type[128] = {};
    if (!h.type[0] && v_exc != NONE && nsucc[0] == 2 && term_op[0] != NONE && f->vm && f->vm->insn_name) {
        const u32 cond = f->ops.data[term_op[0]].src[0];
        u32 tested = cond, nn_idx = succ0[0], nu_idx = succ1[0];
        if (is_ssa(O, cond)) {
            const PirOp* cd = pir_def(f, cond);
            if (cd && (cd->kind == P_EQ || cd->kind == P_NE) && cd->nsrc >= 2) {
                const u32 a = cd->src[0], b = cd->src[1];
                if (pir_is_int(f, b) && f->vals.data[b].c == 0) {
                    tested = a;
                    if (cd->kind == P_EQ) { nn_idx = succ1[0]; nu_idx = succ0[0]; }
                } else if (pir_is_int(f, a) && f->vals.data[a].c == 0) {
                    tested = b;
                    if (cd->kind == P_EQ) { nn_idx = succ1[0]; nu_idx = succ0[0]; }
                }
            }
        }
        const u32 base = strip_copy_in_f(tested);
        const PirOp* id = is_ssa(O, base) ? pir_def(f, base) : nullptr;
        if (id && id->kind == P_INSTOF && id->aux == 0 && id->block == fb && id->nsrc >= 2 &&
            strip_copy_in_f(pir_srcs(f, id)[1]) == v_exc &&
            f->vm->insn_name(f, id->addr, VIN_TYPE, isinst_type, sizeof(isinst_type)) && isinst_type[0]) {
            u32 bv = !O->inl.data[base] ? var_of(O, base) : NONE;
            if (bv == NONE && !O->inl.data[tested]) bv = var_of(O, tested);
            if (bv == NONE) {
                const u32 check_blks[2] = { fb, O->order.data[fstart + nn_idx] };
                for (u32 cb_i = 0; cb_i < 2 && bv == NONE; ++cb_i) {
                    const PirBlock& CB = f->blocks.data[check_blks[cb_i]];
                    for (u32 k = 0; k < CB.count; ++k) {
                        const u32 oi = f->order.data[CB.first + k];
                        if (!live_op(O, oi)) continue;
                        const PirOp& op = f->ops.data[oi];
                        if (op.kind == P_COPY && op.dst != NONE && !O->inl.data[op.dst] && strip_copy_in_f(op.src[0]) == base) {
                            bv = var_of(O, op.dst);
                            if (bv != NONE) break;
                        }
                    }
                }
            }
            if ((bv == NONE || h_var == NONE || bv == h_var) && !(bv != NONE && h_ex_inl)) {
                has_isinst = true;
                isinst_val = base;
                isinst_var = bv != NONE ? bv : h_var;
                isinst_nonnull = nn_idx;
                isinst_null = nu_idx;
            }
        }
    }

    // Symbolic DAG evaluator over [fstart, fend) using predecessor path `pred_of` to resolve P_PHI arms
    u32 pred_of[VMF_MAX_BLKS];
    for (u32 idx = 0; idx < nf; ++idx) pred_of[idx] = NONE;

    auto resolve_val = [&](u32 v, const u32* pmap) -> u16 {
        bool neg = false;
        for (u32 hop = 0; hop < 16; ++hop) {
            if (pir_is_int(f, v)) {
                const bool truth = f->vals.data[v].c != 0;
                return vmf_add(plan, { (truth != neg) ? VMF_TRUE : VMF_FALSE, 0, 0, 0, 0, NONE });
            }
            if (!is_ssa(O, v)) break;
            const PirOp* d = pir_def(f, v);
            if (!d || pos_in_f(d->block) == NONE) break;
            if (d->kind == P_COPY && d->nsrc >= 1) { v = d->src[0]; continue; }
            if (d->kind == P_PHI) {
                const u32 pi = pos_in_f(d->block);
                const u32 inc = pmap[pi];
                if (inc == NONE) return 0xFFFF;
                const PirBlock& PB = f->blocks.data[d->block];
                const u32* ps = pir_srcs(f, d);
                u32 found = NONE;
                for (u32 k = 0; k < PB.npred && k < d->nsrc; ++k)
                    if (f->preds.data[PB.pred + k] == inc) { found = ps[k]; break; }
                if (found == NONE) return 0xFFFF;
                v = found;
                continue;
            }
            if ((d->kind == P_ZEXT || d->kind == P_SEXT || d->kind == P_TRUNC) && d->nsrc >= 1 && is_ssa(O, d->src[0])) {
                const PirOp* inner = pir_def(f, d->src[0]);
                if (inner && (inner->kind == P_PHI || inner->kind == P_COPY) && pos_in_f(inner->block) != NONE) {
                    v = d->src[0];
                    continue;
                }
            }
            if ((d->kind == P_EQ || d->kind == P_NE) && d->nsrc >= 2) {
                u32 other = NONE;
                if (pir_is_int(f, d->src[1]) && f->vals.data[d->src[1]].c == 0) other = d->src[0];
                else if (pir_is_int(f, d->src[0]) && f->vals.data[d->src[0]].c == 0) other = d->src[1];
                if (other != NONE && is_ssa(O, other)) {
                    const PirOp* inner = pir_def(f, other);
                    if (inner && (inner->kind == P_PHI || inner->kind == P_COPY) && pos_in_f(inner->block) != NONE) {
                        if (d->kind == P_EQ) neg = !neg;
                        v = other;
                        continue;
                    }
                }
            }
            break;
        }
        return vmf_add(plan, { VMF_VAL, (u8)neg, 0, 0, 0, v });
    };

    auto eval_blk = [&](auto& self, u32 idx, u32* pmap, u32 depth) -> u16 {
        if (depth > VMF_MAX_BLKS || idx >= nf) return 0xFFFF;
        if (ef_op[idx] != NONE) return resolve_val(ef_val[idx], pmap);
        const u32 b = O->order.data[fstart + idx];
        if (nsucc[idx] == 1) {
            pmap[succ0[idx]] = b;
            return self(self, succ0[idx], pmap, depth + 1);
        }
        const u16 cn = resolve_val(f->ops.data[term_op[idx]].src[0], pmap);
        if (cn == 0xFFFF) return 0xFFFF;
        if (plan->nodes[cn].kind == VMF_TRUE) {
            pmap[succ0[idx]] = b;
            return self(self, succ0[idx], pmap, depth + 1);
        }
        if (plan->nodes[cn].kind == VMF_FALSE) {
            pmap[succ1[idx]] = b;
            return self(self, succ1[idx], pmap, depth + 1);
        }
        pmap[succ0[idx]] = b;
        const u16 tn = self(self, succ0[idx], pmap, depth + 1);
        if (tn == 0xFFFF) return 0xFFFF;
        pmap[succ1[idx]] = b;
        const u16 en = self(self, succ1[idx], pmap, depth + 1);
        if (en == 0xFFFF) return 0xFFFF;
        return vmf_cond(plan, cn, tn, en);
    };

    bool used_isinst = false;
    u16 root = 0xFFFF;
    if (has_isinst) {
        pred_of[isinst_null] = fb;
        const u16 nn = eval_blk(eval_blk, isinst_null, pred_of, 1);
        if (nn != 0xFFFF && plan->nodes[nn].kind == VMF_FALSE) {
            plan->nnodes = 0;
            for (u32 idx = 0; idx < nf; ++idx) pred_of[idx] = NONE;
            pred_of[isinst_nonnull] = fb;
            root = eval_blk(eval_blk, isinst_nonnull, pred_of, 1);
            if (root != 0xFFFF) {
                used_isinst = true;
                snprintf(plan->catch_type, sizeof(plan->catch_type), "%s", isinst_type);
                plan->bound_var = isinst_var;
            }
        }
    }
    if (!used_isinst) {
        plan->nnodes = 0;
        for (u32 idx = 0; idx < nf; ++idx) pred_of[idx] = NONE;
        root = eval_blk(eval_blk, 0, pred_of, 0);
        if (root == 0xFFFF) return false;
        plan->bound_var = (exc_var != NONE && (h_var == NONE || h_var == exc_var) && !h_ex_inl) ? exc_var : h_var;
    }
    plan->root = root;

    // Stateful escape check: reject if any variable other than `bound_var` written inside F is read outside F,
    // or if `bound_var` is overwritten by anything other than `__exception` / `isinst` / copies thereof.
    u32 wvars[32];
    u32 nwvars = 0;
    auto add_wvar = [&](u32 w) -> bool {
        if (w == NONE) return true;
        for (u32 k = 0; k < nwvars; ++k) if (wvars[k] == w) return true;
        if (nwvars >= 32) return false;
        wvars[nwvars++] = w;
        return true;
    };
    for (u32 idx = 0; idx < nf; ++idx) {
        const u32 b = O->order.data[fstart + idx];
        const PirBlock& B = f->blocks.data[b];
        for (u32 k = 0; k < B.count; ++k) {
            const u32 oi = f->order.data[B.first + k];
            if (!live_op(O, oi)) continue;
            const PirOp& op = f->ops.data[oi];
            if (op.dst == NONE || is_mem(O, op.dst)) continue;
            const u32 w = !O->inl.data[op.dst] ? var_of(O, op.dst) : NONE;
            if (w == NONE) continue;
            if (w == plan->bound_var) {
                const bool ok_bind = is_intrin_named(op, "__exception") ||
                                     (used_isinst && op.dst == isinst_val) ||
                                     (op.kind == P_COPY && op.nsrc >= 1 &&
                                      (strip_copy_in_f(op.src[0]) == v_exc || (used_isinst && strip_copy_in_f(op.src[0]) == isinst_val)));
                if (!ok_bind) return false;
            } else if (!add_wvar(w)) {
                return false;
            }
        }
        for (u32 c = O->copy_first.data[b]; c < O->copies.count && O->copies.data[c].pred == b; ++c) {
            const u32 dr = O->copies.data[c].dst_root;
            const u32 w = dr < O->rootvar.count ? O->rootvar.data[dr] : NONE;
            if (w == plan->bound_var && w != NONE) return false;
            if (!add_wvar(w)) return false;
        }
    }
    for (u32 p = 0; p < O->order.count; ++p) {
        if (p >= fstart && p < fend) continue;
        const u32 b = O->order.data[p];
        const PirBlock& B = f->blocks.data[b];
        for (u32 k = 0; k < B.count; ++k) {
            const u32 oi = f->order.data[B.first + k];
            if (!live_op(O, oi)) continue;
            const PirOp& op = f->ops.data[oi];
            const u32* s = pir_srcs(f, &op);
            for (u32 m = 0; m < op.nsrc; ++m) {
                const u32 sv = s[m];
                if (sv == NONE || is_mem(O, sv) || !is_ssa(O, sv)) continue;
                const PirOp* sd = pir_def(f, sv);
                if (sd && pos_in_f(sd->block) != NONE && (plan->bound_var == NONE || var_of(O, sv) != plan->bound_var))
                    return false;
                if (nwvars) {
                    const u32 w = var_of(O, sv);
                    for (u32 q = 0; q < nwvars; ++q) if (wvars[q] == w) return false;
                }
            }
        }
        if (nwvars) {
            for (u32 c = O->copy_first.data[b]; c < O->copies.count && O->copies.data[c].pred == b; ++c) {
                const u32 w = var_of(O, O->copies.data[c].src);
                for (u32 q = 0; q < nwvars; ++q) if (wvars[q] == w) return false;
            }
        }
    }

    // Validate all VMF_VAL operands reachable from `root`, collect temp SSA values to temporarily inline while emitting,
    // and ensure no call/intrinsic inside F would be evaluated more than once.
    u32 call_ops[VMF_MAX_INL];
    u32 n_calls = 0;
    auto check_val = [&](auto& self, u32 v, u32 depth) -> bool {
        if (depth > 32) return false;
        if (v == NONE || is_mem(O, v) || pir_is_const(f, v) || !is_ssa(O, v)) return true;
        if (plan->bound_var != NONE && !O->inl.data[v] && var_of(O, v) == plan->bound_var) return true;
        const PirOp* d = pir_def(f, v);
        if (!d || pos_in_f(d->block) == NONE) return true;
        if (d->kind == P_PHI || d->kind == P_UNDEF) return false;
        if (is_intrin_named(*d, "__exception")) {
            if (plan->bound_var != NONE) return false;
            plan->need_ex = true;
            if (!O->inl.data[v]) {
                bool dup = false;
                for (u32 k = 0; k < plan->n_temp_inl; ++k) if (plan->temp_inl[k] == v) { dup = true; break; }
                if (!dup) {
                    if (plan->n_temp_inl >= VMF_MAX_INL) return false;
                    plan->temp_inl[plan->n_temp_inl++] = v;
                }
            }
            return true;
        }
        if (d->kind == P_CALL || d->kind == P_MCALL || d->kind == P_NEW || d->kind == P_INTRIN) {
            const u32 oi = (u32)(d - f->ops.data);
            for (u32 k = 0; k < n_calls; ++k) if (call_ops[k] == oi) return false;   // never duplicate a call
            if (n_calls >= VMF_MAX_INL) return false;
            call_ops[n_calls++] = oi;
        }
        if (!O->inl.data[v]) {
            bool dup = false;
            for (u32 k = 0; k < plan->n_temp_inl; ++k) if (plan->temp_inl[k] == v) { dup = true; break; }
            if (!dup) {
                if (plan->n_temp_inl >= VMF_MAX_INL) return false;
                plan->temp_inl[plan->n_temp_inl++] = v;
            }
        }
        const u32* s = pir_srcs(f, d);
        for (u32 m = 0; m < d->nsrc; ++m)
            if (!self(self, s[m], depth + 1)) return false;
        return true;
    };
    auto check_node = [&](auto& self, u16 id, u32 depth) -> bool {
        if (id >= plan->nnodes || depth > 32) return false;
        const VmFNode& n = plan->nodes[id];
        switch (n.kind) {
            case VMF_FALSE: case VMF_TRUE: return true;
            case VMF_VAL: return check_val(check_val, n.val, 0);
            case VMF_NOT: return self(self, n.a, depth + 1);
            case VMF_AND: case VMF_OR: return self(self, n.a, depth + 1) && self(self, n.b, depth + 1);
            case VMF_COND: return self(self, n.a, depth + 1) && self(self, n.b, depth + 1) && self(self, n.c, depth + 1);
        }
        return false;
    };
    if (!check_node(check_node, plan->root, 0)) return false;
    if (plan->need_ex && (plan->bound_var != NONE || h_var != NONE)) return false;
    plan->ok = true;
    return true;
}

static void vm_filter_emit(OutState* O, const VmFilterPlan* plan) {
    PirFunc* f = O->f;
    u8 saved_inl[VMF_MAX_INL];
    for (u32 k = 0; k < plan->n_temp_inl; ++k) {
        const u32 v = plan->temp_inl[k];
        saved_inl[k] = O->inl.data[v];
        O->inl.data[v] = 1;
    }
    auto emit_val = [&](u32 v, bool neg, int ctx) {
        PirOp* d = v < O->nvals && O->inl.data[v] ? pir_def(f, v) : nullptr;
        if (neg && d && ((d->kind >= P_EQ && d->kind <= P_SGE) || d->kind == P_FEQ || d->kind == P_FNE)) {
            static const u16 inv[] = { P_NE, P_EQ, P_UGE, P_UGT, P_ULE, P_ULT, P_SGE, P_SGT, P_SLE, P_SLT };
            const u16 k = d->kind;
            d->kind = k == P_FEQ ? P_FNE : k == P_FNE ? P_FEQ : inv[k - P_EQ];
            ex(O, v, ctx);
            d->kind = k;
            return;
        }
        if (neg && d && d->kind == P_LNOT) {
            const u32 x = d->src[0];
            const PirOp* dx = is_ssa(O, x) && O->inl.data[x] ? pir_def(f, x) : nullptr;
            const bool truth = dx && (pir_is_compare(dx->kind) || dx->kind == P_LNOT || dx->kind == P_LAND || dx->kind == P_LOR);
            if (truth) { ex(O, x, ctx); return; }
            const bool p = PR_EQ > ctx;
            open(O, p);
            ex(O, x, PR_EQ);
            sp(O); tok(O, DTK_PUNCT, "!="); sp(O);
            tok(O, DTK_NUMBER, "0");
            close(O, p);
            return;
        }
        if (neg) {
            const bool p = PR_UNARY > ctx;
            open(O, p);
            tok(O, DTK_PUNCT, "!");
            ex(O, v, PR_UNARY);
            close(O, p);
            return;
        }
        ex(O, v, ctx);
    };
    auto emit_node = [&](auto& self, u16 id, int ctx) -> void {
        const VmFNode& n = plan->nodes[id];
        switch (n.kind) {
            case VMF_FALSE: tok(O, DTK_KEYWORD, "false"); break;
            case VMF_TRUE: tok(O, DTK_KEYWORD, "true"); break;
            case VMF_VAL: emit_val(n.val, n.neg != 0, ctx); break;
            case VMF_NOT: {
                const bool p = PR_UNARY > ctx;
                open(O, p);
                tok(O, DTK_PUNCT, "!");
                self(self, n.a, PR_UNARY);
                close(O, p);
                break;
            }
            case VMF_AND: {
                const bool p = PR_LAND > ctx;
                open(O, p);
                self(self, n.a, PR_LAND);
                sp(O); tok(O, DTK_PUNCT, "&&"); sp(O);
                self(self, n.b, PR_LAND);
                close(O, p);
                break;
            }
            case VMF_OR: {
                const bool p = PR_LOR > ctx;
                open(O, p);
                self(self, n.a, PR_LOR);
                sp(O); tok(O, DTK_PUNCT, "||"); sp(O);
                self(self, n.b, PR_LOR);
                close(O, p);
                break;
            }
            case VMF_COND: {
                const bool p = PR_COND > ctx;
                open(O, p);
                self(self, n.a, PR_COND - 1);
                sp(O); tok(O, DTK_PUNCT, "?"); sp(O);
                self(self, n.b, PR_COND - 1);
                sp(O); tok(O, DTK_PUNCT, ":"); sp(O);
                self(self, n.c, PR_COND);
                close(O, p);
                break;
            }
        }
    };
    emit_node(emit_node, plan->root, PR_ASSIGN);
    for (u32 k = 0; k < plan->n_temp_inl; ++k) O->inl.data[plan->temp_inl[k]] = saved_inl[k];
}

// Run of order positions [p, end) that a handler entered at block hb covers (contiguous, dominated by hb).
static u32 vm_handler_end(OutState* O, u32 p, u32 hi, u32 hb) {
    u32 e = p;
    while (e < hi && pir_dominates(O->f, hb, O->order.data[e])) ++e;
    return e;
}

// Moves the blocks of [at, hi) that `entry` dominates (a handler laid out apart, or interleaved with other code) to
// position `at`, keeping their relative order and the rest's. False when entry is not in [at, hi).
static bool vm_gather_handler(OutState* O, u32 at, u32 hi, u32 entry) {
    const u32 p = O->pos_of.data[entry];
    if (p == NONE || p < at || p >= hi) return false;
    if (p == at && vm_handler_end(O, at, hi, entry) == hi) return true;
    Vec<u32> moved = {}, rest = {};
    for (u32 q = at; q < hi; ++q) {
        const u32 b = O->order.data[q];
        vec_push(pir_dominates(O->f, entry, b) ? &moved : &rest, b);
    }
    u32 w = at;
    for (u32 k = 0; k < moved.count; ++k) O->order.data[w++] = moved.data[k];
    for (u32 k = 0; k < rest.count; ++k) O->order.data[w++] = rest.data[k];
    for (u32 q = at; q < hi; ++q) O->pos_of.data[O->order.data[q]] = q;
    vec_free(&moved);
    vec_free(&rest);
    return true;
}

static u32 emit_vm_try(OutState* O, u32 r, u32 i, u32 best_end, u32 hi, u32 follow, u32 depth) {
    const TryReg t = O->tries.data[r];
    const bool again = t.done != 0;
    const u8 isa = O->f->vm ? O->f->vm->isa : ISA_COUNT;
    // the handlers follow the guarded blocks in this order (gathered there when laid out apart), each one contiguous
    u32 at = best_end + 1;
    u32 hstart[16], hend[16];
    const u32 nh = t.vm_count < 16 ? t.vm_count : 16;
    for (u32 k = 0; k < nh; ++k) {
        const VmHandler& h = O->vmh.data[t.vm_first + k];
        const u32 entry = h.filter != NONE ? h.filter : h.block;
        // Handler already emitted inline by an earlier contiguous run of a split Dalvik/JVM try: jump to its label
        if (h.hstart != NONE) { hstart[k] = hend[k] = NONE; continue; }
        // A handler that is also ordinary normal-flow code (d8 empty catch, Wasm try_table catch label): `catch { goto }`
        if (vm_handler_is_shared(O, h)) { hstart[k] = hend[k] = NONE; continue; }
        if (entry == NONE || at >= hi || (O->order.data[at] != entry && !vm_gather_handler(O, at, hi, entry))) {
            // For Wasm / Dalvik / JVM (or split re-emissions), emit `catch { goto loc_H; }` instead of dropping the try
            if (isa == ISA_WASM || isa == ISA_DALVIK || isa == ISA_JVM || again) {
                hstart[k] = hend[k] = NONE;
                continue;
            }
            return NONE;
        }
        if (h.filter != NONE && h.block != NONE) vm_gather_handler(O, vm_handler_end(O, at, hi, entry), hi, h.block);
        hstart[k] = at;
        at = vm_handler_end(O, at, hi, entry);
        if (h.filter != NONE && at < hi && O->order.data[at] == h.block) at = vm_handler_end(O, at, hi, h.block);
        hend[k] = at;
    }
    O->tries.data[r].open = 1;
    CTree* T = &O->T;
    const u32 after = at;
    const u32 exit = after < hi ? O->order.data[after] : follow;
    const u32 tn = nbegin(O, CS_TRY);
    run_of(O, tn, 0, [&] { tok(O, DTK_KEYWORD, "try"); });
    nend(O, tn);
    ct_push(T, tn);
    emit_range(O, i, best_end + 1, exit, false, depth + 1);
    ct_pop(T);
    for (u32 k = 0; k < nh; ++k) {
        VmHandler& hm = O->vmh.data[t.vm_first + k];
        const VmHandler h = hm;
        if (hstart[k] != NONE) {
            hm.hstart = hstart[k];
            hm.hend = hend[k];
        }
        bool ex_inl = false;                                     // the exception used inline: printed as `ex`
        u32 var = NONE;
        if (hm.saved) {
            var = hm.var;
            ex_inl = hm.var_inl != 0;
        } else {
            var = (h.kind == VEH_CATCH || h.kind == VEH_FILTER) && h.block != NONE ? vm_catch_var(O, h.block, &ex_inl) : NONE;
            hm.var = var;
            hm.var_inl = ex_inl ? 1 : 0;
            hm.saved = 1;
        }
        // Filter handling: 1-block fast path (`vm_filter_cond`) or multi-block DAG reconstruction (`vm_filter_analyze`)
        u32 fcond = NONE;
        u32 body_start = hstart[k];
        VmFilterPlan fplan = {};
        if (h.kind == VEH_FILTER && h.filter != NONE && hstart[k] != NONE && h.block != NONE) {
            const u32 fend = O->pos_of.data[h.block];
            if (fend == hstart[k] + 1 && fend < hend[k]) {
                fcond = vm_filter_cond(O, h.filter);
                if (fcond != NONE) {
                    if (var == NONE) var = vm_catch_var(O, h.filter);
                    body_start = fend;
                }
            }
            if (fcond == NONE && fend > hstart[k] && fend < hend[k] && vm_handler_end(O, fend, hend[k], h.block) == hend[k]) {
                if (vm_filter_analyze(O, h, hstart[k], fend, var, ex_inl, &fplan)) {
                    if (var == NONE && fplan.bound_var != NONE) var = fplan.bound_var;
                    if (var == NONE && fplan.need_ex) ex_inl = true;
                    body_start = fend;
                }
            }
        }
        if (var != NONE) O->vars.data[var].predecl = 1;         // declared by the catch clause
        const u32 hn = nbegin(O, CS_HANDLER);
        run_of(O, hn, 0, [&] {
            if (isa == ISA_WASM) {
                tok(O, DTK_KEYWORD, "catch");
                sp(O);
                tok(O, DTK_PUNCT, "(");
                if (h.type[0]) tok(O, DTK_TYPE, h.type);
                else tok(O, DTK_PUNCT, "...");
                tok(O, DTK_PUNCT, ")");
                return;
            }
            if (h.kind == VEH_FINALLY) { tok(O, DTK_KEYWORD, "finally"); return; }
            if (h.kind == VEH_FAULT) { tok(O, DTK_KEYWORD, "fault"); return; }
            tok(O, DTK_KEYWORD, "catch");
            const char* ctype = fplan.ok && fplan.catch_type[0] ? fplan.catch_type : h.type;
            const bool any = !ctype[0] || !strcmp(ctype, "Object") || !strcmp(ctype, "Throwable");
            if (!any || var != NONE || ex_inl) {
                sp(O);
                tok(O, DTK_PUNCT, "(");
                tok(O, DTK_TYPE, ctype[0] ? ctype : isa == ISA_CIL ? "object" : "Throwable");
                if (var != NONE) { sp(O); var_tok(O, var); }
                else if (ex_inl) { sp(O); tok(O, DTK_VAR, "ex"); }
                tok(O, DTK_PUNCT, ")");
            }
            if (h.kind == VEH_FILTER) {
                sp(O);
                tok(O, DTK_KEYWORD, "when");
                sp(O);
                tok(O, DTK_PUNCT, "(");
                if (fcond != NONE) ex(O, fcond, PR_ASSIGN);
                else if (fplan.ok) vm_filter_emit(O, &fplan);
                else tok(O, DTK_COMMENT, "/* filter below */");
                tok(O, DTK_PUNCT, ")");
            }
        });
        nend(O, hn);
        ct_push(T, hn);
        if (hstart[k] == NONE) {                                 // shared / split handler: jump there
            if (h.block != NONE && h.block != exit) gotoblk(O, h.block);
        } else {
            emit_range(O, body_start, hend[k], exit, false, depth + 1);
        }
        ct_pop(T);
    }
    O->tries.data[r].open = 0;
    O->tries.data[r].done = 1;
    return after;
}

// try / __try block for a region starting at order[i]. Returns the index after it, or NONE. A region that is not one
// single-entry run of blocks here (entered in the middle, or code of it laid out apart) prints as one try per run of
// its blocks, the later ones with a note instead of the handler again: labels inside take the jumps from outside.
static u32 emit_try(OutState* O, u32 lo, u32 i, u32 hi, u32 follow, u32 depth) {
    if (O->il) return NONE;
    const Analysis* a = O->f->an;
    u64 vm_tried = 0;
    u32 best = NONE, best_end = 0;
    for (;;) {
        // single-entry runs first for native tries; outermost (largest contiguous span) first for TRY_VM so an outer
        // Dalvik/JVM try wraps an inner try starting at the same block even when non-single-entry
        best = NONE;
        best_end = 0;
        bool best_single = false;
        for (u32 r = 0; r < O->tries.count; ++r) {
            if (r < 64 && (vm_tried & (1ull << r))) continue;
            TryReg& t = O->tries.data[r];
            if (t.open || !in_try(O, t, O->order.data[i])) continue;
            bool earlier = false;                   // the region began before this block (it could not open there)
            for (u32 k = lo; k < i && !earlier; ++k) earlier = in_try(O, t, O->order.data[k]);
            u32 j = i;
            while (j + 1 < hi && in_try(O, t, O->order.data[j + 1])) ++j;
            const bool single = !earlier && !t.done && region_ok(O, i, j + 1, NONE, ANY_EXIT, true);
            // a loop headed here that runs past the region comes first (the try then sits inside its body)
            bool loop_past = false;
            for (u32 k = j + 1; k < hi && !loop_past; ++k) loop_past = edge_live(O, O->order.data[k], O->order.data[i]);
            if (loop_past) continue;
            const bool better = best == NONE ||
                                (t.kind == TRY_VM
                                     ? (j > best_end || (j == best_end && single > best_single))
                                     : (single > best_single || (single == best_single && j > best_end)));
            if (better) {
                best = r;
                best_end = j;
                best_single = single;
            }
        }
        if (best == NONE) return NONE;
        if (O->tries.data[best].kind == TRY_VM) {
            const u32 res = emit_vm_try(O, best, i, best_end, hi, follow, depth);
            if (res != NONE) return res;
            if (best < 64) { vm_tried |= 1ull << best; continue; }
            return NONE;
        }
        break;
    }
    O->tries.data[best].open = 1;
    const TryReg t = O->tries.data[best];
    const bool again = t.done != 0;                 // the handler printed with an earlier piece
    // Gather any intra-function native handler / landing-pad blocks owned by this TryReg right after `best_end`
    // (mirroring emit_vm_try) so they emit inline inside CS_HANDLER instead of `// handler: loc_...`.
    u32 at = best_end + 1;
    u32 hstart[16], hend[16];
    u32 nh = 0;
    if (!again) {
        auto try_gather = [&](Rva h, u32 idx) {
            hstart[idx] = hend[idx] = NONE;
            const u32 hb = native_handler_block(O, h);
            if (hb == NONE || at >= hi) return;
            // Only steal `hb` if it is not entered from outside the try or handler itself
            const PirBlock& HB = O->f->blocks.data[hb];
            for (u32 p = 0; p < HB.npred; ++p) {
                const u32 pb = O->f->preds.data[HB.pred + p];
                if (O->pos_of.data[pb] == NONE || !edge_live(O, pb, hb)) continue;
                if (!pir_dominates(O->f, hb, pb) && !in_try(O, t, pb)) return;
            }
            if (O->order.data[at] != hb && !vm_gather_handler(O, at, hi, hb)) return;
            hstart[idx] = at;
            at = vm_handler_end(O, at, hi, hb);
            hend[idx] = at;
        };
        if (t.kind == TRY_EXCEPT || t.kind == TRY_FINALLY) {
            nh = 1;
            try_gather(t.handler, 0);
        } else if (t.kind == TRY_ITANIUM) {
            nh = t.catch_count < 16 ? t.catch_count : 16;
            for (u32 c = 0; c < nh; ++c) hstart[c] = hend[c] = NONE;
            if (nh) try_gather(t.handler, 0);       // shared landing pad emitted in the first catch
        } else {
            nh = t.catch_count < 16 ? t.catch_count : 16;
            for (u32 c = 0; c < nh; ++c) try_gather(a->eh.catches[t.first_catch + c].handler, c);
        }
    }
    const u32 exit = at < hi ? O->order.data[at] : follow;
    CTree* T = &O->T;
    const u32 tn = nbegin(O, CS_TRY);
    run_of(O, tn, 0, [&] { tok(O, DTK_KEYWORD, t.kind == TRY_EXCEPT || t.kind == TRY_FINALLY ? "__try" : "try"); });
    nend(O, tn);
    ct_push(T, tn);
    emit_range(O, i, best_end + 1, exit, false, depth + 1);
    ct_pop(T);
    if (t.kind == TRY_EXCEPT || t.kind == TRY_FINALLY) {
        const u32 hn = nbegin(O, CS_HANDLER);
        run_of(O, hn, 0, [&] {
            tok(O, DTK_KEYWORD, t.kind == TRY_FINALLY ? "__finally" : "__except");
            if (t.kind == TRY_EXCEPT) {
                sp(O);
                tok(O, DTK_PUNCT, "(");
                if (t.filter != RVA_NONE) {
                    char nb[160];
                    if (an_func_at(a, t.filter) != NONE) tok(O, DTK_FUNC, decomp_name(O->dc, t.filter, true, nb, sizeof(nb)), t.filter);
                    else tokf(O, DTK_LABEL, t.filter, "loc_%llX", (unsigned long long)(O->f->prog->img.base + t.filter));
                } else {
                    tokf(O, DTK_NUMBER, NONE, "%d", t.filter_const);
                }
                tok(O, DTK_PUNCT, ")");
            }
        });
        nend(O, hn);
        ct_push(T, hn);
        if (again) handler_again(O);
        else if (nh && hstart[0] != NONE) emit_range(O, hstart[0], hend[0], exit, false, depth + 1);
        else handler_ref(O, t.handler, t.kind == TRY_FINALLY);
        ct_pop(T);
    } else {
        for (u32 c = 0; c < t.catch_count; ++c) {
            const EhCatch& ct = a->eh.catches[t.first_catch + c];
            char ty[160];
            catch_type(O, ct.type_desc, ty, sizeof(ty));
            const u32 hn = nbegin(O, CS_HANDLER);
            run_of(O, hn, 0, [&] {
                tok(O, DTK_KEYWORD, "catch");
                sp(O);
                tok(O, DTK_PUNCT, "(");
                tok(O, DTK_TYPE, ty);
                tok(O, DTK_PUNCT, ")");
            });
            nend(O, hn);
            ct_push(T, hn);
            if (again) handler_again(O);
            else if (c < nh && hstart[c] != NONE) emit_range(O, hstart[c], hend[c], exit, false, depth + 1);
            else if (t.kind == TRY_ITANIUM && c > 0 && nh && hstart[0] != NONE) handler_again(O);
            else handler_ref(O, t.kind == TRY_ITANIUM ? t.handler : ct.handler, false);
            ct_pop(T);
        }
    }
    O->tries.data[best].open = 0;
    O->tries.data[best].done = 1;
    return at;
}

// Regions that could not be printed as blocks keep a comment where they start.
static void eh_marker(OutState* O, u32 b) {
    if (O->il) return;
    const PirBlock& B = O->f->blocks.data[b];
    for (u32 r = 0; r < O->tries.count; ++r) {
        const TryReg& t = O->tries.data[r];
        if (t.done || t.open || !in_try(O, t, b)) continue;
        // a bytecode region whose handlers another printed try already shows (javac / d8 split ranges): no marker
        if (t.kind == TRY_VM) {
            bool shown = t.vm_count > 0;
            for (u32 k = 0; k < t.vm_count && shown; ++k) {
                const u32 hb = O->vmh.data[t.vm_first + k].block;
                bool found = false;
                for (u32 q = 0; q < O->tries.count && !found; ++q) {
                    const TryReg& d = O->tries.data[q];
                    if (q == r || !(d.done || d.open) || d.kind != TRY_VM) continue;
                    for (u32 j = 0; j < d.vm_count && !found; ++j) found = O->vmh.data[d.vm_first + j].block == hb;
                }
                shown = found;
            }
            if (shown) continue;
        }
        // first member block in address order
        bool starts = true;
        for (u32 k = 0; k < O->order.count && starts; ++k) {
            const u32 ob = O->order.data[k];
            starts = !(O->f->blocks.data[ob].start < B.start && in_try(O, t, ob));
        }
        if (!starts) continue;
        const u32 n = nbegin(O, CS_COMMENT);
        run_of(O, n, 0, [&] {
            tok(O, DTK_COMMENT, t.kind == TRY_EXCEPT || t.kind == TRY_FINALLY ? "// __try {  (EH region; not a single-entry block here)"
                                                                             : "// try {  (EH region; not a single-entry block here)");
        });
        nend(O, n);
    }
}

// Would the block print anything besides its terminator?
static bool block_has_statements(OutState* O, u32 b) {
    u8& known = O->has_stmts.data[b];
    if (known != 0xFF) return known != 0;
    PirFunc* f = O->f;
    const PirBlock& B = f->blocks.data[b];
    known = 0;
    for (u32 k = 0; k < B.count && !known; ++k) {
        const u32 oi = f->order.data[B.first + k];
        known = live_op(O, oi) && stmt_visible(O, oi);
    }
    return known != 0;
}

static u32 live_preds(const OutState* O, u32 b) {
    const PirFunc* f = O->f;
    const PirBlock& B = f->blocks.data[b];
    u32 n = 0;
    for (u32 k = 0; k < B.npred; ++k) {
        const u32 p = f->preds.data[B.pred + k];
        n += O->pos_of.data[p] != NONE && edge_live(O, p, b);
    }
    return n;
}

namespace {
// A chain of conditional branches read as one condition, folded left: ((c1 || c2) && c3) || c4 ...
struct CondChain {
    u32 term[8];
    bool neg[8];
    bool is_or[8];                  // connector before part k (k >= 1): || (else &&)
    u32 n;
    u32 t, f;                       // targets when the condition is true / false
    u32 consumed;                   // blocks after the first one that only test
};
}  // namespace

// At most `maxn` parts.
static void cond_chain(OutState* O, u32 i, u32 hi, CondChain* c, u32 maxn) {
    PirFunc* f = O->f;
    const u32 b = O->order.data[i];
    const PirBlock& B = f->blocks.data[b];
    c->term[0] = term_of(O, b);
    c->neg[0] = false;
    c->n = 1;
    c->t = f->succs.data[B.succ];
    c->f = f->succs.data[B.succ + 1];
    c->consumed = 0;
    u32 last = b;
    while (c->n < ARRAY_COUNT(c->term) && c->n < maxn && i + 1 + c->consumed < hi) {
        const u32 nb = O->order.data[i + 1 + c->consumed];
        const u32 nt = term_of(O, nb);
        const PirBlock& N = f->blocks.data[nb];
        if (nt == NONE || f->ops.data[nt].kind != P_CBRANCH || N.nsucc != 2 || const_branch(O, nb) >= 0) break;
        if (block_has_statements(O, nb)) break;
        // entered only from blocks of the chain (b, then the tests consumed so far)
        bool inside = true;
        for (u32 k = 0; k < N.npred && inside; ++k) {
            const u32 p = f->preds.data[N.pred + k];
            if (O->pos_of.data[p] == NONE || !edge_live(O, p, nb)) continue;
            const u32 pp = O->pos_of.data[p];
            inside = pp >= i && pp <= i + c->consumed;
        }
        if (!inside) break;
        if (has_copies(O, last, nb) || has_copies(O, nb, f->succs.data[N.succ]) || has_copies(O, nb, f->succs.data[N.succ + 1])) break;
        const u32 n0 = f->succs.data[N.succ], n1 = f->succs.data[N.succ + 1];
        bool is_or, neg, ok = false;
        if (c->f == nb) {               // false -> next test: c || d
            is_or = true;
            if (n0 == c->t) { neg = false; c->f = n1; ok = true; }
            else if (n1 == c->t) { neg = true; c->f = n0; ok = true; }
        } else if (c->t == nb) {        // true -> next test: c && d
            is_or = false;
            if (n1 == c->f) { neg = false; c->t = n0; ok = true; }
            else if (n0 == c->f) { neg = true; c->t = n1; ok = true; }
        }
        if (!ok) break;
        c->is_or[c->n] = is_or;
        c->term[c->n] = nt;
        c->neg[c->n] = neg;
        ++c->n;
        ++c->consumed;
        last = nb;
    }
}

// Prints the chain (negated with De Morgan when `negate`): parentheses close the left part where the connector
// changes.
static void chain_tok(OutState* O, const CondChain* c, bool negate) {
    for (u32 k = 2; k < c->n; ++k)
        if (c->is_or[k] != c->is_or[k - 1]) tok(O, DTK_PUNCT, "(");
    for (u32 k = 0; k < c->n; ++k) {
        if (k) {
            if (k >= 2 && c->is_or[k] != c->is_or[k - 1]) tok(O, DTK_PUNCT, ")");
            sp(O);
            tok(O, DTK_PUNCT, c->is_or[k] != negate ? "||" : "&&");
            sp(O);
        }
        cond_tok(O, c->term[k], c->neg[k] != negate);
    }
}

// order[lo, hi) is a switch body: every block is reached only from inside or from the switch block `sw`, and it is
// left only towards `exit`.
static bool switch_region_ok(OutState* O, u32 lo, u32 hi, u32 sw, u32 exit) {
    const PirFunc* f = O->f;
    for (u32 i = lo; i < hi; ++i) {
        const u32 b = O->order.data[i];
        const PirBlock& B = f->blocks.data[b];
        for (u32 k = 0; k < B.npred; ++k) {
            const u32 p = f->preds.data[B.pred + k];
            if (O->pos_of.data[p] == NONE || !edge_live(O, p, b) || in_range(O, p, lo, hi) || p == sw) continue;
            return false;
        }
        for (u32 k = 0; k < B.nsucc; ++k) {
            if (!succ_live(O, b, k)) continue;
            const u32 s = f->succs.data[B.succ + k];
            if (!in_range(O, s, lo, hi) && s != exit) return false;
        }
    }
    return true;
}

static void emit_range(OutState* O, u32 lo, u32 hi, u32 follow, bool no_loop_at_lo, u32 depth);

// Emits order[lo, hi) with `brk` / `cont` as the break / continue targets.
static void emit_scoped(OutState* O, u32 lo, u32 hi, u32 follow, bool no_loop, u32 brk, u32 cont, u32 depth) {
    const u32 ob = O->brk, oc = O->cont;
    O->brk = brk;
    O->cont = cont;
    emit_range(O, lo, hi, follow, no_loop, depth);
    O->brk = ob;
    O->cont = oc;
}

// Loop headed by order[i]: do-while, while or for (;;) with break / continue. Returns the index after the loop or NONE.
static u32 emit_loop(OutState* O, u32 lo, u32 i, u32 hi, u32 follow, u32 depth) {
    PirFunc* f = O->f;
    const u32 b = O->order.data[i];
    u32 j = NONE;
    for (u32 k = hi; k-- > i;)
        if (edge_live(O, O->order.data[k], b)) { j = k; break; }
    if (j == NONE) return NONE;
    const u32 latch = O->order.data[j];
    const u32 exit = j + 1 < hi ? O->order.data[j + 1] : follow;
    if (!region_ok(O, i, j + 1, NONE, ANY_EXIT, true)) return NONE;     // other exits stay gotos
    const u32 lt = term_of(O, latch);
    const PirBlock& L = f->blocks.data[latch];
    const u32* ls = f->succs.data + L.succ;
    const bool dowhile = lt != NONE && f->ops.data[lt].kind == P_CBRANCH && L.nsucc == 2 && const_branch(O, latch) < 0 &&
                         ((ls[0] == b && ls[1] == exit) || (ls[1] == b && ls[0] == exit)) && !has_copies(O, latch, b) &&
                         !has_copies(O, latch, exit);
    // while (c): the head only tests, one edge leaves the loop, the other enters the body that follows it
    const u32 ht = term_of(O, b);
    const PirBlock& H = f->blocks.data[b];
    // (the head itself is not printed, so it may only be entered from inside or by falling in from the block before)
    u32 outside = 0;
    bool falls_in = false;
    for (u32 k = 0; k < f->blocks.data[b].npred; ++k) {
        const u32 p = f->preds.data[f->blocks.data[b].pred + k];
        if (O->pos_of.data[p] == NONE || !edge_live(O, p, b) || in_range(O, p, i, j + 1)) continue;
        ++outside;
        falls_in |= i > 0 && O->pos_of.data[p] == i - 1;
    }
    const bool whilep = !dowhile && j > i && ht != NONE && f->ops.data[ht].kind == P_CBRANCH && H.nsucc == 2 &&
                        const_branch(O, b) < 0 && !block_has_statements(O, b) && (outside == 0 || (outside == 1 && falls_in)) &&
                        ((f->succs.data[H.succ] == exit && f->succs.data[H.succ + 1] == O->order.data[i + 1]) ||
                         (f->succs.data[H.succ + 1] == exit && f->succs.data[H.succ] == O->order.data[i + 1])) &&
                        !has_copies(O, b, f->succs.data[H.succ]) && !has_copies(O, b, f->succs.data[H.succ + 1]);
    CTree* T = &O->T;
    // a while's header prints as its condition: a jump to it from an inner loop (a continue of this one) needs the
    // label before the statement (kept only when something jumps there)
    if (whilep) label_line(O, b);
    const u32 n = nbegin(O, dowhile ? CS_DO : whilep ? CS_WHILE : CS_FOR);
    T->nodes.data[n].target = b;
    if (i != lo) T->nodes.data[n].flags |= CSF_BLANK;
    if (dowhile) {
        nend(O, n);
        ct_push(T, n);
        if (j > i) {
            emit_scoped(O, i, j, latch, true, exit, NONE, depth + 1);
            label_line(O, latch);
        } else {
            label_line(O, b);
        }
        const u32 ob = O->brk, oc = O->cont;
        O->brk = exit;
        O->cont = NONE;
        block_statements(O, latch);
        O->brk = ob;
        O->cont = oc;
        ct_pop(T);
        O->line_lo = RVA_NONE;
        O->line_hi = 0;
        run_of(O, n, 0, [&] { cond_tok(O, lt, ls[1] == b); });
        T->nodes.data[n].tlo = O->line_lo;
        T->nodes.data[n].thi = O->line_lo == RVA_NONE ? 0 : O->line_hi;
        if (O->inl_note != RVA_NONE) ++O->out->stats.inlined;
        O->inl_note = RVA_NONE;                     // (the closing line has no comment)
    } else if (whilep) {
        run_of(O, n, 0, [&] { cond_tok(O, ht, f->succs.data[H.succ] == exit); });
        run_of(O, n, 1, [&] { cond_tok(O, ht, f->succs.data[H.succ] != exit); });
        nend(O, n);
        ct_push(T, n);
        emit_scoped(O, i + 1, j + 1, b, false, exit, b, depth + 1);
        ct_pop(T);
    } else {
        nend(O, n);
        ct_push(T, n);
        emit_scoped(O, i, j + 1, b, true, exit, b, depth + 1);
        ct_pop(T);
    }
    return j + 1;
}

// Is a value of web `root` used on the edge b -> t (live into t, or a phi argument of t for b)?
static bool web_used_on_edge(OutState* O, u32 root, u32 b, u32 t) {
    PirFunc* f = O->f;
    const PirBlock& T = f->blocks.data[t];
    for (u32 x = root; x != NONE; x = O->next_member.data[x]) {
        const u32 c = O->cand_of.data[x];
        if (c != NONE && (O->live_in.data[(size_t)t * O->words + c / 64] >> (c % 64)) & 1) return true;
    }
    for (u32 p = 0; p < T.npred; ++p) {
        if (f->preds.data[T.pred + p] != b) continue;
        for (u32 k = 0; k < T.count; ++k) {
            const PirOp& op = f->ops.data[f->order.data[T.first + k]];
            if (!is_phi_prefix(op)) break;
            if (op.kind != P_PHI || (op.flags & OPF_DEAD) || p >= op.nsrc) continue;
            const u32 a = pir_srcs(f, &op)[p];
            if (is_ssa(O, a) && find(O, a) == root) return true;
        }
    }
    return false;
}

// The phi copies on the edges out of switch block b can't go on the edges (a switch has no place for them): they
// can go before the switch when every other target either gets the same copy or doesn't use that variable. Emits
// them when `emit`; false when they can't move (the caller prints the switch as case gotos with their copies).
static bool switch_copies(OutState* O, u32 b, bool emit, const u32* skip_dst, const u32* skip_src, u32 nskip) {
    PirFunc* f = O->f;
    const PirBlock& B = f->blocks.data[b];
    for (u32 i = 0; i < O->copies.count; ++i) {
        const EdgeCopy& c = O->copies.data[i];
        if (c.pred != b) continue;
        bool first = true;
        for (u32 j = 0; j < i && first; ++j)
            first = !(O->copies.data[j].pred == b && O->copies.data[j].dst_root == c.dst_root);
        if (!first) continue;
        bool skipped = false;
        for (u32 k = 0; k < nskip && !skipped; ++k)
            skipped = c.dst_root == skip_dst[k] && c.src == skip_src[k];
        if (skipped) continue;
        for (u32 k = 0; k < B.nsucc; ++k) {
            const u32 t = f->succs.data[B.succ + k];
            if (t == c.succ) continue;
            u32 other = NONE;
            for (u32 j = 0; j < O->copies.count && other == NONE; ++j)
                if (O->copies.data[j].pred == b && O->copies.data[j].succ == t && O->copies.data[j].dst_root == c.dst_root) other = j;
            if (other != NONE ? O->copies.data[other].src != c.src : web_used_on_edge(O, c.dst_root, b, t)) return false;
        }
        // the source must not read a variable another hoisted copy writes
        TreeInfo ti = {};
        tree_walk(O, c.src, &ti, 0);
        for (u32 j = 0; j < O->copies.count; ++j) {
            if (O->copies.data[j].pred != b || O->copies.data[j].dst_root == c.dst_root) continue;
            for (u32 k = 0; k < ti.nvars; ++k)
                if (ti.vars[k] == O->copies.data[j].dst_root) return false;
        }
        if (emit) {
            const u32 dv = O->rootvar.data[c.dst_root];
            if (dv != NONE) assign(O, dv, c.src);
        }
    }
    return true;
}

// Phi copies for a handler on the exception edges of block b (bytecode: the block's end state is the state where it
// throws, vl_jvm.cpp pieces): at the end of b, each one that no other successor's value of that variable needs.
static void eh_copies(OutState* O, u32 b, u32* done_dst, u32* done_src, u32* ndone) {
    PirFunc* f = O->f;
    const PirBlock& B = f->blocks.data[b];
    if (!B.neh || B.neh > B.nsucc) return;
    const u32* succ = f->succs.data + B.succ;
    auto is_eh = [&](u32 s) {
        for (u32 k = B.nsucc - B.neh; k < B.nsucc; ++k) if (succ[k] == s) return true;
        return false;
    };
    for (u32 i = 0; i < O->copies.count; ++i) {
        const EdgeCopy& c = O->copies.data[i];
        if (c.pred != b || !is_eh(c.succ)) continue;
        bool first = true;
        for (u32 j = 0; j < i && first; ++j)
            first = !(O->copies.data[j].pred == b && is_eh(O->copies.data[j].succ) && O->copies.data[j].dst_root == c.dst_root);
        if (!first) continue;
        bool safe = true;
        for (u32 k = 0; k < B.nsucc && safe; ++k) {
            const u32 t = succ[k];
            if (t == c.succ) continue;
            u32 other = NONE;
            for (u32 j = 0; j < O->copies.count && other == NONE; ++j)
                if (O->copies.data[j].pred == b && O->copies.data[j].succ == t && O->copies.data[j].dst_root == c.dst_root) other = j;
            safe = other != NONE ? O->copies.data[other].src == c.src : !web_used_on_edge(O, c.dst_root, b, t);
        }
        TreeInfo ti = {};
        tree_walk(O, c.src, &ti, 0);
        for (u32 j = 0; j < O->copies.count && safe; ++j) {
            if (O->copies.data[j].pred != b || O->copies.data[j].dst_root == c.dst_root) continue;
            for (u32 k = 0; k < ti.nvars; ++k) safe &= ti.vars[k] != O->copies.data[j].dst_root;
        }
        if (!safe) continue;
        const u32 dv = O->rootvar.data[c.dst_root];
        if (dv != NONE) {
            assign(O, dv, c.src);
            if (done_dst && done_src && ndone && *ndone < 64) {
                done_dst[*ndone] = c.dst_root;
                done_src[*ndone] = c.src;
                ++(*ndone);
            }
        }
    }
}

// switch with its case bodies inline. Returns the index after the switch or NONE.
static u32 emit_switch(OutState* O, u32 i, u32 hi, u32 follow, u32 depth) {
    PirFunc* f = O->f;
    const u32 b = O->order.data[i];
    const u32 t = term_of(O, b);
    if (t == NONE || (f->ops.data[t].kind != P_SWITCH && f->ops.data[t].kind != P_JMPIND)) return NONE;
    const PirIndirect* rec = nullptr;
    for (u32 k = 0; k < f->indirect.count; ++k)
        if (f->indirect.data[k].site == f->ops.data[t].addr && f->indirect.data[k].is_table && f->indirect.data[k].index != NONE)
            rec = &f->indirect.data[k];
    if (!rec || !rec->count) return NONE;
    const PirBlock& B = f->blocks.data[b];
    // case index -> block; all inside this range
    u32 first = NONE, last = 0;
    Vec<u32> cases = {};
    for (u32 c = 0; c < rec->count; ++c) {
        const Rva to = f->ind_targets.data[rec->first + c];
        u32 tb = NONE;
        for (u32 k = 0; k < B.nsucc; ++k)
            if (f->blocks.data[f->succs.data[B.succ + k]].start == to) tb = f->succs.data[B.succ + k];
        const u32 p = tb == NONE ? NONE : O->pos_of.data[tb];
        if (p == NONE || p <= i || p >= hi) { vec_free(&cases); return NONE; }
        vec_push(&cases, tb);
        if (p < first) first = p;
        if (p > last) last = p;
    }
    // a bytecode switch's own default target (out-of-range values): a case region of its own (`default:`, also when
    // holes in the table share it) or the block after the switch
    u32 dblk = NONE, dout = NONE;
    if (rec->has_dflt) {
        for (u32 k = 0; k < B.nsucc; ++k)
            if (f->blocks.data[f->succs.data[B.succ + k]].start == rec->dflt) dblk = f->succs.data[B.succ + k];
        if (dblk == NONE) { vec_free(&cases); return NONE; }
        const u32 p = O->pos_of.data[dblk];
        if (p != NONE && p > i && p < hi) {
            if (p < first) first = p;
            if (p > last) last = p;
        } else {
            dout = dblk;
            dblk = NONE;
        }
    }
    if (first != i + 1) { vec_free(&cases); return NONE; }
    // the body ends where every case region leaves to one block (the default target when that is outside)
    u32 end = NONE;
    for (u32 k = last + 1; k <= hi && end == NONE; ++k) {
        const u32 ex = k < hi ? O->order.data[k] : follow;
        if ((dout == NONE || ex == dout) && switch_region_ok(O, first, k, b, ex)) end = k;
    }
    if (end == NONE) { vec_free(&cases); return NONE; }
    const u32 exit = end < hi ? O->order.data[end] : follow;
    const u32 dflt = rec->has_dflt ? dblk : table_default(cases.data, cases.count);
    if (!switch_copies(O, b, false)) { vec_free(&cases); return NONE; }
    switch_copies(O, b, true);
    u32 sw_idx = rec->index;
    i64 case_base = rec->case_base;
    switch_index_base(O, b, rec, &sw_idx, &case_base);
    CTree* T = &O->T;
    const u32 sw = nbegin(O, CS_SWITCH);
    run_of(O, sw, 0, [&] { ex(O, sw_idx, PR_ASSIGN); });
    nend(O, sw);
    ct_push(T, sw);
    for (u32 p = first; p < end;) {
        // next case start after p
        u32 q = end;
        for (u32 c = 0; c <= cases.count; ++c) {
            const u32 hb = c < cases.count ? cases.data[c] : dflt;
            if (hb == NONE) continue;
            const u32 cp = O->pos_of.data[hb];
            if (cp > p && cp < q) q = cp;
        }
        const u32 head = O->order.data[p];
        u32 last = NONE;
        if (head == dflt && q == p + 1 && !block_has_statements(O, head) && f->blocks.data[head].nsucc == 1 &&
            f->succs.data[f->blocks.data[head].succ] == exit && !has_copies(O, head, exit)) {
            p = q;                                              // `default: break;`: leaving the switch says it
            continue;
        }
        if (head == dflt) {
            last = nbegin(O, CS_CASE);
            run_of(O, last, 0, [&] { default_tok(O, cases.data, cases.count, dflt, case_base); });
            nend(O, last);
        }
        const bool dll_reason = is_dll_reason(O, sw_idx);
        for (u32 c = 0; c < cases.count && head != dflt; ++c) {
            if (cases.data[c] != head) continue;
            last = nbegin(O, CS_CASE);
            const i64 case_val = case_base + (i64)c;
            const char* rn = (dll_reason && case_val >= 0) ? dll_reason_name((u64)case_val) : nullptr;
            run_of(O, last, 0, [&] {
                tok(O, DTK_KEYWORD, "case");
                sp(O);
                if (rn) tok(O, DTK_NUMBER, rn);
                else tokf(O, DTK_NUMBER, NONE, "%lld", (long long)case_val);
                tok(O, DTK_PUNCT, ":");
            });
            nend(O, last);
        }
        if (last == NONE) {
            last = nbegin(O, CS_CASE);
            run_of(O, last, 0, [&] { tok(O, DTK_COMMENT, "// (not a case target)"); });
            nend(O, last);
        }
        ct_push(T, last);
        emit_scoped(O, p, q, q < end ? O->order.data[q] : exit, false, exit, O->cont, depth + 1);
        ct_pop(T);
        p = q;
    }
    ct_pop(T);
    vec_free(&cases);
    return end;
}

// ---- switch from a compare tree ----

namespace {
struct CmpTest {
    u16 kind;                       // P_EQ .. P_SGE
    u32 x;                          // the base value compared (traced through P_ADD/P_SUB/P_COPY; may be a P_PHI)
    u32 raw_x;                      // the immediate operand of the compare op
    u64 k;                          // the constant
    i64 bias;                       // tested value is `(x - bias) & mask`
    u32 phi;                        // index in cmp_tree's affine phis, or NONE when directly on root base
    bool k_left;                    // `K op (x - bias)`
};
}  // namespace

// True if block `b` has a visible statement writing `var_of(O, v)` (other than defining `v` itself).
static bool var_clobbered_in_block(OutState* O, u32 b, u32 v) {
    const u32 vr = var_of(O, v);
    if (vr == NONE) return false;
    PirFunc* f = O->f;
    const PirBlock& B = f->blocks.data[b];
    for (u32 k = 0; k < B.count; ++k) {
        const u32 oi = f->order.data[B.first + k];
        if (!live_op(O, oi) || !stmt_visible(O, oi)) continue;
        const PirOp& op = f->ops.data[oi];
        if (op.dst != NONE && op.dst != v && var_of(O, op.dst) == vr) return true;
    }
    return false;
}

// Walk P_COPY / P_ZEXT / P_TRUNC(0) / P_ADD(y, const) / P_SUB(y, const) at width `size` to find `(base, bias)` such
// that `v == (base - bias) & mask`. Stops before P_PHI, non-affine ops, or root statements that mutate `base`.
static void trace_affine(OutState* O, u32 v, u32 size, u32 root_blk, u32* base_out, i64* bias_out) {
    PirFunc* f = O->f;
    u64 bias = 0;
    for (u32 steps = 0; steps < 32 && is_ssa(O, v); ++steps) {
        const PirOp* d = pir_def(f, v);
        if (!d) break;
        if (d->kind == P_ZEXT && d->nsrc >= 1 && d->size > size && d->size <= 8 && vsz(O, d->src[0]) == size) {
            const u32 s0 = pir_srcs(f, d)[0];
            if (!is_ssa(O, s0)) break;
            v = s0;
            continue;
        }
        if (d->kind == P_TRUNC && d->aux2 == 0 && d->nsrc >= 1 && d->size == size) {
            const u32 s0 = pir_srcs(f, d)[0];
            const PirOp* sd = is_ssa(O, s0) ? pir_def(f, s0) : nullptr;
            if (sd && (sd->kind == P_PHI || sd->kind == P_ZEXT) && vsz(O, s0) > size && vsz(O, s0) <= 8) {
                v = s0;
                continue;
            }
            break;
        }
        if (d->size != size) break;
        if (d->kind == P_COPY && d->nsrc >= 1) {
            const u32 s0 = pir_srcs(f, d)[0];
            if (!is_ssa(O, s0) || vsz(O, s0) != size) break;
            if (root_blk != NONE && d->block == root_blk && !O->inl.data[v]) {
                if (var_clobbered_in_block(O, root_blk, s0)) break;
                if (O->inl.data[s0]) {
                    TreeInfo ti = {};
                    tree_walk(O, s0, &ti, 0);
                    if (ti.side || ti.mem) break;
                }
            }
            v = s0;
            continue;
        }
        if ((d->kind == P_ADD || d->kind == P_SUB) && d->nsrc >= 2) {
            const u32* s = pir_srcs(f, d);
            u32 y = NONE, c = NONE;
            if (pir_is_int(f, s[1]) && is_ssa(O, s[0])) { y = s[0]; c = s[1]; }
            else if (d->kind == P_ADD && pir_is_int(f, s[0]) && is_ssa(O, s[1])) { y = s[1]; c = s[0]; }
            if (y == NONE || vsz(O, y) != size) break;
            if (root_blk != NONE && d->block == root_blk && !O->inl.data[v]) {
                if (var_clobbered_in_block(O, root_blk, y)) break;
                if (O->inl.data[y]) {
                    TreeInfo ti = {};
                    tree_walk(O, y, &ti, 0);
                    if (ti.side || ti.mem) break;
                }
            }
            const u64 k = (u64)pir_sext(f->vals.data[c].c, size);
            if (d->kind == P_SUB) bias += k;
            else bias -= k;
            v = y;
            continue;
        }
        break;
    }
    *base_out = v;
    *bias_out = (i64)bias;
}

// A conditional branch on `(x - bias) op K` (K an integer constant, x not) with the compare inlined into the branch.
static bool const_test(OutState* O, u32 b, CmpTest* ct, u32 root_blk = NONE) {
    PirFunc* f = O->f;
    const u32 t = term_of(O, b);
    if (t == NONE || f->ops.data[t].kind != P_CBRANCH || f->blocks.data[b].nsucc != 2 || const_branch(O, b) >= 0) return false;
    const u32 c = f->ops.data[t].src[0];
    if (!is_ssa(O, c) || !O->inl.data[c]) return false;
    const PirOp* d = pir_def(f, c);
    if (!d || d->kind < P_EQ || d->kind > P_SGE || d->nsrc < 2) return false;
    const u32* s = pir_srcs(f, d);
    const bool l = pir_is_int(f, s[0]), r = pir_is_int(f, s[1]);
    if (l == r) return false;
    const u32 rx = l ? s[1] : s[0];
    const u32 sz = vsz(O, rx);
    if (!sz || sz > 8) return false;
    u32 base = rx;
    i64 bias = 0;
    trace_affine(O, rx, sz, root_blk, &base, &bias);
    ct->kind = d->kind;
    ct->raw_x = rx;
    ct->x = base;
    ct->k = f->vals.data[l ? s[0] : s[1]].c;
    ct->bias = bias;
    ct->phi = NONE;
    ct->k_left = l;
    return true;
}

static bool test_holds(const CmpTest& ct, u64 v, i64 bias, u32 size) {
    const u64 mask = size >= 8 ? ~0ull : (1ull << (8 * size)) - 1;
    const u64 shifted = (v - (u64)bias) & mask;
    const u64 a = (ct.k_left ? ct.k : shifted) & mask, b = (ct.k_left ? shifted : ct.k) & mask;
    const i64 sa = pir_sext(a, size), sb = pir_sext(b, size);
    switch (ct.kind) {
        case P_EQ: return a == b;
        case P_NE: return a != b;
        case P_ULT: return a < b;
        case P_ULE: return a <= b;
        case P_UGT: return a > b;
        case P_UGE: return a >= b;
        case P_SLT: return sa < sb;
        case P_SLE: return sa <= sb;
        case P_SGT: return sa > sb;
        default: return sa >= sb;
    }
}

// order[lo, hi) holds case bodies: every block is reached only from inside or from the tree at order[tlo, thi), and
// it is left only towards `exit`.
static bool tree_region_ok(OutState* O, u32 lo, u32 hi, u32 tlo, u32 thi, u32 exit) {
    const PirFunc* f = O->f;
    for (u32 i = lo; i < hi; ++i) {
        const u32 b = O->order.data[i];
        const PirBlock& B = f->blocks.data[b];
        for (u32 k = 0; k < B.npred; ++k) {
            const u32 p = f->preds.data[B.pred + k];
            if (O->pos_of.data[p] == NONE || !edge_live(O, p, b) || in_range(O, p, lo, hi) || in_range(O, p, tlo, thi)) continue;
            return false;
        }
        for (u32 k = 0; k < B.nsucc; ++k) {
            if (!succ_live(O, b, k)) continue;
            const u32 s = f->succs.data[B.succ + k];
            if (!in_range(O, s, lo, hi) && s != exit) return false;
        }
    }
    return true;
}

static void case_tok(OutState* O, i64 v, bool chr, const char* enum_ty = nullptr, bool dll_reason = false) {
    if (dll_reason && v >= 0) {
        if (const char* rn = dll_reason_name((u64)v)) {
            tok(O, DTK_KEYWORD, "case");
            sp(O);
            tok(O, DTK_NUMBER, rn);
            tok(O, DTK_PUNCT, ":");
            return;
        }
    }
    char buf[384];
    if (enum_ty && enum_ty[0] && il2_enum_format(O, enum_ty, v, buf, sizeof(buf))) {
        // formatted as <EnumCName>_<Enumerant>
    } else if (chr && fold_on(O, DFO_CHAR) && v >= 0x20 && v < 0x7F) {
        if (v == '\'' || v == '\\') sfmt(buf, sizeof(buf), "'\\%c'", (char)v);
        else sfmt(buf, sizeof(buf), "'%c'", (char)v);
    } else if (v > -0x100000 && v < 4096) {
        sfmt(buf, sizeof(buf), "%lld", (long long)v);
    } else if (v < 0) {
        sfmt(buf, sizeof(buf), "-0x%llX", (unsigned long long)0 - (unsigned long long)v);
    } else {
        sfmt(buf, sizeof(buf), "0x%llX", (unsigned long long)v);
    }
    tok(O, DTK_KEYWORD, "case");
    sp(O);
    tok(O, DTK_NUMBER, buf);
    tok(O, DTK_PUNCT, ":");
}

namespace {
// A tree of compares of one value with constants (MSVC's binary-search switch lowering, if-chains on one value).
struct CmpTree {
    u32 block[64];                  // [0] = root; the others test the same value, print nothing, are entered only from the tree
    CmpTest test[64];
    u32 m;
    u32 size;                       // bytes of the value
    u32 dflt;                       // block reached by the values no case lists, NONE when there are none
    Vec<i64> value;                 // case values (in the tests' signedness), ascending
    Vec<u32> leaf;                  // per case value: the block it reaches
    u32 leaves[64];                 // distinct leaf blocks (the default last)
    u32 nleaves;
};
}  // namespace

static u32 tree_index(const CmpTree* t, u32 b) {
    for (u32 k = 0; k < t->m; ++k)
        if (t->block[k] == b) return k;
    return NONE;
}

namespace {
struct CmpPhiArm {
    u32 pred;
    u32 base_phi;                   // index into phis[], or NONE when directly relative to root base
    i64 bias;                       // along pred -> block: phi_val == (base - bias) & mask
};
struct CmpAffinePhi {
    u32 val;                        // PIR SSA value of the P_PHI
    u32 block;                      // defining block
    u32 narm;
    CmpPhiArm arm[8];
};
}  // namespace

// The tree rooted at block `root` and where each value goes; false when it is not worth a switch (fewer than three
// tests / case values / leaves, mixed signedness, wide constant range, copies on its edges).
// Handles affine `sub ecx, k; jz` chains and P_PHI nodes merging affine shifts of the root value.
static bool cmp_tree(OutState* O, u32 root, CmpTree* t) {
    PirFunc* f = O->f;
    t->leaf.count = t->value.count = 0;
    if (!const_test(O, root, &t->test[0], root)) return false;
    t->block[0] = root;
    t->m = 1;
    const u32 x = t->test[0].x;
    t->size = vsz(O, t->test[0].raw_x);
    const u32 size = t->size;
    if (size > 8 || !size) return false;
    auto same_base = [&](u32 a, u32 b) -> bool {
        if (a == b) return true;
        const PirOp* da = is_ssa(O, a) ? pir_def(f, a) : nullptr;
        const PirOp* db = is_ssa(O, b) ? pir_def(f, b) : nullptr;
        if (da && db && da->kind == P_TRUNC && db->kind == P_TRUNC && da->aux2 == 0 && db->aux2 == 0 && da->size == db->size)
            return da->src[0] == db->src[0];
        return false;
    };
    CmpAffinePhi phis[32];
    u32 nphi = 0;
    auto phi_find = [&](u32 v) -> u32 {
        for (u32 p = 0; p < nphi; ++p)
            if (phis[p].val == v) return p;
        return NONE;
    };
    auto block_only_affine = [&](u32 b) -> bool {
        if (!block_has_statements(O, b)) return true;
        const PirBlock& B = f->blocks.data[b];
        for (u32 j = 0; j < B.count; ++j) {
            const u32 oi = f->order.data[B.first + j];
            if (!live_op(O, oi) || !stmt_visible(O, oi)) continue;
            const PirOp& op = f->ops.data[oi];
            const bool aff_op = ((op.kind == P_COPY || op.kind == P_ADD || op.kind == P_SUB) && op.size == size) ||
                                (op.kind == P_ZEXT && op.size > size && op.size <= 8 && op.nsrc >= 1 && vsz(O, op.src[0]) == size) ||
                                (op.kind == P_TRUNC && op.aux2 == 0 && op.size == size);
            if (!aff_op || op.dst == NONE || !is_ssa(O, op.dst)) return false;
            u32 ab = op.dst;
            i64 abias = 0;
            trace_affine(O, op.dst, size, root, &ab, &abias);
            if (!same_base(ab, x) && phi_find(ab) == NONE) return false;
        }
        return true;
    };
    for (bool grew = true; grew && t->m < ARRAY_COUNT(t->block);) {
        grew = false;
        for (u32 k = 0; k < t->m && t->m < ARRAY_COUNT(t->block); ++k) {
            const PirBlock& K = f->blocks.data[t->block[k]];
            for (u32 j = 0; j < K.nsucc && t->m < ARRAY_COUNT(t->block); ++j) {
                const u32 s = f->succs.data[K.succ + j];
                if (O->pos_of.data[s] == NONE || tree_index(t, s) != NONE) continue;
                const PirBlock& B = f->blocks.data[s];
                bool inside = true;
                for (u32 q = 0; q < B.npred && inside; ++q) {
                    const u32 p = f->preds.data[B.pred + q];
                    if (O->pos_of.data[p] == NONE || !edge_live(O, p, s)) continue;
                    inside = tree_index(t, p) != NONE;
                }
                if (!inside) continue;
                // Record any P_PHI in block `s` whose incoming arms from tree predecessors are affine shifts of `x`
                const u32 nphi0 = nphi;
                bool phis_ok = true;
                for (u32 q = 0; q < B.count && phis_ok; ++q) {
                    const PirOp& op = f->ops.data[f->order.data[B.first + q]];
                    if (!is_phi_prefix(op)) break;
                    if (op.kind != P_PHI || (op.flags & OPF_DEAD)) continue;
                    if (op.size < size || op.size > 8 || op.dst == NONE || !is_ssa(O, op.dst) || nphi >= ARRAY_COUNT(phis)) {
                        phis_ok = false;
                        break;
                    }
                    CmpAffinePhi ap = {};
                    ap.val = op.dst;
                    ap.block = s;
                    const u32* ps = pir_srcs(f, &op);
                    for (u32 pi = 0; pi < B.npred && phis_ok; ++pi) {
                        const u32 pred = f->preds.data[B.pred + pi];
                        if (O->pos_of.data[pred] == NONE || !edge_live(O, pred, s)) continue;
                        if (pi >= op.nsrc || ap.narm >= ARRAY_COUNT(ap.arm)) { phis_ok = false; break; }
                        const u32 arg = ps[pi];
                        if (!is_ssa(O, arg) || vsz(O, arg) != op.size) { phis_ok = false; break; }
                        u32 ab = arg;
                        i64 abias = 0;
                        trace_affine(O, arg, size, root, &ab, &abias);
                        u32 bp = NONE;
                        if (!same_base(ab, x)) {
                            bp = phi_find(ab);
                            if (bp == NONE) { phis_ok = false; break; }
                        }
                        ap.arm[ap.narm++] = { pred, bp, abias };
                    }
                    if (!ap.narm) phis_ok = false;
                    if (phis_ok) phis[nphi++] = ap;
                }
                if (!phis_ok) { nphi = nphi0; continue; }
                // a test of the same value (or an affine shift / affine phi), or a block that only jumps on (kind 0)
                CmpTest ct = {};
                const u32 st = term_of(O, s);
                const bool pass = B.nsucc == 1 && (st == NONE || f->ops.data[st].kind == P_BRANCH);
                if (!pass) {
                    if (!const_test(O, s, &ct, root) || vsz(O, ct.raw_x) != size) { nphi = nphi0; continue; }
                    if (!same_base(ct.x, x)) {
                        ct.phi = phi_find(ct.x);
                        if (ct.phi == NONE) { nphi = nphi0; continue; }
                    }
                }
                if (!block_only_affine(s)) { nphi = nphi0; continue; }
                t->block[t->m] = s;
                t->test[t->m++] = ct;
                grew = true;
            }
        }
    }
    if (t->m < 3) return false;
    // Edge copies: none allowed leaving the tree; internal copies only for affine phis of the target block
    for (u32 k = 0; k < t->m; ++k) {
        const u32 u = t->block[k];
        const PirBlock& B = f->blocks.data[u];
        for (u32 j = 0; j < B.nsucc; ++j) {
            const u32 v = f->succs.data[B.succ + j];
            if (!has_copies(O, u, v)) continue;
            if (tree_index(t, v) == NONE) return false;
            for (u32 ci = 0; ci < O->copies.count; ++ci) {
                const EdgeCopy& c = O->copies.data[ci];
                if (c.pred != u || c.succ != v) continue;
                bool ok_phi = false;
                for (u32 p = 0; p < nphi && !ok_phi; ++p)
                    ok_phi = phis[p].block == v && find(O, phis[p].val) == c.dst_root;
                if (!ok_phi) return false;
            }
        }
    }
    // Every SSA value defined in a non-root tree block (affine shifts & phis) must be dead outside the tree
    for (u32 k = 1; k < t->m; ++k) {
        const PirBlock& B = f->blocks.data[t->block[k]];
        for (u32 j = 0; j < B.count; ++j) {
            const u32 oi = f->order.data[B.first + j];
            const PirOp& op = f->ops.data[oi];
            if ((op.flags & OPF_DEAD) || op.dst == NONE || !is_ssa(O, op.dst)) continue;
            const u32 dv = op.dst;
            if (!f->vals.data[dv].uses) continue;
            u32 in_uses = 0;
            for (u32 q = 0; q < t->m; ++q) {
                const PirBlock& QB = f->blocks.data[t->block[q]];
                for (u32 m = 0; m < QB.count; ++m) {
                    const PirOp& qo = f->ops.data[f->order.data[QB.first + m]];
                    if (qo.flags & OPF_DEAD) continue;
                    const u32* qs = pir_srcs(f, &qo);
                    for (u32 si = 0; si < qo.nsrc; ++si) in_uses += qs[si] == dv;
                }
            }
            if (in_uses < f->vals.data[dv].uses) return false;
        }
    }
    // one signedness for the relational tests
    bool sgn = false, uns = false;
    for (u32 k = 0; k < t->m; ++k) {
        if (!t->test[k].kind) continue;
        sgn |= t->test[k].kind >= P_SLT;
        uns |= t->test[k].kind >= P_ULT && t->test[k].kind <= P_UGE;
    }
    if (sgn && uns) return false;
    const u64 mask = size >= 8 ? ~0ull : (1ull << (8 * size)) - 1;
    const i64 tmin = uns ? 0 : size >= 8 ? INT64_MIN : -(i64)(1ull << (8 * size - 1));
    const i64 tmax = size >= 8 ? INT64_MAX : uns ? (i64)mask : (i64)((1ull << (8 * size - 1)) - 1);
    // Compute reachable bias sets for each affine phi (ordered topologically by discovery)
    i64 phi_biases[32][16];
    u32 phi_nb[32] = {};
    for (u32 p = 0; p < nphi; ++p) {
        auto add_pb = [&](i64 bval) -> bool {
            for (u32 i = 0; i < phi_nb[p]; ++i)
                if (phi_biases[p][i] == bval) return true;
            if (phi_nb[p] >= ARRAY_COUNT(phi_biases[p])) return false;
            phi_biases[p][phi_nb[p]++] = bval;
            return true;
        };
        for (u32 a = 0; a < phis[p].narm; ++a) {
            const u32 bp = phis[p].arm[a].base_phi;
            if (bp == NONE) {
                if (!add_pb(phis[p].arm[a].bias)) return false;
            } else {
                for (u32 i = 0; i < phi_nb[bp]; ++i)
                    if (!add_pb((i64)((u64)phi_biases[bp][i] + (u64)phis[p].arm[a].bias))) return false;
            }
        }
        if (!phi_nb[p]) return false;
    }
    // the constants, sorted: every value strictly between two neighbours compares like any other there
    i64 cs[256];
    u32 nc = 0;
    auto add_c = [&](u64 raw) -> bool {
        const u64 m = raw & mask;
        if (uns && size >= 8 && (m >> 63)) return false;
        const i64 c = uns ? (i64)m : pir_sext(m, size);
        u32 at = 0;
        while (at < nc && cs[at] < c) ++at;
        if (at < nc && cs[at] == c) return true;
        if (nc >= ARRAY_COUNT(cs)) return false;
        for (u32 j = nc; j > at; --j) cs[j] = cs[j - 1];
        cs[at] = c;
        ++nc;
        return true;
    };
    auto add_test_points = [&](const CmpTest& ct, i64 tb) -> bool {
        if (!add_c(ct.k + (u64)tb)) return false;
        if (tb != 0) {
            if (ct.kind >= P_ULT && ct.kind <= P_UGE) {
                if (!add_c((u64)tb)) return false;
            } else if (ct.kind >= P_SLT && ct.kind <= P_SGE) {
                if (!add_c((1ull << (8 * size - 1)) + (u64)tb)) return false;
            }
        }
        return true;
    };
    for (u32 k = 0; k < t->m; ++k) {
        const CmpTest& ct = t->test[k];
        if (!ct.kind) continue;
        if (ct.phi == NONE) {
            if (!add_test_points(ct, ct.bias)) return false;
        } else {
            for (u32 i = 0; i < phi_nb[ct.phi]; ++i)
                if (!add_test_points(ct, (i64)((u64)phi_biases[ct.phi][i] + (u64)ct.bias))) return false;
        }
    }
    if (!nc) return false;
    // bounded work per function: points x depth x tree size
    if (O->cmp_work > 8u << 20) return false;
    O->cmp_work += (2 * nc + 2) * t->m * t->m;
    auto leaf_of = [&](i64 v) -> u32 {
        i64 pbias[32] = {};
        u32 at = 0;
        u32 prev = NONE;
        for (u32 steps = 0; steps <= t->m; ++steps) {
            const u32 blk = t->block[at];
            for (u32 p = 0; p < nphi; ++p) {
                if (phis[p].block != blk) continue;
                bool matched = false;
                for (u32 a = 0; a < phis[p].narm; ++a) {
                    if (phis[p].arm[a].pred != prev) continue;
                    const u32 bp = phis[p].arm[a].base_phi;
                    pbias[p] = (i64)((bp == NONE ? 0ull : (u64)pbias[bp]) + (u64)phis[p].arm[a].bias);
                    matched = true;
                    break;
                }
                if (!matched) return NONE;
            }
            const CmpTest& ct = t->test[at];
            u32 sidx = 0;
            if (ct.kind) {
                const i64 tb = (i64)((ct.phi == NONE ? 0ull : (u64)pbias[ct.phi]) + (u64)ct.bias);
                sidx = !test_holds(ct, (u64)v, tb, size);
            }
            const u32 s = f->succs.data[f->blocks.data[blk].succ + sidx];
            prev = blk;
            at = tree_index(t, s);
            if (at == NONE) return s;
        }
        return NONE;
    };
    const u32 below = cs[0] > tmin ? leaf_of(cs[0] - 1) : NONE, above = cs[nc - 1] < tmax ? leaf_of(cs[nc - 1] + 1) : NONE;
    if (below != NONE && above != NONE && below != above) return false;
    t->dflt = below != NONE ? below : above;
    t->nleaves = 0;
    auto add = [&](i64 v, u32 l) {
        if (l == NONE) return false;
        if (l == t->dflt) return true;
        vec_push(&t->value, v);
        vec_push(&t->leaf, l);
        for (u32 k = 0; k < t->nleaves; ++k)
            if (t->leaves[k] == l) return true;
        if (t->nleaves + 1 >= ARRAY_COUNT(t->leaves)) return false;
        t->leaves[t->nleaves++] = l;
        return true;
    };
    for (u32 j = 0; j < nc; ++j) {
        if (!add(cs[j], leaf_of(cs[j]))) return false;
        if (j + 1 == nc || (u64)cs[j + 1] - (u64)cs[j] < 2) continue;
        // the values between two constants: the default, or a few values listed as cases
        const u32 l = leaf_of(cs[j] + 1);
        if (l == t->dflt) continue;
        if ((u64)cs[j + 1] - (u64)cs[j] > 17) return false;
        for (i64 v = cs[j] + 1; v < cs[j + 1]; ++v)
            if (!add(v, l)) return false;
    }
    if (t->value.count > 256) return false;
    if (t->dflt != NONE) t->leaves[t->nleaves++] = t->dflt;
    return t->value.count >= 3 && t->nleaves >= 3;
}

// switch over the compare tree rooted at order[i]: the tree's blocks follow each other (the block order keeps them
// together), the case bodies come right after it. Returns the index after the switch or NONE.
static u32 emit_cmp_switch(OutState* O, u32 i, u32 hi, u32 follow, u32 depth) {
    if (O->il || !(O->fold & DFO_GOTO)) return NONE;
    const u32 root = O->order.data[i];
    if (root >= O->swroot.count || !O->swroot.data[root]) return NONE;
    CmpTree tr = {};
    bool ok = cmp_tree(O, root, &tr);
    for (u32 k = 0; ok && k < tr.m; ++k) ok = in_range(O, tr.block[k], i, i + tr.m) && i + tr.m <= hi;
    const u32 first = i + tr.m;
    bool starts = false;
    for (u32 k = 0; ok && k < tr.nleaves; ++k) starts |= first < hi && tr.leaves[k] == O->order.data[first];
    // case bodies: order[first, end), every leaf inside or the block after the switch (the default may be elsewhere:
    // `default: goto L;`)
    u32 end = NONE;
    for (u32 k = first + 1, tries = 0; ok && starts && k <= hi && end == NONE && tries < 256; ++k) {
        const u32 ex = k < hi ? O->order.data[k] : follow;
        bool covered = true;
        for (u32 l = 0; l < tr.nleaves && covered; ++l)
            covered = tr.leaves[l] == ex || tr.leaves[l] == tr.dflt || in_range(O, tr.leaves[l], first, k);
        if (!covered) continue;
        ++tries;
        if (tree_region_ok(O, first, k, i, i + tr.m, ex)) end = k;
    }
    if (end == NONE) {
        vec_free(&tr.leaf);
        vec_free(&tr.value);
        return NONE;
    }
    const u32 exit = end < hi ? O->order.data[end] : follow;
    const u32 dflt = tr.dflt;
    const bool chr = charish(O, tr.test[0].x);
    const bool dll_reason = is_dll_reason(O, tr.test[0].x);
    char sw_enum[sizeof(DecompProto::ret_type)] = "";
    if (O->f->prog->il2) {
        const char* et = value_type_text(O, tr.test[0].x, 0);
        if (et[0] && !strncmp(et, "enum ", 5)) sfmt(sw_enum, sizeof(sw_enum), "%s", et);
    }
    CTree* T = &O->T;
    const u32 sw = nbegin(O, CS_SWITCH);
    addr_prefix(O, term_of(O, root), sw);
    run_of(O, sw, 0, [&] { ex(O, tr.test[0].x, PR_ASSIGN); });
    nend(O, sw);
    ct_push(T, sw);
    auto labels_for = [&](u32 head) {
        u32 last = NONE;
        for (u32 k = 0; k < tr.value.count; ++k) {
            if (tr.leaf.data[k] != head || head == dflt) continue;
            last = nbegin(O, CS_CASE);
            run_of(O, last, 0, [&] { case_tok(O, tr.value.data[k], chr, sw_enum, dll_reason); });
            nend(O, last);
        }
        if (head == dflt) {
            last = nbegin(O, CS_CASE);
            run_of(O, last, 0, [&] { tok(O, DTK_KEYWORD, "default"); tok(O, DTK_PUNCT, ":"); });
            nend(O, last);
        }
        return last;
    };
    // first the values that jump: out of the switch right away, the default elsewhere (the last case body falls out
    // of the switch, nothing may follow it)
    if (exit != dflt) {
        const u32 cn = labels_for(exit);
        if (cn != NONE) {
            ct_push(T, cn);
            const u32 bn = nbegin(O, CS_BREAK);
            nend(O, bn);
            ct_pop(T);
        }
    }
    if (dflt != NONE && dflt != exit && !in_range(O, dflt, first, end)) {
        const u32 cn = labels_for(dflt);
        ct_push(T, cn);
        const u32 ob = O->brk;                                 // (`break` here leaves this switch)
        O->brk = exit;
        gotoblk(O, dflt);
        O->brk = ob;
        ct_pop(T);
    }
    for (u32 p = first; p < end;) {
        u32 q = end;
        for (u32 k = 0; k < tr.nleaves; ++k) {
            const u32 lp = O->pos_of.data[tr.leaves[k]];
            if (in_range(O, tr.leaves[k], first, end) && lp > p && lp < q) q = lp;
        }
        const u32 cn = labels_for(O->order.data[p]);
        ct_push(T, cn);
        emit_scoped(O, p, q, q < end ? O->order.data[q] : exit, false, exit, O->cont, depth + 1);
        ct_pop(T);
        p = q;
    }
    ct_pop(T);
    vec_free(&tr.leaf);
    vec_free(&tr.value);
    return end;
}

// order[lo, hi) is a single-entry region whose first block is entered only from the condition chain at
// order[ci .. ci + consumed]; it may be left anywhere (gotos / breaks / returns).
static bool chain_region_ok(OutState* O, u32 lo, u32 hi, u32 ci, u32 consumed) {
    if (!region_ok(O, lo, hi, NONE, ANY_EXIT, true)) return false;
    const PirFunc* f = O->f;
    const u32 b = O->order.data[lo];
    const PirBlock& B = f->blocks.data[b];
    for (u32 k = 0; k < B.npred; ++k) {
        const u32 p = f->preds.data[B.pred + k];
        if (O->pos_of.data[p] == NONE || !edge_live(O, p, b) || in_range(O, p, lo, hi)) continue;
        if (O->pos_of.data[p] < ci || O->pos_of.data[p] > ci + consumed) return false;
    }
    return true;
}

// if / else over a condition chain. Returns the index after the construct or NONE.
static u32 emit_if(OutState* O, u32 i, u32 hi, u32 follow, u32 depth) {
    PirFunc* f = O->f;
    const u32 b = O->order.data[i];
    const u32 t = term_of(O, b);
    const PirBlock& B = f->blocks.data[b];
    if (t == NONE || f->ops.data[t].kind != P_CBRANCH || B.nsucc != 2 || const_branch(O, b) >= 0) return NONE;
    CondChain full;
    cond_chain(O, i, hi, &full, ARRAY_COUNT(full.term));
    // the whole chain as a region, the whole chain as a jump out (`if (a && b) break;`), then shorter chains
    for (u32 attempt = 0; attempt <= full.n; ++attempt) {
        const u32 len = attempt <= 1 ? full.n : full.n + 1 - attempt;
        if (attempt == 1 && full.n == 1) continue;
        CondChain c;
        cond_chain(O, i, hi, &c, len);
        if (c.consumed && (has_copies(O, b, c.t) || has_copies(O, b, c.f))) continue;
        const u32 start = i + 1 + c.consumed;
        const u32 next = start < hi ? O->order.data[start] : follow;
        const u32 from = c.consumed ? O->order.data[i + c.consumed] : b;     // block whose edges reach the targets
        u32 fb = NONE, tb = NONE;
        bool neg = false;
        if (c.f == next && c.t != c.f) { fb = c.f; tb = c.t; neg = true; }
        else if (c.t == next && c.t != c.f) { fb = c.t; tb = c.f; }
        const u32 pt = tb == NONE ? NONE : tb == follow ? hi : in_range(O, tb, start + 1, hi) ? O->pos_of.data[tb] : NONE;
        if (attempt == 1) {
            // if (chain) goto X;  where X is no block of this range: a loop exit, a continue, a jump elsewhere
            if (tb == NONE || pt != NONE || tb == next) continue;
            CTree* T = &O->T;
            const u32 n = nbegin(O, CS_IF);
            run_of(O, n, 0, [&] { chain_tok(O, &c, !neg); });
            run_of(O, n, 1, [&] { chain_tok(O, &c, neg); });
            nend(O, n);
            ct_push(T, n);
            gotoblk(O, tb);
            ct_pop(T);
            return start;
        }
        if (pt == NONE || pt <= start) continue;
        u32 J = NONE, pJ = NONE;
        const u32 last = O->order.data[pt - 1];
        const u32 ltm = term_of(O, last);
        if (pt < hi && ltm != NONE && f->ops.data[ltm].kind == P_BRANCH && f->blocks.data[last].nsucc == 1) {
            J = f->succs.data[f->blocks.data[last].succ];
            pJ = J == follow ? hi : in_range(O, J, pt + 1, hi) ? O->pos_of.data[J] : NONE;
            if (pJ == NONE || has_copies(O, last, J) || !chain_region_ok(O, start, pt, i, c.consumed) || !chain_region_ok(O, pt, pJ, i, c.consumed))
                J = NONE;
        // single entry is what matters: other exits print as goto / break / return
        }
        if (J == NONE && !chain_region_ok(O, start, pt, i, c.consumed)) continue;
        CTree* T = &O->T;
        const u32 n = nbegin(O, CS_IF);
        run_of(O, n, 0, [&] { chain_tok(O, &c, neg); });
        run_of(O, n, 1, [&] { chain_tok(O, &c, !neg); });
        nend(O, n);
        // `if (c) break;` / `goto` / `return`: a then-block that only jumps
        const u32 only = O->order.data[start];
        const u32 ot = term_of(O, only);
        if (J == NONE && pt == start + 1 && !has_copies(O, from, fb) && !has_copies(O, from, tb) && live_preds(O, only) == 1 &&
            !block_has_statements(O, only) && ot != NONE) {
            const PirOp& TO = f->ops.data[ot];
            const PirBlock& OB = f->blocks.data[only];
            if (TO.kind == P_BRANCH && OB.nsucc == 1 && f->succs.data[OB.succ] != tb && !has_copies(O, only, f->succs.data[OB.succ])) {
                ct_push(T, n);
                gotoblk(O, f->succs.data[OB.succ]);
                ct_pop(T);
                return pt;
            }
            if (TO.kind == P_RET) {
                ct_push(T, n);
                const u32 r = nbegin(O, CS_RETURN);
                if (TO.nsrc && TO.src[0] != NONE) run_of(O, r, 0, [&] { ret_value(O, TO.src[0]); });
                nend(O, r);
                ct_pop(T);
                return pt;
            }
        }
        ct_push(T, n);
        edge_copies(O, from, fb);
        emit_range(O, start, pt, J != NONE ? J : tb, false, depth + 1);
        ct_pop(T);
        if (J != NONE || has_copies(O, from, tb)) {
            const u32 e = nbegin(O, CS_ELSE);
            nend(O, e);
            ct_push(T, e);
            edge_copies(O, from, tb);
            if (J != NONE) emit_range(O, pt, pJ, J, false, depth + 1);
            ct_pop(T);
        }
        return J != NONE ? pJ : pt;
    }
    return NONE;
}

static void emit_range(OutState* O, u32 lo, u32 hi, u32 follow, bool no_loop_at_lo, u32 depth) {
    const bool flat = depth >= EMIT_MAX_DEPTH;
    for (u32 i = lo; i < hi;) {
        const u32 b = O->order.data[i];
        const u32 next = i + 1 < hi ? O->order.data[i + 1] : follow;
        if (!flat) {
            const u32 after = emit_try(O, lo, i, hi, follow, depth);
            if (after != NONE) { i = after; continue; }
        }
        if (!flat && !(no_loop_at_lo && i == lo)) {
            const u32 after = emit_loop(O, lo, i, hi, follow, depth);
            if (after != NONE) { i = after; continue; }
        }
        label_line(O, b);
        eh_marker(O, b);
        block_statements(O, b);
        if (!flat) {
            u32 after = emit_switch(O, i, hi, follow, depth);
            if (after == NONE) after = emit_cmp_switch(O, i, hi, follow, depth);
            if (after == NONE) after = emit_if(O, i, hi, follow, depth);
            if (after != NONE) { i = after; continue; }
        }
        terminator(O, b, next);
        ++i;
    }
}

// ---- function inlining (the callee side: inline.cpp) ----

namespace {
enum InlTier : u8 { INL_NO, INL_AUTO, INL_SMALL, INL_MANUAL };
constexpr u32 INL_AUTO_INSNS = 24, INL_SMALL_INSNS = 64, INL_SMALL_LINES = 16, INL_MANUAL_INSNS = 400;
}  // namespace

static u32 call_target_func(OutState* O, u32 call) {
    PirFunc* f = O->f;
    const PirOp& op = f->ops.data[call];
    const u32 t = pir_srcs(f, &op)[0];
    if (!pir_is_int(f, t)) return NONE;
    const Rva r = image_rva(&f->prog->img, f->vals.data[t].c);
    return r == RVA_NONE ? NONE : an_func_at(f->an, r);
}

// How far a call may be inlined: the user's choice for the site, then for the callee, then the option's tier.
static u8 inline_tier(OutState* O, u32 call, u32 fn) {
    Decompiler* d = O->dc;
    if (O->il || d->nest || fn == NONE || fn == O->f->func) return INL_NO;
    // a virtual call names the declared method, an override may run instead (CIL: MethodDef virtual, not final;
    // JVM / Dalvik: any virtual / interface call)
    const PirOp& cop = O->f->ops.data[call];
    if (cop.kind == P_MCALL && (cop.aux == VCK_VIRTUAL || cop.aux == VCK_INTERFACE)) {
        if (O->f->an->funcs[fn].isa != ISA_CIL) return INL_NO;
        const VmModule* vm = O->f->prog->img.vm;
        const u32 m = vm ? vm_method_starting(vm, O->f->an->funcs[fn].start) : VM_NONE;
        if (m != VM_NONE && m < vm->method_count && (vm->methods[m].flags & 0x40) && !(vm->methods[m].flags & 0x20)) return INL_NO;
    }
    const DecompOptions& opt = d->opt;
    u8 tier = opt.inline_mode == DINL_NONE ? INL_NO : opt.inline_mode == DINL_SMALL ? INL_SMALL : INL_AUTO;
    if (opt.inline_choice) {
        u8 c = opt.inline_choice(opt.user, O->f->ops.data[call].addr, false);
        if (!c) c = opt.inline_choice(opt.user, O->f->an->funcs[fn].start, true);
        if (c == 1) tier = INL_MANUAL;
        else if (c == 2) tier = INL_NO;
    }
    const u32 insns = O->f->an->funcs[fn].insn_count;
    const u32 cap = tier == INL_AUTO ? INL_AUTO_INSNS : tier == INL_SMALL ? INL_SMALL_INSNS : INL_MANUAL_INSNS;
    return insns > cap ? (u8)INL_NO : tier;
}

// The automatic tier: thunks / wrappers (one call, or `return g(...)`) and getters of a global or a constant.
static bool trivial_body(const DcInlineBody* b) {
    if (b->shape == IB_CALL) return true;
    if (b->shape != IB_EXPR) return false;
    if (b->forward) return true;
    const DecompOut* o = &b->out;
    u32 n = 0, kind = 0;
    for (u32 k = b->expr_t0; k < b->expr_t1; ++k) {
        const DcTok& t = o->toks.data[k];
        if (t.kind == DTK_SPACE) continue;
        if (t.kind == DTK_PUNCT && !strcmp(o->pool.data + t.text, "&")) continue;
        ++n;
        kind = t.kind;
    }
    return n == 1 && (kind == DTK_GLOBAL || kind == DTK_NUMBER || kind == DTK_STRING);
}

// The call's argument values (memory versions left out).
static u32 call_args(OutState* O, u32 call, u32* args, u32 cap) {
    const PirOp& op = O->f->ops.data[call];
    const u32* s = pir_srcs(O->f, &op);
    u32 n = 0;
    for (u32 i = 2; i < op.nsrc && n < cap; ++i)
        if (s[i] != NONE && !is_mem(O, s[i])) args[n++] = s[i];
    return n;
}

// Arguments substituted into the callee's text: as they are when that keeps the evaluation order and count; else
// bound to a fresh variable first (bind[k] = 1, statement context only) or evaluated for their effects (bind[k] = 2).
static bool args_ok(OutState* O, const DcInlineBody* b, const u32* args, u32 n, bool stmt, u8* bind) {
    if (n < b->nparams || (n > b->nparams && b->forward)) return false;
    for (u32 k = 0; k < n; ++k) {
        TreeInfo ti;
        tree_walk(O, args[k], &ti, 0);
        const u32 uses = k < b->nparams ? b->param_uses[k] : 0;
        bind[k] = 0;
        if (k < 16 && b->param_written[k]) {            // the callee changes its copy
            if (!stmt) return false;
            bind[k] = 1;
            continue;
        }
        if (!uses) {
            if (b->forward && k < b->nparams) return false;   // a wrapper ignoring what it is passed: keep the call
            if (!ti.side) continue;
            if (!stmt) return false;
            bind[k] = 2;
            continue;
        }
        if (ti.nodes <= 1 && !ti.side) continue;                                  // a variable or a constant
        if (uses == 1 && b->shape != IB_STMTS && (b->forward || (!ti.side && (!ti.mem || !b->has_calls)))) continue;
        if (!stmt) return false;
        bind[k] = 1;
    }
    return true;
}

namespace {
struct InlMap {                     // callee variable ids -> caller variables
    u32 from[64], to[64];
    u32 n;
};
}  // namespace

static bool name_taken(OutState* O, const char* s) {
    for (u32 i = 0; i < O->vars.count; ++i)
        if (!strcmp(var_name(O, i), s)) return true;
    return false;
}

// A caller variable for callee variable `cv` (named like it, or the caller's next vN).
static u32 map_var(OutState* O, const DcInlineBody* b, InlMap* m, u32 cv) {
    for (u32 i = 0; i < m->n; ++i)
        if (m->from[i] == cv) return m->to[i];
    if (m->n == ARRAY_COUNT(m->from)) return NONE;
    const DecompOut* o = &b->out;
    const char* name = (u64)cv * 2 + 1 < o->var_keys.count && o->var_keys.data[cv * 2 + 1] != NONE ? o->pool.data + o->var_keys.data[cv * 2 + 1] : "v";
    char nb[96];
    const bool vn = name[0] == 'v' && name[1] >= '0' && name[1] <= '9';                       // automatic names
    const bool fl = name[0] == 'f' && name[1] == 'l' && name[2] >= '0' && name[2] <= '9';     // are renumbered
    auto next = [&]() {
        if (vn) sfmt(nb, sizeof(nb), "v%u", ++O->nlocal);
        else sfmt(nb, sizeof(nb), "fl%u", ++O->nflag);
    };
    if (vn || fl) next();
    else sfmt(nb, sizeof(nb), "%s", name);
    for (u32 k = 2; name_taken(O, nb) && k < 100; ++k) {
        if (vn || fl) next();
        else sfmt(nb, sizeof(nb), "%s_%u", name, k);
    }
    const u32 var = new_var(O, nb, O->f->ptr, VK_TEMP);
    O->vars.data[var].predecl = 1;
    m->from[m->n] = cv;
    m->to[m->n++] = var;
    return var;
}

// The callee's tokens [t0, t1) with parameters replaced by the arguments (or their bound variables) and its locals by
// caller variables. False when a token can't be carried over.
static bool subst(OutState* O, const DcInlineBody* b, u32 t0, u32 t1, const u32* args, const u32* bound, InlMap* m) {
    const DecompOut* o = &b->out;
    for (u32 k = t0; k < t1; ++k) {
        const DcTok& t = o->toks.data[k];
        const char* s = o->pool.data + t.text;
        if (t.kind == DTK_PARAM && t.ref < b->nparams) {
            if (bound && bound[t.ref] != NONE) { var_tok(O, bound[t.ref]); continue; }
            // a call argument needs no parentheses
            auto txt = [&](u32 i) { return o->pool.data + o->toks.data[i].text; };
            u32 p = k;
            while (p > t0 && o->toks.data[p - 1].kind == DTK_SPACE) --p;
            const bool after = p > t0 && (!strcmp(txt(p - 1), "(") || !strcmp(txt(p - 1), ","));
            const bool before = k + 1 < t1 && (!strcmp(txt(k + 1), ")") || !strcmp(txt(k + 1), ","));
            ex(O, args[t.ref], after && before ? PR_ASSIGN : PR_PRIMARY);
            continue;
        }
        if (t.kind == DTK_PARAM) return false;
        if (t.kind == DTK_VAR && t.ref != NONE) {
            if (!m) return false;
            const u32 v = map_var(O, b, m, t.ref);
            if (v == NONE) return false;
            tok(O, DTK_VAR, var_name(O, v), v);
            continue;
        }
        tok(O, t.kind, s, t.ref, t.site);
    }
    return true;
}

// The run [m, end) of the tree's tokens in parentheses unless it is a primary expression.
static void paren_run(OutState* O, u32 m, int ctx) {
    CTree* T = &O->T;
    const u32 r = ct_run(T, m);
    if (r == NONE || ct_run_prec(T, r) <= ctx) return;
    tok(O, DTK_PUNCT, "(");
    const DcTok open = T->toks.data[T->toks.count - 1];
    memmove(T->toks.data + m + 1, T->toks.data + m, (T->toks.count - 1 - m) * sizeof(DcTok));
    T->toks.data[m] = open;
    tok(O, DTK_PUNCT, ")");
}

// The call's callee will be inlined as statements (so its result is kept in a variable, not folded into a use).
static bool stmt_inline_wanted(OutState* O, u32 call) {
    const u32 fn = call_target_func(O, call);
    const u8 tier = inline_tier(O, call, fn);
    if (tier < INL_SMALL) return false;
    const DcInlineBody* b = decomp_inline_body(O->dc, fn);
    return b && b->shape == IB_STMTS && (tier == INL_MANUAL || b->lines <= INL_SMALL_LINES) && b->ret_line != NONE && b->ret_t1 > b->ret_t0;
}

// A trivial (or wanted) callee's expression in place of the call `f(args)`.
static bool inline_expr(OutState* O, u32 call, int ctx) {
    const u32 fn = call_target_func(O, call);
    const u8 tier = inline_tier(O, call, fn);
    if (tier == INL_NO) return false;
    const DcInlineBody* b = decomp_inline_body(O->dc, fn);
    if (!b || (b->shape != IB_EXPR && b->shape != IB_CALL)) return false;
    if (tier == INL_AUTO && !trivial_body(b)) return false;
    if (b->shape == IB_CALL && O->callout.data[call] != NONE) return false;      // the caller uses a result it doesn't make
    u32 args[32];
    u8 bind[32];
    const u32 n = call_args(O, call, args, ARRAY_COUNT(args));
    if (!args_ok(O, b, args, n, false, bind)) return false;
    const u32 m = ct_mark(&O->T);
    if (!subst(O, b, b->expr_t0, b->expr_t1, args, nullptr, nullptr)) {
        O->T.toks.count = m;
        return false;
    }
    paren_run(O, m, ctx);
    O->inl_note = O->f->ops.data[call].addr;
    O->inl_callee = fn;
    return true;
}

// A small (or wanted) callee's statements in place of `var = f(args);` / `f(args);` / `return f(args);`.
static bool inline_stmt(OutState* O, u32 call, u32 var, bool is_return) {
    const u32 fn = call_target_func(O, call);
    const u8 tier = inline_tier(O, call, fn);
    if (tier < INL_SMALL) return false;
    const DcInlineBody* b = decomp_inline_body(O->dc, fn);
    if (!b || b->shape != IB_STMTS) return false;
    if (tier == INL_SMALL && b->lines > INL_SMALL_LINES) return false;
    const bool has_value = b->ret_line != NONE && b->ret_t1 > b->ret_t0;
    if ((var != NONE || is_return) && !has_value) return false;
    u32 args[32];
    u8 bind[32];
    const u32 n = call_args(O, call, args, ARRAY_COUNT(args));
    if (!args_ok(O, b, args, n, true, bind)) return false;
    PirFunc* f = O->f;
    CTree* T = &O->T;
    const u32 nodes0 = T->nodes.count, toks0 = T->toks.count, cur0 = T->cur, vars0 = O->vars.count, nlocal0 = O->nlocal,
              nflag0 = O->nflag;
    const Rva site = f->ops.data[call].addr;
    char nb[160], buf[220];
    const char* name = decomp_name(O->dc, f->an->funcs[fn].start, true, nb, sizeof(nb));
    sfmt(buf, sizeof(buf), "// inlined from %s()", name ? name : "?");
    const u32 cn = nbegin(O, CS_COMMENT);
    note_addr(O, site);
    run_of(O, cn, 0, [&] { tok(O, DTK_COMMENT, buf, f->an->funcs[fn].start, site); });
    nend(O, cn);
    T->nodes.data[cn].flags |= CSF_INLINED;
    const u32 blk = nbegin(O, CS_BLOCK);
    T->nodes.data[blk].flags |= CSF_INLINED;
    nend(O, blk);
    ct_push(T, blk);
    InlMap map = {};
    u32 bound[32];
    bool ok = true;
    for (u32 k = 0; k < n && ok; ++k) {
        bound[k] = NONE;
        if (!bind[k]) continue;
        const u32 sn = nbegin(O, CS_STMT);
        if (bind[k] == 1) {
            const DecompOut* o = &b->out;
            const char* pn = k < o->nparams && (u64)k * 2 + 1 < o->var_keys.count && o->var_keys.data[k * 2 + 1] != NONE
                                 ? o->pool.data + o->var_keys.data[k * 2 + 1] : "arg";
            char vn[96];
            sfmt(vn, sizeof(vn), "%s", pn);
            for (u32 j = 2; name_taken(O, vn) && j < 100; ++j) sfmt(vn, sizeof(vn), "%s_%u", pn, j);
            const u32 v = new_var(O, vn, vsz(O, args[k]), VK_TEMP);
            O->vars.data[v].isf = O->isf.data[args[k]];
            O->vars.data[v].uns = value_uns(O, args[k]);
            if (k < 16 && b->ptype[k][0]) O->vars.data[v].tytext = add_name(O, b->ptype[k]);
            bound[k] = v;
            set_lhs(O, sn, v);
        }
        run_of(O, sn, 2, [&] { ex(O, args[k], PR_ASSIGN); });
        nend(O, sn);
    }
    const DecompOut* o = &b->out;
    bool ret_calls = false;
    for (u32 k = b->ret_t0; k < b->ret_t1; ++k) ret_calls |= o->toks.data[k].kind == DTK_FUNC;
    const bool keep_ret = is_return || var != NONE || (has_value && ret_calls);
    // a declaration line `T v;` of a variable nothing else spliced uses (the dropped return's) is left out
    auto decl_var = [&](u32 a, u32 e) -> u32 {
        if (a >= e || o->toks.data[a].kind != DTK_TYPE) return NONE;
        u32 v = NONE;
        for (u32 k = a; k < e; ++k) {
            const DcTok& t = o->toks.data[k];
            if (t.kind == DTK_VAR) { if (v != NONE) return NONE; v = t.ref; }
            if (t.kind == DTK_PUNCT && strchr(o->pool.data + t.text, '=')) return NONE;
        }
        return v;
    };
    auto used_elsewhere = [&](u32 v, u32 line) {
        for (u32 i = b->body_lo; i < b->body_hi; ++i) {
            if (i == line || (i == b->ret_line && !keep_ret)) continue;
            const DecompLine& ln = o->lines.data[i];
            for (u32 k = ln.first_tok; k < ln.first_tok + ln.tok_count; ++k)
                if (o->toks.data[k].kind == DTK_VAR && o->toks.data[k].ref == v) return true;
        }
        return false;
    };
    for (u32 i = b->body_lo; i < b->body_hi && ok; ++i) {
        if (i == b->ret_line) continue;
        const DecompLine& ln = o->lines.data[i];
        u32 a = ln.first_tok, e = ln.first_tok + ln.tok_count, depth = 0;
        while (a < e && o->toks.data[a].kind == DTK_SPACE) { ++a; ++depth; }
        while (e > a && (o->toks.data[e - 1].kind == DTK_NEWLINE || o->toks.data[e - 1].kind == DTK_SPACE)) --e;
        if (a == e) continue;
        const u32 dv = decl_var(a, e);
        if (dv != NONE && !used_elsewhere(dv, i)) continue;
        const u32 rn = ct_add(T, CS_RAW);
        T->nodes.data[rn].indent = depth ? depth - 1 : 0;
        T->nodes.data[rn].lo = ln.lo;
        T->nodes.data[rn].hi = ln.lo == RVA_NONE ? 0 : ln.hi;
        run_of(O, rn, 0, [&] { ok = subst(O, b, a, e, args, bound, &map); });
    }
    if (ok && b->ret_line != NONE) {
        const DecompLine& rl = o->lines.data[b->ret_line];
        u32 rn = NONE;
        if (is_return) {
            rn = ct_add(T, CS_RETURN);
            run_of(O, rn, 0, [&] { ok = subst(O, b, b->ret_t0, b->ret_t1, args, bound, &map); });
        } else if (var != NONE) {
            rn = ct_add(T, CS_STMT);
            set_lhs(O, rn, var);
            const u32 co = O->callout.data[call];
            run_of(O, rn, 2, [&] {
                const bool narrow = co != NONE && vsz(O, f->ops.data[co].dst) > O->vars.data[var].size;
                if (narrow) cast_tok(O, O->vars.data[var].size, O->vars.data[var].isf, O->vars.data[var].uns);
                const u32 m = ct_mark(T);
                ok = subst(O, b, b->ret_t0, b->ret_t1, args, bound, &map);
                if (narrow) paren_run(O, m, PR_UNARY);
            });
        } else if (has_value) {
            const u32 m = ct_mark(T);
            ok = subst(O, b, b->ret_t0, b->ret_t1, args, bound, &map);
            const u32 r = ct_run(T, m);
            if (ok && ct_run_has_call(T, r)) {       // kept for its effects
                rn = ct_add(T, CS_STMT);
                T->nodes.data[rn].e[2] = r;
            }
        }
        if (rn != NONE) {
            T->nodes.data[rn].lo = rl.lo;
            T->nodes.data[rn].hi = rl.lo == RVA_NONE ? 0 : rl.hi;
        }
    }
    ct_pop(T);
    if (!ok) {
        // undo: the nodes and tokens added above, the variables made for them
        T->nodes.count = nodes0;
        T->toks.count = toks0;
        T->cur = cur0;
        CNode& p = T->nodes.data[cur0];
        if (p.last != NONE && p.last >= nodes0) {
            u32 l = p.first;
            u32 prev = NONE;
            while (l != NONE && l < nodes0) { prev = l; l = T->nodes.data[l].next; }
            p.last = prev;
            if (prev == NONE) p.first = NONE;
            else T->nodes.data[prev].next = NONE;
        }
        O->vars.count = vars0;
        vnhash_rebuild(O);
        O->nlocal = nlocal0;
        O->nflag = nflag0;
        return false;
    }
    // no bindings and no declarations of the callee's own: the statements go without braces
    bool decls = false;
    for (u32 k = 0; k < n; ++k) decls |= bind[k] == 1;
    decls |= map.n > 0;
    if (!decls) {
        ct_move_children(T, blk, T->nodes.data[blk].parent, blk);
        ct_unlink(T, blk);
    }
    ++O->out->stats.inlined;
    return true;
}

bool emit_function(Decompiler* d, DecompOut* out, bool il, Vec<char>* il_text, bool types_only) {
    OutState* O = d->out;
    PirFunc* f = &d->f;
    O->f = f;
    O->dc = d;
    O->il = il;
    O->fold = DFO_ALL & ~d->opt.fold_off;
    O->brk = O->cont = NONE;
    O->cmp_work = 0;
    O->ex_depth = 0;
    O->ret_bytes = 0;
    O->deref_ty = nullptr;
    O->line_lo = RVA_NONE;
    O->line_hi = 0;
    O->inl_note = RVA_NONE;
    O->types_only = types_only;
    DecompOut tmp_out = {};
    O->out = il ? &tmp_out : out;
    ct_reset(&O->T, &O->out->pool, il);
    if (f->opt.count_chg != f->opt.nchg || f->opt.count_kill != f->opt.nkill) pir_count_uses(f);
    prepare(O);
    build_webs(O);
    if (O->widths_stale) web_widths(O);         // (unchanged since build_webs' own call otherwise)
    decide_inline(O);
    collect_tries(O);
    O->no_names = types_only && !has_funclets(O);
    assign_vars(O);
    if (!O->no_names) collect_escaped(O);
    proto_types(O);
    infer_own_params(O);
    infer_vptr_types(O);
    build_structs(O);
    elem_types(O);
    if (O->no_names) {
        // The types are settled: printing would not change them, only ask for the callee types below first.
        if (f->ret_kind == RET_INT) ret_type_text(O);
        record_types(O);
        return true;
    }
    // a variable declared with an integer type text (prototype) has that type's signedness for casts and constants
    for (u32 i = 0; i < O->vars.count; ++i) {
        OutVar& v = O->vars.data[i];
        const int k = v.tytext != NONE ? int_type_text(O->f, O->names.data + v.tytext) : 0;
        if (k && (u32)(k < 0 ? -k : k) == v.size) v.uns = k < 0;
    }
    // emission order: blocks by index (address order), stubs last
    const u32 nb = f->blocks.count;
    O->order.count = 0;
    // reachability without the never-taken edges of constant branches (inlined cookie checks, folded conditions)
    {
        Vec<u32>& work = O->ef_work;
        work.count = 0;
        vresize(&O->need_label, nb, 0);
        O->need_label.data[f->entry] = 1;
        vec_push(&work, f->entry);
        while (work.count) {
            const u32 b = work.data[--work.count];
            const PirBlock& B = f->blocks.data[b];
            const int cb = const_branch(O, b);
            for (u32 k = 0; k < B.nsucc; ++k) {
                const u32 s = f->succs.data[B.succ + k];
                if ((cb >= 0 && (int)k != cb && !(B.neh && k + B.neh >= B.nsucc)) || O->need_label.data[s]) continue;
                O->need_label.data[s] = 1;
                vec_push(&work, s);
            }
        }
    }
    for (u32 b = 0; b < nb; ++b)
        if (f->blocks.data[b].rpo != NONE && O->need_label.data[b]) vec_push(&O->order, b);
    // a synthetic entry (bytecode: the block before a loop at the first instruction) comes first all the same
    for (u32 i = 1; i < O->order.count; ++i)
        if (O->order.data[i] == f->entry) {
            memmove(O->order.data + 1, O->order.data, i * sizeof(u32));
            O->order.data[0] = f->entry;
            break;
        }
    vresize(&O->swroot, nb, 0);
    // C: a loop-aware topological order instead (joins after their branches, loop bodies contiguous, EH regions together)
    if (!il && (O->fold & DFO_GOTO) && O->order.count > 2 && O->order.data[0] == f->entry) {
        Vec<u8>& live = O->ef_live;
        Vec<u32>& group = O->ef_group;
        Vec<u32>& key = O->ef_key;
        vresize(&live, f->succs.count, 0);
        vresize(&group, nb, 0);
        vresize(&key, nb, 0xFF);
        vresize(&O->pos_of, nb, 0xFF);
        for (u32 i = 0; i < O->order.count; ++i) O->pos_of.data[O->order.data[i]] = i;
        // compare trees that will print as a switch: their blocks stay together (roots: tests not inside a larger tree)
        CmpTree tr = {};
        for (u32 i = 0; i < O->order.count; ++i) {
            const u32 b = O->order.data[i];
            CmpTest ct, pt;
            if (key.data[b] != NONE || !const_test(O, b, &ct)) continue;
            const PirBlock& B = f->blocks.data[b];
            bool inner = true;
            if (block_has_statements(O, b)) {
                const u32 sz = vsz(O, ct.raw_x);
                for (u32 j = 0; j < B.count && inner; ++j) {
                    const u32 oi = f->order.data[B.first + j];
                    if (!live_op(O, oi) || !stmt_visible(O, oi)) continue;
                    const PirOp& op = f->ops.data[oi];
                    if ((op.kind != P_COPY && op.kind != P_ADD && op.kind != P_SUB) || op.size != sz || op.dst == NONE || !is_ssa(O, op.dst)) {
                        inner = false;
                        break;
                    }
                    u32 ab = op.dst;
                    i64 abias = 0;
                    trace_affine(O, op.dst, sz, NONE, &ab, &abias);
                    inner = ab == ct.x;
                }
            }
            bool any_pred = false;
            for (u32 k = 0; k < B.npred && inner; ++k) {
                const u32 p = f->preds.data[B.pred + k];
                if (O->pos_of.data[p] == NONE || !edge_live(O, p, b)) continue;
                any_pred = true;
                if (!const_test(O, p, &pt)) { inner = false; break; }
                if (pt.x == ct.x) continue;
                const PirOp* pd = is_ssa(O, ct.x) ? pir_def(f, ct.x) : nullptr;
                if (pd && pd->kind == P_PHI && pd->block == b && k < pd->nsrc) {
                    u32 ab = pir_srcs(f, pd)[k];
                    i64 abias = 0;
                    trace_affine(O, ab, vsz(O, ct.raw_x), NONE, &ab, &abias);
                    inner = ab == pt.x;
                } else {
                    inner = false;
                }
            }
            if (inner && any_pred) continue;
            if (!cmp_tree(O, b, &tr)) continue;
            O->swroot.data[b] = 1;
            for (u32 k = 0; k < tr.m; ++k)
                if (key.data[tr.block[k]] == NONE) key.data[tr.block[k]] = b;
        }
        vec_free(&tr.leaf);
        vec_free(&tr.value);
        O->cmp_work = 0;
        for (u32 b = 0; b < nb; ++b) {
            const PirBlock& B = f->blocks.data[b];
            // (bytecode exception edges count for the order: a handler comes after the code it guards)
            for (u32 k = 0; k < B.nsucc; ++k) live.data[B.succ + k] = succ_live(O, b, k) || (B.neh && k + B.neh >= B.nsucc);
        }
        // a try's guarded blocks and its handlers are groups of their own (the body stays together before them)
        for (u32 i = 0; i < O->order.count; ++i)
            for (u32 r = 0; r < O->tries.count && r < 16; ++r) {
                if (in_try(O, O->tries.data[r], O->order.data[i])) group.data[O->order.data[i]] |= 1u << r;
                if (in_vm_handler(O, O->tries.data[r], O->order.data[i]) ||
                    in_native_handler(O, O->tries.data[r], O->order.data[i]))
                    group.data[O->order.data[i]] |= 1u << (16 + r);
            }
        dc_structure_order(f, live.data, O->tries.count ? group.data : nullptr, key.data, &O->order);
    }
    // labels: blocks that are entered other than by falling through from the previous block in this order (the
    // printer keeps the ones some goto still targets)
    memset(O->need_label.data, 0, nb);
    for (u32 i = 0; i < O->order.count; ++i) {
        const u32 b = O->order.data[i];
        const PirBlock& B = f->blocks.data[b];
        const u32 next = i + 1 < O->order.count ? O->order.data[i + 1] : NONE;
        const int cb = const_branch(O, b);
        const u32 term = term_of(O, b);
        const bool multi = term != NONE && (f->ops.data[term].kind == P_SWITCH || f->ops.data[term].kind == P_JMPIND);
        for (u32 k = 0; k < B.nsucc; ++k) {
            const u32 s = f->succs.data[B.succ + k];
            if (cb >= 0 && (int)k != cb) continue;
            if (B.neh && k + B.neh >= B.nsucc) {
                // Shared Wasm/d8 handlers and split Dalvik/JVM try runs may jump to a handler's label; drop_labels strips unused ones
                if (f->vm && (f->vm->isa == ISA_WASM || f->vm->isa == ISA_DALVIK || f->vm->isa == ISA_JVM || vm_block_has_normal_pred(O, s)))
                    O->need_label.data[s] = 1;
                continue;
            }
            if (s != next || il || multi || has_copies(O, b, s)) O->need_label.data[s] = 1;
            if (k == 0 && B.nsucc == 2 && cb < 0) O->need_label.data[s] = 1;   // taken edge of a conditional
        }
    }
    vresize(&O->pos_of, nb, 0xFF);
    for (u32 i = 0; i < O->order.count; ++i) O->pos_of.data[O->order.data[i]] = i;
    if (!il) {
        struct_defs(O);
        header(O);
        ct_push(&O->T, O->T.body);
        for (u32 r = 0; r < O->tries.count; ++r) O->tries.data[r].open = O->tries.data[r].done = 0;
        for (u32 k = 0; k < O->vmh.count; ++k) {
            O->vmh.data[k].hstart = O->vmh.data[k].hend = O->vmh.data[k].var = NONE;
            O->vmh.data[k].var_inl = O->vmh.data[k].saved = 0;
        }
        emit_range(O, 0, O->order.count, NONE, false, 0);
        ct_pop(&O->T);
        if (types_only) {                   // the handler funclets are decompiled
            record_types(O);
            return true;
        }
        tree_vars(O);
        ct_passes(&O->T, O->fold);
        if (f->vm && f->vm->isa == ISA_CIL) {
            cpass_cil_idioms(&O->T);
        } else if (f->vm && (f->vm->isa == ISA_JVM || f->vm->isa == ISA_DALVIK)) {
            const JavaIdiomCtx jctx = { f->prog, f->vm->isa };
            ct_java_idioms(&O->T, &jctx);
        }
        ct_place_decls(&O->T, d->opt.decls == DDECL_TOP, !(O->fold & DFO_DEAD));
    } else {
        for (u32 i = 0; i < O->order.count; ++i) {
            const u32 b = O->order.data[i];
            const u32 next = i + 1 < O->order.count ? O->order.data[i + 1] : NONE;
            if (i) {
                const u32 n = ct_add(&O->T, CS_LABEL);
                O->T.nodes.data[n].target = b;
                run_of(O, n, 0, [&] { label_tok(O, b); });
            }
            block_statements(O, b);
            terminator(O, b, next);
        }
    }
    ct_print(&O->T, O->out);
    if (il) {
        decomp_join(&tmp_out, il_text);
        decomp_out_free(&tmp_out);
    } else {
        record_types(O);
        // variable id -> (key, name) for renaming from the token stream
        out->var_keys.count = 0;
        for (u32 i = 0; i < O->vars.count; ++i) {
            const OutVar& v = O->vars.data[i];
            u32 k = NONE, n = NONE;
            auto put = [&](const char* s) {
                const u32 at = out->pool.count, len = (u32)strlen(s);
                if (!vec_reserve(&out->pool, at + len + 1)) return NONE;
                memcpy(out->pool.data + at, s, len + 1);
                out->pool.count += len + 1;
                return at;
            };
            if (v.key != NONE) k = put(O->names.data + v.key);
            n = put(var_name(O, i));
            vec_push(&out->var_keys, k);
            vec_push(&out->var_keys, n);
        }
    }
    out->nparams = O->nparams;
    out->ret = f->ret_kind;
    out->stats.vars = O->vars.count;
    return true;
}
