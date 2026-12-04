// JVM front end of the decompiler (docs/MANAGED.md §2.8 / §3.4 T4). A stack machine like
// CIL (vl_cil.cpp): blocks lifted in worklist order from the entry and the handlers (every JVM handler starts with the
// exception on the stack), the operand stack crossing a block boundary through LS_VAR slots per (depth, kind). Local
// variable slots are LS_VAR locations per (slot, width) like Dalvik registers (long / double take two slots), the
// parameters (this first) LS_VAR [0, nparams) copied into their slots at entry; names from the LocalVariableTable.
// Category-2 values are one stack entry, so pop2 / dup2 / dup_x2 / dup2_x* look at the kinds. lookupswitch becomes a
// compare chain, tableswitch a switch on (v - low); invokedynamic: `__concat(...)` (StringConcatFactory), `__lambda(...)`
// (LambdaMetafactory), `__indy(...)` otherwise. jsr / ret (pre-Java-6 finally subroutines) are not supported.
#include "ir/vl.h"
#include "fmt/java/jvm_module.h"
#include "fmt/vm/kotlin_meta.h"
#include <stdio.h>
#include <string.h>

static u32 vl_jvm_insn_name(const PirFunc* f, Rva insn, u8 what, char* buf, u32 cap);

namespace {

enum JKind : u8 { JK_INT, JK_LONG, JK_FLOAT, JK_DOUBLE, JK_REF, JK_RETADDR, JK_COUNT };

constexpr u32 MAX_LOCALS = 65536, MAX_STACK = 4096;
constexpr u32 JSR_MAX_DEPTH = 8, JSR_MAX_CLONES = 512, JSR_MAX_RETSLOTS = 16;

struct Ent {
    u32 v;
    u8 k;
    u32 ret_pc;                 // valid when k == JK_RETADDR, else NONE
};

struct RetSlot {
    u16 slot;
    u32 ret_pc;
};

struct SubCtx {
    u32 rets[JSR_MAX_DEPTH];
    u8 depth;
};

bool subctx_eq(const SubCtx& a, const SubCtx& b) {
    if (a.depth != b.depth) return false;
    for (u8 i = 0; i < a.depth; ++i)
        if (a.rets[i] != b.rets[i]) return false;
    return true;
}

struct BlkInst {
    u32 ab;                     // analysis block index (0..nb-1)
    u32 pb;                     // PIR block index in f->blocks
    SubCtx ctx;
    u8 seen, lifted;
    u32 first, count;           // JL.kpool / JL.rpool: incoming stack kinds + ret_pcs
    RetSlot ret_slots[JSR_MAX_RETSLOTS];
    u8 nret_slots;
};

struct JL {
    VlBuild b;
    PirFunc* f;
    const Analysis* a;
    const Image* img;
    const VmModule* mod;
    const JvmClassInfo* ci;
    const u8* d;                // class bytes (img->mem + ci->base)
    const JvmMember* jm;
    const Func* fn;
    u32 func, vmm;
    u32 nlocals, nparams;
    bool is_static, ok, has_jsr;
    u32* loc;                   // slot * 2 + wide -> location
    u32* param_loc;
    u8* param_wide;
    Vec<Ent> stk;
    Vec<u32> slots;             // stack slot locations: depth * JK_COUNT + kind
    Vec<BlkInst> insts;         // 0..nblocks-1: original blocks (depth 0); >= nblocks: jsr clones
    Vec<u8> kpool;
    Vec<u32> rpool;             // parallel to kpool: ret_pc for JK_RETADDR
    Vec<u32> work;              // inst_id worklist
    Vec<u32> sw_reach;          // inst_ids queued by switch / jsr / ret during current block
    SubCtx cur_ctx;
    RetSlot ret_slots[JSR_MAX_RETSLOTS];
    u8 nret_slots;
    u32 cloned_blocks;
    u32 nblocks;
    u32 allocs[16];             // values of `new` not constructed yet (nested: new A(new B())), for <init>
    u32 nallocs;
};

// Can the instruction throw (opcode; `wide` resolved)? Integer division, array / field / monitor access, calls,
// allocation, athrow, checkcast.
bool jvm_may_throw(u8 op) {
    switch (op) {
        case 0x6C: case 0x6D: case 0x70: case 0x71:                 // idiv ldiv irem lrem
        case 0xBE: case 0xBF: case 0xC0: case 0xC2: case 0xC3:      // arraylength athrow checkcast monitorenter/exit
        case 0xC5:                                                  // multianewarray
            return true;
        default:
            return (op >= 0x2E && op <= 0x35) || (op >= 0x4F && op <= 0x56) || (op >= 0xB2 && op <= 0xBD);
    }
}

bool kwide(u8 k) { return k == JK_LONG || k == JK_DOUBLE; }
bool kfloat(u8 k) { return k == JK_FLOAT || k == JK_DOUBLE; }
u8 ksize(u8 k) { return kwide(k) ? 8 : 4; }

u8 desc_kind(char c) {
    switch (c) {
        case 'J': return JK_LONG;
        case 'D': return JK_DOUBLE;
        case 'F': return JK_FLOAT;
        case 'L': case '[': return JK_REF;
        default: return JK_INT;
    }
}

// "(ILjava/lang/String;J)V" -> parameter kinds; *ret = kind or 0xFF for void. Returns the count (capped).
u32 parse_desc(const char* d, u8* kinds, u32 cap, u8* ret) {
    *ret = 0xFF;
    if (*d != '(') return 0;
    ++d;
    u32 n = 0;
    while (*d && *d != ')') {
        const char* s = d;
        while (*d == '[') ++d;
        if (*d == 'L') { while (*d && *d != ';') ++d; if (*d) ++d; }
        else if (*d) ++d;
        if (n < cap) kinds[n] = *s == '[' ? JK_REF : desc_kind(*s);
        ++n;
    }
    if (*d == ')' && d[1] && d[1] != 'V') *ret = d[1] == '[' ? JK_REF : desc_kind(d[1]);
    return n < cap ? n : cap;
}

// Display text of a descriptor or an internal class name: Java primitives, simple class names, T[].
void type_text(const char* d, char* buf, u32 cap, bool internal_name) {
    if (internal_name && d[0] != '[') {             // "java/lang/String" (Class entries)
        const char* last = d;
        for (const char* q = d; *q; ++q)
            if (*q == '/') last = q + 1;
        snprintf(buf, cap, "%s", last);
        return;
    }
    u32 dims = 0;
    while (*d == '[') { ++dims; ++d; }
    const char* prim = nullptr;
    switch (*d) {
        case 'Z': prim = "boolean"; break;
        case 'B': prim = "byte"; break;
        case 'S': prim = "short"; break;
        case 'C': prim = "char"; break;
        case 'I': prim = "int"; break;
        case 'J': prim = "long"; break;
        case 'F': prim = "float"; break;
        case 'D': prim = "double"; break;
        case 'V': prim = "void"; break;
        default: break;
    }
    u32 n;
    if (prim) n = (u32)snprintf(buf, cap, "%s", prim);
    else if (*d == 'L') {
        const char* s = d + 1;
        const char* e = s;
        while (*e && *e != ';') ++e;
        const char* last = s;
        for (const char* q = s; q < e; ++q)
            if (*q == '/') last = q + 1;
        n = (u32)snprintf(buf, cap, "%.*s", (int)(e - last), last);
    } else {
        n = (u32)snprintf(buf, cap, "%s", d);
    }
    if (n >= cap) n = cap ? cap - 1 : 0;
    for (u32 i = 0; i < dims && n + 3 < cap; ++i) { buf[n++] = '['; buf[n++] = ']'; buf[n] = 0; }
}

// ---- stack / locals ----

void push_ent(JL* L, Ent e) {
    if (L->stk.count >= MAX_STACK) { L->ok = false; return; }
    if (kfloat(e.k) && e.v != NONE) L->f->vals.data[e.v].vf |= VF_FLOAT;
    vec_push(&L->stk, e);
}

void push(JL* L, u32 v, u8 k) { push_ent(L, Ent{ v, k, NONE }); }

Ent pop_ent(JL* L) {
    if (L->stk.count) return L->stk.data[--L->stk.count];
    return Ent{ vb_const(&L->b, 0, 4), JK_INT, NONE };
}
u32 pop(JL* L) { return pop_ent(L).v; }

void ret_slot_set(JL* L, u32 slot, u32 ret_pc) {
    if (slot > 0xFFFFu) return;
    for (u8 i = 0; i < L->nret_slots; ++i) {
        if (L->ret_slots[i].slot == (u16)slot) { L->ret_slots[i].ret_pc = ret_pc; return; }
    }
    if (L->nret_slots < JSR_MAX_RETSLOTS) L->ret_slots[L->nret_slots++] = RetSlot{ (u16)slot, ret_pc };
}

void ret_slot_clear(JL* L, u32 slot) {
    for (u8 i = 0; i < L->nret_slots; ++i) {
        if (L->ret_slots[i].slot == (u16)slot) {
            L->ret_slots[i] = L->ret_slots[--L->nret_slots];
            return;
        }
    }
}

u32 ret_slot_get(const JL* L, u32 slot) {
    for (u8 i = 0; i < L->nret_slots; ++i)
        if (L->ret_slots[i].slot == (u16)slot) return L->ret_slots[i].ret_pc;
    return NONE;
}

u32 slot_loc(JL* L, u32 depth, u8 k) {
    const u32 key = depth * JK_COUNT + k;
    while (L->slots.count <= key) vec_push(&L->slots, NONE);
    if (L->slots.data[key] == NONE)
        L->slots.data[key] = pir_loc(L->f, LS_VAR, 0, ksize(k), (i32)(L->nparams + L->nlocals * 2 + key));
    return L->slots.data[key];
}

void spill_all(JL* L) {
    for (u32 i = 0; i < L->stk.count; ++i) {
        const Ent e = L->stk.data[i];
        if (e.k == JK_RETADDR) continue;
        vb_copy_to(&L->b, L->f->locs.data[slot_loc(L, i, e.k)].val, vb_resize(&L->b, e.v, ksize(e.k), false));
    }
}

u32 local_loc(JL* L, u32 slot, bool wide) {
    if (slot >= L->nlocals) { pir_warn(L->f, "bad local %u", slot); L->ok = false; return NONE; }
    const u32 k = slot * 2 + (wide ? 1 : 0);
    if (L->loc[k] == NONE) L->loc[k] = pir_loc(L->f, LS_VAR, 0, wide ? 8 : 4, (i32)(L->nparams + k));
    return L->loc[k];
}

void load_local(JL* L, u32 slot, u8 k) {
    if (L->has_jsr && k == JK_REF) {
        const u32 rpc = ret_slot_get(L, slot);
        if (rpc != NONE) { push_ent(L, Ent{ NONE, JK_RETADDR, rpc }); return; }
    }
    const u32 loc = local_loc(L, slot, kwide(k));
    push(L, loc != NONE ? vb_read(&L->b, loc) : vb_const(&L->b, 0, ksize(k)), k);
}

void store_local(JL* L, u32 slot, u8 k) {
    const Ent e = pop_ent(L);
    if (L->has_jsr) {
        if (e.k == JK_RETADDR) { ret_slot_set(L, slot, e.ret_pc); return; }
        ret_slot_clear(L, slot);
        if (kwide(k)) ret_slot_clear(L, slot + 1);
    }
    const u32 loc = local_loc(L, slot, kwide(k));
    if (loc != NONE) vb_copy_to(&L->b, L->f->locs.data[loc].val, vb_resize(&L->b, e.v, ksize(k), false));
}

u32 resolve_inst(JL* L, u32 ab, const SubCtx& ctx) {
    if (ab >= L->nblocks) return NONE;
    if (ctx.depth == 0) return ab;
    for (u32 i = L->nblocks; i < L->insts.count; ++i)
        if (L->insts.data[i].ab == ab && subctx_eq(L->insts.data[i].ctx, ctx)) return i;
    if (L->cloned_blocks >= JSR_MAX_CLONES) {
        pir_warn(L->f, "jsr inline block limit exceeded");
        L->ok = false;
        return NONE;
    }
    PirBlock* pb = vec_push(&L->f->blocks);
    if (!pb) { L->ok = false; return NONE; }
    pb->start = L->a->blocks[L->fn->first_block + ab].start;
    pb->flags = PB_SYNTH | PB_PIECE;
    const u32 pb_id = L->f->blocks.count - 1;
    BlkInst bi = {};
    bi.ab = ab;
    bi.pb = pb_id;
    bi.ctx = ctx;
    if (!vec_push(&L->insts, bi)) { L->ok = false; return NONE; }
    ++L->cloned_blocks;
    return L->insts.count - 1;
}

// ---- operand decoding ----

struct JIns {
    u16 op;                     // opcode (wide: 0x100 | op)
    u32 len;
    u32 idx;                    // cp index / local index
    i32 imm;                    // bipush / sipush / iinc constant / newarray type
    i32 br;                     // branch offset
};

bool jdecode(const u8* code, u32 code_len, u32 pc, JIns* in) {
    *in = {};
    if (pc >= code_len) return false;
    const u8* p = code + pc;
    const u32 avail = code_len - pc;
    const u8 op = p[0];
    in->op = op;
    auto need = [&](u32 n) { return n <= avail; };
    if (op == 0xC4) {                                       // wide
        if (!need(4)) return false;
        in->op = (u16)(0x100 | p[1]);
        in->idx = jvm_be16(p + 2);
        if (p[1] == 0x84) {
            if (!need(6)) return false;
            in->imm = (i16)jvm_be16(p + 4);
            in->len = 6;
        } else {
            in->len = 4;
        }
        return true;
    }
    if (op == 0xAA || op == 0xAB) {                         // tableswitch / lookupswitch
        const u32 pad = (4 - ((pc + 1) & 3)) & 3;
        u32 at = 1 + pad;
        if (!need(at + 12)) return false;
        if (op == 0xAA) {
            const i32 lo = (i32)jvm_be32(p + at + 4), hi = (i32)jvm_be32(p + at + 8);
            if (hi < lo || (i64)hi - lo > 65535) return false;
            const u32 n = (u32)(hi - lo + 1);
            if (!need(at + 12 + 4 * n)) return false;
            in->len = at + 12 + 4 * n;
        } else {
            const u32 n = jvm_be32(p + at + 4);
            if (n > 65536 || !need(at + 8 + 8 * n)) return false;
            in->len = at + 8 + 8 * n;
        }
        in->idx = pad;
        return true;
    }
    u32 len = 1;
    if (op == 0x10 || op == 0x12 || (op >= 0x15 && op <= 0x19) || (op >= 0x36 && op <= 0x3A) || op == 0xA9 || op == 0xBC) len = 2;
    else if (op == 0x11 || op == 0x13 || op == 0x14 || op == 0x84 || (op >= 0x99 && op <= 0xA8) || (op >= 0xB2 && op <= 0xB8) ||
             op == 0xBB || op == 0xBD || op == 0xC0 || op == 0xC1 || op == 0xC6 || op == 0xC7) len = 3;
    else if (op == 0xC5) len = 4;
    else if (op == 0xB9 || op == 0xBA || op == 0xC8 || op == 0xC9) len = 5;
    if (!need(len)) return false;
    in->len = len;
    switch (op) {
        case 0x10: in->imm = (i8)p[1]; break;
        case 0x11: in->imm = (i16)jvm_be16(p + 1); break;
        case 0x12: in->idx = p[1]; break;
        case 0x15: case 0x16: case 0x17: case 0x18: case 0x19: case 0x36: case 0x37: case 0x38: case 0x39: case 0x3A: case 0xA9:
            in->idx = p[1];
            break;
        case 0x84: in->idx = p[1]; in->imm = (i8)p[2]; break;
        case 0xBC: in->imm = p[1]; break;
        case 0xC8: case 0xC9: in->br = (i32)jvm_be32(p + 1); break;
        default:
            if ((op >= 0x99 && op <= 0xA8) || op == 0xC6 || op == 0xC7) in->br = (i16)jvm_be16(p + 1);
            else if (len >= 3) in->idx = jvm_be16(p + 1);
            if (op == 0xC5) in->imm = p[3];
            break;
    }
    return true;
}

// ---- members ----

// VF_RVA address of a constant-pool member / class (in-module code / field record / class, or import slot), else a
// unique constant.
u32 cp_const(JL* L, u32 idx) {
    Rva a = RVA_NONE;
    if (L->ci->res && idx < L->ci->cf.cp_count) {
        const JvmRes& r = L->ci->res[idx];
        switch (r.kind) {
            case JR_METHOD: if (r.id < L->mod->method_count) a = L->mod->methods[r.id].code; break;
            case JR_REF: if (r.id < L->mod->ref_count) a = L->mod->refs[r.id].slot; break;
            default: break;
        }
    }
    if (a != RVA_NONE) return vb_const_flag(&L->b, L->img->base + a, 4, VF_RVA);
    return vb_const(&L->b, 0x40000000u | idx, 4);
}

void member_desc(JL* L, u32 idx, char* name, u32 ncap, char* desc, u32 dcap) {
    u16 cls, nm, ds;
    name[0] = desc[0] = 0;
    if (!jvm_cp_member(&L->ci->cf, L->d, idx, &cls, &nm, &ds)) return;
    jvm_cp_str(&L->ci->cf, L->d, nm, name, ncap);
    jvm_cp_str(&L->ci->cf, L->d, ds, desc, dcap);
}

void lift_invoke(JL* L, const JIns& in) {
    char name[96], desc[512];
    member_desc(L, in.idx, name, sizeof(name), desc, sizeof(desc));
    u8 pk[64], rk;
    const u32 np = parse_desc(desc, pk, 60, &rk);
    if (desc[0] != '(') { pir_warn(L->f, "bad method reference"); L->ok = false; return; }
    PirFunc* f = L->f;
    const u16 op = in.op;
    if (op == 0xBA) {                                       // invokedynamic
        u32 args[64];
        u32 first = 0;
        for (u32 i = np; i-- > 0;) args[1 + i] = vb_resize(&L->b, pop(L), ksize(pk[i]), false);
        // which bootstrap: the first static argument's / handle's text names the factory
        const char* nm = "__indy";
        u16 bsm, nat;
        if (jvm_cp_pair(&L->ci->cf, L->d, in.idx, &bsm, &nat)) {
            u16 handle, nargs;
            u32 args_off;
            if (jvm_bootstrap(&L->ci->cf, L->d, bsm, &handle, &nargs, &args_off)) {
                char t[256];
                jvm_cp_text(&L->ci->cf, L->d, handle, t, sizeof(t));
                if (strstr(t, "StringConcatFactory")) nm = "__concat";
                else if (strstr(t, "LambdaMetafactory")) nm = "__lambda";
                else if (strstr(t, "SwitchBootstraps")) nm = strstr(t, "enumSwitch") ? "__enum_switch" : "__type_switch";
                else if (strstr(t, "ObjectMethods")) {
                    // a record's equals / hashCode / toString: __record_<method>("a;b", this[, other]) with the
                    // component names (bootstrap argument 1) first
                    static const char* const RM[][2] = { { "equals", "__record_equals" }, { "hashCode", "__record_hashCode" },
                                                         { "toString", "__record_toString" } };
                    nm = "__record_method";
                    for (const auto& rm : RM) if (!strcmp(name, rm[0])) nm = rm[1];
                    u32 cl = 0;
                    const u16 ns = nargs >= 2 && (u64)args_off + 4 <= L->ci->cf.size ? jvm_be16(L->d + args_off + 2) : 0;
                    const u8* names = ns && jvm_cp_tag(&L->ci->cf, ns) == JCP_STRING ? jvm_cp_utf8(&L->ci->cf, L->d, jvm_cp_name_index(&L->ci->cf, L->d, ns), &cl) : nullptr;
                    if (names && np < 63) {
                        args[0] = vb_const_flag(&L->b, L->img->base + (Rva)(names - L->img->mem), 4, VF_RVA);
                        const u32 r = vb_intrin(&L->b, nm, rk == 0xFF ? 4 : ksize(rk), args, (np < 14 ? np : 14) + 1, true);
                        if (rk != 0xFF) push(L, r, rk);
                        return;
                    }
                }
                // a concat recipe (bootstrap argument 0): its constant pieces (literals, jvm_load.cpp) and the
                // arguments in order
                u32 len = 0;
                const u8* rec = nullptr;
                if (!strcmp(nm, "__concat") && strstr(t, "WithConstants") && nargs >= 1 && (u64)args_off + 2 <= L->ci->cf.size) {
                    const u16 rs = jvm_be16(L->d + args_off);
                    if (jvm_cp_tag(&L->ci->cf, rs) == JCP_STRING) rec = jvm_cp_utf8(&L->ci->cf, L->d, jvm_cp_name_index(&L->ci->cf, L->d, rs), &len);
                }
                if (rec) {
                    // char / boolean arguments narrowed to their width: the emitter prints them as such
                    char letters[64];
                    const u32 nl = desc_param_letters(desc, letters, sizeof(letters));
                    for (u32 i = 0; i < np && i < nl; ++i)
                        if (letters[i] == 'C' || letters[i] == 'Z') args[1 + i] = vb_resize(&L->b, args[1 + i], letters[i] == 'C' ? 2 : 1, false);
                    Vec<u32> pieces = {};
                    u32 next_arg = 0, next_const = 1;
                    for (u32 k = 0; k < len;) {
                        if (rec[k] == 1) { if (next_arg < np) vec_push(&pieces, args[1 + next_arg++]); ++k; continue; }
                        if (rec[k] == 2) {                  // a bootstrap constant
                            const u32 at = args_off + 2 * next_const++;
                            if (next_const <= nargs && (u64)at + 2 <= L->ci->cf.size) {
                                const u16 ci = jvm_be16(L->d + at);
                                u32 cl = 0;
                                const u8* cs = jvm_cp_tag(&L->ci->cf, ci) == JCP_STRING ? jvm_cp_utf8(&L->ci->cf, L->d, jvm_cp_name_index(&L->ci->cf, L->d, ci), &cl) : nullptr;
                                vec_push(&pieces, cs ? vb_const_flag(&L->b, L->img->base + (Rva)(cs - L->img->mem), 4, VF_RVA) : cp_const(L, ci));
                            }
                            ++k;
                            continue;
                        }
                        u32 e = k;
                        while (e < len && rec[e] != 1 && rec[e] != 2) ++e;
                        vec_push(&pieces, vb_const_flag(&L->b, L->img->base + (Rva)(rec + k - L->img->mem), 4, VF_RVA));
                        k = e;
                    }
                    while (next_arg < np) vec_push(&pieces, args[1 + next_arg++]);
                    // at most 15 operands per intrinsic: longer recipes nest from the left
                    while (pieces.count > 15) {
                        const u32 inner = vb_intrin(&L->b, "__concat", 4, pieces.data, 15, false);
                        pieces.data[14] = inner;
                        memmove(pieces.data, pieces.data + 14, (pieces.count - 14) * sizeof(u32));
                        pieces.count -= 14;
                    }
                    const u32 r = vb_intrin(&L->b, "__concat", 4, pieces.data, pieces.count, true);
                    vec_free(&pieces);
                    if (rk != 0xFF) push(L, r, rk);
                    return;
                }
                // a lambda: its implementation method (bootstrap argument 1, a MethodHandle) as the first argument
                u16 kind, ref;
                if (!strcmp(nm, "__lambda") && nargs >= 2 && (u64)args_off + 4 <= L->ci->cf.size &&
                    jvm_cp_pair(&L->ci->cf, L->d, jvm_be16(L->d + args_off + 2), &kind, &ref)) {
                    args[0] = cp_const(L, ref);
                    first = 1;
                }
            }
        }
        const u32 cnt = (np < 14 ? np : 14) + first;
        const u32 r = vb_intrin(&L->b, nm, rk == 0xFF ? 4 : ksize(rk), args + 1 - first, cnt, true);
        if (rk != 0xFF) push(L, r, rk);
        return;
    }
    const bool stat = op == 0xB8;
    u32 args[66];
    u32 na = 0;
    u32 tmp[64];
    for (u32 i = np; i-- > 0;) tmp[i] = vb_resize(&L->b, pop(L), ksize(pk[i]), false);
    const u32 recv = stat ? NONE : pop(L);
    // new T; dup; <args>; invokespecial <init> -> new T(args): the receiver is the `new` value
    u32 ai = NONE;
    for (u32 i = 0; i < L->nallocs && recv != NONE; ++i) if (L->allocs[i] == recv) ai = i;
    if (op == 0xB7 && !strcmp(name, "<init>") && ai != NONE) {
        args[na++] = cp_const(L, in.idx);
        args[na++] = L->b.mem;
        for (u32 i = 0; i < np; ++i) args[na++] = tmp[i];
        const u32 call = vb_place(&L->b, pir_op(f, P_NEW, 0, L->b.mem, args, na));
        if (call == NONE) { L->ok = false; return; }
        f->ops.data[call].aux = VNEW_OBJECT;
        const u32 obj = vb_tmp_aux(&L->b, P_CALLOUT, 4, CO_INT, 0, 1, L->b.mem);
        for (u32 i = 0; i < L->stk.count; ++i)              // the dup'ed reference on the stack is the new object
            if (L->stk.data[i].v == recv) L->stk.data[i].v = obj;
        L->allocs[ai] = L->allocs[--L->nallocs];
        return;
    }
    args[na++] = cp_const(L, in.idx);
    args[na++] = L->b.mem;
    if (!stat) args[na++] = recv;
    for (u32 i = 0; i < np; ++i) args[na++] = tmp[i];
    const u32 call = vb_place(&L->b, pir_op(f, P_MCALL, 0, L->b.mem, args, na));
    if (call == NONE) { L->ok = false; return; }
    // invokespecial of a method of another class (a superclass's, or an interface's default through I.super.m()):
    // `super.m()`; of this class's own (private) method: `this.m()`
    bool super_call = false;
    if (op == 0xB7 && strcmp(name, "<init>") && recv != NONE) {
        u16 cls, nm, ds;
        char own[256], self[256];
        if (jvm_cp_member(&L->ci->cf, L->d, in.idx, &cls, &nm, &ds)) {
            jvm_cp_str(&L->ci->cf, L->d, cls, own, sizeof(own));
            jvm_cp_str(&L->ci->cf, L->d, jvm_cp_name_index(&L->ci->cf, L->d, L->ci->cf.this_class), self, sizeof(self));
            super_call = own[0] && self[0] && strcmp(own, self) != 0;
        }
    }
    f->ops.data[call].aux = stat ? (u8)VCK_STATIC : op == 0xB6 ? (u8)VCK_VIRTUAL : op == 0xB9 ? (u8)VCK_INTERFACE
                                  : super_call ? (u8)VCK_SPECIAL : (u8)VCK_INSTANCE;
    if (rk != 0xFF) push(L, vb_tmp_aux(&L->b, P_CALLOUT, ksize(rk), kfloat(rk) ? CO_FLOAT : CO_INT, 0, 1, L->b.mem), rk);
}

void lift_field(JL* L, const JIns& in) {
    char name[96], desc[256];
    member_desc(L, in.idx, name, sizeof(name), desc, sizeof(desc));
    const u8 k = desc[0] == '[' ? JK_REF : desc_kind(desc[0]);
    const u8 size = desc[0] == 'Z' || desc[0] == 'B' ? 1 : desc[0] == 'S' || desc[0] == 'C' ? 2 : ksize(k);
    const bool sign = desc[0] == 'B' || desc[0] == 'S';
    const bool stat = in.op == 0xB2 || in.op == 0xB3;
    PirFunc* f = L->f;
    const u32 id = cp_const(L, in.idx);
    if (in.op == 0xB3 || in.op == 0xB5) {
        const u32 v = vb_resize(&L->b, pop(L), size, false);
        const u32 obj = stat ? NONE : pop(L);
        const u32 s[4] = { id, obj, v, L->b.mem };
        const u32 o = vb_place(&L->b, pir_op(f, P_FSTORE, size, L->b.mem, s, 4));
        if (o != NONE) f->ops.data[o].aux = stat ? VFA_STATIC : VFA_INSTANCE;
        return;
    }
    const u32 obj = stat ? NONE : pop(L);
    u32 r = vb_tmp_aux(&L->b, P_FLOAD, size, stat ? VFA_STATIC : VFA_INSTANCE, 0, 3, id, obj, L->b.mem);
    if (size < ksize(k)) r = vb_resize(&L->b, r, ksize(k), sign);
    push(L, r, k);
}

void binop(JL* L, u16 kind, u8 k) {
    const u32 y = pop(L), x = pop(L);
    if (kfloat(k) && kind == P_SREM) {
        const u32 a[2] = { x, y };
        push(L, vb_intrin(&L->b, k == JK_FLOAT ? "fmodf" : "fmod", ksize(k), a, 2, false), k);
        return;
    }
    push(L, vb_tmp(&L->b, kind, ksize(k), 2, vb_resize(&L->b, x, ksize(k), false), vb_resize(&L->b, y, ksize(k), false)), k);
}

void conv(JL* L, u16 kind, u8 size, u8 k) {
    const u32 x = pop(L);
    push(L, vb_tmp(&L->b, kind, size, 1, x), k);
}

u32 new_synth_block(JL* L) {
    PirBlock* pb = vec_push(&L->f->blocks);
    if (!pb) return NONE;
    pb->start = RVA_NONE;
    pb->flags = PB_SYNTH;
    return L->f->blocks.count - 1;
}

// One instruction (pc relative to the code start). `term`: last of its block. extra_succ: lookupswitch chains.
void lift_insn(JL* L, u32 pc, bool term, u32 blk, u32* extra, u32* nextra) {
    const u8* code = L->d + L->jm->code_off;
    JIns in;
    if (!jdecode(code, L->jm->code_len, pc, &in)) { pir_warn(L->f, "undecodable JVM bytecode at %u", pc); L->ok = false; return; }
    const Rva rva = L->ci->base + L->jm->code_off + pc;
    L->b.at = rva;
    PirFunc* f = L->f;
    const JvmClassFile* cf = &L->ci->cf;
    const u16 op = in.op;
    auto cbr = [&](u32 cond) { if (term) spill_all(L); vb_cbranch(&L->b, cond); };
    auto cmp0 = [&](u16 k) { const Ent e = pop_ent(L); cbr(vb_tmp(&L->b, k, 1, 2, e.v, vb_const_flag(&L->b, 0, 4, e.k == JK_REF ? VF_NULL : 0))); };
    auto cmp2 = [&](u16 k) { const u32 y = pop(L), x = pop(L); cbr(vb_tmp(&L->b, k, 1, 2, x, y)); };
    if (op >= 0x1A && op <= 0x2D) { const u32 n = (op - 0x1A) % 4; static const u8 kk[5] = { JK_INT, JK_LONG, JK_FLOAT, JK_DOUBLE, JK_REF }; load_local(L, n, kk[(op - 0x1A) / 4]); goto done; }
    if (op >= 0x3B && op <= 0x4E) { const u32 n = (op - 0x3B) % 4; static const u8 kk[5] = { JK_INT, JK_LONG, JK_FLOAT, JK_DOUBLE, JK_REF }; store_local(L, n, kk[(op - 0x3B) / 4]); goto done; }
    switch (op) {
        case 0x00: break;
        case 0x01: push(L, vb_const_flag(&L->b, 0, 4, VF_NULL), JK_REF); break;
        case 0x02: case 0x03: case 0x04: case 0x05: case 0x06: case 0x07: case 0x08:
            push(L, vb_const(&L->b, (u64)(i64)(op - 0x03), 4), JK_INT);
            break;
        case 0x09: case 0x0A: push(L, vb_const(&L->b, op - 0x09, 8), JK_LONG); break;
        case 0x0B: case 0x0C: case 0x0D: {
            const f32 v = (f32)(op - 0x0B);
            u32 bits;
            memcpy(&bits, &v, 4);
            push(L, vb_const(&L->b, bits, 4), JK_FLOAT);
            break;
        }
        case 0x0E: case 0x0F: {
            const f64 v = (f64)(op - 0x0E);
            u64 bits;
            memcpy(&bits, &v, 8);
            push(L, vb_const(&L->b, bits, 8), JK_DOUBLE);
            break;
        }
        case 0x10: case 0x11: push(L, vb_const(&L->b, (u64)(i64)in.imm, 4), JK_INT); break;
        case 0x12: case 0x13: case 0x14: {                  // ldc / ldc_w / ldc2_w
            const u8 tag = jvm_cp_tag(cf, in.idx);
            switch (tag) {
                case JCP_INTEGER: push(L, vb_const(&L->b, jvm_cp_u32(cf, L->d, in.idx), 4), JK_INT); break;
                case JCP_FLOAT: push(L, vb_const(&L->b, jvm_cp_u32(cf, L->d, in.idx), 4), JK_FLOAT); break;
                case JCP_LONG: push(L, vb_const(&L->b, jvm_cp_u64(cf, L->d, in.idx), 8), JK_LONG); break;
                case JCP_DOUBLE: push(L, vb_const(&L->b, jvm_cp_u64(cf, L->d, in.idx), 8), JK_DOUBLE); break;
                case JCP_STRING: {
                    // the literal: the string's MUTF-8 bytes in the class (a module literal at that address)
                    u32 len = 0;
                    const u8* s = jvm_cp_utf8(cf, L->d, jvm_cp_name_index(cf, L->d, in.idx), &len);
                    const Rva at = s ? (Rva)(s - L->img->mem) : RVA_NONE;
                    push(L, at != RVA_NONE ? vb_const_flag(&L->b, L->img->base + at, 4, VF_RVA) : vb_const(&L->b, 0, 4), JK_REF);
                    break;
                }
                default: {                                  // Class / MethodType / MethodHandle / Dynamic
                    const u32 a[1] = { cp_const(L, in.idx) };
                    push(L, vb_intrin(&L->b, tag == JCP_CLASS ? "__class" : "__ldc", 4, a, 1, false), tag == JCP_DYNAMIC ? JK_INT : JK_REF);
                    break;
                }
            }
            break;
        }
        case 0x15: case 0x115: load_local(L, in.idx, JK_INT); break;
        case 0x16: case 0x116: load_local(L, in.idx, JK_LONG); break;
        case 0x17: case 0x117: load_local(L, in.idx, JK_FLOAT); break;
        case 0x18: case 0x118: load_local(L, in.idx, JK_DOUBLE); break;
        case 0x19: case 0x119: load_local(L, in.idx, JK_REF); break;
        case 0x36: case 0x136: store_local(L, in.idx, JK_INT); break;
        case 0x37: case 0x137: store_local(L, in.idx, JK_LONG); break;
        case 0x38: case 0x138: store_local(L, in.idx, JK_FLOAT); break;
        case 0x39: case 0x139: store_local(L, in.idx, JK_DOUBLE); break;
        case 0x3A: case 0x13A: store_local(L, in.idx, JK_REF); break;
        case 0x2E: case 0x2F: case 0x30: case 0x31: case 0x32: case 0x33: case 0x34: case 0x35: {   // xaload
            static const u8 sz[8] = { 4, 8, 4, 8, 4, 1, 2, 2 }, kk[8] = { JK_INT, JK_LONG, JK_FLOAT, JK_DOUBLE, JK_REF, JK_INT, JK_INT, JK_INT };
            static const u8 sg[8] = { 1, 1, 0, 0, 0, 1, 0, 1 };
            const u32 i = op - 0x2E;
            const u32 idx = pop(L), arr = pop(L);
            u32 r = vb_tmp(&L->b, P_ALOAD, sz[i], 3, arr, idx, L->b.mem);
            if (sz[i] < 4) r = vb_resize(&L->b, r, 4, sg[i] != 0);
            push(L, r, kk[i]);
            break;
        }
        case 0x4F: case 0x50: case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: {   // xastore
            static const u8 sz[8] = { 4, 8, 4, 8, 4, 1, 2, 2 };
            const u32 i = op - 0x4F;
            const u32 v = pop(L), idx = pop(L), arr = pop(L);
            const u32 s[4] = { arr, idx, vb_resize(&L->b, v, sz[i], false), L->b.mem };
            vb_place(&L->b, pir_op(f, P_ASTORE, sz[i], L->b.mem, s, 4));
            break;
        }
        case 0x57: pop(L); break;
        case 0x58: { const Ent e = pop_ent(L); if (!kwide(e.k)) pop(L); break; }
        case 0x59: { const Ent e = pop_ent(L); push_ent(L, e); push_ent(L, e); break; }
        case 0x5A: { const Ent a = pop_ent(L), b = pop_ent(L); push_ent(L, a); push_ent(L, b); push_ent(L, a); break; }
        case 0x5B: {                                        // dup_x2
            const Ent a = pop_ent(L), b = pop_ent(L);
            if (kwide(b.k)) { push_ent(L, a); push_ent(L, b); push_ent(L, a); break; }
            const Ent c = pop_ent(L);
            push_ent(L, a); push_ent(L, c); push_ent(L, b); push_ent(L, a);
            break;
        }
        case 0x5C: {                                        // dup2
            const Ent a = pop_ent(L);
            if (kwide(a.k)) { push_ent(L, a); push_ent(L, a); break; }
            const Ent b = pop_ent(L);
            push_ent(L, b); push_ent(L, a); push_ent(L, b); push_ent(L, a);
            break;
        }
        case 0x5D: {                                        // dup2_x1
            const Ent a = pop_ent(L);
            if (kwide(a.k)) { const Ent b = pop_ent(L); push_ent(L, a); push_ent(L, b); push_ent(L, a); break; }
            const Ent b = pop_ent(L), c = pop_ent(L);
            push_ent(L, b); push_ent(L, a); push_ent(L, c); push_ent(L, b); push_ent(L, a);
            break;
        }
        case 0x5E: {                                        // dup2_x2 (form by categories)
            const Ent a = pop_ent(L);
            if (kwide(a.k)) {
                const Ent b = pop_ent(L);
                if (kwide(b.k)) { push_ent(L, a); push_ent(L, b); push_ent(L, a); break; }
                const Ent c = pop_ent(L);
                push_ent(L, a); push_ent(L, c); push_ent(L, b); push_ent(L, a);
                break;
            }
            const Ent b = pop_ent(L), c = pop_ent(L);
            if (kwide(c.k)) { push_ent(L, b); push_ent(L, a); push_ent(L, c); push_ent(L, b); push_ent(L, a); break; }
            const Ent dd = pop_ent(L);
            push_ent(L, b); push_ent(L, a); push_ent(L, dd); push_ent(L, c); push_ent(L, b); push_ent(L, a);
            break;
        }
        case 0x5F: { const Ent a = pop_ent(L), b = pop_ent(L); push_ent(L, a); push_ent(L, b); break; }
        default: break;
    }
    if (op >= 0x60 && op <= 0x83) {                         // arithmetic: four kinds per operation
        static const u8 kk[4] = { JK_INT, JK_LONG, JK_FLOAT, JK_DOUBLE };
        if (op <= 0x77) {
            const u32 g = (op - 0x60) / 4, kind = (op - 0x60) % 4;
            static const u16 ik[6] = { P_ADD, P_SUB, P_MUL, P_SDIV, P_SREM, P_NEG };
            static const u16 fk[6] = { P_FADD, P_FSUB, P_FMUL, P_FDIV, P_SREM, P_FNEG };
            const u8 k = kk[kind];
            if (g == 5) { const u32 x = pop(L); push(L, vb_tmp(&L->b, kfloat(k) ? P_FNEG : P_NEG, ksize(k), 1, x), k); }
            else binop(L, kfloat(k) ? fk[g] : ik[g], k);
        } else {                                            // shifts / logic: int and long pairs
            const u32 g = (op - 0x78) / 2;
            const u8 k = (op - 0x78) % 2 ? JK_LONG : JK_INT;
            static const u16 lk[6] = { P_SHL, P_SAR, P_SHR, P_AND, P_OR, P_XOR };
            if (g < 3) {
                const u32 cnt = pop(L), x = pop(L);
                push(L, vb_tmp(&L->b, lk[g], ksize(k), 2, x, vb_resize(&L->b, cnt, ksize(k), false)), k);
            } else {
                binop(L, lk[g], k);
            }
        }
        goto done;
    }
    switch (op) {
        case 0x84: case 0x184: {                            // iinc
            const u32 loc = local_loc(L, in.idx, false);
            if (loc == NONE) break;
            const u32 v = vb_read(&L->b, loc);
            vb_copy_to(&L->b, f->locs.data[loc].val, vb_tmp(&L->b, P_ADD, 4, 2, v, vb_const(&L->b, (u64)(i64)in.imm, 4)));
            break;
        }
        case 0x85: conv(L, P_SEXT, 8, JK_LONG); break;
        case 0x86: conv(L, P_I2F, 4, JK_FLOAT); break;
        case 0x87: conv(L, P_I2F, 8, JK_DOUBLE); break;
        case 0x88: conv(L, P_TRUNC, 4, JK_INT); break;
        case 0x89: conv(L, P_I2F, 4, JK_FLOAT); break;
        case 0x8A: conv(L, P_I2F, 8, JK_DOUBLE); break;
        case 0x8B: conv(L, P_F2I, 4, JK_INT); break;
        case 0x8C: conv(L, P_F2I, 8, JK_LONG); break;
        case 0x8D: conv(L, P_F2F, 8, JK_DOUBLE); break;
        case 0x8E: conv(L, P_F2I, 4, JK_INT); break;
        case 0x8F: conv(L, P_F2I, 8, JK_LONG); break;
        case 0x90: conv(L, P_F2F, 4, JK_FLOAT); break;
        case 0x91: push(L, vb_tmp(&L->b, P_SEXT, 4, 1, vb_tmp(&L->b, P_TRUNC, 1, 1, pop(L))), JK_INT); break;
        case 0x92: push(L, vb_tmp(&L->b, P_ZEXT, 4, 1, vb_tmp(&L->b, P_TRUNC, 2, 1, pop(L))), JK_INT); break;
        case 0x93: push(L, vb_tmp(&L->b, P_SEXT, 4, 1, vb_tmp(&L->b, P_TRUNC, 2, 1, pop(L))), JK_INT); break;
        case 0x94: case 0x95: case 0x96: case 0x97: case 0x98: {       // lcmp / fcmpl / fcmpg / dcmpl / dcmpg
            const u32 y = pop(L), x = pop(L);
            push(L, vb_cmp3(&L->b, x, y, op != 0x94, op == 0x96 || op == 0x98), JK_INT);
            break;
        }
        case 0x99: cmp0(P_EQ); break;
        case 0x9A: cmp0(P_NE); break;
        case 0x9B: cmp0(P_SLT); break;
        case 0x9C: cmp0(P_SGE); break;
        case 0x9D: cmp0(P_SGT); break;
        case 0x9E: cmp0(P_SLE); break;
        case 0x9F: case 0xA5: cmp2(P_EQ); break;
        case 0xA0: case 0xA6: cmp2(P_NE); break;
        case 0xA1: cmp2(P_SLT); break;
        case 0xA2: cmp2(P_SGE); break;
        case 0xA3: cmp2(P_SGT); break;
        case 0xA4: cmp2(P_SLE); break;
        case 0xC6: cmp0(P_EQ); break;
        case 0xC7: cmp0(P_NE); break;
        case 0xA7: case 0xC8: if (term) spill_all(L); vb_branch(&L->b); break;
        case 0xA8: case 0xC9: {                             // jsr / jsr_w: inline subroutine per return address
            if (L->cur_ctx.depth >= JSR_MAX_DEPTH) {
                pir_warn(f, "jsr nesting depth exceeded");
                L->ok = false;
                break;
            }
            const u32 ret_pc = pc + in.len;
            const i64 tpc = (i64)pc + in.br;
            const Rva code_base = L->ci->base + L->jm->code_off;
            const u32 tab = tpc >= 0 && (u64)tpc < L->jm->code_len ? vl_block_at(L->a, L->func, code_base + (u32)tpc) : NONE;
            if (tab == NONE) { pir_warn(f, "bad jsr target"); L->ok = false; break; }
            push_ent(L, Ent{ NONE, JK_RETADDR, ret_pc });
            if (term) spill_all(L);
            SubCtx child = L->cur_ctx;
            child.rets[child.depth++] = ret_pc;
            const u32 tinst = resolve_inst(L, tab, child);
            if (tinst == NONE) break;
            vb_branch(&L->b);
            extra[(*nextra)++] = L->insts.data[tinst].pb;
            vec_push(&L->sw_reach, tinst);
            break;
        }
        case 0xA9: case 0x1A9: {                            // ret / wide ret
            u32 ret_pc = ret_slot_get(L, in.idx);
            if (ret_pc == NONE && L->cur_ctx.depth > 0) ret_pc = L->cur_ctx.rets[L->cur_ctx.depth - 1];
            const Rva code_base = L->ci->base + L->jm->code_off;
            const u32 rab = ret_pc != NONE && ret_pc < L->jm->code_len ? vl_block_at(L->a, L->func, code_base + ret_pc) : NONE;
            if (rab == NONE) { pir_warn(f, "bad ret target"); L->ok = false; break; }
            SubCtx parent = L->cur_ctx;
            for (u8 d = parent.depth; d-- > 0;) {
                if (parent.rets[d] == ret_pc) { parent.depth = d; break; }
            }
            if (term) spill_all(L);
            const u32 rinst = resolve_inst(L, rab, parent);
            if (rinst == NONE) break;
            vb_branch(&L->b);
            extra[(*nextra)++] = L->insts.data[rinst].pb;
            vec_push(&L->sw_reach, rinst);
            break;
        }
        case 0xAA: {                                        // tableswitch
            const u8* p = code + pc + 1 + in.idx;
            const i32 dflt = (i32)jvm_be32(p), lo = (i32)jvm_be32(p + 4), hi = (i32)jvm_be32(p + 8);
            const u32 n = (u32)((i64)hi - (i64)lo + 1);
            u32 idx = pop(L);
            if (term) spill_all(L);
            if (L->cur_ctx.depth > 0) {                     // inside jsr clone: compare chain targeting cloned blocks
                const u32 dflt_inst = resolve_inst(L, vl_block_at(L->a, L->func, (Rva)((i64)rva + dflt)), L->cur_ctx);
                const u32 dflt_pb = dflt_inst != NONE ? L->insts.data[dflt_inst].pb : NONE;
                if (dflt_inst != NONE) vec_push(&L->sw_reach, dflt_inst);
                vb_branch(&L->b);
                if (!n) { extra[(*nextra)++] = dflt_pb; break; }
                u32 cur = new_synth_block(L);
                if (cur == NONE) { L->ok = false; break; }
                extra[(*nextra)++] = cur;
                for (u32 i = 0; i < n && L->ok; ++i) {
                    const i32 off = (i32)jvm_be32(p + 12 + 4 * i);
                    const u32 ti = resolve_inst(L, vl_block_at(L->a, L->func, (Rva)((i64)rva + off)), L->cur_ctx);
                    const u32 tb = ti != NONE ? L->insts.data[ti].pb : dflt_pb;
                    if (ti != NONE) vec_push(&L->sw_reach, ti);
                    const u32 nx = i + 1 < n ? new_synth_block(L) : dflt_pb;
                    vb_begin_block(&L->b, cur);
                    vb_cbranch(&L->b, vb_tmp(&L->b, P_EQ, 1, 2, idx, vb_const(&L->b, (u64)((i64)lo + (i64)i), 4)));
                    const u32 s[2] = { tb, nx };
                    vb_succs(&L->b, cur, s, 2);
                    cur = nx;
                }
                L->b.blk = blk;
                break;
            }
            Rva* t = arena_push_array<Rva>(&f->dc->arena, n + 1);
            if (!t) { L->ok = false; break; }
            for (u32 i = 0; i < n; ++i) t[i] = (Rva)((i64)rva + (i32)jvm_be32(p + 12 + 4 * i));
            vb_switch(&L->b, idx, t, n, (Rva)((i64)rva + dflt), (i64)lo);
            break;
        }
        case 0xAB: {                                        // lookupswitch: compare chain
            const u8* p = code + pc + 1 + in.idx;
            const i32 dflt = (i32)jvm_be32(p);
            const u32 n = jvm_be32(p + 4);
            const u32 v = pop(L);
            if (term) spill_all(L);
            const u32 dflt_inst = resolve_inst(L, vl_block_at(L->a, L->func, (Rva)((i64)rva + dflt)), L->cur_ctx);
            const u32 dflt_b = dflt_inst != NONE ? L->insts.data[dflt_inst].pb : NONE;
            if (dflt_inst != NONE) vec_push(&L->sw_reach, dflt_inst);
            vb_branch(&L->b);
            if (!n) { extra[(*nextra)++] = dflt_b; break; }
            u32 cur = new_synth_block(L);
            if (cur == NONE) { L->ok = false; break; }
            extra[(*nextra)++] = cur;
            for (u32 i = 0; i < n && L->ok; ++i) {
                const i32 key = (i32)jvm_be32(p + 8 + 8 * i), off = (i32)jvm_be32(p + 12 + 8 * i);
                const u32 ti = resolve_inst(L, vl_block_at(L->a, L->func, (Rva)((i64)rva + off)), L->cur_ctx);
                const u32 tb = ti != NONE ? L->insts.data[ti].pb : dflt_b;
                if (ti != NONE) vec_push(&L->sw_reach, ti);
                const u32 nx = i + 1 < n ? new_synth_block(L) : dflt_b;
                vb_begin_block(&L->b, cur);
                vb_cbranch(&L->b, vb_tmp(&L->b, P_EQ, 1, 2, v, vb_const(&L->b, (u64)(i64)key, 4)));
                const u32 s[2] = { tb, nx };
                vb_succs(&L->b, cur, s, 2);
                cur = nx;
            }
            L->b.blk = blk;
            break;
        }
        case 0xAC: case 0xAD: case 0xAE: case 0xAF: case 0xB0: {
            const u32 v = pop(L);
            vb_ret(&L->b, vb_resize(&L->b, v, f->ret_size ? f->ret_size : 4, false));
            L->stk.count = 0;
            break;
        }
        case 0xB1: vb_ret(&L->b, NONE); L->stk.count = 0; break;
        case 0xB2: case 0xB3: case 0xB4: case 0xB5: lift_field(L, in); break;
        case 0xB6: case 0xB7: case 0xB8: case 0xB9: case 0xBA: lift_invoke(L, in); break;
        case 0xBB: {                                        // new: constructed by the <init> call
            // (the site's address as a second operand: two allocations never fold into one; not printed)
            const u32 a[2] = { cp_const(L, in.idx), vb_const(&L->b, rva, 4) };
            const u32 v = vb_intrin(&L->b, "__alloc", 4, a, 2, false);
            if (L->nallocs < 16) L->allocs[L->nallocs++] = v;
            push(L, v, JK_REF);
            break;
        }
        case 0xBC: case 0xBD: {                             // newarray / anewarray
            const u32 n = pop(L);
            const u32 a[3] = { op == 0xBC ? vb_const(&L->b, 0x50000000u | (u32)in.imm, 4) : cp_const(L, in.idx), L->b.mem, n };
            const u32 o = vb_place(&L->b, pir_op(f, P_NEW, 0, L->b.mem, a, 3));
            if (o != NONE) f->ops.data[o].aux = VNEW_ARRAY;
            push(L, vb_tmp_aux(&L->b, P_CALLOUT, 4, CO_INT, 0, 1, L->b.mem), JK_REF);
            break;
        }
        case 0xC5: {                                        // multianewarray
            u32 a[16];
            u32 n = (u32)in.imm < 14 ? (u32)in.imm : 14;
            for (u32 i = n; i-- > 0;) a[i + 1] = pop(L);
            a[0] = cp_const(L, in.idx);
            push(L, vb_intrin(&L->b, "__new_multiarray", 4, a, n + 1, true), JK_REF);
            break;
        }
        case 0xBE: push(L, vb_tmp(&L->b, P_ALEN, 4, 1, pop(L)), JK_INT); break;
        case 0xBF: {
            const u32 s[2] = { pop(L), L->b.mem };
            vb_place(&L->b, pir_op(f, P_THROW, 0, NONE, s, 2));
            L->stk.count = 0;
            break;
        }
        case 0xC0: { const u32 x = pop(L); push(L, vb_tmp(&L->b, P_CAST, 4, 2, cp_const(L, in.idx), x), JK_REF); break; }
        case 0xC1: { const u32 x = pop(L); push(L, vb_tmp_aux(&L->b, P_INSTOF, 4, 1, 0, 2, cp_const(L, in.idx), x), JK_INT); break; }
        case 0xC2: case 0xC3: {
            const u32 s[2] = { pop(L), L->b.mem };
            const u32 o = vb_place(&L->b, pir_op(f, P_MONITOR, 0, L->b.mem, s, 2));
            if (o != NONE) f->ops.data[o].aux = op == 0xC3 ? 1 : 0;
            break;
        }
        default:
            if (op <= 0x5F || (op >= 0x1A && op <= 0x4E) || (op >= 0x60 && op <= 0x83)) break;
            if (op == 0xCA || op >= 0xFE) { break; }
            pir_warn(f, "unsupported JVM opcode %X at %llX", op, (unsigned long long)(L->img->base + rva));
            L->ok = false;
            break;
    }
done:
    if (term) {
        const bool branches = (op >= 0x99 && op <= 0xA9) || op == 0x1A9 || op == 0xC6 || op == 0xC7 || op == 0xC8 || op == 0xC9 ||
                              op == 0xAA || op == 0xAB || (op >= 0xAC && op <= 0xB1) || op == 0xBF;
        if (!branches) spill_all(L);
    }
}

void reach(JL* L, u32 inst_id) {
    if (inst_id >= L->insts.count || L->insts.data[inst_id].seen) return;
    BlkInst& bi = L->insts.data[inst_id];
    bi.seen = 1;
    bi.first = L->kpool.count;
    bi.count = L->stk.count;
    for (u32 i = 0; i < L->stk.count; ++i) {
        vec_push(&L->kpool, L->stk.data[i].k);
        vec_push(&L->rpool, L->stk.data[i].ret_pc);
    }
    bi.nret_slots = L->nret_slots;
    for (u8 i = 0; i < L->nret_slots; ++i) bi.ret_slots[i] = L->ret_slots[i];
    vec_push(&L->work, inst_id);
}

// Formats a StackMapTable verification type as a Java type string (null for TOP / NULL / ambiguous INTEGER).
const char* verify_type_text(const JvmClassFile* cf, const u8* d, const JvmMember* jm, const JvmVerifyType& vt, Arena* ar) {
    char t[256], tb[128];
    switch (vt.tag) {
        case JVT_FLOAT: return "float";
        case JVT_DOUBLE: return "double";
        case JVT_LONG: return "long";
        case JVT_UNINIT_THIS:
            jvm_cp_str(cf, d, jvm_cp_name_index(cf, d, cf->this_class), t, sizeof(t));
            if (!t[0]) return nullptr;
            type_text(t, tb, sizeof(tb), true);
            return arena_strdup(ar, tb, (u32)strlen(tb));
        case JVT_OBJECT:
            if (!vt.data || jvm_cp_tag(cf, vt.data) != JCP_CLASS) return nullptr;
            jvm_cp_str(cf, d, jvm_cp_name_index(cf, d, vt.data), t, sizeof(t));
            if (!t[0]) return nullptr;
            type_text(t, tb, sizeof(tb), t[0] != '[');
            return arena_strdup(ar, tb, (u32)strlen(tb));
        case JVT_UNINIT: {
            if ((u32)vt.data + 3 <= jm->code_len && d[jm->code_off + vt.data] == 0xBB) {
                const u16 ci = jvm_be16(d + jm->code_off + vt.data + 1);
                if (jvm_cp_tag(cf, ci) == JCP_CLASS) {
                    jvm_cp_str(cf, d, jvm_cp_name_index(cf, d, ci), t, sizeof(t));
                    if (t[0]) {
                        type_text(t, tb, sizeof(tb), t[0] != '[');
                        return arena_strdup(ar, tb, (u32)strlen(tb));
                    }
                }
            }
            return nullptr;
        }
        default: return nullptr;
    }
}

bool jvm_lift(PirFunc* f, Decompiler* dc, u32 func) {
    const Analysis* a = dc->an;
    JL L = {};
    L.f = f;
    L.a = a;
    L.img = &a->prog->img;
    L.mod = L.img->vm;
    L.fn = &a->funcs[func];
    L.func = func;
    L.ok = true;
    L.nallocs = 0;
    if (!jvm_state(L.mod)) { pir_warn(f, "no JVM module"); return false; }
    L.vmm = vm_method_starting(L.mod, L.fn->start);
    bool exact_method = L.vmm != VM_NONE;
    if (L.vmm == VM_NONE) L.vmm = vm_method_at(L.mod, L.fn->start);
    JvmMember synth_jm = {};
    u32 mi = 0xFFFFu;
    if (L.vmm != VM_NONE) {
        L.ci = jvm_class_of_method(L.mod, L.vmm);
        if (!L.ci) { pir_warn(f, "no class"); return false; }
        mi = jvm_method_index(L.ci, L.vmm);
        if (mi >= L.ci->cf.method_count) { pir_warn(f, "no method record"); return false; }
        L.jm = &L.ci->cf.methods[mi];
        if (!L.jm->code_len || L.fn->start < L.ci->base + L.jm->code_off ||
            L.fn->start >= L.ci->base + L.jm->code_off + L.jm->code_len) {
            pir_warn(f, "code mismatch");
            return false;
        }
        exact_method = L.ci->base + L.jm->code_off == L.fn->start;
    } else {
        // User-created bytecode function outside any known method record.
        L.ci = jvm_class_at(L.mod, L.fn->start);
        if (!L.ci || L.fn->end <= L.fn->start || L.fn->end - L.ci->base > L.ci->cf.size) {
            pir_warn(f, "no method");
            return false;
        }
        synth_jm.flags = JACC_STATIC;
        synth_jm.code_off = L.fn->start - L.ci->base;
        synth_jm.code_len = L.fn->end - L.fn->start;
        synth_jm.max_locals = 64;
        L.jm = &synth_jm;
    }
    L.d = L.img->mem + L.ci->base;
    L.nlocals = L.jm->max_locals ? L.jm->max_locals : 1;
    L.is_static = !exact_method || (L.jm->flags & JACC_STATIC) != 0;
    char desc[512] = "()V";
    if (exact_method) jvm_cp_str(&L.ci->cf, L.d, L.jm->desc, desc, sizeof(desc));
    u8 pk[256], rk;
    const u32 np = parse_desc(desc, pk, 250, &rk);
    L.nparams = exact_method ? np + (L.is_static ? 0 : 1) : 0;
    if (L.nlocals > MAX_LOCALS || L.nparams > 255) return false;
    Arena* ar = &dc->arena;
    L.loc = arena_push_array<u32>(ar, L.nlocals * 2 + 2);
    L.param_loc = arena_push_array<u32>(ar, L.nparams + 1);
    L.param_wide = arena_push_array<u8>(ar, L.nparams + 1);
    if (!L.loc || !L.param_loc || !L.param_wide) return false;
    for (u32 i = 0; i < L.nlocals * 2 + 2; ++i) L.loc[i] = NONE;
    vb_init(&L.b, f);
    for (u32 i = 0; i < L.nparams; ++i) {
        const u8 k = !L.is_static && i == 0 ? (u8)JK_REF : pk[i - (L.is_static ? 0 : 1)];
        L.param_wide[i] = kwide(k);
        L.param_loc[i] = pir_loc(f, LS_VAR, 0, ksize(k), (i32)i);
    }
    f->ret_kind = rk == 0xFF ? RET_VOID : kfloat(rk) ? RET_FLOAT : RET_INT;
    f->ret_size = rk == 0xFF ? 0 : ksize(rk);

    // Pre-scan function instructions for jsr / jsr_w / ret.
    for (u32 b = 0; b < L.fn->block_count && !L.has_jsr; ++b) {
        const Block& blk = a->blocks[L.fn->first_block + b];
        for (u32 k = 0; k < blk.insn_count && !L.has_jsr; ++k) {
            const u16 op = a->insns[blk.first_insn + k].mnemonic;
            if (op == 0xA8 || op == 0xA9 || op == 0xC9 || op == 0x1A9) L.has_jsr = true;
        }
    }

    // names / types from LocalVariableTable, MethodParameters, Kotlin @Metadata, and StackMapTable fallback
    const u32 nvars = L.nparams + L.nlocals * 2;
    PirVmInfo* vm = arena_push_array<PirVmInfo>(ar, 1);
    const char** names = arena_push_array<const char*>(ar, nvars + 1);
    const char** types = arena_push_array<const char*>(ar, nvars + 1);
    if (!vm || !names || !types) return false;
    memset(vm, 0, sizeof(*vm));
    memset(names, 0, sizeof(const char*) * (nvars + 1));
    memset(types, 0, sizeof(const char*) * (nvars + 1));
    Vec<PirVmScope> scopes = {};
    if (exact_method) {
        if (const JvmAttr* lvt = jvm_attr_find(&L.ci->cf, L.jm->code_attr_first, L.jm->code_attr_count, JATTR_LOCAL_VARIABLE_TABLE)) {
            if (lvt->len >= 2 && lvt->off + lvt->len <= L.ci->cf.size) {
                const u32 n = jvm_be16(L.d + lvt->off);
                for (u32 i = 0; i < n && 2 + (i + 1) * 10 <= lvt->len; ++i) {
                    const u8* e = L.d + lvt->off + 2 + i * 10;
                    const u16 start = jvm_be16(e), name = jvm_be16(e + 4), dsc = jvm_be16(e + 6), slot = jvm_be16(e + 8);
                    if (slot >= L.nlocals) continue;
                    char nb[96], db[128], tb[64];
                    jvm_cp_str(&L.ci->cf, L.d, name, nb, sizeof(nb));
                    jvm_cp_str(&L.ci->cf, L.d, dsc, db, sizeof(db));
                    if (!nb[0]) continue;
                    type_text(db, tb, sizeof(tb), false);
                    const char* nm = arena_strdup(ar, nb, (u32)strlen(nb));
                    const char* ty = arena_strdup(ar, tb, (u32)strlen(tb));
                    const bool wide = db[0] == 'J' || db[0] == 'D';
                    const Rva code = L.ci->base + L.jm->code_off;
                    vec_push(&scopes, PirVmScope{ L.nparams + slot * 2 + (wide ? 1u : 0u), code + start, code + start + jvm_be16(e + 2), nm, ty });
                    if (start == 0) {
                        u32 s = 0;
                        for (u32 p = 0; p < L.nparams; ++p) {
                            if (s == slot && !names[p]) { names[p] = nm; types[p] = ty; }
                            s += L.param_wide[p] ? 2 : 1;
                        }
                    }
                }
            }
        }
        // Fallback: StackMapTable local verification types when LocalVariableTable is stripped (-g:none).
        if (!scopes.count && mi < L.ci->cf.method_count) {
            JvmStackMap smap = {};
            if (jvm_stack_map_parse(&L.ci->cf, L.d, mi, ar, &smap)) {
                const Rva code = L.ci->base + L.jm->code_off;
                u32 param_slots = 0;
                for (u32 p = 0; p < L.nparams; ++p) param_slots += L.param_wide[p] ? 2u : 1u;
                for (u32 fi = 0; fi < smap.frame_count; ++fi) {
                    const JvmStackMapFrame& fr = smap.frames[fi];
                    const Rva hi = fi + 1 < smap.frame_count ? code + smap.frames[fi + 1].pc : code + L.jm->code_len;
                    u32 slot = 0;
                    for (u32 li = 0; li < fr.local_count; ++li) {
                        const JvmVerifyType& vt = smap.types[fr.local_first + li];
                        const bool wide = vt.tag == JVT_LONG || vt.tag == JVT_DOUBLE;
                        if (slot >= param_slots && slot < L.nlocals) {
                            const char* ty = verify_type_text(&L.ci->cf, L.d, L.jm, vt, ar);
                            // Emit a null-type scope barrier for JVT_INTEGER so a reused local slot's later reference
                            // frame does not bleed backward into an integer live range via vm_scope_of's lookahead.
                            if (ty || vt.tag == JVT_INTEGER) {
                                const u32 var_id = L.nparams + slot * 2 + (wide ? 1u : 0u);
                                const Rva lo = code + fr.pc;
                                // Merge contiguous frames with the same (var_id, type).
                                bool merged = false;
                                for (u32 si = scopes.count; si-- > 0;) {
                                    if (scopes.data[si].var == var_id) {
                                        const bool same_ty = (!ty && !scopes.data[si].type) ||
                                                             (ty && scopes.data[si].type && !strcmp(scopes.data[si].type, ty));
                                        if (scopes.data[si].hi == lo && same_ty) {
                                            scopes.data[si].hi = hi;
                                            merged = true;
                                        }
                                        break;
                                    }
                                }
                                if (!merged && hi > lo) vec_push(&scopes, PirVmScope{ var_id, lo, hi, nullptr, ty });
                            }
                        }
                        slot += wide ? 2u : 1u;
                    }
                }
            }
        }
        if (const JvmAttr* mp = jvm_attr_find(&L.ci->cf, L.jm->attr_first, L.jm->attr_count, JATTR_METHOD_PARAMETERS)) {
            if (mp->len >= 1 && mp->off + mp->len <= L.ci->cf.size) {
                const u32 n = L.d[mp->off];
                const u32 base = L.is_static ? 0u : 1u;
                for (u32 i = 0; i < n && 1 + (i + 1) * 4 <= mp->len && base + i < L.nparams; ++i) {
                    if (names[base + i]) continue;
                    const u16 ni = jvm_be16(L.d + mp->off + 1 + i * 4);
                    if (!ni) continue;
                    char nb[96];
                    jvm_cp_str(&L.ci->cf, L.d, ni, nb, sizeof(nb));
                    if (nb[0]) names[base + i] = arena_strdup(ar, nb, (u32)strlen(nb));
                }
            }
        }
        // Kotlin @Metadata parameter names & nullability/generic types.
        KotlinMeta km = {};
        if (jvm_kotlin_meta(&L.ci->cf, L.d, ar, &km)) {
            char mname[128];
            jvm_cp_str(&L.ci->cf, L.d, L.jm->name, mname, sizeof(mname));
            const u32 base = L.is_static ? 0u : 1u;
            if (const KotlinFunc* kf = kotlin_meta_find_func(&km, mname, desc)) {
                for (u32 i = 0; i < kf->param_count && base + i < L.nparams; ++i) {
                    if (!names[base + i] && kf->params[i].name && kf->params[i].name[0]) names[base + i] = kf->params[i].name;
                    if (kf->params[i].type && kf->params[i].type[0]) types[base + i] = kf->params[i].type;
                }
            } else {
                bool is_setter = false;
                if (const KotlinProp* kp = kotlin_meta_find_accessor(&km, mname, desc, &is_setter)) {
                    if (is_setter && base < L.nparams) {
                        if (!names[base]) names[base] = kp->setter_param && kp->setter_param[0] ? kp->setter_param : "value";
                        if (kp->type && kp->type[0]) types[base] = kp->type;
                    }
                }
            }
        }
        {                                               // parameter types from the descriptor (no LocalVariableTable)
            const char* dd = desc + 1;
            for (u32 p = L.is_static ? 0 : 1; p < L.nparams && *dd && *dd != ')'; ++p) {
                const char* s = dd;
                while (*dd == '[') ++dd;
                if (*dd == 'L') { while (*dd && *dd != ';') ++dd; if (*dd) ++dd; }
                else if (*dd) ++dd;
                if (types[p]) continue;
                char one[128], tb[64];
                const u32 len = (u32)(dd - s) < sizeof(one) - 1 ? (u32)(dd - s) : (u32)sizeof(one) - 1;
                memcpy(one, s, len);
                one[len] = 0;
                type_text(one, tb, sizeof(tb), false);
                types[p] = arena_strdup(ar, tb, (u32)strlen(tb));
            }
        }
        if (!L.is_static && !names[0]) names[0] = "this";
    }
    if (scopes.count) {
        PirVmScope* sc = arena_push_array<PirVmScope>(ar, scopes.count);
        if (sc) {
            for (u32 i = 0; i < scopes.count; ++i) {               // by lo (insertion: a short table)
                u32 j = i;
                while (j && sc[j - 1].lo > scopes.data[i].lo) { sc[j] = sc[j - 1]; --j; }
                sc[j] = scopes.data[i];
            }
            vm->scopes = sc;
            vm->nscopes = scopes.count;
        }
    }
    vec_free(&scopes);
    vm->nparams = L.nparams;
    vm->nvars = nvars;
    vm->names = names;
    vm->types = types;
    vm->isa = ISA_JVM;
    vm->managed = 1;
    vm->insn_name = vl_jvm_insn_name;
    f->vm = vm;

    // blocks
    const u32 nb = L.fn->block_count;
    L.nblocks = nb;
    if (!nb || !vec_reserve(&f->blocks, nb + 16) || !vec_reserve(&L.insts, nb + 16)) return false;
    for (u32 b = 0; b < nb; ++b) {
        PirBlock* pb = vec_push(&f->blocks);
        pb->start = a->blocks[L.fn->first_block + b].start;
        BlkInst bi = {};
        bi.ab = b;
        bi.pb = b;
        vec_push(&L.insts, bi);
    }
    f->entry = L.fn->entry_block - L.fn->first_block < nb ? L.fn->entry_block - L.fn->first_block : 0;
    struct EhEdge { u32 from, to; };
    Vec<EhEdge> eh = {};
    if (L.vmm != VM_NONE && L.vmm < L.mod->method_count) {
        const VmMethod& vmeth = L.mod->methods[L.vmm];
        // exception edges from every block of a guarded range (the handler sees the locals of wherever it threw)
        for (u32 e = vmeth.first_eh; e < (u32)vmeth.first_eh + vmeth.eh_count && e < L.mod->eh_count; ++e) {
            const VmEh& h = L.mod->ehs[e];
            const u32 hb = h.handler != RVA_NONE ? vl_block_at(a, func, h.handler) : NONE;
            if (h.try_start == RVA_NONE || hb == NONE) continue;
            // (javac's finally `any` also guards its own first instructions: the range stops at the handler, emit.cpp)
            const Rva hi = h.handler > h.try_start && h.handler < h.try_end ? h.handler : h.try_end;
            for (u32 tb = 0; tb < nb; ++tb) {
                const Rva s = a->blocks[L.fn->first_block + tb].start;
                if (s < h.try_start || s >= hi) continue;
                bool dup = false;
                for (u32 k = 0; k < eh.count && !dup; ++k) dup = eh.data[k].from == tb && eh.data[k].to == hb;
                if (!dup) vec_push(&eh, EhEdge{ tb, hb });
            }
        }
    }
    const u32 entry = f->entry;
    reach(&L, entry);
    auto prologue = [&] {                           // parameters into their slots
        u32 s = 0;
        for (u32 p = 0; p < L.nparams && s < L.nlocals; ++p) {
            const bool w = L.param_wide[p] != 0;
            const u32 loc = local_loc(&L, s, w);
            if (loc != NONE) vb_copy_to(&L.b, f->locs.data[loc].val, f->locs.data[L.param_loc[p]].val);
            s += w ? 2 : 1;
        }
    };
    const u32 pro = L.nparams ? vl_prologue_begin(&L.b, a, func, entry) : NONE;
    if (pro != NONE) {
        prologue();
        vl_prologue_end(&L.b, pro, entry);
    }
    for (u32 i = 0; i < eh.count; ++i) {
        const u32 hb = eh.data[i].to;
        if (L.insts.data[hb].seen) continue;
        L.insts.data[hb].seen = 1;
        L.insts.data[hb].first = L.kpool.count;
        L.insts.data[hb].count = 1;                    // the exception
        vec_push(&L.kpool, (u8)JK_REF);
        vec_push(&L.rpool, NONE);
        vec_push(&L.work, hb);
    }
    for (u32 pass = 0; pass < 2 && L.ok; ++pass) {
        for (u32 wi = 0; wi < L.work.count && L.ok; ++wi) {
            const u32 inst_id = L.work.data[wi];
            if (L.insts.data[inst_id].lifted) continue;
            L.insts.data[inst_id].lifted = 1;
            const BlkInst bi = L.insts.data[inst_id];
            const u32 ab = bi.ab;
            const u32 orig_pb = bi.pb;
            L.cur_ctx = bi.ctx;
            L.nret_slots = bi.nret_slots;
            for (u8 i = 0; i < bi.nret_slots; ++i) L.ret_slots[i] = bi.ret_slots[i];
            L.sw_reach.count = 0;
            const Block& blk = a->blocks[L.fn->first_block + ab];
            vb_begin_block(&L.b, orig_pb);
            L.b.at = blk.start;
            L.nallocs = 0;
            if (inst_id == entry && pro == NONE && L.nparams) prologue();
            L.stk.count = 0;
            bool handler = false;
            if (bi.ctx.depth == 0)
                for (u32 i = 0; i < eh.count && !handler; ++i) handler = eh.data[i].to == ab;
            for (u32 i = 0; i < bi.count; ++i) {
                const u8 k = L.kpool.data[bi.first + i];
                if (k == JK_RETADDR) {
                    push_ent(&L, Ent{ NONE, JK_RETADDR, L.rpool.data[bi.first + i] });
                    continue;
                }
                if (handler && i == 0) {
                    const u32 aa[1] = { vb_const(&L.b, blk.start, 4) };
                    push(&L, vb_intrin(&L.b, "__exception", 4, aa, 1, false), JK_REF);
                    continue;
                }
                push(&L, vb_read(&L.b, slot_loc(&L, i, k)), k);
            }
            u32 extra[4];
            u32 nextra = 0;
            u32 hs[64];
            u32 nh = 0;
            for (u32 i = 0; i < eh.count && nh < 64; ++i)
                if (eh.data[i].from == ab) hs[nh++] = eh.data[i].to;
            u32 cur = orig_pb;
            bool wrote = false;
            auto split = [&](Rva at) {
                PirBlock* pb = vec_push(&f->blocks);
                if (!pb) { L.ok = false; return; }
                pb->start = at;
                pb->flags = PB_SYNTH | PB_PIECE;
                const u32 piece = f->blocks.count - 1;
                vb_branch(&L.b);
                u32 ps[65];
                ps[0] = piece;
                for (u32 i = 0; i < nh; ++i) ps[1 + i] = hs[i];
                vb_succs(&L.b, cur, ps, nh + 1);
                f->blocks.data[cur].neh = (u16)nh;
                vb_begin_block(&L.b, piece);
                L.b.at = at;
                cur = piece;
                wrote = false;
            };
            if (nh && blk.insn_count) split(blk.start);
            for (u32 k = 0; k < blk.insn_count && L.ok; ++k) {
                const Insn& ins = a->insns[blk.first_insn + k];
                const u32 pc = ins.rva - (L.ci->base + L.jm->code_off);
                u8 op = pc < L.jm->code_len ? L.d[L.jm->code_off + pc] : 0;
                if (op == 0xC4 && pc + 1 < L.jm->code_len) op = L.d[L.jm->code_off + pc + 1];
                if (nh && wrote && jvm_may_throw(op)) split(ins.rva);
                if (!L.ok) break;
                lift_insn(&L, pc, k + 1 == blk.insn_count, cur, extra, &nextra);
                // Split a PB_PIECE boundary immediately after monitorenter (0xC2) for mid-block synchronized regions.
                if (op == 0xC2 && k + 1 < blk.insn_count && L.ok) split(a->insns[blk.first_insn + k + 1].rva);
                if ((op >= 0x36 && op <= 0x4E) || op == 0x84) wrote = true;
            }
            u32 succ[600];
            u32 norm_insts[512];
            u32 ns = 0, nni = 0;
            if (nextra) {
                for (u32 i = 0; i < nextra; ++i) if (extra[i] != NONE) succ[ns++] = extra[i];
            } else {
                for (u32 ps = 0; ps < 2; ++ps)
                    for (u32 e = blk.first_edge; e < (u32)blk.first_edge + blk.edge_count && ns < 512; ++e) {
                        const Edge& ed = a->edges[e];
                        if ((ps == 0) != (ed.kind == EDGE_COND_TAKEN)) continue;
                        if (ed.to < L.fn->first_block || ed.to - L.fn->first_block >= nb) continue;
                        const u32 s_ab = ed.to - L.fn->first_block;
                        const u32 s_inst = resolve_inst(&L, s_ab, L.cur_ctx);
                        if (s_inst == NONE) continue;
                        succ[ns++] = L.insts.data[s_inst].pb;
                        norm_insts[nni++] = s_inst;
                    }
            }
            const u32 normal = ns;
            for (u32 i = 0; i < eh.count && ns < 600 && cur == orig_pb; ++i)     // (pieces: the earlier ones have them)
                if (eh.data[i].from == ab) succ[ns++] = eh.data[i].to;
            if (ns > normal) {
                const PirBlock& pb = f->blocks.data[cur];
                const bool has_term = pb.count && pir_is_terminator(f->ops.data[f->order.data[pb.first + pb.count - 1]].kind);
                if (!has_term && normal == 1) vb_branch(&L.b);
            }
            vb_succs(&L.b, cur, succ, ns);
            f->blocks.data[cur].neh = (u16)(ns - normal);
            for (u32 i = 0; i < nni; ++i) reach(&L, norm_insts[i]);
            for (u32 i = 0; i < L.sw_reach.count; ++i) reach(&L, L.sw_reach.data[i]);
        }
        L.stk.count = 0;
        L.nret_slots = 0;
        for (u32 b = 0; b < nb; ++b)
            if (!L.insts.data[b].seen) reach(&L, b);
    }
    vec_free(&eh);
    vec_free(&L.stk);
    vec_free(&L.slots);
    vec_free(&L.insts);
    vec_free(&L.kpool);
    vec_free(&L.rpool);
    vec_free(&L.work);
    vec_free(&L.sw_reach);
    return L.ok;
}

bool jvm_proto(const Analysis* a, Rva target, DecompProto* out) {
    const VmModule* mod = a->prog->img.vm;
    if (!jvm_state(mod)) return false;
    const u32 m = vm_method_starting(mod, target);
    const char* desc = nullptr;
    bool is_static = true;
    const char* owner = nullptr;
    char ob[128];
    const JvmClassInfo* ci = nullptr;
    const JvmMember* jm = nullptr;
    if (m != VM_NONE && m < mod->method_count) {
        desc = vm_str(mod, mod->methods[m].sig);
        is_static = (mod->methods[m].flags & JACC_STATIC) != 0;
        ci = jvm_class_of_method(mod, m);
        if (ci && jvm_method_index(ci, m) < ci->cf.method_count) jm = &ci->cf.methods[jvm_method_index(ci, m)];
        if (mod->methods[m].type < mod->type_count) {
            vm_type_display(mod, mod->methods[m].type, ob, sizeof(ob));
            const char* last = strrchr(ob, '.');
            owner = last ? last + 1 : ob;
        }
    } else {
        // imports: only the return type (the call's own argument list decides)
        for (u32 r = 0; r < mod->ref_count && !desc; ++r)
            if (mod->refs[r].slot == target && mod->refs[r].kind == VREF_METHOD) desc = vm_str(mod, mod->refs[r].sig);
        if (!desc || desc[0] != '(') return false;
        u8 pk[64], rk;
        parse_desc(desc, pk, 60, &rk);
        memset(out, 0, sizeof(*out));
        out->stack_pop = 0xFFFF;
        out->nargs = 0xFF;
        out->ret = rk == 0xFF ? RET_VOID : kfloat(rk) ? RET_FLOAT : RET_INT;
        out->ret_size = rk == 0xFF ? 0 : ksize(rk);
        const char* r = strchr(desc, ')');
        if (r && r[1] && r[1] != 'V') type_text(r + 1, out->ret_type, sizeof(out->ret_type), false);
        return true;
    }
    if (!desc || desc[0] != '(') return false;
    u8 pk[64], rk;
    const u32 np = parse_desc(desc, pk, 60, &rk);
    memset(out, 0, sizeof(*out));
    out->stack_pop = 0xFFFF;
    const u32 n = np + (is_static ? 0 : 1);
    out->nargs = (u8)(n < 16 ? n : 16);
    u32 i = 0;
    if (!is_static && i < out->nargs) {
        out->arg_kind[i] = ARGK_INT;
        out->arg_size[i] = 4;
        out->arg_names[i] = "this";
        if (owner) snprintf(out->arg_type[i], sizeof(out->arg_type[i]), "%s", owner);
        ++i;
    }
    const char* d = desc + 1;
    for (; i < out->nargs && *d && *d != ')'; ++i) {
        const char* s = d;
        while (*d == '[') ++d;
        if (*d == 'L') { while (*d && *d != ';') ++d; if (*d) ++d; }
        else if (*d) ++d;
        char one[128];
        const u32 len = (u32)(d - s) < sizeof(one) - 1 ? (u32)(d - s) : (u32)sizeof(one) - 1;
        memcpy(one, s, len);
        one[len] = 0;
        const u8 k = *s == '[' ? JK_REF : desc_kind(*s);
        out->arg_kind[i] = kfloat(k) ? ARGK_FLOAT : ARGK_INT;
        out->arg_size[i] = ksize(k);
        type_text(one, out->arg_type[i], sizeof(out->arg_type[i]), false);
    }
    out->ret = rk == 0xFF ? RET_VOID : kfloat(rk) ? RET_FLOAT : RET_INT;
    out->ret_size = rk == 0xFF ? 0 : ksize(rk);
    const char* r = strchr(desc, ')');
    if (r && r[1] && r[1] != 'V') type_text(r + 1, out->ret_type, sizeof(out->ret_type), false);
    // Apply Kotlin @Metadata generic / nullable parameter & return types if present on the class.
    if (ci && jm && jvm_class_attr(&ci->cf, JATTR_RT_VISIBLE_ANNOTATIONS)) {
        Arena tmp;
        if (arena_init(&tmp, 16 * MiB)) {
            const u8* cd = a->prog->img.mem + ci->base;
            KotlinMeta km = {};
            if (jvm_kotlin_meta(&ci->cf, cd, &tmp, &km)) {
                char mname[128];
                jvm_cp_str(&ci->cf, cd, jm->name, mname, sizeof(mname));
                const u32 base = is_static ? 0u : 1u;
                if (const KotlinFunc* kf = kotlin_meta_find_func(&km, mname, desc)) {
                    for (u32 k = 0; k < kf->param_count && base + k < out->nargs; ++k)
                        if (kf->params[k].type && kf->params[k].type[0])
                            snprintf(out->arg_type[base + k], sizeof(out->arg_type[base + k]), "%s", kf->params[k].type);
                    if (kf->ret_type && kf->ret_type[0] && rk != 0xFF)
                        snprintf(out->ret_type, sizeof(out->ret_type), "%s", kf->ret_type);
                } else {
                    bool is_setter = false;
                    if (const KotlinProp* kp = kotlin_meta_find_accessor(&km, mname, desc, &is_setter)) {
                        if (!is_setter && kp->type && kp->type[0] && rk != 0xFF)
                            snprintf(out->ret_type, sizeof(out->ret_type), "%s", kp->type);
                        else if (is_setter && kp->type && kp->type[0] && base < out->nargs)
                            snprintf(out->arg_type[base], sizeof(out->arg_type[base]), "%s", kp->type);
                    }
                }
            }
            arena_free(&tmp);
        }
    }
    return true;
}

const VlLifterDesc s_vl_jvm = { ISA_JVM, "jvm", jvm_lift, jvm_proto, nullptr, true };
VL_LIFTER_REGISTER(s_vl_jvm);

}  // namespace

// ---- names for the emitter: re-decode the instruction's constant-pool operand ----

static u32 vl_jvm_insn_name(const PirFunc* f, Rva insn, u8 what, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    const Image* img = &f->prog->img;
    const VmModule* mod = img->vm;
    const u32 m = vm_method_at(mod, insn);
    const JvmClassInfo* ci = m != VM_NONE ? jvm_class_of_method(mod, m) : jvm_class_at(mod, insn);
    if (!ci || insn < ci->base || insn >= img->mem_size) return 0;
    const u8* d = img->mem + ci->base;
    JIns in;
    if (m != VM_NONE) {
        const u32 mi = jvm_method_index(ci, m);
        if (mi >= ci->cf.method_count) return 0;
        const JvmMember& jm = ci->cf.methods[mi];
        if (!jdecode(d + jm.code_off, jm.code_len, insn - ci->base - jm.code_off, &in)) return 0;
    } else {
        const u32 off = insn - ci->base;
        if (off >= ci->cf.size || !jdecode(d + off, ci->cf.size - off, 0, &in)) return 0;
    }
    const JvmClassFile* cf = &ci->cf;
    char t[256];
    if (in.op == 0xBC) {                                    // newarray: primitive element type
        static const char* const prim[12] = { nullptr, nullptr, nullptr, nullptr, "boolean", "char", "float", "double",
                                              "byte", "short", "int", "long" };
        const char* e = in.imm >= 4 && in.imm < 12 ? prim[in.imm] : "?";
        return (u32)snprintf(buf, cap, what == VIN_VTYPE ? "%s[]" : "%s", e) < cap ? (u32)strlen(buf) : 0;
    }
    const u8 tag = jvm_cp_tag(cf, in.idx);
    if (what == VIN_VTYPE && (in.op == 0x12 || in.op == 0x13)) {   // ldc of a class / method type / handle
        if (tag == JCP_STRING) return (u32)snprintf(buf, cap, "String");
        return tag == JCP_CLASS ? (u32)snprintf(buf, cap, "Class") : 0;
    }
    if (what == VIN_VTYPE && in.op == 0xC1) return (u32)snprintf(buf, cap, "boolean");     // instanceof
    if (what == VIN_PARAMS && tag != JCP_METHODREF && tag != JCP_IMETHODREF) return 0;
    if (tag == JCP_CLASS) {                                 // new / anewarray / checkcast / instanceof / multianewarray
        jvm_cp_str(cf, d, jvm_cp_name_index(cf, d, in.idx), t, sizeof(t));
        if (t[0] == '[') type_text(t, buf, cap, false);
        else type_text(t, buf, cap, true);
        if (what == VIN_VTYPE && in.op == 0xBD) {
            const u32 n = (u32)strlen(buf);
            if (n + 2 < cap) { buf[n] = '['; buf[n + 1] = ']'; buf[n + 2] = 0; }
        }
        return (u32)strlen(buf);
    }
    if (what == VIN_LABELS) {                               // invokedynamic: the bootstrap's static arguments
        u16 bsm, nat, handle, nargs;
        u32 args_off;
        if (in.op != 0xBA || !jvm_cp_pair(cf, d, in.idx, &bsm, &nat) || !jvm_bootstrap(cf, d, bsm, &handle, &nargs, &args_off)) return 0;
        u32 n = 0;
        buf[0] = 0;
        for (u32 i = 0; i < nargs && (u64)args_off + 2 * i + 2 <= cf->size && n + 2 < cap; ++i) {
            const u16 a = jvm_be16(d + args_off + 2 * i);
            const u8 tag = jvm_cp_tag(cf, a);
            char one[160];
            if (tag == JCP_CLASS) {
                jvm_cp_str(cf, d, jvm_cp_name_index(cf, d, a), t, sizeof(t));
                type_text(t, one, sizeof(one), t[0] != '[');
            } else if (tag == JCP_STRING) {
                u32 len = 0;
                const u8* s = jvm_cp_utf8(cf, d, jvm_cp_name_index(cf, d, a), &len);
                snprintf(one, sizeof(one), "@%u", s ? (u32)(s - img->mem) : 0u);
            } else if (tag == JCP_INTEGER) {
                snprintf(one, sizeof(one), "#%d", (i32)jvm_cp_u32(cf, d, a));
            } else {
                snprintf(one, sizeof(one), "?");
            }
            n += (u32)snprintf(buf + n, cap - n, "%s%s", n ? ";" : "", one);
            if (n >= cap) { buf[cap - 1] = 0; return 0; }
        }
        return n;
    }
    u16 cls, nm, ds;
    if (!jvm_cp_member(cf, d, in.idx, &cls, &nm, &ds)) return 0;
    char name[96];
    jvm_cp_str(cf, d, nm, name, sizeof(name));
    if (what == VIN_PARAMS) {
        jvm_cp_str(cf, d, ds, t, sizeof(t));
        return desc_param_letters(t, buf, cap);
    }
    if (what == VIN_MEMBER) {
        const char* s = name;
        if (s[0] == '<') {                                  // <init> / <clinit>
            snprintf(buf, cap, "%.*s", (int)strlen(s) - 2, s + 1);
            return (u32)strlen(buf);
        }
        return (u32)snprintf(buf, cap, "%s", s) < cap ? (u32)strlen(buf) : 0;
    }
    if (what == VIN_OWNER || what == VIN_TYPE || (what == VIN_VTYPE && !strcmp(name, "<init>"))) {
        jvm_cp_str(cf, d, cls, t, sizeof(t));
        if (!t[0]) return 0;
        type_text(t, buf, cap, true);
        return (u32)strlen(buf);
    }
    // VIN_VTYPE: field type / method return type
    jvm_cp_str(cf, d, ds, t, sizeof(t));
    const char* r = t[0] == '(' ? strchr(t, ')') : nullptr;
    const char* ty = t[0] == '(' ? (r ? r + 1 : "") : t;
    if (!ty[0] || ty[0] == 'V') return 0;
    type_text(ty, buf, cap, false);
    return (u32)strlen(buf);
}
