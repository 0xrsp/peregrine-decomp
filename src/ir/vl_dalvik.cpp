// Dalvik front end of the decompiler (docs/MANAGED.md §2.8 / §3.3 T4). Dalvik is register
// based, so there is no stack to simulate: every register is an LS_VAR location per width (a 32-bit view and a 64-bit
// view of the pair starting there: verified code never reads a register at the other width than it wrote), the
// parameters (the last `ins` registers) are LS_VAR [0, nparams) copied into their registers at entry. Registers are
// untyped in the bytecode: a light per-register kind (int / long / float / double / reference), propagated along
// the lifting worklist, decides float typing and `null` in comparisons. Objects map onto the P_MCALL / P_NEW /
// P_FLOAD ... ops like CIL (new-instance + invoke-direct <init> = `new T(args)`), sparse-switch becomes a compare chain
// (the emitter turns it back into a switch), exceptions use the same exception edges as CIL.
#include "ir/vl.h"
#include "fmt/vm/dex.h"
#include "fmt/vm/isa.h"
#include <stdio.h>
#include <string.h>

static u32 vl_dex_insn_name(const PirFunc* f, Rva insn, u8 what, char* buf, u32 cap);

namespace {

enum RegKind : u8 { RK_UNKNOWN, RK_INT, RK_WIDE, RK_FLOAT, RK_DOUBLE, RK_REF };

constexpr u32 MAX_REGS = 65536, MAX_PARAMS = 255;

struct BlkState {
    u8 seen, lifted;
    u32 first;                  // DL.kind_pool: register kinds at entry
};

struct DL {
    VlBuild b;
    PirFunc* f;
    const Analysis* a;
    const Image* img;
    const VmModule* mod;
    const DexModule* dm;
    const DexFile* df;
    const Func* fn;
    u32 func, vmm;
    u32 nregs, ins, nparams;
    bool is_static;
    bool ok;
    u32* reg_loc;               // [reg * 2 + wide] -> location, NONE until used
    u32* param_loc;
    u8* param_wide;
    u8* kinds;                  // current register kinds
    BlkState* bs;
    Vec<u8> kind_pool;
    Vec<u32> work;
    u32 pending;                // result of the last invoke / filled-new-array (move-result), NONE
    u8 pending_kind;
    u32 nblocks;
    u32* alloc_reg_val;         // register -> value of an uninitialized new-instance in it (for <init>), NONE
};

u32 reg_loc(DL* L, u32 r, bool wide) {
    if (r >= L->nregs) { L->ok = false; pir_warn(L->f, "bad register v%u", r); return NONE; }
    const u32 k = r * 2 + (wide ? 1 : 0);
    if (L->reg_loc[k] == NONE) L->reg_loc[k] = pir_loc(L->f, LS_VAR, 0, wide ? 8 : 4, (i32)(L->nparams + k));
    return L->reg_loc[k];
}

u32 rd(DL* L, u32 r, bool wide = false) {
    const u32 loc = reg_loc(L, r, wide);
    if (loc == NONE) return vb_const(&L->b, 0, wide ? 8 : 4);
    const u32 v = vb_read(&L->b, loc);
    const u8 k = r < L->nregs ? L->kinds[r] : RK_UNKNOWN;
    if ((k == RK_FLOAT && !wide) || (k == RK_DOUBLE && wide)) L->f->vals.data[v].vf |= VF_FLOAT;
    return v;
}

void wr(DL* L, u32 r, u32 v, u8 kind) {
    const bool wide = kind == RK_WIDE || kind == RK_DOUBLE;
    const u32 loc = reg_loc(L, r, wide);
    if (loc == NONE) return;
    if (kind == RK_FLOAT || kind == RK_DOUBLE) L->f->vals.data[v].vf |= VF_FLOAT;
    vb_copy_to(&L->b, L->f->locs.data[loc].val, vb_resize(&L->b, v, wide ? 8 : 4, false));
    L->kinds[r] = kind;
    if (wide && r + 1 < L->nregs) L->kinds[r + 1] = RK_UNKNOWN;
    L->alloc_reg_val[r] = NONE;
}

// ---- descriptors ----

u8 desc_kind(char c) {
    switch (c) {
        case 'J': return RK_WIDE;
        case 'D': return RK_DOUBLE;
        case 'F': return RK_FLOAT;
        case 'L': case '[': return RK_REF;
        case 'V': return RK_UNKNOWN;
        default: return RK_INT;
    }
}
bool kind_wide(u8 k) { return k == RK_WIDE || k == RK_DOUBLE; }
u8 kind_size(u8 k) { return kind_wide(k) ? 8 : 4; }
bool kind_float(u8 k) { return k == RK_FLOAT || k == RK_DOUBLE; }

// "(ILjava/lang/String;J)V" -> parameter kinds + return kind. Returns the parameter count (capped).
u32 parse_proto(const char* d, u8* kinds, u32 cap, u8* ret) {
    *ret = RK_UNKNOWN;
    if (*d != '(') return 0;
    ++d;
    u32 n = 0;
    while (*d && *d != ')') {
        const char* s = d;
        while (*d == '[') ++d;
        if (*d == 'L') { while (*d && *d != ';') ++d; if (*d) ++d; }
        else if (*d) ++d;
        if (n < cap) kinds[n] = *s == '[' ? RK_REF : desc_kind(*s);
        ++n;
    }
    if (*d == ')') *ret = desc_kind(d[1]);
    return n < cap ? n : cap;
}

// Display text of a descriptor: C spellings for primitives, the simple class name, arrays as T[].
void desc_text(const char* d, char* buf, u32 cap) {
    u32 dims = 0;
    while (*d == '[') { ++dims; ++d; }
    const char* prim = nullptr;
    switch (*d) {
        case 'Z': prim = "bool"; break;
        case 'B': prim = "signed char"; break;
        case 'S': prim = "short"; break;
        case 'C': prim = "wchar_t"; break;
        case 'I': prim = "int"; break;
        case 'J': prim = "__int64"; break;
        case 'F': prim = "float"; break;
        case 'D': prim = "double"; break;
        case 'V': prim = "void"; break;
        default: break;
    }
    u32 n = 0;
    if (prim) n = (u32)snprintf(buf, cap, "%s", prim);
    else if (*d == 'L') {
        const char* start = d + 1;
        const char* end = start;
        while (*end && *end != ';') ++end;
        const char* last = start;
        for (const char* q = start; q < end; ++q)
            if (*q == '/') last = q + 1;
        n = (u32)snprintf(buf, cap, "%.*s", (int)(end - last), last);
        if (!strcmp(buf, "String") && end - start == 16) {}     // java/lang/String stays String
    } else {
        n = (u32)snprintf(buf, cap, "%s", d);
    }
    if (n >= cap) n = cap - 1;
    for (u32 i = 0; i < dims && n + 3 < cap; ++i) { buf[n++] = '['; buf[n++] = ']'; buf[n] = 0; }
}

// ---- identities of members / types (VF_RVA addresses when they have one) ----

u32 method_const(DL* L, u32 idx) {
    const u32 m = idx < L->df->h.method_ids_size && L->df->method_map ? L->df->method_map[idx] : DEX_NONE;
    Rva a = RVA_NONE;
    if (m != DEX_NONE && (m & DEX_REF)) {
        const u32 r = m & ~DEX_REF;
        if (r < L->mod->ref_count) a = L->mod->refs[r].slot;
    } else if (m != DEX_NONE && m < L->mod->method_count) {
        a = L->mod->methods[m].code;
    }
    if (a != RVA_NONE) return vb_const_flag(&L->b, L->img->base + a, 4, VF_RVA);
    return vb_const(&L->b, 0x10000000u | idx, 4);
}

u32 field_const(DL* L, u32 idx) {
    const u32 m = idx < L->df->h.field_ids_size && L->df->field_map ? L->df->field_map[idx] : DEX_NONE;
    if (m != DEX_NONE && (m & DEX_REF) && (m & ~DEX_REF) < L->mod->ref_count) {
        const Rva a = L->mod->refs[m & ~DEX_REF].slot;
        if (a != RVA_NONE) return vb_const_flag(&L->b, L->img->base + a, 4, VF_RVA);
    }
    return vb_const(&L->b, 0x20000000u | idx, 4);
}

u32 type_const(DL* L, u32 idx) { return vb_const(&L->b, 0x30000000u | idx, 4); }

// ---- instructions ----

// Can the instruction throw? Calls, field / array access, allocation, casts, monitors, throw, integer division.
bool dalvik_may_throw(u8 op) {
    switch (op) {
        case 0x1D: case 0x1E: case 0x1F: case 0x21: case 0x22: case 0x23: case 0x24: case 0x25: case 0x26: case 0x27:
        case 0x93: case 0x94: case 0x9E: case 0x9F: case 0xB3: case 0xB4: case 0xBE: case 0xBF: case 0xD3: case 0xD4:
        case 0xDB: case 0xDC:
            return true;
        default:
            return (op >= 0x44 && op <= 0x78) || (op >= 0xFA && op <= 0xFD);
    }
}

// Does the instruction write a register (vA)? Moves, constants, instance-of, array-length, allocation, compares,
// loads, unary / binary operations.
bool dalvik_writes_reg(u8 op) {
    return (op >= 0x01 && op <= 0x0D) || (op >= 0x12 && op <= 0x1C) || (op >= 0x20 && op <= 0x23) ||
           (op >= 0x2D && op <= 0x31) || (op >= 0x44 && op <= 0x4A) || (op >= 0x52 && op <= 0x58) ||
           (op >= 0x60 && op <= 0x66) || (op >= 0x7B && op <= 0xE2);
}

void binop(DL* L, u16 kind, u32 dst, u32 a, u32 b, u8 k, bool b_is_val = false) {
    const bool wide = kind_wide(k);
    const u32 x = rd(L, a, wide);
    // (a long shift's count is an int register: shl-long vA, vB, vC)
    const bool shift = kind == P_SHL || kind == P_SAR || kind == P_SHR;
    const u32 y = b_is_val ? b : rd(L, b, wide && !shift);
    u32 r;
    if (kind_float(k) && kind == P_SREM) {
        const u32 args[2] = { x, y };
        r = vb_intrin(&L->b, k == RK_FLOAT ? "fmodf" : "fmod", kind_size(k), args, 2, false);
    } else {
        r = vb_tmp(&L->b, kind, kind_size(k), 2, x, vb_resize(&L->b, y, kind_size(k), false));
    }
    wr(L, dst, r, k);
}

// add-int .. ushr-long / add-float .. rem-double group of 11 / 5 ops: (op index within the group, kind) -> PIR kind
u16 arith_kind(u32 i, u8 k) {
    if (kind_float(k)) {
        static const u16 fk[5] = { P_FADD, P_FSUB, P_FMUL, P_FDIV, P_SREM };
        return i < 5 ? fk[i] : P_FADD;
    }
    static const u16 ik[11] = { P_ADD, P_SUB, P_MUL, P_SDIV, P_SREM, P_AND, P_OR, P_XOR, P_SHL, P_SAR, P_SHR };
    return i < 11 ? ik[i] : P_ADD;
}

// 0x90..0xAF: (group start, kind, count)
bool arith_23x(u16 op, u32* i, u8* k) {
    if (op >= 0x90 && op <= 0x9A) { *i = op - 0x90; *k = RK_INT; return true; }
    if (op >= 0x9B && op <= 0xA5) { *i = op - 0x9B; *k = RK_WIDE; return true; }
    if (op >= 0xA6 && op <= 0xAA) { *i = op - 0xA6; *k = RK_FLOAT; return true; }
    if (op >= 0xAB && op <= 0xAF) { *i = op - 0xAB; *k = RK_DOUBLE; return true; }
    return false;
}

// invoke-kind {regs}, method: arguments grouped by the proto (wide parameters take two registers)
void lift_invoke(DL* L, const DexInsn& in, u16 op) {
    const bool range = op >= 0x74 && op <= 0x78;
    const u16 base = range ? (u16)(op - 6) : op;      // 0x6E virtual, 0x6F super, 0x70 direct, 0x71 static, 0x72 interface
    DexMethodId mid;
    if (!dex_method_id(L->img->mem, L->df, in.index, &mid)) { pir_warn(L->f, "bad method index"); L->ok = false; return; }
    char proto[512];
    dex_proto_text(L->img->mem, L->df, mid.proto_idx, proto, sizeof(proto));
    u8 pk[64], rk;
    const u32 np = parse_proto(proto, pk, 60, &rk);
    u32 regs[260];
    u32 nr = 0;
    if (in.range) for (u32 i = 0; i < in.range_count && nr < 255; ++i) regs[nr++] = in.range_first + i;
    else for (u32 i = 0; i < in.nregs; ++i) regs[nr++] = in.regs[i];
    const bool inst = base != 0x71;
    u32 args[64];
    u32 na = 0, ri = 0;
    u32 this_reg = NONE;
    if (inst && ri < nr) { this_reg = regs[ri]; args[na++] = rd(L, regs[ri++]); }
    for (u32 i = 0; i < np && ri < nr && na < 62; ++i) {
        const bool wide = kind_wide(pk[i]);
        args[na++] = rd(L, regs[ri], wide);
        ri += wide ? 2 : 1;
    }
    PirFunc* f = L->f;
    char name[64];
    dex_string_text(L->img->mem, L->df, mid.name_idx, name, sizeof(name));
    // new-instance vX + invoke-direct {vX, ...} <init> -> new T(...) into vX
    if (base == 0x70 && !strcmp(name, "<init>") && this_reg != NONE && this_reg < L->nregs && L->alloc_reg_val[this_reg] != NONE) {
        u32 a[66];
        u32 n = 0;
        a[n++] = method_const(L, in.index);
        a[n++] = L->b.mem;
        for (u32 i = 1; i < na; ++i) a[n++] = args[i];
        const u32 call = vb_place(&L->b, pir_op(f, P_NEW, 0, L->b.mem, a, n));
        if (call == NONE) { L->ok = false; return; }
        f->ops.data[call].aux = VNEW_OBJECT;
        const u32 obj = vb_tmp_aux(&L->b, P_CALLOUT, 4, CO_INT, 0, 1, L->b.mem);
        // every register still holding the uninitialized object gets the new one
        const u32 alloc = L->alloc_reg_val[this_reg];
        // R8 calls a superclass constructor on a merged / emptied class (new-instance Square + Rect.<init>): the
        // object's class is the new-instance's, so the expression names that instruction
        const PirOp* ad = pir_def(f, alloc);
        DexInsn ni;
        if (ad && ad->addr != RVA_NONE && ad->addr < L->img->mem_size &&
            dex_insn_parse(L->img->mem + ad->addr, L->img->mem_size - ad->addr, &ni) && ni.index != mid.class_idx)
            f->ops.data[call].addr = ad->addr;
        for (u32 r = 0; r < L->nregs; ++r)
            if (L->alloc_reg_val[r] == alloc) wr(L, r, obj, RK_REF);
        return;
    }
    u32 a[66];
    u32 n = 0;
    a[n++] = method_const(L, in.index);
    a[n++] = L->b.mem;
    for (u32 i = 0; i < na; ++i) a[n++] = args[i];
    const u32 call = vb_place(&L->b, pir_op(f, P_MCALL, 0, L->b.mem, a, n));
    if (call == NONE) { L->ok = false; return; }
    f->ops.data[call].aux = base == 0x71 ? (u8)VCK_STATIC : base == 0x6E ? (u8)VCK_VIRTUAL : base == 0x72 ? (u8)VCK_INTERFACE
                                         : base == 0x6F ? (u8)VCK_SPECIAL : (u8)VCK_INSTANCE;
    if (rk != RK_UNKNOWN) {
        L->pending = vb_tmp_aux(&L->b, P_CALLOUT, kind_size(rk), kind_float(rk) ? CO_FLOAT : CO_INT, 0, 1, L->b.mem);
        L->pending_kind = rk;
    }
}

// Field access: iget* / iput* (22c: A value, B object) and sget* / sput* (21c: A value).
void lift_field(DL* L, const DexInsn& in, u16 op) {
    const bool stat = op >= 0x60;
    const u32 i = (op - (stat ? 0x60 : 0x52));       // 0..6 get, 7..13 put
    const bool put = i >= 7;
    const u32 v = i % 7;                             // plain, wide, object, boolean, byte, char, short
    static const u8 size[7] = { 4, 8, 4, 1, 1, 2, 2 };
    static const u8 sign[7] = { 1, 1, 0, 0, 1, 0, 1 };
    DexFieldId fid;
    u8 k = v == 1 ? RK_WIDE : v == 2 ? RK_REF : RK_INT;
    if (dex_field_id(L->img->mem, L->df, in.index, &fid)) {
        char t[8];
        dex_type_text(L->img->mem, L->df, fid.type_idx, t, sizeof(t));
        if (t[0] == 'F') k = RK_FLOAT;
        else if (t[0] == 'D') k = RK_DOUBLE;
    }
    PirFunc* f = L->f;
    const u32 id = field_const(L, in.index);
    const u32 obj = stat ? NONE : rd(L, in.regs[1]);
    if (put) {
        const u32 val = vb_resize(&L->b, rd(L, in.regs[0], kind_wide(k)), size[v], false);
        const u32 s[4] = { id, obj, val, L->b.mem };
        const u32 o = vb_place(&L->b, pir_op(f, P_FSTORE, size[v], L->b.mem, s, 4));
        if (o != NONE) f->ops.data[o].aux = stat ? VFA_STATIC : VFA_INSTANCE;
        return;
    }
    u32 r = vb_tmp_aux(&L->b, P_FLOAD, size[v], stat ? VFA_STATIC : VFA_INSTANCE, 0, 3, id, obj, L->b.mem);
    if (size[v] < 4) r = vb_resize(&L->b, r, 4, sign[v] != 0);
    wr(L, in.regs[0], r, k);
}

// aget* / aput* (23x: A value, B array, C index)
void lift_array(DL* L, const DexInsn& in, u16 op) {
    const bool put = op >= 0x4B;
    const u32 v = op - (put ? 0x4B : 0x44);          // plain, wide, object, boolean, byte, char, short
    static const u8 size[7] = { 4, 8, 4, 1, 1, 2, 2 };
    static const u8 sign[7] = { 1, 1, 0, 0, 1, 0, 1 };
    const u8 k = v == 1 ? RK_WIDE : v == 2 ? RK_REF : RK_INT;
    const u32 arr = rd(L, in.regs[1]), idx = rd(L, in.regs[2]);
    if (put) {
        const u32 val = vb_resize(&L->b, rd(L, in.regs[0], v == 1), size[v], false);
        const u32 s[4] = { arr, idx, val, L->b.mem };
        vb_place(&L->b, pir_op(L->f, P_ASTORE, size[v], L->b.mem, s, 4));
        return;
    }
    u32 r = vb_tmp(&L->b, P_ALOAD, size[v], 3, arr, idx, L->b.mem);
    if (size[v] < 4) r = vb_resize(&L->b, r, 4, sign[v] != 0);
    wr(L, in.regs[0], r, k);
}

u32 null_or_zero(DL* L, u32 reg, u8 size) {
    const bool ref = reg < L->nregs && L->kinds[reg] == RK_REF;
    return vb_const_flag(&L->b, 0, size, ref ? VF_NULL : 0);
}

// The payload of a switch / fill-array-data at insn + branch units.
const u8* payload(DL* L, Rva rva, const DexInsn& in, u32* avail) {
    const i64 at = (i64)rva + (i64)in.branch * 2;
    if (at < (i64)L->fn->start || at >= (i64)L->fn->end) return nullptr;
    *avail = L->fn->end - (Rva)at;
    return L->img->mem + at;
}

// Synthetic compare block of a sparse-switch chain.
u32 new_synth_block(DL* L) {
    PirBlock* pb = vec_push(&L->f->blocks);
    if (!pb) return NONE;
    pb->start = RVA_NONE;
    pb->flags = PB_SYNTH;
    return L->f->blocks.count - 1;
}

// Returns false when the instruction ends the function's lifting (unsupported).
void lift_insn(DL* L, Rva rva, u32 avail, u32 blk, u32* extra_succ, u32* n_extra) {
    DexInsn in;
    if (!dex_insn_parse(L->img->mem + rva, avail, &in)) { pir_warn(L->f, "undecodable Dalvik at %llX", (unsigned long long)(L->img->base + rva)); L->ok = false; return; }
    L->b.at = rva;
    PirFunc* f = L->f;
    const u16 op = in.op;
    const u32 A = in.nregs > 0 ? in.regs[0] : 0, B = in.nregs > 1 ? in.regs[1] : 0, C = in.nregs > 2 ? in.regs[2] : 0;
    if (op != 0x0A && op != 0x0B && op != 0x0C && L->pending != NONE && op != 0x00) L->pending = NONE;
    u32 i;
    u8 k;
    if (arith_23x(op, &i, &k)) { binop(L, arith_kind(i, k), A, B, C, k); return; }
    if (op >= 0xB0 && op <= 0xCF && arith_23x((u16)(op - 0x20), &i, &k)) { binop(L, arith_kind(i, k), A, A, B, k); return; }
    switch (op) {
        case 0x00: return;                                              // nop (payloads never get here)
        case 0x01: case 0x02: case 0x03: wr(L, A, rd(L, B), B < L->nregs && L->kinds[B] == RK_FLOAT ? RK_FLOAT : RK_INT); return;
        case 0x04: case 0x05: case 0x06: wr(L, A, rd(L, B, true), B < L->nregs && L->kinds[B] == RK_DOUBLE ? RK_DOUBLE : RK_WIDE); return;
        case 0x07: case 0x08: case 0x09: {
            const u32 alloc = B < L->nregs ? L->alloc_reg_val[B] : NONE;
            wr(L, A, rd(L, B), RK_REF);
            if (A < L->nregs) L->alloc_reg_val[A] = alloc;
            return;
        }
        case 0x0A: case 0x0B: case 0x0C: {                              // move-result(-wide / -object)
            if (L->pending == NONE) { pir_warn(f, "move-result without a result"); return; }
            u8 rk = op == 0x0C ? RK_REF : L->pending_kind;
            if (op == 0x0A && rk != RK_FLOAT) rk = RK_INT;
            wr(L, A, L->pending, rk);
            L->pending = NONE;
            return;
        }
        case 0x0D: {                                                    // move-exception
            const u32 a[1] = { vb_const(&L->b, rva, 4) };
            wr(L, A, vb_intrin(&L->b, "__exception", 4, a, 1, false), RK_REF);
            return;
        }
        case 0x0E: vb_ret(&L->b, NONE); return;
        case 0x0F: case 0x11: vb_ret(&L->b, vb_resize(&L->b, rd(L, A), f->ret_size ? f->ret_size : 4, false)); return;
        case 0x10: vb_ret(&L->b, rd(L, A, true)); return;
        case 0x12: case 0x13: case 0x14: case 0x15: wr(L, A, vb_const(&L->b, (u64)in.lit, 4), RK_INT); return;
        case 0x16: case 0x17: case 0x18: case 0x19: wr(L, A, vb_const(&L->b, (u64)in.lit, 8), RK_WIDE); return;
        case 0x1A: case 0x1B: {                                         // const-string
            VmInsn vi;
            IsaCtx ctx = {};
            ctx.img = L->img;
            ctx.mod = L->mod;
            ctx.method = L->vmm;
            ctx.func = L->fn->start;
            ctx.func_size = L->fn->end - L->fn->start;
            ctx.cs_base = X86_CS_UNKNOWN;
            ctx.version = L->mod->version;
            const bool ok = isa_decode(&ctx, ISA_DALVIK, rva, &vi) && vi.ref != RVA_NONE;
            wr(L, A, ok ? vb_const_flag(&L->b, L->img->base + vi.ref, 4, VF_RVA) : vb_const(&L->b, 0, 4), RK_REF);
            return;
        }
        case 0x1C: {                                                    // const-class
            const u32 a[1] = { type_const(L, in.index) };
            wr(L, A, vb_intrin(&L->b, "__class", 4, a, 1, false), RK_REF);
            return;
        }
        case 0x1D: case 0x1E: {
            const u32 s[2] = { rd(L, A), L->b.mem };
            const u32 o = vb_place(&L->b, pir_op(f, P_MONITOR, 0, L->b.mem, s, 2));
            if (o != NONE) f->ops.data[o].aux = op == 0x1E ? 1 : 0;
            return;
        }
        case 0x1F: wr(L, A, vb_tmp(&L->b, P_CAST, 4, 2, type_const(L, in.index), rd(L, A)), RK_REF); return;
        case 0x20: wr(L, A, vb_tmp_aux(&L->b, P_INSTOF, 4, 1, 0, 2, type_const(L, in.index), rd(L, B)), RK_INT); return;
        case 0x21: wr(L, A, vb_tmp(&L->b, P_ALEN, 4, 1, rd(L, B)), RK_INT); return;
        case 0x22: {                                                    // new-instance (constructed by its <init>)
            // (the site's address as a second operand: two allocations never fold into one; not printed)
            const u32 a[2] = { type_const(L, in.index), vb_const(&L->b, L->b.at, 4) };
            const u32 v = vb_intrin(&L->b, "__alloc", 4, a, 2, false);
            wr(L, A, v, RK_REF);
            if (A < L->nregs) L->alloc_reg_val[A] = v;
            return;
        }
        case 0x23: {                                                    // new-array vA, vB, type
            const u32 a[3] = { type_const(L, in.index), L->b.mem, rd(L, B) };
            const u32 o = vb_place(&L->b, pir_op(f, P_NEW, 0, L->b.mem, a, 3));
            if (o != NONE) f->ops.data[o].aux = VNEW_ARRAY;
            wr(L, A, vb_tmp_aux(&L->b, P_CALLOUT, 4, CO_INT, 0, 1, L->b.mem), RK_REF);
            return;
        }
        case 0x24: case 0x25: {                                         // filled-new-array: new + stores, result pending
            u32 regs[260];
            u32 nr = 0;
            if (in.range) for (u32 j = 0; j < in.range_count && nr < 255; ++j) regs[nr++] = in.range_first + j;
            else for (u32 j = 0; j < in.nregs; ++j) regs[nr++] = in.regs[j];
            const u32 a[3] = { type_const(L, in.index), L->b.mem, vb_const(&L->b, nr, 4) };
            const u32 o = vb_place(&L->b, pir_op(f, P_NEW, 0, L->b.mem, a, 3));
            if (o != NONE) f->ops.data[o].aux = VNEW_ARRAY;
            const u32 arr = vb_tmp_aux(&L->b, P_CALLOUT, 4, CO_INT, 0, 1, L->b.mem);
            for (u32 j = 0; j < nr; ++j) {
                const u32 s[4] = { arr, vb_const(&L->b, j, 4), rd(L, regs[j]), L->b.mem };
                vb_place(&L->b, pir_op(f, P_ASTORE, 4, L->b.mem, s, 4));
            }
            L->pending = arr;
            L->pending_kind = RK_REF;
            return;
        }
        case 0x26: {                                                    // fill-array-data
            const u32 a[2] = { rd(L, A), vb_const_flag(&L->b, L->img->base + (Rva)((i64)rva + (i64)in.branch * 2), 4, VF_RVA) };
            vb_intrin_void(&L->b, "__fill_array_data", a, 2);
            return;
        }
        case 0x27: {
            const u32 s[2] = { rd(L, A), L->b.mem };
            vb_place(&L->b, pir_op(f, P_THROW, 0, NONE, s, 2));
            return;
        }
        case 0x28: case 0x29: case 0x2A: vb_branch(&L->b); return;
        case 0x2B: {                                                    // packed-switch: index = v - first_key
            u32 pav;
            const u8* p = payload(L, rva, in, &pav);
            if (!p || pav < 8) { L->ok = false; return; }
            u16 size;
            i32 first;
            memcpy(&size, p + 2, 2);
            memcpy(&first, p + 4, 4);
            if (8u + size * 4u > pav) { L->ok = false; return; }
            Rva* t = arena_push_array<Rva>(&f->dc->arena, size + 1u);
            if (!t) { L->ok = false; return; }
            for (u32 j = 0; j < size; ++j) {
                i32 d;
                memcpy(&d, p + 8 + 4 * j, 4);
                t[j] = (Rva)((i64)rva + (i64)d * 2);
            }
            u32 idx = rd(L, A);
            if (first) idx = vb_tmp(&L->b, P_SUB, 4, 2, idx, vb_const(&L->b, (u64)(i64)first, 4));
            vb_switch(&L->b, idx, t, size, rva + in.units * 2);
            return;
        }
        case 0x2C: {                                                    // sparse-switch: a chain of compares
            u32 pav;
            const u8* p = payload(L, rva, in, &pav);
            if (!p || pav < 4) { L->ok = false; return; }
            u16 size;
            memcpy(&size, p + 2, 2);
            if (4u + size * 8u > pav || size > 4096) { L->ok = false; return; }
            const u32 v = rd(L, A);
            const Rva fall = rva + in.units * 2;
            const u32 fall_b = vl_block_at(L->a, L->func, fall);
            vb_branch(&L->b);
            u32 cur = new_synth_block(L);
            if (cur == NONE) { L->ok = false; return; }
            extra_succ[(*n_extra)++] = cur;                             // the switch block's only successor
            for (u32 j = 0; j < size && L->ok; ++j) {
                i32 key, d;
                memcpy(&key, p + 4 + 4 * j, 4);
                memcpy(&d, p + 4 + 4 * size + 4 * j, 4);
                const u32 tb = vl_block_at(L->a, L->func, (Rva)((i64)rva + (i64)d * 2));
                const u32 nx = j + 1 < size ? new_synth_block(L) : fall_b;
                vb_begin_block(&L->b, cur);
                vb_cbranch(&L->b, vb_tmp(&L->b, P_EQ, 1, 2, v, vb_const(&L->b, (u64)(i64)key, 4)));
                const u32 s[2] = { tb, nx };
                vb_succs(&L->b, cur, s, 2);
                cur = nx;
            }
            L->b.blk = blk;                                             // back to the switch block (nothing more goes there)
            return;
        }
        case 0x2D: case 0x2E: case 0x2F: case 0x30: case 0x31: {       // cmpl / cmpg float / double, cmp-long: -1 / 0 / 1
            const bool wide = op != 0x2D && op != 0x2E;
            const bool fl = op != 0x31;
            const u32 x = rd(L, B, wide), y = rd(L, C, wide);
            wr(L, A, vb_cmp3(&L->b, x, y, fl, op == 0x2E || op == 0x30), RK_INT);
            return;
        }
        case 0x32: case 0x33: case 0x34: case 0x35: case 0x36: case 0x37: {    // if-test vA, vB
            static const u16 ck[6] = { P_EQ, P_NE, P_SLT, P_SGE, P_SGT, P_SLE };
            const u32 x = rd(L, A), y = rd(L, B);
            vb_cbranch(&L->b, vb_tmp(&L->b, ck[op - 0x32], 1, 2, x, y));
            return;
        }
        case 0x38: case 0x39: case 0x3A: case 0x3B: case 0x3C: case 0x3D: {    // if-testz vA
            static const u16 ck[6] = { P_EQ, P_NE, P_SLT, P_SGE, P_SGT, P_SLE };
            const u32 x = rd(L, A);
            vb_cbranch(&L->b, vb_tmp(&L->b, ck[op - 0x38], 1, 2, x, null_or_zero(L, A, 4)));
            return;
        }
        case 0x44: case 0x45: case 0x46: case 0x47: case 0x48: case 0x49: case 0x4A:
        case 0x4B: case 0x4C: case 0x4D: case 0x4E: case 0x4F: case 0x50: case 0x51:
            lift_array(L, in, op);
            return;
        default: break;
    }
    if (op >= 0x52 && op <= 0x6D) { lift_field(L, in, op); return; }
    if ((op >= 0x6E && op <= 0x72) || (op >= 0x74 && op <= 0x78)) { lift_invoke(L, in, op); return; }
    switch (op) {
        case 0x7B: wr(L, A, vb_tmp(&L->b, P_NEG, 4, 1, rd(L, B)), RK_INT); return;
        case 0x7C: wr(L, A, vb_tmp(&L->b, P_NOT, 4, 1, rd(L, B)), RK_INT); return;
        case 0x7D: wr(L, A, vb_tmp(&L->b, P_NEG, 8, 1, rd(L, B, true)), RK_WIDE); return;
        case 0x7E: wr(L, A, vb_tmp(&L->b, P_NOT, 8, 1, rd(L, B, true)), RK_WIDE); return;
        case 0x7F: wr(L, A, vb_tmp(&L->b, P_FNEG, 4, 1, rd(L, B)), RK_FLOAT); return;
        case 0x80: wr(L, A, vb_tmp(&L->b, P_FNEG, 8, 1, rd(L, B, true)), RK_DOUBLE); return;
        case 0x81: wr(L, A, vb_tmp(&L->b, P_SEXT, 8, 1, rd(L, B)), RK_WIDE); return;
        case 0x82: wr(L, A, vb_tmp(&L->b, P_I2F, 4, 1, rd(L, B)), RK_FLOAT); return;
        case 0x83: wr(L, A, vb_tmp(&L->b, P_I2F, 8, 1, rd(L, B)), RK_DOUBLE); return;
        case 0x84: wr(L, A, vb_tmp(&L->b, P_TRUNC, 4, 1, rd(L, B, true)), RK_INT); return;
        case 0x85: wr(L, A, vb_tmp(&L->b, P_I2F, 4, 1, rd(L, B, true)), RK_FLOAT); return;
        case 0x86: wr(L, A, vb_tmp(&L->b, P_I2F, 8, 1, rd(L, B, true)), RK_DOUBLE); return;
        case 0x87: { if (B < L->nregs) L->kinds[B] = RK_FLOAT; wr(L, A, vb_tmp(&L->b, P_F2I, 4, 1, rd(L, B)), RK_INT); return; }
        case 0x88: { if (B < L->nregs) L->kinds[B] = RK_FLOAT; wr(L, A, vb_tmp(&L->b, P_F2I, 8, 1, rd(L, B)), RK_WIDE); return; }
        case 0x89: { if (B < L->nregs) L->kinds[B] = RK_FLOAT; wr(L, A, vb_tmp(&L->b, P_F2F, 8, 1, rd(L, B)), RK_DOUBLE); return; }
        case 0x8A: { if (B < L->nregs) L->kinds[B] = RK_DOUBLE; wr(L, A, vb_tmp(&L->b, P_F2I, 4, 1, rd(L, B, true)), RK_INT); return; }
        case 0x8B: { if (B < L->nregs) L->kinds[B] = RK_DOUBLE; wr(L, A, vb_tmp(&L->b, P_F2I, 8, 1, rd(L, B, true)), RK_WIDE); return; }
        case 0x8C: { if (B < L->nregs) L->kinds[B] = RK_DOUBLE; wr(L, A, vb_tmp(&L->b, P_F2F, 4, 1, rd(L, B, true)), RK_FLOAT); return; }
        case 0x8D: wr(L, A, vb_tmp(&L->b, P_SEXT, 4, 1, vb_tmp(&L->b, P_TRUNC, 1, 1, rd(L, B))), RK_INT); return;
        case 0x8E: wr(L, A, vb_tmp(&L->b, P_ZEXT, 4, 1, vb_tmp(&L->b, P_TRUNC, 2, 1, rd(L, B))), RK_INT); return;
        case 0x8F: wr(L, A, vb_tmp(&L->b, P_SEXT, 4, 1, vb_tmp(&L->b, P_TRUNC, 2, 1, rd(L, B))), RK_INT); return;
        default: break;
    }
    if (op >= 0xD0 && op <= 0xE2) {                                    // binop/lit16 (22s) and /lit8 (22b)
        const bool lit8 = op >= 0xD8;
        const u32 j = op - (lit8 ? 0xD8 : 0xD0);
        static const u16 kk[11] = { P_ADD, P_SUB /* rsub */, P_MUL, P_SDIV, P_SREM, P_AND, P_OR, P_XOR, P_SHL, P_SAR, P_SHR };
        const u32 lit = vb_const(&L->b, (u64)in.lit, 4);
        if (j == 1) { wr(L, A, vb_tmp(&L->b, P_SUB, 4, 2, lit, rd(L, B)), RK_INT); return; }
        binop(L, kk[j], A, B, lit, RK_INT, true);
        return;
    }
    const char* name = dex_op_name(op);
    pir_warn(f, "unsupported Dalvik instruction %s at %llX", name ? name : "?", (unsigned long long)(L->img->base + rva));
    L->ok = false;
}

bool dalvik_lift(PirFunc* f, Decompiler* dc, u32 func) {
    const Analysis* a = dc->an;
    DL L = {};
    L.f = f;
    L.a = a;
    L.img = &a->prog->img;
    L.mod = L.img->vm;
    L.dm = dex_module(L.mod);
    L.fn = &a->funcs[func];
    L.func = func;
    L.ok = true;
    L.pending = NONE;
    if (!L.dm) { pir_warn(f, "no dex module"); return false; }
    L.vmm = vm_method_starting(L.mod, L.fn->start);
    if (L.vmm == VM_NONE || L.vmm >= L.dm->method_count || L.vmm >= L.mod->method_count) { pir_warn(f, "no method"); return false; }
    const DexMethodInfo& mi = L.dm->methods[L.vmm];
    L.df = dex_file_at(L.dm, L.mod, L.vmm, L.fn->start);
    if (!L.df || !L.df->method_map) { pir_warn(f, "no dex file"); return false; }
    L.nregs = mi.registers;
    L.ins = mi.ins;
    if (L.nregs > MAX_REGS || L.ins > L.nregs) { pir_warn(f, "bad register counts"); return false; }
    const VmMethod& vmeth = L.mod->methods[L.vmm];
    L.is_static = (vmeth.flags & 0x8) != 0;
    // parameters from the proto
    u8 pk[256], rk;
    const u32 np = parse_proto(vm_str(L.mod, vmeth.sig), pk, 250, &rk);
    L.nparams = np + (L.is_static ? 0 : 1);
    if (L.nparams > MAX_PARAMS) return false;
    Arena* ar = &dc->arena;
    L.reg_loc = arena_push_array<u32>(ar, L.nregs * 2 + 2);
    L.param_loc = arena_push_array<u32>(ar, L.nparams + 1);
    L.param_wide = arena_push_array<u8>(ar, L.nparams + 1);
    L.kinds = arena_push_array<u8>(ar, L.nregs + 1);
    L.alloc_reg_val = arena_push_array<u32>(ar, L.nregs + 1);
    if (!L.reg_loc || !L.param_loc || !L.param_wide || !L.kinds || !L.alloc_reg_val) return false;
    for (u32 r = 0; r < L.nregs * 2 + 2; ++r) L.reg_loc[r] = NONE;
    for (u32 r = 0; r <= L.nregs; ++r) L.alloc_reg_val[r] = NONE;
    vb_init(&L.b, f);
    u8 pkinds[256];
    for (u32 i = 0; i < L.nparams; ++i) {
        const u8 k = !L.is_static && i == 0 ? (u8)RK_REF : pk[i - (L.is_static ? 0 : 1)];
        pkinds[i] = k;
        L.param_wide[i] = kind_wide(k);
        L.param_loc[i] = pir_loc(f, LS_VAR, 0, kind_size(k), (i32)i);
    }
    f->ret_kind = rk == RK_UNKNOWN ? RET_VOID : kind_float(rk) ? RET_FLOAT : RET_INT;
    f->ret_size = rk == RK_UNKNOWN ? 0 : kind_size(rk);

    // names from the debug info (first name per register; parameters: their entry names)
    const u32 nvars = L.nparams + L.nregs * 2;
    PirVmInfo* vm = arena_push_array<PirVmInfo>(ar, 1);
    const char** names = arena_push_array<const char*>(ar, nvars + 1);
    const char** types = arena_push_array<const char*>(ar, nvars + 1);
    if (!vm || !names || !types) return false;
    memset(vm, 0, sizeof(*vm));
    memset(names, 0, sizeof(const char*) * (nvars + 1));
    memset(types, 0, sizeof(const char*) * (nvars + 1));
    Vec<PirVmScope> scopes = {};
    {
        DexLocal locs[256];
        u32 nl = 0, npos = 0;
        if (dex_debug_info(L.img->mem, L.df, L.dm, L.vmm, nullptr, 0, &npos, locs, 256, &nl)) {
            if (nl > 256) nl = 256;
            const u32 first_in = L.nregs - L.ins;
            for (u32 i = 0; i < nl; ++i) {
                const DexLocal& lo = locs[i];
                if (lo.reg >= L.nregs) continue;
                char nb[96], tb[64] = {};
                const char* nm = nullptr;
                if (lo.name_idx == DEX_LOCAL_THIS) nm = "this";
                else if (lo.name_idx != DEX_NONE && dex_string_text(L.img->mem, L.df, lo.name_idx, nb, sizeof(nb))) nm = arena_strdup(ar, nb, (u32)strlen(nb));
                if (!nm) continue;
                const char* ty = nullptr;
                if (lo.type_idx != DEX_NONE && dex_type_text(L.img->mem, L.df, lo.type_idx, tb, sizeof(tb))) {
                    char db[64];
                    desc_text(tb, db, sizeof(db));
                    ty = arena_strdup(ar, db, (u32)strlen(db));
                }
                // parameters: the register a parameter arrives in, named at the method start
                if (lo.start == 0 && lo.reg >= first_in) {
                    u32 r = first_in;
                    for (u32 p = 0; p < L.nparams; ++p) {
                        if (r == lo.reg && !names[p]) { names[p] = nm; types[p] = ty; }
                        r += L.param_wide[p] ? 2 : 1;
                    }
                }
                // a register holds different variables over the method: each local is a scope of its own
                const bool wide = ty && lo.type_idx != DEX_NONE && (tb[0] == 'J' || tb[0] == 'D') && !tb[1];
                if (lo.end > lo.start)
                    vec_push(&scopes, PirVmScope{ L.nparams + lo.reg * 2 + (wide ? 1u : 0u), L.fn->start + lo.start * 2, L.fn->start + lo.end * 2, nm, ty });
            }
        }
        if (!L.is_static && !names[0]) names[0] = "this";
        // parameter types from the proto (no debug info)
        const char* dd = vm_str(L.mod, vmeth.sig);
        if (*dd == '(') ++dd;
        for (u32 p = L.is_static ? 0 : 1; p < L.nparams && *dd && *dd != ')'; ++p) {
            const char* s = dd;
            while (*dd == '[') ++dd;
            if (*dd == 'L') { while (*dd && *dd != ';') ++dd; if (*dd) ++dd; }
            else if (*dd) ++dd;
            if (types[p]) continue;
            char one[128], db[64];
            const u32 len = (u32)(dd - s) < sizeof(one) - 1 ? (u32)(dd - s) : (u32)sizeof(one) - 1;
            memcpy(one, s, len);
            one[len] = 0;
            desc_text(one, db, sizeof(db));
            types[p] = arena_strdup(ar, db, (u32)strlen(db));
        }
    }
    if (scopes.count) {
        PirVmScope* sc = arena_push_array<PirVmScope>(ar, scopes.count);
        if (sc) {
            for (u32 i = 0; i < scopes.count; ++i) {               // by lo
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
    vm->isa = ISA_DALVIK;
    vm->managed = 1;
    vm->insn_name = vl_dex_insn_name;
    f->vm = vm;

    // blocks
    const u32 nb = L.fn->block_count;
    L.nblocks = nb;
    if (!nb || !vec_reserve(&f->blocks, nb + 16)) return false;
    for (u32 b = 0; b < nb; ++b) {
        PirBlock* pb = vec_push(&f->blocks);
        pb->start = a->blocks[L.fn->first_block + b].start;
    }
    f->entry = L.fn->entry_block - L.fn->first_block < nb ? L.fn->entry_block - L.fn->first_block : 0;
    L.bs = arena_push_array<BlkState>(ar, nb + 1);
    if (!L.bs) return false;
    memset(L.bs, 0, sizeof(BlkState) * (nb + 1));
    // exception edges: try's first block -> handlers
    struct EhEdge { u32 from, to; };
    Vec<EhEdge> eh = {};
    // exception edges from every block of a guarded range (pieces below: the handler sees the registers where it threw)
    for (u32 e = vmeth.first_eh; e < (u32)vmeth.first_eh + vmeth.eh_count && e < L.mod->eh_count; ++e) {
        const VmEh& h = L.mod->ehs[e];
        const u32 hb = h.handler != RVA_NONE ? vl_block_at(a, func, h.handler) : NONE;
        if (h.try_start == RVA_NONE || hb == NONE) continue;
        // (a range over its own handler's start, d8's monitor-exit `catch all`: it stops at the handler, emit.cpp)
        const Rva hi = h.handler > h.try_start && h.handler < h.try_end ? h.handler : h.try_end;
        for (u32 tb = 0; tb < nb; ++tb) {
            const Rva s = a->blocks[L.fn->first_block + tb].start;
            if (s < h.try_start || s >= hi) continue;
            bool dup = false;
            for (u32 k = 0; k < eh.count && !dup; ++k) dup = eh.data[k].from == tb && eh.data[k].to == hb;
            if (!dup) vec_push(&eh, EhEdge{ tb, hb });
        }
    }
    auto seed = [&](u32 b) {
        if (b >= nb || L.bs[b].seen) return;
        L.bs[b].seen = 1;
        L.bs[b].first = L.kind_pool.count;
        for (u32 r = 0; r < L.nregs; ++r) vec_push(&L.kind_pool, L.kinds[r]);
        vec_push(&L.work, b);
    };
    memset(L.kinds, RK_UNKNOWN, L.nregs);
    {
        u32 r = L.nregs - L.ins;
        for (u32 p = 0; p < L.nparams && r < L.nregs; ++p) {
            L.kinds[r] = pkinds[p];
            r += L.param_wide[p] ? 2 : 1;
        }
    }
    const u32 entry = f->entry;
    seed(entry);
    for (u32 i = 0; i < eh.count; ++i) seed(eh.data[i].to);
    auto prologue = [&] {                               // parameters into their registers
        u32 r = L.nregs - L.ins;
        for (u32 p = 0; p < L.nparams && r < L.nregs; ++p) {
            const bool w = L.param_wide[p] != 0;
            const u32 loc = reg_loc(&L, r, w);
            if (loc != NONE) vb_copy_to(&L.b, f->locs.data[loc].val, f->locs.data[L.param_loc[p]].val);
            r += w ? 2 : 1;
        }
    };
    const u32 pro = vl_prologue_begin(&L.b, a, func, entry);
    if (pro != NONE) {
        prologue();
        vl_prologue_end(&L.b, pro, entry);
    }
    for (u32 pass = 0; pass < 2 && L.ok; ++pass) {
        for (u32 wi = 0; wi < L.work.count && L.ok; ++wi) {
            const u32 b = L.work.data[wi];
            if (L.bs[b].lifted) continue;
            L.bs[b].lifted = 1;
            memcpy(L.kinds, L.kind_pool.data + L.bs[b].first, L.nregs);
            for (u32 r = 0; r < L.nregs; ++r) L.alloc_reg_val[r] = NONE;
            L.pending = NONE;
            const Block& blk = a->blocks[L.fn->first_block + b];
            vb_begin_block(&L.b, b);
            L.b.at = blk.start;
            if (b == entry && pro == NONE) prologue();
            u32 extra[4];
            u32 n_extra = 0;
            // inside a guarded range: pieces, as in vl_jvm.cpp (an instruction that may throw after a register write
            // starts one; the piece ending there carries the exception edges; the block itself is an empty first one)
            u32 hs[64];
            u32 nh = 0;
            for (u32 i = 0; i < eh.count && nh < 64; ++i)
                if (eh.data[i].from == b) hs[nh++] = eh.data[i].to;
            u32 cur = b;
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
                const u8 op = ins.rva < L.img->mem_size ? L.img->mem[ins.rva] : 0;
                if (nh && wrote && dalvik_may_throw(op) && L.pending == NONE) split(ins.rva);
                if (!L.ok) break;
                lift_insn(&L, ins.rva, L.fn->end > ins.rva ? L.fn->end - ins.rva : 0, cur, extra, &n_extra);
                if (dalvik_writes_reg(op)) wrote = true;
            }
            u32 succ[600];
            u32 ns = 0;
            if (n_extra) {
                for (u32 i = 0; i < n_extra; ++i) succ[ns++] = extra[i];
            } else {
                for (u32 ps = 0; ps < 2; ++ps)
                    for (u32 e = blk.first_edge; e < (u32)blk.first_edge + blk.edge_count && ns < 512; ++e) {
                        const Edge& ed = a->edges[e];
                        if ((ps == 0) != (ed.kind == EDGE_COND_TAKEN)) continue;
                        if (ed.to < L.fn->first_block || ed.to - L.fn->first_block >= nb) continue;
                        succ[ns++] = ed.to - L.fn->first_block;
                    }
            }
            const u32 normal = ns;
            for (u32 i = 0; i < eh.count && ns < 600 && cur == b; ++i)     // (pieces: the earlier ones have them)
                if (eh.data[i].from == b) succ[ns++] = eh.data[i].to;
            if (ns > normal) {
                const PirBlock& pb = f->blocks.data[cur];
                const bool has_term = pb.count && pir_is_terminator(f->ops.data[f->order.data[pb.first + pb.count - 1]].kind);
                if (!has_term && normal == 1) vb_branch(&L.b);
            }
            vb_succs(&L.b, cur, succ, ns);
            f->blocks.data[cur].neh = (u16)(ns - normal);
            // successors (sparse-switch chains: their targets) inherit this block's register kinds
            for (u32 i = 0; i < normal; ++i) {
                u32 s = succ[i];
                if (s >= nb) continue;
                seed(s);
            }
            for (u32 sb = nb; sb < f->blocks.count; ++sb)
                for (u32 k = 0; k < f->blocks.data[sb].nsucc; ++k) seed(f->succs.data[f->blocks.data[sb].succ + k]);
        }
        for (u32 b = 0; b < nb; ++b)
            if (!L.bs[b].seen) {
                memset(L.kinds, RK_UNKNOWN, L.nregs);
                seed(b);
            }
    }
    // synthetic blocks never got a `first` for empty ranges: they hold their compare + branch already
    vec_free(&eh);
    vec_free(&L.kind_pool);
    vec_free(&L.work);
    return L.ok;
}

bool dalvik_proto(const Analysis* a, Rva target, DecompProto* out) {
    const Image* img = &a->prog->img;
    const VmModule* mod = img->vm;
    const DexModule* dm = dex_module(mod);
    if (!dm) return false;
    const u32 m = vm_method_starting(mod, target);
    const char* sig = nullptr;
    bool is_static = true;
    u32 file = DEX_NONE, method_idx = DEX_NONE;
    if (m != VM_NONE && m < mod->method_count) {
        sig = vm_str(mod, mod->methods[m].sig);
        is_static = (mod->methods[m].flags & 0x8) != 0;
    } else {
        for (u32 r = 0; r < mod->ref_count && !sig; ++r)
            if (mod->refs[r].slot == target && mod->refs[r].kind == VREF_METHOD) {
                sig = vm_str(mod, mod->refs[r].sig);
                is_static = false;          // unknown: invoke-static callers pass no receiver (args counted by the call)
            }
        if (!sig || sig[0] != '(') return false;
        // imports: the call's own argument list decides; give only the return type
        u8 pk[64], rk;
        parse_proto(sig, pk, 60, &rk);
        memset(out, 0, sizeof(*out));
        out->stack_pop = 0xFFFF;
        out->nargs = 0xFF;
        out->ret = rk == RK_UNKNOWN ? RET_VOID : kind_float(rk) ? RET_FLOAT : RET_INT;
        out->ret_size = rk == RK_UNKNOWN ? 0 : kind_size(rk);
        const char* r = strchr(sig, ')');
        if (r && r[1] && r[1] != 'V') desc_text(r + 1, out->ret_type, sizeof(out->ret_type));
        return true;
    }
    (void)file;
    (void)method_idx;
    if (!sig || sig[0] != '(') return false;
    u8 pk[64], rk;
    const u32 np = parse_proto(sig, pk, 60, &rk);
    memset(out, 0, sizeof(*out));
    out->stack_pop = 0xFFFF;
    const u32 n = np + (is_static ? 0 : 1);
    out->nargs = (u8)(n < 16 ? n : 16);
    u32 i = 0;
    if (!is_static && i < out->nargs) {
        out->arg_kind[i] = ARGK_INT;
        out->arg_size[i] = 4;
        out->arg_names[i] = "this";
        if (m != VM_NONE && mod->methods[m].type < mod->type_count) {
            char tb[128];
            vm_type_display(mod, mod->methods[m].type, tb, sizeof(tb));
            const char* last = strrchr(tb, '.');
            snprintf(out->arg_type[i], sizeof(out->arg_type[i]), "%s", last ? last + 1 : tb);
        }
        ++i;
    }
    // parameter descriptors in order
    const char* d = sig + 1;
    for (; i < out->nargs && *d && *d != ')'; ++i) {
        const char* s = d;
        while (*d == '[') ++d;
        if (*d == 'L') { while (*d && *d != ';') ++d; if (*d) ++d; }
        else if (*d) ++d;
        char one[128];
        const u32 len = (u32)(d - s) < sizeof(one) - 1 ? (u32)(d - s) : (u32)sizeof(one) - 1;
        memcpy(one, s, len);
        one[len] = 0;
        const u8 k = *s == '[' ? RK_REF : desc_kind(*s);
        out->arg_kind[i] = kind_float(k) ? ARGK_FLOAT : ARGK_INT;
        out->arg_size[i] = kind_size(k);
        desc_text(one, out->arg_type[i], sizeof(out->arg_type[i]));
    }
    out->ret = rk == RK_UNKNOWN ? RET_VOID : kind_float(rk) ? RET_FLOAT : RET_INT;
    out->ret_size = rk == RK_UNKNOWN ? 0 : kind_size(rk);
    const char* r = strchr(sig, ')');
    if (r && r[1] && r[1] != 'V') desc_text(r + 1, out->ret_type, sizeof(out->ret_type));
    return true;
}

const VlLifterDesc s_vl_dalvik = { ISA_DALVIK, "dalvik", dalvik_lift, dalvik_proto, nullptr, true };
VL_LIFTER_REGISTER(s_vl_dalvik);

}  // namespace

// ---- names for the emitter: re-decode the instruction's index ----

static u32 vl_dex_insn_name(const PirFunc* f, Rva insn, u8 what, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    const Image* img = &f->prog->img;
    const VmModule* mod = img->vm;
    const DexModule* dm = dex_module(mod);
    if (!dm || insn >= img->mem_size) return 0;
    const u32 m = vm_method_at(mod, insn);
    const DexFile* df = dex_file_at(dm, mod, m, insn);
    if (!df) return 0;
    DexInsn in;
    if (!dex_insn_parse(img->mem + insn, img->mem_size - insn, &in)) return 0;
    const u8* mem = img->mem;
    char t[256];
    if (what == VIN_LABELS || (what == VIN_PARAMS && in.idx_kind != DI_METHOD)) return 0;
    switch (in.idx_kind) {
        case DI_METHOD: {
            DexMethodId mid;
            if (!dex_method_id(mem, df, in.index, &mid)) return 0;
            if (what == VIN_MEMBER) {
                dex_string_text(mem, df, mid.name_idx, buf, cap);
                if (buf[0] == '<') {                // <init> / <clinit>
                    const u32 n = (u32)strlen(buf);
                    memmove(buf, buf + 1, n);
                    if (n >= 2) buf[n - 2] = 0;
                }
                return (u32)strlen(buf);
            }
            if (what == VIN_OWNER || what == VIN_TYPE) {
                if (!dex_type_text(mem, df, mid.class_idx, t, sizeof(t))) return 0;
                desc_text(t, buf, cap);
                return (u32)strlen(buf);
            }
            if (what == VIN_PARAMS) {
                char proto[512];
                dex_proto_text(mem, df, mid.proto_idx, proto, sizeof(proto));
                return desc_param_letters(proto, buf, cap);
            }
            if (what == VIN_VTYPE) {                // return type (a constructor: its class)
                char nm[16];
                dex_string_text(mem, df, mid.name_idx, nm, sizeof(nm));
                if (!strcmp(nm, "<init>")) {
                    if (!dex_type_text(mem, df, mid.class_idx, t, sizeof(t))) return 0;
                    desc_text(t, buf, cap);
                    return (u32)strlen(buf);
                }
                char proto[512];
                dex_proto_text(mem, df, mid.proto_idx, proto, sizeof(proto));
                const char* r = strchr(proto, ')');
                if (!r || !r[1] || r[1] == 'V') return 0;
                desc_text(r + 1, buf, cap);
                return (u32)strlen(buf);
            }
            return 0;
        }
        case DI_FIELD: {
            DexFieldId fid;
            if (!dex_field_id(mem, df, in.index, &fid)) return 0;
            if (what == VIN_MEMBER) return dex_string_text(mem, df, fid.name_idx, buf, cap);
            const u32 ti = what == VIN_VTYPE ? fid.type_idx : fid.class_idx;
            if (!dex_type_text(mem, df, ti, t, sizeof(t))) return 0;
            desc_text(t, buf, cap);
            return (u32)strlen(buf);
        }
        case DI_TYPE: {
            if (what == VIN_VTYPE && in.op == 0x1C) return (u32)snprintf(buf, cap, "Class");     // const-class
            if (what == VIN_VTYPE && in.op == 0x20) return (u32)snprintf(buf, cap, "bool");      // instance-of
            if (!dex_type_text(mem, df, in.index, t, sizeof(t))) return 0;
            const bool arr = in.op == 0x23 || in.op == 0x24 || in.op == 0x25;
            if (arr && t[0] == '[') desc_text(t + 1, buf, cap);     // new-array / filled-new-array: the element type
            else desc_text(t, buf, cap);
            if (what == VIN_VTYPE && arr) {
                const u32 n = (u32)strlen(buf);
                if (n + 2 < cap) { buf[n] = '['; buf[n + 1] = ']'; buf[n + 2] = 0; }
            }
            return (u32)strlen(buf);
        }
        default: return 0;
    }
}
