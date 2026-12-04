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
#include "fmt/vm/java_desc.h"
#include "fmt/vm/kotlin_meta.h"
#include <stdio.h>
#include <string.h>

static u32 vl_dex_insn_name(const PirFunc* f, Rva insn, u8 what, char* buf, u32 cap);

namespace {

enum RegKind : u8 {
    RK_UNKNOWN = 0,
    RK_ZERO32,                  // 32-bit literal 0 (int 0 / null / 0.0f)
    RK_CONST32,                 // 32-bit non-zero literal (int / float)
    RK_CONST64,                 // 64-bit literal (long / double)
    RK_INT,
    RK_WIDE,
    RK_FLOAT,
    RK_DOUBLE,
    RK_REF,
    RK_CONFLICT,
};

struct RegType {
    u8 kind;                    // RegKind
    u32 type_idx;               // DEX type_idx when kind == RK_REF (DEX_NONE = unknown)
};

constexpr u32 MAX_REGS = 65536, MAX_PARAMS = 255;

struct EhEdge { u32 from, to; };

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
    u8* kinds;                  // current concrete register kinds
    RegType* blk_in;            // [nb * nregs]: inferred entry types from iterative pass (null if skipped)
    u8* insn_kind;              // [fn->insn_count]: resolved kind for const / aget instructions
    u32 n_fn_insns;
    u32 cur_insn_idx;           // index within fn->insns (0..n_fn_insns-1)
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

// Display text of a descriptor: Java primitives, the simple class name, arrays as T[].
void desc_text(const char* d, char* buf, u32 cap) {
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

// ---- d8 ExternalSyntheticLambdaN detection & invoke-custom ----

// Returns true if `class_type_idx` is a d8/r8 thin synthetic lambda wrapper whose SAM method delegates directly
// to a single target method; sets `*impl_out` to that target's dex method_idx.
bool dex_d8_lambda_impl(const DL* L, u32 class_type_idx, u32* impl_out) {
    *impl_out = DEX_NONE;
    if (!L->df || !L->df->type_map || class_type_idx >= L->df->h.type_ids_size) return false;
    char cls[256];
    if (!dex_type_text(L->img->mem, L->df, class_type_idx, cls, sizeof(cls))) return false;
    if (!strstr(cls, "$$ExternalSyntheticLambda") && !strstr(cls, "-$Lambda$")) return false;
    const u32 tm = L->df->type_map[class_type_idx];
    if (tm == DEX_NONE || (tm & DEX_REF) || tm >= L->mod->type_count) return false;
    const VmType& vt = L->mod->types[tm];
    // Find the single concrete non-<init>/non-<clinit> SAM method.
    u32 sam_vmm = VM_NONE;
    for (u32 m = vt.first_method; m < vt.first_method + vt.method_count && m < L->mod->method_count; ++m) {
        const char* nm = vm_str(L->mod, L->mod->methods[m].name);
        if (!strcmp(nm, "<init>") || !strcmp(nm, "<clinit>")) continue;
        if (L->mod->methods[m].code == RVA_NONE || !L->mod->methods[m].code_size) continue;
        if (sam_vmm != VM_NONE) return false;           // multiple non-ctor methods: not a simple lambda wrapper
        sam_vmm = m;
    }
    if (sam_vmm == VM_NONE || sam_vmm >= L->dm->method_count) return false;
    const DexMethodInfo& smi = L->dm->methods[sam_vmm];
    if (smi.file != L->df->index || !smi.code_off) return false;
    const Rva start = L->mod->methods[sam_vmm].code;
    const u32 bytes = L->mod->methods[sam_vmm].code_size;
    if (start >= L->img->mem_size || bytes > L->img->mem_size - start || bytes > 160) return false;
    u32 target_idx = DEX_NONE;
    u32 invoke_count = 0;
    for (u32 off = 0; off < bytes;) {
        DexInsn in;
        if (!dex_insn_parse(L->img->mem + start + off, bytes - off, &in) || !in.units) return false;
        const u16 op = in.op;
        // Reject branches, switches, allocations, throws, field writes (e.g. R8-inlined bodies).
        if ((op >= 0x22 && op <= 0x3D) || (op >= 0x4B && op <= 0x51) ||
            (op >= 0x59 && op <= 0x5F) || (op >= 0x67 && op <= 0x6D))
            return false;
        if ((op >= 0x6E && op <= 0x72) || (op >= 0x74 && op <= 0x78)) {
            DexMethodId mid;
            if (!dex_method_id(L->img->mem, L->df, in.index, &mid)) return false;
            char owner[128], mname[64];
            dex_type_text(L->img->mem, L->df, mid.class_idx, owner, sizeof(owner));
            dex_string_text(L->img->mem, L->df, mid.name_idx, mname, sizeof(mname));
            if (!strcmp(mname, "<init>")) return false;
            // Ignore primitive boxing/unboxing helpers around the delegate call.
            const bool box = !strncmp(owner, "Ljava/lang/", 11) &&
                             (!strcmp(mname, "valueOf") || strstr(mname, "Value"));
            if (!box) {
                ++invoke_count;
                if (invoke_count > 1) return false;
                target_idx = in.index;
            }
        }
        off += in.units * 2;
    }
    if (invoke_count == 1 && target_idx != DEX_NONE) {
        *impl_out = target_idx;
        return true;
    }
    return false;
}

void lift_invoke_custom(DL* L, const DexInsn& in) {
    DexCallSite cs;
    if (!dex_call_site_parse(L->img->mem, L->df, in.index, &cs)) {
        pir_warn(L->f, "bad call_site %u", in.index);
        L->ok = false;
        return;
    }
    char proto[512];
    dex_proto_text(L->img->mem, L->df, cs.proto_idx, proto, sizeof(proto));
    u8 pk[64], rk;
    const u32 np = parse_proto(proto, pk, 60, &rk);
    u32 regs[260];
    u32 nr = 0;
    if (in.range) for (u32 i = 0; i < in.range_count && nr < 255; ++i) regs[nr++] = in.range_first + i;
    else for (u32 i = 0; i < in.nregs; ++i) regs[nr++] = in.regs[i];
    u32 args[66];
    u32 ri = 0, na = 0;
    for (u32 i = 0; i < np && ri < nr && na < 62; ++i) {
        const bool wide = kind_wide(pk[i]);
        args[1 + na++] = rd(L, regs[ri], wide);
        ri += wide ? 2 : 1;
    }
    char bsm[256] = "";
    if (cs.bsm_method != DEX_NONE) dex_method_text(L->img->mem, L->df, cs.bsm_method, false, bsm, sizeof(bsm));
    char cname[64] = "";
    if (cs.name_idx != DEX_NONE) dex_string_text(L->img->mem, L->df, cs.name_idx, cname, sizeof(cname));

    const char* nm = "__indy";
    u32 first = 0;
    if (strstr(bsm, "LambdaMetafactory")) {
        nm = "__lambda";
        // Bootstrap static arg 1 (cs.args[1]): implementation MethodHandle.
        if (cs.arg_count >= 2 && cs.args[1].type == 0x16) {
            u16 mk = 0;
            u32 mt = DEX_NONE;
            if (dex_method_handle_info(L->img->mem, L->df, cs.args[1].value, &mk, &mt) && mk >= 4 && mk <= 8) {
                args[0] = method_const(L, mt);
                first = 1;
            }
        }
    } else if (strstr(bsm, "StringConcatFactory")) {
        nm = "__concat";
        // Collect dynamic args + any bootstrap string constants (keeping VF_RVA valid NUL-terminated VmStrings).
        if (strstr(bsm, "WithConstants") && cs.arg_count >= 1 && cs.args[0].type == 0x17) {
            const u8* rec = nullptr;
            u32 rlen = 0;
            Rva rrva = RVA_NONE;
            if (dex_string(L->img->mem, L->df, cs.args[0].value, &rec, &rlen, &rrva, nullptr)) {
                Vec<u32> pieces = {};
                u32 next_arg = 0, next_const = 1;
                bool pure_placeholders = true;
                for (u32 k = 0; k < rlen; ++k)
                    if (rec[k] != 1 && rec[k] != 2) { pure_placeholders = false; break; }
                if (pure_placeholders) {
                    for (u32 k = 0; k < rlen; ++k) {
                        if (rec[k] == 1 && next_arg < na) vec_push(&pieces, args[1 + next_arg++]);
                        else if (rec[k] == 2 && next_const < cs.arg_count) {
                            const DexCallSiteArg& ca = cs.args[next_const++];
                            Rva crva = RVA_NONE;
                            if (ca.type == 0x17 && dex_string(L->img->mem, L->df, ca.value, nullptr, nullptr, &crva, nullptr))
                                vec_push(&pieces, vb_const_flag(&L->b, L->img->base + crva, 4, VF_RVA));
                            else if (ca.type == 0x04)
                                vec_push(&pieces, vb_const(&L->b, ca.value, 4));
                        }
                    }
                } else {
                    vec_push(&pieces, vb_const_flag(&L->b, L->img->base + rrva, 4, VF_RVA));
                    for (u32 i = 0; i < na; ++i) vec_push(&pieces, args[1 + i]);
                }
                while (pieces.count > 15) {
                    const u32 inner = vb_intrin(&L->b, "__concat", 4, pieces.data, 15, false);
                    pieces.data[14] = inner;
                    memmove(pieces.data, pieces.data + 14, (pieces.count - 14) * sizeof(u32));
                    pieces.count -= 14;
                }
                const u32 r = vb_intrin(&L->b, "__concat", 4, pieces.data, pieces.count, true);
                vec_free(&pieces);
                if (rk != RK_UNKNOWN) { L->pending = r; L->pending_kind = rk; }
                return;
            }
        }
    } else if (strstr(bsm, "SwitchBootstraps")) {
        nm = strstr(bsm, "enumSwitch") ? "__enum_switch" : "__type_switch";
    } else if (strstr(bsm, "ObjectMethods")) {
        if (!strcmp(cname, "equals")) nm = "__record_equals";
        else if (!strcmp(cname, "hashCode")) nm = "__record_hashCode";
        else if (!strcmp(cname, "toString")) nm = "__record_toString";
        else nm = "__record_method";
        if (cs.arg_count >= 2 && cs.args[1].type == 0x17) {
            Rva nrva = RVA_NONE;
            if (dex_string(L->img->mem, L->df, cs.args[1].value, nullptr, nullptr, &nrva, nullptr)) {
                args[0] = vb_const_flag(&L->b, L->img->base + nrva, 4, VF_RVA);
                first = 1;
            }
        }
    }
    const u32 cnt = (na < 14 ? na : 14) + first;
    const u32 r = vb_intrin(&L->b, nm, rk == RK_UNKNOWN ? 4 : kind_size(rk), args + 1 - first, cnt, true);
    if (rk != RK_UNKNOWN) {
        L->pending = r;
        L->pending_kind = rk;
    }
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
    // new-instance vX + invoke-direct {vX, ...} <init> -> new T(...) into vX (or __lambda for d8 wrappers)
    if (base == 0x70 && !strcmp(name, "<init>") && this_reg != NONE && this_reg < L->nregs && L->alloc_reg_val[this_reg] != NONE) {
        const u32 alloc = L->alloc_reg_val[this_reg];
        u32 impl_mid = DEX_NONE;
        if (dex_d8_lambda_impl(L, mid.class_idx, &impl_mid)) {
            u32 la[16];
            u32 ln = 0;
            la[ln++] = method_const(L, impl_mid);
            for (u32 i = 1; i < na && ln < 15; ++i) la[ln++] = args[i];
            const u32 lam = vb_intrin(&L->b, "__lambda", 4, la, ln, true);
            for (u32 r = 0; r < L->nregs; ++r)
                if (L->alloc_reg_val[r] == alloc) wr(L, r, lam, RK_REF);
            return;
        }
        u32 a[66];
        u32 n = 0;
        a[n++] = method_const(L, in.index);
        a[n++] = L->b.mem;
        for (u32 i = 1; i < na; ++i) a[n++] = args[i];
        const u32 call = vb_place(&L->b, pir_op(f, P_NEW, 0, L->b.mem, a, n));
        if (call == NONE) { L->ok = false; return; }
        f->ops.data[call].aux = VNEW_OBJECT;
        const u32 obj = vb_tmp_aux(&L->b, P_CALLOUT, 4, CO_INT, 0, 1, L->b.mem);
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
        // d8 stateless lambda singleton: Outer$$ExternalSyntheticLambda0.INSTANCE -> __lambda(impl)
        if (stat && !put && v == 2) {
            char fnm[32];
            u32 impl_mid = DEX_NONE;
            if (dex_string_text(L->img->mem, L->df, fid.name_idx, fnm, sizeof(fnm)) && !strcmp(fnm, "INSTANCE") &&
                dex_d8_lambda_impl(L, fid.class_idx, &impl_mid)) {
                const u32 a[1] = { method_const(L, impl_mid) };
                wr(L, in.regs[0], vb_intrin(&L->b, "__lambda", 4, a, 1, true), RK_REF);
                return;
            }
        }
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
    u8 k = v == 1 ? RK_WIDE : v == 2 ? RK_REF : RK_INT;
    if (!put && L->insn_kind && L->cur_insn_idx < L->n_fn_insns) {
        const u8 ik = L->insn_kind[L->cur_insn_idx];
        if (v == 0 && ik == RK_FLOAT) k = RK_FLOAT;
        else if (v == 1 && ik == RK_DOUBLE) k = RK_DOUBLE;
    }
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
        case 0x01: case 0x02: case 0x03: {
            const u8 bk = B < L->nregs ? L->kinds[B] : RK_UNKNOWN;
            wr(L, A, rd(L, B), bk == RK_FLOAT ? RK_FLOAT : bk == RK_REF ? RK_REF : RK_INT);
            return;
        }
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
        case 0x12: case 0x13: case 0x14: case 0x15: {
            const u8 ik = L->insn_kind && L->cur_insn_idx < L->n_fn_insns ? L->insn_kind[L->cur_insn_idx] : RK_UNKNOWN;
            if (ik == RK_REF && in.lit == 0) {
                wr(L, A, vb_const_flag(&L->b, 0, 4, VF_NULL), RK_REF);
            } else if (ik == RK_FLOAT) {
                wr(L, A, vb_const(&L->b, (u64)(u32)in.lit, 4), RK_FLOAT);
            } else {
                wr(L, A, vb_const(&L->b, (u64)in.lit, 4), RK_INT);
            }
            return;
        }
        case 0x16: case 0x17: case 0x18: case 0x19: {
            const u8 ik = L->insn_kind && L->cur_insn_idx < L->n_fn_insns ? L->insn_kind[L->cur_insn_idx] : RK_UNKNOWN;
            wr(L, A, vb_const(&L->b, (u64)in.lit, 8), ik == RK_DOUBLE ? RK_DOUBLE : RK_WIDE);
            return;
        }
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
            const u32 idx = rd(L, A);
            vb_switch(&L->b, idx, t, size, rva + in.units * 2, (i64)first);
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
    if (op == 0xFC || op == 0xFD) { lift_invoke_custom(L, in); return; }
    if (op == 0xFE || op == 0xFF) {
        const u32 a[1] = { vb_const(&L->b, (op == 0xFE ? 0x60000000u : 0x70000000u) | in.index, 4) };
        wr(L, A, vb_intrin(&L->b, "__ldc", 4, a, 1, false), RK_REF);
        return;
    }
    const char* name = dex_op_name(op);
    pir_warn(f, "unsupported Dalvik instruction %s at %llX", name ? name : "?", (unsigned long long)(L->img->base + rva));
    L->ok = false;
}

// ---- iterative forward+backward register type inference (<= 16 iterations) ----

RegType reg_join(RegType a, RegType b) {
    if (a.kind == RK_UNKNOWN) return b;
    if (b.kind == RK_UNKNOWN) return a;
    if (a.kind == RK_CONFLICT || b.kind == RK_CONFLICT) return RegType{ RK_CONFLICT, DEX_NONE };
    if (a.kind == b.kind) {
        if (a.kind == RK_REF) {
            if (a.type_idx == b.type_idx) return a;
            if (a.type_idx == DEX_NONE) return b;
            if (b.type_idx == DEX_NONE) return a;
            return RegType{ RK_REF, DEX_NONE };
        }
        return a;
    }
    if (a.kind == RK_ZERO32) {
        if (b.kind == RK_INT || b.kind == RK_FLOAT || b.kind == RK_REF || b.kind == RK_CONST32) return b;
        return RegType{ RK_CONFLICT, DEX_NONE };
    }
    if (b.kind == RK_ZERO32) {
        if (a.kind == RK_INT || a.kind == RK_FLOAT || a.kind == RK_REF || a.kind == RK_CONST32) return a;
        return RegType{ RK_CONFLICT, DEX_NONE };
    }
    if (a.kind == RK_CONST32 && (b.kind == RK_INT || b.kind == RK_FLOAT)) return b;
    if (b.kind == RK_CONST32 && (a.kind == RK_INT || a.kind == RK_FLOAT)) return a;
    if (a.kind == RK_CONST64 && (b.kind == RK_WIDE || b.kind == RK_DOUBLE)) return b;
    if (b.kind == RK_CONST64 && (a.kind == RK_WIDE || a.kind == RK_DOUBLE)) return a;
    return RegType{ RK_CONFLICT, DEX_NONE };
}

bool reg_eq(RegType a, RegType b) { return a.kind == b.kind && a.type_idx == b.type_idx; }

u8 concrete_kind(u8 k) {
    switch (k) {
        case RK_ZERO32: case RK_CONST32: case RK_INT: return RK_INT;
        case RK_CONST64: case RK_WIDE: return RK_WIDE;
        case RK_FLOAT: case RK_DOUBLE: case RK_REF: return k;
        default: return RK_UNKNOWN;
    }
}

u8 arr_elem_kind(const DL* L, u32 arr_type_idx, u8 fallback_wide) {
    if (arr_type_idx == DEX_NONE) return RK_UNKNOWN;
    char t[32];
    if (!dex_type_text(L->img->mem, L->df, arr_type_idx, t, sizeof(t)) || t[0] != '[') return RK_UNKNOWN;
    if (!fallback_wide) {
        if (t[1] == 'F') return RK_FLOAT;
        if (t[1] == 'I') return RK_INT;
    } else {
        if (t[1] == 'D') return RK_DOUBLE;
        if (t[1] == 'J') return RK_WIDE;
    }
    return RK_UNKNOWN;
}

void dalvik_infer_types(DL* L, Arena* ar, const u8* pkinds, const u32* ptypes, u8 ret_kind, const Vec<EhEdge>& eh) {
    const u32 nb = L->nblocks;
    const u32 nr = L->nregs;
    if (!nb || !nr || (u64)nb * nr > 2000000ull || !L->n_fn_insns) return;
    const u32 total = nb * nr;
    RegType* in_t = arena_push_array<RegType>(ar, total);
    RegType* out_t = arena_push_array<RegType>(ar, total);
    RegType* use_in = arena_push_array<RegType>(ar, total);
    RegType* cur = arena_push_array<RegType>(ar, nr + 1);
    RegType* dem = arena_push_array<RegType>(ar, nr + 1);
    u8* ik = arena_push_array<u8>(ar, L->n_fn_insns + 1);
    if (!in_t || !out_t || !use_in || !cur || !dem || !ik) return;
    for (u32 i = 0; i < total; ++i) {
        in_t[i] = RegType{ RK_UNKNOWN, DEX_NONE };
        out_t[i] = RegType{ RK_UNKNOWN, DEX_NONE };
        use_in[i] = RegType{ RK_UNKNOWN, DEX_NONE };
    }
    memset(ik, RK_UNKNOWN, L->n_fn_insns);

    // Seed entry block with parameter kinds + DEX type_idxs.
    const u32 entry = L->f->entry;
    if (entry < nb && L->nparams) {
        u32 r = L->nregs >= L->ins ? L->nregs - L->ins : 0;
        for (u32 p = 0; p < L->nparams && r < nr; ++p) {
            in_t[entry * nr + r] = RegType{ pkinds[p], pkinds[p] == RK_REF ? ptypes[p] : DEX_NONE };
            r += L->param_wide[p] ? 2 : 1;
        }
    }

    const u32 fn_first_insn = nb ? L->a->blocks[L->fn->first_block].first_insn : 0;
    auto ins_index = [&](u32 abs_idx) -> u32 {
        return abs_idx >= fn_first_insn && abs_idx - fn_first_insn < L->n_fn_insns ? abs_idx - fn_first_insn : NONE;
    };

    for (u32 iter = 0; iter < 16; ++iter) {
        bool changed = false;

        // ---- Forward pass ----
        for (u32 b = 0; b < nb; ++b) {
            memcpy(cur, in_t + b * nr, (size_t)nr * sizeof(RegType));
            const Block& blk = L->a->blocks[L->fn->first_block + b];
            RegType pend = { RK_UNKNOWN, DEX_NONE };
            for (u32 k = 0; k < blk.insn_count; ++k) {
                const u32 abs_i = blk.first_insn + k;
                const u32 ii = ins_index(abs_i);
                const Insn& ins = L->a->insns[abs_i];
                DexInsn in;
                if (!dex_insn_parse(L->img->mem + ins.rva, L->fn->end > ins.rva ? L->fn->end - ins.rva : 0, &in)) break;
                const u16 op = in.op;
                const u32 A = in.nregs > 0 ? in.regs[0] : 0, B = in.nregs > 1 ? in.regs[1] : 0;
                if (op != 0x0A && op != 0x0B && op != 0x0C && op != 0x00) pend = { RK_UNKNOWN, DEX_NONE };
                auto setr = [&](u32 r, RegType rt, bool wide = false) {
                    if (r < nr) cur[r] = rt;
                    if (wide && r + 1 < nr) cur[r + 1] = RegType{ RK_UNKNOWN, DEX_NONE };
                };
                u32 ai;
                u8 ak;
                if (arith_23x(op, &ai, &ak) || (op >= 0xB0 && op <= 0xCF && arith_23x((u16)(op - 0x20), &ai, &ak))) {
                    setr(A, RegType{ ak, DEX_NONE }, kind_wide(ak));
                } else if (op >= 0xD0 && op <= 0xE2) {
                    setr(A, RegType{ RK_INT, DEX_NONE });
                } else if ((op >= 0x52 && op <= 0x58) || (op >= 0x60 && op <= 0x66)) {
                    const u32 v = (op >= 0x60 ? op - 0x60 : op - 0x52) % 7;
                    u8 fk = v == 1 ? RK_WIDE : v == 2 ? RK_REF : RK_INT;
                    u32 fti = DEX_NONE;
                    DexFieldId fid;
                    if (dex_field_id(L->img->mem, L->df, in.index, &fid)) {
                        char t[8];
                        if (dex_type_text(L->img->mem, L->df, fid.type_idx, t, sizeof(t))) {
                            if (t[0] == 'F') fk = RK_FLOAT;
                            else if (t[0] == 'D') fk = RK_DOUBLE;
                            else if (t[0] == 'L' || t[0] == '[') { fk = RK_REF; fti = fid.type_idx; }
                        }
                    }
                    setr(A, RegType{ fk, fti }, kind_wide(fk));
                } else if ((op >= 0x6E && op <= 0x72) || (op >= 0x74 && op <= 0x78)) {
                    DexMethodId mid;
                    if (dex_method_id(L->img->mem, L->df, in.index, &mid)) {
                        u32 rti = DEX_NONE;
                        dex_proto_types(L->img->mem, L->df, mid.proto_idx, nullptr, 0, &rti);
                        char rt[8] = "";
                        if (rti != DEX_NONE) dex_type_text(L->img->mem, L->df, rti, rt, sizeof(rt));
                        const u8 rkk = desc_kind(rt[0]);
                        pend = RegType{ rkk, rkk == RK_REF ? rti : DEX_NONE };
                    }
                } else if (op == 0xFC || op == 0xFD) {
                    DexCallSite cs;
                    if (dex_call_site_parse(L->img->mem, L->df, in.index, &cs)) {
                        u32 rti = DEX_NONE;
                        dex_proto_types(L->img->mem, L->df, cs.proto_idx, nullptr, 0, &rti);
                        char rt[8] = "";
                        if (rti != DEX_NONE) dex_type_text(L->img->mem, L->df, rti, rt, sizeof(rt));
                        const u8 rkk = desc_kind(rt[0]);
                        pend = RegType{ rkk, rkk == RK_REF ? rti : DEX_NONE };
                    }
                } else {
                    switch (op) {
                        case 0x01: case 0x02: case 0x03: setr(A, B < nr ? cur[B] : RegType{ RK_UNKNOWN, DEX_NONE }); break;
                        case 0x04: case 0x05: case 0x06: setr(A, B < nr ? cur[B] : RegType{ RK_UNKNOWN, DEX_NONE }, true); break;
                        case 0x07: case 0x08: case 0x09:
                            setr(A, B < nr && cur[B].kind == RK_REF ? cur[B] : RegType{ RK_REF, DEX_NONE });
                            break;
                        case 0x0A: setr(A, pend.kind == RK_FLOAT ? pend : RegType{ RK_INT, DEX_NONE }); pend = { RK_UNKNOWN, DEX_NONE }; break;
                        case 0x0B: setr(A, pend.kind == RK_DOUBLE ? pend : RegType{ RK_WIDE, DEX_NONE }, true); pend = { RK_UNKNOWN, DEX_NONE }; break;
                        case 0x0C: setr(A, pend.kind == RK_REF ? pend : RegType{ RK_REF, DEX_NONE }); pend = { RK_UNKNOWN, DEX_NONE }; break;
                        case 0x0D: setr(A, RegType{ RK_REF, DEX_NONE }); break;
                        case 0x12: case 0x13: case 0x14: case 0x15: {
                            const u8 res = ii != NONE ? ik[ii] : RK_UNKNOWN;
                            if (res == RK_REF && in.lit == 0) setr(A, RegType{ RK_REF, DEX_NONE });
                            else if (res == RK_FLOAT || res == RK_INT) setr(A, RegType{ res, DEX_NONE });
                            else setr(A, RegType{ in.lit == 0 ? (u8)RK_ZERO32 : (u8)RK_CONST32, DEX_NONE });
                            break;
                        }
                        case 0x16: case 0x17: case 0x18: case 0x19: {
                            const u8 res = ii != NONE ? ik[ii] : RK_UNKNOWN;
                            if (res == RK_DOUBLE || res == RK_WIDE) setr(A, RegType{ res, DEX_NONE }, true);
                            else setr(A, RegType{ RK_CONST64, DEX_NONE }, true);
                            break;
                        }
                        case 0x1A: case 0x1B: case 0x1C: case 0xFE: case 0xFF: setr(A, RegType{ RK_REF, DEX_NONE }); break;
                        case 0x1F: case 0x22: case 0x23: setr(A, RegType{ RK_REF, in.index }); break;
                        case 0x24: case 0x25: pend = RegType{ RK_REF, in.index }; break;
                        case 0x20: case 0x21: case 0x2D: case 0x2E: case 0x2F: case 0x30: case 0x31:
                            setr(A, RegType{ RK_INT, DEX_NONE });
                            break;
                        case 0x44: {
                            u8 ek = B < nr ? arr_elem_kind(L, cur[B].type_idx, 0) : RK_UNKNOWN;
                            if (ek == RK_UNKNOWN && ii != NONE && (ik[ii] == RK_INT || ik[ii] == RK_FLOAT)) ek = ik[ii];
                            if (ek != RK_UNKNOWN && ii != NONE && ik[ii] == RK_UNKNOWN) { ik[ii] = ek; changed = true; }
                            setr(A, RegType{ ek != RK_UNKNOWN ? ek : (u8)RK_CONST32, DEX_NONE });
                            break;
                        }
                        case 0x45: {
                            u8 ek = B < nr ? arr_elem_kind(L, cur[B].type_idx, 1) : RK_UNKNOWN;
                            if (ek == RK_UNKNOWN && ii != NONE && (ik[ii] == RK_WIDE || ik[ii] == RK_DOUBLE)) ek = ik[ii];
                            if (ek != RK_UNKNOWN && ii != NONE && ik[ii] == RK_UNKNOWN) { ik[ii] = ek; changed = true; }
                            setr(A, RegType{ ek != RK_UNKNOWN ? ek : (u8)RK_CONST64, DEX_NONE }, true);
                            break;
                        }
                        case 0x46: setr(A, RegType{ RK_REF, DEX_NONE }); break;
                        case 0x47: case 0x48: case 0x49: case 0x4A: setr(A, RegType{ RK_INT, DEX_NONE }); break;
                        case 0x7B: case 0x7C: case 0x84: case 0x87: case 0x8A: case 0x8D: case 0x8E: case 0x8F:
                            setr(A, RegType{ RK_INT, DEX_NONE });
                            break;
                        case 0x7D: case 0x7E: case 0x81: case 0x88: case 0x8B:
                            setr(A, RegType{ RK_WIDE, DEX_NONE }, true);
                            break;
                        case 0x7F: case 0x82: case 0x85: case 0x8C:
                            setr(A, RegType{ RK_FLOAT, DEX_NONE });
                            break;
                        case 0x80: case 0x83: case 0x86: case 0x89:
                            setr(A, RegType{ RK_DOUBLE, DEX_NONE }, true);
                            break;
                        default: break;
                    }
                }
            }
            for (u32 r = 0; r < nr; ++r) {
                if (!reg_eq(out_t[b * nr + r], cur[r])) { out_t[b * nr + r] = cur[r]; changed = true; }
            }
            auto prop_to = [&](u32 s) {
                if (s >= nb) return;
                for (u32 r = 0; r < nr; ++r) {
                    const RegType j = reg_join(in_t[s * nr + r], cur[r]);
                    if (!reg_eq(in_t[s * nr + r], j)) { in_t[s * nr + r] = j; changed = true; }
                }
            };
            for (u32 e = blk.first_edge; e < (u32)blk.first_edge + blk.edge_count; ++e) {
                const Edge& ed = L->a->edges[e];
                if (ed.to >= L->fn->first_block && ed.to - L->fn->first_block < nb) prop_to(ed.to - L->fn->first_block);
            }
            for (u32 i = 0; i < eh.count; ++i)
                if (eh.data[i].from == b) prop_to(eh.data[i].to);
        }

        // ---- Backward pass (demanded types from typed uses -> const/4 0, const, aget) ----
        for (u32 b = nb; b-- > 0;) {
            const Block& blk = L->a->blocks[L->fn->first_block + b];
            for (u32 r = 0; r < nr; ++r) dem[r] = RegType{ RK_UNKNOWN, DEX_NONE };
            auto pull_from = [&](u32 s) {
                if (s >= nb) return;
                for (u32 r = 0; r < nr; ++r) dem[r] = reg_join(dem[r], use_in[s * nr + r]);
            };
            for (u32 e = blk.first_edge; e < (u32)blk.first_edge + blk.edge_count; ++e) {
                const Edge& ed = L->a->edges[e];
                if (ed.to >= L->fn->first_block && ed.to - L->fn->first_block < nb) pull_from(ed.to - L->fn->first_block);
            }
            for (u32 i = 0; i < eh.count; ++i)
                if (eh.data[i].from == b) pull_from(eh.data[i].to);

            auto demand = [&](u32 r, u8 k) {
                if (r < nr && k != RK_UNKNOWN) dem[r] = reg_join(dem[r], RegType{ k, DEX_NONE });
            };
            for (u32 k = blk.insn_count; k-- > 0;) {
                const u32 abs_i = blk.first_insn + k;
                const u32 ii = ins_index(abs_i);
                const Insn& ins = L->a->insns[abs_i];
                DexInsn in;
                if (!dex_insn_parse(L->img->mem + ins.rva, L->fn->end > ins.rva ? L->fn->end - ins.rva : 0, &in)) continue;
                const u16 op = in.op;
                const u32 A = in.nregs > 0 ? in.regs[0] : 0, B = in.nregs > 1 ? in.regs[1] : 0, C = in.nregs > 2 ? in.regs[2] : 0;

                // Record backward resolution on ambiguous defs, then kill A.
                if (op >= 0x12 && op <= 0x15 && A < nr && ii != NONE) {
                    const u8 dk = dem[A].kind;
                    if ((in.lit == 0 && (dk == RK_INT || dk == RK_FLOAT || dk == RK_REF)) ||
                        (in.lit != 0 && (dk == RK_INT || dk == RK_FLOAT))) {
                        const RegType j = reg_join(RegType{ ik[ii], DEX_NONE }, RegType{ dk, DEX_NONE });
                        if (j.kind != ik[ii]) { ik[ii] = j.kind; changed = true; }
                    }
                    dem[A] = RegType{ RK_UNKNOWN, DEX_NONE };
                    continue;
                }
                if (op >= 0x16 && op <= 0x19 && A < nr && ii != NONE) {
                    const u8 dk = dem[A].kind;
                    if (dk == RK_WIDE || dk == RK_DOUBLE) {
                        const RegType j = reg_join(RegType{ ik[ii], DEX_NONE }, RegType{ dk, DEX_NONE });
                        if (j.kind != ik[ii]) { ik[ii] = j.kind; changed = true; }
                    }
                    dem[A] = RegType{ RK_UNKNOWN, DEX_NONE };
                    if (A + 1 < nr) dem[A + 1] = RegType{ RK_UNKNOWN, DEX_NONE };
                    continue;
                }
                if (op == 0x44 && A < nr && ii != NONE) {
                    const u8 dk = dem[A].kind;
                    if (dk == RK_INT || dk == RK_FLOAT) {
                        const RegType j = reg_join(RegType{ ik[ii], DEX_NONE }, RegType{ dk, DEX_NONE });
                        if (j.kind != ik[ii]) { ik[ii] = j.kind; changed = true; }
                    }
                } else if (op == 0x45 && A < nr && ii != NONE) {
                    const u8 dk = dem[A].kind;
                    if (dk == RK_WIDE || dk == RK_DOUBLE) {
                        const RegType j = reg_join(RegType{ ik[ii], DEX_NONE }, RegType{ dk, DEX_NONE });
                        if (j.kind != ik[ii]) { ik[ii] = j.kind; changed = true; }
                    }
                }

                // Move propagation (backward through moves).
                if (op >= 0x01 && op <= 0x06) {
                    if (A < nr && B < nr) {
                        const RegType da = dem[A];
                        dem[A] = RegType{ RK_UNKNOWN, DEX_NONE };
                        if (op >= 0x04 && A + 1 < nr) dem[A + 1] = RegType{ RK_UNKNOWN, DEX_NONE };
                        dem[B] = reg_join(dem[B], da);
                    }
                    continue;
                }
                if (op >= 0x07 && op <= 0x09) {
                    if (A < nr) dem[A] = RegType{ RK_UNKNOWN, DEX_NONE };
                    demand(B, RK_REF);
                    continue;
                }

                // Kill defined register A for all other register-writing instructions.
                if (dalvik_writes_reg((u8)op) && A < nr) {
                    dem[A] = RegType{ RK_UNKNOWN, DEX_NONE };
                }

                // Demands from source operands.
                u32 ai;
                u8 ak;
                if (arith_23x(op, &ai, &ak)) {
                    const bool lshift = ak == RK_WIDE && ai >= 8;
                    demand(B, ak);
                    demand(C, lshift ? (u8)RK_INT : ak);
                } else if (op >= 0xB0 && op <= 0xCF && arith_23x((u16)(op - 0x20), &ai, &ak)) {
                    const bool lshift = ak == RK_WIDE && ai >= 8;
                    demand(A, ak);
                    demand(B, lshift ? (u8)RK_INT : ak);
                } else if (op >= 0xD0 && op <= 0xE2) {
                    demand(B, RK_INT);
                } else if (op >= 0x52 && op <= 0x5F) {
                    demand(B, RK_REF);
                    if (op >= 0x59) {                           // iput*
                        const u32 v = (op - 0x59) % 7;
                        u8 fk = v == 1 ? RK_WIDE : v == 2 ? RK_REF : RK_INT;
                        DexFieldId fid;
                        if (dex_field_id(L->img->mem, L->df, in.index, &fid)) {
                            char t[8];
                            if (dex_type_text(L->img->mem, L->df, fid.type_idx, t, sizeof(t))) {
                                if (t[0] == 'F') fk = RK_FLOAT;
                                else if (t[0] == 'D') fk = RK_DOUBLE;
                                else if (t[0] == 'L' || t[0] == '[') fk = RK_REF;
                            }
                        }
                        demand(A, fk);
                    }
                } else if (op >= 0x67 && op <= 0x6D) {          // sput*
                    const u32 v = (op - 0x67) % 7;
                    u8 fk = v == 1 ? RK_WIDE : v == 2 ? RK_REF : RK_INT;
                    DexFieldId fid;
                    if (dex_field_id(L->img->mem, L->df, in.index, &fid)) {
                        char t[8];
                        if (dex_type_text(L->img->mem, L->df, fid.type_idx, t, sizeof(t))) {
                            if (t[0] == 'F') fk = RK_FLOAT;
                            else if (t[0] == 'D') fk = RK_DOUBLE;
                            else if (t[0] == 'L' || t[0] == '[') fk = RK_REF;
                        }
                    }
                    demand(A, fk);
                } else if ((op >= 0x6E && op <= 0x72) || (op >= 0x74 && op <= 0x78) || op == 0xFC || op == 0xFD) {
                    u32 proto_idx = DEX_NONE;
                    bool inst = true;
                    if (op == 0xFC || op == 0xFD) {
                        DexCallSite cs;
                        if (dex_call_site_parse(L->img->mem, L->df, in.index, &cs)) proto_idx = cs.proto_idx;
                        inst = false;
                    } else {
                        const u16 base = op >= 0x74 ? (u16)(op - 6) : op;
                        inst = base != 0x71;
                        DexMethodId mid;
                        if (dex_method_id(L->img->mem, L->df, in.index, &mid)) proto_idx = mid.proto_idx;
                    }
                    if (proto_idx != DEX_NONE) {
                        char proto[512];
                        dex_proto_text(L->img->mem, L->df, proto_idx, proto, sizeof(proto));
                        u8 ppk[64], prk;
                        const u32 pnp = parse_proto(proto, ppk, 60, &prk);
                        u32 regs[260], nrr = 0;
                        if (in.range) for (u32 j = 0; j < in.range_count && nrr < 255; ++j) regs[nrr++] = in.range_first + j;
                        else for (u32 j = 0; j < in.nregs; ++j) regs[nrr++] = in.regs[j];
                        u32 ri = 0;
                        if (inst && ri < nrr) demand(regs[ri++], RK_REF);
                        for (u32 j = 0; j < pnp && ri < nrr; ++j) {
                            demand(regs[ri], ppk[j]);
                            ri += kind_wide(ppk[j]) ? 2 : 1;
                        }
                    }
                } else {
                    switch (op) {
                        case 0x0F: demand(A, ret_kind == RK_FLOAT ? (u8)RK_FLOAT : (u8)RK_INT); break;
                        case 0x10: demand(A, ret_kind == RK_DOUBLE ? (u8)RK_DOUBLE : (u8)RK_WIDE); break;
                        case 0x11: demand(A, RK_REF); break;
                        case 0x1D: case 0x1E: case 0x1F: case 0x26: case 0x27: demand(A, RK_REF); break;
                        case 0x20: case 0x21: demand(B, RK_REF); break;
                        case 0x23: demand(B, RK_INT); break;
                        case 0x2B: case 0x2C: demand(A, RK_INT); break;
                        case 0x2D: case 0x2E: demand(B, RK_FLOAT); demand(C, RK_FLOAT); break;
                        case 0x2F: case 0x30: demand(B, RK_DOUBLE); demand(C, RK_DOUBLE); break;
                        case 0x31: demand(B, RK_WIDE); demand(C, RK_WIDE); break;
                        case 0x32: case 0x33: {
                            // Cross-inform if-eq / if-ne from the other operand's forward type (ref vs int).
                            const u8 ka = A < nr ? out_t[b * nr + A].kind : RK_UNKNOWN;
                            const u8 kb = B < nr ? out_t[b * nr + B].kind : RK_UNKNOWN;
                            if (ka == RK_REF) demand(B, RK_REF);
                            else if (ka == RK_INT) demand(B, RK_INT);
                            if (kb == RK_REF) demand(A, RK_REF);
                            else if (kb == RK_INT) demand(A, RK_INT);
                            break;
                        }
                        case 0x34: case 0x35: case 0x36: case 0x37: demand(A, RK_INT); demand(B, RK_INT); break;
                        case 0x3A: case 0x3B: case 0x3C: case 0x3D: demand(A, RK_INT); break;
                        case 0x44: case 0x45: case 0x46: case 0x47: case 0x48: case 0x49: case 0x4A:
                            demand(B, RK_REF);
                            demand(C, RK_INT);
                            break;
                        case 0x4B: case 0x4C: case 0x4D: case 0x4E: case 0x4F: case 0x50: case 0x51: {
                            demand(B, RK_REF);
                            demand(C, RK_INT);
                            if (op == 0x4D) demand(A, RK_REF);
                            else if (op >= 0x4E) demand(A, RK_INT);
                            else if (B < nr) {
                                u32 bti = out_t[b * nr + B].type_idx;
                                if (bti == DEX_NONE) bti = in_t[b * nr + B].type_idx;
                                const u8 ek = arr_elem_kind(L, bti, op == 0x4C ? 1 : 0);
                                if (ek != RK_UNKNOWN) demand(A, ek);
                            }
                            break;
                        }
                        case 0x7B: case 0x7C: case 0x81: case 0x82: case 0x83: case 0x8D: case 0x8E: case 0x8F:
                            demand(B, RK_INT);
                            break;
                        case 0x7D: case 0x7E: case 0x84: case 0x85: case 0x86:
                            demand(B, RK_WIDE);
                            break;
                        case 0x7F: case 0x87: case 0x88: case 0x89:
                            demand(B, RK_FLOAT);
                            break;
                        case 0x80: case 0x8A: case 0x8B: case 0x8C:
                            demand(B, RK_DOUBLE);
                            break;
                        default: break;
                    }
                }
            }
            for (u32 r = 0; r < nr; ++r) {
                if (!reg_eq(use_in[b * nr + r], dem[r])) { use_in[b * nr + r] = dem[r]; changed = true; }
            }
        }
        if (!changed) break;
    }

    L->blk_in = in_t;
    L->insn_kind = ik;
}

// Extracts short generic parameter types (with `<...>`) and return type from a method's Dalvik Signature annotation.
bool parse_generic_sig_types(const char* sig, char ptypes[][96], u32 pcap, char* rtype, u32 rcap) {
    if (!sig || !sig[0]) return false;
    const char* p = sig;
    if (*p == '<') {                                // skip formal type parameters <T:Ljava/lang/Object;>
        int d = 0;
        do {
            if (*p == '<') ++d;
            else if (*p == '>') --d;
            ++p;
        } while (*p && d > 0);
    }
    if (*p != '(') return false;
    ++p;
    auto parse_one = [&](char* out, u32 cap) -> bool {
        if (cap) out[0] = 0;
        const char* start = p;
        u32 dims = 0;
        while (*p == '[') { ++dims; ++p; }
        if (*p == 'T') {                            // type variable TName;
            ++p;
            const char* s = p;
            while (*p && *p != ';') ++p;
            if (*p != ';') return false;
            u32 n = (u32)snprintf(out, cap, "%.*s", (int)(p - s), s);
            ++p;
            for (u32 i = 0; i < dims && n + 3 < cap; ++i) { out[n++] = '['; out[n++] = ']'; out[n] = 0; }
            return true;
        }
        if (*p == 'L') {
            int depth = 0;
            bool has_gen = false;
            while (*p && (*p != ';' || depth > 0)) {
                if (*p == '<') { ++depth; has_gen = true; }
                else if (*p == '>') --depth;
                ++p;
            }
            if (*p != ';') return false;
            ++p;
            if (!has_gen) return true;              // no generics: leave out empty so plain descriptor type stays
            char full[256];
            if (jd_signature(start, (u32)(p - start), JD_SIG_FIELD, nullptr, full, sizeof(full))) {
                // Shorten fully-qualified package prefixes (java.util.List<java.lang.String> -> List<String>).
                u32 o = 0;
                for (u32 i = 0; full[i] && o + 1 < cap;) {
                    if ((full[i] >= 'A' && full[i] <= 'Z') || (full[i] >= 'a' && full[i] <= 'z') || full[i] == '_') {
                        u32 j = i;
                        u32 last_dot = i;
                        while (full[j] && (full[j] == '.' || full[j] == '_' || full[j] == '$' ||
                               (full[j] >= 'A' && full[j] <= 'Z') || (full[j] >= 'a' && full[j] <= 'z') ||
                               (full[j] >= '0' && full[j] <= '9'))) {
                            if (full[j] == '.') last_dot = j + 1;
                            ++j;
                        }
                        const u32 seg = j - last_dot;
                        const u32 take = seg < cap - 1 - o ? seg : cap - 1 - o;
                        memcpy(out + o, full + last_dot, take);
                        o += take;
                        i = j;
                    } else {
                        out[o++] = full[i++];
                    }
                }
                out[o] = 0;
            }
            return true;
        }
        if (*p) { ++p; return true; }
        return false;
    };
    u32 idx = 0;
    while (*p && *p != ')') {
        char tb[96] = "";
        if (!parse_one(tb, sizeof(tb))) return false;
        if (idx < pcap && tb[0]) snprintf(ptypes[idx], 96, "%s", tb);
        ++idx;
    }
    if (*p != ')') return false;
    ++p;
    if (rtype && rcap && *p && *p != 'V') parse_one(rtype, rcap);
    return true;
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
    bool exact_method = L.vmm != VM_NONE;
    if (L.vmm == VM_NONE) L.vmm = vm_method_at(L.mod, L.fn->start);
    DexMethodInfo synth_mi = {};
    const DexMethodInfo* mi_ptr = nullptr;
    if (L.vmm != VM_NONE && L.vmm < L.dm->method_count && L.vmm < L.mod->method_count) {
        mi_ptr = &L.dm->methods[L.vmm];
        L.df = dex_file_at(L.dm, L.mod, L.vmm, L.fn->start);
        exact_method = L.mod->methods[L.vmm].code == L.fn->start;
    } else {
        // User-created bytecode function outside any known method record.
        L.vmm = VM_NONE;
        L.df = dex_file_at(L.dm, L.mod, VM_NONE, L.fn->start);
        u32 max_r = 15;
        for (u32 b = 0; b < L.fn->block_count; ++b) {
            const Block& blk = a->blocks[L.fn->first_block + b];
            for (u32 k = 0; k < blk.insn_count; ++k) {
                const Insn& ins = a->insns[blk.first_insn + k];
                DexInsn in;
                if (!dex_insn_parse(L.img->mem + ins.rva, L.fn->end > ins.rva ? L.fn->end - ins.rva : 0, &in)) continue;
                for (u32 j = 0; j < in.nregs; ++j) if (in.regs[j] > max_r && in.regs[j] < MAX_REGS - 2) max_r = in.regs[j];
                if (in.range && in.range_first + in.range_count > max_r && in.range_first + in.range_count < MAX_REGS - 2)
                    max_r = in.range_first + in.range_count;
            }
        }
        synth_mi.registers = (u16)(max_r + 2);
        synth_mi.ins = 0;
        synth_mi.class_def = DEX_NONE;
        mi_ptr = &synth_mi;
    }
    if (!L.df || !L.df->method_map) { pir_warn(f, "no dex file"); return false; }
    const DexMethodInfo& mi = *mi_ptr;
    L.nregs = mi.registers;
    L.ins = exact_method ? mi.ins : 0;
    if (L.nregs > MAX_REGS || L.ins > L.nregs) { pir_warn(f, "bad register counts"); return false; }
    L.is_static = !exact_method || (L.mod->methods[L.vmm].flags & 0x8) != 0;
    // parameters from the proto
    u8 pk[256], rk = RK_UNKNOWN;
    u32 ptypes_raw[256];
    for (u32 i = 0; i < 256; ++i) ptypes_raw[i] = DEX_NONE;
    u32 this_type_idx = DEX_NONE;
    u32 np = 0;
    if (exact_method) {
        const VmMethod& vmeth = L.mod->methods[L.vmm];
        np = parse_proto(vm_str(L.mod, vmeth.sig), pk, 250, &rk);
        DexMethodId mid;
        if (dex_method_id(L.img->mem, L.df, mi.method_idx, &mid)) {
            this_type_idx = mid.class_idx;
            dex_proto_types(L.img->mem, L.df, mid.proto_idx, ptypes_raw, 250, nullptr);
        }
    }
    L.nparams = exact_method ? np + (L.is_static ? 0 : 1) : 0;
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
    u32 ptypes[256];
    for (u32 i = 0; i < L.nparams; ++i) {
        const u8 k = !L.is_static && i == 0 ? (u8)RK_REF : pk[i - (L.is_static ? 0 : 1)];
        pkinds[i] = k;
        ptypes[i] = !L.is_static && i == 0 ? this_type_idx : ptypes_raw[i - (L.is_static ? 0 : 1)];
        L.param_wide[i] = kind_wide(k);
        L.param_loc[i] = pir_loc(f, LS_VAR, 0, kind_size(k), (i32)i);
    }
    f->ret_kind = rk == RK_UNKNOWN ? RET_VOID : kind_float(rk) ? RET_FLOAT : RET_INT;
    f->ret_size = rk == RK_UNKNOWN ? 0 : kind_size(rk);

    // names / types from debug info, Kotlin @Metadata, dalvik.annotation.Signature, and proto
    const u32 nvars = L.nparams + L.nregs * 2;
    PirVmInfo* vm = arena_push_array<PirVmInfo>(ar, 1);
    const char** names = arena_push_array<const char*>(ar, nvars + 1);
    const char** types = arena_push_array<const char*>(ar, nvars + 1);
    if (!vm || !names || !types) return false;
    memset(vm, 0, sizeof(*vm));
    memset(names, 0, sizeof(const char*) * (nvars + 1));
    memset(types, 0, sizeof(const char*) * (nvars + 1));
    Vec<PirVmScope> scopes = {};
    if (exact_method) {
        const VmMethod& vmeth = L.mod->methods[L.vmm];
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
                if (lo.start == 0 && lo.reg >= first_in) {
                    u32 r = first_in;
                    for (u32 p = 0; p < L.nparams; ++p) {
                        if (r == lo.reg && !names[p]) { names[p] = nm; types[p] = ty; }
                        r += L.param_wide[p] ? 2 : 1;
                    }
                }
                const bool wide = ty && lo.type_idx != DEX_NONE && (tb[0] == 'J' || tb[0] == 'D') && !tb[1];
                if (lo.end > lo.start)
                    vec_push(&scopes, PirVmScope{ L.nparams + lo.reg * 2 + (wide ? 1u : 0u), L.fn->start + lo.start * 2, L.fn->start + lo.end * 2, nm, ty });
            }
        }
        // Kotlin @Metadata parameter names & nullability/generics
        KotlinMeta km = {};
        if (mi.class_def != DEX_NONE && dex_kotlin_meta(L.img->mem, L.df, mi.class_def, ar, &km)) {
            const char* mname = vm_str(L.mod, vmeth.name);
            const char* msig = vm_str(L.mod, vmeth.sig);
            const u32 base = L.is_static ? 0u : 1u;
            if (const KotlinFunc* kf = kotlin_meta_find_func(&km, mname, msig)) {
                for (u32 i = 0; i < kf->param_count && base + i < L.nparams; ++i) {
                    if (!names[base + i] && kf->params[i].name && kf->params[i].name[0]) names[base + i] = kf->params[i].name;
                    if (kf->params[i].type && kf->params[i].type[0]) types[base + i] = kf->params[i].type;
                }
            } else {
                bool is_setter = false;
                if (const KotlinProp* kp = kotlin_meta_find_accessor(&km, mname, msig, &is_setter)) {
                    if (is_setter && base < L.nparams) {
                        if (!names[base]) names[base] = kp->setter_param && kp->setter_param[0] ? kp->setter_param : "value";
                        if (kp->type && kp->type[0]) types[base] = kp->type;
                    }
                }
            }
        }
        // dalvik.annotation.Signature generic parameter types (for non-Kotlin Java generic methods)
        char gsig[1024];
        if (mi.class_def != DEX_NONE && dex_member_signature(L.img->mem, L.df, mi.class_def, 2, mi.method_idx, gsig, sizeof(gsig))) {
            char gpt[32][96];
            memset(gpt, 0, sizeof(gpt));
            if (parse_generic_sig_types(gsig, gpt, 32, nullptr, 0)) {
                const u32 base = L.is_static ? 0u : 1u;
                for (u32 i = 0; i < 32 && base + i < L.nparams; ++i)
                    if (gpt[i][0] && (!types[base + i] || !strchr(types[base + i], '<')))
                        types[base + i] = arena_strdup(ar, gpt[i], (u32)strlen(gpt[i]));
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
    L.n_fn_insns = L.fn->insn_count;
    for (u32 b = 0; b < nb; ++b) {
        PirBlock* pb = vec_push(&f->blocks);
        pb->start = a->blocks[L.fn->first_block + b].start;
    }
    f->entry = L.fn->entry_block - L.fn->first_block < nb ? L.fn->entry_block - L.fn->first_block : 0;
    Vec<EhEdge> eh = {};
    if (L.vmm != VM_NONE && L.vmm < L.mod->method_count) {
        const VmMethod& vmeth = L.mod->methods[L.vmm];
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
    }

    // Bounded iterative forward+backward register type inference before emitting PIR.
    dalvik_infer_types(&L, ar, pkinds, ptypes, rk, eh);

    const u32 entry = f->entry;
    auto prologue = [&] {                               // parameters into their registers
        u32 r = L.nregs - L.ins;
        for (u32 p = 0; p < L.nparams && r < L.nregs; ++p) {
            const bool w = L.param_wide[p] != 0;
            const u32 loc = reg_loc(&L, r, w);
            if (loc != NONE) vb_copy_to(&L.b, f->locs.data[loc].val, f->locs.data[L.param_loc[p]].val);
            r += w ? 2 : 1;
        }
    };
    const u32 pro = L.nparams ? vl_prologue_begin(&L.b, a, func, entry) : NONE;
    if (pro != NONE) {
        prologue();
        vl_prologue_end(&L.b, pro, entry);
    }

    const u32 fn_first_insn = a->blocks[L.fn->first_block].first_insn;
    for (u32 b = 0; b < nb && L.ok; ++b) {
        if (L.blk_in) {
            for (u32 r = 0; r < L.nregs; ++r) L.kinds[r] = concrete_kind(L.blk_in[b * L.nregs + r].kind);
        } else {
            memset(L.kinds, RK_UNKNOWN, L.nregs);
            if (b == entry && L.nparams) {
                u32 r = L.nregs - L.ins;
                for (u32 p = 0; p < L.nparams && r < L.nregs; ++p) {
                    L.kinds[r] = pkinds[p];
                    r += L.param_wide[p] ? 2 : 1;
                }
            }
        }
        for (u32 r = 0; r < L.nregs; ++r) L.alloc_reg_val[r] = NONE;
        L.pending = NONE;
        const Block& blk = a->blocks[L.fn->first_block + b];
        vb_begin_block(&L.b, b);
        L.b.at = blk.start;
        if (b == entry && pro == NONE && L.nparams) prologue();
        u32 extra[4];
        u32 n_extra = 0;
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
            const u32 abs_i = blk.first_insn + k;
            L.cur_insn_idx = abs_i >= fn_first_insn ? abs_i - fn_first_insn : NONE;
            const Insn& ins = a->insns[abs_i];
            const u8 op = ins.rva < L.img->mem_size ? L.img->mem[ins.rva] : 0;
            if (nh && wrote && dalvik_may_throw(op) && L.pending == NONE) split(ins.rva);
            if (!L.ok) break;
            lift_insn(&L, ins.rva, L.fn->end > ins.rva ? L.fn->end - ins.rva : 0, cur, extra, &n_extra);
            // Split a PB_PIECE boundary immediately after monitor-enter (0x1D) for mid-block synchronized regions.
            if (op == 0x1D && k + 1 < blk.insn_count && L.ok) split(a->insns[blk.first_insn + k + 1].rva);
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
    }
    vec_free(&eh);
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
    // Apply Kotlin @Metadata / dalvik.annotation.Signature generic types when present.
    if (m != VM_NONE && m < dm->method_count) {
        const DexMethodInfo& dmi = dm->methods[m];
        const DexFile* df = dex_file_at(dm, mod, m, target);
        if (df && dmi.class_def != DEX_NONE) {
            Arena tmp;
            if (arena_init(&tmp, 16 * MiB)) {
                KotlinMeta km = {};
                const u32 base = is_static ? 0u : 1u;
                bool kt_hit = false;
                if (dex_kotlin_meta(img->mem, df, dmi.class_def, &tmp, &km)) {
                    const char* mname = vm_str(mod, mod->methods[m].name);
                    if (const KotlinFunc* kf = kotlin_meta_find_func(&km, mname, sig)) {
                        kt_hit = true;
                        for (u32 k = 0; k < kf->param_count && base + k < out->nargs; ++k)
                            if (kf->params[k].type && kf->params[k].type[0])
                                snprintf(out->arg_type[base + k], sizeof(out->arg_type[base + k]), "%s", kf->params[k].type);
                        if (kf->ret_type && kf->ret_type[0] && rk != RK_UNKNOWN)
                            snprintf(out->ret_type, sizeof(out->ret_type), "%s", kf->ret_type);
                    } else {
                        bool is_setter = false;
                        if (const KotlinProp* kp = kotlin_meta_find_accessor(&km, mname, sig, &is_setter)) {
                            kt_hit = true;
                            if (!is_setter && kp->type && kp->type[0] && rk != RK_UNKNOWN)
                                snprintf(out->ret_type, sizeof(out->ret_type), "%s", kp->type);
                            else if (is_setter && kp->type && kp->type[0] && base < out->nargs)
                                snprintf(out->arg_type[base], sizeof(out->arg_type[base]), "%s", kp->type);
                        }
                    }
                }
                arena_free(&tmp);
                if (!kt_hit) {
                    char gsig[1024];
                    if (dex_member_signature(img->mem, df, dmi.class_def, 2, dmi.method_idx, gsig, sizeof(gsig))) {
                        char gpt[16][96], grt[96] = "";
                        memset(gpt, 0, sizeof(gpt));
                        if (parse_generic_sig_types(gsig, gpt, 16, grt, sizeof(grt))) {
                            for (u32 k = 0; k < 16 && base + k < out->nargs; ++k)
                                if (gpt[k][0]) snprintf(out->arg_type[base + k], sizeof(out->arg_type[base + k]), "%s", gpt[k]);
                            if (grt[0] && rk != RK_UNKNOWN) snprintf(out->ret_type, sizeof(out->ret_type), "%s", grt);
                        }
                    }
                }
            }
        }
    }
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
    if (what == VIN_PARAMS && in.idx_kind != DI_METHOD) return 0;
    if (what == VIN_LABELS && in.idx_kind != DI_CALL_SITE) return 0;
    switch (in.idx_kind) {
        case DI_CALL_SITE: {
            DexCallSite cs;
            if (!dex_call_site_parse(mem, df, in.index, &cs)) return 0;
            if (what == VIN_MEMBER) return cs.name_idx != DEX_NONE ? dex_string_text(mem, df, cs.name_idx, buf, cap) : 0;
            if (what == VIN_VTYPE) {
                char proto[512];
                dex_proto_text(mem, df, cs.proto_idx, proto, sizeof(proto));
                const char* r = strchr(proto, ')');
                if (!r || !r[1] || r[1] == 'V') return 0;
                desc_text(r + 1, buf, cap);
                return (u32)strlen(buf);
            }
            if (what == VIN_LABELS) {
                u32 n = 0;
                for (u32 i = 0; i < cs.arg_count && n + 2 < cap; ++i) {
                    char one[160] = "?";
                    if (cs.args[i].type == 0x18 && dex_type_text(mem, df, cs.args[i].value, t, sizeof(t))) desc_text(t, one, sizeof(one));
                    else if (cs.args[i].type == 0x17) {
                        Rva srva = RVA_NONE;
                        dex_string(mem, df, cs.args[i].value, nullptr, nullptr, &srva, nullptr);
                        snprintf(one, sizeof(one), "@%u", srva != RVA_NONE ? (u32)srva : 0u);
                    } else if (cs.args[i].type == 0x04) {
                        snprintf(one, sizeof(one), "#%d", (i32)cs.args[i].value);
                    }
                    n += (u32)snprintf(buf + n, cap - n, "%s%s", n ? ";" : "", one);
                    if (n >= cap) { buf[cap - 1] = 0; return 0; }
                }
                return n;
            }
            return 0;
        }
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
            if (what == VIN_VTYPE && in.op == 0x20) return (u32)snprintf(buf, cap, "boolean");   // instance-of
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
