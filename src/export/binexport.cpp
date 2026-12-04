// BinExport2 writer: hand-written protobuf wire format following google/binexport binexport2.proto (proto2).
// Field numbers are listed next to each write. Repeated scalars are unpacked, like the .proto declares them.
#include "export/export.h"
#include "arch/arm32.h"
#include "arch/arm64.h"
#include "arch/zyd.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

// ---- protobuf wire format ----

namespace {
struct Pb {
    Vec<u8> b;
    bool failed;
};
}  // namespace

static void pb_raw(Pb* p, const void* d, u32 n) {
    if (!n || p->failed) return;
    if (n > 0xFFFFFFFFu - p->b.count || !vec_reserve(&p->b, p->b.count + n)) { p->failed = true; return; }
    memcpy(p->b.data + p->b.count, d, n);
    p->b.count += n;
}

static void pb_varint(Pb* p, u64 v) {
    u8 buf[10];
    u32 n = 0;
    do {
        buf[n] = (u8)(v & 0x7F);
        v >>= 7;
        if (v) buf[n] |= 0x80;
        ++n;
    } while (v);
    pb_raw(p, buf, n);
}

static void pb_key(Pb* p, u32 field, u32 wire) { pb_varint(p, (u64)field << 3 | wire); }
static void pb_u64(Pb* p, u32 field, u64 v) { pb_key(p, field, 0); pb_varint(p, v); }
static void pb_i32(Pb* p, u32 field, i32 v) { pb_key(p, field, 0); pb_varint(p, (u64)(i64)v); }   // negatives: 10 bytes
static void pb_bool(Pb* p, u32 field, bool v) { pb_key(p, field, 0); pb_varint(p, v ? 1 : 0); }
static void pb_bytes(Pb* p, u32 field, const void* d, u32 n) {
    pb_key(p, field, 2);
    pb_varint(p, n);
    pb_raw(p, d, n);
}
static void pb_str(Pb* p, u32 field, const char* s) { pb_bytes(p, field, s, (u32)strlen(s)); }
// Appends `child` as a length-delimited field and empties it for reuse.
static void pb_msg(Pb* p, u32 field, Pb* child) {
    p->failed |= child->failed;
    pb_bytes(p, field, child->b.data, child->b.count);
    child->b.count = 0;
}

// ---- de-duplicated tables ----

namespace { enum ExprType : u8 { EX_SYMBOL = 1, EX_IMM_INT = 2, EX_IMM_FLOAT = 3, EX_OPERATOR = 4, EX_REGISTER = 5, EX_SIZE = 6, EX_DEREF = 7 }; }

namespace {
struct Expr {
    const char* sym;    // static strings (Zydis register names, operator / size tables): compared by pointer
    u64 imm;
    i32 parent;
    u8 type;
};
}  // namespace

namespace {
struct OperandRec {
    u32 off, count;     // into BxState.opnd_exprs
};
}  // namespace

namespace {
struct BxState {
    Vec<Expr> exprs;
    Vec<u32> expr_hash;         // open addressing: expr index + 1, 0 = empty
    Vec<OperandRec> opnds;
    Vec<u32> opnd_exprs;
    Vec<u32> opnd_hash;
    bool failed;
};
}  // namespace

static u64 mix(u64 h) {
    h ^= h >> 33; h *= 0xff51afd7ed558ccdull; h ^= h >> 33; h *= 0xc4ceb9fe1a85ec53ull; h ^= h >> 33;
    return h;
}

static u64 expr_hash(const Expr& e) { return mix((u64)(uintptr_t)e.sym * 31 + e.imm * 0x9E3779B97F4A7C15ull + (u64)(u32)e.parent * 7 + e.type); }
static bool expr_eq(const Expr& a, const Expr& b) { return a.sym == b.sym && a.imm == b.imm && a.parent == b.parent && a.type == b.type; }

static u64 opnd_hash(const u32* ids, u32 n) {
    u64 h = n;
    for (u32 i = 0; i < n; ++i) h = mix(h * 31 + ids[i]);
    return h;
}

// Grows a hash table (indices + 1) to `cap` slots and re-inserts every entry with `hash_of(index)`.
template <class HashOf> static bool rehash(Vec<u32>* table, u32 count, HashOf hash_of) {
    if (count >= 0x40000000u || table->count >= 0x80000000u) return false;
    u32 cap = table->count ? table->count * 2 : 1024;
    while (cap < count * 2) cap *= 2;
    vec_free(table);
    if (!vec_reserve(table, cap)) return false;
    table->count = cap;
    memset(table->data, 0, (size_t)cap * 4);
    for (u32 i = 0; i < count; ++i) {
        u32 s = (u32)hash_of(i) & (cap - 1);
        while (table->data[s]) s = (s + 1) & (cap - 1);
        table->data[s] = i + 1;
    }
    return true;
}

static i32 add_expr(BxState* st, u8 type, const char* sym, u64 imm, i32 parent) {
    const Expr e = { sym, imm, parent, type };
    if (st->exprs.count * 2 + 2 > st->expr_hash.count &&
        !rehash(&st->expr_hash, st->exprs.count, [&](u32 i) { return expr_hash(st->exprs.data[i]); })) {
        st->failed = true;
        return 0;
    }
    const u32 mask = st->expr_hash.count - 1;
    u32 s = (u32)expr_hash(e) & mask;
    while (u32 v = st->expr_hash.data[s]) {
        if (expr_eq(st->exprs.data[v - 1], e)) return (i32)(v - 1);
        s = (s + 1) & mask;
    }
    if (!vec_push(&st->exprs, e)) { st->failed = true; return 0; }
    st->expr_hash.data[s] = st->exprs.count;
    return (i32)(st->exprs.count - 1);
}

static i32 add_operand(BxState* st, const u32* ids, u32 n) {
    auto hash_of = [&](u32 i) { const OperandRec& o = st->opnds.data[i]; return opnd_hash(st->opnd_exprs.data + o.off, o.count); };
    if (st->opnds.count * 2 + 2 > st->opnd_hash.count && !rehash(&st->opnd_hash, st->opnds.count, hash_of)) {
        st->failed = true;
        return 0;
    }
    const u32 mask = st->opnd_hash.count - 1;
    u32 s = (u32)opnd_hash(ids, n) & mask;
    while (u32 v = st->opnd_hash.data[s]) {
        const OperandRec& o = st->opnds.data[v - 1];
        if (o.count == n && !memcmp(st->opnd_exprs.data + o.off, ids, (size_t)n * 4)) return (i32)(v - 1);
        s = (s + 1) & mask;
    }
    if (!vec_reserve(&st->opnd_exprs, st->opnd_exprs.count + n)) { st->failed = true; return 0; }
    const u32 off = st->opnd_exprs.count;
    memcpy(st->opnd_exprs.data + off, ids, (size_t)n * 4);
    st->opnd_exprs.count += n;
    if (!vec_push(&st->opnds, OperandRec{ off, n })) { st->failed = true; return 0; }
    st->opnd_hash.data[s] = st->opnds.count;
    return (i32)(st->opnds.count - 1);
}

static const char* size_prefix(u32 bytes) {
    static const char* const names[] = { "b0", "b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8", "b9", "b10" };
    switch (bytes) {
        case 16: return "b16";
        case 32: return "b32";
        case 64: return "b64";
        default: return bytes <= 10 ? names[bytes] : "b0";
    }
}

static const char* const OP_PLUS = "+";
static const char* const OP_MUL = "*";
static const char* const OP_DEREF = "[";
static const char* const OP_SEG = ":";

// Expression tree of one operand in render order: size prefix → (register | immediate | [ + base index*scale disp ]).
static i32 operand_exprs(BxState* st, const ZydisDecodedInstruction& in, const ZydisDecodedOperand& op, u64 va) {
    u32 ids[16];
    u32 n = 0;
    const i32 root = add_expr(st, EX_SIZE, size_prefix(op.size / 8), 0, -1);
    ids[n++] = (u32)root;
    switch (op.type) {
        case ZYDIS_OPERAND_TYPE_REGISTER:
            ids[n++] = (u32)add_expr(st, EX_REGISTER, ZydisRegisterGetString(op.reg.value), 0, root);
            break;
        case ZYDIS_OPERAND_TYPE_IMMEDIATE: {
            u64 v = op.imm.value.u;
            ZyanU64 abs;
            if (op.imm.is_relative && ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&in, &op, va, &abs))) v = abs;
            ids[n++] = (u32)add_expr(st, EX_IMM_INT, nullptr, v, root);
            break;
        }
        case ZYDIS_OPERAND_TYPE_POINTER: {
            const i32 seg = add_expr(st, EX_OPERATOR, OP_SEG, 0, root);
            ids[n++] = (u32)seg;
            ids[n++] = (u32)add_expr(st, EX_IMM_INT, nullptr, op.ptr.segment, seg);
            ids[n++] = (u32)add_expr(st, EX_IMM_INT, nullptr, op.ptr.offset, seg);
            break;
        }
        case ZYDIS_OPERAND_TYPE_MEMORY: {
            i32 parent = root;
            const bool explicit_seg = op.mem.segment == ZYDIS_REGISTER_FS || op.mem.segment == ZYDIS_REGISTER_GS;
            if (explicit_seg) {
                parent = add_expr(st, EX_OPERATOR, OP_SEG, 0, root);
                ids[n++] = (u32)parent;
                ids[n++] = (u32)add_expr(st, EX_REGISTER, ZydisRegisterGetString(op.mem.segment), 0, parent);
            }
            const i32 deref = add_expr(st, EX_DEREF, OP_DEREF, 0, parent);
            ids[n++] = (u32)deref;
            const bool riprel = op.mem.base == ZYDIS_REGISTER_RIP || op.mem.base == ZYDIS_REGISTER_EIP;
            const ZydisRegister base = riprel ? ZYDIS_REGISTER_NONE : op.mem.base;
            u64 disp = (u64)op.mem.disp.value;
            ZyanU64 abs;
            if (riprel && ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&in, &op, va, &abs))) disp = abs;
            const bool has_disp = op.mem.disp.has_displacement || riprel || (!base && !op.mem.index);
            const u32 parts = (base ? 1 : 0) + (op.mem.index ? 1 : 0) + (has_disp ? 1 : 0);
            i32 p = deref;
            if (parts > 1) {
                p = add_expr(st, EX_OPERATOR, OP_PLUS, 0, deref);
                ids[n++] = (u32)p;
            }
            if (base) ids[n++] = (u32)add_expr(st, EX_REGISTER, ZydisRegisterGetString(base), 0, p);
            if (op.mem.index) {
                if (op.mem.scale > 1) {
                    const i32 mul = add_expr(st, EX_OPERATOR, OP_MUL, 0, p);
                    ids[n++] = (u32)mul;
                    ids[n++] = (u32)add_expr(st, EX_REGISTER, ZydisRegisterGetString(op.mem.index), 0, mul);
                    ids[n++] = (u32)add_expr(st, EX_IMM_INT, nullptr, op.mem.scale, mul);
                } else {
                    ids[n++] = (u32)add_expr(st, EX_REGISTER, ZydisRegisterGetString(op.mem.index), 0, p);
                }
            }
            if (has_disp) ids[n++] = (u32)add_expr(st, EX_IMM_INT, nullptr, disp, p);
            break;
        }
        default: break;
    }
    return add_operand(st, ids, n);
}

static const char* a64_reg_str(u8 reg_class, u8 reg) {
    static const char* const xregs[32] = {
        "x0","x1","x2","x3","x4","x5","x6","x7","x8","x9","x10","x11","x12","x13","x14","x15",
        "x16","x17","x18","x19","x20","x21","x22","x23","x24","x25","x26","x27","x28","x29","x30","xzr"
    };
    static const char* const wregs[32] = {
        "w0","w1","w2","w3","w4","w5","w6","w7","w8","w9","w10","w11","w12","w13","w14","w15",
        "w16","w17","w18","w19","w20","w21","w22","w23","w24","w25","w26","w27","w28","w29","w30","wzr"
    };
    static const char* const dregs[32] = {
        "d0","d1","d2","d3","d4","d5","d6","d7","d8","d9","d10","d11","d12","d13","d14","d15",
        "d16","d17","d18","d19","d20","d21","d22","d23","d24","d25","d26","d27","d28","d29","d30","d31"
    };
    static const char* const sregs[32] = {
        "s0","s1","s2","s3","s4","s5","s6","s7","s8","s9","s10","s11","s12","s13","s14","s15",
        "s16","s17","s18","s19","s20","s21","s22","s23","s24","s25","s26","s27","s28","s29","s30","s31"
    };
    static const char* const vregs[32] = {
        "v0","v1","v2","v3","v4","v5","v6","v7","v8","v9","v10","v11","v12","v13","v14","v15",
        "v16","v17","v18","v19","v20","v21","v22","v23","v24","v25","v26","v27","v28","v29","v30","v31"
    };
    const u8 r = reg & 31u;
    switch (reg_class) {
        case A64R_X:   return xregs[r];
        case A64R_W:   return wregs[r];
        case A64R_SP:  return "sp";
        case A64R_WSP: return "wsp";
        case A64R_D:   return dregs[r];
        case A64R_S:   return sregs[r];
        case A64R_B: case A64R_H: case A64R_Q: case A64R_V: return vregs[r];
        default:       return "sys";
    }
}

static const char* a32_reg_str(u8 reg_class, u8 reg) {
    static const char* const gprs[16] = {
        "r0","r1","r2","r3","r4","r5","r6","r7","r8","r9","r10","r11","r12","sp","lr","pc"
    };
    static const char* const dregs[32] = {
        "d0","d1","d2","d3","d4","d5","d6","d7","d8","d9","d10","d11","d12","d13","d14","d15",
        "d16","d17","d18","d19","d20","d21","d22","d23","d24","d25","d26","d27","d28","d29","d30","d31"
    };
    static const char* const sregs[32] = {
        "s0","s1","s2","s3","s4","s5","s6","s7","s8","s9","s10","s11","s12","s13","s14","s15",
        "s16","s17","s18","s19","s20","s21","s22","s23","s24","s25","s26","s27","s28","s29","s30","s31"
    };
    switch (reg_class) {
        case A32R_GPR: return gprs[reg & 15u];
        case A32R_D:   return dregs[reg & 31u];
        case A32R_S:   return sregs[reg & 31u];
        case A32R_Q:   return dregs[(reg & 15u) * 2u];
        default:       return "cpsr";
    }
}

static i32 operand_exprs_arm64(BxState* st, const Arm64Insn& ai, const Arm64Operand& op) {
    u32 ids[12];
    u32 n = 0;
    const u32 sz = op.kind == A64O_MEM ? (ai.mem_size ? ai.mem_size : 8u)
                 : op.kind == A64O_REG ? (op.reg_class == A64R_W || op.reg_class == A64R_WSP || op.reg_class == A64R_S ? 4u : 8u)
                 : (ai.size ? ai.size : 8u);
    const i32 root = add_expr(st, EX_SIZE, size_prefix(sz), 0, -1);
    ids[n++] = (u32)root;
    switch (op.kind) {
        case A64O_REG:
            ids[n++] = (u32)add_expr(st, EX_REGISTER, a64_reg_str(op.reg_class, op.reg), 0, root);
            break;
        case A64O_IMM: case A64O_ADDR: case A64O_COND: case A64O_SYSREG:
            ids[n++] = (u32)add_expr(st, EX_IMM_INT, nullptr, (u64)op.imm, root);
            break;
        case A64O_FIMM:
            ids[n++] = (u32)add_expr(st, EX_IMM_FLOAT, nullptr, (u64)op.imm, root);
            break;
        case A64O_MEM: {
            const i32 deref = add_expr(st, EX_DEREF, OP_DEREF, 0, root);
            ids[n++] = (u32)deref;
            if (op.addr_mode == A64M_LITERAL) {
                ids[n++] = (u32)add_expr(st, EX_IMM_INT, nullptr, (u64)op.imm, deref);
            } else {
                const bool has_idx = op.idx_reg != 0xFF;
                const bool has_disp = !has_idx && op.imm != 0;
                i32 p = deref;
                if (has_idx || has_disp) {
                    p = add_expr(st, EX_OPERATOR, OP_PLUS, 0, deref);
                    ids[n++] = (u32)p;
                }
                ids[n++] = (u32)add_expr(st, EX_REGISTER, a64_reg_str(op.reg_class, op.reg), 0, p);
                if (has_idx) ids[n++] = (u32)add_expr(st, EX_REGISTER, a64_reg_str(op.idx_class, op.idx_reg), 0, p);
                if (has_disp) ids[n++] = (u32)add_expr(st, EX_IMM_INT, nullptr, (u64)op.imm, p);
            }
            break;
        }
        default: break;
    }
    return add_operand(st, ids, n);
}

static i32 operand_exprs_arm32(BxState* st, const Arm32Insn& ai, const Arm32Operand& op) {
    u32 ids[12];
    u32 n = 0;
    const u32 sz = op.kind == A32O_MEM ? (ai.mem_size ? ai.mem_size : 4u)
                 : (op.kind == A32O_REG && op.reg_class == A32R_D ? 8u : 4u);
    const i32 root = add_expr(st, EX_SIZE, size_prefix(sz), 0, -1);
    ids[n++] = (u32)root;
    switch (op.kind) {
        case A32O_REG:
            ids[n++] = (u32)add_expr(st, EX_REGISTER, a32_reg_str(op.reg_class, op.reg), 0, root);
            break;
        case A32O_IMM: case A32O_ADDR: case A32O_REGLIST:
            ids[n++] = (u32)add_expr(st, EX_IMM_INT, nullptr, (u64)op.imm, root);
            break;
        case A32O_MEM: {
            const i32 deref = add_expr(st, EX_DEREF, OP_DEREF, 0, root);
            ids[n++] = (u32)deref;
            if (op.addr_mode == A32M_LITERAL) {
                ids[n++] = (u32)add_expr(st, EX_IMM_INT, nullptr, (u64)op.imm, deref);
            } else {
                const bool has_idx = op.idx_reg != 0xFF;
                const bool has_disp = !has_idx && op.imm != 0;
                i32 p = deref;
                if (has_idx || has_disp) {
                    p = add_expr(st, EX_OPERATOR, OP_PLUS, 0, deref);
                    ids[n++] = (u32)p;
                }
                ids[n++] = (u32)add_expr(st, EX_REGISTER, a32_reg_str(op.reg_class, op.reg), 0, p);
                if (has_idx) ids[n++] = (u32)add_expr(st, EX_REGISTER, a32_reg_str(A32R_GPR, op.idx_reg), 0, p);
                if (has_disp) ids[n++] = (u32)add_expr(st, EX_IMM_INT, nullptr, (u64)op.imm, p);
            }
            break;
        }
        default: break;
    }
    return add_operand(st, ids, n);
}

static const char* basename_of(const char* path) {
    const char* b = path;
    for (const char* s = path; *s; ++s)
        if (*s == '\\' || *s == '/') b = s + 1;
    return b;
}

bool export_binexport(const Analysis* a, OutBuf* out, char* err, u32 err_cap) {
    const Program* prog = a->prog;
    const Image* img = &prog->img;
    const u64 base = img->base;
    BxState st = {};
    Pb top = {}, m = {}, sub = {};
    Vec<i32> mn_index = {};
    Vec<u16> mn_list = {};
    Pb insns = {};
    const bool is_arm = arch_is_arm(img->arch);
    const u32 max_mn = is_arm ? (img->arch == ARCH_ARM64 ? (u32)A64_COUNT : (u32)A32_COUNT) : (u32)ZYDIS_MNEMONIC_MAX_VALUE;
    bool ok = vec_reserve(&mn_index, max_mn + 1);
    if (ok) {
        mn_index.count = max_mn + 1;
        for (u32 i = 0; i < mn_index.count; ++i) mn_index.data[i] = -1;
    }

    // Meta (1): executable_name 1, architecture_name 3, timestamp 4.
    pb_str(&m, 1, basename_of(prog->path));
    const char* arch_str = img->arch == ARCH_X64 ? "x86-64"
                         : img->arch == ARCH_X86_16 ? "x86-16"
                         : img->arch == ARCH_ARM64 ? "AArch64"
                         : img->arch == ARCH_ARM32 ? "ARM"
                         : "x86-32";
    pb_str(&m, 3, arch_str);
    pb_u64(&m, 4, (u64)time(nullptr));
    pb_msg(&top, 1, &m);

    // Instructions (5): address 1 (only when not following the previous one), call_target 2, mnemonic_index 3,
    // operand_index 4, raw_bytes 5. Built first because they fill the expression / operand / mnemonic tables.
    ZydisDecoder dec;
    if (!is_arm) zyd_decoder(&dec, img->arch);
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    u64 next_va = ~0ull;
    for (u32 i = 0; i < a->insn_count && ok; ++i) {
        const Insn& ins = a->insns[i];
        const u64 va = base + ins.rva;
        u16 mn = 0;
        if (is_arm) {
            const u32 avail = ins.rva < img->mem_size ? (img->mem_size - ins.rva < 4 ? img->mem_size - ins.rva : 4) : 0;
            if (img->arch == ARCH_ARM64) {
                Arm64Insn ai = {};
                const bool decoded = avail && arm64_decode_full(img->mem + ins.rva, avail, va, &ai);
                mn = decoded && ai.op < max_mn ? ai.op : (u16)A64_INVALID;
                if (mn_index.data[mn] < 0) { mn_index.data[mn] = (i32)mn_list.count; vec_push(&mn_list, mn); }
                if (va != next_va) pb_u64(&m, 1, va);
                if (ins.flow == FLOW_CALL && ins.target != RVA_NONE) pb_u64(&m, 2, base + ins.target);
                if (mn_index.data[mn]) pb_i32(&m, 3, mn_index.data[mn]);
                if (decoded)
                    for (u32 k = 0; k < ai.nops; ++k) pb_i32(&m, 4, operand_exprs_arm64(&st, ai, ai.ops[k]));
            } else {
                Arm32Insn ai = {};
                const bool thumb = an_isa_at(a, ins.rva) == ISA_THUMB;
                const bool decoded = avail && arm32_decode_full(img->mem + ins.rva, avail, va, thumb, &ai);
                mn = decoded && ai.op < max_mn ? ai.op : (u16)A32_INVALID;
                if (mn_index.data[mn] < 0) { mn_index.data[mn] = (i32)mn_list.count; vec_push(&mn_list, mn); }
                if (va != next_va) pb_u64(&m, 1, va);
                if (ins.flow == FLOW_CALL && ins.target != RVA_NONE) pb_u64(&m, 2, base + ins.target);
                if (mn_index.data[mn]) pb_i32(&m, 3, mn_index.data[mn]);
                if (decoded)
                    for (u32 k = 0; k < ai.nops; ++k) pb_i32(&m, 4, operand_exprs_arm32(&st, ai, ai.ops[k]));
            }
        } else {
            const u32 avail = ins.rva < img->mem_size ? (img->mem_size - ins.rva < 15 ? img->mem_size - ins.rva : 15) : 0;
            const bool decoded = avail && ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, img->mem + ins.rva, avail, &in, ops));
            mn = decoded ? (u16)in.mnemonic : (u16)ZYDIS_MNEMONIC_INVALID;
            if (mn_index.data[mn] < 0) {
                mn_index.data[mn] = (i32)mn_list.count;
                vec_push(&mn_list, mn);
            }
            if (va != next_va) pb_u64(&m, 1, va);
            if (ins.flow == FLOW_CALL && ins.target != RVA_NONE) pb_u64(&m, 2, base + ins.target);
            if (mn_index.data[mn]) pb_i32(&m, 3, mn_index.data[mn]);
            if (decoded)
                for (u32 k = 0; k < in.operand_count_visible; ++k) pb_i32(&m, 4, operand_exprs(&st, in, ops[k], va));
        }
        const u32 len = ins.len && ins.rva <= img->mem_size && ins.len <= img->mem_size - ins.rva ? ins.len : 0;
        pb_bytes(&m, 5, len ? img->mem + ins.rva : nullptr, len);
        pb_msg(&insns, 5, &m);
        next_va = va + len;
    }
    ok = ok && !st.failed && !insns.failed;

    // Expressions (2): type 1, symbol 2, immediate 3, parent_index 4.
    for (u32 i = 0; i < st.exprs.count && ok; ++i) {
        const Expr& e = st.exprs.data[i];
        if (e.type != EX_IMM_INT) pb_u64(&m, 1, e.type);
        if (e.sym) pb_str(&m, 2, e.sym);
        if (e.imm) pb_u64(&m, 3, e.imm);
        if (e.parent >= 0) pb_i32(&m, 4, e.parent);
        pb_msg(&top, 2, &m);
    }
    // Operands (3): expression_index 1.
    for (u32 i = 0; i < st.opnds.count && ok; ++i) {
        const OperandRec& o = st.opnds.data[i];
        for (u32 k = 0; k < o.count; ++k) pb_i32(&m, 1, (i32)st.opnd_exprs.data[o.off + k]);
        pb_msg(&top, 3, &m);
    }
    // Mnemonics (4): name 1.
    for (u32 i = 0; i < mn_list.count && ok; ++i) {
        const char* s = nullptr;
        if (img->arch == ARCH_ARM64) s = mn_list.data[i] ? arm64_mnemonic_name(mn_list.data[i]) : "invalid";
        else if (img->arch == ARCH_ARM32) s = mn_list.data[i] ? arm32_mnemonic_name(mn_list.data[i]) : "invalid";
        else s = mn_list.data[i] ? ZydisMnemonicGetString((ZydisMnemonic)mn_list.data[i]) : "invalid";
        pb_str(&m, 1, s ? s : "invalid");
        pb_msg(&top, 4, &m);
    }
    pb_raw(&top, insns.b.data, insns.b.count);

    // Basic blocks (6): instruction_index 1 = IndexRange { begin_index 1, end_index 2 (omitted for one) }.
    for (u32 b = 0; b < a->block_count && ok; ++b) {
        const Block& blk = a->blocks[b];
        pb_i32(&sub, 1, (i32)blk.first_insn);
        if (blk.insn_count > 1) pb_i32(&sub, 2, (i32)(blk.first_insn + blk.insn_count));
        pb_msg(&m, 1, &sub);
        pb_msg(&top, 6, &m);
    }
    // Flow graphs (7): basic_block_index 1, edge 2 { source 1, target 2, type 3, is_back_edge 4 }, entry 3.
    for (u32 f = 0; f < a->func_count && ok; ++f) {
        const Func& fn = a->funcs[f];
        if (!fn.block_count) continue;
        for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) pb_i32(&m, 1, (i32)b);
        for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 e = blk.first_edge; e < blk.first_edge + blk.edge_count && e < a->edge_count; ++e) {
                const Edge& ed = a->edges[e];
                const u32 type = ed.kind == EDGE_COND_TAKEN ? 1 : ed.kind == EDGE_COND_FALL ? 2 : ed.kind == EDGE_SWITCH ? 4 : 3;
                pb_i32(&sub, 1, (i32)ed.from);
                pb_i32(&sub, 2, (i32)ed.to);
                if (type != 3) pb_u64(&sub, 3, type);
                if (ed.to < a->block_count && a->blocks[ed.to].start <= blk.start) pb_bool(&sub, 4, true);
                pb_msg(&m, 2, &sub);
            }
        }
        pb_i32(&m, 3, (i32)fn.entry_block);
        pb_msg(&top, 7, &m);
    }

    // Call graph (8): vertex 1 { address 1, type 2, mangled_name 3, library_index 5 }, edge 2 { source 1, target 2 }.
    // Vertices sorted by address: functions merged with import slots. Libraries (14): is_static 1, name 3.
    struct Vtx { u64 va; u32 func; u32 import; };       // one of func / import is NONE
    Vec<Vtx> vtx = {};
    Vec<const char*> libs = {};
    if (ok) {
        Vec<u32> imp_order = {};
        if (vec_reserve(&imp_order, img->import_count)) {
            for (u32 i = 0; i < img->import_count; ++i)
                if (an_func_at(a, img->imports[i].iat) == NONE) imp_order.data[imp_order.count++] = i;
            for (u32 i = 1; i < imp_order.count; ++i)          // usually already in slot order: insertion sort
                for (u32 j = i; j > 0 && img->imports[imp_order.data[j - 1]].iat > img->imports[imp_order.data[j]].iat; --j) {
                    const u32 t = imp_order.data[j]; imp_order.data[j] = imp_order.data[j - 1]; imp_order.data[j - 1] = t;
                }
        }
        u32 fi = 0, ii = 0;
        while (fi < a->func_count || ii < imp_order.count) {
            const u64 fva = fi < a->func_count ? base + a->funcs[fi].start : ~0ull;
            const u64 iva = ii < imp_order.count ? base + img->imports[imp_order.data[ii]].iat : ~0ull;
            if (fva <= iva) vec_push(&vtx, Vtx{ fva, fi++, NONE });
            else vec_push(&vtx, Vtx{ iva, NONE, imp_order.data[ii++] });
        }
        vec_free(&imp_order);
    }
    auto vertex_of = [&](u64 va) -> i32 {
        u32 lo = 0, hi = vtx.count;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (vtx.data[mid].va < va) lo = mid + 1;
            else hi = mid;
        }
        return lo < vtx.count && vtx.data[lo].va == va ? (i32)lo : -1;
    };
    char name[256];
    for (u32 v = 0; v < vtx.count && ok; ++v) {
        const Vtx& x = vtx.data[v];
        pb_u64(&sub, 1, x.va);
        if (x.func != NONE) {
            const Func& fn = a->funcs[x.func];
            if (fn.flags & FN_THUNK) pb_u64(&sub, 2, 3);
            pb_str(&sub, 3, an_func_name(a, x.func, name, sizeof(name)));
        } else {
            const Import& im = img->imports[x.import];
            pb_u64(&sub, 2, 2);                         // IMPORTED
            if (im.name) pb_str(&sub, 3, im.name);
            else { snprintf(name, sizeof(name), "%s_ordinal_%u", im.dll ? im.dll : "?", im.ordinal); pb_str(&sub, 3, name); }
            i32 lib = -1;
            for (u32 l = 0; l < libs.count && im.dll; ++l)
                if (!_stricmp(libs.data[l], im.dll)) { lib = (i32)l; break; }
            if (lib < 0 && im.dll) { lib = (i32)libs.count; vec_push(&libs, im.dll); }
            if (lib >= 0) pb_i32(&sub, 5, lib);
        }
        pb_msg(&m, 1, &sub);
    }
    Vec<ExportCallEdge> edges = {};
    if (ok) export_call_edges(a, &edges);
    for (u32 e = 0; e < edges.count && ok; ++e) {
        const i32 s = vertex_of(base + a->funcs[edges.data[e].from_func].start);
        const i32 t = vertex_of(base + edges.data[e].to);
        if (s < 0 || t < 0) continue;
        pb_i32(&sub, 1, s);
        pb_i32(&sub, 2, t);
        pb_msg(&m, 2, &sub);
    }
    pb_msg(&top, 8, &m);
    // Sections (13): address 1, size 2, flag_r 3, flag_w 4, flag_x 5.
    for (u32 i = 0; i < img->seg_count && ok; ++i) {
        const Segment& s = img->segs[i];
        pb_u64(&m, 1, base + s.rva);
        pb_u64(&m, 2, s.vsize);
        pb_bool(&m, 3, (s.flags & SEG_READ) != 0);
        pb_bool(&m, 4, (s.flags & SEG_WRITE) != 0);
        pb_bool(&m, 5, (s.flags & (SEG_EXEC | SEG_CODE)) != 0);
        pb_msg(&top, 13, &m);
    }
    for (u32 l = 0; l < libs.count && ok; ++l) {
        pb_bool(&m, 1, false);
        pb_str(&m, 3, libs.data[l]);
        pb_msg(&top, 14, &m);
    }
    ok = ok && !top.failed && !m.failed && !sub.failed && !st.failed;
    if (ok) out_write(out, top.b.data, top.b.count);
    else snprintf(err, err_cap, "out of memory");
    vec_free(&edges);
    vec_free(&vtx);
    vec_free(&libs);
    vec_free(&mn_index);
    vec_free(&mn_list);
    vec_free(&insns.b);
    vec_free(&top.b);
    vec_free(&m.b);
    vec_free(&sub.b);
    vec_free(&st.exprs);
    vec_free(&st.expr_hash);
    vec_free(&st.opnds);
    vec_free(&st.opnd_exprs);
    vec_free(&st.opnd_hash);
    return ok && !out->failed;
}
