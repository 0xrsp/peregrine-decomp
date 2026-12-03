// Dalvik bytecode (dex.h, docs/MANAGED.md §3.3): opcode table, instruction parser for every format (10x .. 51l,
// 35c / 3rc / 45cc / 4rcc) and the payload pseudo-instructions, the ISA_DALVIK row (decoder, smali-like formatter,
// switch targets) and a dexdump-style text for the tests. Spec: source.android.com "Dalvik bytecode" and
// "Dalvik executable instruction formats".
#include "fmt/vm/dex.h"
#include "fmt/vm/isa.h"
#include <stdio.h>
#include <string.h>

namespace {

struct OpRow {
    const char* name;
    u8 fmt;                     // DexFmt (DF_BAD = unused)
    u8 idx;                     // DexIdx
};

#define U { nullptr, DF_BAD, DI_NONE }
const OpRow OPS[256] = {
    /* 00 */ { "nop", DF_10x, 0 }, { "move", DF_12x, 0 }, { "move/from16", DF_22x, 0 }, { "move/16", DF_32x, 0 },
    /* 04 */ { "move-wide", DF_12x, 0 }, { "move-wide/from16", DF_22x, 0 }, { "move-wide/16", DF_32x, 0 },
    /* 07 */ { "move-object", DF_12x, 0 }, { "move-object/from16", DF_22x, 0 }, { "move-object/16", DF_32x, 0 },
    /* 0a */ { "move-result", DF_11x, 0 }, { "move-result-wide", DF_11x, 0 }, { "move-result-object", DF_11x, 0 },
    /* 0d */ { "move-exception", DF_11x, 0 }, { "return-void", DF_10x, 0 }, { "return", DF_11x, 0 },
    /* 10 */ { "return-wide", DF_11x, 0 }, { "return-object", DF_11x, 0 }, { "const/4", DF_11n, 0 },
    /* 13 */ { "const/16", DF_21s, 0 }, { "const", DF_31i, 0 }, { "const/high16", DF_21h, 0 },
    /* 16 */ { "const-wide/16", DF_21s, 0 }, { "const-wide/32", DF_31i, 0 }, { "const-wide", DF_51l, 0 },
    /* 19 */ { "const-wide/high16", DF_21h, 0 }, { "const-string", DF_21c, DI_STRING },
    /* 1b */ { "const-string/jumbo", DF_31c, DI_STRING }, { "const-class", DF_21c, DI_TYPE },
    /* 1d */ { "monitor-enter", DF_11x, 0 }, { "monitor-exit", DF_11x, 0 }, { "check-cast", DF_21c, DI_TYPE },
    /* 20 */ { "instance-of", DF_22c, DI_TYPE }, { "array-length", DF_12x, 0 }, { "new-instance", DF_21c, DI_TYPE },
    /* 23 */ { "new-array", DF_22c, DI_TYPE }, { "filled-new-array", DF_35c, DI_TYPE },
    /* 25 */ { "filled-new-array/range", DF_3rc, DI_TYPE }, { "fill-array-data", DF_31t, 0 }, { "throw", DF_11x, 0 },
    /* 28 */ { "goto", DF_10t, 0 }, { "goto/16", DF_20t, 0 }, { "goto/32", DF_30t, 0 },
    /* 2b */ { "packed-switch", DF_31t, 0 }, { "sparse-switch", DF_31t, 0 },
    /* 2d */ { "cmpl-float", DF_23x, 0 }, { "cmpg-float", DF_23x, 0 }, { "cmpl-double", DF_23x, 0 },
    /* 30 */ { "cmpg-double", DF_23x, 0 }, { "cmp-long", DF_23x, 0 },
    /* 32 */ { "if-eq", DF_22t, 0 }, { "if-ne", DF_22t, 0 }, { "if-lt", DF_22t, 0 }, { "if-ge", DF_22t, 0 },
    /* 36 */ { "if-gt", DF_22t, 0 }, { "if-le", DF_22t, 0 },
    /* 38 */ { "if-eqz", DF_21t, 0 }, { "if-nez", DF_21t, 0 }, { "if-ltz", DF_21t, 0 }, { "if-gez", DF_21t, 0 },
    /* 3c */ { "if-gtz", DF_21t, 0 }, { "if-lez", DF_21t, 0 },
    /* 3e */ U, U, U, U, U, U,
    /* 44 */ { "aget", DF_23x, 0 }, { "aget-wide", DF_23x, 0 }, { "aget-object", DF_23x, 0 },
    /* 47 */ { "aget-boolean", DF_23x, 0 }, { "aget-byte", DF_23x, 0 }, { "aget-char", DF_23x, 0 },
    /* 4a */ { "aget-short", DF_23x, 0 }, { "aput", DF_23x, 0 }, { "aput-wide", DF_23x, 0 },
    /* 4d */ { "aput-object", DF_23x, 0 }, { "aput-boolean", DF_23x, 0 }, { "aput-byte", DF_23x, 0 },
    /* 50 */ { "aput-char", DF_23x, 0 }, { "aput-short", DF_23x, 0 },
    /* 52 */ { "iget", DF_22c, DI_FIELD }, { "iget-wide", DF_22c, DI_FIELD }, { "iget-object", DF_22c, DI_FIELD },
    /* 55 */ { "iget-boolean", DF_22c, DI_FIELD }, { "iget-byte", DF_22c, DI_FIELD }, { "iget-char", DF_22c, DI_FIELD },
    /* 58 */ { "iget-short", DF_22c, DI_FIELD }, { "iput", DF_22c, DI_FIELD }, { "iput-wide", DF_22c, DI_FIELD },
    /* 5b */ { "iput-object", DF_22c, DI_FIELD }, { "iput-boolean", DF_22c, DI_FIELD }, { "iput-byte", DF_22c, DI_FIELD },
    /* 5e */ { "iput-char", DF_22c, DI_FIELD }, { "iput-short", DF_22c, DI_FIELD },
    /* 60 */ { "sget", DF_21c, DI_FIELD }, { "sget-wide", DF_21c, DI_FIELD }, { "sget-object", DF_21c, DI_FIELD },
    /* 63 */ { "sget-boolean", DF_21c, DI_FIELD }, { "sget-byte", DF_21c, DI_FIELD }, { "sget-char", DF_21c, DI_FIELD },
    /* 66 */ { "sget-short", DF_21c, DI_FIELD }, { "sput", DF_21c, DI_FIELD }, { "sput-wide", DF_21c, DI_FIELD },
    /* 69 */ { "sput-object", DF_21c, DI_FIELD }, { "sput-boolean", DF_21c, DI_FIELD }, { "sput-byte", DF_21c, DI_FIELD },
    /* 6c */ { "sput-char", DF_21c, DI_FIELD }, { "sput-short", DF_21c, DI_FIELD },
    /* 6e */ { "invoke-virtual", DF_35c, DI_METHOD }, { "invoke-super", DF_35c, DI_METHOD },
    /* 70 */ { "invoke-direct", DF_35c, DI_METHOD }, { "invoke-static", DF_35c, DI_METHOD },
    /* 72 */ { "invoke-interface", DF_35c, DI_METHOD }, U,
    /* 74 */ { "invoke-virtual/range", DF_3rc, DI_METHOD }, { "invoke-super/range", DF_3rc, DI_METHOD },
    /* 76 */ { "invoke-direct/range", DF_3rc, DI_METHOD }, { "invoke-static/range", DF_3rc, DI_METHOD },
    /* 78 */ { "invoke-interface/range", DF_3rc, DI_METHOD }, U, U,
    /* 7b */ { "neg-int", DF_12x, 0 }, { "not-int", DF_12x, 0 }, { "neg-long", DF_12x, 0 }, { "not-long", DF_12x, 0 },
    /* 7f */ { "neg-float", DF_12x, 0 }, { "neg-double", DF_12x, 0 }, { "int-to-long", DF_12x, 0 },
    /* 82 */ { "int-to-float", DF_12x, 0 }, { "int-to-double", DF_12x, 0 }, { "long-to-int", DF_12x, 0 },
    /* 85 */ { "long-to-float", DF_12x, 0 }, { "long-to-double", DF_12x, 0 }, { "float-to-int", DF_12x, 0 },
    /* 88 */ { "float-to-long", DF_12x, 0 }, { "float-to-double", DF_12x, 0 }, { "double-to-int", DF_12x, 0 },
    /* 8b */ { "double-to-long", DF_12x, 0 }, { "double-to-float", DF_12x, 0 }, { "int-to-byte", DF_12x, 0 },
    /* 8e */ { "int-to-char", DF_12x, 0 }, { "int-to-short", DF_12x, 0 },
    /* 90 */ { "add-int", DF_23x, 0 }, { "sub-int", DF_23x, 0 }, { "mul-int", DF_23x, 0 }, { "div-int", DF_23x, 0 },
    /* 94 */ { "rem-int", DF_23x, 0 }, { "and-int", DF_23x, 0 }, { "or-int", DF_23x, 0 }, { "xor-int", DF_23x, 0 },
    /* 98 */ { "shl-int", DF_23x, 0 }, { "shr-int", DF_23x, 0 }, { "ushr-int", DF_23x, 0 }, { "add-long", DF_23x, 0 },
    /* 9c */ { "sub-long", DF_23x, 0 }, { "mul-long", DF_23x, 0 }, { "div-long", DF_23x, 0 }, { "rem-long", DF_23x, 0 },
    /* a0 */ { "and-long", DF_23x, 0 }, { "or-long", DF_23x, 0 }, { "xor-long", DF_23x, 0 }, { "shl-long", DF_23x, 0 },
    /* a4 */ { "shr-long", DF_23x, 0 }, { "ushr-long", DF_23x, 0 }, { "add-float", DF_23x, 0 },
    /* a7 */ { "sub-float", DF_23x, 0 }, { "mul-float", DF_23x, 0 }, { "div-float", DF_23x, 0 },
    /* aa */ { "rem-float", DF_23x, 0 }, { "add-double", DF_23x, 0 }, { "sub-double", DF_23x, 0 },
    /* ad */ { "mul-double", DF_23x, 0 }, { "div-double", DF_23x, 0 }, { "rem-double", DF_23x, 0 },
    /* b0 */ { "add-int/2addr", DF_12x, 0 }, { "sub-int/2addr", DF_12x, 0 }, { "mul-int/2addr", DF_12x, 0 },
    /* b3 */ { "div-int/2addr", DF_12x, 0 }, { "rem-int/2addr", DF_12x, 0 }, { "and-int/2addr", DF_12x, 0 },
    /* b6 */ { "or-int/2addr", DF_12x, 0 }, { "xor-int/2addr", DF_12x, 0 }, { "shl-int/2addr", DF_12x, 0 },
    /* b9 */ { "shr-int/2addr", DF_12x, 0 }, { "ushr-int/2addr", DF_12x, 0 }, { "add-long/2addr", DF_12x, 0 },
    /* bc */ { "sub-long/2addr", DF_12x, 0 }, { "mul-long/2addr", DF_12x, 0 }, { "div-long/2addr", DF_12x, 0 },
    /* bf */ { "rem-long/2addr", DF_12x, 0 }, { "and-long/2addr", DF_12x, 0 }, { "or-long/2addr", DF_12x, 0 },
    /* c2 */ { "xor-long/2addr", DF_12x, 0 }, { "shl-long/2addr", DF_12x, 0 }, { "shr-long/2addr", DF_12x, 0 },
    /* c5 */ { "ushr-long/2addr", DF_12x, 0 }, { "add-float/2addr", DF_12x, 0 }, { "sub-float/2addr", DF_12x, 0 },
    /* c8 */ { "mul-float/2addr", DF_12x, 0 }, { "div-float/2addr", DF_12x, 0 }, { "rem-float/2addr", DF_12x, 0 },
    /* cb */ { "add-double/2addr", DF_12x, 0 }, { "sub-double/2addr", DF_12x, 0 }, { "mul-double/2addr", DF_12x, 0 },
    /* ce */ { "div-double/2addr", DF_12x, 0 }, { "rem-double/2addr", DF_12x, 0 },
    /* d0 */ { "add-int/lit16", DF_22s, 0 }, { "rsub-int", DF_22s, 0 }, { "mul-int/lit16", DF_22s, 0 },
    /* d3 */ { "div-int/lit16", DF_22s, 0 }, { "rem-int/lit16", DF_22s, 0 }, { "and-int/lit16", DF_22s, 0 },
    /* d6 */ { "or-int/lit16", DF_22s, 0 }, { "xor-int/lit16", DF_22s, 0 },
    /* d8 */ { "add-int/lit8", DF_22b, 0 }, { "rsub-int/lit8", DF_22b, 0 }, { "mul-int/lit8", DF_22b, 0 },
    /* db */ { "div-int/lit8", DF_22b, 0 }, { "rem-int/lit8", DF_22b, 0 }, { "and-int/lit8", DF_22b, 0 },
    /* de */ { "or-int/lit8", DF_22b, 0 }, { "xor-int/lit8", DF_22b, 0 }, { "shl-int/lit8", DF_22b, 0 },
    /* e1 */ { "shr-int/lit8", DF_22b, 0 }, { "ushr-int/lit8", DF_22b, 0 },
    /* e3 */ U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U, U,
    /* fa */ { "invoke-polymorphic", DF_45cc, DI_METHOD }, { "invoke-polymorphic/range", DF_4rcc, DI_METHOD },
    /* fc */ { "invoke-custom", DF_35c, DI_CALL_SITE }, { "invoke-custom/range", DF_3rc, DI_CALL_SITE },
    /* fe */ { "const-method-handle", DF_21c, DI_METHOD_HANDLE }, { "const-method-type", DF_21c, DI_PROTO },
};
#undef U

const u8 UNITS[DF_BAD + 1] = {
    /* 10x */ 1, /* 12x */ 1, /* 11n */ 1, /* 11x */ 1, /* 10t */ 1, /* 20t */ 2, /* 22x */ 2, /* 21t */ 2, /* 21s */ 2,
    /* 21h */ 2, /* 21c */ 2, /* 23x */ 2, /* 22b */ 2, /* 22t */ 2, /* 22s */ 2, /* 22c */ 2, /* 30t */ 3, /* 32x */ 3,
    /* 31i */ 3, /* 31t */ 3, /* 31c */ 3, /* 35c */ 3, /* 3rc */ 3, /* 45cc */ 4, /* 4rcc */ 4, /* 51l */ 5,
    /* payload */ 0, /* bad */ 0,
};

u16 w(const u8* p, u32 i) { return (u16)(p[2 * i] | p[2 * i + 1] << 8); }
u32 w32(const u8* p, u32 i) { return (u32)w(p, i) | (u32)w(p, i + 1) << 16; }

}  // namespace

const char* dex_op_name(u16 op) {
    if (op < 256) return OPS[op].name;
    if (op == DEX_OP_PACKED_PAYLOAD) return "packed-switch-payload";
    if (op == DEX_OP_SPARSE_PAYLOAD) return "sparse-switch-payload";
    if (op == DEX_OP_ARRAY_PAYLOAD) return "array-payload";
    return nullptr;
}

u8 dex_op_format(u16 op) { return op < 256 ? OPS[op].fmt : op <= DEX_OP_ARRAY_PAYLOAD ? (u8)DF_PAYLOAD : (u8)DF_BAD; }

bool dex_insn_parse(const u8* p, u32 avail, DexInsn* out) {
    *out = {};
    if (avail < 2) return false;
    const u16 w0 = w(p, 0);
    const u8 op = (u8)w0;
    const u32 avail_units = avail / 2;
    if (op == 0 && (w0 >> 8) >= 1 && (w0 >> 8) <= 3) {       // payload pseudo-instructions
        out->fmt = DF_PAYLOAD;
        u64 units = 0;
        if (avail_units < 2) return false;
        const u32 size = w(p, 1);
        if ((w0 >> 8) == 1) { out->op = DEX_OP_PACKED_PAYLOAD; units = (u64)size * 2 + 4; }
        else if ((w0 >> 8) == 2) { out->op = DEX_OP_SPARSE_PAYLOAD; units = (u64)size * 4 + 2; }
        else {
            if (avail_units < 4) return false;
            const u32 count = w32(p, 2);
            out->op = DEX_OP_ARRAY_PAYLOAD;
            out->payload_width = size;
            units = ((u64)count * size + 1) / 2 + 4;
            out->payload_size = count;
            if (units > avail_units) return false;
            out->units = (u32)units;
            return true;
        }
        out->payload_size = size;
        if (units > avail_units) return false;
        out->units = (u32)units;
        return true;
    }
    const OpRow& row = OPS[op];
    if (row.fmt == DF_BAD) return false;
    out->op = op;
    out->fmt = row.fmt;
    out->idx_kind = row.idx;
    out->units = UNITS[row.fmt];
    if (out->units > avail_units) return false;
    const u32 A4 = (w0 >> 8) & 0xF, B4 = w0 >> 12, AA = w0 >> 8;
    switch (row.fmt) {
        case DF_10x: break;
        case DF_12x: out->nregs = 2; out->regs[0] = A4; out->regs[1] = B4; break;
        case DF_11n: out->nregs = 1; out->regs[0] = A4; out->lit = (i64)((i32)(B4 << 28) >> 28); break;
        case DF_11x: out->nregs = 1; out->regs[0] = AA; break;
        case DF_10t: out->branch = (i8)AA; break;
        case DF_20t: out->branch = (i16)w(p, 1); break;
        case DF_22x: out->nregs = 2; out->regs[0] = AA; out->regs[1] = w(p, 1); break;
        case DF_21t: out->nregs = 1; out->regs[0] = AA; out->branch = (i16)w(p, 1); break;
        case DF_21s: out->nregs = 1; out->regs[0] = AA; out->lit = (i16)w(p, 1); break;
        case DF_21h:
            out->nregs = 1;
            out->regs[0] = AA;
            out->lit = op == 0x15 ? (i64)(i32)((u32)w(p, 1) << 16) : (i64)((u64)w(p, 1) << 48);
            break;
        case DF_21c: out->nregs = 1; out->regs[0] = AA; out->index = w(p, 1); break;
        case DF_23x: out->nregs = 3; out->regs[0] = AA; out->regs[1] = w(p, 1) & 0xFF; out->regs[2] = w(p, 1) >> 8; break;
        case DF_22b:
            out->nregs = 2;
            out->regs[0] = AA;
            out->regs[1] = w(p, 1) & 0xFF;
            out->lit = (i8)(w(p, 1) >> 8);
            break;
        case DF_22t: out->nregs = 2; out->regs[0] = A4; out->regs[1] = B4; out->branch = (i16)w(p, 1); break;
        case DF_22s: out->nregs = 2; out->regs[0] = A4; out->regs[1] = B4; out->lit = (i16)w(p, 1); break;
        case DF_22c: out->nregs = 2; out->regs[0] = A4; out->regs[1] = B4; out->index = w(p, 1); break;
        case DF_30t: out->branch = (i32)w32(p, 1); break;
        case DF_32x: out->nregs = 2; out->regs[0] = w(p, 1); out->regs[1] = w(p, 2); break;
        case DF_31i: out->nregs = 1; out->regs[0] = AA; out->lit = (i32)w32(p, 1); break;
        case DF_31t: out->nregs = 1; out->regs[0] = AA; out->branch = (i32)w32(p, 1); break;
        case DF_31c: out->nregs = 1; out->regs[0] = AA; out->index = w32(p, 1); break;
        case DF_35c: case DF_45cc: {
            const u32 count = B4, g = A4, cd = w(p, 2);
            if (count > 5) return false;
            const u32 all[5] = { cd & 0xF, (cd >> 4) & 0xF, (cd >> 8) & 0xF, cd >> 12, g };
            out->nregs = count;
            for (u32 i = 0; i < count; ++i) out->regs[i] = all[i];
            out->index = w(p, 1);
            if (row.fmt == DF_45cc) out->index2 = w(p, 3);
            break;
        }
        case DF_3rc: case DF_4rcc:
            out->range = true;
            out->range_count = AA;
            out->range_first = w(p, 2);
            out->index = w(p, 1);
            if (row.fmt == DF_4rcc) out->index2 = w(p, 3);
            break;
        case DF_51l: {
            out->nregs = 1;
            out->regs[0] = AA;
            out->lit = (i64)((u64)w32(p, 1) | (u64)w32(p, 3) << 32);
            break;
        }
        default: return false;
    }
    return true;
}

// ---- the ISA row ----

namespace {


const DexFile* file_for(const IsaCtx* c, Rva rva) {
    return dex_file_at(dex_module(c->mod), c->mod, c->method, c->func != RVA_NONE ? c->func : rva);
}

// Module id of a dex index through the file's maps (DEX_NONE when unmapped).
u32 map_of(const DexFile* f, u8 kind, u32 index) {
    if (!f) return DEX_NONE;
    switch (kind) {
        case DI_TYPE: return f->type_map && index < f->h.type_ids_size ? f->type_map[index] : DEX_NONE;
        case DI_METHOD: return f->method_map && index < f->h.method_ids_size ? f->method_map[index] : DEX_NONE;
        case DI_FIELD: return f->field_map && index < f->h.field_ids_size ? f->field_map[index] : DEX_NONE;
        default: return DEX_NONE;
    }
}

Rva ref_slot(const VmModule* m, u32 v) {
    if (v == DEX_NONE || !(v & DEX_REF)) return RVA_NONE;
    const u32 id = v & ~DEX_REF;
    return m && id < m->ref_count ? m->refs[id].slot : RVA_NONE;
}

bool within(const IsaCtx* c, Rva at, u64 bytes) {
    if (c->func != RVA_NONE && c->func_size)
        return at >= c->func && (u64)at + bytes <= (u64)c->func + c->func_size;
    return (u64)at + bytes <= c->img->mem_size;
}

bool dalvik_decode(const IsaCtx* c, const u8* p, u32 avail, Rva rva, VmInsn* out) {
    if (rva & 1) return false;                          // code units are 2-byte aligned
    DexInsn in;
    if (!dex_insn_parse(p, avail, &in)) return false;
    out->len = in.units * 2;
    out->op = in.op;
    out->ops[0] = in.fmt;
    out->nops = 1;
    if (in.fmt == DF_PAYLOAD) { out->flags = VMI_DATA; return true; }
    const u8 op = (u8)in.op;
    const i64 branch64 = (i64)rva + (i64)in.branch * 2;
    const Rva branch = branch64 >= 0 && branch64 <= 0xFFFFFFFFll && within(c, (Rva)branch64, 2) ? (Rva)branch64 : RVA_NONE;
    switch (in.fmt) {
        case DF_10t: case DF_20t: case DF_30t: out->flow = FLOW_JMP; out->target = branch; break;
        case DF_21t: case DF_22t: out->flow = FLOW_JCC; out->target = branch; break;
        default: break;
    }
    if (op == 0x2B || op == 0x2C) {                     // packed / sparse switch
        out->flow = FLOW_JMP_TABLE;
        out->flags = VMI_SWITCH;
        out->ref = branch;
        out->ref_kind = VACC_READ;
    }
    if (op == 0x26) { out->ref = branch; out->ref_kind = VACC_READ; }   // fill-array-data payload
    if (op == 0x0E || (op >= 0x0F && op <= 0x11)) out->flow = FLOW_RET;
    if (op == 0x27) out->flow = FLOW_TRAP;
    const DexFile* f = file_for(c, rva);
    const VmModule* m = c->mod;
    switch (in.idx_kind) {
        case DI_STRING: {
            Rva s;
            if (f && dex_string(c->img->mem, f, in.index, nullptr, nullptr, &s, nullptr)) { out->ref = s; out->ref_kind = VACC_READ; }
            break;
        }
        case DI_TYPE: {
            const Rva s = ref_slot(m, map_of(f, DI_TYPE, in.index));
            if (s != RVA_NONE) { out->ref = s; out->ref_kind = op == 0x1C ? VACC_OFFSET : VACC_READ; }
            break;
        }
        case DI_FIELD: {
            const Rva s = ref_slot(m, map_of(f, DI_FIELD, in.index));
            const bool put = (op >= 0x59 && op <= 0x5F) || (op >= 0x67 && op <= 0x6D);
            if (s != RVA_NONE) { out->ref = s; out->ref_kind = put ? VACC_WRITE : VACC_READ; }
            break;
        }
        case DI_METHOD: {
            out->flow = FLOW_CALL;
            const u32 v = map_of(f, DI_METHOD, in.index);
            if (v != DEX_NONE && (v & DEX_REF)) {
                out->target = ref_slot(m, v);
                if (out->target != RVA_NONE) out->flags |= VMI_CALL_IMPORT;
            } else if (v != DEX_NONE && m && v < m->method_count) {
                out->target = m->methods[v].code;
            }
            if (out->target == RVA_NONE) out->flow = FLOW_CALL_IND;
            break;
        }
        case DI_CALL_SITE: out->flow = FLOW_CALL_IND; break;
        default: break;
    }
    return true;
}

u32 dalvik_targets(const IsaCtx* c, const VmInsn* vi, Rva* out, u32 cap) {
    const u8* mem = c->img->mem;
    DexInsn in;
    if (vi->rva >= c->img->mem_size || !dex_insn_parse(mem + vi->rva, c->img->mem_size - vi->rva, &in)) return 0;
    if (in.op != 0x2B && in.op != 0x2C) return 0;
    const i64 at64 = (i64)vi->rva + (i64)in.branch * 2;
    if (at64 < 0 || at64 >= (i64)c->img->mem_size || (at64 & 1)) return 0;
    const Rva at = (Rva)at64;
    if (!within(c, at, 4)) return 0;
    const u16 ident = (u16)(mem[at] | mem[at + 1] << 8), size = (u16)(mem[at + 2] | mem[at + 3] << 8);
    u32 first;                                          // byte offset of the targets inside the payload
    if (in.op == 0x2B && ident == 0x0100) first = 8;
    else if (in.op == 0x2C && ident == 0x0200) first = 4 + 4u * size;
    else return 0;
    if (!within(c, at, first + 4ull * size)) return 0;
    u32 n = 0;
    for (u32 k = 0; k < size; ++k) {
        i32 t;
        memcpy(&t, mem + at + first + 4 * k, 4);
        const i64 dst = (i64)vi->rva + (i64)t * 2;
        if (dst < 0 || dst > 0xFFFFFFFFll || !within(c, (Rva)dst, 2)) continue;
        if (n < cap) out[n] = (Rva)dst;
        ++n;
    }
    if (within(c, vi->rva + vi->len, 2)) {
        if (n < cap) out[n] = vi->rva + vi->len;            // default: falls through
        ++n;
    }
    return n;
}

void put_lit(VmTokBuf* t, i64 v, bool wide) {
    if (v < 0) vt_put(t, VT_NUM, "-0x%llx%s", (unsigned long long)(0 - (u64)v), wide ? "L" : "");
    else vt_put(t, VT_NUM, "0x%llx%s", (unsigned long long)v, wide ? "L" : "");
}

void put_regs(VmTokBuf* t, const DexInsn& in) {
    vt_put(t, VT_TEXT, "{");
    if (in.range) {
        if (in.range_count) {
            vt_put(t, VT_REG, "v%u", in.range_first);
            if (in.range_count > 1) { vt_put(t, VT_TEXT, " .. "); vt_put(t, VT_REG, "v%u", in.range_first + in.range_count - 1); }
        }
    } else {
        for (u32 i = 0; i < in.nregs; ++i) {
            if (i) vt_put(t, VT_TEXT, ", ");
            vt_put(t, VT_REG, "v%u", in.regs[i]);
        }
    }
    vt_put(t, VT_TEXT, "}");
}

// Index operand: resolved name (smali syntax), in-image methods as addresses.
void put_index(const IsaCtx* c, const DexFile* f, const DexInsn& in, const VmInsn* vi, VmTokBuf* t) {
    char buf[600];
    const u8* mem = c->img->mem;
    if (!f) {
        static const char* const kinds[] = { "", "string", "type", "field", "method", "proto", "call_site", "method_handle" };
        vt_put(t, VT_NAME, "%s@%u", kinds[in.idx_kind], in.index);
        return;
    }
    switch (in.idx_kind) {
        case DI_STRING: {
            char s[400];
            const u32 n = dex_string_text(mem, f, in.index, s, sizeof(s));
            u32 k = 0;
            buf[k++] = '"';
            // Room for the longest escape (6), the "..." and the closing quote: a long literal overflowed by one.
            for (u32 i = 0; i < n && i < sizeof(s) && k + 12 < sizeof(buf); ++i) {
                const u8 ch = (u8)s[i];
                if (ch == '"' || ch == '\\') { buf[k++] = '\\'; buf[k++] = (char)ch; }
                else if (ch == '\n') { buf[k++] = '\\'; buf[k++] = 'n'; }
                else if (ch == '\r') { buf[k++] = '\\'; buf[k++] = 'r'; }
                else if (ch == '\t') { buf[k++] = '\\'; buf[k++] = 't'; }
                else if (ch < 0x20) k += (u32)snprintf(buf + k, sizeof(buf) - k, "\\u%04x", ch);
                else buf[k++] = (char)ch;
            }
            if (n + 1 >= sizeof(s)) { memcpy(buf + k, "...", 3); k += 3; }
            buf[k++] = '"';
            vt_text(t, VT_STRING, buf, k);
            return;
        }
        case DI_TYPE: dex_type_text(mem, f, in.index, buf, sizeof(buf)); break;
        case DI_FIELD: dex_field_text(mem, f, in.index, false, buf, sizeof(buf)); break;
        case DI_METHOD:
            if (vi->target != RVA_NONE && !(vi->flags & VMI_CALL_IMPORT)) { vt_addr(t, vi->target); return; }
            dex_method_text(mem, f, in.index, false, buf, sizeof(buf));
            break;
        case DI_PROTO: dex_proto_text(mem, f, in.index, buf, sizeof(buf)); break;
        case DI_CALL_SITE: dex_call_site_text(mem, f, in.index, buf, sizeof(buf)); break;
        case DI_METHOD_HANDLE: dex_method_handle_text(mem, f, in.index, buf, sizeof(buf)); break;
        default: return;
    }
    vt_text(t, VT_NAME, buf, (u32)strlen(buf));
}

u32 dalvik_format(const IsaCtx* c, const VmInsn* vi, VmTokBuf* t) {
    DexInsn in;
    const u8* mem = c->img->mem;
    const u32 avail = vi->rva < c->img->mem_size ? (vi->len < c->img->mem_size - vi->rva ? vi->len : c->img->mem_size - vi->rva) : 0;
    if (!avail || !dex_insn_parse(mem + vi->rva, avail, &in)) {
        vt_put(t, VT_MNEMONIC, "?");
        return t->count;
    }
    if (in.fmt == DF_PAYLOAD) {
        vt_put(t, VT_MNEMONIC, ".%s", dex_op_name(in.op));
        if (in.op == DEX_OP_ARRAY_PAYLOAD) vt_put(t, VT_COMMENT, "%u x %u bytes", in.payload_size, in.payload_width);
        else vt_put(t, VT_COMMENT, "%u entries", in.payload_size);
        return t->count;
    }
    vt_put(t, VT_MNEMONIC, "%s", OPS[in.op].name);
    const DexFile* f = file_for(c, vi->rva);
    const bool wide = in.op == 0x16 || in.op == 0x17 || in.op == 0x18 || in.op == 0x19;
    auto reg = [&](u32 i) {
        if (i) vt_put(t, VT_TEXT, ", ");
        vt_put(t, VT_REG, "v%u", in.regs[i]);
    };
    switch (in.fmt) {
        case DF_10x: break;
        case DF_10t: case DF_20t: case DF_30t: vt_addr(t, vi->target); break;
        case DF_21t: case DF_22t:
            for (u32 i = 0; i < in.nregs; ++i) reg(i);
            vt_put(t, VT_TEXT, ", ");
            vt_addr(t, vi->target);
            break;
        case DF_31t:                                    // switch / fill-array-data: the payload
            reg(0);
            vt_put(t, VT_TEXT, ", ");
            vt_addr(t, (Rva)((i64)vi->rva + (i64)in.branch * 2));
            break;
        case DF_11n: case DF_21s: case DF_21h: case DF_31i: case DF_51l: case DF_22b: case DF_22s:
            for (u32 i = 0; i < in.nregs; ++i) reg(i);
            vt_put(t, VT_TEXT, ", ");
            put_lit(t, in.lit, wide);
            break;
        case DF_21c: case DF_31c: case DF_22c:
            for (u32 i = 0; i < in.nregs; ++i) reg(i);
            vt_put(t, VT_TEXT, ", ");
            put_index(c, f, in, vi, t);
            break;
        case DF_35c: case DF_3rc: case DF_45cc: case DF_4rcc:
            put_regs(t, in);
            vt_put(t, VT_TEXT, ", ");
            put_index(c, f, in, vi, t);
            if (in.fmt == DF_45cc || in.fmt == DF_4rcc) {
                char buf[512];
                vt_put(t, VT_TEXT, ", ");
                if (f) { dex_proto_text(mem, f, in.index2, buf, sizeof(buf)); vt_text(t, VT_NAME, buf, (u32)strlen(buf)); }
                else vt_put(t, VT_NAME, "proto@%u", in.index2);
            }
            break;
        default:
            for (u32 i = 0; i < in.nregs; ++i) reg(i);
            break;
    }
    return t->count;
}

const char* dalvik_op_name(u16 op) { return dex_op_name(op); }

const IsaDesc s_dalvik = { ISA_DALVIK, "Dalvik", 10, dalvik_decode, dalvik_format, dalvik_targets, dalvik_op_name,
                           nullptr, nullptr };
ISA_REGISTER(s_dalvik);

}  // namespace

// ---- dexdump text ----

u32 dex_insn_dexdump(const u8* mem, const DexFile* f, const DexInsn* in, u32 unit, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    if (in->fmt == DF_PAYLOAD) {
        const char* what = in->op == DEX_OP_PACKED_PAYLOAD ? "packed-switch-data" :
                           in->op == DEX_OP_SPARSE_PAYLOAD ? "sparse-switch-data" : "array-data";
        return (u32)snprintf(buf, cap, "%s (%u units)", what, in->units);
    }
    if (in->op == 0) return (u32)snprintf(buf, cap, "nop // spacer");
    char idx[1200] = {};
    char a[600], b[600];
    const u32 width = in->fmt == DF_31c ? 8 : 4;
    switch (in->idx_kind) {
        case DI_STRING:
            if (f && in->index < f->h.string_ids_size) {
                dex_string_text(mem, f, in->index, b, sizeof(b));
                u32 k = 0;                              // control characters as octal escapes, like dexdump
                for (u32 i = 0; b[i] && k + 5 < sizeof(a); ++i) {
                    const u8 ch = (u8)b[i];
                    if (ch < 0x20 || ch == 0x7F) k += (u32)snprintf(a + k, sizeof(a) - k, "\\%03o", ch);
                    else a[k++] = (char)ch;
                }
                a[k] = 0;
                snprintf(idx, sizeof(idx), "\"%s\" // string@%0*x", a, width, in->index);
            } else snprintf(idx, sizeof(idx), "<string?> // string@%0*x", width, in->index);
            break;
        case DI_TYPE:
            if (f && in->index < f->h.type_ids_size) {
                dex_type_text(mem, f, in->index, a, sizeof(a));
                snprintf(idx, sizeof(idx), "%s // type@%0*x", a, width, in->index);
            } else snprintf(idx, sizeof(idx), "<type?> // type@%0*x", width, in->index);
            break;
        case DI_FIELD:
            if (f && in->index < f->h.field_ids_size) {
                dex_field_text(mem, f, in->index, true, a, sizeof(a));
                snprintf(idx, sizeof(idx), "%s // field@%0*x", a, width, in->index);
            } else snprintf(idx, sizeof(idx), "<field?> // field@%0*x", width, in->index);
            break;
        case DI_METHOD:
            if (in->fmt == DF_45cc || in->fmt == DF_4rcc) {
                if (!f || !dex_method_text(mem, f, in->index, true, a, sizeof(a))) snprintf(a, sizeof(a), "<method?>");
                if (!f || !dex_proto_text(mem, f, in->index2, b, sizeof(b))) snprintf(b, sizeof(b), "<proto?>");
                snprintf(idx, sizeof(idx), "%s, %s // method@%0*x, proto@%0*x", a, b, width, in->index, width, in->index2);
            } else if (f && in->index < f->h.method_ids_size) {
                dex_method_text(mem, f, in->index, true, a, sizeof(a));
                snprintf(idx, sizeof(idx), "%s // method@%0*x", a, width, in->index);
            } else snprintf(idx, sizeof(idx), "<method?> // method@%0*x", width, in->index);
            break;
        case DI_PROTO:
            if (f && in->index < f->h.proto_ids_size) {
                dex_proto_text(mem, f, in->index, a, sizeof(a));
                snprintf(idx, sizeof(idx), "%s // proto@%0*x", a, width, in->index);
            } else snprintf(idx, sizeof(idx), "<proto?> // proto@%0*x", width, in->index);
            break;
        case DI_CALL_SITE: snprintf(idx, sizeof(idx), "call_site@%0*x", width, in->index); break;
        case DI_METHOD_HANDLE: snprintf(idx, sizeof(idx), "method_handle@%0*x", width, in->index); break;
        default: break;
    }
    const char* name = OPS[in->op & 0xFF].name;
    const u32* r = in->regs;
    const i32 targ = in->branch;
    const char sign = targ < 0 ? '-' : '+';
    const u32 mag = targ < 0 ? (u32)(0 - (u32)targ) : (u32)targ;
    switch (in->fmt) {
        case DF_10x: return (u32)snprintf(buf, cap, "%s", name);
        case DF_12x: case DF_22x: case DF_32x: return (u32)snprintf(buf, cap, "%s v%u, v%u", name, r[0], r[1]);
        case DF_11n: return (u32)snprintf(buf, cap, "%s v%u, #int %d // #%x", name, r[0], (i32)in->lit, (u8)in->lit);
        case DF_11x: return (u32)snprintf(buf, cap, "%s v%u", name, r[0]);
        case DF_10t: case DF_20t:
            return (u32)snprintf(buf, cap, "%s %04x // %c%04x", name, (u32)(unit + targ), sign, mag);
        case DF_21t: return (u32)snprintf(buf, cap, "%s v%u, %04x // %c%04x", name, r[0], (u32)(unit + targ), sign, mag);
        case DF_21s: return (u32)snprintf(buf, cap, "%s v%u, #int %d // #%x", name, r[0], (i32)in->lit, (u16)in->lit);
        case DF_21h:
            if (in->op == 0x15)
                return (u32)snprintf(buf, cap, "%s v%u, #int %d // #%x", name, r[0], (i32)in->lit, (u16)((u64)in->lit >> 16));
            return (u32)snprintf(buf, cap, "%s v%u, #long %lld // #%x", name, r[0], (long long)in->lit, (u16)((u64)in->lit >> 48));
        case DF_21c: case DF_31c: return (u32)snprintf(buf, cap, "%s v%u, %s", name, r[0], idx);
        case DF_23x: return (u32)snprintf(buf, cap, "%s v%u, v%u, v%u", name, r[0], r[1], r[2]);
        case DF_22b: return (u32)snprintf(buf, cap, "%s v%u, v%u, #int %d // #%02x", name, r[0], r[1], (i32)in->lit, (u8)in->lit);
        case DF_22t:
            return (u32)snprintf(buf, cap, "%s v%u, v%u, %04x // %c%04x", name, r[0], r[1], (u32)(unit + targ), sign, mag);
        case DF_22s: return (u32)snprintf(buf, cap, "%s v%u, v%u, #int %d // #%04x", name, r[0], r[1], (i32)in->lit, (u16)in->lit);
        case DF_22c: return (u32)snprintf(buf, cap, "%s v%u, v%u, %s", name, r[0], r[1], idx);
        case DF_30t: return (u32)snprintf(buf, cap, "%s #%08x", name, (u32)targ);
        case DF_31i: {
            const u32 bits = (u32)in->lit;
            float x;
            memcpy(&x, &bits, 4);
            if (x != x) return (u32)snprintf(buf, cap, "%s v%u, #float nan // #%08x", name, r[0], bits);   // no sign, as dexdump
            return (u32)snprintf(buf, cap, "%s v%u, #float %g // #%08x", name, r[0], (double)x, bits);
        }
        case DF_31t: return (u32)snprintf(buf, cap, "%s v%u, %08x // +%08x", name, r[0], (u32)(unit + targ), (u32)targ);
        case DF_35c: case DF_45cc: case DF_3rc: case DF_4rcc: {
            u32 n = (u32)snprintf(buf, cap, "%s {", name);
            const u32 count = in->range ? in->range_count : in->nregs;
            for (u32 i = 0; i < count && n < cap; ++i)
                n += (u32)snprintf(buf + n, cap - n, i ? ", v%u" : "v%u", in->range ? in->range_first + i : r[i]);
            if (n < cap) n += (u32)snprintf(buf + n, cap - n, "}, %s", idx);
            return n < cap ? n : cap - 1;
        }
        case DF_51l: {
            double x;
            memcpy(&x, &in->lit, 8);
            if (x != x) return (u32)snprintf(buf, cap, "%s v%u, #double nan // #%016llx", name, r[0], (unsigned long long)in->lit);
            return (u32)snprintf(buf, cap, "%s v%u, #double %g // #%016llx", name, r[0], x, (unsigned long long)in->lit);
        }
        default: return (u32)snprintf(buf, cap, "%s", name);
    }
}
