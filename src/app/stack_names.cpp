#include "app/stack_names.h"
#include "arch/x86_ops.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
constexpr i32 SP_UNKNOWN = 0x7FFFFFFF;

struct SpCache {
    const Analysis* an = nullptr;
    u32 func = NONE;
    Vec<i32> block_sp = {}; // sp - entry sp at each block start of the function (SP_UNKNOWN: not reached)
    ~SpCache() { vec_free(&block_sp); }
};
}  // namespace

static thread_local SpCache s_sp;

// Effect of one instruction on sp (entry relative); `fp` = frame register value - entry sp (or SP_UNKNOWN).
static i32 sp_step(const X86Ins& in, i32 sp, u8 fp_reg, i32 fp, u32 ptr) {
    if (sp == SP_UNKNOWN && in.kind != X86K_LEAVE && in.kind != X86K_MOV && in.kind != X86K_LEA) return SP_UNKNOWN;
    const X86Op& d = in.ops[0];
    const X86Op& s = in.ops[1];
    const bool two = in.visible >= 2;
    const bool to_sp = d.type == XOP_REG && d.reg == GPR_SP;
    switch (in.kind) {
        case X86K_PUSH: case X86K_PUSHF: return sp - (i32)(in.op_size ? in.op_size : ptr);
        case X86K_POP: case X86K_POPF: return sp + (i32)(in.op_size ? in.op_size : ptr);
        case X86K_PUSHA: return sp - (i32)ptr * 8;
        case X86K_POPA: return sp + (i32)ptr * 8;
        case X86K_ADD: case X86K_SUB:
            if (two && to_sp) return s.type == XOP_IMM ? sp + (in.kind == X86K_ADD ? 1 : -1) * (i32)(i64)s.imm : SP_UNKNOWN;
            break;
        case X86K_LEA:
            if (two && to_sp && s.index == GPR_NONE) {
                if (s.base == GPR_SP && sp != SP_UNKNOWN) return sp + (i32)s.disp;
                if (s.base == fp_reg && fp != SP_UNKNOWN) return fp + (i32)s.disp;
                return SP_UNKNOWN;
            }
            break;
        case X86K_MOV:
            if (two && to_sp) return s.type == XOP_REG && s.reg == fp_reg && fp != SP_UNKNOWN ? fp : SP_UNKNOWN;
            break;
        case X86K_LEAVE: return fp != SP_UNKNOWN ? fp + (i32)ptr : SP_UNKNOWN;
        case X86K_CALL: case X86K_RET: case X86K_JMP: case X86K_JCC: return sp;
        default: break;
    }
    return sp == SP_UNKNOWN || x86_writes_gpr(&in, GPR_SP) ? SP_UNKNOWN : sp;
}

// sp at each block start, propagated from the entry block over the function's edges.
static void build(const Analysis* a, u32 f) {
    const Func& fn = a->funcs[f];
    const Image* img = &a->prog->img;
    const Frame* fr = an_frame_of(a, f);
    const u8 fp_reg = fr ? fr->frame_reg : (u8)GPR_NONE;
    const i32 fp = fr && fr->frame_reg != GPR_NONE ? fr->frame_reg_offset : SP_UNKNOWN;
    const u32 ptr = img->arch == ARCH_X64 ? 8 : img->arch == ARCH_X86_16 ? 2 : 4;
    s_sp.an = a;
    s_sp.func = f;
    s_sp.block_sp.count = 0;
    for (u32 i = 0; i < fn.block_count; ++i)
        if (!vec_push(&s_sp.block_sp, SP_UNKNOWN)) { s_sp.func = NONE; return; }
    if (fn.entry_block < fn.first_block || fn.entry_block - fn.first_block >= fn.block_count) return;
    u32 stack[256];
    u32 depth = 0;
    s_sp.block_sp.data[fn.entry_block - fn.first_block] = 0;
    stack[depth++] = fn.entry_block;
    while (depth) {
        const u32 b = stack[--depth];
        const Block& bl = a->blocks[b];
        i32 sp = s_sp.block_sp.data[b - fn.first_block];
        for (u32 k = 0; k < bl.insn_count && sp != SP_UNKNOWN; ++k) {
            X86Ins in;
            if (!x86_decode_at(img, a->insns[bl.first_insn + k].rva, &in)) { sp = SP_UNKNOWN; break; }
            sp = sp_step(in, sp, fp_reg, fp, ptr);
        }
        if (sp == SP_UNKNOWN) continue;
        for (u32 e = 0; e < bl.edge_count; ++e) {
            const u32 to = a->edges[bl.first_edge + e].to;
            if (to < fn.first_block || to - fn.first_block >= fn.block_count) continue;
            i32& in_sp = s_sp.block_sp.data[to - fn.first_block];
            if (in_sp != SP_UNKNOWN || depth == ARRAY_COUNT(stack)) continue;
            in_sp = sp;
            stack[depth++] = to;
        }
    }
}

const char* stack_operand_name(const Database* db, const Analysis* a, Rva insn, u8 operand, char* buf, u32 cap) {
    if (!db || !cap || (!db->tables[UT_STACKVAR].count && !db->tables[UT_VARNAME].count)) return nullptr;
    const u32 f = an_func_containing(a, insn);
    if (f == NONE) return nullptr;
    const Rva start = a->funcs[f].start;
    // Quick out: no stack variable or decompiler variable name in this function.
    bool any = false;
    static const u8 tables[] = { UT_STACKVAR, UT_VARNAME };
    for (u8 tb : tables) {
        const u32 lb = db_lower_bound(db, tb, start);
        any |= lb < db->tables[tb].count && db->tables[tb].data[lb].rva == start;
    }
    if (!any) return nullptr;
    const Image* img = &a->prog->img;
    X86Ins in;
    if (!x86_decode_at(img, insn, &in) || operand >= in.visible) return nullptr;
    const X86Op& o = in.ops[operand];
    if (o.type != XOP_MEM || o.index != GPR_NONE || o.seg != XSEG_NONE) return nullptr;
    const Frame* fr = an_frame_of(a, f);
    i32 base;
    if (o.base == GPR_SP) {
        if (s_sp.an != a || s_sp.func != f) build(a, f);
        if (s_sp.func != f) return nullptr;
        // The block holding insn (blocks of a function are sorted by start), then forward to it.
        const Func& fn = a->funcs[f];
        u32 b = NONE;
        for (u32 i = 0; i < fn.block_count; ++i) {
            const Block& bl = a->blocks[fn.first_block + i];
            if (insn >= bl.start && insn < bl.start + bl.size) { b = i; break; }
        }
        if (b == NONE) return nullptr;
        const Block& bl = a->blocks[fn.first_block + b];
        i32 sp = s_sp.block_sp.data[b];
        const u8 fp_reg = fr ? fr->frame_reg : (u8)GPR_NONE;
        const i32 fp = fr && fr->frame_reg != GPR_NONE ? fr->frame_reg_offset : SP_UNKNOWN;
        const u32 ptr = img->arch == ARCH_X64 ? 8 : img->arch == ARCH_X86_16 ? 2 : 4;
        for (u32 k = 0; k < bl.insn_count && sp != SP_UNKNOWN; ++k) {
            const Rva r = a->insns[bl.first_insn + k].rva;
            if (r >= insn) break;
            X86Ins x;
            if (!x86_decode_at(img, r, &x)) { sp = SP_UNKNOWN; break; }
            sp = sp_step(x, sp, fp_reg, fp, ptr);
        }
        if (sp == SP_UNKNOWN) return nullptr;
        base = sp;
    } else if (fr && fr->frame_reg != GPR_NONE && o.base == fr->frame_reg) {
        base = fr->frame_reg_offset;
    } else {
        return nullptr;
    }
    const i64 off = (i64)base + o.disp;
    if (off < INT32_MIN || off > INT32_MAX) return nullptr;
    // The Stack frame panel's name, else the decompiler's rename of the whole slot (key "s<offset>").
    const UserRec* r = db_stack_var(db, start, (i32)off);
    const char* name = r && r->v0 ? db_str(db, r->v0) : nullptr;
    if (!name) {
        char key[24];
        snprintf(key, sizeof(key), "s%d", (i32)off);
        name = db_var_name(db, start, key);
    }
    if (!name) return nullptr;
    snprintf(buf, cap, "%s", name);
    return buf;
}
