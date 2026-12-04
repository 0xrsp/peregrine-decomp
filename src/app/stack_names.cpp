#include "app/stack_names.h"
#include "arch/arm32.h"
#include "arch/arm64.h"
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

static u32 popcount16_sn(u16 m) {
    u32 n = 0;
    while (m) { m &= (u16)(m - 1); ++n; }
    return n;
}

static bool a64_is_sp_sn(const Arm64Operand& o) {
    return o.kind == A64O_REG && (o.reg_class == A64R_SP || o.reg_class == A64R_WSP);
}

static bool a64_is_gpr_sn(const Arm64Operand& o, u8 r) {
    return o.kind == A64O_REG && (o.reg_class == A64R_X || o.reg_class == A64R_W) && o.reg == r;
}

static i32 sp_step_arm64(const Arm64Insn& ai, i32 sp, u8 fp_reg, i32 fp) {
    for (u32 i = 0; i < ai.nops; ++i) {
        const Arm64Operand& o = ai.ops[i];
        if (o.kind == A64O_MEM && (o.reg_class == A64R_SP || o.reg_class == A64R_WSP) &&
            (o.addr_mode == A64M_PRE || o.addr_mode == A64M_POST))
            return sp == SP_UNKNOWN ? SP_UNKNOWN : (i32)((i64)sp + o.imm);
    }
    if ((ai.op == A64_ADD || ai.op == A64_SUB || ai.op == A64_ADDS || ai.op == A64_SUBS) &&
        ai.nops >= 3 && a64_is_sp_sn(ai.ops[0])) {
        if (ai.ops[2].kind != A64O_IMM) return SP_UNKNOWN;
        const i64 sign = (ai.op == A64_ADD || ai.op == A64_ADDS) ? 1 : -1;
        const i64 val = (ai.ops[2].shift == A64SH_LSL && ai.ops[2].shift_amt == 12 && ai.ops[2].imm >= 0 && ai.ops[2].imm < 0x1000)
                      ? (ai.ops[2].imm << 12) : ai.ops[2].imm;
        if (a64_is_sp_sn(ai.ops[1]) && sp != SP_UNKNOWN) return (i32)((i64)sp + sign * val);
        if (fp_reg != GPR_NONE && a64_is_gpr_sn(ai.ops[1], fp_reg) && fp != SP_UNKNOWN) return (i32)((i64)fp + sign * val);
        return SP_UNKNOWN;
    }
    if (ai.op == A64_MOV && ai.nops >= 2 && a64_is_sp_sn(ai.ops[0])) {
        if (fp_reg != GPR_NONE && a64_is_gpr_sn(ai.ops[1], fp_reg) && fp != SP_UNKNOWN) return fp;
        return SP_UNKNOWN;
    }
    if (ai.nops >= 1 && ai.mem_access != MEM_WRITE && a64_is_sp_sn(ai.ops[0]) &&
        ai.op != A64_CMP && ai.op != A64_CMN && ai.op != A64_TST)
        return SP_UNKNOWN;
    return sp;
}

static bool a32_is_gpr_sn(const Arm32Operand& o, u8 r) {
    return o.kind == A32O_REG && o.reg_class == A32R_GPR && o.reg == r;
}

static i32 sp_step_arm32(const Arm32Insn& ai, i32 sp, u8 fp_reg, i32 fp) {
    if (ai.cond != A32C_AL) return sp;
    if (ai.op == A32_PUSH || ai.op == A32_POP) {
        if (sp == SP_UNKNOWN) return SP_UNKNOWN;
        const i32 delta = (i32)(popcount16_sn(ai.reglist) * 4u);
        return sp + (ai.op == A32_PUSH ? -delta : delta);
    }
    if (ai.op == A32_VPUSH || ai.op == A32_VPOP) {
        if (sp == SP_UNKNOWN || ai.nops == 0 || ai.ops[0].kind != A32O_REGLIST) return sp;
        const u32 es = ai.ops[0].reg_class == A32R_D ? 8u : 4u;
        const i32 delta = (i32)((u32)ai.ops[0].shift_amt * es);
        return sp + (ai.op == A32_VPUSH ? -delta : delta);
    }
    if ((ai.op == A32_STM || ai.op == A32_LDM) && ai.writeback && ai.nops >= 1 &&
        (a32_is_gpr_sn(ai.ops[0], 13) || (ai.ops[0].kind == A32O_MEM && ai.ops[0].reg_class == A32R_GPR && ai.ops[0].reg == 13))) {
        if (sp == SP_UNKNOWN) return SP_UNKNOWN;
        const i32 delta = (i32)(popcount16_sn(ai.reglist) * 4u);
        const u8 am = ai.ops[0].addr_mode;
        return sp + ((am == A32M_DB || am == A32M_DA) ? -delta : delta);
    }
    for (u32 i = 0; i < ai.nops; ++i) {
        const Arm32Operand& o = ai.ops[i];
        if (o.kind == A32O_MEM && o.reg_class == A32R_GPR && o.reg == 13 &&
            (o.addr_mode == A32M_PRE || o.addr_mode == A32M_POST))
            return sp == SP_UNKNOWN ? SP_UNKNOWN : (i32)((i64)sp + o.imm);
    }
    if ((ai.op == A32_ADD || ai.op == A32_SUB) && ai.nops >= 2 && a32_is_gpr_sn(ai.ops[0], 13)) {
        const Arm32Operand& src = ai.nops >= 3 ? ai.ops[1] : ai.ops[0];
        const Arm32Operand& rhs = ai.nops >= 3 ? ai.ops[2] : ai.ops[1];
        if (rhs.kind != A32O_IMM) return SP_UNKNOWN;
        const i64 sign = ai.op == A32_ADD ? 1 : -1;
        if (a32_is_gpr_sn(src, 13) && sp != SP_UNKNOWN) return (i32)((i64)sp + sign * rhs.imm);
        if (fp_reg < 16 && a32_is_gpr_sn(src, fp_reg) && fp != SP_UNKNOWN) return (i32)((i64)fp + sign * rhs.imm);
        return SP_UNKNOWN;
    }
    if (ai.op == A32_MOV && ai.nops >= 2 && a32_is_gpr_sn(ai.ops[0], 13)) {
        if (fp_reg < 16 && a32_is_gpr_sn(ai.ops[1], fp_reg) && fp != SP_UNKNOWN) return fp;
        return SP_UNKNOWN;
    }
    if (ai.nops >= 1 && ai.mem_access != MEM_WRITE && a32_is_gpr_sn(ai.ops[0], 13) &&
        ai.op != A32_CMP && ai.op != A32_CMN && ai.op != A32_TST && ai.op != A32_TEQ)
        return SP_UNKNOWN;
    return sp;
}

// sp at each block start, propagated from the entry block over the function's edges.
static void build(const Analysis* a, u32 f) {
    const Func& fn = a->funcs[f];
    const Image* img = &a->prog->img;
    const Frame* fr = an_frame_of(a, f);
    const u8 fp_reg = fr ? fr->frame_reg : (u8)GPR_NONE;
    const i32 fp = fr && fr->frame_reg != GPR_NONE ? fr->frame_reg_offset : SP_UNKNOWN;
    const u32 ptr = image_ptr_size(img);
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
        const bool thumb = img->arch == ARCH_ARM32 && an_isa_at(a, bl.start) == ISA_THUMB;
        u8 it_state = 0;
        for (u32 k = 0; k < bl.insn_count && sp != SP_UNKNOWN; ++k) {
            const Rva r = a->insns[bl.first_insn + k].rva;
            if (img->arch == ARCH_ARM64) {
                const u32 left = r < img->mem_size ? img->mem_size - r : 0;
                Arm64Insn ai;
                if (!left || !arm64_decode_full(img->mem + r, left < 4 ? left : 4, img->base + r, &ai)) { sp = SP_UNKNOWN; break; }
                sp = sp_step_arm64(ai, sp, fp_reg, fp);
            } else if (img->arch == ARCH_ARM32) {
                const u32 left = r < img->mem_size ? img->mem_size - r : 0;
                Arm32Insn ai;
                if (!left || !arm32_decode_full(img->mem + r, left < 4 ? left : 4, img->base + r, thumb, &ai, &it_state)) { sp = SP_UNKNOWN; break; }
                sp = sp_step_arm32(ai, sp, fp_reg, fp);
            } else {
                X86Ins in;
                if (!x86_decode_at(img, r, &in)) { sp = SP_UNKNOWN; break; }
                sp = sp_step(in, sp, fp_reg, fp, ptr);
            }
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

static i32 sp_at_insn(const Analysis* a, u32 f, Rva insn, const Frame* fr) {
    if (s_sp.an != a || s_sp.func != f) build(a, f);
    if (s_sp.func != f) return SP_UNKNOWN;
    const Func& fn = a->funcs[f];
    const Image* img = &a->prog->img;
    u32 b = NONE;
    for (u32 i = 0; i < fn.block_count; ++i) {
        const Block& bl = a->blocks[fn.first_block + i];
        if (insn >= bl.start && insn < bl.start + bl.size) { b = i; break; }
    }
    if (b == NONE) return SP_UNKNOWN;
    const Block& bl = a->blocks[fn.first_block + b];
    i32 sp = s_sp.block_sp.data[b];
    const u8 fp_reg = fr ? fr->frame_reg : (u8)GPR_NONE;
    const i32 fp = fr && fr->frame_reg != GPR_NONE ? fr->frame_reg_offset : SP_UNKNOWN;
    const u32 ptr = image_ptr_size(img);
    const bool thumb = img->arch == ARCH_ARM32 && an_isa_at(a, bl.start) == ISA_THUMB;
    u8 it_state = 0;
    for (u32 k = 0; k < bl.insn_count && sp != SP_UNKNOWN; ++k) {
        const Rva r = a->insns[bl.first_insn + k].rva;
        if (r >= insn) break;
        if (img->arch == ARCH_ARM64) {
            const u32 left = r < img->mem_size ? img->mem_size - r : 0;
            Arm64Insn ai;
            if (!left || !arm64_decode_full(img->mem + r, left < 4 ? left : 4, img->base + r, &ai)) return SP_UNKNOWN;
            sp = sp_step_arm64(ai, sp, fp_reg, fp);
        } else if (img->arch == ARCH_ARM32) {
            const u32 left = r < img->mem_size ? img->mem_size - r : 0;
            Arm32Insn ai;
            if (!left || !arm32_decode_full(img->mem + r, left < 4 ? left : 4, img->base + r, thumb, &ai, &it_state)) return SP_UNKNOWN;
            sp = sp_step_arm32(ai, sp, fp_reg, fp);
        } else {
            X86Ins x;
            if (!x86_decode_at(img, r, &x)) return SP_UNKNOWN;
            sp = sp_step(x, sp, fp_reg, fp, ptr);
        }
    }
    return sp;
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
    const Frame* fr = an_frame_of(a, f);
    i32 base = SP_UNKNOWN;
    i64 disp = 0;

    if (img->arch == ARCH_ARM64) {
        if (insn >= img->mem_size) return nullptr;
        const u32 left = img->mem_size - insn;
        Arm64Insn ai;
        if (!arm64_decode_full(img->mem + insn, left < 4 ? left : 4, img->base + insn, &ai)) return nullptr;
        const Arm64Operand* mo = operand < ai.nops && ai.ops[operand].kind == A64O_MEM ? &ai.ops[operand] : nullptr;
        if (!mo) {
            for (u32 k = 0; k < ai.nops; ++k)
                if (ai.ops[k].kind == A64O_MEM) { mo = &ai.ops[k]; break; }
        }
        if (!mo || mo->idx_reg != 0xFF || mo->addr_mode == A64M_LITERAL) return nullptr;
        disp = mo->addr_mode == A64M_POST ? 0 : mo->imm;
        if (mo->reg_class == A64R_SP || mo->reg_class == A64R_WSP) {
            base = sp_at_insn(a, f, insn, fr);
            if (base == SP_UNKNOWN) return nullptr;
        } else if (fr && fr->frame_reg != GPR_NONE && (mo->reg_class == A64R_X || mo->reg_class == A64R_W) &&
                   mo->reg == fr->frame_reg) {
            base = fr->frame_reg_offset;
        } else {
            return nullptr;
        }
    } else if (img->arch == ARCH_ARM32) {
        if (insn >= img->mem_size) return nullptr;
        const u32 left = img->mem_size - insn;
        Arm32Insn ai;
        if (!arm32_decode_full(img->mem + insn, left < 4 ? left : 4, img->base + insn, an_isa_at(a, insn) == ISA_THUMB, &ai))
            return nullptr;
        const Arm32Operand* mo = operand < ai.nops && ai.ops[operand].kind == A32O_MEM ? &ai.ops[operand] : nullptr;
        if (!mo) {
            for (u32 k = 0; k < ai.nops; ++k)
                if (ai.ops[k].kind == A32O_MEM) { mo = &ai.ops[k]; break; }
        }
        if (!mo || mo->idx_reg != 0xFF || mo->addr_mode == A32M_LITERAL || mo->reg_class != A32R_GPR) return nullptr;
        disp = mo->addr_mode == A32M_POST ? 0 : mo->imm;
        if (mo->reg == 13) {
            base = sp_at_insn(a, f, insn, fr);
            if (base == SP_UNKNOWN) return nullptr;
        } else if (fr && fr->frame_reg != GPR_NONE && mo->reg == fr->frame_reg) {
            base = fr->frame_reg_offset;
        } else {
            return nullptr;
        }
    } else if (arch_is_x86(img->arch)) {
        X86Ins in;
        if (!x86_decode_at(img, insn, &in) || operand >= in.visible) return nullptr;
        const X86Op& o = in.ops[operand];
        if (o.type != XOP_MEM || o.index != GPR_NONE || o.seg != XSEG_NONE) return nullptr;
        disp = o.disp;
        if (o.base == GPR_SP) {
            base = sp_at_insn(a, f, insn, fr);
            if (base == SP_UNKNOWN) return nullptr;
        } else if (fr && fr->frame_reg != GPR_NONE && o.base == fr->frame_reg) {
            base = fr->frame_reg_offset;
        } else {
            return nullptr;
        }
    } else {
        return nullptr;
    }
    const i64 off = (i64)base + disp;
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
