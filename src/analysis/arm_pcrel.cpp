// ARM64 and ARM32/Thumb-2 PC-relative address resolution (runs on sorted instructions in build_cfg, right
// alongside x86 resolve_pic). Resolves multi-instruction address formation into Insn.target so xrefs, strings,
// GOT/IAT slots, and PLT / Mach-O / PE import thunks work uniformly with x86-64 RIP-relative operands.
#include "analysis/internal.h"
#include "arch/arm32.h"
#include "arch/arm64.h"
#include <string.h>

namespace {

bool is_import_slot(const Builder* b, Rva slot) {
    if (slot == RVA_NONE) return false;
    const Image* img = b->img;
    if (img->iat_size && slot >= img->iat_rva && slot - img->iat_rva < img->iat_size) return true;
    const Symbol* s = program_symbol_at(b->prog, slot);
    return s && s->kind == SYM_IMPORT;
}

bool block_boundary(const Insn* insns, const u8* bytes, u32 i) {
    if (i == 0) return true;
    const Insn& prev = insns[i - 1];
    const Rva rva = insns[i].rva;
    if (prev.rva + prev.len != rva || flow_ends_block(prev.flow)) return true;
    return (bytes[rva] & BF_BLOCK_START) != 0;
}

void mark_literal_data(Builder* b, Rva lit_rva, u32 size) {
    const Image* img = b->img;
    if (lit_rva == RVA_NONE || lit_rva >= img->mem_size || size > img->mem_size - lit_rva) return;
    if (!image_is_exec(img, lit_rva)) return;
    for (u32 k = 0; k < size; ++k)
        if (b->bytes[lit_rva + k] & (BF_CODE | BF_CODE_TAIL)) return;
    for (u32 k = 0; k < size; ++k) b->bytes[lit_rva + k] |= BF_DATA;
}

// ---- ARM64 -----------------------------------------------------------------------------------------

enum A64RegKind : u8 {
    A64RK_NONE = 0,
    A64RK_PAGE,     // ADRP Xd, page
    A64RK_ADDR,     // ADR Xd, va  or  ADRP+ADD  or  addr+imm
    A64RK_SLOT,     // LDR Xd, [slot_va]  or  LDR Xd, literal
};

struct A64RegState {
    u8 kind;        // A64RegKind
    u64 va;         // page VA (PAGE), exact VA (ADDR), or slot VA (SLOT)
    u32 src_insn;   // index of the defining ADRP/ADR/LDR in b->insns, or NONE
    Rva slot_rva;   // SLOT: RVA of memory slot in image
    u64 deref_va;   // SLOT: 64-bit value read from slot_rva, or ~0ull
    u8 is_literal;  // SLOT: 1 if loaded from PC-relative literal pool
};

bool a64_is_load_op(u16 op) {
    switch (op) {
        case A64_LDR: case A64_LDRB: case A64_LDRH: case A64_LDRSB: case A64_LDRSH: case A64_LDRSW:
        case A64_LDUR: case A64_LDURB: case A64_LDURH: case A64_LDURSB: case A64_LDURSH: case A64_LDURSW:
        case A64_LDP: case A64_LDPSW: case A64_LDNP:
        case A64_LDAR: case A64_LDARB: case A64_LDARH:
        case A64_LDAXR: case A64_LDAXRB: case A64_LDAXRH:
        case A64_LDXR: case A64_LDXRB: case A64_LDXRH:
            return true;
        default:
            return false;
    }
}

bool a64_is_store_op(u16 op) {
    switch (op) {
        case A64_STR: case A64_STRB: case A64_STRH:
        case A64_STUR: case A64_STURB: case A64_STURH:
        case A64_STP: case A64_STNP:
        case A64_STLR: case A64_STLRB: case A64_STLRH:
        case A64_STLXR: case A64_STLXRB: case A64_STLXRH:
        case A64_STXR: case A64_STXRB: case A64_STXRH:
            return true;
        default:
            return false;
    }
}

bool a64_is_pair_load(u16 op) {
    return op == A64_LDP || op == A64_LDPSW || op == A64_LDNP;
}

bool a64_is_status_store(u16 op) {
    return op == A64_STLXR || op == A64_STLXRB || op == A64_STLXRH ||
           op == A64_STXR || op == A64_STXRB || op == A64_STXRH;
}

bool a64_is_no_dst_op(u16 op) {
    switch (op) {
        case A64_B: case A64_BL: case A64_B_COND: case A64_CBZ: case A64_CBNZ: case A64_TBZ: case A64_TBNZ:
        case A64_BR: case A64_BLR: case A64_RET: case A64_ERET:
        case A64_BRAA: case A64_BRAB: case A64_BLRAA: case A64_BLRAB: case A64_RETAA: case A64_RETAB:
        case A64_SVC: case A64_HVC: case A64_SMC: case A64_BRK: case A64_HLT: case A64_UDF:
        case A64_NOP: case A64_HINT: case A64_BTI: case A64_PACIASP: case A64_PACIBSP:
        case A64_AUTIASP: case A64_AUTIBSP: case A64_DMB: case A64_DSB: case A64_ISB: case A64_CLREX:
        case A64_MSR: case A64_SYS: case A64_CMP: case A64_CMN: case A64_TST:
        case A64_CCMP: case A64_CCMN: case A64_PRFM:
        case A64_FCMP: case A64_FCMPE: case A64_FCCMP: case A64_FCCMPE:
            return true;
        default:
            return a64_is_store_op(op) && !a64_is_status_store(op);
    }
}

int a64_find_mem_op(const Arm64Insn& ai) {
    for (u32 k = 0; k < ai.nops && k < 5; ++k)
        if (ai.ops[k].kind == A64O_MEM) return (int)k;
    return -1;
}

void a64_clobber_call(A64RegState regs[31]) {
    for (u32 r = 0; r <= 18; ++r) regs[r].kind = A64RK_NONE;
    regs[30].kind = A64RK_NONE;
}

void a64_step(Builder* b, u32 i, A64RegState regs[31]) {
    const Image* img = b->img;
    Insn* insns = b->insns.data;
    Insn& in = insns[i];
    if (in.rva >= img->mem_size || img->mem_size - in.rva < 4) return;
    Arm64Insn ai;
    if (!arm64_decode_full(img->mem + in.rva, 4, img->base + in.rva, &ai)) return;

    auto invalidate_gpr = [&](const Arm64Operand& op) {
        if (op.kind == A64O_REG && (op.reg_class == A64R_X || op.reg_class == A64R_W) && op.reg < 31)
            regs[op.reg].kind = A64RK_NONE;
    };

    switch (ai.op) {
        case A64_ADRP: {
            if (ai.nops >= 2 && ai.ops[0].kind == A64O_REG && ai.ops[0].reg_class == A64R_X && ai.ops[0].reg < 31) {
                const u64 page_va = ai.target != ~0ull ? ai.target : (u64)ai.ops[1].imm;
                regs[ai.ops[0].reg] = { A64RK_PAGE, page_va, i, RVA_NONE, ~0ull, 0 };
            }
            return;
        }
        case A64_ADR: {
            if (ai.nops >= 2 && ai.ops[0].kind == A64O_REG && ai.ops[0].reg_class == A64R_X && ai.ops[0].reg < 31) {
                const u64 target_va = ai.target != ~0ull ? ai.target : (u64)ai.ops[1].imm;
                regs[ai.ops[0].reg] = { A64RK_ADDR, target_va, i, RVA_NONE, ~0ull, 0 };
            }
            return;
        }
        case A64_ADD:
        case A64_SUB: {
            if (ai.nops >= 3 && ai.ops[0].kind == A64O_REG && ai.ops[0].reg_class == A64R_X && ai.ops[0].reg < 31) {
                const u8 xd = ai.ops[0].reg;
                if (ai.ops[1].kind == A64O_REG && ai.ops[1].reg_class == A64R_X && ai.ops[1].reg < 31 &&
                    ai.ops[2].kind == A64O_IMM) {
                    const A64RegState src = regs[ai.ops[1].reg];
                    if (src.kind == A64RK_PAGE || src.kind == A64RK_ADDR) {
                        u64 imm = (u64)ai.ops[2].imm;
                        if (ai.ops[2].shift == A64SH_LSL && ai.ops[2].shift_amt > 0 && ai.ops[2].shift_amt < 64 &&
                            imm < 4096 && imm != 0)
                            imm <<= ai.ops[2].shift_amt;
                        const u64 target_va = ai.op == A64_ADD ? src.va + imm : src.va - imm;
                        const Rva rva = image_rva(img, target_va);
                        if (rva != RVA_NONE) {
                            in.target = rva;
                            if (src.kind == A64RK_PAGE && src.src_insn != NONE)
                                insns[src.src_insn].target = RVA_NONE;
                        }
                        regs[xd] = { A64RK_ADDR, target_va, i, RVA_NONE, ~0ull, 0 };
                        return;
                    }
                }
                regs[xd].kind = A64RK_NONE;
                return;
            }
            if (ai.nops >= 1) invalidate_gpr(ai.ops[0]);
            return;
        }
        case A64_MOV: {
            if (ai.nops >= 2 && ai.ops[0].kind == A64O_REG && ai.ops[0].reg_class == A64R_X && ai.ops[0].reg < 31) {
                if (ai.ops[1].kind == A64O_REG && ai.ops[1].reg_class == A64R_X && ai.ops[1].reg < 31)
                    regs[ai.ops[0].reg] = regs[ai.ops[1].reg];
                else
                    regs[ai.ops[0].reg].kind = A64RK_NONE;
                return;
            }
            if (ai.nops >= 1) invalidate_gpr(ai.ops[0]);
            return;
        }
        case A64_ORR: {
            // Canonical `ORR Xd, XZR, Xm` is a register move.
            if (ai.nops >= 3 && ai.ops[0].kind == A64O_REG && ai.ops[0].reg_class == A64R_X && ai.ops[0].reg < 31 &&
                ai.ops[1].kind == A64O_REG && ai.ops[1].reg_class == A64R_X && ai.ops[1].reg == 31 &&
                ai.ops[2].kind == A64O_REG && ai.ops[2].reg_class == A64R_X && ai.ops[2].reg < 31 &&
                ai.ops[2].shift == A64SH_NONE) {
                regs[ai.ops[0].reg] = regs[ai.ops[2].reg];
                return;
            }
            if (ai.nops >= 1) invalidate_gpr(ai.ops[0]);
            return;
        }
        case A64_BR:
        case A64_BLR:
        case A64_BRAA:
        case A64_BRAB:
        case A64_BLRAA:
        case A64_BLRAB: {
            if (ai.nops >= 1 && ai.ops[0].kind == A64O_REG && ai.ops[0].reg_class == A64R_X && ai.ops[0].reg < 31) {
                const A64RegState& st = regs[ai.ops[0].reg];
                if (st.kind == A64RK_SLOT && st.slot_rva != RVA_NONE) {
                    if (st.is_literal && !is_import_slot(b, st.slot_rva) && st.deref_va != ~0ull) {
                        const Rva dt = image_rva(img, st.deref_va);
                        if (dt != RVA_NONE && !(dt & 3u) && image_is_exec(img, dt))
                            in.target = dt;
                        else
                            in.target = st.slot_rva;
                    } else {
                        in.target = st.slot_rva;
                    }
                } else if (st.kind == A64RK_ADDR) {
                    const Rva t = image_rva(img, st.va);
                    if (t != RVA_NONE) in.target = t;
                }
                if (in.flow == FLOW_CALL_IND && in.target != RVA_NONE && is_noreturn_target(b, in.target))
                    in.flow = FLOW_CALL_NORET;
            }
            if (ai.op == A64_BLR || ai.op == A64_BLRAA || ai.op == A64_BLRAB) a64_clobber_call(regs);
            return;
        }
        case A64_BL:
            a64_clobber_call(regs);
            return;
        default:
            break;
    }

    // Loads (literal pool and base+imm via ADRP/ADR)
    if (a64_is_load_op(ai.op)) {
        const int mi = a64_find_mem_op(ai);
        const bool is_lit = (mi >= 0 && ai.ops[mi].addr_mode == A64M_LITERAL) ||
                            (ai.nops >= 2 && ai.ops[1].kind == A64O_ADDR);
        if (is_lit) {
            const u64 lit_va = ai.target != ~0ull ? ai.target
                             : mi >= 0            ? (u64)ai.ops[mi].imm
                                                  : (u64)ai.ops[1].imm;
            const Rva lit_rva = image_rva(img, lit_va);
            if (lit_rva != RVA_NONE) {
                in.target = lit_rva;
                const u32 lsz = ai.mem_size ? ai.mem_size
                              : (ai.ops[0].kind == A64O_REG && ai.ops[0].reg_class == A64R_X ? 8u : 4u);
                mark_literal_data(b, lit_rva, lsz);
            }
            if (ai.op == A64_LDR && ai.nops >= 1 && ai.ops[0].kind == A64O_REG && ai.ops[0].reg_class == A64R_X &&
                ai.ops[0].reg < 31 && lit_rva != RVA_NONE) {
                u64 dv = ~0ull;
                if (lit_rva + 8 <= img->mem_size) memcpy(&dv, img->mem + lit_rva, 8);
                regs[ai.ops[0].reg] = { A64RK_SLOT, lit_va, i, lit_rva, dv, 1 };
                return;
            }
            if (ai.nops >= 1) invalidate_gpr(ai.ops[0]);
            if (a64_is_pair_load(ai.op) && ai.nops >= 2) invalidate_gpr(ai.ops[1]);
            return;
        }
        if (mi >= 0) {
            const Arm64Operand& m = ai.ops[mi];
            if (m.idx_reg == 0xFF && m.reg_class == A64R_X && m.reg < 31) {
                const A64RegState base = regs[m.reg];
                if (base.kind == A64RK_PAGE || base.kind == A64RK_ADDR) {
                    const u64 eff_va = m.addr_mode == A64M_POST ? base.va : base.va + (u64)m.imm;
                    const Rva eff_rva = image_rva(img, eff_va);
                    if (eff_rva != RVA_NONE) {
                        in.target = eff_rva;
                        if (base.kind == A64RK_PAGE && base.src_insn != NONE)
                            insns[base.src_insn].target = RVA_NONE;
                    }
                    if (m.addr_mode == A64M_PRE || m.addr_mode == A64M_POST)
                        regs[m.reg] = { A64RK_ADDR, base.va + (u64)m.imm, i, RVA_NONE, ~0ull, 0 };
                    if ((ai.op == A64_LDR || ai.op == A64_LDUR) && ai.nops >= 1 && ai.ops[0].kind == A64O_REG &&
                        ai.ops[0].reg_class == A64R_X && ai.ops[0].reg < 31 && eff_rva != RVA_NONE) {
                        u64 dv = ~0ull;
                        if (eff_rva + 8 <= img->mem_size) memcpy(&dv, img->mem + eff_rva, 8);
                        regs[ai.ops[0].reg] = { A64RK_SLOT, eff_va, i, eff_rva, dv, 0 };
                        return;
                    }
                    if (ai.nops >= 1) invalidate_gpr(ai.ops[0]);
                    if (a64_is_pair_load(ai.op) && ai.nops >= 2) invalidate_gpr(ai.ops[1]);
                    return;
                }
                if (m.addr_mode == A64M_PRE || m.addr_mode == A64M_POST) regs[m.reg].kind = A64RK_NONE;
            }
        }
        if (ai.nops >= 1) invalidate_gpr(ai.ops[0]);
        if (a64_is_pair_load(ai.op) && ai.nops >= 2) invalidate_gpr(ai.ops[1]);
        return;
    }

    // Stores and PRFM
    if (a64_is_store_op(ai.op) || ai.op == A64_PRFM) {
        const int mi = a64_find_mem_op(ai);
        if (mi >= 0) {
            const Arm64Operand& m = ai.ops[mi];
            if (m.idx_reg == 0xFF && m.reg_class == A64R_X && m.reg < 31) {
                const A64RegState base = regs[m.reg];
                if (base.kind == A64RK_PAGE || base.kind == A64RK_ADDR) {
                    const u64 eff_va = m.addr_mode == A64M_POST ? base.va : base.va + (u64)m.imm;
                    const Rva eff_rva = image_rva(img, eff_va);
                    if (eff_rva != RVA_NONE) {
                        in.target = eff_rva;
                        if (base.kind == A64RK_PAGE && base.src_insn != NONE)
                            insns[base.src_insn].target = RVA_NONE;
                    }
                    if (m.addr_mode == A64M_PRE || m.addr_mode == A64M_POST)
                        regs[m.reg] = { A64RK_ADDR, base.va + (u64)m.imm, i, RVA_NONE, ~0ull, 0 };
                } else if (m.addr_mode == A64M_PRE || m.addr_mode == A64M_POST) {
                    regs[m.reg].kind = A64RK_NONE;
                }
            }
        }
        if (a64_is_status_store(ai.op) && ai.nops >= 1) invalidate_gpr(ai.ops[0]);
        return;
    }

    if (!a64_is_no_dst_op(ai.op) && ai.nops >= 1) invalidate_gpr(ai.ops[0]);
}

// ---- ARM32 / Thumb-2 -------------------------------------------------------------------------------

enum A32RegKind : u8 {
    A32RK_NONE = 0,
    A32RK_MOVW,     // MOVW Rd, #lo16
    A32RK_CONST,    // full 32-bit value (MOVW+MOVT, LDR literal, ADR, ADD/SUB const)
};

struct A32RegState {
    u8 kind;        // A32RegKind
    u8 cond;        // predicate under which the value was established
    u32 val;        // 16-bit (MOVW) or 32-bit (CONST) value
    u32 src_insn;   // defining instruction index in b->insns, or NONE
    Rva lit_rva;    // RVA of literal/GOT slot if loaded from memory, else RVA_NONE
};

bool a32_is_load_op(u16 op) {
    switch (op) {
        case A32_LDR: case A32_LDRB: case A32_LDRH: case A32_LDRSB: case A32_LDRSH: case A32_LDRD:
        case A32_LDREX: case A32_LDREXB: case A32_LDREXH: case A32_LDREXD:
            return true;
        default:
            return false;
    }
}

bool a32_is_store_op(u16 op) {
    switch (op) {
        case A32_STR: case A32_STRB: case A32_STRH: case A32_STRD:
        case A32_STREX: case A32_STREXB: case A32_STREXH: case A32_STREXD:
            return true;
        default:
            return false;
    }
}

bool a32_is_no_dst_op(u16 op) {
    switch (op) {
        case A32_B: case A32_BL: case A32_BLX: case A32_BX: case A32_BXJ:
        case A32_CBZ: case A32_CBNZ: case A32_TBB: case A32_TBH: case A32_IT:
        case A32_SVC: case A32_BKPT: case A32_UDF: case A32_HLT:
        case A32_NOP: case A32_HINT: case A32_DMB: case A32_DSB: case A32_ISB: case A32_CLREX:
        case A32_MSR: case A32_CMP: case A32_CMN: case A32_TST: case A32_TEQ:
        case A32_STM: case A32_PUSH: case A32_PLD:
        case A32_VSTR: case A32_VPUSH: case A32_VSTM: case A32_VCMP: case A32_VCMPE:
            return true;
        default:
            return a32_is_store_op(op) && op != A32_STREX && op != A32_STREXB && op != A32_STREXH && op != A32_STREXD;
    }
}

bool a32_cond_compat(u8 st_cond, u8 cur_cond) {
    return st_cond == A32C_AL || st_cond == cur_cond;
}

Rva a32_resolve_va(const Image* img, u32 va, bool exec_only) {
    if (va & 1u) {
        const Rva te = image_rva(img, va & ~1u);
        if (te != RVA_NONE && image_is_exec(img, te)) return te;
    }
    const Rva rva = image_rva(img, va);
    if (rva == RVA_NONE) return RVA_NONE;
    if (exec_only) return image_is_exec(img, rva) ? rva : RVA_NONE;
    return image_segment_at(img, rva) ? rva : RVA_NONE;
}

int a32_find_mem_op(const Arm32Insn& ai) {
    for (u32 k = 0; k < ai.nops && k < 5; ++k)
        if (ai.ops[k].kind == A32O_MEM) return (int)k;
    return -1;
}

void a32_clobber_call(A32RegState regs[16]) {
    for (u32 r = 0; r <= 3; ++r) regs[r].kind = A32RK_NONE;
    regs[12].kind = A32RK_NONE;
    regs[14].kind = A32RK_NONE;
}

void a32_step(Builder* b, u32 i, bool thumb, u8* it_state, A32RegState regs[16]) {
    const Image* img = b->img;
    Insn* insns = b->insns.data;
    Insn& in = insns[i];
    if (in.rva >= img->mem_size) return;
    const u32 avail = img->mem_size - in.rva < 4 ? img->mem_size - in.rva : 4;
    const u64 va = img->base + in.rva;
    Arm32Insn ai;
    if (!arm32_decode_full(img->mem + in.rva, avail, va, thumb, &ai, thumb ? it_state : nullptr)) return;

    const u32 pc_val = (u32)(va + (thumb ? 4u : 8u));

    auto invalidate_gpr = [&](const Arm32Operand& op) {
        if (op.kind == A32O_REG && op.reg_class == A32R_GPR && op.reg < 15)
            regs[op.reg].kind = A32RK_NONE;
    };

    switch (ai.op) {
        case A32_IT:
        case A32_NOP:
        case A32_HINT:
            return;

        case A32_MOVW: {
            if (ai.nops >= 2 && ai.ops[0].kind == A32O_REG && ai.ops[0].reg_class == A32R_GPR && ai.ops[0].reg < 15 &&
                ai.ops[1].kind == A32O_IMM) {
                regs[ai.ops[0].reg] = { A32RK_MOVW, ai.cond, (u32)ai.ops[1].imm & 0xFFFFu, i, RVA_NONE };
            }
            return;
        }
        case A32_MOVT: {
            if (ai.nops >= 2 && ai.ops[0].kind == A32O_REG && ai.ops[0].reg_class == A32R_GPR && ai.ops[0].reg < 15 &&
                ai.ops[1].kind == A32O_IMM) {
                const u8 rd = ai.ops[0].reg;
                if (regs[rd].kind == A32RK_MOVW && a32_cond_compat(regs[rd].cond, ai.cond)) {
                    const u32 full = (regs[rd].val & 0xFFFFu) | (((u32)ai.ops[1].imm & 0xFFFFu) << 16);
                    regs[rd] = { A32RK_CONST, ai.cond, full, i, RVA_NONE };
                    if (full != 0) {
                        const Rva rva = a32_resolve_va(img, full, false);
                        if (rva != RVA_NONE && (img->base != 0 || rva != 0)) in.target = rva;
                    }
                    return;
                }
                regs[rd].kind = A32RK_NONE;
            }
            return;
        }
        case A32_ADR: {
            if (ai.nops >= 2 && ai.ops[0].kind == A32O_REG && ai.ops[0].reg_class == A32R_GPR && ai.ops[0].reg < 15) {
                const u32 tva = ai.target != ~0ull ? (u32)ai.target : (u32)ai.ops[1].imm;
                regs[ai.ops[0].reg] = { A32RK_CONST, ai.cond, tva, i, RVA_NONE };
            }
            return;
        }
        case A32_MOV: {
            if (ai.nops >= 2 && ai.ops[0].kind == A32O_REG && ai.ops[0].reg_class == A32R_GPR) {
                const u8 rd = ai.ops[0].reg;
                if (rd == 15) {
                    // `MOV pc, Rm` (indirect jump)
                    if (ai.ops[1].kind == A32O_REG && ai.ops[1].reg_class == A32R_GPR && ai.ops[1].reg < 15) {
                        const A32RegState& st = regs[ai.ops[1].reg];
                        if (st.kind == A32RK_CONST && a32_cond_compat(st.cond, ai.cond)) {
                            if (st.lit_rva != RVA_NONE && is_import_slot(b, st.lit_rva)) {
                                in.target = st.lit_rva;
                            } else {
                                const Rva t = a32_resolve_va(img, st.val, true);
                                if (t != RVA_NONE) in.target = t;
                                else if (st.lit_rva != RVA_NONE) in.target = st.lit_rva;
                            }
                        }
                    }
                    return;
                }
                if (rd < 15) {
                    if (ai.ops[1].kind == A32O_REG && ai.ops[1].reg_class == A32R_GPR && ai.ops[1].reg < 15 &&
                        ai.ops[1].shift == A32SH_NONE && a32_cond_compat(regs[ai.ops[1].reg].cond, ai.cond)) {
                        regs[rd] = regs[ai.ops[1].reg];
                        regs[rd].cond = ai.cond;
                    } else if (ai.ops[1].kind == A32O_IMM) {
                        regs[rd] = { A32RK_CONST, ai.cond, (u32)ai.ops[1].imm, i, RVA_NONE };
                    } else {
                        regs[rd].kind = A32RK_NONE;
                    }
                }
            }
            return;
        }
        case A32_ADD:
        case A32_SUB: {
            if (ai.nops < 2 || ai.ops[0].kind != A32O_REG || ai.ops[0].reg_class != A32R_GPR) break;
            const u8 rd = ai.ops[0].reg;
            if (rd >= 15) return;
            const Arm32Operand& s1 = ai.nops >= 3 ? ai.ops[1] : ai.ops[0];
            const Arm32Operand& s2 = ai.nops >= 3 ? ai.ops[2] : ai.ops[1];
            const bool is_add = ai.op == A32_ADD;

            // `ADD/SUB Rd, pc, #imm` (ARM32 PLT / PC-rel base)
            if (s1.kind == A32O_REG && s1.reg_class == A32R_GPR && s1.reg == 15 && s2.kind == A32O_IMM) {
                const u32 v = is_add ? pc_val + (u32)s2.imm : pc_val - (u32)s2.imm;
                regs[rd] = { A32RK_CONST, ai.cond, v, i, RVA_NONE };
                return;
            }
            // `ADD Rd, Rn, pc` or `ADD Rd, pc, Rn` (ELF PIC!)
            if (is_add && s1.kind == A32O_REG && s1.reg_class == A32R_GPR && s2.kind == A32O_REG && s2.reg_class == A32R_GPR &&
                s1.shift == A32SH_NONE && s2.shift == A32SH_NONE &&
                ((s1.reg == 15 && s2.reg < 15) || (s2.reg == 15 && s1.reg < 15))) {
                const u8 rn = s1.reg == 15 ? s2.reg : s1.reg;
                const A32RegState src = regs[rn];
                if (src.kind == A32RK_CONST && a32_cond_compat(src.cond, ai.cond)) {
                    const u32 resolved_va = src.val + pc_val;
                    const Rva rva = a32_resolve_va(img, resolved_va, false);
                    if (rva != RVA_NONE) {
                        in.target = rva;
                        if (src.src_insn != NONE) {
                            // Clear raw pre-PIC MOVT target; restore literal-pool target on LDR.
                            insns[src.src_insn].target = src.lit_rva != RVA_NONE ? src.lit_rva : RVA_NONE;
                        }
                    }
                    regs[rd] = { A32RK_CONST, ai.cond, resolved_va, i, RVA_NONE };
                    return;
                }
                regs[rd].kind = A32RK_NONE;
                return;
            }
            // `ADD/SUB Rd, Rn, #imm`
            if (s1.kind == A32O_REG && s1.reg_class == A32R_GPR && s1.reg < 15 && s2.kind == A32O_IMM) {
                const A32RegState src = regs[s1.reg];
                if (src.kind == A32RK_CONST && a32_cond_compat(src.cond, ai.cond)) {
                    const u32 v = is_add ? src.val + (u32)s2.imm : src.val - (u32)s2.imm;
                    regs[rd] = { A32RK_CONST, ai.cond, v, i, RVA_NONE };
                    return;
                }
                regs[rd].kind = A32RK_NONE;
                return;
            }
            // `ADD/SUB Rd, Rn, Rm` (both constant)
            if (s1.kind == A32O_REG && s1.reg_class == A32R_GPR && s1.reg < 15 &&
                s2.kind == A32O_REG && s2.reg_class == A32R_GPR && s2.reg < 15 && s2.shift == A32SH_NONE) {
                const A32RegState a = regs[s1.reg];
                const A32RegState c = regs[s2.reg];
                if (a.kind == A32RK_CONST && c.kind == A32RK_CONST &&
                    a32_cond_compat(a.cond, ai.cond) && a32_cond_compat(c.cond, ai.cond)) {
                    const u32 v = is_add ? a.val + c.val : a.val - c.val;
                    regs[rd] = { A32RK_CONST, ai.cond, v, i, RVA_NONE };
                    return;
                }
            }
            regs[rd].kind = A32RK_NONE;
            return;
        }
        case A32_BX:
        case A32_BLX: {
            if (ai.nops >= 1 && ai.ops[0].kind == A32O_REG && ai.ops[0].reg_class == A32R_GPR && ai.ops[0].reg < 15) {
                const A32RegState& st = regs[ai.ops[0].reg];
                if (st.kind == A32RK_CONST && a32_cond_compat(st.cond, ai.cond)) {
                    if (st.lit_rva != RVA_NONE && is_import_slot(b, st.lit_rva)) {
                        in.target = st.lit_rva;
                    } else {
                        const Rva t = a32_resolve_va(img, st.val, true);
                        if (t != RVA_NONE) in.target = t;
                        else if (st.lit_rva != RVA_NONE) in.target = st.lit_rva;
                    }
                }
                if (in.flow == FLOW_CALL_IND && in.target != RVA_NONE && is_noreturn_target(b, in.target))
                    in.flow = FLOW_CALL_NORET;
            }
            if (ai.op == A32_BLX) a32_clobber_call(regs);
            return;
        }
        case A32_BL:
            a32_clobber_call(regs);
            return;
        case A32_LDM:
        case A32_POP: {
            for (u32 r = 0; r < 15; ++r)
                if (ai.reglist & (1u << r)) regs[r].kind = A32RK_NONE;
            if (ai.writeback && ai.nops >= 1) invalidate_gpr(ai.ops[0]);
            return;
        }
        case A32_STM:
        case A32_PUSH: {
            if (ai.writeback && ai.nops >= 1) invalidate_gpr(ai.ops[0]);
            return;
        }
        default:
            break;
    }

    // Loads: literal pool `LDR Rt, [pc, #imm]` and base+imm `LDR* Rt, [Rn, #imm]`
    if (a32_is_load_op(ai.op)) {
        const int mi = a32_find_mem_op(ai);
        const bool is_lit = (mi >= 0 && (ai.ops[mi].addr_mode == A32M_LITERAL ||
                                         (ai.ops[mi].reg_class == A32R_GPR && ai.ops[mi].reg == 15 && ai.ops[mi].idx_reg == 0xFF))) ||
                            (ai.nops >= 2 && ai.ops[1].kind == A32O_ADDR);
        if (is_lit) {
            u64 lit_va = ~0ull;
            if (ai.target != ~0ull) {
                lit_va = ai.target;
            } else if (mi >= 0) {
                if (ai.ops[mi].addr_mode == A32M_LITERAL) lit_va = (u64)ai.ops[mi].imm;
                else lit_va = (thumb ? ((va + 4u) & ~3ull) : (va + 8u)) + (u64)ai.ops[mi].imm;
            } else if (ai.nops >= 2 && ai.ops[1].kind == A32O_ADDR) {
                lit_va = (u64)ai.ops[1].imm;
            }
            const Rva lit_rva = lit_va != ~0ull ? image_rva(img, lit_va) : RVA_NONE;
            if (lit_rva != RVA_NONE) {
                const u32 lsz = ai.mem_size ? ai.mem_size : (ai.op == A32_LDRD ? 8u : 4u);
                mark_literal_data(b, lit_rva, lsz);
                in.target = lit_rva;
            }
            if (ai.op == A32_LDR && ai.nops >= 1 && ai.ops[0].kind == A32O_REG && ai.ops[0].reg_class == A32R_GPR &&
                lit_rva != RVA_NONE && lit_rva + 4 <= img->mem_size) {
                u32 word = 0;
                memcpy(&word, img->mem + lit_rva, 4);
                const u8 rt = ai.ops[0].reg;
                if (rt == 15) {
                    // `LDR pc, [pc, #imm]`
                    if (!is_import_slot(b, lit_rva)) {
                        const Rva t = a32_resolve_va(img, word, true);
                        if (t != RVA_NONE) in.target = t;
                    }
                    return;
                }
                if (rt < 15) {
                    regs[rt] = { A32RK_CONST, ai.cond, word, i, lit_rva };
                    // Non-PIC literal pointer to in-image address (reverted to lit_rva if consumed by `ADD Rt, pc`).
                    if (word != 0 && (img->base != 0 || has_reloc(img, lit_rva))) {
                        const Rva wrva = a32_resolve_va(img, word, false);
                        if (wrva != RVA_NONE) in.target = wrva;
                    }
                    return;
                }
            }
            if (ai.nops >= 1) invalidate_gpr(ai.ops[0]);
            if (ai.op == A32_LDRD && ai.nops >= 2) invalidate_gpr(ai.ops[1]);
            return;
        }
        if (mi >= 0) {
            const Arm32Operand& m = ai.ops[mi];
            if (m.idx_reg == 0xFF && m.reg_class == A32R_GPR && m.reg < 15) {
                const A32RegState base = regs[m.reg];
                if (base.kind == A32RK_CONST && a32_cond_compat(base.cond, ai.cond)) {
                    const u32 eff_va = m.addr_mode == A32M_POST ? base.val : base.val + (u32)m.imm;
                    const Rva eff_rva = image_rva(img, eff_va);
                    if (eff_rva != RVA_NONE && image_segment_at(img, eff_rva)) in.target = eff_rva;
                    if (ai.writeback || m.addr_mode == A32M_PRE || m.addr_mode == A32M_POST)
                        regs[m.reg] = { A32RK_CONST, ai.cond, base.val + (u32)m.imm, i, RVA_NONE };
                    if (ai.op == A32_LDR && ai.nops >= 1 && ai.ops[0].kind == A32O_REG && ai.ops[0].reg_class == A32R_GPR) {
                        const u8 rt = ai.ops[0].reg;
                        if (rt == 15) return;     // `LDR pc, [ip, #off]!` (ARM32 PLT): keep GOT slot RVA on in.target
                        if (rt < 15 && eff_rva != RVA_NONE && eff_rva + 4 <= img->mem_size) {
                            u32 word = 0;
                            memcpy(&word, img->mem + eff_rva, 4);
                            regs[rt] = { A32RK_CONST, ai.cond, word, i, eff_rva };
                            return;
                        }
                    }
                    if (ai.nops >= 1) invalidate_gpr(ai.ops[0]);
                    if (ai.op == A32_LDRD && ai.nops >= 2) invalidate_gpr(ai.ops[1]);
                    return;
                }
                if (ai.writeback || m.addr_mode == A32M_PRE || m.addr_mode == A32M_POST) regs[m.reg].kind = A32RK_NONE;
            }
        }
        if (ai.nops >= 1) invalidate_gpr(ai.ops[0]);
        if (ai.op == A32_LDRD && ai.nops >= 2) invalidate_gpr(ai.ops[1]);
        return;
    }

    // Stores
    if (a32_is_store_op(ai.op)) {
        const int mi = a32_find_mem_op(ai);
        if (mi >= 0) {
            const Arm32Operand& m = ai.ops[mi];
            if (m.idx_reg == 0xFF && m.reg_class == A32R_GPR && m.reg < 15) {
                const A32RegState base = regs[m.reg];
                if (base.kind == A32RK_CONST && a32_cond_compat(base.cond, ai.cond)) {
                    const u32 eff_va = m.addr_mode == A32M_POST ? base.val : base.val + (u32)m.imm;
                    const Rva eff_rva = image_rva(img, eff_va);
                    if (eff_rva != RVA_NONE && image_segment_at(img, eff_rva)) in.target = eff_rva;
                    if (ai.writeback || m.addr_mode == A32M_PRE || m.addr_mode == A32M_POST)
                        regs[m.reg] = { A32RK_CONST, ai.cond, base.val + (u32)m.imm, i, RVA_NONE };
                } else if (ai.writeback || m.addr_mode == A32M_PRE || m.addr_mode == A32M_POST) {
                    regs[m.reg].kind = A32RK_NONE;
                }
            }
        }
        if ((ai.op == A32_STREX || ai.op == A32_STREXB || ai.op == A32_STREXH || ai.op == A32_STREXD) && ai.nops >= 1)
            invalidate_gpr(ai.ops[0]);
        return;
    }

    // Any other instruction writing GPR(s)
    if (!a32_is_no_dst_op(ai.op) && ai.nops >= 1) {
        invalidate_gpr(ai.ops[0]);
        if ((ai.op == A32_SMULL || ai.op == A32_UMULL || ai.op == A32_SMLAL || ai.op == A32_UMLAL) && ai.nops >= 2)
            invalidate_gpr(ai.ops[1]);
    }
}

}  // namespace

void resolve_arm_pcrel(Builder* b) {
    const Image* img = b->img;
    if (!arch_is_arm(img->arch)) return;
    const Insn* insns = b->insns.data;
    const u8* bytes = b->bytes;
    const u32 n = b->insns.count;
    if (!n) return;

    A64RegState a64_regs[31] = {};
    A32RegState a32_regs[16] = {};
    u8 it_state = 0;
    u8 prev_isa = ISA_COUNT;

    for (u32 i = 0; i < n; ++i) {
        const u8 isa = builder_isa_at(b, insns[i].rva);
        const bool boundary = block_boundary(insns, bytes, i) || isa != prev_isa;
        if (boundary) {
            if (isa == ISA_ARM64) memset(a64_regs, 0, sizeof(a64_regs));
            else if (isa == ISA_ARM32 || isa == ISA_THUMB) memset(a32_regs, 0, sizeof(a32_regs));
            it_state = 0;
        }
        prev_isa = isa;
        if (isa == ISA_ARM64) {
            a64_step(b, i, a64_regs);
        } else if (isa == ISA_ARM32 || isa == ISA_THUMB) {
            a32_step(b, i, isa == ISA_THUMB, &it_state, a32_regs);
        }
    }
}
