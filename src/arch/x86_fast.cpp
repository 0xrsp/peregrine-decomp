// Fast-path x86-64 decoder and Intel formatter in front of Zydis (DESIGN.md §5 / §12).
// Handles legacy-prefix-free 64-bit instructions with an optional single REX byte (0x40..0x4F). Any legacy prefix,
// VEX/EVEX, rare opcode, or ambiguous/invalid form returns false and falls back to Zydis.
#include "arch/x86_fast.h"
#include "arch/zyd.h"
#include <string.h>

namespace {

enum FastForm : u8 {
    FF_NONE,            // 0 visible operands (nop, ret, int3, leave)
    FF_R64,             // push / pop r64 (opcode + rd)
    FF_REL,             // call / jmp / jcc rel8/rel32
    FF_MOV_RI,          // mov r, imm (B0..BF)
    FF_RM_R,            // op r/m, r (dst = r/m, src = reg)
    FF_R_RM,            // op r, r/m (dst = reg, src = r/m; also lea, movzx, movsx, movsxd, cmovcc)
    FF_RM_I,            // op r/m, imm (80/81/83/C6/C7/F6/F7/C0/C1)
    FF_ACC_I,           // op al/eax/rax, imm (04..3D, A8/A9)
    FF_RM_ONLY,         // op r/m (FF /0 /1 /2 /4 /6, 0F 90..9F setcc)
};

// Decoded compact representation of one fast-path x86-64 instruction.
struct FastDec {
    u8 len;
    u8 form;            // FastForm
    u8 flow;            // InsnFlow
    u8 kind;            // X86Kind
    u8 cond;            // X86Cond
    u8 rex;             // 0 if no REX byte, else 0x40..0x4F
    u8 dst_sz;          // operand 0 size in bytes (1, 2, 4, 8)
    u8 src_sz;          // operand 1 size in bytes (1, 2, 4, 8)
    u8 op_sz;           // instruction operand_width / 8 (for Zydis imm width & X86Ins.op_size)
    u8 imm_sz;          // raw immediate size in bytes (1, 4, 8)
    u8 imm_signed;      // 1 if immediate is sign-extended (Zydis imm.is_signed)
    u8 reg;             // reg field (0..15) or opcode reg (0..15)
    u8 is_mem;          // 1 if r/m is memory, 0 if register
    u8 rm_reg;          // when !is_mem: 0..15
    u8 base;            // when is_mem: 0..15, GPR_IP (16), or GPR_NONE (0xFF)
    u8 index;           // when is_mem: 0..15 or GPR_NONE (0xFF)
    u8 scale;           // when is_mem && index != GPR_NONE: 1, 2, 4, 8; else 0
    u8 has_disp;        // when is_mem: 1 if displacement was encoded in bytes
    u8 mod0_rm5;        // 1 if ModRM has mod==0 && rm==5 (rip-relative)
    u8 agen;            // 1 for lea
    u8 dst_read;        // 1 if operand 0 is READ as well as WRITE (ALU, inc/dec) or READ-only (cmp/test/push/call/jmp)
    u8 dst_write;       // 1 if operand 0 is WRITE
    u8 writes_flags;    // 1 if instruction writes rflags (hidden op)
    u8 reads_flags;     // 1 if instruction reads rflags (hidden op)
    u8 stack_op;        // 0 none, 1 push, 2 pop, 3 call, 4 ret, 5 leave
    u8 no_fmt;          // 1 to skip fast formatter (fall back to Zydis for formatting)
    u16 mnemonic;       // ZydisMnemonic
    i64 disp;           // memory displacement (sign-extended) or branch rel offset
    u64 imm;            // immediate value (sign-extended to 64 bits if imm_signed)
};

static inline i32 rd_i32(const u8* p) {
    i32 v;
    memcpy(&v, p, 4);
    return v;
}

static inline u64 rd_u64(const u8* p) {
    u64 v;
    memcpy(&v, p, 8);
    return v;
}

// Mnemonic tables for ALU (0..7) and condition codes (0..15).
static constexpr u16 ALU_MN[8] = {
    ZYDIS_MNEMONIC_ADD, ZYDIS_MNEMONIC_OR,  ZYDIS_MNEMONIC_ADC, ZYDIS_MNEMONIC_SBB,
    ZYDIS_MNEMONIC_AND, ZYDIS_MNEMONIC_SUB, ZYDIS_MNEMONIC_XOR, ZYDIS_MNEMONIC_CMP,
};

static constexpr u8 ALU_KIND[8] = {
    X86K_ADD, X86K_OR, X86K_OTHER, X86K_OTHER, X86K_AND, X86K_SUB, X86K_XOR, X86K_CMP,
};

static constexpr u16 JCC_MN[16] = {
    ZYDIS_MNEMONIC_JO,  ZYDIS_MNEMONIC_JNO, ZYDIS_MNEMONIC_JB,   ZYDIS_MNEMONIC_JNB,
    ZYDIS_MNEMONIC_JZ,  ZYDIS_MNEMONIC_JNZ, ZYDIS_MNEMONIC_JBE,  ZYDIS_MNEMONIC_JNBE,
    ZYDIS_MNEMONIC_JS,  ZYDIS_MNEMONIC_JNS, ZYDIS_MNEMONIC_JP,   ZYDIS_MNEMONIC_JNP,
    ZYDIS_MNEMONIC_JL,  ZYDIS_MNEMONIC_JNL, ZYDIS_MNEMONIC_JLE,  ZYDIS_MNEMONIC_JNLE,
};

static constexpr u8 JCC_COND[16] = {
    XCC_OTHER, XCC_OTHER, XCC_B,     XCC_AE,
    XCC_E,     XCC_NE,    XCC_BE,    XCC_A,
    XCC_OTHER, XCC_OTHER, XCC_OTHER, XCC_OTHER,
    XCC_L,     XCC_GE,    XCC_LE,    XCC_G,
};

static constexpr u16 CMOV_MN[16] = {
    ZYDIS_MNEMONIC_CMOVO,  ZYDIS_MNEMONIC_CMOVNO, ZYDIS_MNEMONIC_CMOVB,   ZYDIS_MNEMONIC_CMOVNB,
    ZYDIS_MNEMONIC_CMOVZ,  ZYDIS_MNEMONIC_CMOVNZ, ZYDIS_MNEMONIC_CMOVBE,  ZYDIS_MNEMONIC_CMOVNBE,
    ZYDIS_MNEMONIC_CMOVS,  ZYDIS_MNEMONIC_CMOVNS, ZYDIS_MNEMONIC_CMOVP,   ZYDIS_MNEMONIC_CMOVNP,
    ZYDIS_MNEMONIC_CMOVL,  ZYDIS_MNEMONIC_CMOVNL, ZYDIS_MNEMONIC_CMOVLE,  ZYDIS_MNEMONIC_CMOVNLE,
};

static constexpr u16 SETCC_MN[16] = {
    ZYDIS_MNEMONIC_SETO,  ZYDIS_MNEMONIC_SETNO, ZYDIS_MNEMONIC_SETB,   ZYDIS_MNEMONIC_SETNB,
    ZYDIS_MNEMONIC_SETZ,  ZYDIS_MNEMONIC_SETNZ, ZYDIS_MNEMONIC_SETBE,  ZYDIS_MNEMONIC_SETNBE,
    ZYDIS_MNEMONIC_SETS,  ZYDIS_MNEMONIC_SETNS, ZYDIS_MNEMONIC_SETP,   ZYDIS_MNEMONIC_SETNP,
    ZYDIS_MNEMONIC_SETL,  ZYDIS_MNEMONIC_SETNL, ZYDIS_MNEMONIC_SETLE,  ZYDIS_MNEMONIC_SETNLE,
};

// Decodes ModRM (+ optional SIB + displacement) starting at code[pos]. Advances *pos.
static inline bool decode_modrm(const u8* code, u32 avail, u32* pos, u8 rex, FastDec* d) {
    u32 i = *pos;
    if (i >= avail) return false;
    const u8 m = code[i++];
    const u8 mod = m >> 6;
    const u8 reg = ((rex & 4) << 1) | ((m >> 3) & 7);
    const u8 rm3 = m & 7;
    d->reg = reg;
    if (mod == 3) {
        d->is_mem = 0;
        d->rm_reg = ((rex & 1) << 3) | rm3;
        d->mod0_rm5 = 0;
        *pos = i;
        return true;
    }
    d->is_mem = 1;
    d->index = GPR_NONE;
    d->scale = 0;
    d->has_disp = 0;
    d->disp = 0;
    d->mod0_rm5 = 0;
    u8 disp_bytes = 0;
    if (rm3 == 4) {
        if (i >= avail) return false;
        const u8 sib = code[i++];
        const u8 idx = ((rex & 2) << 2) | ((sib >> 3) & 7);
        const u8 base3 = sib & 7;
        if (idx != 4) {
            d->index = idx;
            d->scale = (u8)(1u << (sib >> 6));
        }
        if (mod == 0 && base3 == 5) {
            d->base = GPR_NONE;
            disp_bytes = 4;
        } else {
            d->base = ((rex & 1) << 3) | base3;
            disp_bytes = mod == 1 ? 1 : mod == 2 ? 4 : 0;
        }
    } else if (mod == 0 && rm3 == 5) {
        d->base = GPR_IP;
        d->mod0_rm5 = 1;
        disp_bytes = 4;
    } else {
        d->base = ((rex & 1) << 3) | rm3;
        disp_bytes = mod == 1 ? 1 : mod == 2 ? 4 : 0;
    }
    if (disp_bytes == 1) {
        if (i >= avail) return false;
        d->disp = (i8)code[i++];
        d->has_disp = 1;
    } else if (disp_bytes == 4) {
        if (i + 4 > avail) return false;
        d->disp = rd_i32(code + i);
        i += 4;
        d->has_disp = 1;
    }
    *pos = i;
    return true;
}

// Core x86-64 fast-path decoder. Returns false on any unsupported prefix/opcode/truncation (caller uses Zydis).
static inline bool fast_decode64(const u8* code, u32 avail, FastDec* d) {
    if (!avail) return false;
    u32 i = 0;
    u8 rex = 0;
    u8 b = code[0];
    if ((b & 0xF0) == 0x40) {
        rex = b;
        i = 1;
        if (i >= avail) return false;
        b = code[1];
    }
    // Reject legacy prefixes (0x66/67/F0/F2/F3/26/2E/36/3E/64/65) and double REX immediately:
    // handled cleanly by falling through to the switch default below.
    const u8 w = (rex & 8) != 0;
    const u8 sz = w ? 8 : 4;
    d->rex = rex;
    d->flow = FLOW_NONE;
    d->kind = X86K_OTHER;
    d->cond = XCC_OTHER;
    d->is_mem = 0;
    d->mod0_rm5 = 0;
    d->agen = 0;
    d->imm_sz = 0;
    d->imm_signed = 0;
    d->dst_read = 0;
    d->dst_write = 1;
    d->writes_flags = 0;
    d->reads_flags = 0;
    d->stack_op = 0;
    d->no_fmt = 0;
    d->disp = 0;
    d->imm = 0;
    ++i;

    // 1. High-frequency direct ranges checked before the switch:
    // ALU r/m, r and r, r/m: 00..03, 08..0B, 10..13, 18..1B, 20..23, 28..2B, 30..33, 38..3B
    if (b < 0x40) {
        const u8 sub = b & 7;
        const u8 alu = b >> 3;
        if (sub < 4) {
            if (!decode_modrm(code, avail, &i, rex, d)) return false;
            const u8 osz = (sub & 1) ? sz : 1;
            d->len = (u8)i;
            d->form = (sub & 2) ? FF_R_RM : FF_RM_R;
            d->mnemonic = ALU_MN[alu];
            d->kind = ALU_KIND[alu];
            d->dst_sz = d->src_sz = d->op_sz = osz;
            d->dst_read = 1;
            d->dst_write = alu != 7;
            d->writes_flags = 1;
            d->reads_flags = (alu == 2 || alu == 3);
            return true;
        }
        if (sub == 4 || sub == 5) {
            const u8 osz = sub == 5 ? sz : 1;
            const u8 isz = sub == 5 ? 4 : 1;
            if (i + isz > avail) return false;
            d->imm = isz == 1 ? (u64)(i64)(i8)code[i] : (u64)(i64)rd_i32(code + i);
            i += isz;
            d->len = (u8)i;
            d->form = FF_ACC_I;
            d->mnemonic = ALU_MN[alu];
            d->kind = ALU_KIND[alu];
            d->reg = 0;
            d->dst_sz = d->op_sz = osz;
            d->src_sz = isz;
            d->imm_sz = isz;
            d->imm_signed = 1;
            d->dst_read = 1;
            d->dst_write = alu != 7;
            d->writes_flags = 1;
            d->reads_flags = (alu == 2 || alu == 3);
            return true;
        }
        return false;
    }

    // push / pop r64: 50..5F
    if ((b & 0xF0) == 0x50) {
        const bool is_pop = (b & 8) != 0;
        d->len = (u8)i;
        d->form = FF_R64;
        d->mnemonic = is_pop ? ZYDIS_MNEMONIC_POP : ZYDIS_MNEMONIC_PUSH;
        d->kind = is_pop ? X86K_POP : X86K_PUSH;
        d->reg = ((rex & 1) << 3) | (b & 7);
        d->dst_sz = d->op_sz = 8;
        d->dst_read = !is_pop;
        d->dst_write = is_pop;
        d->stack_op = is_pop ? 2 : 1;
        return true;
    }

    // jcc rel8: 70..7F
    if ((b & 0xF0) == 0x70) {
        if (i >= avail) return false;
        d->disp = (i8)code[i++];
        d->len = (u8)i;
        d->form = FF_REL;
        d->flow = FLOW_JCC;
        d->mnemonic = JCC_MN[b & 15];
        d->kind = X86K_JCC;
        d->cond = JCC_COND[b & 15];
        d->op_sz = 8;
        d->dst_sz = 1;
        d->imm_sz = 1;
        d->imm_signed = 1;
        d->reads_flags = 1;
        return true;
    }

    // mov r, imm: B0..BF
    if ((b & 0xF0) == 0xB0) {
        const bool wide = (b & 8) != 0;
        const u8 osz = wide ? sz : 1;
        if (i + osz > avail) return false;
        d->imm = osz == 1 ? (u64)(i64)(i8)code[i] : osz == 4 ? (u64)(i64)rd_i32(code + i) : rd_u64(code + i);
        i += osz;
        d->len = (u8)i;
        d->form = FF_MOV_RI;
        d->mnemonic = ZYDIS_MNEMONIC_MOV;
        d->kind = X86K_MOV;
        d->reg = ((rex & 1) << 3) | (b & 7);
        d->dst_sz = d->src_sz = d->op_sz = d->imm_sz = osz;
        d->imm_signed = 1;
        return true;
    }

    switch (b) {
        case 0x63: {    // movsxd r, r/m32
            if (!decode_modrm(code, avail, &i, rex, d)) return false;
            d->len = (u8)i;
            d->form = FF_R_RM;
            d->mnemonic = ZYDIS_MNEMONIC_MOVSXD;
            d->kind = X86K_MOVSX;
            d->dst_sz = d->op_sz = sz;
            d->src_sz = 4;
            return true;
        }
        case 0x80:
        case 0x81:
        case 0x83: {    // ALU r/m, imm
            if (!decode_modrm(code, avail, &i, rex, d)) return false;
            const u8 alu = d->reg & 7;
            const u8 osz = b == 0x80 ? 1 : sz;
            const u8 isz = b == 0x81 ? 4 : 1;
            if (i + isz > avail) return false;
            d->imm = isz == 1 ? (u64)(i64)(i8)code[i] : (u64)(i64)rd_i32(code + i);
            i += isz;
            d->len = (u8)i;
            d->form = FF_RM_I;
            d->mnemonic = ALU_MN[alu];
            d->kind = ALU_KIND[alu];
            d->dst_sz = d->op_sz = osz;
            d->src_sz = isz;
            d->imm_sz = isz;
            d->imm_signed = 1;
            d->dst_read = 1;
            d->dst_write = alu != 7;
            d->writes_flags = 1;
            d->reads_flags = (alu == 2 || alu == 3);
            return true;
        }
        case 0x84:
        case 0x85: {    // test r/m, r
            if (!decode_modrm(code, avail, &i, rex, d)) return false;
            const u8 osz = b == 0x85 ? sz : 1;
            d->len = (u8)i;
            d->form = FF_RM_R;
            d->mnemonic = ZYDIS_MNEMONIC_TEST;
            d->kind = X86K_TEST;
            d->dst_sz = d->src_sz = d->op_sz = osz;
            d->dst_read = 1;
            d->dst_write = 0;
            d->writes_flags = 1;
            return true;
        }
        case 0x88:
        case 0x89:
        case 0x8A:
        case 0x8B: {    // mov r/m, r and mov r, r/m
            if (!decode_modrm(code, avail, &i, rex, d)) return false;
            const u8 osz = (b & 1) ? sz : 1;
            d->len = (u8)i;
            d->form = (b & 2) ? FF_R_RM : FF_RM_R;
            d->mnemonic = ZYDIS_MNEMONIC_MOV;
            d->kind = X86K_MOV;
            d->dst_sz = d->src_sz = d->op_sz = osz;
            return true;
        }
        case 0x8D: {    // lea r, m
            if (!decode_modrm(code, avail, &i, rex, d) || !d->is_mem) return false;
            d->len = (u8)i;
            d->form = FF_R_RM;
            d->mnemonic = ZYDIS_MNEMONIC_LEA;
            d->kind = X86K_LEA;
            d->dst_sz = d->op_sz = sz;
            d->src_sz = 8;
            d->agen = 1;
            return true;
        }
        case 0x90: {    // nop (only when REX.B == 0; 41 90 is xchg r8d, eax)
            if (rex & 1) return false;
            d->len = (u8)i;
            d->form = FF_NONE;
            d->mnemonic = ZYDIS_MNEMONIC_NOP;
            d->kind = X86K_NOP;
            d->op_sz = sz;
            return true;
        }
        case 0xA8:
        case 0xA9: {    // test al/eax/rax, imm
            const u8 osz = b == 0xA9 ? sz : 1;
            const u8 isz = b == 0xA9 ? 4 : 1;
            if (i + isz > avail) return false;
            d->imm = isz == 1 ? (u64)(i64)(i8)code[i] : (u64)(i64)rd_i32(code + i);
            i += isz;
            d->len = (u8)i;
            d->form = FF_ACC_I;
            d->mnemonic = ZYDIS_MNEMONIC_TEST;
            d->kind = X86K_TEST;
            d->reg = 0;
            d->dst_sz = d->op_sz = osz;
            d->src_sz = isz;
            d->imm_sz = isz;
            d->imm_signed = 1;
            d->dst_read = 1;
            d->dst_write = 0;
            d->writes_flags = 1;
            return true;
        }
        case 0xC0:
        case 0xC1: {    // shl/shr/sar r/m, imm8
            if (!decode_modrm(code, avail, &i, rex, d)) return false;
            const u8 op = d->reg & 7;
            if (op != 4 && op != 5 && op != 7) return false;
            if (i >= avail) return false;
            d->imm = code[i++];
            d->len = (u8)i;
            d->form = FF_RM_I;
            d->mnemonic = op == 4 ? ZYDIS_MNEMONIC_SHL : op == 5 ? ZYDIS_MNEMONIC_SHR : ZYDIS_MNEMONIC_SAR;
            d->kind = op == 4 ? X86K_SHL : X86K_OTHER;
            d->dst_sz = d->op_sz = b == 0xC1 ? sz : 1;
            d->src_sz = 1;
            d->imm_sz = 1;
            d->dst_read = 1;
            d->dst_write = 1;
            d->writes_flags = 1;
            return true;
        }
        case 0xC3: {    // ret
            d->len = (u8)i;
            d->form = FF_NONE;
            d->flow = FLOW_RET;
            d->mnemonic = ZYDIS_MNEMONIC_RET;
            d->kind = X86K_RET;
            d->op_sz = 8;
            d->stack_op = 4;
            return true;
        }
        case 0xC6:
        case 0xC7: {    // mov r/m, imm (/0 only)
            if (!decode_modrm(code, avail, &i, rex, d)) return false;
            if ((d->reg & 7) != 0) return false;
            const u8 osz = b == 0xC7 ? sz : 1;
            const u8 isz = b == 0xC7 ? 4 : 1;
            if (i + isz > avail) return false;
            d->imm = isz == 1 ? (u64)(i64)(i8)code[i] : (u64)(i64)rd_i32(code + i);
            i += isz;
            d->len = (u8)i;
            d->form = FF_RM_I;
            d->mnemonic = ZYDIS_MNEMONIC_MOV;
            d->kind = X86K_MOV;
            d->dst_sz = d->op_sz = osz;
            d->src_sz = isz;
            d->imm_sz = isz;
            d->imm_signed = 1;
            return true;
        }
        case 0xCC: {    // int3
            d->len = (u8)i;
            d->form = FF_NONE;
            d->flow = FLOW_TRAP;
            d->mnemonic = ZYDIS_MNEMONIC_INT3;
            d->kind = X86K_INT3;
            d->op_sz = sz;
            d->reads_flags = 1;
            d->writes_flags = 1;
            return true;
        }
        case 0xE8:
        case 0xE9:
        case 0xEB: {    // call rel32 / jmp rel32 / jmp rel8
            const u8 isz = b == 0xEB ? 1 : 4;
            if (i + isz > avail) return false;
            d->disp = isz == 1 ? (i64)(i8)code[i] : (i64)rd_i32(code + i);
            i += isz;
            d->len = (u8)i;
            d->form = FF_REL;
            d->flow = b == 0xE8 ? FLOW_CALL : FLOW_JMP;
            d->mnemonic = b == 0xE8 ? ZYDIS_MNEMONIC_CALL : ZYDIS_MNEMONIC_JMP;
            d->kind = b == 0xE8 ? X86K_CALL : X86K_JMP;
            d->op_sz = 8;
            d->dst_sz = isz;
            d->imm_sz = isz;
            d->imm_signed = 1;
            d->stack_op = b == 0xE8 ? 3 : 0;
            return true;
        }
        case 0xF6:
        case 0xF7: {    // test r/m, imm (/0 only)
            if (!decode_modrm(code, avail, &i, rex, d)) return false;
            if ((d->reg & 7) != 0) return false;
            const u8 osz = b == 0xF7 ? sz : 1;
            const u8 isz = b == 0xF7 ? 4 : 1;
            if (i + isz > avail) return false;
            d->imm = isz == 1 ? (u64)(i64)(i8)code[i] : (u64)(i64)rd_i32(code + i);
            i += isz;
            d->len = (u8)i;
            d->form = FF_RM_I;
            d->mnemonic = ZYDIS_MNEMONIC_TEST;
            d->kind = X86K_TEST;
            d->dst_sz = d->op_sz = osz;
            d->src_sz = isz;
            d->imm_sz = isz;
            d->imm_signed = 1;
            d->dst_read = 1;
            d->dst_write = 0;
            d->writes_flags = 1;
            return true;
        }
        case 0xFF: {    // inc /0, dec /1, call /2, jmp /4, push /6
            if (!decode_modrm(code, avail, &i, rex, d)) return false;
            const u8 op = d->reg & 7;
            if (op == 0 || op == 1) {
                d->len = (u8)i;
                d->form = FF_RM_ONLY;
                d->mnemonic = op == 0 ? ZYDIS_MNEMONIC_INC : ZYDIS_MNEMONIC_DEC;
                d->kind = op == 0 ? X86K_INC : X86K_DEC;
                d->dst_sz = d->op_sz = sz;
                d->dst_read = 1;
                d->dst_write = 1;
                d->writes_flags = 1;
                return true;
            }
            if (op == 2 || op == 4 || op == 6) {
                // In x86-64, call/jmp/push r/m always have 64-bit operand width.
                // Let jmp [index*8+disp32] (FLOW_JMP_TABLE) fall back to Zydis so the switch check stays in one place.
                if (op == 4 && d->is_mem && d->base == GPR_NONE && d->index != GPR_NONE) return false;
                d->len = (u8)i;
                d->form = FF_RM_ONLY;
                d->flow = op == 2 ? FLOW_CALL_IND : op == 4 ? FLOW_JMP_IND : FLOW_NONE;
                d->mnemonic = op == 2 ? ZYDIS_MNEMONIC_CALL : op == 4 ? ZYDIS_MNEMONIC_JMP : ZYDIS_MNEMONIC_PUSH;
                d->kind = op == 2 ? X86K_CALL : op == 4 ? X86K_JMP : X86K_PUSH;
                d->dst_sz = d->op_sz = 8;
                d->dst_read = 1;
                d->dst_write = 0;
                d->stack_op = op == 2 ? 3 : op == 6 ? 1 : 0;
                return true;
            }
            return false;
        }
        case 0x0F: {
            if (i >= avail) return false;
            const u8 b2 = code[i++];
            // jcc rel32: 0F 80..8F
            if ((b2 & 0xF0) == 0x80) {
                if (i + 4 > avail) return false;
                d->disp = rd_i32(code + i);
                i += 4;
                d->len = (u8)i;
                d->form = FF_REL;
                d->flow = FLOW_JCC;
                d->mnemonic = JCC_MN[b2 & 15];
                d->kind = X86K_JCC;
                d->cond = JCC_COND[b2 & 15];
                d->op_sz = 8;
                d->dst_sz = 4;
                d->imm_sz = 4;
                d->imm_signed = 1;
                d->reads_flags = 1;
                return true;
            }
            // cmovcc r, r/m: 0F 40..4F
            if ((b2 & 0xF0) == 0x40) {
                if (!decode_modrm(code, avail, &i, rex, d)) return false;
                d->len = (u8)i;
                d->form = FF_R_RM;
                d->mnemonic = CMOV_MN[b2 & 15];
                d->dst_sz = d->src_sz = d->op_sz = sz;
                d->reads_flags = 1;
                return true;
            }
            // setcc r/m8: 0F 90..9F
            if ((b2 & 0xF0) == 0x90) {
                if (!decode_modrm(code, avail, &i, rex, d)) return false;
                d->len = (u8)i;
                d->form = FF_RM_ONLY;
                d->mnemonic = SETCC_MN[b2 & 15];
                d->dst_sz = d->op_sz = 1;
                d->dst_read = 0;
                d->dst_write = 1;
                d->reads_flags = 1;
                return true;
            }
            // movzx / movsx: 0F B6, B7, BE, BF
            if (b2 == 0xB6 || b2 == 0xB7 || b2 == 0xBE || b2 == 0xBF) {
                if (!decode_modrm(code, avail, &i, rex, d)) return false;
                const bool sx = (b2 & 8) != 0;
                d->len = (u8)i;
                d->form = FF_R_RM;
                d->mnemonic = sx ? ZYDIS_MNEMONIC_MOVSX : ZYDIS_MNEMONIC_MOVZX;
                d->kind = sx ? X86K_MOVSX : X86K_MOVZX;
                d->dst_sz = d->op_sz = sz;
                d->src_sz = (b2 & 1) ? 2 : 1;
                return true;
            }
            // multi-byte nop: 0F 1F /0 (fast decode only; let Zydis format rare nop operands)
            if (b2 == 0x1F) {
                if (!decode_modrm(code, avail, &i, rex, d)) return false;
                if ((d->reg & 7) != 0) return false;
                d->len = (u8)i;
                d->form = FF_RM_ONLY;
                d->mnemonic = ZYDIS_MNEMONIC_NOP;
                d->kind = X86K_NOP;
                d->dst_sz = d->op_sz = sz;
                d->dst_read = 0;
                d->dst_write = 0;
                d->agen = 1;
                d->no_fmt = 1;
                return true;
            }
            return false;
        }
        default:
            return false;
    }
}

// Canonical GPR index (0..15) for a register encoding: without REX, 8-bit 4..7 are ah/ch/dh/bh -> GPR_AX..GPR_BX.
static inline u8 canon_gpr(u8 r, u8 sz, u8 rex) {
    return (sz == 1 && !rex && r >= 4 && r <= 7) ? (u8)(r - 4) : r;
}

// ---- fast formatting helpers ----

static const char* const REG64[16] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15",
};
static const char* const REG32[16] = {
    "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
    "r8d", "r9d", "r10d","r11d","r12d","r13d","r14d","r15d",
};
static const char* const REG16[16] = {
    "ax",  "cx",  "dx",  "bx",  "sp",  "bp",  "si",  "di",
    "r8w", "r9w", "r10w","r11w","r12w","r13w","r14w","r15w",
};
static const char* const REG8_NOREX[8] = {
    "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh",
};
static const char* const REG8_REX[16] = {
    "al",  "cl",  "dl",  "bl",  "spl", "bpl", "sil", "dil",
    "r8b", "r9b", "r10b","r11b","r12b","r13b","r14b","r15b",
};

static inline const char* reg_name(u8 r, u8 sz, u8 rex) {
    if (sz == 8) return REG64[r];
    if (sz == 4) return REG32[r];
    if (sz == 2) return REG16[r];
    return rex ? REG8_REX[r] : REG8_NOREX[r & 7];
}

struct FmtBuf {
    char* p;
    char* end;
    bool overflow;
};

static inline void fb_ch(FmtBuf* b, char c) {
    if (b->p < b->end) *b->p++ = c;
    else b->overflow = true;
}

static inline void fb_str(FmtBuf* b, const char* s) {
    const size_t n = strlen(s);
    if ((size_t)(b->end - b->p) >= n) {
        memcpy(b->p, s, n);
        b->p += n;
    } else {
        b->overflow = true;
    }
}

static inline void fb_lit(FmtBuf* b, const char* s, u32 n) {
    if ((size_t)(b->end - b->p) >= n) {
        memcpy(b->p, s, n);
        b->p += n;
    } else {
        b->overflow = true;
    }
}

static const char HEX_UP[] = "0123456789ABCDEF";

// Formats `0x` + uppercase hex with at least `min_digits` digits (Zydis Intel style).
static inline void fb_hex(FmtBuf* b, u64 v, u32 min_digits) {
    char tmp[18];
    u32 n = 0;
    do {
        tmp[n++] = HEX_UP[v & 15];
        v >>= 4;
    } while (v || n < min_digits);
    if (b->p + 2 + n > b->end) { b->overflow = true; return; }
    *b->p++ = '0';
    *b->p++ = 'x';
    while (n--) *b->p++ = tmp[n];
}

static inline void fb_addr_abs(FmtBuf* b, u64 addr, SymbolizeFn sym, void* user) {
    if (sym) {
        if (const char* name = sym(user, addr)) {
            fb_str(b, name);
            return;
        }
    }
    fb_hex(b, addr, 16);
}

static inline void fb_mem(FmtBuf* b, const FastDec& d, u8 mem_sz, bool show_size, u64 next_va, SymbolizeFn sym, void* user) {
    if (show_size && !d.agen) {
        if (mem_sz == 8) fb_lit(b, "qword ptr ", 10);
        else if (mem_sz == 4) fb_lit(b, "dword ptr ", 10);
        else if (mem_sz == 2) fb_lit(b, "word ptr ", 9);
        else if (mem_sz == 1) fb_lit(b, "byte ptr ", 9);
    }
    fb_ch(b, '[');
    if (d.base == GPR_IP) {
        fb_addr_abs(b, next_va + (u64)d.disp, sym, user);
    } else if (d.base == GPR_NONE && d.index == GPR_NONE) {
        fb_addr_abs(b, (u64)d.disp, sym, user);
    } else {
        if (d.base != GPR_NONE) fb_str(b, REG64[d.base]);
        if (d.index != GPR_NONE) {
            if (d.base != GPR_NONE) fb_ch(b, '+');
            fb_str(b, REG64[d.index]);
            fb_ch(b, '*');
            fb_ch(b, (char)('0' + d.scale));
        }
        if (d.has_disp && d.disp != 0) {
            if (d.disp > 0) {
                fb_ch(b, '+');
                fb_hex(b, (u64)d.disp, 2);
            } else {
                fb_ch(b, '-');
                fb_hex(b, (u64)(-d.disp), 2);
            }
        }
    }
    fb_ch(b, ']');
}

static inline void fb_imm(FmtBuf* b, u64 v, u8 op_sz) {
    if (op_sz == 1) v &= 0xFFu;
    else if (op_sz == 2) v &= 0xFFFFu;
    else if (op_sz == 4) v &= 0xFFFFFFFFull;
    fb_hex(b, v, 2);
}

static inline void fb_rm(FmtBuf* b, const FastDec& d, u8 sz, bool show_size, u64 next_va, SymbolizeFn sym, void* user) {
    if (d.is_mem) fb_mem(b, d, sz, show_size, next_va, sym, user);
    else fb_str(b, reg_name(d.rm_reg, sz, d.rex));
}

}  // namespace

// ---- public fast-path entry points ----

bool x86_fast_decode64(const u8* code, u32 avail, u64 base, Rva rva, Insn* out, u32* out_len) {
    FastDec d;
    if (!fast_decode64(code, avail, &d)) return false;
    Rva target = RVA_NONE;
    if (d.form == FF_REL || (d.mod0_rm5 && d.mnemonic != ZYDIS_MNEMONIC_NOP)) {
        const u64 t = base + rva + d.len + (u64)d.disp;
        if (t >= base && t - base < RVA_NONE) target = (Rva)(t - base);
    }
    *out = { rva, d.len, d.flow, d.mnemonic, target, 0 };
    *out_len = d.len;
    return true;
}

bool x86_fast_decode_ops64(const u8* code, u32 avail, u64 va, X86Ins* out) {
    FastDec d;
    if (!fast_decode64(code, avail, &d)) return false;
    memset(out, 0, sizeof(*out));
    out->len = d.len;
    out->kind = d.kind;
    out->cond = d.cond;
    out->op_size = d.op_sz;
    out->mnemonic = d.mnemonic;

    const u64 next = va + d.len;
    u32 n = 0;

    auto add_reg = [&](u8 gpr, u8 sz, u8 acc, u8 hidden) {
        X86Op& o = out->ops[n++];
        o.type = XOP_REG;
        o.size = sz;
        o.reg = gpr;
        o.base = o.index = GPR_NONE;
        o.access = acc;
        o.hidden = hidden;
    };
    auto add_rm = [&](u8 sz, u8 acc) {
        X86Op& o = out->ops[n++];
        o.size = sz;
        o.access = acc;
        if (d.is_mem) {
            o.type = XOP_MEM;
            o.reg = GPR_NONE;
            o.base = d.base;
            o.index = d.index;
            o.scale = d.scale;
            o.agen = d.agen;
            o.disp = d.base == GPR_IP ? (i64)(next + (u64)d.disp) : d.disp;
        } else {
            o.type = XOP_REG;
            o.reg = canon_gpr(d.rm_reg, sz, d.rex);
            o.base = o.index = GPR_NONE;
        }
    };
    auto add_imm = [&](u64 val, u8 sz) {
        X86Op& o = out->ops[n++];
        o.type = XOP_IMM;
        o.size = sz;
        o.reg = o.base = o.index = GPR_NONE;
        o.access = XACC_READ;
        o.imm = val;
    };
    auto add_stack_mem = [&](u8 acc) {
        X86Op& o = out->ops[n++];
        o.type = XOP_MEM;
        o.size = 8;
        o.reg = GPR_NONE;
        o.base = GPR_SP;
        o.index = GPR_NONE;
        o.access = acc;
        o.hidden = 1;
    };

    const u8 dst_acc = (u8)((d.dst_read ? XACC_READ : 0) | (d.dst_write ? XACC_WRITE : 0));

    switch (d.form) {
        case FF_NONE:
            out->visible = 0;
            break;
        case FF_R64:
            add_reg(d.reg, 8, dst_acc, 0);
            out->visible = 1;
            break;
        case FF_REL:
            add_imm(next + (u64)d.disp, d.dst_sz);
            out->visible = 1;
            break;
        case FF_MOV_RI:
            add_reg(canon_gpr(d.reg, d.dst_sz, d.rex), d.dst_sz, XACC_WRITE, 0);
            add_imm(d.imm, d.src_sz);
            out->visible = 2;
            break;
        case FF_RM_R:
            add_rm(d.dst_sz, dst_acc);
            add_reg(canon_gpr(d.reg, d.src_sz, d.rex), d.src_sz, XACC_READ, 0);
            out->visible = 2;
            break;
        case FF_R_RM: {
            // Note: cmovcc conditionally writes dst (Zydis marks CONDWRITE -> XACC_WRITE); src is READ.
            add_reg(canon_gpr(d.reg, d.dst_sz, d.rex), d.dst_sz, dst_acc, 0);
            add_rm(d.src_sz, d.agen ? 0 : XACC_READ);
            out->visible = 2;
            break;
        }
        case FF_RM_I:
            add_rm(d.dst_sz, dst_acc);
            add_imm(d.imm, d.src_sz);
            out->visible = 2;
            break;
        case FF_ACC_I:
            add_reg(0, d.dst_sz, dst_acc, 1);   // Zydis marks fixed al/eax/rax as IMPLICIT visibility
            add_imm(d.imm, d.src_sz);
            out->visible = 2;
            break;
        case FF_RM_ONLY:
            if (d.mnemonic == ZYDIS_MNEMONIC_NOP) {
                // 0F 1F /0: Zydis has 1 visible operand (no read/write actions)
                add_rm(d.dst_sz, 0);
            } else {
                add_rm(d.dst_sz, dst_acc);
            }
            out->visible = 1;
            break;
    }

    // Hidden operands matching Zydis's exact order:
    if (d.stack_op == 1) {          // push: rsp (RW), [rsp] (W)
        add_reg(GPR_SP, 8, XACC_READ | XACC_WRITE, 1);
        add_stack_mem(XACC_WRITE);
    } else if (d.stack_op == 2) {   // pop: rsp (RW), [rsp] (R)
        add_reg(GPR_SP, 8, XACC_READ | XACC_WRITE, 1);
        add_stack_mem(XACC_READ);
    } else if (d.stack_op == 3) {   // call: rip (RW), rsp (RW), [rsp] (W)
        add_reg(GPR_IP, 8, XACC_READ | XACC_WRITE, 1);
        add_reg(GPR_SP, 8, XACC_READ | XACC_WRITE, 1);
        add_stack_mem(XACC_WRITE);
    } else if (d.stack_op == 4) {   // ret: rip (W), rsp (RW), [rsp] (R)
        add_reg(GPR_IP, 8, XACC_WRITE, 1);
        add_reg(GPR_SP, 8, XACC_READ | XACC_WRITE, 1);
        add_stack_mem(XACC_READ);
    } else if (d.flow == FLOW_JMP || d.flow == FLOW_JMP_IND || d.flow == FLOW_JCC || d.flow == FLOW_TRAP) {
        add_reg(GPR_IP, 8, (d.flow == FLOW_JMP_IND || d.flow == FLOW_TRAP) ? XACC_WRITE : (XACC_READ | XACC_WRITE), 1);
    }

    if (d.writes_flags || d.reads_flags) {
        const u8 facc = (u8)((d.reads_flags ? XACC_READ : 0) | (d.writes_flags ? XACC_WRITE : 0));
        add_reg(GPR_OTHER, 8, facc, 1);
    }

    out->op_count = (u8)n;
    return true;
}

bool x86_fast_format64(const u8* code, u32 avail, u64 va, char* buf, u32 cap, SymbolizeFn sym, void* user,
                       u32* out_len) {
    FastDec d;
    if (!fast_decode64(code, avail, &d) || d.no_fmt || !cap) return false;
    FmtBuf fb = { buf, buf + cap - 1, false };
    const char* mn = ZydisMnemonicGetString((ZydisMnemonic)d.mnemonic);
    if (!mn) return false;
    fb_str(&fb, mn);

    const u64 next = va + d.len;
    switch (d.form) {
        case FF_NONE:
            break;
        case FF_R64:
            fb_ch(&fb, ' ');
            fb_str(&fb, REG64[d.reg]);
            break;
        case FF_REL:
            fb_ch(&fb, ' ');
            fb_addr_abs(&fb, next + (u64)d.disp, sym, user);
            break;
        case FF_MOV_RI:
            fb_ch(&fb, ' ');
            fb_str(&fb, reg_name(d.reg, d.dst_sz, d.rex));
            fb_lit(&fb, ", ", 2);
            fb_imm(&fb, d.imm, d.op_sz);
            break;
        case FF_RM_R:
            fb_ch(&fb, ' ');
            fb_rm(&fb, d, d.dst_sz, false, next, sym, user);
            fb_lit(&fb, ", ", 2);
            fb_str(&fb, reg_name(d.reg, d.src_sz, d.rex));
            break;
        case FF_R_RM: {
            // Show size prefix when mem size differs from reg size (movzx/movsx/movsxd r64, mem32); never for lea.
            const bool show_sz = d.dst_sz != d.src_sz;
            fb_ch(&fb, ' ');
            fb_str(&fb, reg_name(d.reg, d.dst_sz, d.rex));
            fb_lit(&fb, ", ", 2);
            fb_rm(&fb, d, d.src_sz, show_sz, next, sym, user);
            break;
        }
        case FF_RM_I:
            fb_ch(&fb, ' ');
            fb_rm(&fb, d, d.dst_sz, true, next, sym, user);
            fb_lit(&fb, ", ", 2);
            // Shifts (C0/C1) have an 8-bit count immediate even on 32/64-bit operands.
            fb_imm(&fb, d.imm, (d.mnemonic == ZYDIS_MNEMONIC_SHL || d.mnemonic == ZYDIS_MNEMONIC_SHR ||
                                d.mnemonic == ZYDIS_MNEMONIC_SAR) ? 1 : d.op_sz);
            break;
        case FF_ACC_I:
            fb_ch(&fb, ' ');
            fb_str(&fb, reg_name(0, d.dst_sz, d.rex));
            fb_lit(&fb, ", ", 2);
            fb_imm(&fb, d.imm, d.op_sz);
            break;
        case FF_RM_ONLY:
            fb_ch(&fb, ' ');
            fb_rm(&fb, d, d.dst_sz, false, next, sym, user);
            break;
    }

    if (fb.overflow) return false;      // let Zydis handle tiny-buffer truncation identically
    *fb.p = 0;
    *out_len = d.len;
    return true;
}
