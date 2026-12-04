// AArch64 (ARM64) POD decoder, VIXL-backed formatter, and ISA_ARM64 registration.
// All VIXL headers stay strictly inside this translation unit.
#include "arch/arm64.h"
#include "fmt/vm/isa.h"

#include <ctype.h>
#include <map>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Weverything"
#endif
#include "aarch64/decoder-aarch64.h"
#include "aarch64/disasm-aarch64.h"
#if defined(__clang__)
#pragma clang diagnostic pop
#endif

namespace {

// ---- low-level bit helpers ----

inline u32 rd32_le(const u8* p) {
    u32 v;
    memcpy(&v, p, 4);
    return v;
}

inline u32 bits(u32 w, u32 hi, u32 lo) {
    return (w >> lo) & ((1u << (hi - lo + 1)) - 1u);
}

inline u32 bit(u32 w, u32 pos) {
    return (w >> pos) & 1u;
}

inline i64 sext(u64 v, u32 width) {
    const u32 sh = 64u - width;
    return (i64)(v << sh) >> sh;
}

// ARMv8 DecodeBitMasks (immediate logical masks). Returns false on unallocated encodings.
bool decode_bitmask(u32 n, u32 imms, u32 immr, bool is64, u64* out_mask) {
    if (!is64 && n != 0) return false;
    const u32 comb = (n << 6) | (~imms & 0x3Fu);
    int len = -1;
    for (int i = 6; i >= 0; --i) {
        if ((comb >> i) & 1u) { len = i; break; }
    }
    if (len < 1) return false;
    const u32 esize = 1u << (u32)len;
    const u32 levels = esize - 1u;
    const u32 s = imms & levels;
    const u32 r = immr & levels;
    if (s == levels) return false;  // all-ones mask is unallocated
    const u64 emask = (esize == 64u) ? ~0ull : ((1ull << esize) - 1ull);
    u64 welem = (s + 1u == 64u) ? ~0ull : ((1ull << (s + 1u)) - 1ull);
    if (r != 0) {
        welem = ((welem >> r) | (welem << (esize - r))) & emask;
    }
    u64 res = welem;
    for (u32 shift = esize; shift < (is64 ? 64u : 32u); shift <<= 1) {
        res |= res << shift;
    }
    if (!is64) res &= 0xFFFFFFFFull;
    *out_mask = res;
    return true;
}

// ARMv8 VFPExpandImm(imm8) -> IEEE 754 binary64 bit pattern.
u64 expand_fp_imm8(u32 imm8) {
    const u64 sign = (u64)((imm8 >> 7) & 1u);
    const u64 b6 = (u64)((imm8 >> 6) & 1u);
    const u64 exp = (b6 ? 0x3FCull : 0x400ull) | ((imm8 >> 4) & 3ull);
    const u64 frac = (u64)(imm8 & 0xFu) << 48;
    return (sign << 63) | (exp << 52) | frac;
}

// ---- operand builders ----

inline Arm64Operand mk_reg(u8 rclass, u8 reg, u8 shift = A64SH_NONE, u8 shift_amt = 0) {
    Arm64Operand o = {};
    o.kind = A64O_REG;
    o.reg_class = rclass;
    o.reg = reg;
    o.idx_reg = 0xFFu;
    o.shift = shift;
    o.shift_amt = shift_amt;
    return o;
}

inline Arm64Operand mk_gpr(bool is64, u8 reg, bool sp_ok = false, u8 shift = A64SH_NONE, u8 shift_amt = 0) {
    u8 rc;
    if (reg == 31u && sp_ok) rc = is64 ? (u8)A64R_SP : (u8)A64R_WSP;
    else rc = is64 ? (u8)A64R_X : (u8)A64R_W;
    return mk_reg(rc, reg, shift, shift_amt);
}

inline Arm64Operand mk_imm(i64 val, u8 shift = A64SH_NONE, u8 shift_amt = 0) {
    Arm64Operand o = {};
    o.kind = A64O_IMM;
    o.idx_reg = 0xFFu;
    o.shift = shift;
    o.shift_amt = shift_amt;
    o.imm = val;
    return o;
}

inline Arm64Operand mk_fimm(u64 f64_bits) {
    Arm64Operand o = {};
    o.kind = A64O_FIMM;
    o.idx_reg = 0xFFu;
    o.imm = (i64)f64_bits;
    return o;
}

inline Arm64Operand mk_addr(u64 va) {
    Arm64Operand o = {};
    o.kind = A64O_ADDR;
    o.idx_reg = 0xFFu;
    o.imm = (i64)va;
    return o;
}

inline Arm64Operand mk_cond(u8 cond) {
    Arm64Operand o = {};
    o.kind = A64O_COND;
    o.idx_reg = 0xFFu;
    o.imm = (i64)cond;
    return o;
}

inline Arm64Operand mk_sysreg(u32 id) {
    Arm64Operand o = {};
    o.kind = A64O_SYSREG;
    o.reg_class = A64R_SYS;
    o.idx_reg = 0xFFu;
    o.imm = (i64)id;
    return o;
}

inline Arm64Operand mk_mem_imm(u8 base, i64 disp, u8 mode) {
    Arm64Operand o = {};
    o.kind = A64O_MEM;
    o.reg_class = (base == 31u) ? (u8)A64R_SP : (u8)A64R_X;
    o.reg = base;
    o.idx_reg = 0xFFu;
    o.addr_mode = mode;
    o.imm = disp;
    return o;
}

inline Arm64Operand mk_mem_reg(u8 base, u8 idx, u8 idx_class, u8 shift, u8 shift_amt) {
    Arm64Operand o = {};
    o.kind = A64O_MEM;
    o.reg_class = (base == 31u) ? (u8)A64R_SP : (u8)A64R_X;
    o.reg = base;
    o.idx_reg = idx;
    o.idx_class = idx_class;
    o.shift = shift;
    o.shift_amt = shift_amt;
    o.addr_mode = A64M_OFFSET;
    return o;
}

inline Arm64Operand mk_mem_lit(u64 target_va) {
    Arm64Operand o = {};
    o.kind = A64O_MEM;
    o.reg_class = A64R_NONE;
    o.idx_reg = 0xFFu;
    o.addr_mode = A64M_LITERAL;
    o.imm = (i64)target_va;
    return o;
}

inline u8 shift_from_2bit(u32 sh) {
    static const u8 k_sh[4] = { A64SH_LSL, A64SH_LSR, A64SH_ASR, A64SH_ROR };
    return k_sh[sh & 3u];
}

inline u8 extend_from_option(u32 opt) {
    static const u8 k_ext[8] = {
        A64SH_UXTB, A64SH_UXTH, A64SH_UXTW, A64SH_UXTX,
        A64SH_SXTB, A64SH_SXTH, A64SH_SXTW, A64SH_SXTX,
    };
    return k_ext[opt & 7u];
}

inline u8 fp_reg_class(u32 ftype) {
    switch (ftype & 3u) {
        case 0: return A64R_S;
        case 1: return A64R_D;
        case 3: return A64R_H;
        default: return A64R_NONE;
    }
}

inline u8 fp_byte_size(u32 ftype) {
    switch (ftype & 3u) {
        case 0: return 4;
        case 1: return 8;
        case 3: return 2;
        default: return 0;
    }
}

// ---- VIXL thread-local decoder & custom disassembler ----

class ProbeVisitor : public vixl::aarch64::DecoderVisitor {
  public:
    ProbeVisitor() : DecoderVisitor(kConstVisitor), unallocated_(true), is_simd_(false) {}
    void Reset() { unallocated_ = true; is_simd_ = false; }
    bool IsUnallocated() const { return unallocated_; }
    bool IsSimd() const { return is_simd_; }

    void Visit(vixl::aarch64::Metadata* metadata, const vixl::aarch64::Instruction* instr) override {
        (void)instr;
        if (!metadata || metadata->unallocated || metadata->form == "unallocated") {
            unallocated_ = true;
            is_simd_ = false;
            return;
        }
        unallocated_ = false;
        const std::string& f = metadata->form;
        is_simd_ = (f.find("asimd") != std::string::npos) ||
                   (f.find("sve") != std::string::npos) ||
                   (f.find("crypt") != std::string::npos);
    }

  private:
    bool unallocated_;
    bool is_simd_;
};

class PgA64Disasm : public vixl::aarch64::Disassembler {
  public:
    PgA64Disasm() : Disassembler(buf_, (int)sizeof(buf_)) {}

    void Begin(SymbolizeFn sym, void* user) {
        sym_ = sym;
        user_ = user;
        unallocated_ = false;
        buf_[0] = 0;
    }

    bool WasUnallocated() const { return unallocated_; }

  protected:
    void VisitUnallocated(const vixl::aarch64::Instruction* instr) override {
        (void)instr;
        unallocated_ = true;
        ResetOutput();
    }

    void VisitUnimplemented(const vixl::aarch64::Instruction* instr) override {
        (void)instr;
        unallocated_ = true;
        ResetOutput();
    }

    void AppendPCRelativeOffsetToOutput(const vixl::aarch64::Instruction* instr, int64_t offset) override {
        (void)instr;
        (void)offset;
        // Suppress VIXL's redundant "#+0x... " prefix; AppendCodeRelative* emits clean target VA or symbol.
    }

    void AppendCodeRelativeAddressToOutput(const vixl::aarch64::Instruction* instr, const void* addr) override {
        (void)instr;
        emit_target((u64)CodeRelativeAddress(addr));
    }

    void AppendCodeRelativeCodeAddressToOutput(const vixl::aarch64::Instruction* instr, const void* addr) override {
        (void)instr;
        emit_target((u64)CodeRelativeAddress(addr));
    }

    void AppendCodeRelativeDataAddressToOutput(const vixl::aarch64::Instruction* instr, const void* addr) override {
        (void)instr;
        emit_target((u64)CodeRelativeAddress(addr));
    }

  private:
    void emit_target(u64 target_va) {
        if (sym_) {
            const char* name = sym_(user_, target_va);
            if (name && name[0]) {
                // Clamp symbol length so VIXL's fixed buffer can never overflow.
                char tmp[220];
                snprintf(tmp, sizeof(tmp), "%.216s", name);
                AppendToOutput("%s", tmp);
                return;
            }
        }
        AppendToOutput("0x%llx", (unsigned long long)target_va);
    }

    char buf_[1024];
    SymbolizeFn sym_ = nullptr;
    void* user_ = nullptr;
    bool unallocated_ = false;
};

struct A64Tls {
    vixl::aarch64::Decoder probe_dec;
    ProbeVisitor probe_vis;
    vixl::aarch64::Decoder dis_dec;
    PgA64Disasm dis;

    A64Tls() {
        probe_dec.AppendVisitor(&probe_vis);
        dis_dec.AppendVisitor(&dis);
    }
};

A64Tls& a64_tls() {
    static thread_local A64Tls tls;
    return tls;
}

bool vixl_probe_a64(u32 word, bool* is_simd) {
    A64Tls& tls = a64_tls();
    tls.probe_vis.Reset();
    alignas(4) u32 tmp = word;
    tls.probe_dec.Decode(reinterpret_cast<const vixl::aarch64::Instruction*>(&tmp));
    if (is_simd) *is_simd = tls.probe_vis.IsSimd();
    return !tls.probe_vis.IsUnallocated();
}

// ---- mnemonic name table ----

const char* const k_a64_mnem[] = {
    "invalid", "unknown",
    // Branches & system control
    "b", "bl", "b.cond", "cbz", "cbnz", "tbz", "tbnz",
    "br", "blr", "ret", "eret",
    "braa", "brab", "blraa", "blrab", "retaa", "retab",
    "svc", "hvc", "smc", "brk", "hlt", "udf",
    "nop", "hint", "bti", "paciasp", "pacibsp", "autiasp", "autibsp", "xpaci", "xpacd",
    "dmb", "dsb", "isb", "clrex", "mrs", "msr", "sys",
    // PC-relative & moves
    "adr", "adrp",
    "mov", "movz", "movn", "movk",
    // Arithmetic & compare
    "add", "adds", "sub", "subs", "adc", "adcs", "sbc", "sbcs",
    "cmp", "cmn", "neg", "negs", "ngc",
    "mul", "madd", "msub", "mneg",
    "smull", "smaddl", "smsubl", "smulh",
    "umull", "umaddl", "umsubl", "umulh",
    "sdiv", "udiv",
    // Logical & bitfield & shifts
    "and", "ands", "orr", "orn", "eor", "eon", "bic", "bics", "tst", "mvn",
    "lsl", "lsr", "asr", "ror", "extr",
    "bfm", "sbfm", "ubfm",
    "ubfx", "sbfx", "bfi", "bfxil",
    "sxtb", "sxth", "sxtw", "uxtb", "uxth",
    "clz", "cls", "rbit", "rev", "rev16", "rev32",
    // Conditional select / compare
    "csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg",
    "ccmp", "ccmn",
    // Loads & stores
    "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw",
    "ldur", "ldurb", "ldurh", "ldursb", "ldursh", "ldursw",
    "str", "strb", "strh", "stur", "sturb", "sturh",
    "ldp", "ldpsw", "ldnp", "stp", "stnp",
    "ldar", "ldarb", "ldarh", "ldaxr", "ldaxrb", "ldaxrh", "ldxr", "ldxrb", "ldxrh",
    "stlr", "stlrb", "stlrh", "stlxr", "stlxrb", "stlxrh", "stxr", "stxrb", "stxrh",
    "prfm",
    // LSE atomics
    "cas", "casb", "cash", "casp",
    "swp", "swpb", "swph",
    "ldadd", "ldaddb", "ldaddh",
    "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax", "ldumin",
    // Scalar FP
    "fmov", "fadd", "fsub", "fmul", "fdiv", "fneg", "fabs", "fsqrt",
    "fmax", "fmin", "fmaxnm", "fminnm", "fmadd", "fmsub", "fnmadd", "fnmsub",
    "fcmp", "fcmpe", "fccmp", "fccmpe", "fcsel",
    "fcvt", "fcvtzs", "fcvtzu", "fcvtns", "fcvtnu", "fcvtms", "fcvtps", "fcvtas",
    "scvtf", "ucvtf",
    "frintn", "frintp", "frintm", "frintz", "frinta", "frintx", "frinti",
    // NEON / SIMD
    "simd",
};
static_assert(ARRAY_COUNT(k_a64_mnem) == A64_COUNT, "k_a64_mnem out of sync with Arm64Op");

// ---- structured A64 decoders by top-level group ----

// Group: Data Processing -- Immediate (op0 = 100x)
bool decode_dp_imm(u32 w, u64 va, Arm64Insn* out) {
    const u32 op0 = bits(w, 25, 23);
    const bool sf = bit(w, 31) != 0;
    const u8 rd = (u8)bits(w, 4, 0);
    const u8 rn = (u8)bits(w, 9, 5);
    out->size = sf ? 8 : 4;

    if ((op0 & 6u) == 0u) {
        // PC-relative addressing: ADR / ADRP
        const u32 immlo = bits(w, 30, 29);
        const u32 immhi = bits(w, 23, 5);
        const i64 imm21 = sext(((u64)immhi << 2) | immlo, 21);
        out->size = 8;
        out->mem_access = MEM_OFFSET;
        if (sf) {
            out->op = A64_ADRP;
            out->target = (va & ~0xFFFull) + (u64)(imm21 << 12);
        } else {
            out->op = A64_ADR;
            out->target = va + (u64)imm21;
        }
        out->ops[0] = mk_gpr(true, rd, false);
        out->ops[1] = mk_addr(out->target);
        out->nops = 2;
        return true;
    }
    if (op0 == 2u) {
        // Add/Subtract (immediate)
        const bool is_sub = bit(w, 30) != 0;
        const bool setf = bit(w, 29) != 0;
        const u32 sh = bit(w, 22);
        const u32 imm12 = bits(w, 21, 10);
        const i64 imm = (i64)((u64)imm12 << (sh ? 12u : 0u));
        out->setflags = setf ? 1 : 0;
        if (!setf && !is_sub && imm12 == 0 && sh == 0 && (rd == 31u || rn == 31u)) {
            out->op = A64_MOV;
            out->ops[0] = mk_gpr(sf, rd, true);
            out->ops[1] = mk_gpr(sf, rn, true);
            out->nops = 2;
            return true;
        }
        if (setf && rd == 31u) {
            out->op = is_sub ? A64_CMP : A64_CMN;
            out->ops[0] = mk_gpr(sf, rn, true);
            out->ops[1] = mk_imm(imm);
            out->nops = 2;
            return true;
        }
        static const u16 k_ops[4] = { A64_ADD, A64_ADDS, A64_SUB, A64_SUBS };
        out->op = k_ops[(is_sub ? 2u : 0u) | (setf ? 1u : 0u)];
        out->ops[0] = mk_gpr(sf, rd, !setf);
        out->ops[1] = mk_gpr(sf, rn, true);
        out->ops[2] = mk_imm(imm);
        out->nops = 3;
        return true;
    }
    if (op0 == 4u) {
        // Logical (immediate)
        const u32 opc = bits(w, 30, 29);
        const u32 n = bit(w, 22);
        const u32 immr = bits(w, 21, 16);
        const u32 imms = bits(w, 15, 10);
        u64 mask = 0;
        if (!decode_bitmask(n, imms, immr, sf, &mask)) return false;
        const bool setf = (opc == 3u);
        out->setflags = setf ? 1 : 0;
        if (opc == 3u && rd == 31u) {
            out->op = A64_TST;
            out->ops[0] = mk_gpr(sf, rn, false);
            out->ops[1] = mk_imm((i64)mask);
            out->nops = 2;
            return true;
        }
        if (opc == 1u && rn == 31u) {
            out->op = A64_MOV;
            out->ops[0] = mk_gpr(sf, rd, true);
            out->ops[1] = mk_imm((i64)mask);
            out->nops = 2;
            return true;
        }
        static const u16 k_log[4] = { A64_AND, A64_ORR, A64_EOR, A64_ANDS };
        out->op = k_log[opc];
        out->ops[0] = mk_gpr(sf, rd, !setf);
        out->ops[1] = mk_gpr(sf, rn, false);
        out->ops[2] = mk_imm((i64)mask);
        out->nops = 3;
        return true;
    }
    if (op0 == 5u) {
        // Move wide (immediate): MOVN / MOVZ / MOVK
        const u32 opc = bits(w, 30, 29);
        const u32 hw = bits(w, 22, 21);
        const u32 imm16 = bits(w, 20, 5);
        if (opc == 1u || (!sf && hw >= 2u)) return false;
        out->op = (opc == 0u) ? A64_MOVN : (opc == 2u) ? A64_MOVZ : A64_MOVK;
        const u8 sh_amt = (u8)(hw * 16u);
        out->ops[0] = mk_gpr(sf, rd, false);
        out->ops[1] = mk_imm((i64)imm16, sh_amt ? (u8)A64SH_LSL : (u8)A64SH_NONE, sh_amt);
        out->nops = 2;
        return true;
    }
    if (op0 == 6u) {
        // Bitfield: SBFM / BFM / UBFM + standard aliases
        const u32 opc = bits(w, 30, 29);
        const u32 n = bit(w, 22);
        const u32 immr = bits(w, 21, 16);
        const u32 imms = bits(w, 15, 10);
        if (opc == 3u || (n != (sf ? 1u : 0u))) return false;
        if (!sf && (immr >= 32u || imms >= 32u)) return false;
        const u32 width = sf ? 64u : 32u;
        if (opc == 0u) {
            // SBFM aliases
            if (immr == 0u && imms == 7u) {
                out->op = A64_SXTB;
                out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_gpr(false, rn); out->nops = 2; return true;
            }
            if (immr == 0u && imms == 15u) {
                out->op = A64_SXTH;
                out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_gpr(false, rn); out->nops = 2; return true;
            }
            if (sf && immr == 0u && imms == 31u) {
                out->op = A64_SXTW;
                out->ops[0] = mk_gpr(true, rd); out->ops[1] = mk_gpr(false, rn); out->nops = 2; return true;
            }
            if (imms == width - 1u) {
                out->op = A64_ASR;
                out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_gpr(sf, rn); out->ops[2] = mk_imm((i64)immr);
                out->nops = 3; return true;
            }
            if (imms >= immr) {
                out->op = A64_SBFX;
                out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_gpr(sf, rn);
                out->ops[2] = mk_imm((i64)immr); out->ops[3] = mk_imm((i64)(imms - immr + 1u));
                out->nops = 4; return true;
            }
            out->op = A64_SBFM;
        } else if (opc == 2u) {
            // UBFM aliases
            if (!sf && immr == 0u && imms == 7u) {
                out->op = A64_UXTB;
                out->ops[0] = mk_gpr(false, rd); out->ops[1] = mk_gpr(false, rn); out->nops = 2; return true;
            }
            if (!sf && immr == 0u && imms == 15u) {
                out->op = A64_UXTH;
                out->ops[0] = mk_gpr(false, rd); out->ops[1] = mk_gpr(false, rn); out->nops = 2; return true;
            }
            if (imms != width - 1u && imms + 1u == immr) {
                out->op = A64_LSL;
                out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_gpr(sf, rn);
                out->ops[2] = mk_imm((i64)(width - immr));
                out->nops = 3; return true;
            }
            if (imms == width - 1u) {
                out->op = A64_LSR;
                out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_gpr(sf, rn); out->ops[2] = mk_imm((i64)immr);
                out->nops = 3; return true;
            }
            if (imms >= immr) {
                out->op = A64_UBFX;
                out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_gpr(sf, rn);
                out->ops[2] = mk_imm((i64)immr); out->ops[3] = mk_imm((i64)(imms - immr + 1u));
                out->nops = 4; return true;
            }
            out->op = A64_UBFM;
        } else {
            // BFM aliases
            if (imms < immr && rn != 31u) {
                out->op = A64_BFI;
                out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_gpr(sf, rn);
                out->ops[2] = mk_imm((i64)((width - immr) & (width - 1u)));
                out->ops[3] = mk_imm((i64)(imms + 1u));
                out->nops = 4; return true;
            }
            if (imms >= immr) {
                out->op = A64_BFXIL;
                out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_gpr(sf, rn);
                out->ops[2] = mk_imm((i64)immr); out->ops[3] = mk_imm((i64)(imms - immr + 1u));
                out->nops = 4; return true;
            }
            out->op = A64_BFM;
        }
        out->ops[0] = mk_gpr(sf, rd);
        out->ops[1] = mk_gpr(sf, rn);
        out->ops[2] = mk_imm((i64)immr);
        out->ops[3] = mk_imm((i64)imms);
        out->nops = 4;
        return true;
    }
    if (op0 == 7u) {
        // Extract (EXTR / ROR)
        const u32 op21 = bits(w, 30, 29);
        const u32 n = bit(w, 22);
        const u32 o0 = bit(w, 21);
        const u8 rm = (u8)bits(w, 20, 16);
        const u32 imms = bits(w, 15, 10);
        if (op21 != 0u || o0 != 0u || n != (sf ? 1u : 0u)) return false;
        if (!sf && imms >= 32u) return false;
        if (rn == rm) {
            out->op = A64_ROR;
            out->ops[0] = mk_gpr(sf, rd);
            out->ops[1] = mk_gpr(sf, rn);
            out->ops[2] = mk_imm((i64)imms);
            out->nops = 3;
        } else {
            out->op = A64_EXTR;
            out->ops[0] = mk_gpr(sf, rd);
            out->ops[1] = mk_gpr(sf, rn);
            out->ops[2] = mk_gpr(sf, rm);
            out->ops[3] = mk_imm((i64)imms);
            out->nops = 4;
        }
        return true;
    }
    return false;
}

// Group: Branches, Exception Generating & System (op0 = 101x)
bool decode_branch_sys(u32 w, u64 va, Arm64Insn* out) {
    const u32 op0 = bits(w, 31, 29);
    const u32 op1 = bits(w, 25, 22);
    out->size = 8;

    // Unconditional branch (immediate): B / BL
    if ((op0 & 3u) == 0u) {
        const i64 imm26 = sext(bits(w, 25, 0), 26);
        out->target = va + (u64)(imm26 << 2);
        if (bit(w, 31)) {
            out->op = A64_BL;
            out->flow = FLOW_CALL;
        } else {
            out->op = A64_B;
            out->flow = FLOW_JMP;
        }
        out->ops[0] = mk_addr(out->target);
        out->nops = 1;
        return true;
    }

    // Compare and branch (immediate): CBZ / CBNZ
    if ((op0 & 3u) == 1u && bit(w, 25) == 0u) {
        const bool sf = bit(w, 31) != 0;
        const bool nz = bit(w, 24) != 0;
        const i64 imm19 = sext(bits(w, 23, 5), 19);
        const u8 rt = (u8)bits(w, 4, 0);
        out->size = sf ? 8 : 4;
        out->op = nz ? A64_CBNZ : A64_CBZ;
        out->flow = FLOW_JCC;
        out->target = va + (u64)(imm19 << 2);
        out->ops[0] = mk_gpr(sf, rt);
        out->ops[1] = mk_addr(out->target);
        out->nops = 2;
        return true;
    }

    // Test and branch (immediate): TBZ / TBNZ
    if ((op0 & 3u) == 1u && bit(w, 25) == 1u) {
        const u32 b5 = bit(w, 31);
        const bool nz = bit(w, 24) != 0;
        const u32 b40 = bits(w, 23, 19);
        const i64 imm14 = sext(bits(w, 18, 5), 14);
        const u8 rt = (u8)bits(w, 4, 0);
        const u32 bitpos = (b5 << 5) | b40;
        out->size = b5 ? 8 : 4;
        out->op = nz ? A64_TBNZ : A64_TBZ;
        out->flow = FLOW_JCC;
        out->target = va + (u64)(imm14 << 2);
        out->ops[0] = mk_gpr(b5 != 0, rt);
        out->ops[1] = mk_imm((i64)bitpos);
        out->ops[2] = mk_addr(out->target);
        out->nops = 3;
        return true;
    }

    // Conditional branch (immediate): B.cond
    if (op0 == 2u && bit(w, 25) == 0u && bit(w, 24) == 0u) {
        if (bit(w, 4) != 0u) return false;  // BC.cond handled by VIXL fallback if needed
        const i64 imm19 = sext(bits(w, 23, 5), 19);
        const u8 c = (u8)bits(w, 3, 0);
        out->op = A64_B_COND;
        out->flow = FLOW_JCC;
        out->cond = c;
        out->target = va + (u64)(imm19 << 2);
        out->ops[0] = mk_addr(out->target);
        out->nops = 1;
        return true;
    }

    if (op0 == 6u) {
        // Exception generation: 1101 0100 ...
        if ((op1 & 0xCu) == 0u) {
            const u32 opc = bits(w, 23, 21);
            const u32 imm16 = bits(w, 20, 5);
            const u32 op2 = bits(w, 4, 2);
            const u32 ll = bits(w, 1, 0);
            if (op2 != 0u) return false;
            out->ops[0] = mk_imm((i64)imm16);
            out->nops = 1;
            if (opc == 0u && ll == 1u) { out->op = A64_SVC; return true; }
            if (opc == 0u && ll == 2u) { out->op = A64_HVC; return true; }
            if (opc == 0u && ll == 3u) { out->op = A64_SMC; return true; }
            if (opc == 1u && ll == 0u) { out->op = A64_BRK; out->flow = FLOW_TRAP; return true; }
            if (opc == 2u && ll == 0u) { out->op = A64_HLT; out->flow = FLOW_TRAP; return true; }
            return false;
        }
        // System instructions: 1101 0101 00 ...
        if (op1 == 4u) {
            const u32 l = bit(w, 21);
            const u32 s_op0 = bits(w, 20, 19);
            const u32 s_op1 = bits(w, 18, 16);
            const u32 crn = bits(w, 15, 12);
            const u32 crm = bits(w, 11, 8);
            const u32 s_op2 = bits(w, 7, 5);
            const u8 rt = (u8)bits(w, 4, 0);
            if (l == 0u && s_op0 == 0u && s_op1 == 3u && crn == 2u && rt == 31u) {
                // Hints
                if (crm == 0u && s_op2 == 0u) { out->op = A64_NOP; return true; }
                if (crm == 3u && s_op2 == 1u) { out->op = A64_PACIASP; return true; }
                if (crm == 3u && s_op2 == 3u) { out->op = A64_PACIBSP; return true; }
                if (crm == 3u && s_op2 == 5u) { out->op = A64_AUTIASP; return true; }
                if (crm == 3u && s_op2 == 7u) { out->op = A64_AUTIBSP; return true; }
                if (crm == 4u && (s_op2 & 1u) == 0u) {
                    out->op = A64_BTI;
                    out->ops[0] = mk_imm((i64)(s_op2 >> 1));
                    out->nops = 1;
                    return true;
                }
                out->op = A64_HINT;
                out->ops[0] = mk_imm((i64)((crm << 3) | s_op2));
                out->nops = 1;
                return true;
            }
            if (l == 0u && s_op0 == 0u && s_op1 == 3u && crn == 3u && rt == 31u) {
                // Barriers / CLREX
                if (s_op2 == 2u) { out->op = A64_CLREX; out->ops[0] = mk_imm((i64)crm); out->nops = 1; return true; }
                if (s_op2 == 4u) { out->op = A64_DSB; out->ops[0] = mk_imm((i64)crm); out->nops = 1; return true; }
                if (s_op2 == 5u) { out->op = A64_DMB; out->ops[0] = mk_imm((i64)crm); out->nops = 1; return true; }
                if (s_op2 == 6u) { out->op = A64_ISB; out->ops[0] = mk_imm((i64)crm); out->nops = 1; return true; }
                return false;
            }
            if (l == 0u && s_op0 == 0u && crn == 4u && rt == 31u) {
                // MSR (immediate)
                out->op = A64_MSR;
                out->ops[0] = mk_sysreg(bits(w, 20, 5));
                out->ops[1] = mk_imm((i64)crm);
                out->nops = 2;
                return true;
            }
            if (s_op0 == 1u) {
                // SYS / SYSL
                out->op = A64_SYS;
                out->ops[0] = mk_sysreg(bits(w, 20, 5));
                out->ops[1] = mk_gpr(true, rt);
                out->nops = 2;
                return true;
            }
            if (s_op0 >= 2u) {
                const u32 sysid = bits(w, 20, 5);
                if (l == 1u) {
                    out->op = A64_MRS;
                    out->ops[0] = mk_gpr(true, rt);
                    out->ops[1] = mk_sysreg(sysid);
                } else {
                    out->op = A64_MSR;
                    out->ops[0] = mk_sysreg(sysid);
                    out->ops[1] = mk_gpr(true, rt);
                }
                out->nops = 2;
                return true;
            }
            return false;
        }
        // Unconditional branch (register): 1101 011 ...
        if ((op1 & 0x8u) == 8u) {
            const u32 opc = bits(w, 24, 21);
            const u32 op2 = bits(w, 20, 16);
            const u32 op3 = bits(w, 15, 10);
            const u8 rn = (u8)bits(w, 9, 5);
            const u8 op4 = (u8)bits(w, 4, 0);
            if (op2 != 31u) return false;
            if (op3 == 0u && op4 == 0u) {
                if (opc == 0u) {
                    out->op = A64_BR; out->flow = FLOW_JMP_IND;
                    out->ops[0] = mk_gpr(true, rn); out->nops = 1; return true;
                }
                if (opc == 1u) {
                    out->op = A64_BLR; out->flow = FLOW_CALL_IND;
                    out->ops[0] = mk_gpr(true, rn); out->nops = 1; return true;
                }
                if (opc == 2u) {
                    out->op = A64_RET; out->flow = FLOW_RET;
                    out->ops[0] = mk_gpr(true, rn); out->nops = 1; return true;
                }
                if (opc == 4u && rn == 31u) {
                    out->op = A64_ERET; out->flow = FLOW_RET; return true;
                }
                return false;
            }
            // PAC branch variants: op3 = 0b000010 (Key A) or 0b000011 (Key B)
            if (op3 == 2u || op3 == 3u) {
                const bool key_b = (op3 == 3u);
                if (opc == 0u && op4 == 31u) {
                    out->op = key_b ? A64_BRAB : A64_BRAA; out->flow = FLOW_JMP_IND;
                    out->ops[0] = mk_gpr(true, rn); out->nops = 1; return true;
                }
                if (opc == 1u && op4 == 31u) {
                    out->op = key_b ? A64_BLRAB : A64_BLRAA; out->flow = FLOW_CALL_IND;
                    out->ops[0] = mk_gpr(true, rn); out->nops = 1; return true;
                }
                if (opc == 2u && rn == 31u && op4 == 31u) {
                    out->op = key_b ? A64_RETAB : A64_RETAA; out->flow = FLOW_RET; return true;
                }
                if (opc == 4u && rn == 31u && op4 == 31u) {
                    out->op = A64_ERET; out->flow = FLOW_RET; return true;
                }
                if (opc == 8u) {
                    out->op = key_b ? A64_BRAB : A64_BRAA; out->flow = FLOW_JMP_IND;
                    out->ops[0] = mk_gpr(true, rn); out->ops[1] = mk_gpr(true, op4, true); out->nops = 2; return true;
                }
                if (opc == 9u) {
                    out->op = key_b ? A64_BLRAB : A64_BLRAA; out->flow = FLOW_CALL_IND;
                    out->ops[0] = mk_gpr(true, rn); out->ops[1] = mk_gpr(true, op4, true); out->nops = 2; return true;
                }
            }
            return false;
        }
    }
    return false;
}

// Group: Loads and Stores (op0 & 0x5 == 0x4)
bool decode_ldst(u32 w, u64 va, Arm64Insn* out) {
    const u32 op0 = bits(w, 31, 28);
    const u32 op1 = bit(w, 26);
    const u32 op2 = bits(w, 24, 23);
    const u32 op3 = bits(w, 21, 16);
    const u32 op4 = bits(w, 11, 10);
    const u8 rn = (u8)bits(w, 9, 5);
    const u8 rt = (u8)bits(w, 4, 0);

    // Load/Store Exclusive & Ordered + CAS / CASP: bits(29,24) == 001000
    if ((op0 & 3u) == 0u && op1 == 0u && bit(w, 24) == 0u) {
        const u32 sz = bits(w, 31, 30);
        const u32 o2 = bit(w, 23);
        const u32 l = bit(w, 22);
        const u32 o1 = bit(w, 21);
        const u8 rs = (u8)bits(w, 20, 16);
        const u32 o0 = bit(w, 15);
        const u8 rt2 = (u8)bits(w, 14, 10);
        const u8 bytes = (u8)(1u << sz);
        const bool is64 = (sz == 3u);
        out->size = is64 ? 8 : 4;
        if (o2 == 0u && o1 == 0u) {
            // Single exclusive / ordered
            if (l == 1u) {
                out->mem_access = MEM_READ; out->mem_size = bytes;
                if (o0 == 0u) {
                    static const u16 k_ldxr[4] = { A64_LDXRB, A64_LDXRH, A64_LDXR, A64_LDXR };
                    out->op = k_ldxr[sz];
                } else {
                    static const u16 k_ldaxr[4] = { A64_LDAXRB, A64_LDAXRH, A64_LDAXR, A64_LDAXR };
                    out->op = k_ldaxr[sz];
                }
                out->ops[0] = mk_gpr(is64, rt);
                out->ops[1] = mk_mem_imm(rn, 0, A64M_OFFSET);
                out->nops = 2;
                return true;
            } else {
                out->mem_access = MEM_WRITE; out->mem_size = bytes;
                if (o0 == 0u) {
                    static const u16 k_stxr[4] = { A64_STXRB, A64_STXRH, A64_STXR, A64_STXR };
                    out->op = k_stxr[sz];
                } else {
                    static const u16 k_stlxr[4] = { A64_STLXRB, A64_STLXRH, A64_STLXR, A64_STLXR };
                    out->op = k_stlxr[sz];
                }
                out->ops[0] = mk_gpr(false, rs);
                out->ops[1] = mk_gpr(is64, rt);
                out->ops[2] = mk_mem_imm(rn, 0, A64M_OFFSET);
                out->nops = 3;
                return true;
            }
        }
        if (o2 == 1u && o1 == 0u && o0 == 1u) {
            // Load-acquire / Store-release (LDAR* / STLR*)
            if (l == 1u) {
                static const u16 k_ldar[4] = { A64_LDARB, A64_LDARH, A64_LDAR, A64_LDAR };
                out->op = k_ldar[sz]; out->mem_access = MEM_READ; out->mem_size = bytes;
            } else {
                static const u16 k_stlr[4] = { A64_STLRB, A64_STLRH, A64_STLR, A64_STLR };
                out->op = k_stlr[sz]; out->mem_access = MEM_WRITE; out->mem_size = bytes;
            }
            out->ops[0] = mk_gpr(is64, rt);
            out->ops[1] = mk_mem_imm(rn, 0, A64M_OFFSET);
            out->nops = 2;
            return true;
        }
        if (o2 == 1u && o1 == 1u) {
            // CAS / CASB / CASH
            static const u16 k_cas[4] = { A64_CASB, A64_CASH, A64_CAS, A64_CAS };
            out->op = k_cas[sz];
            out->mem_access = MEM_WRITE;
            out->mem_size = bytes;
            out->ops[0] = mk_gpr(is64, rs);
            out->ops[1] = mk_gpr(is64, rt);
            out->ops[2] = mk_mem_imm(rn, 0, A64M_OFFSET);
            out->nops = 3;
            return true;
        }
        if (o2 == 0u && o1 == 1u && (sz == 0u || sz == 2u) && rt2 == 31u) {
            return false;
        }
        if (o2 == 0u && o1 == 1u && (sz == 0u || sz == 2u)) {
            // CASP
            const bool p64 = (sz == 2u);
            out->op = A64_CASP;
            out->size = p64 ? 8 : 4;
            out->mem_access = MEM_WRITE;
            out->mem_size = p64 ? 16 : 8;
            out->ops[0] = mk_gpr(p64, rs);
            out->ops[1] = mk_gpr(p64, (u8)((rs + 1u) & 31u));
            out->ops[2] = mk_gpr(p64, rt);
            out->ops[3] = mk_gpr(p64, (u8)((rt + 1u) & 31u));
            out->ops[4] = mk_mem_imm(rn, 0, A64M_OFFSET);
            out->nops = 5;
            return true;
        }
        return false;
    }

    // Load register (literal): bits(29,27) == 011 && bits(25,24) == 00
    if ((op0 & 3u) == 1u && bit(w, 25) == 0u && bit(w, 24) == 0u) {
        const u32 opc = bits(w, 31, 30);
        const bool is_v = (op1 != 0u);
        const i64 imm19 = sext(bits(w, 23, 5), 19);
        const u64 target = va + (u64)(imm19 << 2);
        if (!is_v) {
            if (opc == 0u) {
                out->op = A64_LDR; out->size = 4; out->mem_size = 4; out->mem_access = MEM_READ;
                out->ops[0] = mk_gpr(false, rt);
            } else if (opc == 1u) {
                out->op = A64_LDR; out->size = 8; out->mem_size = 8; out->mem_access = MEM_READ;
                out->ops[0] = mk_gpr(true, rt);
            } else if (opc == 2u) {
                out->op = A64_LDRSW; out->size = 8; out->mem_size = 4; out->mem_access = MEM_READ;
                out->ops[0] = mk_gpr(true, rt);
            } else {
                out->op = A64_PRFM; out->size = 8; out->mem_size = 0; out->mem_access = MEM_NONE;
                out->ops[0] = mk_imm((i64)rt);
            }
        } else {
            if (opc == 3u) return false;
            out->op = A64_LDR;
            out->mem_access = MEM_READ;
            if (opc == 0u) { out->size = 4; out->mem_size = 4; out->is_fp = 1; out->ops[0] = mk_reg(A64R_S, rt); }
            else if (opc == 1u) { out->size = 8; out->mem_size = 8; out->is_fp = 1; out->ops[0] = mk_reg(A64R_D, rt); }
            else { out->size = 16; out->mem_size = 16; out->is_vec = 1; out->ops[0] = mk_reg(A64R_Q, rt); }
        }
        out->target = target;
        out->ops[1] = mk_mem_lit(target);
        out->nops = 2;
        return true;
    }

    // Load/Store register pair (LDNP/STNP, LDP/STP post/offset/pre): bits(29,27) == 101
    if ((op0 & 3u) == 2u) {
        const u32 opc = bits(w, 31, 30);
        const bool is_v = (op1 != 0u);
        const u32 mode_bits = bits(w, 25, 23);
        const bool is_load = bit(w, 22) != 0u;
        const i64 imm7 = sext(bits(w, 21, 15), 7);
        const u8 rt2 = (u8)bits(w, 14, 10);
        if (mode_bits > 3u || opc == 3u) return false;
        if (!is_v && opc == 1u && (!is_load || mode_bits == 0u)) return false;

        u8 rclass = A64R_X;
        u32 scale = 3u;
        if (!is_v) {
            if (opc == 0u) { rclass = A64R_W; scale = 2u; out->size = 4; }
            else if (opc == 1u) { rclass = A64R_X; scale = 2u; out->size = 8; }
            else { rclass = A64R_X; scale = 3u; out->size = 8; }
        } else {
            if (opc == 0u) { rclass = A64R_S; scale = 2u; out->size = 4; out->is_fp = 1; }
            else if (opc == 1u) { rclass = A64R_D; scale = 3u; out->size = 8; out->is_fp = 1; }
            else { rclass = A64R_Q; scale = 4u; out->size = 16; out->is_vec = 1; }
        }

        u8 amode = A64M_OFFSET;
        if (mode_bits == 0u) {
            out->op = is_load ? A64_LDNP : A64_STNP;
            amode = A64M_OFFSET;
        } else {
            if (!is_v && opc == 1u) out->op = A64_LDPSW;
            else out->op = is_load ? A64_LDP : A64_STP;
            amode = (mode_bits == 1u) ? (u8)A64M_POST : (mode_bits == 3u) ? (u8)A64M_PRE : (u8)A64M_OFFSET;
        }
        out->mem_access = is_load ? MEM_READ : MEM_WRITE;
        out->mem_size = (u8)(2u << scale);
        out->ops[0] = mk_reg(rclass, rt);
        out->ops[1] = mk_reg(rclass, rt2);
        out->ops[2] = mk_mem_imm(rn, imm7 << scale, amode);
        out->nops = 3;
        return true;
    }

    // Load/Store single register & LSE atomics: bits(29,27) == 111
    if ((op0 & 3u) == 3u) {
        const u32 sz = bits(w, 31, 30);
        const bool is_v = (op1 != 0u);
        const u32 opc = bits(w, 23, 22);

        // LSE atomic memory ops: V=0, bits(25,24)=00, bit21=1, bits(11,10)=00
        if (!is_v && bit(w, 25) == 0u && bit(w, 24) == 0u && bit(w, 21) == 1u && op4 == 0u) {
            const u32 o3 = bit(w, 15);
            const u32 opc_a = bits(w, 14, 12);
            const u8 rs = (u8)bits(w, 20, 16);
            const bool is64 = (sz == 3u);
            out->size = is64 ? 8 : 4;
            out->mem_access = MEM_WRITE;
            out->mem_size = (u8)(1u << sz);
            if (o3 == 0u && opc_a <= 7u) {
                if (opc_a == 0u) {
                    static const u16 k_ldadd[4] = { A64_LDADDB, A64_LDADDH, A64_LDADD, A64_LDADD };
                    out->op = k_ldadd[sz];
                } else {
                    static const u16 k_lse[8] = {
                        A64_LDADD, A64_LDCLR, A64_LDEOR, A64_LDSET,
                        A64_LDSMAX, A64_LDSMIN, A64_LDUMAX, A64_LDUMIN
                    };
                    out->op = k_lse[opc_a];
                }
            } else if (o3 == 1u && opc_a == 0u) {
                static const u16 k_swp[4] = { A64_SWPB, A64_SWPH, A64_SWP, A64_SWP };
                out->op = k_swp[sz];
            } else {
                return false;
            }
            out->ops[0] = mk_gpr(is64, rs);
            out->ops[1] = mk_gpr(is64, rt);
            out->ops[2] = mk_mem_imm(rn, 0, A64M_OFFSET);
            out->nops = 3;
            return true;
        }

        // Standard single load/store (unsigned imm, unscaled, post-index, pre-index, reg offset)
        if (bit(w, 25) != 0u) return false;
        const bool is_uimm = (bit(w, 24) != 0u);
        const bool is_reg_or_pac = (!is_uimm && bit(w, 21) != 0u);

        // Determine op, reg class, scale, mem_size, read/write
        u16 ldst_op = A64_INVALID;
        u16 ldst_unscaled_op = A64_INVALID;
        u8 rclass = A64R_W;
        u32 scale = sz;
        u8 msize = (u8)(1u << sz);
        u8 macc = MEM_NONE;
        bool is_prfm = false;

        if (!is_v) {
            if (sz == 0u) {
                if (opc == 0u) { ldst_op = A64_STRB; ldst_unscaled_op = A64_STURB; rclass = A64R_W; macc = MEM_WRITE; }
                else if (opc == 1u) { ldst_op = A64_LDRB; ldst_unscaled_op = A64_LDURB; rclass = A64R_W; macc = MEM_READ; }
                else if (opc == 2u) { ldst_op = A64_LDRSB; ldst_unscaled_op = A64_LDURSB; rclass = A64R_X; macc = MEM_READ; }
                else { ldst_op = A64_LDRSB; ldst_unscaled_op = A64_LDURSB; rclass = A64R_W; macc = MEM_READ; }
            } else if (sz == 1u) {
                if (opc == 0u) { ldst_op = A64_STRH; ldst_unscaled_op = A64_STURH; rclass = A64R_W; macc = MEM_WRITE; }
                else if (opc == 1u) { ldst_op = A64_LDRH; ldst_unscaled_op = A64_LDURH; rclass = A64R_W; macc = MEM_READ; }
                else if (opc == 2u) { ldst_op = A64_LDRSH; ldst_unscaled_op = A64_LDURSH; rclass = A64R_X; macc = MEM_READ; }
                else { ldst_op = A64_LDRSH; ldst_unscaled_op = A64_LDURSH; rclass = A64R_W; macc = MEM_READ; }
            } else if (sz == 2u) {
                if (opc == 0u) { ldst_op = A64_STR; ldst_unscaled_op = A64_STUR; rclass = A64R_W; macc = MEM_WRITE; }
                else if (opc == 1u) { ldst_op = A64_LDR; ldst_unscaled_op = A64_LDUR; rclass = A64R_W; macc = MEM_READ; }
                else if (opc == 2u) { ldst_op = A64_LDRSW; ldst_unscaled_op = A64_LDURSW; rclass = A64R_X; macc = MEM_READ; }
                else return false;
            } else {
                if (opc == 0u) { ldst_op = A64_STR; ldst_unscaled_op = A64_STUR; rclass = A64R_X; macc = MEM_WRITE; }
                else if (opc == 1u) { ldst_op = A64_LDR; ldst_unscaled_op = A64_LDUR; rclass = A64R_X; macc = MEM_READ; }
                else if (opc == 2u) { ldst_op = A64_PRFM; ldst_unscaled_op = A64_PRFM; is_prfm = true; msize = 0; macc = MEM_NONE; }
                else return false;
            }
            out->size = (rclass == A64R_X) ? 8 : 4;
        } else {
            if (sz == 0u && (opc & 2u)) {
                scale = 4u; msize = 16; rclass = A64R_Q; out->size = 16; out->is_vec = 1;
                const bool ld = (opc & 1u) != 0u;
                ldst_op = ld ? A64_LDR : A64_STR;
                ldst_unscaled_op = ld ? A64_LDUR : A64_STUR;
                macc = ld ? MEM_READ : MEM_WRITE;
            } else if (opc <= 1u) {
                static const u8 k_vrc[4] = { A64R_B, A64R_H, A64R_S, A64R_D };
                rclass = k_vrc[sz];
                out->size = msize;
                out->is_fp = 1;
                ldst_op = (opc == 1u) ? A64_LDR : A64_STR;
                ldst_unscaled_op = (opc == 1u) ? A64_LDUR : A64_STUR;
                macc = (opc == 1u) ? MEM_READ : MEM_WRITE;
            } else {
                return false;
            }
        }

        out->mem_access = macc;
        out->mem_size = msize;
        out->ops[0] = is_prfm ? mk_imm((i64)rt) : mk_reg(rclass, rt);

        if (is_uimm) {
            const u32 imm12 = bits(w, 21, 10);
            out->op = ldst_op;
            out->ops[1] = mk_mem_imm(rn, (i64)((u64)imm12 << scale), A64M_OFFSET);
            out->nops = 2;
            return true;
        }
        if (!is_reg_or_pac) {
            const i64 imm9 = sext(bits(w, 20, 12), 9);
            if (op4 == 0u) {
                out->op = ldst_unscaled_op;
                out->ops[1] = mk_mem_imm(rn, imm9, A64M_OFFSET);
                out->nops = 2;
                return true;
            }
            if (op4 == 1u && !is_prfm) {
                out->op = ldst_op;
                out->ops[1] = mk_mem_imm(rn, imm9, A64M_POST);
                out->nops = 2;
                return true;
            }
            if (op4 == 3u && !is_prfm) {
                out->op = ldst_op;
                out->ops[1] = mk_mem_imm(rn, imm9, A64M_PRE);
                out->nops = 2;
                return true;
            }
            if (op4 == 2u && !is_v && !is_prfm) {
                // LDTR* / STTR* unprivileged
                out->op = ldst_op;
                out->ops[1] = mk_mem_imm(rn, imm9, A64M_OFFSET);
                out->nops = 2;
                return true;
            }
            return false;
        }
        // Register offset: bit21 == 1 && op4 == 2
        if (op4 == 2u) {
            const u8 rm = (u8)bits(w, 20, 16);
            const u32 option = bits(w, 15, 13);
            const u32 sbit = bit(w, 12);
            if (option != 2u && option != 3u && option != 6u && option != 7u) return false;
            const u8 idx_cls = (option & 1u) ? (u8)A64R_X : (u8)A64R_W;
            const u8 sh = (option == 2u) ? (u8)A64SH_UXTW :
                          (option == 3u) ? (u8)A64SH_LSL :
                          (option == 6u) ? (u8)A64SH_SXTW : (u8)A64SH_SXTX;
            out->op = ldst_op;
            out->ops[1] = mk_mem_reg(rn, rm, idx_cls, sh, sbit ? (u8)scale : 0u);
            out->nops = 2;
            return true;
        }
        (void)op2; (void)op3;
        return false;
    }

    return false;
}

// Group: Data Processing -- Register (op0 & 0x7 == 0x5)
bool decode_dp_reg(u32 w, Arm64Insn* out) {
    const bool sf = bit(w, 31) != 0;
    const u32 op0 = bit(w, 30);
    const u32 op1 = bit(w, 28);
    const u32 op2 = bits(w, 24, 21);
    const u8 rm = (u8)bits(w, 20, 16);
    const u8 rn = (u8)bits(w, 9, 5);
    const u8 rd = (u8)bits(w, 4, 0);
    out->size = sf ? 8 : 4;

    if (op1 == 0u && bit(w, 24) == 0u) {
        // Logical (shifted register)
        const u32 opc = bits(w, 30, 29);
        const u32 sh = bits(w, 23, 22);
        const u32 n = bit(w, 21);
        const u32 imm6 = bits(w, 15, 10);
        if (!sf && imm6 >= 32u) return false;
        const bool setf = (opc == 3u);
        out->setflags = setf ? 1 : 0;
        const u8 sk = (imm6 != 0u || sh != 0u) ? shift_from_2bit(sh) : (u8)A64SH_NONE;
        if (opc == 1u && n == 0u && rn == 31u && sh == 0u && imm6 == 0u) {
            out->op = A64_MOV;
            out->ops[0] = mk_gpr(sf, rd);
            out->ops[1] = mk_gpr(sf, rm);
            out->nops = 2;
            return true;
        }
        if (opc == 1u && n == 1u && rn == 31u) {
            out->op = A64_MVN;
            out->ops[0] = mk_gpr(sf, rd);
            out->ops[1] = mk_gpr(sf, rm, false, sk, (u8)imm6);
            out->nops = 2;
            return true;
        }
        if (opc == 3u && n == 0u && rd == 31u) {
            out->op = A64_TST;
            out->ops[0] = mk_gpr(sf, rn);
            out->ops[1] = mk_gpr(sf, rm, false, sk, (u8)imm6);
            out->nops = 2;
            return true;
        }
        static const u16 k_lreg[8] = {
            A64_AND, A64_BIC, A64_ORR, A64_ORN, A64_EOR, A64_EON, A64_ANDS, A64_BICS
        };
        out->op = k_lreg[(opc << 1) | n];
        out->ops[0] = mk_gpr(sf, rd);
        out->ops[1] = mk_gpr(sf, rn);
        out->ops[2] = mk_gpr(sf, rm, false, sk, (u8)imm6);
        out->nops = 3;
        return true;
    }

    if (op1 == 0u && bit(w, 24) == 1u) {
        const bool is_sub = bit(w, 30) != 0;
        const bool setf = bit(w, 29) != 0;
        out->setflags = setf ? 1 : 0;
        if (bit(w, 21) == 0u) {
            // Add/Subtract (shifted register)
            const u32 sh = bits(w, 23, 22);
            const u32 imm6 = bits(w, 15, 10);
            if (sh == 3u || (!sf && imm6 >= 32u)) return false;
            const u8 sk = (imm6 != 0u || sh != 0u) ? shift_from_2bit(sh) : (u8)A64SH_NONE;
            if (setf && rd == 31u) {
                out->op = is_sub ? A64_CMP : A64_CMN;
                out->ops[0] = mk_gpr(sf, rn);
                out->ops[1] = mk_gpr(sf, rm, false, sk, (u8)imm6);
                out->nops = 2;
                return true;
            }
            if (is_sub && rn == 31u) {
                out->op = setf ? A64_NEGS : A64_NEG;
                out->ops[0] = mk_gpr(sf, rd);
                out->ops[1] = mk_gpr(sf, rm, false, sk, (u8)imm6);
                out->nops = 2;
                return true;
            }
            static const u16 k_as[4] = { A64_ADD, A64_ADDS, A64_SUB, A64_SUBS };
            out->op = k_as[(is_sub ? 2u : 0u) | (setf ? 1u : 0u)];
            out->ops[0] = mk_gpr(sf, rd);
            out->ops[1] = mk_gpr(sf, rn);
            out->ops[2] = mk_gpr(sf, rm, false, sk, (u8)imm6);
            out->nops = 3;
            return true;
        } else {
            // Add/Subtract (extended register)
            const u32 opt_hi = bits(w, 23, 22);
            const u32 option = bits(w, 15, 13);
            const u32 imm3 = bits(w, 12, 10);
            if (opt_hi != 0u || imm3 > 4u) return false;
            const bool rm64 = sf && ((option & 3u) == 3u);
            const u8 ext = extend_from_option(option);
            if (setf && rd == 31u) {
                out->op = is_sub ? A64_CMP : A64_CMN;
                out->ops[0] = mk_gpr(sf, rn, true);
                out->ops[1] = mk_gpr(rm64, rm, false, ext, (u8)imm3);
                out->nops = 2;
                return true;
            }
            static const u16 k_as[4] = { A64_ADD, A64_ADDS, A64_SUB, A64_SUBS };
            out->op = k_as[(is_sub ? 2u : 0u) | (setf ? 1u : 0u)];
            out->ops[0] = mk_gpr(sf, rd, !setf);
            out->ops[1] = mk_gpr(sf, rn, true);
            out->ops[2] = mk_gpr(rm64, rm, false, ext, (u8)imm3);
            out->nops = 3;
            return true;
        }
    }

    // op1 == 1
    if (op2 == 0u && bits(w, 15, 10) == 0u) {
        // Add/Subtract with carry: ADC / ADCS / SBC / SBCS / NGC
        const bool is_sub = bit(w, 30) != 0;
        const bool setf = bit(w, 29) != 0;
        out->setflags = setf ? 1 : 0;
        if (is_sub && rn == 31u && !setf) {
            out->op = A64_NGC;
            out->ops[0] = mk_gpr(sf, rd);
            out->ops[1] = mk_gpr(sf, rm);
            out->nops = 2;
            return true;
        }
        static const u16 k_ac[4] = { A64_ADC, A64_ADCS, A64_SBC, A64_SBCS };
        out->op = k_ac[(is_sub ? 2u : 0u) | (setf ? 1u : 0u)];
        out->ops[0] = mk_gpr(sf, rd);
        out->ops[1] = mk_gpr(sf, rn);
        out->ops[2] = mk_gpr(sf, rm);
        out->nops = 3;
        return true;
    }

    if (op2 == 2u && bit(w, 29) == 1u && bit(w, 10) == 0u && bit(w, 4) == 0u) {
        // Conditional compare (register / immediate): CCMP / CCMN
        const bool is_sub = bit(w, 30) != 0;
        const bool is_imm = bit(w, 11) != 0;
        const u8 c = (u8)bits(w, 15, 12);
        const u32 nzcv = bits(w, 3, 0);
        out->op = is_sub ? A64_CCMP : A64_CCMN;
        out->setflags = 1;
        out->cond = c;
        out->ops[0] = mk_gpr(sf, rn);
        out->ops[1] = is_imm ? mk_imm((i64)rm) : mk_gpr(sf, rm);
        out->ops[2] = mk_imm((i64)nzcv);
        out->ops[3] = mk_cond(c);
        out->nops = 4;
        return true;
    }

    if (op2 == 4u && bit(w, 29) == 0u && bit(w, 11) == 0u) {
        // Conditional select: CSEL / CSINC / CSINV / CSNEG (+ CSET/CSETM/CINC/CINV/CNEG)
        const u32 op_bit = bit(w, 30);
        const u32 op2_bit = bit(w, 10);
        const u8 c = (u8)bits(w, 15, 12);
        const bool invertible = (c < 14u);
        const u8 inv_c = (u8)(c ^ 1u);
        if (op_bit == 0u && op2_bit == 1u && invertible) {
            if (rn == 31u && rm == 31u) {
                out->op = A64_CSET; out->cond = inv_c;
                out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_cond(inv_c); out->nops = 2; return true;
            }
            if (rn == rm && rn != 31u) {
                out->op = A64_CINC; out->cond = inv_c;
                out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_gpr(sf, rn); out->ops[2] = mk_cond(inv_c);
                out->nops = 3; return true;
            }
        }
        if (op_bit == 1u && op2_bit == 0u && invertible) {
            if (rn == 31u && rm == 31u) {
                out->op = A64_CSETM; out->cond = inv_c;
                out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_cond(inv_c); out->nops = 2; return true;
            }
            if (rn == rm && rn != 31u) {
                out->op = A64_CINV; out->cond = inv_c;
                out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_gpr(sf, rn); out->ops[2] = mk_cond(inv_c);
                out->nops = 3; return true;
            }
        }
        if (op_bit == 1u && op2_bit == 1u && invertible && rn == rm && rn != 31u) {
            out->op = A64_CNEG; out->cond = inv_c;
            out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_gpr(sf, rn); out->ops[2] = mk_cond(inv_c);
            out->nops = 3; return true;
        }
        static const u16 k_cs[4] = { A64_CSEL, A64_CSINC, A64_CSINV, A64_CSNEG };
        out->op = k_cs[(op_bit << 1) | op2_bit];
        out->cond = c;
        out->ops[0] = mk_gpr(sf, rd);
        out->ops[1] = mk_gpr(sf, rn);
        out->ops[2] = mk_gpr(sf, rm);
        out->ops[3] = mk_cond(c);
        out->nops = 4;
        return true;
    }

    if (op2 == 6u && bit(w, 29) == 0u) {
        if (op0 == 0u) {
            // Data-processing (2 source)
            const u32 opcode = bits(w, 15, 10);
            u16 dp2_op = A64_INVALID;
            switch (opcode) {
                case 2u:  dp2_op = A64_UDIV; break;
                case 3u:  dp2_op = A64_SDIV; break;
                case 8u:  dp2_op = A64_LSL;  break;
                case 9u:  dp2_op = A64_LSR;  break;
                case 10u: dp2_op = A64_ASR;  break;
                case 11u: dp2_op = A64_ROR;  break;
                default: return false;
            }
            out->op = dp2_op;
            out->ops[0] = mk_gpr(sf, rd);
            out->ops[1] = mk_gpr(sf, rn);
            out->ops[2] = mk_gpr(sf, rm);
            out->nops = 3;
            return true;
        } else {
            // Data-processing (1 source)
            const u32 opcode2 = bits(w, 20, 16);
            const u32 opcode = bits(w, 15, 10);
            if (opcode2 == 0u) {
                u16 dp1_op = A64_INVALID;
                switch (opcode) {
                    case 0u: dp1_op = A64_RBIT; break;
                    case 1u: dp1_op = A64_REV16; break;
                    case 2u: dp1_op = sf ? A64_REV32 : A64_REV; break;
                    case 3u: if (!sf) return false; dp1_op = A64_REV; break;
                    case 4u: dp1_op = A64_CLZ; break;
                    case 5u: dp1_op = A64_CLS; break;
                    default: return false;
                }
                out->op = dp1_op;
                out->ops[0] = mk_gpr(sf, rd);
                out->ops[1] = mk_gpr(sf, rn);
                out->nops = 2;
                return true;
            }
            if (sf && opcode2 == 1u && rn == 31u) {
                // XPACI / XPACD
                if (opcode == 16u) { out->op = A64_XPACI; out->ops[0] = mk_gpr(true, rd); out->nops = 1; return true; }
                if (opcode == 17u) { out->op = A64_XPACD; out->ops[0] = mk_gpr(true, rd); out->nops = 1; return true; }
            }
            return false;
        }
    }

    if ((op2 & 8u) == 8u && bit(w, 30) == 0u && bit(w, 29) == 0u) {
        // Data-processing (3 source): MADD/MSUB/SMADDL/SMSUBL/SMULH/UMADDL/UMSUBL/UMULH
        const u32 op31 = bits(w, 23, 21);
        const u32 o0 = bit(w, 15);
        const u8 ra = (u8)bits(w, 14, 10);
        if (op31 == 0u) {
            if (ra == 31u) {
                out->op = o0 ? A64_MNEG : A64_MUL;
                out->ops[0] = mk_gpr(sf, rd);
                out->ops[1] = mk_gpr(sf, rn);
                out->ops[2] = mk_gpr(sf, rm);
                out->nops = 3;
            } else {
                out->op = o0 ? A64_MSUB : A64_MADD;
                out->ops[0] = mk_gpr(sf, rd);
                out->ops[1] = mk_gpr(sf, rn);
                out->ops[2] = mk_gpr(sf, rm);
                out->ops[3] = mk_gpr(sf, ra);
                out->nops = 4;
            }
            return true;
        }
        if (!sf) return false;
        if (op31 == 1u || op31 == 5u) {
            const bool is_u = (op31 == 5u);
            if (ra == 31u && o0 == 0u) {
                out->op = is_u ? A64_UMULL : A64_SMULL;
                out->ops[0] = mk_gpr(true, rd);
                out->ops[1] = mk_gpr(false, rn);
                out->ops[2] = mk_gpr(false, rm);
                out->nops = 3;
            } else {
                out->op = is_u ? (o0 ? A64_UMSUBL : A64_UMADDL) : (o0 ? A64_SMSUBL : A64_SMADDL);
                out->ops[0] = mk_gpr(true, rd);
                out->ops[1] = mk_gpr(false, rn);
                out->ops[2] = mk_gpr(false, rm);
                out->ops[3] = mk_gpr(true, ra);
                out->nops = 4;
            }
            return true;
        }
        if ((op31 == 2u || op31 == 6u) && o0 == 0u && ra == 31u) {
            out->op = (op31 == 6u) ? A64_UMULH : A64_SMULH;
            out->ops[0] = mk_gpr(true, rd);
            out->ops[1] = mk_gpr(true, rn);
            out->ops[2] = mk_gpr(true, rm);
            out->nops = 3;
            return true;
        }
        return false;
    }

    return false;
}

// Group: Scalar Floating-Point (op0 & 0x7 == 0x7, bit30=0, bit28=1, bit24=0)
bool decode_scalar_fp(u32 w, Arm64Insn* out) {
    if (bit(w, 30) != 0u || bit(w, 28) != 1u || bit(w, 24) != 0u) return false;
    const u32 m = bit(w, 31);
    const u32 s = bit(w, 29);
    const u32 ftype = bits(w, 23, 22);
    const u8 frc = fp_reg_class(ftype);
    const u8 fsz = fp_byte_size(ftype);
    const u8 rm = (u8)bits(w, 20, 16);
    const u8 rn = (u8)bits(w, 9, 5);
    const u8 rd = (u8)bits(w, 4, 0);
    if (s != 0u || frc == A64R_NONE || bit(w, 21) != 1u) return false;

    out->is_fp = 1;
    out->size = fsz;

    // Conversion between FP and integer: bit21 == 1, bits(15,10) == 000000
    if (bits(w, 15, 10) == 0u) {
        const bool sf = (m != 0u);
        const u32 rmode = bits(w, 20, 19);
        const u32 opcode = bits(w, 18, 16);
        // FMOV GPR <-> FP
        if (rmode == 0u && (opcode == 6u || opcode == 7u)) {
            if ((sf && ftype == 0u) || (!sf && ftype == 1u)) return false;
            out->op = A64_FMOV;
            if (opcode == 6u) {
                out->size = sf ? 8 : 4;
                out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_reg(frc, rn);
            } else {
                out->ops[0] = mk_reg(frc, rd); out->ops[1] = mk_gpr(sf, rn);
            }
            out->nops = 2;
            return true;
        }
        // SCVTF / UCVTF
        if (rmode == 0u && (opcode == 2u || opcode == 3u)) {
            out->op = (opcode == 2u) ? A64_SCVTF : A64_UCVTF;
            out->ops[0] = mk_reg(frc, rd); out->ops[1] = mk_gpr(sf, rn); out->nops = 2; return true;
        }
        // FCVT{N,P,M,Z,A}{S,U}
        if (opcode == 0u || opcode == 1u) {
            const bool is_u = (opcode == 1u);
            u16 cvt = A64_INVALID;
            if (rmode == 0u) cvt = is_u ? A64_FCVTNU : A64_FCVTNS;
            else if (rmode == 1u) cvt = is_u ? A64_FCVTZU : A64_FCVTPS; // wait: check exact rmode!
            else if (rmode == 2u) cvt = is_u ? A64_FCVTZU : A64_FCVTMS;
            else cvt = is_u ? A64_FCVTZU : A64_FCVTZS;
            // Exact ARMv8 rmode for opcode=0/1: 00=N, 01=P, 10=M, 11=Z
            if (rmode == 1u && is_u) return false; // FCVTPU not in enum -> let VIXL classify if needed
            if (rmode == 2u && is_u) return false; // FCVTMU
            out->op = cvt; out->size = sf ? 8 : 4;
            out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_reg(frc, rn); out->nops = 2; return true;
        }
        if (rmode == 0u && opcode == 4u) {
            out->op = A64_FCVTAS; out->size = sf ? 8 : 4;
            out->ops[0] = mk_gpr(sf, rd); out->ops[1] = mk_reg(frc, rn); out->nops = 2; return true;
        }
        return false;
    }

    if (m != 0u) return false;

    // FP data-processing (1 source): bits(14,10) == 10000
    if (bits(w, 14, 10) == 0x10u) {
        const u32 opcode = bits(w, 20, 15);
        if (opcode >= 4u && opcode <= 7u && opcode != 6u) {
            // FCVT dst_type <- src_type
            const u32 dst_type = opcode - 4u;
            if (dst_type == ftype) return false;
            const u8 drc = fp_reg_class(dst_type);
            if (drc == A64R_NONE) return false;
            out->op = A64_FCVT;
            out->size = fp_byte_size(dst_type);
            out->ops[0] = mk_reg(drc, rd);
            out->ops[1] = mk_reg(frc, rn);
            out->nops = 2;
            return true;
        }
        u16 op1 = A64_INVALID;
        switch (opcode) {
            case 0u:  op1 = A64_FMOV;   break;
            case 1u:  op1 = A64_FABS;   break;
            case 2u:  op1 = A64_FNEG;   break;
            case 3u:  op1 = A64_FSQRT;  break;
            case 8u:  op1 = A64_FRINTN; break;
            case 9u:  op1 = A64_FRINTP; break;
            case 10u: op1 = A64_FRINTM; break;
            case 11u: op1 = A64_FRINTZ; break;
            case 12u: op1 = A64_FRINTA; break;
            case 14u: op1 = A64_FRINTX; break;
            case 15u: op1 = A64_FRINTI; break;
            default: return false;
        }
        out->op = op1;
        out->ops[0] = mk_reg(frc, rd);
        out->ops[1] = mk_reg(frc, rn);
        out->nops = 2;
        return true;
    }

    // FP compare: bits(13,10) == 1000 && bits(15,14) == 00 && bits(2,0) == 000
    if (bits(w, 15, 10) == 0x08u && bits(w, 2, 0) == 0u) {
        const bool is_zero = bit(w, 3) != 0;
        const bool is_e = bit(w, 4) != 0;
        if (is_zero && rm != 0u) return false;
        out->op = is_e ? A64_FCMPE : A64_FCMP;
        out->setflags = 1;
        out->ops[0] = mk_reg(frc, rn);
        out->ops[1] = is_zero ? mk_fimm(0ull) : mk_reg(frc, rm);
        out->nops = 2;
        return true;
    }

    // FP immediate: bits(12,10) == 100 && bits(9,5) == 00000
    if (bits(w, 12, 10) == 4u && rn == 0u) {
        const u32 imm8 = bits(w, 20, 13);
        out->op = A64_FMOV;
        out->ops[0] = mk_reg(frc, rd);
        out->ops[1] = mk_fimm(expand_fp_imm8(imm8));
        out->nops = 2;
        return true;
    }

    // FP conditional compare: bits(11,10) == 01
    if (bits(w, 11, 10) == 1u) {
        const bool is_e = bit(w, 4) != 0;
        const u8 c = (u8)bits(w, 15, 12);
        const u32 nzcv = bits(w, 3, 0);
        out->op = is_e ? A64_FCCMPE : A64_FCCMP;
        out->setflags = 1;
        out->cond = c;
        out->ops[0] = mk_reg(frc, rn);
        out->ops[1] = mk_reg(frc, rm);
        out->ops[2] = mk_imm((i64)nzcv);
        out->ops[3] = mk_cond(c);
        out->nops = 4;
        return true;
    }

    // FP data-processing (2 source): bits(11,10) == 10
    if (bits(w, 11, 10) == 2u) {
        const u32 opcode = bits(w, 15, 12);
        static const u16 k_fp2[9] = {
            A64_FMUL, A64_FDIV, A64_FADD, A64_FSUB,
            A64_FMAX, A64_FMIN, A64_FMAXNM, A64_FMINNM, A64_INVALID
        };
        if (opcode >= 8u) return false;
        out->op = k_fp2[opcode];
        out->ops[0] = mk_reg(frc, rd);
        out->ops[1] = mk_reg(frc, rn);
        out->ops[2] = mk_reg(frc, rm);
        out->nops = 3;
        return true;
    }

    // FP conditional select: bits(11,10) == 11
    if (bits(w, 11, 10) == 3u) {
        const u8 c = (u8)bits(w, 15, 12);
        out->op = A64_FCSEL;
        out->cond = c;
        out->ops[0] = mk_reg(frc, rd);
        out->ops[1] = mk_reg(frc, rn);
        out->ops[2] = mk_reg(frc, rm);
        out->ops[3] = mk_cond(c);
        out->nops = 4;
        return true;
    }

    return false;
}

// FP data-processing (3 source): bits(31,24) == 0001 1111
bool decode_fp_3src(u32 w, Arm64Insn* out) {
    if (bits(w, 31, 24) != 0x1Fu) return false;
    const u32 ftype = bits(w, 23, 22);
    const u8 frc = fp_reg_class(ftype);
    const u8 fsz = fp_byte_size(ftype);
    if (frc == A64R_NONE) return false;
    const u32 o1 = bit(w, 21);
    const u32 o0 = bit(w, 15);
    const u8 rm = (u8)bits(w, 20, 16);
    const u8 ra = (u8)bits(w, 14, 10);
    const u8 rn = (u8)bits(w, 9, 5);
    const u8 rd = (u8)bits(w, 4, 0);
    static const u16 k_fp3[4] = { A64_FMADD, A64_FMSUB, A64_FNMADD, A64_FNMSUB };
    out->op = k_fp3[(o1 << 1) | o0];
    out->is_fp = 1;
    out->size = fsz;
    out->ops[0] = mk_reg(frc, rd);
    out->ops[1] = mk_reg(frc, rn);
    out->ops[2] = mk_reg(frc, rm);
    out->ops[3] = mk_reg(frc, ra);
    out->nops = 4;
    return true;
}

// ---- colored tokenizer for ISA_ARM64 ----

bool is_a64_reg_tok(const char* s, u32 len) {
    if (len < 2 || len > 5) return false;
    auto eq = [&](const char* lit) { return strlen(lit) == len && memcmp(s, lit, len) == 0; };
    if (eq("sp") || eq("wsp") || eq("xzr") || eq("wzr") || eq("lr") || eq("fp") || eq("ffr") || eq("nzcv"))
        return true;
    const char c0 = s[0];
    if (c0 == 'x' || c0 == 'w' || c0 == 'b' || c0 == 'h' || c0 == 's' || c0 == 'd' ||
        c0 == 'q' || c0 == 'v' || c0 == 'z' || c0 == 'p') {
        if (!isdigit((unsigned char)s[1])) return false;
        u32 num = 0;
        for (u32 i = 1; i < len; ++i) {
            if (!isdigit((unsigned char)s[i])) return false;
            num = num * 10u + (u32)(s[i] - '0');
        }
        return (c0 == 'p') ? (num <= 15u) : (num <= 31u);
    }
    return false;
}

void tokenize_a64_text(const char* text, u64 img_base, u32 img_size, u64 target_va, VmTokBuf* out) {
    if (!text || !text[0]) return;
    const char* p = text;
    // First token: mnemonic up to space or NUL
    const char* mstart = p;
    while (*p && *p != ' ' && *p != '\t') ++p;
    vt_text(out, VT_MNEMONIC, mstart, (u32)(p - mstart));
    // Skip single space separator (vt_flatten automatically adds one space after VT_MNEMONIC)
    while (*p == ' ' || *p == '\t') ++p;

    while (*p) {
        if (*p == '#') {
            const char* st = p++;
            if (*p == '+' || *p == '-') ++p;
            while (*p && (isalnum((unsigned char)*p) || *p == '.' || *p == '_')) ++p;
            vt_text(out, VT_NUM, st, (u32)(p - st));
            continue;
        }
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
            const char* st = p;
            char* endp = nullptr;
            const u64 val = strtoull(st, &endp, 16);
            p = endp ? endp : (st + 2);
            if (target_va != ~0ull && val == target_va && target_va >= img_base &&
                target_va - img_base < (u64)img_size) {
                vt_addr(out, (Rva)(target_va - img_base));
            } else {
                vt_text(out, VT_NUM, st, (u32)(p - st));
            }
            continue;
        }
        if (isalpha((unsigned char)*p) || *p == '_') {
            const char* st = p;
            while (*p && (isalnum((unsigned char)*p) || *p == '_')) ++p;
            const u32 len = (u32)(p - st);
            vt_text(out, is_a64_reg_tok(st, len) ? (u8)VT_REG : (u8)VT_TEXT, st, len);
            continue;
        }
        if (isdigit((unsigned char)*p)) {
            const char* st = p;
            while (*p && (isdigit((unsigned char)*p) || *p == '.')) ++p;
            vt_text(out, VT_NUM, st, (u32)(p - st));
            continue;
        }
        // Punctuation / spaces
        const char* st = p++;
        while (*p && *p != '#' && !isalpha((unsigned char)*p) && !isdigit((unsigned char)*p) && *p != '_') ++p;
        vt_text(out, VT_TEXT, st, (u32)(p - st));
    }
}

// Collapse consecutive spaces produced when PC-relative offset prefix is elided.
void clean_spaces(const char* src, char* dst, u32 cap) {
    if (!cap) return;
    u32 o = 0;
    bool prev_sp = false;
    for (const char* p = src; *p && o + 1 < cap; ++p) {
        if (*p == ' ' || *p == '\t') {
            if (o > 0 && !prev_sp) { dst[o++] = ' '; prev_sp = true; }
        } else {
            dst[o++] = *p;
            prev_sp = false;
        }
    }
    while (o > 0 && dst[o - 1] == ' ') --o;
    dst[o] = 0;
}

// ---- IsaDesc callbacks ----

bool arm64_isa_decode(const IsaCtx* c, const u8* p, u32 avail, Rva rva, VmInsn* out) {
    Insn in;
    const u32 len = arm64_decode(p, avail, c->img->base, rva, &in);
    out->rva = rva;
    out->len = len ? len : (avail >= 4 ? 4u : 1u);
    out->op = in.mnemonic;
    out->flow = in.flow;
    out->target = in.target;
    out->ref = RVA_NONE;
    return len != 0;
}

u32 arm64_isa_format_text(const IsaCtx* c, const VmInsn* in, char* buf, u32 cap, SymbolizeFn sym, void* user) {
    const Image* img = c->img;
    if (in->rva >= img->mem_size) return 0;
    const u32 left = img->mem_size - in->rva;
    return arm64_format(img->mem + in->rva, left < 4 ? left : 4, img->base + in->rva, buf, cap, sym, user);
}

u32 arm64_isa_format(const IsaCtx* c, const VmInsn* in, VmTokBuf* out) {
    const Image* img = c->img;
    if (in->rva >= img->mem_size) return 0;
    const u32 left = img->mem_size - in->rva;
    const u32 avail = left < 4 ? left : 4;
    const u64 va = img->base + in->rva;
    Arm64Insn full;
    const u32 len = arm64_decode_full(img->mem + in->rva, avail, va, &full);
    char text[384];
    arm64_format(img->mem + in->rva, avail, va, text, sizeof(text), nullptr, nullptr);
    tokenize_a64_text(text, img->base, img->mem_size, len ? full.target : ~0ull, out);
    return out->count;
}

const IsaDesc s_isa_arm64 = {
    ISA_ARM64, "ARM64", 4,
    arm64_isa_decode,
    arm64_isa_format,
    nullptr,
    arm64_mnemonic_name,
    arm64_isa_format_text,
    nullptr
};
ISA_REGISTER(s_isa_arm64);

}  // namespace

// ---- public API ----

u32 arm64_decode_full(const u8* code, u32 avail, u64 va, Arm64Insn* out) {
    *out = {};
    out->op = A64_INVALID;
    out->flow = FLOW_INVALID;
    out->cond = A64C_AL;
    out->target = ~0ull;
    if (!code || avail < 4u) return 0;

    const u32 w = rd32_le(code);
    out->raw = w;
    out->flow = FLOW_NONE;

    const u32 op0 = bits(w, 28, 25);

    // Permanently undefined (UDF #imm16): bits(31,16) == 0x0000
    if ((w & 0xFFFF0000u) == 0x00000000u) {
        out->op = A64_UDF;
        out->flow = FLOW_TRAP;
        out->size = 4;
        out->ops[0] = mk_imm((i64)(w & 0xFFFFu));
        out->nops = 1;
        return 4;
    }

    bool ok = false;
    if ((op0 & 0xEu) == 0x8u) {
        ok = decode_dp_imm(w, va, out);
    } else if ((op0 & 0xEu) == 0xAu) {
        ok = decode_branch_sys(w, va, out);
    } else if ((op0 & 0x5u) == 0x4u) {
        ok = decode_ldst(w, va, out);
    } else if ((op0 & 0x7u) == 0x5u) {
        ok = decode_dp_reg(w, out);
    } else if ((op0 & 0x7u) == 0x7u) {
        ok = decode_fp_3src(w, out);
        if (!ok) ok = decode_scalar_fp(w, out);
    }

    if (ok) return 4;

    // Fallback: ask VIXL's full ARMv8/v9 decision tree for NEON, SVE, crypto, MTE, ARMv8.1+ extensions.
    // Reset partial state before fallback classification.
    *out = {};
    out->raw = w;
    out->cond = A64C_AL;
    out->target = ~0ull;

    bool is_simd = false;
    if (!vixl_probe_a64(w, &is_simd)) {
        out->op = A64_INVALID;
        out->flow = FLOW_INVALID;
        return 0;
    }

    out->flow = FLOW_NONE;
    if (is_simd || (op0 >= 1u && op0 <= 3u) || ((op0 & 0x7u) == 0x7u)) {
        out->op = A64_SIMD;
        out->is_vec = 1;
        out->size = 16;
        // Detect NEON structure load/store memory direction (LD1..4 / ST1..4)
        if ((op0 & 0x5u) == 0x4u && bit(w, 26) == 0u && bits(w, 29, 27) == 1u) {
            out->mem_access = bit(w, 22) ? MEM_READ : MEM_WRITE;
        }
    } else {
        out->op = A64_UNKNOWN;
        out->size = 8;
        // Preserve mem_access hint for exotic load/store instructions (e.g. LDRAA, LDAPR, STG)
        if ((op0 & 0x5u) == 0x4u) {
            out->mem_access = bit(w, 22) ? MEM_READ : MEM_WRITE;
        }
    }
    return 4;
}

u32 arm64_decode(const u8* code, u32 avail, u64 base, Rva rva, Insn* out) {
    *out = {};
    out->rva = rva;
    out->target = RVA_NONE;
    out->block = 0xFFFFFFFFu;
    if (!code || avail < 4u) {
        out->len = (u8)(avail ? avail : 1u);
        out->flow = FLOW_INVALID;
        out->mnemonic = A64_INVALID;
        return 0;
    }
    Arm64Insn full;
    if (!arm64_decode_full(code, avail, base + rva, &full)) {
        out->len = 4;
        out->flow = FLOW_INVALID;
        out->mnemonic = A64_INVALID;
        return 0;
    }
    out->len = 4;
    out->flow = full.flow;
    out->mnemonic = full.op;
    if (full.target != ~0ull && full.target >= base && (full.target - base) < 0xFFFFFFFFull) {
        out->target = (Rva)(full.target - base);
    }
    return 4;
}

u32 arm64_format(const u8* code, u32 avail, u64 va, char* buf, u32 cap, SymbolizeFn sym, void* user) {
    if (!cap) return 0;
    if (!code || avail < 4u) {
        if (code && avail >= 1u) snprintf(buf, cap, "db %02Xh", (unsigned)code[0]);
        else snprintf(buf, cap, "??");
        return 0;
    }
    const u32 w = rd32_le(code);
    alignas(4) u32 tmp = w;
    const auto* instr = reinterpret_cast<const vixl::aarch64::Instruction*>(&tmp);

    A64Tls& tls = a64_tls();
    tls.dis.Begin(sym, user);
    tls.dis.MapCodeAddress((int64_t)va, instr);
    tls.dis_dec.Decode(instr);

    if (tls.dis.WasUnallocated() || !tls.dis.GetOutput()[0]) {
        snprintf(buf, cap, "dd 0x%08X", w);
        return 0;
    }
    clean_spaces(tls.dis.GetOutput(), buf, cap);
    return 4;
}

const char* arm64_mnemonic_name(u16 op) {
    return op < A64_COUNT ? k_a64_mnem[op] : "?";
}

u8 arm64_mem_access(const u8* code, u32 avail) {
    Arm64Insn in;
    if (!arm64_decode_full(code, avail, 0, &in)) return MEM_NONE;
    return in.mem_access;
}

u32 arm64_imm_values(const u8* code, u32 avail, u64* out, u32 max) {
    if (!out || !max) return 0;
    Arm64Insn in;
    if (!arm64_decode_full(code, avail, 0, &in)) return 0;
    u32 n = 0;
    if (in.op == A64_MOVZ || in.op == A64_MOVN || in.op == A64_MOVK) {
        if (in.nops >= 2 && in.ops[1].kind == A64O_IMM) {
            u64 v = ((u64)(u16)in.ops[1].imm) << in.ops[1].shift_amt;
            if (in.op == A64_MOVN) {
                v = ~v;
                if (in.size == 4) v &= 0xFFFFFFFFull;
            }
            out[n++] = v;
        }
        return n;
    }
    for (u8 i = 0; i < in.nops && n < max; ++i) {
        if (in.ops[i].kind == A64O_IMM) {
            const u64 v = (u64)in.ops[i].imm;
            if (v >= 0x100u) out[n++] = v;
        } else if (in.ops[i].kind == A64O_FIMM) {
            out[n++] = (u64)in.ops[i].imm;
        }
    }
    return n;
}

bool arm64_is_nop_padding(const u8* code, u32 avail) {
    if (!code || avail < 4u) return false;
    return rd32_le(code) == 0xD503201Fu;  // nop
}

bool arm64_is_trap_padding(const u8* code, u32 avail) {
    if (!code || avail < 4u) return false;
    const u32 w = rd32_le(code);
    return w == 0x00000000u ||                  // udf #0
           (w & 0xFFE0001Fu) == 0xD4200000u ||  // brk #imm16
           (w & 0xFFE0001Fu) == 0xD4400000u;    // hlt #imm16
}
