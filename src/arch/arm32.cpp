// ARM32 (A32) and Thumb / Thumb-2 (T16/T32) POD decoder, VIXL-backed formatter,
// and ISA_ARM32 / ISA_THUMB registrations.
// All VIXL headers stay strictly inside this translation unit.
#include "arch/arm32.h"
#include "fmt/vm/isa.h"

#include <ctype.h>
#include <map>
#include <ostream>
#include <stdio.h>
#include <stdlib.h>
#include <streambuf>
#include <string.h>

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Weverything"
#endif
#include "aarch32/disasm-aarch32.h"
#if defined(__clang__)
#pragma clang diagnostic pop
#endif

namespace {

// ---- low-level bit & IT-state helpers ----

inline u32 rd32_le(const u8* p) {
    u32 v;
    memcpy(&v, p, 4);
    return v;
}

inline u16 rd16_le(const u8* p) {
    u16 v;
    memcpy(&v, p, 2);
    return v;
}

inline u32 bits(u32 w, u32 hi, u32 lo) {
    return (w >> lo) & ((1u << (hi - lo + 1u)) - 1u);
}

inline u32 bit(u32 w, u32 pos) {
    return (w >> pos) & 1u;
}

inline i64 sext(u64 v, u32 width) {
    const u32 sh = 64u - width;
    return (i64)(v << sh) >> sh;
}

inline u32 ror32(u32 v, u32 r) {
    r &= 31u;
    return r ? ((v >> r) | (v << (32u - r))) : v;
}

inline u32 popcnt16(u16 m) {
    u32 c = 0;
    while (m) { m &= (u16)(m - 1u); ++c; }
    return c;
}

inline bool is_thumb32_hw0(u16 hw0) {
    return (hw0 >> 11) >= 0x1Du;  // 11101, 11110, 11111
}

// Advance architectural Thumb ITSTATE[7:0] = (cond[3:0] << 4) | mask[3:0].
inline u8 advance_it_state(u8 st) {
    if (!st) return 0;
    const u8 next_mask = (u8)((st << 1) & 0xFu);
    if (!next_mask) return 0;
    const u8 next_cond = (u8)(((st >> 4) & 0xEu) | ((st >> 3) & 1u));
    return (u8)((next_cond << 4) | next_mask);
}

inline u32 expand_arm_imm(u32 imm12) {
    const u32 imm8 = imm12 & 0xFFu;
    const u32 rot = ((imm12 >> 8) & 0xFu) * 2u;
    return ror32(imm8, rot);
}

inline u32 expand_thumb_imm(u32 imm12) {
    const u32 top = (imm12 >> 10) & 3u;
    const u32 imm8 = imm12 & 0xFFu;
    if (top == 0u) {
        switch ((imm12 >> 8) & 3u) {
            case 0u: return imm8;
            case 1u: return (imm8 << 16) | imm8;
            case 2u: return (imm8 << 24) | (imm8 << 8);
            default: return (imm8 << 24) | (imm8 << 16) | (imm8 << 8) | imm8;
        }
    }
    const u32 unrot = 0x80u | (imm8 & 0x7Fu);
    const u32 rot = (imm12 >> 7) & 0x1Fu;
    return ror32(unrot, rot);
}

// ---- operand builders ----

inline Arm32Operand mk_reg(u8 rclass, u8 reg, u8 shift = A32SH_NONE, u8 shift_amt = 0) {
    Arm32Operand o = {};
    o.kind = A32O_REG;
    o.reg_class = rclass;
    o.reg = reg;
    o.idx_reg = 0xFFu;
    o.shift = shift;
    o.shift_amt = shift_amt;
    return o;
}

inline Arm32Operand mk_gpr(u8 reg, u8 shift = A32SH_NONE, u8 shift_amt = 0) {
    return mk_reg(A32R_GPR, reg, shift, shift_amt);
}

inline Arm32Operand mk_imm(i64 val) {
    Arm32Operand o = {};
    o.kind = A32O_IMM;
    o.idx_reg = 0xFFu;
    o.imm = val;
    return o;
}

inline Arm32Operand mk_addr(u64 va) {
    Arm32Operand o = {};
    o.kind = A32O_ADDR;
    o.idx_reg = 0xFFu;
    o.imm = (i64)va;
    return o;
}

inline Arm32Operand mk_reglist(u16 mask) {
    Arm32Operand o = {};
    o.kind = A32O_REGLIST;
    o.reg_class = A32R_GPR;
    o.idx_reg = 0xFFu;
    o.imm = (i64)mask;
    return o;
}

inline Arm32Operand mk_vfp_reglist(u8 rclass, u8 first_reg, u8 count) {
    Arm32Operand o = {};
    o.kind = A32O_REGLIST;
    o.reg_class = rclass;
    o.reg = first_reg;
    o.idx_reg = 0xFFu;
    o.shift_amt = count;
    return o;
}

inline Arm32Operand mk_mem_imm(u8 base, i64 disp, u8 mode) {
    Arm32Operand o = {};
    o.kind = A32O_MEM;
    o.reg_class = A32R_GPR;
    o.reg = base;
    o.idx_reg = 0xFFu;
    o.addr_mode = mode;
    o.imm = disp;
    return o;
}

inline Arm32Operand mk_mem_reg(u8 base, u8 idx, bool neg_idx, u8 shift, u8 shift_amt, u8 mode) {
    Arm32Operand o = {};
    o.kind = A32O_MEM;
    o.reg_class = A32R_GPR;
    o.reg = base;
    o.idx_reg = idx;
    o.neg_idx = neg_idx ? 1 : 0;
    o.shift = shift;
    o.shift_amt = shift_amt;
    o.addr_mode = mode;
    return o;
}

inline Arm32Operand mk_mem_lit(u64 target_va) {
    Arm32Operand o = {};
    o.kind = A32O_MEM;
    o.reg_class = A32R_GPR;
    o.reg = 15u;
    o.idx_reg = 0xFFu;
    o.addr_mode = A32M_LITERAL;
    o.imm = (i64)target_va;
    return o;
}

inline void decode_imm_shift(u32 type, u32 imm5, u8* out_sh, u8* out_amt) {
    if (type == 0u) {
        *out_sh = imm5 ? (u8)A32SH_LSL : (u8)A32SH_NONE;
        *out_amt = (u8)imm5;
    } else if (type == 1u) {
        *out_sh = A32SH_LSR;
        *out_amt = (u8)(imm5 ? imm5 : 32u);
    } else if (type == 2u) {
        *out_sh = A32SH_ASR;
        *out_amt = (u8)(imm5 ? imm5 : 32u);
    } else {
        if (imm5 == 0u) { *out_sh = A32SH_RRX; *out_amt = 1; }
        else { *out_sh = A32SH_ROR; *out_amt = (u8)imm5; }
    }
}

inline u8 addr_mode_puw(u32 p, u32 w) {
    if (p == 0u) return A32M_POST;
    return w ? (u8)A32M_PRE : (u8)A32M_OFFSET;
}

// ---- zero-allocation streambuf + VIXL AArch32 disassembler wrapper ----

class FixedStreambuf : public std::streambuf {
  public:
    FixedStreambuf(char* buf, size_t cap) : buf_(buf), cap_(cap), pos_(0) {
        if (cap_ > 0) buf_[0] = 0;
    }

    void Reset() {
        pos_ = 0;
        if (cap_ > 0) buf_[0] = 0;
    }

    const char* Str() const { return buf_; }
    size_t Len() const { return pos_; }

  protected:
    int_type overflow(int_type ch) override {
        if (ch != traits_type::eof() && pos_ + 1 < cap_) {
            buf_[pos_++] = (char)ch;
            buf_[pos_] = 0;
        }
        return ch;
    }

    std::streamsize xsputn(const char* s, std::streamsize n) override {
        if (n <= 0) return 0;
        if (pos_ + 1 < cap_) {
            size_t avail = cap_ - 1 - pos_;
            size_t copy = (size_t)n < avail ? (size_t)n : avail;
            memcpy(buf_ + pos_, s, copy);
            pos_ += copy;
            buf_[pos_] = 0;
        }
        return n;
    }

  private:
    char* buf_;
    size_t cap_;
    size_t pos_;
};

class PgA32Stream : public vixl::aarch32::Disassembler::DisassemblerStream {
  public:
    explicit PgA32Stream(std::ostream& os) : DisassemblerStream(os) {}

    void SetSym(u64 va_hi, SymbolizeFn sym, void* user) {
        va_hi_ = va_hi;
        sym_ = sym;
        user_ = user;
    }

    DisassemblerStream& operator<<(const vixl::aarch32::Disassembler::PrintLabel& label) override {
        const u64 target = va_hi_ | (u32)label.GetLocation();
        if (sym_) {
            const char* name = sym_(user_, target);
            if (name && name[0]) {
                os() << name;
                return *this;
            }
        }
        char tmp[24];
        snprintf(tmp, sizeof(tmp), "0x%08x", (unsigned)(u32)label.GetLocation());
        os() << tmp;
        return *this;
    }

  private:
    u64 va_hi_ = 0;
    SymbolizeFn sym_ = nullptr;
    void* user_ = nullptr;
};

class PgA32Disasm : public vixl::aarch32::Disassembler {
  public:
    explicit PgA32Disasm(PgA32Stream* stream) : Disassembler(stream, 0) {}

    void ResetFlags() {
        unallocated_ = false;
        unimplemented_ = false;
        is_eret_ = false;
    }

    bool WasUnallocated() const { return unallocated_; }
    bool WasUnimplemented() const { return unimplemented_; }
    bool WasEret() const { return is_eret_; }

    void UnallocatedT32(uint32_t instruction) override {
        (void)instruction;
        unallocated_ = true;
    }

    void UnallocatedA32(uint32_t instruction) override {
        (void)instruction;
        unallocated_ = true;
    }

    void UnimplementedT32_16(const char* name, uint32_t instruction) override {
        unimplemented_ = true;
        emit_unimpl(name, instruction >> 16, true);
    }

    void UnimplementedT32_32(const char* name, uint32_t instruction) override {
        unimplemented_ = true;
        emit_unimpl(name, instruction, false);
    }

    void UnimplementedA32(const char* name, uint32_t instruction) override {
        unimplemented_ = true;
        emit_unimpl(name, instruction, false);
    }

  private:
    void emit_unimpl(const char* name, uint32_t raw, bool is16) {
        if (name && strcmp(name, "ERET") == 0) is_eret_ = true;
        char low[32];
        u32 n = 0;
        if (name) {
            while (name[n] && n + 1 < sizeof(low)) {
                low[n] = (char)tolower((unsigned char)name[n]);
                ++n;
            }
        }
        low[n] = 0;
        char tmp[64];
        if (is16) snprintf(tmp, sizeof(tmp), "%s (0x%04x)", low[0] ? low : "sys", (unsigned)(raw & 0xFFFFu));
        else snprintf(tmp, sizeof(tmp), "%s (0x%08x)", low[0] ? low : "sys", (unsigned)raw);
        os() << tmp;
    }

    bool unallocated_ = false;
    bool unimplemented_ = false;
    bool is_eret_ = false;
};

struct A32Tls {
    char buf[512];
    FixedStreambuf sbuf;
    std::ostream os;
    PgA32Stream stream;
    PgA32Disasm dis;

    A32Tls() : sbuf(buf, sizeof(buf)), os(&sbuf), stream(os), dis(&stream) {}
};

A32Tls& a32_tls() {
    static thread_local A32Tls tls;
    return tls;
}

bool vixl_probe_a32(u32 instr, bool thumb, u8 it_st, bool* out_eret) {
    A32Tls& tls = a32_tls();
    tls.sbuf.Reset();
    tls.stream.SetSym(0, nullptr, nullptr);
    tls.dis.ResetFlags();
    tls.dis.SetCodeAddress(0);
    if (thumb && it_st) {
        tls.dis.SetIT(vixl::aarch32::Condition((it_st >> 4) & 0xFu), (uint16_t)(it_st & 0xFu));
    } else {
        tls.dis.SetIT(vixl::aarch32::al, 0);
    }
    if (thumb) tls.dis.DecodeT32(instr);
    else tls.dis.DecodeA32(instr);
    if (out_eret) *out_eret = tls.dis.WasEret();
    return !tls.dis.WasUnallocated();
}

// ---- mnemonic name table ----

const char* const k_a32_mnem[] = {
    "invalid", "unknown",
    // Branches & control
    "b", "bl", "blx", "bx", "bxj",
    "cbz", "cbnz", "tbb", "tbh", "it",
    "svc", "bkpt", "udf", "hlt",
    "nop", "hint", "dmb", "dsb", "isb", "clrex", "mrs", "msr",
    // PC-relative & moves
    "adr", "mov", "movw", "movt", "mvn",
    // Arithmetic & compare
    "add", "adc", "sub", "sbc", "rsb", "rsc",
    "cmp", "cmn", "tst", "teq",
    "mul", "mla", "mls", "smull", "umull", "smlal", "umlal",
    "sdiv", "udiv",
    // Logical, shift, bitfield, extend
    "and", "orr", "orn", "eor", "bic",
    "lsl", "lsr", "asr", "ror", "rrx",
    "ubfx", "sbfx", "bfi", "bfc",
    "sxtb", "sxth", "uxtb", "uxth", "sxtb16", "uxtb16",
    "clz", "rbit", "rev", "rev16", "revsh",
    // Loads & stores
    "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrd",
    "str", "strb", "strh", "strd",
    "ldm", "stm", "push", "pop",
    "ldrex", "ldrexb", "ldrexh", "ldrexd",
    "strex", "strexb", "strexh", "strexd",
    "pld",
    // VFP / NEON
    "vmov", "vldr", "vstr", "vpush", "vpop", "vldm", "vstm",
    "vadd", "vsub", "vmul", "vdiv", "vneg", "vabs", "vsqrt", "vmla", "vmls",
    "vcmp", "vcmpe", "vmrs", "vcvt",
    "simd",
};
static_assert(ARRAY_COUNT(k_a32_mnem) == A32_COUNT, "k_a32_mnem out of sync with Arm32Op");

// ---- shared VFP decoder for A32 & T32 ----

bool decode_vfp(u32 w, u64 va, bool thumb, Arm32Insn* out) {
    const u32 cp = bits(w, 11, 8);
    if (cp != 10u && cp != 11u) return false;
    const bool is_dp = (cp == 11u);
    const u8 rc = is_dp ? (u8)A32R_D : (u8)A32R_S;
    const u32 op1 = bits(w, 27, 25);

    auto vreg = [&](u32 hi4, u32 lo1) -> u8 {
        return is_dp ? (u8)((lo1 << 4) | hi4) : (u8)((hi4 << 1) | lo1);
    };

    if (op1 == 6u) {
        // VFP Load/Store (VLDR, VSTR, VPUSH, VPOP, VLDM, VSTM, VMOV 64-bit)
        const u32 p = bit(w, 24);
        const u32 u = bit(w, 23);
        const u32 d = bit(w, 22);
        const u32 wb = bit(w, 21);
        const u32 l = bit(w, 20);
        const u8 rn = (u8)bits(w, 19, 16);
        const u8 vd = vreg(bits(w, 15, 12), d);
        const u32 imm8 = bits(w, 7, 0);

        if (p == 0u && u == 0u && wb == 1u) {
            // 64-bit VMOV between two GPRs and S/D regs
            const u8 rt = (u8)bits(w, 15, 12);
            const u8 rt2 = rn;
            const u8 vm = vreg(bits(w, 3, 0), bit(w, 5));
            out->op = A32_VMOV;
            out->is_fp = 1;
            if (l) {
                out->ops[0] = mk_gpr(rt);
                out->ops[1] = mk_gpr(rt2);
                out->ops[2] = mk_reg(rc, vm);
            } else {
                out->ops[0] = mk_reg(rc, vm);
                out->ops[1] = mk_gpr(rt);
                out->ops[2] = mk_gpr(rt2);
            }
            out->nops = 3;
            return true;
        }
        if (p == 1u && wb == 0u) {
            // VLDR / VSTR
            const i64 off = (i64)(imm8 << 2);
            const i64 disp = u ? off : -off;
            out->op = l ? A32_VLDR : A32_VSTR;
            out->is_fp = 1;
            out->mem_access = l ? MEM_READ : MEM_WRITE;
            out->mem_size = is_dp ? 8 : 4;
            out->ops[0] = mk_reg(rc, vd);
            if (rn == 15u) {
                const u64 pc = thumb ? ((va + 4u) & ~3ull) : (va + 8u);
                out->target = pc + (u64)disp;
                out->ops[1] = mk_mem_lit(out->target);
            } else {
                out->ops[1] = mk_mem_imm(rn, disp, A32M_OFFSET);
            }
            out->nops = 2;
            return true;
        }
        if (!(p == 0u && u == 0u && wb == 0u) && !(p == 1u && u == 1u)) {
            // VLDM / VSTM / VPUSH / VPOP
            const u8 cnt = (u8)(is_dp ? (imm8 >> 1) : imm8);
            if (cnt == 0u) return false;
            out->is_fp = 1;
            out->writeback = (u8)wb;
            out->mem_access = l ? MEM_READ : MEM_WRITE;
            out->mem_size = (u8)(imm8 * 4u > 255u ? 255u : imm8 * 4u);
            if (rn == 13u && wb == 1u && l == 0u && p == 1u && u == 0u) {
                out->op = A32_VPUSH;
                out->ops[0] = mk_vfp_reglist(rc, vd, cnt);
                out->nops = 1;
            } else if (rn == 13u && wb == 1u && l == 1u && p == 0u && u == 1u) {
                out->op = A32_VPOP;
                out->ops[0] = mk_vfp_reglist(rc, vd, cnt);
                out->nops = 1;
            } else {
                out->op = l ? A32_VLDM : A32_VSTM;
                out->ops[0] = mk_gpr(rn);
                out->ops[1] = mk_vfp_reglist(rc, vd, cnt);
                out->nops = 2;
            }
            return true;
        }
        return false;
    }

    if (op1 == 7u && bit(w, 24) == 0u) {
        if (bit(w, 4) == 0u) {
            // VFP Data Processing
            const u32 opc1 = (bit(w, 23) << 3) | (bits(w, 21, 20) << 1) | bit(w, 6);
            const u8 vd = vreg(bits(w, 15, 12), bit(w, 22));
            const u8 vn = vreg(bits(w, 19, 16), bit(w, 7));
            const u8 vm = vreg(bits(w, 3, 0), bit(w, 5));
            out->is_fp = 1;

            // VMLA / VMLS / VMUL / VADD / VSUB / VDIV
            if ((opc1 & 0xEu) == 0x0u) {
                out->op = (opc1 & 1u) ? A32_VMLS : A32_VMLA;
                out->ops[0] = mk_reg(rc, vd); out->ops[1] = mk_reg(rc, vn); out->ops[2] = mk_reg(rc, vm);
                out->nops = 3; return true;
            }
            if (opc1 == 0x4u) {
                out->op = A32_VMUL;
                out->ops[0] = mk_reg(rc, vd); out->ops[1] = mk_reg(rc, vn); out->ops[2] = mk_reg(rc, vm);
                out->nops = 3; return true;
            }
            if (opc1 == 0x6u || opc1 == 0x7u) {
                out->op = (opc1 == 0x6u) ? A32_VADD : A32_VSUB;
                out->ops[0] = mk_reg(rc, vd); out->ops[1] = mk_reg(rc, vn); out->ops[2] = mk_reg(rc, vm);
                out->nops = 3; return true;
            }
            if (opc1 == 0x8u) {
                out->op = A32_VDIV;
                out->ops[0] = mk_reg(rc, vd); out->ops[1] = mk_reg(rc, vn); out->ops[2] = mk_reg(rc, vm);
                out->nops = 3; return true;
            }
            if (opc1 == 0xEu || opc1 == 0xFu) {
                // Other VFP 1-src / compare / convert / VMOV imm
                if (bit(w, 6) == 0u) {
                    // VMOV imm
                    const u32 imm8 = (bits(w, 19, 16) << 4) | bits(w, 3, 0);
                    out->op = A32_VMOV;
                    out->ops[0] = mk_reg(rc, vd);
                    out->ops[1] = mk_imm((i64)imm8);
                    out->nops = 2;
                    return true;
                }
                const u32 opc2 = bits(w, 19, 16);
                const u32 opc3 = bits(w, 7, 6);
                if (opc2 == 0u && opc3 == 1u) {
                    out->op = A32_VMOV; out->ops[0] = mk_reg(rc, vd); out->ops[1] = mk_reg(rc, vm);
                    out->nops = 2; return true;
                }
                if (opc2 == 0u && opc3 == 3u) {
                    out->op = A32_VABS; out->ops[0] = mk_reg(rc, vd); out->ops[1] = mk_reg(rc, vm);
                    out->nops = 2; return true;
                }
                if (opc2 == 1u && opc3 == 1u) {
                    out->op = A32_VNEG; out->ops[0] = mk_reg(rc, vd); out->ops[1] = mk_reg(rc, vm);
                    out->nops = 2; return true;
                }
                if (opc2 == 1u && opc3 == 3u) {
                    out->op = A32_VSQRT; out->ops[0] = mk_reg(rc, vd); out->ops[1] = mk_reg(rc, vm);
                    out->nops = 2; return true;
                }
                if (opc2 == 4u || opc2 == 5u) {
                    const bool is_e = (opc3 == 3u);
                    out->op = is_e ? A32_VCMPE : A32_VCMP;
                    out->ops[0] = mk_reg(rc, vd);
                    out->ops[1] = (opc2 == 5u) ? mk_imm(0) : mk_reg(rc, vm);
                    out->nops = 2;
                    return true;
                }
                if (opc2 == 7u || opc2 == 8u || opc2 == 12u || opc2 == 13u) {
                    out->op = A32_VCVT;
                    out->ops[0] = mk_reg(rc, vd);
                    out->ops[1] = mk_reg(opc2 == 7u ? (is_dp ? (u8)A32R_S : (u8)A32R_D) : (u8)A32R_S, vm);
                    out->nops = 2;
                    return true;
                }
            }
            return false;
        } else {
            // VFP 32-bit transfer between GPR and VFP / VMRS
            const u32 opc1 = bits(w, 23, 21);
            const u32 l = bit(w, 20);
            const u8 rt = (u8)bits(w, 15, 12);
            if (!is_dp && opc1 == 7u && l == 1u && bits(w, 19, 16) == 1u) {
                // VMRS Rt / APSR_nzcv, FPSCR
                out->op = A32_VMRS;
                out->is_fp = 1;
                if (rt == 15u) out->setflags = 1;
                out->ops[0] = (rt == 15u) ? mk_reg(A32R_SYS, 0) : mk_gpr(rt);
                out->ops[1] = mk_reg(A32R_SYS, 1);
                out->nops = 2;
                return true;
            }
            if (!is_dp && opc1 == 0u) {
                // VMOV Sn, Rt or VMOV Rt, Sn
                const u8 sn = (u8)((bits(w, 19, 16) << 1) | bit(w, 7));
                out->op = A32_VMOV;
                out->is_fp = 1;
                if (l) { out->ops[0] = mk_gpr(rt); out->ops[1] = mk_reg(A32R_S, sn); }
                else { out->ops[0] = mk_reg(A32R_S, sn); out->ops[1] = mk_gpr(rt); }
                out->nops = 2;
                return true;
            }
            return false;
        }
    }
    return false;
}

// ---- A32 (32-bit ARM) decoder ----

bool decode_a32(u32 w, u64 va, Arm32Insn* out) {
    const u8 cond = (u8)bits(w, 31, 28);
    out->raw = w;
    out->len = 4;
    out->thumb = 0;
    out->target_thumb = 0;
    out->cond = cond;
    out->flow = FLOW_NONE;

    // Unconditional instruction space (cond == 0xF)
    if (cond == 0xFu) {
        out->cond = A32C_AL;
        // BLX <label> (ARM -> Thumb): 1111 101 H imm24
        if ((w & 0xFE000000u) == 0xFA000000u) {
            const u32 h = bit(w, 24);
            const i64 imm24 = sext(bits(w, 23, 0), 24);
            out->op = A32_BLX;
            out->flow = FLOW_CALL;
            out->target_thumb = 1;
            out->target = (va + 8u) + (u64)((imm24 << 2) + ((i64)h << 1));
            out->ops[0] = mk_addr(out->target);
            out->nops = 1;
            return true;
        }
        // Barriers / CLREX: 1111 0101 0111 1111 1111 0000 op[7:4] opt[3:0]
        if ((w & 0xFFFFF000u) == 0xF57FF000u) {
            const u32 op = bits(w, 7, 4);
            if (op == 1u && bits(w, 3, 0) == 0xFu) { out->op = A32_CLREX; return true; }
            if (op == 4u) { out->op = A32_DSB; out->ops[0] = mk_imm((i64)bits(w, 3, 0)); out->nops = 1; return true; }
            if (op == 5u) { out->op = A32_DMB; out->ops[0] = mk_imm((i64)bits(w, 3, 0)); out->nops = 1; return true; }
            if (op == 6u) { out->op = A32_ISB; out->ops[0] = mk_imm((i64)bits(w, 3, 0)); out->nops = 1; return true; }
        }
        // PLD / PLDW / PLI
        if ((w & 0xFF30F000u) == 0xF510F000u || (w & 0xFF30F010u) == 0xF710F000u) {
            out->op = A32_PLD;
            out->ops[0] = mk_mem_imm((u8)bits(w, 19, 16), (i64)bits(w, 11, 0), A32M_OFFSET);
            out->nops = 1;
            return true;
        }
        return false;
    }

    const bool uncond = (cond == A32C_AL);
    const u32 op1 = bits(w, 27, 25);

    // Data processing & misc (op1 == 000 or 001)
    if (op1 <= 1u) {
        if (op1 == 0u && bits(w, 7, 4) == 9u) {
            // Multiply & Exclusive load/store
            const u32 op_m = bits(w, 24, 20);
            const u8 rn = (u8)bits(w, 19, 16);
            const u8 rd = (u8)bits(w, 15, 12);
            const u8 rm = (u8)bits(w, 11, 8);
            const u8 rs = (u8)bits(w, 3, 0);
            if (op_m <= 3u) {
                const bool is_mla = (op_m & 2u) != 0u;
                out->op = is_mla ? A32_MLA : A32_MUL;
                out->setflags = (u8)(op_m & 1u);
                out->ops[0] = mk_gpr(rn); out->ops[1] = mk_gpr(rs); out->ops[2] = mk_gpr(rm);
                if (is_mla) { out->ops[3] = mk_gpr(rd); out->nops = 4; }
                else { out->nops = 3; }
                return true;
            }
            if (op_m == 6u) {
                out->op = A32_MLS;
                out->ops[0] = mk_gpr(rn); out->ops[1] = mk_gpr(rs); out->ops[2] = mk_gpr(rm); out->ops[3] = mk_gpr(rd);
                out->nops = 4; return true;
            }
            if ((op_m & 0x18u) == 0x08u) {
                static const u16 k_ml[4] = { A32_UMULL, A32_UMLAL, A32_SMULL, A32_SMLAL };
                out->op = k_ml[(op_m >> 1) & 3u];
                out->setflags = (u8)(op_m & 1u);
                out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn); out->ops[2] = mk_gpr(rs); out->ops[3] = mk_gpr(rm);
                out->nops = 4; return true;
            }
            if ((op_m & 0x18u) == 0x18u) {
                // LDREX* / STREX*
                const u32 sub = op_m & 7u;
                static const u16 k_ex[8] = {
                    A32_STREX, A32_LDREX, A32_STREXD, A32_LDREXD,
                    A32_STREXB, A32_LDREXB, A32_STREXH, A32_LDREXH
                };
                static const u8 k_sz[8] = { 4, 4, 8, 8, 1, 1, 2, 2 };
                const bool is_ld = (sub & 1u) != 0u;
                out->op = k_ex[sub];
                out->mem_access = is_ld ? MEM_READ : MEM_WRITE;
                out->mem_size = k_sz[sub];
                if (is_ld) {
                    out->ops[0] = mk_gpr(rd); out->ops[1] = mk_mem_imm(rn, 0, A32M_OFFSET); out->nops = 2;
                } else {
                    out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rs); out->ops[2] = mk_mem_imm(rn, 0, A32M_OFFSET);
                    out->nops = 3;
                }
                return true;
            }
            return false;
        }

        // Extra load/store: STRH, LDRH, LDRD, STRD, LDRSB, LDRSH
        if (op1 == 0u && bit(w, 7) == 1u && bit(w, 4) == 1u && bits(w, 6, 5) != 0u) {
            const u32 p = bit(w, 24);
            const u32 u = bit(w, 23);
            const u32 imm_flag = bit(w, 22);
            const u32 wb = bit(w, 21);
            const u32 l = bit(w, 20);
            const u8 rn = (u8)bits(w, 19, 16);
            const u8 rt = (u8)bits(w, 15, 12);
            const u32 op2 = bits(w, 6, 5);
            u16 op = A32_INVALID;
            u8 msize = 2;
            u8 macc = MEM_READ;
            if (l == 0u && op2 == 1u) { op = A32_STRH; msize = 2; macc = MEM_WRITE; }
            else if (l == 0u && op2 == 2u) { op = A32_LDRD; msize = 8; macc = MEM_READ; }
            else if (l == 0u && op2 == 3u) { op = A32_STRD; msize = 8; macc = MEM_WRITE; }
            else if (l == 1u && op2 == 1u) { op = A32_LDRH; msize = 2; macc = MEM_READ; }
            else if (l == 1u && op2 == 2u) { op = A32_LDRSB; msize = 1; macc = MEM_READ; }
            else if (l == 1u && op2 == 3u) { op = A32_LDRSH; msize = 2; macc = MEM_READ; }
            else return false;

            out->op = op;
            out->mem_access = macc;
            out->mem_size = msize;
            out->writeback = (u8)((p == 0u) || (wb != 0u));
            const u8 amode = addr_mode_puw(p, wb);
            out->ops[0] = mk_gpr(rt);
            if (imm_flag) {
                const i64 imm8 = (i64)((bits(w, 11, 8) << 4) | bits(w, 3, 0));
                const i64 disp = u ? imm8 : -imm8;
                if (rn == 15u && p == 1u && wb == 0u) {
                    out->target = (va + 8u) + (u64)disp;
                    out->ops[1] = mk_mem_lit(out->target);
                } else {
                    out->ops[1] = mk_mem_imm(rn, disp, amode);
                }
            } else {
                const u8 rm = (u8)bits(w, 3, 0);
                out->ops[1] = mk_mem_reg(rn, rm, u == 0u, A32SH_NONE, 0, amode);
            }
            out->nops = 2;
            return true;
        }

        // Miscellaneous (op1 == 0, bits(24,23)==10, bit20==0)
        if (op1 == 0u && bits(w, 24, 23) == 2u && bit(w, 20) == 0u) {
            if ((w & 0x0FFFFFF0u) == 0x012FFF10u) {
                // BX Rm
                const u8 rm = (u8)bits(w, 3, 0);
                out->op = A32_BX;
                if (uncond) out->flow = (rm == 14u) ? FLOW_RET : FLOW_JMP_IND;
                out->ops[0] = mk_gpr(rm);
                out->nops = 1;
                return true;
            }
            if ((w & 0x0FFFFFF0u) == 0x012FFF20u) {
                const u8 rm = (u8)bits(w, 3, 0);
                out->op = A32_BXJ;
                if (uncond) out->flow = FLOW_JMP_IND;
                out->ops[0] = mk_gpr(rm);
                out->nops = 1;
                return true;
            }
            if ((w & 0x0FFFFFF0u) == 0x012FFF30u) {
                // BLX Rm
                const u8 rm = (u8)bits(w, 3, 0);
                out->op = A32_BLX;
                out->flow = FLOW_CALL_IND;
                out->ops[0] = mk_gpr(rm);
                out->nops = 1;
                return true;
            }
            if ((w & 0x0FF000F0u) == 0x01200070u) {
                out->op = A32_BKPT;
                if (uncond) out->flow = FLOW_TRAP;
                out->ops[0] = mk_imm((i64)((bits(w, 19, 8) << 4) | bits(w, 3, 0)));
                out->nops = 1;
                return true;
            }
            if ((w & 0x0FF000F0u) == 0x01000070u) {
                out->op = A32_HLT;
                if (uncond) out->flow = FLOW_TRAP;
                out->ops[0] = mk_imm((i64)((bits(w, 19, 8) << 4) | bits(w, 3, 0)));
                out->nops = 1;
                return true;
            }
            if ((w & 0x0FFF0FF0u) == 0x016F0F10u) {
                out->op = A32_CLZ;
                out->ops[0] = mk_gpr((u8)bits(w, 15, 12));
                out->ops[1] = mk_gpr((u8)bits(w, 3, 0));
                out->nops = 2;
                return true;
            }
            if ((w & 0x0FBF0FFFu) == 0x010F0000u) {
                out->op = A32_MRS;
                out->ops[0] = mk_gpr((u8)bits(w, 15, 12));
                out->ops[1] = mk_reg(A32R_SYS, (u8)bit(w, 22));
                out->nops = 2;
                return true;
            }
            if ((w & 0x0FB0FFF0u) == 0x0120F000u) {
                out->op = A32_MSR;
                out->ops[0] = mk_reg(A32R_SYS, (u8)bit(w, 22));
                out->ops[1] = mk_gpr((u8)bits(w, 3, 0));
                out->nops = 2;
                return true;
            }
            return false;
        }

        // MOVW / MOVT / Hints (op1 == 1, bits(24,23)==10, bit20==0)
        if (op1 == 1u && bits(w, 24, 23) == 2u && bit(w, 20) == 0u) {
            const u32 sub = bits(w, 22, 21);
            if (sub == 0u || sub == 2u) {
                const u32 imm16 = (bits(w, 19, 16) << 12) | bits(w, 11, 0);
                out->op = (sub == 0u) ? A32_MOVW : A32_MOVT;
                out->ops[0] = mk_gpr((u8)bits(w, 15, 12));
                out->ops[1] = mk_imm((i64)imm16);
                out->nops = 2;
                return true;
            }
            if (sub == 1u && bits(w, 19, 16) == 0u && bits(w, 15, 12) == 15u) {
                const u32 imm8 = bits(w, 7, 0);
                out->op = (imm8 == 0u) ? A32_NOP : A32_HINT;
                if (imm8 != 0u) { out->ops[0] = mk_imm((i64)imm8); out->nops = 1; }
                return true;
            }
            if (sub == 1u || sub == 3u) {
                out->op = A32_MSR;
                out->ops[0] = mk_reg(A32R_SYS, (u8)(sub == 3u));
                out->ops[1] = mk_imm((i64)expand_arm_imm(bits(w, 11, 0)));
                out->nops = 2;
                return true;
            }
            return false;
        }

        // Standard Data Processing (reg / reg-shifted-reg / rotated imm)
        const u32 opcode = bits(w, 24, 21);
        const u32 sbit = bit(w, 20);
        const u8 rn = (u8)bits(w, 19, 16);
        const u8 rd = (u8)bits(w, 15, 12);
        static const u16 k_dp[16] = {
            A32_AND, A32_EOR, A32_SUB, A32_RSB, A32_ADD, A32_ADC, A32_SBC, A32_RSC,
            A32_TST, A32_TEQ, A32_CMP, A32_CMN, A32_ORR, A32_MOV, A32_BIC, A32_MVN
        };
        const bool is_cmp = (opcode >= 8u && opcode <= 11u);
        if (is_cmp && sbit == 0u) return false;
        const bool is_mov = (opcode == 13u || opcode == 15u);
        out->op = k_dp[opcode];
        out->setflags = (u8)sbit;

        Arm32Operand op2 = {};
        if (op1 == 1u) {
            const u32 imm = expand_arm_imm(bits(w, 11, 0));
            op2 = mk_imm((i64)imm);
            // ADR alias: ADD/SUB Rd, pc, #imm (S=0, Rd!=15)
            if ((opcode == 4u || opcode == 2u) && sbit == 0u && rn == 15u && rd != 15u) {
                out->op = A32_ADR;
                out->mem_access = MEM_OFFSET;
                out->target = (opcode == 4u) ? ((va + 8u) + imm) : ((va + 8u) - imm);
                out->ops[0] = mk_gpr(rd);
                out->ops[1] = mk_addr(out->target);
                out->nops = 2;
                return true;
            }
        } else {
            const u8 rm = (u8)bits(w, 3, 0);
            const u32 stype = bits(w, 6, 5);
            if (bit(w, 4) == 0u) {
                u8 sh = A32SH_NONE, samt = 0;
                decode_imm_shift(stype, bits(w, 11, 7), &sh, &samt);
                op2 = mk_gpr(rm, sh, samt);
                if (opcode == 13u && sh != A32SH_NONE) {
                    static const u16 k_sh_op[6] = { A32_MOV, A32_LSL, A32_LSR, A32_ASR, A32_ROR, A32_RRX };
                    out->op = k_sh_op[sh];
                    out->ops[0] = mk_gpr(rd);
                    out->ops[1] = mk_gpr(rm);
                    if (sh != A32SH_RRX) { out->ops[2] = mk_imm((i64)samt); out->nops = 3; }
                    else { out->nops = 2; }
                    if (rd == 15u && uncond) out->flow = FLOW_JMP_IND;
                    return true;
                }
            } else {
                if (bit(w, 7) != 0u) return false;
                static const u8 k_rs[4] = { A32SH_LSL, A32SH_LSR, A32SH_ASR, A32SH_ROR };
                const u8 rs = (u8)bits(w, 11, 8);
                op2 = mk_gpr(rm, k_rs[stype], rs);
                if (opcode == 13u) {
                    static const u16 k_sh_op[4] = { A32_LSL, A32_LSR, A32_ASR, A32_ROR };
                    out->op = k_sh_op[stype];
                    out->ops[0] = mk_gpr(rd);
                    out->ops[1] = mk_gpr(rm);
                    out->ops[2] = mk_gpr(rs);
                    out->nops = 3;
                    if (rd == 15u && uncond) out->flow = FLOW_JMP_IND;
                    return true;
                }
            }
        }

        if (is_cmp) {
            out->ops[0] = mk_gpr(rn);
            out->ops[1] = op2;
            out->nops = 2;
        } else if (is_mov) {
            out->ops[0] = mk_gpr(rd);
            out->ops[1] = op2;
            out->nops = 2;
        } else {
            out->ops[0] = mk_gpr(rd);
            out->ops[1] = mk_gpr(rn);
            out->ops[2] = op2;
            out->nops = 3;
        }

        // Writing PC in A32 data-processing instructions
        if (!is_cmp && rd == 15u && uncond) {
            if (opcode == 13u && op1 == 0u && op2.kind == A32O_REG && op2.reg == 14u && op2.shift == A32SH_NONE) {
                out->flow = FLOW_RET;
            } else if (opcode == 2u && rn == 14u && sbit == 1u) {
                out->flow = FLOW_RET;  // SUBS pc, lr, #imm (exception return)
            } else {
                out->flow = FLOW_JMP_IND;
            }
        }
        return true;
    }

    // Load/Store word/byte (op1 == 010 imm, op1 == 011 reg or Media/UDF)
    if (op1 == 2u || op1 == 3u) {
        if (op1 == 3u && bit(w, 4) == 1u) {
            // Media instructions & UDF
            if ((w & 0x07F000F0u) == 0x07F000F0u) {
                out->op = A32_UDF;
                if (uncond) out->flow = FLOW_TRAP;
                out->ops[0] = mk_imm((i64)((bits(w, 19, 8) << 4) | bits(w, 3, 0)));
                out->nops = 1;
                return true;
            }
            const u32 mop1 = bits(w, 24, 20);
            const u32 mop2 = bits(w, 7, 5);
            const u8 rd = (u8)bits(w, 15, 12);
            const u8 rn = (u8)bits(w, 3, 0);
            if ((mop1 == 0x11u || mop1 == 0x13u) && bits(w, 15, 12) == 15u && mop2 == 0u) {
                out->op = (mop1 == 0x11u) ? A32_SDIV : A32_UDIV;
                out->ops[0] = mk_gpr((u8)bits(w, 19, 16));
                out->ops[1] = mk_gpr(rn);
                out->ops[2] = mk_gpr((u8)bits(w, 11, 8));
                out->nops = 3;
                return true;
            }
            if ((mop1 == 0x1Au || mop1 == 0x1Bu || mop1 == 0x1Eu || mop1 == 0x1Fu) && mop2 == 2u) {
                const bool is_u = (mop1 >= 0x1Eu);
                const u32 lsb = bits(w, 11, 7);
                const u32 width = bits(w, 20, 16) + 1u;
                out->op = is_u ? A32_UBFX : A32_SBFX;
                out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn);
                out->ops[2] = mk_imm((i64)lsb); out->ops[3] = mk_imm((i64)width);
                out->nops = 4;
                return true;
            }
            if ((mop1 == 0x1Cu || mop1 == 0x1Du) && mop2 == 0u) {
                const u32 lsb = bits(w, 11, 7);
                const u32 msb = bits(w, 20, 16);
                const u32 width = (msb >= lsb) ? (msb - lsb + 1u) : 0u;
                if (rn == 15u) {
                    out->op = A32_BFC;
                    out->ops[0] = mk_gpr(rd); out->ops[1] = mk_imm((i64)lsb); out->ops[2] = mk_imm((i64)width);
                    out->nops = 3;
                } else {
                    out->op = A32_BFI;
                    out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn);
                    out->ops[2] = mk_imm((i64)lsb); out->ops[3] = mk_imm((i64)width);
                    out->nops = 4;
                }
                return true;
            }
            if (bits(w, 24, 23) == 1u && mop2 == 3u && bits(w, 19, 16) == 15u) {
                // SXTB/SXTH/SXTB16/UXTB/UXTH/UXTB16
                const u32 sub = bits(w, 22, 20);
                u16 exop = A32_INVALID;
                switch (sub) {
                    case 0u: exop = A32_SXTB16; break;
                    case 2u: exop = A32_SXTB; break;
                    case 3u: exop = A32_SXTH; break;
                    case 4u: exop = A32_UXTB16; break;
                    case 6u: exop = A32_UXTB; break;
                    case 7u: exop = A32_UXTH; break;
                    default: return false;
                }
                const u8 rot = (u8)(bits(w, 11, 10) * 8u);
                out->op = exop;
                out->ops[0] = mk_gpr(rd);
                out->ops[1] = mk_gpr(rn, rot ? (u8)A32SH_ROR : (u8)A32SH_NONE, rot);
                out->nops = 2;
                return true;
            }
            if ((w & 0x0FFF0FF0u) == 0x06BF0F30u) {
                out->op = A32_REV; out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn); out->nops = 2; return true;
            }
            if ((w & 0x0FFF0FF0u) == 0x06BF0FB0u) {
                out->op = A32_REV16; out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn); out->nops = 2; return true;
            }
            if ((w & 0x0FFF0FF0u) == 0x06FF0FB0u) {
                out->op = A32_REVSH; out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn); out->nops = 2; return true;
            }
            if ((w & 0x0FFF0FF0u) == 0x06FF0F30u) {
                out->op = A32_RBIT; out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn); out->nops = 2; return true;
            }
            return false;
        }

        // LDR / LDRB / STR / STRB
        const u32 p = bit(w, 24);
        const u32 u = bit(w, 23);
        const u32 b = bit(w, 22);
        const u32 wb = bit(w, 21);
        const u32 l = bit(w, 20);
        const u8 rn = (u8)bits(w, 19, 16);
        const u8 rt = (u8)bits(w, 15, 12);
        out->op = l ? (b ? A32_LDRB : A32_LDR) : (b ? A32_STRB : A32_STR);
        out->mem_access = l ? MEM_READ : MEM_WRITE;
        out->mem_size = b ? 1 : 4;
        out->writeback = (u8)((p == 0u) || (wb != 0u));
        const u8 amode = addr_mode_puw(p, wb);

        if (op1 == 2u) {
            const i64 imm12 = (i64)bits(w, 11, 0);
            const i64 disp = u ? imm12 : -imm12;
            // Single-register PUSH {Rt} / POP {Rt}
            if (!b && l && rn == 13u && p == 0u && u == 1u && wb == 0u && imm12 == 4) {
                out->op = A32_POP;
                out->reglist = (u16)(1u << rt);
                out->ops[0] = mk_reglist(out->reglist);
                out->nops = 1;
                if (rt == 15u && uncond) out->flow = FLOW_RET;
                return true;
            }
            if (!b && !l && rn == 13u && p == 1u && u == 0u && wb == 1u && imm12 == 4) {
                out->op = A32_PUSH;
                out->reglist = (u16)(1u << rt);
                out->ops[0] = mk_reglist(out->reglist);
                out->nops = 1;
                return true;
            }
            out->ops[0] = mk_gpr(rt);
            if (rn == 15u && p == 1u && wb == 0u) {
                out->target = (va + 8u) + (u64)disp;
                out->ops[1] = mk_mem_lit(out->target);
            } else {
                out->ops[1] = mk_mem_imm(rn, disp, amode);
            }
            out->nops = 2;
        } else {
            const u8 rm = (u8)bits(w, 3, 0);
            u8 sh = A32SH_NONE, samt = 0;
            decode_imm_shift(bits(w, 6, 5), bits(w, 11, 7), &sh, &samt);
            out->ops[0] = mk_gpr(rt);
            out->ops[1] = mk_mem_reg(rn, rm, u == 0u, sh, samt, amode);
            out->nops = 2;
        }
        if (l && !b && rt == 15u && uncond) out->flow = FLOW_JMP_IND;
        return true;
    }

    // Block data transfer: LDM / STM / PUSH / POP (op1 == 100)
    if (op1 == 4u) {
        const u32 p = bit(w, 24);
        const u32 u = bit(w, 23);
        const u32 wb = bit(w, 21);
        const u32 l = bit(w, 20);
        const u8 rn = (u8)bits(w, 19, 16);
        const u16 rlist = (u16)(w & 0xFFFFu);
        static const u8 k_am[4] = { A32M_DA, A32M_IA, A32M_DB, A32M_IB };
        const u8 amode = k_am[(p << 1) | u];
        out->writeback = (u8)wb;
        out->reglist = rlist;
        out->mem_access = l ? MEM_READ : MEM_WRITE;
        out->mem_size = (u8)(popcnt16(rlist) * 4u);
        if (!l && rn == 13u && wb == 1u && p == 1u && u == 0u) {
            out->op = A32_PUSH;
            out->ops[0] = mk_reglist(rlist);
            out->nops = 1;
        } else if (l && rn == 13u && wb == 1u && p == 0u && u == 1u) {
            out->op = A32_POP;
            out->ops[0] = mk_reglist(rlist);
            out->nops = 1;
        } else {
            out->op = l ? A32_LDM : A32_STM;
            out->ops[0] = mk_mem_imm(rn, 0, amode);
            out->ops[1] = mk_reglist(rlist);
            out->nops = 2;
        }
        if (l && (rlist & (1u << 15)) && uncond) out->flow = FLOW_RET;
        return true;
    }

    // Branch & Branch with Link: B / BL (op1 == 101)
    if (op1 == 5u) {
        const bool is_bl = bit(w, 24) != 0u;
        const i64 imm24 = sext(bits(w, 23, 0), 24);
        out->op = is_bl ? A32_BL : A32_B;
        out->target = (va + 8u) + (u64)(imm24 << 2);
        out->target_thumb = 0;
        out->flow = is_bl ? FLOW_CALL : (uncond ? FLOW_JMP : FLOW_JCC);
        out->ops[0] = mk_addr(out->target);
        out->nops = 1;
        return true;
    }

    // SVC (op1 == 111, bit24 == 1)
    if (op1 == 7u && bit(w, 24) == 1u) {
        out->op = A32_SVC;
        out->ops[0] = mk_imm((i64)(w & 0xFFFFFFu));
        out->nops = 1;
        return true;
    }

    // VFP (cp 10 / 11)
    if (op1 == 6u || op1 == 7u) {
        return decode_vfp(w, va, false, out);
    }

    return false;
}

// ---- T16 (Thumb 16-bit) decoder ----

bool decode_t16(u16 h, u64 va, bool in_it, u8 active_cond, Arm32Insn* out) {
    out->raw = h;
    out->len = 2;
    out->thumb = 1;
    out->target_thumb = 1;
    out->cond = active_cond;
    out->flow = FLOW_NONE;

    const u32 top3 = h >> 13;
    const u32 top6 = h >> 10;

    // 000xx: Shift immediate / ADD / SUB reg & imm3
    if (top3 == 0u) {
        const u32 op = bits(h, 12, 11);
        const u8 rd = (u8)bits(h, 2, 0);
        const u8 rm = (u8)bits(h, 5, 3);
        out->setflags = in_it ? 0 : 1;
        if (op == 3u) {
            const u32 sub = bits(h, 10, 9);
            const u8 op3 = (u8)bits(h, 8, 6);
            out->op = (sub & 1u) ? A32_SUB : A32_ADD;
            out->ops[0] = mk_gpr(rd);
            out->ops[1] = mk_gpr(rm);
            out->ops[2] = (sub & 2u) ? mk_imm((i64)op3) : mk_gpr(op3);
            out->nops = 3;
            return true;
        }
        const u32 imm5 = bits(h, 10, 6);
        if (op == 0u && imm5 == 0u) {
            out->op = A32_MOV;
            out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rm); out->nops = 2;
            return true;
        }
        static const u16 k_sh[3] = { A32_LSL, A32_LSR, A32_ASR };
        out->op = k_sh[op];
        out->ops[0] = mk_gpr(rd);
        out->ops[1] = mk_gpr(rm);
        out->ops[2] = mk_imm((i64)((op != 0u && imm5 == 0u) ? 32u : imm5));
        out->nops = 3;
        return true;
    }

    // 001xx: MOV / CMP / ADD / SUB imm8
    if (top3 == 1u) {
        const u32 op = bits(h, 12, 11);
        const u8 rd = (u8)bits(h, 10, 8);
        const u32 imm8 = h & 0xFFu;
        static const u16 k_op[4] = { A32_MOV, A32_CMP, A32_ADD, A32_SUB };
        out->op = k_op[op];
        out->setflags = (op == 1u || !in_it) ? 1 : 0;
        out->ops[0] = mk_gpr(rd);
        out->ops[1] = mk_imm((i64)imm8);
        out->nops = 2;
        return true;
    }

    // 010000: Data-processing (register)
    if (top6 == 0x10u) {
        const u32 op = bits(h, 9, 6);
        const u8 rm = (u8)bits(h, 5, 3);
        const u8 rd = (u8)bits(h, 2, 0);
        static const u16 k_dp16[16] = {
            A32_AND, A32_EOR, A32_LSL, A32_LSR, A32_ASR, A32_ADC, A32_SBC, A32_ROR,
            A32_TST, A32_RSB, A32_CMP, A32_CMN, A32_ORR, A32_MUL, A32_BIC, A32_MVN
        };
        out->op = k_dp16[op];
        const bool always_flags = (op == 8u || op == 10u || op == 11u);
        out->setflags = (always_flags || !in_it) ? 1 : 0;
        out->ops[0] = mk_gpr(rd);
        out->ops[1] = mk_gpr(rm);
        if (op == 9u) { out->ops[2] = mk_imm(0); out->nops = 3; }  // RSB Rd, Rn, #0
        else { out->nops = 2; }
        return true;
    }

    // 010001: Special data instructions & branch exchange
    if (top6 == 0x11u) {
        const u32 op = bits(h, 9, 8);
        const u8 rm = (u8)bits(h, 6, 3);
        const u8 rd = (u8)((bit(h, 7) << 3) | bits(h, 2, 0));
        if (op == 3u) {
            if (bits(h, 2, 0) != 0u) return false;
            if (bit(h, 7) == 0u) {
                out->op = A32_BX;
                if (!in_it) out->flow = (rm == 14u) ? FLOW_RET : FLOW_JMP_IND;
            } else {
                out->op = A32_BLX;
                out->flow = FLOW_CALL_IND;
            }
            out->ops[0] = mk_gpr(rm);
            out->nops = 1;
            return true;
        }
        static const u16 k_sp[3] = { A32_ADD, A32_CMP, A32_MOV };
        out->op = k_sp[op];
        if (op == 1u) out->setflags = 1;
        out->ops[0] = mk_gpr(rd);
        out->ops[1] = mk_gpr(rm);
        out->nops = 2;
        if (op != 1u && rd == 15u && !in_it) {
            out->flow = (op == 2u && rm == 14u) ? FLOW_RET : FLOW_JMP_IND;
        }
        return true;
    }

    // 01001: LDR Rt, [pc, #imm8*4] (literal)
    if ((h >> 11) == 0x09u) {
        const u8 rt = (u8)bits(h, 10, 8);
        const u32 imm = (h & 0xFFu) << 2;
        out->op = A32_LDR;
        out->mem_access = MEM_READ;
        out->mem_size = 4;
        out->target = ((va + 4u) & ~3ull) + imm;
        out->ops[0] = mk_gpr(rt);
        out->ops[1] = mk_mem_lit(out->target);
        out->nops = 2;
        return true;
    }

    // 0101: Load/store register offset
    if ((h >> 12) == 0x5u) {
        const u32 op = bits(h, 11, 9);
        const u8 rm = (u8)bits(h, 8, 6);
        const u8 rn = (u8)bits(h, 5, 3);
        const u8 rt = (u8)bits(h, 2, 0);
        static const u16 k_ls[8] = {
            A32_STR, A32_STRH, A32_STRB, A32_LDRSB, A32_LDR, A32_LDRH, A32_LDRB, A32_LDRSH
        };
        static const u8 k_sz[8] = { 4, 2, 1, 1, 4, 2, 1, 2 };
        out->op = k_ls[op];
        out->mem_access = (op >= 3u) ? MEM_READ : MEM_WRITE;
        out->mem_size = k_sz[op];
        out->ops[0] = mk_gpr(rt);
        out->ops[1] = mk_mem_reg(rn, rm, false, A32SH_NONE, 0, A32M_OFFSET);
        out->nops = 2;
        return true;
    }

    // 0110/0111/1000: Load/store imm offset
    if ((h >> 12) == 0x6u || (h >> 12) == 0x7u || (h >> 12) == 0x8u) {
        const u32 grp = h >> 12;
        const bool is_ld = bit(h, 11) != 0u;
        const u32 imm5 = bits(h, 10, 6);
        const u8 rn = (u8)bits(h, 5, 3);
        const u8 rt = (u8)bits(h, 2, 0);
        const u32 scale = (grp == 6u) ? 2u : (grp == 8u) ? 1u : 0u;
        out->op = (grp == 6u) ? (is_ld ? A32_LDR : A32_STR) :
                  (grp == 7u) ? (is_ld ? A32_LDRB : A32_STRB) :
                                (is_ld ? A32_LDRH : A32_STRH);
        out->mem_access = is_ld ? MEM_READ : MEM_WRITE;
        out->mem_size = (u8)(1u << scale);
        out->ops[0] = mk_gpr(rt);
        out->ops[1] = mk_mem_imm(rn, (i64)(imm5 << scale), A32M_OFFSET);
        out->nops = 2;
        return true;
    }

    // 1001: LDR/STR Rt, [sp, #imm8*4]
    if ((h >> 12) == 0x9u) {
        const bool is_ld = bit(h, 11) != 0u;
        const u8 rt = (u8)bits(h, 10, 8);
        const u32 imm = (h & 0xFFu) << 2;
        out->op = is_ld ? A32_LDR : A32_STR;
        out->mem_access = is_ld ? MEM_READ : MEM_WRITE;
        out->mem_size = 4;
        out->ops[0] = mk_gpr(rt);
        out->ops[1] = mk_mem_imm(13u, (i64)imm, A32M_OFFSET);
        out->nops = 2;
        return true;
    }

    // 1010: ADR Rd, label / ADD Rd, sp, #imm8*4
    if ((h >> 12) == 0xAu) {
        const u8 rd = (u8)bits(h, 10, 8);
        const u32 imm = (h & 0xFFu) << 2;
        if (bit(h, 11) == 0u) {
            out->op = A32_ADR;
            out->mem_access = MEM_OFFSET;
            out->target = ((va + 4u) & ~3ull) + imm;
            out->ops[0] = mk_gpr(rd);
            out->ops[1] = mk_addr(out->target);
            out->nops = 2;
        } else {
            out->op = A32_ADD;
            out->ops[0] = mk_gpr(rd);
            out->ops[1] = mk_gpr(13u);
            out->ops[2] = mk_imm((i64)imm);
            out->nops = 3;
        }
        return true;
    }

    // 1011: Miscellaneous 16-bit
    if ((h >> 12) == 0xBu) {
        const u32 sub = bits(h, 11, 8);
        if (sub == 0u) {
            out->op = bit(h, 7) ? A32_SUB : A32_ADD;
            out->ops[0] = mk_gpr(13u);
            out->ops[1] = mk_gpr(13u);
            out->ops[2] = mk_imm((i64)((h & 0x7Fu) << 2));
            out->nops = 3;
            return true;
        }
        if ((sub & 5u) == 1u) {
            // CBZ / CBNZ
            const bool nz = (sub & 8u) != 0u;
            const u32 i = bit(h, 9);
            const u32 imm5 = bits(h, 7, 3);
            const u8 rn = (u8)bits(h, 2, 0);
            const u32 off = (i << 6) | (imm5 << 1);
            out->op = nz ? A32_CBNZ : A32_CBZ;
            out->flow = FLOW_JCC;
            out->cond = A32C_AL;
            out->target = (va + 4u) + off;
            out->ops[0] = mk_gpr(rn);
            out->ops[1] = mk_addr(out->target);
            out->nops = 2;
            return true;
        }
        if (sub == 2u) {
            static const u16 k_ext[4] = { A32_SXTH, A32_SXTB, A32_UXTH, A32_UXTB };
            out->op = k_ext[bits(h, 7, 6)];
            out->ops[0] = mk_gpr((u8)bits(h, 2, 0));
            out->ops[1] = mk_gpr((u8)bits(h, 5, 3));
            out->nops = 2;
            return true;
        }
        if (sub == 4u || sub == 5u) {
            // PUSH
            const u16 rlist = (u16)((h & 0xFFu) | (bit(h, 8) ? (1u << 14) : 0u));
            out->op = A32_PUSH;
            out->writeback = 1;
            out->reglist = rlist;
            out->mem_access = MEM_WRITE;
            out->mem_size = (u8)(popcnt16(rlist) * 4u);
            out->ops[0] = mk_reglist(rlist);
            out->nops = 1;
            return true;
        }
        if (sub == 0xCu || sub == 0xDu) {
            // POP
            const u16 rlist = (u16)((h & 0xFFu) | (bit(h, 8) ? (1u << 15) : 0u));
            out->op = A32_POP;
            out->writeback = 1;
            out->reglist = rlist;
            out->mem_access = MEM_READ;
            out->mem_size = (u8)(popcnt16(rlist) * 4u);
            out->ops[0] = mk_reglist(rlist);
            out->nops = 1;
            if ((rlist & (1u << 15)) && !in_it) out->flow = FLOW_RET;
            return true;
        }
        if (sub == 0xAu) {
            const u32 rsub = bits(h, 7, 6);
            if (rsub == 2u) return false;
            out->op = (rsub == 0u) ? A32_REV : (rsub == 1u) ? A32_REV16 : A32_REVSH;
            out->ops[0] = mk_gpr((u8)bits(h, 2, 0));
            out->ops[1] = mk_gpr((u8)bits(h, 5, 3));
            out->nops = 2;
            return true;
        }
        if (sub == 0xEu) {
            out->op = A32_BKPT;
            if (!in_it) out->flow = FLOW_TRAP;
            out->ops[0] = mk_imm((i64)(h & 0xFFu));
            out->nops = 1;
            return true;
        }
        if (sub == 0xFu) {
            if ((h & 0x0Fu) != 0u) {
                // IT instruction (handled by caller for it_state update too)
                if (bits(h, 7, 4) == 0xFu) return false;  // firstcond == 1111 is unpredictable
                out->op = A32_IT;
                out->cond = A32C_AL;
                out->it_state = (u8)(h & 0xFFu);
                out->ops[0] = mk_imm((i64)(h & 0xFFu));
                out->nops = 1;
                return true;
            }
            const u32 hint = bits(h, 7, 4);
            if (hint == 0u) { out->op = A32_NOP; return true; }
            if (hint <= 4u) { out->op = A32_HINT; out->ops[0] = mk_imm((i64)hint); out->nops = 1; return true; }
            return false;
        }
        return false;
    }

    // 1100: STMIA / LDMIA
    if ((h >> 12) == 0xCu) {
        const bool is_ld = bit(h, 11) != 0u;
        const u8 rn = (u8)bits(h, 10, 8);
        const u16 rlist = (u16)(h & 0xFFu);
        out->op = is_ld ? A32_LDM : A32_STM;
        out->reglist = rlist;
        out->writeback = (!is_ld || ((rlist & (1u << rn)) == 0u)) ? 1 : 0;
        out->mem_access = is_ld ? MEM_READ : MEM_WRITE;
        out->mem_size = (u8)(popcnt16(rlist) * 4u);
        out->ops[0] = mk_mem_imm(rn, 0, A32M_IA);
        out->ops[1] = mk_reglist(rlist);
        out->nops = 2;
        return true;
    }

    // 1101: B.cc / UDF / SVC
    if ((h >> 12) == 0xDu) {
        const u8 c = (u8)bits(h, 11, 8);
        if (c == 0xEu) {
            out->op = A32_UDF;
            if (!in_it) out->flow = FLOW_TRAP;
            out->ops[0] = mk_imm((i64)(h & 0xFFu));
            out->nops = 1;
            return true;
        }
        if (c == 0xFu) {
            out->op = A32_SVC;
            out->ops[0] = mk_imm((i64)(h & 0xFFu));
            out->nops = 1;
            return true;
        }
        const i64 off = sext(h & 0xFFu, 8) << 1;
        out->op = A32_B;
        out->cond = c;
        out->flow = FLOW_JCC;
        out->target = (va + 4u) + (u64)off;
        out->ops[0] = mk_addr(out->target);
        out->nops = 1;
        return true;
    }

    // 11100: B (unconditional outside IT, conditional inside IT)
    if ((h >> 11) == 0x1Cu) {
        const i64 off = sext(h & 0x7FFu, 11) << 1;
        out->op = A32_B;
        out->flow = in_it ? FLOW_JCC : FLOW_JMP;
        out->target = (va + 4u) + (u64)off;
        out->ops[0] = mk_addr(out->target);
        out->nops = 1;
        return true;
    }

    return false;
}

// ---- T32 (Thumb-2 32-bit) decoder ----

bool decode_t32(u16 hw0, u16 hw1, u64 va, bool in_it, u8 active_cond, Arm32Insn* out) {
    const u32 w = ((u32)hw0 << 16) | (u32)hw1;
    out->raw = w;
    out->len = 4;
    out->thumb = 1;
    out->target_thumb = 1;
    out->cond = active_cond;
    out->flow = FLOW_NONE;

    const u32 op1 = bits(w, 28, 27);
    const u32 op2 = bits(w, 26, 20);

    // op1 == 01 (0xE800..0xEFFF)
    if (op1 == 1u) {
        // Load/Store multiple: bits(26,25)==00, bit22==0
        if ((op2 & 0x64u) == 0x00u) {
            const u32 sub = bits(w, 24, 23);
            if (sub != 1u && sub != 2u) return false;
            const u32 wb = bit(w, 21);
            const u32 l = bit(w, 20);
            const u8 rn = (u8)bits(w, 19, 16);
            const u16 rlist = hw1;
            const u8 amode = (sub == 1u) ? (u8)A32M_IA : (u8)A32M_DB;
            out->writeback = (u8)wb;
            out->reglist = rlist;
            out->mem_access = l ? MEM_READ : MEM_WRITE;
            out->mem_size = (u8)(popcnt16(rlist) * 4u);
            if (!l && sub == 2u && rn == 13u && wb == 1u) {
                out->op = A32_PUSH; out->ops[0] = mk_reglist(rlist); out->nops = 1;
            } else if (l && sub == 1u && rn == 13u && wb == 1u) {
                out->op = A32_POP; out->ops[0] = mk_reglist(rlist); out->nops = 1;
            } else {
                out->op = l ? A32_LDM : A32_STM;
                out->ops[0] = mk_mem_imm(rn, 0, amode);
                out->ops[1] = mk_reglist(rlist);
                out->nops = 2;
            }
            if (l && (rlist & (1u << 15)) && !in_it) out->flow = FLOW_RET;
            return true;
        }

        // Load/Store dual, exclusive, table branch: bits(26,25)==00, bit22==1
        if ((op2 & 0x64u) == 0x04u) {
            const u32 p = bit(w, 24);
            const u32 u = bit(w, 23);
            const u32 wb = bit(w, 21);
            const u32 l = bit(w, 20);
            const u8 rn = (u8)bits(w, 19, 16);
            const u8 rt = (u8)bits(w, 15, 12);
            const u8 rt2 = (u8)bits(w, 11, 8);
            const u32 sub = bits(w, 7, 4);

            // TBB / TBH: p=0, u=1, wb=0, l=1, rt=15, rt2=0, sub = 0000 (TBB) or 0001 (TBH)
            if (p == 0u && u == 1u && wb == 0u && l == 1u && rt == 15u && rt2 == 0u && (sub == 0u || sub == 1u)) {
                const bool is_h = (sub == 1u);
                const u8 rm = (u8)bits(w, 3, 0);
                out->op = is_h ? A32_TBH : A32_TBB;
                out->flow = in_it ? FLOW_NONE : FLOW_JMP_TABLE;
                out->mem_access = MEM_READ;
                out->mem_size = is_h ? 2 : 1;
                if (rn == 15u) out->target = va + 4u;
                out->ops[0] = mk_mem_reg(rn, rm, false, is_h ? (u8)A32SH_LSL : (u8)A32SH_NONE, is_h ? 1 : 0, A32M_OFFSET);
                out->nops = 1;
                return true;
            }
            // LDREX / STREX (word): p=0, u=0, wb=1
            if (p == 0u && u == 0u && wb == 1u) {
                const u32 imm = bits(w, 7, 0) << 2;
                out->op = l ? A32_LDREX : A32_STREX;
                out->mem_access = l ? MEM_READ : MEM_WRITE;
                out->mem_size = 4;
                if (l) {
                    out->ops[0] = mk_gpr(rt); out->ops[1] = mk_mem_imm(rn, (i64)imm, A32M_OFFSET); out->nops = 2;
                } else {
                    out->ops[0] = mk_gpr(rt2); out->ops[1] = mk_gpr(rt);
                    out->ops[2] = mk_mem_imm(rn, (i64)imm, A32M_OFFSET); out->nops = 3;
                }
                return true;
            }
            // LDREXB / LDREXH / LDREXD / STREXB / STREXH / STREXD: p=0, u=1, wb=0
            if (p == 0u && u == 1u && wb == 0u && (sub == 4u || sub == 5u || sub == 7u)) {
                const u8 rd_s = (u8)bits(w, 3, 0);
                if (sub == 4u) { out->op = l ? A32_LDREXB : A32_STREXB; out->mem_size = 1; }
                else if (sub == 5u) { out->op = l ? A32_LDREXH : A32_STREXH; out->mem_size = 2; }
                else { out->op = l ? A32_LDREXD : A32_STREXD; out->mem_size = 8; }
                out->mem_access = l ? MEM_READ : MEM_WRITE;
                if (l) {
                    out->ops[0] = mk_gpr(rt); out->ops[1] = mk_mem_imm(rn, 0, A32M_OFFSET); out->nops = 2;
                } else {
                    out->ops[0] = mk_gpr(rd_s); out->ops[1] = mk_gpr(rt);
                    out->ops[2] = mk_mem_imm(rn, 0, A32M_OFFSET); out->nops = 3;
                }
                return true;
            }
            // LDRD / STRD
            if (p == 1u || wb == 1u) {
                const i64 off = (i64)(bits(w, 7, 0) << 2);
                const i64 disp = u ? off : -off;
                out->op = l ? A32_LDRD : A32_STRD;
                out->mem_access = l ? MEM_READ : MEM_WRITE;
                out->mem_size = 8;
                out->writeback = (u8)((p == 0u) || (wb != 0u));
                out->ops[0] = mk_gpr(rt);
                out->ops[1] = mk_gpr(rt2);
                if (rn == 15u && p == 1u && wb == 0u) {
                    out->target = ((va + 4u) & ~3ull) + (u64)disp;
                    out->ops[2] = mk_mem_lit(out->target);
                } else {
                    out->ops[2] = mk_mem_imm(rn, disp, addr_mode_puw(p, wb));
                }
                out->nops = 3;
                return true;
            }
            return false;
        }

        // Data-processing (shifted register): bits(26,25)==01
        if ((op2 & 0x60u) == 0x20u && bit(w, 15) == 0u) {
            const u32 op = bits(w, 24, 21);
            const u32 sbit = bit(w, 20);
            const u8 rn = (u8)bits(w, 19, 16);
            const u8 rd = (u8)bits(w, 11, 8);
            const u8 rm = (u8)bits(w, 3, 0);
            const u32 imm5 = (bits(w, 14, 12) << 2) | bits(w, 7, 6);
            u8 sh = A32SH_NONE, samt = 0;
            decode_imm_shift(bits(w, 5, 4), imm5, &sh, &samt);
            out->setflags = (u8)sbit;

            u16 aop = A32_INVALID;
            bool is_cmp = false, is_mov = false;
            switch (op) {
                case 0u: aop = (rd == 15u && sbit) ? (is_cmp = true, A32_TST) : A32_AND; break;
                case 1u: aop = A32_BIC; break;
                case 2u:
                    if (rn == 15u) {
                        is_mov = true;
                        if (sh != A32SH_NONE) {
                            static const u16 k_so[6] = { A32_MOV, A32_LSL, A32_LSR, A32_ASR, A32_ROR, A32_RRX };
                            out->op = k_so[sh];
                            out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rm);
                            if (sh != A32SH_RRX) { out->ops[2] = mk_imm((i64)samt); out->nops = 3; }
                            else out->nops = 2;
                            return true;
                        }
                        aop = A32_MOV;
                    } else aop = A32_ORR;
                    break;
                case 3u: aop = (rn == 15u) ? (is_mov = true, A32_MVN) : A32_ORN; break;
                case 4u: aop = (rd == 15u && sbit) ? (is_cmp = true, A32_TEQ) : A32_EOR; break;
                case 8u: aop = (rd == 15u && sbit) ? (is_cmp = true, A32_CMN) : A32_ADD; break;
                case 10u: aop = A32_ADC; break;
                case 11u: aop = A32_SBC; break;
                case 13u: aop = (rd == 15u && sbit) ? (is_cmp = true, A32_CMP) : A32_SUB; break;
                case 14u: aop = A32_RSB; break;
                default: return false;
            }
            out->op = aop;
            if (is_cmp) {
                out->ops[0] = mk_gpr(rn); out->ops[1] = mk_gpr(rm, sh, samt); out->nops = 2;
            } else if (is_mov) {
                out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rm, sh, samt); out->nops = 2;
            } else {
                out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn); out->ops[2] = mk_gpr(rm, sh, samt); out->nops = 3;
            }
            return true;
        }

        // Coprocessor / VFP (op2 >= 0x40)
        if ((op2 & 0x40u) != 0u) {
            return decode_vfp(w, va, true, out);
        }
        return false;
    }

    // op1 == 10 (0xF000..0xF7FF)
    if (op1 == 2u) {
        if (bit(w, 15) == 0u) {
            const u32 i = bit(w, 26);
            const u32 imm3 = bits(w, 14, 12);
            const u8 rd = (u8)bits(w, 11, 8);
            const u32 imm8 = bits(w, 7, 0);
            const u8 rn = (u8)bits(w, 19, 16);

            if (bit(w, 25) == 0u) {
                // Data-processing (modified immediate)
                const u32 op = bits(w, 24, 21);
                const u32 sbit = bit(w, 20);
                const u32 imm = expand_thumb_imm((i << 11) | (imm3 << 8) | imm8);
                out->setflags = (u8)sbit;
                u16 aop = A32_INVALID;
                bool is_cmp = false, is_mov = false;
                switch (op) {
                    case 0u: aop = (rd == 15u && sbit) ? (is_cmp = true, A32_TST) : A32_AND; break;
                    case 1u: aop = A32_BIC; break;
                    case 2u: aop = (rn == 15u) ? (is_mov = true, A32_MOV) : A32_ORR; break;
                    case 3u: aop = (rn == 15u) ? (is_mov = true, A32_MVN) : A32_ORN; break;
                    case 4u: aop = (rd == 15u && sbit) ? (is_cmp = true, A32_TEQ) : A32_EOR; break;
                    case 8u: aop = (rd == 15u && sbit) ? (is_cmp = true, A32_CMN) : A32_ADD; break;
                    case 10u: aop = A32_ADC; break;
                    case 11u: aop = A32_SBC; break;
                    case 13u: aop = (rd == 15u && sbit) ? (is_cmp = true, A32_CMP) : A32_SUB; break;
                    case 14u: aop = A32_RSB; break;
                    default: return false;
                }
                out->op = aop;
                if (is_cmp) {
                    out->ops[0] = mk_gpr(rn); out->ops[1] = mk_imm((i64)imm); out->nops = 2;
                } else if (is_mov) {
                    out->ops[0] = mk_gpr(rd); out->ops[1] = mk_imm((i64)imm); out->nops = 2;
                } else {
                    out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn); out->ops[2] = mk_imm((i64)imm); out->nops = 3;
                }
                return true;
            } else {
                // Data-processing (plain binary immediate): ADDW/SUBW/ADR.W/MOVW/MOVT/SBFX/UBFX/BFI/BFC
                const u32 op = bits(w, 24, 20);
                if (op == 0x00u || op == 0x0Au) {
                    // ADDW / SUBW (ADR.W when Rn == 15)
                    const u32 imm12 = (i << 11) | (imm3 << 8) | imm8;
                    if (rn == 15u) {
                        out->op = A32_ADR;
                        out->mem_access = MEM_OFFSET;
                        const u64 pc = (va + 4u) & ~3ull;
                        out->target = (op == 0x00u) ? (pc + imm12) : (pc - imm12);
                        out->ops[0] = mk_gpr(rd); out->ops[1] = mk_addr(out->target); out->nops = 2;
                    } else {
                        out->op = (op == 0x00u) ? A32_ADD : A32_SUB;
                        out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn); out->ops[2] = mk_imm((i64)imm12);
                        out->nops = 3;
                    }
                    return true;
                }
                if (op == 0x04u || op == 0x0Cu) {
                    // MOVW / MOVT
                    const u32 imm16 = ((u32)rn << 12) | (i << 11) | (imm3 << 8) | imm8;
                    out->op = (op == 0x04u) ? A32_MOVW : A32_MOVT;
                    out->ops[0] = mk_gpr(rd);
                    out->ops[1] = mk_imm((i64)imm16);
                    out->nops = 2;
                    return true;
                }
                if (op == 0x14u || op == 0x1Cu) {
                    // SBFX / UBFX
                    const u32 lsb = (imm3 << 2) | bits(w, 7, 6);
                    const u32 width = bits(w, 4, 0) + 1u;
                    out->op = (op == 0x14u) ? A32_SBFX : A32_UBFX;
                    out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn);
                    out->ops[2] = mk_imm((i64)lsb); out->ops[3] = mk_imm((i64)width);
                    out->nops = 4;
                    return true;
                }
                if (op == 0x16u) {
                    // BFI / BFC
                    const u32 lsb = (imm3 << 2) | bits(w, 7, 6);
                    const u32 msb = bits(w, 4, 0);
                    const u32 width = (msb >= lsb) ? (msb - lsb + 1u) : 0u;
                    if (rn == 15u) {
                        out->op = A32_BFC;
                        out->ops[0] = mk_gpr(rd); out->ops[1] = mk_imm((i64)lsb); out->ops[2] = mk_imm((i64)width);
                        out->nops = 3;
                    } else {
                        out->op = A32_BFI;
                        out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn);
                        out->ops[2] = mk_imm((i64)lsb); out->ops[3] = mk_imm((i64)width);
                        out->nops = 4;
                    }
                    return true;
                }
                return false;
            }
        } else {
            // Branches and miscellaneous control (bit15 == 1)
            const u32 op_b = bits(w, 14, 12);
            const u32 s = bit(w, 26);
            const u32 j1 = bit(w, 13);
            const u32 j2 = bit(w, 11);

            if ((op_b & 5u) == 0u) {
                const u32 c_hi = bits(w, 25, 22);
                if ((c_hi & 0xEu) != 0xEu) {
                    // Conditional B.W (T3)
                    const u32 imm6 = bits(w, 21, 16);
                    const u32 imm11 = bits(w, 10, 0);
                    const i64 off = sext(((u64)s << 20) | ((u64)j2 << 19) | ((u64)j1 << 18) |
                                         ((u64)imm6 << 12) | ((u64)imm11 << 1), 21);
                    out->op = A32_B;
                    out->cond = (u8)c_hi;
                    out->flow = FLOW_JCC;
                    out->target = (va + 4u) + (u64)off;
                    out->ops[0] = mk_addr(out->target);
                    out->nops = 1;
                    return true;
                }
                // Misc control: NOP.W, barriers, MRS, MSR, UDF.W
                if (hw0 == 0xF3AFu && hw1 == 0x8000u) { out->op = A32_NOP; return true; }
                if (hw0 == 0xF3AFu && (hw1 & 0xFF00u) == 0x8000u) {
                    out->op = A32_HINT; out->ops[0] = mk_imm((i64)(hw1 & 0xFFu)); out->nops = 1; return true;
                }
                if (hw0 == 0xF3BFu && (hw1 & 0xFF00u) == 0x8F00u) {
                    const u32 bop = bits(w, 7, 4);
                    if (bop == 2u) { out->op = A32_CLREX; return true; }
                    if (bop == 4u) { out->op = A32_DSB; out->ops[0] = mk_imm((i64)bits(w, 3, 0)); out->nops = 1; return true; }
                    if (bop == 5u) { out->op = A32_DMB; out->ops[0] = mk_imm((i64)bits(w, 3, 0)); out->nops = 1; return true; }
                    if (bop == 6u) { out->op = A32_ISB; out->ops[0] = mk_imm((i64)bits(w, 3, 0)); out->nops = 1; return true; }
                }
                if ((hw0 & 0xFFF0u) == 0xF7F0u && (hw1 & 0xF000u) == 0xA000u) {
                    out->op = A32_UDF;
                    if (!in_it) out->flow = FLOW_TRAP;
                    out->ops[0] = mk_imm((i64)((bits(w, 19, 16) << 12) | bits(w, 11, 0)));
                    out->nops = 1;
                    return true;
                }
                if ((hw0 & 0xFFE0u) == 0xF3E0u && (hw1 & 0xD000u) == 0x8000u) {
                    out->op = A32_MRS;
                    out->ops[0] = mk_gpr((u8)bits(w, 11, 8));
                    out->ops[1] = mk_reg(A32R_SYS, (u8)bits(w, 7, 0));
                    out->nops = 2;
                    return true;
                }
                if ((hw0 & 0xFFE0u) == 0xF380u && (hw1 & 0xD000u) == 0x8000u) {
                    out->op = A32_MSR;
                    out->ops[0] = mk_reg(A32R_SYS, (u8)bits(w, 7, 0));
                    out->ops[1] = mk_gpr((u8)bits(w, 19, 16));
                    out->nops = 2;
                    return true;
                }
                return false;
            }

            const u32 i1 = (j1 ^ s) ^ 1u;
            const u32 i2 = (j2 ^ s) ^ 1u;
            const u32 imm10 = bits(w, 25, 16);
            const u32 imm11 = bits(w, 10, 0);

            if ((op_b & 5u) == 1u) {
                // Unconditional B.W (T4)
                const i64 off = sext(((u64)s << 24) | ((u64)i1 << 23) | ((u64)i2 << 22) |
                                     ((u64)imm10 << 12) | ((u64)imm11 << 1), 25);
                out->op = A32_B;
                out->flow = in_it ? FLOW_JCC : FLOW_JMP;
                out->target_thumb = 1;
                out->target = (va + 4u) + (u64)off;
                out->ops[0] = mk_addr(out->target);
                out->nops = 1;
                return true;
            }
            if ((op_b & 5u) == 4u) {
                // BLX <label> (Thumb -> ARM32)
                if ((imm11 & 1u) != 0u) return false;  // bit 0 must be 0
                const i64 off = sext(((u64)s << 24) | ((u64)i1 << 23) | ((u64)i2 << 22) |
                                     ((u64)imm10 << 12) | ((u64)imm11 << 1), 25);
                out->op = A32_BLX;
                out->flow = FLOW_CALL;
                out->target_thumb = 0;
                out->target = ((va + 4u) & ~3ull) + (u64)off;
                out->ops[0] = mk_addr(out->target);
                out->nops = 1;
                return true;
            }
            if ((op_b & 5u) == 5u) {
                // BL <label> (Thumb -> Thumb)
                const i64 off = sext(((u64)s << 24) | ((u64)i1 << 23) | ((u64)i2 << 22) |
                                     ((u64)imm10 << 12) | ((u64)imm11 << 1), 25);
                out->op = A32_BL;
                out->flow = FLOW_CALL;
                out->target_thumb = 1;
                out->target = (va + 4u) + (u64)off;
                out->ops[0] = mk_addr(out->target);
                out->nops = 1;
                return true;
            }
            return false;
        }
    }

    // op1 == 11 (0xF800..0xFFFF)
    if (op1 == 3u) {
        // Load/Store single data item: bits(26,25) == 00
        if ((op2 & 0x60u) == 0x00u) {
            const u32 s_ext = bit(w, 24);
            const u32 u_imm12 = bit(w, 23);
            const u32 sz = bits(w, 22, 21);
            const u32 l = bit(w, 20);
            const u8 rn = (u8)bits(w, 19, 16);
            const u8 rt = (u8)bits(w, 15, 12);
            if (sz == 3u) return false;
            if (!l && s_ext) return false;
            // PLD / PLI: L=1, Rt=15, sz=0/1
            if (l && rt == 15u && sz <= 1u) {
                out->op = A32_PLD;
                out->ops[0] = mk_mem_imm(rn, (i64)bits(w, 11, 0), A32M_OFFSET);
                out->nops = 1;
                return true;
            }

            u16 lsop = A32_INVALID;
            u8 msize = (u8)(1u << sz);
            if (l) {
                if (sz == 0u) lsop = s_ext ? A32_LDRSB : A32_LDRB;
                else if (sz == 1u) lsop = s_ext ? A32_LDRSH : A32_LDRH;
                else lsop = A32_LDR;
            } else {
                lsop = (sz == 0u) ? A32_STRB : (sz == 1u) ? A32_STRH : A32_STR;
            }
            out->op = lsop;
            out->mem_access = l ? MEM_READ : MEM_WRITE;
            out->mem_size = msize;

            if (rn == 15u && !l) return false;
            if (rn == 15u && l) {
                // PC-relative literal load
                const i64 imm12 = (i64)bits(w, 11, 0);
                const i64 disp = u_imm12 ? imm12 : -imm12;
                out->target = ((va + 4u) & ~3ull) + (u64)disp;
                out->ops[0] = mk_gpr(rt);
                out->ops[1] = mk_mem_lit(out->target);
                out->nops = 2;
                if (sz == 2u && rt == 15u && !in_it) out->flow = FLOW_JMP_IND;
                return true;
            }
            if (u_imm12) {
                // 12-bit unsigned offset
                out->ops[0] = mk_gpr(rt);
                out->ops[1] = mk_mem_imm(rn, (i64)bits(w, 11, 0), A32M_OFFSET);
                out->nops = 2;
                if (l && sz == 2u && rt == 15u && !in_it) out->flow = FLOW_JMP_IND;
                return true;
            }
            if (bit(w, 11) == 1u) {
                // 8-bit imm (negative, pre, post, unprivileged)
                const u32 p = bit(w, 10);
                const u32 u = bit(w, 9);
                const u32 wb = bit(w, 8);
                if (p == 0u && wb == 0u) return false;
                const i64 imm8 = (i64)bits(w, 7, 0);
                const i64 disp = u ? imm8 : -imm8;
                out->writeback = (u8)((p == 0u) || (wb != 0u));
                // Single-reg PUSH.W / POP.W
                if (sz == 2u && rn == 13u && imm8 == 4) {
                    if (l && p == 0u && u == 1u && wb == 1u) {
                        out->op = A32_POP; out->reglist = (u16)(1u << rt);
                        out->ops[0] = mk_reglist(out->reglist); out->nops = 1;
                        if (rt == 15u && !in_it) out->flow = FLOW_RET;
                        return true;
                    }
                    if (!l && p == 1u && u == 0u && wb == 1u) {
                        out->op = A32_PUSH; out->reglist = (u16)(1u << rt);
                        out->ops[0] = mk_reglist(out->reglist); out->nops = 1;
                        return true;
                    }
                }
                out->ops[0] = mk_gpr(rt);
                out->ops[1] = mk_mem_imm(rn, disp, addr_mode_puw(p, wb));
                out->nops = 2;
                if (l && sz == 2u && rt == 15u && !in_it) out->flow = FLOW_JMP_IND;
                return true;
            }
            if (bits(w, 11, 6) == 0u) {
                // Register offset [Rn, Rm, LSL #imm2]
                const u8 rm = (u8)bits(w, 3, 0);
                const u8 sh_amt = (u8)bits(w, 5, 4);
                out->ops[0] = mk_gpr(rt);
                out->ops[1] = mk_mem_reg(rn, rm, false, sh_amt ? (u8)A32SH_LSL : (u8)A32SH_NONE, sh_amt, A32M_OFFSET);
                out->nops = 2;
                if (l && sz == 2u && rt == 15u && !in_it) out->flow = FLOW_JMP_IND;
                return true;
            }
            return false;
        }

        // Data-processing (register): bits(26,24) == 010 (0xFA00..0xFAFF)
        if ((op2 & 0x70u) == 0x20u && bits(w, 15, 12) == 15u) {
            const u32 sub = bits(w, 23, 20);
            const u8 rn = (u8)bits(w, 19, 16);
            const u8 rd = (u8)bits(w, 11, 8);
            const u32 op2_r = bits(w, 7, 4);
            const u8 rm = (u8)bits(w, 3, 0);
            if (sub <= 7u && op2_r == 0u) {
                static const u16 k_sh[4] = { A32_LSL, A32_LSR, A32_ASR, A32_ROR };
                out->op = k_sh[sub >> 1];
                out->setflags = (u8)(sub & 1u);
                out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn); out->ops[2] = mk_gpr(rm);
                out->nops = 3; return true;
            }
            if (sub <= 5u && (op2_r & 0xCu) == 8u && rn == 15u) {
                static const u16 k_ex[6] = { A32_SXTH, A32_UXTH, A32_SXTB16, A32_UXTB16, A32_SXTB, A32_UXTB };
                const u8 rot = (u8)(bits(w, 5, 4) * 8u);
                out->op = k_ex[sub];
                out->ops[0] = mk_gpr(rd);
                out->ops[1] = mk_gpr(rm, rot ? (u8)A32SH_ROR : (u8)A32SH_NONE, rot);
                out->nops = 2; return true;
            }
            if (sub == 9u && (op2_r & 0xCu) == 8u) {
                const u32 rsub = op2_r & 3u;
                static const u16 k_rev[4] = { A32_REV, A32_REV16, A32_RBIT, A32_REVSH };
                out->op = k_rev[rsub];
                out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rm); out->nops = 2;
                return true;
            }
            if (sub == 0xBu && op2_r == 8u) {
                out->op = A32_CLZ;
                out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rm); out->nops = 2;
                return true;
            }
            return false;
        }

        // Multiply & Divide: bits(26,24) == 011 (0xFB00..0xFBFF)
        if ((op2 & 0x70u) == 0x30u) {
            const u32 op_m = bits(w, 22, 20);
            const u8 rn = (u8)bits(w, 19, 16);
            const u8 ra = (u8)bits(w, 15, 12);
            const u8 rd = (u8)bits(w, 11, 8);
            const u32 op2_m = bits(w, 7, 4);
            const u8 rm = (u8)bits(w, 3, 0);
            if (bit(w, 23) == 0u) {
                if (op_m == 0u && op2_m == 0u) {
                    if (ra == 15u) {
                        out->op = A32_MUL;
                        out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn); out->ops[2] = mk_gpr(rm);
                        out->nops = 3;
                    } else {
                        out->op = A32_MLA;
                        out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn); out->ops[2] = mk_gpr(rm); out->ops[3] = mk_gpr(ra);
                        out->nops = 4;
                    }
                    return true;
                }
                if (op_m == 0u && op2_m == 1u) {
                    out->op = A32_MLS;
                    out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn); out->ops[2] = mk_gpr(rm); out->ops[3] = mk_gpr(ra);
                    out->nops = 4; return true;
                }
            } else {
                if ((op_m == 1u || op_m == 3u) && ra == 15u && op2_m == 0xFu) {
                    out->op = (op_m == 1u) ? A32_SDIV : A32_UDIV;
                    out->ops[0] = mk_gpr(rd); out->ops[1] = mk_gpr(rn); out->ops[2] = mk_gpr(rm);
                    out->nops = 3; return true;
                }
                if ((op_m == 0u || op_m == 2u || op_m == 4u || op_m == 6u) && op2_m == 0u) {
                    out->op = (op_m == 0u) ? A32_SMULL : (op_m == 2u) ? A32_UMULL :
                              (op_m == 4u) ? A32_SMLAL : A32_UMLAL;
                    out->ops[0] = mk_gpr(ra); out->ops[1] = mk_gpr(rd); out->ops[2] = mk_gpr(rn); out->ops[3] = mk_gpr(rm);
                    out->nops = 4; return true;
                }
            }
            return false;
        }

        // Coprocessor / VFP / NEON
        if ((op2 & 0x40u) != 0u) {
            return decode_vfp(w, va, true, out);
        }
    }

    return false;
}

// ---- colored tokenizer for ISA_ARM32 & ISA_THUMB ----

bool is_a32_reg_tok(const char* s, u32 len) {
    if (len < 2 || len > 5) return false;
    auto eq = [&](const char* lit) { return strlen(lit) == len && memcmp(s, lit, len) == 0; };
    if (eq("sp") || eq("lr") || eq("pc") || eq("ip") || eq("fp") || eq("sb") || eq("sl") ||
        eq("cpsr") || eq("spsr") || eq("apsr") || eq("fpscr"))
        return true;
    const char c0 = s[0];
    if (c0 == 'r' || c0 == 's' || c0 == 'd' || c0 == 'q') {
        if (!isdigit((unsigned char)s[1])) return false;
        u32 num = 0;
        for (u32 i = 1; i < len; ++i) {
            if (!isdigit((unsigned char)s[i])) return false;
            num = num * 10u + (u32)(s[i] - '0');
        }
        if (c0 == 'r') return num <= 15u;
        if (c0 == 'q') return num <= 15u;
        return num <= 31u;
    }
    return false;
}

void tokenize_a32_text(const char* text, u64 img_base, u32 img_size, u64 target_va, VmTokBuf* out) {
    if (!text || !text[0]) return;
    const char* p = text;
    const char* mstart = p;
    while (*p && *p != ' ' && *p != '\t') ++p;
    vt_text(out, VT_MNEMONIC, mstart, (u32)(p - mstart));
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
            if (target_va != ~0ull && (u32)val == (u32)target_va && target_va >= img_base &&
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
            vt_text(out, is_a32_reg_tok(st, len) ? (u8)VT_REG : (u8)VT_TEXT, st, len);
            continue;
        }
        if (isdigit((unsigned char)*p)) {
            const char* st = p;
            while (*p && (isdigit((unsigned char)*p) || *p == '.')) ++p;
            vt_text(out, VT_NUM, st, (u32)(p - st));
            continue;
        }
        const char* st = p++;
        while (*p && *p != '#' && !isalpha((unsigned char)*p) && !isdigit((unsigned char)*p) && *p != '_') ++p;
        vt_text(out, VT_TEXT, st, (u32)(p - st));
    }
}

// ---- IsaDesc callbacks for ISA_ARM32 & ISA_THUMB ----

bool arm32_row_decode(bool thumb, const IsaCtx* c, const u8* p, u32 avail, Rva rva, VmInsn* out) {
    Insn in;
    const u32 len = thumb ? thumb_decode(p, avail, c->img->base, rva, &in, nullptr)
                          : arm32_decode(p, avail, c->img->base, rva, &in);
    out->rva = rva;
    out->len = len ? len : (thumb ? (avail >= 2 ? 2u : 1u) : (avail >= 4 ? 4u : 1u));
    out->op = in.mnemonic;
    out->flow = in.flow;
    out->target = in.target;
    out->ref = RVA_NONE;
    return len != 0;
}

u32 arm32_row_format_text(bool thumb, const IsaCtx* c, const VmInsn* in, char* buf, u32 cap, SymbolizeFn sym, void* user) {
    const Image* img = c->img;
    if (in->rva >= img->mem_size) return 0;
    const u32 left = img->mem_size - in->rva;
    return arm32_format(img->mem + in->rva, left < 4 ? left : 4, img->base + in->rva, thumb, buf, cap, sym, user, nullptr);
}

u32 arm32_row_format(bool thumb, const IsaCtx* c, const VmInsn* in, VmTokBuf* out) {
    const Image* img = c->img;
    if (in->rva >= img->mem_size) return 0;
    const u32 left = img->mem_size - in->rva;
    const u32 avail = left < 4 ? left : 4;
    const u64 va = img->base + in->rva;
    Arm32Insn full;
    const u32 len = arm32_decode_full(img->mem + in->rva, avail, va, thumb, &full, nullptr);
    char text[384];
    arm32_format(img->mem + in->rva, avail, va, thumb, text, sizeof(text), nullptr, nullptr, nullptr);
    tokenize_a32_text(text, img->base, img->mem_size, len ? full.target : ~0ull, out);
    return out->count;
}

bool s_a32_decode(const IsaCtx* c, const u8* p, u32 avail, Rva rva, VmInsn* out) { return arm32_row_decode(false, c, p, avail, rva, out); }
u32  s_a32_format(const IsaCtx* c, const VmInsn* in, VmTokBuf* out) { return arm32_row_format(false, c, in, out); }
u32  s_a32_text(const IsaCtx* c, const VmInsn* in, char* buf, u32 cap, SymbolizeFn sym, void* user) { return arm32_row_format_text(false, c, in, buf, cap, sym, user); }

bool s_t32_decode(const IsaCtx* c, const u8* p, u32 avail, Rva rva, VmInsn* out) { return arm32_row_decode(true, c, p, avail, rva, out); }
u32  s_t32_format(const IsaCtx* c, const VmInsn* in, VmTokBuf* out) { return arm32_row_format(true, c, in, out); }
u32  s_t32_text(const IsaCtx* c, const VmInsn* in, char* buf, u32 cap, SymbolizeFn sym, void* user) { return arm32_row_format_text(true, c, in, buf, cap, sym, user); }

const IsaDesc s_isa_arm32 = {
    ISA_ARM32, "ARM32", 4,
    s_a32_decode, s_a32_format, nullptr, arm32_mnemonic_name, s_a32_text, nullptr
};
const IsaDesc s_isa_thumb = {
    ISA_THUMB, "Thumb", 4,
    s_t32_decode, s_t32_format, nullptr, arm32_mnemonic_name, s_t32_text, nullptr
};
ISA_REGISTER(s_isa_arm32);
ISA_REGISTER(s_isa_thumb);

}  // namespace

// ---- public API ----

u32 arm32_decode_full(const u8* code, u32 avail, u64 va, bool thumb, Arm32Insn* out, u8* it_state) {
    *out = {};
    out->op = A32_INVALID;
    out->flow = FLOW_INVALID;
    out->cond = A32C_AL;
    out->thumb = thumb ? 1 : 0;
    out->target_thumb = thumb ? 1 : 0;
    out->target = ~0ull;
    if (!code) return 0;

    if (!thumb) {
        if (avail < 4u) return 0;
        const u32 w = rd32_le(code);
        if (decode_a32(w, va, out)) return 4;

        // VIXL fallback for NEON, exotic VFP, system, coprocessor, or unallocated
        *out = {};
        out->raw = w;
        out->cond = (bits(w, 31, 28) == 0xFu) ? (u8)A32C_AL : (u8)bits(w, 31, 28);
        out->target = ~0ull;
        bool is_eret = false;
        if (!vixl_probe_a32(w, false, 0, &is_eret)) {
            out->op = A32_INVALID;
            out->flow = FLOW_INVALID;
            return 0;
        }
        out->len = 4;
        out->flow = (is_eret && out->cond == A32C_AL) ? FLOW_RET : FLOW_NONE;
        const bool is_neon = ((w & 0xFE000000u) == 0xF2000000u) || ((w & 0xFF100000u) == 0xF4000000u);
        out->op = is_neon ? A32_SIMD : A32_UNKNOWN;
        out->is_vec = is_neon ? 1 : 0;
        return 4;
    }

    // Thumb / Thumb-2
    if (avail < 2u) return 0;
    const u16 hw0 = rd16_le(code);
    const bool is32 = is_thumb32_hw0(hw0);
    if (is32 && avail < 4u) return 0;
    const u16 hw1 = is32 ? rd16_le(code + 2) : 0u;
    const u8 cur_it = it_state ? *it_state : 0u;
    const bool in_it = (cur_it != 0u);
    const u8 active_cond = in_it ? (u8)((cur_it >> 4) & 0xFu) : (u8)A32C_AL;

    bool ok = is32 ? decode_t32(hw0, hw1, va, in_it, active_cond, out)
                   : decode_t16(hw0, va, in_it, active_cond, out);
    if (ok) {
        if (out->op == A32_IT) {
            if (it_state) *it_state = out->it_state;
        } else if (in_it) {
            const u8 next_it = advance_it_state(cur_it);
            out->it_state = next_it;
            if (it_state) *it_state = next_it;
        }
        return out->len;
    }

    // VIXL fallback for Thumb/Thumb-2 NEON, exotic VFP, coprocessor, system, or unallocated
    const u32 vixl_word = ((u32)hw0 << 16) | (u32)hw1;
    *out = {};
    out->raw = is32 ? vixl_word : (u32)hw0;
    out->thumb = 1;
    out->target_thumb = 1;
    out->cond = active_cond;
    out->target = ~0ull;
    bool is_eret = false;
    if (!vixl_probe_a32(vixl_word, true, cur_it, &is_eret)) {
        out->op = A32_INVALID;
        out->flow = FLOW_INVALID;
        return 0;
    }
    out->len = is32 ? 4 : 2;
    out->flow = (is_eret && !in_it) ? FLOW_RET : FLOW_NONE;
    const bool is_neon = is32 && (((hw0 & 0xEF00u) == 0xEF00u) || ((hw0 & 0xFF10u) == 0xF900u));
    out->op = is_neon ? A32_SIMD : A32_UNKNOWN;
    out->is_vec = is_neon ? 1 : 0;
    if (in_it) {
        const u8 next_it = advance_it_state(cur_it);
        out->it_state = next_it;
        if (it_state) *it_state = next_it;
    }
    return out->len;
}

u32 arm32_decode(const u8* code, u32 avail, u64 base, Rva rva, Insn* out) {
    *out = {};
    out->rva = rva;
    out->target = RVA_NONE;
    out->block = 0xFFFFFFFFu;
    if (!code || avail < 4u) {
        out->len = (u8)(avail ? avail : 1u);
        out->flow = FLOW_INVALID;
        out->mnemonic = A32_INVALID;
        return 0;
    }
    Arm32Insn full;
    if (!arm32_decode_full(code, avail, base + rva, false, &full, nullptr)) {
        out->len = 4;
        out->flow = FLOW_INVALID;
        out->mnemonic = A32_INVALID;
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

u32 thumb_decode(const u8* code, u32 avail, u64 base, Rva rva, Insn* out, u8* it_state) {
    *out = {};
    out->rva = rva;
    out->target = RVA_NONE;
    out->block = 0xFFFFFFFFu;
    if (!code || avail < 2u) {
        out->len = (u8)(avail ? avail : 1u);
        out->flow = FLOW_INVALID;
        out->mnemonic = A32_INVALID;
        return 0;
    }
    Arm32Insn full;
    const u32 len = arm32_decode_full(code, avail, base + rva, true, &full, it_state);
    if (!len) {
        out->len = 2;
        out->flow = FLOW_INVALID;
        out->mnemonic = A32_INVALID;
        return 0;
    }
    out->len = (u8)len;
    out->flow = full.flow;
    out->mnemonic = full.op;
    if (full.target != ~0ull && full.target >= base && (full.target - base) < 0xFFFFFFFFull) {
        out->target = (Rva)(full.target - base);
    }
    return len;
}

u32 arm32_format(const u8* code, u32 avail, u64 va, bool thumb, char* buf, u32 cap, SymbolizeFn sym, void* user,
                 u8* it_state) {
    if (!cap) return 0;
    if (!code || avail < (thumb ? 2u : 4u)) {
        if (code && avail >= 1u) snprintf(buf, cap, "db %02Xh", (unsigned)code[0]);
        else snprintf(buf, cap, "??");
        return 0;
    }

    A32Tls& tls = a32_tls();
    tls.sbuf.Reset();
    tls.stream.SetSym(va & ~0xFFFFFFFFull, sym, user);
    tls.dis.ResetFlags();
    tls.dis.SetCodeAddress((uint32_t)va);

    u32 len = 4;
    if (!thumb) {
        tls.dis.SetIT(vixl::aarch32::al, 0);
        const u32 w = rd32_le(code);
        tls.dis.DecodeA32(w);
        if (tls.dis.WasUnallocated() || tls.sbuf.Len() == 0) {
            snprintf(buf, cap, "dd 0x%08X", w);
            return 0;
        }
    } else {
        const u16 hw0 = rd16_le(code);
        const bool is32 = is_thumb32_hw0(hw0);
        if (is32 && avail < 4u) {
            snprintf(buf, cap, "dw 0x%04X", (unsigned)hw0);
            return 0;
        }
        const u16 hw1 = is32 ? rd16_le(code + 2) : 0u;
        len = is32 ? 4u : 2u;

        const u8 cur_it = it_state ? *it_state : 0u;
        const bool is_it = !is32 && (hw0 & 0xFF00u) == 0xBF00u && (hw0 & 0x0Fu) != 0u;
        if (cur_it && !is_it) {
            tls.dis.SetIT(vixl::aarch32::Condition((cur_it >> 4) & 0xFu), (uint16_t)(cur_it & 0xFu));
        } else {
            tls.dis.SetIT(vixl::aarch32::al, 0);
        }
        const u32 vixl_word = ((u32)hw0 << 16) | (u32)hw1;
        tls.dis.DecodeT32(vixl_word);
        if (tls.dis.WasUnallocated() || tls.sbuf.Len() == 0) {
            if (is32) snprintf(buf, cap, "dd 0x%08X", (unsigned)(((u32)hw1 << 16) | hw0));
            else snprintf(buf, cap, "dw 0x%04X", (unsigned)hw0);
            return 0;
        }
        if (it_state) {
            if (is_it) *it_state = (u8)(hw0 & 0xFFu);
            else if (cur_it) *it_state = advance_it_state(cur_it);
        }
    }

    const size_t n = tls.sbuf.Len() < (size_t)(cap - 1) ? tls.sbuf.Len() : (size_t)(cap - 1);
    memcpy(buf, tls.sbuf.Str(), n);
    buf[n] = 0;
    return len;
}

const char* arm32_mnemonic_name(u16 op) {
    return op < A32_COUNT ? k_a32_mnem[op] : "?";
}

u8 arm32_mem_access(const u8* code, u32 avail, bool thumb) {
    Arm32Insn in;
    if (!arm32_decode_full(code, avail, 0, thumb, &in, nullptr)) return MEM_NONE;
    return in.mem_access;
}

u32 arm32_imm_values(const u8* code, u32 avail, bool thumb, u64* out, u32 max) {
    if (!out || !max) return 0;
    Arm32Insn in;
    if (!arm32_decode_full(code, avail, 0, thumb, &in, nullptr)) return 0;
    u32 n = 0;
    for (u8 i = 0; i < in.nops && n < max; ++i) {
        if (in.ops[i].kind == A32O_IMM) {
            const u64 v = (u64)(u32)in.ops[i].imm;
            if (in.op == A32_MOVW || in.op == A32_MOVT || v >= 0x100u) {
                out[n++] = v;
            }
        }
    }
    return n;
}

bool arm32_is_nop_padding(const u8* code, u32 avail, bool thumb) {
    if (!code) return false;
    if (!thumb) {
        if (avail < 4u) return false;
        const u32 w = rd32_le(code);
        return w == 0xE320F000u || w == 0xE1A00000u;  // nop / mov r0, r0
    }
    if (avail < 2u) return false;
    const u16 h = rd16_le(code);
    if (h == 0xBF00u || h == 0x46C0u) return true;    // nop / mov r8, r8
    return avail >= 4u && h == 0xF3AFu && rd16_le(code + 2) == 0x8000u;  // nop.w
}

bool arm32_is_trap_padding(const u8* code, u32 avail, bool thumb) {
    if (!code) return false;
    if (!thumb) {
        if (avail < 4u) return false;
        const u32 w = rd32_le(code);
        return (w & 0x0FF000F0u) == 0x01200070u || (w & 0x07F000F0u) == 0x07F000F0u;  // bkpt / udf
    }
    if (avail < 2u) return false;
    const u16 h = rd16_le(code);
    if ((h & 0xFF00u) == 0xBE00u || (h & 0xFF00u) == 0xDE00u) return true;  // bkpt / udf
    return avail >= 4u && (h & 0xFFF0u) == 0xF7F0u && (rd16_le(code + 2) & 0xF000u) == 0xA000u;  // udf.w
}

bool arm32_branch_target_isa(const u8* code, u32 avail, bool thumb, u8* target_isa) {
    if (!code) return false;
    if (!thumb) {
        if (avail < 4u) return false;
        const u32 w = rd32_le(code);
        if ((w & 0xFE000000u) == 0xFA000000u) {  // A32 BLX <label> -> Thumb
            if (target_isa) *target_isa = ISA_THUMB;
            return true;
        }
        if (target_isa) *target_isa = ISA_ARM32;
        return false;
    }
    if (avail < 4u) return false;
    const u16 hw0 = rd16_le(code);
    const u16 hw1 = rd16_le(code + 2);
    if ((hw0 & 0xF800u) == 0xF000u && (hw1 & 0xD001u) == 0xC000u) {  // T32 BLX <label> -> ARM32
        if (target_isa) *target_isa = ISA_ARM32;
        return true;
    }
    if (target_isa) *target_isa = ISA_THUMB;
    return false;
}
