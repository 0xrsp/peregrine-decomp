// SSE4.2 packed string compares: pcmpestri / pcmpestrm / pcmpistri / pcmpistrm and their VEX.128 forms, every imm8
// mode (SDM vol. 2 §4.1 "Imm8 control byte operation for PCMPESTRI / PCMPESTRM / PCMPISTRI / PCMPISTRM";
// DESIGN.md §6.18).
//
// imm8: [1:0] element format (0 ub, 1 uw, 2 sb, 3 sw); [3:2] aggregation (0 equal any, 1 ranges, 2 equal each,
// 3 equal ordered); [5:4] polarity (0 +, 1 -, 2 masked +, 3 masked -); [6] index: most significant bit instead of
// least / mask: expanded to elements instead of a bit mask. Operand 1 (xmm1) is the set / ranges / needle, operand 2
// (xmm2/m128, no alignment requirement) the string being searched.
#include "emu/ops_sse.h"

namespace {

enum : u32 {
    PS_EXPLICIT = 1,        // lengths in eax / edx (rax / rdx with REX.W) instead of a terminating zero
    PS_MASK = 2,            // result in xmm0 instead of ecx
    PS_REXW = 4,            // set at decode time: REX.W / VEX.W (64-bit lengths)
    PS_VEX = 8,             // vpcmpXstrX: the xmm0 result zeroes bits 128..511 (VEX rule)
};

i32 elem(const EmuXmm& v, u32 i, u32 fmt) {
    switch (fmt) {
        case 0: return v.b[i];
        case 1: return v.w[i];
        case 2: return v.sb[i];
        default: return v.sw[i];
    }
}

// Explicit length: |reg| saturated to the element count.
u32 explicit_len(u64 reg, bool w, u32 n) {
    const i64 v = w ? (i64)reg : (i64)(i32)(u32)reg;
    const u64 mag = v < 0 ? 0 - (u64)v : (u64)v;
    return mag > n ? n : (u32)mag;
}

u32 implicit_len(const EmuXmm& v, u32 n, u32 fmt) {
    for (u32 i = 0; i < n; ++i)
        if (!elem(v, i, fmt)) return i;
    return n;
}

u32 op_pcmpstr(Emu* e, const EmuInsn* in) {
    const EmuXmm a = *emu_xmm(e, &in->op[0]);
    EmuXmm b;
    SSE_RDU(&in->op[1], b);
    const u32 imm = emu_sse_imm(in);
    const u32 fmt = imm & 3, n = (imm & 1) ? 8 : 16;
    const u32 agg = (imm >> 2) & 3, pol = (imm >> 4) & 3;
    const bool explicit_ = (in->aux & PS_EXPLICIT) != 0;
    const u32 la = explicit_ ? explicit_len(e->cpu.gpr[EMU_RAX], (in->aux & PS_REXW) != 0, n) : implicit_len(a, n, fmt);
    const u32 lb = explicit_ ? explicit_len(e->cpu.gpr[EMU_RDX], (in->aux & PS_REXW) != 0, n) : implicit_len(b, n, fmt);

    i32 av[16], bv[16];
    for (u32 i = 0; i < n; ++i) {
        av[i] = elem(a, i, fmt);
        bv[i] = elem(b, i, fmt);
    }
    // IntRes1, bit j over the elements of operand 2 (bit i of operand 1 for equal each).
    u32 res1 = 0;
    for (u32 j = 0; j < n; ++j) {
        bool r = false;
        switch (agg) {
            case 0:         // equal any: b[j] is in the set a[0..la)
                for (u32 i = 0; i < la && !r; ++i) r = j < lb && av[i] == bv[j];
                break;
            case 1:         // ranges: a[i] <= b[j] <= a[i + 1] for some valid pair
                for (u32 i = 0; i + 1 < n && !r; i += 2)
                    r = j < lb && i < la && bv[j] >= av[i] && i + 1 < la && bv[j] <= av[i + 1];
                break;
            case 2:         // equal each: both valid and equal, or both invalid
                r = (j < la && j < lb) ? av[j] == bv[j] : (j >= la && j >= lb);
                break;
            default:        // equal ordered: the needle a[0..la) starts at b[j] (an invalid needle element matches)
                r = true;
                for (u32 k = 0; k + j < n && r; ++k) {
                    if (k >= la) break;
                    r = k + j < lb && av[k] == bv[k + j];
                }
                break;
        }
        if (r) res1 |= 1u << j;
    }
    const u32 all = (1u << n) - 1;
    u32 res2 = res1;
    if (pol == 1) res2 = ~res1 & all;
    else if (pol == 3) res2 = res1 ^ (((1u << lb) - 1) & all);     // negate only the valid elements of operand 2

    if (in->aux & PS_MASK) {
        EmuXmm m = {};
        if (imm & 0x40) {
            for (u32 i = 0; i < n; ++i)
                if ((res2 >> i) & 1) memset(m.b + i * (16 / n), 0xFF, 16 / n);
        } else {
            m.d[0] = res2;
        }
        if (in->aux & PS_VEX) {
            EmuZmm z = {};
            z.x[0] = m;
            emu_vreg_put(&e->cpu, 0, &z, 16);
        } else {
            e->cpu.xmm[0] = m;
        }
    } else {
        u32 idx = n;
        if (res2) idx = (imm & 0x40) ? 31 - (u32)__builtin_clz(res2) : (u32)__builtin_ctz(res2);
        e->cpu.gpr[EMU_RCX] = idx;
    }
    u64 f = 0;
    if (res2) f |= EMU_CF;
    if (lb < n) f |= EMU_ZF;
    if (la < n) f |= EMU_SF;
    if (res2 & 1) f |= EMU_OF;
    emu_flags_put(&e->cpu, EMU_STATUS_FLAGS, f);
    return EMU_EX_NEXT;
}

void setup_rexw(EmuInsn* out, const ZydisDecodedInstruction* zi, const ZydisDecodedOperand*) {
    if (zi->encoding == ZYDIS_INSTRUCTION_ENCODING_VEX ? zi->raw.vex.W : zi->raw.rex.W) out->aux |= PS_REXW;
}

const EmuOpRow s_sse_str_rows[] = {
    { ZYDIS_MNEMONIC_PCMPESTRI, op_pcmpstr, PS_EXPLICIT, nullptr, setup_rexw },
    { ZYDIS_MNEMONIC_PCMPESTRM, op_pcmpstr, PS_EXPLICIT | PS_MASK, nullptr, setup_rexw },
    { ZYDIS_MNEMONIC_PCMPISTRI, op_pcmpstr, 0 },
    { ZYDIS_MNEMONIC_PCMPISTRM, op_pcmpstr, PS_MASK },
    { ZYDIS_MNEMONIC_VPCMPESTRI, op_pcmpstr, PS_EXPLICIT | PS_VEX, nullptr, setup_rexw },
    { ZYDIS_MNEMONIC_VPCMPESTRM, op_pcmpstr, PS_EXPLICIT | PS_MASK | PS_VEX, nullptr, setup_rexw },
    { ZYDIS_MNEMONIC_VPCMPISTRI, op_pcmpstr, PS_VEX },
    { ZYDIS_MNEMONIC_VPCMPISTRM, op_pcmpstr, PS_MASK | PS_VEX },
};

}  // namespace

EMU_OPS_REGISTER(s_sse_str_rows);
