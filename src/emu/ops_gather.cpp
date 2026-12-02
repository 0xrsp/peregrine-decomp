// Gathers (vgatherdps ... vpgatherqq: VEX with a vector mask, EVEX with an opmask) and scatters (vscatterdps ...
// vpscatterqq, EVEX) (DESIGN.md §6.18 "Gathers / scatters").
//
// These are restartable on hardware, unlike every other handler: elements are processed from the lowest one up; each
// completed element is written (destination element / memory) and its mask bit / element cleared, so a fault on
// element j leaves elements 0..j-1 done with their mask cleared and the rest pending, and re-executing the
// instruction continues there. On completion the whole mask is zero.
#include "emu/ops_vec.h"

namespace {

// aux: data element bytes | index element bytes << 8.
inline u32 g_es(const EmuInsn* in) { return in->aux & 0xFF; }
inline u32 g_is(const EmuInsn* in) { return (in->aux >> 8) & 0xFF; }
// Elements: the vector length (the wider of data and index register) over the wider element.
inline u32 g_count(const EmuInsn* in) {
    const u32 es = g_es(in), is = g_is(in);
    return emu_vlen(in) / (es > is ? es : is);
}
inline i64 g_index(const EmuZmm* idx, u32 is, u32 j) { return is == 4 ? (i64)idx->sd[j] : idx->sq[j]; }

// vgather* / vpgather* xmm1, vsib, xmm2 (VEX: element j enabled by the sign of xmm2's element j) or xmm1 {k1}, vsib
// (EVEX). #UD: VEX with any two of destination, index and mask the same register; EVEX with destination = index or
// no opmask.
u32 op_vgather(Emu* e, const EmuInsn* in) {
    const u32 es = g_es(in), is = g_is(in), n = g_count(in);
    const bool evex = in->enc == EMU_ENC_EVEX;
    const EmuOp* d = &in->op[0];
    const EmuOp* mo = &in->op[1];
    const u32 kr = in->evex & EMU_EVEX_MASK;
    if (evex) {
        if (!kr || d->reg == mo->index) return emu_raise(e, EMU_EXC_UD);
    } else if (d->reg == mo->index || d->reg == in->op[2].reg || mo->index == in->op[2].reg) {
        return emu_raise(e, EMU_EXC_UD);
    }
    const u64 all = n >= 64 ? ~0ull : (1ull << n) - 1;
    EmuZmm dst, idx, mk;
    emu_vreg_get(&e->cpu, d->reg, &dst);
    emu_vreg_get(&e->cpu, mo->index, &idx);
    u64 m = 0;
    if (evex) {
        m = e->cpu.k[kr] & all;
    } else {
        emu_vreg_get(&e->cpu, in->op[2].reg, &mk);
        for (u32 j = 0; j < n; ++j) m |= (u64)(mk.b[j * es + es - 1] >> 7) << j;
    }
    u64 loaded = 0;
    for (u32 j = 0; j < n; ++j) {
        if (!((m >> j) & 1)) continue;
        u64 v = 0;
        if (!emu_mem_read(&e->mem, emu_ea_vsib(e, mo, g_index(&idx, is, j)), &v, es)) {
            // fault on element j: elements 0..j-1 are done (loaded ones written, their mask cleared), the rest kept.
            // Measured on Zen 4: VEX forms keep every other bit of both registers (upper bits included); EVEX forms
            // change nothing when no element was loaded, else write the destination at the vector length (bits
            // above it zeroed).
            const u32 res = emu_fault_mem(e);
            if (evex) {
                if (!loaded) return res;
                emu_vreg_put(&e->cpu, d->reg, &dst, emu_vlen(in));
                e->cpu.k[kr] &= ~((1ull << j) - 1);
            } else {
                emu_vreg_put(&e->cpu, d->reg, &dst, 64);
                for (u32 i = 0; i < j; ++i) memset(mk.b + i * es, 0, es);
                emu_vreg_put(&e->cpu, in->op[2].reg, &mk, 64);
            }
            return res;
        }
        memcpy(dst.b + j * es, &v, es);
        loaded |= 1ull << j;
    }
    emu_vreg_put(&e->cpu, d->reg, &dst, n * es);
    if (evex) {
        e->cpu.k[kr] = 0;
    } else {
        memset(&mk, 0, sizeof(mk));
        emu_vreg_put(&e->cpu, in->op[2].reg, &mk, n * es);
    }
    return EMU_EX_NEXT;
}

// vscatter* / vpscatter* vsib {k1}, xmm1: enabled elements stored from the lowest up (overlapping addresses: the
// higher element wins). #UD without an opmask.
u32 op_vscatter(Emu* e, const EmuInsn* in) {
    const u32 es = g_es(in), is = g_is(in), n = g_count(in);
    const EmuOp* mo = &in->op[0];
    const u32 kr = in->evex & EMU_EVEX_MASK;
    if (!kr) return emu_raise(e, EMU_EXC_UD);
    const u64 all = n >= 64 ? ~0ull : (1ull << n) - 1;
    EmuZmm src, idx;
    emu_vreg_get(&e->cpu, in->op[1].reg, &src);
    emu_vreg_get(&e->cpu, mo->index, &idx);
    const u64 m = e->cpu.k[kr] & all;
    for (u32 j = 0; j < n; ++j) {
        if (!((m >> j) & 1)) continue;
        if (!emu_mem_write(&e->mem, emu_ea_vsib(e, mo, g_index(&idx, is, j)), src.b + j * es, es)) {
            e->cpu.k[kr] &= ~(all >> (n - j));      // elements 0..j-1 done
            return emu_fault_mem(e);
        }
    }
    e->cpu.k[kr] = 0;
    return EMU_EX_NEXT;
}

#define G(mn, es, is) { ZYDIS_MNEMONIC_##mn, op_vgather, (es) | ((is) << 8) }
#define S(mn, es, is) { ZYDIS_MNEMONIC_##mn, op_vscatter, (es) | ((is) << 8) }

const EmuOpRow s_gather_rows[] = {
    G(VGATHERDPS, 4, 4), G(VGATHERDPD, 8, 4), G(VGATHERQPS, 4, 8), G(VGATHERQPD, 8, 8),
    G(VPGATHERDD, 4, 4), G(VPGATHERDQ, 8, 4), G(VPGATHERQD, 4, 8), G(VPGATHERQQ, 8, 8),
    S(VSCATTERDPS, 4, 4), S(VSCATTERDPD, 8, 4), S(VSCATTERQPS, 4, 8), S(VSCATTERQPD, 8, 8),
    S(VPSCATTERDD, 4, 4), S(VPSCATTERDQ, 8, 4), S(VPSCATTERQD, 4, 8), S(VPSCATTERQQ, 8, 8),
};

}  // namespace

EMU_OPS_REGISTER(s_gather_rows);
