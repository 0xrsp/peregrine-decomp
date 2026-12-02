// AVX / AVX-512 broadcasts and lane / element insert-extract, VEX and EVEX forms: vbroadcastss ... vbroadcasti64x4,
// vpbroadcastb / w / d / q (xmm, memory, GPR), vinsertf128 ... vinserti64x4, vextractf128 ... vextracti64x4,
// vinsertps / vextractps, vpinsrb ... vpinsrq, vpextrb ... vpextrq (DESIGN.md §6.18).
#include "emu/ops_vec.h"

namespace {

// Memory elements (es bytes) selected by `need` into v (the rest zero): masked-off elements are not read and cannot
// fault. Without masking the caller passes every bit.
u32 rd_elems(Emu* e, const EmuOp* o, EmuZmm* v, u32 bytes, u32 es, u64 need) {
    memset(v, 0, sizeof(*v));
    const u32 n = bytes / es;
    const u64 all = n >= 64 ? ~0ull : (1ull << n) - 1;
    const u64 ea = emu_ea(e, o);
    if ((need & all) == all) return emu_mem_read(&e->mem, ea, v->b, bytes) ? EMU_EX_NEXT : emu_fault_mem(e);
    for (u32 i = 0; i < n; ++i)
        if ((need >> i) & 1)
            if (!emu_mem_read(&e->mem, ea + (u64)i * es, v->b + i * es, es)) return emu_fault_mem(e);
    return EMU_EX_NEXT;
}

// Broadcasts (aux = source chunk bytes | mask element bytes << 8): the low chunk of an xmm register, a memory chunk or a
// GPR (vpbroadcastb / w / d / q EVEX) repeated over the vector length. A masked memory source is not read when no
// element is enabled.
u32 op_vbcast(Emu* e, const EmuInsn* in) {
    const u32 c = in->aux & 0xFF, es = in->aux >> 8, bytes = emu_vlen(in);
    const EmuOp* s = &in->op[1];
    const u64 m = emu_kmask(e, in, bytes / es);
    EmuZmm v, r;
    if (s->kind == EMU_OPK_MEM) {
        // element j of the chunk is read when some destination element it lands in is enabled
        const u32 per = c / es;
        u64 need = 0;
        for (u32 i = 0; i < bytes / es; ++i)
            if ((m >> i) & 1) need |= 1ull << (i % per);
        const u32 r0 = rd_elems(e, s, &v, c, es, need);
        if (r0 != EMU_EX_NEXT) return r0;
    } else {
        VEC_RD(s, v);
    }
    for (u32 off = 0; off < bytes; off += c) memcpy(r.b + off, v.b, c);
    return emu_vwr(e, in, &in->op[0], &r, bytes, es, m);
}

// vinsertf128 / vinserti128 / vinsertf32x4 ... (aux = chunk bytes | mask element bytes << 8): xmm1 = xmm2 with chunk
// imm8 replaced by xmm3 / m. A memory chunk is read whole whatever the mask (measured on Zen 4: no fault suppression).
u32 op_vinsert(Emu* e, const EmuInsn* in) {
    const u32 c = in->aux & 0xFF, es = in->aux >> 8, bytes = emu_vlen(in);
    const u32 idx = (u32)in->op[3].val & (bytes / c - 1);
    EmuZmm r, v;
    VEC_RD(&in->op[2], v);
    emu_vreg_get(&e->cpu, in->op[1].reg, &r);
    memcpy(r.b + idx * c, v.b, c);
    return emu_vwr(e, in, &in->op[0], &r, bytes, es, emu_kmask(e, in, bytes / es));
}

// vextractf128 / vextracti128 / vextractf32x4 ... (aux = chunk bytes | mask element bytes << 8): chunk imm8 of the
// source into an xmm / ymm register (zero-extended) or memory. Masked stores write the enabled elements only but
// fault on any byte of the chunk (measured on Zen 4: no fault suppression).
u32 op_vextract(Emu* e, const EmuInsn* in) {
    const u32 c = in->aux & 0xFF, es = in->aux >> 8, bytes = emu_vlen(in);
    const u32 idx = (u32)in->op[2].val & (bytes / c - 1);
    EmuZmm s, r = {};
    emu_vreg_get(&e->cpu, in->op[1].reg, &s);
    memcpy(r.b, s.b + idx * c, c);
    const EmuOp* d = &in->op[0];
    if (d->kind == EMU_OPK_MEM && emu_masking(in)) {
        u8 probe[32];
        if (!emu_mem_read_rmw(&e->mem, emu_ea(e, d), probe, c)) return emu_fault_mem(e);
    }
    return emu_vwr(e, in, d, &r, c, es, emu_kmask(e, in, c / es));
}

// vinsertps xmm1, xmm2, xmm3 / m32, imm8: element imm[7:6] of xmm3 (memory: the dword) into element imm[5:4] of xmm2,
// then the elements in imm[3:0] zeroed.
u32 op_vinsertps(Emu* e, const EmuInsn* in) {
    const u32 imm = (u32)(u8)in->op[3].val;
    const EmuOp* s = &in->op[2];
    u32 v;
    if (s->kind == EMU_OPK_MEM) {
        u64 x;
        EMU_RD(s, x);
        v = (u32)x;
    } else {
        EmuZmm t;
        emu_vreg_get(&e->cpu, s->reg, &t);
        v = t.d[(imm >> 6) & 3];
    }
    EmuZmm r;
    emu_vreg_get(&e->cpu, in->op[1].reg, &r);
    r.d[(imm >> 4) & 3] = v;
    for (u32 i = 0; i < 4; ++i)
        if (imm & (1u << i)) r.d[i] = 0;
    emu_vreg_put(&e->cpu, in->op[0].reg, &r, 16);
    return EMU_EX_NEXT;
}

// vpinsrb / w / d / q (aux = element bytes): xmm1 = xmm2 with element imm8 replaced by the low bytes of a GPR / memory.
u32 op_vpinsr(Emu* e, const EmuInsn* in) {
    const u32 n = in->aux;
    u64 v;
    EMU_RD(&in->op[2], v);
    EmuZmm r;
    emu_vreg_get(&e->cpu, in->op[1].reg, &r);
    const u32 i = (u32)in->op[3].val & (16 / n - 1);
    memcpy(r.b + i * n, &v, n);
    emu_vreg_put(&e->cpu, in->op[0].reg, &r, 16);
    return EMU_EX_NEXT;
}

// vpextrb / w / d / q / vextractps (aux = element bytes): element imm8 into memory or a GPR (zero-extended to 64 bits).
u32 op_vpextr(Emu* e, const EmuInsn* in) {
    const u32 n = in->aux;
    EmuZmm s;
    emu_vreg_get(&e->cpu, in->op[1].reg, &s);
    const u32 i = (u32)in->op[2].val & (16 / n - 1);
    u64 v = 0;
    memcpy(&v, s.b + i * n, n);
    const EmuOp* d = &in->op[0];
    if (d->kind == EMU_OPK_GPR) {
        e->cpu.gpr[d->reg] = v;
        return EMU_EX_NEXT;
    }
    EMU_WR(d, v);
    return EMU_EX_NEXT;
}

#define BC(mn, chunk, es) { ZYDIS_MNEMONIC_##mn, op_vbcast, (chunk) | ((es) << 8) }
#define INS(mn, chunk, es) { ZYDIS_MNEMONIC_##mn, op_vinsert, (chunk) | ((es) << 8) }
#define EXT(mn, chunk, es) { ZYDIS_MNEMONIC_##mn, op_vextract, (chunk) | ((es) << 8) }

const EmuOpRow s_avx_lane_rows[] = {
    BC(VBROADCASTSS, 4, 4), BC(VBROADCASTSD, 8, 8), BC(VBROADCASTF128, 16, 8), BC(VBROADCASTI128, 16, 8),
    BC(VBROADCASTF32X2, 8, 4), BC(VBROADCASTI32X2, 8, 4), BC(VBROADCASTF32X4, 16, 4), BC(VBROADCASTI32X4, 16, 4),
    BC(VBROADCASTF64X2, 16, 8), BC(VBROADCASTI64X2, 16, 8), BC(VBROADCASTF32X8, 32, 4), BC(VBROADCASTI32X8, 32, 4),
    BC(VBROADCASTF64X4, 32, 8), BC(VBROADCASTI64X4, 32, 8),
    BC(VPBROADCASTB, 1, 1), BC(VPBROADCASTW, 2, 2), BC(VPBROADCASTD, 4, 4), BC(VPBROADCASTQ, 8, 8),
    INS(VINSERTF128, 16, 8), INS(VINSERTI128, 16, 8), INS(VINSERTF32X4, 16, 4), INS(VINSERTI32X4, 16, 4),
    INS(VINSERTF64X2, 16, 8), INS(VINSERTI64X2, 16, 8), INS(VINSERTF32X8, 32, 4), INS(VINSERTI32X8, 32, 4),
    INS(VINSERTF64X4, 32, 8), INS(VINSERTI64X4, 32, 8),
    EXT(VEXTRACTF128, 16, 8), EXT(VEXTRACTI128, 16, 8), EXT(VEXTRACTF32X4, 16, 4), EXT(VEXTRACTI32X4, 16, 4),
    EXT(VEXTRACTF64X2, 16, 8), EXT(VEXTRACTI64X2, 16, 8), EXT(VEXTRACTF32X8, 32, 4), EXT(VEXTRACTI32X8, 32, 4),
    EXT(VEXTRACTF64X4, 32, 8), EXT(VEXTRACTI64X4, 32, 8),
    { ZYDIS_MNEMONIC_VINSERTPS, op_vinsertps },
    { ZYDIS_MNEMONIC_VEXTRACTPS, op_vpextr, 4 },
    { ZYDIS_MNEMONIC_VPINSRB, op_vpinsr, 1 }, { ZYDIS_MNEMONIC_VPINSRW, op_vpinsr, 2 },
    { ZYDIS_MNEMONIC_VPINSRD, op_vpinsr, 4 }, { ZYDIS_MNEMONIC_VPINSRQ, op_vpinsr, 8 },
    { ZYDIS_MNEMONIC_VPEXTRB, op_vpextr, 1 }, { ZYDIS_MNEMONIC_VPEXTRW, op_vpextr, 2 },
    { ZYDIS_MNEMONIC_VPEXTRD, op_vpextr, 4 }, { ZYDIS_MNEMONIC_VPEXTRQ, op_vpextr, 8 },
};

}  // namespace

EMU_OPS_REGISTER(s_avx_lane_rows);
