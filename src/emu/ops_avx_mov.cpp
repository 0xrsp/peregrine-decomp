// AVX / AVX-512 data movement, VEX and EVEX forms: whole-register moves (vmovaps ... vmovdqu8, non-temporal, vlddqu),
// scalar / half / dword / qword moves, vmovddup / vmovsldup / vmovshdup, sign masks, vptest / vtestps, vzeroupper /
// vzeroall (DESIGN.md §6.18). The legacy forms are in ops_sse_mov.cpp.
#include "emu/ops_vec.h"

namespace {

// aux: element bytes for {k} masking | VM_ALIGN (memory operand aligned to the vector length, #GP before #PF).
enum : u32 { VM_ALIGN = 0x100 };

// vmovaps / vmovapd / vmovdqa / vmovdqa32 / 64 / vmovntps / pd / dq / vmovntdqa (aligned), vmovups / vmovupd /
// vmovdqu / vmovdqu8 / 16 / 32 / 64 / vlddqu: register / memory in both directions. EVEX {k}: masked loads read only
// enabled elements, masked stores write only enabled elements (neither faults on disabled ones).
u32 op_vmov(Emu* e, const EmuInsn* in) {
    const EmuOp* d = &in->op[0];
    const EmuOp* s = &in->op[1];
    const u32 bytes = emu_vlen(in);
    const u32 es = in->aux & 0xFF;
    // alignment: #GP unless {k} disables every element (measured on Zen 4)
    if ((in->aux & VM_ALIGN) && (emu_vmisaligned(e, s, bytes) || emu_vmisaligned(e, d, bytes)) &&
        emu_kmask(e, in, bytes / es))
        return emu_raise(e, EMU_EXC_GP);
    EmuZmm v;
    if (!emu_masking(in)) {             // the hot path (memcpy / memset / strlen kernels)
        if (s->kind == EMU_OPK_MEM) {
            if (!emu_mem_read(&e->mem, emu_ea(e, s), v.b, bytes)) return emu_fault_mem(e);
        } else {
            emu_vreg_get(&e->cpu, s->reg, &v);
        }
        if (d->kind == EMU_OPK_MEM) {
            if (!emu_mem_write(&e->mem, emu_ea(e, d), v.b, bytes)) return emu_fault_mem(e);
        } else {
            emu_vreg_put(&e->cpu, d->reg, &v, bytes);
        }
        return EMU_EX_NEXT;
    }
    VEC_RDM(s, v, es);
    return emu_vwr(e, in, d, &v, bytes, es, emu_kmask(e, in, bytes / es));
}

// vmovss / vmovsd (aux = 4 / 8). xmm1 {k}{z}, xmm2, xmm3: element 0 from xmm3, the rest of the low 128 bits from xmm2;
// xmm1 {k}{z}, m: element 0 loaded (not read when masked off), the rest zero; m {k}, xmm1: stored when enabled.
u32 op_vmovscalar(Emu* e, const EmuInsn* in) {
    const u32 es = in->aux;
    const EmuOp* d = &in->op[0];
    const bool on = (emu_kmask(e, in, 1) & 1) != 0;
    EmuZmm r;
    if (in->opcount == 3) {
        EmuZmm b;
        emu_vreg_get(&e->cpu, in->op[1].reg, &r);
        emu_vreg_get(&e->cpu, in->op[2].reg, &b);
        memcpy(r.b, b.b, es);
        return emu_vwr(e, in, d, &r, 16, es, emu_kmask_scalar(e, in));
    }
    const EmuOp* s = &in->op[1];
    if (d->kind == EMU_OPK_MEM) {
        if (!on) return EMU_EX_NEXT;
        emu_vreg_get(&e->cpu, s->reg, &r);
        if (!emu_mem_write(&e->mem, emu_ea(e, d), r.b, es)) return emu_fault_mem(e);
        return EMU_EX_NEXT;
    }
    memset(&r, 0, sizeof(r));
    if (on && !emu_mem_read(&e->mem, emu_ea(e, s), r.b, es)) return emu_fault_mem(e);
    return emu_vwr(e, in, d, &r, 16, es, emu_kmask_scalar(e, in));
}

// vmovd / vmovq (aux = 4 / 8): an xmm destination gets the value zero-extended to the full register; GPR / memory
// destinations take the low element.
u32 op_vmovdq(Emu* e, const EmuInsn* in) {
    const u32 n = in->aux;
    const EmuOp* d = &in->op[0];
    const EmuOp* s = &in->op[1];
    u64 v;
    if (s->kind == EMU_OPK_XMM) {
        EmuZmm t;
        emu_vreg_get(&e->cpu, s->reg, &t);
        v = t.q[0];
    } else {
        EMU_RD(s, v);
    }
    v &= emu_mask(n);
    if (d->kind == EMU_OPK_XMM) {
        EmuZmm r = {};
        r.q[0] = v;
        emu_vreg_put(&e->cpu, d->reg, &r, 16);
        return EMU_EX_NEXT;
    }
    EMU_WR(d, v);
    return EMU_EX_NEXT;
}

// vmovhps / vmovhpd (aux 1) / vmovlps / vmovlpd (aux 0). xmm1, xmm2, m64: xmm2 with half `aux` replaced; m64, xmm1:
// stores that half.
u32 op_vmovhalf(Emu* e, const EmuInsn* in) {
    const u32 h = in->aux;
    EmuZmm r;
    if (in->opcount == 3) {
        u64 v;
        EMU_RD(&in->op[2], v);
        emu_vreg_get(&e->cpu, in->op[1].reg, &r);
        r.q[h] = v;
        emu_vreg_put(&e->cpu, in->op[0].reg, &r, 16);
        return EMU_EX_NEXT;
    }
    emu_vreg_get(&e->cpu, in->op[1].reg, &r);
    EMU_WR(&in->op[0], r.q[h]);
    return EMU_EX_NEXT;
}

// vmovhlps xmm1, xmm2, xmm3 (aux 0): { xmm3.hi, xmm2.hi }; vmovlhps (aux 1): { xmm2.lo, xmm3.lo }.
u32 op_vmovhl(Emu* e, const EmuInsn* in) {
    EmuZmm a, b, r = {};
    emu_vreg_get(&e->cpu, in->op[1].reg, &a);
    emu_vreg_get(&e->cpu, in->op[2].reg, &b);
    if (in->aux) {
        r.q[0] = a.q[0];
        r.q[1] = b.q[0];
    } else {
        r.q[0] = b.q[1];
        r.q[1] = a.q[1];
    }
    emu_vreg_put(&e->cpu, in->op[0].reg, &r, 16);
    return EMU_EX_NEXT;
}

// vmovddup (aux 0) / vmovsldup (aux 1) / vmovshdup (aux 2), per 128-bit lane.
u32 op_vmovdup(Emu* e, const EmuInsn* in) {
    const u32 bytes = emu_vlen(in), es = in->aux ? 4 : 8;
    EmuZmm s, r;
    VEC_RD(&in->op[1], s);
    if (in->aux == 0)
        for (u32 i = 0; i < bytes / 8; i += 2) r.q[i] = r.q[i + 1] = s.q[i];
    else
        for (u32 i = 0; i < bytes / 4; i += 2) r.d[i] = r.d[i + 1] = s.d[i + in->aux - 1];
    return emu_vwr(e, in, &in->op[0], &r, bytes, es, emu_kmask(e, in, bytes / es));
}

// vmovmskps (aux 4) / vmovmskpd (aux 8) / vpmovmskb (aux 1): sign bits into a GPR (zero-extended).
u32 op_vmovmsk(Emu* e, const EmuInsn* in) {
    const u32 n = in->aux, lanes = emu_vlen(in) / n;
    EmuZmm s;
    emu_vreg_get(&e->cpu, in->op[1].reg, &s);
    u64 m = 0;
    if (n == 1) {
        for (u32 i = 0; i < lanes; i += 8) {        // 8 sign bits at a time
            u64 q;
            memcpy(&q, s.b + i, 8);
            q = (q >> 7) & 0x0101010101010101ull;
            m |= ((q * 0x0102040810204080ull) >> 56) << i;
        }
    } else {
        for (u32 i = 0; i < lanes; ++i) m |= (u64)(s.b[i * n + n - 1] >> 7) << i;
    }
    e->cpu.gpr[in->op[0].reg] = m;
    return EMU_EX_NEXT;
}

// vptest (aux 0: every bit) / vtestps (aux 4) / vtestpd (aux 8: sign bits only): ZF = (a & b) == 0,
// CF = (~a & b) == 0; AF OF PF SF cleared.
u32 op_vptest(Emu* e, const EmuInsn* in) {
    const u32 bytes = emu_vlen(in);
    EmuZmm a, b;
    emu_vreg_get(&e->cpu, in->op[0].reg, &a);
    VEC_RD(&in->op[1], b);
    u64 sel = ~0ull;
    if (in->aux == 4) sel = 0x8000000080000000ull;
    else if (in->aux == 8) sel = 0x8000000000000000ull;
    u64 z = 0, c = 0;
    for (u32 i = 0; i < bytes / 8; ++i) {
        z |= a.q[i] & b.q[i] & sel;
        c |= ~a.q[i] & b.q[i] & sel;
    }
    emu_flags_put(&e->cpu, EMU_STATUS_FLAGS, (z ? 0 : EMU_ZF) | (c ? 0 : EMU_CF));
    return EMU_EX_NEXT;
}

// vzeroupper (aux 0): bits 128..511 of zmm0-15; vzeroall (aux 1): all of zmm0-15. zmm16-31 are not touched.
u32 op_vzero(Emu* e, const EmuInsn* in) {
    EmuCpu* c = &e->cpu;
    memset(c->ymmh, 0, sizeof(c->ymmh));
    memset(c->zmmh, 0, sizeof(c->zmmh));
    if (in->aux) memset(c->xmm, 0, sizeof(c->xmm));
    return EMU_EX_NEXT;
}

const EmuOpRow s_avx_mov_rows[] = {
    { ZYDIS_MNEMONIC_VMOVAPS, op_vmov, 4 | VM_ALIGN },
    { ZYDIS_MNEMONIC_VMOVAPD, op_vmov, 8 | VM_ALIGN },
    { ZYDIS_MNEMONIC_VMOVDQA, op_vmov, 8 | VM_ALIGN },
    { ZYDIS_MNEMONIC_VMOVDQA32, op_vmov, 4 | VM_ALIGN },
    { ZYDIS_MNEMONIC_VMOVDQA64, op_vmov, 8 | VM_ALIGN },
    { ZYDIS_MNEMONIC_VMOVNTPS, op_vmov, 4 | VM_ALIGN },
    { ZYDIS_MNEMONIC_VMOVNTPD, op_vmov, 8 | VM_ALIGN },
    { ZYDIS_MNEMONIC_VMOVNTDQ, op_vmov, 8 | VM_ALIGN },
    { ZYDIS_MNEMONIC_VMOVNTDQA, op_vmov, 8 | VM_ALIGN },
    { ZYDIS_MNEMONIC_VMOVUPS, op_vmov, 4 },
    { ZYDIS_MNEMONIC_VMOVUPD, op_vmov, 8 },
    { ZYDIS_MNEMONIC_VMOVDQU, op_vmov, 8 },
    { ZYDIS_MNEMONIC_VMOVDQU8, op_vmov, 1 },
    { ZYDIS_MNEMONIC_VMOVDQU16, op_vmov, 2 },
    { ZYDIS_MNEMONIC_VMOVDQU32, op_vmov, 4 },
    { ZYDIS_MNEMONIC_VMOVDQU64, op_vmov, 8 },
    { ZYDIS_MNEMONIC_VLDDQU, op_vmov, 8 },
    { ZYDIS_MNEMONIC_VMOVSS, op_vmovscalar, 4 },
    { ZYDIS_MNEMONIC_VMOVSD, op_vmovscalar, 8 },
    { ZYDIS_MNEMONIC_VMOVD, op_vmovdq, 4 },
    { ZYDIS_MNEMONIC_VMOVQ, op_vmovdq, 8 },
    { ZYDIS_MNEMONIC_VMOVHPS, op_vmovhalf, 1 },
    { ZYDIS_MNEMONIC_VMOVHPD, op_vmovhalf, 1 },
    { ZYDIS_MNEMONIC_VMOVLPS, op_vmovhalf, 0 },
    { ZYDIS_MNEMONIC_VMOVLPD, op_vmovhalf, 0 },
    { ZYDIS_MNEMONIC_VMOVHLPS, op_vmovhl, 0 },
    { ZYDIS_MNEMONIC_VMOVLHPS, op_vmovhl, 1 },
    { ZYDIS_MNEMONIC_VMOVDDUP, op_vmovdup, 0 },
    { ZYDIS_MNEMONIC_VMOVSLDUP, op_vmovdup, 1 },
    { ZYDIS_MNEMONIC_VMOVSHDUP, op_vmovdup, 2 },
    { ZYDIS_MNEMONIC_VMOVMSKPS, op_vmovmsk, 4 },
    { ZYDIS_MNEMONIC_VMOVMSKPD, op_vmovmsk, 8 },
    { ZYDIS_MNEMONIC_VPMOVMSKB, op_vmovmsk, 1 },
    { ZYDIS_MNEMONIC_VPTEST, op_vptest, 0 },
    { ZYDIS_MNEMONIC_VTESTPS, op_vptest, 4 },
    { ZYDIS_MNEMONIC_VTESTPD, op_vptest, 8 },
    { ZYDIS_MNEMONIC_VZEROUPPER, op_vzero, 0 },
    { ZYDIS_MNEMONIC_VZEROALL, op_vzero, 1 },
};

}  // namespace

EMU_OPS_REGISTER(s_avx_mov_rows);
