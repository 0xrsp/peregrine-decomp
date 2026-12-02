// SSE data movement and state: mov* between xmm / memory / GPRs, non-temporal stores, mask extraction, MXCSR,
// fxsave / fxrstor (DESIGN.md §6.18).
#include "emu/ops_sse.h"

namespace {

enum : u32 { MV_UNALIGNED = 1 };

// movaps / movapd / movdqa / movntdqa / movntps / movntpd / movntdq (aligned), movups / movupd / movdqu / lddqu.
u32 op_mov128(Emu* e, const EmuInsn* in) {
    const bool u = (in->aux & MV_UNALIGNED) != 0;
    EmuXmm v;
    u32 r = emu_sse_rd(e, &in->op[1], &v, u);
    if (r != EMU_EX_NEXT) return r;
    r = emu_sse_wr(e, &in->op[0], &v, u);
    return r;
}

// movss / movsd (aux = 4 / 8): xmm <- xmm merges the low element, xmm <- mem zero-extends, mem <- xmm stores it.
u32 op_movscalar(Emu* e, const EmuInsn* in) {
    const u32 n = in->aux;
    const EmuOp* d = &in->op[0];
    const EmuOp* s = &in->op[1];
    EmuXmm v;
    SSE_RD(s, v);
    if (d->kind == EMU_OPK_XMM) {
        EmuXmm* x = emu_xmm(e, d);
        if (s->kind == EMU_OPK_XMM) memcpy(x, &v, n);
        else *x = v;                    // memory source: already zero-extended
        return EMU_EX_NEXT;
    }
    return emu_sse_wr(e, d, &v);
}

// movd / movq (aux = 4 / 8) in every direction: an xmm destination gets the value zero-extended to 128 bits.
u32 op_movdq(Emu* e, const EmuInsn* in) {
    const u32 n = in->aux;
    const EmuOp* d = &in->op[0];
    const EmuOp* s = &in->op[1];
    u64 v;
    if (s->kind == EMU_OPK_XMM) v = emu_xmm(e, s)->q[0];
    else EMU_RD(s, v);
    v &= emu_mask(n);
    if (d->kind == EMU_OPK_XMM) {
        EmuXmm* x = emu_xmm(e, d);
        x->q[0] = v;
        x->q[1] = 0;
        return EMU_EX_NEXT;
    }
    EMU_WR(d, v);
    return EMU_EX_NEXT;
}

// movhps / movhpd (aux 1) / movlps / movlpd (aux 0): one 64-bit half to / from memory.
u32 op_movhalf(Emu* e, const EmuInsn* in) {
    const u32 h = in->aux;
    const EmuOp* d = &in->op[0];
    const EmuOp* s = &in->op[1];
    if (d->kind == EMU_OPK_XMM) {
        u64 v;
        EMU_RD(s, v);
        emu_xmm(e, d)->q[h] = v;
        return EMU_EX_NEXT;
    }
    EMU_WR(d, emu_xmm(e, s)->q[h]);
    return EMU_EX_NEXT;
}

u32 op_movhlps(Emu* e, const EmuInsn* in) {
    emu_xmm(e, &in->op[0])->q[0] = emu_xmm(e, &in->op[1])->q[1];
    return EMU_EX_NEXT;
}
u32 op_movlhps(Emu* e, const EmuInsn* in) {
    emu_xmm(e, &in->op[0])->q[1] = emu_xmm(e, &in->op[1])->q[0];
    return EMU_EX_NEXT;
}

// movddup (aux 0) / movsldup (aux 1) / movshdup (aux 2).
u32 op_movdup(Emu* e, const EmuInsn* in) {
    EmuXmm s, r;
    SSE_RD(&in->op[1], s);
    switch (in->aux) {
        case 0: r.q[0] = r.q[1] = s.q[0]; break;
        case 1: r.d[0] = r.d[1] = s.d[0]; r.d[2] = r.d[3] = s.d[2]; break;
        default: r.d[0] = r.d[1] = s.d[1]; r.d[2] = r.d[3] = s.d[3]; break;
    }
    *emu_xmm(e, &in->op[0]) = r;
    return EMU_EX_NEXT;
}

// movmskps (aux 4) / movmskpd (aux 8) / pmovmskb (aux 1): sign bits into a GPR (zero-extended).
u32 op_movmsk(Emu* e, const EmuInsn* in) {
    const EmuXmm* s = emu_xmm(e, &in->op[1]);
    const u32 n = in->aux, lanes = 16 / n;
    u64 m = 0;
    for (u32 i = 0; i < lanes; ++i) m |= (u64)(s->b[i * n + n - 1] >> 7) << i;
    e->cpu.gpr[in->op[0].reg] = m;
    return EMU_EX_NEXT;
}

// maskmovdqu xmm1, xmm2: bytes of xmm1 whose mask byte in xmm2 has the top bit set go to [rdi] (ds, or a segment
// override). Only the span between the first and last selected byte is accessed.
u32 op_maskmovdqu(Emu* e, const EmuInsn* in) {
    const EmuXmm* v = emu_xmm(e, &in->op[0]);
    const EmuXmm* m = emu_xmm(e, &in->op[1]);
    u32 lo = 16, hi = 0;
    for (u32 i = 0; i < 16; ++i)
        if (m->b[i] & 0x80) {
            if (lo == 16) lo = i;
            hi = i + 1;
        }
    if (lo == 16) return EMU_EX_NEXT;
    u64 va = in->asize == 4 ? (u32)e->cpu.gpr[EMU_RDI] : e->cpu.gpr[EMU_RDI];
    if (in->seg == EMU_FS) va += e->cpu.fs_base;
    else if (in->seg == EMU_GS) va += e->cpu.gs_base;
    u8 buf[16];
    if (!emu_mem_read_rmw(&e->mem, va + lo, buf, hi - lo)) return emu_fault_mem(e);
    for (u32 i = lo; i < hi; ++i)
        if (m->b[i] & 0x80) buf[i - lo] = v->b[i];
    if (!emu_mem_write(&e->mem, va + lo, buf, hi - lo)) return emu_fault_mem(e);
    return EMU_EX_NEXT;
}

// movnti m32 / m64, r: a plain store.
u32 op_movnti(Emu* e, const EmuInsn* in) {
    u64 v;
    EMU_RD(&in->op[1], v);
    EMU_WR(&in->op[0], v);
    return EMU_EX_NEXT;
}

u32 op_ldmxcsr(Emu* e, const EmuInsn* in) {
    u64 v;
    EMU_RD(&in->op[0], v);
    if (v & ~(u64)EMU_MXCSR_WRITABLE) return emu_raise(e, EMU_EXC_GP);
    e->cpu.mxcsr = (u32)v;
    return EMU_EX_NEXT;
}

u32 op_stmxcsr(Emu* e, const EmuInsn* in) {
    EMU_WR(&in->op[0], e->cpu.mxcsr);
    return EMU_EX_NEXT;
}

// emms: #MF while an unmasked x87 exception is pending (it waits like other x87 instructions; measured on Zen 4),
// else TOP = 0 (the MMX transition) and every register tagged empty.
u32 op_emms(Emu* e, const EmuInsn*) {
    if (emu_x87_pending(&e->cpu))
        return emu_raise(e, EMU_EXC_MF, (e->cpu.fsw & ~e->cpu.fcw & 0x3F) | (e->cpu.fsw & 0x40));
    emu_mmx_enter(&e->cpu);
    e->cpu.ftw = 0;
    return EMU_EX_NEXT;
}

// ---- fxsave / fxrstor: 512-byte area, 16-byte aligned (SDM vol. 1 §10.5.1, table 10-2) ----

constexpr u32 FX_SIZE = 512, FX_USED = 416;    // bytes 416..511 are reserved / available to software: not written

// The operand's address; aux 1 = the 64-bit format (fxsave64 / fxrstor64, REX.W): FIP / FDP are 64-bit, else 32-bit
// offsets with the FCS / FDS selectors beside them.
u64 fx_ea(Emu* e, const EmuInsn* in) { return emu_ea(e, &in->op[0]); }

u32 op_fxsave(Emu* e, const EmuInsn* in) {
    const u64 va = fx_ea(e, in);
    if (va & 15) return emu_raise(e, EMU_EXC_GP);
    u8 a[FX_SIZE];
    if (!emu_mem_read_rmw(&e->mem, va, a, FX_SIZE)) return emu_fault_mem(e);     // whole area writable first
    const EmuCpu* c = &e->cpu;
    memset(a, 0, FX_USED);
    memcpy(a + 0, &c->fcw, 2);
    memcpy(a + 2, &c->fsw, 2);
    a[4] = c->ftw;
    // the x87 pointers as the vendor stores them (AMD: only while an x87 exception is pending)
    EmuX87Ptrs ptr;
    emu_x87_fx_ptrs(e, &ptr);
    memcpy(a + 6, &ptr.fop, 2);
    if (in->aux) {
        memcpy(a + 8, &ptr.fip, 8);
        memcpy(a + 16, &ptr.fdp, 8);
    } else {
        const u32 ip = (u32)ptr.fip, dp = (u32)ptr.fdp;
        memcpy(a + 8, &ip, 4);
        memcpy(a + 12, &ptr.fcs, 2);
        memcpy(a + 16, &dp, 4);
        memcpy(a + 20, &ptr.fds, 2);
    }
    const u32 mask = EMU_MXCSR_WRITABLE;
    memcpy(a + 24, &c->mxcsr, 4);
    memcpy(a + 28, &mask, 4);
    for (u32 i = 0; i < 8; ++i) memcpy(a + 32 + i * 16, c->st[i], 10);
    memcpy(a + 160, c->xmm, 256);
    if (!emu_mem_write(&e->mem, va, a, FX_USED)) return emu_fault_mem(e);
    return EMU_EX_NEXT;
}

u32 op_fxrstor(Emu* e, const EmuInsn* in) {
    const u64 va = fx_ea(e, in);
    if (va & 15) return emu_raise(e, EMU_EXC_GP);
    u8 a[FX_SIZE];
    if (!emu_mem_read(&e->mem, va, a, FX_SIZE)) return emu_fault_mem(e);
    u32 mxcsr;
    memcpy(&mxcsr, a + 24, 4);
    if (mxcsr & ~EMU_MXCSR_WRITABLE) return emu_raise(e, EMU_EXC_GP);
    EmuCpu* c = &e->cpu;
    memcpy(&c->fcw, a + 0, 2);
    memcpy(&c->fsw, a + 2, 2);
    c->ftw = a[4];
    memcpy(&c->fop, a + 6, 2);
    c->fop &= 0x7FF;
    emu_x87_sync_es(c);                         // ES / B follow the flags and masks (measured)
    if (in->aux) {
        memcpy(&c->fip, a + 8, 8);
        memcpy(&c->fdp, a + 16, 8);
        c->fcs = c->fds = 0;                    // the 64-bit format has no selectors: they read 0 afterwards
    } else {
        u32 ip, dp;
        memcpy(&ip, a + 8, 4);
        memcpy(&c->fcs, a + 12, 2);
        memcpy(&dp, a + 16, 4);
        memcpy(&c->fds, a + 20, 2);
        c->fip = ip;
        c->fdp = dp;
    }
    c->mxcsr = mxcsr;
    for (u32 i = 0; i < 8; ++i) {
        memset(c->st[i], 0, 16);
        memcpy(c->st[i], a + 32 + i * 16, 10);
    }
    memcpy(c->xmm, a + 160, 256);
    return EMU_EX_NEXT;
}

const EmuOpRow s_sse_mov_rows[] = {
    { ZYDIS_MNEMONIC_MOVAPS, op_mov128, 0 },
    { ZYDIS_MNEMONIC_MOVAPD, op_mov128, 0 },
    { ZYDIS_MNEMONIC_MOVDQA, op_mov128, 0 },
    { ZYDIS_MNEMONIC_MOVNTPS, op_mov128, 0 },
    { ZYDIS_MNEMONIC_MOVNTPD, op_mov128, 0 },
    { ZYDIS_MNEMONIC_MOVNTDQ, op_mov128, 0 },
    { ZYDIS_MNEMONIC_MOVNTDQA, op_mov128, 0 },
    { ZYDIS_MNEMONIC_MOVUPS, op_mov128, MV_UNALIGNED },
    { ZYDIS_MNEMONIC_MOVUPD, op_mov128, MV_UNALIGNED },
    { ZYDIS_MNEMONIC_MOVDQU, op_mov128, MV_UNALIGNED },
    { ZYDIS_MNEMONIC_LDDQU, op_mov128, MV_UNALIGNED },
    { ZYDIS_MNEMONIC_MOVSS, op_movscalar, 4 },
    { ZYDIS_MNEMONIC_MOVSD, op_movscalar, 8, emu_sse_has_xmm },      // the string movsd has no xmm operand
    { ZYDIS_MNEMONIC_MOVD, op_movdq, 4 },
    { ZYDIS_MNEMONIC_MOVQ, op_movdq, 8 },
    { ZYDIS_MNEMONIC_MOVHPS, op_movhalf, 1 },
    { ZYDIS_MNEMONIC_MOVHPD, op_movhalf, 1 },
    { ZYDIS_MNEMONIC_MOVLPS, op_movhalf, 0 },
    { ZYDIS_MNEMONIC_MOVLPD, op_movhalf, 0 },
    { ZYDIS_MNEMONIC_MOVHLPS, op_movhlps },
    { ZYDIS_MNEMONIC_MOVLHPS, op_movlhps },
    { ZYDIS_MNEMONIC_MOVDDUP, op_movdup, 0 },
    { ZYDIS_MNEMONIC_MOVSLDUP, op_movdup, 1 },
    { ZYDIS_MNEMONIC_MOVSHDUP, op_movdup, 2 },
    { ZYDIS_MNEMONIC_MOVMSKPS, op_movmsk, 4 },
    { ZYDIS_MNEMONIC_MOVMSKPD, op_movmsk, 8 },
    { ZYDIS_MNEMONIC_PMOVMSKB, op_movmsk, 1 },
    { ZYDIS_MNEMONIC_MASKMOVDQU, op_maskmovdqu },
    { ZYDIS_MNEMONIC_VMASKMOVDQU, op_maskmovdqu },      // VEX.128: the same (no register written)
    { ZYDIS_MNEMONIC_LDMXCSR, op_ldmxcsr },
    { ZYDIS_MNEMONIC_STMXCSR, op_stmxcsr },
    { ZYDIS_MNEMONIC_VLDMXCSR, op_ldmxcsr },
    { ZYDIS_MNEMONIC_VSTMXCSR, op_stmxcsr },
    { ZYDIS_MNEMONIC_EMMS, op_emms },
    { ZYDIS_MNEMONIC_FXSAVE, op_fxsave, 0 },
    { ZYDIS_MNEMONIC_FXSAVE64, op_fxsave, 1 },
    { ZYDIS_MNEMONIC_FXRSTOR, op_fxrstor, 0 },
    { ZYDIS_MNEMONIC_FXRSTOR64, op_fxrstor, 1 },
};

// movnti is a GPR store (SSE2): a predicate row, so a catch-all row from the ALU group cannot conflict with it.
bool any_form(const ZydisDecodedInstruction*, const ZydisDecodedOperand*) { return true; }
const EmuOpRow s_sse_movnti_rows[] = {
    { ZYDIS_MNEMONIC_MOVNTI, op_movnti, 0, any_form },
};

}  // namespace

EMU_OPS_REGISTER(s_sse_mov_rows);
EMU_OPS_REGISTER(s_sse_movnti_rows);
