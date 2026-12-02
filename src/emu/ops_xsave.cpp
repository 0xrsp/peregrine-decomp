// The XSAVE family (DESIGN.md §6.18): xsave / xsaveopt / xsavec / xrstor (+ the 64-bit forms), xsaves / xrstors (#GP
// at CPL 3) and the state helpers of ops_xsave.h. Area offsets and sizes come from the CPUID model's leaf 0xD, so the
// emulator follows the guest's layout (Intel models: AVX 576, opmask 1088, ZMM_Hi256 1152, Hi16_ZMM 1664; the AMD Zen 4
// host: 576, 832, 896, 1408).
//
// Measured on the host (Zen 4) and followed here:
// - The requested-feature bitmap is EDX:EAX & XCR0. The area must be 64-byte aligned (#GP).
// - Before writing anything, saves check the last byte of the area (standard format: the end of the last requested
//   component; compacted: the compacted size) and report a fault there; nothing is written on a fault.
// - xsave writes every requested component (init values for those not in use), MXCSR / MXCSR_MASK when SSE or AVX is
//   requested, and XSTATE_BV = (old & ~RFBM) | (XINUSE & RFBM); bytes 416..511 of the legacy region and the rest of
//   the header stay untouched. xsaveopt skips components not in use (the init optimization); the modified
//   optimization (skip what is unchanged since an xrstor from the same address) is not modelled: it only shows when
//   the area was changed behind the CPU's back and is not deterministic on hardware (interrupts reset its tracking).
// - xsavec writes XSTATE_BV and XCOMP_BV = bit 63 | RFBM (bytes 528..575 untouched) and only components in use, at
//   compacted offsets; SSE counts as in use when MXCSR != 0x1F80 and MXCSR is written only with it.
// - xrstor reads the header first, then checks: XSTATE_BV within XCR0; standard format: header bytes 8..23 zero;
//   compacted: XSAVEC or XSAVES supported, XCOMP_BV within XCR0, XSTATE_BV within XCOMP_BV, bytes 16..63 zero (all
//   #GP). It checks the area's last byte next (#PF there: standard up to RFBM, compacted up to RFBM & XSTATE_BV).
//   Requested components with XSTATE_BV set load, the others go to their initial configuration. MXCSR: standard format loads it whenever SSE or AVX is requested (XSTATE_BV[1]
//   ignored); compacted only with SSE requested: from memory with XSTATE_BV[1], else 0x1F80. Reserved MXCSR bits #GP.
#include "emu/ops_xsave.h"
#include "emu/cpuid.h"
#include "emu/emu_ops.h"

void emu_xsave_layout(const EmuCpuidModel* m, EmuXsaveLayout* l) {
    memset(l, 0, sizeof(*l));
    l->xcr0 = emu_xcr0_of(m);
    if (!l->xcr0) return;
    u32 r[4];
    emu_cpuid_query(m, 0xD, 0, r);
    l->std_size = r[1];
    emu_cpuid_query(m, 0xD, 1, r);
    l->xsaveopt = r[0] & 1;
    l->xsavec = (r[0] >> 1) & 1;
    l->xgetbv1 = (r[0] >> 2) & 1;
    l->xsaves = (r[0] >> 3) & 1;
    l->offset[0] = 0;
    l->size[0] = 160;
    l->offset[1] = 160;
    l->size[1] = 256;
    for (u32 i = 2; i < 63; ++i) {
        if (!((l->xcr0 >> i) & 1)) continue;
        emu_cpuid_query(m, 0xD, i, r);
        l->size[i] = r[0];
        l->offset[i] = r[1];
        if ((r[2] >> 1) & 1) l->align64 |= 1ull << i;
    }
    if (l->std_size < EMU_XS_EXT) l->std_size = emu_xsave_std_size(l, l->xcr0);
}

u32 emu_xsave_std_size(const EmuXsaveLayout* l, u64 rfbm) {
    u32 end = EMU_XS_EXT;
    for (u32 i = 2; i < 63; ++i)
        if (((rfbm & l->xcr0) >> i) & 1 && l->offset[i] + l->size[i] > end) end = l->offset[i] + l->size[i];
    return end;
}

u32 emu_xsave_compact(const EmuXsaveLayout* l, u64 xcomp_bv, u32 off[64]) {
    u32 at = EMU_XS_EXT;
    for (u32 i = 2; i < 63; ++i) {
        if (!((xcomp_bv >> i) & 1)) continue;
        if ((l->align64 >> i) & 1) at = (at + 63) & ~63u;
        off[i] = at;
        at += l->size[i];
    }
    return at;
}

namespace {

bool any(const void* p, u32 n) {
    const u8* b = (const u8*)p;
    for (u32 i = 0; i < n; ++i)
        if (b[i]) return true;
    return false;
}

}  // namespace

u64 emu_xinuse(const EmuCpu* c, u64 xcr0, bool sse_mxcsr) {
    u64 r = 0;
    bool st = false;
    for (u32 i = 0; i < 8 && !st; ++i) st = any(c->st[i], 10);
    if (c->fcw != EMU_XS_X87_INIT_FCW || c->fsw || c->ftw || st) r |= 1;
    if (any(c->xmm, sizeof(c->xmm)) || (sse_mxcsr && c->mxcsr != EMU_XS_MXCSR_INIT)) r |= 2;
    if (any(c->ymmh, sizeof(c->ymmh))) r |= 4;
    if (any(c->k, sizeof(c->k))) r |= 0x20;
    if (any(c->zmmh, sizeof(c->zmmh))) r |= 0x40;
    if (any(c->hi16, sizeof(c->hi16))) r |= 0x80;
    return r & xcr0;
}

namespace {

// The emulated part of component i: its bytes in EmuCpu (null: no emulated state).
u8* comp_state(EmuCpu* c, u32 i, u32* n) {
    switch (i) {
        case 2: *n = sizeof(c->ymmh); return (u8*)c->ymmh;
        case 5: *n = sizeof(c->k); return (u8*)c->k;
        case 6: *n = sizeof(c->zmmh); return (u8*)c->zmmh;
        case 7: *n = sizeof(c->hi16); return (u8*)c->hi16;
        default: *n = 0; return nullptr;
    }
}

}  // namespace

void emu_xsave_get(const EmuCpu* c, u32 i, u8* out, u32 size) {
    u32 n;
    const u8* s = comp_state((EmuCpu*)c, i, &n);
    memset(out, 0, size);
    if (s) memcpy(out, s, n < size ? n : size);
}

void emu_xsave_put(EmuCpu* c, u32 i, const u8* in, u32 size) {
    u32 n;
    u8* d = comp_state(c, i, &n);
    if (!d) return;
    memset(d, 0, n);
    if (in) memcpy(d, in, n < size ? n : size);
}

namespace {

constexpr u32 MXCSR_MASK = 0xFFFF;      // MXCSR_MASK as fxsave stores it (ops_sse.h EMU_MXCSR_WRITABLE; AMD: 0x2FFFF)

enum : u32 { XS_SAVE = 0, XS_OPT = 1, XS_C = 2, XS_KIND = 3, XS_64 = 4 };

u64 rfbm_of(const Emu* e, u64 xcr0) {
    return ((u64)(u32)e->cpu.gpr[EMU_RDX] << 32 | (u32)e->cpu.gpr[EMU_RAX]) & xcr0;
}

u32 too_large(Emu* e, u32 size) {
    emu_stop_set(e, EMU_STOP_UNIMPLEMENTED, "XSAVE area of %u bytes (model leaf 0xD) is larger than handled", size);
    return EMU_EX_STOP_HERE;
}

// x87 part of the legacy region ([0, 24) and [32, 160)) as fxsave writes it; `fmt64`: 64-bit FIP / FDP, else 32-bit
// offsets with FCS / FDS selectors (matching ops_sse_mov.cpp's fxsave and vendor pointer policy). Not in use: init.
void put_x87(u8* a, const Emu* e, bool in_use, bool fmt64) {
    const EmuCpu* c = &e->cpu;
    memset(a, 0, 24);
    memset(a + 32, 0, 128);
    if (!in_use) {
        const u16 fcw = EMU_XS_X87_INIT_FCW;
        memcpy(a, &fcw, 2);
        return;
    }
    memcpy(a + 0, &c->fcw, 2);
    memcpy(a + 2, &c->fsw, 2);
    a[4] = c->ftw;
    EmuX87Ptrs ptr;
    emu_x87_fx_ptrs(e, &ptr);
    memcpy(a + 6, &ptr.fop, 2);
    if (fmt64) {
        memcpy(a + 8, &ptr.fip, 8);
        memcpy(a + 16, &ptr.fdp, 8);
    } else {
        const u32 ip = (u32)ptr.fip, dp = (u32)ptr.fdp;
        memcpy(a + 8, &ip, 4);
        memcpy(a + 12, &ptr.fcs, 2);
        memcpy(a + 16, &dp, 4);
        memcpy(a + 20, &ptr.fds, 2);
    }
    for (u32 i = 0; i < 8; ++i) memcpy(a + 32 + i * 16, c->st[i], 10);
}

void get_x87(EmuCpu* c, const u8* a, bool fmt64) {
    memcpy(&c->fcw, a + 0, 2);
    memcpy(&c->fsw, a + 2, 2);
    c->ftw = a[4];
    memcpy(&c->fop, a + 6, 2);
    c->fop &= 0x7FF;
    emu_x87_sync_es(c);
    if (fmt64) {
        memcpy(&c->fip, a + 8, 8);
        memcpy(&c->fdp, a + 16, 8);
        c->fcs = c->fds = 0;
    } else {
        u32 ip, dp;
        memcpy(&ip, a + 8, 4);
        memcpy(&c->fcs, a + 12, 2);
        memcpy(&dp, a + 16, 4);
        memcpy(&c->fds, a + 20, 2);
        c->fip = ip;
        c->fdp = dp;
    }
    for (u32 i = 0; i < 8; ++i) {
        memset(c->st[i], 0, 16);
        memcpy(c->st[i], a + 32 + i * 16, 10);
    }
}

void init_x87(EmuCpu* c) {
    c->fcw = EMU_XS_X87_INIT_FCW;
    c->fsw = 0;
    c->ftw = 0;
    c->fop = 0;
    c->fcs = c->fds = 0;
    c->fip = c->fdp = 0;
    memset(c->st, 0, sizeof(c->st));
}

void put_mxcsr(u8* a, const EmuCpu* c) {
    const u32 mask = MXCSR_MASK;
    memcpy(a + 24, &c->mxcsr, 4);
    memcpy(a + 28, &mask, 4);
}

// xsave / xsave64 / xsaveopt(64) / xsavec(64): aux = XS_* kind | XS_64.
u32 op_xsave(Emu* e, const EmuInsn* in) {
    EmuXsaveLayout l;
    emu_xsave_layout(emu_cpuid_model(e), &l);
    const u64 va = emu_ea(e, &in->op[0]);
    if (va & 63) return emu_raise(e, EMU_EXC_GP);
    const u32 kind = in->aux & XS_KIND;
    const bool fmt64 = (in->aux & XS_64) != 0;
    const EmuCpu* c = &e->cpu;
    const u64 rfbm = rfbm_of(e, l.xcr0);
    const u64 bv = emu_xinuse(c, l.xcr0, kind == XS_C) & rfbm;
    u32 off[64] = {};
    const u32 size = kind == XS_C ? emu_xsave_compact(&l, rfbm, off) : emu_xsave_std_size(&l, rfbm);
    if (size > EMU_XS_MAX) return too_large(e, size);
    u8 a[EMU_XS_MAX];
    if (!emu_mem_read_rmw(&e->mem, va, a, 1)) return emu_fault_mem(e);
    if (!emu_mem_read_rmw(&e->mem, va + size - 1, a, 1)) return emu_fault_mem(e);    // end-of-area probe before writing
    if (!emu_mem_read_rmw(&e->mem, va, a, size)) return emu_fault_mem(e);
    const bool full = kind == XS_SAVE;
    if ((rfbm & 1) && (full || (bv & 1))) put_x87(a, e, bv & 1, fmt64);
    if (kind == XS_C) {
        if (bv & 2) {
            put_mxcsr(a, c);
            memcpy(a + 160, c->xmm, 256);
        }
        const u64 xcomp = EMU_XCOMP_COMPACTED | rfbm;
        memcpy(a + 512, &bv, 8);
        memcpy(a + 520, &xcomp, 8);
    } else {
        if (rfbm & 6) put_mxcsr(a, c);
        if ((rfbm & 2) && (full || (bv & 2))) memcpy(a + 160, c->xmm, 256);
        u64 old;
        memcpy(&old, a + 512, 8);
        old = (old & ~rfbm) | bv;
        memcpy(a + 512, &old, 8);
    }
    for (u32 i = 2; i < 63; ++i) {
        if (!((rfbm >> i) & 1) || (!full && !((bv >> i) & 1))) continue;
        const u32 at = kind == XS_C ? off[i] : l.offset[i];
        if (at + l.size[i] <= size) emu_xsave_get(c, i, a + at, l.size[i]);
    }
    if (!emu_mem_write(&e->mem, va, a, size)) return emu_fault_mem(e);
    return EMU_EX_NEXT;
}

// xrstor / xrstor64: aux XS_64 = 64-bit FIP / FDP.
u32 op_xrstor(Emu* e, const EmuInsn* in) {
    EmuXsaveLayout l;
    emu_xsave_layout(emu_cpuid_model(e), &l);
    const u64 va = emu_ea(e, &in->op[0]);
    if (va & 63) return emu_raise(e, EMU_EXC_GP);
    u8 h[EMU_XS_HEADER];
    if (!emu_mem_read(&e->mem, va + 512, h, sizeof(h))) return emu_fault_mem(e);
    u64 bv, xcomp;
    memcpy(&bv, h, 8);
    memcpy(&xcomp, h + 8, 8);
    if (bv & ~l.xcr0) return emu_raise(e, EMU_EXC_GP);
    const bool compacted = (xcomp & EMU_XCOMP_COMPACTED) != 0;
    if (!compacted) {
        if (xcomp || any(h + 16, 8)) return emu_raise(e, EMU_EXC_GP);
    } else {
        const u64 comp = xcomp & ~EMU_XCOMP_COMPACTED;
        if ((!l.xsavec && !l.xsaves) || (comp & ~l.xcr0) || (bv & ~comp) || any(h + 16, 48))
            return emu_raise(e, EMU_EXC_GP);
    }
    const u64 rfbm = rfbm_of(e, l.xcr0);
    u32 off[64] = {};
    u32 size = EMU_XS_EXT;
    if (compacted) {
        emu_xsave_compact(&l, xcomp, off);
        for (u32 i = 2; i < 63; ++i)
            if ((((rfbm & bv) >> i) & 1) && off[i] + l.size[i] > size) size = off[i] + l.size[i];
    } else {
        size = emu_xsave_std_size(&l, rfbm);
    }
    if (size > EMU_XS_MAX) return too_large(e, size);
    u8 a[EMU_XS_MAX];
    if (!emu_mem_read(&e->mem, va + size - 1, a, 1)) return emu_fault_mem(e);
    if (!emu_mem_read(&e->mem, va, a, size)) return emu_fault_mem(e);
    u32 mx;
    memcpy(&mx, a + 24, 4);
    const bool load_mx = compacted ? (rfbm & bv & 2) != 0 : (rfbm & 6) != 0;
    if (load_mx && (mx & ~MXCSR_MASK)) return emu_raise(e, EMU_EXC_GP);
    EmuCpu* c = &e->cpu;
    const bool fmt64 = (in->aux & XS_64) != 0;
    if (rfbm & 1) {
        if (bv & 1) get_x87(c, a, fmt64);
        else init_x87(c);
    }
    if (rfbm & 2) {
        if (bv & 2) memcpy(c->xmm, a + 160, 256);
        else memset(c->xmm, 0, sizeof(c->xmm));
    }
    if (load_mx) c->mxcsr = mx;
    else if (compacted && (rfbm & 2)) c->mxcsr = EMU_XS_MXCSR_INIT;
    for (u32 i = 2; i < 63; ++i) {
        if (!((rfbm >> i) & 1)) continue;
        const u32 at = compacted ? off[i] : l.offset[i];
        const bool load = ((bv >> i) & 1) && at + l.size[i] <= size;
        emu_xsave_put(c, i, load ? a + at : nullptr, l.size[i]);
    }
    return EMU_EX_NEXT;
}

// xsaves / xrstors: supervisor state, CPL 0 only (the decode gate already made them #UD without XSAVES).
u32 op_gp(Emu* e, const EmuInsn*) { return emu_raise(e, EMU_EXC_GP); }

const EmuOpRow s_xsave_rows[] = {
    { ZYDIS_MNEMONIC_XSAVE, op_xsave, XS_SAVE },
    { ZYDIS_MNEMONIC_XSAVE64, op_xsave, XS_SAVE | XS_64 },
    { ZYDIS_MNEMONIC_XSAVEOPT, op_xsave, XS_OPT },
    { ZYDIS_MNEMONIC_XSAVEOPT64, op_xsave, XS_OPT | XS_64 },
    { ZYDIS_MNEMONIC_XSAVEC, op_xsave, XS_C },
    { ZYDIS_MNEMONIC_XSAVEC64, op_xsave, XS_C | XS_64 },
    { ZYDIS_MNEMONIC_XRSTOR, op_xrstor, 0 },
    { ZYDIS_MNEMONIC_XRSTOR64, op_xrstor, XS_64 },
    { ZYDIS_MNEMONIC_XSAVES, op_gp }, { ZYDIS_MNEMONIC_XSAVES64, op_gp },
    { ZYDIS_MNEMONIC_XRSTORS, op_gp }, { ZYDIS_MNEMONIC_XRSTORS64, op_gp },
    { ZYDIS_MNEMONIC_XSETBV, op_gp },
};

}  // namespace

EMU_OPS_REGISTER(s_xsave_rows);
