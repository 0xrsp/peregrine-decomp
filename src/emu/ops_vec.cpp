// Vector operand access for VEX / EVEX handlers (ops_vec.h).
#include "emu/ops_vec.h"

u32 emu_vrd(Emu* e, const EmuInsn* in, const EmuOp* o, EmuZmm* v) {
    switch (o->kind) {
        case EMU_OPK_XMM:
            emu_vreg_get(&e->cpu, o->reg, v);
            return EMU_EX_NEXT;
        case EMU_OPK_MEM: {
            memset(v, 0, sizeof(*v));
            const u64 ea = emu_ea(e, o);
            if (o->flags & EMU_OPF_BCST) {
                const u32 es = o->size ? o->size : 4;
                if (!emu_mem_read(&e->mem, ea, v->b, es)) return emu_fault_mem(e);
                const u32 total = emu_vlen(in);
                for (u32 off = es; off + es <= total; off += es) memcpy(v->b + off, v->b, es);
                return EMU_EX_NEXT;
            }
            const u32 size = o->size <= 64 ? o->size : 64;
            if (size && !emu_mem_read(&e->mem, ea, v->b, size)) return emu_fault_mem(e);
            return EMU_EX_NEXT;
        }
        default: {
            memset(v, 0, sizeof(*v));
            u64 x;
            if (!emu_rd(e, o, &x)) return emu_fault_mem(e);
            v->q[0] = x;
            return EMU_EX_NEXT;
        }
    }
}

u32 emu_vrd_masked(Emu* e, const EmuInsn* in, const EmuOp* o, EmuZmm* v, u32 esize, u64 mask) {
    if (o->kind != EMU_OPK_MEM || !esize) return emu_vrd(e, in, o, v);
    if (o->flags & EMU_OPF_BCST) {          // the one element is read only when some element is enabled
        const u32 n = emu_vlen(in) / esize;
        if (mask & (n >= 64 ? ~0ull : (1ull << n) - 1)) return emu_vrd(e, in, o, v);
        memset(v, 0, sizeof(*v));
        return EMU_EX_NEXT;
    }
    const u32 size = o->size <= 64 ? o->size : 64;
    const u32 n = size / esize;
    const u64 all = n >= 64 ? ~0ull : (1ull << n) - 1;
    if ((mask & all) == all) return emu_vrd(e, in, o, v);
    memset(v, 0, sizeof(*v));
    const u64 ea = emu_ea(e, o);
    for (u32 i = 0; i < n; ++i)
        if ((mask >> i) & 1)
            if (!emu_mem_read(&e->mem, ea + (u64)i * esize, v->b + i * esize, esize)) return emu_fault_mem(e);
    return EMU_EX_NEXT;
}

u32 emu_vwr(Emu* e, const EmuInsn* in, const EmuOp* o, const EmuZmm* r, u32 bytes, u32 esize, u64 mask) {
    if (bytes > 64) bytes = 64;
    if (!esize) esize = 8;
    const u32 n = bytes / esize;
    const u64 all = n >= 64 ? ~0ull : (1ull << n) - 1;
    mask &= all;
    switch (o->kind) {
        case EMU_OPK_XMM: {
            if (mask == all) {
                emu_vreg_put(&e->cpu, o->reg, r, bytes);
                return EMU_EX_NEXT;
            }
            EmuZmm d;
            emu_vreg_get(&e->cpu, o->reg, &d);
            const bool zero = (in->evex & EMU_EVEX_ZERO) != 0;
            for (u32 i = 0; i < n; ++i) {
                u8* dst = d.b + i * esize;
                if ((mask >> i) & 1) memcpy(dst, r->b + i * esize, esize);
                else if (zero) memset(dst, 0, esize);
            }
            emu_vreg_put(&e->cpu, o->reg, &d, bytes);
            return EMU_EX_NEXT;
        }
        case EMU_OPK_MEM: {
            const u64 ea = emu_ea(e, o);
            if (mask == all) {
                if (!emu_mem_write(&e->mem, ea, r->b, bytes)) return emu_fault_mem(e);
                return EMU_EX_NEXT;
            }
            u8 probe[64];
            for (u32 i = 0; i < n; ++i)         // every enabled element writable before any byte moves
                if ((mask >> i) & 1)
                    if (!emu_mem_read_rmw(&e->mem, ea + (u64)i * esize, probe, esize)) return emu_fault_mem(e);
            for (u32 i = 0; i < n; ++i)
                if ((mask >> i) & 1)
                    if (!emu_mem_write(&e->mem, ea + (u64)i * esize, r->b + i * esize, esize)) return emu_fault_mem(e);
            return EMU_EX_NEXT;
        }
        default:
            if (!emu_wr(e, o, r->q[0])) return emu_fault_mem(e);
            return EMU_EX_NEXT;
    }
}
