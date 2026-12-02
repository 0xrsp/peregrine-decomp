// Element-masked moves: vmaskmovps / vmaskmovpd / vpmaskmovd / vpmaskmovq (VEX, vector sign-bit mask) and the AVX-512
// compress / expand family (vcompressps ... vpexpandw) (DESIGN.md §6.18).
#include "emu/ops_vec.h"

namespace {

// Sign bits of the n elements (es bytes) of v.
u64 sign_mask(const EmuZmm* v, u32 n, u32 es) {
    u64 m = 0;
    for (u32 i = 0; i < n; ++i) m |= (u64)(v->b[i * es + es - 1] >> 7) << i;
    return m;
}

// vmaskmovps / pd, vpmaskmovd / q (aux = element bytes). Load xmm1, xmm2, m: enabled elements (sign of xmm2's element)
// read, the others zero and never accessed; store m, xmm1, xmm2: only the enabled elements of xmm2 written.
u32 op_vmaskmov(Emu* e, const EmuInsn* in) {
    const u32 es = in->aux, bytes = emu_vlen(in), n = bytes / es;
    EmuZmm mk, v;
    if (in->op[0].kind == EMU_OPK_MEM) {
        emu_vreg_get(&e->cpu, in->op[1].reg, &mk);
        emu_vreg_get(&e->cpu, in->op[2].reg, &v);
        return emu_vwr(e, in, &in->op[0], &v, bytes, es, sign_mask(&mk, n, es));
    }
    emu_vreg_get(&e->cpu, in->op[1].reg, &mk);
    const u64 m = sign_mask(&mk, n, es);
    memset(&v, 0, sizeof(v));
    const u64 ea = emu_ea(e, &in->op[2]);
    for (u32 i = 0; i < n; ++i)
        if ((m >> i) & 1)
            if (!emu_mem_read(&e->mem, ea + (u64)i * es, v.b + i * es, es)) return emu_fault_mem(e);
    emu_vreg_put(&e->cpu, in->op[0].reg, &v, bytes);
    return EMU_EX_NEXT;
}

// vcompressps / pd, vpcompressb / w / d / q (aux = element bytes): the enabled elements packed to the low end. Register
// destination: the rest merged ({z}: zeroed); memory: only the packed elements written.
u32 op_vcompress(Emu* e, const EmuInsn* in) {
    const u32 es = in->aux, bytes = emu_vlen(in), n = bytes / es;
    const u64 m = emu_kmask(e, in, n);
    EmuZmm s, r = {};
    emu_vreg_get(&e->cpu, in->op[1].reg, &s);
    u32 k = 0;
    for (u32 i = 0; i < n; ++i)
        if ((m >> i) & 1) memcpy(r.b + es * k++, s.b + i * es, es);
    const u64 packed = k >= 64 ? ~0ull : (1ull << k) - 1;
    return emu_vwr(e, in, &in->op[0], &r, bytes, es, packed);
}

// vexpandps / pd, vpexpandb / w / d / q (aux = element bytes): consecutive source elements into the enabled destination
// elements (the rest merged / zeroed). A memory source is read only for as many elements as are enabled.
u32 op_vexpand(Emu* e, const EmuInsn* in) {
    const u32 es = in->aux, bytes = emu_vlen(in), n = bytes / es;
    const u64 m = emu_kmask(e, in, n);
    const u32 cnt = (u32)__builtin_popcountll(m);
    const EmuOp* s = &in->op[1];
    EmuZmm v, r = {};
    if (s->kind == EMU_OPK_MEM) {
        memset(&v, 0, sizeof(v));
        if (cnt && !emu_mem_read(&e->mem, emu_ea(e, s), v.b, cnt * es)) return emu_fault_mem(e);
    } else {
        emu_vreg_get(&e->cpu, s->reg, &v);
    }
    u32 k = 0;
    for (u32 i = 0; i < n; ++i)
        if ((m >> i) & 1) memcpy(r.b + i * es, v.b + es * k++, es);
    return emu_vwr(e, in, &in->op[0], &r, bytes, es, m);
}

const EmuOpRow s_avx_mask_rows[] = {
    { ZYDIS_MNEMONIC_VMASKMOVPS, op_vmaskmov, 4 }, { ZYDIS_MNEMONIC_VMASKMOVPD, op_vmaskmov, 8 },
    { ZYDIS_MNEMONIC_VPMASKMOVD, op_vmaskmov, 4 }, { ZYDIS_MNEMONIC_VPMASKMOVQ, op_vmaskmov, 8 },
    { ZYDIS_MNEMONIC_VCOMPRESSPS, op_vcompress, 4 }, { ZYDIS_MNEMONIC_VCOMPRESSPD, op_vcompress, 8 },
    { ZYDIS_MNEMONIC_VPCOMPRESSB, op_vcompress, 1 }, { ZYDIS_MNEMONIC_VPCOMPRESSW, op_vcompress, 2 },
    { ZYDIS_MNEMONIC_VPCOMPRESSD, op_vcompress, 4 }, { ZYDIS_MNEMONIC_VPCOMPRESSQ, op_vcompress, 8 },
    { ZYDIS_MNEMONIC_VEXPANDPS, op_vexpand, 4 }, { ZYDIS_MNEMONIC_VEXPANDPD, op_vexpand, 8 },
    { ZYDIS_MNEMONIC_VPEXPANDB, op_vexpand, 1 }, { ZYDIS_MNEMONIC_VPEXPANDW, op_vexpand, 2 },
    { ZYDIS_MNEMONIC_VPEXPANDD, op_vexpand, 4 }, { ZYDIS_MNEMONIC_VPEXPANDQ, op_vexpand, 8 },
};

}  // namespace

EMU_OPS_REGISTER(s_avx_mask_rows);
