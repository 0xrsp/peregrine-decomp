// AVX-512 opmask instructions (k0-7: kand / kor / kmov / kshift / kortest ...) and the conversions between opmasks and
// vector registers (vpmovm2b / vpmovb2m / vpbroadcastmb2q ...) (DESIGN.md §6.18). Every result is zero-extended
// to 64 bits above the instruction's width (b / w / d / q).
#include "emu/ops_vec.h"

namespace {

// aux: width in bytes (1 / 2 / 4 / 8) | operation << 8.
enum : u32 { KL_AND, KL_ANDN, KL_OR, KL_XOR, KL_XNOR, KL_ADD, KL_SHL, KL_SHR, KL_UNPCK };

inline u32 kwidth(const EmuInsn* in) { return in->aux & 0xFF; }
inline u64 kreg(const Emu* e, const EmuOp* o) { return e->cpu.k[o->reg]; }

// k1 = k2 op k3 (kunpck: k1 = k2[half] : k3[half]); kshiftl / kshiftr k1, k2, imm8.
u32 op_klogic(Emu* e, const EmuInsn* in) {
    const u32 w = kwidth(in);
    const u64 a = kreg(e, &in->op[1]) & emu_mask(w);
    u64 r;
    switch (in->aux >> 8) {
        case KL_AND: r = a & kreg(e, &in->op[2]); break;
        case KL_ANDN: r = ~a & kreg(e, &in->op[2]); break;
        case KL_OR: r = a | kreg(e, &in->op[2]); break;
        case KL_XOR: r = a ^ kreg(e, &in->op[2]); break;
        case KL_XNOR: r = ~(a ^ kreg(e, &in->op[2])); break;
        case KL_ADD: r = a + kreg(e, &in->op[2]); break;
        case KL_SHL: case KL_SHR: {
            const u32 n = (u32)(u8)in->op[2].val;     // the whole imm8: counts >= the width give 0
            r = n >= w * 8 ? 0 : (in->aux >> 8) == KL_SHL ? a << n : a >> n;
            break;
        }
        default: {                                  // kunpckbw / wd / dq: w = the destination width
            const u32 h = w / 2;
            r = (kreg(e, &in->op[2]) & emu_mask(h)) | ((a & emu_mask(h)) << (h * 8));
            break;
        }
    }
    e->cpu.k[in->op[0].reg] = r & emu_mask(w);
    return EMU_EX_NEXT;
}

u32 op_knot(Emu* e, const EmuInsn* in) {
    const u32 w = kwidth(in);
    e->cpu.k[in->op[0].reg] = ~kreg(e, &in->op[1]) & emu_mask(w);
    return EMU_EX_NEXT;
}

// kmov k <- k / m / r32 / r64, m / r32 / r64 <- k: the low `w` bytes, zero-extended.
u32 op_kmov(Emu* e, const EmuInsn* in) {
    const u32 w = kwidth(in);
    const EmuOp* d = &in->op[0];
    const EmuOp* s = &in->op[1];
    u64 v;
    if (s->kind == EMU_OPK_MEM) {
        if (!emu_load(e, emu_ea(e, s), w, &v)) return emu_fault_mem(e);
    } else {
        EMU_RD(s, v);
    }
    v &= emu_mask(w);
    switch (d->kind) {
        case EMU_OPK_KMASK: e->cpu.k[d->reg] = v; return EMU_EX_NEXT;
        case EMU_OPK_MEM:
            if (!emu_store(e, emu_ea(e, d), w, v)) return emu_fault_mem(e);
            return EMU_EX_NEXT;
        default: EMU_WR(d, v); return EMU_EX_NEXT;        // r32 / r64: zero-extended
    }
}

// kortest: ZF = (k1 | k2) == 0, CF = all ones. ktest: ZF = (k1 & k2) == 0, CF = (~k1 & k2) == 0. Others cleared.
u32 op_kortest(Emu* e, const EmuInsn* in) {
    const u64 m = emu_mask(kwidth(in));
    const u64 t = (kreg(e, &in->op[0]) | kreg(e, &in->op[1])) & m;
    emu_flags_put(&e->cpu, EMU_STATUS_FLAGS, (t ? 0 : EMU_ZF) | (t == m ? EMU_CF : 0));
    return EMU_EX_NEXT;
}
u32 op_ktest(Emu* e, const EmuInsn* in) {
    const u64 m = emu_mask(kwidth(in));
    const u64 a = kreg(e, &in->op[0]), b = kreg(e, &in->op[1]);
    emu_flags_put(&e->cpu, EMU_STATUS_FLAGS, ((a & b & m) ? 0 : EMU_ZF) | ((~a & b & m) ? 0 : EMU_CF));
    return EMU_EX_NEXT;
}

// vpmovm2b / w / d / q (aux = element bytes): element i = all ones when k bit i is set.
u32 op_vpmovm2(Emu* e, const EmuInsn* in) {
    const u32 es = in->aux, n = emu_vlen(in) / es;
    const u64 k = kreg(e, &in->op[1]);
    EmuZmm r;
    for (u32 i = 0; i < n; ++i) memset(r.b + i * es, ((k >> i) & 1) ? 0xFF : 0, es);
    return emu_vwr_all(e, in, &in->op[0], &r, emu_vlen(in));
}

// vpmovb2m / w2m / d2m / q2m: k bit i = the sign of element i (bits above n zero).
u32 op_vpmov2m(Emu* e, const EmuInsn* in) {
    const u32 es = in->aux, n = emu_vlen(in) / es;
    EmuZmm s;
    emu_vreg_get(&e->cpu, in->op[1].reg, &s);
    u64 k = 0;
    for (u32 i = 0; i < n; ++i) k |= (u64)(s.b[i * es + es - 1] >> 7) << i;
    e->cpu.k[in->op[0].reg] = k;
    return EMU_EX_NEXT;
}

// vpbroadcastmb2q (aux 8: each qword = k[7:0]) / vpbroadcastmw2d (aux 4: each dword = k[15:0]).
u32 op_vpbroadcastm(Emu* e, const EmuInsn* in) {
    const u32 es = in->aux, n = emu_vlen(in) / es;
    const u64 k = kreg(e, &in->op[1]);
    EmuZmm r;
    for (u32 i = 0; i < n; ++i) {
        if (es == 8) r.q[i] = k & 0xFF;
        else r.d[i] = (u32)(k & 0xFFFF);
    }
    return emu_vwr_all(e, in, &in->op[0], &r, emu_vlen(in));
}

#define KL4(name, kind) \
    { ZYDIS_MNEMONIC_##name##B, op_klogic, 1 | (kind << 8) }, { ZYDIS_MNEMONIC_##name##W, op_klogic, 2 | (kind << 8) }, \
    { ZYDIS_MNEMONIC_##name##D, op_klogic, 4 | (kind << 8) }, { ZYDIS_MNEMONIC_##name##Q, op_klogic, 8 | (kind << 8) }
#define K4(name, fn) \
    { ZYDIS_MNEMONIC_##name##B, fn, 1 }, { ZYDIS_MNEMONIC_##name##W, fn, 2 }, { ZYDIS_MNEMONIC_##name##D, fn, 4 }, \
    { ZYDIS_MNEMONIC_##name##Q, fn, 8 }

const EmuOpRow s_kmask_rows[] = {
    KL4(KAND, KL_AND), KL4(KANDN, KL_ANDN), KL4(KOR, KL_OR), KL4(KXOR, KL_XOR), KL4(KXNOR, KL_XNOR), KL4(KADD, KL_ADD),
    KL4(KSHIFTL, KL_SHL), KL4(KSHIFTR, KL_SHR),
    { ZYDIS_MNEMONIC_KUNPCKBW, op_klogic, 2 | (KL_UNPCK << 8) },
    { ZYDIS_MNEMONIC_KUNPCKWD, op_klogic, 4 | (KL_UNPCK << 8) },
    { ZYDIS_MNEMONIC_KUNPCKDQ, op_klogic, 8 | (KL_UNPCK << 8) },
    K4(KNOT, op_knot), K4(KMOV, op_kmov), K4(KORTEST, op_kortest), K4(KTEST, op_ktest),
    { ZYDIS_MNEMONIC_VPMOVM2B, op_vpmovm2, 1 }, { ZYDIS_MNEMONIC_VPMOVM2W, op_vpmovm2, 2 },
    { ZYDIS_MNEMONIC_VPMOVM2D, op_vpmovm2, 4 }, { ZYDIS_MNEMONIC_VPMOVM2Q, op_vpmovm2, 8 },
    { ZYDIS_MNEMONIC_VPMOVB2M, op_vpmov2m, 1 }, { ZYDIS_MNEMONIC_VPMOVW2M, op_vpmov2m, 2 },
    { ZYDIS_MNEMONIC_VPMOVD2M, op_vpmov2m, 4 }, { ZYDIS_MNEMONIC_VPMOVQ2M, op_vpmov2m, 8 },
    { ZYDIS_MNEMONIC_VPBROADCASTMB2Q, op_vpbroadcastm, 8 }, { ZYDIS_MNEMONIC_VPBROADCASTMW2D, op_vpbroadcastm, 4 },
};

}  // namespace

EMU_OPS_REGISTER(s_kmask_rows);
