// AVX / AVX-512 FMA3 floating point (DESIGN.md §6.18): all 60 vfmadd / vfmsub / vfnmadd / vfnmsub / vfmaddsub /
// vfmsubadd (132 / 213 / 231, ps / pd / ss / sd) mnemonics in VEX.128 / VEX.256 / VEX scalar and EVEX.128 / 256 / 512 /
// scalar forms, with software fallback via emu_vf_fma (ops_avx_fp_soft.cpp) on hosts without FMA3 or AVX-512.
#include "emu/ops_vfp.h"

namespace {

// Packed FMA3 (36 mnemonics): mnemonic, asm name, element bytes, order (0=132, 1=213, 2=231), neg_prod, neg_z, alt.
#define FMA_PK_LIST(X)                                                                                 \
    X(VFMADD132PS, "vfmadd132ps", 4, 0, false, false, false)                                           \
    X(VFMADD213PS, "vfmadd213ps", 4, 1, false, false, false)                                           \
    X(VFMADD231PS, "vfmadd231ps", 4, 2, false, false, false)                                           \
    X(VFMADD132PD, "vfmadd132pd", 8, 0, false, false, false)                                           \
    X(VFMADD213PD, "vfmadd213pd", 8, 1, false, false, false)                                           \
    X(VFMADD231PD, "vfmadd231pd", 8, 2, false, false, false)                                           \
    X(VFMSUB132PS, "vfmsub132ps", 4, 0, false, true, false)                                            \
    X(VFMSUB213PS, "vfmsub213ps", 4, 1, false, true, false)                                            \
    X(VFMSUB231PS, "vfmsub231ps", 4, 2, false, true, false)                                            \
    X(VFMSUB132PD, "vfmsub132pd", 8, 0, false, true, false)                                            \
    X(VFMSUB213PD, "vfmsub213pd", 8, 1, false, true, false)                                            \
    X(VFMSUB231PD, "vfmsub231pd", 8, 2, false, true, false)                                            \
    X(VFNMADD132PS, "vfnmadd132ps", 4, 0, true, false, false)                                          \
    X(VFNMADD213PS, "vfnmadd213ps", 4, 1, true, false, false)                                          \
    X(VFNMADD231PS, "vfnmadd231ps", 4, 2, true, false, false)                                          \
    X(VFNMADD132PD, "vfnmadd132pd", 8, 0, true, false, false)                                          \
    X(VFNMADD213PD, "vfnmadd213pd", 8, 1, true, false, false)                                          \
    X(VFNMADD231PD, "vfnmadd231pd", 8, 2, true, false, false)                                          \
    X(VFNMSUB132PS, "vfnmsub132ps", 4, 0, true, true, false)                                           \
    X(VFNMSUB213PS, "vfnmsub213ps", 4, 1, true, true, false)                                           \
    X(VFNMSUB231PS, "vfnmsub231ps", 4, 2, true, true, false)                                           \
    X(VFNMSUB132PD, "vfnmsub132pd", 8, 0, true, true, false)                                           \
    X(VFNMSUB213PD, "vfnmsub213pd", 8, 1, true, true, false)                                           \
    X(VFNMSUB231PD, "vfnmsub231pd", 8, 2, true, true, false)                                           \
    X(VFMADDSUB132PS, "vfmaddsub132ps", 4, 0, false, true, true)                                       \
    X(VFMADDSUB213PS, "vfmaddsub213ps", 4, 1, false, true, true)                                       \
    X(VFMADDSUB231PS, "vfmaddsub231ps", 4, 2, false, true, true)                                       \
    X(VFMADDSUB132PD, "vfmaddsub132pd", 8, 0, false, true, true)                                       \
    X(VFMADDSUB213PD, "vfmaddsub213pd", 8, 1, false, true, true)                                       \
    X(VFMADDSUB231PD, "vfmaddsub231pd", 8, 2, false, true, true)                                       \
    X(VFMSUBADD132PS, "vfmsubadd132ps", 4, 0, false, false, true)                                      \
    X(VFMSUBADD213PS, "vfmsubadd213ps", 4, 1, false, false, true)                                      \
    X(VFMSUBADD231PS, "vfmsubadd231ps", 4, 2, false, false, true)                                      \
    X(VFMSUBADD132PD, "vfmsubadd132pd", 8, 0, false, false, true)                                      \
    X(VFMSUBADD213PD, "vfmsubadd213pd", 8, 1, false, false, true)                                      \
    X(VFMSUBADD231PD, "vfmsubadd231pd", 8, 2, false, false, true)

// Scalar FMA3 (24 mnemonics).
#define FMA_SC_LIST(X)                                                                                 \
    X(VFMADD132SS, "vfmadd132ss", 4, 0, false, false)                                                  \
    X(VFMADD213SS, "vfmadd213ss", 4, 1, false, false)                                                  \
    X(VFMADD231SS, "vfmadd231ss", 4, 2, false, false)                                                  \
    X(VFMADD132SD, "vfmadd132sd", 8, 0, false, false)                                                  \
    X(VFMADD213SD, "vfmadd213sd", 8, 1, false, false)                                                  \
    X(VFMADD231SD, "vfmadd231sd", 8, 2, false, false)                                                  \
    X(VFMSUB132SS, "vfmsub132ss", 4, 0, false, true)                                                   \
    X(VFMSUB213SS, "vfmsub213ss", 4, 1, false, true)                                                   \
    X(VFMSUB231SS, "vfmsub231ss", 4, 2, false, true)                                                   \
    X(VFMSUB132SD, "vfmsub132sd", 8, 0, false, true)                                                   \
    X(VFMSUB213SD, "vfmsub213sd", 8, 1, false, true)                                                   \
    X(VFMSUB231SD, "vfmsub231sd", 8, 2, false, true)                                                   \
    X(VFNMADD132SS, "vfnmadd132ss", 4, 0, true, false)                                                 \
    X(VFNMADD213SS, "vfnmadd213ss", 4, 1, true, false)                                                 \
    X(VFNMADD231SS, "vfnmadd231ss", 4, 2, true, false)                                                 \
    X(VFNMADD132SD, "vfnmadd132sd", 8, 0, true, false)                                                 \
    X(VFNMADD213SD, "vfnmadd213sd", 8, 1, true, false)                                                 \
    X(VFNMADD231SD, "vfnmadd231sd", 8, 2, true, false)                                                 \
    X(VFNMSUB132SS, "vfnmsub132ss", 4, 0, true, true)                                                  \
    X(VFNMSUB213SS, "vfnmsub213ss", 4, 1, true, true)                                                  \
    X(VFNMSUB231SS, "vfnmsub231ss", 4, 2, true, true)                                                  \
    X(VFNMSUB132SD, "vfnmsub132sd", 8, 0, true, true)                                                  \
    X(VFNMSUB213SD, "vfnmsub213sd", 8, 1, true, true)                                                  \
    X(VFNMSUB231SD, "vfnmsub231sd", 8, 2, true, true)

#define X_PK_THUNK(n, s, es, ord, np, nz, alt)                                                         \
    EMU_VF_V(v_##n, EMU_VF_TGT_FMA, EMU_VF_X3(s))                                                      \
    EMU_VF_Y(y_##n, EMU_VF_TGT_FMA, EMU_VF_Y3(s))                                                      \
    EMU_VF_Z(z_##n, EMU_VF_Z3(s))
#define X_SC_THUNK(n, s, es, ord, np, nz) EMU_VF_V(v_##n, EMU_VF_TGT_FMA, EMU_VF_X3(s))
FMA_PK_LIST(X_PK_THUNK)
FMA_SC_LIST(X_SC_THUNK)
#undef X_PK_THUNK
#undef X_SC_THUNK

template <u32 ES, u32 ORDER, bool NP, bool NZ, bool ALT>
void soft_fma(EmuZmm* r, const EmuZmm* d, const EmuZmm* a, const EmuZmm* b, u32 n, u64 k, u32 csr, u32* flags) {
    for (u32 i = 0; i < n; ++i) {
        if (!((k >> i) & 1)) continue;
        const bool nz = ALT ? ((i & 1) ? !NZ : NZ) : NZ;
        const u64 o0 = ES == 4 ? d->d[i] : d->q[i];
        const u64 o1 = ES == 4 ? a->d[i] : a->q[i];
        const u64 o2 = ES == 4 ? b->d[i] : b->q[i];
        const u64 x = ORDER == 0 ? o0 : o1;
        const u64 y = ORDER == 1 ? o0 : o2;
        const u64 z = ORDER == 0 ? o1 : ORDER == 1 ? o2 : o0;
        const u64 res = emu_vf_fma(ES, x, y, z, NP, nz, csr, flags);
        if constexpr (ES == 4) r->d[i] = (u32)res;
        else r->q[i] = res;
    }
}

#define X_PK_DESC(n, s, es, ord, np, nz, alt)                                                          \
    { v_##n<0>, y_##n<0>, z_##n<0>, es, es, EMU_VFO_DST_IN, EMU_VFH_FMA, 0, soft_fma<es, ord, np, nz, alt> },
#define X_SC_DESC(n, s, es, ord, np, nz)                                                               \
    { v_##n<0>, nullptr, nullptr, es, es, EMU_VFO_DST_IN, EMU_VFH_FMA, 0, soft_fma<es, ord, np, nz, false> },
const EmuVfOp s_fma_pk[] = { FMA_PK_LIST(X_PK_DESC) };
const EmuVfOp s_fma_sc[] = { FMA_SC_LIST(X_SC_DESC) };
#undef X_PK_DESC
#undef X_SC_DESC

enum : u32 {
#define X_ID(n, ...) FP_##n,
    FMA_PK_LIST(X_ID)
#undef X_ID
};
enum : u32 {
#define X_ID(n, ...) FS_##n,
    FMA_SC_LIST(X_ID)
#undef X_ID
};

u32 op_fma_packed(Emu* e, const EmuInsn* in) {
    return emu_vf_packed(e, in, &s_fma_pk[in->aux], emu_vec_mxcsr(e, in), emu_vf_keep(in));
}
u32 op_fma_scalar(Emu* e, const EmuInsn* in) {
    return emu_vf_scalar(e, in, &s_fma_sc[in->aux], emu_vec_mxcsr(e, in), emu_vf_keep(in));
}

#define X_PK_ROW(n, ...) { ZYDIS_MNEMONIC_##n, op_fma_packed, FP_##n },
#define X_SC_ROW(n, ...) { ZYDIS_MNEMONIC_##n, op_fma_scalar, FS_##n },
const EmuOpRow s_avx_fma_rows[] = {
    FMA_PK_LIST(X_PK_ROW)
    FMA_SC_LIST(X_SC_ROW)
};
#undef X_PK_ROW
#undef X_SC_ROW

}  // namespace

EMU_OPS_REGISTER(s_avx_fma_rows);
