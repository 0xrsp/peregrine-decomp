// AVX / AVX-512 FMA3 floating point (src/emu/ops_avx_fp_fma.cpp): differential forms against the host CPU for all 60
// mnemonics across VEX / EVEX, plus software-fallback verification via emu_vf_host_disable.
#include "emu_diff.h"
#include "test.h"

u32 emu_vf_host_disable(u32 mask);      // src/emu/ops_sse_fp.cpp (EMU_VFH_*: 2 FMA, 8 512)

namespace {

constexpr u32 F = ED_FLOAT | ED_MXCSR;
constexpr u32 FX = F | ED_MXCSR_EXC;
constexpr u32 FC = FX | ED_CROSS;

const EdForm s_avx_fp_fma_forms[] = {
    // ---- vfmadd ----
    { "vfmadd132ps xmm1, xmm2, xmm3", FX }, { "vfmadd132ps ymm1, ymm2, ymmword ptr [rbx]", FX },
    { "vfmadd132ps zmm1 {k1}, zmm2, dword ptr [rbx]{1to16}", FC }, { "vfmadd132ps zmm1, zmm2, zmm3, {rd-sae}", F },
    { "vfmadd213ps xmm1, xmm2, xmm3", FX }, { "vfmadd213ps ymm1, ymm2, ymm3", FX },
    { "vfmadd213ps zmm1 {k1}{z}, zmm2, zmmword ptr [rbx]", FC },
    { "vfmadd231ps xmm1, xmm2, xmmword ptr [rbx]", FX }, { "vfmadd231ps ymm17 {k1}, ymm18, ymm19", FX },
    { "vfmadd231ps zmm1, zmm2, zmm3, {ru-sae}", FX },
    { "vfmadd132pd xmm1, xmm2, xmm3", FX }, { "vfmadd132pd ymm1, ymm2, ymm3", FX },
    { "vfmadd132pd zmm1 {k1}{z}, zmm2, qword ptr [rbx]{1to8}", FC },
    { "vfmadd213pd xmm1, xmm2, xmmword ptr [rbx]", FX }, { "vfmadd213pd ymm1, ymm2, ymm3", FX },
    { "vfmadd213pd zmm1 {k2}, zmm2, zmm3, {rz-sae}", F },
    { "vfmadd231pd xmm1, xmm2, xmm3", FX }, { "vfmadd231pd ymm1, ymm2, ymmword ptr [rbx]", FX },
    { "vfmadd231pd zmm1 {k1}, zmm2, zmm3", FX },
    { "vfmadd132ss xmm1, xmm2, xmm3", FX }, { "vfmadd132ss xmm1 {k1}, xmm2, dword ptr [rbx]", FC },
    { "vfmadd213ss xmm1, xmm2, dword ptr [rbx]", FX }, { "vfmadd213ss xmm1 {k1}{z}, xmm2, xmm3, {rd-sae}", F },
    { "vfmadd231ss xmm1, xmm2, xmm3", FX }, { "vfmadd231ss xmm20 {k1}, xmm21, xmm22", FX },
    { "vfmadd132sd xmm1, xmm2, xmm3", FX }, { "vfmadd132sd xmm1 {k1}{z}, xmm2, qword ptr [rbx]", FC },
    { "vfmadd213sd xmm1, xmm2, xmm3", FX }, { "vfmadd213sd xmm1, xmm2, xmm3, {rn-sae}", FX },
    { "vfmadd231sd xmm1, xmm2, qword ptr [rbx]", FX }, { "vfmadd231sd xmm1 {k1}, xmm2, xmm3", FX },
    // ---- vfmsub ----
    { "vfmsub132ps xmm1, xmm2, xmm3", FX }, { "vfmsub132ps ymm1, ymm2, ymm3", FX },
    { "vfmsub132ps zmm1 {k1}, zmm2, zmm3", FX },
    { "vfmsub213ps xmm1, xmm2, xmm3", FX }, { "vfmsub213ps ymm1 {k1}{z}, ymm2, dword ptr [rbx]{1to8}", FC },
    { "vfmsub231ps ymm1, ymm2, ymm3", FX }, { "vfmsub231ps zmm1, zmm2, zmm3, {ru-sae}", F },
    { "vfmsub132pd xmm1, xmm2, xmm3", FX }, { "vfmsub132pd zmm1 {k1}, zmm2, zmmword ptr [rbx]", FC },
    { "vfmsub213pd ymm1, ymm2, ymm3", FX }, { "vfmsub213pd zmm1 {k1}{z}, zmm2, zmm3", FX },
    { "vfmsub231pd xmm1, xmm2, xmm3", FX }, { "vfmsub231pd zmm1, zmm2, zmm3, {rd-sae}", FX },
    { "vfmsub132ss xmm1, xmm2, xmm3", FX }, { "vfmsub132ss xmm1 {k1}{z}, xmm2, dword ptr [rbx]", FC },
    { "vfmsub213ss xmm1, xmm2, xmm3", FX }, { "vfmsub213ss xmm1, xmm2, xmm3, {rz-sae}", F },
    { "vfmsub231ss xmm1, xmm2, xmm3", FX }, { "vfmsub231ss xmm1 {k1}, xmm2, xmm3", FX },
    { "vfmsub132sd xmm1, xmm2, xmm3", FX }, { "vfmsub132sd xmm1 {k1}, xmm2, qword ptr [rbx]", FC },
    { "vfmsub213sd xmm1, xmm2, xmm3", FX }, { "vfmsub213sd xmm24 {k1}{z}, xmm25, xmm26", FX },
    { "vfmsub231sd xmm1, xmm2, xmm3", FX }, { "vfmsub231sd xmm1, xmm2, xmm3, {ru-sae}", F },
    // ---- vfnmadd ----
    { "vfnmadd132ps xmm1, xmm2, xmm3", FX }, { "vfnmadd132ps ymm1, ymm2, ymm3", FX },
    { "vfnmadd132ps zmm1 {k1}{z}, zmm2, dword ptr [rbx]{1to16}", FC },
    { "vfnmadd213ps xmm1, xmm2, xmm3", FX }, { "vfnmadd213ps zmm1, zmm2, zmm3, {rn-sae}", F },
    { "vfnmadd231ps ymm1, ymm2, ymmword ptr [rbx]", FX }, { "vfnmadd231ps zmm1 {k1}, zmm2, zmm3", FX },
    { "vfnmadd132pd ymm1, ymm2, ymm3", FX }, { "vfnmadd132pd zmm1 {k1}, zmm2, zmm3", FX },
    { "vfnmadd213pd xmm1, xmm2, xmm3", FX }, { "vfnmadd213pd zmm1 {k1}{z}, zmm2, qword ptr [rbx]{1to8}", FC },
    { "vfnmadd231pd ymm1, ymm2, ymm3", FX }, { "vfnmadd231pd zmm1, zmm2, zmm3, {rd-sae}", F },
    { "vfnmadd132ss xmm1, xmm2, xmm3", FX }, { "vfnmadd132ss xmm1 {k1}, xmm2, xmm3", FX },
    { "vfnmadd213ss xmm1, xmm2, dword ptr [rbx]", FX }, { "vfnmadd213ss xmm1 {k1}{z}, xmm2, xmm3", FX },
    { "vfnmadd231ss xmm1, xmm2, xmm3", FX }, { "vfnmadd231ss xmm1, xmm2, xmm3, {ru-sae}", F },
    { "vfnmadd132sd xmm1, xmm2, xmm3", FX }, { "vfnmadd132sd xmm1 {k1}{z}, xmm2, qword ptr [rbx]", FC },
    { "vfnmadd213sd xmm1, xmm2, xmm3", FX }, { "vfnmadd213sd xmm1, xmm2, xmm3, {rz-sae}", F },
    { "vfnmadd231sd xmm1, xmm2, xmm3", FX }, { "vfnmadd231sd xmm28 {k1}, xmm29, xmm30", FX },
    // ---- vfnmsub ----
    { "vfnmsub132ps xmm1, xmm2, xmm3", FX }, { "vfnmsub132ps zmm1 {k1}, zmm2, zmm3", FX },
    { "vfnmsub213ps ymm1, ymm2, ymm3", FX }, { "vfnmsub213ps zmm1 {k1}{z}, zmm2, zmmword ptr [rbx]", FC },
    { "vfnmsub231ps xmm1, xmm2, xmm3", FX }, { "vfnmsub231ps zmm1, zmm2, zmm3, {rz-sae}", F },
    { "vfnmsub132pd xmm1, xmm2, xmm3", FX }, { "vfnmsub132pd zmm1 {k1}{z}, zmm2, zmm3", FX },
    { "vfnmsub213pd ymm1, ymm2, ymm3", FX }, { "vfnmsub213pd zmm1, zmm2, zmm3, {ru-sae}", F },
    { "vfnmsub231pd xmm1, xmm2, xmm3", FX }, { "vfnmsub231pd zmm1 {k1}, zmm2, qword ptr [rbx]{1to8}", FC },
    { "vfnmsub132ss xmm1, xmm2, xmm3", FX }, { "vfnmsub132ss xmm1 {k1}, xmm2, dword ptr [rbx]", FC },
    { "vfnmsub213ss xmm1, xmm2, xmm3", FX }, { "vfnmsub213ss xmm1, xmm2, xmm3, {rd-sae}", F },
    { "vfnmsub231ss xmm1, xmm2, xmm3", FX }, { "vfnmsub231ss xmm1 {k1}{z}, xmm2, xmm3", FX },
    { "vfnmsub132sd xmm1, xmm2, xmm3", FX }, { "vfnmsub132sd xmm1 {k1}, xmm2, xmm3", FX },
    { "vfnmsub213sd xmm1, xmm2, qword ptr [rbx]", FX }, { "vfnmsub213sd xmm1 {k1}{z}, xmm2, xmm3", FX },
    { "vfnmsub231sd xmm1, xmm2, xmm3", FX }, { "vfnmsub231sd xmm1, xmm2, xmm3, {rn-sae}", F },
    // ---- vfmaddsub / vfmsubadd ----
    { "vfmaddsub132ps xmm1, xmm2, xmm3", FX }, { "vfmaddsub132ps ymm1, ymm2, ymm3", FX },
    { "vfmaddsub132ps zmm1 {k1}, zmm2, dword ptr [rbx]{1to16}", FC },
    { "vfmaddsub213ps xmm1, xmm2, xmm3", FX }, { "vfmaddsub213ps zmm1 {k1}{z}, zmm2, zmm3", FX },
    { "vfmaddsub231ps ymm1, ymm2, ymmword ptr [rbx]", FX }, { "vfmaddsub231ps zmm1, zmm2, zmm3, {rd-sae}", F },
    { "vfmaddsub132pd xmm1, xmm2, xmm3", FX }, { "vfmaddsub132pd zmm1 {k1}, zmm2, zmm3", FX },
    { "vfmaddsub213pd ymm1, ymm2, ymm3", FX }, { "vfmaddsub213pd zmm1 {k1}{z}, zmm2, qword ptr [rbx]{1to8}", FC },
    { "vfmaddsub231pd xmm1, xmm2, xmm3", FX }, { "vfmaddsub231pd zmm1, zmm2, zmm3, {ru-sae}", F },
    { "vfmsubadd132ps xmm1, xmm2, xmm3", FX }, { "vfmsubadd132ps zmm1 {k1}{z}, zmm2, zmmword ptr [rbx]", FC },
    { "vfmsubadd213ps ymm1, ymm2, ymm3", FX }, { "vfmsubadd213ps zmm1, zmm2, zmm3, {rz-sae}", F },
    { "vfmsubadd231ps xmm1, xmm2, xmm3", FX }, { "vfmsubadd231ps zmm1 {k1}, zmm2, zmm3", FX },
    { "vfmsubadd132pd xmm1, xmm2, xmm3", FX }, { "vfmsubadd132pd zmm1 {k1}, zmm2, zmm3", FX },
    { "vfmsubadd213pd ymm1, ymm2, ymm3", FX }, { "vfmsubadd213pd zmm1 {k1}{z}, zmm2, zmm3", FX },
    { "vfmsubadd231pd xmm1, xmm2, xmmword ptr [rbx]", FX }, { "vfmsubadd231pd zmm1, zmm2, zmm3, {rn-sae}", F },
};

}  // namespace

EMU_DIFF_REGISTER(s_avx_fp_fma_forms);

TEST(test_soft_fma, "emu: software FMA3 fallback matches host") {
    const u32 saved = emu_vf_host_disable(2u | 8u);
    CHECK(emu_diff_check("vfmadd132ps xmm1, xmm2, xmm3", 256, FX) == 0);
    CHECK(emu_diff_check("vfmadd213ps ymm1, ymm2, ymm3", 256, FX) == 0);
    CHECK(emu_diff_check("vfmadd231ps zmm1 {k1}{z}, zmm2, zmm3", 256, FX) == 0);
    CHECK(emu_diff_check("vfmadd132pd xmm1, xmm2, xmm3", 256, FX) == 0);
    CHECK(emu_diff_check("vfmsub213pd zmm1 {k1}, zmm2, zmm3", 256, FX) == 0);
    CHECK(emu_diff_check("vfnmadd231pd ymm1, ymm2, ymm3", 256, FX) == 0);
    CHECK(emu_diff_check("vfnmsub132ps zmm1, zmm2, zmm3, {rd-sae}", 256, F) == 0);
    CHECK(emu_diff_check("vfmaddsub213ps zmm1 {k1}, zmm2, zmm3", 256, FX) == 0);
    CHECK(emu_diff_check("vfmsubadd231pd zmm1 {k1}{z}, zmm2, zmm3", 256, FX) == 0);
    CHECK(emu_diff_check("vfmadd132ss xmm1 {k1}{z}, xmm2, xmm3", 256, FX) == 0);
    CHECK(emu_diff_check("vfnmsub213sd xmm1 {k1}, xmm2, xmm3, {ru-sae}", 256, F) == 0);
    emu_vf_host_disable(saved);
}
