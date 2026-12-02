// AVX / AVX-512 floating-point conversions (src/emu/ops_avx_fp_cvt.cpp): differential forms against the host CPU
// (tests/emu_diff.h) and software-fallback checks for F16C / BF16 via emu_vf_host_disable.
#include "emu_diff.h"
#include "test.h"

u32 emu_vf_host_disable(u32 mask);      // src/emu/ops_sse_fp.cpp (EMU_VFH_*: 4 F16C, 8 512, 32 BF16)

namespace {

constexpr u32 F = ED_FLOAT | ED_MXCSR;
constexpr u32 FX = F | ED_MXCSR_EXC;
constexpr u32 FC = FX | ED_CROSS;

const EdForm s_avx_fp_cvt_forms[] = {
    // ---- packed int <-> float (VEX + EVEX) ----
    { "vcvtdq2ps xmm1, xmm2", FX }, { "vcvtdq2ps ymm1, ymmword ptr [rbx]", FX },
    { "vcvtdq2ps zmm1 {k1}, zmm2", FX }, { "vcvtdq2ps zmm1 {k2}{z}, dword ptr [rbx]{1to16}", FC },
    { "vcvtdq2ps zmm1, zmm2, {rd-sae}", F }, { "vcvtdq2ps ymm20 {k1}, ymmword ptr [rbx]", FC },
    { "vcvtps2dq xmm1, xmm2", FX }, { "vcvtps2dq ymm1, ymm2", FX },
    { "vcvtps2dq zmm1 {k1}{z}, zmm2", FX }, { "vcvtps2dq zmm1 {k1}, zmmword ptr [rbx]", FC },
    { "vcvtps2dq zmm1, zmm2, {ru-sae}", FX },
    { "vcvttps2dq xmm1, xmmword ptr [rbx]", FX }, { "vcvttps2dq ymm1, ymm2", FX },
    { "vcvttps2dq zmm1 {k1}, zmm2", FX }, { "vcvttps2dq zmm1, zmm2, {sae}", FX },
    { "vcvtdq2pd xmm1, xmm2", FX }, { "vcvtdq2pd ymm1, xmmword ptr [rbx]", FX },
    { "vcvtdq2pd zmm1 {k1}, ymm2", FX }, { "vcvtdq2pd zmm1 {k1}{z}, dword ptr [rbx]{1to8}", FC },
    { "vcvtdq2pd xmm17 {k1}, qword ptr [rbx]", FC },
    { "vcvtps2pd xmm1, xmm2", FX }, { "vcvtps2pd ymm1, xmm2", FX },
    { "vcvtps2pd zmm1 {k1}, ymm2", FX }, { "vcvtps2pd zmm1, ymm2, {sae}", FX },
    { "vcvtps2pd ymm1 {k2}{z}, dword ptr [rbx]{1to4}", FC },
    { "vcvtpd2ps xmm1, xmm2", FX }, { "vcvtpd2ps xmm1, ymm2", FX }, { "vcvtpd2ps xmm1, ymmword ptr [rbx]", FX },
    { "vcvtpd2ps xmm1 {k1}, xmm2", FX }, { "vcvtpd2ps xmm1 {k1}{z}, ymmword ptr [rbx]", FC },
    { "vcvtpd2ps ymm1 {k2}, zmm2", FX }, { "vcvtpd2ps ymm1, zmm2, {rz-sae}", F },
    { "vcvtpd2ps ymm1 {k1}, qword ptr [rbx]{1to8}", FC },
    { "vcvtpd2dq xmm1, xmm2", FX }, { "vcvtpd2dq xmm1, ymm2", FX },
    { "vcvtpd2dq xmm1 {k1}, xmmword ptr [rbx]", FC }, { "vcvtpd2dq ymm1 {k1}{z}, zmm2", FX },
    { "vcvtpd2dq ymm1, zmm2, {rd-sae}", F },
    { "vcvttpd2dq xmm1, xmm2", FX }, { "vcvttpd2dq xmm1, ymmword ptr [rbx]", FX },
    { "vcvttpd2dq ymm1 {k1}, zmm2", FX }, { "vcvttpd2dq ymm1, zmm2, {sae}", FX },
    // ---- EVEX unsigned (AVX-512F) ----
    { "vcvtps2udq xmm1 {k1}, xmm2", FX }, { "vcvtps2udq ymm1 {k1}{z}, dword ptr [rbx]{1to8}", FC },
    { "vcvtps2udq zmm1, zmm2, {rn-sae}", F },
    { "vcvttps2udq zmm1 {k1}, zmmword ptr [rbx]", FC }, { "vcvttps2udq zmm1, zmm2, {sae}", FX },
    { "vcvtudq2ps xmm1 {k1}{z}, xmm2", FX }, { "vcvtudq2ps zmm1 {k1}, dword ptr [rbx]{1to16}", FC },
    { "vcvtudq2ps zmm1, zmm2, {ru-sae}", F },
    { "vcvtudq2pd xmm1 {k1}, xmm2", FX }, { "vcvtudq2pd ymm1 {k1}{z}, xmmword ptr [rbx]", FC },
    { "vcvtudq2pd zmm1 {k1}, dword ptr [rbx]{1to8}", FC },
    { "vcvtpd2udq xmm1 {k1}, xmm2", FX }, { "vcvtpd2udq xmm1 {k1}{z}, ymm2", FX },
    { "vcvtpd2udq ymm1 {k1}, zmmword ptr [rbx]", FC }, { "vcvtpd2udq ymm1, zmm2, {rd-sae}", F },
    { "vcvttpd2udq xmm1 {k1}, ymmword ptr [rbx]", FC }, { "vcvttpd2udq ymm1, zmm2, {sae}", FX },
    // ---- EVEX 64-bit integer (AVX-512DQ) ----
    { "vcvtpd2qq xmm1 {k1}, xmm2", FX }, { "vcvtpd2qq ymm1 {k1}{z}, qword ptr [rbx]{1to4}", FC },
    { "vcvtpd2qq zmm1, zmm2, {rz-sae}", F },
    { "vcvttpd2qq zmm1 {k1}, zmmword ptr [rbx]", FC }, { "vcvttpd2qq zmm1, zmm2, {sae}", FX },
    { "vcvtpd2uqq ymm1 {k1}, ymm2", FX }, { "vcvtpd2uqq zmm1 {k1}{z}, zmm2", FX },
    { "vcvtpd2uqq zmm1, zmm2, {ru-sae}", F },
    { "vcvttpd2uqq zmm1 {k1}, qword ptr [rbx]{1to8}", FC }, { "vcvttpd2uqq zmm1, zmm2, {sae}", FX },
    { "vcvtqq2pd xmm18 {k1}, xmm19", FX }, { "vcvtqq2pd zmm1 {k1}{z}, zmmword ptr [rbx]", FC },
    { "vcvtqq2pd zmm1, zmm2, {rd-sae}", F },
    { "vcvtuqq2pd ymm1 {k1}, ymm2", FX }, { "vcvtuqq2pd zmm1 {k1}{z}, qword ptr [rbx]{1to8}", FC },
    { "vcvtuqq2pd zmm1, zmm2, {rn-sae}", F },
    { "vcvtps2qq xmm1 {k1}, xmm2", FX }, { "vcvtps2qq ymm1 {k1}{z}, xmmword ptr [rbx]", FC },
    { "vcvtps2qq zmm1, ymm2, {ru-sae}", F },
    { "vcvttps2qq zmm1 {k1}, dword ptr [rbx]{1to8}", FC }, { "vcvttps2qq zmm1, ymm2, {sae}", FX },
    { "vcvtps2uqq xmm1 {k1}, qword ptr [rbx]", FC }, { "vcvtps2uqq zmm1 {k1}{z}, ymm2", FX },
    { "vcvtps2uqq zmm1, ymm2, {rd-sae}", F },
    { "vcvttps2uqq ymm1 {k1}, xmm2", FX }, { "vcvttps2uqq zmm1, ymm2, {sae}", FX },
    { "vcvtqq2ps xmm1 {k1}, xmm2", FX }, { "vcvtqq2ps xmm1 {k1}{z}, ymm2", FX },
    { "vcvtqq2ps ymm1 {k1}, zmmword ptr [rbx]", FC }, { "vcvtqq2ps ymm1, zmm2, {rz-sae}", F },
    { "vcvtuqq2ps xmm1 {k1}, ymmword ptr [rbx]", FC }, { "vcvtuqq2ps ymm1 {k1}{z}, zmm2", FX },
    { "vcvtuqq2ps ymm1, zmm2, {rn-sae}", F },
    // ---- F16C ----
    { "vcvtph2ps xmm1, xmm2", FX }, { "vcvtph2ps xmm1, qword ptr [rbx]", FX },
    { "vcvtph2ps ymm1, xmm2", FX }, { "vcvtph2ps ymm1, xmmword ptr [rbx]", FX },
    { "vcvtph2ps xmm1 {k1}, qword ptr [rbx]", FC }, { "vcvtph2ps ymm1 {k1}{z}, xmmword ptr [rbx]", FC },
    { "vcvtph2ps zmm1 {k1}, ymm2", FX }, { "vcvtph2ps zmm1, ymm2, {sae}", FX },
    { "vcvtph2ps zmm1 {k2}{z}, ymmword ptr [rbx]", FC },
    { "vcvtps2ph xmm1, xmm2, 0", FX }, { "vcvtps2ph qword ptr [rbx], xmm2, 1", FC },
    { "vcvtps2ph xmm1, ymm2, 2", FX }, { "vcvtps2ph xmmword ptr [rbx], ymm2, 4", FC },
    { "vcvtps2ph xmm1 {k1}, xmm2, 3", FX }, { "vcvtps2ph qword ptr [rbx] {k1}, xmm2, 4", FC },
    { "vcvtps2ph xmm1 {k1}{z}, ymm2, 0", FX }, { "vcvtps2ph xmmword ptr [rbx] {k1}, ymm2, 1", FC },
    { "vcvtps2ph ymm1 {k1}, zmm2, 4", FX }, { "vcvtps2ph ymm1, zmm2, {sae}, 2", FX },
    { "vcvtps2ph ymmword ptr [rbx] {k2}, zmm2, 0x8", FC },
    // ---- BF16 ----
    { "vcvtneps2bf16 xmm1 {k1}, xmm2", F }, { "vcvtneps2bf16 xmm1 {k1}{z}, ymm2", F },
    { "vcvtneps2bf16 xmm1 {k1}, ymmword ptr [rbx]", FC }, { "vcvtneps2bf16 ymm1 {k2}, zmm2", F },
    { "vcvtneps2bf16 ymm1 {k1}{z}, dword ptr [rbx]{1to16}", FC },
    { "vcvtne2ps2bf16 xmm1 {k1}, xmm2, xmm3", F }, { "vcvtne2ps2bf16 ymm1 {k1}{z}, ymm2, ymmword ptr [rbx]", FC },
    { "vcvtne2ps2bf16 zmm1 {k2}, zmm2, zmmword ptr [rbx]", FC },
    { "vcvtne2ps2bf16 zmm1 {k1}{z}, zmm2, dword ptr [rbx]{1to16}", FC },
    { "vdpbf16ps xmm1 {k1}, xmm2, xmm3", F }, { "vdpbf16ps ymm1 {k1}{z}, ymm2, ymmword ptr [rbx]", FC },
    { "vdpbf16ps zmm1 {k2}, zmm2, zmmword ptr [rbx]", FC },
    { "vdpbf16ps zmm1 {k1}, zmm2, dword ptr [rbx]{1to16}", FC },
    // ---- scalar conversions ----
    { "vcvtss2sd xmm1, xmm2, xmm3", FX }, { "vcvtss2sd xmm1, xmm2, dword ptr [rbx]", FX },
    { "vcvtss2sd xmm1 {k1}, xmm2, xmm3", FX }, { "vcvtss2sd xmm1 {k1}{z}, xmm2, dword ptr [rbx]", FC },
    { "vcvtss2sd xmm1, xmm2, xmm3, {sae}", FX },
    { "vcvtsd2ss xmm1, xmm2, xmm3", FX }, { "vcvtsd2ss xmm1, xmm2, qword ptr [rbx]", FX },
    { "vcvtsd2ss xmm1 {k1}{z}, xmm2, qword ptr [rbx]", FC }, { "vcvtsd2ss xmm1, xmm2, xmm3, {rd-sae}", F },
    { "vcvtsi2ss xmm1, xmm2, eax", FX }, { "vcvtsi2ss xmm1, xmm2, rax", FX },
    { "vcvtsi2ss xmm1, xmm2, dword ptr [rbx]", FX }, { "vcvtsi2ss xmm17, xmm18, rcx, {ru-sae}", F },
    { "vcvtsi2sd xmm1, xmm2, eax", FX }, { "vcvtsi2sd xmm1, xmm2, rax", FX },
    { "vcvtsi2sd xmm1, xmm2, qword ptr [rbx]", FX }, { "vcvtsi2sd xmm19, xmm20, rdx, {rz-sae}", F },
    { "vcvtusi2ss xmm1, xmm2, eax", FX }, { "vcvtusi2ss xmm1, xmm2, rax", FX },
    { "vcvtusi2ss xmm1, xmm2, dword ptr [rbx]", FX }, { "vcvtusi2ss xmm21, xmm22, r8, {rd-sae}", F },
    { "vcvtusi2sd xmm1, xmm2, eax", FX }, { "vcvtusi2sd xmm1, xmm2, rax", FX },
    { "vcvtusi2sd xmm1, xmm2, qword ptr [rbx]", FX }, { "vcvtusi2sd xmm23, xmm24, r9, {ru-sae}", F },
    { "vcvtss2si eax, xmm2", FX }, { "vcvtss2si rax, xmm2", FX }, { "vcvtss2si eax, dword ptr [rbx]", FX },
    { "vcvtss2si rax, xmm25, {rz-sae}", FX },
    { "vcvttss2si eax, xmm2", FX }, { "vcvttss2si rax, dword ptr [rbx]", FX }, { "vcvttss2si eax, xmm26, {sae}", FX },
    { "vcvtsd2si eax, xmm2", FX }, { "vcvtsd2si rax, xmm2", FX }, { "vcvtsd2si rax, qword ptr [rbx]", FX },
    { "vcvtsd2si eax, xmm27, {rd-sae}", FX },
    { "vcvttsd2si eax, xmm2", FX }, { "vcvttsd2si rax, qword ptr [rbx]", FX }, { "vcvttsd2si rax, xmm28, {sae}", FX },
    { "vcvtss2usi eax, xmm2", FX }, { "vcvtss2usi rax, xmm2", FX }, { "vcvtss2usi eax, dword ptr [rbx]", FX },
    { "vcvtss2usi rax, xmm29, {ru-sae}", FX },
    { "vcvttss2usi eax, xmm2", FX }, { "vcvttss2usi rax, dword ptr [rbx]", FX }, { "vcvttss2usi eax, xmm30, {sae}", FX },
    { "vcvtsd2usi eax, xmm2", FX }, { "vcvtsd2usi rax, xmm2", FX }, { "vcvtsd2usi rax, qword ptr [rbx]", FX },
    { "vcvtsd2usi eax, xmm31, {rn-sae}", FX },
    { "vcvttsd2usi eax, xmm2", FX }, { "vcvttsd2usi rax, qword ptr [rbx]", FX }, { "vcvttsd2usi rax, xmm16, {sae}", FX },
};

}  // namespace

EMU_DIFF_REGISTER(s_avx_fp_cvt_forms);

TEST(test_soft_f16c_bf16, "emu: software F16C / BF16 fallbacks match host") {
    const u32 saved = emu_vf_host_disable(4u | 8u | 32u);
    CHECK(emu_diff_check("vcvtph2ps xmm1, xmm2", 256, FX) == 0);
    CHECK(emu_diff_check("vcvtph2ps ymm1, xmm2", 256, FX) == 0);
    CHECK(emu_diff_check("vcvtph2ps zmm1 {k1}{z}, ymm2", 256, FX) == 0);
    CHECK(emu_diff_check("vcvtps2ph xmm1, xmm2, 0", 256, FX) == 0);
    CHECK(emu_diff_check("vcvtps2ph xmm1, ymm2, 4", 256, FX) == 0);
    CHECK(emu_diff_check("vcvtps2ph ymm1 {k1}, zmm2, 4", 256, FX) == 0);
    CHECK(emu_diff_check("vcvtps2ph ymm1, zmm2, {sae}, 2", 256, FX) == 0);
    CHECK(emu_diff_check("vdpbf16ps zmm1 {k1}{z}, zmm2, zmm3", 256, F) == 0);
    emu_vf_host_disable(saved);
}
