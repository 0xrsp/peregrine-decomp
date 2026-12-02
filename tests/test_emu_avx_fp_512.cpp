// AVX-512 special floating-point instructions (src/emu/ops_avx_fp_512.cpp): differential forms against the host CPU for
// all 40 rcp14 / rsqrt14 / getexp / getmant / rndscale / reduce / range / scalef / fixupimm / fpclass mnemonics.
#include "emu_diff.h"
#include "test.h"

namespace {

constexpr u32 F = ED_FLOAT | ED_MXCSR;
constexpr u32 FX = F | ED_MXCSR_EXC;
constexpr u32 FC = FX | ED_CROSS;

const EdForm s_avx_fp_512_forms[] = {
    // ---- vrcp14 / vrsqrt14 ----
    { "vrcp14ps xmm1 {k1}, xmm2", F }, { "vrcp14ps ymm1 {k1}{z}, dword ptr [rbx]{1to8}", FC },
    { "vrcp14ps zmm1 {k2}, zmmword ptr [rbx]", FC },
    { "vrcp14pd xmm1 {k1}, qword ptr [rbx]{1to2}", FC }, { "vrcp14pd zmm1 {k1}{z}, zmm2", F },
    { "vrcp14ss xmm1 {k1}, xmm2, xmm3", F }, { "vrcp14ss xmm1 {k1}{z}, xmm2, dword ptr [rbx]", FC },
    { "vrcp14sd xmm1 {k1}, xmm2, qword ptr [rbx]", FC }, { "vrcp14sd xmm20 {k1}{z}, xmm21, xmm22", F },
    { "vrsqrt14ps xmm1 {k1}, xmm2", F }, { "vrsqrt14ps zmm1 {k1}{z}, dword ptr [rbx]{1to16}", FC },
    { "vrsqrt14pd ymm1 {k1}, ymmword ptr [rbx]", FC }, { "vrsqrt14pd zmm1 {k1}, zmm2", F },
    { "vrsqrt14ss xmm1 {k1}{z}, xmm2, xmm3", F }, { "vrsqrt14ss xmm1 {k1}, xmm2, dword ptr [rbx]", FC },
    { "vrsqrt14sd xmm1 {k1}, xmm2, xmm3", F }, { "vrsqrt14sd xmm1 {k1}{z}, xmm2, qword ptr [rbx]", FC },
    // ---- vgetexp ----
    { "vgetexpps xmm1 {k1}, xmm2", FX }, { "vgetexpps ymm1 {k1}{z}, dword ptr [rbx]{1to8}", FC },
    { "vgetexpps zmm1 {k2}, zmmword ptr [rbx]", FC }, { "vgetexpps zmm1, zmm2, {sae}", FX },
    { "vgetexppd xmm1 {k1}, xmm2", FX }, { "vgetexppd zmm1 {k1}{z}, qword ptr [rbx]{1to8}", FC },
    { "vgetexppd zmm1, zmm2, {sae}", FX },
    { "vgetexpss xmm1 {k1}, xmm2, xmm3", FX }, { "vgetexpss xmm1 {k1}{z}, xmm2, dword ptr [rbx]", FC },
    { "vgetexpss xmm1, xmm2, xmm3, {sae}", FX },
    { "vgetexpsd xmm1 {k1}, xmm2, qword ptr [rbx]", FC }, { "vgetexpsd xmm1, xmm2, xmm3, {sae}", FX },
    // ---- vgetmant ----
    { "vgetmantps xmm1 {k1}, xmm2, 0x00", FX }, { "vgetmantps ymm1 {k1}{z}, dword ptr [rbx]{1to8}, 0x05", FC },
    { "vgetmantps zmm1 {k2}, zmmword ptr [rbx], 0x5A", FC }, { "vgetmantps zmm1, zmm2, {sae}, 0x0F", FX },
    { "vgetmantpd xmm1 {k1}, xmm2, 0x01", FX }, { "vgetmantpd zmm1 {k1}{z}, qword ptr [rbx]{1to8}, 0x0E", FC },
    { "vgetmantpd zmm1, zmm2, {sae}, 0x06", FX },
    { "vgetmantss xmm1 {k1}, xmm2, xmm3, 0x02", FX }, { "vgetmantss xmm1 {k1}{z}, xmm2, dword ptr [rbx], 0x09", FC },
    { "vgetmantss xmm1, xmm2, xmm3, {sae}, 0x0D", FX },
    { "vgetmantsd xmm1 {k1}, xmm2, qword ptr [rbx], 0x07", FC }, { "vgetmantsd xmm1, xmm2, xmm3, {sae}, 0x0B", FX },
    // ---- vrndscale ----
    { "vrndscaleps xmm1 {k1}, xmm2, 0x00", FX }, { "vrndscaleps ymm1 {k1}{z}, dword ptr [rbx]{1to8}, 0x29", FC },
    { "vrndscaleps zmm1 {k2}, zmmword ptr [rbx], 0x54", FC }, { "vrndscaleps zmm1, zmm2, {sae}, 0xF3", FX },
    { "vrndscalepd xmm1 {k1}, xmm2, 0x11", FX }, { "vrndscalepd zmm1 {k1}{z}, qword ptr [rbx]{1to8}, 0x7C", FC },
    { "vrndscalepd zmm1, zmm2, {sae}, 0x82", FX },
    { "vrndscaless xmm1 {k1}, xmm2, xmm3, 0x30", FX }, { "vrndscaless xmm1 {k1}{z}, xmm2, dword ptr [rbx], 0x4A", FC },
    { "vrndscaless xmm1, xmm2, xmm3, {sae}, 0xE5", FX },
    { "vrndscalesd xmm1 {k1}, xmm2, qword ptr [rbx], 0x61", FC }, { "vrndscalesd xmm1, xmm2, xmm3, {sae}, 0xBF", FX },
    // ---- vreduce (AVX-512DQ) ----
    { "vreduceps xmm1 {k1}, xmm2, 0x00", FX }, { "vreduceps ymm1 {k1}{z}, dword ptr [rbx]{1to8}, 0x39", FC },
    { "vreduceps zmm1 {k2}, zmmword ptr [rbx], 0x74", FC }, { "vreduceps zmm1, zmm2, {sae}, 0xC2", FX },
    { "vreducepd xmm1 {k1}, xmm2, 0x21", FX }, { "vreducepd zmm1 {k1}{z}, qword ptr [rbx]{1to8}, 0x9C", FC },
    { "vreducepd zmm1, zmm2, {sae}, 0xF3", FX },
    { "vreducess xmm1 {k1}, xmm2, xmm3, 0x10", FX }, { "vreducess xmm1 {k1}{z}, xmm2, dword ptr [rbx], 0x5B", FC },
    { "vreducess xmm1, xmm2, xmm3, {sae}, 0xA4", FX },
    { "vreducesd xmm1 {k1}, xmm2, qword ptr [rbx], 0x42", FC }, { "vreducesd xmm1, xmm2, xmm3, {sae}, 0x8D", FX },
    // ---- vrange (AVX-512DQ) ----
    { "vrangeps xmm1 {k1}, xmm2, xmm3, 0x00", FX }, { "vrangeps ymm1 {k1}{z}, ymm2, dword ptr [rbx]{1to8}, 0x05", FC },
    { "vrangeps zmm1 {k2}, zmm2, zmmword ptr [rbx], 0x6A", FC }, { "vrangeps zmm1, zmm2, zmm3, {sae}, 0x0F", FX },
    { "vrangepd xmm1 {k1}, xmm2, xmm3, 0x03", FX }, { "vrangepd zmm1 {k1}{z}, zmm2, qword ptr [rbx]{1to8}, 0x0C", FC },
    { "vrangepd zmm1, zmm2, zmm3, {sae}, 0x06", FX },
    { "vrangess xmm1 {k1}, xmm2, xmm3, 0x01", FX }, { "vrangess xmm1 {k1}{z}, xmm2, dword ptr [rbx], 0x0E", FC },
    { "vrangess xmm1, xmm2, xmm3, {sae}, 0x09", FX },
    { "vrangesd xmm1 {k1}, xmm2, qword ptr [rbx], 0x07", FC }, { "vrangesd xmm1, xmm2, xmm3, {sae}, 0x0B", FX },
    // ---- vscalef ----
    { "vscalefps xmm1 {k1}, xmm2, xmm3", FX }, { "vscalefps ymm1 {k1}{z}, ymm2, dword ptr [rbx]{1to8}", FC },
    { "vscalefps zmm1 {k2}, zmm2, zmmword ptr [rbx]", FC }, { "vscalefps zmm1, zmm2, zmm3, {rd-sae}", F },
    { "vscalefpd xmm1 {k1}, xmm2, xmm3", FX }, { "vscalefpd zmm1 {k1}{z}, zmm2, qword ptr [rbx]{1to8}", FC },
    { "vscalefpd zmm1, zmm2, zmm3, {ru-sae}", FX },
    { "vscalefss xmm1 {k1}, xmm2, xmm3", FX }, { "vscalefss xmm1 {k1}{z}, xmm2, dword ptr [rbx]", FC },
    { "vscalefss xmm1, xmm2, xmm3, {rz-sae}", F },
    { "vscalefsd xmm1 {k1}, xmm2, qword ptr [rbx]", FC }, { "vscalefsd xmm1, xmm2, xmm3, {rn-sae}", FX },
    // ---- vfixupimm ----
    { "vfixupimmps xmm1 {k1}, xmm2, xmm3, 0x00", FX }, { "vfixupimmps ymm1 {k1}{z}, ymm2, dword ptr [rbx]{1to8}, 0xFF", FC },
    { "vfixupimmps zmm1 {k2}, zmm2, zmmword ptr [rbx], 0x55", FC }, { "vfixupimmps zmm1, zmm2, zmm3, {sae}, 0xAA", FX },
    { "vfixupimmpd xmm1 {k1}, xmm2, xmm3, 0x33", FX }, { "vfixupimmpd zmm1 {k1}{z}, zmm2, qword ptr [rbx]{1to8}, 0xFF", FC },
    { "vfixupimmpd zmm1, zmm2, zmm3, {sae}, 0xCC", FX },
    { "vfixupimmss xmm1 {k1}, xmm2, xmm3, 0xFF", FX }, { "vfixupimmss xmm1 {k1}{z}, xmm2, dword ptr [rbx], 0x5A", FC },
    { "vfixupimmss xmm1, xmm2, xmm3, {sae}, 0xFF", FX },
    { "vfixupimmsd xmm1 {k1}, xmm2, qword ptr [rbx], 0xA5", FC }, { "vfixupimmsd xmm1, xmm2, xmm3, {sae}, 0xFF", FX },
    // ---- vfpclass (AVX-512DQ) ----
    { "vfpclassps k1, xmm2, 0x20", F }, { "vfpclassps k1 {k2}, ymmword ptr [rbx], 0x55", FC },
    { "vfpclassps k3 {k4}, zmmword ptr [rbx], 0xAA", FC }, { "vfpclassps k5 {k6}, dword ptr [rbx]{1to16}, 0x60", FC },
    { "vfpclasspd k1, xmm2, 0x24", F }, { "vfpclasspd k1 {k2}, ymm2, 0x81", F },
    { "vfpclasspd k3 {k4}, zmmword ptr [rbx], 0x3C", FC }, { "vfpclasspd k5 {k6}, qword ptr [rbx]{1to8}, 0xFF", FC },
    { "vfpclassss k1, xmm2, 0xFF", F }, { "vfpclassss k1 {k2}, dword ptr [rbx], 0x65", FC },
    { "vfpclasssd k1, xmm2, 0x9A", F }, { "vfpclasssd k1 {k2}, qword ptr [rbx], 0xFF", FC },
};

}  // namespace

EMU_DIFF_REGISTER(s_avx_fp_512_forms);
