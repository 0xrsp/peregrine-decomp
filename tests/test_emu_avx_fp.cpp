// AVX / AVX-512 floating point of the emulator (src/emu/ops_avx_fp*.cpp): differential forms against the host CPU
// (tests/emu_diff.h), part 1: arithmetic, min / max, sqrt, rcp / rsqrt, round, horizontal ops, dot products, compares,
// comis. Every mnemonic in its VEX.128 / VEX.256 / EVEX.128 / 256 / 512 forms, register / memory / {1toN} sources,
// {k} merge and {z} masking, static rounding / {sae}, xmm16-31.
#include "emu_diff.h"
#include "test.h"

namespace {

constexpr u32 F = ED_FLOAT | ED_MXCSR;              // float specials, random rounding / DAZ / FTZ
constexpr u32 FX = F | ED_MXCSR_EXC;                // ... and unmasked exceptions (#XM compared)
constexpr u32 FC = FX | ED_CROSS;                   // ... and page-straddling memory (fault suppression)

const EdForm s_avx_fp_forms[] = {
    // ---- packed binary: VEX.128 / VEX.256 / EVEX ----
    { "vaddps xmm1, xmm2, xmm3", FX }, { "vaddps ymm1, ymm2, ymmword ptr [rbx]", FX },
    { "vaddps zmm1 {k1}, zmm2, zmm3", FX }, { "vaddps zmm1 {k2}{z}, zmm2, dword ptr [rbx]{1to16}", FC },
    { "vaddps zmm1, zmm2, zmm3, {rd-sae}", F }, { "vaddps xmm17 {k1}, xmm18, xmmword ptr [rbx]", FC },
    { "vaddps ymm30 {k3}{z}, ymm29, ymm1", FX }, { "vaddps zmm1 {k1}, zmm2, zmmword ptr [rbx]", FC },
    { "vaddpd xmm1, xmm2, xmmword ptr [rbx]", FX }, { "vaddpd ymm1, ymm2, ymm3", FX },
    { "vaddpd zmm1 {k1}{z}, zmm2, qword ptr [rbx]{1to8}", FC }, { "vaddpd zmm1, zmm2, zmm3, {ru-sae}", FX },
    { "vaddpd ymm1 {k1}, ymm2, ymm3", FX },
    { "vsubps xmm1, xmm2, xmm3", FX }, { "vsubps ymm1, ymm2, ymm3", FX }, { "vsubps zmm1 {k1}, zmm2, zmm3", FX },
    { "vsubps zmm1, zmm2, zmm3, {rz-sae}", F },
    { "vsubpd xmm1, xmm2, xmm3", FX }, { "vsubpd ymm1, ymm2, ymm3", FX },
    { "vsubpd zmm1 {k1}{z}, zmm2, zmmword ptr [rbx]", FC }, { "vsubpd xmm1 {k1}, xmm2, qword ptr [rbx]{1to2}", FC },
    { "vmulps xmm1, xmm2, xmm3", FX }, { "vmulps ymm1, ymm2, ymm3", FX }, { "vmulps zmm1 {k1}, zmm2, zmm3", FX },
    { "vmulps zmm1, zmm2, zmm3, {rn-sae}", F }, { "vmulps ymm1 {k1}{z}, ymm2, dword ptr [rbx]{1to8}", FX },
    { "vmulpd xmm1, xmm2, xmm3", FX }, { "vmulpd ymm1, ymm2, ymm3", FX }, { "vmulpd zmm1 {k1}, zmm2, zmm3", FX },
    { "vdivps xmm1, xmm2, xmm3", FX }, { "vdivps ymm1, ymm2, ymm3", FX }, { "vdivps zmm1 {k1}{z}, zmm2, zmm3", FX },
    { "vdivps zmm1, zmm2, zmm3, {rd-sae}", F },
    { "vdivpd xmm1, xmm2, xmm3", FX }, { "vdivpd ymm1, ymm2, ymm3", FX }, { "vdivpd zmm1 {k1}, zmm2, zmm3", FX },
    { "vdivpd zmm1, zmm2, zmm3, {rz-sae}", FX },
    { "vminps xmm1, xmm2, xmm3", FX }, { "vminps ymm1, ymm2, ymm3", FX }, { "vminps zmm1 {k1}, zmm2, zmm3", FX },
    { "vminps zmm1, zmm2, zmm3, {sae}", FX },
    { "vminpd xmm1, xmm2, xmm3", FX }, { "vminpd ymm1, ymm2, ymm3", FX }, { "vminpd zmm1 {k1}{z}, zmm2, zmm3", FX },
    { "vmaxps xmm1, xmm2, xmm3", FX }, { "vmaxps ymm1, ymm2, ymm3", FX }, { "vmaxps zmm1 {k1}, zmm2, zmm3", FX },
    { "vmaxpd xmm1, xmm2, xmm3", FX }, { "vmaxpd ymm1, ymm2, ymm3", FX }, { "vmaxpd zmm1 {k1}, zmm2, zmm3", FX },
    { "vmaxpd zmm1, zmm2, zmm3, {sae}", FX },
    // ---- VEX-only packed ----
    { "vhaddps xmm1, xmm2, xmm3", FX }, { "vhaddps ymm1, ymm2, ymmword ptr [rbx]", FX },
    { "vhaddpd xmm1, xmm2, xmm3", FX }, { "vhaddpd ymm1, ymm2, ymm3", FX },
    { "vhsubps xmm1, xmm2, xmm3", FX }, { "vhsubps ymm1, ymm2, ymm3", FX },
    { "vhsubpd xmm1, xmm2, xmm3", FX }, { "vhsubpd ymm1, ymm2, ymm3", FX },
    { "vaddsubps xmm1, xmm2, xmm3", FX }, { "vaddsubps ymm1, ymm2, ymm3", FX },
    { "vaddsubpd xmm1, xmm2, xmmword ptr [rbx]", FX }, { "vaddsubpd ymm1, ymm2, ymm3", FX },
    { "vrcpps xmm1, xmm2", FX }, { "vrcpps ymm1, ymmword ptr [rbx]", FX },
    { "vrsqrtps xmm1, xmm2", FX }, { "vrsqrtps ymm1, ymm2", FX },
    // ---- sqrt ----
    { "vsqrtps xmm1, xmm2", FX }, { "vsqrtps ymm1, ymm2", FX }, { "vsqrtps zmm1 {k1}, zmm2", FX },
    { "vsqrtps zmm1, zmm2, {rd-sae}", F }, { "vsqrtps xmm20 {k1}{z}, dword ptr [rbx]{1to4}", FX },
    { "vsqrtpd xmm1, xmmword ptr [rbx]", FX }, { "vsqrtpd ymm1, ymm2", FX }, { "vsqrtpd zmm1 {k1}{z}, zmm2", FX },
    { "vsqrtpd zmm1, zmm2, {ru-sae}", F },
    // ---- scalar ----
    { "vaddss xmm1, xmm2, xmm3", FX }, { "vaddss xmm1, xmm2, dword ptr [rbx]", FX },
    { "vaddss xmm1 {k1}, xmm2, xmm3", FX }, { "vaddss xmm1 {k1}{z}, xmm2, dword ptr [rbx]", FC },
    { "vaddss xmm1, xmm2, xmm3, {rd-sae}", FX }, { "vaddss xmm25 {k1}, xmm26, xmm27, {ru-sae}", FX },
    { "vaddsd xmm1, xmm2, xmm3", FX }, { "vaddsd xmm1 {k1}{z}, xmm2, qword ptr [rbx]", FC },
    { "vaddsd xmm1, xmm2, xmm3, {rz-sae}", F },
    { "vsubss xmm1, xmm2, xmm3", FX }, { "vsubss xmm1 {k1}, xmm2, xmm3", FX },
    { "vsubsd xmm1, xmm2, qword ptr [rbx]", FX }, { "vsubsd xmm1 {k1}, xmm2, xmm3, {rn-sae}", FX },
    { "vmulss xmm1, xmm2, xmm3", FX }, { "vmulss xmm1 {k1}{z}, xmm2, xmm3", FX },
    { "vmulsd xmm1, xmm2, xmm3", FX }, { "vmulsd xmm1 {k1}, xmm2, xmm3", FX },
    { "vdivss xmm1, xmm2, xmm3", FX }, { "vdivss xmm1 {k1}, xmm2, xmm3, {rd-sae}", FX },
    { "vdivsd xmm1, xmm2, xmm3", FX }, { "vdivsd xmm1 {k1}{z}, xmm2, qword ptr [rbx]", FX },
    { "vminss xmm1, xmm2, xmm3", FX }, { "vminss xmm1 {k1}, xmm2, xmm3, {sae}", FX },
    { "vminsd xmm1, xmm2, xmm3", FX }, { "vminsd xmm1 {k1}{z}, xmm2, xmm3", FX },
    { "vmaxss xmm1, xmm2, dword ptr [rbx]", FX }, { "vmaxss xmm1 {k1}, xmm2, xmm3", FX },
    { "vmaxsd xmm1, xmm2, xmm3", FX }, { "vmaxsd xmm1 {k1}, xmm2, xmm3, {sae}", FX },
    { "vsqrtss xmm1, xmm2, xmm3", FX }, { "vsqrtss xmm1 {k1}, xmm2, dword ptr [rbx]", FX },
    { "vsqrtss xmm1, xmm2, xmm3, {ru-sae}", F },
    { "vsqrtsd xmm1, xmm2, xmm3", FX }, { "vsqrtsd xmm1 {k1}{z}, xmm2, xmm3, {rz-sae}", F },
    { "vrcpss xmm1, xmm2, xmm3", FX }, { "vrcpss xmm1, xmm2, dword ptr [rbx]", FX },
    { "vrsqrtss xmm1, xmm2, xmm3", FX },
    // ---- round ----
    { "vroundps xmm1, xmm2, 0", FX }, { "vroundps xmm1, xmm2, 1", FX }, { "vroundps ymm1, ymm2, 2", FX },
    { "vroundps ymm1, ymmword ptr [rbx], 3", FX }, { "vroundps ymm1, ymm2, 4", FX }, { "vroundps xmm1, xmm2, 9", FX },
    { "vroundps ymm1, ymm2, 0xC", FX },
    { "vroundpd xmm1, xmm2, 0", FX }, { "vroundpd ymm1, ymm2, 0xB", FX }, { "vroundpd ymm1, ymm2, 0x4", FX },
    { "vroundss xmm1, xmm2, xmm3, 1", FX }, { "vroundss xmm1, xmm2, dword ptr [rbx], 0xA", FX },
    { "vroundsd xmm1, xmm2, xmm3, 4", FX }, { "vroundsd xmm1, xmm2, xmm3, 0xF", FX },
    // ---- dot products ----
    { "vdpps xmm1, xmm2, xmm3, 0xFF", FX }, { "vdpps xmm1, xmm2, xmm3, 0x5A", FX },
    { "vdpps ymm1, ymm2, ymm3, 0xF1", FX }, { "vdpps ymm1, ymm2, ymmword ptr [rbx], 0x37", FX },
    { "vdppd xmm1, xmm2, xmm3, 0x33", FX }, { "vdppd xmm1, xmm2, xmmword ptr [rbx], 0x12", FX },
    // ---- compares ----
    { "vcmpps xmm1, xmm2, xmm3, 0", FX }, { "vcmpps xmm1, xmm2, xmm3, 1", FX }, { "vcmpps ymm1, ymm2, ymm3, 9", FX },
    { "vcmpps ymm1, ymm2, ymmword ptr [rbx], 0x13", FX }, { "vcmpps xmm1, xmm2, xmm3, 0x1E", FX },
    { "vcmpps ymm1, ymm2, ymm3, 0xB", FX }, { "vcmpps xmm1, xmm2, xmm3, 0x1F", FX },
    { "vcmppd xmm1, xmm2, xmm3, 4", FX }, { "vcmppd ymm1, ymm2, ymm3, 0x15", FX }, { "vcmppd ymm1, ymm2, ymm3, 0xD", FX },
    { "vcmpss xmm1, xmm2, xmm3, 2", FX }, { "vcmpss xmm1, xmm2, dword ptr [rbx], 0x18", FX },
    { "vcmpsd xmm1, xmm2, xmm3, 0xE", FX }, { "vcmpsd xmm1, xmm2, qword ptr [rbx], 0x11", FX },
    { "vcmpps k1, zmm2, zmm3, 0", FX }, { "vcmpps k1 {k2}, zmm2, zmm3, 0x1D", FX },
    { "vcmpps k3, ymm2, dword ptr [rbx]{1to8}, 6", FC }, { "vcmpps k1 {k2}, xmm2, xmm3, 0x16", FX },
    { "vcmpps k1 {k2}, zmm2, zmmword ptr [rbx], 2", FC },
    { "vcmpps k1, zmm2, zmm3, {sae}, 0x11", FX }, { "vcmpps k7, xmm20, xmm21, 0xC", FX },
    { "vcmppd k1, zmm2, zmm3, 3", FX }, { "vcmppd k1 {k2}, ymm2, ymmword ptr [rbx], 0x1A", FC },
    { "vcmppd k1, xmm2, qword ptr [rbx]{1to2}, 0x7", FX }, { "vcmppd k1, zmm2, zmm3, {sae}, 1", FX },
    { "vcmpss k1, xmm2, xmm3, 0x12", FX }, { "vcmpss k1 {k2}, xmm2, dword ptr [rbx], 5", FC },
    { "vcmpss k1, xmm2, xmm3, {sae}, 0x19", FX },
    { "vcmpsd k1, xmm2, xmm3, 0", FX }, { "vcmpsd k1 {k2}, xmm22, xmm23, 0x1E", FX },
    // ---- comis ----
    { "vcomiss xmm1, xmm2", FX }, { "vcomiss xmm1, dword ptr [rbx]", FX }, { "vcomiss xmm17, xmm2, {sae}", FX },
    { "vucomiss xmm1, xmm2", FX }, { "vucomiss xmm1, xmm2, {sae}", FX },
    { "vcomisd xmm1, xmm2", FX }, { "vcomisd xmm1, xmm18, {sae}", FX },
    { "vucomisd xmm1, qword ptr [rbx]", FX }, { "vucomisd xmm30, xmm31, {sae}", FX },
};

}  // namespace

EMU_DIFF_REGISTER(s_avx_fp_forms);
