// VEX / EVEX packed integer and logical instructions of the emulator (src/emu/ops_avx_int.cpp, the VEX string compares
// in ops_sse_str.cpp): differential forms against the host CPU (tests/emu_diff.h) for every mnemonic and encoding
// class (VEX.128 / 256, EVEX.128 / 256 / 512, {k} / {z}, {1toN}, xmm16-31, opmask destinations, imm8 predicates),
// and unit tests for the forms a Zen 4 host lacks (VEX AVX-VNNI / AVX-IFMA: #UD natively, so the differential
// harness only notes them).
#include "emu_diff.h"
#include "test.h"
#include "arch/asm.h"
#include "emu/cpuid.h"
#include "emu/emu.h"
#include <stdio.h>
#include <string.h>

namespace {

// Masked memory forms straddle the guard page in half the iterations: whether the instruction suppresses faults of
// masked-off elements (most) or reads the whole operand (the SDM's NF exception classes) shows up as a fault mismatch.
constexpr u32 X = ED_CROSS;

const EdForm s_avx_int_forms[] = {
    { "vpand xmm1, xmm2, xmm3" },
    { "vpand ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpandn xmm1, xmm2, xmm3" },
    { "vpandn ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpor xmm1, xmm2, xmm3" },
    { "vpor ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpxor xmm1, xmm2, xmm3" },
    { "vpxor ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpandd zmm1 {k1}, zmm2, zmm3" },
    { "vpandd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpandd xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpandd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpandnd zmm1 {k1}, zmm2, zmm3" },
    { "vpandnd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpandnd xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpandnd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpord zmm1 {k1}, zmm2, zmm3" },
    { "vpord zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpord xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpord ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpxord zmm1 {k1}, zmm2, zmm3" },
    { "vpxord zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpxord xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpxord ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpandq zmm1 {k1}, zmm2, zmm3" },
    { "vpandq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpandq xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpandq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpandnq zmm1 {k1}, zmm2, zmm3" },
    { "vpandnq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpandnq xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpandnq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vporq zmm1 {k1}, zmm2, zmm3" },
    { "vporq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vporq xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vporq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpxorq zmm1 {k1}, zmm2, zmm3" },
    { "vpxorq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpxorq xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpxorq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vandps xmm1, xmm2, xmm3" },
    { "vandps ymm4, ymm5, ymmword ptr [rbx]" },
    { "vandps zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vandps ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vandnps xmm1, xmm2, xmm3" },
    { "vandnps ymm4, ymm5, ymmword ptr [rbx]" },
    { "vandnps zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vandnps ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vorps xmm1, xmm2, xmm3" },
    { "vorps ymm4, ymm5, ymmword ptr [rbx]" },
    { "vorps zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vorps ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vxorps xmm1, xmm2, xmm3" },
    { "vxorps ymm4, ymm5, ymmword ptr [rbx]" },
    { "vxorps zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vxorps ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vandpd xmm1, xmm2, xmm3" },
    { "vandpd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vandpd zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vandpd ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vandnpd xmm1, xmm2, xmm3" },
    { "vandnpd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vandnpd zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vandnpd ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vorpd xmm1, xmm2, xmm3" },
    { "vorpd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vorpd zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vorpd ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vxorpd xmm1, xmm2, xmm3" },
    { "vxorpd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vxorpd zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vxorpd ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpternlogd zmm1 {k1}, zmm2, zmm3, 0x96" },
    { "vpternlogd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}, 0xE8", X },
    { "vpternlogd xmm17 {k3}, xmm20, xmmword ptr [rsi], 0x00", X },
    { "vpternlogd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}, 0xFF", X },
    { "vpternlogd zmm1, zmm2, zmm3, 0xCA" },
    { "vpternlogd zmm1, zmm2, zmm3, 0x3C" },
    { "vpternlogq zmm1 {k1}, zmm2, zmm3, 0x96" },
    { "vpternlogq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}, 0x81", X },
    { "vpternlogq xmm17 {k3}, xmm20, xmmword ptr [rsi], 0x6A", X },
    { "vpternlogq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}, 0x1E", X },
    { "vpaddb xmm1, xmm2, xmm3" },
    { "vpaddb ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpaddb zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpaddb ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpaddw xmm1, xmm2, xmm3" },
    { "vpaddw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpaddw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpaddw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpsubb xmm1, xmm2, xmm3" },
    { "vpsubb ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsubb zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpsubb ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpsubw xmm1, xmm2, xmm3" },
    { "vpsubw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsubw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpsubw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpaddsb xmm1, xmm2, xmm3" },
    { "vpaddsb ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpaddsb zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpaddsb ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpaddsw xmm1, xmm2, xmm3" },
    { "vpaddsw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpaddsw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpaddsw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpaddusb xmm1, xmm2, xmm3" },
    { "vpaddusb ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpaddusb zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpaddusb ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpaddusw xmm1, xmm2, xmm3" },
    { "vpaddusw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpaddusw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpaddusw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpsubsb xmm1, xmm2, xmm3" },
    { "vpsubsb ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsubsb zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpsubsb ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpsubsw xmm1, xmm2, xmm3" },
    { "vpsubsw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsubsw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpsubsw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpsubusb xmm1, xmm2, xmm3" },
    { "vpsubusb ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsubusb zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpsubusb ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpsubusw xmm1, xmm2, xmm3" },
    { "vpsubusw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsubusw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpsubusw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpavgb xmm1, xmm2, xmm3" },
    { "vpavgb ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpavgb zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpavgb ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpavgw xmm1, xmm2, xmm3" },
    { "vpavgw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpavgw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpavgw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpaddd xmm1, xmm2, xmm3" },
    { "vpaddd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpaddd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpaddd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpsubd xmm1, xmm2, xmm3" },
    { "vpsubd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsubd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpsubd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpaddq xmm1, xmm2, xmm3" },
    { "vpaddq ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpaddq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpaddq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpsubq xmm1, xmm2, xmm3" },
    { "vpsubq ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsubq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpsubq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpcmpeqb xmm1, xmm2, xmm3" },
    { "vpcmpeqb ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpcmpeqb xmm6, xmm7, xmm7" },
    { "vpcmpeqb k1 {k2}, zmm2, zmm3" },
    { "vpcmpeqb k3 {k4}, zmm5, zmmword ptr [rbx]", X },
    { "vpcmpeqb k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vpcmpeqb k7, ymm25, ymm16" },
    { "vpcmpeqb k1, zmm4, zmm4" },
    { "vpcmpeqw xmm1, xmm2, xmm3" },
    { "vpcmpeqw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpcmpeqw xmm6, xmm7, xmm7" },
    { "vpcmpeqw k1 {k2}, zmm2, zmm3" },
    { "vpcmpeqw k3 {k4}, zmm5, zmmword ptr [rbx]", X },
    { "vpcmpeqw k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vpcmpeqw k7, ymm25, ymm16" },
    { "vpcmpeqw k1, zmm4, zmm4" },
    { "vpcmpgtb xmm1, xmm2, xmm3" },
    { "vpcmpgtb ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpcmpgtb k1 {k2}, zmm2, zmm3" },
    { "vpcmpgtb k3 {k4}, zmm5, zmmword ptr [rbx]", X },
    { "vpcmpgtb k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vpcmpgtb k7, ymm25, ymm16" },
    { "vpcmpgtw xmm1, xmm2, xmm3" },
    { "vpcmpgtw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpcmpgtw k1 {k2}, zmm2, zmm3" },
    { "vpcmpgtw k3 {k4}, zmm5, zmmword ptr [rbx]", X },
    { "vpcmpgtw k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vpcmpgtw k7, ymm25, ymm16" },
    { "vpcmpeqd xmm1, xmm2, xmm3" },
    { "vpcmpeqd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpcmpeqd xmm6, xmm7, xmm7" },
    { "vpcmpeqd k1 {k2}, zmm2, zmm3" },
    { "vpcmpeqd k3 {k4}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpcmpeqd k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vpcmpeqd k7, ymm25, dword ptr [rcx]{1to8}" },
    { "vpcmpeqd k1, zmm4, zmm4" },
    { "vpcmpgtd xmm1, xmm2, xmm3" },
    { "vpcmpgtd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpcmpgtd k1 {k2}, zmm2, zmm3" },
    { "vpcmpgtd k3 {k4}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpcmpgtd k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vpcmpgtd k7, ymm25, dword ptr [rcx]{1to8}" },
    { "vpcmpeqq xmm1, xmm2, xmm3" },
    { "vpcmpeqq ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpcmpeqq xmm6, xmm7, xmm7" },
    { "vpcmpeqq k1 {k2}, zmm2, zmm3" },
    { "vpcmpeqq k3 {k4}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpcmpeqq k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vpcmpeqq k7, ymm25, qword ptr [rcx]{1to4}" },
    { "vpcmpeqq k1, zmm4, zmm4" },
    { "vpcmpgtq xmm1, xmm2, xmm3" },
    { "vpcmpgtq ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpcmpgtq k1 {k2}, zmm2, zmm3" },
    { "vpcmpgtq k3 {k4}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpcmpgtq k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vpcmpgtq k7, ymm25, qword ptr [rcx]{1to4}" },
    { "vpcmpb k1 {k2}, zmm2, zmm3, 1" },
    { "vpcmpb k3 {k4}, zmm5, zmmword ptr [rbx], 6", X },
    { "vpcmpb k5 {k6}, xmm17, xmmword ptr [rsi], 1", X },
    { "vpcmpb k7, ymm25, ymm16, 6" },
    { "vpcmpb k4, zmm6, zmm6, 1" },
    { "vpcmpw k1 {k2}, zmm2, zmm3, 1" },
    { "vpcmpw k3 {k4}, zmm5, zmmword ptr [rbx], 6", X },
    { "vpcmpw k5 {k6}, xmm17, xmmword ptr [rsi], 1", X },
    { "vpcmpw k7, ymm25, ymm16, 6" },
    { "vpcmpw k4, zmm6, zmm6, 1" },
    { "vpcmpub k1 {k2}, zmm2, zmm3, 1" },
    { "vpcmpub k3 {k4}, zmm5, zmmword ptr [rbx], 6", X },
    { "vpcmpub k5 {k6}, xmm17, xmmword ptr [rsi], 1", X },
    { "vpcmpub k7, ymm25, ymm16, 6" },
    { "vpcmpub k4, zmm6, zmm6, 1" },
    { "vpcmpuw k1 {k2}, zmm2, zmm3, 1" },
    { "vpcmpuw k3 {k4}, zmm5, zmmword ptr [rbx], 6", X },
    { "vpcmpuw k5 {k6}, xmm17, xmmword ptr [rsi], 1", X },
    { "vpcmpuw k7, ymm25, ymm16, 6" },
    { "vpcmpuw k4, zmm6, zmm6, 1" },
    { "vpcmpd k1 {k2}, zmm2, zmm3, 0" },
    { "vpcmpd k3 {k4}, zmm5, dword ptr [rbx]{1to16}, 1", X },
    { "vpcmpd k5 {k6}, xmm17, xmmword ptr [rsi], 2", X },
    { "vpcmpd k7, ymm25, dword ptr [rcx]{1to8}, 3" },
    { "vpcmpd k1 {k2}, zmm2, zmm3, 4" },
    { "vpcmpd k1 {k2}, zmm2, zmm3, 5" },
    { "vpcmpd k1 {k2}, zmm2, zmm3, 6" },
    { "vpcmpd k1 {k2}, zmm2, zmm3, 7" },
    { "vpcmpd k4, zmm6, zmm6, 0" },
    { "vpcmpud k1 {k2}, zmm2, zmm3, 0" },
    { "vpcmpud k3 {k4}, zmm5, dword ptr [rbx]{1to16}, 1", X },
    { "vpcmpud k5 {k6}, xmm17, xmmword ptr [rsi], 2", X },
    { "vpcmpud k7, ymm25, dword ptr [rcx]{1to8}, 3" },
    { "vpcmpud k1 {k2}, zmm2, zmm3, 4" },
    { "vpcmpud k1 {k2}, zmm2, zmm3, 5" },
    { "vpcmpud k1 {k2}, zmm2, zmm3, 6" },
    { "vpcmpud k1 {k2}, zmm2, zmm3, 7" },
    { "vpcmpud k4, zmm6, zmm6, 0" },
    { "vpcmpq k1 {k2}, zmm2, zmm3, 2" },
    { "vpcmpq k3 {k4}, zmm5, qword ptr [rbx]{1to8}, 5", X },
    { "vpcmpq k5 {k6}, xmm17, xmmword ptr [rsi], 2", X },
    { "vpcmpq k7, ymm25, qword ptr [rcx]{1to4}, 5" },
    { "vpcmpq k4, zmm6, zmm6, 2" },
    { "vpcmpuq k1 {k2}, zmm2, zmm3, 2" },
    { "vpcmpuq k3 {k4}, zmm5, qword ptr [rbx]{1to8}, 5", X },
    { "vpcmpuq k5 {k6}, xmm17, xmmword ptr [rsi], 2", X },
    { "vpcmpuq k7, ymm25, qword ptr [rcx]{1to4}, 5" },
    { "vpcmpuq k4, zmm6, zmm6, 2" },
    { "vptestmb k1 {k2}, zmm2, zmm3" },
    { "vptestmb k3 {k4}, zmm5, zmmword ptr [rbx]", X },
    { "vptestmb k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vptestmb k7, ymm25, ymm16" },
    { "vptestmw k1 {k2}, zmm2, zmm3" },
    { "vptestmw k3 {k4}, zmm5, zmmword ptr [rbx]", X },
    { "vptestmw k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vptestmw k7, ymm25, ymm16" },
    { "vptestnmb k1 {k2}, zmm2, zmm3" },
    { "vptestnmb k3 {k4}, zmm5, zmmword ptr [rbx]", X },
    { "vptestnmb k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vptestnmb k7, ymm25, ymm16" },
    { "vptestnmw k1 {k2}, zmm2, zmm3" },
    { "vptestnmw k3 {k4}, zmm5, zmmword ptr [rbx]", X },
    { "vptestnmw k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vptestnmw k7, ymm25, ymm16" },
    { "vptestmd k1 {k2}, zmm2, zmm3" },
    { "vptestmd k3 {k4}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vptestmd k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vptestmd k7, ymm25, dword ptr [rcx]{1to8}" },
    { "vptestnmd k1 {k2}, zmm2, zmm3" },
    { "vptestnmd k3 {k4}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vptestnmd k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vptestnmd k7, ymm25, dword ptr [rcx]{1to8}" },
    { "vptestmq k1 {k2}, zmm2, zmm3" },
    { "vptestmq k3 {k4}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vptestmq k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vptestmq k7, ymm25, qword ptr [rcx]{1to4}" },
    { "vptestnmq k1 {k2}, zmm2, zmm3" },
    { "vptestnmq k3 {k4}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vptestnmq k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vptestnmq k7, ymm25, qword ptr [rcx]{1to4}" },
    { "vpmullw xmm1, xmm2, xmm3" },
    { "vpmullw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpmullw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpmullw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpmulhw xmm1, xmm2, xmm3" },
    { "vpmulhw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpmulhw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpmulhw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpmulhuw xmm1, xmm2, xmm3" },
    { "vpmulhuw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpmulhuw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpmulhuw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpmulhrsw xmm1, xmm2, xmm3" },
    { "vpmulhrsw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpmulhrsw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpmulhrsw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpmaddwd xmm1, xmm2, xmm3" },
    { "vpmaddwd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpmaddwd zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpmaddwd ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpmaddubsw xmm1, xmm2, xmm3" },
    { "vpmaddubsw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpmaddubsw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpmaddubsw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpmulld xmm1, xmm2, xmm3" },
    { "vpmulld ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpmulld zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpmulld ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpmuludq xmm1, xmm2, xmm3" },
    { "vpmuludq ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpmuludq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpmuludq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpmuldq xmm1, xmm2, xmm3" },
    { "vpmuldq ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpmuldq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpmuldq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpmullq zmm1 {k1}, zmm2, zmm3" },
    { "vpmullq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpmullq xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpmullq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpmadd52luq xmm1, xmm2, xmm3" },
    { "vpmadd52luq xmm4, xmm5, xmmword ptr [rbx]" },
    { "vpmadd52luq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpmadd52luq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpmadd52huq xmm1, xmm2, xmm3" },
    { "vpmadd52huq xmm4, xmm5, xmmword ptr [rbx]" },
    { "vpmadd52huq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpmadd52huq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpdpbusd xmm1, xmm2, xmm3" },
    { "vpdpbusd xmm4, xmm5, xmmword ptr [rbx]" },
    { "vpdpbusd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpdpbusd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpdpbusds xmm1, xmm2, xmm3" },
    { "vpdpbusds xmm4, xmm5, xmmword ptr [rbx]" },
    { "vpdpbusds zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpdpbusds ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpdpwssd xmm1, xmm2, xmm3" },
    { "vpdpwssd xmm4, xmm5, xmmword ptr [rbx]" },
    { "vpdpwssd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpdpwssd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpdpwssds xmm1, xmm2, xmm3" },
    { "vpdpwssds xmm4, xmm5, xmmword ptr [rbx]" },
    { "vpdpwssds zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpdpwssds ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpsadbw xmm1, xmm2, xmm3" },
    { "vpsadbw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsadbw zmm4, zmm5, zmmword ptr [rbx]" },
    { "vpsadbw ymm25, ymm31, ymm16" },
    { "vmpsadbw xmm1, xmm2, xmm3, 0x00" },
    { "vmpsadbw ymm4, ymm5, ymmword ptr [rbx], 0x05" },
    { "vdbpsadbw zmm1 {k1}, zmm2, zmm3, 0x00" },
    { "vdbpsadbw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx], 0xE4", X },
    { "vdbpsadbw xmm17 {k3}, xmm20, xmmword ptr [rsi], 0x1B", X },
    { "vdbpsadbw ymm25 {k4}{z}, ymm31, ymm16, 0x93" },
    { "vphaddw xmm1, xmm2, xmm3" },
    { "vphaddw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vphaddd xmm1, xmm2, xmm3" },
    { "vphaddd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vphaddsw xmm1, xmm2, xmm3" },
    { "vphaddsw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vphsubw xmm1, xmm2, xmm3" },
    { "vphsubw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vphsubd xmm1, xmm2, xmm3" },
    { "vphsubd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vphsubsw xmm1, xmm2, xmm3" },
    { "vphsubsw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsignb xmm1, xmm2, xmm3" },
    { "vpsignb ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsignw xmm1, xmm2, xmm3" },
    { "vpsignw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsignd xmm1, xmm2, xmm3" },
    { "vpsignd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vphminposuw xmm1, xmm2" },
    { "vphminposuw xmm4, xmmword ptr [rbx]" },
    { "vpminub xmm1, xmm2, xmm3" },
    { "vpminub ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpminub zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpminub ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpmaxub xmm1, xmm2, xmm3" },
    { "vpmaxub ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpmaxub zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpmaxub ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpminsb xmm1, xmm2, xmm3" },
    { "vpminsb ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpminsb zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpminsb ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpmaxsb xmm1, xmm2, xmm3" },
    { "vpmaxsb ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpmaxsb zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpmaxsb ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpminuw xmm1, xmm2, xmm3" },
    { "vpminuw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpminuw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpminuw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpmaxuw xmm1, xmm2, xmm3" },
    { "vpmaxuw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpmaxuw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpmaxuw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpminsw xmm1, xmm2, xmm3" },
    { "vpminsw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpminsw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpminsw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpmaxsw xmm1, xmm2, xmm3" },
    { "vpmaxsw ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpmaxsw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpmaxsw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpminud xmm1, xmm2, xmm3" },
    { "vpminud ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpminud zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpminud ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpmaxud xmm1, xmm2, xmm3" },
    { "vpmaxud ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpmaxud zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpmaxud ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpminsd xmm1, xmm2, xmm3" },
    { "vpminsd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpminsd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpminsd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpmaxsd xmm1, xmm2, xmm3" },
    { "vpmaxsd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpmaxsd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpmaxsd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpminuq zmm1 {k1}, zmm2, zmm3" },
    { "vpminuq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpminuq xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpminuq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpmaxuq zmm1 {k1}, zmm2, zmm3" },
    { "vpmaxuq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpmaxuq xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpmaxuq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpminsq zmm1 {k1}, zmm2, zmm3" },
    { "vpminsq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpminsq xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpminsq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpmaxsq zmm1 {k1}, zmm2, zmm3" },
    { "vpmaxsq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpmaxsq xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpmaxsq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpabsb xmm1, xmm2" },
    { "vpabsb ymm4, ymmword ptr [rbx]" },
    { "vpabsb zmm1 {k1}, zmm2" },
    { "vpabsb zmm4 {k2}{z}, zmmword ptr [rbx]", X },
    { "vpabsb xmm17 {k3}, xmmword ptr [rsi]", X },
    { "vpabsb ymm25 {k4}{z}, ymm16" },
    { "vpabsw xmm1, xmm2" },
    { "vpabsw ymm4, ymmword ptr [rbx]" },
    { "vpabsw zmm1 {k1}, zmm2" },
    { "vpabsw zmm4 {k2}{z}, zmmword ptr [rbx]", X },
    { "vpabsw xmm17 {k3}, xmmword ptr [rsi]", X },
    { "vpabsw ymm25 {k4}{z}, ymm16" },
    { "vpabsd xmm1, xmm2" },
    { "vpabsd ymm4, ymmword ptr [rbx]" },
    { "vpabsd zmm1 {k1}, zmm2" },
    { "vpabsd zmm4 {k2}{z}, dword ptr [rbx]{1to16}", X },
    { "vpabsd xmm17 {k3}, xmmword ptr [rsi]", X },
    { "vpabsd ymm25 {k4}{z}, dword ptr [rcx]{1to8}", X },
    { "vpabsq zmm1 {k1}, zmm2" },
    { "vpabsq zmm4 {k2}{z}, qword ptr [rbx]{1to8}", X },
    { "vpabsq xmm17 {k3}, xmmword ptr [rsi]", X },
    { "vpabsq ymm25 {k4}{z}, qword ptr [rcx]{1to4}", X },
    { "vpsllw xmm1, xmm2, xmm3" },
    { "vpsllw xmm1, xmm2, 1" },
    { "vpsllw ymm4, ymm5, 15" },
    { "vpsllw zmm4 {k2}{z}, zmm5, xmmword ptr [rbx]", X },
    { "vpsllw ymm25 {k4}, ymm31, xmm16" },
    { "vpsllw zmm1 {k1}, zmm2, 1" },
    { "vpsllw zmm4 {k2}{z}, zmmword ptr [rbx], 15", X },
    { "vpsllw xmm17 {k3}, xmmword ptr [rsi], 16", X },
    { "vpsllw ymm25, ymm16, 3" },
    { "vpsrlw xmm1, xmm2, xmm3" },
    { "vpsrlw xmm1, xmm2, 1" },
    { "vpsrlw ymm4, ymm5, 15" },
    { "vpsrlw zmm4 {k2}{z}, zmm5, xmmword ptr [rbx]", X },
    { "vpsrlw ymm25 {k4}, ymm31, xmm16" },
    { "vpsrlw zmm1 {k1}, zmm2, 1" },
    { "vpsrlw zmm4 {k2}{z}, zmmword ptr [rbx], 15", X },
    { "vpsrlw xmm17 {k3}, xmmword ptr [rsi], 16", X },
    { "vpsrlw ymm25, ymm16, 3" },
    { "vpsraw xmm1, xmm2, xmm3" },
    { "vpsraw xmm1, xmm2, 1" },
    { "vpsraw ymm4, ymm5, 15" },
    { "vpsraw zmm4 {k2}{z}, zmm5, xmmword ptr [rbx]", X },
    { "vpsraw ymm25 {k4}, ymm31, xmm16" },
    { "vpsraw zmm1 {k1}, zmm2, 1" },
    { "vpsraw zmm4 {k2}{z}, zmmword ptr [rbx], 15", X },
    { "vpsraw xmm17 {k3}, xmmword ptr [rsi], 16", X },
    { "vpsraw ymm25, ymm16, 3" },
    { "vpslld xmm1, xmm2, xmm3" },
    { "vpslld xmm1, xmm2, 1" },
    { "vpslld ymm4, ymm5, 31" },
    { "vpslld zmm4 {k2}{z}, zmm5, xmmword ptr [rbx]", X },
    { "vpslld ymm25 {k4}, ymm31, xmm16" },
    { "vpslld zmm1 {k1}, zmm2, 1" },
    { "vpslld zmm4 {k2}{z}, dword ptr [rbx]{1to16}, 31", X },
    { "vpslld xmm17 {k3}, xmmword ptr [rsi], 32", X },
    { "vpslld ymm25, dword ptr [rcx]{1to8}, 7" },
    { "vpsrld xmm1, xmm2, xmm3" },
    { "vpsrld xmm1, xmm2, 1" },
    { "vpsrld ymm4, ymm5, 31" },
    { "vpsrld zmm4 {k2}{z}, zmm5, xmmword ptr [rbx]", X },
    { "vpsrld ymm25 {k4}, ymm31, xmm16" },
    { "vpsrld zmm1 {k1}, zmm2, 1" },
    { "vpsrld zmm4 {k2}{z}, dword ptr [rbx]{1to16}, 31", X },
    { "vpsrld xmm17 {k3}, xmmword ptr [rsi], 32", X },
    { "vpsrld ymm25, dword ptr [rcx]{1to8}, 7" },
    { "vpsrad xmm1, xmm2, xmm3" },
    { "vpsrad xmm1, xmm2, 1" },
    { "vpsrad ymm4, ymm5, 31" },
    { "vpsrad zmm4 {k2}{z}, zmm5, xmmword ptr [rbx]", X },
    { "vpsrad ymm25 {k4}, ymm31, xmm16" },
    { "vpsrad zmm1 {k1}, zmm2, 1" },
    { "vpsrad zmm4 {k2}{z}, dword ptr [rbx]{1to16}, 31", X },
    { "vpsrad xmm17 {k3}, xmmword ptr [rsi], 32", X },
    { "vpsrad ymm25, dword ptr [rcx]{1to8}, 7" },
    { "vpsllq xmm1, xmm2, xmm3" },
    { "vpsllq xmm1, xmm2, 1" },
    { "vpsllq ymm4, ymm5, 63" },
    { "vpsllq zmm4 {k2}{z}, zmm5, xmmword ptr [rbx]", X },
    { "vpsllq ymm25 {k4}, ymm31, xmm16" },
    { "vpsllq zmm1 {k1}, zmm2, 1" },
    { "vpsllq zmm4 {k2}{z}, qword ptr [rbx]{1to8}, 63", X },
    { "vpsllq xmm17 {k3}, xmmword ptr [rsi], 64", X },
    { "vpsllq ymm25, qword ptr [rcx]{1to4}, 13" },
    { "vpsrlq xmm1, xmm2, xmm3" },
    { "vpsrlq xmm1, xmm2, 1" },
    { "vpsrlq ymm4, ymm5, 63" },
    { "vpsrlq zmm4 {k2}{z}, zmm5, xmmword ptr [rbx]", X },
    { "vpsrlq ymm25 {k4}, ymm31, xmm16" },
    { "vpsrlq zmm1 {k1}, zmm2, 1" },
    { "vpsrlq zmm4 {k2}{z}, qword ptr [rbx]{1to8}, 63", X },
    { "vpsrlq xmm17 {k3}, xmmword ptr [rsi], 64", X },
    { "vpsrlq ymm25, qword ptr [rcx]{1to4}, 13" },
    { "vpsraq zmm4 {k2}{z}, zmm5, xmmword ptr [rbx]", X },
    { "vpsraq ymm25 {k4}, ymm31, xmm16" },
    { "vpsraq zmm1 {k1}, zmm2, 1" },
    { "vpsraq zmm4 {k2}{z}, qword ptr [rbx]{1to8}, 63", X },
    { "vpsraq xmm17 {k3}, xmmword ptr [rsi], 200", X },
    { "vpsraq ymm25, qword ptr [rcx]{1to4}, 13" },
    { "vpslldq xmm1, xmm2, 5" },
    { "vpslldq ymm4, ymm5, 15" },
    { "vpslldq zmm1, zmm2, 5" },
    { "vpslldq zmm4, zmmword ptr [rbx], 15" },
    { "vpslldq xmm17, xmmword ptr [rsi], 0" },
    { "vpslldq ymm25, ymm31, 16" },
    { "vpsrldq xmm1, xmm2, 5" },
    { "vpsrldq ymm4, ymm5, 15" },
    { "vpsrldq zmm1, zmm2, 5" },
    { "vpsrldq zmm4, zmmword ptr [rbx], 15" },
    { "vpsrldq xmm17, xmmword ptr [rsi], 0" },
    { "vpsrldq ymm25, ymm31, 16" },
    { "vpsllvd xmm1, xmm2, xmm3" },
    { "vpsllvd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsllvd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpsllvd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpsrlvd xmm1, xmm2, xmm3" },
    { "vpsrlvd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsrlvd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpsrlvd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpsravd xmm1, xmm2, xmm3" },
    { "vpsravd ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsravd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpsravd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpsllvq xmm1, xmm2, xmm3" },
    { "vpsllvq ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsllvq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpsllvq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpsrlvq xmm1, xmm2, xmm3" },
    { "vpsrlvq ymm4, ymm5, ymmword ptr [rbx]" },
    { "vpsrlvq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpsrlvq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpsravq zmm1 {k1}, zmm2, zmm3" },
    { "vpsravq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpsravq xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpsravq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpsllvw zmm1 {k1}, zmm2, zmm3" },
    { "vpsllvw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpsllvw xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpsllvw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpsrlvw zmm1 {k1}, zmm2, zmm3" },
    { "vpsrlvw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpsrlvw xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpsrlvw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpsravw zmm1 {k1}, zmm2, zmm3" },
    { "vpsravw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpsravw xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpsravw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vprold zmm1 {k1}, zmm2, 0" },
    { "vprold zmm4 {k2}{z}, dword ptr [rbx]{1to16}, 1", X },
    { "vprold xmm17 {k3}, xmmword ptr [rsi], 31", X },
    { "vprold ymm25 {k4}{z}, dword ptr [rcx]{1to8}, 45", X },
    { "vprord zmm1 {k1}, zmm2, 0" },
    { "vprord zmm4 {k2}{z}, dword ptr [rbx]{1to16}, 1", X },
    { "vprord xmm17 {k3}, xmmword ptr [rsi], 31", X },
    { "vprord ymm25 {k4}{z}, dword ptr [rcx]{1to8}, 45", X },
    { "vprolq zmm1 {k1}, zmm2, 0" },
    { "vprolq zmm4 {k2}{z}, qword ptr [rbx]{1to8}, 1", X },
    { "vprolq xmm17 {k3}, xmmword ptr [rsi], 63", X },
    { "vprolq ymm25 {k4}{z}, qword ptr [rcx]{1to4}, 100", X },
    { "vprorq zmm1 {k1}, zmm2, 0" },
    { "vprorq zmm4 {k2}{z}, qword ptr [rbx]{1to8}, 1", X },
    { "vprorq xmm17 {k3}, xmmword ptr [rsi], 63", X },
    { "vprorq ymm25 {k4}{z}, qword ptr [rcx]{1to4}, 100", X },
    { "vprolvd zmm1 {k1}, zmm2, zmm3" },
    { "vprolvd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vprolvd xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vprolvd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vprorvd zmm1 {k1}, zmm2, zmm3" },
    { "vprorvd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vprorvd xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vprorvd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vprolvq zmm1 {k1}, zmm2, zmm3" },
    { "vprolvq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vprolvq xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vprolvq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vprorvq zmm1 {k1}, zmm2, zmm3" },
    { "vprorvq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vprorvq xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vprorvq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpshldw zmm1 {k1}, zmm2, zmm3, 0x00" },
    { "vpshldw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx], 0x01", X },
    { "vpshldw xmm17 {k3}, xmm20, xmmword ptr [rsi], 0x0F", X },
    { "vpshldw ymm25 {k4}{z}, ymm31, ymm16, 0x11" },
    { "vpshrdw zmm1 {k1}, zmm2, zmm3, 0x00" },
    { "vpshrdw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx], 0x01", X },
    { "vpshrdw xmm17 {k3}, xmm20, xmmword ptr [rsi], 0x0F", X },
    { "vpshrdw ymm25 {k4}{z}, ymm31, ymm16, 0x11" },
    { "vpshldd zmm1 {k1}, zmm2, zmm3, 0x00" },
    { "vpshldd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}, 0x01", X },
    { "vpshldd xmm17 {k3}, xmm20, xmmword ptr [rsi], 0x1F", X },
    { "vpshldd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}, 0x21", X },
    { "vpshrdd zmm1 {k1}, zmm2, zmm3, 0x00" },
    { "vpshrdd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}, 0x01", X },
    { "vpshrdd xmm17 {k3}, xmm20, xmmword ptr [rsi], 0x1F", X },
    { "vpshrdd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}, 0x21", X },
    { "vpshldq zmm1 {k1}, zmm2, zmm3, 0x00" },
    { "vpshldq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}, 0x01", X },
    { "vpshldq xmm17 {k3}, xmm20, xmmword ptr [rsi], 0x3F", X },
    { "vpshldq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}, 0x41", X },
    { "vpshrdq zmm1 {k1}, zmm2, zmm3, 0x00" },
    { "vpshrdq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}, 0x01", X },
    { "vpshrdq xmm17 {k3}, xmm20, xmmword ptr [rsi], 0x3F", X },
    { "vpshrdq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}, 0x41", X },
    { "vpshldvw zmm1 {k1}, zmm2, zmm3" },
    { "vpshldvw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpshldvw xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpshldvw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpshrdvw zmm1 {k1}, zmm2, zmm3" },
    { "vpshrdvw zmm4 {k2}{z}, zmm5, zmmword ptr [rbx]", X },
    { "vpshrdvw xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpshrdvw ymm25 {k4}{z}, ymm31, ymm16" },
    { "vpshldvd zmm1 {k1}, zmm2, zmm3" },
    { "vpshldvd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpshldvd xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpshldvd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpshrdvd zmm1 {k1}, zmm2, zmm3" },
    { "vpshrdvd zmm4 {k2}{z}, zmm5, dword ptr [rbx]{1to16}", X },
    { "vpshrdvd xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpshrdvd ymm25 {k4}{z}, ymm31, dword ptr [rcx]{1to8}", X },
    { "vpshldvq zmm1 {k1}, zmm2, zmm3" },
    { "vpshldvq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpshldvq xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpshldvq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpshrdvq zmm1 {k1}, zmm2, zmm3" },
    { "vpshrdvq zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpshrdvq xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpshrdvq ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vplzcntd zmm1 {k1}, zmm2" },
    { "vplzcntd zmm4 {k2}{z}, dword ptr [rbx]{1to16}", X },
    { "vplzcntd xmm17 {k3}, xmmword ptr [rsi]", X },
    { "vplzcntd ymm25 {k4}{z}, dword ptr [rcx]{1to8}", X },
    { "vpconflictd zmm1 {k1}, zmm2" },
    { "vpconflictd zmm4 {k2}{z}, dword ptr [rbx]{1to16}", X },
    { "vpconflictd xmm17 {k3}, xmmword ptr [rsi]", X },
    { "vpconflictd ymm25 {k4}{z}, dword ptr [rcx]{1to8}", X },
    { "vpopcntd zmm1 {k1}, zmm2" },
    { "vpopcntd zmm4 {k2}{z}, dword ptr [rbx]{1to16}", X },
    { "vpopcntd xmm17 {k3}, xmmword ptr [rsi]", X },
    { "vpopcntd ymm25 {k4}{z}, dword ptr [rcx]{1to8}", X },
    { "vplzcntq zmm1 {k1}, zmm2" },
    { "vplzcntq zmm4 {k2}{z}, qword ptr [rbx]{1to8}", X },
    { "vplzcntq xmm17 {k3}, xmmword ptr [rsi]", X },
    { "vplzcntq ymm25 {k4}{z}, qword ptr [rcx]{1to4}", X },
    { "vpconflictq zmm1 {k1}, zmm2" },
    { "vpconflictq zmm4 {k2}{z}, qword ptr [rbx]{1to8}", X },
    { "vpconflictq xmm17 {k3}, xmmword ptr [rsi]", X },
    { "vpconflictq ymm25 {k4}{z}, qword ptr [rcx]{1to4}", X },
    { "vpopcntq zmm1 {k1}, zmm2" },
    { "vpopcntq zmm4 {k2}{z}, qword ptr [rbx]{1to8}", X },
    { "vpopcntq xmm17 {k3}, xmmword ptr [rsi]", X },
    { "vpopcntq ymm25 {k4}{z}, qword ptr [rcx]{1to4}", X },
    { "vpopcntb zmm1 {k1}, zmm2" },
    { "vpopcntb zmm4 {k2}{z}, zmmword ptr [rbx]", X },
    { "vpopcntb xmm17 {k3}, xmmword ptr [rsi]", X },
    { "vpopcntb ymm25 {k4}{z}, ymm16" },
    { "vpopcntw zmm1 {k1}, zmm2" },
    { "vpopcntw zmm4 {k2}{z}, zmmword ptr [rbx]", X },
    { "vpopcntw xmm17 {k3}, xmmword ptr [rsi]", X },
    { "vpopcntw ymm25 {k4}{z}, ymm16" },
    { "vpshufbitqmb k1 {k2}, zmm2, zmm3" },
    { "vpshufbitqmb k3 {k4}, zmm5, zmmword ptr [rbx]", X },
    { "vpshufbitqmb k5 {k6}, xmm17, xmmword ptr [rsi]", X },
    { "vpshufbitqmb k7, ymm25, ymm16" },
    { "vpmultishiftqb zmm1 {k1}, zmm2, zmm3" },
    { "vpmultishiftqb zmm4 {k2}{z}, zmm5, qword ptr [rbx]{1to8}", X },
    { "vpmultishiftqb xmm17 {k3}, xmm20, xmmword ptr [rsi]", X },
    { "vpmultishiftqb ymm25 {k4}{z}, ymm31, qword ptr [rcx]{1to4}", X },
    { "vpcmpestri xmm1, xmm2, 0x00" },
    { "vpcmpestri xmm1, xmmword ptr [rbx], 0x0C" },
    { "vpcmpestri xmm1, xmm2, 0x18" },
    { "vpcmpestri xmm1, xmmword ptr [rbx], 0x44" },
    { "vpcmpestri xmm1, xmm2, 0x35" },
    { "vpcmpestri xmm1, xmmword ptr [rbx], 0x7D" },
    { "vpcmpestri xmm9, xmm14, 0x08" },
    { "vpcmpestrm xmm1, xmm2, 0x00" },
    { "vpcmpestrm xmm1, xmmword ptr [rbx], 0x0C" },
    { "vpcmpestrm xmm1, xmm2, 0x18" },
    { "vpcmpestrm xmm1, xmmword ptr [rbx], 0x44" },
    { "vpcmpestrm xmm1, xmm2, 0x35" },
    { "vpcmpestrm xmm1, xmmword ptr [rbx], 0x7D" },
    { "vpcmpestrm xmm9, xmm14, 0x08" },
    { "vpcmpistri xmm1, xmm2, 0x00" },
    { "vpcmpistri xmm1, xmmword ptr [rbx], 0x0C" },
    { "vpcmpistri xmm1, xmm2, 0x18" },
    { "vpcmpistri xmm1, xmmword ptr [rbx], 0x44" },
    { "vpcmpistri xmm1, xmm2, 0x35" },
    { "vpcmpistri xmm1, xmmword ptr [rbx], 0x7D" },
    { "vpcmpistri xmm9, xmm14, 0x08" },
    { "vpcmpistrm xmm1, xmm2, 0x00" },
    { "vpcmpistrm xmm1, xmmword ptr [rbx], 0x0C" },
    { "vpcmpistrm xmm1, xmm2, 0x18" },
    { "vpcmpistrm xmm1, xmmword ptr [rbx], 0x44" },
    { "vpcmpistrm xmm1, xmm2, 0x35" },
    { "vpcmpistrm xmm1, xmmword ptr [rbx], 0x7D" },
    { "vpcmpistrm xmm9, xmm14, 0x08" },
    { "db 0xC4, 0xE3, 0xF9, 0x61, 0xCA, 0x0C" },           // vpcmpestri xmm1, xmm2, 0x0C with VEX.W1 (rax / rdx)
    { "db 0xC4, 0xE3, 0xF9, 0x60, 0xCA, 0x45" },           // vpcmpestrm, VEX.W1
};

}  // namespace

EMU_DIFF_REGISTER(s_avx_int_forms);

// ---- VEX AVX-VNNI / AVX-IFMA: the host lacks them; check them against the EVEX forms (host-verified above) ----

namespace {

constexpr u64 CODE = 0x10000;

// The full model has AVX-VNNI but not AVX-IFMA: its leaves plus CPUID.(7,1):EAX[23].
EmuCpuidLeaf s_vint_leaves[64];
EmuCpuidModel s_vint_model;

const EmuCpuidModel* vint_model() {
    if (!s_vint_model.leaves) {
        const EmuCpuidModel* f = emu_cpuid_full();
        const u32 n = f->count < 64 ? f->count : 64;
        for (u32 i = 0; i < n; ++i) {
            s_vint_leaves[i] = f->leaves[i];
            if (f->leaves[i].leaf == 7 && f->leaves[i].subleaf == 1) s_vint_leaves[i].eax |= 1u << 23;
        }
        s_vint_model = *f;
        s_vint_model.name = "full + AVX-IFMA";
        s_vint_model.leaves = s_vint_leaves;
        s_vint_model.count = n;
    }
    return &s_vint_model;
}

bool vint_machine(Emu* e, const EmuCpuidModel* model) {
    if (!emu_init(e, nullptr)) return false;
    e->cpuid = model;
    return emu_mem_map(&e->mem, CODE, 0x1000, EMU_PROT_RX) == EMU_MEM_OK;
}

u8 vint_step(Emu* e, const u8* code, u32 len) {
    emu_blocks_flush(e);
    emu_mem_poke(&e->mem, CODE, code, len);
    e->cpu.rip = CODE;
    return emu_step(e);
}

u8 vint_step_asm(Emu* e, const char* text) {
    u8 buf[16];
    char err[128];
    const u32 n = asm_one(ARCH_X64, CODE, text, buf, sizeof(buf), err, sizeof(err));
    if (!n) {
        printf("  asm '%s': %s\n", text, err);
        return EMU_STOP_ERROR;
    }
    return vint_step(e, buf, n);
}

// VEX.128 / 256 encodings of "op xmm1 / ymm1, xmm2 / ymm2, xmm3 / ymm3" (map 0F38, 66).
void vex_rrr(u8 opcode, bool w, bool l256, u8 out[5]) {
    out[0] = 0xC4;
    out[1] = 0xE2;
    out[2] = (u8)((w ? 0x80 : 0) | (0xD << 3) | (l256 ? 4 : 0) | 1);     // vvvv = ~2
    out[3] = opcode;
    out[4] = 0xCB;
}

struct VintRng {
    u64 s;
    u64 next() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s * 0x2545F4914F6CDD1Dull;
    }
};

void put_q(Emu* e, u32 reg, const EmuZmm& v) { emu_vreg_put(&e->cpu, reg, &v, 64); }

}  // namespace

TEST(test_emu_avx_int_vex_vnni_ifma, "emu: VEX AVX-VNNI / AVX-IFMA vs the EVEX forms") {
    Emu e;
    CHECK(vint_machine(&e, vint_model()));
    struct Op {
        const char* name;
        u8 opcode;
        bool w;
    };
    static const Op ops[] = {
        { "vpdpbusd", 0x50, false }, { "vpdpbusds", 0x51, false }, { "vpdpwssd", 0x52, false },
        { "vpdpwssds", 0x53, false }, { "vpmadd52luq", 0xB4, true }, { "vpmadd52huq", 0xB5, true },
    };
    VintRng rng = { 0xA5A5F00D1234ull };
    u32 bad = 0;
    for (const Op& op : ops)
        for (u32 l = 0; l < 2; ++l)
            for (u32 it = 0; it < 200; ++it) {
                EmuZmm in[3];
                for (u32 r = 0; r < 3; ++r)
                    for (u32 q = 0; q < 8; ++q) {
                        u64 v = rng.next();
                        if ((rng.next() & 7) == 0) v = (rng.next() & 1) ? 0x7FFF7FFF7FFF7FFFull : 0x8000800080008000ull;
                        if ((rng.next() & 7) == 0) v = (rng.next() & 1) ? 0x7FFFFFF07FFFFFF0ull : 0x8000000F8000000Full;
                        in[r].q[q] = v;
                    }
                u8 code[5];
                vex_rrr(op.opcode, op.w, l != 0, code);
                emu_cpu_reset(&e.cpu);
                for (u32 r = 0; r < 3; ++r) put_q(&e, 1 + r, in[r]);
                const u8 why = vint_step(&e, code, sizeof(code));
                EmuZmm vex;
                emu_vreg_get(&e.cpu, 1, &vex);

                char text[64];
                const char* rn = l ? "ymm" : "xmm";
                snprintf(text, sizeof(text), "%s %s17, %s18, %s19", op.name, rn, rn, rn);
                emu_cpu_reset(&e.cpu);
                for (u32 r = 0; r < 3; ++r) put_q(&e, 17 + r, in[r]);
                const u8 why2 = vint_step_asm(&e, text);
                EmuZmm evex;
                emu_vreg_get(&e.cpu, 17, &evex);
                const bool ok = why == EMU_STOP_INSN_LIMIT && why2 == EMU_STOP_INSN_LIMIT && !memcmp(&vex, &evex, 64);
                if (!ok && bad++ < 4)
                    CHECKF(false, "%s (%s) iteration %u: stops %u / %u, VEX q0 %llX vs EVEX q0 %llX", op.name, rn, it, why,
                           why2, (unsigned long long)vex.q[0], (unsigned long long)evex.q[0]);
            }
    CHECKF(bad == 0, "VEX VNNI / IFMA: %u mismatches", bad);
    emu_free(&e);
}

TEST(test_emu_avx_int_known, "emu: VEX / EVEX integer known values and gating") {
    Emu e;
    CHECK(vint_machine(&e, vint_model()));
    u8 code[5];
    // vpdpbusd: 1 + (255 * -1 + 1 * 2 + 2 * -3 + 3 * 4) = -246 (unsigned bytes of src1, signed bytes of src2)
    emu_cpu_reset(&e.cpu);
    e.cpu.xmm[1].d[0] = 1;
    e.cpu.xmm[2].d[0] = 0x030201FF;
    e.cpu.xmm[3].d[0] = 0x04FD02FF;
    vex_rrr(0x50, false, false, code);
    CHECK(vint_step(&e, code, 5) == EMU_STOP_INSN_LIMIT && e.cpu.xmm[1].sd[0] == -246);
    // vpdpwssd wraps, vpdpwssds saturates: 0x7FFFFFF0 + 2 * 0x7FFF * 0x7FFF
    for (u32 s = 0; s < 2; ++s) {
        emu_cpu_reset(&e.cpu);
        e.cpu.xmm[1].d[0] = 0x7FFFFFF0;
        e.cpu.xmm[2].d[0] = e.cpu.xmm[3].d[0] = 0x7FFF7FFF;
        e.cpu.ymmh[1].q[0] = ~0ull;
        vex_rrr(s ? 0x53 : 0x52, false, false, code);
        CHECK(vint_step(&e, code, 5) == EMU_STOP_INSN_LIMIT);
        CHECK(e.cpu.xmm[1].d[0] == (s ? 0x7FFFFFFFu : 0xFFFDFFF2u));
        CHECK(e.cpu.ymmh[1].q[0] == 0);         // VEX.128 zeroes bits 128 and up
    }
    // vpdpbusds saturates negative: -0x80000000 + negative sum stays -0x80000000
    emu_cpu_reset(&e.cpu);
    e.cpu.xmm[1].d[0] = 0x80000000u;
    e.cpu.xmm[2].d[0] = 0xFFFFFFFF;
    e.cpu.xmm[3].d[0] = 0x80808080;
    vex_rrr(0x51, false, false, code);
    CHECK(vint_step(&e, code, 5) == EMU_STOP_INSN_LIMIT && e.cpu.xmm[1].d[0] == 0x80000000u);
    // vpmadd52luq / huq: (2^52 - 1)^2 = 2^104 - 2^53 + 1; bits above 52 of the sources are ignored
    for (u32 h = 0; h < 2; ++h) {
        emu_cpu_reset(&e.cpu);
        e.cpu.xmm[1].q[0] = 10;
        e.cpu.xmm[2].q[0] = ~0ull;
        e.cpu.xmm[3].q[0] = (1ull << 52) - 1;
        vex_rrr(h ? 0xB5 : 0xB4, true, false, code);
        CHECK(vint_step(&e, code, 5) == EMU_STOP_INSN_LIMIT);
        CHECK(e.cpu.xmm[1].q[0] == (h ? 10 + (1ull << 52) - 2 : 11));
    }
    // small shift counts from an xmm register (random states nearly always hold huge counts)
    emu_cpu_reset(&e.cpu);
    e.cpu.xmm[2].q[0] = e.cpu.xmm[2].q[1] = 0x8001800180018001ull;
    e.cpu.xmm[3].q[0] = 3;
    CHECK(vint_step_asm(&e, "vpsraw xmm1, xmm2, xmm3") == EMU_STOP_INSN_LIMIT);
    CHECK(e.cpu.xmm[1].q[0] == 0xF000F000F000F000ull && e.cpu.xmm[1].q[1] == 0xF000F000F000F000ull);
    CHECK(vint_step_asm(&e, "vpsrlq xmm1, xmm2, xmm3") == EMU_STOP_INSN_LIMIT);
    CHECK(e.cpu.xmm[1].q[0] == 0x8001800180018001ull >> 3);
    e.cpu.xmm[3].q[0] = 64;
    e.cpu.hi16[0].q[0] = 1;        // zmm16: count 1 for the EVEX form
    CHECK(vint_step_asm(&e, "vpsraq zmm1, zmm2, xmm16") == EMU_STOP_INSN_LIMIT);
    CHECK(e.cpu.xmm[1].q[0] == 0xC000C000C000C000ull);
    // gating: the plain full model reports AVX-VNNI but not AVX-IFMA
    Emu f;
    CHECK(vint_machine(&f, emu_cpuid_full()));
    vex_rrr(0xB4, true, false, code);
    CHECK(vint_step(&f, code, 5) == EMU_STOP_EXCEPTION && f.stop.exc.vector == EMU_EXC_UD);
    vex_rrr(0x50, false, true, code);
    CHECK(vint_step(&f, code, 5) == EMU_STOP_INSN_LIMIT);
    emu_free(&f);
    emu_free(&e);
}
