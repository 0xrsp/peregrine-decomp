// AVX / AVX-512 data movement of the emulator (src/emu/ops_avx_mov*.cpp, ops_kmask.cpp, ops_gather.cpp): differential
// forms against the host CPU (tests/emu_diff.h) for every mnemonic and encoding class, and unit checks.
#include "emu_diff.h"
#include "test.h"
#include "arch/asm.h"
#include "emu/emu.h"
#include <windows.h>
#include <immintrin.h>
#include <intrin.h>
#include <stdio.h>

namespace {

constexpr u32 AL = ED_ALIGN;            // aligned forms: mostly aligned, sometimes not (#GP)
constexpr u32 CR = ED_CROSS;            // page-straddling: masked loads / stores must not fault on disabled elements
constexpr u32 NF = ED_NO_FAULTS;

const EdForm s_vmove_forms[] = {
    // ---- opmask logic ----
    { "kandb k1, k2, k3" }, { "kandw k4, k5, k6" }, { "kandd k7, k0, k1" }, { "kandq k1, k1, k2" },
    { "kandnb k1, k2, k3" }, { "kandnw k4, k5, k6" }, { "kandnd k7, k0, k1" }, { "kandnq k1, k2, k2" },
    { "korb k1, k2, k3" }, { "korw k4, k5, k6" }, { "kord k7, k0, k1" }, { "korq k1, k2, k3" },
    { "kxorb k1, k2, k3" }, { "kxorw k4, k5, k6" }, { "kxord k7, k0, k1" }, { "kxorq k1, k1, k1" },
    { "kxnorb k1, k2, k3" }, { "kxnorw k4, k5, k6" }, { "kxnord k7, k0, k1" }, { "kxnorq k1, k2, k3" },
    { "kaddb k1, k2, k3" }, { "kaddw k4, k5, k6" }, { "kaddd k7, k0, k1" }, { "kaddq k1, k2, k3" },
    { "knotb k1, k2" }, { "knotw k3, k4" }, { "knotd k5, k6" }, { "knotq k7, k7" },
    { "kunpckbw k1, k2, k3" }, { "kunpckwd k4, k5, k6" }, { "kunpckdq k7, k0, k1" },
    { "kshiftlb k1, k2, 3" }, { "kshiftlb k1, k2, 8" }, { "kshiftlw k3, k4, 15" }, { "kshiftlw k3, k4, 200" },
    { "kshiftld k5, k6, 17" }, { "kshiftlq k7, k1, 63" }, { "kshiftlq k7, k1, 64" },
    { "kshiftrb k1, k2, 1" }, { "kshiftrb k1, k2, 9" }, { "kshiftrw k3, k4, 7" }, { "kshiftrd k5, k6, 31" },
    { "kshiftrd k5, k6, 32" }, { "kshiftrq k7, k1, 40" }, { "kshiftrq k7, k1, 0xFF" },
    { "kortestb k1, k2" }, { "kortestw k3, k4" }, { "kortestd k5, k6" }, { "kortestq k7, k7" },
    { "ktestb k1, k2" }, { "ktestw k3, k4" }, { "ktestd k5, k6" }, { "ktestq k7, k1" },
    // ---- opmask moves ----
    { "kmovb k1, k2" }, { "kmovb k1, byte ptr [rbx]" }, { "kmovb byte ptr [rbx], k3" }, { "kmovb k4, eax" },
    { "kmovb r9d, k5" },
    { "kmovw k1, k2" }, { "kmovw k1, word ptr [rbx]" }, { "kmovw word ptr [rbx], k3" }, { "kmovw k4, r10d" },
    { "kmovw eax, k5" },
    { "kmovd k1, k2" }, { "kmovd k1, dword ptr [rbx]" }, { "kmovd dword ptr [rbx], k3", CR }, { "kmovd k4, ecx" },
    { "kmovd r11d, k5" },
    { "kmovq k1, k2" }, { "kmovq k1, qword ptr [rbx]", CR }, { "kmovq qword ptr [rbx], k3" }, { "kmovq k4, rdx" },
    { "kmovq r12, k5" },
    // ---- opmask <-> vector ----
    { "vpmovm2b xmm1, k1" }, { "vpmovm2b zmm20, k2" }, { "vpmovm2w ymm3, k3" }, { "vpmovm2w zmm4, k4" },
    { "vpmovm2d xmm25, k5" }, { "vpmovm2d zmm6, k6" }, { "vpmovm2q ymm7, k7" }, { "vpmovm2q zmm31, k0" },
    { "vpmovb2m k1, xmm2" }, { "vpmovb2m k2, zmm30" }, { "vpmovw2m k3, ymm4" }, { "vpmovw2m k4, zmm5" },
    { "vpmovd2m k5, xmm17" }, { "vpmovd2m k6, zmm7" }, { "vpmovq2m k7, ymm8" }, { "vpmovq2m k1, zmm9" },
    { "vpbroadcastmb2q xmm1, k2" }, { "vpbroadcastmb2q zmm18, k3" }, { "vpbroadcastmw2d ymm4, k5" },
    { "vpbroadcastmw2d zmm6, k7" },

    // ---- whole-register moves ----
    { "vmovaps xmm1, xmm2" }, { "vmovaps ymm3, ymmword ptr [rbx]", AL }, { "vmovaps xmmword ptr [rbx], xmm4", AL },
    { "vmovaps zmm1 {k1}, zmmword ptr [rbx]", AL }, { "vmovaps zmmword ptr [rbx] {k2}, zmm5", AL },
    { "vmovaps ymm17 {k3}{z}, ymm28" },
    { "vmovapd ymm1, ymm2" }, { "vmovapd xmm9, xmmword ptr [rsi]", AL }, { "vmovapd ymmword ptr [rbx], ymm4", AL },
    { "vmovapd zmm20 {k1}{z}, zmmword ptr [rbx]", AL }, { "vmovapd xmmword ptr [rbx] {k4}, xmm19", AL },
    { "vmovdqa ymm1, ymm15" }, { "vmovdqa xmm8, xmmword ptr [rcx]", AL }, { "vmovdqa ymmword ptr [rdi], ymm2", AL },
    { "vmovdqa32 zmm1, zmm2" }, { "vmovdqa32 zmm1 {k5}, zmmword ptr [rbx]", AL },
    { "vmovdqa32 ymmword ptr [rbx] {k6}, ymm7", AL }, { "vmovdqa32 xmm30 {k7}{z}, xmm2" },
    { "vmovdqa64 zmm3, zmmword ptr [rbx]", AL }, { "vmovdqa64 zmm1 {k1}{z}, zmm22" },
    { "vmovdqa64 zmmword ptr [rbx] {k2}, zmm7", AL },
    { "vmovups xmm1, xmmword ptr [rbx]" }, { "vmovups ymmword ptr [rbx + 3], ymm5", CR },
    { "vmovups zmm1 {k1}, zmmword ptr [rbx]", CR }, { "vmovups zmmword ptr [rbx] {k2}, zmm16", CR },
    { "vmovupd ymm2, ymmword ptr [rcx]", CR }, { "vmovupd xmm18 {k3}{z}, xmmword ptr [rbx]", CR },
    { "vmovupd ymmword ptr [rbx] {k4}, ymm1", CR },
    { "vmovdqu ymm7, ymmword ptr [rdx + 1]", CR }, { "vmovdqu ymmword ptr [rbx], ymm12", CR }, { "vmovdqu xmm1, xmm2" },
    { "vmovdqu8 zmm1 {k1}, zmmword ptr [rbx]", CR }, { "vmovdqu8 zmmword ptr [rbx] {k2}, zmm3", CR },
    { "vmovdqu8 xmm4 {k3}{z}, xmm5" }, { "vmovdqu8 zmm6, zmmword ptr [rbx]", CR },
    { "vmovdqu16 ymm1 {k1}{z}, ymmword ptr [rbx]", CR }, { "vmovdqu16 zmmword ptr [rbx] {k5}, zmm2", CR },
    { "vmovdqu16 zmm24 {k6}, zmm25" },
    { "vmovdqu32 zmm1 {k1}, zmmword ptr [rbx]", CR }, { "vmovdqu32 xmmword ptr [rbx] {k7}, xmm2", CR },
    { "vmovdqu32 ymm3 {k2}{z}, ymm4" },
    { "vmovdqu64 zmm1 {k1}{z}, zmmword ptr [rbx]", CR }, { "vmovdqu64 zmmword ptr [rbx] {k3}, zmm31", CR },
    { "vmovdqu64 zmm5, zmm6" },
    { "vlddqu xmm1, xmmword ptr [rbx]", CR }, { "vlddqu ymm2, ymmword ptr [rbx]" },
    { "vmovntps xmmword ptr [rbx], xmm1", AL }, { "vmovntps zmmword ptr [rbx], zmm20", AL },
    { "vmovntpd ymmword ptr [rbx], ymm2", AL }, { "vmovntpd zmmword ptr [rbx], zmm3", AL },
    { "vmovntdq ymmword ptr [rbx], ymm3", AL }, { "vmovntdq xmmword ptr [rbx], xmm17", AL },
    { "vmovntdqa xmm1, xmmword ptr [rbx]", AL }, { "vmovntdqa ymm2, ymmword ptr [rbx]", AL },
    { "vmovntdqa zmm21, zmmword ptr [rbx]", AL },

    // ---- scalar / dword / qword / half moves ----
    { "vmovss xmm1, xmm2, xmm3" }, { "vmovss xmm1, dword ptr [rbx]" }, { "vmovss dword ptr [rbx], xmm3" },
    { "vmovss xmm17 {k1}{z}, xmm18, xmm19" }, { "vmovss xmm1 {k2}, xmm2, xmm3" },
    { "vmovss xmm4 {k3}, dword ptr [rbx]", CR }, { "vmovss xmm20 {k4}{z}, dword ptr [rbx]", CR },
    { "vmovss dword ptr [rbx] {k5}, xmm6", CR },
    { "vmovsd xmm1, xmm2, xmm3" }, { "vmovsd xmm11, qword ptr [rbx]" }, { "vmovsd qword ptr [rbx], xmm3" },
    { "vmovsd xmm17 {k1}{z}, xmm18, xmm19" }, { "vmovsd xmm4 {k3}, qword ptr [rbx]", CR },
    { "vmovsd xmm5 {k6}{z}, qword ptr [rbx]", CR }, { "vmovsd qword ptr [rbx] {k7}, xmm30", CR },
    { "vmovd xmm1, eax" }, { "vmovd xmm1, dword ptr [rbx]" }, { "vmovd r10d, xmm14" }, { "vmovd dword ptr [rbx], xmm2" },
    { "vmovd xmm20, ecx" }, { "vmovd edx, xmm31" }, { "vmovd xmm16, dword ptr [rbx]" },
    { "vmovq xmm1, rax" }, { "vmovq xmm1, qword ptr [rbx]" }, { "vmovq rax, xmm2" }, { "vmovq qword ptr [rbx], xmm2" },
    { "vmovq xmm1, xmm2" }, { "vmovq xmm21, r9" }, { "vmovq r15, xmm29" }, { "vmovq xmm17, xmm18" },
    { "vmovq qword ptr [rbx], xmm23" },
    { "vmovhps xmm1, xmm2, qword ptr [rbx]" }, { "vmovhps qword ptr [rbx], xmm1" },
    { "vmovhps xmm17, xmm18, qword ptr [rbx]" }, { "vmovhpd xmm1, xmm2, qword ptr [rbx]" },
    { "vmovhpd qword ptr [rbx], xmm20" }, { "vmovlps xmm1, xmm2, qword ptr [rbx]" }, { "vmovlps qword ptr [rbx], xmm3" },
    { "vmovlps xmm24, xmm25, qword ptr [rbx]" }, { "vmovlpd xmm1, xmm2, qword ptr [rbx]" },
    { "vmovlpd qword ptr [rbx], xmm31" },
    { "vmovhlps xmm1, xmm2, xmm3" }, { "vmovhlps xmm20, xmm21, xmm22" }, { "vmovlhps xmm1, xmm2, xmm3" },
    { "vmovlhps xmm16, xmm2, xmm30" },
    // ---- duplicates ----
    { "vmovddup xmm1, xmm2" }, { "vmovddup xmm1, qword ptr [rbx]" }, { "vmovddup ymm1, ymmword ptr [rbx]" },
    { "vmovddup zmm1 {k1}{z}, zmm2" }, { "vmovddup zmm3 {k2}, zmmword ptr [rbx]", CR },
    { "vmovddup xmm17 {k3}, qword ptr [rbx]", CR },
    { "vmovsldup xmm1, xmm2" }, { "vmovsldup ymm1, ymmword ptr [rbx]" }, { "vmovsldup zmm20 {k4}{z}, zmm21" },
    { "vmovsldup zmm5 {k5}, zmmword ptr [rbx]", CR },
    { "vmovshdup ymm1, ymm2" }, { "vmovshdup xmm1, xmmword ptr [rbx]" }, { "vmovshdup zmm6 {k6}{z}, zmm7" },
    { "vmovshdup ymm8 {k7}, ymmword ptr [rbx]", CR },
    // ---- sign masks, tests ----
    { "vmovmskps eax, xmm1" }, { "vmovmskps r9d, ymm2" }, { "vmovmskpd ecx, xmm3" }, { "vmovmskpd edx, ymm4" },
    { "vpmovmskb eax, xmm5" }, { "vpmovmskb r11d, ymm13" },
    { "vptest xmm1, xmm2" }, { "vptest ymm3, ymm4" }, { "vptest ymm5, ymmword ptr [rbx]" }, { "vptest xmm6, xmm6" },
    { "vtestps xmm1, xmm2" }, { "vtestps ymm3, ymmword ptr [rbx]" }, { "vtestpd xmm4, xmmword ptr [rbx]" },
    { "vtestpd ymm5, ymm6" },
    // ---- state ----
    { "vzeroupper" }, { "vzeroall" },
    { "vldmxcsr dword ptr [rbx]" }, { "vstmxcsr dword ptr [rbx]", ED_MXCSR },
    { "vmaskmovdqu xmm1, xmm2", NF },

    // ---- broadcasts ----
    { "vbroadcastss xmm1, dword ptr [rbx]" }, { "vbroadcastss ymm2, dword ptr [rbx]" }, { "vbroadcastss xmm3, xmm4" },
    { "vbroadcastss ymm5, xmm6" }, { "vbroadcastss zmm1 {k1}{z}, xmm2" }, { "vbroadcastss zmm3 {k2}, dword ptr [rbx]", CR },
    { "vbroadcastss xmm20 {k3}, xmm21" },
    { "vbroadcastsd ymm1, qword ptr [rbx]" }, { "vbroadcastsd ymm2, xmm3" }, { "vbroadcastsd zmm4 {k4}, qword ptr [rbx]", CR },
    { "vbroadcastsd ymm22 {k5}{z}, xmm23" },
    { "vbroadcastf128 ymm1, xmmword ptr [rbx]" }, { "vbroadcasti128 ymm2, xmmword ptr [rbx]", CR },
    { "vbroadcastf32x2 ymm1 {k1}, xmm2" }, { "vbroadcastf32x2 zmm3 {k2}{z}, qword ptr [rbx]", CR },
    { "vbroadcasti32x2 xmm4 {k3}, xmm5" }, { "vbroadcasti32x2 ymm6, qword ptr [rbx]" },
    { "vbroadcasti32x2 zmm24 {k4}{z}, xmm25" },
    { "vbroadcastf32x4 ymm1 {k5}, xmmword ptr [rbx]", CR }, { "vbroadcastf32x4 zmm2, xmmword ptr [rbx]" },
    { "vbroadcasti32x4 zmm3 {k6}{z}, xmmword ptr [rbx]", CR }, { "vbroadcasti32x4 ymm17, xmmword ptr [rbx]" },
    { "vbroadcastf64x2 ymm1 {k7}, xmmword ptr [rbx]", CR }, { "vbroadcastf64x2 zmm2, xmmword ptr [rbx]" },
    { "vbroadcasti64x2 zmm3 {k1}{z}, xmmword ptr [rbx]", CR }, { "vbroadcasti64x2 ymm4, xmmword ptr [rbx]" },
    { "vbroadcastf32x8 zmm1 {k2}, ymmword ptr [rbx]", CR }, { "vbroadcasti32x8 zmm2 {k3}{z}, ymmword ptr [rbx]", CR },
    { "vbroadcastf64x4 zmm1 {k4}, ymmword ptr [rbx]", CR }, { "vbroadcasti64x4 zmm30, ymmword ptr [rbx]" },
    { "vpbroadcastb xmm1, xmm2" }, { "vpbroadcastb ymm3, byte ptr [rbx]" }, { "vpbroadcastb zmm4 {k1}{z}, xmm5" },
    { "vpbroadcastb zmm6 {k2}, byte ptr [rbx]", CR }, { "vpbroadcastb xmm20 {k3}, eax" }, { "vpbroadcastb zmm7, r9d" },
    { "vpbroadcastw xmm1, word ptr [rbx]" }, { "vpbroadcastw ymm2, xmm3" }, { "vpbroadcastw zmm4 {k4}, word ptr [rbx]", CR },
    { "vpbroadcastw ymm21 {k5}{z}, ecx" },
    { "vpbroadcastd xmm1, dword ptr [rbx]" }, { "vpbroadcastd ymm2, xmm3" }, { "vpbroadcastd zmm4 {k6}{z}, xmm5" },
    { "vpbroadcastd zmm6 {k7}, edx" }, { "vpbroadcastd xmm22, dword ptr [rbx]", CR },
    { "vpbroadcastq xmm1, xmm2" }, { "vpbroadcastq ymm3, qword ptr [rbx]" }, { "vpbroadcastq zmm4 {k1}, qword ptr [rbx]", CR },
    { "vpbroadcastq zmm23 {k2}{z}, r10" }, { "vpbroadcastq ymm5, rax" },

    // ---- insert / extract ----
    { "vinsertf128 ymm1, ymm2, xmm3, 1" }, { "vinsertf128 ymm1, ymm2, xmmword ptr [rbx], 0" },
    { "vinserti128 ymm4, ymm5, xmm6, 0" }, { "vinserti128 ymm4, ymm5, xmmword ptr [rbx], 3" },
    { "vinsertf32x4 zmm1 {k1}, zmm2, xmm3, 2" }, { "vinsertf32x4 ymm4 {k2}{z}, ymm5, xmmword ptr [rbx], 1", CR },
    { "vinserti32x4 zmm20 {k3}{z}, zmm21, xmmword ptr [rbx], 3", CR }, { "vinserti32x4 ymm6, ymm7, xmm8, 0" },
    { "vinsertf64x2 zmm1 {k4}, zmm2, xmmword ptr [rbx], 1", CR }, { "vinsertf64x2 ymm3, ymm4, xmm5, 1" },
    { "vinserti64x2 zmm6 {k5}{z}, zmm7, xmm8, 3" }, { "vinserti64x2 ymm9 {k6}, ymm10, xmmword ptr [rbx], 0", CR },
    { "vinsertf32x8 zmm1 {k7}, zmm2, ymmword ptr [rbx], 1", CR }, { "vinserti32x8 zmm3 {k1}{z}, zmm4, ymm5, 0" },
    { "vinsertf64x4 zmm1 {k2}, zmm2, ymm3, 1" }, { "vinserti64x4 zmm4 {k3}, zmm5, ymmword ptr [rbx], 0", CR },
    { "vextractf128 xmm1, ymm2, 1" }, { "vextractf128 xmmword ptr [rbx], ymm3, 0" },
    { "vextracti128 xmm4, ymm5, 0" }, { "vextracti128 xmmword ptr [rbx], ymm6, 1" },
    { "vextractf32x4 xmm1 {k1}{z}, zmm2, 3" }, { "vextractf32x4 xmmword ptr [rbx] {k2}, ymm3, 1", CR },
    { "vextracti32x4 xmm20 {k3}, zmm21, 2" }, { "vextracti32x4 xmmword ptr [rbx] {k4}, zmm5, 1", CR },
    { "vextractf64x2 xmm1 {k5}, ymm2, 1" }, { "vextractf64x2 xmmword ptr [rbx] {k6}, zmm3, 3", CR },
    { "vextracti64x2 xmm4 {k7}{z}, zmm5, 2" }, { "vextracti64x2 xmmword ptr [rbx], ymm6, 0" },
    { "vextractf32x8 ymm1 {k1}{z}, zmm2, 1" }, { "vextractf32x8 ymmword ptr [rbx] {k2}, zmm3, 0", CR },
    { "vextracti32x8 ymm4 {k3}, zmm5, 0" }, { "vextracti32x8 ymmword ptr [rbx], zmm6, 1" },
    { "vextractf64x4 ymm1 {k4}, zmm2, 1" }, { "vextractf64x4 ymmword ptr [rbx] {k5}, zmm3, 1", CR },
    { "vextracti64x4 ymm24 {k6}{z}, zmm25, 0" }, { "vextracti64x4 ymmword ptr [rbx], zmm26, 1" },
    { "vinsertps xmm1, xmm2, xmm3, 0x5A" }, { "vinsertps xmm1, xmm2, dword ptr [rbx], 0xE1" },
    { "vinsertps xmm17, xmm18, xmm19, 0xB3" }, { "vinsertps xmm20, xmm21, dword ptr [rbx], 0x30" },
    { "vextractps eax, xmm1, 2" }, { "vextractps dword ptr [rbx], xmm2, 3" }, { "vextractps r9d, xmm20, 1" },
    { "vextractps dword ptr [rbx], xmm31, 0" },
    { "vpinsrb xmm1, xmm2, eax, 7" }, { "vpinsrb xmm1, xmm2, byte ptr [rbx], 15" }, { "vpinsrb xmm17, xmm18, ecx, 0x13" },
    { "vpinsrw xmm1, xmm2, edx, 3" }, { "vpinsrw xmm19, xmm20, word ptr [rbx], 7" },
    { "vpinsrd xmm1, xmm2, dword ptr [rbx], 1" }, { "vpinsrd xmm21, xmm22, r10d, 3" },
    { "vpinsrq xmm1, xmm2, rax, 1" }, { "vpinsrq xmm23, xmm24, qword ptr [rbx], 0" },
    { "vpextrb eax, xmm1, 9" }, { "vpextrb byte ptr [rbx], xmm2, 15" }, { "vpextrb r9d, xmm17, 0x21" },
    { "vpextrw eax, xmm1, 5" }, { "vpextrw word ptr [rbx], xmm2, 7" }, { "vpextrw ecx, xmm18, 2" },
    { "vpextrw word ptr [rbx], xmm19, 1" },
    { "vpextrd eax, xmm1, 3" }, { "vpextrd dword ptr [rbx], xmm20, 2" },
    { "vpextrq rax, xmm1, 1" }, { "vpextrq qword ptr [rbx], xmm2, 0" }, { "vpextrq r11, xmm21, 1" },

    // ---- vector-masked moves ----
    { "vmaskmovps xmm1, xmm2, xmmword ptr [rbx]", CR }, { "vmaskmovps ymm3, ymm4, ymmword ptr [rbx]", CR },
    { "vmaskmovps xmmword ptr [rbx], xmm1, xmm2", CR }, { "vmaskmovps ymmword ptr [rbx], ymm3, ymm4", CR },
    { "vmaskmovpd xmm1, xmm2, xmmword ptr [rbx]", CR }, { "vmaskmovpd ymmword ptr [rbx], ymm3, ymm4", CR },
    { "vpmaskmovd ymm1, ymm2, ymmword ptr [rbx]", CR }, { "vpmaskmovd xmmword ptr [rbx], xmm3, xmm4", CR },
    { "vpmaskmovq xmm1, xmm2, xmmword ptr [rbx]", CR }, { "vpmaskmovq ymmword ptr [rbx], ymm3, ymm4", CR },

    // ---- compress / expand ----
    { "vcompressps zmm1 {k1}, zmm2" }, { "vcompressps xmm3 {k2}{z}, xmm4" },
    { "vcompressps zmmword ptr [rbx] {k3}, zmm5", CR }, { "vcompressps ymmword ptr [rbx] {k4}, ymm6", CR },
    { "vcompresspd zmm1 {k5}{z}, zmm2" }, { "vcompresspd zmmword ptr [rbx] {k6}, zmm20", CR },
    { "vpcompressb zmm1 {k1}, zmm2" }, { "vpcompressb zmmword ptr [rbx] {k2}, zmm3", CR },
    { "vpcompressb ymm4 {k3}{z}, ymm5" },
    { "vpcompressw zmm1 {k4}{z}, zmm2" }, { "vpcompressw xmmword ptr [rbx] {k5}, xmm6", CR },
    { "vpcompressd zmm1 {k6}, zmm2" }, { "vpcompressd zmmword ptr [rbx] {k7}, zmm30", CR },
    { "vpcompressq ymm17 {k1}{z}, ymm18" }, { "vpcompressq zmmword ptr [rbx] {k2}, zmm3", CR },
    { "vexpandps zmm1 {k1}, zmm2" }, { "vexpandps zmm3 {k2}{z}, zmmword ptr [rbx]", CR },
    { "vexpandps xmm4 {k3}, xmmword ptr [rbx]", CR },
    { "vexpandpd zmm1 {k4}{z}, zmm2" }, { "vexpandpd ymm5 {k5}, ymmword ptr [rbx]", CR },
    { "vpexpandb zmm1 {k6}, zmm2" }, { "vpexpandb zmm3 {k7}{z}, zmmword ptr [rbx]", CR },
    { "vpexpandw ymm1 {k1}, ymmword ptr [rbx]", CR }, { "vpexpandw zmm2 {k2}{z}, zmm3" },
    { "vpexpandd zmm1 {k3}, zmmword ptr [rbx]", CR }, { "vpexpandd xmm20 {k4}{z}, xmm21" },
    { "vpexpandq zmm1 {k5}{z}, zmmword ptr [rbx]", CR }, { "vpexpandq zmm22 {k6}, zmm23" },

    // ---- gathers (VEX: vector mask; EVEX: opmask) ----
    { "vgatherdps xmm1, dword ptr [rbx + xmm2*4], xmm3" }, { "vgatherdps ymm1, dword ptr [rbx + ymm2*4], ymm3" },
    { "vgatherdpd xmm1, qword ptr [rbx + xmm2*8], xmm3" }, { "vgatherdpd ymm1, qword ptr [rbx + xmm2*8], ymm3" },
    { "vgatherqps xmm1, dword ptr [rbx + xmm2*4], xmm3" }, { "vgatherqps xmm1, dword ptr [rbx + ymm2*4], xmm3" },
    { "vgatherqpd xmm1, qword ptr [rbx + xmm2*8], xmm3" }, { "vgatherqpd ymm1, qword ptr [rbx + ymm2*1], ymm3" },
    { "vpgatherdd xmm4, dword ptr [rsi + xmm5*2 + 8], xmm6" }, { "vpgatherdd ymm4, dword ptr [rsi + ymm5*4], ymm6" },
    { "vpgatherdq ymm4, qword ptr [rsi + xmm5*8], ymm6" }, { "vpgatherdq xmm4, qword ptr [rsi + xmm5*8], xmm6" },
    { "vpgatherqd xmm4, dword ptr [rsi + ymm5*4], xmm6" }, { "vpgatherqd xmm4, dword ptr [rsi + xmm5*4], xmm6" },
    { "vpgatherqq ymm4, qword ptr [rsi + ymm5*8], ymm6" }, { "vpgatherqq xmm4, qword ptr [rsi + xmm5*8 - 8], xmm6" },
    { "vgatherdps zmm1 {k1}, dword ptr [rbx + zmm2*4]" }, { "vgatherdps xmm17 {k2}, dword ptr [rbx + xmm18*4]" },
    { "vgatherdpd zmm1 {k3}, qword ptr [rbx + ymm2*8]" }, { "vgatherdpd ymm20 {k4}, qword ptr [rbx + xmm21*8]" },
    { "vgatherqps ymm1 {k5}, dword ptr [rbx + zmm2*4]" }, { "vgatherqps xmm1 {k6}, dword ptr [rbx + ymm2*4]" },
    { "vgatherqpd zmm1 {k7}, qword ptr [rbx + zmm2*8]" }, { "vgatherqpd xmm1 {k1}, qword ptr [rbx + xmm30*8]" },
    { "vpgatherdd zmm4 {k2}, dword ptr [rsi + zmm5*4]" }, { "vpgatherdd ymm4 {k3}, dword ptr [rsi + ymm5*2]" },
    { "vpgatherdq zmm4 {k4}, qword ptr [rsi + ymm5*8]" }, { "vpgatherdq xmm24 {k5}, qword ptr [rsi + xmm25*8]" },
    { "vpgatherqd ymm4 {k6}, dword ptr [rsi + zmm5*4]" }, { "vpgatherqd xmm4 {k7}, dword ptr [rsi + xmm5*4]" },
    { "vpgatherqq zmm4 {k1}, qword ptr [rsi + zmm5*8]" }, { "vpgatherqq ymm4 {k2}, qword ptr [rsi + ymm5*8]" },
    // ---- scatters ----
    { "vscatterdps dword ptr [rbx + zmm2*4] {k1}, zmm1" }, { "vscatterdps dword ptr [rbx + xmm18*4] {k2}, xmm17" },
    { "vscatterdpd qword ptr [rbx + ymm2*8] {k3}, zmm1" }, { "vscatterdpd qword ptr [rbx + xmm2*8] {k4}, ymm1" },
    { "vscatterqps dword ptr [rbx + zmm2*4] {k5}, ymm1" }, { "vscatterqps dword ptr [rbx + xmm2*4] {k6}, xmm1" },
    { "vscatterqpd qword ptr [rbx + zmm2*8] {k7}, zmm1" }, { "vscatterqpd qword ptr [rbx + ymm20*8] {k1}, ymm21" },
    { "vpscatterdd dword ptr [rsi + zmm5*4] {k2}, zmm4" }, { "vpscatterdd dword ptr [rsi + ymm5*1] {k3}, ymm4" },
    { "vpscatterdq qword ptr [rsi + ymm5*8] {k4}, zmm4" }, { "vpscatterdq qword ptr [rsi + xmm25*8] {k5}, xmm24" },
    { "vpscatterqd dword ptr [rsi + zmm5*4] {k6}, ymm4" }, { "vpscatterqd dword ptr [rsi + ymm5*4] {k7}, xmm4" },
    { "vpscatterqq qword ptr [rsi + zmm5*8] {k1}, zmm4" }, { "vpscatterqq qword ptr [rsi + xmm5*8] {k2}, xmm4" },
    { "db 0x62, 0xF2, 0x7D, 0x49, 0xA0, 0x0C, 0x8B" },  // vpscatterdd [rbx + zmm1*4] {k1}, zmm1 (index = source)

    // ---- legacy state (ops_sse_mov.cpp) ----
    { "emms", ED_X87 },
};

}  // namespace

EMU_DIFF_REGISTER(s_vmove_forms);

namespace {

constexpr u64 VM_CODE = 0x10000, VM_DATA = 0x20000;

// A machine gated like the host (AVX-512 forms decode only when the host has them), code page + two data pages.
bool vm_machine(Emu* e) {
    if (!emu_init(e, nullptr)) return false;
    e->cpuid = emu_test_host_model();
    if (emu_mem_map(&e->mem, VM_CODE, 0x1000, EMU_PROT_RX) != EMU_MEM_OK) return false;
    return emu_mem_map(&e->mem, VM_DATA, 0x2000, EMU_PROT_RW) == EMU_MEM_OK;
}

u8 vm_step(Emu* e, const u8* code, u32 len) {
    emu_mem_poke(&e->mem, VM_CODE, code, len);
    e->cpu.rip = VM_CODE;
    return emu_step(e);
}

u8 vm_step_asm(Emu* e, const char* text) {
    u8 buf[16];
    char err[128];
    const u32 n = asm_one(ARCH_X64, VM_CODE, text, buf, sizeof(buf), err, sizeof(err));
    if (!n) {
        printf("  asm '%s': %s\n", text, err);
        return EMU_STOP_ERROR;
    }
    return vm_step(e, buf, n);
}

bool host_avx512() {
    int r[4];
    __cpuidex(r, 7, 0);
    return ((r[1] >> 16) & 1) && (_xgetbv(0) & 0xE6) == 0xE6;
}

}  // namespace

TEST(test_emu_avx_mov_units, "emu: AVX moves / gathers unit checks") {
    Emu e;
    CHECK(vm_machine(&e));
    // gathers with destination = index / destination = mask / index = mask, EVEX without an opmask: #UD (SDM; Zydis
    // rejects these encodings, the host cannot be asked through the differential harness)
    static const u8 ud[][7] = {
        { 0xC4, 0xE2, 0x61, 0x92, 0x0C, 0x8B },         // vgatherdps xmm1, [rbx + xmm1*4], xmm3
        { 0xC4, 0xE2, 0x71, 0x92, 0x0C, 0x93 },         // vgatherdps xmm1, [rbx + xmm2*4], xmm1
        { 0xC4, 0xE2, 0xED, 0x91, 0x0C, 0xD3 },         // vpgatherqq ymm1, [rbx + ymm2*8], ymm2
        { 0x62, 0xF2, 0x7D, 0x49, 0x90, 0x0C, 0x8B },   // vpgatherdd zmm1 {k1}, [rbx + zmm1*4]
        { 0x62, 0xF2, 0x7D, 0x48, 0x90, 0x0C, 0x93 },   // vpgatherdd zmm1, [rbx + zmm2*4] (no opmask)
        { 0x62, 0xF2, 0x7D, 0x48, 0xA0, 0x0C, 0x93 },   // vpscatterdd [rbx + zmm2*4], zmm1 (no opmask)
    };
    for (u32 i = 0; i < ARRAY_COUNT(ud); ++i) {
        const u32 len = ud[i][0] == 0xC4 ? 6 : 7;
        CHECKF(vm_step(&e, ud[i], len) == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_UD, "#UD form %u", i);
    }

    // a VEX gather faulting on element 2 is restartable: elements 0-1 loaded with their mask cleared, element 2 on
    // pending; after the page is mapped the re-run completes and clears the whole mask
    const u64 guard = VM_DATA + 0x2000;
    for (u32 i = 0; i < 8; ++i) emu_mem_poke(&e.mem, VM_DATA + i * 4, &i, 4);
    e.cpu.gpr[EMU_RBX] = VM_DATA;
    EmuZmm idx = {}, mk = {}, dst = {};
    for (u32 i = 0; i < 8; ++i) {
        idx.d[i] = i;
        mk.d[i] = 0x80000000u;
        dst.d[i] = 0xEEEEEEEEu;
    }
    idx.d[2] = (u32)((guard + 0x10 - VM_DATA) / 4);
    emu_vreg_put(&e.cpu, 2, &idx, 32);
    emu_vreg_put(&e.cpu, 3, &mk, 32);
    emu_vreg_put(&e.cpu, 1, &dst, 32);
    CHECK(vm_step_asm(&e, "vgatherdps ymm1, dword ptr [rbx + ymm2*4], ymm3") == EMU_STOP_EXCEPTION);
    CHECK(e.stop.exc.vector == EMU_EXC_PF && e.stop.exc.va == guard + 0x10 && e.cpu.rip == VM_CODE);
    emu_vreg_get(&e.cpu, 1, &dst);
    emu_vreg_get(&e.cpu, 3, &mk);
    CHECK(dst.d[0] == 0 && dst.d[1] == 1 && dst.d[2] == 0xEEEEEEEEu && dst.d[7] == 0xEEEEEEEEu);
    CHECK(mk.d[0] == 0 && mk.d[1] == 0 && mk.d[2] == 0x80000000u && mk.d[7] == 0x80000000u);
    CHECK(emu_mem_map(&e.mem, guard, 0x1000, EMU_PROT_RW) == EMU_MEM_OK);
    const u32 v = 0x12345678;
    emu_mem_poke(&e.mem, guard + 0x10, &v, 4);
    CHECK(emu_step(&e) == EMU_STOP_INSN_LIMIT);
    emu_vreg_get(&e.cpu, 1, &dst);
    emu_vreg_get(&e.cpu, 3, &mk);
    CHECK(dst.d[0] == 0 && dst.d[2] == 0x12345678u && dst.d[7] == 7 && dst.q[4] == 0);
    CHECK(mk.q[0] == 0 && mk.q[1] == 0 && mk.q[2] == 0 && mk.q[3] == 0);

    // opmask basics (also without the host having AVX-512 when it does: kmov / kortest are AVX512F)
    if (host_avx512()) {
        e.cpu.gpr[EMU_RAX] = 0xFFFF00F0;
        CHECK(vm_step_asm(&e, "kmovw k1, eax") == EMU_STOP_INSN_LIMIT && e.cpu.k[1] == 0x00F0);
        CHECK(vm_step_asm(&e, "knotb k2, k1") == EMU_STOP_INSN_LIMIT && e.cpu.k[2] == 0x0F);
        CHECK(vm_step_asm(&e, "kortestb k1, k2") == EMU_STOP_INSN_LIMIT && (e.cpu.rflags & EMU_CF) && !(e.cpu.rflags & EMU_ZF));
        CHECK(vm_step_asm(&e, "kshiftlw k3, k1, 16") == EMU_STOP_INSN_LIMIT && e.cpu.k[3] == 0);
    }
    emu_free(&e);
}

namespace {

// Runs `text` (a loop counted down in rcx, ending in int3) and prints the instruction rate.
void vm_speed(const char* label, const char* text, u64 iterations) {
    Emu e;
    CHECK(vm_machine(&e));
    u8 buf[512];
    AsmOpts o;
    o.va = VM_CODE;
    AsmResult r;
    if (!asm_assemble(&o, text, buf, sizeof(buf), &r)) {
        CHECKF(false, "asm line %u: %s", r.err_line, r.err);
        emu_free(&e);
        return;
    }
    emu_mem_poke(&e.mem, VM_CODE, buf, r.size);
    e.cpu.rip = VM_CODE;
    e.cpu.gpr[EMU_RBX] = VM_DATA;
    e.cpu.gpr[EMU_RCX] = iterations;
    LARGE_INTEGER f, t0, t1;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    const u8 why = emu_run(&e, nullptr);
    QueryPerformanceCounter(&t1);
    if (why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_UD) {
        printf("  %s: #UD on this host model (skipped)\n", label);
        emu_free(&e);
        return;
    }
    CHECKF(why == EMU_STOP_EXCEPTION && e.stop.exc.vector == EMU_EXC_BP, "%s: %s", label, e.stop.msg);
    const f64 s = (f64)(t1.QuadPart - t0.QuadPart) / (f64)f.QuadPart;
    printf("  %s: %llu instructions in %.0f ms: %.0f M instructions/s\n", label, (unsigned long long)e.icount, s * 1000,
           (f64)e.icount / s / 1e6);
    emu_free(&e);
}

}  // namespace

TEST(test_emu_avx_mov_speed, "emu: AVX move interpreter speed") {
    // CRT-style copy / scan kernel: unaligned 32-byte load / store, mask, test (vzeroupper per iteration as a call would)
    vm_speed("avx2 copy+scan", "l: vmovdqu ymm1, [rbx]\nvmovdqu [rbx + 0x40], ymm1\nvpmovmskb eax, ymm1\n"
                               "vptest ymm1, ymm1\nvzeroupper\ndec rcx\njnz l\nint3", 1000000);
}
