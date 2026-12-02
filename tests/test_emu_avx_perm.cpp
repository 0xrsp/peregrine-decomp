// AVX / AVX2 / AVX-512 data-movement instructions of the emulator (src/emu/ops_avx_perm*.cpp): differential forms
// against the host CPU (tests/emu_diff.h) for every mnemonic x encoding class (VEX.128 / 256, EVEX.128 / 256 / 512,
// {k} merge, {z}, {1toN}, xmm16-31, memory), plus a known-value unit test that runs without host AVX-512.
#include "emu_diff.h"
#include "test.h"
#include "arch/asm.h"
#include "emu/cpuid.h"
#include "emu/emu.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 X = ED_CROSS;     // masked memory forms: straddle the guard page (fault suppression)

const EdForm s_avx_perm_forms[] = {
    // ---- blends ----
    { "vblendps xmm1, xmm2, xmm3, 5" }, { "vblendps ymm1, ymm2, ymm3, 0xA5" },
    { "vblendps ymm1, ymm2, ymmword ptr [rbx], 0x3C" },
    { "vblendpd xmm1, xmm2, xmm3, 2" }, { "vblendpd ymm1, ymm2, ymm3, 0xB" },
    { "vblendpd xmm9, xmm10, xmmword ptr [rbx], 1" },
    { "vpblendw xmm1, xmm2, xmm3, 0x5A" }, { "vpblendw ymm1, ymm2, ymmword ptr [rbx], 0xC3" },
    { "vpblendd xmm1, xmm2, xmm3, 0x9" }, { "vpblendd ymm1, ymm2, ymm3, 0x96" },
    { "vpblendd ymm1, ymm2, ymmword ptr [rbx], 0x71" },
    // vblendvps / vblendvpd / vpblendvb (4 operands, selector in imm8[7:4]: the assembler has no is4 form)
    { "db 0xC4, 0xE3, 0x69, 0x4A, 0xCB, 0x40" },        // vblendvps xmm1, xmm2, xmm3, xmm4
    { "db 0xC4, 0xE3, 0x6D, 0x4A, 0xCB, 0x40" },        // vblendvps ymm1, ymm2, ymm3, ymm4
    { "db 0xC4, 0xE3, 0x6D, 0x4A, 0x0B, 0x50" },        // vblendvps ymm1, ymm2, [rbx], ymm5
    { "db 0xC4, 0xE3, 0x69, 0x4B, 0x0B, 0x40" },        // vblendvpd xmm1, xmm2, [rbx], xmm4
    { "db 0xC4, 0x43, 0x1D, 0x4B, 0xDD, 0xE0" },        // vblendvpd ymm11, ymm12, ymm13, ymm14
    { "db 0xC4, 0xE3, 0x69, 0x4C, 0xCB, 0x40" },        // vpblendvb xmm1, xmm2, xmm3, xmm4
    { "db 0xC4, 0xE3, 0x6D, 0x4C, 0xCB, 0x10" },        // vpblendvb ymm1, ymm2, ymm3, ymm1
    { "db 0xC4, 0xE3, 0x6D, 0x4C, 0x0B, 0x70" },        // vpblendvb ymm1, ymm2, [rbx], ymm7
    { "vblendmps zmm1, zmm2, zmm3" }, { "vblendmps zmm1 {k1}, zmm2, zmm3" },
    { "vblendmps ymm17 {k2}{z}, ymm18, ymmword ptr [rbx]", X }, { "vblendmps xmm1 {k3}, xmm2, dword ptr [rbx]{1to4}", X },
    { "vblendmpd zmm1 {k1}{z}, zmm2, zmm3" }, { "vblendmpd zmm1 {k4}, zmm2, zmmword ptr [rbx]", X },
    { "vblendmpd ymm1 {k1}, ymm2, qword ptr [rbx]{1to4}" }, { "vblendmpd xmm20, xmm21, xmm22" },
    { "vpblendmb zmm1 {k1}, zmm2, zmm3" }, { "vpblendmb zmm1 {k5}{z}, zmm2, zmmword ptr [rbx]", X },
    { "vpblendmb xmm17 {k2}, xmm18, xmm19" }, { "vpblendmb ymm1, ymm2, ymm3" },
    { "vpblendmw zmm1 {k1}, zmm2, zmm3" }, { "vpblendmw ymm1 {k2}{z}, ymm2, ymmword ptr [rbx]", X },
    { "vpblendmw xmm1 {k3}, xmm2, xmm3" },
    { "vpblendmd zmm1 {k1}, zmm2, zmm3" }, { "vpblendmd zmm1 {k2}{z}, zmm2, dword ptr [rbx]{1to16}", X },
    { "vpblendmd ymm25 {k6}, ymm26, ymm27" }, { "vpblendmd xmm1 {k1}, xmm2, xmmword ptr [rbx]", X },
    { "vpblendmq zmm1 {k1}, zmm2, zmm3" }, { "vpblendmq zmm1 {k7}, zmm2, qword ptr [rbx]{1to8}", X },
    { "vpblendmq ymm1 {k2}{z}, ymm2, ymm3" }, { "vpblendmq xmm1, xmm2, xmmword ptr [rbx]" },

    // ---- align ----
    { "valignd zmm1, zmm2, zmm3, 5" }, { "valignd zmm1 {k1}, zmm2, zmmword ptr [rbx], 17", X },
    { "valignd ymm17 {k2}{z}, ymm18, ymm19, 3" }, { "valignd xmm1, xmm2, dword ptr [rbx]{1to4}, 1" },
    { "valignd xmm1 {k3}, xmm2, xmm3, 0xFE" },
    { "valignq zmm1, zmm2, zmm3, 7" }, { "valignq zmm1 {k1}{z}, zmm2, qword ptr [rbx]{1to8}, 3", X },
    { "valignq ymm1, ymm2, ymm3, 2" }, { "valignq xmm20 {k1}, xmm21, xmmword ptr [rbx], 1", X },
    { "vpalignr xmm1, xmm2, xmm3, 7" }, { "vpalignr xmm1, xmm2, xmmword ptr [rbx], 16" },
    { "vpalignr ymm1, ymm2, ymm3, 21" }, { "vpalignr ymm1, ymm2, ymm3, 40" },
    { "vpalignr zmm1 {k1}, zmm2, zmm3, 3" }, { "vpalignr zmm1 {k2}{z}, zmm2, zmmword ptr [rbx], 13", X },
    { "vpalignr xmm20, xmm21, xmm22, 9" }, { "vpalignr ymm17 {k3}, ymm18, ymm19, 0x1F" },

    // ---- vperm2f128 / vperm2i128 (selectors + zeroing bits 3 / 7) ----
    { "vperm2f128 ymm1, ymm2, ymm3, 0x20" }, { "vperm2f128 ymm1, ymm2, ymm3, 0x31" },
    { "vperm2f128 ymm1, ymm2, ymm3, 0x08" }, { "vperm2f128 ymm1, ymm2, ymm3, 0x83" },
    { "vperm2f128 ymm1, ymm2, ymm3, 0x88" }, { "vperm2f128 ymm1, ymm2, ymmword ptr [rbx], 0x12" },
    { "vperm2f128 ymm1, ymm2, ymm3, 0x77" },
    { "vperm2i128 ymm1, ymm2, ymm3, 0x02" }, { "vperm2i128 ymm1, ymm2, ymm3, 0x13" },
    { "vperm2i128 ymm1, ymm2, ymm3, 0x8A" }, { "vperm2i128 ymm1, ymm2, ymmword ptr [rbx], 0x30" },

    // ---- full-vector permutes ----
    { "vpermd ymm1, ymm2, ymm3" }, { "vpermd ymm1, ymm2, ymmword ptr [rbx]" }, { "vpermd zmm1 {k1}, zmm2, zmm3" },
    { "vpermd ymm17 {k2}{z}, ymm18, dword ptr [rbx]{1to8}", X }, { "vpermd zmm1, zmm2, zmmword ptr [rbx]" },
    { "vpermps ymm1, ymm2, ymm3" }, { "vpermps ymm1, ymm2, ymmword ptr [rbx]" },
    { "vpermps zmm1 {k1}{z}, zmm2, zmm3" }, { "vpermps zmm1 {k2}, zmm2, dword ptr [rbx]{1to16}", X },
    { "vpermps ymm20, ymm21, ymm22" },
    { "vpermq ymm1, ymm2, 0x1B" }, { "vpermq ymm1, ymmword ptr [rbx], 0xD8" }, { "vpermq zmm1 {k1}, zmm2, 0x4E" },
    { "vpermq zmm1, qword ptr [rbx]{1to8}, 0x93" }, { "vpermq ymm20 {k2}{z}, ymmword ptr [rbx], 0xD8", X },
    { "vpermq zmm1, zmm2, zmm3" }, { "vpermq ymm1 {k1}, ymm2, qword ptr [rbx]{1to4}", X },
    { "vpermq zmm1 {k2}{z}, zmm2, zmmword ptr [rbx]", X },
    { "vpermpd ymm1, ymm2, 0x39" }, { "vpermpd ymm1, ymmword ptr [rbx], 0x00" }, { "vpermpd zmm1 {k3}{z}, zmm2, 0xE1" },
    { "vpermpd zmm1, zmm2, zmm3" }, { "vpermpd ymm17 {k1}, ymm18, ymm19" },
    { "vpermpd zmm1 {k2}, zmm2, qword ptr [rbx]{1to8}", X },
    { "vpermb xmm1, xmm2, xmm3" }, { "vpermb ymm1 {k1}, ymm2, ymm3" }, { "vpermb zmm1, zmm2, zmm3" },
    { "vpermb zmm1 {k2}{z}, zmm2, zmmword ptr [rbx]", X }, { "vpermb xmm20, xmm21, xmmword ptr [rbx]" },
    { "vpermw xmm1, xmm2, xmm3" }, { "vpermw ymm1 {k1}{z}, ymm2, ymm3" }, { "vpermw zmm1 {k3}, zmm2, zmm3" },
    { "vpermw zmm1, zmm2, zmmword ptr [rbx]", X }, { "vpermw ymm30, ymm31, ymm29" },

    // ---- two-table permutes ----
    { "vpermi2b xmm1, xmm2, xmm3" }, { "vpermi2b ymm1 {k1}, ymm2, ymm3" }, { "vpermi2b zmm1 {k2}{z}, zmm2, zmm3" },
    { "vpermi2b zmm1, zmm2, zmmword ptr [rbx]" }, { "vpermi2b xmm20 {k3}, xmm21, xmmword ptr [rbx]", X },
    { "vpermi2w xmm1, xmm2, xmm3" }, { "vpermi2w ymm1 {k1}, ymm2, ymm3" }, { "vpermi2w zmm1 {k2}{z}, zmm2, zmm3" },
    { "vpermi2w zmm1 {k3}, zmm2, zmmword ptr [rbx]", X },
    { "vpermi2d xmm1, xmm2, xmm3" }, { "vpermi2d ymm1 {k1}, ymm2, ymm3" }, { "vpermi2d zmm1 {k2}{z}, zmm2, zmm3" },
    { "vpermi2d zmm1 {k3}, zmm2, dword ptr [rbx]{1to16}", X }, { "vpermi2d ymm17, ymm18, ymmword ptr [rbx]" },
    { "vpermi2q xmm1, xmm2, xmm3" }, { "vpermi2q ymm1 {k1}, ymm2, ymm3" }, { "vpermi2q zmm1 {k2}{z}, zmm2, zmm3" },
    { "vpermi2q zmm1 {k3}, zmm2, qword ptr [rbx]{1to8}", X },
    { "vpermi2ps xmm1, xmm2, xmm3" }, { "vpermi2ps ymm1 {k1}{z}, ymm2, ymm3" }, { "vpermi2ps zmm1 {k2}, zmm2, zmm3" },
    { "vpermi2ps zmm1, zmm2, dword ptr [rbx]{1to16}" },
    { "vpermi2pd xmm1 {k1}, xmm2, xmm3" }, { "vpermi2pd ymm1, ymm2, ymm3" }, { "vpermi2pd zmm1 {k2}{z}, zmm2, zmm3" },
    { "vpermi2pd zmm25 {k3}, zmm26, zmmword ptr [rbx]", X },
    { "vpermt2b xmm1, xmm2, xmm3" }, { "vpermt2b ymm1 {k1}, ymm2, ymm3" }, { "vpermt2b zmm1 {k2}{z}, zmm2, zmm3" },
    { "vpermt2b zmm1 {k3}, zmm2, zmmword ptr [rbx]", X },
    { "vpermt2w xmm1, xmm2, xmm3" }, { "vpermt2w ymm1 {k1}, ymm2, ymm3" }, { "vpermt2w zmm1 {k2}{z}, zmm2, zmm3" },
    { "vpermt2w zmm17, zmm18, zmmword ptr [rbx]" },
    { "vpermt2d xmm1, xmm2, xmm3" }, { "vpermt2d ymm1 {k1}, ymm2, ymm3" }, { "vpermt2d zmm1 {k2}{z}, zmm2, zmm3" },
    { "vpermt2d zmm1 {k3}, zmm2, dword ptr [rbx]{1to16}", X },
    { "vpermt2q xmm1, xmm2, xmm3" }, { "vpermt2q ymm1 {k1}{z}, ymm2, ymm3" }, { "vpermt2q zmm1 {k2}, zmm2, zmm3" },
    { "vpermt2q zmm1, zmm2, qword ptr [rbx]{1to8}" },
    { "vpermt2ps xmm1, xmm2, xmm3" }, { "vpermt2ps ymm1 {k1}, ymm2, ymm3" }, { "vpermt2ps zmm1 {k2}{z}, zmm2, zmm3" },
    { "vpermt2ps zmm1 {k3}, zmm2, zmmword ptr [rbx]", X },
    { "vpermt2pd xmm1, xmm2, xmm3" }, { "vpermt2pd ymm20 {k1}, ymm21, ymm22" }, { "vpermt2pd zmm1 {k2}{z}, zmm2, zmm3" },
    { "vpermt2pd zmm1 {k3}, zmm2, qword ptr [rbx]{1to8}", X },

    // ---- in-lane permutes ----
    { "vpermilps xmm1, xmm2, 0x1B" }, { "vpermilps ymm1, ymmword ptr [rbx], 0xB1" }, { "vpermilps xmm1, xmm2, xmm3" },
    { "vpermilps ymm1, ymm2, ymmword ptr [rbx]" }, { "vpermilps zmm1 {k1}, zmm2, 0x4E" },
    { "vpermilps zmm1 {k2}{z}, dword ptr [rbx]{1to16}, 0x93", X }, { "vpermilps zmm1, zmm2, zmm3" },
    { "vpermilps ymm17 {k3}, ymm18, dword ptr [rbx]{1to8}", X }, { "vpermilps xmm20, xmm21, xmm22" },
    { "vpermilpd xmm1, xmm2, 1" }, { "vpermilpd ymm1, ymmword ptr [rbx], 0xA" }, { "vpermilpd xmm1, xmm2, xmm3" },
    { "vpermilpd ymm1, ymm2, ymm3" }, { "vpermilpd zmm1 {k1}, zmm2, 0x96" },
    { "vpermilpd zmm1 {k2}{z}, qword ptr [rbx]{1to8}, 0x5A", X }, { "vpermilpd zmm1, zmm2, zmmword ptr [rbx]" },
    { "vpermilpd xmm20 {k3}, xmm21, qword ptr [rbx]{1to2}", X },
    { "vpshufb xmm1, xmm2, xmm3" }, { "vpshufb ymm1, ymm2, ymmword ptr [rbx]" }, { "vpshufb ymm1, ymm1, ymm1" },
    { "vpshufb zmm1 {k1}, zmm2, zmm3" }, { "vpshufb xmm20 {k2}{z}, xmm21, xmm22" },
    { "vpshufb zmm1, zmm2, zmmword ptr [rbx]", X }, { "vpshufb ymm17 {k3}, ymm18, ymm19" },
    { "vpshufd xmm1, xmm2, 0x1B" }, { "vpshufd ymm1, ymmword ptr [rbx], 0xE4" }, { "vpshufd zmm1 {k1}, zmm2, 0x4E" },
    { "vpshufd zmm1, dword ptr [rbx]{1to16}, 0x39" }, { "vpshufd xmm20 {k2}{z}, xmm21, 0xB1" },
    { "vpshufhw xmm1, xmm2, 0x93" }, { "vpshufhw ymm1, ymmword ptr [rbx], 0x1B" }, { "vpshufhw zmm1 {k1}, zmm2, 0x4E" },
    { "vpshufhw ymm17 {k2}{z}, ymm18, 0xD8" },
    { "vpshuflw xmm1, xmm2, 0x4E" }, { "vpshuflw ymm1, ymm2, 0x27" }, { "vpshuflw zmm1 {k1}{z}, zmmword ptr [rbx], 0x1B", X },
    { "vpshuflw xmm20, xmm21, 0xE1" },

    // ---- shuffles ----
    { "vshufps xmm1, xmm2, xmm3, 0x1B" }, { "vshufps ymm1, ymm2, ymmword ptr [rbx], 0xB1" },
    { "vshufps zmm1 {k1}, zmm2, zmm3, 0x4E" }, { "vshufps zmm1 {k2}{z}, zmm2, dword ptr [rbx]{1to16}, 0x93", X },
    { "vshufps xmm20, xmm21, xmm22, 0x72" },
    { "vshufpd xmm1, xmm2, xmm3, 1" }, { "vshufpd ymm1, ymm2, ymmword ptr [rbx], 0x6" },
    { "vshufpd zmm1 {k1}, zmm2, zmm3, 0xA5" }, { "vshufpd zmm1 {k2}{z}, zmm2, qword ptr [rbx]{1to8}, 0x3C", X },
    { "vshufpd ymm17, ymm18, ymm19, 0xD" },
    { "vshuff32x4 ymm1, ymm2, ymm3, 1" }, { "vshuff32x4 ymm1 {k1}, ymm2, dword ptr [rbx]{1to8}, 2", X },
    { "vshuff32x4 zmm1, zmm2, zmm3, 0x1B" }, { "vshuff32x4 zmm1 {k2}{z}, zmm2, zmmword ptr [rbx], 0x4E", X },
    { "vshuff64x2 ymm1, ymm2, ymm3, 3" }, { "vshuff64x2 zmm1 {k1}, zmm2, zmm3, 0x93" },
    { "vshuff64x2 zmm20, zmm21, qword ptr [rbx]{1to8}, 0xE4" },
    { "vshufi32x4 ymm1 {k1}{z}, ymm2, ymm3, 2" }, { "vshufi32x4 zmm1, zmm2, zmm3, 0x72" },
    { "vshufi32x4 zmm1 {k2}, zmm2, dword ptr [rbx]{1to16}, 0x8D", X },
    { "vshufi64x2 ymm17, ymm18, ymmword ptr [rbx], 1" }, { "vshufi64x2 zmm1 {k1}, zmm2, zmm3, 0xB1" },
    { "vshufi64x2 zmm1 {k2}{z}, zmm2, zmm3, 0x00" },

    // ---- packs ----
    { "vpacksswb xmm1, xmm2, xmm3" }, { "vpacksswb ymm1, ymm2, ymmword ptr [rbx]" },
    { "vpacksswb zmm1 {k1}, zmm2, zmm3" }, { "vpacksswb ymm17 {k2}{z}, ymm18, ymmword ptr [rbx]", X },
    { "vpackssdw xmm1, xmm2, xmm3" }, { "vpackssdw ymm1, ymm2, ymmword ptr [rbx]" },
    { "vpackssdw zmm1 {k1}{z}, zmm2, zmm3" }, { "vpackssdw xmm20 {k2}, xmm21, dword ptr [rbx]{1to4}", X },
    { "vpackuswb xmm1, xmm2, xmmword ptr [rbx]" }, { "vpackuswb ymm1, ymm2, ymm3" },
    { "vpackuswb zmm1 {k1}, zmm2, zmmword ptr [rbx]", X }, { "vpackuswb xmm20, xmm21, xmm22" },
    { "vpackusdw xmm1, xmm2, xmm3" }, { "vpackusdw ymm1, ymm2, ymm3" },
    { "vpackusdw zmm1 {k1}, zmm2, dword ptr [rbx]{1to16}", X }, { "vpackusdw ymm17 {k2}{z}, ymm18, ymm19" },

    // ---- unpacks ----
    { "vpunpcklbw xmm1, xmm2, xmm3" }, { "vpunpcklbw ymm1, ymm2, ymmword ptr [rbx]" },
    { "vpunpcklbw zmm1 {k1}, zmm2, zmm3" }, { "vpunpcklbw xmm20 {k2}{z}, xmm21, xmmword ptr [rbx]", X },
    { "vpunpckhbw xmm1, xmm2, xmm3" }, { "vpunpckhbw ymm1, ymm2, ymm3" }, { "vpunpckhbw zmm1 {k1}{z}, zmm2, zmm3" },
    { "vpunpckhbw ymm17 {k2}, ymm18, ymmword ptr [rbx]", X },
    { "vpunpcklwd xmm1, xmm2, xmm3" }, { "vpunpcklwd ymm1, ymm2, ymm3" }, { "vpunpcklwd zmm1 {k1}, zmm2, zmm3" },
    { "vpunpcklwd zmm1 {k2}{z}, zmm2, zmmword ptr [rbx]", X },
    { "vpunpckhwd xmm1, xmm2, xmmword ptr [rbx]" }, { "vpunpckhwd ymm1, ymm2, ymm3" },
    { "vpunpckhwd zmm1 {k1}, zmm2, zmm3" }, { "vpunpckhwd xmm20, xmm21, xmm22" },
    { "vpunpckldq xmm1, xmm2, xmm3" }, { "vpunpckldq ymm1, ymm2, ymm3" }, { "vpunpckldq zmm1 {k1}, zmm2, zmm3" },
    { "vpunpckldq zmm1 {k2}{z}, zmm2, dword ptr [rbx]{1to16}", X },
    { "vpunpckhdq xmm1, xmm2, xmm3" }, { "vpunpckhdq ymm1, ymm2, ymmword ptr [rbx]" },
    { "vpunpckhdq zmm1 {k1}{z}, zmm2, zmm3" }, { "vpunpckhdq ymm17 {k2}, ymm18, dword ptr [rbx]{1to8}", X },
    { "vpunpcklqdq xmm1, xmm2, xmm3" }, { "vpunpcklqdq ymm1, ymm2, ymm3" },
    { "vpunpcklqdq zmm1 {k1}, zmm2, qword ptr [rbx]{1to8}", X }, { "vpunpcklqdq xmm20, xmm21, xmm22" },
    { "vpunpckhqdq xmm1, xmm2, xmmword ptr [rbx]" }, { "vpunpckhqdq ymm1, ymm2, ymm3" },
    { "vpunpckhqdq zmm1 {k1}{z}, zmm2, zmm3" }, { "vpunpckhqdq ymm17 {k2}, ymm18, qword ptr [rbx]{1to4}", X },
    { "vunpcklps xmm1, xmm2, xmm3" }, { "vunpcklps ymm1, ymm2, ymmword ptr [rbx]" },
    { "vunpcklps zmm1 {k1}, zmm2, zmm3" }, { "vunpcklps xmm20 {k2}{z}, xmm21, dword ptr [rbx]{1to4}", X },
    { "vunpckhps xmm1, xmm2, xmm3" }, { "vunpckhps ymm1, ymm2, ymm3" }, { "vunpckhps zmm1 {k1}{z}, zmm2, zmm3" },
    { "vunpckhps zmm1 {k2}, zmm2, zmmword ptr [rbx]", X },
    { "vunpcklpd xmm1, xmm2, xmm3" }, { "vunpcklpd ymm1, ymm2, ymm3" }, { "vunpcklpd zmm1 {k1}, zmm2, zmm3" },
    { "vunpcklpd ymm17 {k2}{z}, ymm18, qword ptr [rbx]{1to4}", X },
    { "vunpckhpd xmm1, xmm2, xmmword ptr [rbx]" }, { "vunpckhpd ymm1, ymm2, ymm3" },
    { "vunpckhpd zmm1 {k1}, zmm2, qword ptr [rbx]{1to8}", X }, { "vunpckhpd xmm20, xmm21, xmm22" },

    // ---- zero / sign extension (memory: half / quarter / eighth width) ----
    { "vpmovzxbw xmm1, xmm2" }, { "vpmovzxbw xmm1, qword ptr [rbx]" }, { "vpmovzxbw ymm1, xmm2" },
    { "vpmovzxbw ymm1, xmmword ptr [rbx]" }, { "vpmovzxbw zmm1 {k1}, ymm2" },
    { "vpmovzxbw zmm1 {k2}{z}, ymmword ptr [rbx]", X }, { "vpmovzxbw xmm20 {k3}, qword ptr [rbx]", X },
    { "vpmovzxbd xmm1, xmm2" }, { "vpmovzxbd xmm1, dword ptr [rbx]" }, { "vpmovzxbd ymm1, qword ptr [rbx]" },
    { "vpmovzxbd zmm1 {k1}, xmm2" }, { "vpmovzxbd zmm1 {k2}{z}, xmmword ptr [rbx]", X },
    { "vpmovzxbd ymm17, xmm18" },
    { "vpmovzxbq xmm1, xmm2" }, { "vpmovzxbq xmm1, word ptr [rbx]" }, { "vpmovzxbq ymm1, dword ptr [rbx]" },
    { "vpmovzxbq zmm1 {k1}, xmm2" }, { "vpmovzxbq zmm1 {k2}{z}, qword ptr [rbx]", X },
    { "vpmovzxbq xmm20 {k3}, xmm21" },
    { "vpmovzxwd xmm1, xmm2" }, { "vpmovzxwd xmm1, qword ptr [rbx]" }, { "vpmovzxwd ymm1, xmm2" },
    { "vpmovzxwd zmm1 {k1}, ymm2" }, { "vpmovzxwd zmm1 {k2}{z}, ymmword ptr [rbx]", X },
    { "vpmovzxwd ymm17 {k3}, xmmword ptr [rbx]", X },
    { "vpmovzxwq xmm1, xmm2" }, { "vpmovzxwq xmm1, dword ptr [rbx]" }, { "vpmovzxwq ymm1, qword ptr [rbx]" },
    { "vpmovzxwq zmm1 {k1}, xmm2" }, { "vpmovzxwq zmm1 {k2}{z}, xmmword ptr [rbx]", X },
    { "vpmovzxdq xmm1, xmm2" }, { "vpmovzxdq xmm1, qword ptr [rbx]" }, { "vpmovzxdq ymm1, xmm2" },
    { "vpmovzxdq zmm1 {k1}, ymm2" }, { "vpmovzxdq zmm1 {k2}{z}, ymmword ptr [rbx]", X },
    { "vpmovzxdq xmm20, xmm21" },
    { "vpmovsxbw xmm1, xmm2" }, { "vpmovsxbw xmm1, qword ptr [rbx]" }, { "vpmovsxbw ymm1, xmm2" },
    { "vpmovsxbw zmm1 {k1}, ymm2" }, { "vpmovsxbw zmm1 {k2}{z}, ymmword ptr [rbx]", X },
    { "vpmovsxbw xmm20 {k3}, xmm21" },
    { "vpmovsxbd xmm1, xmm2" }, { "vpmovsxbd xmm1, dword ptr [rbx]" }, { "vpmovsxbd ymm1, xmm2" },
    { "vpmovsxbd zmm1 {k1}, xmm2" }, { "vpmovsxbd zmm1 {k2}{z}, xmmword ptr [rbx]", X },
    { "vpmovsxbq xmm1, xmm2" }, { "vpmovsxbq xmm1, word ptr [rbx]" }, { "vpmovsxbq ymm1, xmm2" },
    { "vpmovsxbq zmm1 {k1}, xmm2" }, { "vpmovsxbq zmm1 {k2}{z}, qword ptr [rbx]", X },
    { "vpmovsxbq ymm17 {k3}, dword ptr [rbx]", X },
    { "vpmovsxwd xmm1, xmm2" }, { "vpmovsxwd xmm1, qword ptr [rbx]" }, { "vpmovsxwd ymm1, xmm2" },
    { "vpmovsxwd zmm1 {k1}, ymm2" }, { "vpmovsxwd zmm1 {k2}{z}, ymmword ptr [rbx]", X },
    { "vpmovsxwq xmm1, xmm2" }, { "vpmovsxwq xmm1, dword ptr [rbx]" }, { "vpmovsxwq ymm1, xmm2" },
    { "vpmovsxwq zmm1 {k1}, xmm2" }, { "vpmovsxwq zmm1 {k2}{z}, xmmword ptr [rbx]", X },
    { "vpmovsxwq xmm20, xmm21" },
    { "vpmovsxdq xmm1, xmm2" }, { "vpmovsxdq xmm1, qword ptr [rbx]" }, { "vpmovsxdq ymm1, xmmword ptr [rbx]" },
    { "vpmovsxdq zmm1 {k1}, ymm2" }, { "vpmovsxdq zmm1 {k2}{z}, ymmword ptr [rbx]", X },
    { "vpmovsxdq ymm17 {k3}, xmm18" },

    // ---- down-conversion: register (upper bits zeroed) and memory (masked narrow stores) destinations ----
    { "vpmovqb xmm1, zmm2" }, { "vpmovqb xmm1 {k1}{z}, xmm2" }, { "vpmovqb xmm17 {k2}, ymm18" },
    { "vpmovqb qword ptr [rbx] {k1}, zmm2", X }, { "vpmovqb word ptr [rbx], xmm2" }, { "vpmovqb dword ptr [rbx], ymm2" },
    { "vpmovqw xmm1, zmm2" }, { "vpmovqw xmm1 {k1}{z}, ymm2" }, { "vpmovqw xmm1 {k2}, xmm2" },
    { "vpmovqw xmmword ptr [rbx] {k1}, zmm2", X }, { "vpmovqw dword ptr [rbx], xmm2" },
    { "vpmovqd ymm1, zmm2" }, { "vpmovqd xmm1 {k1}{z}, ymm2" }, { "vpmovqd xmm20 {k2}, xmm21" },
    { "vpmovqd ymmword ptr [rbx] {k1}, zmm2", X }, { "vpmovqd qword ptr [rbx], xmm2" },
    { "vpmovdb xmm1, zmm2" }, { "vpmovdb xmm1 {k1}{z}, ymm2" }, { "vpmovdb xmm1 {k2}, xmm2" },
    { "vpmovdb xmmword ptr [rbx] {k1}, zmm2", X }, { "vpmovdb qword ptr [rbx], ymm2" },
    { "vpmovdw ymm1, zmm2" }, { "vpmovdw xmm1 {k1}{z}, ymm2" }, { "vpmovdw xmm17 {k2}, xmm18" },
    { "vpmovdw ymmword ptr [rbx] {k1}, zmm2", X }, { "vpmovdw qword ptr [rbx], xmm2" },
    { "vpmovwb ymm1, zmm2" }, { "vpmovwb xmm1 {k1}{z}, ymm2" }, { "vpmovwb xmm1 {k2}, xmm2" },
    { "vpmovwb ymmword ptr [rbx] {k1}, zmm2", X }, { "vpmovwb qword ptr [rbx] {k3}, xmm2", X },
    { "vpmovsqb xmm1, zmm2" }, { "vpmovsqb xmm1 {k1}{z}, xmm2" }, { "vpmovsqb dword ptr [rbx] {k1}, ymm2", X },
    { "vpmovsqw xmm1, zmm2" }, { "vpmovsqw xmm1 {k1}, ymm2" }, { "vpmovsqw xmmword ptr [rbx] {k2}, zmm2", X },
    { "vpmovsqd ymm1, zmm2" }, { "vpmovsqd xmm1 {k1}{z}, xmm2" }, { "vpmovsqd xmmword ptr [rbx], ymm2" },
    { "vpmovsdb xmm1, zmm2" }, { "vpmovsdb xmm20 {k1}, ymm21" }, { "vpmovsdb xmmword ptr [rbx] {k2}, zmm2", X },
    { "vpmovsdw ymm1, zmm2" }, { "vpmovsdw xmm1 {k1}{z}, xmm2" }, { "vpmovsdw xmmword ptr [rbx] {k2}, ymm2", X },
    { "vpmovswb ymm1, zmm2" }, { "vpmovswb xmm1 {k1}, ymm2" }, { "vpmovswb qword ptr [rbx] {k2}, xmm2", X },
    { "vpmovusqb xmm1, zmm2" }, { "vpmovusqb xmm1 {k1}{z}, ymm2" }, { "vpmovusqb word ptr [rbx] {k2}, xmm2", X },
    { "vpmovusqw xmm1, zmm2" }, { "vpmovusqw xmm1 {k1}, xmm2" }, { "vpmovusqw qword ptr [rbx] {k2}, ymm2", X },
    { "vpmovusqd ymm1, zmm2" }, { "vpmovusqd xmm17 {k1}{z}, ymm18" }, { "vpmovusqd ymmword ptr [rbx] {k2}, zmm2", X },
    { "vpmovusdb xmm1, zmm2" }, { "vpmovusdb xmm1 {k1}, xmm2" }, { "vpmovusdb qword ptr [rbx] {k2}, ymm2", X },
    { "vpmovusdw ymm1, zmm2" }, { "vpmovusdw xmm1 {k1}{z}, ymm2" }, { "vpmovusdw ymmword ptr [rbx] {k2}, zmm2", X },
    { "vpmovuswb ymm1, zmm2" }, { "vpmovuswb xmm1 {k1}, xmm2" }, { "vpmovuswb xmmword ptr [rbx] {k2}, ymm2", X },
};

// ---- known values (runs on any host: the emulator models AVX-512 with the "full" CPUID model) ----

constexpr u64 CODE = 0x10000, DATA = 0x20000;

bool perm_step(Emu* e, const char* text) {
    u8 buf[16];
    char err[128];
    const u32 n = asm_one(ARCH_X64, CODE, text, buf, sizeof(buf), err, sizeof(err));
    if (!n) {
        printf("  asm '%s': %s\n", text, err);
        return false;
    }
    emu_mem_poke(&e->mem, CODE, buf, n);
    e->cpu.rip = CODE;
    return emu_step(e) == EMU_STOP_INSN_LIMIT && e->cpu.rip == CODE + n;
}

void zmm_bytes(Emu* e, u32 r, u8 start, u8 step) {
    EmuZmm v;
    for (u32 i = 0; i < 64; ++i) v.b[i] = (u8)(start + i * step);
    emu_vreg_put(&e->cpu, r, &v, 64);
}

EmuZmm zmm(Emu* e, u32 r) {
    EmuZmm v;
    emu_vreg_get(&e->cpu, r, &v);
    return v;
}

}  // namespace

EMU_DIFF_REGISTER(s_avx_perm_forms);

TEST(test_emu_avx_perm_known, "emu: AVX / AVX-512 permutes, packs, down-conversion (known values)") {
    Emu e;
    CHECK(emu_init(&e, nullptr));
    e.cpuid = emu_cpuid_full();
    CHECK(emu_mem_map(&e.mem, CODE, 0x1000, EMU_PROT_RX) == EMU_MEM_OK);
    CHECK(emu_mem_map(&e.mem, DATA, 0x1000, EMU_PROT_RW) == EMU_MEM_OK);

    // vperm2f128: the zeroing bits win over the selectors; bits above 255 zeroed
    zmm_bytes(&e, 2, 0, 1);
    zmm_bytes(&e, 3, 0x80, 1);
    zmm_bytes(&e, 1, 0xEE, 0);
    CHECK(perm_step(&e, "vperm2f128 ymm1, ymm2, ymm3, 0x82"));
    EmuZmm r = zmm(&e, 1);
    CHECK(r.b[0] == 0x80 && r.b[15] == 0x8F && r.q[2] == 0 && r.q[3] == 0 && r.q[4] == 0);
    CHECK(perm_step(&e, "vperm2i128 ymm1, ymm2, ymm3, 0x1B"));
    r = zmm(&e, 1);
    CHECK(r.q[0] == 0 && r.q[1] == 0 && r.b[16] == 0x10 && r.b[31] == 0x1F);

    // vpermt2b zmm1 {k1}, zmm2, zmm3: index 0x40 + i picks zmm3 byte i, 0x00 + i zmm1 byte i; k1 bit 1 clear merges
    zmm_bytes(&e, 1, 0x00, 1);
    zmm_bytes(&e, 3, 0xC0, 1);
    EmuZmm idx = {};
    idx.b[0] = 0x45;            // table 2, byte 5 -> 0xC5
    idx.b[1] = 0x07;            // masked: keeps zmm1 byte 1
    idx.b[2] = 0xBF;            // bits above 6 ignored: table 1 (bit 6 clear), byte 63 -> 0x3F
    emu_vreg_put(&e.cpu, 2, &idx, 64);
    e.cpu.k[1] = ~2ull;
    CHECK(perm_step(&e, "vpermt2b zmm1 {k1}, zmm2, zmm3"));
    r = zmm(&e, 1);
    CHECK(r.b[0] == 0xC5 && r.b[1] == 0x01 && r.b[2] == 0x3F && r.b[3] == 0x00);

    // vpshufb: bit 7 of the control zeroes, indices stay in their 128-bit lane
    zmm_bytes(&e, 2, 0x10, 1);
    EmuZmm c = {};
    c.b[0] = 0x8F;
    c.b[16] = 0x01;
    c.b[17] = 0x0F;
    emu_vreg_put(&e.cpu, 3, &c, 64);
    CHECK(perm_step(&e, "vpshufb ymm1, ymm2, ymm3"));
    r = zmm(&e, 1);
    CHECK(r.b[0] == 0 && r.b[1] == 0x10 && r.b[16] == 0x21 && r.b[17] == 0x2F);

    // vpmovusqb / vpmovsqb saturation and the memory form's masked narrow store
    EmuZmm s = {};
    s.q[0] = 0x1FF;
    s.q[1] = 0x7F;
    s.sq[2] = -5;
    s.sq[3] = -500;
    emu_vreg_put(&e.cpu, 2, &s, 64);
    CHECK(perm_step(&e, "vpmovusqb xmm1, ymm2"));
    r = zmm(&e, 1);
    CHECK(r.d[0] == 0xFFFF7FFFu && r.d[1] == 0 && r.q[1] == 0);
    CHECK(perm_step(&e, "vpmovsqb xmm1, ymm2"));
    r = zmm(&e, 1);
    CHECK(r.d[0] == 0x80FB7F7Fu);
    const u32 fill = 0xAAAAAAAAu;
    CHECK(emu_mem_poke(&e.mem, DATA, &fill, 4));
    e.cpu.gpr[EMU_RBX] = DATA;
    e.cpu.k[2] = 0x5;
    CHECK(perm_step(&e, "vpmovsqb dword ptr [rbx] {k2}, ymm2"));
    u32 out = 0;
    CHECK(emu_mem_peek(&e.mem, DATA, &out, 4));
    CHECK(out == 0xAAFBAA7Fu);

    // vpackusdw saturates signed dwords to [0, 65535] per lane
    EmuZmm p = {};
    p.sd[0] = -1;
    p.sd[1] = 70000;
    p.sd[2] = 1234;
    emu_vreg_put(&e.cpu, 2, &p, 64);
    CHECK(perm_step(&e, "vpackusdw xmm1, xmm2, xmm2"));
    r = zmm(&e, 1);
    CHECK(r.w[0] == 0 && r.w[1] == 0xFFFF && r.w[2] == 1234 && r.w[4] == 0);
    emu_free(&e);
}
