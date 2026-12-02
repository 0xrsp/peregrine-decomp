// Decode-time feature gating (DESIGN.md §6.18 "Instruction set"): an instruction whose ISA set the CPUID model doesn't
// report, or whose register state the OS didn't enable in XCR0, decodes to #UD, as on a CPU without the feature.
// Only the vector / crypto / XSAVE extensions are gated here; older general-purpose extensions (LZCNT / TZCNT run as
// bsr / bsf without the bit, ADX, MOVBE ...) keep running whatever the model says, and a few instructions check their
// own bit at run time (rdrand, rdtscp, xgetbv).
#include "emu/cpuid.h"
#include "emu/emu_ops.h"

namespace {

// AVX-512 sets come in 128 / 256 (need VL too), 512, scalar / 128N and KOP flavours.
bool avx512(const Emu* e, u32 feat, bool vl) {
    return emu_cpu_has(e, EMU_FEAT_AVX512F) && emu_cpu_has(e, feat) && (!vl || emu_cpu_has(e, EMU_FEAT_AVX512VL));
}

// Whether the model reports the ISA set (true for sets not gated here).
bool isa_reported(const Emu* e, ZydisISASet set) {
    switch (set) {
        case ZYDIS_ISA_SET_SSE3: case ZYDIS_ISA_SET_SSE3X87: return emu_cpu_has(e, EMU_FEAT_SSE3);
        case ZYDIS_ISA_SET_SSSE3: case ZYDIS_ISA_SET_SSSE3MMX: return emu_cpu_has(e, EMU_FEAT_SSSE3);
        case ZYDIS_ISA_SET_SSE4: return emu_cpu_has(e, EMU_FEAT_SSE41);
        case ZYDIS_ISA_SET_SSE42: return emu_cpu_has(e, EMU_FEAT_SSE42);
        case ZYDIS_ISA_SET_SSE4A: return emu_cpu_has(e, EMU_FEAT_SSE4A);
        case ZYDIS_ISA_SET_AES: return emu_cpu_has(e, EMU_FEAT_AES);
        case ZYDIS_ISA_SET_PCLMULQDQ: return emu_cpu_has(e, EMU_FEAT_PCLMULQDQ);
        case ZYDIS_ISA_SET_SHA: return emu_cpu_has(e, EMU_FEAT_SHA);
        case ZYDIS_ISA_SET_GFNI: return emu_cpu_has(e, EMU_FEAT_GFNI);
        // the XSAVE family needs CR4.OSXSAVE, which the OS sets exactly when the model reports OSXSAVE
        case ZYDIS_ISA_SET_XSAVE: return emu_cpu_has(e, EMU_FEAT_OSXSAVE);
        case ZYDIS_ISA_SET_XSAVEOPT: return emu_cpu_has(e, EMU_FEAT_OSXSAVE) && emu_cpu_has(e, EMU_FEAT_XSAVEOPT);
        case ZYDIS_ISA_SET_XSAVEC: return emu_cpu_has(e, EMU_FEAT_OSXSAVE) && emu_cpu_has(e, EMU_FEAT_XSAVEC);
        case ZYDIS_ISA_SET_XSAVES: return emu_cpu_has(e, EMU_FEAT_OSXSAVE) && emu_cpu_has(e, EMU_FEAT_XSAVES);

        case ZYDIS_ISA_SET_AVX: return emu_cpu_has(e, EMU_FEAT_AVX);
        case ZYDIS_ISA_SET_AVX2: case ZYDIS_ISA_SET_AVX2GATHER: return emu_cpu_has(e, EMU_FEAT_AVX2);
        case ZYDIS_ISA_SET_AVXAES: return emu_cpu_has(e, EMU_FEAT_AVX) && emu_cpu_has(e, EMU_FEAT_AES);
        case ZYDIS_ISA_SET_AVX_GFNI: return emu_cpu_has(e, EMU_FEAT_AVX) && emu_cpu_has(e, EMU_FEAT_GFNI);
        case ZYDIS_ISA_SET_VAES: return emu_cpu_has(e, EMU_FEAT_AVX) && emu_cpu_has(e, EMU_FEAT_VAES);
        case ZYDIS_ISA_SET_VPCLMULQDQ: return emu_cpu_has(e, EMU_FEAT_AVX) && emu_cpu_has(e, EMU_FEAT_VPCLMULQDQ);
        case ZYDIS_ISA_SET_AVX_VNNI: return emu_cpu_has(e, EMU_FEAT_AVXVNNI);
        case ZYDIS_ISA_SET_AVX_IFMA: return emu_cpu_has(e, EMU_FEAT_AVXIFMA);
        case ZYDIS_ISA_SET_AVX_NE_CONVERT: return emu_cpu_has(e, EMU_FEAT_AVXNECONVERT);
        case ZYDIS_ISA_SET_AVX_VNNI_INT8: return emu_cpu_has(e, EMU_FEAT_AVXVNNIINT8);
        case ZYDIS_ISA_SET_AVX_VNNI_INT16: return emu_cpu_has(e, EMU_FEAT_AVXVNNIINT16);
        case ZYDIS_ISA_SET_FMA: return emu_cpu_has(e, EMU_FEAT_FMA);
        case ZYDIS_ISA_SET_F16C: return emu_cpu_has(e, EMU_FEAT_F16C);
        case ZYDIS_ISA_SET_FMA4: return emu_cpu_has(e, EMU_FEAT_FMA4);
        case ZYDIS_ISA_SET_XOP: return emu_cpu_has(e, EMU_FEAT_XOP);
        case ZYDIS_ISA_SET_TBM: return emu_cpu_has(e, EMU_FEAT_TBM);
        case ZYDIS_ISA_SET_SHA512: return emu_cpu_has(e, EMU_FEAT_SHA512);
        case ZYDIS_ISA_SET_SM3: return emu_cpu_has(e, EMU_FEAT_SM3);
        case ZYDIS_ISA_SET_SM4: return emu_cpu_has(e, EMU_FEAT_SM4);

        case ZYDIS_ISA_SET_AVX512F_128: case ZYDIS_ISA_SET_AVX512F_256: return avx512(e, EMU_FEAT_AVX512F, true);
        case ZYDIS_ISA_SET_AVX512F_512: case ZYDIS_ISA_SET_AVX512F_128N: case ZYDIS_ISA_SET_AVX512F_SCALAR:
        case ZYDIS_ISA_SET_AVX512F_KOP:
            return avx512(e, EMU_FEAT_AVX512F, false);
        case ZYDIS_ISA_SET_AVX512BW_128: case ZYDIS_ISA_SET_AVX512BW_256: return avx512(e, EMU_FEAT_AVX512BW, true);
        case ZYDIS_ISA_SET_AVX512BW_512: case ZYDIS_ISA_SET_AVX512BW_128N: case ZYDIS_ISA_SET_AVX512BW_KOP:
            return avx512(e, EMU_FEAT_AVX512BW, false);
        case ZYDIS_ISA_SET_AVX512DQ_128: case ZYDIS_ISA_SET_AVX512DQ_256: return avx512(e, EMU_FEAT_AVX512DQ, true);
        case ZYDIS_ISA_SET_AVX512DQ_512: case ZYDIS_ISA_SET_AVX512DQ_128N: case ZYDIS_ISA_SET_AVX512DQ_SCALAR:
        case ZYDIS_ISA_SET_AVX512DQ_KOP:
            return avx512(e, EMU_FEAT_AVX512DQ, false);
        case ZYDIS_ISA_SET_AVX512CD_128: case ZYDIS_ISA_SET_AVX512CD_256: return avx512(e, EMU_FEAT_AVX512CD, true);
        case ZYDIS_ISA_SET_AVX512CD_512: return avx512(e, EMU_FEAT_AVX512CD, false);
        case ZYDIS_ISA_SET_AVX512_IFMA_128: case ZYDIS_ISA_SET_AVX512_IFMA_256:
            return avx512(e, EMU_FEAT_AVX512IFMA, true);
        case ZYDIS_ISA_SET_AVX512_IFMA_512: return avx512(e, EMU_FEAT_AVX512IFMA, false);
        case ZYDIS_ISA_SET_AVX512_VBMI_128: case ZYDIS_ISA_SET_AVX512_VBMI_256:
            return avx512(e, EMU_FEAT_AVX512VBMI, true);
        case ZYDIS_ISA_SET_AVX512_VBMI_512: return avx512(e, EMU_FEAT_AVX512VBMI, false);
        case ZYDIS_ISA_SET_AVX512_VBMI2_128: case ZYDIS_ISA_SET_AVX512_VBMI2_256:
            return avx512(e, EMU_FEAT_AVX512VBMI2, true);
        case ZYDIS_ISA_SET_AVX512_VBMI2_512: return avx512(e, EMU_FEAT_AVX512VBMI2, false);
        case ZYDIS_ISA_SET_AVX512_VNNI_128: case ZYDIS_ISA_SET_AVX512_VNNI_256:
            return avx512(e, EMU_FEAT_AVX512VNNI, true);
        case ZYDIS_ISA_SET_AVX512_VNNI_512: return avx512(e, EMU_FEAT_AVX512VNNI, false);
        case ZYDIS_ISA_SET_AVX512_BITALG_128: case ZYDIS_ISA_SET_AVX512_BITALG_256:
            return avx512(e, EMU_FEAT_AVX512BITALG, true);
        case ZYDIS_ISA_SET_AVX512_BITALG_512: return avx512(e, EMU_FEAT_AVX512BITALG, false);
        case ZYDIS_ISA_SET_AVX512_VPOPCNTDQ_128: case ZYDIS_ISA_SET_AVX512_VPOPCNTDQ_256:
            return avx512(e, EMU_FEAT_AVX512VPOPCNTDQ, true);
        case ZYDIS_ISA_SET_AVX512_VPOPCNTDQ_512: return avx512(e, EMU_FEAT_AVX512VPOPCNTDQ, false);
        case ZYDIS_ISA_SET_AVX512_BF16_128: case ZYDIS_ISA_SET_AVX512_BF16_256:
            return avx512(e, EMU_FEAT_AVX512BF16, true);
        case ZYDIS_ISA_SET_AVX512_BF16_512: return avx512(e, EMU_FEAT_AVX512BF16, false);
        case ZYDIS_ISA_SET_AVX512_GFNI_128: case ZYDIS_ISA_SET_AVX512_GFNI_256: return avx512(e, EMU_FEAT_GFNI, true);
        case ZYDIS_ISA_SET_AVX512_GFNI_512: return avx512(e, EMU_FEAT_GFNI, false);
        case ZYDIS_ISA_SET_AVX512_VAES_128: case ZYDIS_ISA_SET_AVX512_VAES_256: return avx512(e, EMU_FEAT_VAES, true);
        case ZYDIS_ISA_SET_AVX512_VAES_512: return avx512(e, EMU_FEAT_VAES, false);
        case ZYDIS_ISA_SET_AVX512_VPCLMULQDQ_128: case ZYDIS_ISA_SET_AVX512_VPCLMULQDQ_256:
            return avx512(e, EMU_FEAT_VPCLMULQDQ, true);
        case ZYDIS_ISA_SET_AVX512_VPCLMULQDQ_512: return avx512(e, EMU_FEAT_VPCLMULQDQ, false);
        case ZYDIS_ISA_SET_AVX512_VP2INTERSECT_128: case ZYDIS_ISA_SET_AVX512_VP2INTERSECT_256:
            return avx512(e, EMU_FEAT_AVX512VP2INTERSECT, true);
        case ZYDIS_ISA_SET_AVX512_VP2INTERSECT_512: return avx512(e, EMU_FEAT_AVX512VP2INTERSECT, false);
        case ZYDIS_ISA_SET_AVX512_FP16_128: case ZYDIS_ISA_SET_AVX512_FP16_256:
            return avx512(e, EMU_FEAT_AVX512FP16, true);
        case ZYDIS_ISA_SET_AVX512_FP16_128N: case ZYDIS_ISA_SET_AVX512_FP16_512: case ZYDIS_ISA_SET_AVX512_FP16_SCALAR:
            return avx512(e, EMU_FEAT_AVX512FP16, false);
        // Xeon Phi / AMX / Key Locker ...: no model reports them
        case ZYDIS_ISA_SET_AVX512ER_512: case ZYDIS_ISA_SET_AVX512ER_SCALAR: case ZYDIS_ISA_SET_AVX512PF_512:
        case ZYDIS_ISA_SET_AVX512_4FMAPS_512: case ZYDIS_ISA_SET_AVX512_4FMAPS_SCALAR:
        case ZYDIS_ISA_SET_AVX512_4VNNIW_512: case ZYDIS_ISA_SET_AMX_BF16: case ZYDIS_ISA_SET_AMX_FP16:
        case ZYDIS_ISA_SET_AMX_INT8: case ZYDIS_ISA_SET_AMX_TILE: case ZYDIS_ISA_SET_KEYLOCKER:
        case ZYDIS_ISA_SET_KEYLOCKER_WIDE: case ZYDIS_ISA_SET_AMD3DNOW:
            return false;
        default:
            return true;
    }
}

}  // namespace

bool emu_isa_allowed(const Emu* e, const ZydisDecodedInstruction* zi) {
    if (!isa_reported(e, zi->meta.isa_set)) return false;
    // VEX / EVEX forms also need their register state enabled by the OS (CR4.OSXSAVE and XCR0), as on hardware.
    if (zi->encoding == ZYDIS_INSTRUCTION_ENCODING_VEX || zi->encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX) {
        const u64 xcr0 = emu_xcr0(e);
        const ZydisISASet set = zi->meta.isa_set;
        const bool kop = set == ZYDIS_ISA_SET_AVX512F_KOP || set == ZYDIS_ISA_SET_AVX512BW_KOP ||
                         set == ZYDIS_ISA_SET_AVX512DQ_KOP;     // VEX-encoded opmask instructions
        const u64 need = zi->encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX || kop
                             ? EMU_XCR0_SSE | EMU_XCR0_AVX | EMU_XCR0_AVX512 : EMU_XCR0_SSE | EMU_XCR0_AVX;
        // VEX-encoded general-purpose instructions (BMI, kmov needs the opmask state) don't touch vector state
        const bool gpr_only = set == ZYDIS_ISA_SET_BMI1 || set == ZYDIS_ISA_SET_BMI2 || set == ZYDIS_ISA_SET_TBM;
        if (!gpr_only && (xcr0 & need) != need) return false;
    }
    return true;
}
