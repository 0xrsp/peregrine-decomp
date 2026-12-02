#pragma once
// What the emulated CPU reports through `cpuid` (DESIGN.md §6.18 "Instruction set": CPUID model).
//
// A model is a table of leaves. Models (all GenuineIntel family 6, 4 cores / 4 threads, 32K L1 / 256K L2 / 8M L3,
// 39-bit physical / 48-bit virtual addresses, no RDRAND / RDSEED, hypervisor bit clear):
//   sse42  everything up to SSE4.2 + POPCNT, CX16, LAHF/SAHF, LZCNT, PREFETCHW, RDTSCP, ERMS; no AVX / XSAVE
//   v3     sse42 + x86-64-v3 (AVX AVX2 FMA F16C BMI1 BMI2 MOVBE XSAVE OSXSAVE, XCR0 = x87 SSE AVX) + AES PCLMULQDQ SHA,
//          XSAVEOPT / XSAVEC / XGETBV1 / XSAVES
//   full   v3 + AVX-512 F CD BW DQ VL IFMA VBMI VBMI2 VNNI BITALG VPOPCNTDQ BF16, VAES, VPCLMULQDQ, GFNI, AVX-VNNI,
//          SSE4a (an AMD bit on an Intel model: opt-in only), XCR0 = 0xE7 with the Intel standard XSAVE layout
// Other parts read it instead of hard-coding features: instruction gating (isa_gate.cpp: which instructions exist),
// the Windows layer (KUSER_SHARED_DATA.ProcessorFeatures / XState, processor count), xgetbv / xsave (emu_xcr0 and the
// XSAVE layout from leaf 0xD). Change e->cpuid before decoding (or call emu_blocks_flush): gating is decode-time.
//
//     u32 r[4];  emu_cpuid(e, 1, 0, r);                       // eax ebx ecx edx
//     if (emu_cpu_has(e, EMU_FEAT_SSE42)) ...
//     e->cpuid = &my_model;                                   // per machine (null = emu_cpuid_default())
#include "core/types.h"

struct Emu;

struct EmuCpuidLeaf {
    u32 leaf;
    u32 subleaf;            // EMU_CPUID_ANY: the same values for every ecx
    u32 eax, ebx, ecx, edx;
};
constexpr u32 EMU_CPUID_ANY = ~0u;

struct EmuCpuidModel {
    const char* name;
    const EmuCpuidLeaf* leaves;
    u32 count;
    u32 processors;         // logical processors (what the OS layer should report)
    u64 rand_seed;          // rdrand / rdseed values (when reported): hash(seed, instruction count)
    u64 xcr0;               // XCR0 the OS enabled (xgetbv 0); 0 = every user component leaf 0xD.0 reports
};

const EmuCpuidModel* emu_cpuid_default();
const EmuCpuidModel* emu_cpuid_sse42();     // the pre-AVX model: Westmere-like, SSE4.2, no AVX / XSAVE
const EmuCpuidModel* emu_cpuid_v3();        // x86-64-v3 (AVX2 FMA F16C BMI MOVBE XSAVE) + AES PCLMULQDQ SHA
const EmuCpuidModel* emu_cpuid_full();      // opt-in: v3 + AVX-512 (F CD BW DQ VL IFMA VBMI VBMI2 VNNI BITALG
                                            // VPOPCNTDQ BF16) + VAES VPCLMULQDQ GFNI AVX-VNNI + SSE4a
const EmuCpuidModel* emu_cpuid_find(const char* name);     // "sse42" / "v3" / "full" / "default", or null
const EmuCpuidModel* emu_cpuid_model(const Emu* e);         // e->cpuid or the default
// Leaf / subleaf as the model answers it (out = eax ebx ecx edx). Leaves above the highest basic / extended leaf
// return the highest basic leaf (Intel behaviour); missing leaves below it return zeros.
void emu_cpuid(const Emu* e, u32 leaf, u32 subleaf, u32 out[4]);
void emu_cpuid_query(const EmuCpuidModel* m, u32 leaf, u32 subleaf, u32 out[4]);     // the same for a model

// XCR0 as the OS enabled it (0 when the model has no OSXSAVE): model.xcr0, else leaf 0xD.0's user components.
u64 emu_xcr0(const Emu* e);
u64 emu_xcr0_of(const EmuCpuidModel* m);
enum : u64 {
    EMU_XCR0_X87 = 1, EMU_XCR0_SSE = 2, EMU_XCR0_AVX = 4, EMU_XCR0_OPMASK = 0x20, EMU_XCR0_ZMM_HI256 = 0x40,
    EMU_XCR0_HI16_ZMM = 0x80, EMU_XCR0_PKRU = 0x200,
    EMU_XCR0_AVX512 = EMU_XCR0_OPMASK | EMU_XCR0_ZMM_HI256 | EMU_XCR0_HI16_ZMM,
};

// Feature bits: (selector << 8) | (register << 5) | bit. Selector 0 = leaf 1, 1 = leaf 7.0, 2 = leaf 0x80000001,
// 3 = leaf 7.1, 4 = leaf 0xD.1; register 0..3 = eax ebx ecx edx.
#define EMU_FEAT(sel, reg, bit) ((u32)(sel) << 8 | (u32)(reg) << 5 | (u32)(bit))
enum EmuFeature : u32 {
    EMU_FEAT_FPU = EMU_FEAT(0, 3, 0),
    EMU_FEAT_TSC = EMU_FEAT(0, 3, 4),
    EMU_FEAT_CX8 = EMU_FEAT(0, 3, 8),
    EMU_FEAT_CMOV = EMU_FEAT(0, 3, 15),
    EMU_FEAT_CLFSH = EMU_FEAT(0, 3, 19),
    EMU_FEAT_MMX = EMU_FEAT(0, 3, 23),
    EMU_FEAT_FXSR = EMU_FEAT(0, 3, 24),
    EMU_FEAT_SSE = EMU_FEAT(0, 3, 25),
    EMU_FEAT_SSE2 = EMU_FEAT(0, 3, 26),
    EMU_FEAT_HTT = EMU_FEAT(0, 3, 28),
    EMU_FEAT_SSE3 = EMU_FEAT(0, 2, 0),
    EMU_FEAT_PCLMULQDQ = EMU_FEAT(0, 2, 1),
    EMU_FEAT_MONITOR = EMU_FEAT(0, 2, 3),
    EMU_FEAT_SSSE3 = EMU_FEAT(0, 2, 9),
    EMU_FEAT_FMA = EMU_FEAT(0, 2, 12),
    EMU_FEAT_CX16 = EMU_FEAT(0, 2, 13),
    EMU_FEAT_SSE41 = EMU_FEAT(0, 2, 19),
    EMU_FEAT_SSE42 = EMU_FEAT(0, 2, 20),
    EMU_FEAT_MOVBE = EMU_FEAT(0, 2, 22),
    EMU_FEAT_POPCNT = EMU_FEAT(0, 2, 23),
    EMU_FEAT_AES = EMU_FEAT(0, 2, 25),
    EMU_FEAT_XSAVE = EMU_FEAT(0, 2, 26),
    EMU_FEAT_OSXSAVE = EMU_FEAT(0, 2, 27),
    EMU_FEAT_AVX = EMU_FEAT(0, 2, 28),
    EMU_FEAT_F16C = EMU_FEAT(0, 2, 29),
    EMU_FEAT_RDRAND = EMU_FEAT(0, 2, 30),
    EMU_FEAT_HYPERVISOR = EMU_FEAT(0, 2, 31),
    EMU_FEAT_FSGSBASE = EMU_FEAT(1, 1, 0),
    EMU_FEAT_AVX512F = EMU_FEAT(1, 1, 16),
    EMU_FEAT_AVX512DQ = EMU_FEAT(1, 1, 17),
    EMU_FEAT_AVX512IFMA = EMU_FEAT(1, 1, 21),
    EMU_FEAT_AVX512CD = EMU_FEAT(1, 1, 28),
    EMU_FEAT_AVX512BW = EMU_FEAT(1, 1, 30),
    EMU_FEAT_AVX512VL = EMU_FEAT(1, 1, 31),
    EMU_FEAT_AVX512VBMI = EMU_FEAT(1, 2, 1),
    EMU_FEAT_AVX512VBMI2 = EMU_FEAT(1, 2, 6),
    EMU_FEAT_GFNI = EMU_FEAT(1, 2, 8),
    EMU_FEAT_VAES = EMU_FEAT(1, 2, 9),
    EMU_FEAT_VPCLMULQDQ = EMU_FEAT(1, 2, 10),
    EMU_FEAT_AVX512VNNI = EMU_FEAT(1, 2, 11),
    EMU_FEAT_AVX512BITALG = EMU_FEAT(1, 2, 12),
    EMU_FEAT_AVX512VPOPCNTDQ = EMU_FEAT(1, 2, 14),
    EMU_FEAT_AVX512VP2INTERSECT = EMU_FEAT(1, 3, 8),
    EMU_FEAT_AVX512FP16 = EMU_FEAT(1, 3, 23),
    EMU_FEAT_SHA512 = EMU_FEAT(3, 0, 0),
    EMU_FEAT_SM3 = EMU_FEAT(3, 0, 1),
    EMU_FEAT_SM4 = EMU_FEAT(3, 0, 2),
    EMU_FEAT_AVXVNNI = EMU_FEAT(3, 0, 4),
    EMU_FEAT_AVX512BF16 = EMU_FEAT(3, 0, 5),
    EMU_FEAT_AVXIFMA = EMU_FEAT(3, 0, 23),
    EMU_FEAT_AVXVNNIINT8 = EMU_FEAT(3, 3, 4),
    EMU_FEAT_AVXNECONVERT = EMU_FEAT(3, 3, 5),
    EMU_FEAT_AVXVNNIINT16 = EMU_FEAT(3, 3, 10),
    EMU_FEAT_XSAVEOPT = EMU_FEAT(4, 0, 0),
    EMU_FEAT_XSAVEC = EMU_FEAT(4, 0, 1),
    EMU_FEAT_XGETBV1 = EMU_FEAT(4, 0, 2),
    EMU_FEAT_XSAVES = EMU_FEAT(4, 0, 3),
    EMU_FEAT_BMI1 = EMU_FEAT(1, 1, 3),
    EMU_FEAT_AVX2 = EMU_FEAT(1, 1, 5),
    EMU_FEAT_BMI2 = EMU_FEAT(1, 1, 8),
    EMU_FEAT_ERMS = EMU_FEAT(1, 1, 9),
    EMU_FEAT_RDSEED = EMU_FEAT(1, 1, 18),
    EMU_FEAT_ADX = EMU_FEAT(1, 1, 19),
    EMU_FEAT_CLFLUSHOPT = EMU_FEAT(1, 1, 23),
    EMU_FEAT_CLWB = EMU_FEAT(1, 1, 24),
    EMU_FEAT_SHA = EMU_FEAT(1, 1, 29),
    EMU_FEAT_RDPID = EMU_FEAT(1, 2, 22),
    EMU_FEAT_FSRM = EMU_FEAT(1, 3, 4),
    EMU_FEAT_LAHF64 = EMU_FEAT(2, 2, 0),
    EMU_FEAT_LZCNT = EMU_FEAT(2, 2, 5),
    EMU_FEAT_SSE4A = EMU_FEAT(2, 2, 6),
    EMU_FEAT_XOP = EMU_FEAT(2, 2, 11),
    EMU_FEAT_FMA4 = EMU_FEAT(2, 2, 16),
    EMU_FEAT_TBM = EMU_FEAT(2, 2, 21),
    EMU_FEAT_PREFETCHW = EMU_FEAT(2, 2, 8),
    EMU_FEAT_SYSCALL = EMU_FEAT(2, 3, 11),
    EMU_FEAT_NX = EMU_FEAT(2, 3, 20),
    EMU_FEAT_RDTSCP = EMU_FEAT(2, 3, 27),
    EMU_FEAT_LM = EMU_FEAT(2, 3, 29),
};
bool emu_cpu_has(const Emu* e, u32 feature);                 // EmuFeature
