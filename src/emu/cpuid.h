#pragma once
// What the emulated CPU reports through `cpuid` (DESIGN.md §6.18 "CPUID is under our control"; docs/notes/emu-flow.md).
//
// A model is a table of leaves. The default model is a GenuineIntel family 6 core with everything up to SSE4.2 +
// POPCNT, CX16, LAHF/SAHF, LZCNT, PREFETCHW, RDTSCP, ERMS; no AVX / FMA / AES / XSAVE / OSXSAVE, no RDRAND / RDSEED,
// hypervisor bit clear; 4 cores / 4 threads, 32K L1 / 256K L2 / 8M L3, 39-bit physical / 48-bit virtual addresses.
// Other parts read it instead of hard-coding features: the SSE group (which instructions exist), the Windows layer
// (KUSER_SHARED_DATA.ProcessorFeatures, processor count) and instructions gated on a feature (rdrand, xgetbv).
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
};

const EmuCpuidModel* emu_cpuid_default();
const EmuCpuidModel* emu_cpuid_model(const Emu* e);         // e->cpuid or the default
// Leaf / subleaf as the model answers it (out = eax ebx ecx edx). Leaves above the highest basic / extended leaf
// return the highest basic leaf (Intel behaviour); missing leaves below it return zeros.
void emu_cpuid(const Emu* e, u32 leaf, u32 subleaf, u32 out[4]);

// Feature bits: (selector << 8) | (register << 5) | bit. Selector 0 = leaf 1, 1 = leaf 7.0, 2 = leaf 0x80000001;
// register 0..3 = eax ebx ecx edx.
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
    EMU_FEAT_PREFETCHW = EMU_FEAT(2, 2, 8),
    EMU_FEAT_SYSCALL = EMU_FEAT(2, 3, 11),
    EMU_FEAT_NX = EMU_FEAT(2, 3, 20),
    EMU_FEAT_RDTSCP = EMU_FEAT(2, 3, 27),
    EMU_FEAT_LM = EMU_FEAT(2, 3, 29),
};
bool emu_cpu_has(const Emu* e, u32 feature);                 // EmuFeature
