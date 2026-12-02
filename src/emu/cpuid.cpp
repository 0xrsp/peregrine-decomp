// The default CPUID model and its lookup (cpuid.h). Values follow the Intel SDM vol. 2A "CPUID" tables.
#include "emu/cpuid.h"
#include "emu/emu.h"

namespace {

// Leaf 1: family 6, model 0x2C (extended model 2), stepping 2. EBX: CLFLUSH line 8 * 8 = 64 bytes, 4 logical
// processors per package, initial APIC id 0.
constexpr u32 F1_EAX = 0x000206C2;
constexpr u32 F1_EBX = 0x00040800;
// SSE3 SSSE3 CX16 SSE4.1 SSE4.2 POPCNT (no PCLMULQDQ / MONITOR / MOVBE / AES / XSAVE / OSXSAVE / AVX / RDRAND /
// hypervisor).
constexpr u32 F1_ECX = (1u << 0) | (1u << 9) | (1u << 13) | (1u << 19) | (1u << 20) | (1u << 23);
// FPU VME DE PSE TSC MSR PAE MCE CX8 APIC SEP MTRR PGE MCA CMOV PAT PSE36 CLFSH MMX FXSR SSE SSE2 HTT: the x86-64
// baseline (MMX / x87 are reported because every x64 CPU has them; the emulator implements only their control ops).
constexpr u32 F1_EDX = 0x178BFBFF;
// Leaf 7.0 EBX: ERMS (rep movsb / stosb are fast here too: page-sized bulk copies).
constexpr u32 F7_EBX = 1u << 9;
// 0x80000001: ECX LAHF/SAHF in 64-bit mode, LZCNT, PREFETCHW; EDX SYSCALL, NX, RDTSCP, LM.
constexpr u32 E1_ECX = (1u << 0) | (1u << 5) | (1u << 8);
constexpr u32 E1_EDX = (1u << 11) | (1u << 20) | (1u << 27) | (1u << 29);

// Deterministic cache parameters (leaf 4): type | level << 5 | self-init << 8 | (sharing - 1) << 14 |
// (cores - 1) << 26; EBX = (line - 1) | (partitions - 1) << 12 | (ways - 1) << 22; ECX = sets - 1.
constexpr u32 C4(u32 type, u32 level, u32 sharing) { return type | level << 5 | 1u << 8 | (sharing - 1) << 14 | 3u << 26; }
constexpr u32 C4B(u32 ways) { return 63 | (ways - 1) << 22; }

const EmuCpuidLeaf s_default_leaves[] = {
    { 0x0, EMU_CPUID_ANY, 0x0B, 0x756E6547, 0x6C65746E, 0x49656E69 },          // max 0xB, "GenuineIntel"
    { 0x1, EMU_CPUID_ANY, F1_EAX, F1_EBX, F1_ECX, F1_EDX },
    { 0x2, EMU_CPUID_ANY, 0x0000FF01, 0, 0, 0 },                               // descriptor 0xFF: use leaf 4
    { 0x4, 0, C4(1, 1, 1), C4B(8), 63, 0 },                                     // L1d 32 KiB 8-way
    { 0x4, 1, C4(2, 1, 1), C4B(8), 63, 0 },                                     // L1i 32 KiB 8-way
    { 0x4, 2, C4(3, 2, 1), C4B(8), 511, 0 },                                    // L2 256 KiB 8-way
    { 0x4, 3, C4(3, 3, 4), C4B(16), 8191, 2 },                                  // L3 8 MiB 16-way, inclusive
    { 0x7, 0, 0, F7_EBX, 0, 0 },
    { 0xB, 0, 0, 1, 0x100, 0 },                                                 // SMT level: 1 thread per core
    { 0xB, 1, 2, 4, 0x201, 0 },                                                 // core level: 4 logical
    { 0xB, 2, 0, 0, 2, 0 },                                                     // invalid level
    { 0x80000000, EMU_CPUID_ANY, 0x80000008, 0, 0, 0 },
    { 0x80000001, EMU_CPUID_ANY, 0, 0, E1_ECX, E1_EDX },
    // "Peregrine Emulated x86-64 CPU"
    { 0x80000002, EMU_CPUID_ANY, 0x65726550, 0x6E697267, 0x6D452065, 0x74616C75 },
    { 0x80000003, EMU_CPUID_ANY, 0x78206465, 0x362D3638, 0x50432034, 0x00000055 },
    { 0x80000004, EMU_CPUID_ANY, 0, 0, 0, 0 },
    { 0x80000006, EMU_CPUID_ANY, 0, 0, 0x01006040, 0 },                        // L2: 256 KiB, 8-way, 64-byte lines
    { 0x80000007, EMU_CPUID_ANY, 0, 0, 0, 0x100 },                              // invariant TSC
    { 0x80000008, EMU_CPUID_ANY, 0x3027, 0, 0, 0 },                             // 39-bit physical, 48-bit virtual
};

const EmuCpuidModel s_default = { "GenuineIntel family 6 model 2C, SSE4.2, no AVX", s_default_leaves,
                                  ARRAY_COUNT(s_default_leaves), 4, 0x5045524547524E45ull };

const EmuCpuidLeaf* find(const EmuCpuidModel* m, u32 leaf, u32 sub) {
    for (u32 i = 0; i < m->count; ++i) {
        const EmuCpuidLeaf* l = &m->leaves[i];
        if (l->leaf == leaf && (l->subleaf == EMU_CPUID_ANY || l->subleaf == sub)) return l;
    }
    return nullptr;
}

u32 max_leaf(const EmuCpuidModel* m, u32 base) {
    const EmuCpuidLeaf* l = find(m, base, 0);
    return l ? l->eax : 0;
}

}  // namespace

const EmuCpuidModel* emu_cpuid_default() { return &s_default; }

const EmuCpuidModel* emu_cpuid_model(const Emu* e) { return e && e->cpuid ? e->cpuid : &s_default; }

void emu_cpuid(const Emu* e, u32 leaf, u32 subleaf, u32 out[4]) {
    const EmuCpuidModel* m = emu_cpuid_model(e);
    const u32 max_basic = max_leaf(m, 0);
    const u32 max_ext = max_leaf(m, 0x80000000);
    const bool ext = leaf >= 0x80000000;
    if ((!ext && leaf > max_basic) || (ext && leaf > max_ext)) leaf = max_basic;     // Intel: highest basic leaf
    const EmuCpuidLeaf* l = find(m, leaf, subleaf);
    out[0] = l ? l->eax : 0;
    out[1] = l ? l->ebx : 0;
    out[2] = l ? l->ecx : 0;
    out[3] = l ? l->edx : 0;
    // Leaf 0xB: ECX[7:0] echoes the input level even for invalid levels.
    if (leaf == 0xB) out[2] = (out[2] & ~0xFFu) | (subleaf & 0xFF);
}

bool emu_cpu_has(const Emu* e, u32 feature) {
    static const u32 leaves[3] = { 1, 7, 0x80000001 };
    const u32 sel = feature >> 8;
    if (sel >= 3) return false;
    u32 r[4];
    emu_cpuid(e, leaves[sel], 0, r);
    return (r[(feature >> 5) & 3] >> (feature & 31)) & 1;
}
