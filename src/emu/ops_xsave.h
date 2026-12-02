#pragma once
// XSAVE-managed processor state (DESIGN.md §6.18 "Instruction set"): the area layout a CPUID model reports (leaf 0xD),
// which state components are in use, and component images in the XSAVE formats. Shared by the xsave / xrstor family
// and xgetbv (ops_xsave.cpp, ops_system.cpp) and the Windows layer (KUSER_SHARED_DATA.XState, CONTEXT_XSTATE).
//
// Components: 0 x87, 1 SSE (xmm0-15 + MXCSR), 2 AVX (ymm upper halves), 5 opmask k0-7, 6 ZMM_Hi256 (zmm0-15 bits
// 256..511), 7 Hi16_ZMM (zmm16-31). Others the model may enable (PKRU, AMX ...) have no emulated state: always in
// their initial configuration (zeros), loads ignored.
//
// In use (XINUSE) is computed from the register contents: a component is in use iff it differs from its initial
// configuration (x87: FCW 0x37F, FSW / FTW 0, ST0-7 0; the others all zero). Hardware tracks writes instead (Zen 4: a
// load of zeros marks the component in use, zero idioms / VEX zeroing / vzeroupper / an xrstor of init values clear
// it) and is allowed to report "in use" for a component in its initial state; the content rule is the deterministic
// lower bound and matches the host whenever the state was produced by those clearing paths or holds non-zero data.
#include "emu/cpu.h"

struct EmuCpuidModel;

enum : u32 {
    EMU_XS_LEGACY = 512,            // legacy region (fxsave layout)
    EMU_XS_HEADER = 64,             // XSAVE header at 512: XSTATE_BV, XCOMP_BV, 48 reserved bytes
    EMU_XS_EXT = 576,               // first extended component in both formats
    EMU_XS_MAX = 0x3000,            // largest area handled (standard format, AMX included: 0x2B00)
    EMU_XS_X87_INIT_FCW = 0x37F,
    EMU_XS_MXCSR_INIT = 0x1F80,
};
constexpr u64 EMU_XCOMP_COMPACTED = 1ull << 63;    // XCOMP_BV bit 63: compacted format

struct EmuXsaveLayout {
    u64 xcr0;                       // enabled components (0: no XSAVE / OSXSAVE)
    u64 align64;                    // components 64-byte aligned in the compacted format (leaf 0xD.i ECX bit 1)
    u32 offset[64];                 // standard-format offset (x87 0, SSE 160: their parts of the legacy region)
    u32 size[64];                   // x87 160, SSE 256 (xmm0-15), others leaf 0xD.i EAX
    u32 std_size;                   // standard format with every enabled component (leaf 0xD.0 EBX)
    bool xsaveopt, xsavec, xgetbv1, xsaves; // leaf 0xD.1 EAX
};
void emu_xsave_layout(const EmuCpuidModel* m, EmuXsaveLayout* l);
// Standard format: bytes from the area start up to the end of the last component of `rfbm` (at least 576).
u32 emu_xsave_std_size(const EmuXsaveLayout* l, u64 rfbm);
// Compacted format for the components of `xcomp_bv` (bit 63 ignored): fills off[i] for each extended component in it
// and returns the area size (576 + their sizes, 64-byte alignment where the model asks for it).
u32 emu_xsave_compact(const EmuXsaveLayout* l, u64 xcomp_bv, u32 off[64]);
// XINUSE & xcr0 by content (see above). sse_mxcsr: bit 1 also when MXCSR != 0x1F80 (xgetbv 1 and xsavec report it so;
// xsave / xsaveopt decide XSTATE_BV[1] from the xmm registers alone).
u64 emu_xinuse(const EmuCpu* c, u64 xcr0, bool sse_mxcsr);
// An extended component (i >= 2) as an XSAVE area stores it (`size` bytes, zeros past the emulated state) / loaded
// from one (in == null: its initial configuration).
void emu_xsave_get(const EmuCpu* c, u32 i, u8* out, u32 size);
void emu_xsave_put(EmuCpu* c, u32 i, const u8* in, u32 size);
