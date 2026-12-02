#pragma once
// x86-64 CPU state of the emulator (DESIGN.md §6.18). Plain data: a thread switch copies the whole struct, a snapshot
// stores it, views read it through the register table (name, offset, size) without knowing the layout.
//
// Flags are kept materialized in `rflags` (no lazy flags): every handler computes the six status flags right away
// with the helpers in emu_ops.h. Handlers read and write flags only through those helpers, so a lazy scheme can
// replace this later without touching handlers (docs/notes/emu-core.md, "flags").
#include "core/types.h"

// GPR numbers follow the x86 encoding: rax rcx rdx rbx rsp rbp rsi rdi r8 .. r15.
enum EmuGpr : u8 {
    EMU_RAX, EMU_RCX, EMU_RDX, EMU_RBX, EMU_RSP, EMU_RBP, EMU_RSI, EMU_RDI,
    EMU_R8, EMU_R9, EMU_R10, EMU_R11, EMU_R12, EMU_R13, EMU_R14, EMU_R15,
    EMU_GPR_COUNT,
    EMU_NOREG = 0xFF,
};

enum EmuSeg : u8 { EMU_ES, EMU_CS, EMU_SS, EMU_DS, EMU_FS, EMU_GS, EMU_SEG_COUNT, EMU_NOSEG = 0xFF };

// RFLAGS bits.
enum : u64 {
    EMU_CF = 1ull << 0,
    EMU_PF = 1ull << 2,
    EMU_AF = 1ull << 4,
    EMU_ZF = 1ull << 6,
    EMU_SF = 1ull << 7,
    EMU_TF = 1ull << 8,
    EMU_IF = 1ull << 9,
    EMU_DF = 1ull << 10,
    EMU_OF = 1ull << 11,
    EMU_AC = 1ull << 18,
    EMU_ID = 1ull << 21,
    EMU_STATUS_FLAGS = EMU_CF | EMU_PF | EMU_AF | EMU_ZF | EMU_SF | EMU_OF,
    // Bits user code can change with popf (IOPL / IF / VM etc. are kept).
    EMU_USER_FLAGS = EMU_STATUS_FLAGS | EMU_TF | EMU_DF | EMU_AC | EMU_ID,
    EMU_FLAGS_FIXED = 1ull << 1,        // always 1
    EMU_FLAGS_INIT = EMU_FLAGS_FIXED | EMU_IF,
};

union EmuXmm {
    u8 b[16];
    u16 w[8];
    u32 d[4];
    u64 q[2];
    i8 sb[16];
    i16 sw[8];
    i32 sd[4];
    i64 sq[2];
    f32 f[4];
    f64 g[2];
};
static_assert(sizeof(EmuXmm) == 16, "EmuXmm is 16 bytes");

struct EmuCpu {
    u64 gpr[EMU_GPR_COUNT];
    u64 rip;
    u64 rflags;
    u16 seg[EMU_SEG_COUNT];             // selectors (long mode: only FS / GS bases matter)
    u16 pad0;
    u32 mxcsr;
    u64 fs_base, gs_base;
    alignas(16) EmuXmm xmm[16];
    // x87 / MMX state as fxsave lays it out: fxsave / fxrstor (CONTEXT.FltSave) round-trip it; ops_x87.cpp has the
    // loads / stores / fprem subset (no x87 arithmetic yet, no MMX). AVX state: later.
    u16 fcw, fsw;                       // control word (reset 0x027F as Windows x64 threads; fninit 0x037F) / status
                                        // word (TOP in bits 11..13)
    u8 ftw;                             // abridged tag word (fxsave format: bit i = physical register i valid)
    u8 pad1;
    u16 fop;
    u64 fip, fdp;
    alignas(16) u8 st[8][16];           // ST0-7 / MM0-7 slots of the fxsave area (80 bits + 6 reserved bytes)
};

void emu_cpu_reset(EmuCpu* c);          // zero registers, rflags = 0x202, mxcsr = 0x1F80, Windows user selectors

// ---- register table: generic register views (target model, debugger panels, CLI) ----

enum EmuRegKind : u8 { EMU_REGK_GPR, EMU_REGK_IP, EMU_REGK_FLAGS, EMU_REGK_SEG, EMU_REGK_BASE, EMU_REGK_VEC, EMU_REGK_CTRL };

struct EmuRegDesc {
    const char* name;                   // lower case ("rax", "fs_base", "xmm0")
    u16 offset;                         // byte offset in EmuCpu
    u8 size;                            // bytes
    u8 kind;                            // EmuRegKind
};

u32 emu_reg_count();
const EmuRegDesc* emu_reg_at(u32 i);
const EmuRegDesc* emu_reg_find(const char* name);      // case-insensitive; also eax / ax / al style sub-registers
// Reads / writes a register by descriptor (sub-registers: zero-extended reads; writes follow the x86 rule for the
// size: 32-bit writes clear the upper half, 8 / 16-bit writes merge). size <= 16; out/in hold `d->size` bytes.
void emu_reg_get(const EmuCpu* c, const EmuRegDesc* d, void* out);
void emu_reg_set(EmuCpu* c, const EmuRegDesc* d, const void* in);
