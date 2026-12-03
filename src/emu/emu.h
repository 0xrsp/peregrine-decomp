#pragma once
// x86-64 emulator core (DESIGN.md §6.18 "CPU core"; how to extend: "How to extend").
//
//   Emu e;  emu_init(&e, nullptr);                        // CPU + guest memory + decoded-block cache
//   emu_mem_map(&e.mem, 0x10000, 0x1000, EMU_PROT_RX);    // guest memory (mem.h); emu_mem_poke to fill it
//   e.cpu.rip = 0x10000;  e.cpu.gpr[EMU_RSP] = ...;
//   EmuRunOpts o = {};  o.max_insns = 1000000;
//   u8 why = emu_run(&e, &o);                             // EmuStopReason; details in e.stop
//
// Each basic block is decoded once (Zydis) into EmuInsn records (handler pointer + decoded operands) cached by guest
// address; writes to a page holding decoded code drop its blocks. Handlers come from per-group files that register
// themselves (EMU_OPS_REGISTER, emu_ops.h): there is no central instruction list. Guest faults never reach the host:
// they become EmuException records, delivered to the exception hook (the OS personality) or reported as a stop.
// The instruction counter is the clock (rdtsc and OS timers derive from it), so runs are deterministic.
// Public API: no Zydis types here (handler authors include emu/emu_ops.h).
#include "core/arena.h"
#include "core/hashmap.h"
#include "emu/cpu.h"
#include "emu/mem.h"
#include <atomic>

struct Emu;
struct EmuInsn;

// ---- decoded instructions ----

enum EmuOpKind : u8 {
    EMU_OPK_NONE,
    EMU_OPK_GPR,            // reg = EmuGpr, size 1 / 2 / 4 / 8 (al / ax / eax / rax, spl, r8b ...)
    EMU_OPK_GPR8H,          // ah / ch / dh / bh: reg = EmuGpr of the full register (0..3)
    EMU_OPK_MEM,            // effective address: [seg: base + index * scale + disp], size = access size
    EMU_OPK_IMM,            // val = immediate, sign- or zero-extended to 64 bits as the instruction defines;
                            // relative branch targets are resolved to the absolute address
    EMU_OPK_XMM,            // vector register: reg = 0..31, size 16 / 32 / 64 (xmm / ymm / zmm)
    EMU_OPK_SEG,            // reg = EmuSeg
    EMU_OPK_OTHER,          // any other register class (x87, cr, dr, bnd ...): val = ZydisRegister
    EMU_OPK_KMASK,          // opmask register k0-7 as an operand (kmov, vpcmp destinations ...): reg = 0..7
    EMU_OPK_MMX,            // MMX register mm0-7: reg = 0..7, size 8 (catch-all rows never see it: MMX rows use a
                            // predicate, emu_has_mmx)
};

enum EmuOpFlags : u8 {
    EMU_OPF_ADDR32 = 1,     // memory: 32-bit address size (0x67), the effective address wraps at 4 GiB
    EMU_OPF_AGEN = 2,       // memory: address only (lea, nop r/m), never accessed
    EMU_OPF_RIPREL = 4,     // memory: was rip-relative (disp holds the absolute address now)
    EMU_OPF_IMM_SIGNED = 8, // immediate: the encoding was sign-extended
    EMU_OPF_RMW = 16,       // memory: read and written by the instruction (emu_rd checks write access: a fault is a
                            // write fault, as on hardware)
    EMU_OPF_BCST = 32,      // memory: EVEX embedded broadcast {1toN}: size = one element, replicated (emu_vrd)
    EMU_OPF_VSIB = 64,      // memory: vector index (gather / scatter): index = vector register 0..31, size = one data
                            // element; addresses per element through emu_ea_vsib
};

struct EmuOp {
    u8 kind;                // EmuOpKind
    u8 size;                // bytes (operand / memory access size; 16 for xmm)
    u8 reg;                 // GPR / GPR8H / XMM / SEG
    u8 base, index;         // memory: EmuGpr or EMU_NOREG
    u8 scale;               // memory: 1 2 4 8 (0 without index)
    u8 seg;                 // memory: EMU_FS / EMU_GS (adds the base) or EMU_NOSEG
    u8 flags;               // EmuOpFlags
    i64 val;                // memory: displacement (absolute address for rip-relative); immediate value
};
static_assert(sizeof(EmuOp) == 16, "EmuOp is 16 bytes");

// Handler result.
enum EmuExec : u32 {
    EMU_EX_NEXT,            // retired; fall through to the next instruction
    EMU_EX_JUMP,            // retired; the handler set cpu.rip (branch taken, also for not-taken jcc: rip = next)
    EMU_EX_FAULT,           // not retired: exception in e->exc (emu_raise / emu_fault_mem); state unchanged, rip at insn
    EMU_EX_TRAP,            // retired: exception in e->exc, cpu.rip already set past the instruction (int3, int n)
    EMU_EX_STOP,            // retired: e->stop set (emu_stop_set), cpu.rip set by the handler (syscall without hook)
    EMU_EX_STOP_HERE,       // not retired: e->stop set, rip stays at the instruction (unimplemented, hlt)
    EMU_EX_REPEAT,          // part retired (rep string op: some iterations, e->icount advanced by the handler for all
                            // but one); rip stays at the instruction, which continues without re-firing code hooks /
                            // `until` (as RF does on hardware)
};

typedef u32 (*EmuOpFn)(Emu* e, const EmuInsn* in);

enum EmuPrefix : u8 {
    EMU_PFX_LOCK = 1,
    EMU_PFX_REP = 2,        // rep / repe / repz
    EMU_PFX_REPNE = 4,      // repne / repnz
};

enum EmuInsnFlags : u8 {
    EMU_IF_HOOK = 1,        // a code hook covers this address
    EMU_IF_ENDS_BLOCK = 2,
};

struct EmuInsn {
    EmuOpFn fn;
    u64 va;
    u16 mnemonic;           // ZydisMnemonic
    u8 len;
    u8 opcount;             // visible operands (op[0..opcount))
    u8 osize;               // operand size in bytes (Zydis operand_width / 8)
    u8 asize;               // address size in bytes
    u8 prefix;              // EmuPrefix
    u8 flags;               // EmuInsnFlags
    u8 seg;                 // segment override (EMU_FS / EMU_GS) for implicit memory operands (string ops)
    u8 enc;                 // EmuEncoding
    u8 vl;                  // vector length in bytes / 16: 1 (xmm, also every legacy SSE form), 2 (ymm), 4 (zmm)
    u8 evex;                // EVEX decorations (EmuEvexBits); 0 for other encodings
    u32 aux;                // row data (EmuOpRow.aux: condition code, ALU kind ...) or set by the row's setup
    EmuOp op[4];
};

inline u64 emu_next(const EmuInsn* in) { return in->va + in->len; }

enum EmuEncoding : u8 { EMU_ENC_LEGACY, EMU_ENC_VEX, EMU_ENC_EVEX, EMU_ENC_OTHER /* XOP, 3DNow!, MVEX */ };

// EmuInsn.evex: the opmask (bits 0..2; k0 = no masking, the {k} operand is not in op[]), {z}, and static rounding /
// {sae} (rounding implies SAE).
enum EmuEvexBits : u8 {
    EMU_EVEX_MASK = 7,
    EMU_EVEX_ZERO = 8,
    EMU_EVEX_RC_SHIFT = 4,  // bits 4..5: rounding control as MXCSR.RC (0 RN, 1 RD, 2 RU, 3 RZ) when EMU_EVEX_RC
    EMU_EVEX_RC = 0x40,     // static rounding {rn-sae} ...: use bits 4..5 instead of MXCSR.RC
    EMU_EVEX_SAE = 0x80,    // exceptions suppressed (no MXCSR flags, no #XM): {sae} or static rounding
};
inline u32 emu_vlen(const EmuInsn* in) { return in->vl * 16u; }

// ---- exceptions and stops ----

enum EmuVector : u8 {
    EMU_EXC_DE = 0,         // divide error
    EMU_EXC_DB = 1,
    EMU_EXC_BP = 3,         // int3
    EMU_EXC_OF = 4,
    EMU_EXC_UD = 6,         // invalid / unimplemented (with ud_on_unimplemented) instruction
    EMU_EXC_NM = 7,
    EMU_EXC_GP = 13,        // general protection (non-canonical address, privileged instruction)
    EMU_EXC_PF = 14,        // page fault: va / access / fault_kind valid
    EMU_EXC_MF = 16,
    EMU_EXC_AC = 17,
    EMU_EXC_XM = 19,        // SIMD floating point (code = MXCSR exception flags)
};

enum EmuExcFlags : u8 {
    EMU_EXCF_SOFT = 1,      // int n / int3 / into: a trap, cpu.rip is past the instruction
};

struct EmuException {
    u8 vector;              // EmuVector, or n for int n
    u8 flags;               // EmuExcFlags
    u8 access;              // #PF: EmuAccess
    u8 fault_kind;          // #PF / #GP from memory: EmuFaultKind
    u32 code;               // error code / #XM flags
    u64 rip;                // the faulting / trapping instruction
    u64 va;                 // #PF: faulting address; #GP from a non-canonical access: that address
};

enum EmuStopReason : u8 {
    EMU_STOP_NONE,
    EMU_STOP_INSN_LIMIT,    // EmuRunOpts.max_insns retired (rip = next instruction to run)
    EMU_STOP_TIME_LIMIT,    // wall-clock limit
    EMU_STOP_MEM_LIMIT,     // guest memory limit reached (rip at the instruction that needed memory)
    EMU_STOP_UNTIL,         // reached EmuRunOpts.until (not executed)
    EMU_STOP_HOOK,          // a hook returned EMU_HOOK_STOP or called emu_stop_set (code hook: rip = hooked insn)
    EMU_STOP_REQUESTED,     // emu_request_stop (any thread)
    EMU_STOP_SYSCALL,       // `syscall` without syscall hook: rip past it, rcx / r11 as the CPU sets them
    EMU_STOP_EXCEPTION,     // guest exception nobody handled: e->stop.exc
    EMU_STOP_UNIMPLEMENTED, // no handler for the instruction at rip (e->stop.msg names it)
    EMU_STOP_HALT,          // hlt
    EMU_STOP_RETURNED,      // function mode: returned to the sentinel address
    EMU_STOP_ERROR,         // host-side problem (out of host memory)
    EMU_STOP_COUNT,
};
const char* emu_stop_name(u8 reason);

struct EmuStop {
    u8 reason;              // EmuStopReason
    u16 mnemonic;           // UNIMPLEMENTED: the ZydisMnemonic
    u64 rip;                // cpu.rip at the stop
    EmuException exc;       // EXCEPTION
    char msg[160];          // human-readable ("unimplemented instruction pdep at 0x140001000")
};

// ---- hooks ----

enum EmuHookResult : u32 {
    EMU_HOOK_CONTINUE,      // code hook: execute the instruction; exception hook: handled, continue at cpu.rip
    EMU_HOOK_STOP,          // stop (EMU_STOP_HOOK unless the hook set another reason with emu_stop_set)
    EMU_HOOK_JUMP,          // code hook: the hook changed cpu.rip / state; skip the instruction (import stubs)
};

// Called before the instruction at `va` executes.
typedef u32 (*EmuCodeHookFn)(Emu* e, u64 va, void* user);
// Guest exception (e->exc). Return CONTINUE after redirecting execution (Windows: push EXCEPTION_RECORD + CONTEXT and
// set rip = KiUserExceptionDispatcher), STOP to report it.
typedef u32 (*EmuExcHookFn)(Emu* e, EmuException* x, void* user);
// `syscall` executed (cpu.rip already past it, rcx = return rip, r11 = rflags). The OS personality reads rax / r10 /
// rdx / r8 / r9 / stack, writes rax. CONTINUE runs on at cpu.rip; STOP ends the run.
typedef u32 (*EmuSyscallFn)(Emu* e, void* user);

struct EmuCodeHook {
    u64 lo, hi;             // [lo, hi)
    EmuCodeHookFn fn;
    void* user;
    u32 id;
};

// ---- decoded-block cache (block.cpp) ----

struct EmuBlock {
    u64 va, end;            // [va, end): bytes covered (at most two pages: blocks stop at the first page boundary)
    EmuInsn* insns;         // `count` records in the cache's arena
    u16 count;
    u8 dead;                // dropped (code written / protection changed); memory stays valid until the next flush
    u8 hooks;               // some instruction has EMU_IF_HOOK (the run loop checks hooks only in such blocks)
    u8 pad[4];
    u32 page_next[2];       // per-page block lists: next link ((id*2+slot)+1), 0 = end
};

// Direct-mapped lookup in front of by_va (the run loop asks for a block at every branch): an entry is used only when
// its block is still live (`dead` is checked), so invalidation needs no extra work; a flush clears it.
constexpr u32 EMU_JC_SIZE = 4096;
struct EmuJcEntry {
    u64 va;
    u32 id;
    u32 pad;
};

struct EmuBlockCache {
    Arena arena;            // EmuInsn storage; reset (every block dropped) when full
    Vec<EmuBlock> blocks;
    EmuJcEntry* jc;         // EMU_JC_SIZE entries (VirtualAlloc'd with the machine)
    HashMap by_va;          // block start -> block id (live blocks only)
    HashMap by_page;        // page number -> head link ((id*2+slot)+1) of the blocks touching that page
    bool flush_pending;     // code hooks changed: flush before the next lookup
    u64 flushes, decoded, invalidated;
};

// ---- backend ----

struct EmuRunOpts {
    u64 max_insns;          // 0: e->default_max_insns
    u64 until;              // stop before executing this address (EMU_NO_ADDR = none; 0 is treated as none too)
    u32 time_ms;            // 0: e->default_time_ms
};
constexpr u64 EMU_NO_ADDR = ~0ull;

// A CPU backend is a plain table of functions (the interpreter now; WHPX later).
struct EmuBackend {
    const char* name;
    u8 (*run)(Emu* e, const EmuRunOpts* o);         // returns EmuStopReason
    void (*code_changed)(Emu* e, u64 va, u64 size); // guest code bytes / protections changed (drop translations)
    void (*hooks_changed)(Emu* e);                  // code hooks added / removed
};
extern const EmuBackend g_emu_interp;

// ---- the machine ----

struct Emu {
    EmuCpu cpu;
    EmuMem mem;
    u64 icount;             // retired instructions since emu_init: the clock
    u64 tsc_offset;         // rdtsc = tsc_offset + icount * tsc_per_insn
    u32 tsc_per_insn;
    bool ud_on_unimplemented;   // raise #UD instead of stopping with EMU_STOP_UNIMPLEMENTED
    bool no_fast_paths;     // decode with the generic handlers only (ops_fast.cpp off: cross-checks, debugging)
    u64 default_max_insns;  // per run when EmuRunOpts.max_insns is 0
    u32 default_time_ms;

    EmuStop stop;           // why the last run stopped
    EmuException exc;       // pending exception (handlers fill it through emu_raise)

    const EmuBackend* backend;
    EmuBlockCache bc;

    Vec<EmuCodeHook> code_hooks;
    u32 next_hook_id;
    EmuExcHookFn exc_hook;
    void* exc_user;
    EmuSyscallFn syscall_hook;
    void* syscall_user;
    void* os;               // OS personality (WinProcess* ...)

    // run state
    u8 attention;           // same-thread: leave the current block (code written, a hook asked to stop)
    u8 stop_pending;        // a hook called emu_stop_set mid-instruction
    u8 check_time;          // a syscall / hook ran: check wall-clock deadline at the next block boundary
    u64 resume_va;          // skip the hook / until check once when resuming at this address
    u64 run_limit;          // icount at which the current run stops (handlers that retire several steps: rep ops)
    const struct EmuCpuidModel* cpuid;     // what cpuid reports (emu/cpuid.h); null = the default model
    std::atomic<u32> stop_request;
};

struct EmuConfig {
    u64 mem_limit;          // guest memory (bytes of touched pages), default 1 GiB
    u64 max_insns;          // default per-run instruction limit, default 100 M
    u32 time_ms;            // default per-run wall-clock limit, default 10 s
};

bool emu_init(Emu* e, const EmuConfig* cfg);       // cfg may be null
void emu_free(Emu* e);

u8 emu_run(Emu* e, const EmuRunOpts* o);           // EmuStopReason (also e->stop.reason)
u8 emu_step(Emu* e);                               // exactly one instruction (or the exception it raises)
void emu_request_stop(Emu* e);                     // thread-safe: the run stops at the next block boundary
// Records a stop reason from a hook / handler (printf-style message); the run stops after the current instruction.
void emu_stop_set(Emu* e, u8 reason, const char* fmt, ...);

inline u64 emu_tsc(const Emu* e) { return e->tsc_offset + e->icount * e->tsc_per_insn; }

// Copy-on-write snapshots: CPU state, guest memory (frames shared until written) and the clock. Restoring keeps the
// machine's hooks and configuration; OS personality state (handles, threads) is the personality's to snapshot.
struct EmuSnapshot {
    EmuCpu cpu;
    EmuMem mem;
    u64 icount;
    bool valid;
};
bool emu_snapshot_take(Emu* e, EmuSnapshot* s);
bool emu_snapshot_restore(Emu* e, EmuSnapshot* s);    // the snapshot stays valid (restore again later)
void emu_snapshot_free(EmuSnapshot* s);

u32 emu_hook_code(Emu* e, u64 lo, u64 hi, EmuCodeHookFn fn, void* user);   // id (never 0); [lo, hi)
bool emu_hook_code_remove(Emu* e, u32 id);
u32 emu_hook_mem(Emu* e, u64 lo, u64 hi, u8 access, EmuMemHookFn fn, void* user);  // EmuAccess read / write
bool emu_hook_mem_remove(Emu* e, u32 id);

// Block cache maintenance (the interpreter backend uses these; code_changed callbacks forward here).
void emu_blocks_flush(Emu* e);
void emu_blocks_invalidate_page(Emu* e, u64 page_va);
const EmuBlock* emu_block_get(Emu* e, u64 va);    // decodes on a miss; null when the fetch faulted (e->exc set)
const EmuInsn* emu_block_insns(const Emu* e, const EmuBlock* b);

// Raising exceptions from handlers / hooks. emu_raise returns EMU_EX_FAULT (exception at cpu.rip, not retired).
u32 emu_raise(Emu* e, u8 vector, u32 code = 0);
// Converts e->mem.fault after a failed access: #PF (or #GP for non-canonical addresses) -> EMU_EX_FAULT; the memory
// limit -> EMU_STOP_MEM_LIMIT and EMU_EX_STOP_HERE. Handlers return its result.
u32 emu_fault_mem(Emu* e);
// Trap after the instruction (int3, int n, int1): exc.rip = the instruction, cpu.rip = past it. Returns EMU_EX_TRAP.
u32 emu_trap(Emu* e, const EmuInsn* in, u8 vector);

// Instruction table diagnostics (rows come from EMU_OPS_REGISTER in emu_ops.h).
bool emu_ops_has(u16 mnemonic);
u32 emu_ops_mnemonic_count();                     // mnemonics with at least one handler
// Mnemonics registered twice without an operand-form predicate (a merge conflict between groups): count, names.
u32 emu_ops_duplicates(char* buf, u32 cap);
// ZydisMnemonic of a mnemonic name ("add"), or 0 (ZYDIS_MNEMONIC_INVALID).
u16 emu_mnemonic_find(const char* name);

// Static facts about one encoded instruction (Zydis-free, for the differential test harness and tools).
struct EmuMemOpInfo {
    u8 base, index;         // EmuGpr or EMU_NOREG
    u8 scale;
    u8 size;                // bytes accessed
    u8 seg;                 // EMU_FS / EMU_GS / EMU_NOSEG
    u8 access;              // EmuAccess bits (0 for address-only operands: lea)
    u8 riprel, addr32;
    u8 hidden;              // implicit operand (push / pop stack slot, string op rsi / rdi)
    u8 vsib;                // index is a vector register (gather / scatter): index = its number 0..31, vsib_bytes =
                            // index element size (4 / 8), size = one data element
    u8 vsib_bytes;
    u8 bcst;                // EVEX embedded broadcast: size = one element
    i64 disp;
};
struct EmuInsnInfo {
    u16 mnemonic;
    u8 len;
    u8 mem_count;
    bool writes_rip;        // any branch, call, ret, syscall, int
    bool vex;               // not a legacy encoding (VEX / EVEX / XOP / 3DNow!)
    u8 enc;                 // EmuEncoding
    u16 isa_set;            // ZydisISASet (what the instruction needs: emu_isa_allowed)
    bool handled;           // the emulator has a handler for this operand form
    u32 flags_tested, flags_modified, flags_undefined;     // RFLAGS bits (Zydis tables)
    EmuMemOpInfo mem[4];
};
bool emu_insn_info(const u8* code, u32 len, u64 va, EmuInsnInfo* out);

// Formats one guest instruction at `va` (Intel syntax) from guest memory; false when unreadable.
bool emu_format_insn(Emu* e, u64 va, char* buf, u32 cap);
const char* emu_mnemonic_name(u16 mnemonic);
