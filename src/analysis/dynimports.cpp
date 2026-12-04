// Dynamic imports (dynimport.h): GetProcAddress / dlsym sites with constant names, the libraries LoadLibrary /
// GetModuleHandle / dlopen name, resolver wrappers, and export-hash lookups (apihash.h). Register values
// are tracked backwards through the block and single-predecessor blocks (like syscall numbers), x86 stack arguments
// through the pushes in front of the call; the resolved pointer is followed forwards to a global or an indirect call.
#include "analysis/dynimport.h"
#include "analysis/dynimport_internal.h"
#include "analysis/apihash.h"
#include "analysis/crypto.h"
#include "arch/zyd.h"
#include "core/file.h"
#include "core/jobs.h"
#include "core/sort.h"
#include "core/vec.h"
#include <windows.h>
#include <atomic>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

#include "analysis/syscalls_win_builds.inc"

std::atomic<u32> g_ord_slot_seen{ 0 };

constexpr u32 MAX_BACK_BLOCKS = 6;
constexpr u32 MAX_DEPTH = 6;            // register copies followed backwards
constexpr u32 MAX_FWD_BLOCKS = 8;
constexpr u32 MAX_FWD_INSNS = 96;
constexpr u32 WRAPPER_MAX_INSNS = 80;   // a resolver wrapper is a small function
constexpr u32 MOD_WRAPPER_MAX_INSNS = 1024; // a library-loader wrapper (LoadNativeLibrary* / PinSystemLibrary)
constexpr u32 MAX_ROUNDS = 3;           // wrappers of wrappers
constexpr u32 MAX_MOD_ROUNDS = 4;       // library-loader wrappers of wrappers
constexpr u32 MAX_NAME = 256;

constexpr u8 ARG_X86_ECX = 0xFE;        // x86 fastcall / thiscall register argument
constexpr u8 ARG_X86_EDX = 0xFF;

constexpr u32 MAX_POINTERS = 64;        // looked-up pointers that are resolvers themselves
constexpr u32 MAX_STACK_INSNS = 256;    // how far back a stack slot's store / a path buffer's writer is searched
constexpr u32 MAX_PATH_CALLS = 20000;   // calls examined for built library paths, per image
constexpr u32 MAX_TABLE = 4096;         // entries of one pointer table, and of all of them
constexpr u32 MAX_TABLE_ALL = 65536;
constexpr u32 MAX_SOURCES = 4096;       // instructions looked at for the sources of one register
constexpr u32 MAX_PTR_PASSES = 3;       // pointers found through pointers

enum ResolverKind : u8 {
    RK_NONE, RK_LOADLIB_A, RK_LOADLIB_W, RK_MOD_A, RK_MOD_W, RK_DLOPEN, RK_GETPROC, RK_DLSYM,
    RK_GETTER,                          // a library's own lookup function: (module / instance, name)
    RK_GETTER1,                         // the same, the name is the only argument (wglGetProcAddress)
    RK_MODEX_A, RK_MODEX_W,             // GetModuleHandleEx(flags, name, &handle)
    RK_TABLE,                           // fills a table: (library, count, names, size, table, ...)
    RK_LDR_LOADDLL,                     // LdrLoadDll(path, flags, &UNICODE_STRING, &hMod)
    RK_LDR_GETPROC,                     // LdrGetProcedureAddress[Ex](hMod, &ANSI_STRING, ord, &pfn[, flags])
    RK_MM_GETPROC,                      // MmGetSystemRoutineAddress(&UNICODE_STRING)
    RK_RTL_INIT_A, RK_RTL_INIT_W,       // RtlInitAnsiString / RtlInitString / RtlInitUnicodeString
};
enum ModMode : u8 {
    MOD_NONE, MOD_ARG /* handle argument */, MOD_LIB_A, MOD_LIB_W /* library-name argument */,
    MOD_MOD_A, MOD_MOD_W /* GetModuleHandle / dlopen name argument: NULL = process */, MOD_FIXED,
};

// Internal sentinel for GetModuleHandle*(NULL) / dlopen(NULL, ...): never stored in DynImport.lib (recorded as DIF_PROCESS).
constexpr char SELF_MOD[] = "";

enum NameMode : u8 { NAME_ARG, NAME_FIXED, ORD_FIXED };

struct Resolver {                       // a wrapper whose calls resolve an export
    Rva func;
    u8 kind;                            // RK_GETPROC / RK_DLSYM
    u8 name_mode;                       // NameMode: the name is argument `name_arg`, or always `name` / `ordinal`
    u8 name_arg;
    u8 mod_mode;                        // ModMode
    u8 mod_arg;
    bool strip_colons;                  // skips leading "::" on the name argument (Crashpad)
    u16 ordinal;
    u32 round;                          // discovery round (calls are processed the round after)
    const char* lib;                    // MOD_FIXED
    const char* name;                   // NAME_FIXED (a function returning GetProcAddress(h, "X"))
};

struct ModWrapper {                     // a wrapper whose calls load or return a module handle
    Rva func;
    u8 mod_mode;                        // ModMode: MOD_FIXED, MOD_LIB_A/W, MOD_MOD_A/W
    u8 name_arg;                        // library-name argument (unless MOD_FIXED)
    u8 out_arg;                         // when != 0xFF, writes the handle to [arg[out_arg] + out_off]
    i32 out_off;
    u32 round;
    const char* lib;                    // MOD_FIXED
};

enum ValKind : u8 {
    V_UNK, V_CONST, V_ADDR, V_LOAD, V_RET, V_ARG,
    V_FRAME,                            // address of a stack slot: base register x, displacement c
    V_OUT,                              // written by GetModuleHandleEx / out-field ModWrapper through its out argument
    V_DEREF_FRAME,                      // value loaded from [frame_base + off] (libc++ SSO heap path)
    V_ARG_FIELD,                        // value loaded from [arg_k + disp] (caller struct-field / SSO param heap path)
};
struct Val {
    u8 kind;
    u32 x;                              // V_ADDR / V_LOAD: rva; V_RET / V_OUT: call insn index; V_ARG / V_ARG_FIELD: arg number
    u64 c;                              // V_CONST; V_FRAME / V_DEREF_FRAME / V_ARG_FIELD: displacement
};
constexpr Val UNK = { V_UNK, 0, 0 };

struct ModGlobal {
    Rva rva;
    const char* lib;
};

struct Target {                         // an address whose callers reach an import resolver
    Rva rva;
    u8 kind;                            // ResolverKind
    u8 args;                            // x86: stack arguments it pops itself (stdcall), 0 when unknown
    const char* lib;                    // library a looked-up getter (e.g. vkGetInstanceProcAddr) came from
};

struct DynSite {                        // a call / jump reaching a resolver
    u32 insn;
    u8 kind;                            // ResolverKind
    const char* lib;                    // Target.lib when the callee is a looked-up getter
};

struct Scan {
    Analysis* a;
    const Image* img;
    bool x64, sysv;
    bool vm;                            // the image also holds bytecode (Func.isa): x86 only is scanned
    ZydisDecoder dec;
    u32* preds;                         // single predecessor per block, NONE
    Vec<Target> targets;                // import slots / stubs / thunks of the resolvers, globals holding one
    Vec<Target> ptr_sites;              // by instruction: calls returning a resolver, calls through a looked-up one
    u32 table_entries;                  // recorded so far (MAX_TABLE_ALL)
    u32 path_calls;                     // calls examined for built paths (MAX_PATH_CALLS)
    u8* seen;                           // per instruction: recorded already (pointer passes only)
    Vec<ModGlobal> mods;                // handle globals (sorted once filled)
    Vec<ModWrapper> mod_wrappers;       // library-loader wrappers (sorted linearly, few entries)
    Vec<Resolver> resolvers;
    Vec<Rva> null_handle_sites;         // GetProcAddress(NULL, ...) probes
    Vec<DynEmuHashProbe> emu_hash_probes;
    Vec<DynEmuStrProbe> emu_str_probes;
    bool has_walker;
    bool promoted_walkers;
    Vec<DynImport> out;
};

// ---- small helpers ---------------------------------------------------------------------------------------

bool is_call(u8 flow) { return flow == FLOW_CALL || flow == FLOW_CALL_IND || flow == FLOW_CALL_NORET; }

u32 avail_at(const Image* img, Rva rva) {
    if (rva >= img->mem_size) return 0;
    const u32 n = img->mem_size - rva;
    return n < 15 ? n : 15;
}

bool reg_ops(const Scan* S, const Insn& in, X86RegOps* ops) {
    const u32 n = avail_at(S->img, in.rva);
    return n && x86_reg_ops(S->img->arch, S->img->mem + in.rva, n, ops);
}

// Address of an absolute / rip-relative memory operand without base or index (x86 `mov [moffs], eax` included).
Rva abs_target(const Scan* S, const Insn& in, const X86RegOps& ops) {
    if (ops.mem_base != 0xFF || ops.mem_index != 0xFF) return RVA_NONE;
    if (in.target != RVA_NONE) return in.target;
    return S->x64 ? RVA_NONE : image_rva(S->img, (u64)(u32)ops.mem_disp);
}

// `call [__guard_dispatch_icall_fptr]`: Control Flow Guard calls the target in rax (x64).
bool guard_dispatch(const Scan* S, const Insn& in) {
    const Image* img = S->img;
    return in.flow == FLOW_CALL_IND && in.target != RVA_NONE &&
           ((img->guard_dispatch_slot && in.target == img->guard_dispatch_slot) ||
            (img->guard_xfg_dispatch_slot && in.target == img->guard_xfg_dispatch_slot));
}

// Caller-saved GPRs (rax = bit 0 ... r15 = bit 15).
u16 caller_saved(const Scan* S) {
    if (!S->x64) return 0x0007;                                     // eax ecx edx
    return S->sysv ? (u16)0x0FC7 : (u16)0x0F07;                     // + rsi rdi on SysV; r8-r11
}

u8 arg_reg(const Scan* S, u32 k) {
    static const u8 win[] = { 1, 2, 8, 9 };                         // rcx rdx r8 r9
    static const u8 sysv[] = { 7, 6, 2, 1, 8, 9 };                  // rdi rsi rdx rcx r8 r9
    if (S->sysv) return k < ARRAY_COUNT(sysv) ? sysv[k] : 0xFF;
    return k < ARRAY_COUNT(win) ? win[k] : 0xFF;
}

u32 reg_arg_index(const Scan* S, u8 reg) {
    for (u32 k = 0; k < 6; ++k)
        if (arg_reg(S, k) == reg) return k;
    return NONE;
}

u8 gpr_of(const Scan* S, ZydisRegister r) {
    if (r == ZYDIS_REGISTER_NONE) return 0xFF;
    const ZydisRegister big = ZydisRegisterGetLargestEnclosing(S->dec.machine_mode, r);
    const ZydisRegisterClass cls = ZydisRegisterGetClass(big);
    if (cls != ZYDIS_REGCLASS_GPR64 && cls != ZYDIS_REGCLASS_GPR32) return 0xFF;
    const i32 id = (i32)ZydisRegisterGetId(big);
    return id >= 0 && id < 16 ? (u8)id : 0xFF;
}

struct Dec {
    ZydisDecodedInstruction in;
    ZydisDecodedOperand op[ZYDIS_MAX_OPERAND_COUNT];
};

bool decode(const Scan* S, Rva rva, Dec* d) {
    const u32 n = avail_at(S->img, rva);
    return zyd_decode_ops(&S->dec, S->img->mem + rva, n, &d->in, d->op);
}

// 32-bit x86 frame `push ebp; mov ebp, esp` at the function start: [ebp + 8 + 4k] is argument k.
bool ebp_frame(const Scan* S, u32 func) {
    if (S->x64 || func >= S->a->func_count) return false;
    const Rva s = S->a->funcs[func].start;
    if (s + 3 > S->img->mem_size) return false;
    const u8* p = S->img->mem + s;
    return p[0] == 0x55 && ((p[1] == 0x8B && p[2] == 0xEC) || (p[1] == 0x89 && p[2] == 0xE5));
}

Val slot_load(const Scan* S, u32 ii, u8 base, i64 disp, u32 depth, bool outgoing);

// Registers a stack slot is compared by: ebp on x86 (esp moves with every push), rsp / rbp on x64.
bool frame_base(const Scan* S, u8 base) { return base == 5 || (base == 4 && S->x64); }

// ---- the stack pointer -----------------------------------------------------------------------------------
// From the function entry along single predecessors (or forward predecessors on x64, where rsp is fixed outside
// prologue/epilogue): the stack pointer before each instruction relative to its value at entry (return address at 0),
// so [esp+X] / [rsp+X] slots compare across pushes, the prologue, and x64 if-diamonds. x86 calls count as popping
// their own arguments only when the callee is known to (stdcall resolvers) or the caller pops them right after
// (`add esp, n`); anything else makes the stack pointer unknown from there on.
constexpr i32 SP_UNKNOWN = 0x7FFFFFFF;
constexpr u32 MAX_SP_CHAIN = 2048;
constexpr u8 BASE_ENTRY_SP = 0x14;       // V_FRAME / slot_load base: offset from the stack pointer at entry

struct SpChain {
    u32 n;
    u32 insn[MAX_SP_CHAIN];
    i32 sp[MAX_SP_CHAIN];               // before insn[k]
};

u8 target_args(const Scan* S, Rva rva);
const ModWrapper* mod_wrapper_at(const Scan* S, Rva func);

u32 fwd_pred(const Scan* S, u32 blk) {
    const Analysis* a = S->a;
    if (S->preds && blk < a->block_count && S->preds[blk] < a->block_count) return S->preds[blk];
    if (!S->x64 || blk >= a->block_count) return NONE;
    const u32 f = a->blocks[blk].func;
    if (f >= a->func_count) return NONE;
    const Func& fn = a->funcs[f];
    const Rva start = a->blocks[blk].start;
    for (u32 p = fn.first_block; p < fn.first_block + fn.block_count; ++p) {
        if (a->blocks[p].start >= start) continue;
        const Block& pb = a->blocks[p];
        for (u32 e = 0; e < pb.edge_count; ++e)
            if (a->edges[pb.first_edge + e].to == blk) return p;
    }
    return NONE;
}

// Immediate loaded into eax/rax by `mov eax, imm` with a page-sized frame allocation (`__chkstk` / `_alloca_probe`).
i32 chkstk_imm(const Scan* S, u32 idx) {
    Dec d;
    if (!decode(S, S->a->insns[idx].rva, &d) || d.in.mnemonic != ZYDIS_MNEMONIC_MOV || d.in.operand_count_visible < 2)
        return 0;
    if (d.op[0].type != ZYDIS_OPERAND_TYPE_REGISTER || gpr_of(S, d.op[0].reg.value) != 0) return 0;
    if (d.op[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return 0;
    const u64 v = d.op[1].imm.value.u;
    return v >= 0x1000 && v < 0x1000000 ? (i32)v : 0;
}

// Windows x64 `__chkstk` (`mov eax, N; call __chkstk; sub rsp, rax`) only probes stack pages and preserves every
// argument / callee-saved register (plus rax).
bool is_x64_chkstk_call(const Scan* S, u32 j) {
    if (!S->x64) return false;
    const Analysis* a = S->a;
    const Insn& in = a->insns[j];
    if (!is_call(in.flow)) return false;
    const Block& b = a->blocks[in.block];
    if (j <= b.first_insn || j + 1 >= b.first_insn + b.insn_count) return false;
    if (!chkstk_imm(S, j - 1)) return false;
    Dec d;
    return decode(S, a->insns[j + 1].rva, &d) && d.in.mnemonic == ZYDIS_MNEMONIC_SUB && d.in.operand_count_visible >= 2 &&
           d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && gpr_of(S, d.op[0].reg.value) == 4 &&
           d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER && gpr_of(S, d.op[1].reg.value) == 0;
}

const char* import_dll_at(const Image* img, Rva rva);
void plain_name(const char* n, char* out, u32 cap);

bool is_cdecl_crt_call(const Scan* S, Rva iat_rva) {
    if (iat_rva == RVA_NONE) return false;
    if (const char* dll = import_dll_at(S->img, iat_rva)) {
        if (!_strnicmp(dll, "msvcrt", 6) || !_strnicmp(dll, "ucrtbase", 8) || !_strnicmp(dll, "msvcr", 5) ||
            !_strnicmp(dll, "vcruntime", 9) || !_strnicmp(dll, "api-ms-win-crt-", 15))
            return true;
    }
    const Symbol* sym = program_symbol_at(S->a->prog, iat_rva);
    if (!sym || sym->kind != SYM_IMPORT || !sym->name) return false;
    char n[64];
    plain_name(sym->name, n, sizeof(n));
    static const char* const cdecls[] = {
        "sprintf", "sprintf_s", "swprintf", "swprintf_s", "snprintf", "_snprintf", "_snprintf_s",
        "_snwprintf", "_snwprintf_s", "vsnprintf", "vswprintf_s", "_vsnprintf", "_vsnwprintf",
        "strcpy", "strcpy_s", "strncpy", "wcscpy", "wcscpy_s", "wcsncpy",
        "strcat", "strcat_s", "wcscat", "wcscat_s", "strlen", "wcslen",
        "memcpy", "memcpy_s", "memmove", "memset", "malloc", "calloc", "realloc", "free",
        "strcmp", "strncmp", "wcsncmp", "_stricmp", "_wcsicmp", "strchr", "strrchr", "strstr", "wcsrchr",
        "printf", "fprintf", "sscanf", "swscanf",
    };
    for (const char* c : cdecls)
        if (!strcmp(n, c)) return true;
    return false;
}

// x86 callee stack-pop amount in bytes for call instruction `j`. Returns false when unknown.
bool x86_callee_pop(const Scan* S, u32 j, i32* pop_out) {
    const Analysis* a = S->a;
    const Insn& in = a->insns[j];
    const Block& b = a->blocks[in.block];
    // 1. Immediate `add esp, imm` right after the call -> caller pops (cdecl).
    if (j + 1 < a->insn_count && a->insns[j + 1].rva == in.rva + in.len && a->insns[j + 1].mnemonic == ZYDIS_MNEMONIC_ADD) {
        Dec d;
        if (decode(S, a->insns[j + 1].rva, &d) && d.in.operand_count_visible >= 2 &&
            d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && gpr_of(S, d.op[0].reg.value) == 4 &&
            d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            *pop_out = 0;
            return true;
        }
    }
    // 2. Known stdcall resolver target.
    if (in.target != RVA_NONE) {
        if (const u8 args = target_args(S, in.target)) {
            *pop_out = 4 * (i32)args;
            return true;
        }
        Rva imp_rva = in.target;
        // 3. Internal callee's `ret imm16` (`C2 iw`) / `ret` (`C3`), or unwrap 1-insn import thunk.
        const u32 cf = in.flow == FLOW_CALL ? an_func_at(a, in.target) : NONE;
        if (cf != NONE && a->funcs[cf].block_count > 0) {
            const Func& fn = a->funcs[cf];
            if (fn.insn_count == 1) {
                const Insn& t = a->insns[a->blocks[fn.first_block].first_insn];
                if (t.flow == FLOW_JMP_IND && t.target != RVA_NONE) imp_rva = t.target;
            } else if (fn.block_count <= 32) {
                i32 ret_pop = -1;
                bool ok = true;
                for (u32 bk = fn.first_block; bk < fn.first_block + fn.block_count && ok; ++bk) {
                    const Block& kb = a->blocks[bk];
                    if (!kb.insn_count) continue;
                    const Insn& last = a->insns[kb.first_insn + kb.insn_count - 1];
                    if (last.flow != FLOW_RET || last.rva >= S->img->mem_size) continue;
                    const u8 op = S->img->mem[last.rva];
                    i32 p = -1;
                    if (op == 0xC3) p = 0;
                    else if (op == 0xC2 && last.rva + 3 <= S->img->mem_size) {
                        u16 iw = 0;
                        memcpy(&iw, S->img->mem + last.rva + 1, 2);
                        if (iw <= 64 && (iw & 3) == 0) p = (i32)iw;
                    }
                    if (p < 0) { ok = false; break; }
                    if (ret_pop < 0) ret_pop = p;
                    else if (ret_pop != p) ok = false;
                }
                if (ok && ret_pop >= 0) {
                    *pop_out = ret_pop;
                    return true;
                }
            }
        }
        // 4. Import `@N` stdcall decoration (`_Foo@12`).
        if (const Symbol* sym = program_symbol_at(a->prog, imp_rva); sym && sym->kind == SYM_IMPORT && sym->name) {
            if (const char* at = strrchr(sym->name, '@')) {
                char* end = nullptr;
                const unsigned long n = strtoul(at + 1, &end, 10);
                if (end && end != at + 1 && !*end && n <= 64 && (n & 3) == 0) {
                    *pop_out = (i32)n;
                    return true;
                }
            }
        }
        // 5. Known cdecl CRT DLL / function list.
        if (is_cdecl_crt_call(S, imp_rva)) {
            *pop_out = 0;
            return true;
        }
    }
    // 6. Intra-block later `add esp, imm` reconciliation (MSVC /O2 merged cdecl pops after `swprintf_s` etc.).
    for (u32 k = j + 1; k < b.first_insn + b.insn_count; ++k) {
        const Insn& nx = a->insns[k];
        if (is_call(nx.flow)) continue;
        X86RegOps nops;
        if (!reg_ops(S, nx, &nops)) break;
        if (nops.push) continue;
        if (!(nops.written & 0x10)) continue;
        Dec d;
        if (decode(S, nx.rva, &d) && d.in.mnemonic == ZYDIS_MNEMONIC_ADD && d.in.operand_count_visible >= 2 &&
            d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && gpr_of(S, d.op[0].reg.value) == 4 &&
            d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && d.op[1].imm.value.s > 0 && (d.op[1].imm.value.s & 3) == 0) {
            *pop_out = 0;
            return true;
        }
        break;
    }
    return false;
}

i32 sp_step(const Scan* S, u32 j, i32 sp) {
    if (sp == SP_UNKNOWN) return SP_UNKNOWN;
    const Analysis* a = S->a;
    const Insn& in = a->insns[j];
    const Block& b = a->blocks[in.block];
    X86RegOps ops;
    if (!reg_ops(S, in, &ops)) return SP_UNKNOWN;
    const i32 ps = S->x64 ? 8 : 4;
    if (is_call(in.flow)) {
        if (S->x64) return sp;
        const bool imm_pop = j + 1 < a->insn_count && a->insns[j + 1].rva == in.rva + in.len &&
                             a->insns[j + 1].mnemonic == ZYDIS_MNEMONIC_ADD;
        const u8 rargs = in.target != RVA_NONE ? target_args(S, in.target) : 0;
        if (!imm_pop && !rargs && j > b.first_insn && b.func < a->func_count && b.start == a->funcs[b.func].start) {
            const i32 imm = chkstk_imm(S, j - 1);       // x86 _chkstk / _alloca_probe move esp down by eax
            if (imm && !(imm & 3)) return sp - imm;
        }
        i32 pop_bytes = 0;
        if (x86_callee_pop(S, j, &pop_bytes)) return sp + pop_bytes;
        return SP_UNKNOWN;
    }
    if (ops.push) return sp - ps;
    if (!(ops.written & 0x10)) return sp;
    Dec d;
    if (decode(S, in.rva, &d) && d.in.mnemonic == ZYDIS_MNEMONIC_POP) return sp + ps;
    if (decode(S, in.rva, &d) && (d.in.mnemonic == ZYDIS_MNEMONIC_SUB || d.in.mnemonic == ZYDIS_MNEMONIC_ADD) &&
        d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && gpr_of(S, d.op[0].reg.value) == 4) {
        if (d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
            return sp + (i32)(d.in.mnemonic == ZYDIS_MNEMONIC_SUB ? -d.op[1].imm.value.s : d.op[1].imm.value.s);
        if (S->x64 && d.in.mnemonic == ZYDIS_MNEMONIC_SUB && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            gpr_of(S, d.op[1].reg.value) == 0 && j >= b.first_insn + 2 && is_call(a->insns[j - 1].flow)) {
            const i32 imm = chkstk_imm(S, j - 2);       // x64: `mov eax, N; call __chkstk; sub rsp, rax`
            if (imm) return sp - imm;
        }
    }
    return SP_UNKNOWN;
}

bool sp_chain(const Scan* S, u32 ii, SpChain* c) {
    const Analysis* a = S->a;
    c->n = 0;
    const u32 f = a->blocks[a->insns[ii].block].func;
    if (f >= a->func_count || !S->preds) return false;
    u32 blocks[128], nb = 0;
    for (u32 blk = a->insns[ii].block;; blk = fwd_pred(S, blk)) {
        if (blk >= a->block_count || nb == ARRAY_COUNT(blocks)) return false;
        blocks[nb++] = blk;
        if (a->blocks[blk].start == a->funcs[f].start) break;
    }
    i32 sp = 0;
    for (u32 k = nb; k-- > 0;) {
        const Block& b = a->blocks[blocks[k]];
        for (u32 j = b.first_insn; j < b.first_insn + b.insn_count; ++j) {
            if (c->n == MAX_SP_CHAIN) return false;
            c->insn[c->n] = j;
            c->sp[c->n++] = sp;
            if (j == ii) return true;
            sp = sp_step(S, j, sp);
        }
    }
    return false;
}

// The stack pointer before instruction ii relative to the entry, SP_UNKNOWN.
i32 sp_at(const Scan* S, u32 ii) {
    const Analysis* a = S->a;
    if (ii >= a->insn_count || !S->preds) return SP_UNKNOWN;
    const u32 f = a->blocks[a->insns[ii].block].func;
    if (f >= a->func_count) return SP_UNKNOWN;
    u32 blocks[128], nb = 0;
    for (u32 blk = a->insns[ii].block;; blk = fwd_pred(S, blk)) {
        if (blk >= a->block_count || nb == ARRAY_COUNT(blocks)) return SP_UNKNOWN;
        blocks[nb++] = blk;
        if (a->blocks[blk].start == a->funcs[f].start) break;
    }
    i32 sp = 0;
    for (u32 k = nb; k-- > 0;) {
        const Block& b = a->blocks[blocks[k]];
        for (u32 j = b.first_insn; j < b.first_insn + b.insn_count; ++j) {
            if (j == ii) return sp;
            sp = sp_step(S, j, sp);
            if (sp == SP_UNKNOWN) return SP_UNKNOWN;
        }
    }
    return SP_UNKNOWN;
}

// The value of a memory operand used as a source: a global (rva), an x86 frame argument or a stack / struct slot.
Val mem_value(const Scan* S, const Insn& in, const ZydisDecodedOperand& o, u32 depth) {
    if (o.type != ZYDIS_OPERAND_TYPE_MEMORY) return UNK;
    const u8 base = gpr_of(S, o.mem.base);
    if (base == 0xFF && o.mem.index == ZYDIS_REGISTER_NONE && o.mem.base != ZYDIS_REGISTER_RIP) {
        const Rva t = in.target != RVA_NONE ? in.target : S->x64 ? RVA_NONE : image_rva(S->img, (u64)(u32)o.mem.disp.value);
        if (t != RVA_NONE) return Val{ V_LOAD, t, 0 };
    }
    if (in.target != RVA_NONE && o.mem.base == ZYDIS_REGISTER_RIP) return Val{ V_LOAD, in.target, 0 };
    if (base == 5 && o.mem.index == ZYDIS_REGISTER_NONE && o.mem.disp.value >= 8 && (o.mem.disp.value & 3) == 0 &&
        ebp_frame(S, S->a->blocks[in.block].func))
        return Val{ V_ARG, (u32)((o.mem.disp.value - 8) / 4), 0 };
    const u32 ii = (u32)(&in - S->a->insns);
    if (base == 4 && o.mem.index == ZYDIS_REGISTER_NONE) {      // [esp+X] / [rsp+X] from the entry stack pointer
        const i32 sp = sp_at(S, ii);
        if (sp != SP_UNKNOWN) {
            const i64 off = sp + o.mem.disp.value;
            const Val v = slot_load(S, ii, BASE_ENTRY_SP, off, depth + 1, false);
            const i64 ps = S->x64 ? 8 : 4;
            if (v.kind == V_UNK && off >= ps && !(off % ps) && !S->sysv) return Val{ V_ARG, (u32)(off / ps - 1), 0 };
            return v;
        }
        if (S->x64) return slot_load(S, ii, 4, o.mem.disp.value, depth + 1, false);
    }
    if (base != 0xFF && base != 4 && o.mem.index == ZYDIS_REGISTER_NONE)
        return slot_load(S, ii, base, o.mem.disp.value, depth + 1, false);
    return UNK;
}

Val reg_value(const Scan* S, u32 ii, u8 reg, u32 depth);

// The value an instruction writes to `reg` (it is known to write it).
Val written_value(const Scan* S, u32 j, u8 reg, u32 depth) {
    const Insn& in = S->a->insns[j];
    Dec d;
    if (!decode(S, in.rva, &d) || d.in.operand_count_visible < 2) return UNK;
    const ZydisDecodedOperand& o0 = d.op[0];
    const ZydisDecodedOperand& o1 = d.op[1];
    if (o0.type != ZYDIS_OPERAND_TYPE_REGISTER || gpr_of(S, o0.reg.value) != reg) return UNK;
    switch (d.in.mnemonic) {
        case ZYDIS_MNEMONIC_MOV:
            if (o1.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                const u8 r = gpr_of(S, o1.reg.value);
                if (r == 4) {                   // mov eax, esp: the address of the slot at the top of the stack
                    const i32 sp = sp_at(S, j);
                    return sp != SP_UNKNOWN ? Val{ V_FRAME, BASE_ENTRY_SP, (u64)(i64)sp } : UNK;
                }
                return r != 0xFF ? reg_value(S, j, r, depth + 1) : UNK;
            }
            if (o1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) return Val{ V_CONST, 0, o1.imm.value.u & (o0.size >= 64 ? ~0ull : 0xFFFFFFFFull) };
            return mem_value(S, in, o1, depth);
        case ZYDIS_MNEMONIC_LEA: {
            if (in.target != RVA_NONE) return Val{ V_ADDR, in.target, 0 };
            const u8 b = o1.type == ZYDIS_OPERAND_TYPE_MEMORY && o1.mem.index == ZYDIS_REGISTER_NONE ? gpr_of(S, o1.mem.base) : (u8)0xFF;
            if (b == 4) {                       // lea r, [esp+X]: from the entry stack pointer when it is known
                const i32 sp = sp_at(S, j);
                if (sp != SP_UNKNOWN) return Val{ V_FRAME, BASE_ENTRY_SP, (u64)(sp + o1.mem.disp.value) };
            }
            if (b != 0xFF) {
                if (frame_base(S, b)) return Val{ V_FRAME, b, (u64)o1.mem.disp.value };
                const Val bv = reg_value(S, j, b, depth + 1);
                if (bv.kind == V_FRAME) return Val{ V_FRAME, bv.x, (u64)((i64)bv.c + o1.mem.disp.value) };
            }
            return UNK;
        }
        case ZYDIS_MNEMONIC_XOR:
        case ZYDIS_MNEMONIC_SUB:
            if (o1.type == ZYDIS_OPERAND_TYPE_REGISTER && o1.reg.value == o0.reg.value) return Val{ V_CONST, 0, 0 };
            return UNK;
        default:
            return UNK;
    }
}

// Value of `reg` right before instruction `ii`.
Val reg_value(const Scan* S, u32 ii, u8 reg, u32 depth) {
    const Analysis* a = S->a;
    if (depth > MAX_DEPTH || reg >= 16 || ii >= a->insn_count) return UNK;
    u32 blk = a->insns[ii].block;
    u32 j = ii;
    for (u32 hop = 0; hop < MAX_BACK_BLOCKS && blk < a->block_count; ++hop) {
        const Block& b = a->blocks[blk];
        while (j > b.first_insn) {
            --j;
            const Insn& in = a->insns[j];
            if (is_call(in.flow)) {
                if (is_x64_chkstk_call(S, j)) continue;
                if (reg == 0) return Val{ V_RET, j, 0 };
                if (caller_saved(S) & (1u << reg)) return UNK;
                continue;
            }
            X86RegOps ops;
            if (!reg_ops(S, in, &ops)) return UNK;
            if (ops.written & (1u << reg)) return written_value(S, j, reg, depth);
        }
        if (b.func < a->func_count && b.start == a->funcs[b.func].start) {     // function entry: an argument
            if (!S->x64) return UNK;
            const u32 k = reg_arg_index(S, reg);
            return k != NONE ? Val{ V_ARG, k, 0 } : UNK;
        }
        const u32 p = S->preds ? S->preds[blk] : NONE;
        if (p >= a->block_count) return UNK;
        blk = p;
        j = a->blocks[blk].first_insn + a->blocks[blk].insn_count;
    }
    return UNK;
}

// Argument `k` of the call (or tail jump) at instruction `ci`. `from` (optional): the register (or x86 pushed
// `[base + disp]` slot) it is read from and the instruction it is read at (a push, the call), for following it over
// joins (sources); NONE when it isn't one.
struct ArgReg { u32 at; u8 reg; i64 disp = 0; bool mem = false; };
Val call_arg(const Scan* S, u32 ci, u32 k, u32 depth = 0, ArgReg* from = nullptr) {
    if (from) *from = ArgReg{ NONE, 0xFF, 0, false };
    if (S->x64) {
        const u8 r = arg_reg(S, k);
        if (from && r != 0xFF) *from = ArgReg{ ci, r, 0, false };
        if (r != 0xFF) return reg_value(S, ci, r, depth);
        return S->sysv || k < 4 ? UNK : slot_load(S, ci, 4, 0x20 + 8 * (i64)(k - 4), depth + 1, true);   // past the home space
    }
    // x86 (cdecl / stdcall): the pushes in front of the call, nearest first; or `mov [esp + 4k], x`.
    const Analysis* a = S->a;
    u32 blk = a->insns[ci].block;
    u32 j = ci;
    u32 pushes = 0, skip = 0;
    for (u32 hop = 0; hop < MAX_BACK_BLOCKS && blk < a->block_count; ++hop) {
        const Block& b = a->blocks[blk];
        while (j > b.first_insn) {
            --j;
            const Insn& in = a->insns[j];
            if (is_call(in.flow)) {         // GetProcAddress(GetModuleHandleA("x"), "y"): the nested call's pushes go with it
                const u8 args = in.target != RVA_NONE ? target_args(S, in.target) : 0;
                const bool caller_pops = j + 1 < a->insn_count && a->insns[j + 1].rva == in.rva + in.len &&
                                         a->insns[j + 1].mnemonic == ZYDIS_MNEMONIC_ADD;
                if (!args || caller_pops) return UNK;
                skip += args;
                continue;
            }
            X86RegOps ops;
            if (!reg_ops(S, in, &ops)) return UNK;
            if (ops.push && skip) { --skip; continue; }
            if (ops.push) {
                if (pushes++ != k) continue;
                Dec d;
                if (!decode(S, in.rva, &d)) return UNK;
                const ZydisDecodedOperand& o = d.op[0];
                if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const u8 r = gpr_of(S, o.reg.value);
                    if (from && r != 0xFF) *from = ArgReg{ j, r, 0, false };
                    return r != 0xFF ? reg_value(S, j, r, depth + 1) : UNK;
                }
                if (o.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) return Val{ V_CONST, 0, o.imm.value.u & 0xFFFFFFFFull };
                if (from && o.type == ZYDIS_OPERAND_TYPE_MEMORY && o.mem.index == ZYDIS_REGISTER_NONE) {
                    const u8 b = gpr_of(S, o.mem.base);
                    if (b != 0xFF && b != 4) *from = ArgReg{ j, b, o.mem.disp.value, true };
                }
                return mem_value(S, in, o, depth);
            }
            if (!pushes && ops.mem_base == 4 && ops.mem_index == 0xFF && ops.mem_disp == (i64)k * 4 && !(ops.written & 0x10)) {
                Dec d;                                  // mov [esp + 4k], reg / imm
                if (!decode(S, in.rva, &d) || d.in.mnemonic != ZYDIS_MNEMONIC_MOV || d.in.operand_count_visible < 2) continue;
                const ZydisDecodedOperand& o = d.op[1];
                if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const u8 r = gpr_of(S, o.reg.value);
                    if (from && r != 0xFF) *from = ArgReg{ j, r, 0, false };
                    return r != 0xFF ? reg_value(S, j, r, depth + 1) : UNK;
                }
                if (o.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) return Val{ V_CONST, 0, o.imm.value.u & 0xFFFFFFFFull };
                return UNK;
            }
            if (ops.written & 0x10) return UNK;         // esp changed some other way
        }
        if (b.func < a->func_count && b.start == a->funcs[b.func].start) return UNK;
        const u32 p = S->preds ? S->preds[blk] : NONE;
        if (p >= a->block_count) return UNK;
        blk = p;
        j = a->blocks[blk].first_insn + a->blocks[blk].insn_count;
    }
    return UNK;
}

u8 target_kind(const Scan* S, Rva rva, const char** lib = nullptr);

bool is_xmm_move(u16 m) {
    return m == ZYDIS_MNEMONIC_MOVAPS || m == ZYDIS_MNEMONIC_MOVUPS || m == ZYDIS_MNEMONIC_MOVDQA || m == ZYDIS_MNEMONIC_MOVDQU ||
           m == ZYDIS_MNEMONIC_VMOVAPS || m == ZYDIS_MNEMONIC_VMOVUPS || m == ZYDIS_MNEMONIC_VMOVDQA || m == ZYDIS_MNEMONIC_VMOVDQU;
}

bool is_xmm_zero(const Dec& d, ZydisRegister xr) {
    const u16 m = d.in.mnemonic;
    if ((m == ZYDIS_MNEMONIC_XORPS || m == ZYDIS_MNEMONIC_XORPD || m == ZYDIS_MNEMONIC_PXOR) && d.in.operand_count_visible >= 2)
        return d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
               d.op[0].reg.value == xr && d.op[1].reg.value == xr;
    if ((m == ZYDIS_MNEMONIC_VXORPS || m == ZYDIS_MNEMONIC_VXORPD || m == ZYDIS_MNEMONIC_VPXOR) && d.in.operand_count_visible >= 3)
        return d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
               d.op[2].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[0].reg.value == xr && d.op[1].reg.value == d.op[2].reg.value;
    return false;
}

// Value written by an XMM store `[base + disp], xr` at instruction `j`: zero-init (xorps/pxor) or 16-byte copy
// (at_offset_0: `movups xmm0, [rcx]; movaps [rsp+20h], xmm0` -> V_ARG(0) or chained stack slot).
Val xmm_store_val(const Scan* S, u32 j, ZydisRegister xr, bool at_offset_0, u32 depth) {
    if (depth + 1 >= MAX_DEPTH || ZydisRegisterGetClass(xr) != ZYDIS_REGCLASS_XMM) return UNK;
    const Analysis* a = S->a;
    const Block& b = a->blocks[a->insns[j].block];
    const bool clobbered_by_call = !S->x64 || S->sysv || ZydisRegisterGetId(xr) < 6;
    for (u32 k = j, n = 0; k > b.first_insn && n < 24; ++n) {
        --k;
        const Insn& in = a->insns[k];
        if (is_call(in.flow)) {
            if (clobbered_by_call) return UNK;
            continue;
        }
        Dec d;
        if (!decode(S, in.rva, &d) || d.in.operand_count_visible < 2) continue;
        if (d.op[0].type != ZYDIS_OPERAND_TYPE_REGISTER || d.op[0].reg.value != xr) continue;
        if (is_xmm_zero(d, xr)) return Val{ V_CONST, 0, 0 };
        if (at_offset_0 && is_xmm_move(d.in.mnemonic) && d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
            d.op[1].mem.index == ZYDIS_REGISTER_NONE) {
            const u8 sb = gpr_of(S, d.op[1].mem.base);
            const i64 sdisp = d.op[1].mem.disp.value;
            if (sb == 4) {
                const i32 sp = sp_at(S, k);
                return sp != SP_UNKNOWN ? slot_load(S, k, BASE_ENTRY_SP, sp + sdisp, depth + 1, false) : UNK;
            }
            if (sb != 0xFF && sdisp == 0) {
                const Val sv = reg_value(S, k, sb, depth + 1);
                if (sv.kind == V_ARG) return sv;
                if (sv.kind == V_FRAME) return slot_load(S, k, (u8)sv.x, (i64)sv.c, depth + 1, false);
            }
            if (sb != 0xFF) return slot_load(S, k, sb, sdisp, depth + 1, false);
        }
        return UNK;
    }
    return UNK;
}

// Small constructor / setter (`<= 24` insns) that stores V_ARG(k) or 0 into `[arg0 + off]` and nothing else there.
bool tiny_field_setter(const Scan* S, Rva callee, i64 off, Val* val_out) {
    const Analysis* a = S->a;
    const u32 f = an_func_at(a, callee);
    if (f >= a->func_count || a->funcs[f].insn_count > 24 || a->funcs[f].block_count > 4) return false;
    const Func& fn = a->funcs[f];
    bool found = false;
    Val res = UNK;
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 k = blk.first_insn; k < blk.first_insn + blk.insn_count; ++k) {
            const Insn& in = a->insns[k];
            X86RegOps ops;
            if (!reg_ops(S, in, &ops) || ops.mem_base == 0xFF || ops.mem_index != 0xFF) continue;
            const bool exact = ops.mem_disp == off;
            const bool xmm_cover = ops.store_src == 0xFF && ops.mem_disp <= off && off < ops.mem_disp + 16;
            if (!exact && !xmm_cover) continue;
            Dec d;
            if (!decode(S, in.rva, &d) || d.in.operand_count_visible < 2 || d.op[0].type != ZYDIS_OPERAND_TYPE_MEMORY ||
                !(d.op[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE))
                continue;
            if (!exact && !(d.op[0].size == 128 && is_xmm_move(d.in.mnemonic))) continue;
            const Val bv = reg_value(S, k, ops.mem_base, 0);
            if (bv.kind != V_ARG || bv.x != 0) continue;
            Val sv = UNK;
            if (ops.store_src != 0xFF) sv = reg_value(S, k, ops.store_src, 0);
            else if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                sv = Val{ V_CONST, 0, d.op[1].imm.value.u & (d.op[0].size >= 64 ? ~0ull : 0xFFFFFFFFull) };
            else if (is_xmm_move(d.in.mnemonic) && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER)
                sv = xmm_store_val(S, k, d.op[1].reg.value, exact, 0);
            if (sv.kind != V_ARG && !(sv.kind == V_CONST && !sv.c)) return false;
            if (found && (res.kind != sv.kind || res.x != sv.x || res.c != sv.c)) return false;
            res = sv;
            found = true;
        }
    }
    if (found) *val_out = res;
    return found;
}

bool direct_flow(const Analysis* a, const Insn& in);

// Does the call at `j` write slot `[base + disp]`? 0 = no, 1 = writes *out_val, 2 = tiny setter writing arg *setter_arg.
u8 slot_call_write(const Scan* S, u32 j, u8 base, i64 disp, Val* out_val, u32* setter_arg) {
    const Insn& in = S->a->insns[j];
    const u8 k = target_kind(S, in.target);
    if (k == RK_MODEX_A || k == RK_MODEX_W || k == RK_LDR_LOADDLL) {
        const Val out = call_arg(S, j, k == RK_LDR_LOADDLL ? 3 : 2, MAX_DEPTH - 1);
        if (out.kind == V_FRAME && out.x == base && (i64)out.c == disp) { *out_val = Val{ V_OUT, j, 0 }; return 1; }
        return 0;
    }
    if (in.target != RVA_NONE && direct_flow(S->a, in)) {
        if (const ModWrapper* mw = mod_wrapper_at(S, in.target); mw && mw->out_arg != 0xFF) {
            const Val out = call_arg(S, j, mw->out_arg, MAX_DEPTH - 1);
            if (out.kind == V_FRAME && out.x == base && (i64)out.c + mw->out_off == disp) { *out_val = Val{ V_OUT, j, 0 }; return 1; }
            if (base < 16 && out.kind == V_ARG && mw->out_off == disp) {
                const Val bv = reg_value(S, j, base, MAX_DEPTH - 1);
                if (bv.kind == V_ARG && bv.x == out.x) { *out_val = Val{ V_OUT, j, 0 }; return 1; }
            }
            return 0;
        }
        if (S->x64 && (base == BASE_ENTRY_SP || frame_base(S, base))) {
            const Val out = call_arg(S, j, 0, MAX_DEPTH - 1);
            if (out.kind == V_FRAME && out.x == base) {
                const i64 off = disp - (i64)out.c;
                Val sv = UNK;
                if (off >= 0 && off <= 32 && tiny_field_setter(S, in.target, off, &sv)) {
                    if (sv.kind == V_CONST) { *out_val = sv; return 1; }
                    if (sv.kind == V_ARG) { *setter_arg = sv.x; return 2; }
                }
            }
        }
    }
    return 0;
}

bool same_base_alias(const Scan* S, u32 j, u8 b1, u8 b2) {
    if (b1 >= 16 || b2 >= 16 || b1 == b2) return false;
    const Val v1 = reg_value(S, j, b1, MAX_DEPTH - 1);
    if (v1.kind != V_ARG && v1.kind != V_FRAME) return false;
    const Val v2 = reg_value(S, j, b2, MAX_DEPTH - 1);
    return v1.kind == v2.kind && v1.x == v2.x && v1.c == v2.c;
}

// What the stack or struct slot [base + disp] holds before instruction `ii`: the value last stored there, or the
// handle a GetModuleHandleEx / out-field ModWrapper call wrote through `&slot`. `outgoing`: a stack argument of the
// call at ii, so stored after the call before it.
Val slot_load(const Scan* S, u32 ii, u8 base, i64 disp, u32 depth, bool outgoing) {
    const Analysis* a = S->a;
    if (depth + 1 >= MAX_DEPTH || ii >= a->insn_count) return UNK;
    if (!S->x64 && base == BASE_ENTRY_SP) {     // x86: esp moves with pushes, follow the single-pred chain
        SpChain* c = (SpChain*)malloc(sizeof(SpChain));
        Val r = UNK;
        const i64 ps = 4;
        for (u32 k = c && sp_chain(S, ii, c) ? c->n - 1 : 0, n = 0; k-- > 0 && ++n <= MAX_STACK_INSNS;) {
            const u32 j = c->insn[k];
            const Insn& in = a->insns[j];
            if (is_call(in.flow)) {
                if (outgoing) break;
                u32 sa = 0;
                const u8 cw = slot_call_write(S, j, BASE_ENTRY_SP, disp, &r, &sa);
                if (cw == 1) break;
                if (cw == 2) { r = call_arg(S, j, sa, depth + 1); break; }
                continue;
            }
            X86RegOps ops;
            if (c->sp[k] == SP_UNKNOWN || !reg_ops(S, in, &ops)) continue;
            if (ops.push && c->sp[k] - ps == disp) {    // push reg as a store into the slot
                if (ops.push == 1 && ops.src != 0xFF) r = reg_value(S, j, ops.src, depth + 1);
                break;
            }
            if (ops.mem_base != 4 || ops.mem_index != 0xFF || c->sp[k] + ops.mem_disp != disp) continue;
            if (ops.store_src != 0xFF) { r = reg_value(S, j, ops.store_src, depth + 1); break; }
            Dec d;
            if (decode(S, in.rva, &d) && d.in.operand_count_visible && d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                (d.op[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
                if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                    r = Val{ V_CONST, 0, d.op[1].imm.value.u & (d.op[0].size >= 64 ? ~0ull : 0xFFFFFFFFull) };
                break;
            }
        }
        free(c);
        return r;
    }
    u32 blk = a->insns[ii].block;
    u32 j = ii, insns = 0;
    for (u32 hop = 0; hop < MAX_BACK_BLOCKS && blk < a->block_count; ++hop) {
        const Block& b = a->blocks[blk];
        while (j > b.first_insn) {
            --j;
            if (++insns > MAX_STACK_INSNS) return UNK;
            const Insn& in = a->insns[j];
            if (is_call(in.flow)) {
                if (is_x64_chkstk_call(S, j)) continue;
                if (outgoing) return UNK;
                Val r = UNK;
                u32 sa = 0;
                const u8 cw = slot_call_write(S, j, base, disp, &r, &sa);
                if (cw == 1) return r;
                if (cw == 2) return call_arg(S, j, sa, depth + 1);
                if (base < 16 && (caller_saved(S) & (1u << base))) return UNK;
                continue;
            }
            X86RegOps ops;
            if (!reg_ops(S, in, &ops)) return UNK;
            if (ops.mem_index == 0xFF && ops.mem_base != 0xFF) {
                i64 store_disp = 0;
                bool base_match = false;
                if (base == BASE_ENTRY_SP && ops.mem_base == 4) {
                    const i32 sp = sp_at(S, j);
                    if (sp != SP_UNKNOWN) { store_disp = sp + ops.mem_disp; base_match = true; }
                } else if (base < 16 && (ops.mem_base == base ||
                           ((ops.mem_disp == disp || (ops.store_src == 0xFF && ops.mem_disp <= disp && disp < ops.mem_disp + 16)) &&
                            same_base_alias(S, j, base, ops.mem_base)))) {
                    store_disp = ops.mem_disp;
                    base_match = true;
                }
                if (base_match) {
                    if (store_disp == disp && ops.store_src != 0xFF) return reg_value(S, j, ops.store_src, depth + 1);
                    if (store_disp == disp || (ops.store_src == 0xFF && store_disp <= disp && disp < store_disp + 16)) {
                        Dec d;
                        if (decode(S, in.rva, &d) && d.in.operand_count_visible >= 2 &&
                            d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY && (d.op[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
                            if (store_disp == disp && d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                                return Val{ V_CONST, 0, d.op[1].imm.value.u & (d.op[0].size >= 64 ? ~0ull : 0xFFFFFFFFull) };
                            if (d.op[0].size == 128 && is_xmm_move(d.in.mnemonic) && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER)
                                return xmm_store_val(S, j, d.op[1].reg.value, store_disp == disp, depth);
                            if (store_disp == disp) return UNK;
                        }
                    }
                } else if (base == BASE_ENTRY_SP && ops.store_src != 0xFF && ops.mem_base != 4) {
                    const Val bv = reg_value(S, j, ops.mem_base, MAX_DEPTH - 1);
                    if (bv.kind == V_FRAME && bv.x == BASE_ENTRY_SP && (i64)bv.c + ops.mem_disp == disp)
                        return reg_value(S, j, ops.store_src, depth + 1);
                }
            }
            if (base < 16 && (ops.written & (1u << base))) {
                if (ops.src != 0xFF && ops.dst == base && !ops.push && ops.src != 4) {
                    base = ops.src;
                    continue;
                }
                const Val bv = written_value(S, j, base, depth + 1);
                if (bv.kind == V_ARG) return Val{ V_ARG_FIELD, bv.x, (u64)disp };
                if (bv.kind == V_FRAME) return slot_load(S, j, (u8)bv.x, (i64)bv.c + disp, depth + 1, false);
                return UNK;
            }
        }
        if (b.func < a->func_count && b.start == a->funcs[b.func].start) {
            if (S->x64 && base < 16) {
                const u32 k = reg_arg_index(S, base);
                if (k != NONE) return Val{ V_ARG_FIELD, k, (u64)disp };
            }
            return UNK;
        }
        const u32 p = S->preds ? S->preds[blk] : NONE;
        if (p >= a->block_count) return UNK;
        blk = p;
        j = a->blocks[blk].first_insn + a->blocks[blk].insn_count;
    }
    return UNK;
}

// A pointer value -> image rva (lea / offset constant / pointer global).
Rva val_ptr(const Scan* S, const Val& v, bool through_global) {
    if (v.kind == V_ADDR) return v.x;
    if (v.kind == V_CONST) return image_rva(S->img, v.c);
    if (v.kind == V_LOAD && through_global) {           // const char* g = "..."
        const u32 ps = S->x64 ? 8 : 4;
        if (v.x >= S->img->mem_size || S->img->mem_size - v.x < ps) return RVA_NONE;
        u64 p = 0;
        memcpy(&p, S->img->mem + v.x, ps);
        return image_rva(S->img, p);
    }
    return RVA_NONE;
}

// A NUL-terminated printable string at rva (UTF-16 when wide, ASCII range only). Bounds-checked.
bool read_str(const Scan* S, Rva rva, bool wide, char* out, u32 cap) {
    const Image* img = S->img;
    if (rva == RVA_NONE || rva >= img->mem_size) return false;
    const u32 step = wide ? 2 : 1;
    u32 n = 0;
    for (Rva r = rva; r + step <= img->mem_size; r += step) {
        const u32 c = wide ? (u32)img->mem[r] | (u32)img->mem[r + 1] << 8 : img->mem[r];
        if (!c) {
            out[n] = 0;
            return n > 0;
        }
        if (c < 0x20 || c > 0x7E || n + 1 >= cap) return false;
        out[n++] = (char)c;
    }
    return false;
}

const char* keep(Scan* S, const char* s) {
    return s ? arena_strdup(&S->a->arena, s, strlen(s)) : nullptr;
}

const char* str_arg(Scan* S, const Val& v, bool wide) {
    char buf[MAX_NAME];
    for (int g = 0; g < 2; ++g)
        if (read_str(S, val_ptr(S, v, g == 1), wide, buf, sizeof(buf))) return keep(S, buf);
    return nullptr;
}

// ---- callees ---------------------------------------------------------------------------------------------

// Import name without decoration: "_dlsym" (Mach-O) / "dlsym@GLIBC_2.2.5" / "_GetProcAddress@8" -> plain.
void plain_name(const char* n, char* out, u32 cap) {
    if (n[0] == '_' && n[1] != '_') ++n;
    u32 k = 0;
    while (n[k] && n[k] != '@' && k + 1 < cap) { out[k] = n[k]; ++k; }
    out[k] = 0;
}

u8 resolver_of_name(const char* raw) {
    if (!raw) return RK_NONE;
    const char c = raw[0] == '_' ? raw[1] : raw[0];
    if (c != 'G' && c != 'L' && c != 'd' && c != 'M' && c != 'R') return RK_NONE;
    char n[64];
    plain_name(raw, n, sizeof(n));
    if (!strcmp(n, "GetProcAddress")) return RK_GETPROC;
    if (!strcmp(n, "GetModuleHandleExW")) return RK_MODEX_W;
    if (!strcmp(n, "GetModuleHandleExA")) return RK_MODEX_A;
    if (!strcmp(n, "dlsym")) return RK_DLSYM;
    if (!strcmp(n, "dlopen")) return RK_DLOPEN;
    if (!strcmp(n, "GetModuleHandleA")) return RK_MOD_A;
    if (!strcmp(n, "GetModuleHandleW")) return RK_MOD_W;
    if (!strcmp(n, "LoadLibraryA") || !strcmp(n, "LoadLibraryExA")) return RK_LOADLIB_A;
    if (!strcmp(n, "LoadLibraryW") || !strcmp(n, "LoadLibraryExW") || !strcmp(n, "LoadPackagedLibrary"))
        return RK_LOADLIB_W;
    if (!strcmp(n, "LdrGetProcedureAddress") || !strcmp(n, "LdrGetProcedureAddressEx")) return RK_LDR_GETPROC;
    if (!strcmp(n, "LdrLoadDll")) return RK_LDR_LOADDLL;
    if (!strcmp(n, "MmGetSystemRoutineAddress")) return RK_MM_GETPROC;
    if (!strcmp(n, "RtlInitAnsiString") || !strcmp(n, "RtlInitString") || !strcmp(n, "RtlInitAnsiStringEx"))
        return RK_RTL_INIT_A;
    if (!strcmp(n, "RtlInitUnicodeString") || !strcmp(n, "RtlInitUnicodeStringEx")) return RK_RTL_INIT_W;
    return RK_NONE;
}

// Library-loading functions of other libraries by name: Plat_LoadModule, Plat_FindModuleByName, Sys_LoadLibrary, ...
// Excludes Unload* / Free* / Release* / Close* / Destroy*. Only for imports and looked-up pointers.
u8 lib_loader_of_name(const char* raw) {
    if (!raw) return RK_NONE;
    if (!strstr(raw, "LoadModule") && !strstr(raw, "FindModule") && !strstr(raw, "LoadLibrary")) return RK_NONE;
    if (strstr(raw, "Unload") || strstr(raw, "Free") || strstr(raw, "Release") || strstr(raw, "Close") || strstr(raw, "Destroy"))
        return RK_NONE;
    char n[64];
    plain_name(raw, n, sizeof(n));
    const size_t len = strlen(n);
    if ((len > 0 && n[len - 1] == 'W') || strstr(n, "Wide") || strstr(n, "Unicode")) return RK_LOADLIB_W;
    return RK_LOADLIB_A;
}

// Lookup functions of other libraries by name: Plat_GetModuleProcAddress, vkGetInstanceProcAddr, SDL_LoadFunction, ...
// Only for imports and looked-up pointers (a function of the program itself is followed by its code).
u8 getter_of_name(const char* raw) {
    if (!raw) return RK_NONE;
    static const char* const one_arg[] = { "wglGetProcAddress", "eglGetProcAddress", "glXGetProcAddress", "glXGetProcAddressARB",
                                           "glfwGetProcAddress", "SDL_GL_GetProcAddress" };
    if (!strstr(raw, "ProcAddr") && !strstr(raw, "LoadFunction")) return RK_NONE;
    char n[64];
    plain_name(raw, n, sizeof(n));
    for (const char* s : one_arg)
        if (!strcmp(n, s)) return RK_GETTER1;
    return RK_GETTER;
}

// API-specific instance/device proc-address getters (vkGetInstanceProcAddr, vkGetDeviceProcAddr, xrGetInstanceProcAddr):
// arg 0 is an API handle or NULL rather than an HMODULE, so functions they resolve inherit the getter's own library.
bool getter_owns_lib(const char* raw) {
    return raw && (strstr(raw, "InstanceProcAddr") || strstr(raw, "DeviceProcAddr"));
}

// What a function of this name does, by its name alone (imports and looked-up pointers).
u8 kind_of_name(const char* n) {
    if (const u8 k = resolver_of_name(n)) return k;
    if (dynimport_table_loader(n)) return RK_TABLE;
    if (const u8 k = getter_of_name(n)) return k;
    return lib_loader_of_name(n);
}

bool is_proc_kind(u8 k) {
    return k == RK_GETPROC || k == RK_DLSYM || k == RK_GETTER || k == RK_GETTER1 || k == RK_LDR_GETPROC || k == RK_MM_GETPROC;
}
bool is_lib_kind(u8 k) { return k == RK_LOADLIB_A || k == RK_LOADLIB_W || k == RK_MOD_A || k == RK_MOD_W || k == RK_DLOPEN; }
bool is_modex_kind(u8 k) { return k == RK_MODEX_A || k == RK_MODEX_W; }
bool is_ldr_load_kind(u8 k) { return k == RK_LDR_LOADDLL; }
bool is_wide_lib(u8 k) { return k == RK_LOADLIB_W || k == RK_MOD_W || k == RK_MODEX_W || k == RK_LDR_LOADDLL; }
bool is_null_self_kind(u8 k) { return k == RK_MOD_A || k == RK_MOD_W || k == RK_MODEX_A || k == RK_MODEX_W || k == RK_DLOPEN; }

// Text a library lookup function can be asked for (its other string arguments are messages, paths, ...).
bool symbol_like(const char* s) {
    for (; *s; ++s)
        if (*s == ' ' || *s == '/' || *s == '\\' || *s == '%') return false;
    return true;
}

const Resolver* wrapper_at(const Scan* S, Rva func) {
    for (u32 i = 0; i < S->resolvers.count; ++i)
        if (S->resolvers.data[i].func == func) return &S->resolvers.data[i];
    return nullptr;
}

const ModWrapper* mod_wrapper_at(const Scan* S, Rva func) {
    for (u32 i = 0; i < S->mod_wrappers.count; ++i)
        if (S->mod_wrappers.data[i].func == func) return &S->mod_wrappers.data[i];
    return nullptr;
}

// `call reg` / `jmp reg` (FF /2 or /4 with a register operand) by its bytes: the memory forms (`call [rax+8]`) skip
// the full decode.
bool reg_form(const Scan* S, const Insn& in) {
    const u32 n = avail_at(S->img, in.rva);
    const u8* p = S->img->mem + in.rva;
    u32 k = 0;
    while (k < n && k < 4 && (p[k] == 0x66 || p[k] == 0x67 || p[k] == 0x2E || p[k] == 0x3E || (S->x64 && (p[k] & 0xF0) == 0x40))) ++k;
    return k + 1 < n && p[k] == 0xFF && (p[k + 1] >> 6) == 3;
}

bool func_start(const Analysis* a, Rva rva) {
    return rva < a->prog->img.mem_size && (a->bytes[rva] & BF_FUNC_START);
}

bool direct_flow(const Analysis* a, const Insn& in) {
    return in.flow == FLOW_CALL || in.flow == FLOW_JMP || (in.flow == FLOW_CALL_NORET && in.target != RVA_NONE && func_start(a, in.target));
}

// The addresses a call reaching an import resolver goes to: its import slot / stub (by symbol), j_ thunks of it, and
// functions named like one (static libraries). Few entries: built once, searched linearly.
// Stack arguments the Windows resolvers pop themselves on x86 (stdcall); 0 for the others (cdecl dlopen / dlsym, or
// unknown).
u8 stdcall_args(const char* raw) {
    static const struct { const char* name; u8 args; } table[] = {
        { "GetProcAddress", 2 }, { "GetModuleHandleA", 1 }, { "GetModuleHandleW", 1 }, { "LoadLibraryA", 1 },
        { "LoadLibraryW", 1 }, { "LoadLibraryExA", 3 }, { "LoadLibraryExW", 3 }, { "GetModuleHandleExA", 3 },
        { "GetModuleHandleExW", 3 }, { "LoadPackagedLibrary", 2 },
        { "LdrGetProcedureAddress", 4 }, { "LdrGetProcedureAddressEx", 5 }, { "LdrLoadDll", 4 },
        { "MmGetSystemRoutineAddress", 1 },
        { "RtlInitAnsiString", 2 }, { "RtlInitString", 2 }, { "RtlInitAnsiStringEx", 2 },
        { "RtlInitUnicodeString", 2 }, { "RtlInitUnicodeStringEx", 2 },
    };
    if (!raw) return 0;
    char n[64];
    plain_name(raw, n, sizeof(n));
    for (const auto& t : table)
        if (!strcmp(n, t.name)) return t.args;
    return 0;
}

const char* import_dll_at(const Image* img, Rva rva) {
    for (u32 i = 0; i < img->import_count; ++i)
        if (img->imports[i].iat == rva) return img->imports[i].dll;
    return nullptr;
}

void build_targets(Scan* S) {
    const Analysis* a = S->a;
    const Program* p = a->prog;
    for (u32 i = 0; i < p->sym_count; ++i)
        if (p->syms[i].kind == SYM_IMPORT) {
            const u8 k = kind_of_name(p->syms[i].name);
            if (!k) continue;
            const char* lib = k == RK_GETTER && getter_owns_lib(p->syms[i].name) ? import_dll_at(&p->img, p->syms[i].rva) : nullptr;
            vec_push(&S->targets, Target{ p->syms[i].rva, k, stdcall_args(p->syms[i].name), lib });
        }
    const u32 nslots = S->targets.count;
    for (u32 f = 0; f < a->func_count; ++f) {
        const Func& fn = a->funcs[f];
        u8 k = fn.name ? resolver_of_name(fn.name) : (u8)RK_NONE;
        u8 args = 0;
        const char* lib = nullptr;
        if (!k && fn.name && dynimport_table_loader(fn.name)) k = RK_TABLE;
        if (!k && fn.insn_count == 1 && fn.block_count) {
            const Insn& t = a->insns[a->blocks[fn.first_block].first_insn];
            for (u32 s = 0; s < nslots && !k; ++s)
                if (t.target == S->targets.data[s].rva) {
                    k = S->targets.data[s].kind;
                    args = S->targets.data[s].args;
                    lib = S->targets.data[s].lib;
                }
        }
        if (k) vec_push(&S->targets, Target{ fn.start, k, args, lib });
    }
}

u8 target_kind(const Scan* S, Rva rva, const char** lib) {
    for (u32 i = 0; rva != RVA_NONE && i < S->targets.count; ++i)
        if (S->targets.data[i].rva == rva) {
            if (lib) *lib = S->targets.data[i].lib;
            return S->targets.data[i].kind;
        }
    return RK_NONE;
}

u8 target_args(const Scan* S, Rva rva) {
    if (S->x64) return 0;
    for (u32 i = 0; rva != RVA_NONE && i < S->targets.count; ++i)
        if (S->targets.data[i].rva == rva) return S->targets.data[i].args;
    return 0;
}

u8 ptr_site_kind(const Scan* S, Rva site, const char** lib = nullptr) {
    for (u32 i = 0; i < S->ptr_sites.count; ++i)
        if (S->ptr_sites.data[i].rva == site) {
            if (lib) *lib = S->ptr_sites.data[i].lib;
            return S->ptr_sites.data[i].kind;
        }
    return RK_NONE;
}

bool func_has_ptr_site(const Scan* S, u32 func) {
    if (!S->ptr_sites.count || func >= S->a->func_count) return false;
    const Func& fn = S->a->funcs[func];
    for (u32 i = 0; i < S->ptr_sites.count; ++i) {
        const Rva r = S->ptr_sites.data[i].rva;
        if (r >= fn.start && r < fn.end) return true;
    }
    return false;
}

// A resolver in a register or slot: loaded from its slot, or the result of the call that looked it up.
u8 value_kind(const Scan* S, const Val& v, const char** lib = nullptr) {
    if (v.kind == V_LOAD) return target_kind(S, v.x, lib);
    if (v.kind == V_RET && S->ptr_sites.count) return ptr_site_kind(S, S->a->insns[v.x].rva, lib);
    return RK_NONE;
}

Val joined_val(const Scan* S, u32 ii, u8 reg, bool* saw_add2 = nullptr, u32 max_insns = MAX_SOURCES * 2);

// What the call / jump at insn `i` goes to: an import resolver or a wrapper (*w).
u8 callee_kind(const Scan* S, u32 i, const Resolver** w, const char** glib = nullptr) {
    const Analysis* a = S->a;
    const Insn& in = a->insns[i];
    *w = nullptr;
    if (glib) *glib = nullptr;
    if (S->ptr_sites.count && (in.flow == FLOW_CALL_IND || in.flow == FLOW_JMP_IND)) {
        if (u8 k = ptr_site_kind(S, in.rva, glib)) return k;
        if (guard_dispatch(S, in)) return value_kind(S, reg_value(S, i, 0, 0), glib);  // CFG: target in rax
    }
    if (in.target != RVA_NONE) {
        if (u8 k = target_kind(S, in.target, glib)) return k;                   // call [slot] / thunk / stub
        if (S->resolvers.count && direct_flow(a, in) && (*w = wrapper_at(S, in.target)) != nullptr) return (*w)->kind;
        return RK_NONE;
    }
    if (in.flow == FLOW_CALL_IND || in.flow == FLOW_JMP_IND) {
        if (reg_form(S, in)) {                                                  // mov rsi, [__imp_X]; call rsi
            X86RegOps ops;
            if (reg_ops(S, in, &ops) && ops.call_reg != 0xFF) {
                Val v = reg_value(S, i, ops.call_reg, 0);
                if (v.kind == V_UNK && !(caller_saved(S) & (1u << ops.call_reg)))
                    v = joined_val(S, i, ops.call_reg, nullptr, MAX_SOURCES / 4);
                return value_kind(S, v, glib);
            }
        } else if (func_has_ptr_site(S, a->blocks[in.block].func)) {            // call qword ptr [r_a2] / [rsp+off]
            Dec d;
            if (decode(S, in.rva, &d) && d.in.operand_count_visible >= 1 && d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY)
                return value_kind(S, mem_value(S, in, d.op[0], 0), glib);
        }
    }
    return RK_NONE;
}

// ---- module handles --------------------------------------------------------------------------------------

const char* mod_global(const Scan* S, Rva rva) {
    u32 lo = 0, hi = S->mods.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (S->mods.data[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < S->mods.count && S->mods.data[lo].rva == rva ? S->mods.data[lo].lib : nullptr;
}

bool file_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '+';
}

const char* base_name(const char* s) {
    const char* b = s;
    for (const char* p = s; *p; ++p)
        if (*p == '/' || *p == '\\') b = p + 1;
    return b;
}

// A string argument in either width (wide first: ASCII text never reads as wide, wide text reads as one ASCII char).
// With `deref`, also follows a static pointer / constexpr string_view `{ ptr, len }` in `.rdata`.
bool any_str(const Scan* S, const Val& v, char* out, u32 cap, bool deref = false) {
    const Rva r = val_ptr(S, v, false);
    if (read_str(S, r, true, out, cap) || read_str(S, r, false, out, cap)) return true;
    if (deref && r != RVA_NONE) {
        u64 p = 0;
        if (image_read_ptr(S->img, r, &p)) {
            const Rva pr = image_rva(S->img, p);
            if (read_str(S, pr, true, out, cap) || read_str(S, pr, false, out, cap)) return true;
        }
    }
    return false;
}

bool joined_slot_str(const Scan* S, u32 ci, u8 base, i64 disp, char* out, u32 cap);

bool has_lib_ext(const char* buf) {
    static const char* const ext[] = { ".dll", ".exe", ".so", ".dylib", ".ocx", ".drv", ".asi", ".pyd", ".cpl", ".scr" };
    const char* dot = strrchr(buf, '.');
    if (strstr(buf, ".so.") != nullptr) return true;
    for (const char* e : ext)
        if (dot && dot != buf && !_stricmp(dot, e)) return true;
    return false;
}

// Like any_str, also unwrapping a stack string_view (`{ptr, len}`) or UNICODE_STRING (`{len, max, ptr}`) at V_FRAME.
bool any_str_at(const Scan* S, u32 ci, const Val& v, char* out, u32 cap) {
    if (any_str(S, v, out, cap, true)) return true;
    if (v.kind == V_FRAME) {
        const i64 ps = S->x64 ? 8 : 4;
        for (u32 off = 0; off <= 1; ++off) {
            const Val sv = slot_load(S, ci, (u8)v.x, (i64)v.c + off * ps, 0, false);
            if (any_str(S, sv, out, cap)) return true;
            if (sv.kind == V_UNK && joined_slot_str(S, ci, (u8)v.x, (i64)v.c + off * ps, out, cap)) return true;
        }
    }
    return false;
}

bool built_name(Scan* S, u32 ci, const Val& buf, char* out, u32 cap, u32 level);

// The file-name part a printf-like call at `ci` writes: format `fmt` is argument f of arg[0..n).
bool format_name(Scan* S, u32 ci, const char* fmt, u32 f, const Val* arg, u32 n, char* out, u32 cap, u32 level) {
    const char* tail = base_name(fmt);
    u32 conv = f + 1;
    for (const char* p = fmt; p < tail; ++p) {
        if (*p != '%') continue;
        if (p[1] == '%') ++p;
        else ++conv;
    }
    u32 k = 0;
    for (const char* p = tail; *p; ++p) {
        char part[MAX_NAME] = { *p, 0 };
        if (*p == '%') {
            ++p;
            while (*p == 'l' || *p == 'h' || *p == 'w') ++p;
            if ((*p != 's' && *p != 'S') || conv >= n) return false;
            const Val& v = arg[conv++];
            if (v.kind == V_FRAME ? level >= 2 || !built_name(S, ci, v, part, sizeof(part), level + 1) : !any_str(S, v, part, sizeof(part)))
                return false;
        }
        for (const char* q = k ? part : base_name(part); *q; ++q) {     // the first part may bring directories itself
            if (!file_char(*q) || k + 1 >= cap) return false;
            out[k++] = *q;
        }
    }
    out[k] = 0;
    return k > 0;
}

bool arg_reg_written_before(const Scan* S, u32 ci, u8 reg);

// File-name part of the path a call before `ci` built in the stack buffer `buf`: a printf-like call whose format ends
// in the name ("%s\\%s.dll" + "tier0"), or a copy / conversion / append of a constant (PathAppendW(buf, L"x.dll"),
// MultiByteToWideChar(.., "tier0", -1, buf, ..), std::wstring(&buf, &wstring_view)). Calls without a usable string
// (length, exists, logging) are skipped. Walks predecessors via BFS so joins (e.g. libc++ SSO) don't block it.
bool built_name(Scan* S, u32 ci, const Val& buf, char* out, u32 cap, u32 level) {
    const Analysis* a = S->a;
    const u32 f = a->blocks[a->insns[ci].block].func;
    if (f >= a->func_count) return false;
    const Func& fn = a->funcs[f];
    struct Item { u32 blk, end; };
    Item work[32];
    u32 seen[32];
    u32 head = 0, tail = 0, nseen = 0, insns = 0;
    work[tail++] = Item{ a->insns[ci].block, ci };
    seen[nseen++] = a->insns[ci].block;
    while (head < tail) {
        const Item it = work[head++];
        const Block& b = a->blocks[it.blk];
        for (u32 j = it.end; j > b.first_insn;) {
            --j;
            if (++insns > MAX_STACK_INSNS) return false;
            if (!is_call(a->insns[j].flow)) continue;
            if (++S->path_calls > MAX_PATH_CALLS) return false;
            auto match_buf = [&](const Val& v) -> i64 {
                if (v.kind != V_FRAME || v.x != buf.x) return -1;
                const i64 d = (i64)buf.c - (i64)v.c;
                return d >= 0 && d <= 2 ? d : -1;
            };
            Val arg[8];
            u32 at = NONE, near_at = NONE;
            for (u32 k = 0; k < ARRAY_COUNT(arg); ++k) {
                ArgReg from;
                arg[k] = call_arg(S, j, k, 0, &from);
                if (arg[k].kind == V_UNK && from.at != NONE && !from.mem &&
                    (!S->x64 || k == 0 || arg_reg_written_before(S, j, from.reg)))
                    arg[k] = joined_val(S, from.at, from.reg);
                const i64 d = match_buf(arg[k]);
                if (d == 0 && at == NONE) at = k;
                else if (d > 0 && near_at == NONE) near_at = k;
            }
            if (!S->x64 && at == NONE) {                                // x86 __thiscall / __fastcall: dst in ecx / edx
                for (u32 r = 1; r <= 2 && at == NONE; ++r) {
                    const Val rv = reg_value(S, j, (u8)r, 0);
                    const i64 d = match_buf(rv);
                    if (d == 0) at = 8 + r;
                    else if (d > 0 && near_at == NONE) near_at = 8 + r;
                }
            }
            if (at == NONE) at = near_at;
            if (at == NONE) continue;
            auto try_arg = [&](const Val& v, u32 f2, bool allow_fmt) -> bool {
                char s[MAX_NAME];
                if (!any_str_at(S, j, v, s, sizeof(s))) return false;
                const char* n = base_name(s);
                if (strchr(s, '%')) {
                    if (strchr(n, '%')) {
                        if (!allow_fmt || f2 < at) return false;        // log("... %s", buf) only reads it
                        return format_name(S, j, s, f2, arg, ARRAY_COUNT(arg), out, cap, level);
                    }
                    // Environment variable prefix (`%SystemRoot%\system32\avrt.dll`): base_name has no '%'.
                    if (f2 < at && !strstr(s, "%\\") && !strstr(s, "%/")) return false;
                }
                u32 k = 0;
                while (n[k] && file_char(n[k])) ++k;
                if (!k || n[k] || n[0] == '.' || k >= cap) return false;
                if (!level && !strchr(n, '.')) return false;            // fopen(buf, "rb")
                memcpy(out, n, k + 1);
                return true;
            };
            for (u32 f2 = 0; f2 < 6; ++f2) {
                if (f2 == at) continue;
                if (try_arg(arg[f2], f2, true)) return true;
            }
            if (!S->x64) {                                              // x86 __fastcall: string_view / path in ecx / edx
                for (u32 r = 1; r <= 2; ++r)
                    if (at != 8 + r && try_arg(reg_value(S, j, (u8)r, 0), 8 + r, false)) return true;
            }
        }
        if (b.start == fn.start) continue;
        if (S->preds && S->preds[it.blk] < a->block_count) {
            const u32 p = S->preds[it.blk];
            bool dup = false;
            for (u32 k = 0; k < nseen; ++k) dup |= seen[k] == p;
            if (!dup && nseen < ARRAY_COUNT(seen) && tail < ARRAY_COUNT(work)) {
                seen[nseen++] = p;
                work[tail++] = Item{ p, a->blocks[p].first_insn + a->blocks[p].insn_count };
            }
            continue;
        }
        for (u32 p = fn.first_block; p < fn.first_block + fn.block_count; ++p)
            for (u32 e = 0; e < a->blocks[p].edge_count; ++e) {
                if (a->edges[a->blocks[p].first_edge + e].to != it.blk) continue;
                bool dup = false;
                for (u32 k = 0; k < nseen; ++k) dup |= seen[k] == p;
                if (dup || nseen == ARRAY_COUNT(seen) || tail == ARRAY_COUNT(work)) continue;
                seen[nseen++] = p;
                work[tail++] = Item{ p, a->blocks[p].first_insn + a->blocks[p].insn_count };
            }
    }
    return false;
}

// True when `reg` was explicitly written in `ci`'s block after the preceding call (so it is a real argument of `ci`,
// not an untouched caller register from function entry).
bool arg_reg_written_before(const Scan* S, u32 ci, u8 reg) {
    if (reg >= 16) return false;
    const Analysis* a = S->a;
    const Block& b = a->blocks[a->insns[ci].block];
    for (u32 j = ci; j > b.first_insn;) {
        --j;
        const Insn& in = a->insns[j];
        if (is_call(in.flow)) return false;
        X86RegOps ops;
        if (!reg_ops(S, in, &ops)) return false;
        if (ops.written & (1u << reg)) return true;
    }
    return false;
}

// Function argument k that a call before `ci` copied / appended into the stack buffer `buf` (for ModWrapper
// discovery, e.g. `FilePath::Append(sys_dir, arg0)` -> `LoadSystemLibraryHelper(&path)`).
Val built_arg(Scan* S, u32 ci, const Val& buf, u32 level) {
    if (level > 2 || buf.kind != V_FRAME) return UNK;
    const Val direct = slot_load(S, ci, (u8)buf.x, (i64)buf.c, 0, false);
    if (direct.kind == V_ARG) return direct;
    const Analysis* a = S->a;
    const u32 f = a->blocks[a->insns[ci].block].func;
    if (f >= a->func_count) return UNK;
    const Func& fn = a->funcs[f];
    struct Item { u32 blk, end; };
    Item work[32];
    u32 seen[32];
    u32 head = 0, tail = 0, nseen = 0, insns = 0;
    work[tail++] = Item{ a->insns[ci].block, ci };
    seen[nseen++] = a->insns[ci].block;
    while (head < tail) {
        const Item it = work[head++];
        const Block& b = a->blocks[it.blk];
        for (u32 j = it.end; j > b.first_insn;) {
            --j;
            if (++insns > MAX_STACK_INSNS) return UNK;
            if (!is_call(a->insns[j].flow)) continue;
            if (++S->path_calls > MAX_PATH_CALLS) return UNK;
            Val arg[6];
            u32 at = NONE, near_at = NONE;
            for (u32 k = 0; k < ARRAY_COUNT(arg); ++k) {
                arg[k] = call_arg(S, j, k);
                if (arg[k].kind == V_FRAME && arg[k].x == buf.x) {
                    const i64 d = (i64)buf.c - (i64)arg[k].c;
                    if (d == 0 && at == NONE) at = k;
                    else if (d >= 1 && d <= 2 && near_at == NONE) near_at = k;
                }
            }
            if (at == NONE) at = near_at;
            if (at == NONE) continue;
            for (u32 k = 0; k < ARRAY_COUNT(arg); ++k) {
                if (k == at) continue;
                if (arg[k].kind == V_ARG && (!S->x64 || k == 0 || arg_reg_written_before(S, j, arg_reg(S, k))))
                    return arg[k];
                if (arg[k].kind == V_FRAME) {
                    const Val sv = slot_load(S, j, (u8)arg[k].x, (i64)arg[k].c, 0, false);
                    if (sv.kind == V_ARG) return sv;
                }
            }
            if (level < 2)
                for (u32 k = 0; k < ARRAY_COUNT(arg); ++k) {
                    if (k == at || arg[k].kind != V_FRAME) continue;
                    if (arg[k].x == buf.x && arg[k].c == buf.c) continue;
                    const Val sub = built_arg(S, j, arg[k], level + 1);
                    if (sub.kind == V_ARG) return sub;
                }
        }
        if (b.start == fn.start) continue;
        if (S->preds && S->preds[it.blk] < a->block_count) {
            const u32 p = S->preds[it.blk];
            bool dup = false;
            for (u32 k = 0; k < nseen; ++k) dup |= seen[k] == p;
            if (!dup && nseen < ARRAY_COUNT(seen) && tail < ARRAY_COUNT(work)) {
                seen[nseen++] = p;
                work[tail++] = Item{ p, a->blocks[p].first_insn + a->blocks[p].insn_count };
            }
            continue;
        }
        for (u32 p = fn.first_block; p < fn.first_block + fn.block_count; ++p)
            for (u32 e = 0; e < a->blocks[p].edge_count; ++e) {
                if (a->edges[a->blocks[p].first_edge + e].to != it.blk) continue;
                bool dup = false;
                for (u32 k = 0; k < nseen; ++k) dup |= seen[k] == p;
                if (dup || nseen == ARRAY_COUNT(seen) || tail == ARRAY_COUNT(work)) continue;
                seen[nseen++] = p;
                work[tail++] = Item{ p, a->blocks[p].first_insn + a->blocks[p].insn_count };
            }
    }
    return UNK;
}

Val call_arg_joined(const Scan* S, u32 ci, u32 k, bool* saw_add2 = nullptr);

// The library a load call names: a constant, NULL on GetModuleHandle* / dlopen (SELF_MOD), a stack string_view, or a
// path built in a stack buffer (that one only with a library extension: what the writing call does is inferred).
const char* lib_name(Scan* S, u32 ci, const Val& name, u8 kind) {
    if (name.kind == V_CONST && !name.c && is_null_self_kind(kind)) return SELF_MOD;
    if (name.kind != V_FRAME) {
        if (const char* s = str_arg(S, name, is_wide_lib(kind))) return s;
        char buf[MAX_NAME];
        return any_str(S, name, buf, sizeof(buf), true) ? keep(S, buf) : nullptr;
    }
    const i64 ps = S->x64 ? 8 : 4;
    char buf[MAX_NAME];
    for (u32 off = 0; off <= 1; ++off) {
        const Val sv = slot_load(S, ci, (u8)name.x, (i64)name.c + off * ps, 0, false);
        if (const char* s = str_arg(S, sv, is_wide_lib(kind))) return s;
        if (sv.kind == V_UNK && joined_slot_str(S, ci, (u8)name.x, (i64)name.c + off * ps, buf, sizeof(buf))) return keep(S, buf);
    }
    if (!built_name(S, ci, name, buf, sizeof(buf), 0)) return nullptr;
    return has_lib_ext(buf) ? keep(S, buf) : nullptr;
}

u8 kind_of_mod_mode(u8 mode) {
    if (mode == MOD_MOD_W) return RK_MOD_W;
    if (mode == MOD_MOD_A) return RK_MOD_A;
    if (mode == MOD_LIB_W) return RK_LOADLIB_W;
    return RK_LOADLIB_A;
}

// GetModuleHandleEx: the name is the second argument (an address inside the module with ..._FLAG_FROM_ADDRESS).
const char* modex_lib(Scan* S, u32 ci, u8 kind, u32* arg = nullptr, u8* lib_mode = nullptr) {
    const Val flags = call_arg(S, ci, 0);
    if (flags.kind == V_CONST && (flags.c & 4)) return nullptr;
    const Val name = call_arg_joined(S, ci, 1);
    if (const char* l = lib_name(S, ci, name, kind)) return l;
    if (arg && lib_mode) {
        if (name.kind == V_ARG) {
            *arg = name.x;
            *lib_mode = is_wide_lib(kind) ? (u8)MOD_MOD_W : (u8)MOD_MOD_A;
            return nullptr;
        }
        if (name.kind == V_FRAME) {
            const Val ba = built_arg(S, ci, name, 0);
            if (ba.kind == V_ARG) {
                *arg = ba.x;
                *lib_mode = is_wide_lib(kind) ? (u8)MOD_MOD_W : (u8)MOD_MOD_A;
                return nullptr;
            }
        }
    }
    return nullptr;
}

Val mod_wrapper_arg(const Scan* S, u32 ci, u8 name_arg) {
    if (!S->x64 && (name_arg == ARG_X86_ECX || name_arg == ARG_X86_EDX))
        return reg_value(S, ci, name_arg == ARG_X86_ECX ? 1 : 2, 0);
    return call_arg_joined(S, ci, name_arg);
}

const char* mod_wrapper_lib(Scan* S, u32 ci, const ModWrapper* mw, u32* arg = nullptr, u8* lib_mode = nullptr) {
    if (mw->mod_mode == MOD_FIXED) return mw->lib;
    const Val name = mod_wrapper_arg(S, ci, mw->name_arg);
    if (const char* l = lib_name(S, ci, name, kind_of_mod_mode(mw->mod_mode))) return l;
    if (arg && lib_mode) {
        if (name.kind == V_ARG) { *arg = name.x; *lib_mode = mw->mod_mode; return nullptr; }
        if (name.kind == V_FRAME) {
            const Val ba = built_arg(S, ci, name, 0);
            if (ba.kind == V_ARG) { *arg = ba.x; *lib_mode = mw->mod_mode; return nullptr; }
        }
    }
    return nullptr;
}

// Static ANSI_STRING / UNICODE_STRING `{ u16 Length; u16 MaximumLength; [u32 pad on x64]; ptr Buffer; }` in image memory.
bool read_nt_string_static(const Scan* S, Rva rva, bool wide, char* out, u32 cap) {
    const Image* img = S->img;
    const u32 ptr_off = S->x64 ? 8 : 4;
    const u32 ps = S->x64 ? 8 : 4;
    if (rva == RVA_NONE || rva >= img->mem_size || img->mem_size - rva < ptr_off + ps) return false;
    u16 len = 0, max_len = 0;
    memcpy(&len, img->mem + rva, 2);
    memcpy(&max_len, img->mem + rva + 2, 2);
    const u32 step = wide ? 2 : 1;
    if (!len || (len % step) != 0 || (max_len && len > max_len)) return false;
    const u32 chars = len / step;
    if (chars >= cap || chars >= MAX_NAME) return false;
    u64 buf_va = 0;
    memcpy(&buf_va, img->mem + rva + ptr_off, ps);
    const Rva br = image_rva(img, buf_va);
    if (br == RVA_NONE || br >= img->mem_size || img->mem_size - br < len) return false;
    for (u32 k = 0; k < chars; ++k) {
        const u32 c = wide ? (u32)img->mem[br + k * 2] | ((u32)img->mem[br + k * 2 + 1] << 8) : img->mem[br + k];
        if (!c) { out[k] = 0; return k > 0; }
        if (c < 0x20 || c > 0x7E) return false;
        out[k] = (char)c;
    }
    out[chars] = 0;
    return chars > 0;
}

// Resolves an ANSI_STRING (`!wide`) or UNICODE_STRING (`wide`) argument: static struct in image memory, stack/global
// struct initialized by `RtlInitAnsiString` / `RtlInitString` / `RtlInitUnicodeString`, or direct `.Buffer` store.
const char* nt_string_arg(Scan* S, u32 ci, const Val& v, bool wide) {
    char buf[MAX_NAME];
    const Rva vr = val_ptr(S, v, false);
    if (vr != RVA_NONE && read_nt_string_static(S, vr, wide, buf, sizeof(buf))) return keep(S, buf);
    if (v.kind == V_FRAME) {
        const i64 ptr_off = S->x64 ? 8 : 4;
        const Val bv = slot_load(S, ci, (u8)v.x, (i64)v.c + ptr_off, 0, false);
        if (const char* s = str_arg(S, bv, wide)) return s;
    }
    if (v.kind != V_FRAME && vr == RVA_NONE) return nullptr;
    const Analysis* a = S->a;
    const u32 f = a->blocks[a->insns[ci].block].func;
    if (f >= a->func_count) return nullptr;
    const Func& fn = a->funcs[f];
    const u8 want_k = wide ? (u8)RK_RTL_INIT_W : (u8)RK_RTL_INIT_A;
    struct Item { u32 blk, end; };
    Item work[32];
    u32 seen[32];
    u32 head = 0, tail = 0, nseen = 0, insns = 0;
    work[tail++] = Item{ a->insns[ci].block, ci };
    seen[nseen++] = a->insns[ci].block;
    while (head < tail) {
        const Item it = work[head++];
        const Block& b = a->blocks[it.blk];
        for (u32 j = it.end; j > b.first_insn;) {
            --j;
            if (++insns > MAX_STACK_INSNS) return nullptr;
            const Insn& in = a->insns[j];
            if (!is_call(in.flow)) continue;
            const u8 k = target_kind(S, in.target);
            if (k != want_k) continue;
            const Val dst = call_arg_joined(S, j, 0);
            const bool match = v.kind == V_FRAME ? (dst.kind == V_FRAME && dst.x == v.x && dst.c == v.c)
                                                 : (val_ptr(S, dst, false) == vr);
            if (!match) continue;
            const Val src = call_arg_joined(S, j, 1);
            if (const char* s = str_arg(S, src, wide)) return s;
            if (any_str(S, src, buf, sizeof(buf))) return keep(S, buf);
            return nullptr;
        }
        if (b.start == fn.start) continue;
        if (S->preds && S->preds[it.blk] < a->block_count) {
            const u32 p = S->preds[it.blk];
            bool dup = false;
            for (u32 k = 0; k < nseen; ++k) dup |= seen[k] == p;
            if (!dup && nseen < ARRAY_COUNT(seen) && tail < ARRAY_COUNT(work)) {
                seen[nseen++] = p;
                work[tail++] = Item{ p, a->blocks[p].first_insn + a->blocks[p].insn_count };
            }
            continue;
        }
        for (u32 p = fn.first_block; p < fn.first_block + fn.block_count; ++p)
            for (u32 e = 0; e < a->blocks[p].edge_count; ++e) {
                if (a->edges[a->blocks[p].first_edge + e].to != it.blk) continue;
                bool dup = false;
                for (u32 k = 0; k < nseen; ++k) dup |= seen[k] == p;
                if (dup || nseen == ARRAY_COUNT(seen) || tail == ARRAY_COUNT(work)) continue;
                seen[nseen++] = p;
                work[tail++] = Item{ p, a->blocks[p].first_insn + a->blocks[p].insn_count };
            }
    }
    return nullptr;
}

// Library behind a module handle value; *arg = the function argument it comes from (wrappers), else NONE.
const char* module_lib(Scan* S, const Val& v, u32* arg, u8* lib_mode) {
    *arg = NONE;
    *lib_mode = MOD_NONE;
    if (v.kind == V_LOAD) return mod_global(S, v.x);
    if (v.kind == V_ARG) {
        *arg = v.x;
        *lib_mode = MOD_ARG;
        return nullptr;
    }
    if (v.kind == V_OUT) {
        const Insn& in = S->a->insns[v.x];
        const u8 k = target_kind(S, in.target);
        if (is_modex_kind(k)) return modex_lib(S, v.x, k, arg, lib_mode);
        if (is_ldr_load_kind(k)) return nt_string_arg(S, v.x, call_arg_joined(S, v.x, 2), true);
        if (in.target != RVA_NONE && direct_flow(S->a, in))
            if (const ModWrapper* mw = mod_wrapper_at(S, in.target)) return mod_wrapper_lib(S, v.x, mw, arg, lib_mode);
        return nullptr;
    }
    if (v.kind != V_RET) return nullptr;
    const Insn& in = S->a->insns[v.x];
    const Resolver* w;
    const u8 k = callee_kind(S, v.x, &w);
    if (!w && is_lib_kind(k)) {
        const Val name = call_arg_joined(S, v.x, 0);
        if (const char* l = lib_name(S, v.x, name, k)) return l;
        const u8 mm = is_null_self_kind(k) ? (is_wide_lib(k) ? (u8)MOD_MOD_W : (u8)MOD_MOD_A)
                                           : (is_wide_lib(k) ? (u8)MOD_LIB_W : (u8)MOD_LIB_A);
        if (name.kind == V_ARG) { *arg = name.x; *lib_mode = mm; return nullptr; }
        if (name.kind == V_FRAME) {
            const Val ba = built_arg(S, v.x, name, 0);
            if (ba.kind == V_ARG) { *arg = ba.x; *lib_mode = mm; return nullptr; }
        }
        return nullptr;
    }
    if (in.target != RVA_NONE && direct_flow(S->a, in))
        if (const ModWrapper* mw = mod_wrapper_at(S, in.target); mw && mw->out_arg == 0xFF)
            return mod_wrapper_lib(S, v.x, mw, arg, lib_mode);
    return nullptr;
}

// ---- forward tracking of a call's result -----------------------------------------------------------------

// From the instruction after `ci`, the registers holding the call's result (rax at first): the first global it is
// stored to (or out-param `*arg_k` in `*out_arg`) and the first indirect call / jump through it, across a few
// successor blocks. True when the result reaches a `ret` in rax (the function hands it to its callers).
bool track_result(const Scan* S, u32 ci, Rva* slot, Rva* use, u32* out_arg = nullptr) {
    const Analysis* a = S->a;
    *slot = RVA_NONE;
    *use = RVA_NONE;
    if (out_arg) *out_arg = NONE;
    struct Item { u32 insn; u16 mask; bool branched; };
    Item work[MAX_FWD_BLOCKS * 2];
    u32 nwork = 0, blocks = 0, insns = 0;
    u32 seen[MAX_FWD_BLOCKS * 2];
    u32 nseen = 0;
    work[nwork++] = Item{ ci + 1, 1, false };
    const u16 clobber = caller_saved(S);
    bool returned = false;
    while (nwork && insns < MAX_FWD_INSNS) {
        Item it = work[--nwork];
        if (it.insn >= a->insn_count) continue;
        const u32 blk = a->insns[it.insn].block;
        const Block& b = a->blocks[blk];
        u16 mask = it.mask;
        u32 i = it.insn;
        for (; i < b.first_insn + b.insn_count && mask && insns < MAX_FWD_INSNS; ++i, ++insns) {
            const Insn& in = a->insns[i];
            X86RegOps ops;
            if (!reg_ops(S, in, &ops)) { mask = 0; break; }
            if (ops.call_reg != 0xFF && (mask & (1u << ops.call_reg)) && *use == RVA_NONE) *use = in.rva;
            if (guard_dispatch(S, in) && (mask & 1) && *use == RVA_NONE) *use = in.rva;     // CFG: target in rax
            // `return GetProcAddress(...)` hands it on; a ret behind a branch (`if (!p) return;`) proves nothing.
            if (in.flow == FLOW_RET && (mask & 1) && !it.branched) returned = true;
            if (is_call(in.flow)) { mask &= (u16)~(clobber | ops.written); continue; }
            if (ops.store_src != 0xFF && (mask & (1u << ops.store_src)) && *slot == RVA_NONE) {
                *slot = abs_target(S, in, ops);
                if (*slot == RVA_NONE && out_arg && *out_arg == NONE && ops.mem_base < 16 && ops.mem_base != 4 &&
                    ops.mem_base != 5 && ops.mem_index == 0xFF && ops.mem_disp == 0) {
                    const Val pv = reg_value(S, i, ops.mem_base, 0);
                    if (pv.kind == V_ARG) *out_arg = pv.x;
                }
            }
            const bool copy = ops.src != 0xFF && ops.dst != 0xFF && !ops.push && (mask & (1u << ops.src));
            mask &= (u16)~ops.written;
            if (copy) mask |= (u16)(1u << ops.dst);
            if (*slot != RVA_NONE && *use != RVA_NONE) return returned;
        }
        if (!mask || i < b.first_insn + b.insn_count) continue;
        for (u32 e = 0; e < b.edge_count; ++e) {
            const u32 to = a->edges[b.first_edge + e].to;
            bool dup = false;
            for (u32 s = 0; s < nseen; ++s) dup |= seen[s] == to;
            if (dup || nseen >= ARRAY_COUNT(seen) || nwork >= ARRAY_COUNT(work) || ++blocks > MAX_FWD_BLOCKS) continue;
            seen[nseen++] = to;
            work[nwork++] = Item{ a->blocks[to].first_insn, mask, it.branched || b.edge_count > 1 };
        }
    }
    return returned;
}

// ---- sites -----------------------------------------------------------------------------------------------

u32 func_of(const Analysis* a, u32 i) { return a->blocks[a->insns[i].block].func; }

// When a function stores a resolved handle/pointer into `*arg_k` (`out_arg`), check callers passing `&global`.
Rva out_arg_global(const Scan* S, u32 func, u32 out_arg, const char* mod_lib = nullptr, Vec<ModGlobal>* mods = nullptr) {
    const Analysis* a = S->a;
    if (func >= a->func_count || out_arg == NONE) return RVA_NONE;
    u32 first;
    const u32 nx = an_xrefs_to(a, a->funcs[func].start, &first);
    Rva found = RVA_NONE;
    for (u32 x = 0, seen = 0; x < nx && seen < 16; ++x) {
        if (a->xrefs[first + x].kind != XREF_CALL) continue;
        ++seen;
        const u32 ci = an_insn_at(a, a->xrefs[first + x].from);
        if (ci == NONE) continue;
        const Val dst = call_arg(S, ci, out_arg);
        const Rva r = dst.kind == V_ADDR || (dst.kind == V_CONST && dst.c) ? val_ptr(S, dst, false) : RVA_NONE;
        if (r == RVA_NONE) continue;
        if (mods && mod_lib) vec_push(mods, ModGlobal{ r, mod_lib });
        if (found == RVA_NONE) found = r;
    }
    return found;
}

// False when the pointer passes come to a site an earlier pass recorded.
bool take_site(Scan* S, u32 i) {
    if (!S->seen) return true;
    const bool first = !S->seen[i];
    S->seen[i] = 1;
    return first;
}

// Forward-follow a function pointer written via out-parameter `&slot` (LdrGetProcedureAddress arg3).
void follow_out_slot(const Scan* S, u32 ci, const Val& out_ptr, Rva* use, Rva* slot) {
    *use = *slot = RVA_NONE;
    if (out_ptr.kind == V_ADDR || (out_ptr.kind == V_CONST && out_ptr.c)) {
        *slot = val_ptr(S, out_ptr, false);
        return;
    }
    if (out_ptr.kind != V_FRAME) return;
    const Analysis* a = S->a;
    struct Item { u32 insn; u16 mask; };
    Item work[MAX_FWD_BLOCKS * 2];
    u32 seen[MAX_FWD_BLOCKS * 2];
    u32 nwork = 0, nseen = 0, insns = 0, blocks = 0;
    work[nwork++] = Item{ ci + 1, 0 };
    const u16 clobber = caller_saved(S);
    while (nwork && insns < MAX_FWD_INSNS) {
        const Item it = work[--nwork];
        if (it.insn >= a->insn_count) continue;
        const Block& b = a->blocks[a->insns[it.insn].block];
        u16 mask = it.mask;
        u32 j = it.insn;
        for (; j < b.first_insn + b.insn_count && insns < MAX_FWD_INSNS; ++j, ++insns) {
            const Insn& in = a->insns[j];
            X86RegOps ops;
            if (!reg_ops(S, in, &ops)) break;
            if (ops.call_reg != 0xFF && (mask & (1u << ops.call_reg)) && *use == RVA_NONE) *use = in.rva;
            if (guard_dispatch(S, in) && (mask & 1) && *use == RVA_NONE) *use = in.rva;
            bool slot_match = false;
            if (ops.mem_index == 0xFF && ops.mem_base != 0xFF) {
                if (out_ptr.x == BASE_ENTRY_SP && ops.mem_base == 4) {
                    const i32 sp = sp_at(S, j);
                    slot_match = sp != SP_UNKNOWN && (i64)sp + ops.mem_disp == (i64)out_ptr.c;
                } else if (ops.mem_base == out_ptr.x && ops.mem_disp == (i64)out_ptr.c) {
                    slot_match = true;
                }
            }
            if (slot_match) {
                if ((in.flow == FLOW_CALL_IND || in.flow == FLOW_JMP_IND) && *use == RVA_NONE) { *use = in.rva; return; }
                if (ops.store_src == 0xFF && ops.dst != 0xFF) {
                    mask = (u16)((mask & ~ops.written) | (1u << ops.dst));
                    continue;
                }
                if (ops.store_src != 0xFF) break;   // slot overwritten
            }
            if (is_call(in.flow)) { mask &= (u16)~(clobber | ops.written); continue; }
            if (ops.store_src != 0xFF && (mask & (1u << ops.store_src)) && *slot == RVA_NONE)
                *slot = abs_target(S, in, ops);
            const bool copy = ops.src != 0xFF && ops.dst != 0xFF && !ops.push && (mask & (1u << ops.src));
            mask &= (u16)~ops.written;
            if (copy) mask |= (u16)(1u << ops.dst);
            if (*slot != RVA_NONE && *use != RVA_NONE) return;
        }
        if (j < b.first_insn + b.insn_count) continue;
        for (u32 e = 0; e < b.edge_count; ++e) {
            const u32 to = a->edges[b.first_edge + e].to;
            bool dup = false;
            for (u32 s = 0; s < nseen; ++s) dup |= seen[s] == to;
            if (dup || nseen >= ARRAY_COUNT(seen) || nwork >= ARRAY_COUNT(work) || ++blocks > MAX_FWD_BLOCKS) continue;
            seen[nseen++] = to;
            work[nwork++] = Item{ a->blocks[to].first_insn, mask };
        }
    }
}

// Pre-filter for emulator-assisted stack-string / xorstr decryption: true when the function containing `ci` builds
// or decrypts a string in memory (multiple immediate stores to stack/memory, SIMD writes, or an XOR/decrypt loop).
bool func_may_build_stack_str(const Scan* S, u32 f, u32 ci) {
    const Analysis* a = S->a;
    if (!S->x64 || f >= a->func_count || a->funcs[f].insn_count > 2048) return false;
    const Func& fn = a->funcs[f];
    const Rva call_rva = a->insns[ci].rva;
    u32 imm_stores = 0;
    bool simd_write = false;
    bool xor_loop = false;
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        if (blk.start > call_rva) continue;
        // Back-edge inside function before the call: check if loop body contains XOR / SUB / ADD / ROR / ROL.
        for (u32 e = 0; e < blk.edge_count && !xor_loop; ++e) {
            const u32 to = a->edges[blk.first_edge + e].to;
            if (to >= a->block_count || a->blocks[to].func != f || a->blocks[to].start > blk.start) continue;
            const Rva lo = a->blocks[to].start, hi = blk.start + blk.size;
            for (u32 bb = fn.first_block; bb < fn.first_block + fn.block_count && !xor_loop; ++bb) {
                const Block& x = a->blocks[bb];
                if (x.start < lo || x.start >= hi) continue;
                for (u32 k = x.first_insn; k < x.first_insn + x.insn_count && !xor_loop; ++k) {
                    const u16 m = a->insns[k].mnemonic;
                    if (m == ZYDIS_MNEMONIC_XOR || m == ZYDIS_MNEMONIC_PXOR || m == ZYDIS_MNEMONIC_VPXOR ||
                        m == ZYDIS_MNEMONIC_XORPS || m == ZYDIS_MNEMONIC_ROL || m == ZYDIS_MNEMONIC_ROR) {
                        Dec d;
                        if (decode(S, a->insns[k].rva, &d) && d.in.operand_count_visible >= 2 &&
                            !(d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                              d.op[0].reg.value == d.op[1].reg.value))
                            xor_loop = true;
                    }
                }
            }
        }
        for (u32 k = blk.first_insn; k < blk.first_insn + blk.insn_count; ++k) {
            const Insn& in = a->insns[k];
            if (in.rva >= call_rva) break;
            const u16 m = in.mnemonic;
            if (is_xmm_move(m) || m == ZYDIS_MNEMONIC_PXOR || m == ZYDIS_MNEMONIC_VPXOR) {
                Dec d;
                if (decode(S, in.rva, &d) && d.in.operand_count_visible >= 2 && d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY)
                    simd_write = true;
            } else if (m == ZYDIS_MNEMONIC_MOV) {
                Dec d;
                if (decode(S, in.rva, &d) && d.in.operand_count_visible >= 2 &&
                    d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                    d.op[1].imm.value.u != 0)
                    ++imm_stores;
            }
        }
    }
    return imm_stores >= 2 || simd_write || xor_loop;
}

// Helper: find static base address loaded into register `reg` in `fn` before or in a predecessor block (for loop tables).
Rva find_loop_base_rva(const Scan* S, u32 f, u32 at_insn, u8 reg) {
    const Val v = reg_value(S, at_insn, reg, 0);
    if (const Rva r = val_ptr(S, v, false); r != RVA_NONE) return r;
    const Val jv = joined_val(S, at_insn, reg, nullptr, MAX_SOURCES / 4);
    if (const Rva r = val_ptr(S, jv, false); r != RVA_NONE) return r;
    const Analysis* a = S->a;
    if (f >= a->func_count || reg >= 16) return RVA_NONE;
    const Func& fn = a->funcs[f];
    const Rva before = a->insns[at_insn].rva;
    Rva found = RVA_NONE;
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        if (blk.start > before) continue;
        for (u32 k = blk.first_insn; k < blk.first_insn + blk.insn_count; ++k) {
            const Insn& in = a->insns[k];
            if (in.rva >= before) break;
            if (in.mnemonic != ZYDIS_MNEMONIC_LEA && in.mnemonic != ZYDIS_MNEMONIC_MOV) continue;
            Dec d;
            if (!decode(S, in.rva, &d) || d.in.operand_count_visible < 2) continue;
            if (d.op[0].type != ZYDIS_OPERAND_TYPE_REGISTER || gpr_of(S, d.op[0].reg.value) != reg) continue;
            Rva r = RVA_NONE;
            if (in.mnemonic == ZYDIS_MNEMONIC_LEA && in.target != RVA_NONE) r = in.target;
            else if (in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                r = image_rva(S->img, d.op[1].imm.value.u);
            if (r != RVA_NONE) found = r;
        }
    }
    return found;
}

// Loop-walked name table (`[table + idx*stride + disp]` in read-only image memory) for GetProcAddress / LoadLibrary* /
// GetModuleHandle* / dlsym. Also detects parallel writable pointer / handle table `[dst + idx*dst_stride]`.
// Returns true when >= 2 table entries were emitted.
bool scan_name_table_at(Scan* S, u32 ci, u8 kind, u32 name_arg, const char* fixed_lib, bool wide, bool is_mod) {
    const Analysis* a = S->a;
    const u32 f = func_of(a, ci);
    if (f >= a->func_count) return false;
    const u32 ps = S->x64 ? 8 : 4;
    u8 reg = 0xFF;
    u32 scan_from = ci;
    if (S->x64) {
        reg = arg_reg(S, name_arg);
    } else {
        ArgReg from;
        call_arg(S, ci, name_arg, 0, &from);
        if (from.at != NONE && !from.mem) { reg = from.reg; scan_from = from.at; }
    }
    if (reg >= 16) return false;

    // Walk back in the block (and up to 2 single-predecessor blocks across null-check guards) to find the load/lea populating `reg`.
    u32 cur_blk = a->insns[scan_from].block;
    u32 j = scan_from;
    Rva table_rva = RVA_NONE;
    u32 stride = 0;
    bool is_inline = false;
    u8 idx_reg = 0xFF;
    u8 cur_reg = reg;
    for (u32 steps = 0, hops = 0; steps < 24; ++steps) {
        while (j == a->blocks[cur_blk].first_insn) {
            if (hops >= 2) { j = NONE; break; }
            const u32 pr = fwd_pred(S, cur_blk);
            if (pr == NONE || pr >= a->block_count || a->blocks[pr].func != f) { j = NONE; break; }
            cur_blk = pr;
            j = a->blocks[cur_blk].first_insn + a->blocks[cur_blk].insn_count;
            ++hops;
        }
        if (j == NONE) break;
        const Block& b = a->blocks[cur_blk];
        --j;
        const Insn& in = a->insns[j];
        if (is_call(in.flow)) break;
        X86RegOps ops;
        if (!reg_ops(S, in, &ops) || !(ops.written & (1u << cur_reg))) continue;
        Dec d;
        if (!decode(S, in.rva, &d) || d.in.operand_count_visible < 2) break;
        if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            cur_reg = gpr_of(S, d.op[1].reg.value);
            if (cur_reg >= 16) break;
            continue;
        }
        if ((d.in.mnemonic == ZYDIS_MNEMONIC_MOV || d.in.mnemonic == ZYDIS_MNEMONIC_LEA) &&
            d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            const auto& mem = d.op[1].mem;
            const u8 mb = gpr_of(S, mem.base), mx = gpr_of(S, mem.index);
            is_inline = d.in.mnemonic == ZYDIS_MNEMONIC_LEA;
            if (mx != 0xFF) {
                idx_reg = mx;
                stride = mem.scale ? mem.scale : 1;
                Rva base_rva = RVA_NONE;
                if (mb == 0xFF) base_rva = S->x64 ? RVA_NONE : image_rva(S->img, (u64)(u32)mem.disp.value);
                else base_rva = find_loop_base_rva(S, f, j, mb);
                if (base_rva != RVA_NONE) {
                    const i64 disp = mb == 0xFF ? 0 : mem.disp.value;
                    if (disp >= 0 && (u64)base_rva + (u64)disp < S->img->mem_size) table_rva = base_rva + (Rva)disp;
                }
                // Check if `mx` was itself scaled via `imul mx, const` / `shl mx, const` right before.
                if (stride == 1 && j > b.first_insn) {
                    for (u32 k = j, s2 = 0; k > b.first_insn && s2 < 6; ++s2) {
                        --k;
                        Dec dk;
                        if (!decode(S, a->insns[k].rva, &dk) || dk.in.operand_count_visible < 2) continue;
                        if (dk.op[0].type != ZYDIS_OPERAND_TYPE_REGISTER || gpr_of(S, dk.op[0].reg.value) != mx) continue;
                        if (dk.in.mnemonic == ZYDIS_MNEMONIC_SHL && dk.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                            dk.op[1].imm.value.u <= 8)
                            stride = 1u << dk.op[1].imm.value.u;
                        else if (dk.in.mnemonic == ZYDIS_MNEMONIC_IMUL && dk.in.operand_count_visible >= 3 &&
                                 dk.op[2].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && dk.op[2].imm.value.u >= ps &&
                                 dk.op[2].imm.value.u <= 256)
                            stride = (u32)dk.op[2].imm.value.u;
                        break;
                    }
                }
            } else if (mb != 0xFF && mb != 4 && mb != 5) {
                // Pointer-incrementing loop: `mov reg, [rbase + disp]` with `add rbase, stride` in loop.
                Rva base_rva = find_loop_base_rva(S, f, j, mb);
                u32 inc = 0;
                const Func& fn = a->funcs[f];
                for (u32 bk = fn.first_block; bk < fn.first_block + fn.block_count && !inc; ++bk) {
                    const Block& kb = a->blocks[bk];
                    for (u32 k = kb.first_insn; k < kb.first_insn + kb.insn_count && !inc; ++k) {
                        if (a->insns[k].mnemonic != ZYDIS_MNEMONIC_ADD) continue;
                        Dec dk;
                        if (decode(S, a->insns[k].rva, &dk) && dk.in.operand_count_visible >= 2 &&
                            dk.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && gpr_of(S, dk.op[0].reg.value) == mb &&
                            dk.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && dk.op[1].imm.value.u >= ps &&
                            dk.op[1].imm.value.u <= 256)
                            inc = (u32)dk.op[1].imm.value.u;
                    }
                }
                if (base_rva != RVA_NONE && inc && mem.disp.value >= 0 && (u64)base_rva + (u64)mem.disp.value < S->img->mem_size) {
                    table_rva = base_rva + (Rva)mem.disp.value;
                    stride = inc;
                }
            }
        }
        break;
    }
    if (table_rva == RVA_NONE || stride < (is_inline ? 4u : ps) || stride > 256) return false;
    const Segment* sg = image_segment_at(S->img, table_rva);
    if (!sg || (sg->flags & SEG_WRITE)) return false;

    // Look forward for a parallel writable table store: `mov [dst + idx*dst_stride], rax`.
    Rva dst_table = RVA_NONE;
    u32 dst_stride = ps;
    {
        const Block& cb = a->blocks[a->insns[ci].block];
        u16 rmask = 1;
        for (u32 j = ci + 1, steps = 0; j < cb.first_insn + cb.insn_count && steps < 24 && rmask; ++j, ++steps) {
            const Insn& in = a->insns[j];
            if (is_call(in.flow)) break;
            X86RegOps ops;
            if (!reg_ops(S, in, &ops)) break;
            if (ops.store_src != 0xFF && (rmask & (1u << ops.store_src))) {
                Dec d;
                if (decode(S, in.rva, &d) && d.in.operand_count_visible >= 1 && d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                    const auto& mem = d.op[0].mem;
                    const u8 db = gpr_of(S, mem.base), dx = gpr_of(S, mem.index);
                    Rva dr = RVA_NONE;
                    u32 ds = ps;
                    if (dx != 0xFF && (idx_reg == 0xFF || dx == idx_reg || mem.scale == ps)) {
                        ds = mem.scale >= ps ? mem.scale : ps;
                        if (db == 0xFF) dr = S->x64 ? RVA_NONE : image_rva(S->img, (u64)(u32)mem.disp.value);
                        else {
                            dr = find_loop_base_rva(S, f, j, db);
                            if (dr != RVA_NONE && mem.disp.value >= 0) dr += (Rva)mem.disp.value;
                        }
                    } else if (db != 0xFF && db != 4 && db != 5 && dx == 0xFF) {
                        dr = find_loop_base_rva(S, f, j, db);
                        if (dr != RVA_NONE && mem.disp.value >= 0) dr += (Rva)mem.disp.value;
                    }
                    if (dr != RVA_NONE) {
                        const Segment* dsg = image_segment_at(S->img, dr);
                        if (dsg && (dsg->flags & SEG_WRITE)) { dst_table = dr; dst_stride = ds; break; }
                    }
                }
            }
            const bool copy = ops.src != 0xFF && ops.dst != 0xFF && !ops.push && (rmask & (1u << ops.src));
            rmask &= (u16)~ops.written;
            if (copy) rmask |= (u16)(1u << ops.dst);
        }
    }

    // Walk consecutive entries in read-only memory.
    char names_buf[256][MAX_NAME];
    u32 count = 0;
    for (u32 e = 0; e < 256; ++e) {
        const u64 erva = (u64)table_rva + (u64)e * stride;
        if (erva >= S->img->mem_size) break;
        Rva srva = RVA_NONE;
        if (is_inline) {
            srva = (Rva)erva;
        } else {
            u64 p = 0;
            if (!image_read_ptr(S->img, (Rva)erva, &p) || !p) break;
            srva = image_rva(S->img, p);
        }
        if (!read_str(S, srva, wide, names_buf[count], MAX_NAME)) {
            if (!is_mod || !read_str(S, srva, !wide, names_buf[count], MAX_NAME)) break;
        }
        if (!is_mod && !symbol_like(names_buf[count])) break;
        if (is_mod && !symbol_like(names_buf[count]) && !has_lib_ext(base_name(names_buf[count]))) break;
        ++count;
    }
    if (count < 2 || S->table_entries + count > MAX_TABLE_ALL) return false;
    S->table_entries += count;
    const Rva site_rva = a->insns[ci].rva;
    for (u32 e = 0; e < count; ++e) {
        const char* s = keep(S, names_buf[e]);
        Rva slot = RVA_NONE;
        if (dst_table != RVA_NONE && (u64)dst_table + (u64)e * dst_stride + ps <= S->img->mem_size) {
            slot = dst_table + e * dst_stride;
            S->a->bytes[slot] |= BF_XREF_TO;
        }
        DynImport d = {};
        d.site = site_rva;
        d.slot = slot;
        d.use = RVA_NONE;
        d.func = f;
        d.flags = DIF_TABLE;
        if (is_mod) {
            d.kind = DI_MODULE;
            d.lib = s;
            if (slot != RVA_NONE) vec_push(&S->mods, ModGlobal{ slot, s });
        } else {
            d.kind = DI_PROC;
            d.name = s;
            d.lib = fixed_lib == SELF_MOD ? nullptr : fixed_lib;
            if (fixed_lib == SELF_MOD) d.flags |= DIF_PROCESS;
        }
        vec_push(&S->out, d);
    }
    (void)kind;
    return true;
}

void add_module_site(Scan* S, u32 i, u8 kind) {
    if (!take_site(S, i)) return;
    const bool modex = is_modex_kind(kind);
    const bool ldr = is_ldr_load_kind(kind);
    const u32 name_arg = ldr ? 2u : modex ? 1u : 0u;
    const Val nv = call_arg_joined(S, i, name_arg);
    const char* lib = ldr ? nt_string_arg(S, i, nv, true)
                    : modex ? modex_lib(S, i, kind)
                    : lib_name(S, i, nv, kind);
    const u32 f = func_of(S->a, i);
    if (!lib) {
        if (!ldr && scan_name_table_at(S, i, kind, name_arg, nullptr, is_wide_lib(kind), true)) return;
        if (!ldr && S->x64 && (nv.kind == V_FRAME || nv.kind == V_UNK) && S->emu_str_probes.count < 64 &&
            func_may_build_stack_str(S, f, i))
            vec_push(&S->emu_str_probes, DynEmuStrProbe{ S->a->insns[i].rva, f, i, nullptr, 1, (u8)name_arg, is_wide_lib(kind) });
        return;
    }
    Rva slot = RVA_NONE, use = RVA_NONE;
    u32 out_arg = NONE;
    if (modex || ldr) {                         // the handle goes to &global
        const Val out = call_arg(S, i, ldr ? 3 : 2);
        if (out.kind == V_ADDR || (out.kind == V_CONST && out.c)) slot = val_ptr(S, out, false);
    } else {
        track_result(S, i, &slot, &use, &out_arg);
    }
    if (slot != RVA_NONE) vec_push(&S->mods, ModGlobal{ slot, lib });
    else if (out_arg != NONE) slot = out_arg_global(S, f, out_arg, lib, &S->mods);
    if (lib == SELF_MOD) return;                // GetModuleHandle(NULL) / dlopen(NULL): not a library load
    DynImport d = {};
    d.site = S->a->insns[i].rva;
    d.slot = slot;
    d.use = RVA_NONE;
    d.func = f;
    d.lib = lib;
    d.kind = DI_MODULE;
    vec_push(&S->out, d);
}

void add_mod_wrapper_site(Scan* S, u32 i, const ModWrapper* mw) {
    if (mw->out_arg != 0xFF) return;
    const char* lib = mod_wrapper_lib(S, i, mw);
    if (!lib) return;
    const u32 f = func_of(S->a, i);
    Rva slot = RVA_NONE, use = RVA_NONE;
    u32 out_arg = NONE;
    track_result(S, i, &slot, &use, &out_arg);
    if (slot != RVA_NONE) vec_push(&S->mods, ModGlobal{ slot, lib });
    else if (out_arg != NONE) slot = out_arg_global(S, f, out_arg, lib, &S->mods);
    if (lib == SELF_MOD || mw->mod_mode == MOD_FIXED || !take_site(S, i)) return;
    DynImport d = {};
    d.site = S->a->insns[i].rva;
    d.slot = slot;
    d.use = RVA_NONE;
    d.func = f;
    d.lib = lib;
    d.kind = DI_MODULE;
    vec_push(&S->out, d);
}

const char* joined_module(Scan* S, u32 ii, u8 reg, u32* marg_out = nullptr, u8* mmode_out = nullptr);
const char* joined_arg_module(Scan* S, const ArgReg& from, u32* marg_out = nullptr, u8* mmode_out = nullptr);
Val joined_arg_val(const Scan* S, const ArgReg& from, bool* saw_add2 = nullptr);
const char* caller_field_lib(Scan* S, u32 f, u32 arg_k, i64 off);
const char* caller_arg_lib(Scan* S, u32 f, u32 arg_k, u8 mmode, u32 depth = 0);

// A GetProcAddress / dlsym call (or a wrapper's): a record, and a new wrapper when the name is an argument or the
// function hands the result to its callers (`return GetProcAddress(h, "X")`, also as a tail jump).
void add_proc_site(Scan* S, u32 i, u8 kind, const Resolver* w, u32 round, const char* glib = nullptr) {
    const Analysis* a = S->a;
    const Insn& in = a->insns[i];
    if (!take_site(S, i)) return;
    const bool getter = kind == RK_GETTER || kind == RK_GETTER1;
    const bool ldr_gp = kind == RK_LDR_GETPROC;
    const bool mm_gp = kind == RK_MM_GETPROC;
    const u32 name_arg_idx = w ? w->name_arg : (kind == RK_GETTER1 || mm_gp) ? 0u : 1u;
    ArgReg name_from;
    Val name = w && w->name_mode != NAME_ARG ? UNK : call_arg(S, i, name_arg_idx, 0, &name_from);
    bool name_joined = false, strip_colons = false;
    if (name.kind == V_UNK && (!w || w->name_mode == NAME_ARG) && name_from.at != NONE) {
        const Val jn = joined_arg_val(S, name_from, &strip_colons);
        if (jn.kind != V_UNK) { name = jn; name_joined = true; }
    }
    const u32 f = func_of(a, i);
    u32 marg = NONE;
    u8 mmode = MOD_NONE;
    const char* lib = nullptr;
    bool null_mod = false;
    if (mm_gp) {
        lib = keep(S, "ntoskrnl.exe");
    } else if (w) {
        if (w->mod_mode == MOD_FIXED) lib = w->lib;
        else if (w->mod_mode == MOD_ARG) {
            ArgReg mfrom;
            const Val mv = call_arg(S, i, w->mod_arg, 0, &mfrom);
            lib = module_lib(S, mv, &marg, &mmode);
            if (!lib && mmode == MOD_NONE && (mv.kind == V_UNK || mv.kind == V_ARG_FIELD) && mfrom.at != NONE)
                lib = joined_arg_module(S, mfrom, &marg, &mmode);
        } else if (w->mod_mode == MOD_LIB_A || w->mod_mode == MOD_LIB_W || w->mod_mode == MOD_MOD_A || w->mod_mode == MOD_MOD_W) {
            const Val v = call_arg_joined(S, i, w->mod_arg);
            if (v.kind == V_ARG) { marg = v.x; mmode = w->mod_mode; }
            else if ((w->mod_mode == MOD_MOD_A || w->mod_mode == MOD_MOD_W) && v.kind == V_CONST && !v.c) lib = SELF_MOD;
            else lib = lib_name(S, i, v, kind_of_mod_mode(w->mod_mode));
        }
    } else if (kind != RK_GETTER1) {
        ArgReg from;
        const Val m = call_arg(S, i, 0, 0, &from);
        if (m.kind == V_CONST && !m.c) {
            if (kind == RK_DLSYM) lib = SELF_MOD;                       // dlsym(RTLD_DEFAULT, name)
            else if (kind == RK_GETPROC) null_mod = true;
        }
        if (!lib) lib = module_lib(S, m, &marg, &mmode);
        if (!lib && mmode == MOD_NONE && (m.kind == V_UNK || m.kind == V_ARG_FIELD) && from.at != NONE)
            lib = joined_arg_module(S, from, &marg, &mmode);            // over a join
        if (!lib && mmode == MOD_NONE) {
            Val fv = m.kind == V_ARG_FIELD ? m : from.at != NONE ? joined_arg_val(S, from) : UNK;
            if (fv.kind == V_ARG_FIELD) lib = caller_field_lib(S, f, fv.x, (i64)fv.c);
        }
        if (!lib && kind == RK_GETTER && (m.kind == V_ADDR || m.kind == V_CONST)) {
            char mbuf[MAX_NAME];
            if (any_str(S, m, mbuf, sizeof(mbuf))) lib = keep(S, mbuf); // get("tier0.dll" / L"kernel32.dll", "X")
        }
        if (lib && kind == RK_GETTER && !symbol_like(lib)) lib = nullptr;
    }
    if (getter && !lib && glib) lib = glib;
    const bool small = f < a->func_count && a->funcs[f].insn_count <= WRAPPER_MAX_INSNS && round + 1 < MAX_ROUNDS &&
                       !wrapper_at(S, a->funcs[f].start);
    Resolver r = {};
    if (small) {
        r.func = a->funcs[f].start;
        r.kind = kind;
        r.mod_mode = lib ? (u8)MOD_FIXED : mmode;
        r.mod_arg = marg != NONE ? (u8)marg : 0;
        r.strip_colons = strip_colons;
        r.lib = lib;
        r.round = round + 1;
    }
    // Only promote joined-name wrappers when the library is also known (avoids fanning out unknown-lib wrappers).
    if (!ldr_gp && !mm_gp && name.kind == V_ARG && small && (!name_joined || lib || mmode != MOD_NONE)) {
        r.name_mode = NAME_ARG;
        r.name_arg = (u8)name.x;
        vec_push(&S->resolvers, r);
        return;
    }
    if (!lib && mmode != MOD_NONE && marg != NONE) lib = caller_arg_lib(S, f, marg, mmode);
    DynImport d = {};
    d.site = in.rva;
    d.func = f;
    d.kind = DI_PROC;
    d.lib = lib == SELF_MOD ? nullptr : lib;
    d.flags = (u8)((w ? DIF_WRAPPER : 0) | (lib == SELF_MOD ? DIF_PROCESS : 0));
    if (ldr_gp) {
        d.name = nt_string_arg(S, i, name, false);
        if (!d.name) {
            const Val ordv = call_arg(S, i, 2);
            if (ordv.kind == V_CONST && ordv.c && ordv.c < 0x10000) {
                d.ordinal = (u16)ordv.c;
                d.flags |= DIF_ORDINAL;
            }
        }
    } else if (mm_gp) {
        d.name = nt_string_arg(S, i, name, true);
    } else if (w && w->name_mode == NAME_FIXED) d.name = w->name;
    else if (w && w->name_mode == ORD_FIXED) { d.ordinal = w->ordinal; d.flags |= DIF_ORDINAL; }
    else if (const char* s = str_arg(S, name, false)) d.name = w && w->strip_colons && s[0] == ':' && s[1] == ':' ? s + 2 : s;
    else if (name.kind == V_CONST && name.c && name.c < 0x10000 && kind == RK_GETPROC) {
        d.ordinal = (u16)name.c;
        d.flags |= DIF_ORDINAL;
    }
    if (!d.name && !(d.flags & DIF_ORDINAL)) {
        if (!w && !ldr_gp && !mm_gp && scan_name_table_at(S, i, kind, name_arg_idx, lib, false, false)) return;
        if (!w && (kind == RK_GETPROC || kind == RK_DLSYM) && S->x64 && (name.kind == V_FRAME || name.kind == V_UNK) &&
            S->emu_str_probes.count < 64 && func_may_build_stack_str(S, f, i)) {
            vec_push(&S->emu_str_probes, DynEmuStrProbe{ in.rva, f, i, d.lib, 0, (u8)name_arg_idx, false });
            return;
        }
    }
    if (getter && (!d.name || !symbol_like(d.name))) return;       // known by its name only: no guesses
    if ((ldr_gp || mm_gp) && !d.name && !(d.flags & DIF_ORDINAL)) return;
    // Plain-string Nt* / Zw* syscall walkers (FreshyCalls CallSyscall("NtX"), BananaPhone GetSysID("NtX")).
    if (kind == RK_GETTER1 && d.name && !d.lib &&
        ((d.name[0] == 'N' && d.name[1] == 't') || (d.name[0] == 'Z' && d.name[1] == 'w'))) {
        d.lib = keep(S, "ntdll.dll");
        d.flags |= DIF_SYSCALL;
    }
    const bool tail = in.flow == FLOW_JMP || in.flow == FLOW_JMP_IND;
    d.slot = d.use = RVA_NONE;
    u32 out_arg = NONE;
    bool returned = false;
    if (ldr_gp) {
        follow_out_slot(S, i, call_arg(S, i, 3), &d.use, &d.slot);
    } else {
        returned = tail || track_result(S, i, &d.slot, &d.use, &out_arg);
        if (!returned && d.slot == RVA_NONE && d.use == RVA_NONE) dyn_follow_result(a, i, &d.use, &d.slot);
        if (d.slot == RVA_NONE && out_arg != NONE) d.slot = out_arg_global(S, f, out_arg);
    }
    // `return GetProcAddress(h, "X")`: the callers get the pointer (and keep it / call it themselves).
    if (!ldr_gp && !mm_gp && returned && small && d.slot == RVA_NONE && d.use == RVA_NONE && (d.name || (d.flags & DIF_ORDINAL))) {
        r.name_mode = d.name ? NAME_FIXED : ORD_FIXED;
        r.name = d.name;
        r.ordinal = d.ordinal;
        vec_push(&S->resolvers, r);
    }
    if (null_mod && !d.lib && !(d.flags & DIF_PROCESS)) vec_push(&S->null_handle_sites, d.site);
    vec_push(&S->out, d);
}

// ---- pointer tables --------------------------------------------------------------------------------------

struct Sources {                        // what a register can hold: one address and / or null
    Rva addr;
    bool bad;
    u32 left;                           // MAX_SOURCES budget
    Val* vals;                          // optional: the values themselves (null left out, call results included)
    u32 nvals, cap;
    bool saw_add2;                      // saw `add reg, 2` along a path (e.g. Crashpad "::" prefix skip)
    bool prefer_first;                  // cmovz puts the flag==0 default value in the first source
    bool saw_frame_call;                // slot_sources on a frame slot walked past an unknown call
    bool stop_on_frame_arg;             // stop frame slot_sources at a call taking an enclosing V_FRAME arg
};

void add_source(const Scan* S, Sources* r, const Val& v) {
    if (v.kind == V_CONST && !v.c) return;
    if (r->vals) {
        for (u32 i = 0; i < r->nvals; ++i)
            if (r->vals[i].kind == v.kind && r->vals[i].x == v.x && r->vals[i].c == v.c) return;
        if (r->nvals == r->cap || v.kind == V_UNK) r->bad = true;
        else r->vals[r->nvals++] = v;
        return;
    }
    const Rva p = val_ptr(S, v, false);
    if (p == RVA_NONE || (r->addr != RVA_NONE && r->addr != p)) r->bad = true;
    else r->addr = p;
}

// `test r, r; cmovz x, r` (moves between them don't touch the flags): what is moved is null.
bool moves_null(const Scan* S, u32 j, const Dec& cmov, u8 reg) {
    if (cmov.in.mnemonic != ZYDIS_MNEMONIC_CMOVZ) return false;
    const Analysis* a = S->a;
    for (const u32 first = a->blocks[a->insns[j].block].first_insn; j > first;) {
        --j;
        Dec d;
        if (!decode(S, a->insns[j].rva, &d)) return false;
        if (d.in.mnemonic == ZYDIS_MNEMONIC_TEST)
            return d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                   d.op[0].reg.value == d.op[1].reg.value && gpr_of(S, d.op[0].reg.value) == reg &&
                   d.op[0].size == (S->x64 ? 64 : 32);
        if (d.in.mnemonic != ZYDIS_MNEMONIC_MOV && d.in.mnemonic != ZYDIS_MNEMONIC_LEA) return false;
        X86RegOps ops;
        if (!reg_ops(S, a->insns[j], &ops) || (ops.written & (1u << reg))) return false;
    }
    return false;
}

// A block ending in int3 / ud2 (after a noreturn call or trap) cannot fall through to the next block.
bool is_trap_block(const Analysis* a, u32 blk) {
    const Block& b = a->blocks[blk];
    if (!b.insn_count) return false;
    const u16 m = a->insns[b.first_insn + b.insn_count - 1].mnemonic;
    return m == ZYDIS_MNEMONIC_INT3 || m == ZYDIS_MNEMONIC_UD2;
}

// True when the call at `j` passes the address of an enclosing stack object `[base + base_off]` covering `[base + disp]`
// (within 32 bytes, e.g. `&std::wstring` or `&std::optional<std::wstring>` covering its `+16` long data pointer).
bool call_takes_enclosing_frame(const Scan* S, u32 j, u8 base, i64 disp) {
    auto covers = [&](const Val& v) {
        if (v.kind != V_FRAME || v.x != base) return false;
        const i64 off = disp - (i64)v.c;
        return off >= 0 && off <= 32;
    };
    const u32 n = S->x64 ? 4u : 3u;
    for (u32 k = 0; k < n; ++k)
        if (covers(call_arg(S, j, k, MAX_DEPTH - 1))) return true;
    if (!S->x64) {                                                      // x86 __thiscall / __fastcall: dst in ecx / edx
        for (u8 r = 1; r <= 2; ++r)
            if (covers(reg_value(S, j, r, MAX_DEPTH - 1))) return true;
    }
    return false;
}

void sources(const Scan* S, u32 ii, u8 reg, u32 depth, Sources* r);

// All definitions of the memory slot `[base + disp]` reaching instruction `ii`, across predecessors.
void slot_sources(const Scan* S, u32 ii, u8 base, i64 disp, u32 depth, Sources* r) {
    const Analysis* a = S->a;
    const u32 f = func_of(a, ii);
    if (depth > MAX_DEPTH || !r->vals || f >= a->func_count || (!S->x64 && base == BASE_ENTRY_SP)) {
        if (base == BASE_ENTRY_SP) add_source(S, r, slot_load(S, ii, base, disp, depth, false));
        else r->bad = true;
        return;
    }
    const Func& fn = a->funcs[f];
    const bool is_frame = base == BASE_ENTRY_SP || frame_base(S, base);
    struct Item { u32 blk, end; };
    Item work[96];
    u32 seen[96];
    u32 nwork = 0, nseen = 0;
    work[nwork++] = Item{ a->insns[ii].block, ii };
    while (nwork && !r->bad) {
        const Item it = work[--nwork];
        const Block& b = a->blocks[it.blk];
        bool found = false;
        for (u32 j = it.end; j > b.first_insn && !found && !r->bad;) {
            --j;
            if (!r->left--) { r->left = 0; r->bad = true; break; }
            const Insn& in = a->insns[j];
            if (is_call(in.flow)) {
                if (is_x64_chkstk_call(S, j)) continue;
                Val out = UNK;
                u32 sa = 0;
                const u8 cw = slot_call_write(S, j, base, disp, &out, &sa);
                if (cw == 1) { add_source(S, r, out); found = true; continue; }
                if (cw == 2) {
                    const u8 ar = S->x64 ? arg_reg(S, sa) : (u8)0xFF;
                    if (ar != 0xFF) sources(S, j, ar, depth + 1, r);
                    else add_source(S, r, call_arg(S, j, sa, depth + 1));
                    found = true;
                    continue;
                }
                if (is_frame && r->vals) {
                    if (r->stop_on_frame_arg && call_takes_enclosing_frame(S, j, base, disp)) {
                        add_source(S, r, Val{ V_DEREF_FRAME, base, (u64)disp });
                        found = true;
                        continue;
                    }
                    r->saw_frame_call = true;
                }
                if (base < 16 && (caller_saved(S) & (1u << base))) { r->bad = true; break; }
                continue;
            }
            X86RegOps ops;
            if (!reg_ops(S, in, &ops)) { r->bad = true; break; }
            if (ops.mem_index == 0xFF && ops.mem_base != 0xFF) {
                i64 store_disp = 0;
                bool base_match = false;
                if (base == BASE_ENTRY_SP && ops.mem_base == 4) {
                    const i32 sp = sp_at(S, j);
                    if (sp != SP_UNKNOWN) { store_disp = sp + ops.mem_disp; base_match = true; }
                } else if (base < 16 && (ops.mem_base == base ||
                           ((ops.mem_disp == disp || (ops.store_src == 0xFF && ops.mem_disp <= disp && disp < ops.mem_disp + 16)) &&
                            same_base_alias(S, j, base, ops.mem_base)))) {
                    store_disp = ops.mem_disp;
                    base_match = true;
                }
                if (base_match) {
                    if (store_disp == disp && ops.store_src != 0xFF) {
                        sources(S, j, ops.store_src, depth + 1, r);
                        found = true;
                        continue;
                    }
                    if (store_disp == disp || (ops.store_src == 0xFF && store_disp <= disp && disp < store_disp + 16)) {
                        Dec d;
                        if (decode(S, in.rva, &d) && d.in.operand_count_visible >= 2 &&
                            d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY && (d.op[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
                            if (store_disp == disp && d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                                add_source(S, r, Val{ V_CONST, 0, d.op[1].imm.value.u & (d.op[0].size >= 64 ? ~0ull : 0xFFFFFFFFull) });
                                found = true;
                                continue;
                            }
                            if (d.op[0].size == 128 && is_xmm_move(d.in.mnemonic) && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                                const Val xv = xmm_store_val(S, j, d.op[1].reg.value, store_disp == disp, depth);
                                if (xv.kind != V_UNK) add_source(S, r, xv);
                                else if (is_frame) add_source(S, r, Val{ V_DEREF_FRAME, base, (u64)disp });
                                else r->bad = true;
                                found = true;
                                continue;
                            }
                            if (store_disp == disp) {
                                if (is_frame) add_source(S, r, Val{ V_DEREF_FRAME, base, (u64)disp });
                                else r->bad = true;
                                found = true;
                                continue;
                            }
                        }
                    }
                } else if (base == BASE_ENTRY_SP && ops.store_src != 0xFF && ops.mem_base != 4) {
                    const Val bv = reg_value(S, j, ops.mem_base, MAX_DEPTH - 1);
                    if (bv.kind == V_FRAME && bv.x == BASE_ENTRY_SP && (i64)bv.c + ops.mem_disp == disp) {
                        sources(S, j, ops.store_src, depth + 1, r);
                        found = true;
                        continue;
                    }
                }
            }
            if (base < 16 && (ops.written & (1u << base))) {
                Dec d;
                const bool dec_ok = decode(S, in.rva, &d) && d.in.operand_count_visible >= 2;
                if (dec_ok && d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const u8 src = gpr_of(S, d.op[1].reg.value);
                    if (src != 0xFF && src != 4) slot_sources(S, j, src, disp, depth + 1, r);
                    else r->bad = true;
                } else if (dec_ok && d.in.mnemonic == ZYDIS_MNEMONIC_LEA &&
                           d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY && d.op[1].mem.index == ZYDIS_REGISTER_NONE) {
                    const u8 src = gpr_of(S, d.op[1].mem.base);
                    if (src == 4) {
                        const i32 sp = sp_at(S, j);
                        if (sp != SP_UNKNOWN) slot_sources(S, j, BASE_ENTRY_SP, sp + d.op[1].mem.disp.value + disp, depth + 1, r);
                        else if (S->x64) slot_sources(S, j, 4, d.op[1].mem.disp.value + disp, depth + 1, r);
                        else r->bad = true;
                    } else if (src != 0xFF) {
                        slot_sources(S, j, src, d.op[1].mem.disp.value + disp, depth + 1, r);
                    } else {
                        r->bad = true;
                    }
                } else {
                    const Val bv = written_value(S, j, base, depth + 1);
                    if (bv.kind == V_ARG) add_source(S, r, Val{ V_ARG_FIELD, bv.x, (u64)disp });
                    else if (bv.kind == V_FRAME) slot_sources(S, j, (u8)bv.x, (i64)bv.c + disp, depth + 1, r);
                    else r->bad = true;
                }
                found = true;
            }
        }
        if (found || r->bad) continue;
        if (b.start == fn.start) {
            if (S->x64 && base < 16) {
                const u32 k = reg_arg_index(S, base);
                if (k != NONE) { add_source(S, r, Val{ V_ARG_FIELD, k, (u64)disp }); continue; }
            }
            if (!S->x64 && base == 1) {
                add_source(S, r, Val{ V_ARG_FIELD, ARG_X86_ECX, (u64)disp });
                continue;
            }
            if (is_frame) add_source(S, r, Val{ V_DEREF_FRAME, base, (u64)disp });
            else r->bad = true;
            continue;
        }
        bool any = false;
        for (u32 p = fn.first_block; p < fn.first_block + fn.block_count; ++p)
            for (u32 e = 0; e < a->blocks[p].edge_count; ++e) {
                if (a->edges[a->blocks[p].first_edge + e].to != it.blk || is_trap_block(a, p)) continue;
                any = true;
                bool dup = false;
                for (u32 k = 0; k < nseen; ++k) dup |= seen[k] == p;
                if (dup) continue;
                if (nseen == ARRAY_COUNT(seen) || nwork == ARRAY_COUNT(work)) { r->bad = true; continue; }
                seen[nseen++] = p;
                work[nwork++] = Item{ p, a->blocks[p].first_insn + a->blocks[p].insn_count };
            }
        if (!any) {
            if (is_frame) add_source(S, r, Val{ V_DEREF_FRAME, base, (u64)disp });
            else r->bad = true;
        }
    }
}

// All definitions of `reg` reaching instruction `ii`, through every predecessor and conditional moves.
void sources(const Scan* S, u32 ii, u8 reg, u32 depth, Sources* r) {
    const Analysis* a = S->a;
    const u32 f = func_of(a, ii);
    if (depth > MAX_DEPTH || reg >= 16 || f >= a->func_count) { r->bad = true; return; }
    const Func& fn = a->funcs[f];
    struct Item { u32 blk, end; };
    Item work[128];
    u32 seen[128];
    u32 nwork = 0, nseen = 0;
    work[nwork++] = Item{ a->insns[ii].block, ii };
    while (nwork && !r->bad) {
        const Item it = work[--nwork];
        const Block& b = a->blocks[it.blk];
        bool found = false;
        for (u32 j = it.end; j > b.first_insn && !found && !r->bad;) {
            --j;
            if (!r->left--) { r->left = 0; r->bad = true; break; }
            const Insn& in = a->insns[j];
            if (is_call(in.flow)) {
                if (is_x64_chkstk_call(S, j)) continue;
                if (reg == 0 && r->vals) {      // a call's result
                    add_source(S, r, Val{ V_RET, j, 0 });
                    found = true;
                    continue;
                }
                if (caller_saved(S) & (1u << reg)) r->bad = true;
                continue;
            }
            X86RegOps ops;
            if (!reg_ops(S, in, &ops)) { r->bad = true; break; }
            if (!(ops.written & (1u << reg))) continue;
            Dec d;
            if (!decode(S, in.rva, &d)) { r->bad = true; break; }
            if (r->vals && d.in.mnemonic == ZYDIS_MNEMONIC_ADD && d.in.operand_count_visible >= 2 &&
                d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && gpr_of(S, d.op[0].reg.value) == reg &&
                d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && d.op[1].imm.value.u == 2) {
                r->saw_add2 = true;             // e.g. Crashpad skips leading "::"
                continue;
            }
            const bool cmov = d.in.meta.category == ZYDIS_CATEGORY_CMOV;
            const bool mov_or_cmov = cmov || d.in.mnemonic == ZYDIS_MNEMONIC_MOV;
            const bool from_reg = d.in.operand_count_visible == 2 && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER;
            if (cmov && from_reg && moves_null(S, j, d, gpr_of(S, d.op[1].reg.value))) continue;
            if (cmov && d.in.mnemonic == ZYDIS_MNEMONIC_CMOVZ) r->prefer_first = true;
            if (from_reg && mov_or_cmov) sources(S, j, gpr_of(S, d.op[1].reg.value), depth + 1, r);
            else if (r->vals && mov_or_cmov && d.in.operand_count_visible >= 2 &&
                     d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY && d.op[1].mem.index == ZYDIS_REGISTER_NONE &&
                     d.op[1].mem.base != ZYDIS_REGISTER_NONE && d.op[1].mem.base != ZYDIS_REGISTER_RIP) {
                const u8 mb = gpr_of(S, d.op[1].mem.base);
                if (mb == 5 && d.op[1].mem.disp.value >= 8 && (d.op[1].mem.disp.value & 3) == 0 && ebp_frame(S, f))
                    add_source(S, r, Val{ V_ARG, (u32)((d.op[1].mem.disp.value - 8) / 4), 0 });
                else if (mb == 4) {
                    const i32 sp = sp_at(S, j);
                    if (sp != SP_UNKNOWN) slot_sources(S, j, BASE_ENTRY_SP, sp + d.op[1].mem.disp.value, depth + 1, r);
                    else if (S->x64) slot_sources(S, j, 4, d.op[1].mem.disp.value, depth + 1, r);
                    else r->bad = true;
                } else if (mb != 0xFF) {
                    slot_sources(S, j, mb, d.op[1].mem.disp.value, depth + 1, r);
                } else {
                    add_source(S, r, cmov ? mem_value(S, in, d.op[1], depth) : written_value(S, j, reg, depth));
                }
            } else if (cmov && d.in.operand_count_visible >= 2 && d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                add_source(S, r, mem_value(S, in, d.op[1], depth));
            } else if (cmov) {
                r->bad = true;
            } else add_source(S, r, written_value(S, j, reg, depth));
            found = !cmov;                  // a conditional move may also leave the value there was
        }
        if (found || r->bad) continue;
        if (b.start == fn.start) {
            if (S->x64 && r->vals) {
                const u32 k = reg_arg_index(S, reg);
                if (k != NONE) { add_source(S, r, Val{ V_ARG, k, 0 }); continue; }
            }
            r->bad = true;
            continue;
        }
        bool any = false;
        for (u32 p = fn.first_block; p < fn.first_block + fn.block_count; ++p)
            for (u32 e = 0; e < a->blocks[p].edge_count; ++e) {
                if (a->edges[a->blocks[p].first_edge + e].to != it.blk || is_trap_block(a, p)) continue;
                any = true;
                bool dup = false;
                for (u32 k = 0; k < nseen; ++k) dup |= seen[k] == p;
                if (dup) continue;
                if (nseen == ARRAY_COUNT(seen) || nwork == ARRAY_COUNT(work)) { r->bad = true; continue; }
                seen[nseen++] = p;
                work[nwork++] = Item{ p, a->blocks[p].first_insn + a->blocks[p].insn_count };
            }
        if (!any) r->bad = true;
    }
}

// Collapse collected source values into one value (ignoring null paths). Collapses MSVC STL and libc++ SSO pairs:
// `{ V_FRAME(b, short_off), V_DEREF_FRAME(b, long_off) }` -> `V_FRAME(b, obj_off)` (diff 0 for MSVC, 14/15 on x64
// or 6/7 on x86 for libc++ wstring/string) and `{ V_ARG(k), V_ARG_FIELD(k, 0 | long_off) }` -> `V_ARG(k)`.
Val collapse_joined_vals(const Sources& r, const Val* vals, bool x64) {
    if (r.bad || !r.nvals) return UNK;
    if (r.nvals == 1) return vals[0].kind == V_DEREF_FRAME ? UNK : vals[0];
    if (r.nvals == 2) {
        const Val &a = vals[0], &b = vals[1];
        const i64 long_off = x64 ? 16 : 8;
        auto sso_frame = [&](const Val& f, const Val& d) -> Val {
            if (f.kind != V_FRAME || d.kind != V_DEREF_FRAME || f.x != d.x) return UNK;
            const i64 diff = (i64)d.c - (i64)f.c;
            if (diff == 0) return f;                                    // MSVC STL SSO: short and long ptr both at +0
            if (diff == long_off - 2) return Val{ V_FRAME, f.x, (u64)((i64)f.c - 2) };  // libc++ std::wstring (+2 vs +16/+8)
            if (diff == long_off - 1) return Val{ V_FRAME, f.x, (u64)((i64)f.c - 1) };  // libc++ std::string  (+1 vs +16/+8)
            return UNK;
        };
        if (const Val v = sso_frame(a, b); v.kind != V_UNK) return v;
        if (const Val v = sso_frame(b, a); v.kind != V_UNK) return v;
        if (a.kind == V_ARG && b.kind == V_ARG_FIELD && a.x == b.x && (b.c == 0 || (i64)b.c == long_off)) return a;
        if (b.kind == V_ARG && a.kind == V_ARG_FIELD && a.x == b.x && (a.c == 0 || (i64)a.c == long_off)) return b;
    }
    return UNK;
}

Val joined_val(const Scan* S, u32 ii, u8 reg, bool* saw_add2, u32 max_insns) {
    if (saw_add2) *saw_add2 = false;
    Val vals[16];
    Sources r = { RVA_NONE, false, max_insns, vals, 0, ARRAY_COUNT(vals), false };
    sources(S, ii, reg, 0, &r);
    Val v = collapse_joined_vals(r, vals, S->x64);
    if (v.kind == V_UNK && r.saw_frame_call) {
        Sources r2 = { RVA_NONE, false, max_insns, vals, 0, ARRAY_COUNT(vals), false, false, false, true };
        sources(S, ii, reg, 0, &r2);
        v = collapse_joined_vals(r2, vals, S->x64);
        if (v.kind != V_UNK) r = r2;
    }
    if (v.kind == V_UNK) return UNK;
    if (saw_add2) *saw_add2 = r.saw_add2;
    return v;
}

Val joined_arg_val(const Scan* S, const ArgReg& from, bool* saw_add2) {
    if (!from.mem) return joined_val(S, from.at, from.reg, saw_add2);
    if (saw_add2) *saw_add2 = false;
    Val vals[16];
    Sources r = { RVA_NONE, false, MAX_SOURCES * 2, vals, 0, ARRAY_COUNT(vals), false };
    slot_sources(S, from.at, from.reg, from.disp, 0, &r);
    Val v = collapse_joined_vals(r, vals, S->x64);
    if (v.kind == V_UNK && r.saw_frame_call) {
        Sources r2 = { RVA_NONE, false, MAX_SOURCES * 2, vals, 0, ARRAY_COUNT(vals), false, false, false, true };
        slot_sources(S, from.at, from.reg, from.disp, 0, &r2);
        v = collapse_joined_vals(r2, vals, S->x64);
    }
    return v;
}

// Constant library string reaching `[base + disp]` across a `cmov` or join: accepts one string, or two constant
// library filenames (preferring the `flag == 0` default path of `cmovnz`/`cmovz`, e.g. vulkan-1.dll over fallback).
bool pick_joined_str(const Scan* S, const Sources& r, const Val* vals, char* out, u32 cap) {
    if (r.bad || !r.nvals) return false;
    if (r.nvals == 1) return any_str(S, vals[0], out, cap, true);
    if (r.nvals == 2) {
        char s0[MAX_NAME], s1[MAX_NAME];
        if (!any_str(S, vals[0], s0, sizeof(s0), true) || !any_str(S, vals[1], s1, sizeof(s1), true)) return false;
        const char* pick = !_stricmp(s0, s1) ? s0
                         : (has_lib_ext(base_name(s0)) && has_lib_ext(base_name(s1))) ? (r.prefer_first ? s0 : s1)
                         : nullptr;
        if (!pick) return false;
        const size_t n = strlen(pick);
        if (n + 1 > cap) return false;
        memcpy(out, pick, n + 1);
        return true;
    }
    return false;
}

bool joined_slot_str(const Scan* S, u32 ci, u8 base, i64 disp, char* out, u32 cap) {
    Val vals[16];
    Sources r = { RVA_NONE, false, MAX_SOURCES * 2, vals, 0, ARRAY_COUNT(vals), false, false };
    slot_sources(S, ci, base, disp, 0, &r);
    return pick_joined_str(S, r, vals, out, cap);
}

bool joined_reg_str(const Scan* S, u32 ii, u8 reg, char* out, u32 cap) {
    Val vals[16];
    Sources r = { RVA_NONE, false, MAX_SOURCES * 2, vals, 0, ARRAY_COUNT(vals), false, false };
    sources(S, ii, reg, 0, &r);
    return pick_joined_str(S, r, vals, out, cap);
}

Val call_arg_joined(const Scan* S, u32 ci, u32 k, bool* saw_add2) {
    if (saw_add2) *saw_add2 = false;
    ArgReg from;
    const Val v = call_arg(S, ci, k, 0, &from);
    if (v.kind != V_UNK) return v;
    if (from.at != NONE) return joined_arg_val(S, from, saw_add2);
    return UNK;
}

constexpr u32 MAX_JOIN_LIBS = 12;       // distinct fallback libraries merged across a join / callers

struct LibPart { const char* s; u32 len; };
struct LibSet {
    LibPart parts[MAX_JOIN_LIBS];
    u32 count;
    bool has_self;
    bool bad;
};

bool libset_add(LibSet* ls, const char* lib) {
    if (!lib) { ls->bad = true; return false; }
    if (lib == SELF_MOD) { ls->has_self = true; return true; }
    for (const char* p = lib;;) {
        const char* sep = strstr(p, " | ");
        const u32 len = sep ? (u32)(sep - p) : (u32)strlen(p);
        if (len == 9 && !memcmp(p, "(process)", 9)) {
            ls->has_self = true;
        } else if (len > 0) {
            bool dup = false;
            for (u32 i = 0; i < ls->count && !dup; ++i)
                dup = ls->parts[i].len == len && !_strnicmp(ls->parts[i].s, p, len);
            if (!dup) {
                if (ls->count >= MAX_JOIN_LIBS) { ls->bad = true; return false; }
                ls->parts[ls->count++] = LibPart{ p, len };
            }
        }
        if (!sep) break;
        p = sep + 3;
    }
    return true;
}

const char* libset_finish(Scan* S, LibSet* ls) {
    if (ls->bad) return nullptr;
    if (!ls->count) return ls->has_self ? SELF_MOD : nullptr;
    if (ls->count == 1 && !ls->has_self) {
        if (!ls->parts[0].s[ls->parts[0].len]) return ls->parts[0].s;
        return arena_strdup(&S->a->arena, ls->parts[0].s, ls->parts[0].len);
    }
    for (u32 i = 1; i < ls->count; ++i) {
        const LibPart cur = ls->parts[i];
        u32 j = i;
        while (j > 0) {
            const LibPart& prev = ls->parts[j - 1];
            const u32 m = prev.len < cur.len ? prev.len : cur.len;
            const int cmp = _strnicmp(prev.s, cur.s, m);
            if (cmp < 0 || (cmp == 0 && prev.len <= cur.len)) break;
            ls->parts[j] = prev;
            --j;
        }
        ls->parts[j] = cur;
    }
    char buf[MAX_NAME * 4];
    u32 pos = 0;
    for (u32 i = 0; i < ls->count; ++i) {
        if (i) {
            if (pos + 3 >= sizeof(buf)) return nullptr;
            memcpy(buf + pos, " | ", 3);
            pos += 3;
        }
        if (pos + ls->parts[i].len >= sizeof(buf)) return nullptr;
        memcpy(buf + pos, ls->parts[i].s, ls->parts[i].len);
        pos += ls->parts[i].len;
    }
    if (ls->has_self) {
        if (pos + 12 >= sizeof(buf)) return nullptr;
        memcpy(buf + pos, " | (process)", 12);
        pos += 12;
    }
    buf[pos] = 0;
    return arena_strdup(&S->a->arena, buf, pos);
}

// Merge module-loader results across paths: one concrete library (or a fallback set "a | b" of up to MAX_JOIN_LIBS),
// or one parameter-driven mode (merging MOD_MOD_W + MOD_LIB_W -> MOD_LIB_W). A V_ARG_FIELD path is resolved from
// callers (when `func != NONE`), or treated as the cached pre-existing value of a lazy-initialized struct field
// (`if (!a1->h) a1->h = LoadLibraryA("x.dll");`) when other paths resolve a concrete library.
const char* vals_module(Scan* S, const Val* vals, u32 nvals, u32* marg_out, u8* mmode_out, u32 func = NONE) {
    if (marg_out) *marg_out = NONE;
    if (mmode_out) *mmode_out = MOD_NONE;
    if (!nvals) return nullptr;
    LibSet ls = {};
    u32 marg = NONE;
    u8 mmode = MOD_NONE;
    bool saw_arg_field = false;
    for (u32 i = 0; i < nvals; ++i) {
        u32 a = NONE;
        u8 m = MOD_NONE;
        const char* l = module_lib(S, vals[i], &a, &m);
        if (!l && vals[i].kind == V_ARG_FIELD) {
            l = func != NONE ? caller_field_lib(S, func, vals[i].x, (i64)vals[i].c) : nullptr;
            if (!l) { saw_arg_field = true; continue; }
        }
        if (l) {
            if (mmode != MOD_NONE || !libset_add(&ls, l)) return nullptr;
        } else if (m != MOD_NONE && marg_out && mmode_out) {
            if (ls.count || ls.has_self) return nullptr;
            if (mmode == MOD_NONE) { marg = a; mmode = m; }
            else {
                if (marg != a) return nullptr;
                if (mmode != m) {
                    if ((mmode == MOD_LIB_W && m == MOD_MOD_W) || (mmode == MOD_MOD_W && m == MOD_LIB_W)) mmode = MOD_LIB_W;
                    else if ((mmode == MOD_LIB_A && m == MOD_MOD_A) || (mmode == MOD_MOD_A && m == MOD_LIB_A)) mmode = MOD_LIB_A;
                    else return nullptr;
                }
            }
        } else {
            return nullptr;
        }
    }
    if (ls.count || ls.has_self) return libset_finish(S, &ls);
    if (marg_out && mmode_out && (!saw_arg_field || (mmode != MOD_NONE && mmode != MOD_ARG))) {
        *marg_out = marg;
        *mmode_out = mmode;
    }
    return nullptr;
}

// Library of a handle that reaches instruction `ii` in `reg` from several definitions (`h = GetModuleHandle("x");
// if (!h) h = LoadLibrary("x");`): the library (or fallback set / parameter mode) they name. Null paths don't count.
const char* joined_module(Scan* S, u32 ii, u8 reg, u32* marg_out, u8* mmode_out) {
    Val vals[16];
    Sources r = { RVA_NONE, false, MAX_SOURCES * 2, vals, 0, ARRAY_COUNT(vals), false };
    sources(S, ii, reg, 0, &r);
    if (r.bad) return nullptr;
    return vals_module(S, vals, r.nvals, marg_out, mmode_out, func_of(S->a, ii));
}

const char* joined_arg_module(Scan* S, const ArgReg& from, u32* marg_out, u8* mmode_out) {
    if (!from.mem) return joined_module(S, from.at, from.reg, marg_out, mmode_out);
    Val vals[16];
    Sources r = { RVA_NONE, false, MAX_SOURCES * 2, vals, 0, ARRAY_COUNT(vals), false };
    slot_sources(S, from.at, from.reg, from.disp, 0, &r);
    if (r.bad) return nullptr;
    return vals_module(S, vals, r.nvals, marg_out, mmode_out, func_of(S->a, from.at));
}

// When a function loads its module handle from `[arg_k + off]` (a struct field filled by its callers before calling
// it), inspect its direct callers (1..8) and merge the libraries they store into that field.
const char* caller_field_lib(Scan* S, u32 f, u32 arg_k, i64 off) {
    const Analysis* a = S->a;
    if (f >= a->func_count || !S->x64) return nullptr;
    u32 first;
    const u32 nx = an_xrefs_to(a, a->funcs[f].start, &first);
    u32 callers[8];
    u32 nc = 0;
    for (u32 x = 0; x < nx; ++x) {
        const Xref& xr = a->xrefs[first + x];
        if (xr.kind != XREF_CALL && xr.kind != XREF_JUMP) continue;
        const u32 ci = an_insn_at(a, xr.from);
        if (ci >= a->insn_count || func_of(a, ci) == f) continue;
        if (nc == ARRAY_COUNT(callers)) return nullptr;
        callers[nc++] = ci;
    }
    if (!nc) return nullptr;
    LibSet ls = {};
    for (u32 c = 0; c < nc; ++c) {
        const u32 ci = callers[c];
        ArgReg from;
        const Val av = call_arg(S, ci, arg_k, 0, &from);
        Val vals[16];
        Sources r = { RVA_NONE, false, MAX_SOURCES * 2, vals, 0, ARRAY_COUNT(vals), false };
        if (av.kind == V_FRAME) slot_sources(S, ci, (u8)av.x, (i64)av.c + off, 0, &r);
        else if (from.at != NONE && !from.mem) slot_sources(S, from.at, from.reg, off, 0, &r);
        else return nullptr;
        if (r.bad || !r.nvals) return nullptr;
        const char* cl = vals_module(S, vals, r.nvals, nullptr, nullptr);
        if (!cl || !libset_add(&ls, cl)) return nullptr;
    }
    return libset_finish(S, &ls);
}

// When a function takes a module handle (MOD_ARG) or library path (MOD_LIB_* / MOD_MOD_*) as argument `arg_k`,
// inspect its direct callers (1..8), follow through wrapper layers (up to depth 4), and merge the libraries they pass.
const char* caller_arg_lib(Scan* S, u32 f, u32 arg_k, u8 mmode, u32 depth) {
    const Analysis* a = S->a;
    if (depth >= 4 || f >= a->func_count || mmode == MOD_NONE || mmode == MOD_FIXED) return nullptr;
    u32 first;
    const u32 nx = an_xrefs_to(a, a->funcs[f].start, &first);
    u32 callers[8];
    u32 nc = 0;
    for (u32 x = 0; x < nx; ++x) {
        const Xref& xr = a->xrefs[first + x];
        if (xr.kind != XREF_CALL && xr.kind != XREF_JUMP) continue;
        const u32 ci = an_insn_at(a, xr.from);
        if (ci >= a->insn_count || func_of(a, ci) == f) continue;
        if (nc == ARRAY_COUNT(callers)) return nullptr;
        callers[nc++] = ci;
    }
    if (!nc) return nullptr;
    LibSet ls = {};
    for (u32 c = 0; c < nc; ++c) {
        const u32 ci = callers[c];
        const u32 cf = func_of(a, ci);
        const char* cl = nullptr;
        if (mmode == MOD_ARG) {
            ArgReg mfrom;
            const Val mv = call_arg(S, ci, arg_k, 0, &mfrom);
            u32 cmarg = NONE;
            u8 cmmode = MOD_NONE;
            cl = module_lib(S, mv, &cmarg, &cmmode);
            if (!cl && cmmode == MOD_NONE && (mv.kind == V_UNK || mv.kind == V_ARG_FIELD) && mfrom.at != NONE)
                cl = joined_arg_module(S, mfrom, &cmarg, &cmmode);
            if (!cl && cmmode == MOD_NONE) {
                const Val fv = mv.kind == V_ARG_FIELD ? mv : mfrom.at != NONE ? joined_arg_val(S, mfrom) : UNK;
                if (fv.kind == V_ARG_FIELD) cl = caller_field_lib(S, cf, fv.x, (i64)fv.c);
            }
            if (!cl && cmmode != MOD_NONE && cmarg != NONE)
                cl = caller_arg_lib(S, cf, cmarg, cmmode, depth + 1);
        } else {
            ArgReg from;
            Val v = call_arg(S, ci, arg_k, 0, &from);
            if (v.kind == V_UNK && from.at != NONE) v = joined_arg_val(S, from);
            if (v.kind == V_ARG) cl = caller_arg_lib(S, cf, v.x, mmode, depth + 1);
            else if ((mmode == MOD_MOD_A || mmode == MOD_MOD_W) && v.kind == V_CONST && !v.c) cl = SELF_MOD;
            else {
                const u8 lk = kind_of_mod_mode(mmode);
                cl = lib_name(S, ci, v, lk);
                if (!cl && v.kind == V_UNK && from.at != NONE && !from.mem) {
                    char buf[MAX_NAME];
                    if (joined_reg_str(S, from.at, from.reg, buf, sizeof(buf))) cl = keep(S, buf);
                }
                if (!cl && v.kind == V_FRAME) {
                    const Val ba = built_arg(S, ci, v, 0);
                    if (ba.kind == V_ARG) cl = caller_arg_lib(S, cf, ba.x, mmode, depth + 1);
                }
            }
        }
        if (!cl || !libset_add(&ls, cl)) return nullptr;
    }
    return libset_finish(S, &ls);
}

// Parameter index k when callee-saved `reg` is initialized from arg k in `fn`'s entry block and never overwritten
// elsewhere in `fn` (ignoring epilogue pops). NONE otherwise.
u32 entry_param_reg(const Scan* S, u32 f, u8 reg) {
    const Analysis* a = S->a;
    if (f >= a->func_count || reg >= 16 || (caller_saved(S) & (1u << reg))) return NONE;
    const Func& fn = a->funcs[f];
    if (!fn.block_count) return NONE;
    const Block& entry = a->blocks[fn.first_block];
    u32 def = NONE;
    for (u32 i = entry.first_insn; i < entry.first_insn + entry.insn_count; ++i) {
        const Insn& in = a->insns[i];
        if (is_call(in.flow)) {
            if (is_x64_chkstk_call(S, i)) continue;
            break;
        }
        X86RegOps ops;
        if (!reg_ops(S, in, &ops)) break;
        if (ops.written & (1u << reg)) def = i;
    }
    if (def == NONE) return NONE;
    const Val v = written_value(S, def, reg, 0);
    if (v.kind != V_ARG) return NONE;
    for (u32 b = fn.first_block + 1; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            if (in.mnemonic == ZYDIS_MNEMONIC_POP) continue;
            X86RegOps ops;
            if (!reg_ops(S, in, &ops)) return NONE;
            if (ops.written & (1u << reg)) return NONE;
        }
    }
    return v.x;
}

// Parameter index k when stack slot `[base + disp]` (x64 home space or post-prologue spill) is initialized from arg k
// in `fn`'s entry block and never overwritten elsewhere in `fn` (with fixed rsp after prologue when base == rsp).
u32 entry_param_slot(const Scan* S, u32 f, u8 base, i64 disp) {
    const Analysis* a = S->a;
    if (!S->x64 || f >= a->func_count || !frame_base(S, base)) return NONE;
    const Func& fn = a->funcs[f];
    if (!fn.block_count) return NONE;
    const Block& entry = a->blocks[fn.first_block];
    auto step = [&](u32 i, const Insn& in, const X86RegOps& ops, i64* sp) -> bool {
        if (base != 4) return true;
        if (ops.push) { *sp -= 8; return true; }
        if (!(ops.written & 0x10)) return true;
        Dec d;
        if (decode(S, in.rva, &d) && d.in.mnemonic == ZYDIS_MNEMONIC_POP) { *sp += 8; return true; }
        if (decode(S, in.rva, &d) && (d.in.mnemonic == ZYDIS_MNEMONIC_SUB || d.in.mnemonic == ZYDIS_MNEMONIC_ADD) &&
            d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && gpr_of(S, d.op[0].reg.value) == 4) {
            if (d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                *sp += d.in.mnemonic == ZYDIS_MNEMONIC_SUB ? -d.op[1].imm.value.s : d.op[1].imm.value.s;
                return true;
            }
            if (d.in.mnemonic == ZYDIS_MNEMONIC_SUB && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                gpr_of(S, d.op[1].reg.value) == 0 && i >= entry.first_insn + 2 && is_call(a->insns[i - 1].flow)) {
                const i32 imm = chkstk_imm(S, i - 2);
                if (imm) { *sp -= imm; return true; }
            }
        }
        return false;
    };
    i64 end_sp = 0;
    u32 end_i = entry.first_insn + entry.insn_count;
    for (u32 i = entry.first_insn; i < end_i; ++i) {
        const Insn& in = a->insns[i];
        if (is_call(in.flow)) {
            if (is_x64_chkstk_call(S, i)) continue;
            end_i = i;
            break;
        }
        X86RegOps ops;
        if (!reg_ops(S, in, &ops) || !step(i, in, ops, &end_sp)) return NONE;
    }
    const i64 target = base == 4 ? end_sp + disp : disp;
    u32 def = NONE;
    u8 def_src = 0xFF;
    i64 sp = 0;
    for (u32 i = entry.first_insn; i < end_i; ++i) {
        const Insn& in = a->insns[i];
        X86RegOps ops;
        if (!reg_ops(S, in, &ops)) break;
        const i64 slot = base == 4 ? sp + ops.mem_disp : ops.mem_disp;
        if (ops.mem_base == base && ops.mem_index == 0xFF && slot == target && ops.store_src != 0xFF) {
            def = i;
            def_src = ops.store_src;
        }
        step(i, in, ops, &sp);
    }
    if (def == NONE) return NONE;
    const Val v = reg_value(S, def, def_src, 0);
    if (v.kind != V_ARG) return NONE;
    auto check_range = [&](u32 lo, u32 hi) -> bool {
        for (u32 i = lo; i < hi; ++i) {
            const Insn& in = a->insns[i];
            if (in.mnemonic == ZYDIS_MNEMONIC_POP || in.flow == FLOW_RET) continue;
            X86RegOps ops;
            if (!reg_ops(S, in, &ops)) return false;
            if (base == 4 && (ops.written & 0x10) && in.mnemonic != ZYDIS_MNEMONIC_ADD) return false;
            if (ops.mem_base == base && ops.mem_index == 0xFF && ops.mem_disp == disp && ops.store_src != 0xFF) return false;
        }
        return true;
    };
    if (!check_range(end_i, entry.first_insn + entry.insn_count)) return NONE;
    for (u32 b = fn.first_block + 1; b < fn.first_block + fn.block_count; ++b)
        if (!check_range(a->blocks[b].first_insn, a->blocks[b].first_insn + a->blocks[b].insn_count)) return NONE;
    return v.x;
}

u32 derived_call_arg(const Scan* S, u32 ci, u32 k, u32 depth);

// Parameter index k of `func_of(blk)` that `reg` right before instruction index `j` in block `blk` derives from
// (directly, via struct/string member dereference `[reg+off]`, `cmov` / 2-way SSO join, or a small accessor call).
u32 derived_arg_at(const Scan* S, u32 blk, u32 j, u8 reg, u32 depth) {
    const Analysis* a = S->a;
    if (depth > MAX_DEPTH || reg >= 16 || blk >= a->block_count) return NONE;
    const u32 f = a->blocks[blk].func;
    if (f >= a->func_count || a->funcs[f].insn_count > MOD_WRAPPER_MAX_INSNS) return NONE;
    const Func& fn = a->funcs[f];
    for (u32 hop = 0; hop < MAX_BACK_BLOCKS && blk < a->block_count; ++hop) {
        const Block& b = a->blocks[blk];
        while (j > b.first_insn) {
            --j;
            const Insn& in = a->insns[j];
            if (is_call(in.flow)) {
                if (is_x64_chkstk_call(S, j)) continue;
                if (reg == 0 && in.flow == FLOW_CALL && in.target != RVA_NONE && !is_lib_kind(target_kind(S, in.target))) {
                    const u32 g = an_func_at(a, in.target);
                    if (g < a->func_count && a->funcs[g].insn_count <= 32) return derived_call_arg(S, j, 0, depth + 1);
                }
                if (caller_saved(S) & (1u << reg)) return NONE;
                continue;
            }
            X86RegOps ops;
            if (!reg_ops(S, in, &ops)) return NONE;
            if (!(ops.written & (1u << reg))) continue;
            Dec d;
            if (!decode(S, in.rva, &d) || d.in.operand_count_visible < 2) return NONE;
            const ZydisDecodedOperand& o1 = d.op[1];
            auto operand_arg = [&](const ZydisDecodedOperand& o) -> u32 {
                if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const u8 r = gpr_of(S, o.reg.value);
                    return r != 0xFF ? derived_arg_at(S, blk, j, r, depth + 1) : NONE;
                }
                if (o.type == ZYDIS_OPERAND_TYPE_MEMORY && o.mem.index == ZYDIS_REGISTER_NONE) {
                    const u8 mb = gpr_of(S, o.mem.base);
                    if (mb == 4 || mb == 5) {
                        const Val mv = mem_value(S, in, o, depth);
                        if (mv.kind == V_ARG) return mv.x;
                        return entry_param_slot(S, f, mb, o.mem.disp.value);
                    }
                    if (mb < 16) return derived_arg_at(S, blk, j, mb, depth + 1);    // [r_str + off] (std::wstring / FilePath)
                }
                return NONE;
            };
            if (d.in.meta.category == ZYDIS_CATEGORY_CMOV) {                    // SSO: cmovb rcx, rbx
                const u32 a0 = derived_arg_at(S, blk, j, reg, depth + 1);
                const u32 a1 = operand_arg(o1);
                return a0 != NONE && a0 == a1 ? a0 : NONE;
            }
            if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV || d.in.mnemonic == ZYDIS_MNEMONIC_LEA) return operand_arg(o1);
            return NONE;
        }
        if (b.start == fn.start) {
            if (S->x64) return reg_arg_index(S, reg);
            return reg == 1 ? (u32)ARG_X86_ECX : reg == 2 ? (u32)ARG_X86_EDX : NONE;
        }
        const u32 p = S->preds ? S->preds[blk] : NONE;
        if (p < a->block_count) {
            blk = p;
            j = a->blocks[blk].first_insn + a->blocks[blk].insn_count;
            continue;
        }
        if (const u32 ep = entry_param_reg(S, f, reg); ep != NONE) return ep;
        if (depth + 1 > MAX_DEPTH) return NONE;
        u32 preds[2], np = 0;
        for (u32 pb = fn.first_block; pb < fn.first_block + fn.block_count; ++pb)
            for (u32 e = 0; e < a->blocks[pb].edge_count; ++e)
                if (a->edges[a->blocks[pb].first_edge + e].to == blk) {
                    if (np == 2) return NONE;
                    preds[np++] = pb;
                }
        if (np != 2) return NONE;
        const u32 k0 = derived_arg_at(S, preds[0], a->blocks[preds[0]].first_insn + a->blocks[preds[0]].insn_count, reg, depth + 1);
        if (k0 == NONE) return NONE;
        const u32 k1 = derived_arg_at(S, preds[1], a->blocks[preds[1]].first_insn + a->blocks[preds[1]].insn_count, reg, depth + 1);
        return k0 == k1 ? k0 : NONE;
    }
    return entry_param_reg(S, f, reg);
}

u32 derived_call_arg(const Scan* S, u32 ci, u32 k, u32 depth) {
    if (depth > MAX_DEPTH || ci >= S->a->insn_count) return NONE;
    if (!S->x64 && (k == ARG_X86_ECX || k == ARG_X86_EDX))
        return derived_arg_at(S, S->a->insns[ci].block, ci, k == ARG_X86_ECX ? 1 : 2, depth);
    const Val v = call_arg(S, ci, k, 0);
    if (v.kind == V_ARG) return v.x;
    if (S->x64) {
        const u8 r = arg_reg(S, k);
        return r != 0xFF ? derived_arg_at(S, S->a->insns[ci].block, ci, r, depth) : NONE;
    }
    ArgReg from;
    call_arg(S, ci, k, 0, &from);
    return from.at != NONE && !from.mem && from.reg != 0xFF ? derived_arg_at(S, S->a->insns[from.at].block, from.at, from.reg, depth) : NONE;
}

// True when the call at `ci` returns its rax value from its containing function (allowing error-handling branches and
// stack spills across cleanup calls, e.g. `if (!h) err = GetLastError(); ~ScopedBlockingCall(); return h;`).
bool returns_call_result(const Scan* S, u32 ci) {
    const Analysis* a = S->a;
    if (ci + 1 >= a->insn_count) return false;
    struct Spill { u8 base; i64 disp; };
    struct Item { u32 insn; u16 mask; u8 nsp; Spill sp[4]; };
    constexpr u32 MAX_B = 48, MAX_I = 512;
    Item work[MAX_B];
    u32 seen[MAX_B];
    u32 nwork = 0, nseen = 0, insns = 0;
    work[nwork++] = Item{ ci + 1, 1, 0, {} };
    const u16 clobber = caller_saved(S);
    while (nwork && insns < MAX_I) {
        Item it = work[--nwork];
        if (it.insn >= a->insn_count) continue;
        const u32 blk = a->insns[it.insn].block;
        const Block& b = a->blocks[blk];
        u16 mask = it.mask;
        u32 i = it.insn;
        for (; i < b.first_insn + b.insn_count && (mask || it.nsp) && insns < MAX_I; ++i, ++insns) {
            const Insn& in = a->insns[i];
            X86RegOps ops;
            if (!reg_ops(S, in, &ops)) { mask = 0; it.nsp = 0; break; }
            if (in.flow == FLOW_RET) {
                if (mask & 1) return true;
                break;
            }
            if (is_call(in.flow)) { mask &= (u16)~(clobber | ops.written); continue; }
            if (ops.store_src != 0xFF && frame_base(S, ops.mem_base) && ops.mem_index == 0xFF) {
                const bool held = (mask & (1u << ops.store_src)) != 0;
                u32 k = 0;
                while (k < it.nsp && !(it.sp[k].base == ops.mem_base && it.sp[k].disp == ops.mem_disp)) ++k;
                if (held && k == it.nsp && it.nsp < 4) it.sp[it.nsp++] = Spill{ ops.mem_base, ops.mem_disp };
                else if (!held && k < it.nsp) it.sp[k] = it.sp[--it.nsp];
            }
            bool loaded = false;
            if (ops.dst != 0xFF && frame_base(S, ops.mem_base) && ops.mem_index == 0xFF && ops.store_src == 0xFF) {
                for (u32 k = 0; k < it.nsp; ++k)
                    if (it.sp[k].base == ops.mem_base && it.sp[k].disp == ops.mem_disp) { loaded = true; break; }
            }
            const bool copy = ops.src != 0xFF && ops.dst != 0xFF && !ops.push && (mask & (1u << ops.src));
            mask &= (u16)~ops.written;
            if (copy || loaded) mask |= (u16)(1u << ops.dst);
        }
        if ((!mask && !it.nsp) || i < b.first_insn + b.insn_count) continue;
        for (u32 e = 0; e < b.edge_count; ++e) {
            const u32 to = a->edges[b.first_edge + e].to;
            bool dup = false;
            for (u32 s = 0; s < nseen; ++s) dup |= seen[s] == to;
            if (dup || nseen >= MAX_B || nwork >= MAX_B) continue;
            seen[nseen++] = to;
            Item nxt = it;
            nxt.insn = a->blocks[to].first_insn;
            nxt.mask = mask;
            work[nwork++] = nxt;
        }
    }
    return false;
}

// Discover a library-loader wrapper (returning a module handle in rax across all ret blocks, a small constructor
// storing a module handle into `[arg[out_arg] + out_off]`, or a forward-tracked / tail-jumping LoadNativeLibrary*).
bool try_discover_mod_wrapper(Scan* S, u32 f, u32 round) {
    const Analysis* a = S->a;
    if (f >= a->func_count || a->funcs[f].insn_count > MOD_WRAPPER_MAX_INSNS || mod_wrapper_at(S, a->funcs[f].start))
        return false;
    const Func& fn = a->funcs[f];
    // 1. Returning a handle in rax.
    Val all[16];
    u32 nall = 0;
    bool ok = true;
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count && ok; ++b) {
        const Block& blk = a->blocks[b];
        if (!blk.insn_count || a->insns[blk.first_insn + blk.insn_count - 1].flow != FLOW_RET) continue;
        Val vals[16];
        Sources r = { RVA_NONE, false, MAX_SOURCES * 2, vals, 0, ARRAY_COUNT(vals), false };
        sources(S, blk.first_insn + blk.insn_count - 1, 0, 0, &r);
        if (r.bad) { ok = false; break; }
        for (u32 k = 0; k < r.nvals; ++k) {
            bool dup = false;
            for (u32 m = 0; m < nall; ++m)
                dup |= all[m].kind == vals[k].kind && all[m].x == vals[k].x && all[m].c == vals[k].c;
            if (!dup) {
                if (nall == ARRAY_COUNT(all)) { ok = false; break; }
                all[nall++] = vals[k];
            }
        }
    }
    if (ok && nall) {
        u32 marg = NONE;
        u8 mmode = MOD_NONE;
        const char* lib = vals_module(S, all, nall, &marg, &mmode);
        if (lib || (mmode != MOD_NONE && mmode != MOD_ARG)) {
            vec_push(&S->mod_wrappers, ModWrapper{ fn.start, lib ? (u8)MOD_FIXED : mmode, marg != NONE ? (u8)marg : (u8)0, 0xFF, 0, round + 1, lib });
            return true;
        }
    }
    // 2. Small constructor storing a loaded handle into `[arg[out_arg] + out_off]` (e.g. ScopedNativeLibrary).
    if (S->x64 && fn.insn_count <= WRAPPER_MAX_INSNS) {
        bool found = false;
        ModWrapper mw = {};
        for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 j = blk.first_insn; j < blk.first_insn + blk.insn_count; ++j) {
                const Insn& in = a->insns[j];
                X86RegOps ops;
                if (!reg_ops(S, in, &ops) || ops.store_src == 0xFF || ops.mem_base == 0xFF || ops.mem_index != 0xFF) continue;
                if (ops.mem_disp < 0 || ops.mem_disp > 64) continue;
                Val bv = reg_value(S, j, ops.mem_base, 0);
                if (bv.kind == V_UNK) bv = joined_val(S, j, ops.mem_base);
                if (bv.kind != V_ARG) continue;
                u32 marg = NONE;
                u8 mmode = MOD_NONE;
                const char* lib = joined_module(S, j, ops.store_src, &marg, &mmode);
                if (!lib && (mmode == MOD_NONE || mmode == MOD_ARG)) continue;
                const u8 mode = lib ? (u8)MOD_FIXED : mmode;
                const u8 narg = marg != NONE ? (u8)marg : (u8)0;
                if (found) {
                    if (mw.out_arg != (u8)bv.x || mw.out_off != (i32)ops.mem_disp || mw.mod_mode != mode || mw.name_arg != narg ||
                        (lib != mw.lib && (!lib || !mw.lib || _stricmp(lib, mw.lib) != 0))) {
                        found = false;
                        break;
                    }
                } else {
                    mw = ModWrapper{ fn.start, mode, narg, (u8)bv.x, (i32)ops.mem_disp, round + 1, lib };
                    found = true;
                }
            }
        }
        if (found) {
            vec_push(&S->mod_wrappers, mw);
            return true;
        }
    }
    // 3. Fallback for tail-jumping, x86 fastcall, or larger LoadNativeLibrary* wrappers with SSO / error handling.
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            const bool tail = in.flow == FLOW_JMP || in.flow == FLOW_JMP_IND;
            if (!is_call(in.flow) && !tail) continue;
            u8 mmode = MOD_NONE, name_idx = 0;
            const Resolver* w;
            const u8 k = callee_kind(S, i, &w);
            if (!w && is_lib_kind(k)) {
                mmode = is_null_self_kind(k) ? (is_wide_lib(k) ? (u8)MOD_MOD_W : (u8)MOD_MOD_A)
                                             : (is_wide_lib(k) ? (u8)MOD_LIB_W : (u8)MOD_LIB_A);
            } else if (in.target != RVA_NONE && direct_flow(a, in)) {
                const ModWrapper* mw = mod_wrapper_at(S, in.target);
                if (mw && mw->out_arg == 0xFF && mw->mod_mode != MOD_FIXED) {
                    mmode = mw->mod_mode;
                    name_idx = mw->name_arg;
                }
            }
            if (mmode == MOD_NONE) continue;
            const u32 arg = derived_call_arg(S, i, name_idx, 0);
            if (arg != NONE && (tail || returns_call_result(S, i))) {
                vec_push(&S->mod_wrappers, ModWrapper{ fn.start, mmode, (u8)arg, 0xFF, 0, round + 1, nullptr });
                return true;
            }
        }
    }
    return false;
}

// Address argument k of the call at insn i, RVA_NONE when it isn't one.
Rva addr_arg(const Scan* S, u32 i, u32 k) {
    const Val v = call_arg(S, i, k);
    if (v.kind != V_UNK || !S->x64) return val_ptr(S, v, false);
    Sources r = { RVA_NONE, false, MAX_SOURCES };
    const u8 reg = arg_reg(S, k);
    if (reg != 0xFF) {
        sources(S, i, reg, 0, &r);
        return r.bad ? RVA_NONE : r.addr;
    }
    if (S->sysv) return RVA_NONE;
    const Analysis* a = S->a;               // a stack argument stored in front of the call
    for (u32 j = i; j > a->blocks[a->insns[i].block].first_insn;) {
        --j;
        X86RegOps ops;
        if (is_call(a->insns[j].flow) || !reg_ops(S, a->insns[j], &ops)) return RVA_NONE;
        if (ops.store_src == 0xFF || ops.mem_base != 4 || ops.mem_index != 0xFF || ops.mem_disp != 0x20 + 8 * (i64)(k - 4)) continue;
        sources(S, j, ops.store_src, 0, &r);
        return r.bad ? RVA_NONE : r.addr;
    }
    return RVA_NONE;
}

// Entry i of an array of string pointers: an export name.
bool name_entry(const Scan* S, Rva names, u32 i, char* buf, u32 cap) {
    u64 v = 0;
    if (!image_read_ptr(S->img, names + i * (S->x64 ? 8 : 4), &v) || !v) return false;
    if (!read_str(S, image_rva(S->img, v), false, buf, cap)) return false;
    for (const char* p = buf; *p; ++p)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || strchr("_@?$.", *p))) return false;
    return true;
}

// A function that returns `table` (or null) and nothing else, RVA_NONE.
Rva table_getter(const Scan* S, Rva table) {
    const Analysis* a = S->a;
    u32 first;
    const u32 n = an_xrefs_to(a, table, &first);
    u32 last = NONE;
    for (u32 x = 0; x < n && x < 16; ++x) {
        const u32 f = an_func_containing(a, a->xrefs[first + x].from);
        if (f == NONE || f == last) continue;
        last = f;
        const Func& fn = a->funcs[f];
        bool ok = fn.insn_count <= 512, some = false;
        for (u32 b = fn.first_block; b < fn.first_block + fn.block_count && ok; ++b) {
            const Block& k = a->blocks[b];
            if (!k.insn_count || a->insns[k.first_insn + k.insn_count - 1].flow != FLOW_RET) continue;
            Sources r = { RVA_NONE, false, MAX_SOURCES };
            sources(S, k.first_insn + k.insn_count - 1, 0, 0, &r);
            ok = !r.bad && (r.addr == RVA_NONE || r.addr == table);
            some |= r.addr == table;
        }
        if (ok && some) return fn.start;
    }
    return RVA_NONE;
}

// XGetProcAddresses("SDL3.dll", 155, names, 1240, table, ...): the arguments are told apart by what they are, the count
// by the array of names being that long.
void add_table_site(Scan* S, u32 i) {
    if (!take_site(S, i)) return;
    const Image* img = S->img;
    const u32 ps = S->x64 ? 8 : 4;
    Rva addr[8];
    u32 count[8];
    for (u32 k = 0; k < 8; ++k) {
        const Val v = call_arg(S, i, k);
        count[k] = v.kind == V_CONST && v.c && v.c <= MAX_TABLE ? (u32)v.c : 0;
        addr[k] = count[k] ? RVA_NONE : addr_arg(S, i, k);
    }
    char s[MAX_NAME];
    const char* lib = nullptr;
    Rva names = RVA_NONE, table = RVA_NONE;
    u32 n = 0;
    for (u32 k = 0; k < 8 && !lib; ++k)
        if (addr[k] != RVA_NONE && (read_str(S, addr[k], true, s, sizeof(s)) || read_str(S, addr[k], false, s, sizeof(s))) &&
            strlen(s) > 2 && symbol_like(s)) {
            lib = keep(S, s);
            addr[k] = RVA_NONE;
        }
    for (u32 c = 0; c < 8 && !n; ++c)
        for (u32 k = 0; k < 8 && !n && count[c]; ++k) {
            if (addr[k] == RVA_NONE || (u64)addr[k] + (u64)count[c] * ps > img->mem_size) continue;
            u32 e = 0;
            while (e < count[c] && name_entry(S, addr[k], e, s, sizeof(s))) ++e;
            if (e != count[c]) continue;
            n = e;
            names = addr[k];
            addr[k] = RVA_NONE;
        }
    for (u32 k = 0; k < 8 && n && table == RVA_NONE; ++k) {
        if (addr[k] == RVA_NONE || (u64)addr[k] + (u64)n * ps > img->mem_size) continue;
        const Segment* sg = image_segment_at(img, addr[k]);
        if (sg && (sg->flags & SEG_WRITE)) table = addr[k];
    }
    if (!lib || table == RVA_NONE || S->table_entries + n > MAX_TABLE_ALL) return;
    S->table_entries += n;
    DynImport d = {};
    d.site = S->a->insns[i].rva;
    d.func = func_of(S->a, i);
    d.lib = lib;
    d.kind = DI_TABLE;
    d.slot = table;
    d.hash = n;
    d.use = table_getter(S, table);
    vec_push(&S->out, d);
    d.kind = DI_PROC;
    d.flags = DIF_TABLE;
    d.hash = 0;
    d.use = RVA_NONE;
    for (u32 e = 0; e < n; ++e) {
        name_entry(S, names, e, s, sizeof(s));
        d.name = keep(S, s);
        d.slot = table + e * ps;
        S->a->bytes[d.slot] |= BF_XREF_TO;      // an item of its own in the listing, with its name
        vec_push(&S->out, d);
    }
}

// ---- API hashes (apihash.h) ------------------------------------------------------------------------------

constexpr u32 CLOSURE_DEPTH = 3;        // stub -> dispatcher -> lookup -> hash function (SysWhispers)
constexpr u32 CLOSURE_MAX_INSNS = 64;   // functions in between are small
constexpr u32 CALLER_MAX_INSNS = 600;   // direct callers of a hash function whose constants are all candidates
constexpr u32 ARG_LOOKBACK = 8;         // instructions in front of a call that may hold its constant arguments
constexpr u32 MAX_CANDS = 1u << 16;
constexpr u32 SEEDS_PER_GROUP = 24;
constexpr u8 HASH_WALKER_DIST = 2;     // calls between a hash loop and the export walker it serves

enum HashRole : u8 {
    HR_HASH = 1,            // a loop mixing the bytes of a name
    HR_WALKER = 2,          // parses an export directory (e_lfanew, then the optional header's export entry)
    HR_CALLER = 4,          // calls a hash function directly: all its constants are candidates (Hell's Gate tables)
};

bool x86_code(const Scan* S, Rva rva) { return !S->vm || !an_is_vm_code(S->a, rva); }

bool mix_mnemonic(u16 m) {
    return m == ZYDIS_MNEMONIC_ROR || m == ZYDIS_MNEMONIC_ROL || m == ZYDIS_MNEMONIC_IMUL || m == ZYDIS_MNEMONIC_MUL ||
           m == ZYDIS_MNEMONIC_SHL || m == ZYDIS_MNEMONIC_SHR || m == ZYDIS_MNEMONIC_SHLD || m == ZYDIS_MNEMONIC_SHRD ||
           m == ZYDIS_MNEMONIC_CRC32;
}

bool narrow_mnemonic(u16 m) {
    return m == ZYDIS_MNEMONIC_MOVZX || m == ZYDIS_MNEMONIC_MOVSX || m == ZYDIS_MNEMONIC_LODSB ||
           m == ZYDIS_MNEMONIC_LODSW || m == ZYDIS_MNEMONIC_MOV || m == ZYDIS_MNEMONIC_ADD || m == ZYDIS_MNEMONIC_XOR;
}

// Reads one or two bytes of memory: a character of a name (movzx eax, byte [rcx]; lodsb; xor al, [rsi]).
bool narrow_load(const Scan* S, const Insn& in) {
    if (in.mnemonic == ZYDIS_MNEMONIC_LODSB || in.mnemonic == ZYDIS_MNEMONIC_LODSW) return true;
    Dec d;
    if (!decode(S, in.rva, &d)) return false;
    for (u32 k = 1; k < d.in.operand_count_visible; ++k)
        if (d.op[k].type == ZYDIS_OPERAND_TYPE_MEMORY && d.op[k].mem.type == ZYDIS_MEMOP_TYPE_MEM && d.op[k].size <= 16)
            return true;
    return false;
}

// A direct call of a small function without loops that mixes (rotate / multiply / shift: lazy_importer's
// hash_single() in unoptimised builds): that function, else NONE.
u32 small_mixer(const Scan* S, const Insn& in) {
    const Analysis* a = S->a;
    if (in.flow != FLOW_CALL || in.target == RVA_NONE) return NONE;
    const u32 g = an_func_at(a, in.target);
    if (g >= a->func_count || a->funcs[g].insn_count > 32) return NONE;
    const Func& fn = a->funcs[g];
    bool mixes = false;
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 e = 0; e < blk.edge_count; ++e) {
            const u32 t = a->edges[blk.first_edge + e].to;
            if (t < a->block_count && a->blocks[t].func == g && a->blocks[t].start <= blk.start) return NONE;   // a loop
        }
        // a multiply / rotate / crc32 (shifts alone are everywhere: bit helpers called in loops)
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const u16 m = a->insns[i].mnemonic;
            mixes |= m == ZYDIS_MNEMONIC_IMUL || m == ZYDIS_MNEMONIC_MUL || m == ZYDIS_MNEMONIC_ROL || m == ZYDIS_MNEMONIC_ROR ||
                     m == ZYDIS_MNEMONIC_CRC32;
        }
    }
    return mixes ? g : NONE;
}

// A back edge of function f whose loop holds a mixing step (or a call of a small mixer, *mixer then set) and a character
// load: a hash loop.
bool hash_loop(const Scan* S, u32 f, u32* mixer) {
    const Analysis* a = S->a;
    const Func& fn = a->funcs[f];
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 e = 0; e < blk.edge_count; ++e) {
            const u32 t = a->edges[blk.first_edge + e].to;
            if (t >= a->block_count || a->blocks[t].func != f || a->blocks[t].start > blk.start) continue;
            const Rva lo = a->blocks[t].start, hi = blk.start + blk.size;
            bool mix = false, load = false;
            for (u32 bb = fn.first_block; bb < fn.first_block + fn.block_count && !(mix && load); ++bb) {
                const Block& x = a->blocks[bb];
                if (x.start < lo || x.start >= hi) continue;
                for (u32 i = x.first_insn; i < x.first_insn + x.insn_count && !(mix && load); ++i) {
                    const Insn& in = a->insns[i];
                    if (mix_mnemonic(in.mnemonic)) mix = true;
                    else if (const u32 g = small_mixer(S, in); g != NONE) { mix = true; *mixer = g; }
                    else if (!load && narrow_mnemonic(in.mnemonic)) load = narrow_load(S, in);
                }
            }
            if (mix && load) return true;
        }
    }
    return false;
}

// `mov reg, gs:[60h]` (x64) / `mov reg, fs:[30h]` (x86): the PEB.
bool peb_read(const Scan* S, const Insn& in) {
    // Screen: the segment override byte (65h gs / 64h fs) is in the instruction, else it can't be one.
    const u32 n = avail_at(S->img, in.rva);
    if (!memchr(S->img->mem + in.rva, S->x64 ? 0x65 : 0x64, n < in.len ? n : in.len)) return false;
    Dec d;
    if (!decode(S, in.rva, &d) || d.in.operand_count_visible < 2) return false;
    const ZydisDecodedOperand& o = d.op[1];
    if (o.type != ZYDIS_OPERAND_TYPE_MEMORY || o.mem.base != ZYDIS_REGISTER_NONE || o.mem.index != ZYDIS_REGISTER_NONE) return false;
    return S->x64 ? o.mem.segment == ZYDIS_REGISTER_GS && o.mem.disp.value == 0x60
                  : o.mem.segment == ZYDIS_REGISTER_FS && o.mem.disp.value == 0x30;
}

// Function f reads the BaseDllName of a loader entry: a load at +58h / +60h (x64) or +2Ch / +30h (x86) of a register,
// a 16-bit one (Length) or a pointer-sized one (Buffer).
bool module_name_read(const Scan* S, u32 f) {
    const Analysis* a = S->a;
    const Func& fn = a->funcs[f];
    const i64 len_off = S->x64 ? 0x58 : 0x2C, buf_off = S->x64 ? 0x60 : 0x30;
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const u16 m = a->insns[i].mnemonic;
            if (m != ZYDIS_MNEMONIC_MOV && m != ZYDIS_MNEMONIC_MOVZX) continue;
            Dec d;
            if (!decode(S, a->insns[i].rva, &d) || d.in.operand_count_visible < 2) continue;
            const ZydisDecodedOperand& o = d.op[1];
            if (o.type != ZYDIS_OPERAND_TYPE_MEMORY || o.mem.base == ZYDIS_REGISTER_NONE || o.mem.index != ZYDIS_REGISTER_NONE ||
                o.mem.segment == ZYDIS_REGISTER_GS || o.mem.segment == ZYDIS_REGISTER_FS)
                continue;
            if ((o.mem.disp.value == len_off && o.size == 16) || (o.mem.disp.value == buf_off && o.size == (S->x64 ? 64 : 32)))
                return true;
        }
    }
    return false;
}

// A constant worth cracking: not small, not an address in the image, not a negative bound.
bool hash_value(const Scan* S, u64 v, bool wide) {
    if (wide) return v > 0xFFFFFFFFull && v < 0xFFFFFFFF00000000ull;
    if (v <= 0xFFFF || v >= 0xFFFF0000u) return false;
    const u64 base = S->img->base;
    return !(v >= base && v < base + S->img->mem_size);
}

// The immediate of an instruction: value (zero-extended from its operand size, sign-extended imm32 of a 64-bit op
// cut to 32 bits) and whether it is 64-bit.
bool insn_imm(const Dec& d, u64* v, bool* wide) {
    for (u32 k = 0; k < d.in.operand_count_visible; ++k) {
        const ZydisDecodedOperand& o = d.op[k];
        if (o.type != ZYDIS_OPERAND_TYPE_IMMEDIATE) continue;
        const u32 bits = o.size ? o.size : d.in.operand_width;
        u64 x = o.imm.value.u;
        // A 64-bit operation with a sign-extended imm32 compares the low 32 bits.
        *wide = bits == 64 && d.in.raw.imm[0].size == 64;
        if (!*wide) x &= 0xFFFFFFFFull;
        *v = x;
        return true;
    }
    return false;
}

// A memory read at displacement d1 or d2 (any base / index): `movsxd rax, [rcx+3Ch]`, `mov eax, [rax+rcx+88h]`.
bool mem_disp_read(const Scan* S, const Insn& in, i64 d1, i64 d2) {
    if (in.mnemonic != ZYDIS_MNEMONIC_MOV && in.mnemonic != ZYDIS_MNEMONIC_MOVSXD && in.mnemonic != ZYDIS_MNEMONIC_ADD &&
        in.mnemonic != ZYDIS_MNEMONIC_MOVZX && in.mnemonic != ZYDIS_MNEMONIC_CMP && in.mnemonic != ZYDIS_MNEMONIC_LEA)
        return false;
    Dec d;
    if (!decode(S, in.rva, &d)) return false;
    for (u32 k = 0; k < d.in.operand_count_visible; ++k) {
        const ZydisDecodedOperand& o = d.op[k];
        if (o.type != ZYDIS_OPERAND_TYPE_MEMORY || o.mem.base == ZYDIS_REGISTER_NONE || o.mem.base == ZYDIS_REGISTER_RIP ||
            o.mem.base == ZYDIS_REGISTER_RSP || o.mem.base == ZYDIS_REGISTER_ESP)
            continue;
        if (o.mem.disp.value == d1 || o.mem.disp.value == d2) return true;
    }
    return false;
}

// True when function `f` accesses at least one IMAGE_EXPORT_DIRECTORY field (+0x18 NumberOfNames, +0x1C
// AddressOfFunctions, +0x20 AddressOfNames, +0x24 AddressOfNameOrdinals) or reads the PEB (gs:[60h] / fs:[30h]).
bool func_reads_export_or_peb(const Scan* S, u32 f) {
    const Analysis* a = S->a;
    if (f >= a->func_count) return false;
    const Func& fn = a->funcs[f];
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            if (in.mnemonic == ZYDIS_MNEMONIC_MOV && peb_read(S, in)) return true;
            if (mem_disp_read(S, in, 0x18, 0x1C) || mem_disp_read(S, in, 0x20, 0x24)) return true;
        }
    }
    return false;
}

bool walker_confirmed(const Scan* S, u32 f) {
    if (func_reads_export_or_peb(S, f)) return true;
    // Unoptimised (/Od) builds read IMAGE_EXPORT_DIRECTORY fields in small accessor callees (export_dir::name()),
    // or `f` itself is a tiny accessor (`export_dir::export_dir()`) whose callers invoke sibling export accessors.
    const Analysis* a = S->a;
    if (f >= a->func_count) return false;
    auto check_callees = [&](u32 g0) -> bool {
        const Func& fn = a->funcs[g0];
        for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                const Insn& in = a->insns[i];
                if (in.flow != FLOW_CALL || in.target == RVA_NONE) continue;
                const u32 g = an_func_at(a, in.target);
                if (g < a->func_count && g != g0 && a->funcs[g].insn_count <= 64 && func_reads_export_or_peb(S, g))
                    return true;
            }
        }
        return false;
    };
    if (check_callees(f)) return true;
    if (a->funcs[f].insn_count <= 96) {
        u32 first;
        const u32 nx = an_xrefs_to(a, a->funcs[f].start, &first);
        u32 checked = 0;
        for (u32 k = 0; k < nx && checked < 16; ++k) {
            if (a->xrefs[first + k].kind != XREF_CALL) continue;
            const u32 ci = an_insn_at(a, a->xrefs[first + k].from);
            if (ci == NONE) continue;
            const u32 caller = func_of(a, ci);
            if (caller >= a->func_count || caller == f) continue;
            ++checked;
            if (func_reads_export_or_peb(S, caller) || check_callees(caller)) return true;
        }
    }
    return false;
}

// The e_lfanew-derived registers `mask` followed from insn `start` (up to 16 instructions) to the export entry read;
// the function reading it is marked HR_WALKER in `role`. When the function returns the value (`return base +
// e_lfanew`: an unoptimised nt_headers() accessor), the callers' code after each call continues the walk (`depth`
// levels): those callers are the walkers.
bool lfanew_reaches_exports(const Scan* S, u32 start, u16 mask, u32 depth, u8* role) {
    const Analysis* a = S->a;
    Dec d;
    bool found = false;
    const u32 f = func_of(a, start - 1);
    for (u32 j = start; j < a->insn_count && j < start + 16 && mask; ++j) {
        const Insn& in = a->insns[j];
        if (func_of(a, j) != f || is_call(in.flow)) break;
        if (in.flow == FLOW_RET) {
            if (!depth || !(mask & 1) || f >= a->func_count || a->funcs[f].insn_count > 16) break;
            u32 first;
            const u32 nx = an_xrefs_to(a, a->funcs[f].start, &first);
            for (u32 k = 0; k < nx && k < 64; ++k) {
                if (a->xrefs[first + k].kind != XREF_CALL) continue;
                const u32 ci = an_insn_at(a, a->xrefs[first + k].from);
                if (ci + 1 < a->insn_count && lfanew_reaches_exports(S, ci + 1, 1, depth - 1, role)) found = true;
            }
            break;
        }
        if (!decode(S, in.rva, &d)) break;
        bool from = false;
        for (u32 k = 0; k < d.in.operand_count_visible; ++k) {
            const ZydisDecodedOperand& o = d.op[k];
            if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                const u8 b = gpr_of(S, o.mem.base), x = gpr_of(S, o.mem.index);
                const bool via = (b != 0xFF && (mask >> b & 1)) || (x != 0xFF && (mask >> x & 1));
                if (via && (o.mem.disp.value == 0x78 || o.mem.disp.value == 0x88) && k > 0) {
                    if (!walker_confirmed(S, f)) return false;
                    role[f] |= HR_WALKER;
                    return true;
                }
                from |= via && in.mnemonic == ZYDIS_MNEMONIC_LEA;
            } else if (o.type == ZYDIS_OPERAND_TYPE_REGISTER && k > 0) {
                const u8 g = gpr_of(S, o.reg.value);
                from |= g != 0xFF && (mask >> g & 1);
            }
        }
        // The register written: derived from the e_lfanew value (mov / movsxd / add / lea of it) or overwritten.
        if (d.in.operand_count_visible && d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            const u8 w = gpr_of(S, d.op[0].reg.value);
            const bool keeps = in.mnemonic == ZYDIS_MNEMONIC_ADD || in.mnemonic == ZYDIS_MNEMONIC_MOV ||
                               in.mnemonic == ZYDIS_MNEMONIC_MOVSXD || in.mnemonic == ZYDIS_MNEMONIC_LEA;
            if (w != 0xFF) {
                if (from && keeps) mask |= (u16)(1u << w);
                else if (!(in.mnemonic == ZYDIS_MNEMONIC_ADD && (mask >> w & 1))) mask &= (u16)~(1u << w);
            }
        }
    }
    return found;
}

bool export_walk_from(const Scan* S, u32 i, u8* role) {
    const Analysis* a = S->a;
    Dec d;
    if (!mem_disp_read(S, a->insns[i], 0x3C, 0x3C) || !decode(S, a->insns[i].rva, &d) || d.in.operand_count_visible < 2 ||
        d.op[0].type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;
    const u8 r = gpr_of(S, d.op[0].reg.value);
    return r != 0xFF && lfanew_reaches_exports(S, i + 1, (u16)(1u << r), 1, role);
}

struct CrcTable {
    Rva rva;
    u8 bits;                // ApiHashFeatures.crc_table
};

// The CRC tables among the crypto constants, sorted by address (one entry per address).
Vec<CrcTable> crc_tables(const Analysis* a) {
    Vec<CrcTable> v = {};
    for (u32 c = 0; c < a->crypto_count; ++c) {
        const CryptoHit& h = a->crypto[c];
        if (h.kind != CRYPTO_DATA || !h.algorithm) continue;
        const u8 bits = !strcmp(h.algorithm, "CRC-32") ? 1 : !strcmp(h.algorithm, "CRC-32C") ? 2
                      : !strncmp(h.algorithm, "CRC-32 (MSB", 11) ? 4 : 0;
        if (bits) vec_push(&v, CrcTable{ h.rva, bits });
    }
    qsort(v.data, v.count, sizeof(CrcTable), [](const void* x, const void* y) {
        const Rva p = ((const CrcTable*)x)->rva, q = ((const CrcTable*)y)->rva;
        return p < q ? -1 : p > q ? 1 : 0;
    });
    u32 n = 0;
    for (u32 i = 0; i < v.count; ++i) {
        if (n && v.data[n - 1].rva == v.data[i].rva) v.data[n - 1].bits |= v.data[i].bits;
        else v.data[n++] = v.data[i];
    }
    v.count = n;
    return v;
}

// Rotate / shift counts, immediates and CRC hints of a function into f; the constants it starts a hash from (mov /
// xor / push immediates) into seeds, its `xor` / `cmp` 32-bit immediates into keys. Read only (runs on jobs).
void hash_features(const Scan* S, const Vec<CrcTable>& crc, u32 func, ApiHashFeatures* f, Vec<u64>* seeds, Vec<u32>* keys) {
    const Analysis* a = S->a;
    const Func& fn = a->funcs[func];
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            if (in.mnemonic == ZYDIS_MNEMONIC_CRC32) f->crc32_insn = true;
            if (in.target != RVA_NONE && crc.count) {
                u32 lo = 0, hi = crc.count;
                while (lo < hi) {
                    const u32 mid = (lo + hi) / 2;
                    if (crc.data[mid].rva < in.target) lo = mid + 1;
                    else hi = mid;
                }
                if (lo < crc.count && crc.data[lo].rva == in.target) f->crc_table |= crc.data[lo].bits;
            }
            Dec d;
            if (!decode(S, in.rva, &d)) continue;
            const u16 m = in.mnemonic;
            if ((m == ZYDIS_MNEMONIC_ROR || m == ZYDIS_MNEMONIC_ROL) && d.in.operand_count_visible >= 2 &&
                d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && d.in.operand_width == 32) {
                const u32 r = (u32)d.op[1].imm.value.u & 31;
                f->rot |= 1ull << (m == ZYDIS_MNEMONIC_ROR ? r : (32 - r) & 31);
                continue;
            }
            if ((m == ZYDIS_MNEMONIC_SHL || m == ZYDIS_MNEMONIC_SHR) && d.in.operand_count_visible >= 2 &&
                d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                const u32 n = (u32)d.op[1].imm.value.u & 63;
                if (m == ZYDIS_MNEMONIC_SHL) f->shl |= 1ull << n;
                else f->shr |= 1ull << n;
                continue;
            }
            u64 v;
            bool wide;
            if (!insn_imm(d, &v, &wide)) continue;
            apihash_features_add_imm(f, v);
            const bool addr = v >= S->img->base && v < S->img->base + S->img->mem_size;
            // Keys: `xor reg, key`, and compares (`h == enc ^ key` compiles to `cmp h ^ enc, key`: RecycledGate).
            // (distinct values: inlined lookups repeat their basis at every step, which would fill the cap)
            auto has = [](const auto* vec, u64 x) {
                for (u32 k = 0; k < vec->count; ++k)
                    if (vec->data[k] == x) return true;
                return false;
            };
            if ((m == ZYDIS_MNEMONIC_XOR || m == ZYDIS_MNEMONIC_CMP) && v > 0xFFFF && v <= 0xFFFFFFFFull && !addr &&
                keys->count < SEEDS_PER_GROUP && !has(keys, (u32)v))
                vec_push(keys, (u32)v);
            if ((m == ZYDIS_MNEMONIC_MOV || m == ZYDIS_MNEMONIC_XOR || m == ZYDIS_MNEMONIC_PUSH) && v >= 0x20 && !addr &&
                seeds->count < SEEDS_PER_GROUP && !has(seeds, v))
                vec_push(seeds, v);
        }
    }
}

struct HashCand {
    ApiHashCand c;
    Rva site;
    u32 func;
    u32 call;               // the call it is an argument of (track its result / use), NONE
    bool call_is_use;       // the call itself calls the API (`push hash; call ebp`)
    bool walked;            // strong because the walker saw the moved constant compared (or a basis: see below)
    Rva table_slot = RVA_NONE; // parallel writable pointer-table slot for loop-walked hash arrays
};

struct CallSite {
    u32 callee;             // function
    u32 insn;               // the call / tail jump
};

// The constant arguments in front of a call: push imm, mov reg / [mem], imm in the same block (stops at a call).
void call_args(Scan* S, u32 ci, u32 group, bool is_use, Vec<HashCand>* out) {
    const Analysis* a = S->a;
    const Block& b = a->blocks[a->insns[ci].block];
    for (u32 j = ci, n = 0; j > b.first_insn && n < ARG_LOOKBACK; ++n) {
        --j;
        const Insn& in = a->insns[j];
        if (is_call(in.flow)) break;
        if (in.mnemonic != ZYDIS_MNEMONIC_PUSH && in.mnemonic != ZYDIS_MNEMONIC_MOV) continue;
        Dec d;
        u64 v;
        bool wide;
        if (!decode(S, in.rva, &d) || !insn_imm(d, &v, &wide) || !hash_value(S, v, wide)) continue;
        vec_push(out, HashCand{ { v, group, false, wide }, in.rva, func_of(a, j), ci, is_use });
    }
}

// Cracked system call names: flagged; a stub that only passes the hash on (SysWhispers: tiny functions setting it
// before calling the dispatcher) is named after it.
void name_syscall_stub(Scan* S, DynImport* d, bool stub) {
    Analysis* a = S->a;
    if (!d->name || !d->lib || d->func >= a->func_count) return;
    if (_stricmp(d->lib, "ntdll.dll") && _stricmp(d->lib, "win32u.dll")) return;
    if (!((d->name[0] == 'N' && d->name[1] == 't') || (d->name[0] == 'Z' && d->name[1] == 'w'))) return;
    d->flags |= DIF_SYSCALL;
    Func& fn = a->funcs[d->func];
    if (!stub || fn.name || fn.insn_count > 32 || program_symbol_at(a->prog, fn.start)) return;
    char nm[MAX_NAME];
    snprintf(nm, sizeof(nm), "Nt%s", d->name + 2);
    fn.name = arena_strdup(&a->arena, nm, strlen(nm));
}

// Step 5 for role function f (group g, role fr): constants inside it, compared (strong) or moved / pushed, as
// candidates; `push basis; push hash` and offset:hash pairs give seeds too (rows: the program's hash functions').
void role_constants(const Scan* S, u32 f, u32 g, u8 fr, const u64 rows[2], bool fnv32, Vec<HashCand>* cands,
                    Vec<ApiHashSeed>* seeds) {
    const Analysis* a = S->a;
    const Func& fn = a->funcs[f];
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            const u16 m = in.mnemonic;
            if (m != ZYDIS_MNEMONIC_CMP && m != ZYDIS_MNEMONIC_MOV && m != ZYDIS_MNEMONIC_PUSH) continue;
            Dec d;
            u64 v;
            bool wide;
            if (!decode(S, in.rva, &d) || !insn_imm(d, &v, &wide) || !hash_value(S, v, wide)) continue;
            // strong: compared inside a hash function, or (any role) a moved / pushed constant that flows
            // into a compare (lazy_importer's forwarded(): `mov ebx, H` .. `cmp eax, ebx`; unoptimised
            // builds compare the helper's result in the caller). Per-site bases make every such scheme crack
            // one candidate only: weak ones would never be believed.
            bool strong = (m == ZYDIS_MNEMONIC_CMP && (fr & HR_HASH)) ||
                          (m != ZYDIS_MNEMONIC_CMP && dyn_hash_compared(a, in.rva));
            // `push basis; push hash` (x86 unoptimised: the same {hash, basis} pair): the first push a seed of
            // its group, the second a candidate
            if (m == ZYDIS_MNEMONIC_PUSH && fnv32 && !wide && i > blk.first_insn && a->insns[i - 1].mnemonic == ZYDIS_MNEMONIC_PUSH) {
                Dec dp;
                u64 pv;
                bool pw;
                if (decode(S, a->insns[i - 1].rva, &dp) && insn_imm(dp, &pv, &pw) && !pw && hash_value(S, pv, false)) {
                    ApiHashSeed sd = { pv, g, false, { rows[0], rows[1] } };
                    vec_push(seeds, sd);
                    strong = true;
                }
            }
            vec_push(cands, HashCand{ { v, g, strong, wide }, in.rva, f, NONE, false, strong && m != ZYDIS_MNEMONIC_CMP });
            // An offset:hash pair in one 64-bit immediate (lazy_importer's unoptimised builds initialise
            // {hash, basis} with one `mov r64, imm64`): the low half a 32-bit candidate, the high half its
            // seed, for the rows the program's hash functions hint.
            if (wide && fnv32 && hash_value(S, (u32)v, false) && hash_value(S, v >> 32, false)) {
                vec_push(cands, HashCand{ { (u32)v, g, true, false }, in.rva, f, NONE, false });
                ApiHashSeed sd = { v >> 32, g, false, { rows[0], rows[1] } };
                vec_push(seeds, sd);
            }
        }
    }
}

// The indices i < n with pred(i), in order: blocks tested on jobs (pred must be read only).
template <class P> Vec<u32> par_filter(u32 n, const P& pred) {
    constexpr u32 BLOCK = 1u << 14;
    const u32 nb = (u32)(((u64)n + BLOCK - 1) / BLOCK);
    Vec<u32> out = {};
    Vec<u32>* parts = (Vec<u32>*)calloc(nb ? nb : 1, sizeof(Vec<u32>));
    if (!parts) {
        for (u32 i = 0; i < n; ++i)
            if (pred(i)) vec_push(&out, i);
        return out;
    }
    job_for(n, BLOCK, 32, [&](u32 lo, u32 hi) {
        for (u32 i = lo; i < hi; ++i)
            if (pred(i)) vec_push(&parts[lo / BLOCK], i);
    });
    u32 total = 0;
    for (u32 b = 0; b < nb; ++b) total += parts[b].count;
    vec_reserve(&out, total);
    for (u32 b = 0; b < nb; ++b) {
        for (u32 k = 0; k < parts[b].count; ++k) vec_push(&out, parts[b].data[k]);
        vec_free(&parts[b]);
    }
    free(parts);
    return out;
}

// Step 3 of scan_hashes for one function, on jobs: its features (row mask for a hash function), seeds and keys.
struct FeatRec {
    u32 f;
    u64 rot, shl, shr;
    u64 rows[2];                // apihash_row_mask of a hash function's own features
    u32 imms, seeds, keys;      // counts in the block's lists
    bool crc32_insn;
    u8 crc_table;
};
struct FeatBlock {
    Vec<FeatRec> recs;
    Vec<u64> imms, seeds;
    Vec<u32> keys;
};

// Step 5 for one function: its candidates and seeds.
struct CandBlock {
    Vec<u32> funcs;             // function, then its candidate and seed counts
    Vec<HashCand> cands;
    Vec<ApiHashSeed> seeds;
};

// Donut instance (data-only Maru-SPECK64/128 hashes): detects a Maru-like function or a plausible 64-bit `iv`
// followed by >= 4 consecutive 64-bit `maru(api, iv) ^ maru(dll, iv)` hashes in .rdata / .data / shellcode.
void scan_donut_data(Scan* S, bool any_walker) {
    const Analysis* a = S->a;
    const Image* img = S->img;
    const u8 d0nut_id = apihash_algo_find("d0nut");
    if (!d0nut_id || !img->mem || img->mem_size < 40) return;

    // Detect if any function contains Maru-like code (ror 8 + rol 3 / ror 29 + 27 or 0x80).
    bool has_maru_func = false;
    if (img->mem_size <= 16 * MiB) {
        for (u32 f = 0; f < a->func_count && !has_maru_func; ++f) {
            const Func& fn = a->funcs[f];
            if (fn.insn_count > 512) continue;
            bool r8 = false, r29 = false, c27 = false;
            for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
                const Block& blk = a->blocks[b];
                for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                    const Insn& in = a->insns[i];
                    const u16 m = in.mnemonic;
                    if (m != ZYDIS_MNEMONIC_ROR && m != ZYDIS_MNEMONIC_ROL && m != ZYDIS_MNEMONIC_CMP && m != ZYDIS_MNEMONIC_MOV)
                        continue;
                    Dec d;
                    if (!decode(S, in.rva, &d) || d.in.operand_count_visible < 2) continue;
                    if ((m == ZYDIS_MNEMONIC_ROR || m == ZYDIS_MNEMONIC_ROL) && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                        const u32 r = (u32)d.op[1].imm.value.u & 31;
                        const u32 rr = m == ZYDIS_MNEMONIC_ROR ? r : (32 - r) & 31;
                        if (rr == 8) r8 = true;
                        if (rr == 29) r29 = true;
                    } else if (d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                        const u64 iv = d.op[1].imm.value.u;
                        if (iv == 27 || iv == 0x80) c27 = true;
                    }
                }
            }
            if (r8 && r29 && c27) has_maru_func = true;
        }
    }
    if (!has_maru_func && img->format != FMT_RAW && img->mem_size > 512 * KiB && !(any_walker && img->mem_size <= 4 * MiB))
        return;

    auto looks_maru_qword = [&](u64 v) {
        if (!hash_value(S, v, true)) return false;
        const u32 lo = (u32)v, hi = (u32)(v >> 32);
        if (lo == 0 || hi == 0 || lo == hi || lo == 0xFFFFFFFFu || hi == 0xFFFFFFFFu) return false;
        if (v >= img->base && v < img->base + img->mem_size) return false;
        return true;
    };

    static const struct { const char* api; const char* dll; } PROBES[] = {
        { "LoadLibraryA", "kernel32.dll" }, { "GetProcAddress", "kernel32.dll" },
        { "GetModuleHandleA", "kernel32.dll" }, { "VirtualAlloc", "kernel32.dll" },
        { "VirtualFree", "kernel32.dll" }, { "VirtualProtect", "kernel32.dll" },
        { "ExitProcess", "kernel32.dll" }, { "CreateThread", "kernel32.dll" },
        { "RtlExitUserProcess", "ntdll.dll" }, { "NtAllocateVirtualMemory", "ntdll.dll" },
        { "NtProtectVirtualMemory", "ntdll.dll" }, { "LdrLoadDll", "ntdll.dll" },
        { "NtContinue", "ntdll.dll" }, { "NtClose", "ntdll.dll" },
        { "WSAStartup", "ws2_32.dll" }, { "InternetOpenA", "wininet.dll" },
    };

    u32 iv_probes = 0;
    constexpr u32 MAX_IV_PROBES = 128;
    for (u32 si = 0; si < img->seg_count && iv_probes < MAX_IV_PROBES; ++si) {
        const Segment& sg = img->segs[si];
        if ((sg.flags & SEG_EXEC) && img->format != FMT_RAW) continue;
        const u32 seg_end = sg.rva + (sg.file_size < sg.vsize ? sg.file_size : sg.vsize);
        if (seg_end > img->mem_size || seg_end <= sg.rva + 40) continue;
        if (!has_maru_func && seg_end - sg.rva > 256 * KiB) continue;

        for (u32 off = (sg.rva + 7u) & ~7u; off + 40 <= seg_end && iv_probes < MAX_IV_PROBES; off += 8) {
            u64 iv = 0;
            memcpy(&iv, img->mem + off, 8);
            if (!looks_maru_qword(iv)) continue;
            // Require >= 4 consecutive 64-bit hashes starting within +8..+64 bytes of `iv`.
            u32 tbl_start = 0, tbl_count = 0;
            for (u32 delta = 8; delta <= 64 && off + delta + 32 <= seg_end; delta += 8) {
                u32 run = 0;
                while (run < 256 && off + delta + (run + 1) * 8 <= seg_end) {
                    u64 qv = 0;
                    memcpy(&qv, img->mem + off + delta + run * 8, 8);
                    if (!looks_maru_qword(qv)) break;
                    ++run;
                }
                if (run >= 4) { tbl_start = off + delta; tbl_count = run; break; }
            }
            if (!tbl_count) continue;
            ++iv_probes;

            u64 probe_h[ARRAY_COUNT(PROBES)];
            for (u32 p = 0; p < ARRAY_COUNT(PROBES); ++p)
                probe_h[p] = apihash_donut(PROBES[p].api, PROBES[p].dll, iv);
            u32 matched_probes = 0;
            for (u32 k = 0; k < tbl_count; ++k) {
                u64 qv = 0;
                memcpy(&qv, img->mem + tbl_start + k * 8, 8);
                for (u32 p = 0; p < ARRAY_COUNT(PROBES); ++p) {
                    if (qv == probe_h[p]) { ++matched_probes; break; }
                }
            }
            if (matched_probes < 2) continue;

            // Confirmed Donut instance! Crack all `tbl_count` hashes against the full dictionary.
            const ApiDict* D = apihash_dict();
            struct DonutHit { const char* name; const char* lib; };
            DonutHit hits[256] = {};
            u64 vals[256] = {};
            for (u32 k = 0; k < tbl_count; ++k) memcpy(&vals[k], img->mem + tbl_start + k * 8, 8);
            // Precompute maru(dll, iv) per distinct DLL in the dictionary.
            struct ModHash { const char* lib; u64 mh; };
            ModHash mcache[64] = {};
            u32 nmc = 0;
            auto get_mh = [&](const char* lib) -> u64 {
                for (u32 m = 0; m < nmc; ++m)
                    if (mcache[m].lib == lib) return mcache[m].mh;
                u8 mb[160];
                const u32 nm = apihash_form(lib, AHN_LOWER, mb, sizeof(mb));
                const u64 mh = nm ? apihash_bytes(d0nut_id, mb, nm, iv) : 0;
                if (nmc < ARRAY_COUNT(mcache)) mcache[nmc++] = ModHash{ lib, mh };
                return mh;
            };
            for (u32 di = 0; di < D->name_count; ++di) {
                const char* an = D->names[di].name;
                const char* dl = D->names[di].lib;
                const u64 h = apihash_bytes(d0nut_id, (const u8*)an, (u32)strlen(an), iv) ^ get_mh(dl);
                for (u32 k = 0; k < tbl_count; ++k)
                    if (!hits[k].name && vals[k] == h) { hits[k] = DonutHit{ an, dl }; break; }
            }
            const bool writable = (sg.flags & SEG_WRITE) != 0;
            for (u32 k = 0; k < tbl_count; ++k) {
                if (!hits[k].name) continue;
                const Rva r = tbl_start + k * 8;
                DynImport d = {};
                d.site = r;
                d.slot = writable ? r : RVA_NONE;
                d.use = RVA_NONE;
                d.func = NONE;
                d.name = keep(S, hits[k].name);
                d.lib = keep(S, hits[k].lib);
                d.hash = vals[k];
                d.seed = iv;
                d.algo = d0nut_id;
                d.kind = DI_HASH;
                d.flags = DIF_WIDE;
                if (d.slot != RVA_NONE) a->bytes[d.slot] |= BF_XREF_TO;
                name_syscall_stub(S, &d, false);
                vec_push(&S->out, d);
            }
            // Advance past this confirmed table.
            off = tbl_start + tbl_count * 8;
            if (off >= 8) off -= 8;
        }
    }
}

// Loop-walked hash arrays & table pointers passed to hash resolvers: emits consecutive 32/64-bit hashes from
// .rdata / .data (up to 256, stopping at 0 / non-hash) and records parallel writable pointer-table slots if present.
void scan_hash_tables(const Scan* S, const u8* role, const u32* group, const Vec<CallSite>& calls, Vec<HashCand>* cands) {
    const Analysis* a = S->a;
    const Image* img = S->img;
    const u32 ps = S->x64 ? 8 : 4;
    Vec<Rva> seen_tables = {};

    auto emit_table = [&](Rva tbl_rva, u32 elem_sz, u32 grp, u32 fn_idx, Rva dst_rva, u32 dst_stride) {
        if (tbl_rva == RVA_NONE || (elem_sz != 4 && elem_sz != 8) || cands->count >= MAX_CANDS) return;
        for (u32 k = 0; k < seen_tables.count; ++k)
            if (seen_tables.data[k] == tbl_rva) return;
        const Segment* sg = image_segment_at(img, tbl_rva);
        if (!sg || (sg->flags & SEG_EXEC)) return;
        const bool wide = elem_sz == 8;
        u64 vals[256];
        u32 count = 0;
        for (u32 e = 0; e < 256; ++e) {
            const u64 pos = (u64)tbl_rva + (u64)e * elem_sz;
            if (pos + elem_sz > img->mem_size) break;
            u64 v = 0;
            memcpy(&v, img->mem + pos, elem_sz);
            if (!v || !hash_value(S, v, wide)) break;
            vals[count++] = v;
        }
        if (count < 2) return;
        vec_push(&seen_tables, tbl_rva);
        for (u32 e = 0; e < count && cands->count < MAX_CANDS; ++e) {
            Rva slot = RVA_NONE;
            if (dst_rva != RVA_NONE && (u64)dst_rva + (u64)e * dst_stride + ps <= img->mem_size)
                slot = dst_rva + e * dst_stride;
            HashCand hc = {};
            hc.c = ApiHashCand{ vals[e], grp, false, wide };
            hc.site = tbl_rva + e * elem_sz;
            hc.func = fn_idx;
            hc.call = NONE;
            hc.table_slot = slot;
            vec_push(cands, hc);
        }
    };

    // 1. Calls to HR_WALKER / HR_HASH functions passing a pointer to .rdata/.data, or loading [table + idx*4/8] in a loop.
    for (u32 c = 0; c < calls.count && cands->count < MAX_CANDS; ++c) {
        const u32 callee = calls.data[c].callee;
        if (callee >= a->func_count || !(role[callee] & (HR_WALKER | HR_HASH))) continue;
        const u32 ci = calls.data[c].insn;
        const u32 caller = func_of(a, ci);
        if (caller >= a->func_count) continue;
        const u32 grp = group[callee];
        // Check static pointer args pointing to data tables (e.g. resolve_table(hashes, dst_ptrs, count)).
        Rva ptrs[4] = { RVA_NONE, RVA_NONE, RVA_NONE, RVA_NONE };
        Rva dst_cand = RVA_NONE;
        for (u32 k = 0; k < 4; ++k) {
            const Rva pr = val_ptr(S, call_arg(S, ci, k), false);
            if (pr == RVA_NONE) continue;
            ptrs[k] = pr;
            const Segment* dsg = image_segment_at(img, pr);
            if (dsg && (dsg->flags & SEG_WRITE) && dst_cand == RVA_NONE) dst_cand = pr;
        }
        for (u32 k = 0; k < 4; ++k) {
            if (ptrs[k] == RVA_NONE || ptrs[k] == dst_cand) continue;
            emit_table(ptrs[k], 4, grp, caller, dst_cand, ps);
            emit_table(ptrs[k], 8, grp, caller, dst_cand, ps);
        }
        // Check indexed load `[table + idx*4/8]` feeding an argument of `ci` inside a loop.
        const Block& b = a->blocks[a->insns[ci].block];
        Rva dst_table = RVA_NONE;
        u32 dst_stride = ps;
        u16 rmask = 1;
        for (u32 j = ci + 1, steps = 0; j < b.first_insn + b.insn_count && steps < 16 && rmask; ++j, ++steps) {
            const Insn& in = a->insns[j];
            if (is_call(in.flow)) break;
            X86RegOps ops;
            if (!reg_ops(S, in, &ops)) break;
            if (ops.store_src != 0xFF && (rmask & (1u << ops.store_src))) {
                Dec d;
                if (decode(S, in.rva, &d) && d.in.operand_count_visible >= 1 && d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                    const auto& mem = d.op[0].mem;
                    const u8 db = gpr_of(S, mem.base), dx = gpr_of(S, mem.index);
                    if (dx != 0xFF) {
                        Rva dr = db == 0xFF ? (S->x64 ? RVA_NONE : image_rva(img, (u64)(u32)mem.disp.value))
                                            : find_loop_base_rva(S, caller, j, db);
                        if (dr != RVA_NONE && db != 0xFF && mem.disp.value >= 0) dr += (Rva)mem.disp.value;
                        const Segment* dsg = dr != RVA_NONE ? image_segment_at(img, dr) : nullptr;
                        if (dsg && (dsg->flags & SEG_WRITE)) { dst_table = dr; dst_stride = mem.scale >= ps ? mem.scale : ps; break; }
                    }
                }
            }
            const bool copy = ops.src != 0xFF && ops.dst != 0xFF && !ops.push && (rmask & (1u << ops.src));
            rmask &= (u16)~ops.written;
            if (copy) rmask |= (u16)(1u << ops.dst);
        }
        for (u32 j = ci, steps = 0; j > b.first_insn && steps < 12; ++steps) {
            --j;
            const Insn& in = a->insns[j];
            if (is_call(in.flow)) break;
            if (in.mnemonic != ZYDIS_MNEMONIC_MOV && in.mnemonic != ZYDIS_MNEMONIC_MOVZX) continue;
            Dec d;
            if (!decode(S, in.rva, &d) || d.in.operand_count_visible < 2 || d.op[1].type != ZYDIS_OPERAND_TYPE_MEMORY) continue;
            const auto& mem = d.op[1].mem;
            const u8 mb = gpr_of(S, mem.base), mx = gpr_of(S, mem.index);
            if (mx == 0xFF || (mem.scale != 4 && mem.scale != 8)) continue;
            Rva tr = mb == 0xFF ? (S->x64 ? RVA_NONE : image_rva(img, (u64)(u32)mem.disp.value))
                                : find_loop_base_rva(S, caller, j, mb);
            if (tr != RVA_NONE && mb != 0xFF && mem.disp.value >= 0) tr += (Rva)mem.disp.value;
            emit_table(tr, mem.scale, grp, caller, dst_table, dst_stride);
        }
    }
    vec_free(&seen_tables);
}

// Plain-string PEB walkers (peb_lookup, FreshyCalls CallSyscall("NtX"), BananaPhone GetSysID("NtX")):
// promote HR_WALKER functions (and small wrappers calling them) receiving constant symbol-like string arguments.
void promote_plain_walkers(Scan* S, const u8* role, const Vec<CallSite>& calls) {
    const Analysis* a = S->a;
    auto first_call = [&](u32 callee) {
        u32 lo = 0, hi = calls.count;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (calls.data[mid].callee < callee) lo = mid + 1;
            else hi = mid;
        }
        return lo;
    };
    Vec<u32> cands = {};
    for (u32 f = 0; f < a->func_count; ++f) {
        if (!(role[f] & HR_WALKER)) continue;
        vec_push(&cands, f);
        // Include small direct callers (wrappers around the walker, up to 1 hop).
        for (u32 c = first_call(f); c < calls.count && calls.data[c].callee == f; ++c) {
            const u32 caller = func_of(a, calls.data[c].insn);
            if (caller < a->func_count && caller != f && a->funcs[caller].insn_count <= WRAPPER_MAX_INSNS) {
                bool dup = false;
                for (u32 k = 0; k < cands.count && !dup; ++k) dup = cands.data[k] == caller;
                if (!dup) vec_push(&cands, caller);
            }
        }
    }
    auto good_sym_str = [](const char* s) {
        if (!s || strlen(s) < 3 || !symbol_like(s)) return false;
        const char c = s[0];
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
    };
    for (u32 ci = 0; ci < cands.count; ++ci) {
        const u32 f = cands.data[ci];
        if (target_kind(S, a->funcs[f].start)) continue;
        u32 arg0_sym = 0, arg1_sym = 0;
        for (u32 c = first_call(f); c < calls.count && calls.data[c].callee == f; ++c) {
            const u32 insn = calls.data[c].insn;
            char b0[MAX_NAME], b1[MAX_NAME];
            if (any_str(S, call_arg_joined(S, insn, 1), b1, sizeof(b1)) && good_sym_str(b1) && !has_lib_ext(b1)) ++arg1_sym;
            if (any_str(S, call_arg_joined(S, insn, 0), b0, sizeof(b0)) && good_sym_str(b0) && !has_lib_ext(b0)) ++arg0_sym;
        }
        if (arg1_sym > 0) {
            vec_push(&S->targets, Target{ a->funcs[f].start, RK_GETTER, 0, nullptr });
            S->promoted_walkers = true;
        } else if (arg0_sym > 0) {
            vec_push(&S->targets, Target{ a->funcs[f].start, RK_GETTER1, 0, nullptr });
            S->promoted_walkers = true;
        }
    }
    vec_free(&cands);
}

// The API-hash records: hash functions (a loop mixing name bytes, near an export walker) and export walkers, their
// constants and the constants passed to them (through small functions in between), cracked with the catalog's schemes.
// The per-instruction / per-function tests run on jobs; their results are applied in order, as one pass would.
void scan_hashes(Scan* S) {
    Analysis* a = S->a;
    if (!a->func_count) { scan_donut_data(S, false); return; }
    u8* role = (u8*)calloc(a->func_count, 1);
    if (!role) return;
    // 1. Walkers: one sweep, decoding only loads whose bytes hold a 3Ch (and the e_lfanew read on jobs).
    bool any_walker = false;
    Vec<u32> hits = par_filter(a->insn_count, [&](u32 i) {
        const Insn& in = a->insns[i];
        const u16 m = in.mnemonic;
        if (m != ZYDIS_MNEMONIC_MOV && m != ZYDIS_MNEMONIC_MOVSXD && m != ZYDIS_MNEMONIC_ADD) return false;
        const u32 n = avail_at(S->img, in.rva);
        if (!memchr(S->img->mem + in.rva, 0x3C, n < in.len ? n : in.len)) return false;
        return func_of(a, i) < a->func_count && x86_code(S, in.rva) && mem_disp_read(S, in, 0x3C, 0x3C);
    });
    for (u32 k = 0; k < hits.count; ++k) {
        const u32 i = hits.data[k], f = func_of(a, i);
        if ((role[f] & HR_WALKER) || !export_walk_from(S, i, role)) continue;
        any_walker = true;
    }
    vec_free(&hits);
    //    Module walkers too (LI_MODULE, the module part of lazy_importer's forwarded()): the PEB read, the
    //    BaseDllName of a loader entry (x64 +58h Length / +60h Buffer, x86 +2Ch / +30h) and a hash loop over it in
    //    one function, in a program that walks exports somewhere.
    if (any_walker)
        hits = par_filter(a->insn_count, [&](u32 i) {
            const Insn& in = a->insns[i];
            return in.mnemonic == ZYDIS_MNEMONIC_MOV && func_of(a, i) < a->func_count && x86_code(S, in.rva) && peb_read(S, in);
        });
    for (u32 k = 0; k < hits.count; ++k) {
        const u32 f = func_of(a, hits.data[k]);
        if (role[f] & HR_WALKER) continue;
        u32 mixer = NONE;
        if (!module_name_read(S, f) || !hash_loop(S, f, &mixer)) continue;
        role[f] |= HR_WALKER;
    }
    vec_free(&hits);
    S->has_walker = any_walker;
    scan_donut_data(S, any_walker);
    if (!any_walker) { free(role); return; }
    // Direct calls by callee.
    Vec<CallSite> calls = {};
    hits = par_filter(a->insn_count, [&](u32 i) {
        const Insn& in = a->insns[i];
        if ((in.flow != FLOW_CALL && in.flow != FLOW_JMP) || in.target == RVA_NONE || !direct_flow(a, in)) return false;
        const u32 callee = an_func_at(a, in.target);
        return callee != NONE && callee != func_of(a, i);
    });
    vec_reserve(&calls, hits.count);
    for (u32 k = 0; k < hits.count; ++k) vec_push(&calls, CallSite{ an_func_at(a, a->insns[hits.data[k]].target), hits.data[k] });
    vec_free(&hits);
    if (calls.count > 1) {
        CallSite* tmp = (CallSite*)malloc((size_t)calls.count * sizeof(CallSite));
        if (tmp) radix_sort(calls.data, tmp, calls.count, [](const CallSite& c) { return ((u64)c.callee << 32) | c.insn; });
        free(tmp);
    }
    auto first_call = [&](u32 callee) {
        u32 lo = 0, hi = calls.count;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (calls.data[mid].callee < callee) lo = mid + 1;
            else hi = mid;
        }
        return lo;
    };
    auto caller_count = [&](u32 g) {
        const u32 lo = first_call(g);
        u32 hi = lo;
        while (hi < calls.count && calls.data[hi].callee == g && hi - lo <= 65) ++hi;
        return hi - lo;
    };
    // 2. Hash loops near a walker: walk callees (up to 2 hops) to find hash helpers; do NOT blindly walk upward
    //    through huge callers (insn_count > 1024) or high-fanout utility functions (caller_count > 64).
    u32 hashers = 0;
    u8* wdist = (u8*)calloc(a->func_count, 1);
    Vec<u32> q = {};
    if (wdist) {
        for (u32 f = 0; f < a->func_count; ++f)
            if (role[f] & HR_WALKER) { wdist[f] = 1; vec_push(&q, f); }
        for (u32 k = 0; k < q.count; ++k) {
            const u32 f = q.data[k];
            if (wdist[f] > HASH_WALKER_DIST) continue;
            auto visit = [&](u32 g) {
                if (g < a->func_count && !wdist[g]) { wdist[g] = (u8)(wdist[f] + 1); vec_push(&q, g); }
            };
            // Upward (callers): skip high-fanout utility functions and huge callers.
            if (caller_count(f) <= 64) {
                for (u32 c = first_call(f); c < calls.count && calls.data[c].callee == f; ++c) {
                    const u32 caller = func_of(a, calls.data[c].insn);
                    if (caller < a->func_count && a->funcs[caller].insn_count <= 1024 && caller_count(caller) <= 64)
                        visit(caller);
                }
            }
            // Downward (callees): find hash helpers called by the walker.
            const Func& fn = a->funcs[f];
            for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
                const Block& blk = a->blocks[b];
                for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                    const Insn& in = a->insns[i];
                    if ((in.flow == FLOW_CALL || in.flow == FLOW_JMP) && in.target != RVA_NONE && direct_flow(a, in)) {
                        const u32 callee = an_func_at(a, in.target);
                        if (callee < a->func_count && caller_count(callee) <= 64) visit(callee);
                    }
                }
            }
        }
        // Per function (on jobs): NONE no hash loop, NONE - 1 one, else one calling that small mixer function.
        u32* loop = (u32*)malloc((size_t)a->func_count * sizeof(u32));
        if (loop) {
            job_for(a->func_count, 512, 32, [&](u32 lo, u32 hi) {
                for (u32 f = lo; f < hi; ++f) {
                    loop[f] = NONE;
                    if (!wdist[f]) continue;
                    const Func& fn = a->funcs[f];
                    bool mixes = false, narrows = false;
                    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
                        const Block& blk = a->blocks[b];
                        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                            mixes |= mix_mnemonic(a->insns[i].mnemonic) || small_mixer(S, a->insns[i]) != NONE;
                            narrows |= narrow_mnemonic(a->insns[i].mnemonic);
                        }
                    }
                    if (!mixes || !narrows) continue;
                    u32 mixer = NONE;       // unoptimised: the step `h = (h ^ c) * p` in a function of its own
                    if (hash_loop(S, f, &mixer)) loop[f] = mixer == NONE ? NONE - 1 : mixer;
                }
            });
            for (u32 f = 0; f < a->func_count; ++f) {
                if (loop[f] == NONE) continue;
                role[f] |= HR_HASH;
                ++hashers;
                if (loop[f] != NONE - 1) role[loop[f]] |= HR_HASH;     // its multiplier / rotates choose the rows
            }
            free(loop);
        }
    }
    vec_free(&q);
    free(wdist);
    // Plain-string PEB walkers (peb_lookup, FreshyCalls, BananaPhone): only when no hash loops exist.
    if (!hashers) {
        promote_plain_walkers(S, role, calls);
        vec_free(&calls);
        free(role);
        return;
    }
    // 3. Features (union of the hash functions'; each seed keeps its own function's rows), seeds and XOR keys
    //    (group = the function's id).
    ApiHashFeatures feat = {};
    Vec<ApiHashSeed> seeds = {};
    u32 only_hasher = NONE;
    {
        constexpr u32 FBLOCK = 1024;
        const u32 nb = (a->func_count + FBLOCK - 1) / FBLOCK;
        FeatBlock* fb = (FeatBlock*)calloc(nb, sizeof(FeatBlock));
        Vec<CrcTable> crc = crc_tables(a);
        if (fb)
            job_for(a->func_count, FBLOCK, 32, [&](u32 lo, u32 hi) {
                FeatBlock* B = &fb[lo / FBLOCK];
                Vec<u64> sv = {};
                Vec<u32> kv = {};
                for (u32 f = lo; f < hi; ++f) {
                    if (!role[f]) continue;
                    ApiHashFeatures own = {};
                    sv.count = kv.count = 0;
                    hash_features(S, crc, f, &own, &sv, &kv);
                    FeatRec r = { f, own.rot, own.shl, own.shr, { 0, 0 }, own.imm_count, sv.count, kv.count, own.crc32_insn, own.crc_table };
                    if (role[f] & HR_HASH) apihash_row_mask(&own, r.rows);
                    vec_push(&B->recs, r);
                    for (u32 k = 0; k < own.imm_count; ++k) vec_push(&B->imms, own.imms[k]);
                    for (u32 k = 0; k < sv.count; ++k) vec_push(&B->seeds, sv.data[k]);
                    for (u32 k = 0; k < kv.count; ++k) vec_push(&B->keys, kv.data[k]);
                }
                vec_free(&sv);
                vec_free(&kv);
            });
        for (u32 b = 0; fb && b < nb; ++b) {
            const FeatBlock& B = fb[b];
            u32 io = 0, so = 0, ko = 0;
            for (u32 k = 0; k < B.recs.count; ++k) {
                const FeatRec& r = B.recs.data[k];
                const bool hasher = (role[r.f] & HR_HASH) != 0;
                if (hasher) only_hasher = only_hasher == NONE ? r.f : NONE - 1;
                for (u32 j = 0; j < r.keys; ++j) vec_push(&seeds, ApiHashSeed{ B.keys.data[ko + j], r.f, true, { 0, 0 } });
                if (hasher) {
                    for (u32 j = 0; j < r.seeds; ++j) vec_push(&seeds, ApiHashSeed{ B.seeds.data[so + j], r.f, false, { r.rows[0], r.rows[1] } });
                    feat.rot |= r.rot;
                    feat.shl |= r.shl;
                    feat.shr |= r.shr;
                    feat.crc32_insn |= r.crc32_insn;
                    feat.crc_table |= r.crc_table;
                    for (u32 j = 0; j < r.imms; ++j) apihash_features_add_imm(&feat, B.imms.data[io + j]);
                }
                io += r.imms;
                so += r.seeds;
                ko += r.keys;
            }
        }
        for (u32 b = 0; fb && b < nb; ++b) {
            vec_free(&fb[b].recs);
            vec_free(&fb[b].imms);
            vec_free(&fb[b].seeds);
            vec_free(&fb[b].keys);
        }
        free(fb);
        vec_free(&crc);
    }
    if (only_hasher >= a->func_count) only_hasher = NONE;
    // Groups: a hash function and the walkers / callers it is reached from share seeds (SysWhispers: the seed is in
    // the hash function, the stubs reach the PEB walker calling it). Union-find over the roots' ids.
    u32* group = (u32*)malloc((size_t)a->func_count * sizeof(u32));
    u32* parent = (u32*)malloc((size_t)a->func_count * sizeof(u32));
    u8* depth = (u8*)malloc(a->func_count);
    auto find = [&](u32 g) {
        if (g == NONE) return g;
        while (parent[g] != g) { parent[g] = parent[parent[g]]; g = parent[g]; }
        return g;
    };
    Vec<u32> queue = {};
    Vec<HashCand> cands = {};
    if (group && depth && parent) {
        memset(group, 0xFF, (size_t)a->func_count * sizeof(u32));
        memset(depth, 0xFF, a->func_count);
        for (u32 f = 0; f < a->func_count; ++f) {
            parent[f] = f;
            if (role[f]) { group[f] = f; depth[f] = 0; vec_push(&queue, f); }
        }
        for (u32 q = 0; q < queue.count; ++q) {
            const u32 f = queue.data[q];
            for (u32 c = first_call(f); c < calls.count && calls.data[c].callee == f; ++c) {
                const u32 ci = calls.data[c].insn;
                const u32 caller = func_of(a, ci);
                // The call's constant arguments, and (direct callers of a hash function) every constant of the caller.
                if (cands.count < MAX_CANDS) call_args(S, ci, group[f], false, &cands);
                if (caller >= a->func_count) continue;
                if (group[caller] != NONE) {
                    const u32 x = find(group[caller]), y = find(group[f]);
                    if (x != y) parent[x] = y;
                    continue;
                }
                if (depth[f] >= CLOSURE_DEPTH) continue;
                const u32 n = a->funcs[caller].insn_count;
                if (depth[f] > 0 && n > CLOSURE_MAX_INSNS) continue;
                group[caller] = group[f];
                depth[caller] = (u8)(depth[f] + 1);
                vec_push(&queue, caller);
                if (depth[f] == 0 && (role[f] & HR_HASH) && n <= CALLER_MAX_INSNS) role[caller] |= HR_CALLER;
            }
        }
        // 4b. Loop-walked hash arrays & table pointers passed to hash resolvers.
        scan_hash_tables(S, role, group, calls, &cands);
        // 5. Constants inside hash functions / walkers (cmp: strong) and direct callers (mov / push).
        bool fnv32 = false;                 // a 32-bit FNV hash in the program: 64-bit pairs may be offset:hash
        for (u32 k = 0; k < feat.imm_count && !fnv32; ++k) fnv32 = feat.imms[k] == FNV1A_PRIME;
        u64 feat_rows[2];
        apihash_row_mask(&feat, feat_rows);
        constexpr u32 CBLOCK = 1024;
        const u32 ncb = (a->func_count + CBLOCK - 1) / CBLOCK;
        CandBlock* cb = (CandBlock*)calloc(ncb, sizeof(CandBlock));
        if (cb)
            job_for(a->func_count, CBLOCK, 32, [&](u32 lo, u32 hi) {
                CandBlock* B = &cb[lo / CBLOCK];
                for (u32 f = lo; f < hi; ++f) {
                    if (!role[f]) continue;
                    const u32 c0 = B->cands.count, s0 = B->seeds.count;
                    role_constants(S, f, group[f], role[f], feat_rows, fnv32, &B->cands, &B->seeds);
                    vec_push(&B->funcs, f);
                    vec_push(&B->funcs, B->cands.count - c0);
                    vec_push(&B->funcs, B->seeds.count - s0);
                }
            });
        for (u32 b = 0; cb && b < ncb; ++b) {
            const CandBlock& B = cb[b];
            u32 co = 0, so = 0;
            for (u32 k = 0; k + 2 < B.funcs.count && cands.count < MAX_CANDS; k += 3) {
                for (u32 j = 0; j < B.funcs.data[k + 1]; ++j) vec_push(&cands, B.cands.data[co + j]);
                for (u32 j = 0; j < B.funcs.data[k + 2]; ++j) vec_push(&seeds, B.seeds.data[so + j]);
                co += B.funcs.data[k + 1];
                so += B.funcs.data[k + 2];
            }
            if (cands.count >= MAX_CANDS) break;
        }
        for (u32 b = 0; cb && b < ncb; ++b) {
            vec_free(&cb[b].funcs);
            vec_free(&cb[b].cands);
            vec_free(&cb[b].seeds);
        }
        free(cb);
        // 6. Metasploit / Cobalt Strike style: `push hash; call ebp` / `mov r10d, hash; call rbp` to the resolver.
        if (feat.rot & (1ull << 13))
            for (u32 i = 0; i < a->insn_count && cands.count < MAX_CANDS; ++i)
                if (a->insns[i].flow == FLOW_CALL_IND && a->insns[i].target == RVA_NONE && x86_code(S, a->insns[i].rva))
                    call_args(S, i, only_hasher, true, &cands);
        // 7. inline_syscall: the hashes of its `_sysc` section.
        for (u32 s = 0; s < S->img->seg_count && cands.count < MAX_CANDS; ++s) {
            const Segment& sg = S->img->segs[s];
            if (strcmp(sg.name, "_sysc")) continue;
            for (u32 off = 0; off + 4 <= sg.vsize && off + 4 <= sg.file_size && cands.count < MAX_CANDS; off += 4) {
                u32 v;
                memcpy(&v, S->img->mem + sg.rva + off, 4);
                if (hash_value(S, v, false)) vec_push(&cands, HashCand{ { v, NONE, false, false }, sg.rva + off, NONE, NONE, false });
            }
        }
    }
    u8* grp_has_walker = (u8*)calloc(a->func_count, 1);
    if (parent) {
        for (u32 f = 0; grp_has_walker && f < a->func_count; ++f)
            if ((role[f] & HR_WALKER) && group[f] != NONE) grp_has_walker[find(group[f])] = 1;
        for (u32 i = 0; i < cands.count; ++i) cands.data[i].c.group = find(cands.data[i].c.group);
        for (u32 i = 0; i < seeds.count; ++i) seeds.data[i].group = find(seeds.data[i].group);
    }
    vec_free(&queue);
    free(depth);
    free(parent);
    free(group);
    vec_free(&calls);
    // One candidate per site: a cmp inside a hash function, else an argument of a call (its result is followed).
    if (cands.count > 1) {
        qsort(cands.data, cands.count, sizeof(HashCand), [](const void* x, const void* y) {
            const HashCand &p = *(const HashCand*)x, &q = *(const HashCand*)y;
            if (p.site != q.site) return p.site < q.site ? -1 : 1;
            if (p.c.strong != q.c.strong) return (int)q.c.strong - (int)p.c.strong;
            return (int)(q.call != NONE) - (int)(p.call != NONE);
        });
        u32 n = 0;
        for (u32 i = 0; i < cands.count; ++i) {
            const HashCand& c = cands.data[i];
            // the two readings of one 64-bit immediate (a 64-bit hash, or offset:hash) both go to cracking
            const bool pair = n && cands.data[n - 1].site == c.site && cands.data[n - 1].c.wide != c.c.wide &&
                              (n < 2 || cands.data[n - 2].site != c.site);
            if (!n || cands.data[n - 1].site != c.site || pair) cands.data[n++] = c;
        }
        cands.count = n;
    }
    // 8. Crack, then records: cracked ones, and strong candidates left over (`dynimports --all`).
    bool fnv_prime = false;
    for (u32 k = 0; k < feat.imm_count && !fnv_prime; ++k) fnv_prime = (u32)feat.imms[k] == FNV1A_PRIME;
    const u32 nc = cands.count, ncv = fnv_prime ? 2 * nc : nc;
    ApiHashCand* cv = (ApiHashCand*)malloc((size_t)(ncv ? ncv : 1) * sizeof(ApiHashCand));
    ApiHashResult* res = (ApiHashResult*)malloc((size_t)(ncv ? ncv : 1) * sizeof(ApiHashResult));
    u8* grp_cracked = (u8*)calloc(a->func_count, 1);
    if (cv && res && cands.count) {
        for (u32 i = 0; i < nc; ++i) cv[i] = cands.data[i].c;
        for (u32 i = nc; i < ncv; ++i) {
            cv[i] = cands.data[i - nc].c;
            if (!cv[i].wide) cv[i].value = (u32)((u32)cv[i].value * FNV1A_PRIME);
        }
        const u32 total_cracked = apihash_crack(&feat, seeds.data, seeds.count, cv, ncv, res);
        auto cracked = [&](u32 k) {
            return res[k].name || res[k].lib || (ncv > nc && !cands.data[k].c.wide && (res[nc + k].name || res[nc + k].lib));
        };
        if (grp_cracked)
            for (u32 i = 0; i < nc; ++i)
                if (cracked(i) && cands.data[i].c.group < a->func_count) grp_cracked[cands.data[i].c.group] = 1;
        u32 skip = NONE;
        u32 zero_crack_strong = 0;
        for (u32 i = 0; i < cands.count; ++i) {
            if (i == skip) continue;
            if (i + 1 < cands.count && cands.data[i + 1].site == cands.data[i].site) {
                const u32 w = cands.data[i].c.wide ? i : i + 1, h = w == i ? i + 1 : i;
                const u32 pick = cracked(w) || !cracked(h) ? w : h;
                skip = pick == i ? i + 1 : i;
                if (pick != i) continue;
            }
            const HashCand& hc = cands.data[i];
            const bool inv = ncv > nc && !res[i].name && !res[i].lib && (res[nc + i].name || res[nc + i].lib) && !hc.c.wide;
            const ApiHashResult& r = inv ? res[nc + i] : res[i];
            const bool is_cracked = r.name != nullptr || r.lib != nullptr;
            if (!is_cracked) {
                // Queue uncracked HR_WALKER / HR_HASH resolver call / strong inline sites for x64 emulation,
                // only when this group didn't already crack hashes statically (avoid re-emulating known-scheme bases/masks).
                const bool gc_pre = hc.c.group < a->func_count && grp_cracked && grp_cracked[hc.c.group];
                if (S->x64 && !gc_pre && S->emu_hash_probes.count < 64) {
                    const bool backed_walker = (hc.func < a->func_count && (role[hc.func] & HR_WALKER)) ||
                                               (hc.c.group < a->func_count && grp_has_walker && grp_has_walker[hc.c.group]);
                    if (backed_walker && (hc.call != NONE || hc.c.strong)) {
                        DynEmuHashProbe ep = {};
                        ep.site = hc.site;
                        ep.use = hc.call_is_use && hc.call != NONE ? a->insns[hc.call].rva : RVA_NONE;
                        ep.slot = hc.table_slot;
                        ep.value = hc.c.value;
                        ep.func = hc.func;
                        ep.call_insn = hc.call;
                        ep.callee = RVA_NONE;
                        ep.wide = hc.c.wide;
                        ep.call_is_use = hc.call_is_use;
                        if (hc.call != NONE && !hc.call_is_use) {
                            const Insn& cin = a->insns[hc.call];
                            if (direct_flow(a, cin) && cin.target != RVA_NONE) ep.callee = cin.target;
                            for (u32 ak = 0; ak < 4; ++ak) {
                                const Val av = call_arg(S, hc.call, ak);
                                if (av.kind == V_CONST) { ep.args[ak] = av.c; ep.argc = (u8)(ak + 1); }
                            }
                            if (ep.slot == RVA_NONE && ep.use == RVA_NONE) track_result(S, hc.call, &ep.slot, &ep.use);
                        } else if (hc.c.strong) {
                            dyn_hash_use(a, hc.site, &ep.use, &ep.slot);
                        }
                        if (ep.callee != RVA_NONE || hc.c.strong) vec_push(&S->emu_hash_probes, ep);
                    }
                }
                if (!hc.c.strong) continue;
                // Suppress floods of uncracked DIF_STRONG records for groups with 0 cracks unless backed by a real walker.
                const bool gc = hc.c.group < a->func_count && grp_cracked && grp_cracked[hc.c.group];
                const bool gw = (hc.func < a->func_count && (role[hc.func] & HR_WALKER)) ||
                                (hc.c.group < a->func_count && grp_has_walker && grp_has_walker[hc.c.group]);
                if (!gc && (!gw || (!total_cracked && zero_crack_strong >= 64))) continue;
                if (!gc) ++zero_crack_strong;
            }
            // an uncracked walked constant that is the seed of a cracked lookup of its group: that lookup's basis (an
            // empty name compares the basis itself), not a hash
            if (!is_cracked && hc.walked) {
                bool basis = false;
                for (u32 k = 0; k < nc && !basis; ++k)
                    basis = k != i && cands.data[k].c.group == hc.c.group && (res[k].name || res[k].lib) &&
                            res[k].scheme.seed == hc.c.value;
                if (basis) continue;
            }
            DynImport d = {};
            d.site = hc.site;
            d.func = hc.func;
            d.kind = DI_HASH;
            d.hash = hc.c.value;
            d.name = r.name ? keep(S, r.name) : nullptr;
            d.lib = r.lib ? keep(S, r.lib) : nullptr;
            d.algo = r.scheme.algo;
            d.form = r.scheme.form;
            d.seed = r.scheme.seed;
            d.key = r.scheme.key;
            d.flags = (u8)((hc.c.strong ? DIF_STRONG : 0) | (hc.c.wide ? DIF_WIDE : 0) | (r.module ? DIF_MODULE_HASH : 0));
            d.slot = hc.table_slot;
            d.use = RVA_NONE;
            if (d.slot != RVA_NONE && d.slot < S->img->mem_size) a->bytes[d.slot] |= BF_XREF_TO;
            if (hc.call_is_use) {
                d.use = a->insns[hc.call].rva;
            } else if (hc.call != NONE) {
                Rva tslot = RVA_NONE;
                track_result(S, hc.call, &tslot, &d.use);
                if (d.slot == RVA_NONE) d.slot = tslot;
            } else if (hc.c.strong) {
                if (!(d.flags & DIF_MODULE_HASH)) dyn_hash_use(a, hc.site, &d.use, &d.slot);
                const u32 i0 = d.use == RVA_NONE && d.slot == RVA_NONE ? an_insn_at(a, hc.site) : NONE;
                u32 nb = 0;
                for (u32 j = i0 + 1, blk2 = i0 < a->insn_count ? a->insns[i0].block : 0;
                     i0 < a->insn_count && j < a->insn_count && nb < MAX_FWD_BLOCKS && j < i0 + MAX_FWD_INSNS; ++j) {
                    const Insn& t = a->insns[j];
                    if (t.block != blk2) {
                        if (a->blocks[t.block].func != hc.func) break;
                        blk2 = t.block;
                        ++nb;
                    }
                    X86RegOps ops;
                    if (!reg_ops(S, t, &ops)) break;
                    if (ops.call_reg != 0xFF || guard_dispatch(S, t)) { d.use = t.rva; break; }
                    if (ops.store_src != 0xFF && abs_target(S, t, ops) != RVA_NONE) { d.slot = abs_target(S, t, ops); break; }
                    if (is_call(t.flow) || t.flow == FLOW_RET) break;
                }
            }
            name_syscall_stub(S, &d, hc.call != NONE && !hc.call_is_use);
            vec_push(&S->out, d);
        }
    }
    free(grp_cracked);
    free(grp_has_walker);
    free(cv);
    free(res);
    free(role);
    vec_free(&seeds);
    vec_free(&cands);
}

// SysWhispers 1 per-build SSN chains: small x64 stubs reading PEB->OSBuildNumber (+0x120) and comparing
// `cmp reg, build -> mov eax, ssn; ... syscall`. Intersects >= 3 builds against WIN_BUILD_SYSCALLS[].
void scan_syswhispers1(Scan* S) {
    Analysis* a = S->a;
    if (!S->x64 || (S->img->format != FMT_PE && S->img->format != FMT_TE)) return;
    auto build_index = [](u64 b) -> i32 {
        for (u32 i = 0; i < WIN_SYSCALL_BUILD_COUNT; ++i)
            if (WIN_SYSCALL_BUILDS[i] == b) return (i32)i;
        return -1;
    };
    for (u32 f = 0; f < a->func_count; ++f) {
        Func& fn = a->funcs[f];
        if (fn.insn_count < 6 || fn.insn_count > 256 || fn.name || program_symbol_at(a->prog, fn.start)) continue;
        bool has_peb = false, has_osbuild = false, has_sys = false;
        for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                const Insn& in = a->insns[i];
                if (in.mnemonic == ZYDIS_MNEMONIC_MOV && peb_read(S, in)) has_peb = true;
                if (mem_disp_read(S, in, 0x120, 0x120)) has_osbuild = true;
                if (in.rva + 2 <= S->img->mem_size && S->img->mem[in.rva] == 0x0F && S->img->mem[in.rva + 1] == 0x05)
                    has_sys = true;
            }
        }
        if (!has_peb || !has_osbuild || !has_sys) continue;

        u16 seen_ssn[WIN_SYSCALL_BUILD_COUNT];
        for (u32 i = 0; i < WIN_SYSCALL_BUILD_COUNT; ++i) seen_ssn[i] = SSN_UNK;
        u32 nmatched = 0;

        auto block_eax_ssn = [&](u32 blk_idx) -> u16 {
            if (blk_idx >= a->block_count) return SSN_UNK;
            const Block& tb = a->blocks[blk_idx];
            for (u32 k = tb.first_insn; k < tb.first_insn + tb.insn_count; ++k) {
                const Insn& ki = a->insns[k];
                if (ki.mnemonic == ZYDIS_MNEMONIC_XOR) {
                    Dec dk;
                    if (decode(S, ki.rva, &dk) && dk.in.operand_count_visible >= 2 &&
                        dk.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && gpr_of(S, dk.op[0].reg.value) == 0 &&
                        dk.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER && dk.op[0].reg.value == dk.op[1].reg.value)
                        return 0;
                }
                if (ki.mnemonic != ZYDIS_MNEMONIC_MOV) continue;
                Dec dk;
                if (decode(S, ki.rva, &dk) && dk.in.operand_count_visible >= 2 &&
                    dk.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && gpr_of(S, dk.op[0].reg.value) == 0 &&
                    dk.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && dk.op[1].imm.value.u < 0x400)
                    return (u16)dk.op[1].imm.value.u;
            }
            return SSN_UNK;
        };

        for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                if (a->insns[i].mnemonic != ZYDIS_MNEMONIC_CMP) continue;
                Dec d;
                u64 bv = 0;
                bool wide = false;
                if (!decode(S, a->insns[i].rva, &d) || !insn_imm(d, &bv, &wide) || wide) continue;
                const i32 bi = build_index(bv);
                if (bi < 0) continue;
                // Look for jz / jnz right after the cmp.
                if (i + 1 >= blk.first_insn + blk.insn_count) continue;
                const Insn& jcc = a->insns[i + 1];
                u32 target_blk = NONE;
                if (jcc.mnemonic == ZYDIS_MNEMONIC_JZ && jcc.target != RVA_NONE) {
                    const u32 ti = an_insn_at(a, jcc.target);
                    if (ti != NONE) target_blk = a->insns[ti].block;
                } else if (jcc.mnemonic == ZYDIS_MNEMONIC_JNZ) {
                    for (u32 e = 0; e < blk.edge_count; ++e)
                        if (a->edges[blk.first_edge + e].kind == EDGE_COND_FALL) target_blk = a->edges[blk.first_edge + e].to;
                }
                if (target_blk == NONE) continue;
                const u16 ssn = block_eax_ssn(target_blk);
                if (ssn != SSN_UNK && seen_ssn[bi] == SSN_UNK) {
                    seen_ssn[bi] = ssn;
                    ++nmatched;
                }
            }
        }
        if (nmatched < 3) continue;

        const WinBuildSyscall* match = nullptr;
        u32 match_count = 0;
        for (const WinBuildSyscall& row : WIN_BUILD_SYSCALLS) {
            u32 ok_builds = 0;
            bool clash = false;
            for (u32 bi = 0; bi < WIN_SYSCALL_BUILD_COUNT; ++bi) {
                if (seen_ssn[bi] == SSN_UNK || row.ssn[bi] == SSN_UNK) continue;
                if (row.ssn[bi] != seen_ssn[bi]) { clash = true; break; }
                ++ok_builds;
            }
            if (!clash && ok_builds >= 3) {
                match = &row;
                ++match_count;
            }
        }
        if (match_count != 1 || !match) continue;
        const char* kname = keep(S, match->name);
        fn.name = kname;
        DynImport d = {};
        d.site = fn.start;
        d.use = d.slot = RVA_NONE;
        d.func = f;
        d.name = kname;
        d.lib = keep(S, "ntdll.dll");
        d.kind = DI_HASH;
        d.flags = DIF_SYSCALL;
        vec_push(&S->out, d);
    }
}

// Hell's Gate: detect `HellDescent` (`mov r10, rcx; mov eax, [g_ssn]; syscall; ret`) and `HellsGate`
// (`mov [g_ssn], cx/ecx; ret`), map each cracked VX_TABLE entry's hash store to its `wSystemCall` field,
// and propagate the Nt* name to the following `HellDescent(...)` call (`d.use`, `DIF_SYSCALL`).
void scan_hellsgate(Scan* S) {
    Analysis* a = S->a;
    if (!S->x64 || (S->img->format != FMT_PE && S->img->format != FMT_TE) || !S->out.count) return;

    // 1. Find HellDescent (`mov eax, [g_ssn]; syscall; ret`) and HellsGate (`mov [g_ssn], cx/ecx; ret`).
    Rva hd_rva = RVA_NONE, hg_rva = RVA_NONE, g_ssn = RVA_NONE;
    for (u32 f = 0; f < a->func_count && hd_rva == RVA_NONE; ++f) {
        const Func& fn = a->funcs[f];
        if (fn.insn_count < 3 || fn.insn_count > 12) continue;
        bool has_sys = false;
        Rva ssn_load = RVA_NONE;
        for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                const Insn& in = a->insns[i];
                if (in.rva + 2 <= S->img->mem_size && S->img->mem[in.rva] == 0x0F && S->img->mem[in.rva + 1] == 0x05)
                    has_sys = true;
                if (in.mnemonic == ZYDIS_MNEMONIC_MOV || in.mnemonic == ZYDIS_MNEMONIC_MOVZX) {
                    X86RegOps ops;
                    if (reg_ops(S, in, &ops) && ops.dst == 0 && ops.store_src == 0xFF) {
                        const Rva t = abs_target(S, in, ops);
                        if (t != RVA_NONE) ssn_load = t;
                    }
                }
            }
        }
        if (!has_sys || ssn_load == RVA_NONE) continue;
        // Find HellsGate storing arg0 (ecx / cx) into `ssn_load`.
        for (u32 g = 0; g < a->func_count; ++g) {
            const Func& gf = a->funcs[g];
            if (g == f || gf.insn_count < 2 || gf.insn_count > 8) continue;
            bool stores = false;
            for (u32 b = gf.first_block; b < gf.first_block + gf.block_count && !stores; ++b) {
                const Block& blk = a->blocks[b];
                for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count && !stores; ++i) {
                    const Insn& in = a->insns[i];
                    if (in.mnemonic != ZYDIS_MNEMONIC_MOV) continue;
                    X86RegOps ops;
                    if (reg_ops(S, in, &ops) && ops.store_src == 1 && abs_target(S, in, ops) == ssn_load)
                        stores = true;
                }
            }
            if (stores) { hd_rva = fn.start; hg_rva = gf.start; g_ssn = ssn_load; break; }
        }
    }
    if (hd_rva == RVA_NONE || hg_rva == RVA_NONE) return;
    (void)g_ssn;

    // 2. Map cracked Nt* / Zw* DI_HASH sites to their VX_TABLE_ENTRY storage location (global RVA or stack frame slot).
    struct VxEntry {
        u32 out_idx;
        u32 func;
        bool is_global;
        Rva global_rva;
        u8 fbase;
        i64 fdisp;
    };
    Vec<VxEntry> entries = {};
    for (u32 oi = 0; oi < S->out.count; ++oi) {
        const DynImport& d = S->out.data[oi];
        const bool is_nt = d.name && ((d.name[0] == 'N' && d.name[1] == 't') || (d.name[0] == 'Z' && d.name[1] == 'w')) &&
                           d.name[2] >= 'A' && d.name[2] <= 'Z';
        if (d.kind != DI_HASH || !is_nt) continue;
        const u32 ii = an_insn_at(a, d.site);
        if (ii == NONE) continue;
        const Insn& in = a->insns[ii];
        const Block& b = a->blocks[in.block];
        Dec dec_site;
        if (!decode(S, in.rva, &dec_site) || dec_site.in.operand_count_visible < 2) continue;
        u8 reg = 0xFF;
        // Case A: direct store `mov [mem], imm` at `d.site`.
        auto record_mem_store = [&](u32 st_idx, const Insn& sin, const ZydisDecodedOperand& mo) {
            if (mo.type != ZYDIS_OPERAND_TYPE_MEMORY) return false;
            const u8 mb = gpr_of(S, mo.mem.base), mx = gpr_of(S, mo.mem.index);
            if (mx != 0xFF) return false;
            if (mo.mem.base == ZYDIS_REGISTER_RIP || mb == 0xFF) {
                Rva t = sin.target;
                if (t == RVA_NONE && mo.mem.base == ZYDIS_REGISTER_RIP) {
                    const i64 rv = (i64)sin.rva + sin.len + mo.mem.disp.value;
                    if (rv >= 0 && (u64)rv < S->img->mem_size) t = (Rva)rv;
                }
                if (t != RVA_NONE) { vec_push(&entries, VxEntry{ oi, d.func, true, t, 0, 0 }); return true; }
            } else if (mb == 4) {
                const i32 sp = sp_at(S, st_idx);
                if (sp != SP_UNKNOWN) { vec_push(&entries, VxEntry{ oi, d.func, false, RVA_NONE, BASE_ENTRY_SP, sp + mo.mem.disp.value }); return true; }
            } else if (mb == 5) {
                vec_push(&entries, VxEntry{ oi, d.func, false, RVA_NONE, 5, mo.mem.disp.value });
                return true;
            } else if (mb < 16) {
                const Val bv = reg_value(S, st_idx, mb, 0);
                if (bv.kind == V_ADDR) { vec_push(&entries, VxEntry{ oi, d.func, true, bv.x + (Rva)mo.mem.disp.value, 0, 0 }); return true; }
                if (bv.kind == V_FRAME) { vec_push(&entries, VxEntry{ oi, d.func, false, RVA_NONE, (u8)bv.x, (i64)bv.c + mo.mem.disp.value }); return true; }
            }
            return false;
        };
        if (dec_site.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            record_mem_store(ii, in, dec_site.op[0]);
        } else if (dec_site.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            reg = gpr_of(S, dec_site.op[0].reg.value);
            for (u32 j = ii + 1; j < b.first_insn + b.insn_count && j <= ii + 6 && reg < 16; ++j) {
                const Insn& sj = a->insns[j];
                if (is_call(sj.flow)) break;
                Dec dj;
                if (!decode(S, sj.rva, &dj) || dj.in.operand_count_visible < 2) continue;
                if (dj.in.mnemonic == ZYDIS_MNEMONIC_MOV && dj.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                    dj.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER && gpr_of(S, dj.op[1].reg.value) == reg) {
                    if (record_mem_store(j, sj, dj.op[0])) break;
                }
            }
        }
    }
    if (!entries.count) { vec_free(&entries); return; }

    // 3. For every `call HellsGate`, trace ecx back to the loaded VX_TABLE_ENTRY.wSystemCall field,
    //    match against `entries` (within +8 or +16 bytes of dwHash), and propagate to the following `call HellDescent`.
    u32 first;
    const u32 nx = an_xrefs_to(a, hg_rva, &first);
    for (u32 x = 0; x < nx; ++x) {
        if (a->xrefs[first + x].kind != XREF_CALL) continue;
        const u32 hg_ci = an_insn_at(a, a->xrefs[first + x].from);
        if (hg_ci == NONE) continue;
        const u32 f = func_of(a, hg_ci);
        const Block& b = a->blocks[a->insns[hg_ci].block];
        // Find the load into ecx right before `call HellsGate`.
        bool is_glob = false;
        Rva load_glob = RVA_NONE;
        u8 load_fb = 0;
        i64 load_fd = 0;
        bool got_loc = false;
        for (u32 j = hg_ci, steps = 0; j > b.first_insn && steps < 10 && !got_loc; ++steps) {
            --j;
            const Insn& in = a->insns[j];
            if (is_call(in.flow)) break;
            X86RegOps ops;
            if (!reg_ops(S, in, &ops) || !(ops.written & 2)) continue;     // rcx = bit 1
            Dec d;
            if (!decode(S, in.rva, &d) || d.in.operand_count_visible < 2 || d.op[1].type != ZYDIS_OPERAND_TYPE_MEMORY) break;
            const auto& mo = d.op[1].mem;
            const u8 mb = gpr_of(S, mo.base), mx = gpr_of(S, mo.index);
            if (mx != 0xFF) break;
            if (mo.base == ZYDIS_REGISTER_RIP || mb == 0xFF) {
                Rva t = in.target;
                if (t == RVA_NONE && mo.base == ZYDIS_REGISTER_RIP) {
                    const i64 rv = (i64)in.rva + in.len + mo.disp.value;
                    if (rv >= 0 && (u64)rv < S->img->mem_size) t = (Rva)rv;
                }
                if (t != RVA_NONE) { is_glob = true; load_glob = t; got_loc = true; }
            } else if (mb == 4) {
                const i32 sp = sp_at(S, j);
                if (sp != SP_UNKNOWN) { load_fb = BASE_ENTRY_SP; load_fd = sp + mo.disp.value; got_loc = true; }
            } else if (mb == 5) {
                load_fb = 5; load_fd = mo.disp.value; got_loc = true;
            } else if (mb < 16) {
                const Val bv = reg_value(S, j, mb, 0);
                if (bv.kind == V_ADDR) { is_glob = true; load_glob = bv.x + (Rva)mo.disp.value; got_loc = true; }
                else if (bv.kind == V_FRAME) { load_fb = (u8)bv.x; load_fd = (i64)bv.c + mo.disp.value; got_loc = true; }
            }
            break;
        }
        if (!got_loc) continue;
        // Match against recorded VX_TABLE entries (wSystemCall is +4, +8 or +16 from dwHash).
        u32 matched_out = NONE;
        for (u32 e = 0; e < entries.count && matched_out == NONE; ++e) {
            const VxEntry& ve = entries.data[e];
            if (ve.is_global != is_glob) continue;
            i64 diff = 0;
            if (is_glob) diff = (i64)load_glob - (i64)ve.global_rva;
            else {
                if (ve.func != f || ve.fbase != load_fb) continue;
                diff = load_fd - ve.fdisp;
            }
            if (diff == 4 || diff == 8 || diff == 16) matched_out = ve.out_idx;
        }
        if (matched_out == NONE) continue;
        // Find the following `call HellDescent` in the same function (within 32 instructions).
        Rva hd_call = RVA_NONE;
        u32 cur_blk = a->insns[hg_ci].block;
        u32 j = hg_ci + 1;
        for (u32 steps = 0; steps < 32 && cur_blk < a->block_count; ++steps, ++j) {
            const Block& cb = a->blocks[cur_blk];
            if (j >= cb.first_insn + cb.insn_count) {
                if (cb.edge_count != 1) break;
                cur_blk = a->edges[cb.first_edge].to;
                if (cur_blk >= a->block_count || a->blocks[cur_blk].func != f) break;
                j = a->blocks[cur_blk].first_insn;
            }
            const Insn& in = a->insns[j];
            if (in.flow == FLOW_RET) break;
            if (in.flow == FLOW_CALL && in.target == hg_rva) break;
            if ((in.flow == FLOW_CALL || in.flow == FLOW_JMP) && in.target == hd_rva) { hd_call = in.rva; break; }
        }
        if (hd_call == RVA_NONE) continue;
        DynImport& orig = S->out.data[matched_out];
        orig.flags |= DIF_SYSCALL;
        if (orig.use == RVA_NONE) {
            orig.use = hd_call;
        } else if (orig.use != hd_call) {
            DynImport extra = orig;
            extra.site = a->insns[hg_ci].rva;
            extra.use = hd_call;
            extra.slot = RVA_NONE;
            extra.func = f;
            extra.flags |= DIF_SYSCALL;
            vec_push(&S->out, extra);
        }
    }
    vec_free(&entries);
}

u32* single_preds(const Analysis* a) {
    u32* pred = (u32*)malloc((size_t)(a->block_count ? a->block_count : 1) * sizeof(u32));
    if (!pred) return nullptr;
    memset(pred, 0xFF, (size_t)a->block_count * sizeof(u32));
    constexpr u32 MANY = 0xFFFFFFFEu;
    for (u32 e = 0; e < a->edge_count; ++e) {
        const Edge& ed = a->edges[e];
        if (ed.to >= a->block_count) continue;
        pred[ed.to] = pred[ed.to] == NONE ? ed.from : MANY;
    }
    for (u32 b = 0; b < a->block_count; ++b)
        if (pred[b] == MANY) pred[b] = NONE;
    return pred;
}

}  // namespace

u32 dyn_fnv1a(const char* s, u32 basis, bool nocase) {
    u32 h = basis;
    for (; *s; ++s) {
        u32 c = (u8)*s;
        if (nocase && c >= 'A' && c <= 'Z') c |= 0x20;
        h = (h ^ c) * FNV1A_PRIME;
    }
    return h;
}

u32 dyn_hash_seeds(const Analysis* a, u32 func, u64* out, u32 max) {
    u32 n = 0;
    if (func >= a->func_count) return 0;
    const Image* img = &a->prog->img;
    ZydisDecoder dec;
    zyd_decoder(&dec, img->arch);
    const Func& fn = a->funcs[func];
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count && n < max; ++i) {
            const Insn& in = a->insns[i];
            if (in.mnemonic != ZYDIS_MNEMONIC_MOV && in.mnemonic != ZYDIS_MNEMONIC_XOR && in.mnemonic != ZYDIS_MNEMONIC_PUSH)
                continue;
            const u32 left = avail_at(img, in.rva);
            Dec d;
            if (!zyd_decode_ops(&dec, img->mem + in.rva, left, &d.in, d.op)) continue;
            u64 v;
            bool wide;
            if (!insn_imm(d, &v, &wide) || v < 0x20) continue;
            bool dup = false;
            for (u32 k = 0; k < n && !dup; ++k) dup = out[k] == v;
            if (!dup) out[n++] = v;
        }
    }
    return n;
}

void dynimport_scheme(const DynImport& d, ApiHashScheme* out) {
    *out = ApiHashScheme{ d.algo, d.form, d.seed, d.key };
}

// ---- passes ----------------------------------------------------------------------------------------------

namespace {

// One sweep classifies the calls / jumps: to a resolver, or to a function start (a wrapper candidate).
void sweep_calls(const Scan* S, Vec<DynSite>* sites, Vec<u32>* direct) {
    const Analysis* a = S->a;
    for (u32 i = 0; i < a->insn_count; ++i) {
        const Insn& in = a->insns[i];
        if (!is_call(in.flow) && in.flow != FLOW_JMP && in.flow != FLOW_JMP_IND) continue;
        if (S->vm && an_is_vm_code(a, in.rva)) continue;
        const Resolver* w;
        const char* glib = nullptr;
        const u8 k = callee_kind(S, i, &w, &glib);
        if (k) vec_push(sites, DynSite{ i, k, glib });
        else if (in.target != RVA_NONE && direct_flow(a, in) && func_start(a, in.target)) vec_push(direct, i);
    }
}

void sort_mods(Scan* S) {
    if (S->mods.count > 1) {
        ModGlobal* tmp = (ModGlobal*)malloc((size_t)S->mods.count * sizeof(ModGlobal));
        if (tmp) radix_sort(S->mods.data, tmp, S->mods.count, [](const ModGlobal& m) { return m.rva; });
        free(tmp);
    }
}

// 1. library loads (and the globals their handles go to, plus library-loader wrappers), 2. lookups, then wrappers.
void process_sites(Scan* S, const Vec<DynSite>& sites, const Vec<u32>& direct) {
    const Analysis* a = S->a;
    Vec<u32> mod_cands = {};
    auto add_mod_cand = [&](u32 f) {
        if (f >= a->func_count || a->funcs[f].insn_count > MOD_WRAPPER_MAX_INSNS) return;
        for (u32 k = 0; k < mod_cands.count; ++k)
            if (mod_cands.data[k] == f) return;
        vec_push(&mod_cands, f);
    };
    for (u32 s = 0; s < sites.count; ++s) {
        const u8 k = sites.data[s].kind;
        const u8 fl = a->insns[sites.data[s].insn].flow;
        const bool tail = fl == FLOW_JMP || fl == FLOW_JMP_IND;
        if ((is_lib_kind(k) && (is_call(fl) || tail)) || ((is_modex_kind(k) || is_ldr_load_kind(k)) && is_call(fl))) {
            if (!tail) add_module_site(S, sites.data[s].insn, k);
            add_mod_cand(func_of(a, sites.data[s].insn));
        }
    }
    sort_mods(S);
    for (u32 k = 0; k < mod_cands.count; ++k) try_discover_mod_wrapper(S, mod_cands.data[k], 0);
    for (u32 mround = 1; mround < MAX_MOD_ROUNDS && S->mod_wrappers.count; ++mround) {
        bool any = false;
        for (u32 r = 0; r < S->mod_wrappers.count && !any; ++r) any = S->mod_wrappers.data[r].round == mround;
        if (!any) break;
        mod_cands.count = 0;
        for (u32 d = 0; d < direct.count; ++d) {
            const u32 i = direct.data[d];
            const u8 fl = a->insns[i].flow;
            const bool tail = fl == FLOW_JMP || fl == FLOW_JMP_IND;
            if (!is_call(fl) && !tail) continue;
            const ModWrapper* mw = mod_wrapper_at(S, a->insns[i].target);
            if (!mw || mw->round != mround) continue;
            const ModWrapper mwc = *mw;
            if (!tail) add_mod_wrapper_site(S, i, &mwc);
            add_mod_cand(func_of(a, i));
        }
        sort_mods(S);
        for (u32 k = 0; k < mod_cands.count; ++k) try_discover_mod_wrapper(S, mod_cands.data[k], mround);
    }
    vec_free(&mod_cands);
    for (u32 s = 0; s < sites.count; ++s)
        if (sites.data[s].kind == RK_TABLE) add_table_site(S, sites.data[s].insn);
    for (u32 s = 0; s < sites.count; ++s)
        if (is_proc_kind(sites.data[s].kind)) add_proc_site(S, sites.data[s].insn, sites.data[s].kind, nullptr, 0, sites.data[s].lib);
    for (u32 round = 1; round < MAX_ROUNDS && S->resolvers.count; ++round) {
        bool any = false;
        for (u32 r = 0; r < S->resolvers.count && !any; ++r) any = S->resolvers.data[r].round == round;
        if (!any) break;
        for (u32 d = 0; d < direct.count; ++d) {
            const u32 i = direct.data[d];
            const Resolver* w = wrapper_at(S, a->insns[i].target);
            if (!w || w->round != round) continue;
            const Resolver wc = *w;             // the resolver vector may grow (a wrapper of a wrapper)
            add_proc_site(S, i, wc.kind, &wc, round);
        }
    }
}

// The records from `from` on that looked up a resolver: the global it is kept in becomes a call target, its lookup and
// first use are known by address. True when there is something new to sweep for.
bool add_pointer_resolvers(Scan* S, u32 from) {
    bool any = false;
    for (u32 i = from; i < S->out.count && S->ptr_sites.count < MAX_POINTERS; ++i) {
        const DynImport& d = S->out.data[i];
        if (d.kind == DI_MODULE || !d.name) continue;
        const u8 k = kind_of_name(d.name);
        if (!k) continue;
        const char* glib = k == RK_GETTER && getter_owns_lib(d.name) ? d.lib : nullptr;
        if (d.slot != RVA_NONE && !target_kind(S, d.slot)) vec_push(&S->targets, Target{ d.slot, k, 0, glib });
        if (d.kind == DI_PROC && !(d.flags & DIF_TABLE)) vec_push(&S->ptr_sites, Target{ d.site, k, 0, glib });       // `site` returns the pointer
        if (d.use != RVA_NONE) vec_push(&S->ptr_sites, Target{ d.use, k, 0, glib });
        any = true;
    }
    return any;
}

bool mark_seen(Scan* S) {
    const Analysis* a = S->a;
    S->seen = (u8*)calloc(a->insn_count ? a->insn_count : 1, 1);
    if (!S->seen) return false;
    for (u32 i = 0; i < S->out.count; ++i) {
        const u32 k = an_insn_lower_bound(a, S->out.data[i].site);
        if (k < a->insn_count && a->insns[k].rva == S->out.data[i].site) S->seen[k] = 1;
    }
    return true;
}

}  // namespace

bool dynimport_scan(Analysis* a) {
    a->dynimports = nullptr;
    a->dynimport_count = 0;
    const Image* img = &a->prog->img;
    if (img->arch != ARCH_X64 && img->arch != ARCH_X86) return true;
    Scan S = {};
    S.a = a;
    S.img = img;
    S.x64 = img->arch == ARCH_X64;
    S.sysv = S.x64 && img->format != FMT_PE && img->format != FMT_TE;
    S.vm = img->vm != nullptr;
    zyd_decoder(&S.dec, img->arch);
    S.preds = single_preds(a);
    if (!S.preds) return false;
    build_targets(&S);                  // nothing to sweep without resolver imports (hash lookups need none)
    Vec<DynSite> sites = {};
    Vec<u32> direct = {};
    if (S.targets.count) {
        sweep_calls(&S, &sites, &direct);
        process_sites(&S, sites, direct);
    }
    scan_hashes(&S);
    // Plain-string PEB walkers (peb_lookup, FreshyCalls, BananaPhone) promoted inside scan_hashes().
    if (S.promoted_walkers) {
        if (!S.seen) mark_seen(&S);
        sites.count = direct.count = 0;
        S.resolvers.count = 0;
        sweep_calls(&S, &sites, &direct);
        process_sites(&S, sites, direct);
    }
    scan_syswhispers1(&S);
    scan_hellsgate(&S);
    {
        DynEmuCtx ectx = {};
        ectx.a = a;
        ectx.hash_probes = S.emu_hash_probes.data;
        ectx.hash_probe_count = S.emu_hash_probes.count;
        ectx.str_probes = S.emu_str_probes.data;
        ectx.str_probe_count = S.emu_str_probes.count;
        ectx.has_walker = S.has_walker;
        ectx.out = &S.out;
        dyn_emu_resolve(&ectx);
    }
    // Looked-up pointers that are resolvers themselves (GetProcAddress found by hash, Plat_GetModuleProcAddress, ...):
    // sweep again for the calls through them.
    u32 from = 0;
    for (u32 pass = 0; pass < MAX_PTR_PASSES; ++pass) {
        const u32 to = S.out.count;
        if (!add_pointer_resolvers(&S, from)) break;
        from = to;
        if (!S.seen && !mark_seen(&S)) break;
        sites.count = direct.count = 0;
        S.resolvers.count = 0;              // the calls of the earlier wrappers are done
        sweep_calls(&S, &sites, &direct);
        process_sites(&S, sites, direct);
    }
    vec_free(&sites);
    vec_free(&direct);
    free(S.seen);
    vec_free(&S.ptr_sites);
    free(S.preds);
    vec_free(&S.mods);
    vec_free(&S.mod_wrappers);
    vec_free(&S.resolvers);
    vec_free(&S.targets);
    vec_free(&S.emu_hash_probes);
    vec_free(&S.emu_str_probes);
    if (S.out.count > 1) {
        // site order, one record per site (a lookup is a call, a hash site a cmp: they don't share sites), except a
        // table's entries behind it
        qsort(S.out.data, S.out.count, sizeof(DynImport), [](const void* x, const void* y) {
            const DynImport &p = *(const DynImport*)x, &q = *(const DynImport*)y;
            if (p.site != q.site) return p.site < q.site ? -1 : 1;
            const int tp = (p.flags & DIF_TABLE) != 0, tq = (q.flags & DIF_TABLE) != 0;
            if (tp != tq) return tp - tq;
            if (p.slot != q.slot) return p.slot < q.slot ? -1 : 1;
            if (p.name && q.name) { const int c = strcmp(p.name, q.name); if (c) return c; }
            else if (p.name != q.name) return p.name ? -1 : 1;
            if (p.lib && q.lib) return strcmp(p.lib, q.lib);
            return p.lib != q.lib ? (p.lib ? -1 : 1) : 0;
        });
        u32 n = 0;
        for (u32 i = 0; i < S.out.count; ++i)
            if (!n || S.out.data[n - 1].site != S.out.data[i].site || (S.out.data[i].flags & DIF_TABLE)) S.out.data[n++] = S.out.data[i];
        S.out.count = n;
        // Drop an unresolved probe (`GetProcAddress(NULL, "X")`, or unknown-handle probe sharing the same use/slot)
        // when another DI_PROC in the same function resolves the same symbol with a known library.
        auto is_null_site = [&](Rva site) {
            for (u32 k = 0; k < S.null_handle_sites.count; ++k)
                if (S.null_handle_sites.data[k] == site) return true;
            return false;
        };
        auto same_sym = [](const DynImport& p, const DynImport& q) {
            if (p.name && q.name) return !strcmp(p.name, q.name);
            return (p.flags & DIF_ORDINAL) && (q.flags & DIF_ORDINAL) && p.ordinal == q.ordinal;
        };
        for (u32 i = 0; i < S.out.count; ++i) {
            DynImport& d = S.out.data[i];
            if (d.kind != DI_PROC || (d.flags & DIF_TABLE) || d.lib || (d.flags & DIF_PROCESS) || d.func == NONE) continue;
            const bool null_probe = is_null_site(d.site);
            for (u32 j = 0; j < S.out.count; ++j) {
                if (j == i) continue;
                DynImport& o = S.out.data[j];
                if (o.site == RVA_NONE || o.kind != DI_PROC || (o.flags & DIF_TABLE) || o.func != d.func) continue;
                if (!o.lib && !(o.flags & DIF_PROCESS)) continue;
                if (!same_sym(d, o)) continue;
                const bool same_target = (d.use != RVA_NONE && d.use == o.use) || (d.slot != RVA_NONE && d.slot == o.slot);
                if (!same_target && !null_probe) continue;
                if (o.use == RVA_NONE && d.use != RVA_NONE) o.use = d.use;
                if (o.slot == RVA_NONE && d.slot != RVA_NONE) o.slot = d.slot;
                d.site = RVA_NONE;
                break;
            }
        }
        u32 kept = 0;
        for (u32 i = 0; i < S.out.count; ++i)
            if (S.out.data[i].site != RVA_NONE) S.out.data[kept++] = S.out.data[i];
        S.out.count = kept;
    }
    vec_free(&S.null_handle_sites);
    if (S.out.count) {
        a->dynimports = arena_push_array<DynImport>(&a->arena, S.out.count);
        if (!a->dynimports) { vec_free(&S.out); return false; }
        memcpy(a->dynimports, S.out.data, (size_t)S.out.count * sizeof(DynImport));
        a->dynimport_count = S.out.count;
        for (u32 i = 0; i < S.out.count; ++i)
            if ((S.out.data[i].flags & DIF_ORDINAL) && S.out.data[i].slot != RVA_NONE) {
                g_ord_slot_seen.store(1, std::memory_order_relaxed);
                break;
            }
        an_build_dynimport_lookup(a);
    }
    vec_free(&S.out);
    return true;
}

// ---- queries ---------------------------------------------------------------------------------------------

const DynImport* an_dynimport_at(const Analysis* a, Rva site) {
    u32 lo = 0, hi = a->dynimport_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->dynimports[mid].site < site) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->dynimport_count && a->dynimports[lo].site == site ? &a->dynimports[lo] : nullptr;
}

const DynImport* an_dynimport_slot(const Analysis* a, Rva slot) {
    if (slot == RVA_NONE || !a->dynimport_count) return nullptr;
    if (a->lookup) {
        const DynImport* hit = an_lookup_dynimport_slot(a, slot);
        if (hit || !g_ord_slot_seen.load(std::memory_order_relaxed)) return hit;
        for (u32 i = 0; i < a->dynimport_count; ++i)
            if (a->dynimports[i].slot == slot && (a->dynimports[i].flags & DIF_ORDINAL)) return &a->dynimports[i];
        return nullptr;
    }
    for (u32 i = 0; i < a->dynimport_count; ++i) {
        const DynImport& d = a->dynimports[i];
        if (d.slot == slot && (d.name || d.kind == DI_MODULE || (d.flags & DIF_ORDINAL))) return &d;
    }
    return nullptr;
}

const DynImport* an_dynimport_use(const Analysis* a, Rva use) {
    if (use == RVA_NONE) return nullptr;
    const DynImport* best = nullptr;
    for (u32 i = 0; i < a->dynimport_count; ++i) {
        const DynImport& d = a->dynimports[i];
        if (d.use != use || (!d.name && !(d.flags & DIF_ORDINAL))) continue;
        if (d.lib || (d.flags & DIF_PROCESS)) return &d;
        if (!best) best = &d;
    }
    return best;
}

const char* an_dynimport_call_name(const DynImport* d, char* buf, u32 cap) {
    if (!d || !buf || !cap) return nullptr;
    if (d->name && d->name[0]) return d->name;
    if (!(d->flags & DIF_ORDINAL)) return nullptr;
    char stem[64];
    u32 slen = 0;
    if (d->lib && d->lib[0]) {
        const char* p = d->lib;
        const char* stop = strstr(p, " | ");
        const char* leaf = p;
        for (const char* q = p; *q && (!stop || q < stop); ++q)
            if (*q == '\\' || *q == '/') leaf = q + 1;
        for (const char* q = leaf; *q && (!stop || q < stop) && *q != '.' && slen + 1 < sizeof(stem); ++q) {
            const unsigned char c = (unsigned char)*q;
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
                if (!slen && c >= '0' && c <= '9' && slen + 2 < sizeof(stem)) stem[slen++] = '_';
                stem[slen++] = (char)c;
            } else if (slen && stem[slen - 1] != '_') {
                stem[slen++] = '_';
            }
        }
        while (slen && stem[slen - 1] == '_') --slen;
    }
    stem[slen] = '\0';
    if (slen) snprintf(buf, cap, "%s_ord_%u", stem, (u32)d->ordinal);
    else snprintf(buf, cap, "ord_%u", (u32)d->ordinal);
    return buf;
}

const DynImport* an_table_member(const Analysis* a, Rva func, u32 off) {
    if (func == RVA_NONE) return nullptr;
    for (u32 i = 0; i < a->dynimport_count; ++i) {
        const DynImport& t = a->dynimports[i];
        if (t.kind != DI_TABLE || t.use != func) continue;
        for (u32 k = i + 1; k < a->dynimport_count && a->dynimports[k].site == t.site; ++k)
            if (a->dynimports[k].slot == t.slot + off) return &a->dynimports[k];
    }
    return nullptr;
}

bool dynimport_table_loader(const char* name) { return name && strstr(name, "GetProcAddresses"); }

const char* dynimport_kind_name(u8 kind) {
    static const char* const names[] = { "module", "proc", "hash", "table" };
    return kind < ARRAY_COUNT(names) ? names[kind] : "?";
}

const char* dynimport_text(const DynImport* d, char* buf, u32 cap) {
    const char* shown = dynimport_lib(*d);
    const char* lib = shown ? shown : "";
    const char* bang = shown ? "!" : "";
    if (d->kind == DI_MODULE || (d->flags & DIF_MODULE_HASH)) snprintf(buf, cap, "%s", lib[0] ? lib : "?");
    else if (d->kind == DI_TABLE) snprintf(buf, cap, "%s (%u functions)", lib, (u32)d->hash);
    else if (d->name) snprintf(buf, cap, "%s%s%s", lib, bang, d->name);
    else if (d->flags & DIF_ORDINAL) snprintf(buf, cap, "%s%s#%u", lib, bang, d->ordinal);
    else if (d->kind == DI_HASH) snprintf(buf, cap, (d->flags & DIF_WIDE) ? "hash 0x%016llX" : "hash 0x%08llX", (unsigned long long)d->hash);
    else snprintf(buf, cap, "%s%s?", lib, bang);
    return buf;
}
