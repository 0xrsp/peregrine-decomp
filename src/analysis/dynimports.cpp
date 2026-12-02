// Dynamic imports (dynimport.h): GetProcAddress / dlsym sites with constant names, the libraries LoadLibrary /
// GetModuleHandle / dlopen name, resolver wrappers, and FNV-1a export-hash lookups (lazy_importer). Register values
// are tracked backwards through the block and single-predecessor blocks (like syscall numbers), x86 stack arguments
// through the pushes in front of the call; the resolved pointer is followed forwards to a global or an indirect call.
#include "analysis/dynimport.h"
#include "arch/zyd.h"
#include "core/file.h"
#include "core/sort.h"
#include "core/vec.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_BACK_BLOCKS = 6;
constexpr u32 MAX_DEPTH = 6;            // register copies followed backwards
constexpr u32 MAX_FWD_BLOCKS = 8;
constexpr u32 MAX_FWD_INSNS = 96;
constexpr u32 WRAPPER_MAX_INSNS = 80;   // a resolver wrapper is a small function
constexpr u32 MAX_ROUNDS = 3;           // wrappers of wrappers
constexpr u32 MAX_NAME = 256;

constexpr u32 MAX_POINTERS = 64;        // looked-up pointers that are resolvers themselves
constexpr u32 MAX_STACK_INSNS = 256;    // how far back a stack slot's store / a path buffer's writer is searched
constexpr u32 MAX_PATH_CALLS = 20000;   // calls examined for built library paths, per image
constexpr u32 MAX_TABLE = 4096;         // entries of one pointer table, and of all of them
constexpr u32 MAX_TABLE_ALL = 65536;
constexpr u32 MAX_SOURCES = 4096;       // instructions looked at for the sources of one register
constexpr u32 MAX_PTR_PASSES = 3;       // pointers found through pointers

enum ResolverKind : u8 {
    RK_NONE, RK_LOADLIB_A, RK_LOADLIB_W, RK_DLOPEN, RK_GETPROC, RK_DLSYM,
    RK_GETTER,                          // a library's own lookup function: (module / instance, name)
    RK_GETTER1,                         // the same, the name is the only argument (wglGetProcAddress)
    RK_MODEX_A, RK_MODEX_W,             // GetModuleHandleEx(flags, name, &handle)
    RK_TABLE,                           // fills a table: (library, count, names, size, table, ...)
};
enum ModMode : u8 { MOD_NONE, MOD_ARG /* handle argument */, MOD_LIB_A, MOD_LIB_W /* library-name argument */, MOD_FIXED };

enum NameMode : u8 { NAME_ARG, NAME_FIXED, ORD_FIXED };

struct Resolver {                       // a wrapper whose calls resolve an export
    Rva func;
    u8 kind;                            // RK_GETPROC / RK_DLSYM
    u8 name_mode;                       // NameMode: the name is argument `name_arg`, or always `name` / `ordinal`
    u8 name_arg;
    u8 mod_mode;                        // ModMode
    u8 mod_arg;
    u16 ordinal;
    u32 round;                          // discovery round (calls are processed the round after)
    const char* lib;                    // MOD_FIXED
    const char* name;                   // NAME_FIXED (a function returning GetProcAddress(h, "X"))
};

enum ValKind : u8 {
    V_UNK, V_CONST, V_ADDR, V_LOAD, V_RET, V_ARG,
    V_FRAME,                            // address of a stack slot: base register x, displacement c
    V_OUT,                              // written by GetModuleHandleEx through its &handle argument
};
struct Val {
    u8 kind;
    u32 x;                              // V_ADDR / V_LOAD: rva; V_RET / V_OUT: call insn index; V_ARG: argument number
    u64 c;                              // V_CONST; V_FRAME: displacement
};
constexpr Val UNK = { V_UNK, 0, 0 };

struct ModGlobal {
    Rva rva;
    const char* lib;
};

struct Target {                         // an address whose callers reach an import resolver
    Rva rva;
    u8 kind;                            // ResolverKind
};

struct DynSite {                        // a call / jump reaching a resolver
    u32 insn;
    u8 kind;                            // ResolverKind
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
    Vec<Resolver> resolvers;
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
    return n && ZYAN_SUCCESS(ZydisDecoderDecodeFull(&S->dec, S->img->mem + rva, n, &d->in, d->op));
}

// 32-bit x86 frame `push ebp; mov ebp, esp` at the function start: [ebp + 8 + 4k] is argument k.
bool ebp_frame(const Scan* S, u32 func) {
    if (S->x64 || func >= S->a->func_count) return false;
    const Rva s = S->a->funcs[func].start;
    if (s + 3 > S->img->mem_size) return false;
    const u8* p = S->img->mem + s;
    return p[0] == 0x55 && ((p[1] == 0x8B && p[2] == 0xEC) || (p[1] == 0x89 && p[2] == 0xE5));
}

Val stack_load(const Scan* S, u32 ii, u8 base, i64 disp, u32 depth, bool outgoing);

// Registers a stack slot is compared by: ebp on x86 (esp moves with every push), rsp / rbp on x64.
bool frame_base(const Scan* S, u8 base) { return base == 5 || (base == 4 && S->x64); }

// The value of a memory operand used as a source: a global (rva), an x86 frame argument or a stack slot.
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
    if (frame_base(S, base) && o.mem.index == ZYDIS_REGISTER_NONE)
        return stack_load(S, (u32)(&in - S->a->insns), base, o.mem.disp.value, depth + 1, false);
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
                return r != 0xFF ? reg_value(S, j, r, depth + 1) : UNK;
            }
            if (o1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) return Val{ V_CONST, 0, o1.imm.value.u & (o0.size >= 64 ? ~0ull : 0xFFFFFFFFull) };
            return mem_value(S, in, o1, depth);
        case ZYDIS_MNEMONIC_LEA: {
            if (in.target != RVA_NONE) return Val{ V_ADDR, in.target, 0 };
            const u8 b = o1.type == ZYDIS_OPERAND_TYPE_MEMORY && o1.mem.index == ZYDIS_REGISTER_NONE ? gpr_of(S, o1.mem.base) : (u8)0xFF;
            return b != 0xFF && frame_base(S, b) ? Val{ V_FRAME, b, (u64)o1.mem.disp.value } : UNK;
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

// Argument `k` of the call (or tail jump) at instruction `ci`. `from` (optional): the register it is read from and the
// instruction it is read at (a push, the call), for following it over joins (sources); NONE when it isn't a register.
struct ArgReg { u32 at; u8 reg; };
Val call_arg(const Scan* S, u32 ci, u32 k, u32 depth = 0, ArgReg* from = nullptr) {
    if (from) *from = ArgReg{ NONE, 0xFF };
    if (S->x64) {
        const u8 r = arg_reg(S, k);
        if (from && r != 0xFF) *from = ArgReg{ ci, r };
        if (r != 0xFF) return reg_value(S, ci, r, depth);
        return S->sysv || k < 4 ? UNK : stack_load(S, ci, 4, 0x20 + 8 * (i64)(k - 4), depth + 1, true);   // past the home space
    }
    // x86 (cdecl / stdcall): the pushes in front of the call, nearest first; or `mov [esp + 4k], x`.
    const Analysis* a = S->a;
    u32 blk = a->insns[ci].block;
    u32 j = ci;
    u32 pushes = 0;
    for (u32 hop = 0; hop < MAX_BACK_BLOCKS && blk < a->block_count; ++hop) {
        const Block& b = a->blocks[blk];
        while (j > b.first_insn) {
            --j;
            const Insn& in = a->insns[j];
            if (is_call(in.flow)) return UNK;
            X86RegOps ops;
            if (!reg_ops(S, in, &ops)) return UNK;
            if (ops.push) {
                if (pushes++ != k) continue;
                Dec d;
                if (!decode(S, in.rva, &d)) return UNK;
                const ZydisDecodedOperand& o = d.op[0];
                if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const u8 r = gpr_of(S, o.reg.value);
                    if (from && r != 0xFF) *from = ArgReg{ j, r };
                    return r != 0xFF ? reg_value(S, j, r, depth + 1) : UNK;
                }
                if (o.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) return Val{ V_CONST, 0, o.imm.value.u & 0xFFFFFFFFull };
                return mem_value(S, in, o, depth);
            }
            if (!pushes && ops.mem_base == 4 && ops.mem_index == 0xFF && ops.mem_disp == (i64)k * 4 && !(ops.written & 0x10)) {
                Dec d;                                  // mov [esp + 4k], reg / imm
                if (!decode(S, in.rva, &d) || d.in.mnemonic != ZYDIS_MNEMONIC_MOV || d.in.operand_count_visible < 2) continue;
                const ZydisDecodedOperand& o = d.op[1];
                if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const u8 r = gpr_of(S, o.reg.value);
                    if (from && r != 0xFF) *from = ArgReg{ j, r };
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

u8 target_kind(const Scan* S, Rva rva);

// What the stack slot [base + disp] holds before instruction `ii`: the value last stored there, or the handle a
// GetModuleHandleEx call wrote through `&slot`. `outgoing`: a stack argument of the call at ii, so stored after the
// call before it.
Val stack_load(const Scan* S, u32 ii, u8 base, i64 disp, u32 depth, bool outgoing) {
    const Analysis* a = S->a;
    if (depth + 1 >= MAX_DEPTH || ii >= a->insn_count) return UNK;
    u32 blk = a->insns[ii].block;
    u32 j = ii, insns = 0;
    for (u32 hop = 0; hop < MAX_BACK_BLOCKS && blk < a->block_count; ++hop) {
        const Block& b = a->blocks[blk];
        while (j > b.first_insn) {
            --j;
            if (++insns > MAX_STACK_INSNS) return UNK;
            const Insn& in = a->insns[j];
            if (is_call(in.flow)) {
                if (outgoing) return UNK;
                const u8 k = target_kind(S, in.target);
                if (k != RK_MODEX_A && k != RK_MODEX_W) continue;
                const Val out = call_arg(S, j, 2, MAX_DEPTH - 1);       // the last level: no further slots from here
                if (out.kind == V_FRAME && out.x == base && (i64)out.c == disp) return Val{ V_OUT, j, 0 };
                continue;
            }
            X86RegOps ops;
            if (!reg_ops(S, in, &ops)) return UNK;
            if (ops.mem_base == base && ops.mem_index == 0xFF && ops.mem_disp == disp) {
                if (ops.store_src != 0xFF) return reg_value(S, j, ops.store_src, depth + 1);
                Dec d;
                if (!decode(S, in.rva, &d)) return UNK;
                if (d.in.operand_count_visible && d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                    (d.op[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE))
                    return UNK;                                         // and [slot], 0
            }
            if (ops.written & (1u << base)) return UNK;
        }
        if (b.func < a->func_count && b.start == a->funcs[b.func].start) return UNK;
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
    if (c != 'G' && c != 'L' && c != 'd') return RK_NONE;      // GetProcAddress, GetModuleHandle*, LoadLibrary*, dl*
    char n[64];
    plain_name(raw, n, sizeof(n));
    if (!strcmp(n, "GetProcAddress")) return RK_GETPROC;
    if (!strcmp(n, "GetModuleHandleExW")) return RK_MODEX_W;
    if (!strcmp(n, "GetModuleHandleExA")) return RK_MODEX_A;
    if (!strcmp(n, "dlsym")) return RK_DLSYM;
    if (!strcmp(n, "dlopen")) return RK_DLOPEN;
    if (!strcmp(n, "LoadLibraryA") || !strcmp(n, "LoadLibraryExA") || !strcmp(n, "GetModuleHandleA")) return RK_LOADLIB_A;
    if (!strcmp(n, "LoadLibraryW") || !strcmp(n, "LoadLibraryExW") || !strcmp(n, "GetModuleHandleW") ||
        !strcmp(n, "LoadPackagedLibrary"))
        return RK_LOADLIB_W;
    return RK_NONE;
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

// What a function of this name does, by its name alone (imports and looked-up pointers).
u8 kind_of_name(const char* n) {
    if (const u8 k = resolver_of_name(n)) return k;
    return dynimport_table_loader(n) ? (u8)RK_TABLE : getter_of_name(n);
}

bool is_proc_kind(u8 k) { return k == RK_GETPROC || k == RK_DLSYM || k == RK_GETTER || k == RK_GETTER1; }
bool is_lib_kind(u8 k) { return k == RK_LOADLIB_A || k == RK_LOADLIB_W || k == RK_DLOPEN; }
bool is_modex_kind(u8 k) { return k == RK_MODEX_A || k == RK_MODEX_W; }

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
void build_targets(Scan* S) {
    const Analysis* a = S->a;
    const Program* p = a->prog;
    for (u32 i = 0; i < p->sym_count; ++i)
        if (p->syms[i].kind == SYM_IMPORT) {
            const u8 k = kind_of_name(p->syms[i].name);
            if (k) vec_push(&S->targets, Target{ p->syms[i].rva, k });
        }
    const u32 nslots = S->targets.count;
    for (u32 f = 0; f < a->func_count; ++f) {
        const Func& fn = a->funcs[f];
        u8 k = fn.name ? resolver_of_name(fn.name) : (u8)RK_NONE;
        if (!k && fn.name && dynimport_table_loader(fn.name)) k = RK_TABLE;
        if (!k && fn.insn_count == 1 && fn.block_count) {
            const Insn& t = a->insns[a->blocks[fn.first_block].first_insn];
            for (u32 s = 0; s < nslots && !k; ++s)
                if (t.target == S->targets.data[s].rva) k = S->targets.data[s].kind;
        }
        if (k) vec_push(&S->targets, Target{ fn.start, k });
    }
}

u8 target_kind(const Scan* S, Rva rva) {
    for (u32 i = 0; rva != RVA_NONE && i < S->targets.count; ++i)
        if (S->targets.data[i].rva == rva) return S->targets.data[i].kind;
    return RK_NONE;
}

u8 ptr_site_kind(const Scan* S, Rva site) {
    for (u32 i = 0; i < S->ptr_sites.count; ++i)
        if (S->ptr_sites.data[i].rva == site) return S->ptr_sites.data[i].kind;
    return RK_NONE;
}

// A resolver in a register: loaded from its slot, or the result of the call that looked it up.
u8 value_kind(const Scan* S, const Val& v) {
    if (v.kind == V_LOAD) return target_kind(S, v.x);
    if (v.kind == V_RET && S->ptr_sites.count) return ptr_site_kind(S, S->a->insns[v.x].rva);
    return RK_NONE;
}

// What the call / jump at insn `i` goes to: an import resolver or a wrapper (*w).
u8 callee_kind(const Scan* S, u32 i, const Resolver** w) {
    const Analysis* a = S->a;
    const Insn& in = a->insns[i];
    *w = nullptr;
    if (S->ptr_sites.count && (in.flow == FLOW_CALL_IND || in.flow == FLOW_JMP_IND)) {
        if (u8 k = ptr_site_kind(S, in.rva)) return k;
        if (guard_dispatch(S, in)) return value_kind(S, reg_value(S, i, 0, 0));       // CFG: target in rax
    }
    if (in.target != RVA_NONE) {
        if (u8 k = target_kind(S, in.target)) return k;                        // call [slot] / thunk / stub
        if (S->resolvers.count && direct_flow(a, in) && (*w = wrapper_at(S, in.target)) != nullptr) return (*w)->kind;
        return RK_NONE;
    }
    if ((in.flow == FLOW_CALL_IND || in.flow == FLOW_JMP_IND) && reg_form(S, in)) {   // mov rsi, [__imp_X]; call rsi
        X86RegOps ops;
        if (reg_ops(S, in, &ops) && ops.call_reg != 0xFF) return value_kind(S, reg_value(S, i, ops.call_reg, 0));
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
bool any_str(const Scan* S, const Val& v, char* out, u32 cap) {
    const Rva r = val_ptr(S, v, false);
    return read_str(S, r, true, out, cap) || read_str(S, r, false, out, cap);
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

// File-name part of the path a call before `ci` built in the stack buffer `buf`: a printf-like call whose format ends
// in the name ("%s\\%s.dll" + "tier0"), or a copy / conversion / append of a constant (PathAppendW(buf, L"x.dll"),
// MultiByteToWideChar(.., "tier0", -1, buf, ..)). Calls without a usable string (length, exists, logging) are skipped.
bool built_name(Scan* S, u32 ci, const Val& buf, char* out, u32 cap, u32 level) {
    const Analysis* a = S->a;
    u32 blk = a->insns[ci].block;
    u32 j = ci, insns = 0;
    for (u32 hop = 0; hop < MAX_BACK_BLOCKS && blk < a->block_count; ++hop) {
        const Block& b = a->blocks[blk];
        while (j > b.first_insn) {
            --j;
            if (++insns > MAX_STACK_INSNS) return false;
            if (!is_call(a->insns[j].flow)) continue;
            if (++S->path_calls > MAX_PATH_CALLS) return false;
            Val arg[8];
            u32 at = NONE;
            for (u32 k = 0; k < ARRAY_COUNT(arg); ++k) {
                arg[k] = call_arg(S, j, k);
                if (at == NONE && arg[k].kind == V_FRAME && arg[k].x == buf.x && arg[k].c == buf.c) at = k;
            }
            if (at == NONE) continue;
            for (u32 f = 0; f < 6; ++f) {
                char s[MAX_NAME];
                if (f == at || !any_str(S, arg[f], s, sizeof(s))) continue;
                if (strchr(s, '%')) {
                    if (f < at) break;                                  // log("... %s", buf) only reads it
                    return format_name(S, j, s, f, arg, ARRAY_COUNT(arg), out, cap, level);
                }
                const char* n = base_name(s);
                u32 k = 0;
                while (n[k] && file_char(n[k])) ++k;
                if (!k || n[k] || n[0] == '.' || k >= cap) continue;
                if (!level && !strchr(n, '.')) continue;                // fopen(buf, "rb")
                memcpy(out, n, k + 1);
                return true;
            }
        }
        if (b.func < a->func_count && b.start == a->funcs[b.func].start) return false;
        const u32 p = S->preds ? S->preds[blk] : NONE;
        if (p >= a->block_count) return false;
        blk = p;
        j = a->blocks[blk].first_insn + a->blocks[blk].insn_count;
    }
    return false;
}

// The library a load call names: a constant, or a path built in a stack buffer (that one only with a library
// extension: what the writing call does is inferred from its arguments).
const char* lib_name(Scan* S, u32 ci, const Val& name, bool wide) {
    if (name.kind != V_FRAME) return str_arg(S, name, wide);
    char buf[MAX_NAME];
    if (!built_name(S, ci, name, buf, sizeof(buf), 0)) return nullptr;
    static const char* const ext[] = { ".dll", ".exe", ".so", ".dylib", ".ocx", ".drv", ".asi" };
    const char* dot = strrchr(buf, '.');
    bool ok = strstr(buf, ".so.") != nullptr;
    for (const char* e : ext) ok |= dot && dot != buf && !_stricmp(dot, e);
    return ok ? keep(S, buf) : nullptr;
}

// GetModuleHandleEx: the name is the second argument (an address inside the module with ..._FLAG_FROM_ADDRESS).
const char* modex_lib(Scan* S, u32 ci, u8 kind) {
    const Val flags = call_arg(S, ci, 0);
    if (flags.kind == V_CONST && (flags.c & 4)) return nullptr;
    return lib_name(S, ci, call_arg(S, ci, 1), kind == RK_MODEX_W);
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
    if (v.kind == V_OUT) return modex_lib(S, v.x, target_kind(S, S->a->insns[v.x].target));
    if (v.kind != V_RET) return nullptr;
    const Resolver* w;
    const u8 k = callee_kind(S, v.x, &w);
    if (w || !is_lib_kind(k)) return nullptr;
    const Val name = call_arg(S, v.x, 0);
    if (name.kind == V_ARG) {
        *arg = name.x;
        *lib_mode = k == RK_LOADLIB_W ? MOD_LIB_W : MOD_LIB_A;
        return nullptr;
    }
    return lib_name(S, v.x, name, k == RK_LOADLIB_W);
}

// ---- forward tracking of a call's result -----------------------------------------------------------------

// From the instruction after `ci`, the registers holding the call's result (rax at first): the first global it is
// stored to and the first indirect call / jump through it, across a few successor blocks. True when the result
// reaches a `ret` in rax (the function hands it to its callers).
bool track_result(const Scan* S, u32 ci, Rva* slot, Rva* use) {
    const Analysis* a = S->a;
    *slot = RVA_NONE;
    *use = RVA_NONE;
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
            if (ops.store_src != 0xFF && (mask & (1u << ops.store_src)) && *slot == RVA_NONE) *slot = abs_target(S, in, ops);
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

// False when the pointer passes come to a site an earlier pass recorded.
bool take_site(Scan* S, u32 i) {
    if (!S->seen) return true;
    const bool first = !S->seen[i];
    S->seen[i] = 1;
    return first;
}

void add_module_site(Scan* S, u32 i, u8 kind) {
    if (!take_site(S, i)) return;
    const bool modex = is_modex_kind(kind);
    const char* lib = modex ? modex_lib(S, i, kind) : lib_name(S, i, call_arg(S, i, 0), kind == RK_LOADLIB_W);
    if (!lib) return;
    DynImport d = {};
    d.site = S->a->insns[i].rva;
    d.slot = RVA_NONE;
    if (modex) {                                // the handle goes to &global
        const Val out = call_arg(S, i, 2);
        if (out.kind == V_ADDR || (out.kind == V_CONST && out.c)) d.slot = val_ptr(S, out, false);
    } else {
        track_result(S, i, &d.slot, &d.use);
    }
    d.use = RVA_NONE;
    d.func = func_of(S->a, i);
    d.lib = lib;
    d.kind = DI_MODULE;
    vec_push(&S->out, d);
    if (d.slot != RVA_NONE) vec_push(&S->mods, ModGlobal{ d.slot, lib });
}

const char* joined_module(Scan* S, u32 ii, u8 reg);

// A GetProcAddress / dlsym call (or a wrapper's): a record, and a new wrapper when the name is an argument or the
// function hands the result to its callers (`return GetProcAddress(h, "X")`, also as a tail jump).
void add_proc_site(Scan* S, u32 i, u8 kind, const Resolver* w, u32 round) {
    const Analysis* a = S->a;
    const Insn& in = a->insns[i];
    if (!take_site(S, i)) return;
    const bool getter = kind == RK_GETTER || kind == RK_GETTER1;
    const Val name = w && w->name_mode != NAME_ARG ? UNK : call_arg(S, i, w ? w->name_arg : kind == RK_GETTER1 ? 0 : 1);
    u32 marg = NONE;
    u8 mmode = MOD_NONE;
    const char* lib = nullptr;
    if (w) {
        if (w->mod_mode == MOD_FIXED) lib = w->lib;
        else if (w->mod_mode == MOD_ARG) lib = module_lib(S, call_arg(S, i, w->mod_arg), &marg, &mmode);
        else if (w->mod_mode == MOD_LIB_A || w->mod_mode == MOD_LIB_W) {
            const Val v = call_arg(S, i, w->mod_arg);
            if (v.kind == V_ARG) { marg = v.x; mmode = w->mod_mode; }
            else lib = str_arg(S, v, w->mod_mode == MOD_LIB_W);
        }
    } else if (kind != RK_GETTER1) {
        ArgReg from;
        const Val m = call_arg(S, i, 0, 0, &from);
        lib = module_lib(S, m, &marg, &mmode);
        if (!lib && m.kind == V_UNK && from.at != NONE) lib = joined_module(S, from.at, from.reg);    // over a join
        if (!lib && kind == RK_GETTER && m.kind == V_ADDR) lib = str_arg(S, m, false);       // get("tier0.dll", "X")
        if (lib && kind == RK_GETTER && !symbol_like(lib)) lib = nullptr;
    }
    const u32 f = func_of(a, i);
    const bool small = f < a->func_count && a->funcs[f].insn_count <= WRAPPER_MAX_INSNS && round + 1 < MAX_ROUNDS &&
                       !wrapper_at(S, a->funcs[f].start);
    Resolver r = {};
    if (small) {
        r.func = a->funcs[f].start;
        r.kind = kind;
        r.mod_mode = lib ? (u8)MOD_FIXED : mmode;
        r.mod_arg = marg != NONE ? (u8)marg : 0;
        r.lib = lib;
        r.round = round + 1;
    }
    if (name.kind == V_ARG && small) {          // FARPROC get(const char* name): its callers name the export
        r.name_mode = NAME_ARG;
        r.name_arg = (u8)name.x;
        vec_push(&S->resolvers, r);
        return;
    }
    DynImport d = {};
    d.site = in.rva;
    d.func = f;
    d.kind = DI_PROC;
    d.lib = lib;
    d.flags = w ? (u8)DIF_WRAPPER : (u8)0;
    if (w && w->name_mode == NAME_FIXED) d.name = w->name;
    else if (w && w->name_mode == ORD_FIXED) { d.ordinal = w->ordinal; d.flags |= DIF_ORDINAL; }
    else if (const char* s = str_arg(S, name, false)) d.name = s;
    else if (name.kind == V_CONST && name.c && name.c < 0x10000 && kind == RK_GETPROC) {
        d.ordinal = (u16)name.c;
        d.flags |= DIF_ORDINAL;
    }
    if (getter && (!d.name || !symbol_like(d.name))) return;       // known by its name only: no guesses
    const bool tail = in.flow == FLOW_JMP || in.flow == FLOW_JMP_IND;
    d.slot = d.use = RVA_NONE;
    const bool returned = tail || track_result(S, i, &d.slot, &d.use);
    // `return GetProcAddress(h, "X")`: the callers get the pointer (and keep it / call it themselves).
    if (returned && small && d.slot == RVA_NONE && d.use == RVA_NONE && (d.name || (d.flags & DIF_ORDINAL))) {
        r.name_mode = d.name ? NAME_FIXED : ORD_FIXED;
        r.name = d.name;
        r.ordinal = d.ordinal;
        vec_push(&S->resolvers, r);
    }
    vec_push(&S->out, d);
}

// ---- pointer tables --------------------------------------------------------------------------------------

struct Sources {                        // what a register can hold: one address and / or null
    Rva addr;
    bool bad;
    u32 left;                           // MAX_SOURCES budget
    Val* vals;                          // optional: the values themselves (null left out, call results included)
    u32 nvals, cap;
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

// All definitions of `reg` reaching instruction `ii`, through every predecessor and conditional moves.
void sources(const Scan* S, u32 ii, u8 reg, u32 depth, Sources* r) {
    const Analysis* a = S->a;
    const u32 f = func_of(a, ii);
    if (depth > MAX_DEPTH || reg >= 16 || f >= a->func_count) { r->bad = true; return; }
    const Func& fn = a->funcs[f];
    struct Item { u32 blk, end; };
    Item work[64];
    u32 seen[64];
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
            const bool cmov = d.in.meta.category == ZYDIS_CATEGORY_CMOV;
            const bool from_reg = d.in.operand_count_visible == 2 && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER;
            if (cmov && from_reg && moves_null(S, j, d, gpr_of(S, d.op[1].reg.value))) continue;
            if (from_reg && (cmov || d.in.mnemonic == ZYDIS_MNEMONIC_MOV)) sources(S, j, gpr_of(S, d.op[1].reg.value), depth + 1, r);
            else if (cmov) r->bad = true;
            else add_source(S, r, written_value(S, j, reg, depth));
            found = !cmov;                  // a conditional move may also leave the value there was
        }
        if (found || r->bad) continue;
        bool any = false;
        for (u32 p = fn.first_block; p < fn.first_block + fn.block_count; ++p)
            for (u32 e = 0; e < a->blocks[p].edge_count; ++e) {
                if (a->edges[a->blocks[p].first_edge + e].to != it.blk) continue;
                any = true;
                bool dup = false;
                for (u32 k = 0; k < nseen; ++k) dup |= seen[k] == p;
                if (dup) continue;
                if (nseen == ARRAY_COUNT(seen) || nwork == ARRAY_COUNT(work)) { r->bad = true; continue; }
                seen[nseen++] = p;
                work[nwork++] = Item{ p, a->blocks[p].first_insn + a->blocks[p].insn_count };
            }
        if (!any || b.start == fn.start) r->bad = true;        // an argument
    }
}

// Library of a handle that reaches instruction `ii` in `reg` from several definitions (`h = GetModuleHandle("x");
// if (!h) h = LoadLibrary("x");`): the one library they all name. Null paths (a failed load) don't count.
const char* joined_module(Scan* S, u32 ii, u8 reg) {
    Val vals[8];
    Sources r = { RVA_NONE, false, MAX_SOURCES, vals, 0, ARRAY_COUNT(vals) };
    sources(S, ii, reg, 0, &r);
    if (r.bad) return nullptr;
    const char* lib = nullptr;
    for (u32 i = 0; i < r.nvals; ++i) {
        u32 arg;
        u8 mode;
        const char* l = module_lib(S, vals[i], &arg, &mode);
        if (!l || (lib && _stricmp(l, lib))) return nullptr;
        lib = l;
    }
    return lib;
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

// ---- FNV-1a export hashes --------------------------------------------------------------------------------

struct DictName {
    const char* name;
    const char* lib;
};

struct Dict {
    Arena arena;
    DictName* names; u32 name_count;
    const char** mods; u32 mod_count;       // module names in the spellings the loader / programs use
};

Dict g_dict;
INIT_ONCE g_dict_once = INIT_ONCE_STATIC_INIT;

// System DLLs whose exports API hashing usually looks up (local System32 only; never the network).
const wchar_t* const DICT_DLLS[] = {
    L"ntdll.dll", L"kernel32.dll", L"kernelbase.dll", L"user32.dll", L"gdi32.dll", L"advapi32.dll", L"shell32.dll",
    L"ole32.dll", L"oleaut32.dll", L"combase.dll", L"ws2_32.dll", L"wininet.dll", L"winhttp.dll", L"crypt32.dll",
    L"bcrypt.dll", L"ncrypt.dll", L"msvcrt.dll", L"ucrtbase.dll", L"shlwapi.dll", L"psapi.dll", L"dbghelp.dll",
    L"iphlpapi.dll", L"secur32.dll", L"sechost.dll", L"rpcrt4.dll", L"urlmon.dll", L"version.dll", L"winmm.dll",
    L"netapi32.dll", L"userenv.dll", L"wtsapi32.dll", L"dnsapi.dll", L"mpr.dll", L"setupapi.dll", L"cfgmgr32.dll",
    L"win32u.dll", L"d3d11.dll", L"dxgi.dll", L"comctl32.dll", L"comdlg32.dll", L"imm32.dll", L"wintrust.dll",
};

BOOL CALLBACK dict_build(PINIT_ONCE, PVOID, PVOID*) {
    if (!arena_init(&g_dict.arena, 256 * MiB)) return TRUE;
    wchar_t dir[MAX_PATH];
    if (!GetSystemDirectoryW(dir, MAX_PATH)) return TRUE;
    Vec<DictName> v = {};
    Vec<const char*> mods = {};
    for (const wchar_t* dll : DICT_DLLS) {
        char lib8[64];
        utf8_from_wide(lib8, sizeof(lib8), dll);
        const char* lib = arena_strdup(&g_dict.arena, lib8, strlen(lib8));
        // Loader spellings: as listed, upper case (KERNEL32.DLL), and without ".dll" (lazy_importer's forwarded()).
        char up[64], stem[64];
        u32 n = 0;
        for (; lib8[n] && n + 1 < sizeof(up); ++n) up[n] = (char)(lib8[n] >= 'a' && lib8[n] <= 'z' ? lib8[n] - 32 : lib8[n]);
        up[n] = 0;
        const char* dot = strrchr(lib8, '.');
        snprintf(stem, sizeof(stem), "%.*s", dot ? (int)(dot - lib8) : (int)strlen(lib8), lib8);
        vec_push(&mods, lib);
        vec_push(&mods, (const char*)arena_strdup(&g_dict.arena, up, strlen(up)));
        vec_push(&mods, (const char*)arena_strdup(&g_dict.arena, stem, strlen(stem)));
        wchar_t path[MAX_PATH];
        _snwprintf_s(path, ARRAY_COUNT(path), _TRUNCATE, L"%s\\%s", dir, dll);
        MappedFile f = {};
        if (!file_map(&f, path)) continue;
        Image img;
        char err[256];
        if (image_load(&img, &g_dict.arena, f.data, f.size, nullptr, err, sizeof(err))) {
            for (u32 i = 0; i < img.export_count; ++i)
                if (img.exports[i].name && img.exports[i].name[0])
                    vec_push(&v, DictName{ arena_strdup(&g_dict.arena, img.exports[i].name, strlen(img.exports[i].name)), lib });
            image_free(&img);
        }
        file_unmap(&f);
    }
    // One entry per name (the first DLL listing it wins: kernel32 before its kernelbase forwards).
    if (v.count) {
        qsort(v.data, v.count, sizeof(DictName), [](const void* x, const void* y) {
            const int c = strcmp(((const DictName*)x)->name, ((const DictName*)y)->name);
            if (c) return c;
            return ((const DictName*)x)->lib < ((const DictName*)y)->lib ? -1 : 1;   // stable enough: arena order = list order
        });
        u32 n = 0;
        for (u32 i = 0; i < v.count; ++i)
            if (!n || strcmp(v.data[n - 1].name, v.data[i].name)) v.data[n++] = v.data[i];
        g_dict.names = arena_push_array<DictName>(&g_dict.arena, n);
        if (g_dict.names) { memcpy(g_dict.names, v.data, (size_t)n * sizeof(DictName)); g_dict.name_count = n; }
    }
    g_dict.mods = arena_push_array<const char*>(&g_dict.arena, mods.count ? mods.count : 1);
    if (g_dict.mods) { memcpy(g_dict.mods, mods.data, (size_t)mods.count * sizeof(const char*)); g_dict.mod_count = mods.count; }
    vec_free(&v);
    vec_free(&mods);
    return TRUE;
}

const Dict* dict() {
    InitOnceExecuteOnce(&g_dict_once, dict_build, nullptr, nullptr);
    return &g_dict;
}

bool x86_code(const Scan* S, Rva rva) { return !S->vm || !an_is_vm_code(S->a, rva); }

bool has_fnv_prime(const Scan* S, const Insn& in) {
    if (in.mnemonic != ZYDIS_MNEMONIC_IMUL || !x86_code(S, in.rva)) return false;
    const u32 n = avail_at(S->img, in.rva);
    u64 v[4];
    const u32 k = n ? x86_imm_values(S->img->arch, S->img->mem + in.rva, n, v, 4) : 0;
    for (u32 i = 0; i < k; ++i)
        if ((u32)v[i] == FNV1A_PRIME) return true;
    return false;
}

struct HashCand {
    u32 hash;
    u32 rec;                            // index into S->out
};

// The FNV hash records (`cmp reg32, imm32` in hash functions) and, from a dictionary, their names.
void scan_hashes(Scan* S) {
    Analysis* a = S->a;
    u8* fnv = (u8*)calloc(a->func_count ? a->func_count : 1, 1);
    if (!fnv) return;
    u32 nfnv = 0;
    for (u32 i = 0; i < a->insn_count; ++i)
        if (has_fnv_prime(S, a->insns[i])) {
            const u32 f = func_of(a, i);
            if (f < a->func_count && !fnv[f]) { fnv[f] = 1; ++nfnv; }
        }
    if (!nfnv) { free(fnv); return; }
    const u32 first_rec = S->out.count;
    for (u32 f = 0; f < a->func_count; ++f) {
        if (!fnv[f]) continue;
        const Func& fn = a->funcs[f];
        for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                const Insn& in = a->insns[i];
                if (in.mnemonic != ZYDIS_MNEMONIC_CMP) continue;
                Dec d;
                if (!decode(S, in.rva, &d) || d.in.operand_count_visible < 2) continue;
                if (d.op[0].type != ZYDIS_OPERAND_TYPE_REGISTER || d.op[0].size != 32 || d.op[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
                    continue;
                const u32 h = (u32)d.op[1].imm.value.u;
                if (h <= 0xFFFF || h >= 0xFFFF0000u) continue;      // small / negative bounds, not a hash
                DynImport r = {};
                r.site = in.rva;
                r.func = f;
                r.kind = DI_HASH;
                r.hash = h;
                // The resolved address: the first indirect call / global store on the forward path.
                r.slot = r.use = RVA_NONE;
                u32 nb = 0;
                for (u32 j = i + 1, blk2 = in.block; j < a->insn_count && nb < MAX_FWD_BLOCKS && j < i + MAX_FWD_INSNS; ++j) {
                    const Insn& t = a->insns[j];
                    if (t.block != blk2) {
                        if (a->blocks[t.block].func != f) break;
                        blk2 = t.block;
                        ++nb;
                    }
                    X86RegOps ops;
                    if (!reg_ops(S, t, &ops)) break;
                    if (ops.call_reg != 0xFF || guard_dispatch(S, t)) { r.use = t.rva; break; }
                    if (ops.store_src != 0xFF && abs_target(S, t, ops) != RVA_NONE) { r.slot = abs_target(S, t, ops); break; }
                    if (is_call(t.flow) || t.flow == FLOW_RET) break;
                }
                vec_push(&S->out, r);
            }
        }
    }
    free(fnv);
    if (S->out.count == first_rec) return;
    // Bases per function, then crack: for each distinct basis, hash the dictionary once against the hashes of the
    // functions that have that basis.
    struct BasisRec { u32 basis; u32 rec; };
    Vec<BasisRec> br = {};
    u32 last_func = NONE;
    u32 bases[32];
    u32 nb = 0;
    for (u32 r = first_rec; r < S->out.count; ++r) {
        const DynImport& d = S->out.data[r];
        if (d.func != last_func) { nb = dyn_hash_bases(a, d.func, bases, ARRAY_COUNT(bases)); last_func = d.func; }
        for (u32 k = 0; k < nb; ++k) vec_push(&br, BasisRec{ bases[k], r });
    }
    if (br.count > 1) {
        BasisRec* tmp = (BasisRec*)malloc((size_t)br.count * sizeof(BasisRec));
        if (tmp) radix_sort(br.data, tmp, br.count, [](const BasisRec& x) { return ((u64)x.basis << 32) | x.rec; });
        free(tmp);
    }
    const Dict* D = dict();
    Vec<HashCand> cands = {};
    for (u32 s = 0; s < br.count;) {
        u32 e = s;
        while (e < br.count && br.data[e].basis == br.data[s].basis) ++e;
        const u32 basis = br.data[s].basis;
        cands.count = 0;
        for (u32 k = s; k < e; ++k)
            if (!S->out.data[br.data[k].rec].name && !S->out.data[br.data[k].rec].lib)
                vec_push(&cands, HashCand{ S->out.data[br.data[k].rec].hash, br.data[k].rec });
        s = e;
        if (!cands.count) continue;
        if (cands.count > 1) {
            HashCand* tmp = (HashCand*)malloc((size_t)cands.count * sizeof(HashCand));
            if (tmp) radix_sort(cands.data, tmp, cands.count, [](const HashCand& c) { return c.hash; });
            free(tmp);
        }
        auto find = [&](u32 h) -> u32 {
            u32 lo = 0, hi = cands.count;
            while (lo < hi) {
                const u32 mid = (lo + hi) / 2;
                if (cands.data[mid].hash < h) lo = mid + 1;
                else hi = mid;
            }
            return lo < cands.count && cands.data[lo].hash == h ? lo : NONE;
        };
        auto hit = [&](u32 h, const char* name, const char* lib, u8 flags) {
            for (u32 c = find(h); c != NONE && c < cands.count && cands.data[c].hash == h; ++c) {
                DynImport& d = S->out.data[cands.data[c].rec];
                if (d.name || d.lib) continue;
                d.name = name ? keep(S, name) : nullptr;
                d.lib = lib ? keep(S, lib) : nullptr;
                d.basis = basis;
                d.flags |= flags | (basis == FNV1A_BASIS ? (u8)DIF_STD_BASIS : (u8)0);
            }
        };
        for (u32 pass = 0; pass < 2; ++pass) {
            const bool nocase = pass == 1;
            for (u32 n = 0; n < D->name_count; ++n)
                hit(dyn_fnv1a(D->names[n].name, basis, nocase), D->names[n].name, D->names[n].lib, nocase ? (u8)DIF_NOCASE : (u8)0);
            for (u32 m = 0; m < D->mod_count; ++m)
                hit(dyn_fnv1a(D->mods[m], basis, nocase), nullptr, D->mods[m], (u8)(DIF_MODULE_HASH | (nocase ? DIF_NOCASE : 0)));
        }
    }
    vec_free(&cands);
    vec_free(&br);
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

u32 dyn_hash_bases(const Analysis* a, u32 func, u32* out, u32 max) {
    u32 n = 0;
    auto add = [&](u32 v) {
        for (u32 i = 0; i < n; ++i)
            if (out[i] == v) return;
        if (n < max) out[n++] = v;
    };
    add(FNV1A_BASIS);
    if (func >= a->func_count) return n;
    const Image* img = &a->prog->img;
    ZydisDecoder dec;
    zyd_decoder(&dec, img->arch);
    const Func& fn = a->funcs[func];
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            if (in.mnemonic != ZYDIS_MNEMONIC_MOV && in.mnemonic != ZYDIS_MNEMONIC_XOR) continue;
            const u32 left = avail_at(img, in.rva);
            ZydisDecodedInstruction zi;
            ZydisDecodedOperand op[ZYDIS_MAX_OPERAND_COUNT];
            if (!left || !ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, img->mem + in.rva, left, &zi, op))) continue;
            if (zi.operand_count_visible < 2 || op[0].type != ZYDIS_OPERAND_TYPE_REGISTER || op[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
                continue;
            const u32 v = (u32)op[1].imm.value.u;
            if (v > 0xFFFF && v != FNV1A_PRIME) add(v);
        }
    }
    return n;
}

// ---- passes ----------------------------------------------------------------------------------------------

namespace {

// One sweep classifies the calls / jumps: to a resolver, or to a function start (a wrapper candidate).
void sweep_calls(const Scan* S, Vec<DynSite>* sites, Vec<u32>* direct) {
    const Analysis* a = S->a;
    for (u32 i = 0; i < a->insn_count; ++i) {
        const Insn& in = a->insns[i];
        if (!is_call(in.flow) && in.flow != FLOW_JMP && in.flow != FLOW_JMP_IND) continue;
        if (!x86_code(S, in.rva)) continue;
        const Resolver* w;
        const u8 k = callee_kind(S, i, &w);
        if (k) vec_push(sites, DynSite{ i, k });
        else if (in.target != RVA_NONE && direct_flow(a, in) && func_start(a, in.target)) vec_push(direct, i);
    }
}

// 1. library loads (and the globals their handles go to), 2. lookups, then the lookups through wrappers.
void process_sites(Scan* S, const Vec<DynSite>& sites, const Vec<u32>& direct) {
    const Analysis* a = S->a;
    for (u32 s = 0; s < sites.count; ++s)
        if ((is_lib_kind(sites.data[s].kind) || is_modex_kind(sites.data[s].kind)) && is_call(a->insns[sites.data[s].insn].flow))
            add_module_site(S, sites.data[s].insn, sites.data[s].kind);
    if (S->mods.count > 1) {
        ModGlobal* tmp = (ModGlobal*)malloc((size_t)S->mods.count * sizeof(ModGlobal));
        if (tmp) radix_sort(S->mods.data, tmp, S->mods.count, [](const ModGlobal& m) { return m.rva; });
        free(tmp);
    }
    for (u32 s = 0; s < sites.count; ++s)
        if (sites.data[s].kind == RK_TABLE) add_table_site(S, sites.data[s].insn);
    for (u32 s = 0; s < sites.count; ++s)
        if (is_proc_kind(sites.data[s].kind)) add_proc_site(S, sites.data[s].insn, sites.data[s].kind, nullptr, 0);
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
        if (d.slot != RVA_NONE && !target_kind(S, d.slot)) vec_push(&S->targets, Target{ d.slot, k });
        if (d.kind == DI_PROC && !(d.flags & DIF_TABLE)) vec_push(&S->ptr_sites, Target{ d.site, k });       // `site` returns the pointer
        if (d.use != RVA_NONE) vec_push(&S->ptr_sites, Target{ d.use, k });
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
    vec_free(&S.resolvers);
    vec_free(&S.targets);
    if (S.out.count > 1) {
        // site order, one record per site (a lookup is a call, a hash site a cmp: they don't share sites), except a
        // table's entries behind it
        qsort(S.out.data, S.out.count, sizeof(DynImport), [](const void* x, const void* y) {
            const DynImport &p = *(const DynImport*)x, &q = *(const DynImport*)y;
            if (p.site != q.site) return p.site < q.site ? -1 : 1;
            const int tp = (p.flags & DIF_TABLE) != 0, tq = (q.flags & DIF_TABLE) != 0;
            if (tp != tq) return tp - tq;
            return p.slot < q.slot ? -1 : p.slot > q.slot;
        });
        u32 n = 0;
        for (u32 i = 0; i < S.out.count; ++i)
            if (!n || S.out.data[n - 1].site != S.out.data[i].site || (S.out.data[i].flags & DIF_TABLE)) S.out.data[n++] = S.out.data[i];
        S.out.count = n;
    }
    if (S.out.count) {
        a->dynimports = arena_push_array<DynImport>(&a->arena, S.out.count);
        if (!a->dynimports) { vec_free(&S.out); return false; }
        memcpy(a->dynimports, S.out.data, (size_t)S.out.count * sizeof(DynImport));
        a->dynimport_count = S.out.count;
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
    if (slot == RVA_NONE) return nullptr;
    for (u32 i = 0; i < a->dynimport_count; ++i)
        if (a->dynimports[i].slot == slot && (a->dynimports[i].name || a->dynimports[i].kind == DI_MODULE)) return &a->dynimports[i];
    return nullptr;
}

const DynImport* an_dynimport_use(const Analysis* a, Rva use) {
    if (use == RVA_NONE) return nullptr;
    for (u32 i = 0; i < a->dynimport_count; ++i)
        if (a->dynimports[i].use == use && a->dynimports[i].name) return &a->dynimports[i];
    return nullptr;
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
    const char* lib = d->lib ? d->lib : "";
    const char* bang = d->lib ? "!" : "";
    if (d->kind == DI_MODULE || (d->flags & DIF_MODULE_HASH)) snprintf(buf, cap, "%s", lib[0] ? lib : "?");
    else if (d->kind == DI_TABLE) snprintf(buf, cap, "%s (%u functions)", lib, d->hash);
    else if (d->name) snprintf(buf, cap, "%s%s%s", lib, bang, d->name);
    else if (d->flags & DIF_ORDINAL) snprintf(buf, cap, "%s%s#%u", lib, bang, d->ordinal);
    else if (d->kind == DI_HASH) snprintf(buf, cap, "hash 0x%08X", d->hash);
    else snprintf(buf, cap, "%s%s?", lib, bang);
    return buf;
}
