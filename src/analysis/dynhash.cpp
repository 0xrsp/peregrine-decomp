// Export lookups by FNV-1a hash (dynimport.h DI_HASH): lazy_importer and similar PEB walkers, whatever the compiler
// made of them (DESIGN.md §6.5).
//   Hash functions: a function with `imul x, 0x01000193` (FNV prime), and two levels of callers of small ones
//   (unoptimised builds keep hash_single() / hash() apart and compare in get()) - only those that walk exports
//   (read e_lfanew and the export directory entry) or modules (read the PEB), themselves or through what they call.
//   Constants: in the hash loop's function every 32-bit immediate is a hash candidate and the moved ones are bases;
//   elsewhere compares and offset:hash pairs (both halves of a 64-bit immediate, `push basis; push hash`), plus the
//   standard basis 0x811C9DC5. A constant H is cracked when FNV-1a(name, basis) is H, or H * prime (gcc compares
//   `x == H * prime^-1` instead of `x * prime == H`); four bases are hashed at a time. A `cmp` against a constant is a
//   record even uncracked (a project may crack it); other constants only when cracked.
//   Where the export goes: the path taken when the hash matches (the jz / jnz after the compare, found through the
//   registers / stack slots / calls the constant flows into when it is no `cmp` operand) computes the export's address
//   from its ordinal (a 16-bit table load, or the return value of the first call there); that value is followed
//   forwards through registers, stack slots and globals, and back to callers when it is returned, to the first indirect
//   call through it (`use`) and the first global it is stored in (`slot`).
#include "analysis/dynimport.h"
#include "analysis/dynimport_internal.h"
#include "arch/zyd.h"
#include "core/file.h"
#include "core/sort.h"
#include <smmintrin.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_FUNC_CONSTS = 64;     // constants of one function taken as bases
constexpr u32 MAX_BASES_ALL = 512;      // distinct bases hashed against the dictionary, per image
constexpr u32 MAX_HELPER_INSNS = 400;   // a hash helper whose callers count as hash functions is small
constexpr u32 MAX_HELPER_CALLERS = 256;
constexpr u32 MAX_WALK_BLOCKS = 96;     // forward walks
constexpr u32 MAX_WALK_INSNS = 3000;
constexpr u32 MAX_SLOTS = 12;
constexpr u32 MAX_RET_DEPTH = 5;        // returned to callers, and their callers (unoptimised wrappers)
constexpr u32 MAX_RET_CALLERS = 4;

// ---- dictionary of System32 export names ---------------------------------------------------------------------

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

// The export names of a PE file (only its headers, section table and export directory are read; bounds-checked).
template <class Fn> void pe_export_names(const u8* p, u64 size, Fn fn) {
    auto rd16 = [&](u64 at) -> u32 { return at + 2 <= size ? (u32)p[at] | (u32)p[at + 1] << 8 : 0; };
    auto rd32 = [&](u64 at) -> u32 { return at + 4 <= size ? rd16(at) | rd16(at + 2) << 16 : 0; };
    const u64 nt = rd32(0x3C);
    if (rd32(nt) != 0x4550) return;
    const u32 nsec = rd16(nt + 6), opt_size = rd16(nt + 20);
    const u64 opt = nt + 24, sec = opt + opt_size;
    const u32 exp_rva = rd32(opt + (rd16(opt) == 0x20B ? 112 : 96));
    auto file_off = [&](u32 rva) -> u64 {
        for (u32 i = 0; i < nsec && i < 96; ++i) {
            const u64 s = sec + 40ull * i;
            const u32 va = rd32(s + 12), vsz = rd32(s + 8), raw = rd32(s + 20), rsz = rd32(s + 16);
            if (rva >= va && rva - va < (vsz > rsz ? vsz : rsz)) return (u64)raw + (rva - va);
        }
        return ~0ull;
    };
    const u64 ed = file_off(exp_rva);
    if (!exp_rva || ed >= size) return;
    const u32 n = rd32(ed + 24);
    const u64 names = file_off(rd32(ed + 32));
    for (u32 i = 0; i < n && i < 65536 && names < size; ++i) {
        const u64 s = file_off(rd32(names + 4ull * i));
        u32 len = 0;
        while (s + len < size && len < 255 && p[s + len]) ++len;
        if (len && s + len < size && !p[s + len]) fn((const char*)p + s, len);
    }
}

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
        pe_export_names(f.data, f.size, [&](const char* name, u32 len) {
            vec_push(&v, DictName{ arena_strdup(&g_dict.arena, name, len), lib });
        });
        file_unmap(&f);
    }
    // One entry per name (the first DLL listing it wins: kernel32 before its kernelbase forwards).
    u32 cap = 1;
    while (cap < 2 * v.count) cap <<= 1;
    u32* seen = v.count ? (u32*)calloc(cap, sizeof(u32)) : nullptr;      // open addressing: index + 1
    if (seen) {
        u32 n = 0;
        for (u32 i = 0; i < v.count; ++i) {
            u32 h = dyn_fnv1a(v.data[i].name, FNV1A_BASIS, false) & (cap - 1);
            bool dup = false;
            for (; seen[h] && !dup; h = (h + 1) & (cap - 1)) dup = !strcmp(v.data[seen[h] - 1].name, v.data[i].name);
            if (dup) continue;
            seen[h] = n + 1;                // its place after compaction (only later places are written)
            v.data[n++] = v.data[i];
        }
        free(seen);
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

// ---- decoding ------------------------------------------------------------------------------------------------

struct HDec {
    ZydisDecodedInstruction in;
    ZydisDecodedOperand op[ZYDIS_MAX_OPERAND_COUNT];
};

struct HScan {
    Analysis* a;
    const Image* img;
    bool x64;
    ZydisDecoder dec;
    u8* kind;                           // per function: HF_*
};

enum : u8 { HF_FNV = 1, HF_CALLER = 2, HF_CALLER2 = 3 };

bool hdecode(const HScan* S, Rva rva, HDec* d) {
    if (rva >= S->img->mem_size) return false;
    const u32 left = S->img->mem_size - rva;
    return ZYAN_SUCCESS(ZydisDecoderDecodeFull(&S->dec, S->img->mem + rva, left < 15 ? left : 15, &d->in, d->op));
}

u8 hgpr(const HScan* S, ZydisRegister r) {
    if (r == ZYDIS_REGISTER_NONE) return 0xFF;
    const ZydisRegister big = ZydisRegisterGetLargestEnclosing(S->dec.machine_mode, r);
    const ZydisRegisterClass cls = ZydisRegisterGetClass(big);
    if (cls != ZYDIS_REGCLASS_GPR64 && cls != ZYDIS_REGCLASS_GPR32) return 0xFF;
    const i32 id = (i32)ZydisRegisterGetId(big);
    return id >= 0 && id < 16 ? (u8)id : 0xFF;
}

bool x86_code(const HScan* S, Rva rva) { return !S->img->vm || !an_is_vm_code(S->a, rva); }

u32 hfunc_of(const Analysis* a, u32 i) { return a->blocks[a->insns[i].block].func; }

bool fnv_imul(const HScan* S, const Insn& in) {
    if (in.mnemonic != ZYDIS_MNEMONIC_IMUL || !x86_code(S, in.rva)) return false;
    const u32 n = S->img->mem_size - in.rva < 15 ? S->img->mem_size - in.rva : 15;
    u64 v[4];
    const u32 k = n ? x86_imm_values(S->img->arch, S->img->mem + in.rva, n, v, 4) : 0;
    for (u32 i = 0; i < k; ++i)
        if ((u32)v[i] == FNV1A_PRIME) return true;
    return false;
}

// ---- constants -----------------------------------------------------------------------------------------------

struct HConst {
    u32 insn;                           // instruction index
    u32 value;
    u32 func;
    u8 is_cmp;                          // `cmp x, imm`: a record even uncracked
    u8 cand;                            // may be a hash
    u8 basis;                           // may be a basis
};

bool hash_like(u32 v) { return v > 0xFFFF && v < 0xFFFF0000u && v != FNV1A_PRIME && v != FNV1A_BASIS; }

// `push imm32` with a hash-like value at instruction i.
bool push_const(const HScan* S, u32 i) {
    if (i >= S->a->insn_count || S->a->insns[i].mnemonic != ZYDIS_MNEMONIC_PUSH) return false;
    HDec d;
    return hdecode(S, S->a->insns[i].rva, &d) && d.op[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && hash_like((u32)d.op[0].imm.value.u);
}

// The 32-bit constants of instruction i in a function of kind fk. In the hash loop's own function every constant may
// be the hash and a moved one (register or stack slot) the basis; elsewhere only compares and offset:hash pairs count: both
// halves of a 64-bit immediate (x64 unoptimised) or `push basis; push hash` (x86 unoptimised).
u32 insn_consts(const HScan* S, u32 i, u8 fk, HConst* out) {
    const Insn& in = S->a->insns[i];
    HDec d;
    if (!hdecode(S, in.rva, &d)) return 0;
    const ZydisMnemonic m = d.in.mnemonic;
    if (m == ZYDIS_MNEMONIC_IMUL) return 0;
    u32 n = 0;
    const u32 f = hfunc_of(S->a, i);
    const bool own = fk == HF_FNV;
    for (u32 k = 0; k < d.in.operand_count_visible && n < 2; ++k) {
        const ZydisDecodedOperand& o = d.op[k];
        if (o.type != ZYDIS_OPERAND_TYPE_IMMEDIATE) continue;
        const u64 v = o.imm.value.u;
        if (o.size == 64 && (v >> 32) && (v >> 32) != 0xFFFFFFFFu) {
            const u32 hi = (u32)(v >> 32);          // 0xCCCCCCCCCCCCCCCD: a division constant, a repeated pattern
            if (((hi >> 4) | (hi << 28)) == hi || ((hi >> 8) | (hi << 24)) == hi) continue;
            if (hash_like((u32)v)) out[n++] = HConst{ i, (u32)v, f, 0, 1, 0 };
            if (hash_like((u32)(v >> 32)) && n < 2) out[n++] = HConst{ i, (u32)(v >> 32), f, 0, 0, 1 };
            continue;
        }
        if (!hash_like((u32)v)) continue;
        const bool cmp = m == ZYDIS_MNEMONIC_CMP;
        const bool next_push = m == ZYDIS_MNEMONIC_PUSH && push_const(S, i + 1) && S->a->insns[i + 1].rva == in.rva + in.len;
        const bool prev_push = m == ZYDIS_MNEMONIC_PUSH && i > 0 && push_const(S, i - 1) &&
                               S->a->insns[i - 1].rva + S->a->insns[i - 1].len == in.rva;
        const bool moved = m == ZYDIS_MNEMONIC_MOV || (m == ZYDIS_MNEMONIC_XOR && d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER);
        const bool cand = cmp || own || prev_push;
        const bool basis = (own && moved) || next_push;
        if (cand || basis) out[n++] = HConst{ i, (u32)v, f, (u8)cmp, (u8)cand, (u8)basis };
    }
    return n;
}

// ---- following values forwards -------------------------------------------------------------------------------

struct HSlot {
    u8 base;                            // 4: rsp / esp (offset from the walk's stack pointer), 5: rbp / ebp, 0xFE: global
    i64 off;
};

struct HState {
    u16 regs;
    u8 nslots;
    bool started;
    bool pending;                       // a pushed / argument constant: the next call's result is derived from it
    bool esp_known;
    i64 esp;                            // stack pointer relative to the walk's start
    i64 pushed;                         // bytes pushed since the last call (x86 stdcall callees pop them)
    HSlot slots[MAX_SLOTS];
    // Unoptimised code keeps pointers in stack slots: the slot each register was loaded from (base 0xFF: none), and
    // the locations written through such a pointer (`*ref = value` in one place, `return *ref` in another).
    HSlot origin[16];
    u8 nind;
    struct { HSlot org; i64 disp; } ind[4];
};

bool ind_has(const HState& s, const HSlot& org, i64 disp) {
    for (u32 i = 0; i < s.nind; ++i)
        if (s.ind[i].org.base == org.base && s.ind[i].org.off == org.off && s.ind[i].disp == disp) return true;
    return false;
}

void ind_set(HState* s, const HSlot& org, i64 disp, bool on) {
    for (u32 i = 0; i < s->nind; ++i)
        if (s->ind[i].org.base == org.base && s->ind[i].org.off == org.off && s->ind[i].disp == disp) {
            if (!on) s->ind[i] = s->ind[--s->nind];
            return;
        }
    if (on && s->nind < ARRAY_COUNT(s->ind)) {
        s->ind[s->nind].org = org;
        s->ind[s->nind++].disp = disp;
    }
}

void clear_origins(HState* s, u16 regs) {
    for (u32 r = 0; r < 16; ++r)
        if (regs & (1u << r)) s->origin[r].base = 0xFF;
}

bool slot_has(const HState& s, u8 base, i64 off) {
    for (u32 i = 0; i < s.nslots; ++i)
        if (s.slots[i].base == base && s.slots[i].off == off) return true;
    return false;
}

void slot_set(HState* s, u8 base, i64 off, bool on) {
    for (u32 i = 0; i < s->nslots; ++i)
        if (s->slots[i].base == base && s->slots[i].off == off) {
            if (!on) s->slots[i] = s->slots[--s->nslots];
            return;
        }
    if (on && s->nslots < MAX_SLOTS) s->slots[s->nslots++] = HSlot{ base, off };
}

u16 caller_saved(const HScan* S) { return S->x64 ? (u16)0x0F07 : (u16)0x0007; }

// What a walk looks for.
enum WalkMode : u8 {
    WALK_CMP,                           // the compare of a constant: stops at the first jz / jnz after `cmp` reading it
    WALK_USE,                           // the matched export: its global and the first call through it
};

struct WalkOut {
    u32 cmp_insn;                       // WALK_CMP: the conditional jump
    Rva use, slot;
    bool returned;
};

struct Mem {
    u8 kind;                            // 0 none, 1 stack slot, 2 global, 3 other
    u8 base;
    i64 off;
    Rva global;
    u16 addr_regs;                      // registers in the address (kind 3: a derived load / store)
    bool ind;                           // kind 3 through a pointer loaded from a stack slot: org + disp
    HSlot org;
    i64 disp;
};

Mem mem_of(const HScan* S, const Insn& in, const ZydisDecodedOperand& o, const HState& st) {
    Mem m = {};
    m.kind = 3;
    const u8 b = hgpr(S, o.mem.base), x = hgpr(S, o.mem.index);
    if (b != 0xFF) m.addr_regs |= (u16)(1u << b);
    if (x != 0xFF) m.addr_regs |= (u16)(1u << x);
    if (b < 16 && x == 0xFF && st.origin[b].base != 0xFF) {
        m.ind = true;
        m.org = st.origin[b];
        m.disp = o.mem.disp.value;
    }
    if (o.mem.segment == ZYDIS_REGISTER_FS || o.mem.segment == ZYDIS_REGISTER_GS) return m;
    if (o.mem.base == ZYDIS_REGISTER_RIP || (b == 0xFF && x == 0xFF)) {
        const Rva t = in.target != RVA_NONE ? in.target : S->x64 ? RVA_NONE : image_rva(S->img, (u64)(u32)o.mem.disp.value);
        if (t != RVA_NONE) { m.kind = 2; m.global = t; }
        return m;
    }
    if (x == 0xFF && b == 4 && st.esp_known) { m.kind = 1; m.base = 4; m.off = st.esp + o.mem.disp.value; }
    else if (x == 0xFF && b == 5) { m.kind = 1; m.base = 5; m.off = o.mem.disp.value; }
    return m;
}

bool is_jz(ZydisMnemonic m) { return m == ZYDIS_MNEMONIC_JZ || m == ZYDIS_MNEMONIC_JNZ; }

// One instruction of a walk. Returns false when the walk stops on this path.
bool walk_insn(const HScan* S, WalkMode mode, u32 i, HState* st, WalkOut* out, bool* done) {
    const Analysis* a = S->a;
    const Insn& in = a->insns[i];
    HDec d;
    if (!hdecode(S, in.rva, &d)) return false;
    const ZydisMnemonic mn = d.in.mnemonic;
    u16 rd = 0, wr = 0;
    bool mem_read_tainted = false, derived = false;
    Mem wmem = {};
    HSlot load_slot = { 0xFF, 0 };          // `mov reg, [stack slot]` of a pointer-sized value
    for (u32 k = 0; k < d.in.operand_count; ++k) {
        const ZydisDecodedOperand& o = d.op[k];
        if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            const u8 r = hgpr(S, o.reg.value);
            if (r == 0xFF || r == 4) continue;          // the stack pointer: tracked by esp
            if (o.actions & ZYDIS_OPERAND_ACTION_MASK_READ) rd |= (u16)(1u << r);
            if (o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) wr |= (u16)(1u << r);
        } else if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            const Mem m = mem_of(S, in, o, *st);
            if (o.mem.type == ZYDIS_MEMOP_TYPE_AGEN) {     // lea: the address is the value
                rd |= m.addr_regs & (u16)~0x10;
                continue;
            }
            if (o.visibility == ZYDIS_OPERAND_VISIBILITY_HIDDEN && (mn == ZYDIS_MNEMONIC_PUSH || mn == ZYDIS_MNEMONIC_CALL ||
                                                               mn == ZYDIS_MNEMONIC_POP || mn == ZYDIS_MNEMONIC_RET))
                continue;
            if (o.actions & ZYDIS_OPERAND_ACTION_MASK_READ) {
                if (m.kind == 1 && slot_has(*st, m.base, m.off)) mem_read_tainted = true;
                if (m.kind == 2 && slot_has(*st, 0xFE, m.global)) mem_read_tainted = true;
                if (m.kind == 3 && (m.addr_regs & st->regs)) derived = true;
                if (m.ind && ind_has(*st, m.org, m.disp)) mem_read_tainted = true;
                if (m.kind == 1 && mn == ZYDIS_MNEMONIC_MOV && S->x64 == (o.size == 64)) load_slot = HSlot{ m.base, m.off };
            }
            if (o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) wmem = m;
        }
    }
    const bool zero_idiom = (mn == ZYDIS_MNEMONIC_XOR || mn == ZYDIS_MNEMONIC_SUB) && d.in.operand_count_visible == 2 &&
                            d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                            d.op[0].reg.value == d.op[1].reg.value;
    bool src = !zero_idiom && ((rd & st->regs) || mem_read_tainted || derived);
    if (mn == ZYDIS_MNEMONIC_CMP || mn == ZYDIS_MNEMONIC_TEST) {
        if (mode == WALK_CMP && mn == ZYDIS_MNEMONIC_CMP && src) {
            // the jz / jnz deciding on it, past moves that keep the flags
            const Block& b = a->blocks[in.block];
            for (u32 j = i + 1; j < b.first_insn + b.insn_count; ++j) {
                const u16 m = a->insns[j].mnemonic;
                if (is_jz((ZydisMnemonic)m)) { out->cmp_insn = j; *done = true; return false; }
                if (m != ZYDIS_MNEMONIC_MOV && m != ZYDIS_MNEMONIC_LEA && m != ZYDIS_MNEMONIC_MOVZX && m != ZYDIS_MNEMONIC_MOVSX &&
                    m != ZYDIS_MNEMONIC_MOVSXD)
                    break;
            }
        }
        return true;
    }
    // Calls: through the value (its use, also a tail jump), or anything else (results, clobbers, stack arguments).
    if (in.flow == FLOW_JMP_IND) {
        if (mode == WALK_USE && st->started && d.in.operand_count_visible >= 1) {
            const ZydisDecodedOperand& o = d.op[0];
            const u8 r = o.type == ZYDIS_OPERAND_TYPE_REGISTER ? hgpr(S, o.reg.value) : (u8)0xFF;
            if ((r != 0xFF && (st->regs & (1u << r))) || (o.type == ZYDIS_OPERAND_TYPE_MEMORY && mem_read_tainted)) {
                out->use = in.rva;
                *done = true;
            }
        }
        return false;
    }
    if (in.flow == FLOW_CALL || in.flow == FLOW_CALL_IND || in.flow == FLOW_CALL_NORET) {
        if (mode == WALK_USE && st->started) {
            const bool guard = in.target != RVA_NONE && ((S->img->guard_dispatch_slot && in.target == S->img->guard_dispatch_slot) ||
                                                         (S->img->guard_xfg_dispatch_slot && in.target == S->img->guard_xfg_dispatch_slot));
            bool through = false;
            if (guard) through = (st->regs & 1) != 0;   // CFG: the target is in rax
            else if (in.flow != FLOW_CALL && d.in.operand_count_visible >= 1) {
                const ZydisDecodedOperand& o = d.op[0];
                if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) through = hgpr(S, o.reg.value) != 0xFF && (st->regs & (1u << hgpr(S, o.reg.value)));
                else if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) through = mem_read_tainted;
            }
            if (through) { out->use = in.rva; *done = true; return false; }
        }
        const bool args = st->pending || (S->x64 && (st->regs & 0x0306));          // rcx rdx r8 r9
        st->regs &= (u16)~caller_saved(S);
        clear_origins(st, caller_saved(S));
        if (mode == WALK_CMP && args) st->regs |= 1;
        st->pending = false;
        if (mode == WALK_USE && !st->started && in.flow == FLOW_CALL) { st->started = true; st->regs |= 1; }   // address(i)
        if (!S->x64 && st->esp_known) {        // a stdcall callee pops what was pushed; `add esp, n` right after is cdecl
            const u32 nx = i + 1;
            const bool caller_pops = nx < a->insn_count && a->insns[nx].mnemonic == ZYDIS_MNEMONIC_ADD &&
                                     a->insns[nx].rva == in.rva + in.len;
            if (!caller_pops) st->esp += st->pushed;
        }
        st->pushed = 0;
        return in.flow != FLOW_CALL_NORET;
    }
    if (in.flow == FLOW_RET) {
        if (mode == WALK_USE && st->started && (st->regs & 1)) out->returned = true;
        return false;
    }
    if (mode == WALK_USE && !st->started) {     // the ordinal: a 16-bit table load (`ord_table[index]`, no stack slot)
        if (mn == ZYDIS_MNEMONIC_MOVZX && d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY && d.op[1].size == 16 && wr &&
            d.op[1].mem.index != ZYDIS_REGISTER_NONE && hgpr(S, d.op[1].mem.base) != 4) {
            st->started = true;
            st->regs |= wr;
            return true;
        }
    }
    // Stack pointer.
    if (mn == ZYDIS_MNEMONIC_PUSH) {
        st->esp -= S->x64 ? 8 : 4;
        st->pushed += S->x64 ? 8 : 4;
        const bool v = d.op[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE ? false : src;
        if (st->esp_known) slot_set(st, 4, st->esp, v);
        if (v) st->pending = true;
        return true;
    }
    if (mn == ZYDIS_MNEMONIC_POP) {
        const bool v = st->esp_known && slot_has(*st, 4, st->esp);
        st->esp += S->x64 ? 8 : 4;
        st->regs = (u16)((st->regs & ~wr) | (v ? wr : 0));
        clear_origins(st, wr);
        return true;
    }
    if (d.in.operand_count_visible >= 1 && d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && hgpr(S, d.op[0].reg.value) == 4 &&
        (d.op[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
        if ((mn == ZYDIS_MNEMONIC_SUB || mn == ZYDIS_MNEMONIC_ADD) && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
            st->esp += mn == ZYDIS_MNEMONIC_SUB ? -(i64)d.op[1].imm.value.s : (i64)d.op[1].imm.value.s;
        else {
            st->esp_known = false;
            for (u32 k = st->nslots; k-- > 0;)
                if (st->slots[k].base == 4) st->slots[k] = st->slots[--st->nslots];
        }
        return true;
    }
    // Stores.
    if (wmem.kind) {
        if (wmem.kind == 1) slot_set(st, wmem.base, wmem.off, src);
        if (wmem.ind) ind_set(st, wmem.org, wmem.disp, src);
        if (wmem.kind == 2) {
            if (src && mode == WALK_USE && out->slot == RVA_NONE) out->slot = wmem.global;
            slot_set(st, 0xFE, wmem.global, src);
        }
        if (src && mode == WALK_CMP && wmem.kind == 1 && st->esp_known && wmem.base == 4 && !S->x64) st->pending = true;
        if (!wr) return true;
    }
    st->regs = (u16)((st->regs & ~wr) | (src ? wr : 0));
    clear_origins(st, wr);
    if (load_slot.base != 0xFF && wr && !(wr & (wr - 1))) {
        u32 r = 0;
        while (!(wr & (1u << r))) ++r;
        st->origin[r] = load_slot;
    }
    return true;
}

// Walks forwards from instruction `from` (its block from there on, then successors, nearest first) with state `st`.
void walk(const HScan* S, WalkMode mode, u32 from, const HState& st0, WalkOut* out) {
    const Analysis* a = S->a;
    struct Item { u32 insn; HState st; };
    Item work[MAX_WALK_BLOCKS + 1];
    u32 head = 0, nwork = 0, nseen = 0, insns = 0;
    u32 seen[MAX_WALK_BLOCKS];
    work[nwork++] = Item{ from, st0 };
    bool done = false;
    while (head < nwork && !done) {
        Item it = work[head++];
        if (it.insn >= a->insn_count) continue;
        const u32 blk = a->insns[it.insn].block;
        const Block& b = a->blocks[blk];
        u32 i = it.insn;
        bool go = true;
        for (; i < b.first_insn + b.insn_count && go && !done; ++i) {
            if (++insns > MAX_WALK_INSNS) return;
            go = walk_insn(S, mode, i, &it.st, out, &done);
        }
        if (!go || done) continue;
        for (u32 e = 0; e < b.edge_count; ++e) {
            const u32 to = a->edges[b.first_edge + e].to;
            bool dup = false;
            for (u32 k = 0; k < nseen && !dup; ++k) dup = seen[k] == to;
            if (dup || nseen >= MAX_WALK_BLOCKS || nwork >= ARRAY_COUNT(work)) continue;
            seen[nseen++] = to;
            work[nwork++] = Item{ a->blocks[to].first_insn, it.st };
        }
    }
}

HState fresh_state() {
    HState s = {};
    s.esp_known = true;
    clear_origins(&s, 0xFFFF);
    return s;
}

// The first instruction of the path taken when the hash compare of `site` matches, NONE when there is none.
u32 match_start(const HScan* S, u32 site) {
    const Analysis* a = S->a;
    const Insn& in = a->insns[site];
    u32 jcc = NONE;
    HDec d;
    if (!hdecode(S, in.rva, &d)) return NONE;
    const ZydisMnemonic m = d.in.mnemonic;
    if (m == ZYDIS_MNEMONIC_CMP || m == ZYDIS_MNEMONIC_SUB || (m == ZYDIS_MNEMONIC_XOR && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)) {
        const Block& b = a->blocks[in.block];
        for (u32 j = site + 1; j < b.first_insn + b.insn_count && jcc == NONE; ++j) {
            const u16 n = a->insns[j].mnemonic;
            if (is_jz((ZydisMnemonic)n)) jcc = j;
            else if (n != ZYDIS_MNEMONIC_MOV && n != ZYDIS_MNEMONIC_LEA) break;
        }
        if (jcc == NONE && m != ZYDIS_MNEMONIC_CMP) return NONE;
    }
    if (jcc == NONE) {                          // a moved / pushed constant: where it is compared
        HState st = fresh_state();
        st.pending = m == ZYDIS_MNEMONIC_PUSH || (S->x64 && d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                                                  (hgpr(S, d.op[0].reg.value) == 1 || hgpr(S, d.op[0].reg.value) == 2));
        if (d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && hgpr(S, d.op[0].reg.value) < 16)
            st.regs = (u16)(1u << hgpr(S, d.op[0].reg.value));
        else if (d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            const Mem mm = mem_of(S, in, d.op[0], st);
            if (mm.kind == 1) slot_set(&st, mm.base, mm.off, true);
            if (mm.kind == 2) slot_set(&st, 0xFE, mm.global, true);
        }
        if (m == ZYDIS_MNEMONIC_PUSH) {
            st.esp -= S->x64 ? 8 : 4;
            st.pushed += S->x64 ? 8 : 4;
            slot_set(&st, 4, st.esp, true);
        }
        if (m == ZYDIS_MNEMONIC_CMP) return NONE;
        WalkOut o = { NONE, RVA_NONE, RVA_NONE, false };
        walk(S, WALK_CMP, site + 1, st, &o);
        jcc = o.cmp_insn;
        if (jcc == NONE) return NONE;
    }
    const Insn& j = a->insns[jcc];
    if (j.mnemonic == ZYDIS_MNEMONIC_JZ) return j.target != RVA_NONE ? an_insn_lower_bound(a, j.target) : NONE;
    return jcc + 1 < a->insn_count ? jcc + 1 : NONE;
}

// Where the export of a matched hash goes: `use` / `slot`, also through returns to the callers.
void follow_export(const HScan* S, u32 start, Rva* use, Rva* slot) {
    const Analysis* a = S->a;
    WalkOut o = { NONE, RVA_NONE, RVA_NONE, false };
    walk(S, WALK_USE, start, fresh_state(), &o);
    *use = o.use;
    *slot = o.slot;
    u32 func = hfunc_of(a, start);
    for (u32 depth = 0; depth < MAX_RET_DEPTH && o.returned && *use == RVA_NONE && func < a->func_count; ++depth) {
        u32 first;
        const u32 nx = an_xrefs_to(a, a->funcs[func].start, &first);
        u32 callers = 0, next_func = NONE;
        bool returned = false;
        for (u32 k = 0; k < nx && callers < MAX_RET_CALLERS && *use == RVA_NONE; ++k) {
            if (a->xrefs[first + k].kind != XREF_CALL) continue;
            const u32 ci = an_insn_lower_bound(a, a->xrefs[first + k].from);
            if (ci >= a->insn_count || a->insns[ci].rva != a->xrefs[first + k].from) continue;
            ++callers;
            HState st = fresh_state();
            st.started = true;
            st.regs = 1;
            WalkOut c = { NONE, RVA_NONE, RVA_NONE, false };
            walk(S, WALK_USE, ci + 1, st, &c);
            if (c.use != RVA_NONE) *use = c.use;
            if (*slot == RVA_NONE) *slot = c.slot;
            if (c.returned && !returned) { returned = true; next_func = hfunc_of(a, ci); }
        }
        o.returned = returned;
        func = next_func;
    }
}

const char* keep(Analysis* a, const char* s) { return s ? arena_strdup(&a->arena, s, strlen(s)) : nullptr; }

struct HashCand {
    u32 hash;                           // the value a name hash must have
    u32 rec;                            // constant index
};

struct BasisRec {
    u32 basis;
    u32 rec;
};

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
    HScan S = {};
    S.a = (Analysis*)a;
    S.img = &a->prog->img;
    S.x64 = S.img->arch == ARCH_X64;
    zyd_decoder(&S.dec, S.img->arch);
    const Func& fn = a->funcs[func];
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            HConst c[2];
            const u32 k = insn_consts(&S, i, HF_FNV, c);
            for (u32 j = 0; j < k; ++j)
                if (c[j].basis) add(c[j].value);
        }
    }
    return n;
}

namespace {

enum : u8 { EV_LFANEW = 1, EV_EXPDIR = 2, EV_PEB = 4 };
constexpr u32 MAX_EVIDENCE_INSNS = 2000;

// What function f itself reads: e_lfanew ([x+0x3C]), the export directory entry of the optional header ([x+0x78]
// PE32 / [x+0x88] PE32+), the PEB (fs:[0x30] / gs:[0x60]). Memoised in own[f] (0xFF: not yet).
u8 own_evidence(const HScan* S, u8* own, u32 f) {
    if (own[f] != 0xFF) return own[f];
    const Analysis* a = S->a;
    const Image* img = S->img;
    const Func& fn = a->funcs[f];
    u8 ev = 0;
    for (u32 b = fn.first_block; b < fn.first_block + fn.block_count && fn.insn_count <= MAX_EVIDENCE_INSNS; ++b) {
        const Block& blk = a->blocks[b];
        for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
            const Insn& in = a->insns[i];
            if (in.flow != FLOW_NONE) continue;
            const u32 n = img->mem_size - in.rva < 15 ? img->mem_size - in.rva : 15;
            X86RegOps ops;
            if (!n || !x86_reg_ops(img->arch, img->mem + in.rva, n, &ops) || ops.mem_disp <= 0) continue;
            if (ops.mem_base == 0xFF && ops.mem_index == 0xFF) {
                const u8* p = img->mem + in.rva;
                bool seg = false;
                for (u32 k = 0; k < n && k < 4 && !seg; ++k) seg = p[k] == (S->x64 ? 0x65 : 0x64);
                if (seg && ops.mem_disp == (S->x64 ? 0x60 : 0x30)) ev |= EV_PEB;
                continue;
            }
            if (ops.mem_disp == 0x3C) ev |= EV_LFANEW;
            if (ops.mem_disp == (S->x64 ? 0x88 : 0x78)) ev |= EV_EXPDIR;
        }
    }
    return own[f] = ev;
}

// Does function f, or what it calls (four levels, unoptimised accessors: get() -> enumerator -> ldr() -> peb()), walk
// exports (both header fields) or modules (the PEB)? Hash functions that don't hash something else.
bool walks_exports(const HScan* S, u8* own, u32 f) {
    const Analysis* a = S->a;
    u32 q[64], n = 0;
    q[n++] = f;
    u8 ev = 0;
    for (u32 lo = 0, depth = 0; depth <= 4 && lo < n; ++depth) {
        const u32 hi = n;
        for (u32 k = lo; k < hi; ++k) {
            ev |= own_evidence(S, own, q[k]);
            if (depth == 4) continue;
            const Func& fn = a->funcs[q[k]];
            for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b)
                for (u32 i = a->blocks[b].first_insn; i < a->blocks[b].first_insn + a->blocks[b].insn_count; ++i) {
                    const Insn& in = a->insns[i];
                    if (in.flow != FLOW_CALL || in.target == RVA_NONE || n == ARRAY_COUNT(q)) continue;
                    const u32 g = an_func_at(a, in.target);
                    bool dup = g == NONE;
                    for (u32 j = 0; j < n && !dup; ++j) dup = q[j] == g;
                    if (!dup) q[n++] = g;
                }
        }
        lo = hi;
        if ((ev & (EV_LFANEW | EV_EXPDIR)) == (EV_LFANEW | EV_EXPDIR) || (ev & EV_PEB)) return true;
    }
    return false;
}

}  // namespace

void dyn_follow_result(const Analysis* a, u32 call, Rva* use, Rva* slot) {
    *use = *slot = RVA_NONE;
    if (call + 1 >= a->insn_count || hfunc_of(a, call + 1) != hfunc_of(a, call)) return;
    HScan S = {};
    S.a = (Analysis*)a;
    S.img = &a->prog->img;
    S.x64 = S.img->arch == ARCH_X64;
    zyd_decoder(&S.dec, S.img->arch);
    HState st = fresh_state();
    st.started = true;
    st.regs = 1;
    WalkOut o = { NONE, RVA_NONE, RVA_NONE, false };
    walk(&S, WALK_USE, call + 1, st, &o);
    *use = o.use;
    *slot = o.slot;
}

bool dynhash_scan(Analysis* a, Vec<DynImport>* out) {
    HScan S = {};
    S.a = a;
    S.img = &a->prog->img;
    S.x64 = S.img->arch == ARCH_X64;
    zyd_decoder(&S.dec, S.img->arch);
    if (!a->func_count) return true;
    S.kind = (u8*)calloc(a->func_count, 1);
    if (!S.kind) return false;
    // Hash functions, then the callers of small ones.
    u32 nfnv = 0;
    for (u32 i = 0; i < a->insn_count; ++i)
        if (fnv_imul(&S, a->insns[i])) {
            const u32 f = hfunc_of(a, i);
            if (f < a->func_count && !S.kind[f]) { S.kind[f] = HF_FNV; ++nfnv; }
        }
    if (!nfnv) { free(S.kind); return true; }
    // Unoptimised: hash_single() <- hash() <- get(), so two levels of callers of small helpers.
    for (u8 level = HF_FNV; level <= HF_CALLER; ++level)
        for (u32 f = 0; f < a->func_count; ++f) {
            if (S.kind[f] != level || a->funcs[f].insn_count > (level == HF_FNV ? MAX_HELPER_INSNS : MAX_HELPER_INSNS / 4)) continue;
            u32 first;
            const u32 nx = an_xrefs_to(a, a->funcs[f].start, &first);
            u32 callers = 0;
            for (u32 k = 0; k < nx; ++k) callers += a->xrefs[first + k].kind == XREF_CALL;
            if (callers > MAX_HELPER_CALLERS) continue;     // a general string hash: its callers are no lookups
            for (u32 k = 0; k < nx; ++k) {
                if (a->xrefs[first + k].kind != XREF_CALL) continue;
                const u32 g = an_func_containing(a, a->xrefs[first + k].from);
                if (g < a->func_count && !S.kind[g]) S.kind[g] = level == HF_FNV ? HF_CALLER : HF_CALLER2;
            }
        }
    // Constants of the hash functions that walk exports or modules.
    Vec<HConst> consts = {};
    u8* own = (u8*)malloc(a->func_count);
    if (!own) { free(S.kind); return false; }
    memset(own, 0xFF, a->func_count);
    for (u32 f = 0; f < a->func_count; ++f) {
        if (!S.kind[f] || !walks_exports(&S, own, f)) continue;
        const Func& fn = a->funcs[f];
        const u32 before = consts.count;
        for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
            const Block& blk = a->blocks[b];
            for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                const u16 m = a->insns[i].mnemonic;
                if (m == ZYDIS_MNEMONIC_IMUL || is_jz((ZydisMnemonic)m) || a->insns[i].flow != FLOW_NONE) continue;
                if (!x86_code(&S, a->insns[i].rva)) continue;
                HConst c[2];
                const u32 k = insn_consts(&S, i, S.kind[f], c);
                for (u32 j = 0; j < k; ++j) vec_push(&consts, c[j]);
            }
        }
        if (consts.count - before > 4 * MAX_FUNC_CONSTS) consts.count = before;      // a table of constants, no lookups
    }
    free(own);
    // Bases per function (its basis constants + the standard one), each paired with the function's hash candidates.
    Vec<BasisRec> br = {};
    for (u32 s = 0; s < consts.count;) {
        u32 e = s;
        while (e < consts.count && consts.data[e].func == consts.data[s].func) ++e;
        u32 bases[MAX_FUNC_CONSTS];
        u32 nb = 0;
        bases[nb++] = FNV1A_BASIS;
        for (u32 k = s; k < e && nb < MAX_FUNC_CONSTS; ++k) {
            bool dup = !consts.data[k].basis;
            for (u32 j = 0; j < nb && !dup; ++j) dup = bases[j] == consts.data[k].value;
            if (!dup) bases[nb++] = consts.data[k].value;
        }
        for (u32 k = s; k < e; ++k)
            for (u32 j = 0; j < nb && consts.data[k].cand; ++j)
                if (bases[j] != consts.data[k].value) vec_push(&br, BasisRec{ bases[j], k });
        s = e;
    }
    if (br.count > 1) {
        BasisRec* tmp = (BasisRec*)malloc((size_t)br.count * sizeof(BasisRec));
        if (tmp) radix_sort(br.data, tmp, br.count, [](const BasisRec& x) { return ((u64)x.basis << 32) | x.rec; });
        free(tmp);
    }
    // Crack: the dictionary hashed with four bases at a time, each lane's hash looked up among the candidates of its
    // basis (a bitmap of all candidates first). A case-sensitive match beats a case-folded one, else the first wins.
    struct Crack { const char* name; const char* lib; u32 basis; u8 flags; };
    struct BRange { u32 basis, first, count; };
    Crack* cr = (Crack*)calloc(consts.count ? consts.count : 1, sizeof(Crack));
    Vec<HashCand> cands = {};
    Vec<BRange> ranges = {};
    for (u32 s = 0; s < br.count && ranges.count < MAX_BASES_ALL;) {
        u32 e = s;
        while (e < br.count && br.data[e].basis == br.data[s].basis) ++e;
        const u32 first = cands.count;
        for (u32 k = s; k < e; ++k) {
            const u32 v = consts.data[br.data[k].rec].value;
            vec_push(&cands, HashCand{ v, br.data[k].rec });
            vec_push(&cands, HashCand{ v * FNV1A_PRIME, br.data[k].rec });      // gcc: x == H * prime^-1
        }
        if (cands.count - first > 1) {
            HashCand* tmp = (HashCand*)malloc((size_t)(cands.count - first) * sizeof(HashCand));
            if (tmp) radix_sort(cands.data + first, tmp, cands.count - first, [](const HashCand& c) { return c.hash; });
            free(tmp);
        }
        vec_push(&ranges, BRange{ br.data[s].basis, first, cands.count - first });
        s = e;
    }
    vec_free(&br);
    u64* bloom = ranges.count ? (u64*)calloc(1024, sizeof(u64)) : nullptr;      // bit h >> 16
    if (cr && bloom) {
        for (u32 c = 0; c < cands.count; ++c) bloom[cands.data[c].hash >> 22] |= 1ull << ((cands.data[c].hash >> 16) & 63);
        const Dict* D = dict();
        auto check = [&](const BRange& r, u32 h, const char* name, const char* lib, u8 flags) {
            if (!((bloom[h >> 22] >> ((h >> 16) & 63)) & 1)) return;
            u32 lo = r.first, hi = r.first + r.count;
            while (lo < hi) {
                const u32 mid = (lo + hi) / 2;
                if (cands.data[mid].hash < h) lo = mid + 1;
                else hi = mid;
            }
            for (; lo < r.first + r.count && cands.data[lo].hash == h; ++lo) {
                Crack& k = cr[cands.data[lo].rec];
                if ((k.name || k.lib) && (!(k.flags & DIF_NOCASE) || (flags & DIF_NOCASE))) continue;
                k = Crack{ name, lib, r.basis, (u8)(flags | (r.basis == FNV1A_BASIS ? (u8)DIF_STD_BASIS : (u8)0)) };
            }
        };
        const __m128i prime = _mm_set1_epi32((int)FNV1A_PRIME);
        auto hash4 = [&](const BRange* r, u32 lanes, const char* s, const char* name, const char* lib, u8 flags) {
            __m128i h = _mm_setr_epi32((int)r[0].basis, (int)r[lanes > 1].basis, (int)r[lanes > 2 ? 2 : 0].basis,
                                       (int)r[lanes > 3 ? 3 : 0].basis);
            __m128i hn = h;
            bool upper = false;
            for (const u8* p = (const u8*)s; *p; ++p) {
                const u32 c = *p, lc = c >= 'A' && c <= 'Z' ? c | 0x20 : c;
                upper |= lc != c;
                h = _mm_mullo_epi32(_mm_xor_si128(h, _mm_set1_epi32((int)c)), prime);
                hn = _mm_mullo_epi32(_mm_xor_si128(hn, _mm_set1_epi32((int)lc)), prime);
            }
            alignas(16) u32 out[4], outn[4];
            _mm_store_si128((__m128i*)out, h);
            _mm_store_si128((__m128i*)outn, hn);
            for (u32 l = 0; l < lanes; ++l) {
                check(r[l], out[l], name, lib, flags);
                if (upper) check(r[l], outn[l], name, lib, (u8)(flags | DIF_NOCASE));
            }
        };
        for (u32 g = 0; g < ranges.count; g += 4) {
            const u32 lanes = ranges.count - g < 4 ? ranges.count - g : 4;
            for (u32 n = 0; n < D->name_count; ++n) hash4(ranges.data + g, lanes, D->names[n].name, D->names[n].name, D->names[n].lib, 0);
            for (u32 m = 0; m < D->mod_count; ++m) hash4(ranges.data + g, lanes, D->mods[m], nullptr, D->mods[m], DIF_MODULE_HASH);
        }
    }
    free(bloom);
    vec_free(&ranges);
    vec_free(&cands);
    // Records: compares always (one per instruction), other constants when cracked (one per function and value).
    for (u32 k = 0; cr && k < consts.count; ++k) {
        const HConst& c = consts.data[k];
        const Crack& x = cr[k];
        const bool cracked = x.name || x.lib;
        if (!c.cand || (!cracked && (!c.is_cmp || S.kind[c.func] != HF_FNV))) continue;
        // A moved constant once per function, and not when the function also compares against it.
        bool dup = false;
        for (u32 j = k; !c.is_cmp && j-- > 0 && !dup && consts.data[j].func == c.func;)
            dup = consts.data[j].cand && consts.data[j].value == c.value;
        for (u32 j = k + 1; !c.is_cmp && j < consts.count && !dup && consts.data[j].func == c.func; ++j)
            dup = consts.data[j].value == c.value && consts.data[j].is_cmp;
        if (dup) continue;
        DynImport r = {};
        r.site = a->insns[c.insn].rva;
        r.func = c.func;
        r.kind = DI_HASH;
        r.hash = c.value;
        r.name = keep(a, x.name);
        r.lib = keep(a, x.lib);
        r.basis = x.basis;
        r.flags = x.flags;
        r.slot = r.use = RVA_NONE;
        if (!(x.flags & DIF_MODULE_HASH)) {
            const u32 m = match_start(&S, c.insn);
            if (m != NONE) follow_export(&S, m, &r.use, &r.slot);
        }
        if (!vec_push(out, r)) { free(cr); vec_free(&consts); free(S.kind); return false; }
    }
    free(cr);
    vec_free(&consts);
    free(S.kind);
    return true;
}
