// DLL-boundary API trace (apitrace.h).
#include "emu/win/apitrace.h"
#include "emu/win/boot.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct WinApiMod {
    u64 lo, hi;
    u32 first, count;           // WinApiTrace.exports [first, first + count), sorted by rva
    u32 name;                   // module name offset in WinApiTrace.names
};

struct WinApiExport {
    u32 rva;
    u32 name;                   // offset in WinApiTrace.names, ~0u = by ordinal only
    u32 ordinal;
};

namespace {

constexpr u32 MAX_MODS = 256, MAX_EXPORTS = 65536;
constexpr u64 USER_TOP = 0x800000000000ull;

u32 add_name(WinApiTrace* t, const char* s, u32 n) {
    const u32 off = t->names.count;
    if (!vec_reserve(&t->names, t->names.count + n + 1)) return ~0u;
    memcpy(t->names.data + off, s, n);
    t->names.data[off + n] = 0;
    t->names.count += n + 1;
    return off;
}

bool rd(Emu* e, u64 va, void* out, u32 n) { return emu_mem_peek(&e->mem, va, out, n) == n; }

int cmp_export(const void* a, const void* b) {
    const u32 x = ((const WinApiExport*)a)->rva, y = ((const WinApiExport*)b)->rva;
    return x < y ? -1 : x > y;
}

// Indexes the image mapped at `base` (export directory read from guest memory, every value bounds-checked).
i32 index_module(WinApiTrace* t, u64 base) {
    if (t->mods.count >= MAX_MODS) return -1;
    WinProcess* p = t->proc;
    Emu* e = p->emu;
    u32 lfanew = 0, size_of_image = 0, exp_rva = 0, exp_size = 0;
    u16 mz = 0;
    if (!rd(e, base, &mz, 2) || mz != 0x5A4D || !rd(e, base + 0x3C, &lfanew, 4) || lfanew > 0x1000) return -1;
    if (!rd(e, base + lfanew + 0x50, &size_of_image, 4) || !size_of_image) return -1;
    rd(e, base + lfanew + 0x88, &exp_rva, 4);         // PE32+ DataDirectory[0]
    rd(e, base + lfanew + 0x8C, &exp_size, 4);
    WinApiMod m = {};
    m.lo = base;
    m.hi = base + size_of_image;
    m.first = t->exports.count;
    char modname[64] = "?";
    u64 nb;
    win_image_name_at(p, base, modname, sizeof(modname), &nb);
    m.name = add_name(t, modname, (u32)strlen(modname));
    u32 dir[10];
    if (exp_rva && exp_rva < size_of_image && rd(e, base + exp_rva, dir, sizeof(dir))) {
        const u32 nfuncs = dir[5] < MAX_EXPORTS ? dir[5] : MAX_EXPORTS, nnames = dir[6] < MAX_EXPORTS ? dir[6] : MAX_EXPORTS;
        const u32 funcs = dir[7], names = dir[8], ords = dir[9], ord_base = dir[4];
        // name of each function index first (names point at function indexes through the ordinal table)
        u32* name_of = (u32*)malloc(sizeof(u32) * (nfuncs ? nfuncs : 1));
        if (name_of) {
            for (u32 i = 0; i < nfuncs; ++i) name_of[i] = ~0u;
            for (u32 i = 0; i < nnames; ++i) {
                u32 nrva = 0;
                u16 ord = 0;
                if (!rd(e, base + names + 4ull * i, &nrva, 4) || !rd(e, base + ords + 2ull * i, &ord, 2)) continue;
                if (ord >= nfuncs || name_of[ord] != ~0u || !nrva || nrva >= size_of_image) continue;
                char s[80];
                const u32 got = emu_mem_peek(&e->mem, base + nrva, s, sizeof(s) - 1);
                s[got] = 0;
                name_of[ord] = add_name(t, s, (u32)strnlen(s, got));
            }
            for (u32 i = 0; i < nfuncs; ++i) {
                u32 rva = 0;
                if (!rd(e, base + funcs + 4ull * i, &rva, 4) || !rva || rva >= size_of_image) continue;
                if (rva >= exp_rva && rva < exp_rva + exp_size) continue;      // forwarder string
                if (!vec_push(&t->exports, WinApiExport{ rva, name_of[i], ord_base + i })) break;
            }
            free(name_of);
        }
        qsort(t->exports.data + m.first, t->exports.count - m.first, sizeof(WinApiExport), cmp_export);
    }
    m.count = t->exports.count - m.first;
    if (!vec_push(&t->mods, m)) return -1;
    return (i32)t->mods.count - 1;
}

i32 module_at(WinApiTrace* t, u64 va) {
    for (u32 i = 0; i < t->mods.count; ++i)
        if (va >= t->mods.data[i].lo && va < t->mods.data[i].hi) return (i32)i;
    EmuMemInfo mi;
    if (!emu_mem_query(&t->proc->emu->mem, va, &mi) || mi.type != EMU_MEM_IMAGE || !mi.alloc_base) return -1;
    return index_module(t, mi.alloc_base);
}

const WinApiExport* export_at(const WinApiTrace* t, const WinApiMod& m, u64 va) {
    const u32 rva = (u32)(va - m.lo);
    u32 lo = m.first, hi = m.first + m.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (t->exports.data[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < m.first + m.count && t->exports.data[lo].rva == rva ? &t->exports.data[lo] : nullptr;
}

u32 on_insn(Emu* e, u64 va, void* user) {
    WinApiTrace* t = (WinApiTrace*)user;
    if (va >= t->cur_lo && va < t->cur_hi) return EMU_HOOK_CONTINUE;
    const bool from_sample = t->cur_hi && t->cur_lo == t->sample_lo;
    const i32 mi = module_at(t, va);
    if (mi < 0) {
        t->cur = -1;
        t->cur_lo = t->cur_hi = 0;
        return EMU_HOOK_CONTINUE;
    }
    const WinApiMod m = t->mods.data[mi];
    t->cur = mi;
    t->cur_lo = m.lo;
    t->cur_hi = m.hi;
    if (t->sample_only && !from_sample) return EMU_HOOK_CONTINUE;
    const WinApiExport* ex = export_at(t, m, va);
    if (!ex) return EMU_HOOK_CONTINUE;
    ++t->total;
    if (t->calls.count >= t->limit) return EMU_HOOK_CONTINUE;
    WinApiCall* c = vec_push(&t->calls);
    if (!c) return EMU_HOOK_CONTINUE;
    WinProcess* p = t->proc;
    c->icount = e->icount;
    c->target = va;
    c->ret = 0;
    emu_mem_peek(&e->mem, e->cpu.gpr[EMU_RSP], &c->ret, 8);
    c->args[0] = e->cpu.gpr[EMU_RCX];
    c->args[1] = e->cpu.gpr[EMU_RDX];
    c->args[2] = e->cpu.gpr[EMU_R8];
    c->args[3] = e->cpu.gpr[EMU_R9];
    c->tid = p->cur < p->threads.count ? p->threads.data[p->cur].tid : 0;
    const char* mod = t->names.data + m.name;
    if (ex->name != ~0u) snprintf(c->name, sizeof(c->name), "%s!%s", mod, t->names.data + ex->name);
    else snprintf(c->name, sizeof(c->name), "%s!#%u", mod, ex->ordinal);
    return EMU_HOOK_CONTINUE;
}

}  // namespace

bool win_api_trace_start(WinProcess* p, WinApiTrace* t, u32 limit, bool sample_only) {
    t->proc = p;
    t->limit = limit;
    t->sample_only = sample_only;
    t->cur = -1;
    if (p->boot) {
        t->sample_lo = p->boot->image_base;
        t->sample_hi = p->boot->image_base + p->boot->image_info.size;
    }
    t->hook = emu_hook_code(p->emu, 0x10000, USER_TOP, on_insn, t);
    return t->hook != 0;
}

void win_api_trace_free(WinProcess* p, WinApiTrace* t) {
    if (t->hook && p && p->emu) emu_hook_code_remove(p->emu, t->hook);
    vec_free(&t->calls);
    vec_free(&t->mods);
    vec_free(&t->exports);
    vec_free(&t->names);
    *t = {};
}
