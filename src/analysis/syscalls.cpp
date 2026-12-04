// System call sites (lowlevel.h): trap instructions, the syscall number from the eax value tracked back through the
// block (and through single-predecessor blocks), and the name from the ABI's table. Windows numbers change with
// every build: ntdll / win32u stubs are named after their export, other images use the map of the local
// System32\ntdll.dll + win32u.dll (their stubs scanned once per process).
#include "analysis/lowlevel.h"
#include "analysis/apihash.h"
#include "analysis/dynimport.h"
#include "analysis/dynimport_internal.h"
#include "core/arena.h"
#include "core/file.h"
#include "core/sort.h"
#include "core/vec.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct SyscallName {
    u32 nr;
    const char* name;
};

#include "analysis/syscalls_linux.inc"

constexpr u32 MAX_TRACK_BLOCKS = 4;

const char* table_lookup(const SyscallName* t, u32 n, u32 nr) {
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (t[mid].nr < nr) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && t[lo].nr == nr ? t[lo].name : nullptr;
}

// ---- NT: number -> name from the local System32 stubs ----

struct NtMap {
    SyscallName* entries;
    u32 count;
    Arena arena;
};

NtMap g_nt;
INIT_ONCE g_nt_once = INIT_ONCE_STATIC_INIT;

bool nt_stub_number(const Image* img, Rva rva, u32* nr) {
    if (rva == RVA_NONE || rva + 8 > img->mem_size) return false;
    const u8* p = img->mem + rva;
    if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8) { memcpy(nr, p + 4, 4); return true; }   // x64
    if (p[0] == 0xB8) { memcpy(nr, p + 1, 4); return true; }                                                    // x86
    return false;
}

void nt_add_dll(Vec<SyscallName>* out, const wchar_t* dir, const wchar_t* file) {
    wchar_t path[MAX_PATH];
    _snwprintf_s(path, ARRAY_COUNT(path), _TRUNCATE, L"%s\\%s", dir, file);
    MappedFile f = {};
    if (!file_map(&f, path)) return;
    Image img;
    char err[256];
    if (image_load(&img, &g_nt.arena, f.data, f.size, nullptr, err, sizeof(err))) {
        for (u32 i = 0; i < img.export_count; ++i) {
            const Export& e = img.exports[i];
            u32 nr;
            if (!e.name || e.name[0] != 'N' || e.name[1] != 't' || !nt_stub_number(&img, e.rva, &nr)) continue;
            vec_push(out, SyscallName{ nr, arena_strdup(&g_nt.arena, e.name, strlen(e.name)) });
        }
        image_free(&img);
    }
    file_unmap(&f);
}

BOOL CALLBACK nt_build(PINIT_ONCE, PVOID, PVOID*) {
    if (!arena_init(&g_nt.arena, 256 * MiB)) return TRUE;
    wchar_t dir[MAX_PATH];
    if (!GetSystemDirectoryW(dir, MAX_PATH)) return TRUE;
    Vec<SyscallName> v = {};
    nt_add_dll(&v, dir, L"ntdll.dll");
    nt_add_dll(&v, dir, L"win32u.dll");
    if (v.count) {
        SyscallName* tmp = (SyscallName*)malloc((size_t)v.count * sizeof(SyscallName));
        if (tmp) radix_sort(v.data, tmp, v.count, [](const SyscallName& s) { return s.nr; });
        free(tmp);
        u32 n = 0;
        for (u32 i = 0; i < v.count; ++i)
            if (!n || v.data[n - 1].nr != v.data[i].nr) v.data[n++] = v.data[i];
        g_nt.entries = arena_push_array<SyscallName>(&g_nt.arena, n);
        if (g_nt.entries) { memcpy(g_nt.entries, v.data, (size_t)n * sizeof(SyscallName)); g_nt.count = n; }
    }
    vec_free(&v);
    return TRUE;
}

const char* nt_lookup(u32 nr) {
    InitOnceExecuteOnce(&g_nt_once, nt_build, nullptr, nullptr);
    return table_lookup(g_nt.entries, g_nt.count, nr);
}

// ---- sites ----

u8 trap_kind(const Image* img, Rva rva, u32 len) {
    if (rva + len > img->mem_size) return 0xFF;
    const u8* p = img->mem + rva;
    if (len == 2 && p[0] == 0x0F && p[1] == 0x05) return SCK_SYSCALL;
    if (len == 2 && p[0] == 0x0F && p[1] == 0x34) return SCK_SYSENTER;
    if (len == 2 && p[0] == 0xCD && p[1] == 0x80) return SCK_INT80;
    if (len == 2 && p[0] == 0xCD && p[1] == 0x2E) return SCK_INT2E;
    if (len == 7 && img->arch == ARCH_X86 && p[1] == 0xFF && p[2] == 0x15) {
        u32 disp;
        memcpy(&disp, p + 3, 4);
        if (p[0] == 0x65 && disp == 0x10) return SCK_VSYSCALL;     // call gs:[0x10] (i386 __kernel_vsyscall)
        if (p[0] == 0x64 && disp == 0xC0) return SCK_WOW64;        // call fs:[0xC0] (WoW64 transition)
    }
    return 0xFF;
}

bool is_xor_eax(const u8* p, u32 avail) {
    if (avail >= 3 && (p[0] & 0xF0) == 0x40) { ++p; --avail; }    // REX
    return avail >= 2 && (p[0] == 0x31 || p[0] == 0x33) && p[1] == 0xC0;
}

// eax at instruction `ii`: the last write to rax before it in the block, or in single-predecessor blocks above.
// Single predecessor of every block (NONE: none or several), built once per scan from the edges.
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

u32 eax_value(const Analysis* a, const u32* preds, u32 ii) {
    const Image* img = &a->prog->img;
    u32 blk = a->insns[ii].block;
    u32 j = ii;
    for (u32 hop = 0; hop < MAX_TRACK_BLOCKS && blk < a->block_count; ++hop) {
        const Block& b = a->blocks[blk];
        while (j > b.first_insn) {
            --j;
            const Insn& in = a->insns[j];
            const u8* p = img->mem + in.rva;
            const u32 avail = img->mem_size - in.rva < 15 ? img->mem_size - in.rva : 15;
            X86RegOps ops;
            if (!x86_reg_ops(img->arch, p, avail, &ops)) return NONE;
            if (in.flow == FLOW_CALL || in.flow == FLOW_CALL_IND) return NONE;     // the callee's return value
            if (!(ops.written & 1)) continue;
            if (is_xor_eax(p, avail)) return 0;
            u64 v;
            if (ops.dst == 0 && x86_imm_operand(img->arch, p, avail, &v)) return (u32)v;
            return NONE;
        }
        // Block start: continue in the only predecessor, if there is exactly one.
        const u32 pred = preds ? preds[blk] : NONE;
        if (pred >= a->block_count) return NONE;
        blk = pred;
        j = a->blocks[blk].first_insn + a->blocks[blk].insn_count;
    }
    return NONE;
}

// ntdll / win32u: an exported Nt* stub function names its own syscall.
const char* stub_export_name(const Analysis* a, u32 func) {
    if (func == NONE) return nullptr;
    const Symbol* s = program_symbol_at(a->prog, a->funcs[func].start);
    for (const Symbol* e = a->prog->syms + a->prog->sym_count; s && s < e && s->rva == a->funcs[func].start; ++s)
        if (s->kind == SYM_EXPORT && ((s->name[0] == 'N' && s->name[1] == 't') || (s->name[0] == 'Z' && s->name[1] == 'w')))
            return s->name;
    return nullptr;
}

}  // namespace

const char* syscall_abi_name(u8 abi) {
    static const char* const names[] = { "linux-x86-64", "linux-i386", "nt" };
    return abi < ARRAY_COUNT(names) ? names[abi] : "?";
}

const char* syscall_kind_name(u8 kind) {
    static const char* const names[] = { "syscall", "sysenter", "int 0x80", "int 0x2e", "vsyscall", "wow64", "stub" };
    return kind < ARRAY_COUNT(names) ? names[kind] : "?";
}

const char* syscall_name(u8 abi, u32 number) {
    if (number == NONE) return nullptr;
    if (abi == SCABI_LINUX64) return table_lookup(LINUX_X64, ARRAY_COUNT(LINUX_X64), number);
    if (abi == SCABI_LINUX32) return table_lookup(LINUX_I386, ARRAY_COUNT(LINUX_I386), number);
    return nt_lookup(number);
}

const char* an_nt_syscall_name(u32 ssn) {
    if (ssn == NONE) return nullptr;
    return nt_lookup(ssn);
}

void syscall_collect(SyscallScan* sc) {
    const Analysis* a = sc->a;
    Vec<SyscallSite>& out = sc->sites;
    sc->ok = true;
    const Image* img = &a->prog->img;
    if (img->arch != ARCH_X64 && img->arch != ARCH_X86) return;
    sc->ok = false;
    const bool nt = img->format == FMT_PE || img->format == FMT_TE;
    u8* has_site = (u8*)calloc(a->func_count ? a->func_count : 1, 1);   // functions with a trap site
    u32* preds = nullptr;                           // built at the first site
    if (!has_site) return;
    for (u32 i = 0; i < a->insn_count; ++i) {
        const Insn& in = a->insns[i];
        const u8 kind = trap_kind(img, in.rva, in.len);
        if (kind == 0xFF) continue;
        SyscallSite s = {};
        s.insn = in.rva;
        s.kind = kind;
        s.func = a->blocks[in.block].func;
        s.abi = nt ? SCABI_NT : (kind == SCK_INT80 || kind == SCK_VSYSCALL || img->arch == ARCH_X86) ? SCABI_LINUX32 : SCABI_LINUX64;
        if (!preds) preds = single_preds(a);
        s.number = eax_value(a, preds, i);
        if (nt && img->arch == ARCH_X86 && s.number != NONE) s.number &= 0xFFFF;     // WoW64: high word = thunk index
        s.name = nt ? stub_export_name(a, s.func) : nullptr;
        if (!s.name) s.name = syscall_name(s.abi, s.number);
        if (!vec_push(&out, s)) { vec_free(&out); free(has_site); free(preds); return; }
        if (s.func < a->func_count) has_site[s.func] = 1;
    }
    // x86 ntdll / win32u stubs call a shared transition (`mov eax, N; mov edx, ...; call edx`): the `mov` is the site.
    if (nt) {
        for (u32 f = 0; f < a->func_count; ++f) {
            const char* name = stub_export_name(a, f);
            if (!name) continue;
            if (has_site[f]) continue;
            u32 nr;
            if (!nt_stub_number(img, a->funcs[f].start, &nr)) continue;
            const u32 at = img->mem[a->funcs[f].start] == 0xB8 ? a->funcs[f].start : a->funcs[f].start + 3;
            if (img->arch == ARCH_X86) nr &= 0xFFFF;
            vec_push(&out, SyscallSite{ at, nr, name, f, SCABI_NT, SCK_STUB });
        }
    }
    free(has_site);
    free(preds);
    if (out.count > 1) {
        SyscallSite* tmp = (SyscallSite*)malloc((size_t)out.count * sizeof(SyscallSite));
        if (tmp) radix_sort(out.data, tmp, out.count, [](const SyscallSite& s) { return s.insn; });
        free(tmp);
    }
    sc->ok = true;
}

bool syscall_commit(Analysis* a, SyscallScan* sc) {
    Vec<SyscallSite>& out = sc->sites;
    a->syscall_count = 0;
    a->syscalls = nullptr;
    bool ok = sc->ok;
    if (ok && out.count) {
        a->syscalls = arena_push_array<SyscallSite>(&a->arena, out.count);
        ok = a->syscalls != nullptr;
        if (ok) {
            memcpy(a->syscalls, out.data, (size_t)out.count * sizeof(SyscallSite));
            a->syscall_count = out.count;
        }
    }
    vec_free(&out);
    return ok;
}

bool syscall_scan(Analysis* a) {
    SyscallScan sc = { a, {}, false };
    syscall_collect(&sc);
    return syscall_commit(a, &sc);
}

const SyscallSite* an_syscall_at(const Analysis* a, Rva insn) {
    u32 lo = 0, hi = a->syscall_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->syscalls[mid].insn < insn) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->syscall_count && a->syscalls[lo].insn == insn ? &a->syscalls[lo] : nullptr;
}

u32 an_overlaps_in(const Analysis* a, Rva lo, Rva hi, u32* first) {
    u32 l = 0, h = a->overlap_count;
    while (l < h) {
        const u32 mid = (l + h) / 2;
        if (a->overlaps[mid].rva < lo) l = mid + 1;
        else h = mid;
    }
    *first = l;
    u32 n = 0;
    while (l + n < a->overlap_count && a->overlaps[l + n].rva < hi) ++n;
    return n;
}

const char* an_auto_comment(const Analysis* a, Rva rva, char* buf, u32 cap) {
    if (const SyscallSite* s = an_syscall_at(a, rva)) {
        if (s->name && s->number != NONE) snprintf(buf, cap, "%s%s (%u)", s->abi == SCABI_NT ? "" : "sys_", s->name, s->number);
        else if (s->name) snprintf(buf, cap, "%s", s->name);
        else if (s->number != NONE) snprintf(buf, cap, "syscall %u (unknown)", s->number);
        else snprintf(buf, cap, "syscall (number unknown)");
        return buf;
    }
    if (a->dynimport_count) {
        char t[300];
        if (const DynImport* d = an_dynimport_at(a, rva)) {
            if (d->kind == DI_HASH && !d->name && !d->lib) return nullptr;      // an uncracked candidate: no noise
            dynimport_text(d, t, sizeof(t));
            if (d->kind == DI_MODULE) snprintf(buf, cap, "loads %s", t);
            else if (d->kind == DI_TABLE) snprintf(buf, cap, "fills a table with %u functions of %s", (u32)d->hash, d->lib);
            else if (d->kind == DI_HASH) {
                ApiHashScheme s;
                dynimport_scheme(*d, &s);
                char st[128];
                snprintf(buf, cap, "%s hash of %s%s (%s)", (d->flags & DIF_SYSCALL) ? "syscall" : "API",
                         (d->flags & DIF_MODULE_HASH) ? "module " : "", t, apihash_scheme_text(&s, st, sizeof(st)));
            }
            else snprintf(buf, cap, "resolves %s%s", t, (d->flags & DIF_WRAPPER) ? " (wrapper)" : "");
            return buf;
        }
        if (const DynImport* d = an_dynimport_use(a, rva)) {
            if (!d->name && !(d->flags & DIF_ORDINAL)) return nullptr;
            snprintf(buf, cap, "calls %s (resolved at run time)", dynimport_text(d, t, sizeof(t)));
            return buf;
        }
    }
    u32 first;
    if (rva < a->prog->img.mem_size && (a->bytes[rva] & BF_OVERLAP) && an_overlaps_in(a, rva, rva + 1, &first)) {
        snprintf(buf, cap, "overlapping instruction (shares bytes with %llX)",
                 (unsigned long long)(a->prog->img.base + a->overlaps[first].overlapped));
        return buf;
    }
    return nullptr;
}
