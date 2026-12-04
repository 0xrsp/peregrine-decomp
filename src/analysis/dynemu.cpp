// Emulator-assisted run-time import resolution (dynimport_internal.h, DESIGN.md §6.5 / §6.18).
// x64 only (cleanly no-ops on x86 / non-x64). Lazily initialized ONLY when triggered by:
//   - uncracked API-hash / walker candidates (unknown algorithms: EAT read hooks + returned export VA)
//   - SysWhispers / RecycledGate syscall stubs (hook `syscall` -> eax SSN -> an_nt_syscall_name)
//   - stack-built / encrypted import names (`xorstr`, stack strings on GetProcAddress / LoadLibrary* / dlsym)
//   - CallObfuscator (`.cobf` + TLS callbacks writing IAT slots)
//   - VMProtect / Themida import-obfuscation stubs (`.vmp*` / `.themida` jumping into mapped System32 exports)
// Hard-capped per binary (MAX_EMU_PROBES = 256, wall <= 500 ms) so analysis never stalls.
#include "analysis/dynimport_internal.h"
#include "analysis/lowlevel.h"
#include "core/arena.h"
#include "core/file.h"
#include "core/timer.h"
#include "core/vec.h"
#include "emu/emu.h"
#include "emu/func.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_EMU_PROBES = 256;
constexpr f64 MAX_EMU_WALL_MS = 500.0;
constexpr u32 MAX_EMU_STR = 256;

// ---- cached System32 core DLLs (loaded once per process, never from the network) ----

const wchar_t* const CORE_DLLS[] = {
    L"ntdll.dll", L"kernel32.dll", L"kernelbase.dll", L"user32.dll",
    L"advapi32.dll", L"ws2_32.dll", L"wininet.dll", L"winhttp.dll",
    L"ole32.dll", L"shell32.dll", L"crypt32.dll", L"shlwapi.dll",
    L"urlmon.dll", L"bcrypt.dll",
};

struct CachedExport {
    u32 rva;
    const char* name;
};

struct CachedDll {
    const char* name;               // UTF-8 ("kernel32.dll")
    const wchar_t* wname;           // UTF-16 ("kernel32.dll")
    const wchar_t* wfull;           // UTF-16 ("C:\\Windows\\System32\\kernel32.dll")
    u8* mem;                        // laid-out PE image bytes (in g_dlls.arena)
    u32 mem_size;
    Rva entry;
    Segment* segs;
    u32 seg_count;
    CachedExport* exports;          // sorted by rva (non-forwarded exports)
    u32 export_count;
    Rva eat_rva;                    // AddressOfFunctions RVA
    u32 eat_count;                  // NumberOfFunctions
    const char** ord_names;         // [eat_count]: export name per EAT index (for EAT read hook), or null
};

struct SysDllCache {
    Arena arena;
    CachedDll dlls[ARRAY_COUNT(CORE_DLLS)];
    u32 count;
};

SysDllCache g_dlls;
INIT_ONCE g_dlls_once = INIT_ONCE_STATIC_INIT;

void parse_pe_eat(const Image* img, Arena* arena, Rva* eat_rva, u32* eat_count, const char*** ord_names) {
    *eat_rva = 0;
    *eat_count = 0;
    *ord_names = nullptr;
    if (img->mem_size < 0x40 || img->mem[0] != 'M' || img->mem[1] != 'Z') return;
    u32 lfanew = 0;
    memcpy(&lfanew, img->mem + 0x3C, 4);
    if (lfanew > img->mem_size || img->mem_size - lfanew < 0x108) return;
    const u8* nt = img->mem + lfanew;
    if (memcmp(nt, "PE\0\0", 4) != 0) return;
    u16 magic = 0;
    memcpy(&magic, nt + 24, 2);
    if (magic != 0x20B) return;     // PE32+ (x64)
    u32 exp_rva = 0;
    memcpy(&exp_rva, nt + 24 + 112, 4);
    if (!exp_rva || exp_rva > img->mem_size || img->mem_size - exp_rva < 40) return;
    const u8* ed = img->mem + exp_rva;
    u32 base_ord = 0, nfuncs = 0, aof = 0;
    memcpy(&base_ord, ed + 16, 4);
    memcpy(&nfuncs, ed + 20, 4);
    memcpy(&aof, ed + 28, 4);
    if (!nfuncs || nfuncs > 65536 || !aof || aof > img->mem_size || (u64)nfuncs * 4 > img->mem_size - aof) return;
    const char** names = arena_push_array<const char*>(arena, nfuncs);
    if (!names) return;
    for (u32 i = 0; i < img->export_count; ++i) {
        const Export& e = img->exports[i];
        if (!e.name || !e.name[0] || e.ordinal < base_ord) continue;
        const u32 idx = e.ordinal - base_ord;
        if (idx < nfuncs && !names[idx]) names[idx] = arena_strdup(arena, e.name, strlen(e.name));
    }
    *eat_rva = aof;
    *eat_count = nfuncs;
    *ord_names = names;
}

BOOL CALLBACK build_sys_dll_cache(PINIT_ONCE, PVOID, PVOID*) {
    if (!arena_init(&g_dlls.arena, 512 * MiB)) return TRUE;
    wchar_t dir[MAX_PATH];
    if (!GetSystemDirectoryW(dir, MAX_PATH)) return TRUE;
    for (const wchar_t* dll : CORE_DLLS) {
        wchar_t path[MAX_PATH];
        _snwprintf_s(path, ARRAY_COUNT(path), _TRUNCATE, L"%s\\%s", dir, dll);
        MappedFile mf = {};
        if (!file_map(&mf, path)) continue;
        Arena tmp_arena = {};
        if (!arena_init(&tmp_arena, 64 * MiB)) { file_unmap(&mf); continue; }
        Image img = {};
        char err[128];
        if (image_load(&img, &tmp_arena, mf.data, mf.size, nullptr, err, sizeof(err)) && img.arch == ARCH_X64 && img.mem && img.mem_size) {
            u8* mem_copy = (u8*)arena_push(&g_dlls.arena, img.mem_size, 16);
            Segment* segs_copy = img.seg_count ? arena_push_array<Segment>(&g_dlls.arena, img.seg_count) : nullptr;
            if (mem_copy && (!img.seg_count || segs_copy)) {
                memcpy(mem_copy, img.mem, img.mem_size);
                if (img.seg_count) memcpy(segs_copy, img.segs, (size_t)img.seg_count * sizeof(Segment));
                CachedDll& cd = g_dlls.dlls[g_dlls.count++];
                char name8[64];
                utf8_from_wide(name8, sizeof(name8), dll);
                cd.name = arena_strdup(&g_dlls.arena, name8, strlen(name8));
                const size_t wlen = wcslen(dll);
                wchar_t* wn = arena_push_array<wchar_t>(&g_dlls.arena, (u32)wlen + 1);
                if (wn) memcpy(wn, dll, (wlen + 1) * sizeof(wchar_t));
                cd.wname = wn;
                const size_t flen = wcslen(path);
                wchar_t* wf = arena_push_array<wchar_t>(&g_dlls.arena, (u32)flen + 1);
                if (wf) memcpy(wf, path, (flen + 1) * sizeof(wchar_t));
                cd.wfull = wf;
                cd.mem = mem_copy;
                cd.mem_size = img.mem_size;
                cd.entry = img.entry;
                cd.segs = segs_copy;
                cd.seg_count = img.seg_count;
                // Copy non-forwarded exports sorted by RVA.
                Vec<CachedExport> exps = {};
                for (u32 i = 0; i < img.export_count; ++i) {
                    const Export& e = img.exports[i];
                    if (e.rva == RVA_NONE || !e.name || !e.name[0]) continue;
                    vec_push(&exps, CachedExport{ e.rva, arena_strdup(&g_dlls.arena, e.name, strlen(e.name)) });
                }
                if (exps.count > 1)
                    qsort(exps.data, exps.count, sizeof(CachedExport), [](const void* x, const void* y) {
                        const CachedExport& a = *(const CachedExport*)x;
                        const CachedExport& b = *(const CachedExport*)y;
                        if (a.rva != b.rva) return a.rva < b.rva ? -1 : 1;
                        // Prefer Nt* over Zw* aliases at the same RVA in ntdll / win32u.
                        const bool a_zw = a.name[0] == 'Z' && a.name[1] == 'w';
                        const bool b_zw = b.name[0] == 'Z' && b.name[1] == 'w';
                        if (a_zw != b_zw) return a_zw ? 1 : -1;
                        return strcmp(a.name, b.name);
                    });
                if (exps.count) {
                    cd.exports = arena_push_array<CachedExport>(&g_dlls.arena, exps.count);
                    if (cd.exports) {
                        memcpy(cd.exports, exps.data, (size_t)exps.count * sizeof(CachedExport));
                        cd.export_count = exps.count;
                    }
                }
                vec_free(&exps);
                parse_pe_eat(&img, &g_dlls.arena, &cd.eat_rva, &cd.eat_count, &cd.ord_names);
            }
            image_free(&img);
        }
        arena_free(&tmp_arena);
        file_unmap(&mf);
    }
    return TRUE;
}

const SysDllCache* get_sys_dlls() {
    InitOnceExecuteOnce(&g_dlls_once, build_sys_dll_cache, nullptr, nullptr);
    return &g_dlls;
}

// ---- guest PEB + mapped DLLs ----

struct MappedDll {
    const CachedDll* dll;
    u64 base;
    u64 size;
    u32 eat_hook;
    u32 code_hook;
};

struct GuestPeb {
    MappedDll dlls[ARRAY_COUNT(CORE_DLLS)];
    u32 count;
    u64 peb_va;
    u64 ntdll_base;
    u64 k32_base;
    bool ready;
};

u8 dll_seg_prot(u32 flags) {
    u8 p = EMU_PROT_R;
    if (flags & SEG_WRITE) p |= EMU_PROT_W;
    if (flags & (SEG_EXEC | SEG_CODE)) p |= EMU_PROT_X;
    return p;
}

void write_guest_ustr(Emu* e, u64 ustr_va, u64* str_cursor, u64 str_end, const wchar_t* ws) {
    const u32 chars = ws ? (u32)wcslen(ws) : 0;
    const u32 bytes = chars * 2;
    const u32 max_bytes = (chars + 1) * 2;
    u64 buf_va = *str_cursor;
    if (buf_va + max_bytes > str_end) return;
    if (ws && bytes) emu_mem_poke(&e->mem, buf_va, ws, bytes);
    const u16 nul = 0;
    emu_mem_poke(&e->mem, buf_va + bytes, &nul, 2);
    *str_cursor = (buf_va + max_bytes + 7ull) & ~7ull;
    const u16 len16 = (u16)bytes, max16 = (u16)max_bytes;
    emu_mem_poke(&e->mem, ustr_va + 0, &len16, 2);
    emu_mem_poke(&e->mem, ustr_va + 2, &max16, 2);
    emu_mem_poke(&e->mem, ustr_va + 8, &buf_va, 8);
}

void link_circular(Emu* e, u64 head_va, const u64* nodes, u32 n) {
    if (!n) {
        emu_mem_poke(&e->mem, head_va + 0, &head_va, 8);
        emu_mem_poke(&e->mem, head_va + 8, &head_va, 8);
        return;
    }
    emu_mem_poke(&e->mem, head_va + 0, &nodes[0], 8);
    emu_mem_poke(&e->mem, head_va + 8, &nodes[n - 1], 8);
    for (u32 i = 0; i < n; ++i) {
        const u64 next = i + 1 < n ? nodes[i + 1] : head_va;
        const u64 prev = i > 0 ? nodes[i - 1] : head_va;
        emu_mem_poke(&e->mem, nodes[i] + 0, &next, 8);
        emu_mem_poke(&e->mem, nodes[i] + 8, &prev, 8);
    }
}

bool emu_peb_setup(EmuFunc* f, GuestPeb* gp) {
    memset(gp, 0, sizeof(*gp));
    Emu* e = f->e;
    const SysDllCache* cache = get_sys_dlls();
    const u64 peb_mem = emu_func_alloc(f, 0x10000, EMU_PROT_RW);
    if (!peb_mem) return false;

    // Map each cached System32 DLL at a non-overlapping 64 KiB-aligned guest VA.
    u64 search_lo = 0x00007FF000000000ull;
    for (u32 i = 0; i < cache->count && gp->count < ARRAY_COUNT(gp->dlls); ++i) {
        const CachedDll& cd = cache->dlls[i];
        const u64 sz = emu_page_up(cd.mem_size);
        u64 va = 0;
        if (!emu_mem_find_free(&e->mem, search_lo, EMU_VA_LIMIT, sz, 0x10000, false, &va)) {
            if (!emu_mem_find_free(&e->mem, 0x10000000ull, EMU_VA_LIMIT, sz, 0x10000, false, &va)) continue;
        }
        if (emu_mem_map(&e->mem, va, sz, EMU_PROT_RW, EMU_MEM_IMAGE) != EMU_MEM_OK) continue;
        emu_mem_poke(&e->mem, va, cd.mem, cd.mem_size);
        emu_mem_protect(&e->mem, va, sz, EMU_PROT_R, nullptr);
        for (u32 s = 0; s < cd.seg_count; ++s) {
            const Segment& sg = cd.segs[s];
            if (!sg.vsize || sg.rva >= sz) continue;
            const u64 lo = emu_page_down(sg.rva);
            const u64 hi = emu_page_up((u64)sg.rva + sg.vsize);
            emu_mem_protect(&e->mem, va + lo, (hi < sz ? hi : sz) - lo, dll_seg_prot(sg.flags), nullptr);
        }
        MappedDll& md = gp->dlls[gp->count++];
        md.dll = &cd;
        md.base = va;
        md.size = sz;
        search_lo = (va + sz + 0xFFFFull) & ~0xFFFFull;
        if (!_stricmp(cd.name, "ntdll.dll")) gp->ntdll_base = va;
        else if (!_stricmp(cd.name, "kernel32.dll")) gp->k32_base = va;
    }

    // Build guest PEB (teb + 0x60), PEB_LDR_DATA (peb + 0x18), and circular LDR_DATA_TABLE_ENTRY lists.
    const u64 peb_va = peb_mem;
    const u64 ldr_va = peb_mem + 0x400;
    const u64 ent_base = peb_mem + 0x500;
    u64 str_cur = peb_mem + 0x2000;
    const u64 str_end = peb_mem + 0x10000;

    emu_mem_poke(&e->mem, f->teb + 0x60, &peb_va, 8);
    emu_mem_poke(&e->mem, peb_va + 0x10, &f->base, 8);          // ImageBaseAddress
    emu_mem_poke(&e->mem, peb_va + 0x18, &ldr_va, 8);           // Ldr
    const u32 os_maj = 10, os_min = 0;
    const u16 os_build = 22621;
    emu_mem_poke(&e->mem, peb_va + 0x118, &os_maj, 4);
    emu_mem_poke(&e->mem, peb_va + 0x11C, &os_min, 4);
    emu_mem_poke(&e->mem, peb_va + 0x120, &os_build, 2);

    const u32 ldr_len = 0x58;
    const u8 ldr_init = 1;
    emu_mem_poke(&e->mem, ldr_va + 0x00, &ldr_len, 4);
    emu_mem_poke(&e->mem, ldr_va + 0x04, &ldr_init, 1);

    constexpr u32 MAX_MODS = ARRAY_COUNT(CORE_DLLS) + 1;
    u64 load_nodes[MAX_MODS], mem_nodes[MAX_MODS], init_nodes[MAX_MODS];
    u32 nload = 0, ninit = 0;

    auto fill_entry = [&](u32 idx, u64 dll_base, u64 entry_va, u32 img_size, const wchar_t* wfull, const wchar_t* wbase, bool in_init) {
        const u64 ev = ent_base + (u64)idx * 0x100;
        emu_mem_poke(&e->mem, ev + 0x30, &dll_base, 8);         // DllBase
        emu_mem_poke(&e->mem, ev + 0x38, &entry_va, 8);         // EntryPoint
        emu_mem_poke(&e->mem, ev + 0x40, &img_size, 4);         // SizeOfImage
        write_guest_ustr(e, ev + 0x48, &str_cur, str_end, wfull);   // FullDllName
        write_guest_ustr(e, ev + 0x58, &str_cur, str_end, wbase);   // BaseDllName
        load_nodes[nload] = ev + 0x00;
        mem_nodes[nload] = ev + 0x10;
        ++nload;
        if (in_init) init_nodes[ninit++] = ev + 0x20;
    };

    const u64 main_ep = f->img->entry != RVA_NONE ? f->base + f->img->entry : 0;
    fill_entry(0, f->base, main_ep, f->img->mem_size, L"C:\\app.exe", L"app.exe", false);
    for (u32 i = 0; i < gp->count; ++i) {
        const MappedDll& md = gp->dlls[i];
        const u64 ep = md.dll->entry != RVA_NONE ? md.base + md.dll->entry : 0;
        fill_entry(i + 1, md.base, ep, md.dll->mem_size, md.dll->wfull, md.dll->wname, true);
    }

    link_circular(e, ldr_va + 0x10, load_nodes, nload);         // InLoadOrderModuleList
    link_circular(e, ldr_va + 0x20, mem_nodes, nload);          // InMemoryOrderModuleList
    link_circular(e, ldr_va + 0x30, init_nodes, ninit);         // InInitializationOrderModuleList

    gp->peb_va = peb_va;
    gp->ready = true;
    return true;
}

bool find_export_va(const GuestPeb* gp, u64 va, const char** dll_out, const char** name_out) {
    for (u32 i = 0; i < gp->count; ++i) {
        const MappedDll& md = gp->dlls[i];
        if (va < md.base || va >= md.base + md.size) continue;
        const Rva rva = (Rva)(va - md.base);
        u32 lo = 0, hi = md.dll->export_count;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (md.dll->exports[mid].rva < rva) lo = mid + 1;
            else hi = mid;
        }
        if (lo < md.dll->export_count && md.dll->exports[lo].rva == rva) {
            *dll_out = md.dll->name;
            *name_out = md.dll->exports[lo].name;
            return true;
        }
        return false;
    }
    return false;
}

// ---- guest string reading ----

bool emu_read_str(Emu* e, u64 va, bool wide, char* out, u32 cap) {
    if (!va || va >= EMU_VA_LIMIT || cap < 2) return false;
    const u32 step = wide ? 2 : 1;
    u32 n = 0;
    for (u32 i = 0; i < MAX_EMU_STR && n + 1 < cap; ++i) {
        u8 b[2] = {};
        if (emu_mem_peek(&e->mem, va + (u64)i * step, b, step) != step) return false;
        const u32 c = wide ? (u32)b[0] | ((u32)b[1] << 8) : b[0];
        if (!c) {
            out[n] = 0;
            return n > 0;
        }
        if (c < 0x20 || c > 0x7E) return false;
        out[n++] = (char)c;
    }
    return false;
}

bool emu_symbol_like(const char* s) {
    if (!s || !s[0]) return false;
    for (; *s; ++s)
        if (*s == ' ' || *s == '/' || *s == '\\' || *s == '%') return false;
    return true;
}

const char* keep_str(Analysis* a, const char* s) {
    return s ? arena_strdup(&a->arena, s, strlen(s)) : nullptr;
}

// ---- hook contexts ----

struct EatTrack {
    const GuestPeb* gp;
    u32 last_dll;
    u32 last_idx;
};

void on_eat_read(void* user, u64 va, u32, u8, const void*) {
    EatTrack* et = (EatTrack*)user;
    for (u32 i = 0; i < et->gp->count; ++i) {
        const MappedDll& md = et->gp->dlls[i];
        const u64 eat_va = md.base + md.dll->eat_rva;
        const u64 eat_end = eat_va + (u64)md.dll->eat_count * 4;
        if (va >= eat_va && va < eat_end) {
            et->last_dll = i;
            et->last_idx = (u32)((va - eat_va) / 4);
            return;
        }
    }
}

struct DllHitCtx {
    u64 va;
    bool hit;
};

u32 on_dll_code_hit(Emu*, u64 va, void* user) {
    DllHitCtx* ctx = (DllHitCtx*)user;
    ctx->va = va;
    ctx->hit = true;
    return EMU_HOOK_STOP;
}

struct SyscallCap {
    u32 ssn;
    bool hit;
};

u32 on_syscall_cap(Emu* e, void* user) {
    SyscallCap* sc = (SyscallCap*)user;
    sc->ssn = (u32)e->cpu.gpr[EMU_RAX];
    sc->hit = true;
    return EMU_HOOK_STOP;
}

struct StrRunCtx {
    u8 abi;
    u8 name_arg;
    bool wide;
    bool got;
    char text[MAX_EMU_STR];
    const char* lib;
    // Per-run dummy handles handed out by LoadLibrary* / GetModuleHandle* hooks so GetProcAddress inherits decrypted lib.
    u64 handles[16];
    char hlibs[16][MAX_EMU_STR];
    u32 nhandles;
};

u32 on_loadlib_imp(Emu* e, EmuImport* imp, void* user) {
    StrRunCtx* sc = (StrRunCtx*)user;
    const bool wide = imp->name && (strstr(imp->name, "W") != nullptr || strstr(imp->name, "Packaged") != nullptr);
    const u64 ptr = emu_func_arg(e, sc->abi, 0);
    const u64 h = 0x7FF000010000ull + (u64)sc->nhandles * 0x1000ull;
    if (sc->nhandles < ARRAY_COUNT(sc->handles)) {
        char buf[MAX_EMU_STR];
        if (emu_read_str(e, ptr, wide, buf, sizeof(buf)) || emu_read_str(e, ptr, !wide, buf, sizeof(buf))) {
            sc->handles[sc->nhandles] = h;
            strncpy_s(sc->hlibs[sc->nhandles], buf, _TRUNCATE);
            ++sc->nhandles;
        }
    }
    e->cpu.gpr[EMU_RAX] = h;
    return EMU_HOOK_CONTINUE;
}

u32 on_str_site(Emu* e, EmuImport*, void* user) {
    StrRunCtx* sc = (StrRunCtx*)user;
    const u64 ptr = emu_func_arg(e, sc->abi, sc->name_arg);
    if (emu_read_str(e, ptr, sc->wide, sc->text, sizeof(sc->text))) {
        sc->got = true;
        if (sc->name_arg == 1 && !sc->lib) {
            const u64 h = emu_func_arg(e, sc->abi, 0);
            for (u32 i = 0; i < sc->nhandles; ++i)
                if (sc->handles[i] == h) { sc->lib = sc->hlibs[i]; break; }
        }
    }
    return EMU_HOOK_STOP;
}

struct IatWrite {
    u64 va;
    u64 val;
};

struct IatLogCtx {
    Vec<IatWrite>* writes;
};

void on_iat_write(void* user, u64 va, u32 size, u8, const void* data) {
    if (size != 8) return;
    IatLogCtx* ctx = (IatLogCtx*)user;
    if (ctx->writes->count >= 4096) return;
    u64 val = 0;
    memcpy(&val, data, 8);
    vec_push(ctx->writes, IatWrite{ va, val });
}

// ---- section & stub discovery ----

bool has_section_exact(const Image* img, const char* name) {
    for (u32 s = 0; s < img->seg_count; ++s)
        if (!_stricmp(img->segs[s].name, name)) return true;
    return false;
}

bool is_vmp_segment(const Segment& sg) {
    return !_strnicmp(sg.name, ".vmp", 4) || !_strnicmp(sg.name, ".themida", 8);
}

bool has_vmp_section(const Image* img) {
    for (u32 s = 0; s < img->seg_count; ++s)
        if (is_vmp_segment(img->segs[s])) return true;
    return false;
}

bool rva_in_vmp(const Image* img, Rva rva) {
    const Segment* sg = image_segment_at(img, rva);
    return sg && is_vmp_segment(*sg);
}

// Update an existing uncracked DI_HASH record at `site` if present, else append a new record.
void record_resolved_hash(Analysis* a, Vec<DynImport>* out, const DynEmuHashProbe& p, const char* dll, const char* name) {
    const char* kname = keep_str(a, name);
    const char* klib = keep_str(a, dll);
    bool is_sc = dll && (!_stricmp(dll, "ntdll.dll") || !_stricmp(dll, "win32u.dll")) &&
                 name && ((name[0] == 'N' && name[1] == 't') || (name[0] == 'Z' && name[1] == 'w'));
    for (u32 i = 0; i < out->count; ++i) {
        DynImport& d = out->data[i];
        if (d.site == p.site && d.kind == DI_HASH && !d.name) {
            d.name = kname;
            d.lib = klib;
            if (is_sc) d.flags |= DIF_SYSCALL;
            return;
        }
    }
    DynImport d = {};
    d.site = p.site;
    d.use = p.use;
    d.slot = p.slot;
    d.func = p.func;
    d.name = kname;
    d.lib = klib;
    d.hash = p.value;
    d.kind = DI_HASH;
    d.flags = (u8)((p.wide ? DIF_WIDE : 0) | (is_sc ? DIF_SYSCALL : 0));
    vec_push(out, d);
}

bool match_eat_or_va(const GuestPeb* gp, const EatTrack* et, u64 ret_va, const char** dll_out, const char** name_out) {
    if (ret_va && find_export_va(gp, ret_va, dll_out, name_out)) return true;
    if (et && et->last_dll < gp->count) {
        const MappedDll& md = gp->dlls[et->last_dll];
        if (et->last_idx < md.dll->eat_count && md.dll->ord_names && md.dll->ord_names[et->last_idx] &&
            ret_va >= md.base && ret_va < md.base + md.size) {
            u32 func_rva = 0;
            const Rva eat_off = md.dll->eat_rva + et->last_idx * 4;
            if (eat_off + 4 <= md.dll->mem_size) {
                memcpy(&func_rva, md.dll->mem + eat_off, 4);
                if (ret_va == md.base + func_rva) {
                    *dll_out = md.dll->name;
                    *name_out = md.dll->ord_names[et->last_idx];
                    return true;
                }
            }
        }
    }
    return false;
}

}  // namespace

void dyn_emu_resolve(DynEmuCtx* ctx) {
    if (!ctx || !ctx->a || !ctx->out) return;
    Analysis* a = ctx->a;
    const Image* img = &a->prog->img;
    if (img->arch != ARCH_X64) return;

    const bool pe = img->format == FMT_PE || img->format == FMT_TE;
    const bool want_cobf = pe && has_section_exact(img, ".cobf") && img->tls_count > 0;
    const bool want_vmp = pe && has_vmp_section(img);

    // Collect SysWhispers / RecycledGate candidate stubs (small unnamed functions <= 48 insns reaching `syscall`
    // without a known static SSN, or jumping indirectly to a dynamically resolved gadget in a walker binary).
    Vec<u32> sc_stubs = {};
    if (pe) {
        for (u32 f = 0; f < a->func_count && sc_stubs.count < 128; ++f) {
            const Func& fn = a->funcs[f];
            if (fn.insn_count < 2 || fn.insn_count > 48 || fn.name || program_symbol_at(a->prog, fn.start)) continue;
            bool has_dyn_syscall = false;
            bool has_call = false, has_ind_jmp = false;
            for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b) {
                const Block& blk = a->blocks[b];
                for (u32 i = blk.first_insn; i < blk.first_insn + blk.insn_count; ++i) {
                    const Insn& in = a->insns[i];
                    if (in.rva + 2 <= img->mem_size && img->mem[in.rva] == 0x0F && img->mem[in.rva + 1] == 0x05) {
                        const SyscallSite* sc = an_syscall_at(a, in.rva);
                        if (!sc || sc->number == NONE || !sc->name) has_dyn_syscall = true;
                    }
                    if (in.flow == FLOW_CALL) has_call = true;
                    if (in.flow == FLOW_JMP_IND) has_ind_jmp = true;
                }
            }
            if (has_dyn_syscall || (ctx->has_walker && has_call && has_ind_jmp)) vec_push(&sc_stubs, f);
        }
    }

    const bool want_hashes = pe && ctx->hash_probe_count > 0;
    const bool want_strs = ctx->str_probe_count > 0;
    const bool want_syscalls = sc_stubs.count > 0;

    if (!want_hashes && !want_strs && !want_syscalls && !want_cobf && !want_vmp) {
        vec_free(&sc_stubs);
        return;
    }

    // Initialize emulator + image mapping once.
    EmuConfig cfg = {};
    cfg.mem_limit = 256 * MiB;
    cfg.max_insns = 200000;
    cfg.time_ms = 50;
    Emu e = {};
    if (!emu_init(&e, &cfg)) { vec_free(&sc_stubs); return; }
    EmuFunc ef = {};
    char err[128];
    if (!emu_func_init(&ef, &e, img, 0, err, sizeof(err))) {
        emu_free(&e);
        vec_free(&sc_stubs);
        return;
    }
    ef.unhooked_returns = true;
    ef.unhooked_ret = 0;

    const f64 t0 = timer_now();
    u32 probes = 0;
    auto budget_ok = [&]() { return probes < MAX_EMU_PROBES && (timer_now() - t0) * 1000.0 < MAX_EMU_WALL_MS; };

    // ---- 1. Stack-built / encrypted import names (does not need PEB) ----
    if (want_strs && budget_ok()) {
        EmuSnapshot base_snap = {};
        if (emu_snapshot_take(&e, &base_snap)) {
            const u8 abi = pe ? ABI_WIN64 : ABI_SYSV64;
            ef.unhooked_ret = 0x7FF000001000ull;
            StrRunCtx sc = {};
            static const char* const load_imps[] = {
                "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
                "GetModuleHandleA", "GetModuleHandleW", "dlopen",
            };
            for (const char* imp_name : load_imps) emu_func_hook_import(&ef, imp_name, 0, on_loadlib_imp, &sc);

            for (u32 pi = 0; pi < ctx->str_probe_count && budget_ok(); ++pi) {
                const DynEmuStrProbe& p = ctx->str_probes[pi];
                if (p.func >= a->func_count) continue;
                ++probes;
                emu_snapshot_restore(&e, &base_snap);
                memset(&sc, 0, sizeof(sc));
                sc.abi = abi;
                sc.name_arg = p.name_arg;
                sc.wide = p.wide;
                sc.lib = p.lib;

                const u32 prev_imps = ef.imports.count;
                const u32 prev_hooks = e.code_hooks.count;
                if (!emu_func_hook_addr(&ef, ef.base + p.site, 0, on_str_site, &sc)) continue;
                const u32 added_hook_id = e.code_hooks.count > prev_hooks ? e.code_hooks.data[e.code_hooks.count - 1].id : 0;

                EmuCallArgs ca = {};
                ca.abi = abi;
                ca.max_insns = 100000;
                ca.time_ms = 20;
                EmuCallResult cr = {};
                emu_func_call(&ef, ef.base + a->funcs[p.func].start, &ca, &cr);

                if (added_hook_id) emu_hook_code_remove(&e, added_hook_id);
                ef.imports.count = prev_imps;

                if (!sc.got || !sc.text[0]) continue;
                if (p.kind == 1) {
                    DynImport d = {};
                    d.site = p.site;
                    d.func = p.func;
                    d.kind = DI_MODULE;
                    d.lib = keep_str(a, sc.text);
                    d.use = d.slot = RVA_NONE;
                    dyn_follow_result(a, p.call_insn, &d.use, &d.slot);
                    d.use = RVA_NONE;
                    vec_push(ctx->out, d);
                } else if (emu_symbol_like(sc.text)) {
                    DynImport d = {};
                    d.site = p.site;
                    d.func = p.func;
                    d.kind = DI_PROC;
                    d.name = keep_str(a, sc.text);
                    d.lib = sc.lib ? keep_str(a, sc.lib) : nullptr;
                    d.use = d.slot = RVA_NONE;
                    dyn_follow_result(a, p.call_insn, &d.use, &d.slot);
                    vec_push(ctx->out, d);
                }
            }
            // Clear import hooks before PEB phases.
            for (u32 i = 0; i < ef.image_imports; ++i) {
                ef.imports.data[i].fn = nullptr;
                ef.imports.data[i].user = nullptr;
                ef.imports.data[i].hooked = false;
            }
            ef.unhooked_ret = 0;
            emu_snapshot_free(&base_snap);
        }
    }

    // ---- 2. PEB-backed phases (unknown hashes, SysWhispers/RecycledGate, CallObfuscator, VMP/Themida) ----
    if ((want_hashes || want_syscalls || want_cobf || want_vmp) && budget_ok()) {
        GuestPeb gp = {};
        EmuSnapshot peb_snap = {};
        if (emu_peb_setup(&ef, &gp) && emu_snapshot_take(&e, &peb_snap)) {
            // 2a. Unknown API-hash algorithms.
            if (want_hashes && budget_ok()) {
                EatTrack et = { &gp, NONE, NONE };
                for (u32 i = 0; i < gp.count; ++i) {
                    MappedDll& md = gp.dlls[i];
                    if (md.dll->eat_rva && md.dll->eat_count) {
                        const u64 eat_va = md.base + md.dll->eat_rva;
                        md.eat_hook = emu_hook_mem(&e, eat_va, eat_va + (u64)md.dll->eat_count * 4, EMU_ACC_READ, on_eat_read, &et);
                    }
                }
                for (u32 pi = 0; pi < ctx->hash_probe_count && budget_ok(); ++pi) {
                    const DynEmuHashProbe& p = ctx->hash_probes[pi];
                    if (p.callee != RVA_NONE) {
                        bool resolved = false;
                        for (u32 attempt = 0; attempt < 3 && !resolved && budget_ok(); ++attempt) {
                            EmuCallArgs ca = {};
                            ca.abi = ABI_WIN64;
                            ca.max_insns = 200000;
                            ca.time_ms = 50;
                            if (attempt == 0) {
                                if (p.argc > 0) {
                                    ca.argc = p.argc > 4 ? 4 : p.argc;
                                    for (u32 k = 0; k < ca.argc; ++k) ca.args[k] = p.args[k];
                                } else {
                                    ca.argc = 1;
                                    ca.args[0] = p.value;
                                }
                            } else if (attempt == 1 && gp.k32_base) {
                                ca.argc = 2;
                                ca.args[0] = gp.k32_base;
                                ca.args[1] = p.value;
                            } else if (attempt == 2 && gp.ntdll_base) {
                                ca.argc = 2;
                                ca.args[0] = gp.ntdll_base;
                                ca.args[1] = p.value;
                            } else {
                                continue;
                            }
                            ++probes;
                            emu_snapshot_restore(&e, &peb_snap);
                            et.last_dll = NONE;
                            et.last_idx = NONE;
                            EmuCallResult cr = {};
                            emu_func_call(&ef, ef.base + p.callee, &ca, &cr);
                            const char *dll = nullptr, *name = nullptr;
                            if (match_eat_or_va(&gp, &et, cr.ret, &dll, &name)) {
                                record_resolved_hash(a, ctx->out, p, dll, name);
                                resolved = true;
                            }
                        }
                    } else if (p.func < a->func_count) {
                        // Inline walker: hook mapped DLL code ranges so calling a resolved API captures its VA.
                        DllHitCtx dh = {};
                        for (u32 i = 0; i < gp.count; ++i)
                            gp.dlls[i].code_hook = emu_hook_code(&e, gp.dlls[i].base, gp.dlls[i].base + gp.dlls[i].size, on_dll_code_hit, &dh);
                        ++probes;
                        emu_snapshot_restore(&e, &peb_snap);
                        et.last_dll = NONE;
                        et.last_idx = NONE;
                        EmuCallArgs ca = {};
                        ca.abi = ABI_WIN64;
                        ca.max_insns = 200000;
                        ca.time_ms = 50;
                        EmuCallResult cr = {};
                        emu_func_call(&ef, ef.base + a->funcs[p.func].start, &ca, &cr);
                        for (u32 i = 0; i < gp.count; ++i)
                            if (gp.dlls[i].code_hook) { emu_hook_code_remove(&e, gp.dlls[i].code_hook); gp.dlls[i].code_hook = 0; }
                        const char *dll = nullptr, *name = nullptr;
                        u64 cand_va = dh.hit ? dh.va : cr.ret;
                        if (!match_eat_or_va(&gp, &et, cand_va, &dll, &name) && p.slot != RVA_NONE) {
                            u64 sv = 0;
                            if (emu_mem_peek(&e.mem, ef.base + p.slot, &sv, 8) == 8)
                                match_eat_or_va(&gp, &et, sv, &dll, &name);
                        }
                        if (dll && name) record_resolved_hash(a, ctx->out, p, dll, name);
                    }
                }
                for (u32 i = 0; i < gp.count; ++i)
                    if (gp.dlls[i].eat_hook) { emu_hook_mem_remove(&e, gp.dlls[i].eat_hook); gp.dlls[i].eat_hook = 0; }
            }

            // 2b. SysWhispers / RecycledGate syscall stubs.
            if (want_syscalls && budget_ok()) {
                for (u32 si = 0; si < sc_stubs.count && budget_ok(); ++si) {
                    const u32 f = sc_stubs.data[si];
                    if (a->funcs[f].name) continue;
                    ++probes;
                    emu_snapshot_restore(&e, &peb_snap);
                    SyscallCap cap = {};
                    e.syscall_hook = on_syscall_cap;
                    e.syscall_user = &cap;
                    EmuCallArgs ca = {};
                    ca.abi = ABI_WIN64;
                    ca.max_insns = 200000;
                    ca.time_ms = 50;
                    EmuCallResult cr = {};
                    emu_func_call(&ef, ef.base + a->funcs[f].start, &ca, &cr);
                    e.syscall_hook = nullptr;
                    e.syscall_user = nullptr;
                    if (!cap.hit || cap.ssn >= 0x1000) continue;
                    const char* sc_name = an_nt_syscall_name(cap.ssn);
                    if (!sc_name) continue;
                    const char* kname = keep_str(a, sc_name);
                    if (kname && !a->funcs[f].name && !program_symbol_at(a->prog, a->funcs[f].start))
                        a->funcs[f].name = kname;
                    DynImport d = {};
                    d.site = a->funcs[f].start;
                    d.use = d.slot = RVA_NONE;
                    d.func = f;
                    d.name = kname;
                    d.lib = keep_str(a, "ntdll.dll");
                    d.kind = DI_HASH;
                    d.flags = DIF_SYSCALL;
                    vec_push(ctx->out, d);
                }
            }

            // 2c. CallObfuscator (.cobf TLS callbacks patching IAT slots).
            if (want_cobf && budget_ok()) {
                Rva iat_lo = img->iat_rva, iat_hi = img->iat_rva + img->iat_size;
                if (!img->iat_size && img->import_count) {
                    iat_lo = RVA_NONE;
                    iat_hi = 0;
                    for (u32 i = 0; i < img->import_count; ++i) {
                        const Rva r = img->imports[i].iat;
                        if (r < iat_lo) iat_lo = r;
                        if (r + 8 > iat_hi) iat_hi = r + 8;
                    }
                }
                if (iat_lo != RVA_NONE && iat_hi > iat_lo && iat_hi <= img->mem_size) {
                    Vec<IatWrite> iat_writes = {};
                    IatLogCtx il = { &iat_writes };
                    const u64 lo_va = ef.base + iat_lo, hi_va = ef.base + iat_hi;
                    const u32 wh = emu_hook_mem(&e, lo_va, hi_va, EMU_ACC_WRITE, on_iat_write, &il);
                    for (u32 ti = 0; ti < img->tls_count && budget_ok(); ++ti) {
                        const Rva cb = img->tls_callbacks[ti];
                        if (cb == RVA_NONE || cb >= img->mem_size) continue;
                        ++probes;
                        emu_snapshot_restore(&e, &peb_snap);
                        // Ensure IAT pages are writable for TLS patching.
                        const u64 plo = emu_page_down(lo_va), phi = emu_page_up(hi_va);
                        emu_mem_protect(&e.mem, plo, phi - plo, EMU_PROT_RW, nullptr);
                        iat_writes.count = 0;
                        EmuCallArgs ca = {};
                        ca.abi = ABI_WIN64;
                        ca.argc = 3;
                        ca.args[0] = ef.base;
                        ca.args[1] = 1;         // DLL_PROCESS_ATTACH
                        ca.args[2] = 0;
                        ca.max_insns = 200000;
                        ca.time_ms = 50;
                        EmuCallResult cr = {};
                        emu_func_call(&ef, ef.base + cb, &ca, &cr);
                        const u32 tfunc = an_func_at(a, cb);
                        for (u32 wi = 0; wi < iat_writes.count; ++wi) {
                            const char *dll = nullptr, *name = nullptr;
                            if (!find_export_va(&gp, iat_writes.data[wi].val, &dll, &name)) continue;
                            DynImport d = {};
                            d.site = cb;
                            d.use = RVA_NONE;
                            d.slot = (Rva)(iat_writes.data[wi].va - ef.base);
                            d.func = tfunc;
                            d.name = keep_str(a, name);
                            d.lib = keep_str(a, dll);
                            d.kind = DI_PROC;
                            d.flags = DIF_TABLE;
                            if (d.slot < img->mem_size) a->bytes[d.slot] |= BF_XREF_TO;
                            vec_push(ctx->out, d);
                        }
                    }
                    if (wh) emu_hook_mem_remove(&e, wh);
                    vec_free(&iat_writes);
                }
            }

            // 2d. VMProtect / Themida import stubs (.vmp* / .themida).
            if (want_vmp && budget_ok()) {
                struct StubCall { Rva target; u32 insn; };
                Vec<StubCall> scalls = {};
                Vec<Rva> uniq_stubs = {};
                for (u32 i = 0; i < a->insn_count && uniq_stubs.count < 64; ++i) {
                    const Insn& in = a->insns[i];
                    if ((in.flow != FLOW_CALL && in.flow != FLOW_JMP) || in.target == RVA_NONE) continue;
                    if (!rva_in_vmp(img, in.target) || rva_in_vmp(img, in.rva)) continue;
                    vec_push(&scalls, StubCall{ in.target, i });
                    bool dup = false;
                    for (u32 k = 0; k < uniq_stubs.count && !dup; ++k) dup = uniq_stubs.data[k] == in.target;
                    if (!dup) vec_push(&uniq_stubs, in.target);
                }
                if (uniq_stubs.count) {
                    DllHitCtx dh = {};
                    for (u32 i = 0; i < gp.count; ++i)
                        gp.dlls[i].code_hook = emu_hook_code(&e, gp.dlls[i].base, gp.dlls[i].base + gp.dlls[i].size, on_dll_code_hit, &dh);
                    for (u32 ui = 0; ui < uniq_stubs.count && budget_ok(); ++ui) {
                        const Rva stub = uniq_stubs.data[ui];
                        ++probes;
                        emu_snapshot_restore(&e, &peb_snap);
                        dh.hit = false;
                        dh.va = 0;
                        EmuCallArgs ca = {};
                        ca.abi = ABI_WIN64;
                        ca.max_insns = 50000;
                        ca.time_ms = 20;
                        EmuCallResult cr = {};
                        emu_func_call(&ef, ef.base + stub, &ca, &cr);
                        const char *dll = nullptr, *name = nullptr;
                        if (!dh.hit || !find_export_va(&gp, dh.va, &dll, &name)) continue;
                        const char* kname = keep_str(a, name);
                        const char* klib = keep_str(a, dll);
                        for (u32 ci = 0; ci < scalls.count; ++ci) {
                            if (scalls.data[ci].target != stub) continue;
                            const u32 ii = scalls.data[ci].insn;
                            DynImport d = {};
                            d.site = a->insns[ii].rva;
                            d.use = a->insns[ii].rva;
                            d.slot = RVA_NONE;
                            d.func = a->blocks[a->insns[ii].block].func;
                            d.name = kname;
                            d.lib = klib;
                            d.kind = DI_PROC;
                            vec_push(ctx->out, d);
                        }
                    }
                    for (u32 i = 0; i < gp.count; ++i)
                        if (gp.dlls[i].code_hook) { emu_hook_code_remove(&e, gp.dlls[i].code_hook); gp.dlls[i].code_hook = 0; }
                }
                vec_free(&scalls);
                vec_free(&uniq_stubs);
            }

            emu_snapshot_free(&peb_snap);
        }
    }

    emu_func_free(&ef);
    emu_free(&e);
    vec_free(&sc_stubs);
}
