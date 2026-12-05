// Run-time imports (analysis/dynimport.h) and their cross-program links (db/workspace.h): GetProcAddress by name /
// ordinal, handle and pointer globals, resolver wrappers, lazy_importer-style FNV-1a export hashes cracked against
// System32 and against a project's programs; projects of unrelated binaries (project_add_spec, project-new).
#include "test.h"
#include "analysis/apihash.h"
#include "analysis/dynimport.h"
#include "analysis/lowlevel.h"
#include "api/api.h"
#include "arch/asm.h"
#include "db/lib_tables.h"
#include "db/workspace.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {

bool open_dyn(CmdCtx* ctx, const char* file, bool no_debug) {
    ctx_init(ctx, SRC_CLI);
    ctx->deterministic = true;
    ctx->load.no_debug_info = no_debug;
    char path[512], err[512];
    const bool ok = ctx_open(ctx, fixture_path(file, path, sizeof(path)), nullptr, false, err, sizeof(err));
    CHECKF(ok, "open %s: %s", file, err);
    if (ok) ctx->db_path[0] = 0;
    return ok;
}

const DynImport* find_dyn(const Analysis* a, u8 kind, const char* name, u32 nth = 0) {
    for (u32 i = 0; i < a->dynimport_count; ++i) {
        const DynImport& d = a->dynimports[i];
        if (d.kind != kind) continue;
        const bool match = name ? d.name && !strcmp(d.name, name) : !d.name;
        if (match && !nth--) return &d;
    }
    return nullptr;
}

Rva export_rva(const Program* p, const char* name) {
    for (u32 i = 0; p && i < p->img.export_count; ++i)
        if (p->img.exports[i].name && !strcmp(p->img.exports[i].name, name)) return p->img.exports[i].rva;
    return RVA_NONE;
}

bool run_line(CmdCtx* ctx, const char* line, CmdOut* o) {
    out_init(o, false, 0);
    return cmd_run_line(ctx, line, o);
}

// Deletes the files of a flat directory and the directory.
void remove_flat_dir(const char* dir) {
    char pat[MAX_PATH + 8], path[MAX_PATH * 2];
    snprintf(pat, sizeof(pat), "%s\\*", dir);
    WIN32_FIND_DATAA fd;
    HANDLE f = FindFirstFileA(pat, &fd);
    if (f != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            snprintf(path, sizeof(path), "%s\\%s", dir, fd.cFileName);
            DeleteFileA(path);
        } while (FindNextFileA(f, &fd));
        FindClose(f);
    }
    RemoveDirectoryA(dir);
}

// An empty directory named after the process: a reused process id would find an earlier run's files.
void temp_dir(const char* name, char* out, u32 cap) {
    wchar_t w[MAX_PATH];
    GetTempPathW(MAX_PATH, w);
    char dir[MAX_PATH];
    utf8_from_wide(dir, sizeof(dir), w);
    snprintf(out, cap, "%speregrine-dyn-%lu-%s", dir, GetCurrentProcessId(), name);
    remove_flat_dir(out);
    CreateDirectoryA(out, nullptr);
}

struct SynthSym {
    const char* name;
    u64 va;
};

struct SynthResolveCtx {
    const SynthSym* syms;
    u32 count;
};

bool synth_resolve(void* user, const char* name, u64* va) {
    const SynthResolveCtx* ctx = (const SynthResolveCtx*)user;
    for (u32 i = 0; i < ctx->count; ++i)
        if (!strcmp(ctx->syms[i].name, name)) { *va = ctx->syms[i].va; return true; }
    return false;
}

Rva put_ascii(u8* buf, u32* off, const char* s) {
    const Rva r = *off;
    const u32 n = (u32)strlen(s) + 1;
    memcpy(buf + r, s, n);
    *off = (r + n + 3u) & ~3u;
    return r;
}

Rva put_wide(u8* buf, u32* off, const char* s) {
    const Rva r = *off;
    u32 pos = r;
    for (const char* p = s;; ++p) {
        buf[pos++] = (u8)*p;
        buf[pos++] = 0;
        if (!*p) break;
    }
    *off = (pos + 3u) & ~3u;
    return r;
}

}  // namespace

TEST(test_dynimport_fnv, "dynimports: fnv-1a") {
    CHECK(fnv1a32_str("", FNV1A32_BASIS, false) == 0x811C9DC5u);
    CHECK(fnv1a32_str("a", FNV1A32_BASIS, false) == 0xE40C292Cu);
    CHECK(fnv1a32_str("foobar", FNV1A32_BASIS, false) == 0xBF9CF968u);
    CHECK(fnv1a32_str("FooBar", FNV1A32_BASIS, true) == fnv1a32_str("foobar", FNV1A32_BASIS, false));
    CHECK(fnv1a32_str("fx_exported_mul", 0x2F6B19C7u, false) == 0x3D76EBFCu);      // the fixture's constant
}

// The lookups of dynimp.c, x64 and x86: what each site resolves, where the pointer goes, and the names / comments /
// decompiler output that come from it.
TEST(test_dynimport_sites, "dynimports: sites") {
    const char* exes[] = { "dynimp_x64_o2.exe", "dynimp_x86_o2.exe" };
    for (const char* exe : exes) {
        CmdCtx ctx;
        if (!open_dyn(&ctx, exe, true)) continue;
        const Analysis* a = ctx.an;
        const char* dll = strstr(exe, "x64") ? "dll_x64_o2.dll" : "dll_x86_o2.dll";
        const DynImport* mod = nullptr;         // load(): the one with the handle global
        for (u32 i = 0; i < a->dynimport_count && !mod; ++i)
            if (a->dynimports[i].kind == DI_MODULE && a->dynimports[i].slot != RVA_NONE &&
                a->dynimports[i].lib && !strcmp(a->dynimports[i].lib, dll))
                mod = &a->dynimports[i];
        CHECKF(mod && mod->lib && !strcmp(mod->lib, dll) && mod->slot != RVA_NONE, "%s: LoadLibrary + handle global", exe);
        // load(): g_add = GetProcAddress(g_fx, "fx_exported_add") -> pointer global
        const DynImport* add = find_dyn(a, DI_PROC, "fx_exported_add");
        CHECKF(add && add->lib && !strcmp(add->lib, dll) && add->slot != RVA_NONE && !(add->flags & DIF_WRAPPER), "%s: add", exe);
        // use_direct(): called right away; the module from the handle global
        const DynImport* mul = find_dyn(a, DI_PROC, "fx_exported_mul");
        CHECKF(mul && mul->lib && !strcmp(mul->lib, dll) && mul->use != RVA_NONE && mul->slot == RVA_NONE, "%s: mul", exe);
        // use_ordinal(): ordinal 7
        u32 ords = 0;
        for (u32 i = 0; i < a->dynimport_count; ++i) ords += (a->dynimports[i].flags & DIF_ORDINAL) && a->dynimports[i].ordinal == 7;
        CHECKF(ords == 1, "%s: by ordinal", exe);
        // use_wrapper(): through resolve() (clang specializes it to a constant-name tail jump)
        u32 wrapped = 0;
        for (u32 i = 0; i < a->dynimport_count; ++i)
            wrapped += (a->dynimports[i].flags & DIF_WRAPPER) && a->dynimports[i].name && !strcmp(a->dynimports[i].name, "fx_exported_add") &&
                       a->dynimports[i].use != RVA_NONE;
        CHECKF(wrapped == 1, "%s: wrapper call site", exe);
        // use_system(): GetModuleHandleW(L"kernel32.dll")
        const DynImport* tick = find_dyn(a, DI_PROC, "GetTickCount");
        CHECKF(tick && tick->lib && !_stricmp(tick->lib, "kernel32.dll"), "%s: GetModuleHandleW module", exe);
        // lazy_importer style: the dll's export isn't in the System32 dictionary, GetTickCount64 is.
        u32 mul_hash = 0;
        for (u32 i = 0; i < a->dynimport_count; ++i)
            mul_hash += a->dynimports[i].kind == DI_HASH && a->dynimports[i].hash == 0x3D76EBFCu && !a->dynimports[i].name &&
                        a->dynimports[i].use != RVA_NONE;
        CHECKF(mul_hash == 1, "%s: uncracked hash with its call site", exe);
        const DynImport* t64 = find_dyn(a, DI_HASH, "GetTickCount64");
        CHECKF(t64 && t64->seed == 0x5D21E0A3u && t64->hash == 0x6FA16531u && t64->use != RVA_NONE &&
                   t64->algo == apihash_algo_find("fnv1a") && (t64->flags & DIF_STRONG), "%s: cracked hash", exe);

        // load_via(): through a looked-up lookup function (its result, its global) and an imported one (wgl: one argument)
        const char* via[] = { "fx_via_result", "fx_via_global", "glFxture" };
        for (const char* v : via) {
            const DynImport* g = find_dyn(a, DI_PROC, v);
            CHECKF(g && g->slot != RVA_NONE, "%s: %s", exe, v);
            if (!g) continue;
            CHECKF(v[0] == 'g' ? !g->lib : g->lib && !strcmp(g->lib, dll), "%s: %s library %s", exe, v, g->lib ? g->lib : "-");
            CHECK(dynimport_is_function(*g) && dynimport_addr(*g) == g->slot);
        }

        // Libraries named indirectly. x86 /O2 addresses these frames by esp (tracked from the entry); the built path's
        // writer is a cdecl call whose argument pops come later: unknown there, never wrong.
        const struct { const char* fn; const char* lib; bool x86_unknown; } indirect[] = {
            { "fx_from_handle_ex", "fx_handle_ex.dll", false }, { "fx_from_built", "fx_built.dll", true },
            { "fx_from_append", "fx_append.dll", false }, { "fx_from_unknown", nullptr, false },
        };
        for (const auto& t : indirect) {
            const DynImport* g = find_dyn(a, DI_PROC, t.fn);
            const bool known = g && g->lib && t.lib && !strcmp(g->lib, t.lib);
            CHECKF(g && (known || (!g->lib && (!t.lib || (t.x86_unknown && strstr(exe, "x86"))))), "%s: %s library %s", exe, t.fn,
                   g && g->lib ? g->lib : "-");
            if (!t.lib && g) CHECKF(!(g->flags & DIF_PROCESS), "%s: %s not process module", exe, t.fn);
        }
        // use_process_module(): GetModuleHandle*(NULL) / GetModuleHandleEx*(0, NULL, &h) -> DIF_PROCESS, displayed as (process)
        const char* proc_fns[] = { "fx_from_process", "fx_from_process_global", "fx_from_process_ex" };
        for (const char* fn : proc_fns) {
            const DynImport* g = find_dyn(a, DI_PROC, fn);
            char dt[128], want[128];
            snprintf(want, sizeof(want), "(process)!%s", fn);
            CHECKF(g && !g->lib && (g->flags & DIF_PROCESS) && !strcmp(dynimport_lib(*g), "(process)") &&
                       !strcmp(dynimport_text(g, dt, sizeof(dt)), want),
                   "%s: %s process module %s", exe, fn, g ? dynimport_text(g, dt, sizeof(dt)) : "-");
        }
        // use_joined_handle(): GetModuleHandleA, else LoadLibraryA; the handle reaches the lookups over the join
        const char* joined[] = { "GetCurrentProcessorNumberEx", "GetNumaHighestNodeNumber", "GetLargePageMinimum" };
        for (const char* j : joined) {
            const DynImport* g = find_dyn(a, DI_PROC, j);
            CHECKF(g && g->lib && !_stricmp(g->lib, "kernel32.dll"), "%s: %s library %s", exe, j, g && g->lib ? g->lib : "-");
        }
        const DynImport* cor = find_dyn(a, DI_PROC, "CorExitProcess");      // the CRT's, both architectures
        CHECKF(cor && cor->lib && !strcmp(cor->lib, "mscoree.dll"), "%s: CorExitProcess library", exe);

        // Struct-field handle reload, multi-round module-loader wrappers, caller field propagation, %ENV% paths, "::" skip.
        const bool is_x64 = strstr(exe, "x64") != nullptr;
        const struct { const char* fn; const char* lib; bool x64_only; } extended[] = {
            { "fx_from_struct1", "fx_struct.dll", false },
            { "fx_from_struct2", "fx_struct.dll", false },
            { "fx_from_mod_wrapper", "fx_wrapped_mod.dll", false },
            { "fx_from_caller_field", "fx_caller_field.dll", true },
            { "fx_from_env", "fx_env.dll", false },
            { "fx_from_colon", "fx_colon.dll", true },
        };
        for (const auto& t : extended) {
            if (t.x64_only && !is_x64) continue;
            const DynImport* g = find_dyn(a, DI_PROC, t.fn);
            CHECKF(g && g->lib && !_stricmp(g->lib, t.lib), "%s: %s library %s", exe, t.fn, g && g->lib ? g->lib : "-");
        }

        // use_pyd_fallback(): NULL-handle probe deduplicated away, fallback .pyd LoadLibraryW pair merged.
        u32 tf_count = 0;
        const DynImport* tf = nullptr;
        for (u32 i = 0; i < a->dynimport_count; ++i)
            if (a->dynimports[i].kind == DI_PROC && a->dynimports[i].name && !strcmp(a->dynimports[i].name, "TF_AcquireFlexDelegate")) {
                tf = &a->dynimports[i];
                ++tf_count;
            }
        CHECKF(tf_count == 1 && tf && tf->lib &&
                   !_stricmp(tf->lib, "_pywrap_tensorflow_internal.pyd | _pywrap_tensorflow_interpreter_wrapper.pyd") &&
                   tf->use != RVA_NONE,
               "%s: TF_AcquireFlexDelegate count=%u lib=%s", exe, tf_count, tf && tf->lib ? tf->lib : "-");

        // use_nss_loader() -> fx_nss_init(): caller struct field (nss3.dll) + caller fallback HMODULE arguments.
        if (is_x64) {
            const DynImport* nss_init = find_dyn(a, DI_PROC, "NSS_Init");
            CHECKF(nss_init && nss_init->lib && !_stricmp(nss_init->lib, "nss3.dll"), "%s: NSS_Init library %s", exe,
                   nss_init && nss_init->lib ? nss_init->lib : "-");
        }
        const DynImport* pl_arena = find_dyn(a, DI_PROC, "PL_ArenaFinish");
        CHECKF(pl_arena && pl_arena->lib && !_stricmp(pl_arena->lib, "nss3.dll | plds4.dll"),
               "%s: PL_ArenaFinish library %s", exe, pl_arena && pl_arena->lib ? pl_arena->lib : "-");
        const DynImport* pr_cleanup = find_dyn(a, DI_PROC, "PR_Cleanup");
        CHECKF(pr_cleanup && pr_cleanup->lib && !_stricmp(pr_cleanup->lib, "nspr4.dll | nss3.dll"),
               "%s: PR_Cleanup library %s", exe, pr_cleanup && pr_cleanup->lib ? pr_cleanup->lib : "-");

        // use_xinput_fallback(): 5-way versioned DLL fallback chain lists all possible DLLs.
        const char* xinput_fns[] = { "XInputGetCapabilities", "XInputGetState" };
        for (const char* fn : xinput_fns) {
            const DynImport* g = find_dyn(a, DI_PROC, fn);
            CHECKF(g && g->lib && !_stricmp(g->lib, "xinput1_1.dll | xinput1_2.dll | xinput1_3.dll | xinput1_4.dll | xinput9_1_0.dll"),
                   "%s: %s library %s", exe, fn, g && g->lib ? g->lib : "-");
        }

        // fx_dsound_init(): lazy-initialized struct-field HMODULE (`if (!a1->h) a1->h = LoadLibraryA("dsound.dll")`).
        const char* dsound_fns[] = {
            "DirectSoundCreate8", "DirectSoundCreate", "DirectSoundEnumerateW",
            "DirectSoundCaptureCreate8", "DirectSoundCaptureCreate", "DirectSoundCaptureEnumerateW",
        };
        for (const char* fn : dsound_fns) {
            const DynImport* g = find_dyn(a, DI_PROC, fn);
            CHECKF(g && g->lib && !_stricmp(g->lib, "dsound.dll"), "%s: %s library %s", exe, fn,
                   g && g->lib ? g->lib : "-");
        }

        // fx_dbghelp_init(): large-frame (__chkstk) multi-branch built-path + fallback LoadLibraryA into lazy struct field.
        const char* dbghelp_fns[] = {
            "SymInitialize", "SymCleanup", "StackWalk64", "SymGetOptions", "SymSetOptions", "SymGetSearchPath",
        };
        for (const char* fn : dbghelp_fns) {
            const DynImport* g = find_dyn(a, DI_PROC, fn);
            CHECKF(g && g->lib && !_stricmp(g->lib, "dbghelp.dll"), "%s: %s library %s", exe, fn,
                   g && g->lib ? g->lib : "-");
        }

        // use_vulkan_loader() + use_vulkan_device(): string_view -> FilePath -> 2-level LoadLibraryExW wrapper ->
        // out-param *a1 reload across destructor -> GetProcAddress("vkGetInstanceProcAddr") -> *a2 calls & globals.
        const char* vk_fns[] = {
            "vkGetInstanceProcAddr", "vkEnumerateInstanceVersion", "vkCreateInstance",
            "vkGetDeviceProcAddr", "vkCmdDraw",
        };
        for (const char* fn : vk_fns) {
            const DynImport* g = find_dyn(a, DI_PROC, fn);
            CHECKF(g && g->lib && !_stricmp(g->lib, "vulkan-1.dll"), "%s: %s library %s", exe, fn,
                   g && g->lib ? g->lib : "-");
        }
        // use_vulkan_cmov_chain(): cmov DLL selection -> FilePath -> 2 forwarding wrappers -> LoadNativeLibrary ->
        // fx_bind_vk_table(tbl, HMODULE) reloading tbl->get_proc across calls (x64 caller_arg_lib + decomp field call).
        if (is_x64) {
            const char* cmov_fns[] = { "vkEnumerateInstanceExtensionProperties", "vkEnumerateInstanceLayerProperties" };
            for (const char* fn : cmov_fns) {
                const DynImport* g = find_dyn(a, DI_PROC, fn);
                CHECKF(g && g->lib && !_stricmp(g->lib, "vulkan-1.dll"), "%s: %s library %s", exe, fn,
                       g && g->lib ? g->lib : "-");
            }
            const DynImport* ext = find_dyn(a, DI_PROC, "vkEnumerateInstanceExtensionProperties");
            const Rva bf = ext && ext->func != NONE ? a->funcs[ext->func].start : RVA_NONE;
            CmdOut bo;
            char bline[128];
            snprintf(bline, sizeof(bline), "decompile 0x%llX", (unsigned long long)ctx_va(&ctx, bf));
            CHECKF(bf != RVA_NONE && run_line(&ctx, bline, &bo) &&
                       strstr(bo.buf.data, "vkGetInstanceProcAddr(0, \"vkEnumerateInstanceExtensionProperties\")") &&
                       strstr(bo.buf.data, "vkGetInstanceProcAddr(0, \"vkEnumerateInstanceLayerProperties\")"),
                   "%s: decompiled repeated struct-field getter calls\n%s", exe, bo.buf.data ? bo.buf.data : "");
            out_free(&bo);
        }

        // Names: the pointer global is dyn_<name>, the handle global hmod_<lib>; comments at sites and uses.
        char buf[256];
        const char* n = add ? an_name_at(a, add->slot, buf, sizeof(buf)) : nullptr;
        CHECKF(n && !strcmp(n, "dyn_fx_exported_add"), "%s: slot name %s", exe, n ? n : "-");
        n = mod ? an_name_at(a, mod->slot, buf, sizeof(buf)) : nullptr;
        CHECKF(n && !strncmp(n, "hmod_dll_x", 10), "%s: handle name %s", exe, n ? n : "-");
        n = mul ? an_auto_comment(a, mul->use, buf, sizeof(buf)) : nullptr;
        CHECKF(n && strstr(n, "fx_exported_mul"), "%s: use comment", exe);
        n = t64 ? an_auto_comment(a, t64->site, buf, sizeof(buf)) : nullptr;
        CHECKF(n && strstr(n, "GetTickCount64") && strstr(n, "fnv1a"), "%s: hash comment %s", exe, n ? n : "-");

        // Decompiler: calls through the global and right after GetProcAddress print the export's name.
        CmdOut o;
        char line[128];
        const Rva mf = mul && mul->func != NONE ? a->funcs[mul->func].start : RVA_NONE;
        snprintf(line, sizeof(line), "decompile 0x%llX", (unsigned long long)ctx_va(&ctx, mf));
        CHECKF(mf != RVA_NONE && run_line(&ctx, line, &o) && strstr(o.buf.data, "fx_exported_mul("), "%s: decompiled use", exe);
        out_free(&o);
        const Rva main_rva = an_resolve(a, "main");     // g_add(argc, 2) through the pointer global
        if (main_rva != RVA_NONE) {
            snprintf(line, sizeof(line), "decompile 0x%llX", (unsigned long long)ctx_va(&ctx, main_rva));
            CHECKF(run_line(&ctx, line, &o) && strstr(o.buf.data, "fx_exported_add("), "%s: decompiled global call", exe);
            out_free(&o);
        }
        CHECK(run_line(&ctx, "dynimports --kind hash --all", &o) && strstr(o.buf.data, "hash 0x3D76EBFC") &&
              strstr(o.buf.data, "GetTickCount64"));
        out_free(&o);
        CHECK(run_line(&ctx, "dynimports process", &o) && strstr(o.buf.data, "(process)!fx_from_process") &&
              strstr(o.buf.data, "(process)!fx_from_process_global") && strstr(o.buf.data, "(process)!fx_from_process_ex"));
        out_free(&o);
        ctx_free(&ctx);
    }
}

// tabdll.c fills a table with one call and returns it; calls through it have names in the dll and in another program.
TEST(test_dynimport_table, "dynimports: pointer tables") {
    const char* archs[] = { "x64", "x86" };
    for (const char* arch : archs) {
        char dll[64], exe[64];
        snprintf(dll, sizeof(dll), "tabdll_%s_o2.dll", arch);
        snprintf(exe, sizeof(exe), "tabuse_%s_o2.exe", arch);
        const u32 ps = !strcmp(arch, "x64") ? 8 : 4;
        CmdCtx ctx;
        CmdOut o;
        char buf[256];
        if (open_dyn(&ctx, dll, true)) {
            const Analysis* a = ctx.an;
            const DynImport* t = find_dyn(a, DI_TABLE, nullptr);
            const Rva load = export_rva(ctx.prog, "fx_load_table"), other = export_rva(ctx.prog, "fx_other_pointer");
            CHECKF(t && t->hash == 3 && t->lib && strstr(t->lib, "dll_x") && t->slot != RVA_NONE, "%s: table record", dll);
            CHECKF(t && t->use == load, "%s: returned by fx_load_table", dll);
            const char* names[] = { "fx_exported_add", "fx_exported_mul", "fx_table_third" };
            for (u32 i = 0; i < 3 && t; ++i) {
                const DynImport* m = an_table_member(a, load, i * ps);
                CHECKF(m && m->name && !strcmp(m->name, names[i]) && m->slot == t->slot + i * ps && (m->flags & DIF_TABLE), "%s: entry %u", dll, i);
                const char* n = an_name_at(a, t->slot + i * ps, buf, sizeof(buf));
                CHECKF(n && !strncmp(n, "dyn_", 4) && !strcmp(n + 4, names[i]), "%s: entry %u named %s", dll, i, n ? n : "-");
            }
            CHECK(!an_table_member(a, load, 3 * ps) && !an_table_member(a, load, 1) && !an_table_member(a, other, 0));
            CHECK(t && an_dynimport_at(a, t->site) == t);       // before its entries
            const char* c = t ? an_auto_comment(a, t->site, buf, sizeof(buf)) : nullptr;
            CHECKF(c && strstr(c, "3 functions of"), "%s: comment %s", dll, c ? c : "-");
            CHECK(run_line(&ctx, "decompile fx_use_table", &o) && strstr(o.buf.data, "fx_exported_mul("));
            out_free(&o);
            ctx_free(&ctx);
        }
        if (!open_dyn(&ctx, exe, false)) continue;
        CHECKF(run_line(&ctx, "decompile use_table", &o) && strstr(o.buf.data, "fx_exported_add(") && strstr(o.buf.data, "fx_exported_mul("),
               "%s: names without a project\n%s", exe, o.buf.data);          // from the dll next to it
        out_free(&o);
        CHECKF(run_line(&ctx, "decompile use_table --project", &o) && strstr(o.buf.data, "fx_exported_add(") && strstr(o.buf.data, "fx_exported_mul(") &&
                   strstr(o.buf.data, "fx_table_third"), "%s: names through the dll's table\n%s", exe, o.buf.data);
        out_free(&o);
        CHECK(run_line(&ctx, "decompile use_other --project", &o) && !strstr(o.buf.data, "fx_exported"));
        out_free(&o);
        // A C++ import is called by the name the listing shows.
        CHECKF(run_line(&ctx, "decompile use_method", &o) && strstr(o.buf.data, "FxComment::Append(") && !strstr(o.buf.data, "?Append@"),
               "%s: demangled import\n%s", exe, o.buf.data);
        out_free(&o);
        CHECK(!lib_table_member(ctx.prog, 0, 0, buf, sizeof(buf)) && !lib_table_member(ctx.prog, RVA_NONE, 0, buf, sizeof(buf)));
        ctx_free(&ctx);
    }
}

// The implicit project of dynimp.exe holds the dll it LoadLibrary's (no import of it at all); its lookups link to the
// dll's exports, the uncracked hash cracks against them, and the dll's exports have callers in the exe.
TEST(test_dynimport_links, "dynimports: cross-program links") {
    const char* exes[] = { "dynimp_x64_o2.exe", "dynimp_x86_o2.exe" };
    for (const char* exe : exes) {
        CmdCtx ctx;
        if (!open_dyn(&ctx, exe, false)) continue;
        Workspace* ws = ctx_workspace(&ctx, true);
        CHECKF(ws && ws_count(ws) == 2, "%s: implicit project with the LoadLibrary'd dll", exe);
        if (!ws || ws_count(ws) != 2) { ctx_free(&ctx); continue; }
        const Program* dll = ws_program(ws, 1);
        const Rva add = export_rva(dll, "fx_exported_add"), mul = export_rva(dll, "fx_exported_mul");
        u32 nl;
        const XLink* L = ws_links(ws, &nl);
        u32 dyn = 0, hashed = 0;
        for (u32 i = 0; i < nl; ++i) {
            dyn += L[i].kind == XL_DYNAMIC && L[i].to == 1;
            hashed += L[i].kind == XL_HASH && L[i].to == 1 && L[i].target == mul;
        }
        CHECKF(dyn >= 5 && hashed == 1, "%s: %u dynamic, %u hash links", exe, dyn, hashed);
        const Analysis* a = ctx.an;
        const DynImport* ga = find_dyn(a, DI_PROC, "fx_exported_add");
        ProgAddr t;
        CHECKF(ga && ws_resolve(ws, 0, ga->slot, &t) && t.prog == 1 && t.rva == add, "%s: resolve the pointer global", exe);
        u32 xf;     // a call through the global (main: g_add(argc, 2))
        const u32 nx = ga ? an_xrefs_to(a, ga->slot, &xf) : 0;
        bool via_call = false;
        for (u32 k = 0; k < nx; ++k)
            if (a->xrefs[xf + k].kind != XREF_WRITE) via_call |= ws_resolve(ws, 0, a->xrefs[xf + k].from, &t) && t.rva == add;
        CHECKF(via_call, "%s: resolve a call through the global", exe);
        const DynImport* gm = find_dyn(a, DI_PROC, "fx_exported_mul");
        CHECKF(gm && ws_resolve(ws, 0, gm->use, &t) && t.prog == 1 && t.rva == mul, "%s: resolve the call of the result", exe);
        // Callers of mul: GetProcAddress use + the hashed lookup's call.
        ProgCaller c[16];
        const u32 nc = ws_callers(ws, ProgAddr{ 1, mul }, c, 16);
        u32 links_dyn = 0, links_hash = 0;
        for (u32 i = 0; i < nc && i < 16; ++i) {
            links_dyn += c[i].link == XL_DYNAMIC && c[i].site.prog == 0;
            links_hash += c[i].link == XL_HASH && c[i].site.prog == 0;
        }
        CHECKF(links_dyn == 1 && links_hash == 1, "%s: callers of mul %u (%u dynamic, %u hash)", exe, nc, links_dyn, links_hash);
        WsDep deps[32];
        const u32 nd = ws_dependencies(ws, 0, deps, 32);
        bool runtime = false;
        for (u32 i = 0; i < nd; ++i) runtime |= deps[i].runtime && deps[i].prog == 1 && deps[i].dynamic >= 5;
        CHECKF(runtime, "%s: run-time dependency", exe);
        CmdOut o;
        CHECK(run_line(&ctx, "dynimports --project", &o) && strstr(o.buf.data, "-> dll_x") && strstr(o.buf.data, "fx_exported_mul"));
        out_free(&o);
        CHECK(run_line(&ctx, "programs", &o) && strstr(o.buf.data, "[loaded at run time]"));
        out_free(&o);
        ctx_free(&ctx);
    }
}

// Projects of binaries that don't import each other: folders, patterns, several files at once.
TEST(test_dynimport_projects, "dynimports: projects of unrelated binaries") {
    char dir[MAX_PATH], src[512], proj[MAX_PATH], err[512];
    temp_dir("bins", dir, sizeof(dir));
    const char* files[] = { "basic_x64_o2.exe", "dynimp_x64_o2.exe", "dll_x64_o2.dll", "xprog_x64_o2.exe" };
    for (const char* f : files) {
        char dst[MAX_PATH];
        snprintf(dst, sizeof(dst), "%s\\%s", dir, f);
        CHECK(CopyFileA(fixture_path(f, src, sizeof(src)), dst, FALSE));
    }
    char junk[MAX_PATH];
    snprintf(junk, sizeof(junk), "%s\\notes.txt", dir);
    HANDLE h = CreateFileA(junk, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(h, "hello", 5, &w, nullptr); CloseHandle(h); }

    Project pr;
    snprintf(proj, sizeof(proj), "%s\\all.pgproj", dir);
    CHECK(project_init(&pr, proj));
    u32 listed = 0;
    char pat[MAX_PATH];
    snprintf(pat, sizeof(pat), "%s\\*.exe", dir);
    CHECK(project_add_spec(&pr, pat, &listed, err, sizeof(err)) == 3 && listed == 0);
    CHECK(project_add_spec(&pr, dir, &listed, err, sizeof(err)) == 1 && listed == 3);       // the folder: + the dll, no notes.txt
    CHECK(pr.programs.count == 4 && !strcmp(strpool_get(&pr.pool, pr.programs.data[0].name), "basic_x64_o2.exe"));
    CHECK(project_add_spec(&pr, junk, &listed, err, sizeof(err)) == 1);                     // named directly: as it is
    snprintf(pat, sizeof(pat), "%s\\nothing*.exe", dir);
    CHECK(project_add_spec(&pr, pat, &listed, err, sizeof(err)) == 0 && err[0]);
    project_free(&pr);

    // Commands: project-new with several binaries, project-add of a folder; the unrelated exes share the project.
    CmdCtx ctx;
    ctx_init(&ctx, SRC_CLI);
    CmdOut o;
    char line[1600];
    snprintf(line, sizeof(line), "project-new \"%s\" \"%s\\dynimp_x64_o2.exe\" \"%s\\xprog_x64_o2.exe\"", proj, dir, dir);
    CHECK(run_line(&ctx, line, &o) && strstr(o.buf.data, "added program 1") && strstr(o.buf.data, "(2 programs)"));
    out_free(&o);
    snprintf(line, sizeof(line), "project-add \"%s\" \"%s\"", proj, dir);
    CHECK(run_line(&ctx, line, &o) && strstr(o.buf.data, "2 already in the project") && strstr(o.buf.data, "dll_x64_o2.dll"));
    out_free(&o);
    CHECK(ctx_open(&ctx, proj, "dll_x64_o2.dll", false, err, sizeof(err)));
    if (ctx.prog) {
        ctx.db_path[0] = 0;
        // Callers of mul in the dll: xprog's import and dynimp's GetProcAddress + hashed lookups.
        CHECK(run_line(&ctx, "xrefs fx_exported_mul --project", &o) && strstr(o.buf.data, "3 references from other programs"));
        out_free(&o);
    }
    ctx_free(&ctx);
    remove_flat_dir(dir);
}

// Synthetic x64 Win64 tests for libc++ stack SSO paths (std::optional<std::wstring>, uninitialized std::wstring,
// narrow std::string, stale pre-call slot reuse, callee-saved alias, and HMODULE preservation across nearby-stack calls).
TEST(test_dynimport_libcxx_sso, "dynimports: libc++ stack SSO") {
    constexpr u64 BASE = 0x140000000ull;
    constexpr Rva TEXT_RVA = 0x1000, TEXT_SIZE = 0x1000;
    constexpr Rva RDATA_RVA = 0x2000, RDATA_SIZE = 0x1000;
    constexpr Rva IAT_LOADLIB_EX_W = 0x2000;
    constexpr Rva IAT_LOADLIB_W = 0x2008;
    constexpr Rva IAT_LOADLIB_A = 0x2010;
    constexpr Rva IAT_GETPROC = 0x2018;

    u8 img_buf[0x3000] = {};
    u32 roff = 0x2100;
    const Rva r_wstr_wlanapi = put_wide(img_buf, &roff, "%WINDIR%\\system32\\wlanapi.dll");
    const Rva r_str_open = put_ascii(img_buf, &roff, "WlanOpenHandle");
    const Rva r_str_enum = put_ascii(img_buf, &roff, "WlanEnumInterfaces");
    const Rva r_str_query = put_ascii(img_buf, &roff, "WlanQueryInterface");
    const Rva r_str_close = put_ascii(img_buf, &roff, "WlanCloseHandle");
    const Rva r_str_narrow_path = put_ascii(img_buf, &roff, "%WINDIR%\\system32\\custom_narrow.dll");
    const Rva r_str_narrow_proc = put_ascii(img_buf, &roff, "NarrowSsoProc");
    const Rva r_wstr_keep = put_wide(img_buf, &roff, "keep_handle.dll");
    const Rva r_str_keep_proc = put_ascii(img_buf, &roff, "KeepHandleProc");

    const SynthSym ssyms[] = {
        { "__imp_LoadLibraryExW", BASE + IAT_LOADLIB_EX_W },
        { "__imp_LoadLibraryW", BASE + IAT_LOADLIB_W },
        { "__imp_LoadLibraryA", BASE + IAT_LOADLIB_A },
        { "__imp_GetProcAddress", BASE + IAT_GETPROC },
        { "wstr_wlanapi", BASE + r_wstr_wlanapi },
        { "str_WlanOpenHandle", BASE + r_str_open },
        { "str_WlanEnumInterfaces", BASE + r_str_enum },
        { "str_WlanQueryInterface", BASE + r_str_query },
        { "str_WlanCloseHandle", BASE + r_str_close },
        { "str_narrow_path", BASE + r_str_narrow_path },
        { "str_NarrowSsoProc", BASE + r_str_narrow_proc },
        { "wstr_keep_handle", BASE + r_wstr_keep },
        { "str_KeepHandleProc", BASE + r_str_keep_proc },
    };
    SynthResolveCtx rctx = { ssyms, ARRAY_COUNT(ssyms) };

    const char* code =
        "entry:\n"
        "  sub rsp, 0x28\n"
        "  call fn_prezero_opt_wstring\n"
        "  call fn_uninit_wstring\n"
        "  call fn_narrow_string\n"
        "  call fn_stale_slot_wstring\n"
        "  call fn_rbx_alias_wstring\n"
        "  call fn_keep_hmodule_across_call\n"
        "  add rsp, 0x28\n"
        "  ret\n"
        "sub_expand:\n"
        "  mov eax, 1\n"
        "  ret\n"
        // Case 1: pre-zeroed libc++ std::optional<std::wstring> + movaps + cmovnz
        "fn_prezero_opt_wstring:\n"
        "  sub rsp, 0x88\n"
        "  xorps xmm0, xmm0\n"
        "  movaps xmmword ptr [rsp+0x40], xmm0\n"
        "  movaps xmmword ptr [rsp+0x30], xmm0\n"
        "  lea rax, [wstr_wlanapi]\n"
        "  mov qword ptr [rsp+0x20], rax\n"
        "  mov qword ptr [rsp+0x28], 29\n"
        "  lea rcx, [rsp+0x30]\n"
        "  lea rdx, [rsp+0x20]\n"
        "  call sub_expand\n"
        "  cmp byte ptr [rsp+0x48], 1\n"
        "  jnz c1_done\n"
        "  lea rcx, [rsp+0x32]\n"
        "  test byte ptr [rsp+0x30], 1\n"
        "  cmovnz rcx, qword ptr [rsp+0x40]\n"
        "  xor edx, edx\n"
        "  mov r8d, 8\n"
        "  call qword ptr [__imp_LoadLibraryExW]\n"
        "  test rax, rax\n"
        "  jz c1_done\n"
        "  mov rcx, rax\n"
        "  lea rdx, [str_WlanOpenHandle]\n"
        "  call qword ptr [__imp_GetProcAddress]\n"
        "c1_done:\n"
        "  add rsp, 0x88\n"
        "  ret\n"
        // Case 2: uninitialized libc++ std::wstring + diamond branch (V_DEREF_FRAME + diff 14)
        "fn_uninit_wstring:\n"
        "  sub rsp, 0x88\n"
        "  lea rax, [wstr_wlanapi]\n"
        "  mov qword ptr [rsp+0x20], rax\n"
        "  mov qword ptr [rsp+0x28], 29\n"
        "  lea rcx, [rsp+0x30]\n"
        "  lea rdx, [rsp+0x20]\n"
        "  call sub_expand\n"
        "  test byte ptr [rsp+0x30], 1\n"
        "  jz c2_short\n"
        "  mov rcx, qword ptr [rsp+0x40]\n"
        "  jmp c2_load\n"
        "c2_short:\n"
        "  lea rcx, [rsp+0x32]\n"
        "c2_load:\n"
        "  xor edx, edx\n"
        "  mov r8d, 8\n"
        "  call qword ptr [__imp_LoadLibraryExW]\n"
        "  test rax, rax\n"
        "  jz c2_done\n"
        "  mov rcx, rax\n"
        "  lea rdx, [str_WlanEnumInterfaces]\n"
        "  call qword ptr [__imp_GetProcAddress]\n"
        "c2_done:\n"
        "  add rsp, 0x88\n"
        "  ret\n"
        // Case 3: libc++ narrow std::string SSO (+1 vs +16, diff 15) -> LoadLibraryA
        "fn_narrow_string:\n"
        "  sub rsp, 0x88\n"
        "  lea rax, [str_narrow_path]\n"
        "  mov qword ptr [rsp+0x20], rax\n"
        "  mov qword ptr [rsp+0x28], 35\n"
        "  lea rcx, [rsp+0x30]\n"
        "  lea rdx, [rsp+0x20]\n"
        "  call sub_expand\n"
        "  lea rcx, [rsp+0x31]\n"
        "  test byte ptr [rsp+0x30], 1\n"
        "  cmovnz rcx, qword ptr [rsp+0x40]\n"
        "  call qword ptr [__imp_LoadLibraryA]\n"
        "  test rax, rax\n"
        "  jz c3_done\n"
        "  mov rcx, rax\n"
        "  lea rdx, [str_NarrowSsoProc]\n"
        "  call qword ptr [__imp_GetProcAddress]\n"
        "c3_done:\n"
        "  add rsp, 0x88\n"
        "  ret\n"
        // Case 4: stale non-zero store before sub_expand(&var_48, &var_58)
        "fn_stale_slot_wstring:\n"
        "  sub rsp, 0x88\n"
        "  mov qword ptr [rsp+0x40], 1\n"
        "  lea rax, [wstr_wlanapi]\n"
        "  mov qword ptr [rsp+0x20], rax\n"
        "  mov qword ptr [rsp+0x28], 29\n"
        "  lea rcx, [rsp+0x30]\n"
        "  lea rdx, [rsp+0x20]\n"
        "  call sub_expand\n"
        "  lea rcx, [rsp+0x32]\n"
        "  test byte ptr [rsp+0x30], 1\n"
        "  cmovnz rcx, qword ptr [rsp+0x40]\n"
        "  xor edx, edx\n"
        "  mov r8d, 8\n"
        "  call qword ptr [__imp_LoadLibraryExW]\n"
        "  test rax, rax\n"
        "  jz c4_done\n"
        "  mov rcx, rax\n"
        "  lea rdx, [str_WlanQueryInterface]\n"
        "  call qword ptr [__imp_GetProcAddress]\n"
        "c4_done:\n"
        "  add rsp, 0x88\n"
        "  ret\n"
        // Case 5: stack object address held in callee-saved rbx across sub_expand
        "fn_rbx_alias_wstring:\n"
        "  push rbx\n"
        "  sub rsp, 0x80\n"
        "  lea rbx, [rsp+0x30]\n"
        "  lea rax, [wstr_wlanapi]\n"
        "  mov qword ptr [rsp+0x20], rax\n"
        "  mov qword ptr [rsp+0x28], 29\n"
        "  mov rcx, rbx\n"
        "  lea rdx, [rsp+0x20]\n"
        "  call sub_expand\n"
        "  lea rcx, [rbx+2]\n"
        "  test byte ptr [rbx], 1\n"
        "  cmovnz rcx, qword ptr [rbx+0x10]\n"
        "  xor edx, edx\n"
        "  mov r8d, 8\n"
        "  call qword ptr [__imp_LoadLibraryExW]\n"
        "  test rax, rax\n"
        "  jz c5_done\n"
        "  mov rcx, rax\n"
        "  lea rdx, [str_WlanCloseHandle]\n"
        "  call qword ptr [__imp_GetProcAddress]\n"
        "c5_done:\n"
        "  add rsp, 0x80\n"
        "  pop rbx\n"
        "  ret\n"
        // Case 6: HMODULE at [rsp+0x40] across a call taking an unrelated local at [rsp+0x30]
        "fn_keep_hmodule_across_call:\n"
        "  sub rsp, 0x88\n"
        "  test ecx, ecx\n"
        "  jz c6_alt\n"
        "  lea rcx, [wstr_keep_handle]\n"
        "  call qword ptr [__imp_LoadLibraryW]\n"
        "  mov qword ptr [rsp+0x40], rax\n"
        "  jmp c6_join\n"
        "c6_alt:\n"
        "  xor eax, eax\n"
        "  mov qword ptr [rsp+0x40], rax\n"
        "c6_join:\n"
        "  lea rcx, [rsp+0x30]\n"
        "  call sub_expand\n"
        "  mov rcx, qword ptr [rsp+0x40]\n"
        "  lea rdx, [str_KeepHandleProc]\n"
        "  call qword ptr [__imp_GetProcAddress]\n"
        "  add rsp, 0x88\n"
        "  ret\n";

    AsmOpts aopts = {};
    aopts.arch = ARCH_X64;
    aopts.va = BASE + TEXT_RVA;
    aopts.resolve = synth_resolve;
    aopts.user = &rctx;
    AsmResult ares = {};
    CHECKF(asm_assemble(&aopts, code, img_buf + TEXT_RVA, TEXT_SIZE, &ares), "asm line %u: %s", ares.err_line, ares.err);
    if (!ares.size) return;

    LoadOptions lopts = {};
    lopts.format = FMT_RAW;
    lopts.arch = ARCH_X64;
    lopts.has_base = true;
    lopts.base = BASE;
    lopts.has_entry = true;
    lopts.entry = BASE + TEXT_RVA;
    lopts.no_debug_info = true;
    Program p = {};
    char err[256];
    CHECKF(program_open_buffer(&p, img_buf, sizeof(img_buf), "synth_sso.exe", err, sizeof(err), &lopts), "open: %s", err);
    if (!p.img.mem) return;
    p.img.format = FMT_PE;
    p.img.abi = ABI_WIN64;
    Segment* segs = arena_push_array<Segment>(&p.arena, 2);
    CHECK(segs != nullptr);
    if (segs) {
        segs[0] = Segment{ TEXT_RVA, TEXT_SIZE, TEXT_RVA, TEXT_SIZE, SEG_READ | SEG_EXEC | SEG_CODE, ".text", nullptr };
        segs[1] = Segment{ RDATA_RVA, RDATA_SIZE, RDATA_RVA, RDATA_SIZE, SEG_READ | SEG_IDATA, ".rdata", nullptr };
        p.img.segs = segs;
        p.img.seg_count = 2;
    }
    Symbol* syms = arena_push_array<Symbol>(&p.arena, 5);
    CHECK(syms != nullptr);
    if (syms) {
        syms[0] = Symbol{ TEXT_RVA, SYM_ENTRY, "entry", "entry" };
        syms[1] = Symbol{ IAT_LOADLIB_EX_W, SYM_IMPORT, "LoadLibraryExW", "LoadLibraryExW" };
        syms[2] = Symbol{ IAT_LOADLIB_W, SYM_IMPORT, "LoadLibraryW", "LoadLibraryW" };
        syms[3] = Symbol{ IAT_LOADLIB_A, SYM_IMPORT, "LoadLibraryA", "LoadLibraryA" };
        syms[4] = Symbol{ IAT_GETPROC, SYM_IMPORT, "GetProcAddress", "GetProcAddress" };
        p.syms = syms;
        p.sym_count = 5;
    }
    Analysis a = {};
    CHECK(analysis_run(&p, &a, nullptr));
    const struct { const char* proc; const char* lib; } want[] = {
        { "WlanOpenHandle", "wlanapi.dll" },
        { "WlanEnumInterfaces", "wlanapi.dll" },
        { "NarrowSsoProc", "custom_narrow.dll" },
        { "WlanQueryInterface", "wlanapi.dll" },
        { "WlanCloseHandle", "wlanapi.dll" },
        { "KeepHandleProc", "keep_handle.dll" },
    };
    for (const auto& w : want) {
        const DynImport* d = find_dyn(&a, DI_PROC, w.proc);
        CHECKF(d && d->lib && !_stricmp(d->lib, w.lib), "sso %s: lib=%s (want %s)",
               w.proc, d && d->lib ? d->lib : "-", w.lib);
    }
    analysis_free(&a);
    program_close(&p);
}
