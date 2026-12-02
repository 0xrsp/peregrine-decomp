// Run-time imports (analysis/dynimport.h) of real binaries: tests/fixtures/lazyimp/, built by
// tools/gen_lazyimp_fixtures.ps1 with MSVC, clang and mingw at several optimisation levels and committed. Each binary
// comes with the truth its own run printed (<name>.truth.txt: per lookup the function, kind, dll!export, flags and the
// global the pointer is kept in). Every row has to be found in that function with the right export, its call / global,
// the global's dyn_ name and the name at the call in decompiled C; no record may name something the truth doesn't
// have. `-v` prints a table per binary.
#include "test.h"
#include "analysis/apihash.h"
#include "analysis/dynimport.h"
#include "api/api.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct LiRow {
    Rva func;
    char fname[64];
    char kind[16];
    char dll[32];
    char name[64];
    char flags[8];
    Rva slot;
};

struct LiStats {
    u32 rows, found, use, slot, names, decomp, decomp_tried, extra, copies, uncracked;
};

const char* li_dir(char* buf, u32 cap) {
    snprintf(buf, cap, "%s/tests/fixtures/lazyimp", PG_SOURCE_DIR);
    return buf;
}

u32 li_read_truth(const char* path, LiRow* rows, u32 cap) {
    FILE* f = fopen(path, "rb");
    if (!f) return 0;
    char line[512];
    u32 n = 0;
    while (fgets(line, sizeof(line), f) && n < cap) {
        if (!strncmp(line, "checksum", 8)) continue;
        LiRow& r = rows[n];
        char slot[16];
        unsigned func = 0;
        if (sscanf(line, "%x\t%63s\t%15s\t%31s\t%63s\t%7s\t%15s", &func, r.fname, r.kind, r.dll, r.name, r.flags, slot) != 7) continue;
        r.func = func;
        r.slot = strcmp(slot, "-") ? (Rva)strtoul(slot, nullptr, 16) : RVA_NONE;
        if (!strcmp(r.name, "-")) r.name[0] = 0;
        ++n;
    }
    fclose(f);
    return n;
}

bool li_flag(const LiRow& r, char c) { return strchr(r.flags, c) != nullptr; }

// The functions a lookup of the site function `func` may be in: itself and, unoptimised, the helpers it calls
// (lazy_function<...>::get() and what that calls), five levels deep.
struct LiScope {
    u32 f[64];
    u32 n;
};

void li_scope(const Analysis* a, Rva func, LiScope* s) {
    s->n = 0;
    const u32 f0 = an_func_at(a, func);
    if (f0 == NONE) return;
    s->f[s->n++] = f0;
    for (u32 lo = 0, depth = 0; depth < 5; ++depth) {
        const u32 hi = s->n;
        for (u32 k = lo; k < hi; ++k) {
            const Func& fn = a->funcs[s->f[k]];
            for (u32 b = fn.first_block; b < fn.first_block + fn.block_count; ++b)
                for (u32 i = a->blocks[b].first_insn; i < a->blocks[b].first_insn + a->blocks[b].insn_count; ++i) {
                    const Insn& in = a->insns[i];
                    if (in.flow != FLOW_CALL || in.target == RVA_NONE) continue;
                    const u32 g = an_func_at(a, in.target);
                    bool dup = g == NONE;
                    for (u32 j = 0; j < s->n && !dup; ++j) dup = s->f[j] == g;
                    if (!dup && s->n < ARRAY_COUNT(s->f)) s->f[s->n++] = g;
                }
        }
        lo = hi;
    }
}

// The record of a truth row: its kind, library and name, in the row's function (or its helpers).
bool li_matches(const Analysis* a, const DynImport& d, const LiRow& r, const LiScope& sc) {
    bool in = false;
    for (u32 k = 0; k < sc.n && !in; ++k) in = d.func == sc.f[k];
    if (!in) return false;
    if (!d.lib || _stricmp(d.lib, r.dll)) return false;
    if (!strcmp(r.kind, "hash")) return d.kind == DI_HASH && !(d.flags & DIF_MODULE_HASH) && d.name && !strcmp(d.name, r.name);
    if (!strcmp(r.kind, "modhash")) return d.kind == DI_HASH && (d.flags & DIF_MODULE_HASH);
    if (!strcmp(r.kind, "module")) return d.kind == DI_MODULE;
    if (!strcmp(r.kind, "proc")) {
        if (d.kind != DI_PROC) return false;
        if (r.name[0] == '#') return (d.flags & DIF_ORDINAL) && d.ordinal == (u16)atoi(r.name + 1);
        return d.name && !strcmp(d.name, r.name);
    }
    return false;
}

bool li_decompiled_has(CmdCtx* ctx, Rva func, const char* name) {
    char line[96], call[80];
    snprintf(line, sizeof(line), "decompile 0x%llX", (unsigned long long)ctx_va(ctx, func));
    snprintf(call, sizeof(call), "%s(", name);
    CmdOut o;
    out_init(&o, false, 0);
    const bool ok = cmd_run_line(ctx, line, &o) && o.buf.data && strstr(o.buf.data, call);
    out_free(&o);
    return ok;
}

// A function reading `slot` that calls through it (use_globals): its decompiled C names the export.
bool li_slot_call_named(CmdCtx* ctx, Rva slot, const char* name) {
    const Analysis* a = ctx->an;
    u32 first;
    const u32 n = an_xrefs_to(a, slot, &first);
    for (u32 k = 0; k < n; ++k) {
        if (a->xrefs[first + k].kind == XREF_WRITE) continue;
        const u32 f = an_func_containing(a, a->xrefs[first + k].from);
        if (f != NONE && li_decompiled_has(ctx, a->funcs[f].start, name)) return true;
    }
    return false;
}

void li_check_binary(const char* dir, const char* exe, LiStats* st) {
    char path[600];
    snprintf(path, sizeof(path), "%s/%s.truth.txt", dir, exe);
    static LiRow rows[256];
    const u32 nrows = li_read_truth(path, rows, 256);
    CHECKF(nrows >= 10, "%s: truth rows %u", exe, nrows);
    CmdCtx ctx;
    ctx_init(&ctx, SRC_CLI);
    ctx.deterministic = true;
    char err[512];
    snprintf(path, sizeof(path), "%s/%s.exe", dir, exe);
    const bool ok = ctx_open(&ctx, path, nullptr, false, err, sizeof(err));
    CHECKF(ok, "open %s: %s", exe, err);
    if (!ok) { ctx_free(&ctx); return; }
    ctx.db_path[0] = 0;
    const Analysis* a = ctx.an;
    u8* used = (u8*)calloc(a->dynimport_count + 1, 1);
    st->rows += nrows;
    char buf[256];
    static LiScope scope[256];
    static Rva use_func[256];               // function with the call through a matched record's result
    for (u32 i = 0; i < nrows; ++i) {
        li_scope(a, rows[i].func, &scope[i]);
        use_func[i] = RVA_NONE;
    }
    for (u32 i = 0; i < nrows; ++i) {
        const LiRow& r = rows[i];
        const DynImport* d = nullptr;
        LiScope own = scope[i];             // its own function first
        own.n = own.n ? 1 : 0;
        for (u32 pass = 0; pass < 2 && !d; ++pass)
            for (u32 k = 0; k < a->dynimport_count && !d; ++k)
                if (!used[k] && li_matches(a, a->dynimports[k], r, pass ? scope[i] : own)) { d = &a->dynimports[k]; used[k] = 1; }
        CHECKF(d, "%s: %s %s %s!%s not found", exe, r.fname, r.kind, r.dll, r.name);
        if (!d) continue;
        ++st->found;
        CHECKF(!li_flag(r, 'i') || (d->form & (AHN_LOWER | AHN_UPPER)), "%s: %s %s case-insensitive", exe, r.fname, r.name);
        CHECKF(li_flag(r, 'w') == ((d->flags & DIF_WRAPPER) != 0), "%s: %s %s through a wrapper", exe, r.fname, r.name);
        if (strcmp(r.kind, "module") && li_flag(r, 'c')) {
            st->use += d->use != RVA_NONE;
            CHECKF(d->use != RVA_NONE, "%s: %s %s: no call through the result", exe, r.fname, r.name);
            const u32 uf = d->use != RVA_NONE ? an_func_containing(a, d->use) : NONE;
            if (uf != NONE && r.name[0] != '#') use_func[i] = a->funcs[uf].start;     // by ordinal: no name to show
        }
        if (r.slot != RVA_NONE && !strcmp(r.kind, "module")) {      // a handle global: hmod_<library>
            st->slot += d->slot == r.slot;
            CHECKF(d->slot == r.slot, "%s: %s %s: handle slot %X, want %X", exe, r.fname, r.dll, d->slot, r.slot);
            const char* n = an_name_at(a, r.slot, buf, sizeof(buf));
            st->names += n && !strncmp(n, "hmod_", 5);
            CHECKF(n && !strncmp(n, "hmod_", 5), "%s: %s handle named %s", exe, r.dll, n ? n : "-");
        } else if (r.slot != RVA_NONE) {
            st->slot += d->slot == r.slot;
            CHECKF(d->slot == r.slot, "%s: %s %s: slot %X, want %X", exe, r.fname, r.name, d->slot, r.slot);
            const char* n = an_name_at(a, r.slot, buf, sizeof(buf));
            const bool named = n && !strncmp(n, "dyn_", 4) && !strcmp(n + 4, r.name);
            st->names += named;
            CHECKF(named, "%s: %s global named %s", exe, r.name, n ? n : "-");
            ++st->decomp_tried;
            const bool dc = li_slot_call_named(&ctx, r.slot, r.name);
            st->decomp += dc;
            CHECKF(dc, "%s: the call through dyn_%s decompiles as %s()", exe, r.name, r.name);
        }
    }
    // Decompiled C of the functions with the calls (the site function, or unoptimised its helper): the export's name
    // at the call. Each function once.
    for (u32 i = 0; i < nrows; ++i) {
        if (use_func[i] == RVA_NONE) continue;
        bool first = true;
        for (u32 j = 0; j < i && first; ++j) first = use_func[j] != use_func[i];
        if (!first) continue;
        CmdOut o;
        out_init(&o, false, 0);
        char line[96];
        snprintf(line, sizeof(line), "decompile 0x%llX", (unsigned long long)ctx_va(&ctx, use_func[i]));
        const bool ran = cmd_run_line(&ctx, line, &o) && o.buf.data;
        for (u32 j = i; j < nrows; ++j) {
            if (use_func[j] != use_func[i]) continue;
            char call[80];
            snprintf(call, sizeof(call), "%s(", rows[j].name);
            ++st->decomp_tried;
            const bool dc = ran && strstr(o.buf.data, call);
            st->decomp += dc;
            CHECKF(dc, "%s: decompiled %s calls %s()", exe, rows[j].fname, rows[j].name);
        }
        out_free(&o);
    }
    // No record names something the truth doesn't have (uncracked hash candidates name nothing).
    for (u32 k = 0; k < a->dynimport_count; ++k) {
        const DynImport& d = a->dynimports[k];
        if (used[k]) continue;
        if (d.kind == DI_HASH && !d.name && !d.lib) { ++st->uncracked; continue; }
        bool copy = false;                  // the same lookup again: an unrolled loop, a duplicated tail
        for (u32 i = 0; i < nrows && !copy; ++i) copy = li_matches(a, d, rows[i], scope[i]);
        if (copy) { ++st->copies; continue; }
        ++st->extra;
        char t[300], fb[128];
        CHECKF(false, "%s: extra record %s at %X in %s", exe, dynimport_text(&d, t, sizeof(t)), d.site,
               d.func != NONE ? an_func_name(a, d.func, fb, sizeof(fb)) : "-");
    }
    free(used);
    ctx_free(&ctx);
}

// Every committed binary of one compiler (lazyimp_<compiler>_*.exe and gpa_<compiler>_*.exe).
void li_check_compiler(const char* compiler) {
    char dir[512], pat[600];
    li_dir(dir, sizeof(dir));
    u32 bins = 0;
    static const char* const progs[] = { "lazyimp", "gpa" };
    for (const char* prog : progs) {
        snprintf(pat, sizeof(pat), "%s/%s_%s_*.truth.txt", dir, prog, compiler);
        WIN32_FIND_DATAA fd;
        HANDLE h = FindFirstFileA(pat, &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            char exe[MAX_PATH];
            snprintf(exe, sizeof(exe), "%.*s", (int)(strlen(fd.cFileName) - strlen(".truth.txt")), fd.cFileName);
            LiStats st = {};
            li_check_binary(dir, exe, &st);
            ++bins;
            if (g_verbose)
                printf("  %-26s rows %3u  found %3u  calls %3u  slots %2u  names %2u  decompiled %3u/%3u  extra %u  copies %u  "
                       "uncracked %u\n",
                       exe, st.rows, st.found, st.use, st.slot, st.names, st.decomp, st.decomp_tried, st.extra, st.copies,
                       st.uncracked);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    CHECKF(bins >= 4, "%s: %u binaries", compiler, bins);
}

}  // namespace

TEST(test_lazyimp_msvc, "lazyimp: msvc binaries") { li_check_compiler("msvc"); }
TEST(test_lazyimp_clang, "lazyimp: clang binaries") { li_check_compiler("clang"); }
TEST(test_lazyimp_mingw, "lazyimp: mingw binaries") { li_check_compiler("mingw"); }
