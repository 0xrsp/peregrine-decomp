// `peregrine-tests --corpus [dir] [--only S] [--tsv file]` (docs/MANAGED.md §5, docs/notes/mg-harden.md): walks the
// local, uncommitted corpus (%PEREGRINE_CORPUS% or `dir`) and, per file, opens it like the CLI does, runs the
// analysis, formats every instruction (T3 output), builds the manifest and every metadata table, lists the payload
// members and extracts each of them once (T1). One line per file: status, timings, commit peak, counts, warnings.
// Crashes are caught (SEH) and counted; a hang ends the run through the fuzz watchdog (hd_watch_begin).
#include "test.h"
#include "core/decompress.h"
#include "fmt/container.h"
#include "fmt/ct.h"
#include "fmt/mf.h"
#include "fmt/vm/module.h"
#include <windows.h>
#include <malloc.h>
#include <stdio.h>
#include <string.h>

namespace {

struct HcRow {
    char status[16];            // ok, no-load, crash, skipped
    f64 load_ms, an_ms, fmt_ms, mf_ms, ex_ms;
    u64 size;
    u64 peak;                   // commit growth (bytes)
    u32 funcs, insns, strings;
    u32 types, methods;
    u32 payloads, members, extracted, extract_failed;
    u64 extracted_bytes;
    u32 warnings;               // "; "-separated parts of Image.warnings + container warnings
    char what[160];             // format / container description
    char warn[256];             // first warnings
};

struct HcTotals {
    u32 files, loaded, failed, crashed, skipped;
    f64 ms;
};

f64 hc_now_ms() {
    LARGE_INTEGER f, t;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t);
    return (f64)t.QuadPart * 1000.0 / (f64)f.QuadPart;
}

u32 hc_count_warnings(const char* w) {
    if (!w || !*w) return 0;
    u32 n = 1;
    for (const char* p = w; (p = strstr(p, "; ")) != nullptr; p += 2) ++n;
    return n;
}

void hc_add_warn(HcRow* r, const char* w) {
    if (!w || !*w) return;
    r->warnings += hc_count_warnings(w);
    const u64 len = strlen(r->warn);
    if (len + 4 < sizeof(r->warn)) snprintf(r->warn + len, sizeof(r->warn) - len, "%s%s", len ? "; " : "", w);
}

bool hc_skip_ext(const wchar_t* name) {
    static const wchar_t* const SKIP[] = { L".txt", L".md", L".json", L".py", L".pdb", L".map", L".tsv", L".iss",
                                           L".nsi", L".xml", L".log", L".js", L".ts", L".java", L".cs", L".c",
                                           L".h", L".yml", L".toml", L".cfg", L".ini", L".bat", L".ps1", L".pl" };
    const wchar_t* dot = wcsrchr(name, L'.');
    if (!dot) return false;
    for (const wchar_t* s : SKIP)
        if (!_wcsicmp(dot, s)) return true;
    return false;
}

// The work on one file; SEH-wrapped by hc_run_file (no C++ objects with destructors here).
void hc_process(const wchar_t* path, HcRow* r) {
    Program p;
    char err[512];
    f64 t0 = hc_now_ms();
    if (!program_open(&p, path, err, sizeof(err))) {
        r->load_ms = hc_now_ms() - t0;
        strcpy_s(r->status, "no-load");
        snprintf(r->what, sizeof(r->what), "%s", err);
        return;
    }
    r->load_ms = hc_now_ms() - t0;
    strcpy_s(r->status, "ok");
    hc_add_warn(r, p.img.warnings);
    if (p.img.vm) {
        r->types = p.img.vm->type_count;
        r->methods = p.img.vm->method_count;
    }
    r->payloads = p.payload_count;
    for (u32 i = 0; i < p.payload_count; ++i) {
        r->members += p.payloads[i].count;
        hc_add_warn(r, p.payloads[i].warnings);
    }
    if (p.payload_count) ct_describe(&p.payloads[0], r->what, sizeof(r->what));
    else snprintf(r->what, sizeof(r->what), "format %u isa %u", (u32)p.img.format, (u32)p.img.isa);

    t0 = hc_now_ms();
    Analysis a;
    if (analysis_run(&p, &a, nullptr)) {
        r->an_ms = hc_now_ms() - t0;
        r->funcs = a.func_count;
        r->insns = a.insn_count;
        r->strings = a.string_count;
        t0 = hc_now_ms();
        char buf[512];
        for (u32 i = 0; i < a.insn_count; ++i) an_format_insn(&a, a.insns[i].rva, buf, sizeof(buf));
        r->fmt_ms = hc_now_ms() - t0;
        analysis_free(&a);
    } else {
        r->an_ms = hc_now_ms() - t0;
        hc_add_warn(r, "analysis failed");
    }

    Arena scratch;
    if (arena_init(&scratch, 16 * GiB)) {
        t0 = hc_now_ms();
        MfSource src = { &p.img, p.payloads, p.payload_count, p.path, &scratch };
        MfDoc doc;
        mf_init(&doc, &scratch);
        mf_build_manifest(&src, &doc);
        mf_free(&doc);
        for (u32 t = 0; t < mf_tables_count(); ++t) {
            const MfTableProvider* tp = mf_tables_at(t);
            if (tp->applies && !tp->applies(&src)) continue;
            void* st = tp->open ? tp->open(&src) : nullptr;
            const MfDynTable* dyn = nullptr;
            const u32 ndyn = tp->dyn_tables ? tp->dyn_tables(&src, st, &dyn) : 0;
            for (u32 k = 0; k < tp->table_count + ndyn; ++k) {
                const MfTableDesc& td = k < tp->table_count ? tp->tables[k] : dyn[k - tp->table_count].desc;
                void* ts = k < tp->table_count ? st : dyn[k - tp->table_count].state;
                const u32 rows = td.rows(&src, ts);
                for (u32 row = 0; row < rows; ++row)
                    for (u32 c = 0; c < td.col_count; ++c) {
                        MfCell cell = {};
                        char cb[512];
                        td.cell(&src, ts, row, c, &cell, cb, sizeof(cb));
                    }
            }
        }
        MfResList rl = {};
        rl.arena = &scratch;
        for (u32 t = 0; t < mf_res_count(); ++t) {
            const MfResProvider* rp = mf_res_at(t);
            if (!rp->applies || rp->applies(&src)) rp->list(&src, &rl);
        }
        vec_free(&rl.items);
        r->mf_ms = hc_now_ms() - t0;

        // T1: every member of every payload extracted once (scratch reset per member), under one 4 GiB budget.
        t0 = hc_now_ms();
        Arena ex;
        if (arena_init(&ex, 8 * GiB)) {
            CtBudget b = {};
            const bool mine = ct_budget_begin(&b);
            for (u32 i = 0; i < p.payload_count; ++i)
                for (u32 e = 0; e < p.payloads[i].count; ++e) {
                    if (p.payloads[i].entries[e].flags & CE_DIR) continue;
                    const u8* m = nullptr;
                    u64 mn = 0;
                    char eerr[256];
                    if (container_extract(&p.payloads[i], e, &ex, DEC_DEFAULT_CAP, &m, &mn, eerr, sizeof(eerr))) {
                        ++r->extracted;
                        r->extracted_bytes += mn;
                    } else {
                        ++r->extract_failed;
                    }
                    arena_reset(&ex);
                }
            if (mine) ct_budget_end(&b);
            arena_free(&ex);
        }
        r->ex_ms = hc_now_ms() - t0;
        arena_free(&scratch);
    }
    program_close(&p);
}

bool hc_run_file(const wchar_t* path, HcRow* r) {
    __try {
        hc_process(path, r);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        if (GetExceptionCode() == EXCEPTION_STACK_OVERFLOW) _resetstkoflw();
        return false;
    }
}

void hc_utf8(const wchar_t* w, char* out, u32 cap) {
    if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)cap, nullptr, nullptr)) out[0] = 0;
}

struct HcWalk {
    const wchar_t* root;
    u32 root_len;
    const char* only;
    FILE* tsv;
    HcTotals tot;
};

void hc_file(HcWalk* w, const wchar_t* path, u64 size) {
    char rel[1024];
    hc_utf8(path + w->root_len + (path[w->root_len] == L'\\' ? 1 : 0), rel, sizeof(rel));
    if (w->only && !strstr(rel, w->only)) return;
    ++w->tot.files;
    HcRow r = {};
    r.size = size;
    if (hc_skip_ext(path) || size == 0 || size > 2 * GiB) {
        ++w->tot.skipped;
        return;
    }
    hd_watch_begin(rel, 0, nullptr, 0);
    const f64 t0 = hc_now_ms();
    const bool ok = hc_run_file(path, &r);
    w->tot.ms += hc_now_ms() - t0;
    r.peak = hd_watch_end();
    if (!ok) {
        strcpy_s(r.status, "CRASH");
        ++w->tot.crashed;
    } else if (!strcmp(r.status, "ok")) {
        ++w->tot.loaded;
    } else {
        ++w->tot.failed;
    }
    printf("%-7s %8.1f %8.1f %7.1f %7.1f %8.1f %6llu  %6u %7u %5u/%-6u %3u:%-5u %5u %s (%.1f MiB) %s%s%s\n", r.status,
           r.load_ms, r.an_ms, r.fmt_ms, r.mf_ms, r.ex_ms, (unsigned long long)(r.peak / MiB), r.funcs, r.insns, r.types,
           r.methods, r.payloads, r.members, r.extract_failed, rel, (f64)size / (f64)MiB, r.what, r.warnings ? " | " : "",
           r.warn);
    fflush(stdout);
    if (w->tsv)
        fprintf(w->tsv, "%s\t%s\t%llu\t%.1f\t%.1f\t%.1f\t%.1f\t%.1f\t%llu\t%u\t%u\t%u\t%u\t%u\t%u\t%u\t%u\t%llu\t%u\t%s\t%s\n",
                rel, r.status, (unsigned long long)size, r.load_ms, r.an_ms, r.fmt_ms, r.mf_ms, r.ex_ms,
                (unsigned long long)(r.peak / MiB), r.funcs, r.insns, r.strings, r.types, r.methods, r.payloads, r.members,
                r.extracted, (unsigned long long)r.extracted_bytes, r.warnings, r.what, r.warn);
}

void hc_walk(HcWalk* w, const wchar_t* dir, u32 depth) {
    if (depth > 32) return;
    wchar_t pat[2048];
    swprintf_s(pat, L"%s\\*", dir);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    // Sorted walk: collect names first (FindFirstFile order is file-system dependent).
    struct Ent { wchar_t name[260]; bool dir; u64 size; };
    Ent* ents = nullptr;
    u32 n = 0, cap = 0;
    do {
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 64;
            ents = (Ent*)realloc(ents, cap * sizeof(Ent));
        }
        wcscpy_s(ents[n].name, fd.cFileName);
        ents[n].dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        ents[n].size = (u64)fd.nFileSizeHigh << 32 | fd.nFileSizeLow;
        ++n;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    qsort(ents, n, sizeof(Ent), [](const void* a, const void* b) {
        return _wcsicmp(((const Ent*)a)->name, ((const Ent*)b)->name);
    });
    for (u32 i = 0; i < n; ++i) {
        wchar_t full[2048];
        swprintf_s(full, L"%s\\%s", dir, ents[i].name);
        if (ents[i].dir) hc_walk(w, full, depth + 1);
        else hc_file(w, full, ents[i].size);
    }
    free(ents);
}

}  // namespace

u32 run_corpus(const char* dir, const char* only, const char* tsv_out) {
    wchar_t root[1024];
    if (dir) {
        if (!MultiByteToWideChar(CP_UTF8, 0, dir, -1, root, ARRAY_COUNT(root))) return 1;
    } else {
        const DWORD n = GetEnvironmentVariableW(L"PEREGRINE_CORPUS", root, ARRAY_COUNT(root));
        if (!n || n >= ARRAY_COUNT(root)) {
            printf("corpus: set PEREGRINE_CORPUS or pass a directory\n");
            return 1;
        }
    }
    u32 len = (u32)wcslen(root);
    while (len && (root[len - 1] == L'\\' || root[len - 1] == L'/')) root[--len] = 0;
    for (u32 i = 0; i < len; ++i)
        if (root[i] == L'/') root[i] = L'\\';
    HcWalk w = {};
    w.root = root;
    w.root_len = len;
    w.only = only;
    if (tsv_out) {
        fopen_s(&w.tsv, tsv_out, "wb");
        if (w.tsv)
            fprintf(w.tsv, "file\tstatus\tsize\tload_ms\tanalysis_ms\tformat_ms\tmanifest_ms\textract_ms\tpeak_mib\tfuncs\tinsns\t"
                           "strings\ttypes\tmethods\tpayloads\tmembers\textracted\textracted_bytes\twarnings\twhat\twarning_text\n");
    }
    printf("status   load_ms    an_ms  fmt_ms   mf_ms    ex_ms  peakM   funcs   insns types/methods pl:members exfail file\n");
    fflush(stdout);
    hd_prof_start();
    hc_walk(&w, root, 0);
    hd_prof_stop();
    if (w.tsv) fclose(w.tsv);
    printf("\ncorpus: %u files, %u loaded, %u not loaded, %u skipped (text / empty / > 2 GiB), %u crashed, %.1f s\n",
           w.tot.files, w.tot.loaded, w.tot.failed, w.tot.skipped, w.tot.crashed, w.tot.ms / 1000.0);
    return w.tot.crashed;
}
