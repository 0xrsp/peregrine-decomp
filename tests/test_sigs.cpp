// Library signatures (src/sig): a set generated from a fixture library names its functions in an executable linked
// against it; the bundled MSVC sets name CRT / STL functions in the PE fixtures without their PDB (precision against
// the PDB names, exit becomes noreturn); the .pgsig reader survives mutated files.
#include "test.h"
#include "core/decompress.h"
#include "core/timer.h"
#include "sig/sig.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

bool open_fx(Program* p, const char* file, bool debug_info) {
    char path[1024];
    fixture_path(file, path, sizeof(path));
    wchar_t w[1024];
    wide_from_utf8(w, 1024, path);
    LoadOptions o = {};
    o.no_debug_info = !debug_info;
    char err[256];
    const bool ok = program_open(p, w, err, sizeof(err), &o);
    CHECKF(ok, "%s: %s", path, err);
    return ok;
}

// Demangled names and PDB names format templates differently ("class X<a, b>" / "X<a,b >", `scalar deleting dtor'
// / destructor). Strict: equal without spaces and class / struct / union / enum keywords. Loose: the last two `::`
// components equal with template / parameter lists removed (local funclets: the PDB names the parent briefly).
void norm_name(const char* s, char* out, u32 cap, bool loose) {
    u32 n = 0, depth = 0;
    static const char* const drop[] = { "class ", "struct ", "union ", "enum " };
    while (*s && n + 1 < cap) {
        bool skipped = false;
        for (const char* d : drop) {
            const size_t l = strlen(d);
            if (!strncmp(s, d, l)) { s += l; skipped = true; break; }
        }
        if (skipped) continue;
        if (!strncmp(s, "dtor'", 5)) { memcpy(out + n, "destructor'", 11 < cap - n - 1 ? 11 : 0); n += 11 < cap - n - 1 ? 11 : 0; s += 5; continue; }
        const char c = *s++;
        if (c == ' ') continue;
        if (loose && (c == '<' || c == '(')) { ++depth; continue; }
        if (loose && (c == '>' || c == ')')) { if (depth) --depth; continue; }
        if (!depth) out[n++] = c;
    }
    out[n] = 0;
    if (loose) {                                        // keep the last two "::" components
        u32 seps = 0;
        for (u32 i = n; i >= 2; --i) {
            if (out[i - 1] == ':' && out[i - 2] == ':' && ++seps == 2) {
                memmove(out, out + i, n - i + 1);
                break;
            }
        }
    }
}

int name_match(const char* a, const char* b) {         // 2 same, 1 same name in another format, 0 different
    char x[2048], y[2048];
    norm_name(a, x, sizeof(x), false);
    norm_name(b, y, sizeof(y), false);
    if (!strcmp(x, y)) return 2;
    norm_name(a, x, sizeof(x), true);
    norm_name(b, y, sizeof(y), true);
    return x[0] && !strcmp(x, y) ? 1 : 0;
}

const char* const SIGLIB_FUNCS[] = { "siglib_checksum", "siglib_name", "siglib_parse", "siglib_fatal", "siglib_sum_names",
                                     "siglib_clamp", "siglib_mean", "siglib_table", "siglib_dup" };

}  // namespace

TEST(test_sigs_fixture_lib, "sigs from a fixture library") {
    static const char* const archs[] = { "x64", "x86" };
    for (const char* arch : archs) {
        char lib[1024], sig[1024], name[64];
        snprintf(name, sizeof(name), "siglib_%s.lib", arch);
        fixture_path(name, lib, sizeof(lib));
        snprintf(name, sizeof(name), "siglib_%s.pgsig", arch);
        fixture_path(name, sig, sizeof(sig));
        SigBuilder* b = sigb_create("siglib");
        char err[300];
        CHECKF(sigb_add_path(b, lib, err, sizeof(err)), "%s", err);
        SigBuildStats st = {};
        const bool wrote = sigb_write(b, sig, &st, err, sizeof(err));
        sigb_destroy(b);
        CHECKF(wrote, "%s", err);
        CHECKF(st.written >= 9, "%s: %u signatures from %u functions", arch, st.written, st.functions);
        SigSet set;
        CHECKF(sig_open_file(&set, sig, err, sizeof(err)), "%s", err);
        if (set.hdr) CHECK(set.hdr->arch == (strcmp(arch, "x64") ? ARCH_X86 : ARCH_X64) && set.hdr->family == SIGF_COFF);
        sig_close(&set);

        snprintf(name, sizeof(name), "sigmain_%s.exe", arch);
        Program p;
        if (!open_fx(&p, name, false)) continue;
        char map_path[1024];
        snprintf(name, sizeof(name), "sigmain_%s.map", arch);
        MapFile map;
        CHECK(map_load(&map, fixture_path(name, map_path, sizeof(map_path))));
        for (u32 pass = 0; pass < 2; ++pass) {          // only the fixture set, then together with the bundled sets
            const char* files[] = { sig };
            AnalysisOptions o = {};
            o.sig_files = files;
            o.sig_file_count = 1;
            o.no_default_sigs = pass == 0;
            Analysis a;
            if (!analysis_run(&p, &a, nullptr, &o)) { CHECK(false); break; }
            u32 found = 0, total = 0, wrong = 0;
            for (const char* fn : SIGLIB_FUNCS) {
                const Rva rva = map_find(&map, fn);
                if (rva == RVA_NONE) continue;          // folded / removed by the linker
                ++total;
                const u32 f = an_func_at(&a, rva);
                const bool ok = f != NONE && (a.funcs[f].flags & FN_SIG) && a.funcs[f].name && !strcmp(a.funcs[f].name, fn);
                found += ok;
                if (!ok && g_verbose) printf("      %s: %s not named\n", arch, fn);
            }
            // Precision: every signature name in the exe must be the function the map has there.
            for (u32 f = 0; f < a.func_count; ++f) {
                if (!(a.funcs[f].flags & FN_SIG) || strncmp(a.funcs[f].name, "siglib_", 7)) continue;
                if (map_find(&map, a.funcs[f].name) != a.funcs[f].start) {
                    ++wrong;
                    printf("      %s: %s at %X is wrong\n", arch, a.funcs[f].name, a.funcs[f].start);
                }
            }
            printf("    %s %s: %u / %u library functions named, %u wrong, %u signature names in total (%u sets, %.2f ms)\n",
                   arch, pass ? "fixture + bundled sets" : "fixture set", found, total, wrong, a.stats.sig_matches,
                   a.stats.sig_sets, a.stats.ms_sigs);
            CHECKF(total >= 8 && found == total, "%s: %u of %u fixture library functions named", arch, found, total);
            CHECK(wrong == 0);
            if (pass == 1) {
                // With the CRT signatures exit is known not to return, so the library's fatal wrapper doesn't either.
                const Rva fatal = map_find(&map, "siglib_fatal");
                const u32 f = fatal == RVA_NONE ? NONE : an_func_at(&a, fatal);
                CHECKF(f != NONE && (a.funcs[f].flags & FN_NORETURN), "%s: siglib_fatal not noreturn", arch);
            }
            analysis_free(&a);
        }
        map_free(&map);
        program_close(&p);
    }
}

TEST(test_sigs_bundled, "sigs bundled msvc sets on the pe fixtures") {
    const SigSet* sets[8];
    const u32 n64 = sig_default_sets(ARCH_X64, SIGF_COFF, sets, 8), n86 = sig_default_sets(ARCH_X86, SIGF_COFF, sets, 8);
    printf("    bundled sets: %s (%u x64, %u x86)\n", sig_default_dir(), n64, n86);
    CHECKF(n64 && n86, "bundled MSVC signature sets not found (data/sigs)");
    if (!n64 || !n86) return;
    const char* fixtures[] = { "basic_x64_o2.exe", "basic_x86_o2.exe", "cpp_x64_o2.exe", "cpp_x86_o2.exe", "dll_x64_o2.dll",
                               "dll_x86_o2.dll", "tls_seh_x64_o2.exe", "tls_seh_x86_o2.exe", "basic_x64_od.exe" };
    u32 all_named = 0, all_right = 0, all_wrong = 0;
    for (const char* fx : fixtures) {
        Program bare, truth;
        if (!open_fx(&bare, fx, false)) continue;
        if (!open_fx(&truth, fx, true)) { program_close(&bare); continue; }
        AnalysisOptions none = {};
        none.no_default_sigs = true;
        Analysis a0, a;
        const f64 t0 = timer_now();
        const bool ok0 = analysis_run(&bare, &a0, nullptr, &none);
        const f64 t1 = timer_now();
        const bool ok = analysis_run(&bare, &a, nullptr);
        const f64 t2 = timer_now();
        CHECK(ok0 && ok);
        if (!ok0 || !ok) { program_close(&bare); program_close(&truth); continue; }
        u32 named = 0, right = 0, wrong = 0, unknown = 0, formatted = 0;
        for (u32 f = 0; f < a.func_count; ++f) {
            if (!(a.funcs[f].flags & FN_SIG)) continue;
            ++named;
            bool any = false;
            int match = 0;
            for (const Symbol* s = program_symbol_at(&truth, a.funcs[f].start);
                 s && s < truth.syms + truth.sym_count && s->rva == a.funcs[f].start; ++s) {
                if (s->kind != SYM_PDB) continue;
                any = true;
                const int m = name_match(s->display, a.funcs[f].name);
                if (m > match) match = m;
            }
            if (!any) ++unknown;
            else if (match) {
                ++right;
                formatted += match == 1;
            }
            else {
                ++wrong;
                if (g_verbose) {
                    const Symbol* s = program_symbol_at(&truth, a.funcs[f].start);
                    printf("      %s %X: sig %s, pdb %s\n", fx, a.funcs[f].start, a.funcs[f].name, s ? s->display : "?");
                }
            }
        }
        // exit: the static CRT's exit can't be proven noreturn from its code (DESIGN.md §10); the signature knows.
        const Symbol* ex = program_symbol_named(&truth, "exit");
        const u32 fe = ex ? an_func_at(&a, ex->rva) : NONE;
        const u32 fe0 = ex ? an_func_at(&a0, ex->rva) : NONE;
        const bool exit_nr = fe != NONE && (a.funcs[fe].flags & FN_NORETURN);
        const bool exit_nr0 = fe0 != NONE && (a0.funcs[fe0].flags & FN_NORETURN);
        printf("    %-18s funcs %4u (%4u without sigs)  sig-named %4u  right %4u (%u formatted differently)  wrong %3u  "
               "no pdb name %3u  exit noreturn %s (%s)  %.1f ms (%.1f without, %.1f matching)\n",
               fx, a.func_count, a0.func_count, named, right, formatted, wrong, unknown, exit_nr ? "yes" : "no",
               exit_nr0 ? "yes" : "no",
               (t2 - t1) * 1000.0, (t1 - t0) * 1000.0, a.stats.ms_sigs);
        if (ex && fe != NONE) CHECKF(exit_nr, "%s: exit not noreturn with signatures", fx);
        CHECKF(named * 10 >= a.func_count * 5, "%s: only %u of %u functions named by signatures", fx, named, a.func_count);
        CHECKF(wrong * 100 <= (right + wrong) * 3, "%s: %u wrong of %u signature names with a PDB name", fx, wrong, right + wrong);
        all_named += named;
        all_right += right;
        all_wrong += wrong;
        analysis_free(&a0);
        analysis_free(&a);
        program_close(&bare);
        program_close(&truth);
    }
    printf("    total: %u signature names, %u right, %u wrong (precision %.2f%% where the PDB names the function)\n",
           all_named, all_right, all_wrong, all_right + all_wrong ? 100.0 * all_right / (all_right + all_wrong) : 100.0);
}

// Mutated .pgsig files: open must refuse or accept without crashing, and matching with an accepted set must be safe.
TEST(test_sigs_fuzz, "sigs reader fuzz") {
    char lib[1024], err[300];
    fixture_path("siglib_x64.lib", lib, sizeof(lib));
    SigBuilder* b = sigb_create("fuzz");
    u8* orig = nullptr;
    u64 size = 0;
    const bool read = sigb_add_path(b, lib, err, sizeof(err)) && sigb_finish(b, &orig, &size, nullptr, err, sizeof(err));
    sigb_destroy(b);
    CHECKF(read, "%s", err);
    u8* buf = (u8*)malloc((size_t)size + 64);
    Program p;
    if (!read || !open_fx(&p, "sigmain_x64.exe", false)) {
        free(orig);
        free(buf);
        return;
    }
    AnalysisOptions none = {};
    none.no_default_sigs = true;
    Analysis a;
    CHECK(analysis_run(&p, &a, nullptr, &none));
    u64 rng = 0x51C0FFEEull;
    auto next = [&]() {
        rng ^= rng >> 12;
        rng ^= rng << 25;
        rng ^= rng >> 27;
        return rng * 0x2545F4914F6CDD1Dull;
    };
    u32 opened = 0, crashes = 0, hits = 0;
    const u32 iterations = 4000;
    for (u32 it = 0; it < iterations; ++it) {
        u64 n = (u64)size;
        memcpy(buf, orig, (size_t)n);
        const u32 muts = 1 + (u32)(next() % 6);
        for (u32 m = 0; m < muts; ++m) {
            switch (next() % 4) {
            case 0: buf[next() % n] = (u8)next(); break;
            case 1: {                                   // a u32 field in the header or the function table
                if (n < 8) break;
                const u64 at = (next() % (n < 4096 ? n - 4 : 4092)) & ~3ull;
                const u32 vals[] = { 0, 1, 0xFFFFFFFFu, 0x7FFFFFFFu, (u32)n, (u32)n - 1, 96, (u32)next() };
                const u32 v = vals[next() % 8];
                memcpy(buf + at, &v, 4);
                break;
            }
            case 2: n = 1 + next() % n; break;          // truncate
            default: {                                  // a signature length / fixup count
                if (n < sizeof(SigHeader) + sizeof(SigFunc)) break;
                const u64 fi = sizeof(SigHeader) + (next() % 4) * sizeof(SigFunc);
                if (fi + sizeof(SigFunc) > n) break;
                const u32 v = (u32)next() % 70000;
                memcpy(buf + fi + 40, &v, 4);           // SigFunc.len
                break;
            }
            }
        }
        // Half of the time fix the checksum so the table validation (not just the CRC) is exercised.
        if ((next() & 1) && n >= sizeof(SigHeader)) {
            SigHeader* h = (SigHeader*)buf;
            if (h->total_size == n) h->crc = crc32_ieee(0, buf + sizeof(SigHeader), n - sizeof(SigHeader));
        }
        bool crashed = false;
        __try {
            SigSet s;
            char err[200];
            if (sig_open_memory(&s, buf, n, err, sizeof(err))) {
                ++opened;
                const SigSet* sets[1] = { &s };
                for (u32 fi = 0; fi < a.func_count; ++fi) {
                    SigHit h;
                    hits += sig_match(sets, 1, &p.img, a.funcs[fi].start, a.funcs[fi].end, nullptr, nullptr, &h);
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            crashed = true;
        }
        crashes += crashed;
    }
    printf("    fuzz: %u mutated sets, %u accepted, %u matches, %u crashes\n", iterations, opened, hits, crashes);
    CHECK(crashes == 0);
    analysis_free(&a);
    program_close(&p);
    free(orig);
    free(buf);
}
