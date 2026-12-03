// Demanglers (src/demangle): corpora built by tests/fixtures/demangle.cmake and demangled by llvm-undname /
// llvm-cxxfilt are the ground truth; the match rate per corpus is printed and guarded by thresholds. Plus hand-written
// Rust legacy / C decoration cases, a mutation fuzz pass (never crash or hang) and a throughput measurement.
#include "test.h"
#include "analysis/names.h"
#include "api/api.h"
#include "core/timer.h"
#include "demangle/demangle.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct Lines {
    char* data;
    char** line;
    u32 count;
};

static bool read_lines(const char* file, Lines* out) {
    *out = {};
    char path[512];
    fixture_path(file, path, sizeof(path));
    FILE* f = fopen(path, "rb");
    if (!f) return false;
    _fseeki64(f, 0, SEEK_END);
    u64 size = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    out->data = (char*)malloc(size + 1);
    if (!out->data || fread(out->data, 1, size, f) != size) {
        fclose(f);
        free(out->data);
        *out = {};
        return false;
    }
    fclose(f);
    out->data[size] = 0;
    u32 n = 0;
    for (u64 i = 0; i < size; ++i) n += out->data[i] == '\n';
    out->line = (char**)malloc((n + 2) * sizeof(char*));
    char* p = out->data;
    while (*p) {
        char* e = strchr(p, '\n');
        if (e) *e = 0;
        size_t l = strlen(p);
        if (l && p[l - 1] == '\r') p[l - 1] = 0;
        out->line[out->count++] = p;
        if (!e) break;
        p = e + 1;
    }
    return true;
}

static void free_lines(Lines* l) {
    free(l->data);
    free(l->line);
    *l = {};
}

struct Case {
    const char* name;
    const char* full;           // expected full output (null: the tool couldn't demangle it)
    const char* params;         // expected --no-params output (Itanium only)
};

struct Corpus {
    Case* cases;
    u32 count;
    Lines a, b, c;
};

static void corpus_free(Corpus* c) {
    free(c->cases);
    free_lines(&c->a);
    free_lines(&c->b);
    free_lines(&c->c);
    *c = {};
}

// <list> + <list>.undname: blocks of "name\noutput\n\n", or "name\n\n" when llvm-undname failed.
static bool load_msvc(const char* list, Corpus* c) {
    *c = {};
    char und[256];
    snprintf(und, sizeof(und), "%s.undname", list);
    if (!read_lines(und, &c->a)) return false;
    c->cases = (Case*)calloc(c->a.count + 1, sizeof(Case));
    for (u32 i = 0; i < c->a.count;) {
        const char* name = c->a.line[i];
        if (!*name) {
            ++i;
            continue;
        }
        Case* k = &c->cases[c->count++];
        k->name = name;
        if (i + 1 < c->a.count && c->a.line[i + 1][0]) {
            k->full = c->a.line[i + 1];
            i += 3;
        } else {
            i += 2;
        }
    }
    return true;
}

// <list>, <list>.cxxfilt, <list>.cxxfilt_p: one line each; an unchanged line means the tool couldn't demangle it.
static bool load_itanium(const char* list, Corpus* c) {
    *c = {};
    char f1[256], f2[256];
    snprintf(f1, sizeof(f1), "%s.cxxfilt", list);
    snprintf(f2, sizeof(f2), "%s.cxxfilt_p", list);
    if (!read_lines(list, &c->a) || !read_lines(f1, &c->b) || !read_lines(f2, &c->c)) return false;
    if (c->a.count != c->b.count || c->a.count != c->c.count) return false;
    c->cases = (Case*)calloc(c->a.count + 1, sizeof(Case));
    for (u32 i = 0; i < c->a.count; ++i) {
        if (!c->a.line[i][0]) continue;
        Case* k = &c->cases[c->count++];
        k->name = c->a.line[i];
        if (strcmp(c->b.line[i], k->name) != 0) {
            k->full = c->b.line[i];
            if (strcmp(c->c.line[i], k->name) != 0) k->params = c->c.line[i];
        }
    }
    return true;
}

struct Stats {
    u32 cases, expected, full_ok, params_expected, params_ok, extra, nameonly_bad;
};

static char g_out[64 * 1024];
static char g_out2[64 * 1024];

static void run_corpus(const char* label, const Corpus* c, bool itanium, Stats* st) {
    *st = {};
    for (u32 i = 0; i < c->count; ++i) {
        const Case* k = &c->cases[i];
        ++st->cases;
        bool ok = demangle(k->name, g_out, sizeof(g_out));
        if (!k->full) {
            if (ok) {
                ++st->extra;
                if (g_verbose) printf("    extra  %s\n           %s\n", k->name, g_out);
            }
            continue;
        }
        ++st->expected;
        if (ok && !strcmp(g_out, k->full)) {
            ++st->full_ok;
        } else if (g_verbose) {
            printf("    miss   %s\n      want %s\n      got  %s\n", k->name, k->full, ok ? g_out : "(failed)");
        }
        bool ok2 = demangle(k->name, g_out2, sizeof(g_out2), DEM_NAME_ONLY);
        if (itanium && k->params) {
            ++st->params_expected;
            if (ok2 && !strcmp(g_out2, k->params)) ++st->params_ok;
            else if (g_verbose) printf("    miss-p %s\n      want %s\n      got  %s\n", k->name, k->params, ok2 ? g_out2 : "(failed)");
        } else if (ok) {
            // MSVC name-only output is a piece of the full output (the qualified name).
            if (!ok2 || !g_out2[0] || !strstr(g_out, g_out2)) {
                ++st->nameonly_bad;
                if (g_verbose) printf("    name-only %s\n      full %s\n      name %s\n", k->name, g_out, g_out2);
            }
        }
    }
    printf("  %-22s %5u names, %5u demangled by the tool: %5u match (%.2f%%)", label, st->cases, st->expected,
           st->full_ok, st->expected ? 100.0 * st->full_ok / st->expected : 100.0);
    if (itanium)
        printf(", no-params %u/%u (%.2f%%)", st->params_ok, st->params_expected,
               st->params_expected ? 100.0 * st->params_ok / st->params_expected : 100.0);
    if (st->extra) printf(", %u more than the tool", st->extra);
    printf("\n");
}

static double rate(u32 ok, u32 n) { return n ? (double)ok / n : 1.0; }

// The STL corpora need the MSVC headers at configure time (tests/fixtures/demangle.cmake); skip them if absent.
static bool optional_missing(const char* list) {
    if (!strstr(list, "/stl_")) return false;
    char path[512];
    fixture_path(list, path, sizeof(path));
    FILE* f = fopen(path, "rb");
    if (f) {
        fclose(f);
        return false;
    }
    printf("  %-22s skipped (not built)\n", list + 9);
    return true;
}

}  // namespace

TEST(test_demangle_msvc_corpus, "demangle msvc corpus") {
    const char* lists[] = { "demangle/msvc_x64.names", "demangle/msvc_x86.names", "demangle/pdb_cpp_x64_o2.names",
                            "demangle/pdb_cpp_x86_o2.names", "demangle/stl_msvc.names", "demangle/msvc_extra.txt" };
    u32 total = 0, ok = 0;
    for (const char* l : lists) {
        if (optional_missing(l)) continue;
        Corpus c;
        if (!load_msvc(l, &c)) {
            CHECKF(false, "can't load %s", l);
            continue;
        }
        Stats st;
        run_corpus(l + 9, &c, false, &st);
        total += st.expected;
        ok += st.full_ok;
        CHECKF(st.nameonly_bad == 0, "%s: %u name-only outputs not part of the full output", l, st.nameonly_bad);
        CHECKF(rate(st.full_ok, st.expected) >= 0.97, "%s: match rate %.2f%%", l, 100 * rate(st.full_ok, st.expected));
        corpus_free(&c);
    }
    printf("  msvc total: %u / %u (%.2f%%)\n", ok, total, 100 * rate(ok, total));
    CHECK(total > 2000);
}

TEST(test_demangle_itanium_corpus, "demangle itanium corpus") {
    const char* lists[] = { "demangle/itanium_x64.names", "demangle/itanium_x86.names", "demangle/itanium_mac.names",
                            "demangle/stl_itanium.names", "demangle/itanium_extra.txt" };
    u32 total = 0, ok = 0;
    for (const char* l : lists) {
        if (optional_missing(l)) continue;
        Corpus c;
        if (!load_itanium(l, &c)) {
            CHECKF(false, "can't load %s", l);
            continue;
        }
        Stats st;
        run_corpus(l + 9, &c, true, &st);
        total += st.expected;
        ok += st.full_ok;
        CHECKF(rate(st.full_ok, st.expected) >= 0.99, "%s: match rate %.2f%%", l, 100 * rate(st.full_ok, st.expected));
        CHECKF(rate(st.params_ok, st.params_expected) >= 0.99, "%s: no-params match rate %.2f%%", l,
               100 * rate(st.params_ok, st.params_expected));
        corpus_free(&c);
    }
    printf("  itanium total: %u / %u (%.2f%%)\n", ok, total, 100 * rate(ok, total));
    CHECK(total > 1500);
}

TEST(test_demangle_rust_v0, "demangle rust v0") {
    Corpus c;
    if (!load_itanium("demangle/rust_v0.txt", &c)) {
        CHECKF(false, "can't load rust_v0.txt");
        return;
    }
    Stats st;
    run_corpus("rust_v0.txt", &c, true, &st);
    CHECKF(st.full_ok == st.expected, "rust v0: %u / %u", st.full_ok, st.expected);
    CHECK(st.expected >= 60);
    corpus_free(&c);
}

TEST(test_demangle_handwritten, "demangle rust legacy + c decorations") {
    struct T {
        const char* in;
        u32 flags;
        const char* want;           // null: must fail
    };
    static const T cases[] = {
        // Rust legacy (rustc-demangle conventions)
        { "_ZN4core3fmt5Write9write_fmt17h0123456789abcdefE", 0, "core::fmt::Write::write_fmt::h0123456789abcdef" },
        { "_ZN4core3fmt5Write9write_fmt17h0123456789abcdefE", DEM_NAME_ONLY, "core::fmt::Write::write_fmt" },
        { "_ZN71_$LT$Test$u20$$u2b$$u20$$u27$static$u20$as$u20$foo..Bar$LT$Test$GT$$GT$3bar17h930b740aa94f1d3aE",
          DEM_NAME_ONLY, "<Test + 'static as foo::Bar<Test>>::bar" },
        { "_ZN3foo17h05af221e174051e9E", 0, "foo::h05af221e174051e9" },
        { "_ZN3foo3bar17h05af221e174051e9E.llvm.1234ABCD", DEM_NAME_ONLY, "foo::bar" },
        { "__ZN3foo3bar17h05af221e174051e9E", DEM_NAME_ONLY, "foo::bar" },
        { "_ZN5alloc3vec16Vec$LT$T$C$A$GT$4push17h1a2b3c4d5e6f7a8bE", DEM_NAME_ONLY, "alloc::vec::Vec<T,A>::push" },
        { "_ZN4core3ptr85drop_in_place$LT$std..rt..lang_start$LT$$LP$$RP$$GT$..$u7b$$u7b$closure$u7d$$u7d$$GT$17h0123456789abcdefE",
          DEM_NAME_ONLY, "core::ptr::drop_in_place<std::rt::lang_start<()>::{{closure}}>" },
        { "_ZN7example4main28_$u7b$$u7b$closure$u7d$$u7d$17h0123456789abcdefE", DEM_NAME_ONLY,
          "example::main::{{closure}}" },
        { "_ZN3std2rt10lang_start16h0123456789abcdeE", 0, "std::rt::lang_start::h0123456789abcde" },  // 15 hex: C++
        // x86 C decorations
        { "_c_std@8", 0, "c_std" },
        { "@c_fast@16", 0, "c_fast" },
        { "c_vector@@8", 0, "c_vector" },
        { "_c_std0@0", DEM_NAME_ONLY, "c_std0" },
        { "__real@4000000000000000", 0, nullptr },
        { "__xmm@00000000000000000000000100000000", 0, nullptr },
        { "_f@6", 0, nullptr },
        { "@feat.00", 0, nullptr },
        { "_memcpy", 0, nullptr },
        { "foo@bar", 0, nullptr },
        { "__imp__GetProcAddress@8", 0, "import thunk for GetProcAddress" },
        { "__imp__Z1fv", 0, "import thunk for f()" },
        { "__imp_?f@@YAXXZ", 0, "import thunk for void __cdecl f(void)" },
        // not mangled / malformed
        { "", 0, nullptr },
        { "main", 0, nullptr },
        { "_Z", 0, nullptr },
        { "?", 0, nullptr },
        { "_R", 0, nullptr },
        { "_ZN3fooE3barE", 0, nullptr },
    };
    char out[512];
    for (const T& t : cases) {
        bool ok = demangle(t.in, out, sizeof(out), t.flags);
        if (t.want) CHECKF(ok && !strcmp(out, t.want), "%s -> '%s' (want '%s')", t.in, ok ? out : "(failed)", t.want);
        else CHECKF(!ok && out[0] == 0, "%s should fail, got '%s'", t.in, out);
    }
    // the 15-hex-digit case above is plain Itanium
    CHECK(demangle_kind("_ZN3std2rt10lang_start16h0123456789abcdeE") == DEM_ITANIUM);
    CHECK(demangle_kind("_ZN3foo17h05af221e174051e9E") == DEM_RUST_LEGACY);
    CHECK(demangle_kind("_RNvCs1234_7mycrate3foo") == DEM_RUST_V0);
    CHECK(demangle_kind("?f@@YAXXZ") == DEM_MSVC);
    CHECK(demangle_kind(".?AVA@@") == DEM_MSVC);
    CHECK(demangle_kind("_f@4") == DEM_MSVC_C);
    CHECK(demangle_kind("__Z1fv") == DEM_ITANIUM);
    CHECK(demangle_kind("printf") == DEM_NONE);
    CHECK(!strcmp(demangle_kind_name(DEM_RUST_V0), "rust-v0"));

    // Output caps: failure by default, "..." with DEM_TRUNCATE.
    const char* longname = "_ZN5outer5inner5PointC2Eii";
    CHECK(!demangle(longname, out, 10));
    CHECK(out[0] == 0);
    CHECK(demangle(longname, out, 10, DEM_TRUNCATE) && strlen(out) == 9 && !strcmp(out + 6, "..."));
    CHECK(demangle("_Z1fv", out, 4) && !strcmp(out, "f()"));
    CHECK(!demangle("_Z1fv", out, 3));
    CHECK(!demangle("_Z1fv", out, 0));
}

// Program integration: symbols keep the raw name and get a demangled display name; lookups and the name index
// accept either; function names and disassembly use the display form.
TEST(test_demangle_program, "demangle program symbols") {
    char path[1024];
    fixture_path("cpp_x64_o2.exe", path, sizeof(path));
    wchar_t w[1024];
    wide_from_utf8(w, 1024, path);
    Program p;
    char err[256];
    if (!program_open(&p, w, err, sizeof(err))) {
        CHECKF(false, "%s: %s", path, err);
        return;
    }
    const Symbol* vft = program_symbol_named(&p, "??_7FxCircle@@6B@");
    CHECK(vft && !strcmp(vft->display, "FxCircle::`vftable'"));
    CHECK(program_symbol_named(&p, "FxCircle::`vftable'") == vft);
    u32 demangled = 0, mangled = 0;
    for (u32 i = 0; i < p.sym_count; ++i) {
        const Symbol& s = p.syms[i];
        CHECK(s.display != nullptr);
        mangled += s.name[0] == '?';
        demangled += s.display != s.name;
    }
    CHECKF(mangled > 100 && demangled >= mangled, "%u mangled symbols, %u demangled", mangled, demangled);

    Analysis a;
    CHECK(analysis_run(&p, &a, nullptr));
    const Rva make = an_resolve(&a, "fx_make");
    CHECK(make != RVA_NONE);
    u32 calls_new = 0;
    char line[256];
    if (make != RVA_NONE) {
        Rva r = make;
        for (u32 k = 0; k < 40; ++k) {
            const u32 len = an_format_insn(&a, r, line, sizeof(line));
            if (!len) break;
            calls_new += strstr(line, "call operator new") != nullptr;
            r += len;
        }
    }
    CHECKF(calls_new > 0, "fx_make: no 'call operator new' in the disassembly");

    NameIndex x = {};
    names_build(&x, &a);
    u32 out[8];
    const u32 n = names_match(&x, "??_7FxCircle", out, 8);
    CHECK(n >= 1 && n <= 8 && names_raw(&x, out[0]) && !strcmp(names_text(&x, out[0]), "FxCircle::`vftable'"));
    CHECK(names_match(&x, "FxCircle::`vftable'", out, 8) >= 1 && !strcmp(names_raw(&x, out[0]), "??_7FxCircle@@6B@"));
    names_free(&x);
    analysis_free(&a);
    program_close(&p);
}

// Imports and exports carry precomputed demangled display names; `imports` / `exports` display them, accept either
// form in filters, and include raw names with --mangled or --json.
TEST(test_demangle_imports_exports, "demangle imports and exports") {
    CmdCtx ctx;
    ctx_init(&ctx, SRC_CLI);
    char path[1024], err[256];
    if (!ctx_open(&ctx, fixture_path("libfxcpp_x64.so", path, sizeof(path)), nullptr, false, err, sizeof(err))) {
        CHECKF(false, "%s: %s", path, err);
        ctx_close(&ctx);
        return;
    }
    ctx.db_path[0] = 0;
    const Image* img = &ctx.prog->img;
    u32 imp_dem = 0, exp_dem = 0;
    for (u32 i = 0; i < img->import_count; ++i) {
        const Import& im = img->imports[i];
        if (!im.by_ordinal && im.name) {
            CHECK(im.display != nullptr);
            imp_dem += im.display != im.name;
        }
    }
    for (u32 i = 0; i < img->export_count; ++i) {
        const Export& e = img->exports[i];
        if (e.name) {
            CHECK(e.display != nullptr);
            exp_dem += e.display != e.name;
        }
    }
    CHECKF(imp_dem >= 4 && exp_dem >= 10, "%u demangled imports, %u demangled exports", imp_dem, exp_dem);

    auto run_cmd = [&](const char* line, bool json, CmdOut* o) {
        out_init(o, json, ctx.out_cap);
        return cmd_run_line(&ctx, line, o);
    };
    CmdOut o;
    CHECK(run_cmd("imports __class_type_info", false, &o) &&
          strstr(o.buf.data, "vtable for __cxxabiv1::__class_type_info") &&
          !strstr(o.buf.data, "_ZTVN10__cxxabiv117__class_type_infoE"));
    out_free(&o);
    CHECK(run_cmd("imports _ZTVN10__cxxabiv117__class_type_infoE --mangled", false, &o) &&
          strstr(o.buf.data, "vtable for __cxxabiv1::__class_type_info") &&
          strstr(o.buf.data, "[_ZTVN10__cxxabiv117__class_type_infoE]"));
    out_free(&o);
    CHECK(run_cmd("imports __class_type_info --json", true, &o) &&
          strstr(o.buf.data, "\"name\":\"vtable for __cxxabiv1::__class_type_info\"") &&
          strstr(o.buf.data, "\"mangled\":\"_ZTVN10__cxxabiv117__class_type_infoE\""));
    out_free(&o);
    CHECK(run_cmd("exports FxRect::~FxRect", false, &o) &&
          strstr(o.buf.data, "FxRect::~FxRect") && !strstr(o.buf.data, "_ZN6FxRect"));
    out_free(&o);
    CHECK(run_cmd("exports _ZN6FxRect --mangled", false, &o) &&
          strstr(o.buf.data, "FxRect::~FxRect") && strstr(o.buf.data, "[_ZN6FxRect"));
    out_free(&o);
    CHECK(run_cmd("exports FxRect::~FxRect --json", true, &o) &&
          strstr(o.buf.data, "\"name\":\"FxRect::~FxRect\"") && strstr(o.buf.data, "\"mangled\":\"_ZN6FxRect"));
    out_free(&o);
    ctx_close(&ctx);

    // MSVC C++ imports (PE): demangled in-place by program_demangle_symbols, plain C names unchanged.
    Program mp = {};
    CHECK(arena_init(&mp.arena, 1 * MiB));
    mp.img.format = FMT_PE;
    Import imps[3] = {
        { 0x1000, "gpgmepp.dll", "?clearSigningKeys@Context@GpgME@@QEAAXXZ", 0, 0, 0, nullptr, nullptr },
        { 0x1008, "gpgmepp.dll", "??1KeyListResult@GpgME@@QEAA@XZ", 0, 0, 0, nullptr, nullptr },
        { 0x1010, "KERNEL32.dll", "CreateFileW", 0, 0, 0, nullptr, nullptr },
    };
    mp.img.imports = imps;
    mp.img.import_count = 3;
    program_demangle_symbols(&mp);
    CHECK(imps[0].display && !strcmp(imps[0].display, "GpgME::Context::clearSigningKeys"));
    CHECK(imps[1].display && !strcmp(imps[1].display, "GpgME::KeyListResult::~KeyListResult"));
    CHECK(imps[2].display == imps[2].name);
    arena_free(&mp.arena);
}

// Mutates corpus names (byte flips, splices, duplication, truncation, deep nesting) and demangles each with
// random caps / flags under SEH. Must never crash and stay fast on every input.
TEST(test_demangle_fuzz, "demangle fuzz") {
    const char* lists[] = { "demangle/msvc_x64.names", "demangle/pdb_cpp_x86_o2.names", "demangle/itanium_x64.names",
                            "demangle/itanium_extra.txt", "demangle/rust_v0.txt", "demangle/msvc_extra.txt" };
    Lines all[ARRAY_COUNT(lists)];
    u32 nl = 0;
    for (const char* l : lists)
        if (read_lines(l, &all[nl])) ++nl;
    CHECK(nl == ARRAY_COUNT(lists));
    if (!nl) return;
    setvbuf(stdout, nullptr, _IONBF, 0);

    u64 rng = 0x9E3779B97F4A7C15ull;
    auto next = [&]() {
        rng ^= rng >> 12;
        rng ^= rng << 25;
        rng ^= rng >> 27;
        return rng * 0x2545F4914F6CDD1Dull;
    };
    static char buf[16384];
    static char out[4096];
    u32 crashes = 0, iterations = 40000;
    if (const char* env = getenv("PG_DEMANGLE_FUZZ")) iterations = (u32)strtoul(env, nullptr, 10);   // long runs
    double worst_ms = 0;
    const char* alphabet = "_ZNSIEJTRPKVAFMLDCOX0123456789?@$abcdefghijklmnopqrstuvwxyzBGHUWYQ.";
    for (u32 it = 0; it < iterations; ++it) {
        const Lines* src = &all[next() % nl];
        if (!src->count) continue;
        const char* base = src->line[next() % src->count];
        u32 len = (u32)strlen(base);
        if (len >= sizeof(buf) / 4) len = sizeof(buf) / 4;
        memcpy(buf, base, len);
        u32 mutations = 1 + (u32)(next() % 4);
        for (u32 m = 0; m < mutations && len > 0; ++m) {
            switch (next() % 7) {
            case 0: buf[next() % len] = alphabet[next() % strlen(alphabet)]; break;
            case 1: buf[next() % len] = (char)(next() & 0xFF); break;
            case 2: len = (u32)(next() % (len + 1)); break;
            case 3: {                                       // splice another name's tail
                const char* other = src->line[next() % src->count];
                u32 ol = (u32)strlen(other);
                u32 at = (u32)(next() % (len + 1));
                u32 from = ol ? (u32)(next() % ol) : 0;
                u32 n = ol - from;
                if (at >= sizeof(buf) / 2) break;
                if (at + n > sizeof(buf) / 2) n = sizeof(buf) / 2 - at;
                memcpy(buf + at, other + from, n);
                len = at + n;
                break;
            }
            case 4: {                                       // duplicate a chunk
                u32 a = (u32)(next() % len), n = 1 + (u32)(next() % 32);
                if (a + n > len) n = len - a;
                u32 reps = 1 + (u32)(next() % 64);
                for (u32 r = 0; r < reps && len + n < sizeof(buf) - 1; ++r) {
                    memmove(buf + a + n, buf + a, len - a);
                    len += n;
                }
                break;
            }
            case 5: {                                       // deep nesting / backreference bombs
                static const char* const bombs[] = { "P", "PA", "N1a", "I", "S_", "T_", "Dp", "?$A@", "PEA",
                                                     "Y01", "$$A6A", "B", "NvB", "RL0_", "IcE", "FvvE", "S0_" };
                const char* b = bombs[next() % ARRAY_COUNT(bombs)];
                u32 bl = (u32)strlen(b), at = (u32)(next() % (len + 1)), reps = 1 + (u32)(next() % 2000);
                for (u32 r = 0; r < reps && len + bl < sizeof(buf) - 1; ++r) {
                    memmove(buf + at + bl, buf + at, len - at);
                    memcpy(buf + at, b, bl);
                    len += bl;
                }
                break;
            }
            default: {                                      // insert a random byte
                if (len + 1 >= sizeof(buf)) break;
                u32 at = (u32)(next() % (len + 1));
                memmove(buf + at + 1, buf + at, len - at);
                buf[at] = alphabet[next() % strlen(alphabet)];
                ++len;
                break;
            }
            }
        }
        buf[len] = 0;
        u32 cap = (next() % 4 == 0) ? (u32)(next() % 64) : sizeof(out);
        u32 flags = (u32)(next() % 4);
        f64 t0 = timer_now();
        bool crashed = false;
        __try {
            demangle(buf, out, cap, flags);
            demangle_kind(buf);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            crashed = true;
        }
        double ms = (timer_now() - t0) * 1000.0;
        if (ms > 50 && !crashed) {          // a slow input or a busy machine (parallel test runs): time it once more
            t0 = timer_now();
            demangle(buf, out, cap, flags);
            demangle_kind(buf);
            const double again = (timer_now() - t0) * 1000.0;
            if (again < ms) ms = again;
        }
        if (ms > worst_ms) worst_ms = ms;
        if (crashed) {
            ++crashes;
            if (crashes <= 5) printf("    CRASH on '%.200s'\n", buf);
        }
    }
    printf("  fuzz: %u mutated names, %u crashes, slowest %.2f ms\n", iterations, crashes, worst_ms);
    CHECK(crashes == 0);
    CHECKF(worst_ms < 250, "slowest input took %.1f ms", worst_ms);
    for (u32 i = 0; i < nl; ++i) free_lines(&all[i]);
}

TEST(test_demangle_throughput, "demangle throughput") {
    const char* lists[] = { "demangle/msvc_x64.names", "demangle/pdb_cpp_x64_o2.names", "demangle/itanium_x64.names" };
    for (const char* l : lists) {
        Lines ls;
        if (!read_lines(l, &ls)) continue;
        u32 names = 0, ok = 0;
        f64 t0 = timer_now();
        for (u32 rep = 0; rep < 20; ++rep) {
            for (u32 i = 0; i < ls.count; ++i) {
                ok += demangle(ls.line[i], g_out, sizeof(g_out));
                ++names;
            }
        }
        double ms = (timer_now() - t0) * 1000.0;
        printf("  throughput %-24s %8.0f names/s (%u names, %.1f ms)\n", l + 9, names / (ms / 1000.0), names, ms);
        CHECK(ok > 0);
        free_lines(&ls);
    }
}
