// Expression printing and types (tests/fixtures/exprs.c): constants in the signedness of the return type, range-check
// compares as `x != 0 && x != -1`, casts C makes anyway dropped, `&p->field` / `**(T **)p` instead of byte offsets,
// standard intrinsic names (SSE2, scalar FMA, double-width shifts), the sbb / bt idioms as conditions.
#include "test.h"
#include "decomp/decomp.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {
struct ExFile {
    Program p;
    Analysis a;
    MapFile map;
    bool ok, has_map;
};

struct ExCase {
    const char* file;
    const char* func;
    const char* want;               // substring of the C text, or null
    const char* reject;             // must not occur, or null
};

bool ex_open(ExFile* d, const char* path, const char* map_path) {
    memset(d, 0, sizeof(*d));
    wchar_t w[1024];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 1024);
    char err[256];
    if (!program_open(&d->p, w, err, sizeof(err))) return false;
    if (!analysis_run(&d->p, &d->a, nullptr)) { program_close(&d->p); return false; }
    d->has_map = map_path && map_load(&d->map, map_path);
    d->ok = true;
    return true;
}

void ex_close(ExFile* d) {
    if (!d->ok) return;
    if (d->has_map) map_free(&d->map);
    analysis_free(&d->a);
    program_close(&d->p);
}

// C text of the function named `name` (map lookup).
bool ex_text(ExFile* f, Decompiler* d, const char* name, DecompOut* out, Vec<char>* text) {
    const Rva rva = map_find(&f->map, name);
    const u32 fi = rva == RVA_NONE ? NONE : an_func_at(&f->a, rva);
    CHECKF(fi != NONE, "%s: %s not found", f->p.path, name);
    if (fi == NONE || !decomp_function(d, fi, 0, out)) return false;
    decomp_join(out, text);
    if (g_verbose) printf("---- %s\n%s", name, text->data);
    return true;
}

const ExCase s_cases[] = {
    { "exprs_x64_o2", "ex_find", "return -1;", "0xFFFFFFFF" },
    { "exprs_x64_o2", "ex_find", "= (unsigned int)n;", "(unsigned __int64)(unsigned int)" },   // one cast, C widens
    { "exprs_x86_o2", "ex_find", "return -1;", "0xFFFFFFFF" },
    { "exprs_x64_o2", "ex_valid", "!= 0 && ", "0xFFFFFFFFFFFFFFFD" },      // h - 1 <= -3: h is neither 0 nor -1
    { "exprs_x64_o2", "ex_valid", "!= -1", nullptr },
    { "exprs_x86_o2", "ex_valid", "!= 0 && ", "0xFFFFFFFD" },
    { "exprs_x64_o2", "ex_decode", " & 63)", "(char)" },                    // the rotate count needs no narrowing
    { "exprs_x64_o2", "ex_widen", "return a + b;", "(__int64)" },
    { "exprs_x64_o2", "ex_table", "g_hexval[", "[0x" },                     // table[i], not i[&table]
    { "exprs_x86_o2", "ex_table", "g_hexval[", "[0x" },
    { "exprs_x64_o2", "ex_field_addr", "ex_touch(&n->field_8)", "(char *)" },
    { "exprs_x86_o2", "ex_field_addr", "ex_touch(&n->field_8)", "(char *)" },
    { "exprs_x64_o2", "ex_deref2", "**(int **)", "*(int *)*(" },
    { "exprs_x86_o2", "ex_deref2", "**(int **)", "*(int *)*(" },
    { "exprs_x64_o2", "ex_sse", "_mm_cmpeq_epi16(", "__pcmpeqw" },
    { "exprs_x64_o2", "ex_sse", "_mm_setzero_si128()", "__pshuflw" },
    { "exprs_x64_o2", "ex_sse", "_mm_shufflelo_epi16(_mm_cvtsi32_si128(", "(unsigned __int128)" },
    { "exprs_x86_o2", "ex_sse", "_mm_cmpeq_epi16(_mm_setzero_si128(), ", "__pcmpeqw" },
    { "exprs_x64_o2", "ex_fma", "return fma(a, b, c);", "__vfmadd" },
    { "exprs_x86_o2", "ex_fma", "fma(", "__vfmadd" },
    { "exprs_x64_o2", "ex_sbb", "< a2 ? -1 : 1", " + 1 - " },              // sbb eax, eax; sbb eax, -1
    { "exprs_x86_o2", "ex_sbb", "< a2 ? -1 : 1", " + 1 - " },
    { "exprs_x64_o2", "ex_bt", "& 1) != 0", "!!" },
    { "exprs_x86_o2", "ex_bt", "& 1) != 0", "!!" },
    { "exprs_x64_o2", "ex_shrd", "__shiftright128(lo, hi, ", "__shrd" },
    { "exprs_x86_o2", "ex_shrd", " << 32) | ", "__shrd" },                  // a half of (hi:lo) >> n
};
}  // namespace

TEST(test_decomp_exprs, "decomp expressions / types") {
    const char* open_file = nullptr;
    ExFile f = {};
    Decompiler d = {};
    bool have = false;
    for (const ExCase& c : s_cases) {
        if (!open_file || strcmp(open_file, c.file)) {
            if (have) { decomp_free(&d); ex_close(&f); have = false; }
            open_file = c.file;
            char exe[512], map[512], tmp[256];
            snprintf(tmp, sizeof(tmp), "%s.exe", c.file);
            fixture_path(tmp, exe, sizeof(exe));
            snprintf(tmp, sizeof(tmp), "%s.map", c.file);
            fixture_path(tmp, map, sizeof(map));
            if (!ex_open(&f, exe, map) || !f.has_map) { CHECKF(false, "cannot open %s", exe); ex_close(&f); continue; }
            CHECK(decomp_init(&d, &f.a, nullptr));
            have = true;
        }
        if (!have) continue;
        DecompOut out = {};
        Vec<char> t = {};
        if (ex_text(&f, &d, c.func, &out, &t)) {
            const bool has_want = !c.want || (t.count && strstr(t.data, c.want));
            const bool has_reject = c.reject && t.count && strstr(t.data, c.reject);
            CHECKF(has_want, "%s %s: no '%s'", c.file, c.func, c.want);
            CHECKF(!has_reject, "%s %s: has '%s'", c.file, c.func, c.reject);
        } else {
            CHECKF(false, "%s %s: failed to decompile", c.file, c.func);
        }
        vec_free(&t);
        decomp_out_free(&out);
    }
    if (have) { decomp_free(&d); ex_close(&f); }
}
