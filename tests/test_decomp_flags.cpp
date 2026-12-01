// Decompiler checks on tests/fixtures/flags.c: conditions on flags of mul / imul / adc / sbb / bt* / bsr / pcmpistri
// become C conditions, and instructions with several outputs (cpuid, xadd, cmpxchg, xgetbv, rdtsc) real intrinsics,
// never __flag_* / __flags_* / __*_outN.
#include "test.h"
#include "decomp/decomp.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {
struct FlFile {
    Program p;
    Analysis a;
    MapFile map;
    bool ok, has_map;
};

bool fl_open(FlFile* d, const char* path, const char* map_path) {
    memset(d, 0, sizeof(*d));
    wchar_t w[1024];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 1024);
    char err[256];
    if (!program_open(&d->p, w, err, sizeof(err))) return false;
    if (!analysis_run(&d->p, &d->a, nullptr)) { program_close(&d->p); return false; }
    d->has_map = map_load(&d->map, map_path);
    d->ok = true;
    return true;
}

void fl_close(FlFile* d) {
    if (!d->ok) return;
    if (d->has_map) map_free(&d->map);
    analysis_free(&d->a);
    program_close(&d->p);
}

// C text of the function named `name` (map lookup), or false.
bool fl_text(FlFile* f, Decompiler* d, const char* name, DecompOut* out, Vec<char>* text) {
    const Rva rva = map_find(&f->map, name);
    const u32 fi = rva == RVA_NONE ? NONE : an_func_at(&f->a, rva);
    CHECKF(fi != NONE, "%s: %s not found", f->p.path, name);
    if (fi == NONE) return false;
    const bool ok = decomp_function(d, fi, 0, out);
    CHECKF(ok, "%s: %s failed to decompile", f->p.path, name);
    if (!ok) return false;
    decomp_join(out, text);
    if (g_verbose) printf("---- %s\n%s", name, text->data);
    return true;
}

bool fl_has(const Vec<char>& t, const char* s) { return t.count && strstr(t.data, s) != nullptr; }

struct FlExpect {
    const char* func;
    const char* x64;            // text the x64 C contains (null: nothing beyond no flags)
    const char* x86;
};
}  // namespace

TEST(test_decomp_flags, "decomp flags / multi-output intrinsics") {
    static const FlExpect expect[] = {
        { "fl_umul_ovf", "__umulh(", "> 0xFFFFFFFF" },                      // mul + cmovo: the high half
        { "fl_umul_k", "> 0xAAAAAAAAAAAAAAA", "> 0xAAAAAAA" },              // * 24 overflows: n > MAX / 24
        { "fl_smul_ovf", nullptr, nullptr },
        { "fl_smul_k", ">= -0x147AE14", ">= -0x147AE14" },                  // * 100 fits: INT_MIN / 100 <= a <= INT_MAX / 100
        { "fl_addcarry", nullptr, nullptr },
        { "fl_subborrow", nullptr, nullptr },
        { "fl_bts", "_bittestandset(", "_bittestandset(" },
        { "fl_btr", "_bittestandreset(", "_bittestandreset(" },
        { "fl_bsr", nullptr, nullptr },
        { "fl_cmpistr", "_mm_cmpistrc(", "_mm_cmpistrc(" },
        { "fl_cpuid", "[4];", "[4];" },
        { "fl_xadd", "_InterlockedExchangeAdd(", "_InterlockedExchangeAdd(" },
        { "fl_dec", "_InterlockedDecrement(", "_InterlockedDecrement(" },
        { "fl_xadd64", "_InterlockedExchangeAdd64(", "_InterlockedCompareExchange64(" },   // x86: a cmpxchg8b loop
        { "fl_cmpxchg", "_InterlockedCompareExchange(", "_InterlockedCompareExchange(" },
        { "fl_cas_ptr", "_InterlockedCompareExchange64(", "_InterlockedCompareExchange(" },
        { "fl_xgetbv", "_xgetbv(0)", "_xgetbv(0)" },
        { "fl_rdtsc", "__rdtsc()", "__rdtsc()" },
        { "fl_phi_loop", "a1 == a2", "a1 == a2" },                          // a phi of flags: a phi of conditions
        { "fl_sbb_sign", "a1 < a2", "a1 < a2" },
    };
    static const char* const files[] = { "flags_x64_o2", "flags_x86_o2" };
    for (const char* base : files) {
        const bool x64 = strstr(base, "x64") != nullptr;
        char exe[512], map[512], tmp[256];
        snprintf(tmp, sizeof(tmp), "%s.exe", base);
        fixture_path(tmp, exe, sizeof(exe));
        snprintf(tmp, sizeof(tmp), "%s.map", base);
        fixture_path(tmp, map, sizeof(map));
        FlFile f;
        if (!fl_open(&f, exe, map) || !f.has_map) {
            CHECKF(false, "cannot open %s", exe);
            fl_close(&f);
            continue;
        }
        Decompiler d;
        CHECK(decomp_init(&d, &f.a, nullptr));
        DecompOut out = {};
        Vec<char> t = {};
        for (const FlExpect& e : expect) {
            if (!fl_text(&f, &d, e.func, &out, &t)) continue;
            CHECKF(!fl_has(t, "__flag"), "%s %s: a flag left", base, e.func);
            CHECKF(!fl_has(t, "_out"), "%s %s: an _outN intrinsic", base, e.func);
            const char* want = x64 ? e.x64 : e.x86;
            if (want) CHECKF(fl_has(t, want), "%s %s: no '%s'", base, e.func, want);
        }
        if (fl_text(&f, &d, "fl_cpuid", &out, &t)) {
            CHECKF(fl_has(t, "__cpuid(") && fl_has(t, "[2]") && fl_has(t, "[3]"), "%s fl_cpuid: no __cpuid(v, leaf) / v[k]", base);
            CHECKF(!fl_has(t, "__int128"), "%s fl_cpuid: the 16-byte value shows", base);
        }
        if (fl_text(&f, &d, "fl_sbb_sign", &out, &t)) CHECKF(!fl_has(t, "||") && !fl_has(t, "&&"), "%s fl_sbb_sign: sbb x, x kept a borrow formula", base);
        if (fl_text(&f, &d, "fl_cmpistr", &out, &t))
            CHECKF(fl_has(t, "_mm_cmpistri(") && fl_has(t, "_mm_cmpistrz("), "%s fl_cmpistr: cmpistri / cmpistrz", base);
        vec_free(&t);
        decomp_out_free(&out);
        decomp_free(&d);
        fl_close(&f);
    }
}
