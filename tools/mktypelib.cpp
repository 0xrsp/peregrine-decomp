// pg-mktypelib: builds a .pgtypes type library from C headers (offline tool, see tools/README.md).
//   pg-mktypelib --abi win64 --name win32-x64 --out data/typelibs/win32-x64.pgtypes
//                [--preprocessed file.i]... [--source file.h]... [-I dir]... [-D NAME[=VALUE]]...
//                [--header out.h] [-v]
// --preprocessed takes `clang -E -dD` output (macros are kept as #define lines, code is already expanded);
// --source parses a header with the own preprocessor.
#include "types/types.h"
#include "core/timer.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static Abi parse_abi(const char* s) {
    static const struct { const char* n; Abi a; } k[] = {
        { "win64", ABI_WIN64 }, { "win32", ABI_WIN32 }, { "sysv64", ABI_SYSV64 }, { "sysv32", ABI_SYSV32 },
        { "darwin64", ABI_DARWIN64 }, { "darwin32", ABI_DARWIN32 }, { "uefi", ABI_UEFI },
    };
    for (u32 i = 0; i < ARRAY_COUNT(k); ++i)
        if (!strcmp(s, k[i].n)) return k[i].a;
    return ABI_NONE;
}

// Compares every named record of `t` with clang's `-fdump-record-layouts-complete` output (top-level members:
// offsets, bit positions, sizes, alignments). Returns the number of mismatching records.
static u32 verify_layouts(const TypeTable* t, const char* dump_path, u32* checked, bool verbose) {
    FILE* f = fopen(dump_path, "rb");
    if (!f) { fprintf(stderr, "can't read %s\n", dump_path); return 1; }
    u32 bad = 0;
    *checked = 0;
    char line[4096];
    u32 rec = 0, member = 0;
    bool rec_bad = false, skip = true;
    auto finish = [&]() {
        if (rec && !skip) {
            const Type* x = type_get(t, rec);
            if (member != x->count) rec_bad = true;
            ++*checked;
            if (rec_bad) {
                ++bad;
                if (verbose) printf("layout mismatch: %s\n", type_name(t, rec));
            }
        }
        rec = 0;
        skip = true;
    };
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "*** Dumping")) { finish(); continue; }
        char* bar = strchr(line, '|');
        if (!bar) continue;
        char* right = bar + 1;
        if (*right == ' ') ++right;
        if (!strncmp(right, "[sizeof=", 8)) {
            u32 size = 0, align = 0;
            sscanf(right, "[sizeof=%u, align=%u", &size, &align);
            if (rec && !skip && (type_size(t, rec) != size || type_align(t, rec) != align)) rec_bad = true;
            finish();
            continue;
        }
        u32 spaces = 0;
        while (right[spaces] == ' ') ++spaces;
        if (spaces == 0) {
            finish();
            char* name = !strncmp(right, "struct ", 7) ? right + 7 : !strncmp(right, "union ", 6) ? right + 6 : nullptr;
            if (!name) continue;
            name[strcspn(name, "\r\n")] = 0;
            if (strchr(name, '(') || strchr(name, ':')) continue;
            rec = types_find_tag(t, name);
            skip = !rec;
            rec_bad = false;
            member = 0;
            continue;
        }
        if (skip || spaces / 2 != 1) continue;          // direct members only
        const Type* x = type_get(t, rec);
        if (member >= x->count) { rec_bad = true; ++member; continue; }
        const Member& m = type_members(t, x)[member++];
        u32 byte = 0, lo = 0, hi = 0;
        u64 bit;
        if (sscanf(line, " %u:%u-%u", &byte, &lo, &hi) == 3) bit = (u64)byte * 8 + lo;
        else { sscanf(line, " %u", &byte); bit = (u64)byte * 8; }
        if ((u64)m.offset * 8 + m.bit_offset != bit) rec_bad = true;
    }
    finish();
    fclose(f);
    return bad;
}

static int usage() {
    fprintf(stderr, "usage: pg-mktypelib --abi win64|win32|sysv64|sysv32|darwin64|darwin32|uefi --name NAME --out FILE.pgtypes\n"
                    "                    [--preprocessed FILE.i]... [--source FILE.h]... [-I DIR]... [-D NAME[=VALUE]]...\n"
                    "                    [--header OUT.h] [--verify CLANG_LAYOUT_DUMP] [-v]\n");
    return 2;
}

int main(int argc, char** argv) {
    Abi abi = ABI_NONE;
    const char* name = nullptr;
    const char* out = nullptr;
    const char* header = nullptr;
    const char* verify = nullptr;
    bool verbose = false;
    const char* inputs[64];
    bool preprocessed[64];
    u32 input_count = 0;
    const char* dirs[64];
    u32 dir_count = 0;
    const char* defines[64];
    u32 define_count = 0;
    for (int i = 1; i < argc; ++i) {
        const char* a = argv[i];
        const bool more = i + 1 < argc;
        if (!strcmp(a, "--abi") && more) abi = parse_abi(argv[++i]);
        else if (!strcmp(a, "--name") && more) name = argv[++i];
        else if (!strcmp(a, "--out") && more) out = argv[++i];
        else if (!strcmp(a, "--header") && more) header = argv[++i];
        else if (!strcmp(a, "--verify") && more) verify = argv[++i];
        else if ((!strcmp(a, "--preprocessed") || !strcmp(a, "--source")) && more && input_count < 64) {
            preprocessed[input_count] = a[2] == 'p';
            inputs[input_count++] = argv[++i];
        } else if (!strcmp(a, "-I") && more && dir_count < 64) dirs[dir_count++] = argv[++i];
        else if (!strcmp(a, "-D") && more && define_count < 64) defines[define_count++] = argv[++i];
        else if (!strcmp(a, "-v")) verbose = true;
        else return usage();
    }
    if (abi == ABI_NONE || !name || !out || !input_count) return usage();

    const f64 t0 = timer_now();
    TypeTable t;
    types_init(&t, abi);
    snprintf(t.name, sizeof(t.name), "%s", name);
    u32 errors = 0;
    for (u32 i = 0; i < input_count; ++i) {
        ParseOptions o = {};
        o.include_dirs = dirs;
        o.include_dir_count = dir_count;
        o.defines = defines;
        o.define_count = define_count;
        o.flags = preprocessed[i] ? PARSE_PREPROCESSED : 0;
        ParseResult res;
        types_parse_file(&t, inputs[i], &o, &res);
        errors += res.errors;
        printf("%s: %u declarations, %u typedefs, %u records, %u enums, %u constants; %u errors, %u warnings\n",
               inputs[i], res.decls, res.typedefs, res.records, res.enums, res.consts, res.errors, res.warnings);
        if (verbose || res.errors) printf("%s", res.messages);
    }
    if (verify) {
        u32 checked = 0;
        const u32 bad = verify_layouts(&t, verify, &checked, verbose);
        printf("%s: %u records checked against clang, %u differ\n", verify, checked, bad);
        errors += bad;
    }
    char err[256];
    if (!types_save(&t, out, err, sizeof(err))) {
        fprintf(stderr, "%s: %s\n", out, err);
        return 1;
    }
    if (header) {
        Vec<char> text = {};
        types_export_header(&t, &text);
        FILE* f = fopen(header, "wb");
        if (f) {
            fwrite(text.data, 1, text.count, f);
            fclose(f);
        }
        vec_free(&text);
    }
    Vec<u8> blob = {};
    types_serialize(&t, &blob);
    printf("%s: %u types, %u members, %u params, %u constants, %u declarations, %u KB strings -> %u KB (%.0f ms)\n", out,
           t.types.count, t.members.count, t.params.count, t.consts.count, t.decls.count, t.pool.count / 1024,
           blob.count / 1024, (timer_now() - t0) * 1000.0);
    vec_free(&blob);
    types_free(&t);
    return errors ? 3 : 0;
}
