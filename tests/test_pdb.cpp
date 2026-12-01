// PDB reader checks: cross-checked against llvm-pdbutil dumps of the fixture PDBs (tests/fixtures/pdb.cmake), lookup
// by RSDS (next to the image, symbol-store layout), function recall with PDB seeds, graceful behaviour without a PDB,
// timings, and mutation fuzzing of the parser.
#include "test.h"
#include "core/timer.h"
#include "core/vec.h"
#include "dbg/pdb/pdb.h"
#include "decomp/decomp.h"
#include "api/api.h"
#include <windows.h>
#include <initializer_list>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- dump file helpers ---------------------------------------------------------------------------------------

namespace {
struct Text {
    char* data;
    u32 size;
};
}

static bool text_load(Text* t, const char* file) {
    *t = {};
    char path[1024];
    fixture_path(file, path, sizeof(path));
    FILE* f = fopen(path, "rb");
    if (!f) return false;
    _fseeki64(f, 0, SEEK_END);
    const u64 n = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    t->data = (char*)malloc(n + 1);
    if (t->data && fread(t->data, 1, n, f) == n) {
        t->data[n] = 0;
        t->size = (u32)n;
    }
    fclose(f);
    return t->data != nullptr;
}

static void text_free(Text* t) { free(t->data); *t = {}; }

// Next line (NUL-terminated in place); null at the end.
static char* next_line(Text* t, u32* pos) {
    if (*pos >= t->size) return nullptr;
    char* s = t->data + *pos;
    char* e = (char*)memchr(s, '\n', t->size - *pos);
    if (e) {
        *e = 0;
        *pos = (u32)(e - t->data) + 1;
        if (e > s && e[-1] == '\r') e[-1] = 0;
    } else {
        *pos = t->size;
    }
    return s;
}

// Text between the first pair of backticks after `from` into out.
static bool backtick(const char* from, char* out, u32 cap) {
    const char* a = strchr(from, '`');
    if (!a) return false;
    const char* b = strrchr(a + 1, '`');      // names can contain backticks ("`anonymous namespace'")
    if (!b) return false;
    const u32 n = (u32)(b - a - 1) < cap - 1 ? (u32)(b - a - 1) : cap - 1;
    memcpy(out, a + 1, n);
    out[n] = 0;
    return true;
}

// "| S_GPROC32 [" -> "S_GPROC32"
static bool record_kind(const char* line, const char* prefix, char* out, u32 cap) {
    const char* p = strstr(line, prefix);
    if (!p) return false;
    p += strlen(prefix) - 2;                // keep "S_" / "LF_" start
    while (*p == ' ' || *p == '|') ++p;
    u32 n = 0;
    while ((p[n] == '_' || (p[n] >= 'A' && p[n] <= 'Z') || (p[n] >= '0' && p[n] <= '9')) && n + 1 < cap) { out[n] = p[n]; ++n; }
    out[n] = 0;
    return n > 0;
}

namespace {
struct PdbFx {
    const char* name;
    bool dumps;               // has the extra pdb.cmake dumps
};
}

static const PdbFx s_pdb_fixtures[] = {
    { "basic_x64_o2", true }, { "basic_x86_o2", true }, { "cpp_x64_o2", true }, { "cpp_x86_o2", true },
    { "dll_x64_o2", true }, { "basic_x64_od", false }, { "basic_x86_od", false }, { "tls_seh_x64_o2", false },
    { "tls_seh_x86_o2", false }, { "cpp_x64_od", false }, { "dll_x86_o2", false },
};

static bool open_fixture_pdb(Pdb* pdb, const char* name) {
    char file[256], path[1024];
    snprintf(file, sizeof(file), "%s.pdb", name);
    fixture_path(file, path, sizeof(path));
    wchar_t w[1024];
    wide_from_utf8(w, 1024, path);
    char err[256];
    const bool ok = pdb_open(pdb, w, PDB_LOAD_ALL, err, sizeof(err));
    CHECKF(ok, "%s: %s", file, err);
    return ok;
}

static bool open_fixture_program(Program* p, const char* name, bool with_pdb) {
    char path[1024];
    const char* ext = strstr(name, "dll_") ? "dll" : "exe";
    snprintf(path, sizeof(path), "%s/%s.%s", PG_FIXTURE_DIR, name, ext);
    wchar_t w[1024];
    wide_from_utf8(w, 1024, path);
    LoadOptions opts = {};
    opts.no_debug_info = !with_pdb;
    char err[256];
    const bool ok = program_open(p, w, err, sizeof(err), &opts);
    CHECKF(ok, "%s: %s", path, err);
    return ok;
}

// ---- open / identity -----------------------------------------------------------------------------------------

TEST(test_pdb_open, "pdb open + identity") {
    Program p;
    if (!open_fixture_program(&p, "cpp_x64_o2", false)) return;
    Pdb pdb;
    if (open_fixture_pdb(&pdb, "cpp_x64_o2")) {
        CHECK(!memcmp(pdb.guid, p.img.debug.guid, 16));
        CHECK(pdb.age == p.img.debug.age);
        CHECK(pdb.version == 20000404);
        CHECK(pdb.machine == 0x8664);
        CHECK(pdb.section_count == p.img.seg_count);
        for (u32 i = 0; i < pdb.section_count && i < p.img.seg_count; ++i) CHECK(pdb.sections[i].rva == p.img.segs[i].rva);
        CHECK(pdb.module_count > 50 && pdb.proc_count > 500 && pdb.public_count > 500);
        CHECK(pdb.tpi.end - pdb.tpi.begin > 5000 && pdb.ipi.end > pdb.ipi.begin);
        CHECK(pdb.names && pdb.file_count > 10 && pdb.line_count > 1000);
        CHECKF(!pdb.warnings[0], "warnings: %s", pdb.warnings);
        u8 guid[16];
        u32 age, dbi_age;
        wchar_t w[1024];
        char path[1024];
        wide_from_utf8(w, 1024, fixture_path("cpp_x64_o2.pdb", path, sizeof(path)));
        CHECK(pdb_read_identity(w, guid, &age, &dbi_age) && !memcmp(guid, pdb.guid, 16) && age == pdb.age && dbi_age == pdb.dbi_age);
        pdb_close(&pdb);
    }
    program_close(&p);

    // Not a PDB / old format / truncated: clean failures.
    char err[256];
    const u8 zeros[256] = {};
    CHECK(!pdb_open_buffer(&pdb, zeros, sizeof(zeros), PDB_LOAD_ALL, err, sizeof(err)));
    const char old[] = "Microsoft C/C++ program database 2.00\r\n\x1a" "JG\0\0........................................";
    CHECK(!pdb_open_buffer(&pdb, (const u8*)old, sizeof(old), PDB_LOAD_ALL, err, sizeof(err)) && strstr(err, "2.00"));
    CHECK(!pdb_open_buffer(&pdb, zeros, 0, PDB_LOAD_ALL, err, sizeof(err)));
}

// ---- module symbols vs llvm-pdbutil --symbols ----------------------------------------------------------------

namespace {
struct KindCount { char kind[48]; u32 n; };
}

static u32 kind_count(const Vec<KindCount>& v, const char* kind) {
    for (u32 i = 0; i < v.count; ++i)
        if (!strcmp(v.data[i].kind, kind)) return v.data[i].n;
    return 0;
}

static void count_kinds(Text* t, const char* prefix, Vec<KindCount>* out) {
    u32 pos = 0;
    char kind[48];
    while (char* line = next_line(t, &pos)) {
        if (!record_kind(line, prefix, kind, sizeof(kind))) continue;
        u32 i = 0;
        while (i < out->count && strcmp(out->data[i].kind, kind)) ++i;
        if (i == out->count) { KindCount* k = vec_push(out); if (!k) continue; strcpy(k->kind, kind); }
        ++out->data[i].n;
    }
}

// Procedure with this name at rva (several share one address after identical-code folding), or PDB_NONE.
static u32 find_proc(const Pdb* pdb, Rva rva, const char* name) {
    for (u32 i = 0; i < pdb->proc_count; ++i)
        if (pdb->procs[i].rva == rva && !strcmp(pdb->procs[i].name, name)) return i;
    return PDB_NONE;
}

// Record counts of the module symbol streams vs `llvm-pdbutil dump --symbols` (<name>.syms.txt).
static void check_symbol_counts(const Pdb& pdb, const char* name) {
    char file[256];
    snprintf(file, sizeof(file), "%s.syms.txt", name);
    Text t;
    if (!text_load(&t, file)) { CHECKF(false, "%s missing", file); return; }
    {
        Vec<KindCount> k = {};
        count_kinds(&t, "| S_", &k);
        text_free(&t);
        auto sum = [&](std::initializer_list<const char*> kinds) {
            u32 n = 0;
            for (const char* s : kinds) n += kind_count(k, s);
            return n;
        };
        u32 mod_data = 0, mod_udts = 0, mod_consts = 0;
        for (u32 i = 0; i < pdb.data_count; ++i) mod_data += pdb.data[i].module != PDB_NONE;
        for (u32 i = 0; i < pdb.udt_count; ++i) mod_udts += pdb.udts[i].module != PDB_NONE;
        for (u32 i = 0; i < pdb.const_count; ++i) mod_consts += pdb.consts[i].module != PDB_NONE;
        const u32 procs = sum({ "S_GPROC32", "S_LPROC32", "S_GPROC32_ID", "S_LPROC32_ID", "S_LPROC32_DPC", "S_LPROC32_DPC_ID" });
        CHECKF(pdb.proc_count == procs, "%s: procs %u vs %u", name, pdb.proc_count, procs);
        CHECKF(pdb.block_count == kind_count(k, "S_BLOCK32"), "%s: blocks %u", name, pdb.block_count);
        CHECKF(pdb.inline_count == sum({ "S_INLINESITE", "S_INLINESITE2" }), "%s: inline sites %u", name, pdb.inline_count);
        CHECKF(pdb.label_count == kind_count(k, "S_LABEL32"), "%s: labels %u", name, pdb.label_count);
        CHECKF(pdb.thunk_count == kind_count(k, "S_THUNK32"), "%s: thunks %u", name, pdb.thunk_count);
        const u32 locals = sum({ "S_LOCAL", "S_REGREL32", "S_BPREL32", "S_REGISTER", "S_FILESTATIC", "S_REGREL32_INDIR" });
        CHECKF(pdb.local_count == locals, "%s: locals %u vs %u", name, pdb.local_count, locals);
        const u32 ranges = sum({ "S_DEFRANGE", "S_DEFRANGE_SUBFIELD", "S_DEFRANGE_REGISTER", "S_DEFRANGE_FRAMEPOINTER_REL",
                                 "S_DEFRANGE_SUBFIELD_REGISTER", "S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE", "S_DEFRANGE_REGISTER_REL",
                                 "S_DEFRANGE_REGISTER_REL_INDIR", "S_DEFRANGE_CONSTVAL_ON_ENTRY", "S_DEFRANGE_GLOBALSYM_ON_ENTRY" });
        CHECKF(pdb.range_count == ranges, "%s: def-ranges %u vs %u", name, pdb.range_count, ranges);
        const u32 data = sum({ "S_GDATA32", "S_LDATA32", "S_GTHREAD32", "S_LTHREAD32" });
        CHECKF(mod_data == data, "%s: module data %u vs %u", name, mod_data, data);
        CHECKF(mod_udts == kind_count(k, "S_UDT"), "%s: module UDTs %u", name, mod_udts);
        CHECKF(mod_consts == kind_count(k, "S_CONSTANT"), "%s: module constants %u", name, mod_consts);
        CHECKF(pdb.stats.unknown_symbols == 0, "%s: %u unknown symbol records", name, pdb.stats.unknown_symbols);
        u32 framed = 0;
        for (u32 i = 0; i < pdb.proc_count; ++i) framed += pdb.procs[i].frame_flags != 0 || pdb.procs[i].frame_size != 0;
        CHECKF(framed > 0, "%s: no S_FRAMEPROC data", name);
        vec_free(&k);
    }
}

TEST(test_pdb_symbols, "pdb symbols vs llvm-pdbutil") {
    for (const PdbFx& fx : s_pdb_fixtures) {
        Program p;
        if (!open_fixture_program(&p, fx.name, false)) continue;
        Pdb pdb;
        if (!open_fixture_pdb(&pdb, fx.name)) { program_close(&p); continue; }
        check_symbol_counts(pdb, fx.name);
        // Every procedure of the dump: same address, name and size; noreturn flag.
        char file[1024];
        ProcFile pf;
        snprintf(file, sizeof(file), "%s/%s.syms.txt", PG_FIXTURE_DIR, fx.name);
        if (procs_load(&pf, file, &p.img)) {
            u32 bad = 0;
            for (u32 i = 0; i < pf.count; ++i) {
                const Proc& pr = pf.procs[i];
                const u32 id = find_proc(&pdb, pr.rva, pf.names + pr.name);       // ICF folds several at one address
                const bool ok = id != PDB_NONE && pdb.procs[id].size == pr.size && pdb_proc_at(&pdb, pr.rva) != PDB_NONE &&
                                ((pdb.procs[id].flags & PROC_NEVER_RETURNS) != 0) == pr.noreturn;
                if (!ok && bad++ < 3) printf("      proc mismatch %s at %X\n", pf.names + pr.name, pr.rva);
            }
            CHECKF(bad == 0, "%s: %u procedure mismatches", fx.name, bad);
            procs_free(&pf);
        }
        pdb_close(&pdb);
        program_close(&p);
    }
}

// ---- publics / globals / modules -----------------------------------------------------------------------------

static void check_publics(Pdb* pdb, const char* name) {
    char file[256];
    snprintf(file, sizeof(file), "%s.publics.txt", name);
    Text t;
    if (!text_load(&t, file)) { CHECKF(false, "%s missing", file); return; }
    u32 pos = 0, total = 0, bad = 0;
    static char pub[65536];
    bool have = false;
    while (char* line = next_line(&t, &pos)) {
        if (strstr(line, "| S_PUB32 [")) { have = backtick(line, pub, sizeof(pub)); continue; }
        const char* at = strstr(line, "addr = ");
        if (!have || !at) continue;
        have = false;
        unsigned sec = 0, off = 0;
        sscanf(at, "addr = %u:%u", &sec, &off);
        ++total;
        const Rva rva = pdb_rva(pdb, sec, off);
        const bool func = strstr(line, "function") != nullptr;
        bool found = false;
        for (u32 i = pdb_public_at(pdb, rva); i != PDB_NONE && i < pdb->public_count && pdb->publics[i].rva == rva; ++i)
            if (!strcmp(pdb->publics[i].name, pub) && ((pdb->publics[i].flags & PUB_FUNCTION) != 0) == func) found = true;
        if (!found && bad++ < 3) printf("      public missing: %s\n", pub);
    }
    text_free(&t);
    CHECKF(total == pdb->public_count, "%s: publics %u vs %u", name, pdb->public_count, total);
    CHECKF(bad == 0, "%s: %u publics differ", name, bad);
}

static void check_globals(Pdb* pdb, const char* name) {
    char file[256];
    snprintf(file, sizeof(file), "%s.globals.txt", name);
    Text t;
    if (!text_load(&t, file)) { CHECKF(false, "%s missing", file); return; }
    Vec<KindCount> k = {};
    count_kinds(&t, "| S_", &k);
    text_free(&t);
    u32 data = 0, udts = 0, consts = 0;
    for (u32 i = 0; i < pdb->data_count; ++i) data += pdb->data[i].module == PDB_NONE;
    for (u32 i = 0; i < pdb->udt_count; ++i) udts += pdb->udts[i].module == PDB_NONE;
    for (u32 i = 0; i < pdb->const_count; ++i) consts += pdb->consts[i].module == PDB_NONE;
    const u32 want_data = kind_count(k, "S_GDATA32") + kind_count(k, "S_LDATA32") + kind_count(k, "S_GTHREAD32") +
                          kind_count(k, "S_LTHREAD32");
    CHECKF(data == want_data, "%s: global data %u vs %u", name, data, want_data);
    CHECKF(udts == kind_count(k, "S_UDT"), "%s: global UDTs %u vs %u", name, udts, kind_count(k, "S_UDT"));
    CHECKF(consts == kind_count(k, "S_CONSTANT"), "%s: global constants %u", name, consts);
    const u32 refs = kind_count(k, "S_PROCREF") + kind_count(k, "S_LPROCREF") + kind_count(k, "S_DATAREF");
    CHECKF(pdb->stats.procrefs == refs, "%s: procrefs %u vs %u", name, pdb->stats.procrefs, refs);
    vec_free(&k);
}

static void check_modules(Pdb* pdb, const char* name) {
    char file[256];
    snprintf(file, sizeof(file), "%s.modules.txt", name);
    Text t;
    if (!text_load(&t, file)) { CHECKF(false, "%s missing", file); return; }
    u32 pos = 0, n = 0, bad = 0;
    char mod[2048];
    while (char* line = next_line(&t, &pos)) {
        while (*line == ' ') ++line;
        if (!strncmp(line, "Mod ", 4) && strstr(line, " | `")) {
            backtick(line, mod, sizeof(mod));
            if (n >= pdb->module_count || strcmp(pdb->modules[n].name, mod)) ++bad;
            ++n;
        } else if (const char* ds = strstr(line, "debug stream: ")) {
            const int s = atoi(ds + 14);
            if (n == 0 || n > pdb->module_count || (s < 0 ? 0xFFFF : s) != pdb->modules[n - 1].sym_stream) ++bad;
        }
    }
    text_free(&t);
    CHECKF(n == pdb->module_count, "%s: modules %u vs %u", name, pdb->module_count, n);
    CHECKF(bad == 0, "%s: %u module differences", name, bad);
}

TEST(test_pdb_publics, "pdb publics + globals + modules vs llvm-pdbutil") {
    for (const PdbFx& fx : s_pdb_fixtures) {
        if (!fx.dumps) continue;
        Pdb pdb;
        if (!open_fixture_pdb(&pdb, fx.name)) continue;
        check_publics(&pdb, fx.name);
        check_globals(&pdb, fx.name);
        check_modules(&pdb, fx.name);
        pdb_close(&pdb);
    }
}

// ---- types ---------------------------------------------------------------------------------------------------

static const struct { const char* name; u16 leaf; } s_leaves[] = {
    { "LF_VTSHAPE", LF_VTSHAPE }, { "LF_LABEL", LF_LABEL }, { "LF_MODIFIER", LF_MODIFIER }, { "LF_POINTER", LF_POINTER },
    { "LF_PROCEDURE", LF_PROCEDURE }, { "LF_MFUNCTION", LF_MFUNCTION }, { "LF_ARGLIST", LF_ARGLIST },
    { "LF_FIELDLIST", LF_FIELDLIST }, { "LF_BITFIELD", LF_BITFIELD }, { "LF_METHODLIST", LF_METHODLIST },
    { "LF_ARRAY", LF_ARRAY }, { "LF_CLASS", LF_CLASS }, { "LF_STRUCTURE", LF_STRUCTURE }, { "LF_UNION", LF_UNION },
    { "LF_ENUM", LF_ENUM }, { "LF_INTERFACE", LF_INTERFACE }, { "LF_VFTABLE", LF_VFTABLE }, { "LF_FUNC_ID", LF_FUNC_ID },
    { "LF_MFUNC_ID", LF_MFUNC_ID }, { "LF_BUILDINFO", LF_BUILDINFO }, { "LF_SUBSTR_LIST", LF_SUBSTR_LIST },
    { "LF_STRING_ID", LF_STRING_ID }, { "LF_UDT_SRC_LINE", LF_UDT_SRC_LINE }, { "LF_UDT_MOD_SRC_LINE", LF_UDT_MOD_SRC_LINE },
};

static u16 leaf_code(const char* name) {
    for (const auto& l : s_leaves)
        if (!strcmp(l.name, name)) return l.leaf;
    return 0xFFFF;
}

static void check_types(Pdb* pdb, const char* name) {
    char file[256];
    snprintf(file, sizeof(file), "%s.types.txt", name);
    Text t;
    if (!text_load(&t, file)) { CHECKF(false, "%s missing", file); return; }
    const PdbTypeTable* table = nullptr;
    const PdbType* cur = nullptr;
    u32 cur_ti = 0, records = 0, leaf_bad = 0, names = 0, names_bad = 0, fwd = 0, fwd_bad = 0, sizes_bad = 0;
    u32 members = 0, members_bad = 0, arg_i = 0;
    u32 pos = 0;
    char kind[48];
    static char text[65536], ours[65536];
    auto end_record = [&]() {
        if (cur && (cur->leaf == LF_FIELDLIST || cur->leaf == LF_METHODLIST) && members != cur->count) {
            if (members_bad++ < 3) printf("      %s 0x%X: %u members vs %u\n", name, cur_ti, cur->count, members);
        }
        members = 0;
        arg_i = 0;
    };
    while (char* line = next_line(&t, &pos)) {
        if (strstr(line, "Types (TPI Stream)")) { end_record(); table = &pdb->tpi; cur = nullptr; continue; }
        if (strstr(line, "Types (IPI Stream)")) { end_record(); table = &pdb->ipi; cur = nullptr; continue; }
        if (!table) continue;
        unsigned ti = 0;
        const char* bar = strstr(line, " | LF_");
        if (bar && sscanf(line, " 0x%X |", &ti) == 1 && record_kind(line, "| LF_", kind, sizeof(kind))) {
            end_record();
            ++records;
            cur = pdb_type(table, ti);
            cur_ti = ti;
            const u16 want = leaf_code(kind);
            if (!cur || (want != 0xFFFF && cur->leaf != want)) {
                if (leaf_bad++ < 3) printf("      %s 0x%X: leaf %s vs %X\n", name, ti, kind, cur ? cur->leaf : 0);
                cur = nullptr;
                continue;
            }
            const u16 leaf = cur->leaf;
            const char* after = strstr(line, "] `");
            if (after && (leaf == LF_STRUCTURE || leaf == LF_CLASS || leaf == LF_UNION || leaf == LF_ENUM ||
                          leaf == LF_FUNC_ID || leaf == LF_MFUNC_ID || leaf == LF_INTERFACE)) {
                backtick(after, text, sizeof(text));
                ++names;
                if (!cur->name || strcmp(cur->name, text)) { if (names_bad++ < 3) printf("      %s 0x%X: name %s\n", name, ti, text); }
            }
            continue;
        }
        if (!cur) continue;
        const char* s = line;
        while (*s == ' ') ++s;
        if (!strncmp(s, "- ", 2)) { ++members; continue; }
        if (const char* f = strstr(s, "forward ref (-> 0x")) {
            unsigned def = 0;
            sscanf(f, "forward ref (-> 0x%X)", &def);
            ++fwd;
            if (pdb_type_resolve(pdb, cur_ti) != def && fwd_bad++ < 3) printf("      %s 0x%X: fwd -> 0x%X\n", name, cur_ti, def);
        }
        if (const char* z = strstr(s, "sizeof ")) {
            const u64 want = strtoull(z + 7, nullptr, 10);
            if (cur->size != want && sizes_bad++ < 3) printf("      %s 0x%X: sizeof %llu vs %llu\n", name, cur_ti,
                                                               (unsigned long long)want, (unsigned long long)cur->size);
        }
        // Argument list entries "0x1234 (name): `name`" / "0x1234: `name`": compare our type names.
        if (cur->leaf == LF_ARGLIST && table == &pdb->tpi && !strncmp(s, "0x", 2) && strchr(s, '`')) {
            unsigned arg = 0;
            sscanf(s, "0x%X", &arg);
            backtick(s, text, sizeof(text));
            pdb_type_name(pdb, arg, ours, sizeof(ours));
            ++names;
            if (arg_i >= cur->count || table->refs[cur->first + arg_i] != arg || strcmp(ours, text)) {
                if (names_bad++ < 3) printf("      %s arg 0x%X: `%s` vs ours `%s`\n", name, arg, text, ours);
            }
            ++arg_i;
        }
    }
    end_record();
    text_free(&t);
    const u32 ours_n = (pdb->tpi.end - pdb->tpi.begin) + (pdb->ipi.end - pdb->ipi.begin);
    printf("    %-14s types %u (%u members, %u refs), ids %u, names checked %u, forward refs %u\n", name,
           pdb->tpi.end - pdb->tpi.begin, pdb->tpi.member_count, pdb->tpi.ref_count, pdb->ipi.end - pdb->ipi.begin,
           names, fwd);
    CHECKF(records == ours_n, "%s: type records %u vs %u", name, ours_n, records);
    CHECKF(leaf_bad == 0 && names_bad == 0 && fwd_bad == 0 && sizes_bad == 0 && members_bad == 0,
           "%s: types differ (leaf %u, names %u, fwd %u, sizes %u, members %u)", name, leaf_bad, names_bad, fwd_bad,
           sizes_bad, members_bad);
    CHECKF(pdb->stats.unknown_leaves == 0, "%s: %u unknown type leaves", name, pdb->stats.unknown_leaves);
}

TEST(test_pdb_types, "pdb types vs llvm-pdbutil") {
    for (const PdbFx& fx : s_pdb_fixtures) {
        if (!fx.dumps) continue;
        Pdb pdb;
        if (!open_fixture_pdb(&pdb, fx.name)) continue;
        check_types(&pdb, fx.name);
        // Member iteration and a known layout: struct _GUID { Data1 @0, Data2 @4, Data3 @6, Data4 @8 }, 16 bytes.
        u32 guid = 0;
        for (u32 i = 0; i < pdb.udt_count && !guid; ++i)
            if (!strcmp(pdb.udts[i].name, "GUID")) guid = pdb_type_resolve(&pdb, pdb.udts[i].type);
        if (guid) {
            const PdbType* mod = pdb_type(&pdb.tpi, guid);
            if (mod && mod->leaf == LF_MODIFIER) guid = pdb_type_resolve(&pdb, mod->ref);
            const PdbType* ty = pdb_type(&pdb.tpi, guid);
            CHECKF(ty && ty->leaf == LF_STRUCTURE && pdb_type_size(&pdb, guid) == 16, "%s: GUID type", fx.name);
            if (ty) {
                PdbMemberIter it;
                pdb_members_begin(&it, &pdb.tpi, ty->ref);
                const char* want[] = { "Data1", "Data2", "Data3", "Data4" };
                const u64 offs[] = { 0, 4, 6, 8 };
                u32 n = 0;
                while (const PdbMember* m = pdb_members_next(&it)) {
                    if (n < 4) CHECKF(!strcmp(m->name, want[n]) && m->value == offs[n], "%s: GUID member %u", fx.name, n);
                    ++n;
                }
                CHECKF(n == 4, "%s: GUID has %u members", fx.name, n);
            }
        }
        pdb_close(&pdb);
    }
}

// ---- lines ---------------------------------------------------------------------------------------------------

static bool has_line(const Pdb* pdb, Rva rva, u32 line) {
    u32 lo = 0, hi = pdb->line_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (pdb->lines[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    for (; lo < pdb->line_count && pdb->lines[lo].rva == rva; ++lo)
        if ((pdb->lines[lo].line & 0xFFFFFF) == line) return true;
    return false;
}

static void check_lines(Pdb* pdb, const char* name) {
    char file[256];
    snprintf(file, sizeof(file), "%s.lines.txt", name);
    Text t;
    if (!text_load(&t, file)) { CHECKF(false, "%s missing", file); return; }
    u32 pos = 0, entries = 0, bad = 0, inl = 0, inl_bad = 0;
    unsigned sec = 0;
    bool in_lines = false, in_inlinees = false;
    while (char* line = next_line(&t, &pos)) {
        if (strstr(line, "  Lines  ") || !strcmp(line, "                           Lines                            ")) { in_lines = true; continue; }
        if (strstr(line, "Inlinee Lines")) { in_lines = false; in_inlinees = true; continue; }
        unsigned s = 0, lo = 0, hi = 0, n = 0;
        if (in_lines && sscanf(line, " %X:%X-%X, line/addr entries = %u", &s, &lo, &hi, &n) == 4) { sec = s; continue; }
        if (in_lines && sec) {
            // "    25 00000000 !   26 00000007 ! ..."
            char* ctx = nullptr;
            char* tok = strtok_s(line, " ", &ctx);
            while (tok) {
                if (!strcmp(tok, "!")) { tok = strtok_s(nullptr, " ", &ctx); continue; }
                char* end;
                unsigned long ln = strtoul(tok, &end, 10);
                if (!strcmp(tok, "NSI")) ln = 0xF00F00;          // never step into
                else if (!strcmp(tok, "ASI")) ln = 0xFEEFEE;     // always step into
                else if (*end) break;                // not an entry line
                char* addr = strtok_s(nullptr, " ", &ctx);
                if (!addr) break;
                const unsigned long off = strtoul(addr, &end, 16);
                ++entries;
                const Rva rva = pdb_rva(pdb, sec, (u32)off);
                if (!has_line(pdb, rva, (u32)ln) && bad++ < 3) printf("      %s line %lu at %04X:%08lX missing\n", name, ln, sec, off);
                tok = strtok_s(nullptr, " ", &ctx);
            }
        }
        unsigned inlinee = 0, ln = 0;
        if (in_inlinees && sscanf(line, " 0x%X | %u |", &inlinee, &ln) == 2) {
            ++inl;
            bool found = false;
            for (u32 i = 0; i < pdb->inlinee_count && !found; ++i)
                found = pdb->inlinees[i].inlinee == inlinee && pdb->inlinees[i].line == ln;
            if (!found) ++inl_bad;
        }
    }
    text_free(&t);
    CHECKF(entries == pdb->line_count && bad == 0, "%s: lines %u vs %u, %u missing", name, pdb->line_count, entries, bad);
    CHECKF(inl == pdb->inlinee_count && inl_bad == 0, "%s: inlinee lines %u vs %u, %u missing", name, pdb->inlinee_count, inl, inl_bad);
}

TEST(test_pdb_lines, "pdb lines vs llvm-pdbutil") {
    for (const PdbFx& fx : s_pdb_fixtures) {
        if (!fx.dumps) continue;
        Pdb pdb;
        if (!open_fixture_pdb(&pdb, fx.name)) continue;
        check_lines(&pdb, fx.name);
        pdb_close(&pdb);
    }
}

// ---- program integration: names, seeds, recall, line / locals API ------------------------------------------------

TEST(test_pdb_program, "pdb program symbols + recall") {
    for (const PdbFx& fx : s_pdb_fixtures) {
        Program p;
        if (!open_fixture_program(&p, fx.name, true)) continue;
        CHECKF(p.pdb != nullptr, "%s: PDB next to the image not found", fx.name);
        if (!p.pdb) { program_close(&p); continue; }
        Analysis a;
        if (!analysis_run(&p, &a, nullptr)) { CHECKF(false, "%s: analysis failed", fx.name); program_close(&p); continue; }
        // Recall against the PDB's own procedures in executable sections.
        const Pdb* pdb = p.pdb;
        u32 truth = 0, found = 0, named = 0;
        for (u32 i = 0; i < pdb->proc_count; ++i) {
            const PdbProc& pr = pdb->procs[i];
            if (!image_is_exec(&p.img, pr.rva)) continue;
            ++truth;
            const u32 f = an_func_at(&a, pr.rva);
            if (f == NONE) { if (g_verbose) printf("      missed %s\n", pr.name); continue; }
            ++found;
            char buf[64];
            const char* fname = an_func_name(&a, f, buf, sizeof(buf));
            bool ok = find_proc(pdb, pr.rva, fname) != PDB_NONE || (a.funcs[f].flags & FN_EXPORT) || pr.rva == p.img.entry;
            // Function names are the demangled display form (`@f@8` -> `f`): compare the symbol's raw name then.
            for (const Symbol* s = program_symbol_at(&p, pr.rva); !ok && s && s < p.syms + p.sym_count && s->rva == pr.rva; ++s)
                ok = !strcmp(s->display, fname) && find_proc(pdb, pr.rva, s->name) != PDB_NONE;
            named += ok;
        }
        const f32 recall = truth ? (f32)found / truth : 1.0f;
        printf("    %-14s pdb procs %4u  found %4u  recall %5.1f%%  named %u  (pdb load %.1f ms)\n", fx.name, truth, found,
               recall * 100.0f, named, pdb->stats.ms_total);
        CHECKF(recall >= 0.999f, "%s: recall with PDB %.4f", fx.name, recall);
        CHECKF(named == found, "%s: %u functions without their PDB name", fx.name, found - named);

        // Line info + locals for main.
        const char* main_name = strstr(fx.name, "dll") ? "DllMain" : "main";
        const Symbol* m = program_symbol_named(&p, main_name);
        CHECKF(m && m->kind <= SYM_PDB, "%s: main symbol missing", fx.name);
        if (m) {
            PdbLineInfo li;
            const bool ok = pdb_line_at(pdb, m->rva, &li);
            CHECKF(ok && li.line > 0 && strstr(li.file_name, "fixtures"), "%s: no line info for main", fx.name);
            const u32 proc = pdb_proc_at(pdb, m->rva);
            CHECKF(proc != PDB_NONE && !strcmp(pdb->procs[proc].name, main_name), "%s: main proc", fx.name);
            if (proc != PDB_NONE && strstr(fx.name, "basic")) {
                u32 first;
                const u32 n = pdb_proc_locals(pdb, proc, &first);
                bool argc = false;
                for (u32 i = 0; i < n; ++i) argc |= !strcmp(pdb->locals[first + i].name, "argc");
                CHECKF(argc, "%s: main has no local argc (%u locals)", fx.name, n);
            }
        }
        // Inline sites decode to lines inside their procedure.
        u32 sites = 0, sites_ok = 0;
        for (u32 i = 0; i < pdb->inline_count; ++i) {
            PdbLineInfo out[64];
            const u32 n = pdb_inline_lines(pdb, i, out, 64);
            const PdbProc& pr = pdb->procs[pdb->inlines[i].proc];
            ++sites;
            bool ok = n > 0;
            for (u32 k = 0; k < n && k < 64; ++k) ok &= out[k].rva >= pr.rva && out[k].rva < pr.rva + pr.size && out[k].line > 0;
            sites_ok += ok;
            if (!ok && g_verbose) {
                printf("      site %u in %s (%X+%X): %u lines:", i, pr.name, pr.rva, pr.size, n);
                for (u32 k = 0; k < n && k < 8; ++k) printf(" %X:%u", out[k].rva, out[k].line);
                printf("\n");
            }
        }
        CHECKF((u64)sites_ok * 1000 >= (u64)sites * 999, "%s: inline site lines %u of %u", fx.name, sites_ok, sites);
        analysis_free(&a);
        program_close(&p);
    }
}

// PG_PDB_XCHECK=name1;name2: cross-check other PDBs placed in the fixture directory with the same dumps
// (<name>.pdb, .syms.txt, .types.txt, .publics.txt, .globals.txt, .modules.txt, .lines.txt), e.g. MSVC-linked ones.
TEST(test_pdb_xcheck, "pdb cross-check (PG_PDB_XCHECK)") {
    char env[1024];
    if (!GetEnvironmentVariableA("PG_PDB_XCHECK", env, sizeof(env))) return;
    for (char* name = strtok(env, ";"); name; name = strtok(nullptr, ";")) {
        Pdb pdb;
        if (!open_fixture_pdb(&pdb, name)) continue;
        printf("    %s: %u modules, %u procs, %u locals, %u lines, %u types, %u ids%s%s\n", name, pdb.module_count,
               pdb.proc_count, pdb.local_count, pdb.line_count, pdb.tpi.end - pdb.tpi.begin, pdb.ipi.end - pdb.ipi.begin,
               pdb.warnings[0] ? ", warnings: " : "", pdb.warnings);
        check_symbol_counts(pdb, name);
        check_publics(&pdb, name);
        check_globals(&pdb, name);
        check_modules(&pdb, name);
        check_types(&pdb, name);
        check_lines(&pdb, name);
        pdb_close(&pdb);
    }
}

// ---- lookup ----------------------------------------------------------------------------------------------------

static bool copy_file(const char* from, const char* to) {
    wchar_t a[1024], b[1024];
    wide_from_utf8(a, 1024, from);
    wide_from_utf8(b, 1024, to);
    return CopyFileW(a, b, FALSE) != 0;
}

static void make_dirs(const char* path) {
    char tmp[1024];
    strncpy_s(tmp, path, _TRUNCATE);
    for (char* c = tmp + 3; *c; ++c)
        if (*c == '\\' || *c == '/') {
            const char save = *c;
            *c = 0;
            CreateDirectoryA(tmp, nullptr);
            *c = save;
        }
    CreateDirectoryA(tmp, nullptr);
}

TEST(test_pdb_find, "pdb lookup by RSDS") {
    Program p;
    if (!open_fixture_program(&p, "basic_x64_o2", false)) return;
    DebugInfo dbg = p.img.debug;
    CHECK(dbg.present);
    char img_path[1024], pdb_path[1024];
    snprintf(img_path, sizeof(img_path), "%s/basic_x64_o2.exe", PG_FIXTURE_DIR);
    fixture_path("basic_x64_o2.pdb", pdb_path, sizeof(pdb_path));
    wchar_t out[1024];
    CHECK(pdb_find_in(&dbg, img_path, nullptr, out, 1024));                 // next to the image / embedded path

    // Symbol-store layout <store>/<name>/<GUIDAGE>/<name>, found through srv*<cache>*https://... only.
    char guid_age[64], store[1024], dir[1024], dst[1024], sympath[2048];
    pdb_guid_age_string(dbg.guid, dbg.age, guid_age, sizeof(guid_age));
    CHECK(strlen(guid_age) >= 33);
    snprintf(store, sizeof(store), "%s/symstore", PG_FIXTURE_DIR);
    snprintf(dir, sizeof(dir), "%s/moved.pdb/%s", store, guid_age);
    make_dirs(dir);
    snprintf(dst, sizeof(dst), "%s/moved.pdb", dir);
    CHECK(copy_file(pdb_path, dst));
    DebugInfo moved = dbg;
    strcpy(moved.pdb_path, "Z:\\nowhere\\moved.pdb");
    snprintf(sympath, sizeof(sympath), "C:\\does-not-exist;srv*%s*https://msdl.microsoft.com/download/symbols", store);
    CHECK(pdb_find_in(&moved, "Z:\\elsewhere\\basic.exe", sympath, out, 1024));
    char found[1024];
    utf8_from_wide(found, sizeof(found), out);
    CHECKF(strstr(found, guid_age) != nullptr, "store lookup found %s", found);
    snprintf(sympath, sizeof(sympath), "cache*%s", store);
    CHECK(pdb_find_in(&moved, nullptr, sympath, out, 1024));
    // Wrong age / GUID: no match anywhere.
    DebugInfo wrong = moved;
    wrong.age += 1;
    snprintf(sympath, sizeof(sympath), "srv*%s*https://x", store);
    CHECK(!pdb_find_in(&wrong, img_path, sympath, out, 1024));
    wrong = dbg;
    wrong.guid[3] ^= 0x55;
    CHECK(!pdb_find_in(&wrong, img_path, sympath, out, 1024));
    program_close(&p);

    // System DLLs: their PDBs are normally not on disk; opening must work either way.
    const wchar_t* sys[] = { L"C:\\Windows\\System32\\kernel32.dll", L"C:\\Windows\\System32\\ntdll.dll" };
    for (const wchar_t* s : sys) {
        Program q;
        char err[256];
        if (!program_open(&q, s, err, sizeof(err))) continue;
        char e2[256];
        if (!q.pdb) CHECK(!program_attach_pdb(&q, nullptr, e2, sizeof(e2)) && e2[0]);
        Analysis a;
        CHECK(analysis_run(&q, &a, nullptr));
        analysis_free(&a);
        program_close(&q);
    }
}

// ---- timing on big PDBs ------------------------------------------------------------------------------------------

TEST(test_pdb_timing, "pdb load timing") {
    char path[1024];
    const char* candidates[] = { nullptr, "C:\\Program Files\\obs-studio\\bin\\64bit\\obs64.pdb" };
    candidates[0] = fixture_path("cpp_x86_o2.pdb", path, sizeof(path));
    char env[1024];
    if (GetEnvironmentVariableA("PG_BIG_PDB", env, sizeof(env))) candidates[1] = env;
    for (const char* c : candidates) {
        wchar_t w[1024];
        wide_from_utf8(w, 1024, c);
        if (GetFileAttributesW(w) == INVALID_FILE_ATTRIBUTES) continue;
        f64 best = 1e9;
        Pdb pdb = {};
        for (u32 run = 0; run < 3; ++run) {
            char err[256];
            const f64 t0 = timer_now();
            if (!pdb_open(&pdb, w, PDB_LOAD_ALL, err, sizeof(err))) { CHECKF(false, "%s: %s", c, err); break; }
            const f64 ms = (timer_now() - t0) * 1000.0;
            if (ms < best) best = ms;
            if (run < 2) pdb_close(&pdb);
        }
        if (!pdb.msf.data) continue;
        printf("    %s: %.1f MB, %.1f ms (msf %.1f, dbi %.1f, modules %.1f, publics %.1f, types %.1f), %u modules, %u procs, "
               "%u publics, %u lines, %u types, %u ids%s%s\n",
               c, pdb.msf.size / 1048576.0, best, pdb.stats.ms_msf, pdb.stats.ms_dbi, pdb.stats.ms_modules,
               pdb.stats.ms_publics, pdb.stats.ms_types, pdb.module_count, pdb.proc_count, pdb.public_count,
               pdb.line_count, pdb.tpi.end - pdb.tpi.begin, pdb.ipi.end - pdb.ipi.begin, pdb.warnings[0] ? ", warnings: " : "",
               pdb.warnings);
        CHECK(pdb.proc_count > 0 && pdb.public_count > 0);
        // Inline-site lines (MSVC uses ChangeCodeLengthAndCodeOffset, clang ChangeCodeOffset / ChangeCodeLength):
        // every decoded range must start inside its procedure.
        u32 sites = 0, inside = 0, empty = 0;
        for (u32 i = 0; i < pdb.inline_count; ++i) {
            PdbLineInfo li[256];
            const u32 n = pdb_inline_lines(&pdb, i, li, 256);
            const PdbProc& pr = pdb.procs[pdb.inlines[i].proc];
            ++sites;
            empty += n == 0;
            bool ok = true;
            for (u32 k = 0; k < n && k < 256; ++k) ok &= li[k].rva - pr.rva < pr.size;
            inside += ok;
        }
        printf("    inline sites: %u, ranges inside their procedure: %u, without code: %u\n", sites, inside, empty);
        CHECKF((u64)inside * 1000 >= (u64)sites * 999, "%s: inline ranges outside procedures %u", c, sites - inside);
        pdb_close(&pdb);
    }

    // A real MSVC-built program with its PDB next to it (PG_BIG_EXE overrides): analysis with and without the PDB.
    const char* exe = "C:\\Program Files\\obs-studio\\bin\\64bit\\obs64.exe";
    if (GetEnvironmentVariableA("PG_BIG_EXE", env, sizeof(env))) exe = env;
    wchar_t w[1024];
    wide_from_utf8(w, 1024, exe);
    if (GetFileAttributesW(w) == INVALID_FILE_ATTRIBUTES) return;
    for (u32 with = 0; with < 2; ++with) {
        Program p;
        LoadOptions opts = {};
        opts.no_debug_info = !with;
        char err[256];
        if (!program_open(&p, w, err, sizeof(err), &opts)) { CHECKF(false, "%s: %s", exe, err); return; }
        Analysis a;
        if (analysis_run(&p, &a, nullptr)) {
            u32 truth = 0, found = 0;
            if (p.pdb)
                for (u32 i = 0; i < p.pdb->proc_count; ++i)
                    if (image_is_exec(&p.img, p.pdb->procs[i].rva)) { ++truth; found += an_func_at(&a, p.pdb->procs[i].rva) != NONE; }
            printf("    %s %s PDB: load %.1f ms, analysis %.1f ms, %u functions", exe, with ? "with" : "without", p.load_ms,
                   a.stats.ms_total, a.func_count);
            if (truth) printf(", PDB procs %u, recall %.1f%%", truth, 100.0 * found / truth);
            printf("\n");
            if (with) CHECKF(p.pdb && found * 1000 >= truth * 999, "%s: recall with PDB %u / %u", exe, found, truth);
            analysis_free(&a);
        }
        program_close(&p);
    }
}

// ---- fuzzing -----------------------------------------------------------------------------------------------------

static u64 rnd(u64* s) {
    *s ^= *s >> 12;
    *s ^= *s << 25;
    *s ^= *s >> 27;
    return *s * 0x2545F4914F6CDD1Dull;
}

static bool fuzz_one(const u8* d, u64 size, u32* opened) {
    __try {
        Pdb pdb;
        char err[256];
        if (pdb_open_buffer(&pdb, d, size, PDB_LOAD_ALL, err, sizeof(err))) {
            ++*opened;
            char buf[512];
            for (u32 ti = pdb.tpi.begin; ti < pdb.tpi.end; ti += 7) {
                pdb_type_name(&pdb, ti, buf, sizeof(buf));
                pdb_type_size(&pdb, ti);
                PdbMemberIter it;
                pdb_members_begin(&it, &pdb.tpi, ti);
                while (pdb_members_next(&it)) {}
            }
            PdbLineInfo li[16];
            for (u32 i = 0; i < pdb.inline_count; i += 5) pdb_inline_lines(&pdb, i, li, 16);
            for (u32 i = 0; i < pdb.proc_count; i += 3) { pdb_line_at(&pdb, pdb.procs[i].rva, li); pdb_proc_at(&pdb, pdb.procs[i].rva + 1); }
            pdb_close(&pdb);
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Mutations: random bytes anywhere, u32s in the superblock / directory / stream blocks, interesting values, truncation.
static u64 mutate_pdb(u8* d, u64 size, u64* rng, const Msf* m) {
    const u32 mode = (u32)(rnd(rng) % 5);
    if (mode == 0) {
        const u32 n = 1 + (u32)(rnd(rng) % 64);
        for (u32 i = 0; i < n; ++i) d[rnd(rng) % size] = (u8)rnd(rng);
    } else if (mode == 1 || mode == 2) {                 // inside one stream (directory = the block map's stream)
        static const u32 vals[] = { 0, 1, 2, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0x1000, 0x10000 };
        const u32 s = (u32)(rnd(rng) % (m->stream_count ? m->stream_count : 1));
        const u32 bs = m->block_size, sz = msf_stream_size(m, s);
        const u32 n = 1 + (u32)(rnd(rng) % 8);
        for (u32 i = 0; i < n && sz >= 4; ++i) {
            const u32 off = (u32)(rnd(rng) % (sz - 3));
            const u64 at = (u64)m->blocks[m->stream_first[s] + off / bs] * bs + off % bs;
            if (at + 4 > size) continue;
            const u32 v = mode == 1 ? (u32)rnd(rng) : vals[rnd(rng) % ARRAY_COUNT(vals)];
            memcpy(d + at, &v, (rnd(rng) & 1) ? 4 : 2);
        }
    } else if (mode == 3) {                               // superblock + directory area
        const u32 v = (u32)rnd(rng);
        const u64 lim = size < 64 ? size : 64;
        if (lim >= 4) memcpy(d + rnd(rng) % (lim - 3), &v, 4);
    } else {
        return 1 + rnd(rng) % size;
    }
    return size;
}

static u32 run_pdb_fuzz(u32 iterations, u64 seed) {
    const char* files[] = { "dll_x86_o2.pdb", "cpp_x64_o2.pdb" };
    u32 crashes = 0, opened = 0;
    const bool trace = GetEnvironmentVariableA("PG_PDB_FUZZ_TRACE", nullptr, 0) != 0;     // last line = a hanging input
    for (u32 fi = 0; fi < ARRAY_COUNT(files); ++fi) {
        char path[1024];
        fixture_path(files[fi], path, sizeof(path));
        Text t;
        if (!text_load(&t, files[fi])) { ++crashes; continue; }
        const u8* orig = (const u8*)t.data;
        const u64 size = t.size;
        Arena a;
        Msf m;
        char err[128];
        if (!arena_init(&a, 1 * GiB) || !msf_open(&m, orig, size, &a, err, sizeof(err))) { ++crashes; text_free(&t); continue; }
        u8* buf = (u8*)malloc(size);
        u64 rng = seed * 0x9E3779B97F4A7C15ull + fi + 1;
        for (u32 it = 0; it < iterations && buf; ++it) {
            memcpy(buf, orig, size);
            const u64 before = rng;
            const u64 len = mutate_pdb(buf, size, &rng, &m);
            if (trace) {
                fprintf(stderr, "%s %u (rng %llu)\n", files[fi], it, (unsigned long long)before);
                fflush(stderr);
            }
            if (!fuzz_one(buf, len, &opened)) {
                ++crashes;
                char out[1100];
                snprintf(out, sizeof(out), "%s/fuzz_crash_%s_%u.pdb", PG_FIXTURE_DIR, files[fi], it);
                if (FILE* f = fopen(out, "wb")) { fwrite(buf, 1, len, f); fclose(f); }
                printf("  CRASH %s iteration %u (rng %llu), saved %s\n", files[fi], it, (unsigned long long)before, out);
            }
        }
        free(buf);
        arena_free(&a);
        text_free(&t);
    }
    printf("    pdb fuzz: %u iterations per file, %u opened, %u crashes\n", iterations, opened, crashes);
    return crashes;
}

// PG_PDB_FUZZ=N [PG_PDB_FUZZ_SEED=S] runs a long pass.
TEST(test_pdb_fuzz, "pdb fuzz") {
    char env[64];
    u32 n = 40;
    u64 seed = 20261201;
    if (GetEnvironmentVariableA("PG_PDB_FUZZ", env, sizeof(env))) n = (u32)strtoul(env, nullptr, 10);
    if (GetEnvironmentVariableA("PG_PDB_FUZZ_SEED", env, sizeof(env))) seed = strtoull(env, nullptr, 10);
    const u32 crashes = run_pdb_fuzz(n, seed);
    CHECKF(crashes == 0, "%u PDB fuzz crashes", crashes);
}

// ---- command rows: pdb, locals, inlines, info, --pdb / --no-pdb ------------------------------------------------------

static bool run_cmd(CmdCtx* ctx, const char* line, CmdOut* out, bool json = false) {
    out_init(out, json, 0);
    const bool ok = cmd_run_line(ctx, line, out);
    if (vec_reserve(&out->buf, out->buf.count + 1)) out->buf.data[out->buf.count] = 0;
    return ok;
}

static bool out_has(const CmdOut& o, const char* s) { return o.buf.data && strstr(o.buf.data, s); }

static bool ctx_open_fixture(CmdCtx* ctx, const char* file, const char* opt, const char* value) {
    ctx_init(ctx, SRC_CLI);
    ctx->deterministic = true;
    char path[1024], err[512];
    if (opt && !ctx_load_option(ctx, opt, value, err, sizeof(err))) { CHECKF(false, "%s", err); return false; }
    const bool ok = ctx_open(ctx, fixture_path(file, path, sizeof(path)), nullptr, false, err, sizeof(err));
    CHECKF(ok, "open %s: %s", file, err);
    ctx->db_path[0] = 0;
    return ok;
}

TEST(test_pdb_commands, "pdb commands") {
    CmdCtx ctx;
    CmdOut o;
    if (ctx_open_fixture(&ctx, "cpp_x64_o2.exe", nullptr, nullptr)) {
        CHECK(run_cmd(&ctx, "pdb", &o) && out_has(o, "(matched)") && out_has(o, "793 procedures"));
        out_free(&o);
        CHECK(run_cmd(&ctx, "pdb", &o, true) && out_has(o, "\"pdb_status\":\"matched\"") && out_has(o, "\"procedures\":793"));
        out_free(&o);
        CHECK(run_cmd(&ctx, "info", &o) && out_has(o, "pdb file") && out_has(o, "(matched)"));
        out_free(&o);
        CHECK(run_cmd(&ctx, "locals std::runtime_error::runtime_error", &o) && out_has(o, "param  this") &&
              out_has(o, "rcx  ") && out_has(o, "[rsp+0x28] (frame -0x20)") && out_has(o, "[inlined]"));
        out_free(&o);
        CHECK(run_cmd(&ctx, "locals std::runtime_error::runtime_error", &o, true) && out_has(o, "\"frame_offset\":-32"));
        out_free(&o);
        CHECK(run_cmd(&ctx, "inlines std::runtime_error::runtime_error", &o) && out_has(o, "std::exception::exception") &&
              out_has(o, "vcruntime_exception.h:60"));
        out_free(&o);
        CHECK(!run_cmd(&ctx, "locals 0x1", &o));
        out_free(&o);
        ctx_free(&ctx);
    }
    if (ctx_open_fixture(&ctx, "cpp_x64_o2.exe", "no-pdb", nullptr)) {
        CHECK(!ctx.prog->pdb && run_cmd(&ctx, "pdb", &o) && out_has(o, "disabled: --no-pdb"));
        out_free(&o);
        CHECKF(!run_cmd(&ctx, "locals entry", &o) && strstr(o.err, "no PDB"), "%s", o.err);
        out_free(&o);
        ctx_free(&ctx);
    }
    char other[1024];
    fixture_path("basic_x64_o2.pdb", other, sizeof(other));
    if (ctx_open_fixture(&ctx, "cpp_x64_o2.exe", "pdb", other)) {     // explicit, wrong PDB: loaded, flagged
        CHECK(ctx.prog->pdb && run_cmd(&ctx, "pdb", &o) && out_has(o, "(mismatch"));
        out_free(&o);
        ctx_free(&ctx);
    }
}

// ---- decompiler variable names -------------------------------------------------------------------------------------

// C text of `func`; `params` gets the parameter token names in order of first use ("i,x,").
static bool decompile_named(const char* fixture, const char* func, bool debug_vars, Vec<char>* text, char* params = nullptr) {
    Program p;
    if (!open_fixture_program(&p, fixture, true)) return false;
    Analysis a;
    bool ok = false;
    if (analysis_run(&p, &a, nullptr)) {
        const Symbol* s = program_symbol_named(&p, func);
        const u32 f = s ? an_func_at(&a, s->rva) : NONE;
        CHECKF(f != NONE, "%s: %s not found", fixture, func);
        Decompiler d;
        DecompOptions opt = {};
        opt.no_debug_vars = !debug_vars;
        if (f != NONE && decomp_init(&d, &a, &opt)) {
            DecompOut out = {};
            ok = decomp_function(&d, f, 0, &out);
            if (ok) decomp_join(&out, text);
            if (params) params[0] = 0;
            for (u32 i = 0; ok && params && i < out.toks.count; ++i) {
                if (out.toks.data[i].kind != DTK_PARAM) continue;
                char item[128];
                snprintf(item, sizeof(item), "%s,", decomp_tok_text(&out, &out.toks.data[i]));
                if (!strstr(params, item) && strlen(params) + strlen(item) < 256) strcat(params, item);
            }
            if (ok && g_verbose) printf("---- %s %s\n%s\n", fixture, func, text->data);
            decomp_out_free(&out);
            decomp_free(&d);
        }
        analysis_free(&a);
    }
    program_close(&p);
    return ok && text->count;
}

TEST(test_pdb_decomp_vars, "pdb variable names in the decompiler") {
    // program_debug_vars: parameters first, frame offsets as the decompiler counts them.
    Program p;
    if (open_fixture_program(&p, "basic_x64_od", true)) {
        const Symbol* m = program_symbol_named(&p, "main");
        DebugVar v[16];
        const u32 n = m ? program_debug_vars(&p, m->rva, v, 16) : 0;
        CHECKF(n == 3 && !strcmp(v[0].name, "argc") && !strcmp(v[1].name, "argv") && !strcmp(v[2].name, "r"), "main vars %u", n);
        if (n == 3) {
            CHECK((v[0].flags & (DV_PARAM | DV_STACK)) == (DV_PARAM | DV_STACK) && v[0].frame_off == -0x14 && v[0].size == 4);
            CHECK((v[2].flags & (DV_PARAM | DV_STACK)) == DV_STACK && v[2].frame_off == -0x18);
        }
        program_close(&p);
    }
    if (open_fixture_program(&p, "basic_x86_o2", true)) {
        const Symbol* m = program_symbol_named(&p, "fx_apply");
        DebugVar v[16];
        const u32 n = m ? program_debug_vars(&p, m->rva, v, 16) : 0;
        CHECKF(n == 2 && v[0].frame_off == 4 && v[1].frame_off == 8 && (v[1].flags & DV_PARAM), "fx_apply vars %u", n);
        program_close(&p);
    }
    // The decompiler uses them for parameters and stack slots; no_debug_vars keeps the generated names.
    Vec<char> t = {};
    if (decompile_named("basic_x64_od", "main", true, &t)) {
        CHECKF(strstr(t.data, "argc") && strstr(t.data, "argv"), "main without PDB names:\n%s", t.data);
        CHECKF(!strstr(t.data, "var_14"), "argc's slot still named var_14");
    }
    t.count = 0;
    if (decompile_named("basic_x64_od", "main", false, &t)) CHECK(!strstr(t.data, "argc") && strstr(t.data, "a1"));
    t.count = 0;
    char params[256];
    if (decompile_named("basic_x86_o2", "fx_apply", true, &t, params)) CHECKF(!strcmp(params, "i,x,"), "fx_apply params %s", params);
    vec_free(&t);
}
