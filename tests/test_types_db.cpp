// Types in the database (src/db/db_types.cpp) and the type commands (src/api/cmds_types.cpp): debug-info types,
// prototypes for imports / functions, user definitions, applied data types, equates, undo, .pgdb round trip, and
// golden CLI outputs (tests/golden/types_*.txt; PG_UPDATE_GOLDEN=1 rewrites them).
#include "test.h"
#include "api/api.h"
#include "db/db_types.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {

bool open_ctx(CmdCtx* ctx, const char* file) {
    char path[512], err[512];
    fixture_path(file, path, sizeof(path));
    ctx_init(ctx, SRC_CLI);
    ctx->deterministic = true;
    if (!ctx_open(ctx, path, nullptr, false, err, sizeof(err))) {
        CHECKF(false, "%s: %s", path, err);
        return false;
    }
    return true;
}

Rva import_slot(const Program* p, const char* name) {
    for (u32 i = 0; i < p->img.import_count; ++i)
        if (p->img.imports[i].name && !strcmp(p->img.imports[i].name, name)) return p->img.imports[i].iat;
    return RVA_NONE;
}

bool run_line(CmdCtx* ctx, const char* line, CmdOut* o) {
    out_init(o, false, 0);
    return cmd_run_line(ctx, line, o);
}

} // namespace

TEST(test_types_db, "types in the database") {
    CmdCtx ctx;
    if (!open_ctx(&ctx, "dll_x64_o2.dll")) return;
    Database* db = ctx.db;
    const Program* p = ctx.prog;
    TypeTable* t = db_types(db);
    CHECK(t->abi == ABI_WIN64 && types_find(t, "IMAGE_DOS_HEADER") && db_types_debug_stats(db)->records > 100);
    CHECK(db_typelibs(db) && db_typelibs(db)->count == 2);

    // Prototypes: an import by its IAT slot (library), a function from the PDB.
    const Rva cf = import_slot(p, "CreateFileW");
    ProtoInfo pi;
    CHECK(cf != RVA_NONE && db_proto_info(db, cf, &pi) && pi.param_count == 7 && pi.cc == CC_WIN64 && pi.ret.vclass == VC_PTR);
    const Symbol* add = program_symbol_named(p, "fx_exported_add");
    CHECK(add && db_proto_info(db, add->rva, &pi) && pi.param_count == 2 && pi.ret.vclass == VC_INT);
    CHECK(db_proto_by_name(db, "_CreateFileW@28") && db_proto_by_name(db, "__imp_CreateFileW"));

    // User definitions: undoable, rebuilt into the table.
    char err[1024];
    CHECK(db_define_type(db, "enum color { RED = 1, GREEN = 2, BLUE = 4 }; struct pt { int x; int y; enum color c; };", nullptr,
                         SRC_CLI, err, sizeof(err)));
    CHECK(type_size(db_types(db), types_find(db_types(db), "struct pt")) == 12);
    CHECK(!db_define_type(db, "struct broken { int x }", nullptr, SRC_CLI, err, sizeof(err)) && err[0]);
    CHECK(db_undo(db) && !types_find(db_types(db), "struct pt"));
    CHECK(db_redo(db) && types_find(db_types(db), "struct pt"));

    // Applying a type at the image header; values come from the image.
    CHECK(db_apply_type(db, 0, "IMAGE_DOS_HEADER", SRC_CLI, err, sizeof(err)));
    Rva start = RVA_NONE;
    CHECK(db_type_at(db, 2, &start) && start == 0);
    DataLine lines[64];
    const u32 n = db_data_lines(db, ctx.an, 2, lines, 64);
    CHECK(n > 10 && !strcmp(lines[1].name, "e_magic") && !strcmp(lines[1].value, "0x5A4D"));
    CHECK(!db_apply_type(db, 0x40, "struct no_such_thing", SRC_CLI, err, sizeof(err)));
    CHECK(db_apply_type(db, 0x40, "struct pt[2]", SRC_CLI, err, sizeof(err)) && db_type_at(db, 0x50, &start) && start == 0x40);

    // A user prototype wins over the PDB's; invalid ones are rejected.
    CHECK(!db_check_proto(db, "int x;", err, sizeof(err)));
    CHECK(db_check_proto(db, "int __fastcall f(int a, int b, int c)", err, sizeof(err)));
    CHECK(db_set_proto(db, add->rva, "int __fastcall f(int a, int b, int c)", SRC_CLI));
    CHECK(db_proto_info(db, add->rva, &pi) && pi.param_count == 3 && !strcmp(types_str(db_types(db), pi.params[2].name), "c"));

    // Equates: the user's enum for an operand, flag combinations, the candidate list.
    char buf[256];
    CHECK(db_set_equate(db, add->rva, 1, "color", SRC_CLI));
    CHECK(db_equate_for(db, add->rva, 1, 2, 4, buf, sizeof(buf)) && !strcmp(buf, "GREEN"));
    CHECK(db_equate_for(db, add->rva, 1, 5, 4, buf, sizeof(buf)) && !strcmp(buf, "RED | BLUE"));
    CHECK(!db_equate_for(db, add->rva, 1, 8, 4, buf, sizeof(buf)) && !db_equate_for(db, add->rva, 0, 2, 4, buf, sizeof(buf)));
    DbEquate eq[64];
    const u32 ne = db_equates(db, 0x80000000ull, 4, eq, 64);
    bool generic_read = false;
    for (u32 i = 0; i < ne && i < 64; ++i) generic_read |= !strcmp(eq[i].name, "GENERIC_READ");
    CHECK(generic_read);

    // Save, reopen: the type table comes back from the .pgdb (no rebuild) with the user's work.
    char pgdb[512];
    fixture_path("types_db_test.pgdb", pgdb, sizeof(pgdb));
    CHECKF(db_save(db, pgdb, err, sizeof(err)), "%s", err);
    ctx_free(&ctx);
    CmdCtx c2;
    ctx_init(&c2, SRC_CLI);
    CHECKF(ctx_open(&c2, pgdb, nullptr, true, err, sizeof(err)), "%s", err);
    if (c2.db) {
        CHECK(c2.db->types && types_find(db_types(c2.db), "struct pt"));
        CHECK(db_data_lines(c2.db, c2.an, 0, lines, 64) > 10 && !strcmp(lines[1].value, "0x5A4D"));
        const Symbol* add2 = program_symbol_named(c2.prog, "fx_exported_add");
        CHECK(add2 && db_proto_info(c2.db, add2->rva, &pi) && pi.param_count == 3);
        CHECK(db_equate_for(c2.db, add2->rva, 1, 4, 4, buf, sizeof(buf)) && !strcmp(buf, "BLUE"));
        // An edit after the reload rebuilds from the debug info + records: same results.
        CHECK(db_define_type(c2.db, "typedef struct pt point_t;", nullptr, SRC_CLI, err, sizeof(err)));
        CHECK(type_size(db_types(c2.db), types_find(db_types(c2.db), "point_t")) == 12 && types_find(db_types(c2.db), "IMAGE_DOS_HEADER"));
        CHECK(db_proto_info(c2.db, add2->rva, &pi) && pi.param_count == 3);
    }
    ctx_free(&c2);
    DeleteFileA(pgdb);
}

TEST(test_types_db_elf, "types in the database (elf)") {
    CmdCtx ctx;
    if (!open_ctx(&ctx, "dwarf_c_x64_o0_d4.elf")) return;
    Database* db = ctx.db;
    CHECK(db_types(db)->abi == ABI_SYSV64 && db_typelibs(db)->count == 1);
    CHECK(types_find(db_types(db), "struct node"));
    const Symbol* m = program_symbol_named(ctx.prog, "fx_fib");
    ProtoInfo pi;
    CHECK(m && db_proto_info(db, m->rva, &pi) && pi.cc == CC_SYSV);
    const u32 pf = db_proto_by_name(db, "printf@GLIBC_2.2.5");
    CHECK(pf && (type_get(db_types(db), pf)->flags & TF_VARARGS));
    ctx_free(&ctx);
}

TEST(test_types_db_macho, "types in the database (mach-o)") {
    CmdCtx ctx;
    if (!open_ctx(&ctx, "macho_objc_x64.macho")) return;
    Database* db = ctx.db;
    CHECK(db_typelibs(db)->count == 1 && !strcmp(db_typelibs(db)->libs[0].name, "darwin-x64"));
    const Rva ms = import_slot(ctx.prog, "objc_msgSend");
    ProtoInfo pi;
    CHECK(ms != RVA_NONE && db_proto_info(db, ms, &pi) && pi.varargs && pi.param_count == 2 && pi.cc == CC_SYSV);
    const Rva puts_ = import_slot(ctx.prog, "puts");
    CHECK(puts_ != RVA_NONE && db_proto_info(db, puts_, &pi) && pi.param_count == 1);
    ctx_free(&ctx);
}
TEST(test_types_cmds, "types commands") {
    CmdCtx ctx;
    if (!open_ctx(&ctx, "dll_x64_o2.dll")) return;
    CmdOut o;
    CHECK(run_line(&ctx, "define_type struct pt { int x; int y; };", &o));
    out_free(&o);
    CHECK(run_line(&ctx, "type struct pt", &o) && o.buf.data && strstr(o.buf.data, "int y;"));
    out_free(&o);
    CHECK(run_line(&ctx, "apply_type 0x180000000 IMAGE_DOS_HEADER", &o) && o.buf.data && strstr(o.buf.data, "e_magic"));
    out_free(&o);
    CHECK(run_line(&ctx, "data 0x180000002", &o) && o.buf.data && strstr(o.buf.data, "0x5A4D"));
    out_free(&o);
    CHECK(!run_line(&ctx, "set_proto fx_exported_add \"int x;\"", &o));
    out_free(&o);
    CHECK(run_line(&ctx, "set_proto fx_exported_add \"long long __fastcall add3(int a, int b, int c)\"", &o));
    out_free(&o);
    CHECK(run_line(&ctx, "proto fx_exported_add", &o) && o.buf.data && strstr(o.buf.data, "int c"));
    out_free(&o);
    CHECK(run_line(&ctx, "types pt", &o) && o.buf.data && strstr(o.buf.data, "pt"));
    out_free(&o);
    CHECK(run_line(&ctx, "typelib_export", &o) && o.buf.data && strstr(o.buf.data, "struct pt {"));
    out_free(&o);
    CHECK(run_line(&ctx, "undo", &o));
    out_free(&o);
    ctx_free(&ctx);
}

// ---- golden outputs ----

namespace {

const char* golden_path(const char* name, char* buf, u32 cap) {
    char dir[512];
    snprintf(dir, sizeof(dir), "%s", __FILE__);
    char* slash = strrchr(dir, '\\');
    char* slash2 = strrchr(dir, '/');
    if (slash2 > slash) slash = slash2;
    if (slash) *slash = 0;
    snprintf(buf, cap, "%s\\golden\\%s.txt", dir, name);
    return buf;
}

struct TypesGolden { const char* name; const char* fixture; const char* line; };

const TypesGolden k_golden[] = {
    { "types_dll_type_dos_header", "dll_x64_o2.dll", "type IMAGE_DOS_HEADER" },
    { "types_dll_proto_createfile", "dll_x64_o2.dll", "proto CreateFileW" },
    { "types_dll_proto_json", "dll_x64_o2.dll", "proto fx_exported_add --json" },
    { "types_dll_equates", "dll_x64_o2.dll", "equates 0x80000000 --limit 6" },
    { "types_dll_data_cookie", "dll_x64_o2.dll", "data __security_cookie" },
    { "types_elf_type_node", "dwarf_c_x64_o0_d4.elf", "type struct node" },
};

} // namespace

TEST(test_types_golden, "types golden outputs") {
    char env[8] = {};
    const bool update = GetEnvironmentVariableA("PG_UPDATE_GOLDEN", env, sizeof(env)) && env[0] == '1';
    for (u32 i = 0; i < ARRAY_COUNT(k_golden); ++i) {
        const TypesGolden& g = k_golden[i];
        CmdCtx ctx;
        if (!open_ctx(&ctx, g.fixture)) continue;
        CmdOut o;
        const bool ok = run_line(&ctx, g.line, &o);
        CHECKF(ok, "%s: %s", g.name, o.err);
        char head[256];
        snprintf(head, sizeof(head), "# %s: %s\n", g.fixture, g.line);
        Vec<char> got = {};
        for (const char* c = head; *c; ++c) vec_push(&got, *c);
        for (u32 k = 0; k < o.buf.count; ++k) vec_push(&got, o.buf.data[k]);
        if (o.json) vec_push(&got, '\n');
        out_free(&o);
        ctx_free(&ctx);
        char path[600];
        golden_path(g.name, path, sizeof(path));
        Vec<char> want = {};
        FILE* f = fopen(path, "rb");
        if (f) {
            int ch;
            while ((ch = fgetc(f)) != EOF)
                if (ch != '\r') vec_push(&want, (char)ch);
            fclose(f);
        }
        if (!f || update) {
            f = fopen(path, "wb");
            if (f) { fwrite(got.data, 1, got.count, f); fclose(f); }
            printf("  golden %s written\n", g.name);
        } else {
            CHECKF(want.count == got.count && !memcmp(want.data, got.data, got.count),
                   "golden %s differs (PG_UPDATE_GOLDEN=1 rewrites):\n%.*s", g.name, (int)(got.count < 600 ? got.count : 600), got.data);
        }
        vec_free(&want);
        vec_free(&got);
    }
}
