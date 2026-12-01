// The decompiler's callbacks backed by the database (src/db/db_decomp.cpp): prototypes and operand constant names.
#include "test.h"
#include "api/api.h"
#include "db/db_types.h"
#include "decomp/decomp.h"
#include <string.h>

TEST(test_types_decomp_proto, "types decompiler prototypes") {
    char path[512], err[512];
    fixture_path("dll_x64_o2.dll", path, sizeof(path));
    CmdCtx ctx;
    ctx_init(&ctx, SRC_CLI);
    if (!ctx_open(&ctx, path, nullptr, false, err, sizeof(err))) { CHECKF(false, "%s", err); return; }
    Database* db = ctx.db;
    Rva cf = RVA_NONE;
    for (u32 i = 0; i < ctx.prog->img.import_count; ++i)
        if (ctx.prog->img.imports[i].name && !strcmp(ctx.prog->img.imports[i].name, "CreateFileW")) cf = ctx.prog->img.imports[i].iat;
    DecompProto p;
    CHECK(db_decomp_proto(db, cf, "CreateFileW", &p));
    CHECK(p.nargs == 7 && p.ret == RET_INT && p.ret_size == 0 && p.cc == ACC_WIN64 && p.arg_kind[0] == ARGK_INT);
    CHECK(p.arg_names[0] && !strcmp(p.arg_names[0], "lpFileName") && !strcmp(p.arg_type[0], "LPCWSTR") && !strcmp(p.ret_type, "HANDLE"));
    const Symbol* add = program_symbol_named(ctx.prog, "fx_exported_add");
    CHECK(add && db_decomp_proto(db, add->rva, nullptr, &p) && p.nargs == 2 && p.arg_size[0] == 4);
    CHECK(db_decomp_proto(db, RVA_NONE, "sqrt", &p) && p.nargs == 1 && p.arg_kind[0] == ARGK_FLOAT && p.ret == RET_FLOAT);
    CHECK(db_decomp_proto(db, RVA_NONE, "ExitProcess", &p) && p.noreturn);
    CHECK(!db_decomp_proto(db, RVA_NONE, "no_such_function_anywhere", &p));
    // Constant names for operands follow the user's enum choice.
    char buf[128];
    CHECK(add && db_define_type(db, "enum mode { M_READ = 1, M_WRITE = 2 };", nullptr, SRC_CLI, err, sizeof(err)));
    CHECK(add && db_set_equate(db, add->rva, 1, "mode", SRC_CLI));
    CHECK(add && db_decomp_const_name(db, add->rva, 1, 3, 4, buf, sizeof(buf)) && !strcmp(buf, "M_READ | M_WRITE"));
    CHECK(add && !db_decomp_const_name(db, add->rva, 0, 3, 4, buf, sizeof(buf)));
    ctx_free(&ctx);
}
