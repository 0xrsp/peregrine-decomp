// The decompiler's prototype callback backed by the database (src/db/db_decomp.cpp). Separate file: decomp.h and
// db.h / types.h can't share a translation unit (CallConv, OpFlags, TK_*).
#include "test.h"
#include "db/db_proto.h"
#include "decomp/decomp.h"

void* types_test_open_db(const char* fixture);
u32 types_test_rva(const char* name);
void types_test_close_db();
struct DecompProto;
bool db_decomp_proto(void* db, Rva target, const char* name, DecompProto* out);

TEST(test_types_decomp_proto, "types decompiler prototypes") {
    void* db = types_test_open_db("dll_x64_o2.dll");
    if (!db) return;
    DecompProto p;
    CHECK(db_decomp_proto(db, types_test_rva("CreateFileW"), "CreateFileW", &p));
    CHECK(p.nargs == 7 && p.ret == RET_INT && p.ret_size == 0 && p.cc == ACC_DEFAULT && p.arg_kind[0] == ARGK_INT);
    CHECK(p.arg_names[0] && !strcmp(p.arg_names[0], "lpFileName"));
    CHECK(db_decomp_proto(db, types_test_rva("fx_exported_add"), nullptr, &p) && p.nargs == 2 && p.arg_size[0] == 4);
    CHECK(db_decomp_proto(db, RVA_NONE, "sqrt", &p) && p.nargs == 1 && p.arg_kind[0] == ARGK_FLOAT && p.ret == RET_FLOAT);
    CHECK(db_decomp_proto(db, RVA_NONE, "ExitProcess", &p) && p.noreturn);
    CHECK(!db_decomp_proto(db, RVA_NONE, "no_such_function_anywhere", &p));
    types_test_close_db();
}
