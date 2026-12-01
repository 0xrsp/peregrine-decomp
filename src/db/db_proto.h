#pragma once
// Prototype lookup for code that can't include db/db.h or types/types.h (the decompiler's headers reuse some of
// their names: CallConv, OpFlags, TK_*). Plain data only; filled by db_types.cpp, used by db_decomp.cpp.
#include "core/types.h"

enum DbCc : u8 {            // same values as types.h CallConv
    DBCC_DEFAULT, DBCC_CDECL, DBCC_STDCALL, DBCC_FASTCALL, DBCC_THISCALL, DBCC_VECTORCALL, DBCC_WIN64, DBCC_SYSV,
};
enum DbVc : u8 { DBVC_VOID, DBVC_INT, DBVC_PTR, DBVC_FLOAT, DBVC_STRUCT };   // same values as types.h ValueClass

struct DbProtoArg {
    u32 size;               // bytes
    u8 vclass;              // DbVc
    const char* name;       // parameter name or null (valid until the next type edit)
};

struct DbProtoFlat {
    u8 cc;                  // DbCc as written (CC_DEFAULT: the platform's)
    u8 ptr_size;            // 4 / 8
    bool sysv;              // SysV / Darwin x86-64 rules (records by value in registers)
    bool varargs, noreturn;
    DbProtoArg ret;
    u32 count;              // parameters; args[] holds the first 16
    DbProtoArg args[16];
};

// Prototype of a function / import slot at `target` (RVA_NONE: none), else of the symbol `name`. `db` is the
// Database*. False when unknown.
bool db_proto_flat(void* db, Rva target, const char* name, DbProtoFlat* out);
