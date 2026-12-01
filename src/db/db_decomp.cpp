// The decompiler's prototype callback (decomp.h DecompProtoFn) backed by the database's types. Only db_proto.h is
// included next to decomp.h: db.h / types.h reuse names the decompiler's headers define.
#include "db/db_proto.h"
#include "decomp/decomp.h"
#include <string.h>

bool db_decomp_proto(void* db, Rva target, const char* name, DecompProto* out);

static u8 to_abi_cc(u8 cc, bool x86) {
    switch (cc) {
    case DBCC_CDECL: return x86 ? ACC_CDECL : ACC_DEFAULT;
    case DBCC_STDCALL: return x86 ? ACC_STDCALL : ACC_DEFAULT;
    case DBCC_FASTCALL: return x86 ? ACC_FASTCALL : ACC_DEFAULT;
    case DBCC_THISCALL: return x86 ? ACC_THISCALL : ACC_DEFAULT;
    case DBCC_VECTORCALL: return x86 ? ACC_VECTORCALL32 : ACC_VECTORCALL64;
    case DBCC_WIN64: return ACC_WIN64;
    case DBCC_SYSV: return x86 ? ACC_SYSV32 : ACC_SYSV64;
    default: return ACC_DEFAULT;
    }
}

bool db_decomp_proto(void* db, Rva target, const char* name, DecompProto* out) {
    DbProtoFlat p;
    if (!db_proto_flat(db, target, name, &p)) return false;
    memset(out, 0, sizeof(*out));
    const bool x86 = p.ptr_size == 4;
    out->cc = to_abi_cc(p.cc, x86);
    out->nargs = (u8)(p.count < 16 ? p.count : 16);
    for (u32 i = 0; i < out->nargs; ++i) {
        const DbProtoArg& a = p.args[i];
        out->arg_kind[i] = a.vclass == DBVC_FLOAT && a.size <= 8 ? ARGK_FLOAT : ARGK_INT;
        // Win64 passes records larger than 8 bytes by reference (a pointer argument).
        const bool by_ref = a.vclass == DBVC_STRUCT && !x86 && !p.sysv && a.size > 8;
        out->arg_size[i] = (u8)(by_ref || a.vclass == DBVC_PTR || a.size > 255 ? 0 : a.size);
        out->arg_names[i] = a.name;
    }
    switch (p.ret.vclass) {
    case DBVC_VOID: out->ret = RET_VOID; break;
    case DBVC_FLOAT: out->ret = x86 || p.ret.size > 8 ? RET_X87 : RET_FLOAT; break;
    default: out->ret = RET_INT; break;
    }
    out->ret_size = (u8)(p.ret.vclass == DBVC_PTR || p.ret.size > 255 ? 0 : p.ret.size);
    out->stack_pop = 0xFFFF;                // from the calling convention
    out->noreturn = p.noreturn;
    out->variadic = p.varargs;
    out->name = nullptr;
    return true;
}
