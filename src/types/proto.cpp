// Function types as a flat prototype description for the decompiler (types.h ProtoInfo).
#include "types/types.h"
#include <string.h>

ProtoValue types_value_info(const TypeTable* t, u32 type) {
    ProtoValue v = {};
    v.type = type;
    const u32 r = types_resolve(t, type);
    const Type* x = type_get(t, r);
    v.size = type_size(t, r);
    switch (x->kind) {
    case TK_VOID: case TK_NONE: v.vclass = VC_VOID; v.size = 0; break;
    case TK_BOOL: case TK_CHAR: case TK_INT: case TK_ENUM:
        v.vclass = VC_INT;
        v.is_signed = type_is_signed(t, r);
        break;
    case TK_POINTER: case TK_FUNC: v.vclass = VC_PTR; v.size = x->kind == TK_FUNC ? types_pointer_size(t->abi) : v.size; break;
    case TK_FLOAT: v.vclass = VC_FLOAT; v.is_signed = 1; break;
    default: v.vclass = VC_STRUCT; break;
    }
    return v;
}

bool types_proto_info(const TypeTable* t, u32 func_type, ProtoInfo* out) {
    memset(out, 0, sizeof(*out));
    u32 f = types_resolve(t, func_type);
    if (type_get(t, f)->kind == TK_POINTER) f = types_resolve(t, type_get(t, f)->base);
    const Type* x = type_get(t, f);
    if (x->kind != TK_FUNC) return false;
    out->cc = types_effective_cc(t, f);
    out->varargs = (x->flags & TF_VARARGS) != 0;
    out->noreturn = (x->flags & TF_NORETURN) != 0;
    out->ret = types_value_info(t, x->base);
    out->param_count = x->count;
    const Param* ps = type_params(t, x);
    for (u32 i = 0; i < x->count && i < PROTO_MAX_PARAMS; ++i) {
        out->params[i] = types_value_info(t, ps[i].type);
        out->params[i].name = ps[i].name;
    }
    return true;
}
