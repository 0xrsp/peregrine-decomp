// The decompiler's callbacks (decomp.h) backed by the database's types: prototypes and operand equates.
#include "db/db_types.h"
#include "decomp/decomp.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

// The callbacks are called by decompilers on several threads at once (one root decompiler per worker): lookups fill
// caches and copy library types into the database's table, so they take turns. Database records are only read.
static SRWLOCK s_types_lock = SRWLOCK_INIT;

namespace {
struct TypesLock {
    TypesLock() { AcquireSRWLockExclusive(&s_types_lock); }
    ~TypesLock() { ReleaseSRWLockExclusive(&s_types_lock); }
};
}  // namespace

// Declared calling convention (types/) -> ABI row (arch/abi.h).
static u8 acc_of(u8 cc, Abi abi, bool x64) {
    const Arch arch = x64 ? ARCH_X64 : ARCH_X86;
    switch (cc) {
    case CC_CDECL: return x64 ? (u8)abi_default_cc(abi, arch) : ACC_CDECL;
    case CC_STDCALL: return x64 ? (u8)abi_default_cc(abi, arch) : ACC_STDCALL;
    case CC_FASTCALL: return x64 ? (u8)abi_default_cc(abi, arch) : ACC_FASTCALL;
    case CC_THISCALL: return x64 ? (u8)abi_default_cc(abi, arch) : ACC_THISCALL;
    case CC_VECTORCALL: return x64 ? ACC_VECTORCALL64 : ACC_VECTORCALL32;
    case CC_WIN64: return ACC_WIN64;
    case CC_SYSV: return x64 ? ACC_SYSV64 : ACC_SYSV32;
    default: return ACC_DEFAULT;
    }
}

// Type text for the decompiler. Records and pointers to records stay empty: the decompiler only gets a name, not the
// layout, and would print field accesses as raw offsets off a typed pointer; it infers its own struct instead.
// Exception: programs with IL2CPP metadata (fmt/il2cpp) keep `struct X_o *` parameters, whose accesses the decompiler
// names through db_decomp_field (`__this->fields.hp`). Enabling it for every program (PDB types) is left for later.
static void decomp_type_text(const TypeTable* t, u32 type, char* buf, u32 cap, bool records) {
    buf[0] = 0;
    const Type* r = type_get(t, types_resolve(t, type));
    const bool ptr = r && r->kind == TK_POINTER;
    if (ptr) r = type_get(t, types_resolve(t, r->base));
    if (r && (r->kind == TK_STRUCT || r->kind == TK_UNION) && !(records && ptr && !(r->flags & TF_FORWARD))) return;
    types_print(t, type, nullptr, buf, cap);
}

bool db_decomp_field(void* user, const char* ptr_type, u32 off, u32 size, char* path, u32 cap) {
    Database* db = (Database*)user;
    if (!db || !ptr_type || !cap) return false;
    TypesLock lock;
    path[0] = 0;
    char err[128];
    const u32 pt = db_parse_type(db, ptr_type, err, sizeof(err));
    const TypeTable* t = db_types(db);
    const Type* p = type_get(t, types_resolve(t, pt));
    if (!pt || p->kind != TK_POINTER) return false;
    const u32 rec = types_resolve(t, p->base);
    const u8 k = type_get(t, rec)->kind;
    if (k != TK_STRUCT && k != TK_UNION) return false;
    u32 field_off = 0;
    const u32 ft = types_field_at(t, rec, off, size, path, cap, &field_off);
    return ft && field_off == off && type_size(t, ft) == size && path[0];
}

bool db_decomp_proto(void* user, Rva target, const char* name, DecompProto* out) {
    Database* db = (Database*)user;
    if (!db) return false;
    TypesLock lock;
    u32 f = target != RVA_NONE ? db_proto_of(db, target) : 0;
    if (!f && name && name[0]) f = db_proto_by_name(db, name);
    const TypeTable* t = db_types(db);
    ProtoInfo pi;
    if (!f || !types_proto_info(t, f, &pi)) return false;
    memset(out, 0, sizeof(*out));
    const bool x64 = types_pointer_size(t->abi) == 8;
    const Program* prog = db_types_program(db);
    const bool records = prog && prog->il2;
    const bool sysv = t->abi == ABI_SYSV64 || t->abi == ABI_DARWIN64;
    const Type* ft = type_get(t, types_resolve(t, f));
    out->cc = acc_of(ft->kind == TK_FUNC ? ft->extra : CC_DEFAULT, t->abi, x64);
    out->nargs = (u8)(pi.param_count < 16 ? pi.param_count : 16);
    for (u32 i = 0; i < out->nargs; ++i) {
        const ProtoValue& v = pi.params[i];
        out->arg_kind[i] = v.vclass == VC_FLOAT && v.size <= 8 ? ARGK_FLOAT : ARGK_INT;
        // Win64 passes records larger than 8 bytes by reference (a pointer argument).
        const bool by_ref = v.vclass == VC_STRUCT && x64 && !sysv && v.size > 8;
        out->arg_size[i] = (u8)(by_ref || v.vclass == VC_PTR || v.size > 255 ? 0 : v.size);
        out->arg_names[i] = v.name ? db_types_stable_str(db, v.name) : nullptr;     // the pool moves on the next copy
        decomp_type_text(t, v.type, out->arg_type[i], sizeof(out->arg_type[i]), records);
    }
    decomp_type_text(t, pi.ret.type, out->ret_type, sizeof(out->ret_type), records);
    switch (pi.ret.vclass) {
    case VC_VOID: out->ret = RET_VOID; break;
    case VC_FLOAT: out->ret = !x64 || pi.ret.size > 8 ? RET_X87 : RET_FLOAT; break;
    default: out->ret = RET_INT; break;
    }
    out->ret_size = (u8)(pi.ret.vclass == VC_PTR || pi.ret.size > 255 ? 0 : pi.ret.size);
    out->stack_pop = 0xFFFF;                // from the calling convention
    out->noreturn = pi.noreturn;
    out->variadic = pi.varargs;
    return true;
}

const char* db_decomp_const_name(void* user, Rva insn, u8 operand, u64 value, u8 width, char* buf, u32 cap) {
    Database* db = (Database*)user;
    if (!db || !db->tables[UT_EQUATE].count) return nullptr;      // no equates: nothing to look up (the common case)
    TypesLock lock;
    return db_equate_for(db, insn, operand, value, width, buf, cap);
}

u8 db_decomp_inline(void* user, Rva at, bool func) {
    const Database* db = (const Database*)user;
    return db ? db_inline_choice(db, at, func) : 0;
}

bool db_decomp_table(void* user, Rva target, u32 off, char* name, u32 cap) {
    const Database* db = (const Database*)user;
    return db && db->xtable && db->xtable(db->xuser, db->xprog, target, off, name, cap);
}
