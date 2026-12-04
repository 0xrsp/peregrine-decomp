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

// Type text for the decompiler: complete named record pointers (`struct Foo *`, `const struct ns::Bar *`, typedefs)
// are kept so member accesses resolve through db_decomp_field (`this->r`, `p->fields.hp`). Forward / anonymous /
// by-value records stay empty so the decompiler falls back to its own struct inference.
static void decomp_type_text(const TypeTable* t, u32 type, char* buf, u32 cap) {
    buf[0] = 0;
    const Type* r = type_get(t, types_resolve(t, type));
    const bool ptr = r && r->kind == TK_POINTER;
    if (ptr) r = type_get(t, types_resolve(t, r->base));
    if (r && (r->kind == TK_STRUCT || r->kind == TK_UNION)) {
        if (!ptr || (r->flags & TF_FORWARD) || !r->name) return;
    }
    types_print(t, type, nullptr, buf, cap);
    if (strchr(buf, '{') || strchr(buf, '\n')) buf[0] = 0;
}

// Strips leading / trailing C cv-qualifiers and spaces from a slice [s, e).
static void strip_quals(const char*& s, const char*& e) {
    auto ws = [](char c) { return c == ' ' || c == '\t'; };
    static const char* const Q[] = { "const", "volatile", "__restrict", "restrict", "__unaligned" };
    for (;;) {
        while (s < e && ws(*s)) ++s;
        while (e > s && ws(e[-1])) --e;
        bool stripped = false;
        for (const char* q : Q) {
            const size_t n = strlen(q);
            if ((size_t)(e - s) > n && !memcmp(s, q, n) && ws(s[n])) { s += n; stripped = true; break; }
            if ((size_t)(e - s) > n && !memcmp(e - n, q, n) && ws(e[- (ptrdiff_t)n - 1])) { e -= n; stripped = true; break; }
        }
        if (!stripped) break;
    }
}

// Fast record lookup for a pointer type string (handles C++ qualified / template names like `const struct geo::Shape *`
// that the C parser rejects), falling back to db_parse_type for complex / library types.
static u32 resolve_record_ptr(Database* db, const TypeTable* t, const char* ptr_type) {
    const char* s = ptr_type;
    const char* e = s + strlen(s);
    strip_quals(s, e);
    u32 rec = 0;
    if (e > s && e[-1] == '*') {
        --e;
        strip_quals(s, e);
        if (e > s && e[-1] != '*') {                // single pointer, not T **
            bool tag_only = false;
            if ((size_t)(e - s) > 7 && !memcmp(s, "struct ", 7)) { s += 7; tag_only = true; }
            else if ((size_t)(e - s) > 6 && !memcmp(s, "union ", 6)) { s += 6; tag_only = true; }
            else if ((size_t)(e - s) > 6 && !memcmp(s, "class ", 6)) { s += 6; tag_only = true; }
            while (s < e && (*s == ' ' || *s == '\t')) ++s;
            if (e > s && (size_t)(e - s) < 256) {
                char name[256];
                memcpy(name, s, (size_t)(e - s));
                name[e - s] = 0;
                rec = tag_only ? types_find_tag(t, name) : types_find(t, name);
            }
        }
    } else if (e > s && (size_t)(e - s) < 256) {
        // Typedef to a pointer (e.g. LPSECURITY_ATTRIBUTES)
        char name[256];
        memcpy(name, s, (size_t)(e - s));
        name[e - s] = 0;
        const u32 td = types_find_typedef(t, name);
        const Type* p = td ? type_get(t, types_resolve(t, td)) : nullptr;
        if (p && p->kind == TK_POINTER) rec = p->base;
    }
    if (!rec) {
        char err[128];
        const u32 pt = db_parse_type(db, ptr_type, err, sizeof(err));
        t = db_types(db);
        const Type* p = pt ? type_get(t, types_resolve(t, pt)) : nullptr;
        if (p && p->kind == TK_POINTER) rec = p->base;
    }
    if (!rec) return 0;
    t = db_types(db);
    rec = types_resolve(t, rec);
    const Type* rt = type_get(t, rec);
    return (rt->kind == TK_STRUCT || rt->kind == TK_UNION) && !(rt->flags & TF_FORWARD) ? rec : 0;
}

bool db_decomp_field(void* user, const char* ptr_type, u32 off, u32 size, char* path, u32 cap,
                     char* ftype, u32 ftype_cap) {
    if (ftype && ftype_cap) ftype[0] = 0;
    Database* db = (Database*)user;
    if (!db || !ptr_type || !cap) return false;
    TypesLock lock;
    path[0] = 0;
    const TypeTable* t = db_types(db);
    const u32 rec = resolve_record_ptr(db, t, ptr_type);
    if (!rec) return false;
    if (size == 0 && off == 0) return true;         // existence probe for a complete record pointer type
    t = db_types(db);
    u32 field_off = 0;
    u32 ft = types_field_at(t, rec, off, size, path, cap, &field_off);
    // Drill into single-member wrapper structs (e.g. a polymorphic base `{ void **__vfptr; }`) so scalar/pointer
    // loads and stores resolve to the leaf field (`__base_FxShape.__vfptr`) rather than the struct itself.
    for (u32 depth = 0; depth < 8 && ft && field_off == off && type_size(t, ft) == size; ++depth) {
        const Type* fx = type_get(t, types_resolve(t, ft));
        if (fx->kind != TK_STRUCT || fx->count != 1) break;
        const Member& m0 = type_members(t, fx)[0];
        if (m0.offset != 0 || type_size(t, m0.type) != size || !m0.name) break;
        const size_t cur = strlen(path);
        const char* mn = types_str(t, m0.name);
        if (cur + (cur ? 1 : 0) + strlen(mn) + 1 > cap) break;
        snprintf(path + cur, cap - cur, "%s%s", cur ? "." : "", mn);
        ft = m0.type;
    }
    const bool ok = ft && field_off == off && type_size(t, ft) == size && path[0];
    if (ok && ftype && ftype_cap) decomp_type_text(t, ft, ftype, ftype_cap);
    return ok;
}

bool db_decomp_data_type(void* user, Rva rva, char* type_buf, u32 cap) {
    if (type_buf && cap) type_buf[0] = 0;
    Database* db = (Database*)user;
    if (!db || !type_buf || !cap || rva == RVA_NONE) return false;
    TypesLock lock;
    Rva start = RVA_NONE;
    const u32 ty = db_type_at(db, rva, &start);
    if (!ty || start != rva) return false;
    const TypeTable* t = db_types(db);
    decomp_type_text(t, ty, type_buf, cap);
    return type_buf[0] != 0;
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
    const bool arm = t->abi >= ABI_WIN64_ARM64 && t->abi <= ABI_UEFI_ARM32;
    const bool sysv = t->abi == ABI_SYSV64 || t->abi == ABI_DARWIN64 || t->abi == ABI_AAPCS64 || t->abi == ABI_DARWIN_ARM64;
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
        decomp_type_text(t, v.type, out->arg_type[i], sizeof(out->arg_type[i]));
    }
    decomp_type_text(t, pi.ret.type, out->ret_type, sizeof(out->ret_type));
    switch (pi.ret.vclass) {
    case VC_VOID: out->ret = RET_VOID; break;
    case VC_FLOAT: out->ret = (!x64 && !arm) || pi.ret.size > 8 ? RET_X87 : RET_FLOAT; break;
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
