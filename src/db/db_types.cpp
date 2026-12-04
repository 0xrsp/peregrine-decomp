// The database's type table (db_types.h): debug info + user definitions + library types, rebuilt on type edits.
#include "db/db_types.h"
#include "analysis/graalvm.h"
#include "analysis/nativeaot.h"
#include "core/arena.h"
#include "core/hashmap.h"
#include "fmt/dotnet/cli_module.h"
#include "fmt/il2cpp/il2.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct DbTypes {
    const Program* prog;
    Abi abi;
    TypeTable table;            // effective table
    bool table_ok;
    u32 built_version;          // db->types_version the table reflects
    TypeTable base;             // converted debug info (the start of every rebuild)
    bool base_ok;
    DebugTypes debug;           // procedure / global types (ids valid in base and in the table built from it)
    TypeLibSet libs;
    bool libs_ok;
    u32* lib_memo[8];           // library type id -> table id (copies into the current table)
    Vec<DebugTyped> protos;     // UT_PROTO records parsed: rva -> function type, sorted
    HashMap proto_cache;        // rva -> type id + 1 (name-based lookups; 1 = known to be unknown)
    HashMap text_cache;         // pool offset of an applied type text -> type id + 1
    HashMap name_cache;         // table pool offset -> offset in `names` + 1 (db_types_stable_str)
    Arena names;                // copies of table strings that outlive table growth (never reset before db_types_free)
    bool protos_pending;        // table restored from the .pgdb: parse the UT_PROTO records on first use
    bool from_cache;            // the table came from the .pgdb (db_types_load_blobs) and hasn't been rebuilt since
    char messages[1024];
};

// ---- state ----

static Abi program_abi(const Program* p) {
    if (!p) return ABI_WIN64;
    const Image& img = p->img;
    if (img.format == FMT_TE || (img.format == FMT_PE && img.subsystem >= 10 && img.subsystem <= 13)) {
        if (img.arch == ARCH_ARM64) return ABI_UEFI_ARM64;
        if (img.arch == ARCH_ARM32) return ABI_UEFI_ARM32;
        return ABI_UEFI;
    }
    if (img.abi != ABI_NONE) return img.abi;
    if (img.arch == ARCH_ARM64) return ABI_WIN64_ARM64;
    if (img.arch == ARCH_ARM32) return ABI_WIN32_ARM;
    return img.arch == ARCH_X86 ? ABI_WIN32 : ABI_WIN64;
}

static void reset_caches(DbTypes* s) {
    for (u32 i = 0; i < 8; ++i) { free(s->lib_memo[i]); s->lib_memo[i] = nullptr; }
    hm_clear(&s->proto_cache);
    hm_clear(&s->text_cache);
    hm_clear(&s->name_cache);
    s->protos.count = 0;
}

static DbTypes* state(Database* db) {
    if (!db->types) {
        db->types = (DbTypes*)calloc(1, sizeof(DbTypes));
        if (db->types) db->types->abi = ABI_WIN64;
    }
    return db->types;
}

void db_types_free(Database* db) {
    DbTypes* s = db->types;
    if (!s) return;
    reset_caches(s);
    hm_free(&s->proto_cache);
    hm_free(&s->text_cache);
    hm_free(&s->name_cache);
    arena_free(&s->names);
    vec_free(&s->protos);
    if (s->table_ok) types_free(&s->table);
    if (s->base_ok) types_free(&s->base);
    debug_types_free(&s->debug);
    if (s->libs_ok) typelibs_close(&s->libs);
    free(s);
    db->types = nullptr;
}

void db_types_bind(Database* db, const Program* p) {
    DbTypes* s = state(db);
    if (!s) return;
    const Abi abi = program_abi(p);
    if (s->prog == p && s->abi == abi) return;
    const bool keep_cache = !s->prog && s->table_ok && s->table.abi == abi;     // restored from the .pgdb
    s->prog = p;
    if (s->abi != abi && s->libs_ok) { typelibs_close(&s->libs); s->libs_ok = false; }
    s->abi = abi;
    if (s->base_ok) { types_free(&s->base); s->base_ok = false; }
    if (!keep_cache) {
        debug_types_free(&s->debug);
        if (s->table_ok) types_free(&s->table);
        s->table_ok = false;
        reset_caches(s);
    }
}

static void ensure_libs(DbTypes* s) {
    if (s->libs_ok) return;
    typelibs_open(&s->libs, s->abi);
    s->libs_ok = true;
}

static void ensure_base(DbTypes* s) {
    if (s->base_ok) return;
    types_init(&s->base, s->abi);
    DebugTypes dt = {};
    const Program* p = s->prog;
    bool converted = false;
    if (p && p->pdb) converted = types_from_pdb(&s->base, p->pdb, &dt);
    else if (p && p->dwarf) converted = types_from_dwarf(&s->base, p->dwarf, p->img.base, p->img.mem_size, &dt);
    else if (p) converted = cli_r2r_types(&s->base, &p->img, &dt);     // .NET ReadyToRun bodies (docs/MANAGED.md §3.2)
    if (p && p->il2) converted |= il2_types_build(&s->base, p->il2, &dt);             // Unity IL2CPP classes + method prototypes
    if (p && p->nao) converted |= nao_types_build(&s->base, p->nao, &p->img, &dt);    // .NET NativeAOT MethodTables + vtables
    if (p && p->gvm) converted |= gvm_types_build(&s->base, p->gvm, &p->img, &dt);    // GraalVM DynamicHubs + vtables
    debug_types_free(&s->debug);
    if (converted) s->debug = dt;
    s->base_ok = true;
}

static void add_message(DbTypes* s, const char* text) {
    const size_t n = strlen(s->messages);
    if (n + 2 < sizeof(s->messages)) snprintf(s->messages + n, sizeof(s->messages) - n, "%s", text);
}

static ParseOptions lib_options(DbTypes* s, u32 flags) {
    ParseOptions o = {};
    static thread_local const TypeTable* libs[8];
    for (u32 i = 0; i < s->libs.count; ++i) libs[i] = &s->libs.libs[i];
    o.libs = libs;
    o.lib_count = s->libs.count;
    o.flags = flags;
    return o;
}

// Function type of a prototype text: a declaration, a function type, or a typedef / pointer naming one.
static u32 parse_proto(DbTypes* s, const char* text, char* err, u32 err_cap) {
    ParseOptions o = lib_options(s, 0);
    char name[256];
    u32 ty = types_parse_decl(&s->table, text, name, sizeof(name), err, err_cap, &o);
    if (!ty) ty = types_parse_type(&s->table, text, nullptr, 0, &o);
    ty = types_resolve(&s->table, ty);
    if (type_get(&s->table, ty)->kind == TK_POINTER) ty = types_resolve(&s->table, type_get(&s->table, ty)->base);
    if (type_get(&s->table, ty)->kind != TK_FUNC) {
        if (err && err_cap && !err[0]) snprintf(err, err_cap, "not a function prototype");
        return 0;
    }
    return ty;
}

static void parse_protos(Database* db, DbTypes* s) {
    s->protos.count = 0;
    const Vec<UserRec>& protos = db->tables[UT_PROTO];
    for (u32 i = 0; i < protos.count; ++i) {
        char perr[256] = {};
        const u32 f = parse_proto(s, db_str(db, protos.data[i].v0), perr, sizeof(perr));
        if (f) vec_push(&s->protos, DebugTyped{ protos.data[i].rva, f });
        else add_message(s, perr);
    }
    s->protos_pending = false;
}

static bool is_unsafe_path(const char* p) {
    if (!p || !p[0]) return false;
    if ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/')) return true;
    if ((p[0] == '\\' || p[0] == '/') && p[1] == '?' && p[2] == '?' && (p[3] == '\\' || p[3] == '/')) return true;
    return false;
}

static void rebuild(Database* db, DbTypes* s) {
    ensure_base(s);
    ensure_libs(s);
    if (s->table_ok) types_free(&s->table);
    s->table_ok = false;
    reset_caches(s);
    s->messages[0] = 0;
    // The table starts as a copy of the converted debug info (same ids: the debug maps stay valid).
    Vec<u8> blob = {};
    char err[256];
    if (!types_serialize(&s->base, &blob) || !types_load_buffer(&s->table, blob.data, blob.count, err, sizeof(err)))
        types_init(&s->table, s->abi);
    vec_free(&blob);
    s->table_ok = true;
    const Vec<UserRec>& defs = db->tables[UT_TYPE];
    for (u32 i = 0; i < defs.count; ++i) {
        // Untrusted .pgdb UT_TYPE records must never follow #include directives on disk or UNC shares.
        ParseOptions o = lib_options(s, PARSE_REPLACE | PARSE_NO_INCLUDES);
        const char* text = db_str(db, defs.data[i].v0);
        const char* fname = defs.data[i].v1 ? db_str(db, defs.data[i].v1) : nullptr;
        o.filename = fname && !is_unsafe_path(fname) ? fname : nullptr;
        ParseResult res;
        types_parse(&s->table, text, (u32)strlen(text), &o, &res);
        if (res.errors) add_message(s, res.messages);
    }
    parse_protos(db, s);
    s->built_version = db->types_version;
    s->from_cache = false;
}

static DbTypes* ready(Database* db) {
    DbTypes* s = state(db);
    if (!s) return nullptr;
    if (!s->table_ok || s->built_version != db->types_version) rebuild(db, s);
    ensure_libs(s);
    if (s->protos_pending) parse_protos(db, s);
    return s;
}

TypeTable* db_types(Database* db) {
    DbTypes* s = ready(db);
    static TypeTable empty;
    if (!s) {
        if (!empty.types.count) types_init(&empty, ABI_WIN64);
        return &empty;
    }
    return &s->table;
}

void db_types_warm(Database* db) {
    if (!db) return;
    db_types(db);
    const Vec<UserRec>& dt = db->tables[UT_DATATYPE];
    for (u32 i = 0; i < dt.count; ++i) db_type_at(db, dt.data[i].rva, nullptr);
    const Vec<UserRec>& eq = db->tables[UT_EQUATE];
    for (u32 i = 0; i < eq.count; ++i) {
        const char* name = db_str(db, eq.data[i].v0);
        if (!name[0]) continue;
        char full[300];
        snprintf(full, sizeof(full), "enum %s", name);
        if (!db_find_type(db, full)) db_find_type(db, name);
    }
}

const char* db_types_stable_str(Database* db, u32 off) {
    DbTypes* s = db->types;
    if (!s || !s->table_ok || !off || off >= s->table.pool.count) return nullptr;
    u32 v;
    if (hm_get(&s->name_cache, off, &v)) return (const char*)s->names.base + v - 1;
    if (!s->names.base && !arena_init(&s->names, 1 * GiB)) return nullptr;
    const char* str = types_str(&s->table, off);
    char* copy = arena_strdup(&s->names, str, strlen(str));
    if (!copy) return nullptr;
    hm_put(&s->name_cache, off, (u32)(copy - (char*)s->names.base) + 1);
    return copy;
}

const Program* db_types_program(Database* db) {
    DbTypes* s = state(db);
    return s ? s->prog : nullptr;
}

TypeLibSet* db_typelibs(Database* db) {
    DbTypes* s = ready(db);
    return s ? &s->libs : nullptr;
}

bool db_types_from_cache(Database* db) {
    DbTypes* s = db->types;
    return s && s->table_ok && s->from_cache;
}

const char* db_types_messages(Database* db) {
    DbTypes* s = ready(db);
    return s ? s->messages : "";
}

const TypeConvStats* db_types_debug_stats(Database* db) {
    static const TypeConvStats none = {};
    DbTypes* s = state(db);
    return s ? &s->debug.stats : &none;
}

static u32 lib_copy(DbTypes* s, u32 lib, u32 id) {
    const TypeTable* src = &s->libs.libs[lib];
    if (!s->lib_memo[lib]) s->lib_memo[lib] = (u32*)calloc(src->types.count ? src->types.count : 1, sizeof(u32));
    return types_copy(&s->table, src, id, s->lib_memo[lib]);
}

// ---- lookups ----

u32 db_find_type(Database* db, const char* name) {
    DbTypes* s = ready(db);
    if (!s || !name || !name[0]) return 0;
    if (const u32 id = types_find(&s->table, name)) return id;
    for (u32 i = 0; i < s->libs.count; ++i)
        if (const u32 id = types_find(&s->libs.libs[i], name)) return lib_copy(s, i, id);
    return 0;
}

u32 db_parse_type(Database* db, const char* text, char* err, u32 err_cap) {
    DbTypes* s = ready(db);
    if (!s) return 0;
    if (const u32 id = db_find_type(db, text)) return id;
    ParseOptions o = lib_options(s, 0);
    return types_parse_type(&s->table, text, err, err_cap, &o);
}

static u32 applied_type(Database* db, DbTypes* s, u32 text_off) {
    u32 v;
    if (hm_get(&s->text_cache, text_off, &v)) return v - 1;
    const u32 id = db_parse_type(db, db_str(db, text_off), nullptr, 0);
    hm_put(&s->text_cache, text_off, id + 1);
    return id;
}

u32 db_type_at(Database* db, Rva rva, Rva* start) {
    DbTypes* s = ready(db);
    if (!s) return 0;
    const Vec<UserRec>& t = db->tables[UT_DATATYPE];
    const u32 i = db_lower_bound(db, UT_DATATYPE, rva, 1);
    if (i && t.data[i - 1].rva <= rva && (u64)rva < (u64)t.data[i - 1].rva + (t.data[i - 1].v1 ? t.data[i - 1].v1 : 1)) {
        if (start) *start = t.data[i - 1].rva;
        return applied_type(db, s, t.data[i - 1].v0);
    }
    // Debug info: the last global starting at or before rva, if its type covers rva.
    const Vec<DebugTyped>& d = s->debug.data;
    u32 lo = 0, hi = d.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (d.data[mid].rva <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (lo && rva - d.data[lo - 1].rva < (type_size(&s->table, d.data[lo - 1].type) ? type_size(&s->table, d.data[lo - 1].type) : 1)) {
        if (start) *start = d.data[lo - 1].rva;
        return d.data[lo - 1].type;
    }
    return 0;
}

const DebugTyped* db_debug_globals(Database* db, u32* count) {
    DbTypes* s = ready(db);
    *count = s ? s->debug.data.count : 0;
    return s ? s->debug.data.data : nullptr;
}

static u32 builtin_entry_proto(DbTypes* s, const char* name) {
    const bool win = s->abi == ABI_WIN64 || s->abi == ABI_WIN32;
    ParseOptions o = lib_options(s, PARSE_NO_PREDEFINES);
    if (!strcmp(name, "main") || !strcmp(name, "_main")) {
        char buf[64];
        snprintf(buf, sizeof(buf), "int %s(int argc, char** argv);", name);
        return types_parse_decl(&s->table, buf, nullptr, 0, nullptr, 0, &o);
    }
    if (!strcmp(name, "wmain") || !strcmp(name, "_wmain")) {
        char buf[64];
        snprintf(buf, sizeof(buf), "int %s(int argc, wchar_t** argv);", name);
        return types_parse_decl(&s->table, buf, nullptr, 0, nullptr, 0, &o);
    }
    if (win && (!strcmp(name, "DllMain") || !strcmp(name, "_DllMainCRTStartup") ||
                !strcmp(name, "DllMainCRTStartup") || !strcmp(name, "DllEntryPoint"))) {
        char buf[160];
        snprintf(buf, sizeof(buf), "BOOL __stdcall %s(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved);", name);
        if (const u32 ty = types_parse_decl(&s->table, buf, nullptr, 0, nullptr, 0, &o)) return ty;
        snprintf(buf, sizeof(buf), "int __stdcall %s(void* hinstDLL, unsigned long fdwReason, void* lpvReserved);", name);
        return types_parse_decl(&s->table, buf, nullptr, 0, nullptr, 0, &o);
    }
    if (win && !strcmp(name, "dllmain_dispatch")) {
        if (const u32 ty = types_parse_decl(&s->table, "BOOL __cdecl dllmain_dispatch(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved);",
                                            nullptr, 0, nullptr, 0, &o))
            return ty;
        return types_parse_decl(&s->table, "int __cdecl dllmain_dispatch(void* hinstDLL, unsigned long fdwReason, void* lpvReserved);",
                                nullptr, 0, nullptr, 0, &o);
    }
    return 0;
}

u32 db_proto_by_name(Database* db, const char* name) {
    DbTypes* s = ready(db);
    if (!s || !name || !name[0]) return 0;
    if (const u32 d = types_find_proto(&s->table, name)) return s->table.decls.data[d].type;
    const TypeTable* lib = nullptr;
    const u32 d = typelibs_find_proto(&s->libs, name, &lib);
    if (d && lib) return lib_copy(s, (u32)(lib - s->libs.libs), lib->decls.data[d].type);
    return builtin_entry_proto(s, name);
}

u32 db_proto_of(Database* db, Rva rva) {
    DbTypes* s = ready(db);
    if (!s) return 0;
    if (const DebugTyped* u = debug_typed_at(&s->protos, rva)) return u->type;
    if (const DebugTyped* d = debug_typed_at(&s->debug.funcs, rva)) return d->type;
    u32 v;
    if (hm_get(&s->proto_cache, rva, &v)) return v - 1;
    u32 f = 0;
    if (const char* n = db_user_name(db, rva)) f = db_proto_by_name(db, n);
    if (!f && s->prog) {
        const Program* p = s->prog;
        u32 lo = 0, hi = p->sym_count;          // symbols are sorted by rva (program.cpp build_symbols)
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (p->syms[mid].rva < rva) lo = mid + 1;
            else hi = mid;
        }
        for (u32 i = lo; i < p->sym_count && p->syms[i].rva == rva && !f; ++i) {
            const Symbol& sym = p->syms[i];
            f = db_proto_by_name(db, sym.name);
            if (!f && sym.display && sym.display != sym.name) f = db_proto_by_name(db, sym.display);
        }
    }
    if (f && type_get(&s->table, types_resolve(&s->table, f))->kind != TK_FUNC) f = 0;
    hm_put(&s->proto_cache, rva, f + 1);
    return f;
}

bool db_proto_info(Database* db, Rva rva, ProtoInfo* out) {
    const u32 f = db_proto_of(db, rva);
    return f && types_proto_info(db_types(db), f, out);
}

// ---- edits ----

bool db_define_type(Database* db, const char* text, const char* filename, u8 src, char* err, u32 err_cap) {
    if (err && err_cap) err[0] = 0;
    if (!text || !text[0]) return false;
    if (filename && is_unsafe_path(filename)) {
        if (err && err_cap) snprintf(err, err_cap, "unsafe header path");
        return false;
    }
    DbTypes* s = ready(db);
    if (!s) return false;
    // Check on a scratch copy first: a text that doesn't parse is rejected instead of stored.
    Vec<u8> blob = {};
    TypeTable scratch;
    char lerr[256];
    if (!types_serialize(&s->table, &blob) || !types_load_buffer(&scratch, blob.data, blob.count, lerr, sizeof(lerr))) {
        vec_free(&blob);
        return false;
    }
    vec_free(&blob);
    ParseOptions o = lib_options(s, PARSE_REPLACE | (!filename || !filename[0] ? PARSE_NO_INCLUDES : 0));
    o.filename = filename;
    ParseResult res;
    types_parse(&scratch, text, (u32)strlen(text), &o, &res);
    types_free(&scratch);
    if (res.errors) {
        if (err && err_cap) snprintf(err, err_cap, "%s", res.messages);
        return false;
    }
    const Vec<UserRec>& t = db->tables[UT_TYPE];
    const Rva seq = t.count ? t.data[t.count - 1].rva + 1 : 1;
    const u32 off = strpool_intern(&db->pool, text);
    const u32 foff = filename && filename[0] ? strpool_intern(&db->pool, filename) : 0;
    return off && db_record(db, db_begin_edit(db), UT_TYPE, seq, 0, true, off, foff, src);
}

bool db_apply_type(Database* db, Rva rva, const char* type_text, u8 src, char* err, u32 err_cap) {
    if (err && err_cap) err[0] = 0;
    const u32 group = db_begin_edit(db);
    if (!type_text || !type_text[0]) return db_record(db, group, UT_DATATYPE, rva, 0, false, 0, 0, src);
    const u32 ty = db_parse_type(db, type_text, err, err_cap);
    const TypeTable* t = db_types(db);
    const u32 size = ty ? type_size(t, ty) : 0;
    if (!ty || !size) {
        if (err && err_cap && (!err[0] || ty)) snprintf(err, err_cap, ty ? "'%s' has no size" : "unknown type '%s'", type_text);
        return false;
    }
    const u32 off = strpool_intern(&db->pool, type_text);
    if (!off) return false;
    const u8 kind = type_get(t, types_resolve(t, ty))->kind;
    const u8 elem = (kind == TK_INT || kind == TK_CHAR || kind == TK_POINTER || kind == TK_FLOAT) && size <= 8 ? (u8)size : 1;
    // Earlier applied types overlapping this item go (the define drops overlapping defines itself).
    const Vec<UserRec>& dt = db->tables[UT_DATATYPE];
    for (u32 i = 0; i < dt.count;) {
        const UserRec& r = dt.data[i];
        if (r.rva < rva + size && (u64)r.rva + (r.v1 ? r.v1 : 1) > rva) {
            if (!db_record(db, group, UT_DATATYPE, r.rva, 0, false, 0, 0, src)) return false;
            continue;
        }
        ++i;
    }
    return db_define_in(db, group, rva, size, DEF_DATA, elem, src) &&
           db_record(db, group, UT_DATATYPE, rva, 0, true, off, size, src);
}

bool db_check_proto(Database* db, const char* text, char* err, u32 err_cap) {
    if (err && err_cap) err[0] = 0;
    if (!text || !text[0]) return true;
    DbTypes* s = ready(db);
    if (!s) return false;
    // Parse into a scratch copy: checking must not change the table.
    Vec<u8> blob = {};
    TypeTable scratch;
    char lerr[256];
    if (!types_serialize(&s->table, &blob) || !types_load_buffer(&scratch, blob.data, blob.count, lerr, sizeof(lerr))) {
        vec_free(&blob);
        return false;
    }
    vec_free(&blob);
    ParseOptions o = lib_options(s, 0);
    char name[256];
    u32 ty = types_parse_decl(&scratch, text, name, sizeof(name), err, err_cap, &o);
    if (!ty) ty = types_parse_type(&scratch, text, nullptr, 0, &o);
    ty = types_resolve(&scratch, ty);
    if (type_get(&scratch, ty)->kind == TK_POINTER) ty = types_resolve(&scratch, type_get(&scratch, ty)->base);
    const bool ok = type_get(&scratch, ty)->kind == TK_FUNC;
    if (!ok && err && err_cap && !err[0]) snprintf(err, err_cap, "not a function prototype");
    if (ok && err && err_cap) err[0] = 0;
    types_free(&scratch);
    return ok;
}

bool db_set_equate(Database* db, Rva insn, u8 operand, const char* name, u8 src) {
    const u32 group = db_begin_edit(db);
    if (!name || !name[0]) return db_record(db, group, UT_EQUATE, insn, operand, false, 0, 0, src);
    const u32 off = strpool_intern(&db->pool, name);
    return off && db_record(db, group, UT_EQUATE, insn, operand, true, off, 0, src);
}

// ---- equates ----

static u64 width_mask(u8 width) { return width >= 8 || !width ? ~0ull : (1ull << (width * 8)) - 1; }

const char* db_equate_for(Database* db, Rva insn, u8 operand, u64 value, u8 width, char* buf, u32 cap) {
    const UserRec* r = db_find(db, UT_EQUATE, insn, operand);
    if (!r || !cap) return nullptr;
    const char* name = db_str(db, r->v0);
    if (!name[0]) return nullptr;
    const u64 m = width_mask(width);
    const u64 v = value & m;
    char full[300];
    snprintf(full, sizeof(full), "enum %s", name);
    u32 id = db_find_type(db, full);
    if (!id) id = db_find_type(db, name);
    TypeTable* t = db_types(db);
    const Type* e = type_get(t, types_resolve(t, id));
    if (id && e->kind == TK_ENUM) {
        const Const* cs = type_consts(t, e);
        for (u32 i = 0; i < e->count; ++i)
            if ((cs[i].value & m) == v) {
                snprintf(buf, cap, "%s", types_str(t, cs[i].name));
                return buf;
            }
        // Flags: an OR of enumerators covering every set bit.
        u64 rest = v;
        u32 len = 0;
        buf[0] = 0;
        for (u32 i = 0; i < e->count && rest; ++i) {
            const u64 c = cs[i].value & m;
            if (!c || (c & ~rest)) continue;
            rest &= ~c;
            const int n = snprintf(buf + len, cap - len, "%s%s", len ? " | " : "", types_str(t, cs[i].name));
            if (n < 0 || (u32)n >= cap - len) return nullptr;
            len += (u32)n;
        }
        return !rest && len ? buf : nullptr;
    }
    // A single constant.
    for (u32 pass = 0; pass <= (db->types ? db->types->libs.count : 0); ++pass) {
        const TypeTable* src = pass == 0 ? t : &db->types->libs.libs[pass - 1];
        const u32 k = types_find_const(src, name);
        if (k && (src->consts.data[k].value & m) == v) {
            snprintf(buf, cap, "%s", name);
            return buf;
        }
    }
    return nullptr;
}

u32 db_equates(Database* db, u64 value, u8 width, DbEquate* out, u32 max) {
    DbTypes* s = ready(db);
    if (!s) return 0;
    u32 total = 0;
    for (u32 pass = 0; pass <= s->libs.count; ++pass) {
        TypeTable* t = pass == 0 ? &s->table : &s->libs.libs[pass - 1];
        u32 idx[256];
        const u32 n = types_consts_by_value(t, value, width ? width : 8, idx, 256);
        for (u32 i = 0; i < n && i < 256; ++i) {
            if (total < max) {
                const Const& c = t->consts.data[idx[i]];
                DbEquate& q = out[total];
                q.name = types_str(t, c.name);
                q.group = const_owner(c) ? type_name(t, const_owner(c)) : "#define";
                if (const_owner(c) && !q.group[0]) q.group = "enum";
                q.lib = pass == 0 ? "program" : t->name;
                q.value = c.value;
                q.size = const_size(c);
            }
            ++total;
        }
    }
    return total;
}

// ---- data lines ----

static bool read_bytes(const Program* p, Rva rva, u32 size, u8* out) {
    if (!p || size > 16 || (u64)rva + size > p->img.mem_size) return false;
    memcpy(out, p->img.mem + rva, size);
    return true;
}

static void render_value(Database* db, const Analysis* a, const TypeTable* t, const DataField& f, Rva rva, char* out, u32 cap) {
    out[0] = 0;
    const Program* p = db->types ? db->types->prog : nullptr;
    const u32 r = types_resolve(t, f.type);
    const Type* x = type_get(t, r);
    if (x->kind == TK_ARRAY) {
        // Character arrays as strings (the elements aren't expanded).
        const Type* e = type_get(t, types_resolve(t, x->base));
        const u32 es = type_size(t, x->base);
        if (e->kind != TK_CHAR || !es || es > 4 || !p) return;
        u32 k = 0;
        out[k++] = '"';
        for (u32 i = 0; i < x->count && k + 6 < cap; ++i) {
            u8 b[4] = {};
            if (!read_bytes(p, rva + i * es, es, b)) break;
            const u32 ch = es == 1 ? b[0] : es == 2 ? (u32)(b[0] | b[1] << 8) : (u32)(b[0] | b[1] << 8 | b[2] << 16 | (u32)b[3] << 24);
            if (!ch) break;
            if (ch >= 0x20 && ch < 0x7F && ch != '"' && ch != '\\') out[k++] = (char)ch;
            else k += (u32)snprintf(out + k, cap - k, "\\x%02X", ch & 0xFF);
        }
        out[k++] = '"';
        out[k] = 0;
        return;
    }
    if (x->kind == TK_STRUCT || x->kind == TK_UNION || x->kind == TK_FUNC || x->kind == TK_VOID) return;
    u8 b[16] = {};
    const u32 size = f.size;
    if (!size || size > 16 || !read_bytes(p, rva, size, b)) { snprintf(out, cap, "?"); return; }
    if (x->kind == TK_FLOAT) {
        if (size == 4) { f32 v; memcpy(&v, b, 4); snprintf(out, cap, "%g", (double)v); }
        else if (size == 8) { f64 v; memcpy(&v, b, 8); snprintf(out, cap, "%g", v); }
        else snprintf(out, cap, "?");
        return;
    }
    u64 v = 0;
    memcpy(&v, b, size < 8 ? size : 8);
    if (f.bit_width) {
        v >>= f.bit_offset;
        if (f.bit_width < 64) v &= (1ull << f.bit_width) - 1;
    }
    if (x->kind == TK_POINTER) {
        const u64 base = p->img.base;
        const int n = snprintf(out, cap, "0x%llX", (unsigned long long)v);
        if (a && v >= base && v - base < p->img.mem_size && n > 0 && (u32)n < cap) {
            char nb[128];
            const char* nm = db_name_at(db, a, (Rva)(v - base), nb, sizeof(nb));
            if (nm && nm[0]) snprintf(out + n, cap - (u32)n, " (%s)", nm);
        }
        return;
    }
    const bool sgn = type_is_signed(t, r);
    const u32 bits = f.bit_width ? f.bit_width : size * 8;
    if (sgn && bits < 64 && ((v >> (bits - 1)) & 1)) v |= ~0ull << bits;
    if (x->kind == TK_ENUM) {
        const Const* cs = type_consts(t, x);
        const u64 m = width_mask((u8)size);
        for (u32 i = 0; i < x->count; ++i)
            if ((cs[i].value & m) == (v & m)) { snprintf(out, cap, "%s", types_str(t, cs[i].name)); return; }
    }
    if (x->kind == TK_BOOL) { snprintf(out, cap, "%s", v ? "true" : "false"); return; }
    if (x->kind == TK_CHAR && size == 1 && v >= 0x20 && v < 0x7F) { snprintf(out, cap, "'%c'", (char)v); return; }
    if (sgn && (i64)v < 0) snprintf(out, cap, "%lld", (long long)(i64)v);
    else if (v < 10) snprintf(out, cap, "%llu", (unsigned long long)v);
    else snprintf(out, cap, "0x%llX", (unsigned long long)v);
}

u32 db_data_lines(Database* db, const Analysis* a, Rva rva, DataLine* out, u32 max) {
    Rva start = rva;
    const u32 ty = db_type_at(db, rva, &start);
    if (!ty) return 0;
    const TypeTable* t = db_types(db);
    DataField fields[512];
    const u32 n = types_data_layout(t, ty, fields, 512, 64);
    const u32 shown = n < 512 ? n : 512;
    for (u32 i = 0; i < shown && i < max; ++i) {
        const DataField& f = fields[i];
        DataLine& l = out[i];
        l = {};
        l.rva = start + f.offset;
        l.size = f.size;
        l.depth = f.depth;
        l.kind = f.kind;
        l.bit_offset = f.bit_offset;
        l.bit_width = f.bit_width;
        if (f.index != ~0u) snprintf(l.name, sizeof(l.name), "[%u]", f.index);
        else snprintf(l.name, sizeof(l.name), "%s", types_str(t, f.name));
        types_print(t, f.type, nullptr, l.type, sizeof(l.type));
        render_value(db, a, t, f, l.rva, l.value, sizeof(l.value));
    }
    return n;
}

// ---- .pgdb ----

bool db_types_save_blobs(Database* db, Vec<u8>* archive, const DebugTyped** funcs, u32* func_count,
                         const DebugTyped** data, u32* data_count) {
    DbTypes* s = db->types;
    if (!s || !s->table_ok || !types_serialize(&s->table, archive)) return false;
    *funcs = s->debug.funcs.data;
    *func_count = s->debug.funcs.count;
    *data = s->debug.data.data;
    *data_count = s->debug.data.count;
    return true;
}

void db_types_load_blobs(Database* db, const u8* archive, u64 size, const DebugTyped* funcs, u64 func_count,
                         const DebugTyped* data, u64 data_count) {
    DbTypes* s = state(db);
    if (!s || !archive || !size) return;
    TypeTable t;
    char err[256];
    if (!types_load_buffer(&t, archive, size, err, sizeof(err))) return;
    if (s->table_ok) types_free(&s->table);
    s->table = t;
    s->table_ok = true;
    s->abi = t.abi;
    s->built_version = db->types_version;
    s->protos_pending = true;
    s->from_cache = true;
    debug_types_free(&s->debug);
    for (u64 i = 0; i < func_count && i < 0x10000000; ++i)
        if (funcs[i].type && funcs[i].type < t.types.count) vec_push(&s->debug.funcs, funcs[i]);
    for (u64 i = 0; i < data_count && i < 0x10000000; ++i)
        if (data[i].type && data[i].type < t.types.count) vec_push(&s->debug.data, data[i]);
    debug_typed_sort(&s->debug.funcs);
    debug_typed_sort(&s->debug.data);
}
