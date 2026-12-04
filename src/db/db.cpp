// User tables, the undo log and the effective (user over auto) view.
#include "db/db.h"
#include "db/an_cache.h"
#include "arch/arch.h"
#include "fmt/vm/isa.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

bool db_init(Database* db) {
    *db = {};
    if (!strpool_init(&db->pool)) return false;
    vcs_init(&db->vcs);
    return true;
}

void db_free(Database* db) {
    strpool_free(&db->pool);
    for (u32 t = 0; t < UT_COUNT; ++t) vec_free(&db->tables[t]);
    vec_free(&db->ops);
    hm_free(&db->name_map);
    db_types_free(db);
    vcs_free(&db->vcs);
    *db = {};
}

void db_bind(Database* db, const Program* p) {
    wchar_t w[1024], full[1024];
    wide_from_utf8(w, ARRAY_COUNT(w), p->path);
    if (GetFullPathNameW(w, ARRAY_COUNT(full), full, nullptr)) utf8_from_wide(db->input_path, sizeof(db->input_path), full);
    else strncpy_s(db->input_path, p->path, _TRUNCATE);
    db->input_size = p->file.size;
    db->layout_stamp = db_layout_stamp(&p->img);
    if (!sha256(p->file.data, p->file.size, db->input_sha256)) memset(db->input_sha256, 0, sizeof(db->input_sha256));
    an_cache_types_key(p, db->input_sha256, db->types_key);
    db_types_bind(db, p);
}

const char* table_name(u8 table) {
    static const char* const names[UT_COUNT] = { "name", "comment", "bookmark", "tag", "function", "define", "prototype", "patch",
                                                 "memmap", "type", "datatype", "equate", "varname", "stackvar", "inline" };
    return table < UT_COUNT ? names[table] : "?";
}

const char* comment_kind_name(u8 kind) {
    static const char* const names[CMT_KIND_COUNT] = { "eol", "pre", "func", "decomp" };
    return kind < CMT_KIND_COUNT ? names[kind] : "?";
}

const char* source_name(u8 source) {
    static const char* const names[SRC_COUNT] = { "gui", "cli", "agent" };
    return source < SRC_COUNT ? names[source] : "?";
}

const char* define_kind_name(u8 kind) {
    static const char* const names[DEF_KIND_COUNT] = { "code", "data", "string", "undefine" };
    return kind < DEF_KIND_COUNT ? names[kind] : "?";
}

bool comment_kind_parse(const char* s, u8* kind) {
    for (u8 k = 0; k < CMT_KIND_COUNT; ++k)
        if (!_stricmp(s, comment_kind_name(k))) { *kind = k; return true; }
    if (!_stricmp(s, "function")) { *kind = CMT_FUNC; return true; }
    if (!_stricmp(s, "decompiler")) { *kind = CMT_DECOMP; return true; }
    return false;
}

bool define_kind_parse(const char* s, u8* kind) {
    for (u8 k = 0; k < DEF_KIND_COUNT; ++k)
        if (!_stricmp(s, define_kind_name(k))) { *kind = k; return true; }
    return false;
}

// ---- tables ----------------------------------------------------------------------------------------

static bool rec_less(Rva rva_a, u32 sub_a, Rva rva_b, u32 sub_b) {
    return rva_a < rva_b || (rva_a == rva_b && sub_a < sub_b);
}

u32 db_lower_bound(const Database* db, u8 table, Rva rva, u32 sub) {
    const Vec<UserRec>& t = db->tables[table];
    u32 lo = 0, hi = t.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (rec_less(t.data[mid].rva, t.data[mid].sub, rva, sub)) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

const UserRec* db_find(const Database* db, u8 table, Rva rva, u32 sub) {
    const Vec<UserRec>& t = db->tables[table];
    if (!t.count) return nullptr;
    const u32 i = db_lower_bound(db, table, rva, sub);
    return i < t.count && t.data[i].rva == rva && t.data[i].sub == sub ? &t.data[i] : nullptr;
}

// Sets (has = true) or removes a record. False only when out of memory.
static bool apply(Database* db, u8 table, Rva rva, u32 sub, bool has, u32 v0, u32 v1) {
    Vec<UserRec>* t = &db->tables[table];
    const u32 i = db_lower_bound(db, table, rva, sub);
    const bool exists = i < t->count && t->data[i].rva == rva && t->data[i].sub == sub;
    if (has) {
        if (!exists) {
            if (!vec_reserve(t, t->count + 1)) return false;
            memmove(t->data + i + 1, t->data + i, (size_t)(t->count - i) * sizeof(UserRec));
            ++t->count;
        }
        t->data[i] = UserRec{ rva, sub, v0, v1 };
    } else if (exists) {
        memmove(t->data + i, t->data + i + 1, (size_t)(t->count - i - 1) * sizeof(UserRec));
        --t->count;
    }
    if (table == UT_NAME) db->name_map_ok = false;
    if (table == UT_FUNC || table == UT_DEFINE) db->analysis_dirty = true;
    if (table == UT_TYPE || table == UT_PROTO) ++db->types_version;
    db->dirty = true;
    ++db->version;
    return true;
}

u32 db_begin_edit(Database* db) {
    return ++db->next_group;
}

static u32 begin_edit(Database* db) { return db_begin_edit(db); }

// Records and applies one change in `group`. No-op changes are not logged.
bool db_record(Database* db, u32 group, u8 table, Rva rva, u32 sub, bool has, u32 v0, u32 v1, u8 src) {
    const UserRec* old = db_find(db, table, rva, sub);
    if (!old && !has) return true;
    if (old && has && old->v0 == v0 && old->v1 == v1) return true;
    db->ops.count = db->undo_pos;       // a new edit drops the redo tail
    Op* op = vec_push(&db->ops);
    if (!op) return false;
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    op->time = ((u64)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    op->group = group;
    op->rva = rva;
    op->sub = sub;
    op->table = table;
    op->source = src;
    if (old) {
        op->flags |= OP_HAD_OLD;
        op->old_v0 = old->v0;
        op->old_v1 = old->v1;
    }
    if (has) {
        op->flags |= OP_HAS_NEW;
        op->new_v0 = v0;
        op->new_v1 = v1;
    }
    if (!apply(db, table, rva, sub, has, v0, v1)) {
        --db->ops.count;
        return false;
    }
    db->undo_pos = db->ops.count;
    return true;
}

// Names: no spaces or control characters. Comments: tabs and line breaks allowed.
static bool valid_text(const char* s, bool multiline) {
    for (const u8* p = (const u8*)s; *p; ++p) {
        if (!multiline && *p <= 0x20) return false;
        if (multiline && *p < 0x20 && *p != 9 && *p != 10 && *p != 13) return false;      // tab, LF, CR
    }
    return true;
}

bool db_set_name(Database* db, Rva rva, const char* name, u8 src) {
    if (name && (!valid_text(name, false) || strlen(name) > 255)) return false;
    const u32 group = begin_edit(db);
    if (!name || !name[0]) return db_record(db, group, UT_NAME, rva, 0, false, 0, 0, src);
    const u32 off = strpool_intern(&db->pool, name);
    return off && db_record(db, group, UT_NAME, rva, 0, true, off, 0, src);
}

bool db_set_comment(Database* db, Rva rva, u8 kind, const char* text, u8 src) {
    if (kind >= CMT_KIND_COUNT || (text && !valid_text(text, true))) return false;
    const u32 group = begin_edit(db);
    if (!text || !text[0]) return db_record(db, group, UT_COMMENT, rva, kind, false, 0, 0, src);
    const u32 off = strpool_intern(&db->pool, text);
    return off && db_record(db, group, UT_COMMENT, rva, kind, true, off, 0, src);
}

bool db_set_bookmark(Database* db, Rva rva, const char* text, u8 src) {
    if (text && !valid_text(text, true)) return false;
    const u32 group = begin_edit(db);
    const u32 off = text && text[0] ? strpool_intern(&db->pool, text) : 0;
    return db_record(db, group, UT_BOOKMARK, rva, 0, true, off, 0, src);
}

bool db_remove_bookmark(Database* db, Rva rva, u8 src) {
    return db_record(db, begin_edit(db), UT_BOOKMARK, rva, 0, false, 0, 0, src);
}

bool db_add_tag(Database* db, Rva rva, const char* tag, u8 src) {
    if (!tag || !tag[0] || !valid_text(tag, false) || strlen(tag) > 64) return false;
    const u32 off = strpool_intern(&db->pool, tag);
    return off && db_record(db, begin_edit(db), UT_TAG, rva, off, true, 0, 0, src);
}

bool db_remove_tag(Database* db, Rva rva, const char* tag, u8 src) {
    if (!tag || !tag[0]) return false;
    const u32 group = begin_edit(db);
    // Tags may be stored under a different (non-interned) offset after a load: compare text.
    const Vec<UserRec>& t = db->tables[UT_TAG];
    for (u32 i = db_lower_bound(db, UT_TAG, rva, 0); i < t.count && t.data[i].rva == rva; ++i)
        if (!strcmp(db_str(db, t.data[i].sub), tag)) return db_record(db, group, UT_TAG, rva, t.data[i].sub, false, 0, 0, src);
    return true;
}

bool db_create_function(Database* db, Rva start, Rva end, u8 src) {
    if (end != RVA_NONE && end <= start) return false;
    return db_record(db, begin_edit(db), UT_FUNC, start, 0, true, UF_CREATE, end, src);
}

bool db_delete_function(Database* db, Rva start, u8 src) {
    const u32 group = begin_edit(db);
    // Deleting a function the user created just drops the create.
    const UserRec* r = db_find(db, UT_FUNC, start);
    if (r && r->v0 == UF_CREATE) return db_record(db, group, UT_FUNC, start, 0, false, 0, 0, src);
    return db_record(db, group, UT_FUNC, start, 0, true, UF_DELETE, RVA_NONE, src);
}

bool db_define(Database* db, Rva rva, u32 size, u8 kind, u8 elem_size, u8 src) {
    return kind < DEF_KIND_COUNT && db_define_in(db, begin_edit(db), rva, size, kind, elem_size, src);
}

bool db_define_in(Database* db, u32 group, Rva rva, u32 size, u8 kind, u8 elem_size, u8 src) {
    if (kind >= DEF_KIND_COUNT) return false;
    const u64 end = (u64)rva + (size ? size : 1);
    // Drop overlapping defines (a removal shifts the table: stay at the same index).
    const Vec<UserRec>& t = db->tables[UT_DEFINE];
    for (u32 i = 0; i < t.count;) {
        const UserRec r = t.data[i];
        const u64 rend = (u64)r.rva + (r.v1 ? r.v1 : 1);
        if (r.rva < end && rend > rva) {
            if (!db_record(db, group, UT_DEFINE, r.rva, 0, false, 0, 0, src)) return false;
            continue;
        }
        ++i;
    }
    if (kind == DEF_UNDEFINE) {     // also drops functions the user created in the range
        const Vec<UserRec>& f = db->tables[UT_FUNC];
        for (u32 i = db_lower_bound(db, UT_FUNC, rva); i < f.count && f.data[i].rva < end;) {
            if (f.data[i].v0 == UF_CREATE) {
                if (!db_record(db, group, UT_FUNC, f.data[i].rva, 0, false, 0, 0, src)) return false;
                continue;
            }
            ++i;
        }
    }
    return db_record(db, group, UT_DEFINE, rva, 0, true, (u32)kind | ((u32)elem_size << 8), size, src);
}

bool db_set_proto(Database* db, Rva func, const char* proto, u8 src) {
    if (proto && !valid_text(proto, true)) return false;
    const u32 group = begin_edit(db);
    if (!proto || !proto[0]) return db_record(db, group, UT_PROTO, func, 0, false, 0, 0, src);
    const u32 off = strpool_intern(&db->pool, proto);
    return off && db_record(db, group, UT_PROTO, func, 0, true, off, 0, src);
}

bool db_set_record(Database* db, u8 table, Rva rva, u32 sub, const char* text, u8 src) {
    if (table >= UT_COUNT || (text && !valid_text(text, true))) return false;
    const u32 group = begin_edit(db);
    if (!text || !text[0]) return db_record(db, group, table, rva, sub, false, 0, 0, src);
    const u32 off = strpool_intern(&db->pool, text);
    return off && db_record(db, group, table, rva, sub, true, off, 0, src);
}

bool db_set_stack_var(Database* db, Rva func, i32 offset, const char* name, const char* type, u8 src) {
    if ((name && name[0] && (!valid_text(name, false) || strlen(name) > 255)) || (type && !valid_text(type, false) && !valid_text(type, true)))
        return false;
    const u32 group = begin_edit(db);
    const bool has = (name && name[0]) || (type && type[0]);
    if (!has) return db_record(db, group, UT_STACKVAR, func, (u32)offset, false, 0, 0, src);
    const u32 n = name && name[0] ? strpool_intern(&db->pool, name) : 0;
    const u32 t = type && type[0] ? strpool_intern(&db->pool, type) : 0;
    return db_record(db, group, UT_STACKVAR, func, (u32)offset, true, n, t, src);
}

const UserRec* db_stack_var(const Database* db, Rva func, i32 offset) {
    return db->tables[UT_STACKVAR].count ? db_find(db, UT_STACKVAR, func, (u32)offset) : nullptr;
}

bool db_set_inline(Database* db, Rva at, bool func, u8 choice, u8 src) {
    if (choice > INLC_OFF || at == RVA_NONE) return false;
    const u32 group = begin_edit(db);
    return db_record(db, group, UT_INLINE, at, func ? 1 : 0, choice != 0, choice, 0, src);
}

u8 db_inline_choice(const Database* db, Rva at, bool func) {
    if (!db->tables[UT_INLINE].count) return 0;
    const UserRec* r = db_find(db, UT_INLINE, at, func ? 1 : 0);
    return r && (r->v0 == INLC_ON || r->v0 == INLC_OFF) ? (u8)r->v0 : 0;
}

bool db_patch_bytes(Database* db, Rva rva, const u8* data, const u8* orig, u32 len, u8 src) {
    if (!len || (u64)rva + len > 0xFFFFFFFFull) return false;
    const u32 group = begin_edit(db);
    for (u32 i = 0; i < len; ++i) {
        // An existing record keeps the first original byte seen (the file's), whatever `orig` says now.
        const UserRec* old = db_find(db, UT_PATCH, rva + i);
        const u8 o = old ? (u8)old->v1 : orig[i];
        const bool keep = data[i] != o;
        if (!db_record(db, group, UT_PATCH, rva + i, 0, keep, data[i], o, src)) return false;
    }
    return true;
}

bool db_revert_patch(Database* db, Rva rva, u32 len, u8 src) {
    const u32 group = begin_edit(db);
    const Vec<UserRec>& t = db->tables[UT_PATCH];
    for (u32 i = db_lower_bound(db, UT_PATCH, rva); i < t.count && t.data[i].rva - rva < len;)
        if (!db_record(db, group, UT_PATCH, t.data[i].rva, 0, false, 0, 0, src)) return false;
    return true;
}

bool db_patch_original(const Database* db, Rva rva, u8* orig) {
    const UserRec* r = db->tables[UT_PATCH].count ? db_find(db, UT_PATCH, rva) : nullptr;
    if (r && orig) *orig = (u8)r->v1;
    return r != nullptr;
}

u32 db_set_names(Database* db, const Rva* rvas, const char* const* names, u32 count, u8 src) {
    const u32 group = begin_edit(db);
    u32 n = 0;
    for (u32 i = 0; i < count; ++i) {
        const char* name = names[i];
        if (!name || !name[0] || !valid_text(name, false) || strlen(name) > 255) continue;
        const u32 off = strpool_intern(&db->pool, name);
        if (off && db_record(db, group, UT_NAME, rvas[i], 0, true, off, 0, src)) ++n;
    }
    return n;
}

u32 db_set_texts(Database* db, const TextEdit* edits, u32 count, u8 src) {
    const u32 group = begin_edit(db);
    u32 n = 0;
    for (u32 i = 0; i < count; ++i) {
        const TextEdit& e = edits[i];
        const bool name = e.table == UT_NAME;
        if (!name && e.table != UT_COMMENT && e.table != UT_PROTO && e.table != UT_BOOKMARK) continue;
        if (e.table == UT_COMMENT ? e.sub >= CMT_KIND_COUNT : e.sub != 0) continue;
        const char* t = e.text;
        const bool remove = !t || (!t[0] && e.table != UT_BOOKMARK);
        if (!remove && (!valid_text(t, !name) || (name && strlen(t) > 255))) continue;
        const u32 off = remove || !t[0] ? 0 : strpool_intern(&db->pool, t);
        if (!remove && t[0] && !off) continue;
        if (db_record(db, group, e.table, e.rva, e.sub, !remove, off, 0, src)) ++n;
    }
    return n;
}

u32 db_undo(Database* db) {
    if (!db->undo_pos) return 0;
    const u32 group = db->ops.data[db->undo_pos - 1].group;
    u32 n = 0;
    while (db->undo_pos && db->ops.data[db->undo_pos - 1].group == group) {
        const Op& op = db->ops.data[--db->undo_pos];
        apply(db, op.table, op.rva, op.sub, (op.flags & OP_HAD_OLD) != 0, op.old_v0, op.old_v1);
        ++n;
    }
    return n;
}

u32 db_redo(Database* db) {
    if (db->undo_pos >= db->ops.count) return 0;
    const u32 group = db->ops.data[db->undo_pos].group;
    u32 n = 0;
    while (db->undo_pos < db->ops.count && db->ops.data[db->undo_pos].group == group) {
        const Op& op = db->ops.data[db->undo_pos++];
        apply(db, op.table, op.rva, op.sub, (op.flags & OP_HAS_NEW) != 0, op.new_v0, op.new_v1);
        ++n;
    }
    return n;
}

// ---- effective view --------------------------------------------------------------------------------

const char* db_user_name(const Database* db, Rva rva) {
    const UserRec* r = db_find(db, UT_NAME, rva);
    return r ? db_str(db, r->v0) : nullptr;
}

const char* db_name_at(const Database* db, const Analysis* a, Rva rva, char* buf, u32 cap) {
    if (const char* n = db_user_name(db, rva)) return n;
    if (db->xname)
        if (const char* n = db->xname(db->xuser, db->xprog, rva, buf, cap)) return n;
    return an_name_at(a, rva, buf, cap);
}

const char* db_proto_at(const Database* db, Rva rva) {
    if (const UserRec* r = db_find(db, UT_PROTO, rva)) return db_str(db, r->v0);
    return db->xproto ? db->xproto(db->xuser, db->xprog, rva) : nullptr;
}

const char* db_func_name(const Database* db, const Analysis* a, u32 func, char* buf, u32 cap) {
    if (const char* n = db_user_name(db, a->funcs[func].start)) return n;
    return an_func_name(a, func, buf, cap);
}

const char* db_comment_at(const Database* db, Rva rva, u8 kind) {
    const UserRec* r = db_find(db, UT_COMMENT, rva, kind);
    return r ? db_str(db, r->v0) : nullptr;
}

// Decompiler variable names: the key is stored as an interned string in `sub`; like tags, offsets may differ after a
// load, so keys are compared as text.
static const UserRec* var_rec(const Database* db, Rva func, const char* key) {
    const Vec<UserRec>& t = db->tables[UT_VARNAME];
    for (u32 i = 0; i < t.count; ++i)
        if (t.data[i].rva == func && !strcmp(db_str(db, t.data[i].sub), key)) return &t.data[i];
    return nullptr;
}

bool db_set_var_name(Database* db, Rva func, const char* key, const char* name, u8 src) {
    if (!key || !key[0] || strlen(key) > 64 || !valid_text(key, false)) return false;
    if (name && (!valid_text(name, false) || strlen(name) > 255)) return false;
    const u32 group = begin_edit(db);
    const UserRec* old = var_rec(db, func, key);
    const u32 sub = old ? old->sub : strpool_intern(&db->pool, key);
    if (!sub) return false;
    if (!name || !name[0]) return db_record(db, group, UT_VARNAME, func, sub, false, 0, 0, src);
    const u32 off = strpool_intern(&db->pool, name);
    return off && db_record(db, group, UT_VARNAME, func, sub, true, off, 0, src);
}

const char* db_var_name(const Database* db, Rva func, const char* key) {
    const UserRec* r = key ? var_rec(db, func, key) : nullptr;
    return r ? db_str(db, r->v0) : nullptr;
}

Rva db_resolve(Database* db, const Analysis* a, const char* text) {
    while (*text == ' ') ++text;
    if (!db->name_map_ok) {
        hm_clear(&db->name_map);
        const Vec<UserRec>& t = db->tables[UT_NAME];
        for (u32 i = 0; i < t.count; ++i) hm_put(&db->name_map, hash64_str(db_str(db, t.data[i].v0)), t.data[i].rva);
        db->name_map_ok = true;
    }
    u32 rva;
    if (hm_get(&db->name_map, hash64_str(text), &rva)) {
        const char* n = db_user_name(db, rva);
        if (n && !strcmp(n, text)) return rva;
    }
    return an_resolve(a, text);
}

namespace {
struct SymCtx {
    const Database* db;
    const Analysis* a;
};
}  // namespace

static const char* db_symbolize(void* user, u64 va) {
    const SymCtx* c = (const SymCtx*)user;
    thread_local char bufs[4][256];
    thread_local u32 next;
    const Rva rva = image_rva(&c->a->prog->img, va);
    if (rva == RVA_NONE) return nullptr;
    char* buf = bufs[next++ & 3];
    return db_name_at(c->db, c->a, rva, buf, sizeof(bufs[0]));
}

u32 db_format_insn(const Database* db, const Analysis* a, Rva rva, char* buf, u32 cap) {
    const Image* img = &a->prog->img;
    if (rva >= img->mem_size) { snprintf(buf, cap, "??"); return 0; }
    const u32 left = img->mem_size - rva;
    SymCtx c = { db, a };
    if ((img->vm || img->isa_range_count) && an_is_vm_code(a, rva)) {            // bytecode: the ISA table (fmt/vm/isa.h)
        IsaCtx ic;
        const u8 isa = isa_ctx_at(img, rva, &ic);
        return isa_format_text(&ic, isa, rva, buf, cap, db_symbolize, &c);
    }
    const u8 isa = an_isa_at(a, rva);
    if (isa_is_arm(isa))
        return arch_format(isa, img->mem + rva, left < 4 ? left : 4, img->base + rva, buf, cap, db_symbolize, &c);
    const u64 cs = a->seg_run_count ? an_cs_base(a, rva) : X86_CS_UNKNOWN;
    return x86_format_cs(img->arch, img->mem + rva, left < 15 ? left : 15, img->base + rva, cs, buf, cap,
                         db_symbolize, &c);
}

// ---- analysis options ------------------------------------------------------------------------------

void db_analysis_options(const Database* db, DbAnalysisOpts* o) {
    db_analysis_options_free(o);
    const Vec<UserRec>& f = db->tables[UT_FUNC];
    for (u32 i = 0; i < f.count; ++i) {
        if (f.data[i].v0 == UF_CREATE) vec_push(&o->funcs, UserFuncHint{ f.data[i].rva, f.data[i].v1 });
        else if (f.data[i].v0 == UF_DELETE) vec_push(&o->deleted, f.data[i].rva);     // sorted: table order
    }
    const Vec<UserRec>& d = db->tables[UT_DEFINE];
    for (u32 i = 0; i < d.count; ++i) {
        const UserRec& r = d.data[i];
        switch ((u8)r.v0) {
            case DEF_CODE: vec_push(&o->code, r.rva); break;
            case DEF_DATA: case DEF_UNDEFINE: vec_push(&o->data, AnalysisRange{ r.rva, r.v1 ? r.v1 : 1 }); break;
            case DEF_STRING: vec_push(&o->strings, AnalysisRange{ r.rva, r.v1 }); break;
            default: break;
        }
    }
    o->opts = {};
    o->opts.funcs = o->funcs.data;
    o->opts.func_count = o->funcs.count;
    o->opts.deleted = o->deleted.data;
    o->opts.deleted_count = o->deleted.count;
    o->opts.code = o->code.data;
    o->opts.code_count = o->code.count;
    o->opts.data = o->data.data;
    o->opts.data_count = o->data.count;
    o->opts.strings = o->strings.data;
    o->opts.string_count = o->strings.count;
}

void db_analysis_options_free(DbAnalysisOpts* o) {
    vec_free(&o->funcs);
    vec_free(&o->deleted);
    vec_free(&o->code);
    vec_free(&o->data);
    vec_free(&o->strings);
    o->opts = {};
}
