// .pgtypes archives (same blob style as the planned .pgdb): a header, a table directory and raw little-endian POD
// tables, 64-byte aligned. Loading maps the file and points the table at the blobs after validating every index
// (archives are untrusted input); the first edit copies them (types_make_writable). Also: copying types between
// tables and merging whole tables.
#include "types/internal.h"
#include "core/file.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char k_magic[8] = { 'P', 'G', 'T', 'Y', 'P', 'E', 'S', 0 };
static const u32 k_version = 1;

// Only the tables are stored; the name indices and the by-value order are rebuilt on load (a few ms for the
// Win32 library), which keeps the bundled archives small.
enum TableId : u32 {
    TBL_TYPES = 1, TBL_MEMBERS, TBL_PARAMS, TBL_CONSTS, TBL_DECLS, TBL_POOL, TBL_COUNT
};

namespace {
struct PgtHeader {                  // 96 B
    char magic[8];
    u32 version;
    u32 table_count;
    u8 abi;
    u8 reserved[7];
    u64 file_size;
    char name[64];
};
}   // namespace

namespace {
struct PgtDir {                     // 32 B
    u32 id;
    u32 elem_size;
    u64 offset;
    u64 count;
    u64 reserved;
};
}   // namespace

static void set_err(char* err, u32 cap, const char* msg) {
    if (err && cap) snprintf(err, cap, "%s", msg);
}

// ---- writing ----

static void put_blob(Vec<u8>* out, PgtDir* dir, u32 id, const void* data, u32 elem, u64 count) {
    while (out->count % 64) vec_push(out, (u8)0);
    dir->id = id;
    dir->elem_size = elem;
    dir->offset = out->count;
    dir->count = count;
    const u64 bytes = (u64)elem * count;
    if (!bytes || !vec_reserve(out, (u32)(out->count + bytes))) return;
    memcpy(out->data + out->count, data, bytes);
    out->count += (u32)bytes;
}

bool types_serialize(const TypeTable* t, Vec<u8>* out) {
    out->count = 0;
    const u32 dir_count = TBL_COUNT - 1;
    const u64 head = sizeof(PgtHeader) + dir_count * sizeof(PgtDir);
    if (!vec_reserve(out, (u32)head)) return false;
    memset(out->data, 0, head);
    out->count = (u32)head;
    PgtDir dir[TBL_COUNT - 1] = {};
    put_blob(out, &dir[0], TBL_TYPES, t->types.data, sizeof(Type), t->types.count);
    put_blob(out, &dir[1], TBL_MEMBERS, t->members.data, sizeof(Member), t->members.count);
    put_blob(out, &dir[2], TBL_PARAMS, t->params.data, sizeof(Param), t->params.count);
    put_blob(out, &dir[3], TBL_CONSTS, t->consts.data, sizeof(Const), t->consts.count);
    put_blob(out, &dir[4], TBL_DECLS, t->decls.data, sizeof(Decl), t->decls.count);
    put_blob(out, &dir[5], TBL_POOL, t->pool.data, 1, t->pool.count);
    while (out->count % 64) vec_push(out, (u8)0);
    PgtHeader h = {};
    memcpy(h.magic, k_magic, 8);
    h.version = k_version;
    h.table_count = dir_count;
    h.abi = t->abi;
    h.file_size = out->count;
    memcpy(h.name, t->name, sizeof(h.name) - 1);
    memcpy(out->data, &h, sizeof(h));
    memcpy(out->data + sizeof(h), dir, sizeof(dir));
    return true;
}

bool types_save(const TypeTable* t, const char* path, char* err, u32 err_cap) {
    Vec<u8> blob = {};
    if (!types_serialize(t, &blob)) { set_err(err, err_cap, "out of memory"); return false; }
    wchar_t w[1024], tmp[1040];
    if (!wide_from_utf8(w, 1024, path)) { vec_free(&blob); set_err(err, err_cap, "bad path"); return false; }
    swprintf(tmp, 1040, L"%ls.tmp", w);
    HANDLE h = CreateFileW(tmp, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { vec_free(&blob); set_err(err, err_cap, "can't create the file"); return false; }
    DWORD written = 0;
    const bool ok = WriteFile(h, blob.data, blob.count, &written, nullptr) && written == blob.count;
    CloseHandle(h);
    vec_free(&blob);
    if (!ok || !MoveFileExW(tmp, w, MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileW(tmp);
        set_err(err, err_cap, "write failed");
        return false;
    }
    return true;
}

// ---- reading ----

namespace {
struct Blob {
    const u8* data;
    u64 count;
};
}   // namespace

// By-value containment (typedef / qualifier / array / enum base, struct / union members) must be acyclic.
static bool acyclic(const Type* types, u32 n, const Member* members) {
    u8* color = (u8*)calloc(n, 1);
    u32* stack = (u32*)malloc((size_t)n * 2 * sizeof(u32));
    if (!color || !stack) { free(color); free(stack); return false; }
    bool ok = true;
    for (u32 root = 1; root < n && ok; ++root) {
        if (color[root]) continue;
        u32 sp = 0;
        stack[sp++] = root;
        stack[sp++] = 0;                        // next edge index
        color[root] = 1;
        while (sp && ok) {
            const u32 id = stack[sp - 2];
            u32& edge = stack[sp - 1];
            const Type& x = types[id];
            u32 next = 0;
            bool has = false;
            if (x.kind == TK_STRUCT || x.kind == TK_UNION) {
                if (edge < x.count) { next = members[x.first + edge].type; has = true; }
            } else if (x.kind == TK_TYPEDEF || x.kind == TK_QUAL || x.kind == TK_ARRAY || x.kind == TK_ENUM) {
                if (edge == 0) { next = x.base; has = true; }
            }
            if (!has) { color[id] = 2; sp -= 2; continue; }
            ++edge;
            if (!next || next >= n) continue;
            if (color[next] == 1) { ok = false; break; }
            if (color[next] == 0) {
                if (sp + 2 > n * 2) { ok = false; break; }
                color[next] = 1;
                stack[sp++] = next;
                stack[sp++] = 0;
            }
        }
    }
    free(color);
    free(stack);
    return ok;
}

static bool validate(const Blob* b, char* err, u32 cap) {
    const Type* types = (const Type*)b[TBL_TYPES].data;
    const Member* members = (const Member*)b[TBL_MEMBERS].data;
    const Param* params = (const Param*)b[TBL_PARAMS].data;
    const Const* consts = (const Const*)b[TBL_CONSTS].data;
    const Decl* decls = (const Decl*)b[TBL_DECLS].data;
    const char* pool = (const char*)b[TBL_POOL].data;
    const u64 nt = b[TBL_TYPES].count, nm = b[TBL_MEMBERS].count, np = b[TBL_PARAMS].count;
    const u64 nc = b[TBL_CONSTS].count, nd = b[TBL_DECLS].count, npool = b[TBL_POOL].count;
    if (nt < T_BUILTIN_COUNT || nt > 0x40000000ull || !nm || !np || !nc || !nd || !npool || npool > 0xFFFFFFFFull ||
        nm > 0xFFFFFFFFull || np > 0xFFFFFFFFull || nc > 0xFFFFFFFFull || nd > 0xFFFFFFFFull) {
        set_err(err, cap, "bad table sizes");
        return false;
    }
    if (pool[0] || pool[npool - 1]) { set_err(err, cap, "bad string pool"); return false; }
    TypeTable ref;
    types_init(&ref, ABI_WIN64);
    bool ok = true;
    for (u32 id = 1; id < T_BUILTIN_COUNT; ++id)
        ok &= types[id].kind == ref.types.data[id].kind && types[id].flags == ref.types.data[id].flags;
    types_free(&ref);
    if (!ok) { set_err(err, cap, "builtin types don't match"); return false; }
    for (u64 id = 1; id < nt && ok; ++id) {
        const Type& x = types[id];
        if (x.kind == TK_NONE || x.kind >= TK_KIND_COUNT || x.name >= npool || x.align_log2 > 16) { ok = false; break; }
        switch (x.kind) {
        case TK_POINTER: case TK_QUAL: case TK_TYPEDEF: case TK_ARRAY:
            ok = x.base && x.base < nt;
            break;
        case TK_ENUM:
            ok = x.base < nt && (!x.count || (u64)x.first + x.count <= nc);
            break;
        case TK_STRUCT: case TK_UNION:
            ok = (!x.count || (u64)x.first + x.count <= nm) && x.base <= 0x10000;
            break;
        case TK_FUNC:
            ok = x.base < nt && (!x.count || (u64)x.first + x.count <= np);
            break;
        default: break;
        }
    }
    for (u64 i = 0; i < nm && ok; ++i) ok = members[i].type < nt && members[i].name < npool;
    for (u64 i = 0; i < np && ok; ++i) ok = params[i].type < nt && params[i].name < npool;
    for (u64 i = 0; i < nc && ok; ++i) ok = const_owner(consts[i]) < nt && consts[i].name < npool;
    for (u64 i = 0; i < nd && ok; ++i) ok = decls[i].type < nt && decls[i].name < npool;
    if (!ok) { set_err(err, cap, "bad type references"); return false; }
    if (!acyclic(types, (u32)nt, members)) { set_err(err, cap, "cyclic type definitions"); return false; }
    return true;
}

static bool parse_archive(const u8* data, u64 size, Blob* b, u8* abi, char* name, char* err, u32 cap) {
    static const u32 k_elem[TBL_COUNT] = { 0, sizeof(Type), sizeof(Member), sizeof(Param), sizeof(Const), sizeof(Decl), 1 };
    if (size < sizeof(PgtHeader)) { set_err(err, cap, "file too small"); return false; }
    PgtHeader h;
    memcpy(&h, data, sizeof(h));
    if (memcmp(h.magic, k_magic, 8)) { set_err(err, cap, "not a .pgtypes file"); return false; }
    if (h.version != k_version) { set_err(err, cap, "unsupported .pgtypes version"); return false; }
    if (h.abi > ABI_UEFI_ARM32 || h.table_count > 256 || sizeof(PgtHeader) + (u64)h.table_count * sizeof(PgtDir) > size) {
        set_err(err, cap, "bad header");
        return false;
    }
    memset(b, 0, sizeof(Blob) * TBL_COUNT);
    for (u32 i = 0; i < h.table_count; ++i) {
        PgtDir d;
        memcpy(&d, data + sizeof(PgtHeader) + (u64)i * sizeof(PgtDir), sizeof(d));
        if (d.id == 0 || d.id >= TBL_COUNT) continue;              // unknown table: newer writer
        if (d.elem_size != k_elem[d.id] || d.offset % 64 || d.offset > size || d.count > size ||
            d.count * d.elem_size > size - d.offset) {
            set_err(err, cap, "bad table directory");
            return false;
        }
        b[d.id] = { data + d.offset, d.count };
    }
    *abi = h.abi;
    memcpy(name, h.name, 63);
    name[63] = 0;
    return validate(b, err, cap);
}

template <class T> static void borrow(Vec<T>* v, const Blob& b) {
    v->data = (T*)b.data;
    v->count = (u32)b.count;
    v->cap = 0;
}

void tt_unmap(TypeTable* t) {
    if (!t->map) return;
    MappedFile* f = (MappedFile*)t->map;
    file_unmap(f);
    free(f);
    t->map = nullptr;
}

static void attach(TypeTable* t, const Blob* b, u8 abi, const char* name) {
    *t = {};
    t->abi = (Abi)abi;
    borrow(&t->types, b[TBL_TYPES]);
    borrow(&t->members, b[TBL_MEMBERS]);
    borrow(&t->params, b[TBL_PARAMS]);
    borrow(&t->consts, b[TBL_CONSTS]);
    borrow(&t->decls, b[TBL_DECLS]);
    borrow(&t->pool, b[TBL_POOL]);
    t->mapped = true;
    t->by_value_dirty = true;
    memcpy(t->name, name, sizeof(t->name));
    tt_rebuild_indices(t);          // owned even for a mapped table
}

bool types_load(TypeTable* t, const char* path, char* err, u32 err_cap) {
    *t = {};
    wchar_t w[1024];
    if (!wide_from_utf8(w, 1024, path)) { set_err(err, err_cap, "bad path"); return false; }
    MappedFile* f = (MappedFile*)calloc(1, sizeof(MappedFile));
    if (!f) return false;
    if (!file_map(f, w)) { free(f); set_err(err, err_cap, "can't open the file"); return false; }
    Blob b[TBL_COUNT];
    u8 abi;
    char name[64];
    if (!parse_archive(f->data, f->size, b, &abi, name, err, err_cap)) {
        file_unmap(f);
        free(f);
        return false;
    }
    attach(t, b, abi, name);
    t->map = f;
    return true;
}

bool types_load_buffer(TypeTable* t, const u8* data, u64 size, char* err, u32 err_cap) {
    *t = {};
    // Copy into 64-byte aligned memory first: the blobs are read in place while validating.
    u8* copy = (u8*)_aligned_malloc(size ? (size_t)size : 1, 64);
    if (!copy) return false;
    memcpy(copy, data, (size_t)size);
    Blob b[TBL_COUNT];
    u8 abi;
    char name[64];
    const bool ok = parse_archive(copy, size, b, &abi, name, err, err_cap);
    if (ok) {
        attach(t, b, abi, name);
        types_make_writable(t);
    }
    _aligned_free(copy);
    if (!ok) *t = {};
    return ok && !t->mapped;
}

// ---- copying between tables ----

namespace {
struct CopyCtx {
    TypeTable* dst;
    const TypeTable* src;
    u32* memo;
    Vec<u32> queue;         // src records whose dst shells still need their definition
};
}   // namespace

static u32 copy_type(CopyCtx* c, u32 id, bool complete, u32 depth);

static void fill_record(CopyCtx* c, u32 sid, u32 depth) {
    const TypeTable* src = c->src;
    const Type x = src->types.data[sid];
    const u32 did = c->memo[sid];
    if (!did || !(c->dst->types.data[did].flags & TF_FORWARD) || (x.flags & TF_FORWARD)) return;
    if (x.kind == TK_ENUM) {
        Vec<Const> cs = {};
        for (u32 i = 0; i < x.count; ++i) {
            Const k = src->consts.data[x.first + i];
            const char* n = types_str(src, k.name);
            k.name = types_intern(c->dst, n, (u32)strlen(n));
            vec_push(&cs, k);
        }
        const u32 under = (x.flags & TF_FIXED) ? copy_type(c, x.base, true, depth + 1) : 0;
        types_define_enum(c->dst, did, cs.data, cs.count, under);
        vec_free(&cs);
        return;
    }
    // Mark the shell as being filled so a (malformed) self-containing record can't recurse forever.
    c->dst->types.data[did].flags &= (u8)~TF_FORWARD;
    Vec<Member> ms = {};
    for (u32 i = 0; i < x.count; ++i) {
        Member m = src->members.data[x.first + i];
        const char* n = types_str(src, m.name);
        m.name = types_intern(c->dst, n, (u32)strlen(n));
        m.type = copy_type(c, m.type, true, depth + 1);
        if (!m.type) m.type = T_UCHAR;
        vec_push(&ms, m);
    }
    types_define_record(c->dst, did, ms.data, ms.count, x.extra ? 1u << (x.extra - 1) : 0, x.base, x.flags & TF_PACKED);
    vec_free(&ms);
}

static u32 copy_type(CopyCtx* c, u32 id, bool complete, u32 depth) {
    const TypeTable* src = c->src;
    if (!id || id >= src->types.count) return 0;
    if (id < T_BUILTIN_COUNT) return id;
    if (depth > 200) return 0;
    if (c->memo[id]) {
        if (complete) fill_record(c, id, depth);
        return c->memo[id];
    }
    const Type x = src->types.data[id];
    TypeTable* dst = c->dst;
    u32 r = 0;
    switch (x.kind) {
    case TK_POINTER: r = types_pointer(dst, copy_type(c, x.base, false, depth + 1)); break;
    case TK_ARRAY: r = types_array(dst, copy_type(c, x.base, true, depth + 1), x.count, (x.flags & TF_UNSIZED) != 0); break;
    case TK_QUAL: r = types_qual(dst, copy_type(c, x.base, complete, depth + 1), x.extra); break;
    case TK_FUNC: {
        const u32 ret = copy_type(c, x.base, false, depth + 1);
        Vec<Param> ps = {};
        for (u32 i = 0; i < x.count; ++i) {
            Param p = src->params.data[x.first + i];
            const char* n = types_str(src, p.name);
            p.name = types_intern(dst, n, (u32)strlen(n));
            p.type = copy_type(c, p.type, false, depth + 1);
            vec_push(&ps, p);
        }
        r = types_func(dst, ret, ps.data, ps.count, x.extra, x.flags);
        vec_free(&ps);
        break;
    }
    case TK_TYPEDEF: {
        const char* n = types_str(src, x.name);
        r = types_find_typedef(dst, n);
        if (!r) {
            const u32 base = copy_type(c, x.base, complete, depth + 1);
            r = types_typedef(dst, n, base ? base : T_INT, x.count);
        } else if (complete) {
            copy_type(c, x.base, true, depth + 1);
        }
        break;
    }
    case TK_STRUCT: case TK_UNION: case TK_ENUM: {
        if (x.name) {
            const char* n = types_str(src, x.name);
            r = types_find_tag(dst, n);
            if (r && dst->types.data[r].kind != x.kind) r = 0;
            if (!r) r = types_new_record(dst, x.kind, types_intern(dst, n, (u32)strlen(n)));
        } else {
            r = types_new_record(dst, x.kind, 0);
        }
        c->memo[id] = r;
        if (complete || x.kind == TK_ENUM || !x.name) fill_record(c, id, depth);
        else vec_push(&c->queue, id);
        return r;
    }
    default: break;
    }
    c->memo[id] = r;
    return r;
}

static void drain(CopyCtx* c) {
    while (c->queue.count) {
        const u32 id = c->queue.data[--c->queue.count];
        fill_record(c, id, 0);
    }
}

u32 types_copy(TypeTable* dst, const TypeTable* src, u32 src_id, u32* memo) {
    if (!types_make_writable(dst)) return 0;
    CopyCtx c = { dst, src, memo, {} };
    u32* own = nullptr;
    if (!memo) {
        own = (u32*)calloc(src->types.count ? src->types.count : 1, sizeof(u32));
        if (!own) return 0;
        c.memo = own;
    }
    const u32 r = copy_type(&c, src_id, true, 0);
    drain(&c);
    vec_free(&c.queue);
    free(own);
    return r;
}

bool types_merge(TypeTable* dst, const TypeTable* src) {
    if (!types_make_writable(dst)) return false;
    u32* memo = (u32*)calloc(src->types.count ? src->types.count : 1, sizeof(u32));
    if (!memo) return false;
    CopyCtx c = { dst, src, memo, {} };
    for (u32 id = T_BUILTIN_COUNT; id < src->types.count; ++id) {
        const Type& x = src->types.data[id];
        if (x.flags & TF_DELETED) continue;
        const bool named = ((x.kind == TK_STRUCT || x.kind == TK_UNION || x.kind == TK_ENUM) && x.name) || x.kind == TK_TYPEDEF;
        if (named) copy_type(&c, id, true, 0);
        drain(&c);
    }
    for (u32 i = 1; i < src->consts.count; ++i) {
        const Const& k = src->consts.data[i];
        if (!const_owner(k)) types_add_const(dst, types_str(src, k.name), k.value, const_size(k), const_flags(k));
    }
    for (u32 i = 1; i < src->decls.count; ++i) {
        const Decl& d = src->decls.data[i];
        const char* n = types_str(src, d.name);
        if (types_find_decl(dst, n)) continue;
        const u32 ty = copy_type(&c, d.type, false, 0);
        drain(&c);
        if (ty) types_add_decl(dst, n, ty, d.kind, d.flags);
    }
    vec_free(&c.queue);
    free(memo);
    return true;
}
