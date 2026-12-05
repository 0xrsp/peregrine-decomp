// .pgdb files (DESIGN.md §6.3): header + table directory + raw little-endian POD blobs, 64-byte aligned.
// Loading maps the file and copies the user tables out (they are edited afterwards); every offset and size from
// the file is checked. Saving writes <path>.tmp and renames it over the old file.
#include "db/db.h"
#include "db/an_cache.h"
#include "db/db_types.h"
#include "db/store.h"
#include "core/file.h"
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "bcrypt.lib")

static const char PGDB_MAGIC[8] = { 'P', 'G', 'D', 'B', '\r', '\n', 0x1A, 0 };
static constexpr u32 PGDB_VERSION = 1;

namespace {
struct PgdbHeader {         // 128 bytes
    char magic[8];
    u32 version;
    u32 header_size;
    u32 table_count;
    u32 flags;
    u64 dir_offset;         // PgdbTable[table_count]
    u64 input_size;
    u8 input_sha256[32];
    u64 saved;              // FILETIME
    u8 reserved[48];
};
}  // namespace
static_assert(sizeof(PgdbHeader) == 128, "file format");

namespace {
struct PgdbTable {          // 24 bytes
    u32 id;
    u32 elem_size;
    u64 offset;
    u64 count;
};
}  // namespace
static_assert(sizeof(PgdbTable) == 24, "file format");

// Table ids. New versions add ids; readers skip unknown ones. 100+ are reserved for cached auto tables.
namespace {
enum PgdbTableId : u32 {
    TBL_INPUT_PATH = 1,     // u8: UTF-8 path of the input binary
    TBL_STRINGS = 2,        // u8: string pool
    TBL_META = 3,           // PgdbMeta
    TBL_OPS = 4,            // Op
    TBL_TYPES = 5,          // u8: the program's type table as a .pgtypes archive (db_types.h; rebuilt when missing)
    TBL_TYPE_FUNCS = 6,     // DebugTyped: debug-info procedure types by rva
    TBL_TYPE_DATA = 7,      // DebugTyped: debug-info global variable types by rva
    TBL_TYPES_STAMP = 8,    // u8[32]: an_cache_types_key of the cached tables 5-7; they load only when it matches
    TBL_PATCH_CHANGES = 9,  // PatchChange: structured patch VCS history
    TBL_PATCH_BLOBS = 10,   // u8: blob pool for patch VCS strings and byte arrays
    TBL_PATCH_META = 11,    // PatchVcsMeta: growth state and output binary path
    TBL_PATCH_RELOCS = 12,  // PatchRelocRec: ASLR relocations for grown patch payloads
    TBL_USER = 16,          // TBL_USER + UserTableId: UserRec
    // 100: cached auto-analysis of early builds (now in <file>.pgcache, db/an_cache.h); skipped like any unknown id.
};

struct PgdbMeta {
    u32 undo_pos;
    u32 next_group;
    u32 reserved[6];
};
}  // namespace

bool sha256(const u8* data, u64 size, u8 out[32]) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE h = nullptr;
    bool ok = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
              BCryptCreateHash(alg, &h, nullptr, 0, nullptr, 0, 0) == 0;
    for (u64 done = 0; ok && done < size;) {
        const u64 chunk = size - done > (1u << 30) ? (1u << 30) : size - done;
        ok = BCryptHashData(h, (PUCHAR)(data + done), (ULONG)chunk, 0) == 0;
        done += chunk;
    }
    ok = ok && BCryptFinishHash(h, out, 32, 0) == 0;
    if (h) BCryptDestroyHash(h);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

void db_default_path(const char* input, char* out, u32 cap) {
    snprintf(out, cap, "%s.pgdb", input);
}

void db_member_path(const char* input, const char* member, char* out, u32 cap) {
    if (!member || !member[0]) {
        db_default_path(input, out, cap);
        return;
    }
    char base[1400];
    snprintf(base, sizeof(base), "%s#%s", input, member);
    const size_t in_len = strlen(input);
    const size_t base_len = strlen(base);
    for (size_t i = in_len < base_len ? in_len : base_len; i < base_len; ++i)
        if (strchr("/\\:*?\"<>|", base[i])) base[i] = '_';
    db_default_path(base, out, cap);
}

// ---- save ------------------------------------------------------------------------------------------

namespace {
struct Writer {
    Vec<u8> buf;
    PgdbTable dir[48];
    u32 count;
    bool failed;            // out of memory: nothing is written
};
}  // namespace

static void align64(Writer* w) {
    while (w->buf.count & 63)
        if (!vec_push(&w->buf, (u8)0)) { w->failed = true; return; }
}

static void put_table(Writer* w, u32 id, const void* data, u32 elem_size, u64 count) {
    if (w->count >= ARRAY_COUNT(w->dir)) { w->failed = true; return; }
    align64(w);
    PgdbTable* t = &w->dir[w->count++];
    t->id = id;
    t->elem_size = elem_size;
    t->offset = w->buf.count;
    t->count = count;
    const u64 bytes = (u64)elem_size * count;
    if (!bytes) return;
    if (bytes > 0x7FFFFFFFull - w->buf.count || !vec_reserve(&w->buf, w->buf.count + (u32)bytes)) {
        w->failed = true;
        return;
    }
    memcpy(w->buf.data + w->buf.count, data, (size_t)bytes);
    w->buf.count += (u32)bytes;
}

static bool write_file(const wchar_t* path, const u8* data, u32 size) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok = WriteFile(h, data, size, &written, nullptr) && written == size && FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok) DeleteFileW(path);
    return ok;
}

bool db_save(Database* db, const char* path, char* err, u32 err_cap) {
    Writer w = {};
    PgdbHeader hdr = {};
    if (!vec_reserve(&w.buf, 4096)) {
        snprintf(err, err_cap, "out of memory");
        return false;
    }
    w.buf.count = sizeof(PgdbHeader);
    memset(w.buf.data, 0, sizeof(PgdbHeader));
    put_table(&w, TBL_INPUT_PATH, db->input_path, 1, strlen(db->input_path));
    put_table(&w, TBL_STRINGS, db->pool.data, 1, db->pool.size);
    PgdbMeta meta = {};
    meta.undo_pos = db->undo_pos;
    meta.next_group = db->next_group;
    meta.reserved[0] = db->layout_stamp;            // bytecode layout of the image the records are keyed to
    put_table(&w, TBL_META, &meta, sizeof(meta), 1);
    put_table(&w, TBL_OPS, db->ops.data, sizeof(Op), db->ops.count);
    for (u32 t = 0; t < UT_COUNT; ++t) put_table(&w, TBL_USER + t, db->tables[t].data, sizeof(UserRec), db->tables[t].count);
    Vec<u8> types = {};
    const DebugTyped *tfuncs = nullptr, *tdata = nullptr;
    u32 tfunc_count = 0, tdata_count = 0;
    if (db_types_save_blobs(db, &types, &tfuncs, &tfunc_count, &tdata, &tdata_count)) {
        put_table(&w, TBL_TYPES, types.data, 1, types.count);
        put_table(&w, TBL_TYPE_FUNCS, tfuncs, sizeof(DebugTyped), tfunc_count);
        put_table(&w, TBL_TYPE_DATA, tdata, sizeof(DebugTyped), tdata_count);
        put_table(&w, TBL_TYPES_STAMP, db->types_key, 1, sizeof(db->types_key));     // drops them on a mismatch
    }
    vec_free(&types);
    if (db->vcs.changes.count > 0 || db->vcs.output_path[0]) {
        const size_t path_len = strlen(db->vcs.output_path);
        const u64 blob_need = (u64)(db->vcs.blobs.count ? db->vcs.blobs.count : 1u) + (path_len ? path_len + 1u : 0u);
        Vec<u8> blobs_copy = {};
        if (blob_need > 0x7FFFFFFFull || !vec_reserve(&blobs_copy, (u32)blob_need)) {
            w.failed = true;
        } else {
            if (db->vcs.blobs.count > 0) {
                memcpy(blobs_copy.data, db->vcs.blobs.data, db->vcs.blobs.count);
                blobs_copy.count = db->vcs.blobs.count;
            } else {
                blobs_copy.data[0] = 0;
                blobs_copy.count = 1;
            }
            PatchVcsMeta pmeta = {};
            pmeta.grow_base = db->vcs.grow_base;
            pmeta.grow_cursor = db->vcs.grow_cursor;
            pmeta.grow_align = db->vcs.grow_align;
            pmeta.next_id = db->vcs.next_id ? db->vcs.next_id : 1;
            if (path_len > 0) {
                pmeta.output_path_off = blobs_copy.count;
                memcpy(blobs_copy.data + blobs_copy.count, db->vcs.output_path, path_len + 1u);
                blobs_copy.count += (u32)(path_len + 1u);
            }
            put_table(&w, TBL_PATCH_CHANGES, db->vcs.changes.data, sizeof(PatchChange), db->vcs.changes.count);
            put_table(&w, TBL_PATCH_BLOBS, blobs_copy.data, 1, blobs_copy.count);
            put_table(&w, TBL_PATCH_META, &pmeta, sizeof(pmeta), 1);
            put_table(&w, TBL_PATCH_RELOCS, db->vcs.relocs.data, sizeof(PatchRelocRec), db->vcs.relocs.count);
        }
        vec_free(&blobs_copy);
    }
    align64(&w);
    memcpy(hdr.magic, PGDB_MAGIC, sizeof(hdr.magic));
    hdr.version = PGDB_VERSION;
    hdr.header_size = sizeof(PgdbHeader);
    hdr.table_count = w.count;
    hdr.dir_offset = w.buf.count;
    hdr.input_size = db->input_size;
    memcpy(hdr.input_sha256, db->input_sha256, 32);
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    hdr.saved = ((u64)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    const u32 dir_bytes = w.count * (u32)sizeof(PgdbTable);
    const bool sized = !w.failed && vec_reserve(&w.buf, w.buf.count + dir_bytes);
    if (!sized) {
        vec_free(&w.buf);
        snprintf(err, err_cap, "out of memory");
        return false;
    }
    memcpy(w.buf.data + w.buf.count, w.dir, dir_bytes);
    w.buf.count += dir_bytes;
    memcpy(w.buf.data, &hdr, sizeof(hdr));

    wchar_t wpath[1024], wtmp[1040];
    wide_from_utf8(wpath, ARRAY_COUNT(wpath), path);
    _snwprintf_s(wtmp, ARRAY_COUNT(wtmp), _TRUNCATE, L"%s.tmp", wpath);
    store_make_dir(wpath);
    bool ok = write_file(wtmp, w.buf.data, w.buf.count);
    if (ok && !MoveFileExW(wtmp, wpath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(wtmp);
        ok = false;
    }
    vec_free(&w.buf);
    if (!ok) {
        snprintf(err, err_cap, "can't write %s (error %lu)", path, GetLastError());
        return false;
    }
    db->dirty = false;
    // The analysis generation goes to <file>.pgcache, rewritten only when its inputs changed (db/an_cache.h). A
    // failure there loses only the speed-up: the database itself is saved.
    char cerr[256];
    if (db->cache_an && !an_cache_save(path, db->cache_an, cerr, sizeof(cerr)))
        snprintf(db->warning, sizeof(db->warning), "analysis cache not saved: %s", cerr);
    return true;
}

// ---- load ------------------------------------------------------------------------------------------

namespace {
struct Reader {
    const u8* data;
    u64 size;
    const PgdbHeader* hdr;
    const PgdbTable* dir;
};

struct UserRecOrd {
    UserRec rec;
    u32 ord;
};

int cmp_user_rec_ord(const void* a, const void* b) {
    const UserRecOrd* x = (const UserRecOrd*)a;
    const UserRecOrd* y = (const UserRecOrd*)b;
    if (x->rec.rva != y->rec.rva) return x->rec.rva < y->rec.rva ? -1 : 1;
    if (x->rec.sub != y->rec.sub) return x->rec.sub < y->rec.sub ? -1 : 1;
    return x->ord < y->ord ? -1 : x->ord > y->ord ? 1 : 0;
}

int cmp_user_rec(const void* a, const void* b) {
    const UserRec* x = (const UserRec*)a;
    const UserRec* y = (const UserRec*)b;
    if (x->rva != y->rva) return x->rva < y->rva ? -1 : 1;
    if (x->sub != y->sub) return x->sub < y->sub ? -1 : 1;
    return 0;
}
}  // namespace

static bool open_reader(Reader* r, const MappedFile* f, char* err, u32 err_cap) {
    r->data = f->data;
    r->size = f->size;
    if (f->size < sizeof(PgdbHeader) || memcmp(f->data, PGDB_MAGIC, 8)) {
        snprintf(err, err_cap, "not a .pgdb file");
        return false;
    }
    r->hdr = (const PgdbHeader*)f->data;
    if (r->hdr->version == 0 || r->hdr->header_size < sizeof(PgdbHeader) || r->hdr->table_count > 4096 ||
        r->hdr->dir_offset > f->size || (f->size - r->hdr->dir_offset) / sizeof(PgdbTable) < r->hdr->table_count ||
        (r->hdr->dir_offset & 7)) {
        snprintf(err, err_cap, "corrupt .pgdb header");
        return false;
    }
    r->dir = (const PgdbTable*)(f->data + r->hdr->dir_offset);
    return true;
}

// Table `id` if present and inside the file with elements of at least `min_elem` bytes; null otherwise.
static const PgdbTable* find_table(const Reader* r, u32 id, u32 min_elem) {
    for (u32 i = 0; i < r->hdr->table_count; ++i) {
        const PgdbTable* t = &r->dir[i];
        if (t->id != id) continue;
        if (t->elem_size < min_elem || t->elem_size == 0) return nullptr;
        if (t->offset > r->size || t->count > (r->size - t->offset) / t->elem_size) return nullptr;
        return t;
    }
    return nullptr;
}

// Copies a table of records whose stored size may be larger (newer version): the known prefix of each.
template <class T> static bool load_records(const Reader* r, u32 id, Vec<T>* out) {
    out->count = 0;
    const PgdbTable* t = find_table(r, id, sizeof(T));
    if (!t) return false;
    if (t->count > 0x7FFFFFFF || !vec_reserve(out, (u32)t->count + 1)) return false;
    for (u64 i = 0; i < t->count; ++i) memcpy(&out->data[i], r->data + t->offset + i * t->elem_size, sizeof(T));
    out->count = (u32)t->count;
    return true;
}

static void add_warning(Database* db, const char* msg) {
    const size_t n = strlen(db->warning);
    snprintf(db->warning + n, sizeof(db->warning) - n, "%s%s", n ? "; " : "", msg);
}

bool db_peek_input(const char* path, char* input, u32 cap) {
    wchar_t wpath[1024];
    wide_from_utf8(wpath, ARRAY_COUNT(wpath), path);
    MappedFile f;
    if (!file_map(&f, wpath)) return false;
    Reader r = {};
    char err[64];
    bool ok = open_reader(&r, &f, err, sizeof(err));
    const PgdbTable* t = ok ? find_table(&r, TBL_INPUT_PATH, 1) : nullptr;
    ok = t && t->count && t->count < cap;
    if (ok) {
        memcpy(input, r.data + t->offset, (size_t)t->count);
        input[t->count] = 0;
    }
    file_unmap(&f);
    return ok;
}

bool db_load(Database* db, const Program* p, const char* path, char* err, u32 err_cap) {
    wchar_t wpath[1024];
    wide_from_utf8(wpath, ARRAY_COUNT(wpath), path);
    MappedFile f;
    if (!file_map(&f, wpath)) {
        snprintf(err, err_cap, "can't open %s (error %lu)", path, GetLastError());
        return false;
    }
    Reader r = {};
    if (!open_reader(&r, &f, err, err_cap)) {
        file_unmap(&f);
        return false;
    }
    Database tmp;
    if (!db_init(&tmp)) {
        file_unmap(&f);
        snprintf(err, err_cap, "out of memory");
        return false;
    }
    u8 cur_sha[32] = {}, want_types_key[32] = {};
    const bool have_hash = p && sha256(p->file.data, p->file.size, cur_sha);
    if (have_hash) an_cache_types_key(p, cur_sha, want_types_key);
    const PgdbTable* st = find_table(&r, TBL_STRINGS, 1);
    bool ok = st && st->count < 0xFFFFFFF0ull && strpool_assign(&tmp.pool, (const char*)r.data + st->offset, (u32)st->count);
    if (!ok) snprintf(err, err_cap, "corrupt .pgdb: string pool");
    for (u32 t = 0; ok && t < UT_COUNT; ++t)
        if (!load_records(&r, TBL_USER + t, &tmp.tables[t]) && find_table(&r, TBL_USER + t, 1))
            add_warning(&tmp, "a user table was unreadable");
    if (ok) {
        load_records(&r, TBL_OPS, &tmp.ops);
        if (const PgdbTable* mt = find_table(&r, TBL_META, sizeof(PgdbMeta))) {
            PgdbMeta meta;
            memcpy(&meta, r.data + mt->offset, sizeof(meta));
            tmp.undo_pos = meta.undo_pos < tmp.ops.count ? meta.undo_pos : tmp.ops.count;
            tmp.next_group = meta.next_group;
            const u32 want = p ? db_layout_stamp(&p->img) : meta.reserved[0];
            if (meta.reserved[0] != want) {
                char msg[160];
                snprintf(msg, sizeof(msg), "bytecode layout changed (saved %u.%u, now %u.%u): user records may point at moved code",
                         meta.reserved[0] >> 16, meta.reserved[0] & 0xFFFF, want >> 16, want & 0xFFFF);
                add_warning(&tmp, msg);
            }
            tmp.layout_stamp = want;
        } else {
            tmp.undo_pos = tmp.ops.count;
        }
        if (const PgdbTable* it = find_table(&r, TBL_INPUT_PATH, 1)) {
            const u64 n = it->count < sizeof(tmp.input_path) - 1 ? it->count : sizeof(tmp.input_path) - 1;
            memcpy(tmp.input_path, r.data + it->offset, (size_t)n);
            tmp.input_path[n] = 0;
        }
        tmp.input_size = r.hdr->input_size;
        memcpy(tmp.input_sha256, r.hdr->input_sha256, 32);
        // The saved type table (validated by the archive loader; ignored when malformed), only when it was built by
        // the same converter code from the same input and debug info (stamp); else it is rebuilt on first use.
        const PgdbTable* tt = find_table(&r, TBL_TYPES, 1);
        const PgdbTable* tf = find_table(&r, TBL_TYPE_FUNCS, sizeof(DebugTyped));
        const PgdbTable* td = find_table(&r, TBL_TYPE_DATA, sizeof(DebugTyped));
        const PgdbTable* ts = find_table(&r, TBL_TYPES_STAMP, 1);
        const bool stamp_ok = have_hash && ts && ts->count == 32 && !memcmp(want_types_key, r.data + ts->offset, 32);
        if (stamp_ok && tt && tf && td && tf->elem_size == sizeof(DebugTyped) && td->elem_size == sizeof(DebugTyped))
            db_types_load_blobs(&tmp, r.data + tt->offset, tt->count, (const DebugTyped*)(r.data + tf->offset), tf->count,
                                (const DebugTyped*)(r.data + td->offset), td->count);

        // Patch VCS tables (optional; absent in older .pgdb files).
        const PgdbTable* p_ch = find_table(&r, TBL_PATCH_CHANGES, sizeof(PatchChange));
        const PgdbTable* p_bl = find_table(&r, TBL_PATCH_BLOBS, 1);
        const PgdbTable* p_mt = find_table(&r, TBL_PATCH_META, sizeof(PatchVcsMeta));
        const PgdbTable* p_rl = find_table(&r, TBL_PATCH_RELOCS, sizeof(PatchRelocRec));
        if ((!p_ch && find_table(&r, TBL_PATCH_CHANGES, 1)) ||
            (!p_mt && find_table(&r, TBL_PATCH_META, 1)) ||
            (!p_rl && find_table(&r, TBL_PATCH_RELOCS, 1)))
            add_warning(&tmp, "patch history table was unreadable");

        u32 loaded_output_off = 0;
        if (p_bl && p_bl->count > 0) {
            if (p_bl->count < 0x7FFFFFF0ull && vec_reserve(&tmp.vcs.blobs, (u32)p_bl->count + 1)) {
                memcpy(tmp.vcs.blobs.data, r.data + p_bl->offset, (size_t)p_bl->count);
                tmp.vcs.blobs.count = (u32)p_bl->count;
                if (tmp.vcs.blobs.data[0] != 0) {
                    tmp.vcs.blobs.data[0] = 0;
                    add_warning(&tmp, "corrupt patch blob pool");
                }
            } else {
                add_warning(&tmp, "patch blob pool too large");
            }
        }
        if (p_rl && !load_records(&r, TBL_PATCH_RELOCS, &tmp.vcs.relocs))
            add_warning(&tmp, "patch relocs table was unreadable");
        if (p_mt && p_mt->count >= 1) {
            PatchVcsMeta pmeta;
            memcpy(&pmeta, r.data + p_mt->offset, sizeof(pmeta));
            tmp.vcs.grow_base = pmeta.grow_base;
            tmp.vcs.grow_cursor = pmeta.grow_cursor;
            tmp.vcs.grow_align = pmeta.grow_align;
            tmp.vcs.next_id = pmeta.next_id ? pmeta.next_id : 1;
            if (pmeta.output_path_off != 0) {
                if (pmeta.output_path_off < tmp.vcs.blobs.count &&
                    memchr(tmp.vcs.blobs.data + pmeta.output_path_off, 0, tmp.vcs.blobs.count - pmeta.output_path_off)) {
                    strncpy_s(tmp.vcs.output_path, (const char*)(tmp.vcs.blobs.data + pmeta.output_path_off), _TRUNCATE);
                    loaded_output_off = pmeta.output_path_off;
                } else {
                    add_warning(&tmp, "corrupt patch output path");
                }
            }
        }
        if (p_ch && !load_records(&r, TBL_PATCH_CHANGES, &tmp.vcs.changes))
            add_warning(&tmp, "patch history table was unreadable");

        // Validate loaded PatchChange entries against blobs and relocs (untrusted file data).
        if (tmp.vcs.changes.count > 0) {
            const u32 bsz = tmp.vcs.blobs.count;
            const u8* bdata = tmp.vcs.blobs.data;
            const u32 rsz = tmp.vcs.relocs.count;
            auto str_ok = [&](u32 off) {
                return off == 0 || (off < bsz && memchr(bdata + off, 0, bsz - off) != nullptr);
            };
            auto str_len_ok = [&](u32 off, u32 len) {
                if (off == 0) return len == 0;
                return off < bsz && len < bsz - off && bdata[off + len] == 0;
            };
            auto bytes_ok = [&](u32 off, u32 len) {
                return len == 0 || (off <= bsz && len <= bsz - off);
            };
            u32 kept_ch = 0;
            u32 max_blob_used = 1;
            auto note_blob = [&](u32 off, u32 len) {
                if (off && len <= bsz - off && off + len > max_blob_used) max_blob_used = off + len;
            };
            for (u32 i = 0; i < tmp.vcs.changes.count; ++i) {
                PatchChange ch = tmp.vcs.changes.data[i];
                bool good = ch.id != 0 && ch.kind < PCHG_KIND_COUNT &&
                            str_ok(ch.title_off) &&
                            bytes_ok(ch.orig_bytes_off, ch.orig_bytes_len) &&
                            bytes_ok(ch.new_bytes_off, ch.new_bytes_len) &&
                            bytes_ok(ch.alloc_bytes_off, ch.alloc_bytes_len) &&
                            str_len_ok(ch.src_orig_off, ch.src_orig_len) &&
                            str_len_ok(ch.src_new_off, ch.src_new_len) &&
                            (ch.reloc_count == 0 || (ch.reloc_first <= rsz && ch.reloc_count <= rsz - ch.reloc_first));
                if (good && ch.alloc_rva != RVA_NONE) {
                    if (tmp.vcs.grow_base == RVA_NONE || ch.alloc_rva < tmp.vcs.grow_base ||
                        (u64)(ch.alloc_rva - tmp.vcs.grow_base) + ch.alloc_bytes_len > 0x10000000ull)
                        good = false;
                }
                if (good && (ch.flags & PCF_RW) && (ch.alloc_rva == RVA_NONE || ch.rw_off >= ch.alloc_bytes_len))
                    good = false;
                if (good && ch.reloc_count > 0) {
                    for (u32 k = 0; k < ch.reloc_count && good; ++k) {
                        const u8 w = tmp.vcs.relocs.data[ch.reloc_first + k].width;
                        if (w != 4 && w != 8) good = false;
                    }
                }
                if (!good) continue;
                ch.enabled = ch.enabled ? 1 : 0;
                ch.grew = ch.grew ? 1 : 0;
                ch.flags &= PCF_RW;
                if (!(ch.flags & PCF_RW)) ch.rw_off = 0;
                if (ch.id < 0xFFFFFFFFu && ch.id >= tmp.vcs.next_id) tmp.vcs.next_id = ch.id + 1;
                if (ch.title_off) note_blob(ch.title_off, (u32)strlen((const char*)(bdata + ch.title_off)) + 1u);
                note_blob(ch.orig_bytes_off, ch.orig_bytes_len);
                note_blob(ch.new_bytes_off, ch.new_bytes_len);
                note_blob(ch.alloc_bytes_off, ch.alloc_bytes_len);
                if (ch.src_orig_off) note_blob(ch.src_orig_off, ch.src_orig_len + 1u);
                if (ch.src_new_off) note_blob(ch.src_new_off, ch.src_new_len + 1u);
                tmp.vcs.changes.data[kept_ch++] = ch;
            }
            if (kept_ch != tmp.vcs.changes.count) {
                add_warning(&tmp, "corrupt patch history entry dropped");
                tmp.vcs.changes.count = kept_ch;
            }
            if (loaded_output_off > 0 && loaded_output_off >= max_blob_used && loaded_output_off < tmp.vcs.blobs.count)
                tmp.vcs.blobs.count = loaded_output_off;
        } else if (loaded_output_off > 0 && loaded_output_off < tmp.vcs.blobs.count) {
            tmp.vcs.blobs.count = loaded_output_off;
        }
        tmp.vcs.binary_dirty = false;
    }
    file_unmap(&f);
    if (!ok) {
        db_free(&tmp);
        return false;
    }

    // Untrusted contents: keep tables sorted and unique, drop ops that name unknown tables.
    for (u32 t = 0; t < UT_COUNT; ++t) {
        Vec<UserRec>* v = &tmp.tables[t];
        bool sorted = true;
        for (u32 i = 1; i < v->count && sorted; ++i)
            sorted = v->data[i - 1].rva < v->data[i].rva || (v->data[i - 1].rva == v->data[i].rva && v->data[i - 1].sub < v->data[i].sub);
        if (!sorted) {
            add_warning(&tmp, "unsorted user table repaired");
            UserRecOrd* ord = (UserRecOrd*)malloc((size_t)v->count * sizeof(UserRecOrd));
            if (ord) {
                for (u32 i = 0; i < v->count; ++i) { ord[i].rec = v->data[i]; ord[i].ord = i; }
                qsort(ord, v->count, sizeof(UserRecOrd), cmp_user_rec_ord);
                u32 kept_recs = 0;
                for (u32 i = 0; i < v->count; ++i) {
                    if (kept_recs && v->data[kept_recs - 1].rva == ord[i].rec.rva &&
                        v->data[kept_recs - 1].sub == ord[i].rec.sub)
                        continue;
                    v->data[kept_recs++] = ord[i].rec;
                }
                v->count = kept_recs;
                free(ord);
            } else {
                qsort(v->data, v->count, sizeof(UserRec), cmp_user_rec);
                u32 kept_recs = 0;
                for (u32 i = 0; i < v->count; ++i) {
                    if (kept_recs && v->data[kept_recs - 1].rva == v->data[i].rva &&
                        v->data[kept_recs - 1].sub == v->data[i].sub)
                        continue;
                    v->data[kept_recs++] = v->data[i];
                }
                v->count = kept_recs;
            }
        }
    }
    u32 kept = 0;
    for (u32 i = 0; i < tmp.ops.count; ++i)
        if (tmp.ops.data[i].table < UT_COUNT) tmp.ops.data[kept++] = tmp.ops.data[i];
    if (kept != tmp.ops.count) {
        add_warning(&tmp, "unknown ops dropped");
        tmp.ops.count = kept;
        if (tmp.undo_pos > kept) tmp.undo_pos = kept;
    }
    for (u32 i = 0; i < tmp.ops.count; ++i)
        if (tmp.ops.data[i].group > tmp.next_group) tmp.next_group = tmp.ops.data[i].group;
    // Strings are interned: re-register the ones in use so equal edits reuse offsets (and no-op edits stay no-ops).
    for (u32 t = 0; t < UT_COUNT; ++t) {
        if (t == UT_FUNC || t == UT_DEFINE || t == UT_PATCH) continue;     // no strings in these
        const Vec<UserRec>& v = tmp.tables[t];
        for (u32 i = 0; i < v.count; ++i) {
            const u32 off = t == UT_TAG ? v.data[i].sub : v.data[i].v0;
            if (off && off < tmp.pool.size) hm_put(&tmp.pool.interned, hash64_str(db_str(&tmp, off)), off);
        }
    }

    if (p) {
        if (p->file.size != tmp.input_size || !have_hash || memcmp(cur_sha, tmp.input_sha256, 32))
            add_warning(&tmp, "the input file changed since the database was saved");
    }
    tmp.xname = db->xname;
    tmp.xproto = db->xproto;
    tmp.xtable = db->xtable;
    tmp.xuser = db->xuser;
    tmp.xprog = db->xprog;
    tmp.xcount = db->xcount;
    tmp.cache_an = db->cache_an;
    memcpy(tmp.types_key, have_hash ? want_types_key : db->types_key, 32);     // stays bound to the same program
    db_free(db);
    *db = tmp;
    db->analysis_dirty = db->tables[UT_FUNC].count || db->tables[UT_DEFINE].count;
    db->dirty = false;
    return true;
}
