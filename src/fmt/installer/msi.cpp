// Windows Installer database reader, see msi.h.
#include "fmt/installer/msi.h"
#include "fmt/installer/installer_util.h"
#include "fmt/ct.h"
#include "core/arena.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_TABLES = 4096;
constexpr u32 MAX_COLS = 64;                    // Windows Installer allows 32
constexpr u32 NO_ROW = 0xFFFFFFFFu;

u16 rd16(const u8* p) { return (u16)(p[0] | p[1] << 8); }
u32 rd32(const u8* p) { return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24; }

void warn(MsiDb* db, const char* fmt, ...) {
    const size_t used = strlen(db->warnings);
    if (used + 8 >= sizeof(db->warnings)) return;
    if (used) { db->warnings[used] = ';'; db->warnings[used + 1] = ' '; db->warnings[used + 2] = 0; }
    const size_t at = strlen(db->warnings);
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(db->warnings + at, sizeof(db->warnings) - at, fmt, ap);
    va_end(ap);
}

char mime_char(u32 v) {
    if (v < 10) return (char)('0' + v);
    if (v < 36) return (char)('A' + v - 10);
    if (v < 62) return (char)('a' + v - 36);
    return v == 62 ? '.' : '_';
}

// Table stream (decoded name, table marker) at the root.
u32 find_table_stream(const MsiDb* db, const char* name) {
    const CfbFile& f = db->cfb;
    for (u32 i = 0; i < f.order_count; ++i) {
        const u32 e = f.order[i];
        if (f.entries[e].parent == 0 && f.entries[e].type == CFB_STREAM && db->is_table[e] && !strcmp(db->names[e], name))
            return e;
    }
    return CFB_NONE;
}

bool read_stream(MsiDb* db, u32 e, Arena* arena, const u8** p, u64* n) {
    const CtBudget* b = ct_budget_current();
    if (b && b->exceeded) return false;
    bool trunc = false;
    if (!cfb_stream(&db->cfb, e, arena, ~0ull, p, n, &trunc)) {
        warn(db, "stream '%s' could not be read", db->names[e]);
        return false;
    }
    if (trunc) warn(db, "stream '%s' is truncated", db->names[e]);
    return true;
}

void load_strings(MsiDb* db, Arena* arena) {
    db->ref_size = 2;
    const u32 ps = find_table_stream(db, "_StringPool"), ds = find_table_stream(db, "_StringData");
    const u8* pool = nullptr;
    const u8* data = nullptr;
    u64 pn = 0, dn = 0;
    if (ps == CFB_NONE || !read_stream(db, ps, arena, &pool, &pn) || pn < 4) return;
    if (ds != CFB_NONE) read_stream(db, ds, arena, &data, &dn);
    db->codepage = rd16(pool);
    if (rd16(pool + 2) & 0x8000u) db->ref_size = 3;
    const u64 count = (pn - 4) / 4;
    const u32 cap = count > 0xFFFFFF ? 0xFFFFFF : (u32)count;        // 3-byte references
    db->strings = arena_push_array<const char*>(arena, (u64)cap + 1);
    db->string_lens = arena_push_array<u32>(arena, (u64)cap + 1);
    if (!db->strings || !db->string_lens) return;
    const u8* e = pool + 4;
    u64 off = 0;
    u32 id = 1;
    bool short_data = false;
    for (u64 i = 0; i < count && id <= cap; ++id) {
        u64 len = rd16(e + i * 4);
        const u16 refs = rd16(e + i * 4 + 2);
        if (!len && !refs) { ++i; continue; }               // unused id (still consumes one string id)
        if (!len) {                                         // long string: next pool slot holds 32-bit length (same id)
            if (i + 1 >= count) break;
            len = rd16(e + (i + 1) * 4) | (u64)rd16(e + (i + 1) * 4 + 2) << 16;
            i += 2;
        } else {
            ++i;
        }
        if (off > dn || dn - off < len) {
            short_data = true;
            len = off < dn ? dn - off : 0;
        }
        u32 ul = 0;
        db->strings[id] = inst_to_utf8(data + off, (u32)len, db->codepage, arena, &ul);
        db->string_lens[id] = ul;
        off += len;
    }
    db->string_count = id;
    if (short_data) warn(db, "string pool runs past _StringData");
}

const char* str_ref(const MsiDb* db, const u8* p) {
    const u32 id = db->ref_size == 3 ? (u32)(p[0] | p[1] << 8 | p[2] << 16) : rd16(p);
    return id && id < db->string_count ? db->strings[id] : nullptr;
}

u8 col_kind(u16 type) {
    if (type & MSICOL_STRING) return (type & MSICOL_SHORT) ? MSIC_STRING : MSIC_BINARY;
    return (type & MSICOL_SIZE) <= 2 ? MSIC_I2 : MSIC_I4;
}

struct ColRow {
    const char* table;
    const char* name;
    i32 number;
    u16 type;
};

int col_cmp(const void* a, const void* b) {
    const ColRow* x = (const ColRow*)a;
    const ColRow* y = (const ColRow*)b;
    const char* tx = x->table ? x->table : "";
    const char* ty = y->table ? y->table : "";
    const int c = strcmp(tx, ty);
    if (c) return c;
    return x->number < y->number ? -1 : x->number > y->number ? 1 : 0;
}

void load_tables(MsiDb* db, Arena* arena) {
    const u32 ts = find_table_stream(db, "_Tables"), cs = find_table_stream(db, "_Columns");
    const u8* tp = nullptr;
    const u8* cp = nullptr;
    u64 tn = 0, cn = 0;
    if (ts == CFB_NONE || !read_stream(db, ts, arena, &tp, &tn)) return;
    if (cs != CFB_NONE) read_stream(db, cs, arena, &cp, &cn);
    const u32 r = db->ref_size;
    u64 ntab = tn / r;
    if (ntab > MAX_TABLES) { warn(db, "%llu tables, only %u read", (unsigned long long)ntab, MAX_TABLES); ntab = MAX_TABLES; }
    // _Columns: Table (string), Number (i2), Name (string), Type (i2), stored column by column.
    const u32 crow = 2 * r + 4;
    const u64 ncol = cn / crow;
    ColRow* cols = arena_push_array<ColRow>(arena, ncol + 1);
    if (!cols) return;
    for (u64 i = 0; i < ncol; ++i) {
        cols[i].table = str_ref(db, cp + i * r);
        const u16 num = rd16(cp + ncol * r + i * 2);
        cols[i].name = str_ref(db, cp + ncol * (r + 2) + i * r);
        const u16 ty = rd16(cp + ncol * (2 * r + 2) + i * 2);
        cols[i].number = num ? (i32)num - 0x8000 : 0;
        cols[i].type = ty ? (u16)(ty - 0x8000) : 0;
    }
    if (ncol > 1) qsort(cols, (size_t)ncol, sizeof(ColRow), col_cmp);
    if (db->kind == MSIK_TRANSFORM) warn(db, "transform: tables are row deltas, rows not decoded");
    db->tables = arena_push_array<MsiTable>(arena, ntab + 1);
    if (!db->tables) return;
    for (u64 t = 0; t < ntab; ++t) {
        const char* name = str_ref(db, tp + t * r);
        if (!name || msi_table(db, name)) continue;
        MsiTable* tb = &db->tables[db->table_count];
        *tb = {};
        tb->name = name;
        tb->stream = find_table_stream(db, name);
        if (db->kind != MSIK_TRANSFORM) {
            u64 lo = 0, hi = ncol;
            while (lo < hi) {
                const u64 mid = lo + (hi - lo) / 2;
                const char* tn2 = cols[mid].table ? cols[mid].table : "";
                if (strcmp(tn2, name) < 0) lo = mid + 1;
                else hi = mid;
            }
            u32 n = 0;
            while (lo + n < ncol && n < MAX_COLS && cols[lo + n].table && !strcmp(cols[lo + n].table, name)) ++n;
            tb->cols = arena_push_array<MsiColumn>(arena, (u64)n + 1);
            if (!tb->cols) return;
            bool keys = true;
            for (u32 i = 0; i < n; ++i) {
                const ColRow& cr = cols[lo + i];
                MsiColumn* c = &tb->cols[i];
                c->name = cr.name ? cr.name : "?";
                c->type = cr.type;
                c->kind = col_kind(c->type);
                c->width = (u8)(c->kind == MSIC_STRING ? r : c->kind == MSIC_I4 ? 4 : 2);
                c->prefix = tb->row_size;
                tb->row_size += c->width;
                if (keys && (c->type & MSICOL_KEY)) ++tb->key_count;
                else keys = false;
            }
            tb->col_count = n;
        }
        if (tb->stream != CFB_NONE) {
            if (read_stream(db, tb->stream, arena, &tb->data, &tb->data_size) && tb->row_size && db->kind != MSIK_TRANSFORM) {
                const u64 rows = tb->data_size / tb->row_size;
                tb->rows = rows > 0xFFFFFF ? 0xFFFFFF : (u32)rows;
                if (tb->data_size % tb->row_size) warn(db, "table %s: stream size is not a multiple of the row size", name);
            }
        }
        ++db->table_count;
    }
}

const u8* cell_ptr(const MsiTable* t, u32 row, u32 col) {
    if (!t || row >= t->rows || col >= t->col_count || !t->data) return nullptr;
    const MsiColumn& c = t->cols[col];
    const u64 off = (u64)t->rows * c.prefix + (u64)row * c.width;
    return off + c.width <= t->data_size ? t->data + off : nullptr;
}

// ---- lookup indexes (built once at open): string -> id hash, string-keyed rows sorted by id, streams by name ----

u32 fnv(const char* s) {
    u32 h = 2166136261u;
    for (; *s; ++s) h = (h ^ (u8)*s) * 16777619u;
    return h;
}

u32 string_id(const MsiDb* db, const char* s) {
    if (!db->str_hash || !s) return 0;
    for (u32 h = fnv(s) & db->str_hash_mask, n = 0; n <= db->str_hash_mask; h = (h + 1) & db->str_hash_mask, ++n) {
        const u32 id = db->str_hash[h];
        if (!id) return 0;
        if (!strcmp(db->strings[id], s)) return id;
    }
    return 0;
}

u32 key_id(const MsiDb* db, const MsiTable* t, u32 row) {
    const u8* p = cell_ptr(t, row, 0);
    return !p ? 0 : db->ref_size == 3 ? (u32)(p[0] | p[1] << 8 | p[2] << 16) : rd16(p);
}

thread_local const MsiDb* t_sort_db;
thread_local const MsiTable* t_sort_table;

int key_cmp(const void* a, const void* b) {
    const u32 ia = *(const u32*)a, ib = *(const u32*)b;
    const u32 x = key_id(t_sort_db, t_sort_table, ia), y = key_id(t_sort_db, t_sort_table, ib);
    return x < y ? -1 : x > y ? 1 : (ia < ib ? -1 : ia > ib ? 1 : 0);
}

int stream_cmp(const void* a, const void* b) { return strcmp(t_sort_db->names[*(const u32*)a], t_sort_db->names[*(const u32*)b]); }

void build_indexes(MsiDb* db, Arena* arena) {
    u32 cap = 16;
    while (cap < db->string_count * 2 && cap < (1u << 26)) cap <<= 1;
    db->str_hash = arena_push_array<u32>(arena, cap);
    db->str_hash_mask = cap - 1;
    if (db->str_hash)
        for (u32 id = 1; id < db->string_count; ++id) {
            if (!db->strings[id]) continue;
            u32 h = fnv(db->strings[id]) & db->str_hash_mask;
            bool dup = false;
            for (u32 n = 0; db->str_hash[h] && n <= db->str_hash_mask && !dup; ++n, h = (h + 1) & db->str_hash_mask)
                dup = !strcmp(db->strings[db->str_hash[h]], db->strings[id]);
            if (!dup && !db->str_hash[h]) db->str_hash[h] = id;
        }
    t_sort_db = db;
    for (u32 i = 0; i < db->table_count; ++i) {
        MsiTable* t = &db->tables[i];
        if (!t->rows || !t->col_count || t->cols[0].kind != MSIC_STRING) continue;
        t->key_rows = arena_push_array<u32>(arena, t->rows);
        if (!t->key_rows) continue;
        for (u32 r = 0; r < t->rows; ++r) t->key_rows[r] = r;
        t_sort_table = t;
        qsort(t->key_rows, t->rows, sizeof(u32), key_cmp);
    }
    const CfbFile& f = db->cfb;
    db->streams_sorted = arena_push_array<u32>(arena, (u64)f.order_count + 1);
    if (db->streams_sorted) {
        for (u32 i = 0; i < f.order_count; ++i) {
            const u32 e = f.order[i];
            if (f.entries[e].parent == 0 && f.entries[e].type == CFB_STREAM && !db->is_table[e]) db->streams_sorted[db->stream_count++] = e;
        }
        qsort(db->streams_sorted, db->stream_count, sizeof(u32), stream_cmp);
    }
    t_sort_db = nullptr;
    t_sort_table = nullptr;
}

}  // namespace

const char* msi_kind_name(u8 kind) {
    switch (kind) {
        case MSIK_PACKAGE: return "MSI package";
        case MSIK_MERGE_MODULE: return "merge module";
        case MSIK_PATCH: return "patch";
        case MSIK_TRANSFORM: return "transform";
        default: return "compound file";
    }
}

static const u8 s_msi_clsid_tail[12] = { 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 };

// {000C10xx-0000-0000-C000-000000000046}: 84 package / merge module, 86 patch, 82 transform.
u8 msi_kind_of_clsid(const u8* c) {
    if (c[1] != 0x10 || c[2] != 0x0C || c[3] != 0 || memcmp(c + 4, s_msi_clsid_tail, 12)) return MSIK_UNKNOWN;
    return c[0] == 0x84 ? MSIK_PACKAGE : c[0] == 0x86 ? MSIK_PATCH : c[0] == 0x82 ? MSIK_TRANSFORM : MSIK_UNKNOWN;
}

bool msi_detect(const u8* d, u64 n) {
    if (!cfb_detect(d, n)) return false;
    const u32 shift = rd16(d + 0x1E);
    const u64 off = ((u64)rd32(d + 0x30) + 1) << shift;     // root entry = first entry of the first directory sector
    return off < n && n - off >= 128 && d[off + 0x42] == CFB_ROOT && msi_kind_of_clsid(d + off + 0x50) != MSIK_UNKNOWN;
}

u32 msi_decode_name(const u16* raw, u32 len, char* out, u32 cap, bool* is_table) {
    u32 o = 0;
    if (is_table) *is_table = false;
    if (!cap) return 0;
    for (u32 i = 0; i < len; ++i) {
        const u32 c = raw[i];
        char tmp[4];
        u32 k = 0;
        if (c == 0x4840 && i == 0) {
            if (is_table) *is_table = true;
            continue;
        } else if (c >= 0x3800 && c < 0x4800) {
            tmp[k++] = mime_char((c - 0x3800) & 0x3F);
            tmp[k++] = mime_char(((c - 0x3800) >> 6) & 0x3F);
        } else if (c >= 0x4800 && c < 0x4840) {
            tmp[k++] = mime_char(c - 0x4800);
        } else if (c < 0x20) {
            continue;                                       // "\005SummaryInformation" -> "SummaryInformation"
        } else if (c < 0x80) {
            tmp[k++] = (char)c;
        } else if (c < 0x800) {
            tmp[k++] = (char)(0xC0 | c >> 6); tmp[k++] = (char)(0x80 | (c & 0x3F));
        } else {
            const u32 v = c >= 0xD800 && c < 0xE000 ? 0xFFFD : c;
            tmp[k++] = (char)(0xE0 | v >> 12); tmp[k++] = (char)(0x80 | ((v >> 6) & 0x3F)); tmp[k++] = (char)(0x80 | (v & 0x3F));
        }
        if (o + k >= cap) break;
        memcpy(out + o, tmp, k);
        o += k;
    }
    out[o] = 0;
    return o;
}

bool msi_open(const u8* d, u64 n, Arena* arena, MsiDb* db, char* err, u32 err_cap) {
    *db = {};
    if (!cfb_open(d, n, arena, &db->cfb, err, err_cap)) return false;
    const CfbFile& f = db->cfb;
    db->kind = msi_kind_of_clsid(f.entries[0].clsid);
    db->names = arena_push_array<const char*>(arena, f.entry_count);
    db->is_table = arena_push_array<u8>(arena, f.entry_count);
    if (!db->names || !db->is_table) { snprintf(err, err_cap, "out of memory"); return false; }
    for (u32 i = 0; i < f.entry_count; ++i) {
        char buf[200];
        bool table = false;
        const u32 len = msi_decode_name(f.entries[i].name, f.entries[i].name_len, buf, sizeof(buf), &table);
        db->names[i] = arena_strdup(arena, buf, len);
        if (!db->names[i]) { snprintf(err, err_cap, "out of memory"); return false; }
        db->is_table[i] = table;
    }
    load_strings(db, arena);
    load_tables(db, arena);
    build_indexes(db, arena);
    // Merge modules have a ModuleSignature and no ProductCode (packages keep ModuleSignature rows of merged modules).
    if (db->kind == MSIK_PACKAGE && msi_table(db, "ModuleSignature") && msi_find_row(db, msi_table(db, "Property"), "ProductCode") == NO_ROW)
        db->kind = MSIK_MERGE_MODULE;
    if (db->kind == MSIK_UNKNOWN && db->table_count) db->kind = MSIK_PACKAGE;
    return true;
}

const MsiTable* msi_table(const MsiDb* db, const char* name) {
    for (u32 i = 0; i < db->table_count; ++i)
        if (!strcmp(db->tables[i].name, name)) return &db->tables[i];
    return nullptr;
}

i32 msi_col(const MsiTable* t, const char* name) {
    if (!t) return -1;
    for (u32 i = 0; i < t->col_count; ++i)
        if (!strcmp(t->cols[i].name, name)) return (i32)i;
    return -1;
}

bool msi_int(const MsiDb*, const MsiTable* t, u32 row, u32 col, i32* v) {
    const u8* p = cell_ptr(t, row, col);
    if (!p) return false;
    const MsiColumn& c = t->cols[col];
    if (c.kind == MSIC_I2) {
        const u16 s = rd16(p);
        if (!s) return false;
        *v = (i32)s - 0x8000;
        return true;
    }
    if (c.kind == MSIC_I4) {
        const u32 s = rd32(p);
        if (!s) return false;
        *v = (i32)(s ^ 0x80000000u);
        return true;
    }
    return false;
}

const char* msi_str(const MsiDb* db, const MsiTable* t, u32 row, u32 col) {
    const u8* p = cell_ptr(t, row, col);
    if (!p || t->cols[col].kind != MSIC_STRING) return nullptr;
    return str_ref(db, p);
}

u32 msi_cell_stream(const MsiDb* db, const MsiTable* t, u32 row) {
    if (!t || row >= t->rows) return CFB_NONE;
    char name[512];
    const int w0 = snprintf(name, sizeof(name), "%s", t->name);
    if (w0 < 0 || (u32)w0 >= sizeof(name)) return CFB_NONE;
    u32 o = (u32)w0;
    const u32 keys = t->key_count ? t->key_count : 1;
    for (u32 k = 0; k < keys && k < t->col_count; ++k) {
        char buf[300];
        const char* v = t->cols[k].kind == MSIC_BINARY ? "" : msi_cell_text(db, t, row, k, buf, sizeof(buf));
        const int w = snprintf(name + o, sizeof(name) - o, ".%s", v);
        if (w < 0 || (u32)w >= sizeof(name) - o) return CFB_NONE;
        o += (u32)w;
    }
    return msi_find_stream(db, name);
}

const char* msi_cell_text(const MsiDb* db, const MsiTable* t, u32 row, u32 col, char* buf, u32 cap) {
    if (!cap) return "";
    buf[0] = 0;
    if (!t || row >= t->rows || col >= t->col_count) return buf;
    const MsiColumn& c = t->cols[col];
    if (c.kind == MSIC_STRING) {
        const char* s = msi_str(db, t, row, col);
        return s ? s : "";
    }
    if (c.kind == MSIC_BINARY) {
        const u32 s = msi_cell_stream(db, t, row);
        if (s == CFB_NONE) snprintf(buf, cap, "<no stream>");
        else snprintf(buf, cap, "<stream %llu bytes>", (unsigned long long)db->cfb.entries[s].size);
        return buf;
    }
    i32 v;
    if (msi_int(db, t, row, col, &v)) snprintf(buf, cap, "%d", v);
    return buf;
}

u32 msi_find_stream(const MsiDb* db, const char* name) {
    u32 lo = 0, hi = db->stream_count;
    while (lo < hi) {
        const u32 mid = lo + (hi - lo) / 2;
        const int c = strcmp(db->names[db->streams_sorted[mid]], name);
        if (!c) return db->streams_sorted[mid];
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    return CFB_NONE;
}

u32 msi_find_row(const MsiDb* db, const MsiTable* t, const char* key) {
    if (!t || !t->col_count || t->cols[0].kind != MSIC_STRING || !key) return NO_ROW;
    const u32 id = string_id(db, key);
    if (!id || !t->key_rows) return NO_ROW;
    u32 lo = 0, hi = t->rows;
    while (lo < hi) {
        const u32 mid = lo + (hi - lo) / 2;
        if (key_id(db, t, t->key_rows[mid]) < id) lo = mid + 1;
        else hi = mid;
    }
    return lo < t->rows && key_id(db, t, t->key_rows[lo]) == id ? t->key_rows[lo] : NO_ROW;
}

const char* msi_type_text(u16 type, char* buf, u32 cap) {
    const bool null = (type & MSICOL_NULLABLE) != 0;
    char ch;
    u32 size = type & MSICOL_SIZE;
    switch (col_kind(type)) {
        case MSIC_STRING: ch = (type & MSICOL_LOCALIZABLE) ? 'l' : 's'; break;
        case MSIC_BINARY: ch = 'v'; size = 0; break;
        case MSIC_I2: ch = 'i'; size = 2; break;
        default: ch = 'i'; size = 4; break;
    }
    snprintf(buf, cap, "%c%u", null ? (char)(ch - 32) : ch, size);
    return buf;
}

// ---- summary information ----

const char* msi_summary_name(u32 pid) {
    switch (pid) {
        case 1: return "Codepage";
        case 2: return "Title";
        case 3: return "Subject";
        case 4: return "Author";
        case 5: return "Keywords";
        case 6: return "Comments";
        case 7: return "Template";
        case 8: return "LastSavedBy";
        case 9: return "RevisionNumber";
        case 11: return "LastPrinted";
        case 12: return "CreateTime";
        case 13: return "LastSaveTime";
        case 14: return "PageCount";
        case 15: return "WordCount";
        case 16: return "CharacterCount";
        case 18: return "AppName";
        case 19: return "Security";
        default: return "?";
    }
}

bool msi_summary(const MsiDb* db, Arena* arena, MsiSummary* out) {
    *out = {};
    const u32 e = msi_find_stream(db, "SummaryInformation");
    const u8* d = nullptr;
    u64 n = 0;
    if (e == CFB_NONE || !cfb_stream(&db->cfb, e, arena, 1 << 20, &d, &n, nullptr) || n < 48) return false;
    if (rd16(d) != 0xFFFE || !rd32(d + 24)) return false;
    const u32 set = rd32(d + 44);
    if (set > n || n - set < 8) return false;
    const u32 count = rd32(d + set + 4);
    const u64 lim = n - set;
    u32 codepage = 1252;
    // Two passes: the codepage (PID 1) decides how VT_LPSTR values are converted.
    for (u32 pass = 0; pass < 2; ++pass) {
        for (u32 i = 0; i < count && i < 64; ++i) {
            if (8 + (u64)i * 8 + 8 > lim) break;
            const u32 pid = rd32(d + set + 8 + i * 8), off = rd32(d + set + 12 + i * 8);
            if (off > lim || lim - off < 8) continue;
            const u8* p = d + set + off;
            const u16 vt = rd16(p);
            if (pass == 0) {
                if (pid == 1 && vt == 2) codepage = (u16)rd16(p + 4);
                continue;
            }
            if (out->count >= ARRAY_COUNT(out->props)) break;
            MsiSummaryProp* sp = &out->props[out->count];
            *sp = {};
            sp->pid = pid;
            sp->vt = vt;
            if (vt == 2) sp->num = (i16)rd16(p + 4);
            else if (vt == 3) sp->num = (i32)rd32(p + 4);
            else if (vt == 64) { if (lim - off < 12) continue; sp->num = (i64)((u64)rd32(p + 4) | (u64)rd32(p + 8) << 32); }
            else if (vt == 30) {
                u64 cb = rd32(p + 4);
                if (cb > lim - off - 8) cb = lim - off - 8;
                while (cb && !p[8 + cb - 1]) --cb;
                sp->str = inst_to_utf8(p + 8, (u32)cb, codepage, arena);
            } else {
                continue;
            }
            ++out->count;
        }
    }
    return out->count > 0;
}

const MsiSummaryProp* msi_summary_get(const MsiSummary* s, u32 pid) {
    for (u32 i = 0; i < s->count; ++i)
        if (s->props[i].pid == pid) return &s->props[i];
    return nullptr;
}

const char* msi_summary_text(const MsiSummaryProp* p, char* buf, u32 cap) {
    if (!cap) return "";
    buf[0] = 0;
    if (p->vt == 30) return p->str ? p->str : "";
    if (p->vt == 64) {
        FILETIME ft;
        SYSTEMTIME st;
        ft.dwLowDateTime = (DWORD)p->num;
        ft.dwHighDateTime = (DWORD)((u64)p->num >> 32);
        if (p->num && FileTimeToSystemTime(&ft, &st))
            snprintf(buf, cap, "%04u-%02u-%02u %02u:%02u:%02u UTC", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
                     st.wSecond);
        return buf;
    }
    snprintf(buf, cap, "%lld", (long long)p->num);
    return buf;
}

// ---- custom actions ----

void msi_ca_decode(u32 type, MsiCaInfo* o, char* flags, u32 cap) {
    *o = {};
    o->what = "unknown";
    o->source = "?";
    o->target = "?";
    const u32 base = type & 7, src = type & 0x30;
    static const char* const src_names[4] = { "Binary", "File", "Directory", "Property" };
    switch (base) {
        case MSICA_DLL: o->what = "DLL"; o->code = true; o->target = "entry point"; break;
        case MSICA_EXE: o->what = "EXE"; o->code = true; o->target = "command line"; break;
        case MSICA_JSCRIPT: o->what = "JScript"; o->code = o->script = true; o->target = "function"; break;
        case MSICA_VBSCRIPT: o->what = "VBScript"; o->code = o->script = true; o->target = "function"; break;
        case MSICA_INSTALL: o->what = "nested install"; o->code = true; o->target = "properties"; break;
        case MSICA_TEXT:
            o->what = src == MSICA_SOURCE_FILE ? "error message" : src == MSICA_DIRECTORY ? "set directory"
                    : src == MSICA_PROPERTY ? "set property" : "text";
            o->target = src == MSICA_SOURCE_FILE ? "message" : "value";
            break;
        default: break;
    }
    o->source = src_names[src >> 4];
    if (base == MSICA_EXE && src == MSICA_DIRECTORY) o->source = "Directory (working dir)";
    if (base == MSICA_EXE && src == MSICA_PROPERTY) o->source = "Property (path)";
    if (o->script && src == MSICA_DIRECTORY) { o->source = "-"; o->target = "script text"; }
    if (o->script && src == MSICA_PROPERTY) o->source = "Property (script)";
    if (base == MSICA_TEXT && src == MSICA_SOURCE_FILE) o->source = "-";
    if (base == MSICA_INSTALL)
        o->source = src == 0 ? "substorage" : src == MSICA_SOURCE_FILE ? "source path" : src == MSICA_DIRECTORY ? "product code" : "?";
    o->deferred = (type & MSICA_IN_SCRIPT) != 0;
    if (o->deferred) {
        o->rollback = (type & 0x300) == MSICA_ROLLBACK;
        o->commit = (type & 0x300) == MSICA_COMMIT;
        o->system = (type & MSICA_NO_IMPERSONATE) != 0;
    }
    o->async = (type & MSICA_ASYNC) != 0;
    o->ignore_return = (type & MSICA_CONTINUE) != 0;
    if (!flags || !cap) return;
    u32 n = 0;
    auto add = [&](const char* s) {
        if (n + 1 >= cap) return;
        const int w = snprintf(flags + n, cap - n, "%s%s", n ? ", " : "", s);
        if (w <= 0) return;
        const u32 left = cap - 1 - n;
        n += (u32)w < left ? (u32)w : left;
    };
    flags[0] = 0;
    if (o->deferred) {
        add(o->rollback ? "rollback" : o->commit ? "commit" : "deferred");
        if (o->system) add("no-impersonate (runs as SYSTEM)");
    } else {
        add("immediate");
        if ((type & 0x300) == MSICA_FIRST_SEQUENCE) add("first sequence");
        else if ((type & 0x300) == MSICA_ONCE_PER_PROCESS) add("once per process");
        else if ((type & 0x300) == MSICA_CLIENT_REPEAT) add("client repeat");
        if (type & MSICA_NO_IMPERSONATE) add("no-impersonate (ignored: immediate)");
    }
    if (o->async) add(o->ignore_return ? "async no-wait" : "async wait");
    else if (o->ignore_return) add("ignore return");
    if (type & MSICA_64BIT_SCRIPT) add("64-bit script");
    if (type & MSICA_HIDE_TARGET) add("hide target");
    if (type & MSICA_TS_AWARE) add("TS aware");
    if (type & MSICA_PATCH_UNINSTALL) add("patch uninstall");
}
