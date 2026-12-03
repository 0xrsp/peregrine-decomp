// Virtual registry (reg.h): keys in one flat table (sorted sibling lists, as the registry enumerates them), values in
// a second table linked per key in insertion order, a text seed loader and a change log.
#include "emu/win/reg.h"
#include "core/vec.h"
#include "emu/win/sys.h"
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

namespace {

constexpr u32 MAX_KEYS = 1u << 18;
constexpr u32 MAX_VALUES = 1u << 20;
constexpr u32 MAX_NAME = 255;               // key name chars
constexpr u32 MAX_VALUE_NAME = 16383;
constexpr u32 MAX_DATA = 1u << 20;          // per value
constexpr u64 MAX_TOTAL = 64ull << 20;      // all value data
constexpr u32 MAX_LOG = 1u << 16;

struct RegKey {
    u32 parent, child, next;    // sorted sibling list
    u32 first_value;            // RegVal index + 1
    wchar_t* name;
    u32 name_len;
    u8 deleted;
    u8 pad[3];
    u64 last_write;
};

struct RegVal {
    u32 key;
    u32 next;                   // index + 1
    wchar_t* name;
    u32 name_len;
    u32 type;
    u8* data;
    u32 size;
    u8 live;
};

struct RegLog {
    u8 op;
    u32 key;
    wchar_t* value;             // heap
    u32 type, size;
    u8 head[32];
};

wchar_t up(wchar_t c) { return c >= 'a' && c <= 'z' ? (wchar_t)(c - 32) : c; }

int cmp_ci(const wchar_t* a, u32 al, const wchar_t* b, u32 bl) {
    const u32 n = al < bl ? al : bl;
    for (u32 i = 0; i < n; ++i) {
        const wchar_t x = up(a[i]), y = up(b[i]);
        if (x != y) return x < y ? -1 : 1;
    }
    return al == bl ? 0 : (al < bl ? -1 : 1);
}

wchar_t* wdupn(const wchar_t* s, u32 n) {
    wchar_t* d = (wchar_t*)malloc((n + 1) * sizeof(wchar_t));
    if (!d) return nullptr;
    if (n) memcpy(d, s, n * sizeof(wchar_t));
    d[n] = 0;
    return d;
}

}  // namespace

struct WinReg {
    Vec<RegKey> keys;           // [0] unused, [1] = \REGISTRY
    Vec<RegVal> vals;
    Vec<RegLog> log;
    u32 free_val;               // head of deleted RegVal free list (index + 1, 0 = none)
    u64 now;
    u64 bytes;
    bool seeding;               // load_text: not logged
};

namespace {

RegKey* key_at(WinReg* r, u32 id) {
    return id && id < r->keys.count && !r->keys.data[id].deleted ? &r->keys.data[id] : nullptr;
}

void log_op(WinReg* r, u8 op, u32 key, const wchar_t* value, u32 vlen, u32 type, const void* data, u32 size) {
    if (r->seeding || r->log.count >= MAX_LOG) return;
    const u32 lv = value ? (vlen < 255 ? vlen : 255) : 0;
    const u64 nbytes = (u64)(lv + 1) * sizeof(wchar_t);
    if (nbytes > MAX_TOTAL || r->bytes > MAX_TOTAL - nbytes) return;
    wchar_t* copy = wdupn(value ? value : L"", lv);
    if (!copy) return;
    RegLog* l = vec_push(&r->log);
    if (!l) {
        free(copy);
        return;
    }
    r->bytes += nbytes;
    l->op = op;
    l->key = key;
    l->value = copy;
    l->type = type;
    l->size = size;
    if (data && size) memcpy(l->head, data, size < sizeof(l->head) ? size : sizeof(l->head));
}

u32 find_sub(WinReg* r, u32 parent, const wchar_t* name, u32 len) {
    for (u32 c = r->keys.data[parent].child; c; c = r->keys.data[c].next) {
        const int d = cmp_ci(r->keys.data[c].name, r->keys.data[c].name_len, name, len);
        if (d == 0) return c;
        if (d > 0) break;
    }
    return 0;
}

u32 add_sub(WinReg* r, u32 parent, const wchar_t* name, u32 len) {
    if (r->keys.count >= MAX_KEYS) return 0;
    const u64 nbytes = (u64)(len + 1) * sizeof(wchar_t);
    if (nbytes > MAX_TOTAL || r->bytes > MAX_TOTAL - nbytes) return 0;
    wchar_t* nm = wdupn(name, len);
    if (!nm) return 0;
    RegKey* k = vec_push(&r->keys);
    if (!k) {
        free(nm);
        return 0;
    }
    r->bytes += nbytes;
    const u32 id = r->keys.count - 1;
    k->parent = parent;
    k->name = nm;
    k->name_len = len;
    k->last_write = r->now;
    // sorted insert
    u32 prev = 0, c = r->keys.data[parent].child;
    while (c && cmp_ci(r->keys.data[c].name, r->keys.data[c].name_len, name, len) < 0) {
        prev = c;
        c = r->keys.data[c].next;
    }
    r->keys.data[id].next = c;
    if (prev)
        r->keys.data[prev].next = id;
    else
        r->keys.data[parent].child = id;
    return id;
}

RegVal* find_val(WinReg* r, u32 key, const wchar_t* name, u32 len, u32* prev_out) {
    u32 prev = 0;
    for (u32 v = r->keys.data[key].first_value; v; v = r->vals.data[v - 1].next) {
        RegVal* x = &r->vals.data[v - 1];
        if (cmp_ci(x->name, x->name_len, name, len) == 0) {
            if (prev_out) *prev_out = prev;
            return x;
        }
        prev = v;
    }
    return nullptr;
}

}  // namespace

WinReg* win_reg_create() {
    WinReg* r = (WinReg*)calloc(1, sizeof(WinReg));
    if (!r) return nullptr;
    vec_push(&r->keys);
    RegKey* root = vec_push(&r->keys);
    if (!root) {
        win_reg_destroy(r);
        return nullptr;
    }
    root->name = wdupn(L"REGISTRY", 8);
    root->name_len = 8;
    return r;
}

void win_reg_destroy(WinReg* r) {
    if (!r) return;
    for (u32 i = 0; i < r->keys.count; ++i) free(r->keys.data[i].name);
    for (u32 i = 0; i < r->vals.count; ++i) {
        free(r->vals.data[i].name);
        free(r->vals.data[i].data);
    }
    for (u32 i = 0; i < r->log.count; ++i) free(r->log.data[i].value);
    vec_free(&r->keys);
    vec_free(&r->vals);
    vec_free(&r->log);
    free(r);
}

void win_reg_set_now(WinReg* r, u64 filetime) {
    if (r) r->now = filetime;
}

u32 win_reg_open(WinReg* r, u32 parent, const wchar_t* path, u32 len, bool create, u32* key, bool* created) {
    *key = 0;
    if (created) *created = false;
    if (!r) return WIN_STATUS_OBJECT_NAME_NOT_FOUND;
    u32 cur = parent ? parent : 1;
    if (!key_at(r, cur)) return WIN_STATUS_KEY_DELETED;
    u32 i = 0;
    if (!parent) {
        // absolute: must name \REGISTRY first
        if (len < 9 || path[0] != '\\' || cmp_ci(path + 1, 8, L"REGISTRY", 8) != 0 || (len > 9 && path[9] != '\\'))
            return WIN_STATUS_OBJECT_PATH_NOT_FOUND;
        i = 9;
    } else if (len && path[0] == '\\') {
        return WIN_STATUS_OBJECT_PATH_SYNTAX_BAD;
    }
    while (i < len) {
        while (i < len && path[i] == '\\') ++i;
        if (i >= len) break;
        u32 j = i;
        while (j < len && path[j] != '\\') ++j;
        const u32 cl = j - i;
        if (cl > MAX_NAME) return WIN_STATUS_OBJECT_NAME_INVALID;
        u32 next = find_sub(r, cur, path + i, cl);
        if (!next) {
            bool last = true;
            for (u32 k = j; k < len; ++k)
                if (path[k] != '\\') last = false;
            // a missing key anywhere in the path is NAME_NOT_FOUND, as the real NtOpenKey reports (checked on 26300;
            // PATH_NOT_FOUND became ERROR_PATH_NOT_FOUND and failed CreateActCtx for certutil's manifest DLLs)
            if (!create) return WIN_STATUS_OBJECT_NAME_NOT_FOUND;
            if (!last) return WIN_STATUS_OBJECT_PATH_NOT_FOUND;     // NtCreateKey makes one level only
            next = add_sub(r, cur, path + i, cl);
            if (!next) return WIN_STATUS_NO_MEMORY;
            if (created) *created = true;
            log_op(r, WIN_REG_OP_CREATE_KEY, next, nullptr, 0, 0, nullptr, 0);
        }
        cur = next;
        i = j;
    }
    *key = cur;
    return WIN_STATUS_SUCCESS;
}

u32 win_reg_query_value(WinReg* r, u32 key, const wchar_t* name, u32 len, u32* type, void* data, u32 cap, u32* size) {
    if (!r || !key_at(r, key)) return WIN_STATUS_KEY_DELETED;
    RegVal* v = find_val(r, key, name, len, nullptr);
    if (!v) return WIN_STATUS_OBJECT_NAME_NOT_FOUND;
    if (type) *type = v->type;
    if (size) *size = v->size;
    if (cap < v->size) return WIN_STATUS_BUFFER_OVERFLOW;
    if (data && v->size) memcpy(data, v->data, v->size);
    return WIN_STATUS_SUCCESS;
}

u32 win_reg_set_value(WinReg* r, u32 key, const wchar_t* name, u32 len, u32 type, const void* data, u32 size) {
    if (!r) return WIN_STATUS_UNSUCCESSFUL;
    RegKey* k = key_at(r, key);
    if (!k) return WIN_STATUS_KEY_DELETED;
    if (len > MAX_VALUE_NAME || size > MAX_DATA) return WIN_STATUS_INVALID_PARAMETER;
    RegVal* v = find_val(r, key, name, len, nullptr);
    const u64 old = v ? (u64)v->size : 0;
    const u64 name_bytes = v ? 0 : (u64)(len + 1) * sizeof(wchar_t);
    const u64 add = (u64)size + name_bytes;
    if (r->bytes - old > MAX_TOTAL || add > MAX_TOTAL - (r->bytes - old)) return WIN_STATUS_NO_MEMORY;
    u8* copy = nullptr;
    if (size) {
        copy = (u8*)malloc(size);
        if (!copy) return WIN_STATUS_NO_MEMORY;
        memcpy(copy, data, size);
    }
    if (!v) {
        if (!r->free_val && r->vals.count >= MAX_VALUES) {
            free(copy);
            return WIN_STATUS_NO_MEMORY;
        }
        wchar_t* nm = wdupn(name, len);
        if (!nm) {
            free(copy);
            return WIN_STATUS_NO_MEMORY;
        }
        u32 id;
        RegVal* nv;
        if (r->free_val) {
            id = r->free_val;
            nv = &r->vals.data[id - 1];
            r->free_val = nv->next;
            *nv = {};
        } else {
            nv = vec_push(&r->vals);
            if (!nv) {
                free(nm);
                free(copy);
                return WIN_STATUS_NO_MEMORY;
            }
            id = r->vals.count;
        }
        nv->key = key;
        nv->name = nm;
        nv->name_len = len;
        nv->live = 1;
        // append (enumeration order = insertion order)
        u32* link = &r->keys.data[key].first_value;
        while (*link) link = &r->vals.data[*link - 1].next;
        *link = id;
        v = &r->vals.data[id - 1];
    } else {
        free(v->data);
    }
    v->type = type;
    v->data = copy;
    v->size = size;
    r->bytes = r->bytes - old + add;
    r->keys.data[key].last_write = r->now;
    log_op(r, WIN_REG_OP_SET_VALUE, key, name, len, type, data, size);
    return WIN_STATUS_SUCCESS;
}

u32 win_reg_delete_value(WinReg* r, u32 key, const wchar_t* name, u32 len) {
    if (!r || !key_at(r, key)) return WIN_STATUS_KEY_DELETED;
    u32 prev = 0;
    RegVal* v = find_val(r, key, name, len, &prev);
    if (!v) return WIN_STATUS_OBJECT_NAME_NOT_FOUND;
    const u32 id = (u32)(v - r->vals.data) + 1;
    if (prev)
        r->vals.data[prev - 1].next = v->next;
    else
        r->keys.data[key].first_value = v->next;
    const u64 used = (u64)v->size + (u64)(v->name_len + 1) * sizeof(wchar_t);
    r->bytes = r->bytes >= used ? r->bytes - used : 0;
    log_op(r, WIN_REG_OP_DELETE_VALUE, key, name, len, 0, nullptr, 0);
    free(v->name);
    free(v->data);
    *v = {};
    v->next = r->free_val;
    r->free_val = id;
    r->keys.data[key].last_write = r->now;
    return WIN_STATUS_SUCCESS;
}

u32 win_reg_delete_key(WinReg* r, u32 key) {
    if (!r || key <= 1) return WIN_STATUS_ACCESS_DENIED;
    RegKey* k = key_at(r, key);
    if (!k) return WIN_STATUS_KEY_DELETED;
    if (k->child) return WIN_STATUS_CANNOT_DELETE;
    for (u32 vid = k->first_value; vid;) {
        RegVal* v = &r->vals.data[vid - 1];
        const u32 next = v->next;
        const u64 used = (u64)v->size + (u64)(v->name_len + 1) * sizeof(wchar_t);
        r->bytes = r->bytes >= used ? r->bytes - used : 0;
        free(v->name);
        free(v->data);
        *v = {};
        v->next = r->free_val;
        r->free_val = vid;
        vid = next;
    }
    k->first_value = 0;
    log_op(r, WIN_REG_OP_DELETE_KEY, key, nullptr, 0, 0, nullptr, 0);
    const u32 parent = k->parent;
    u32* link = &r->keys.data[parent].child;
    while (*link && *link != key) link = &r->keys.data[*link].next;
    if (*link) *link = r->keys.data[key].next;
    k = &r->keys.data[key];
    k->deleted = 1;
    k->next = 0;
    return WIN_STATUS_SUCCESS;
}

u32 win_reg_enum_key(WinReg* r, u32 key, u32 index, wchar_t* name, u32 cap, u32* len) {
    if (!r || !key_at(r, key)) return WIN_STATUS_KEY_DELETED;
    u32 c = r->keys.data[key].child;
    for (u32 i = 0; c && i < index; ++i) c = r->keys.data[c].next;
    if (!c) return WIN_STATUS_NO_MORE_ENTRIES;
    const RegKey* k = &r->keys.data[c];
    if (len) *len = k->name_len;
    if (name && cap) {
        const u32 n = k->name_len < cap - 1 ? k->name_len : cap - 1;
        memcpy(name, k->name, n * 2);
        name[n] = 0;
    }
    return WIN_STATUS_SUCCESS;
}

u32 win_reg_enum_value(WinReg* r, u32 key, u32 index, wchar_t* name, u32 cap, u32* len, u32* type, void* data,
                       u32 data_cap, u32* size) {
    if (!r || !key_at(r, key)) return WIN_STATUS_KEY_DELETED;
    u32 v = r->keys.data[key].first_value;
    for (u32 i = 0; v && i < index; ++i) v = r->vals.data[v - 1].next;
    if (!v) return WIN_STATUS_NO_MORE_ENTRIES;
    const RegVal* x = &r->vals.data[v - 1];
    if (len) *len = x->name_len;
    if (name && cap) {
        const u32 n = x->name_len < cap - 1 ? x->name_len : cap - 1;
        memcpy(name, x->name, n * 2);
        name[n] = 0;
    }
    if (type) *type = x->type;
    if (size) *size = x->size;
    if (data && x->size) {
        if (data_cap < x->size) return WIN_STATUS_BUFFER_OVERFLOW;
        memcpy(data, x->data, x->size);
    }
    return WIN_STATUS_SUCCESS;
}

u32 win_reg_key_info(WinReg* r, u32 key, WinRegKeyInfo* out) {
    memset(out, 0, sizeof(*out));
    if (!r || !key || key >= r->keys.count) return WIN_STATUS_INVALID_HANDLE;
    const RegKey* k = &r->keys.data[key];
    out->deleted = k->deleted;
    if (k->deleted) return WIN_STATUS_KEY_DELETED;
    out->last_write = k->last_write;
    out->name_len = k->name_len;
    for (u32 c = k->child; c; c = r->keys.data[c].next) {
        ++out->subkeys;
        if (r->keys.data[c].name_len * 2 > out->max_name) out->max_name = r->keys.data[c].name_len * 2;
    }
    for (u32 v = k->first_value; v; v = r->vals.data[v - 1].next) {
        const RegVal* x = &r->vals.data[v - 1];
        ++out->values;
        if (x->name_len * 2 > out->max_value_name) out->max_value_name = x->name_len * 2;
        if (x->size > out->max_value_data) out->max_value_data = x->size;
    }
    return WIN_STATUS_SUCCESS;
}

u32 win_reg_key_name(const WinReg* r, u32 key, wchar_t* out, u32 cap) {
    if (!r || !key || key >= r->keys.count || !cap) return 0;
    const RegKey* k = &r->keys.data[key];
    if (k->name_len + 1 > cap) return 0;
    memcpy(out, k->name, k->name_len * 2);
    out[k->name_len] = 0;
    return k->name_len;
}

u32 win_reg_key_path(const WinReg* r, u32 key, wchar_t* out, u32 cap) {
    if (!r || !key || key >= r->keys.count || !cap) return 0;
    u32 chain[128];
    u32 depth = 0;
    for (u32 c = key; c; c = r->keys.data[c].parent) {
        if (depth >= ARRAY_COUNT(chain)) return 0;
        chain[depth++] = c;
    }
    u32 len = 0;
    for (u32 i = depth; i-- > 0;) {
        const RegKey* k = &r->keys.data[chain[i]];
        if (len + 1 + k->name_len + 1 > cap) return 0;
        out[len++] = '\\';
        // the predefined top levels print upper-case as the kernel names them (\REGISTRY\MACHINE)
        for (u32 j = 0; j < k->name_len; ++j) out[len++] = depth - i <= 2 ? up(k->name[j]) : k->name[j];
    }
    out[len] = 0;
    return len;
}

u32 win_reg_changed_count(const WinReg* r) { return r ? r->log.count : 0; }

bool win_reg_changed_at(const WinReg* r, u32 i, WinRegChange* out) {
    if (!r || i >= r->log.count) return false;
    memset(out, 0, sizeof(*out));
    const RegLog* l = &r->log.data[i];
    out->op = l->op;
    out->type = l->type;
    out->size = l->size;
    memcpy(out->head, l->head, sizeof(out->head));
    win_reg_key_path(r, l->key, out->key, ARRAY_COUNT(out->key));
    if (l->value) wcsncpy_s(out->value, ARRAY_COUNT(out->value), l->value, _TRUNCATE);
    return true;
}

// ---- text seed ----

namespace {

struct SeedBuf {
    u8 data[8192];
    u32 size;
    bool put(const void* p, u32 n) {
        if (size + n > sizeof(data)) return false;
        memcpy(data + size, p, n);
        size += n;
        return true;
    }
    bool put_w(wchar_t c) { return put(&c, 2); }
};

const char* skip_ws(const char* s, const char* e) {
    while (s < e && (*s == ' ' || *s == '\t')) ++s;
    return s;
}

// "text" with \\ and \" escapes, appended as UTF-16 (ASCII / Latin-1 input) plus a NUL.
const char* parse_str(const char* s, const char* e, SeedBuf* b) {
    if (s >= e || *s != '"') return nullptr;
    ++s;
    while (s < e && *s != '"') {
        char c = *s++;
        if (c == '\\' && s < e) c = *s++;
        if (!b->put_w((wchar_t)(u8)c)) return nullptr;
    }
    if (s >= e) return nullptr;
    if (!b->put_w(0)) return nullptr;
    return s + 1;
}

bool parse_num(const char* s, const char* e, u64* out) {
    s = skip_ws(s, e);
    const bool hex = e - s > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X');
    if (hex) s += 2;
    u64 v = 0;
    bool any = false;
    for (; s < e && *s != ' ' && *s != '\r'; ++s) {
        u32 d;
        if (*s >= '0' && *s <= '9') d = (u32)(*s - '0');
        else if (hex && *s >= 'a' && *s <= 'f') d = (u32)(*s - 'a' + 10);
        else if (hex && *s >= 'A' && *s <= 'F') d = (u32)(*s - 'A' + 10);
        else return false;
        v = v * (hex ? 16 : 10) + d;
        any = true;
    }
    *out = v;
    return any;
}

bool starts(const char* s, const char* e, const char* pre) {
    const size_t n = strlen(pre);
    return (size_t)(e - s) >= n && !memcmp(s, pre, n);
}

}  // namespace

bool win_reg_load_text(WinReg* r, const char* text, u32* bad_line) {
    if (!r || !text) return false;
    r->seeding = true;
    u32 key = 0;
    u32 line_no = 0;
    bool ok = true;
    const char* s = text;
    while (*s && ok) {
        const char* e = s;
        while (*e && *e != '\n') ++e;
        const char* next = *e ? e + 1 : e;
        ++line_no;
        const char* end = e;
        while (end > s && (end[-1] == '\r' || end[-1] == ' ' || end[-1] == '\t')) --end;
        const char* p = skip_ws(s, end);
        if (p < end && *p != ';') {
            if (*p == '[') {
                if (end[-1] != ']') {
                    ok = false;
                    break;
                }
                wchar_t path[1024];
                u32 n = 0;
                for (const char* q = p + 1; q < end - 1 && n < ARRAY_COUNT(path) - 1; ++q) path[n++] = (wchar_t)(u8)*q;
                // creates every level (the seed writes full paths)
                key = 0;
                u32 i = 0;
                u32 cur = 0;
                while (i < n && ok) {
                    u32 j = i + 1;
                    while (j < n && path[j] != '\\') ++j;
                    bool created;
                    if (win_reg_open(r, cur, cur ? path + i + 1 : path, cur ? j - i - 1 : j, true, &cur, &created)) ok = false;
                    i = j;
                }
                key = cur;
                if (!key) ok = false;
            } else {
                if (!key) {
                    ok = false;
                    break;
                }
                SeedBuf name = {};
                if (*p == '@') {
                    ++p;
                    name.put_w(0);
                } else {
                    p = parse_str(p, end, &name);
                    if (!p) {
                        ok = false;
                        break;
                    }
                }
                p = skip_ws(p, end);
                if (p >= end || *p != '=') {
                    ok = false;
                    break;
                }
                p = skip_ws(p + 1, end);
                SeedBuf data = {};
                u32 type = WIN_REG_SZ;
                if (*p == '"') {
                    ok = parse_str(p, end, &data) != nullptr;
                } else if (starts(p, end, "expand:")) {
                    type = WIN_REG_EXPAND_SZ;
                    ok = parse_str(p + 7, end, &data) != nullptr;
                } else if (starts(p, end, "multi:")) {
                    type = WIN_REG_MULTI_SZ;
                    p += 6;
                    while (ok && p < end) {
                        p = parse_str(skip_ws(p, end), end, &data);
                        if (!p) ok = false;
                        else {
                            p = skip_ws(p, end);
                            if (p < end && *p == ',') ++p;
                        }
                    }
                    ok = ok && data.put_w(0);
                } else if (starts(p, end, "dword:")) {
                    type = WIN_REG_DWORD;
                    u64 v;
                    ok = parse_num(p + 6, end, &v);
                    const u32 d = (u32)v;
                    data.put(&d, 4);
                } else if (starts(p, end, "qword:")) {
                    type = WIN_REG_QWORD;
                    u64 v;
                    ok = parse_num(p + 6, end, &v);
                    data.put(&v, 8);
                } else if (starts(p, end, "hex:")) {
                    type = WIN_REG_BINARY;
                    p += 4;
                    while (ok && p < end) {
                        p = skip_ws(p, end);
                        const char* q = p;
                        while (q < end && *q != ',') ++q;
                        u64 v;
                        char tmp[8] = "0x";
                        const u32 n = (u32)(q - p);
                        if (n == 0 || n > 2) {
                            ok = false;
                            break;
                        }
                        memcpy(tmp + 2, p, n);
                        ok = parse_num(tmp, tmp + 2 + n, &v);
                        const u8 byte = (u8)v;
                        data.put(&byte, 1);
                        p = q < end ? q + 1 : q;
                    }
                } else {
                    ok = false;
                }
                if (ok) {
                    const u32 nlen = name.size / 2 - 1;
                    ok = win_reg_set_value(r, key, (const wchar_t*)name.data, nlen, type, data.data, data.size) == 0;
                }
            }
        }
        s = next;
    }
    r->seeding = false;
    if (!ok && bad_line) *bad_line = line_no;
    return ok;
}
