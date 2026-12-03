// Shared pieces of the Python wrappers (fmt/python/wrap.h): version / magic tables, pyc headers, library-name
// parsing, a bounded marshal reader, zlib and classification helpers.
#include "fmt/python/wrap.h"
#include "fmt/vm/vm_format.h"
#include "core/arena.h"
#include "core/decompress.h"
#include <stdio.h>
#include <string.h>

// ---- versions ----

namespace {
struct MagicRange {
    u16 first, last;            // magic numbers of a version's alphas / betas / RCs / finals
    u16 final_magic;            // the release's magic (what a rebuilt header uses)
    u8 major, minor;
};
// From CPython's importlib/_bootstrap_external.py magic-number history (3.5.3+ uses 3351, 3.14.0 3627).
const MagicRange s_magics[] = {
    { 62041, 62061, 62061, 2, 4 }, { 62071, 62131, 62131, 2, 5 }, { 62151, 62161, 62161, 2, 6 }, { 62171, 62211, 62211, 2, 7 },
    { 3000, 3131, 3131, 3, 0 },    { 3141, 3151, 3151, 3, 1 },    { 3160, 3180, 3180, 3, 2 },
    { 3190, 3230, 3230, 3, 3 },    { 3250, 3310, 3310, 3, 4 },    { 3320, 3351, 3351, 3, 5 },
    { 3360, 3379, 3379, 3, 6 },    { 3390, 3394, 3394, 3, 7 },    { 3400, 3413, 3413, 3, 8 },
    { 3420, 3425, 3425, 3, 9 },    { 3430, 3439, 3439, 3, 10 },   { 3450, 3495, 3495, 3, 11 },
    { 3500, 3531, 3531, 3, 12 },   { 3550, 3571, 3571, 3, 13 },   { 3600, 3627, 3627, 3, 14 },
    { 3650, 3699, 3666, 3, 15 },
};
}  // namespace

u16 pyi_magic_of(PyiVer v) {
    for (const MagicRange& m : s_magics)
        if (m.major == v.major && m.minor == v.minor) return m.final_magic;
    return 0;
}

bool pyi_ver_of_magic(u16 magic, PyiVer* v) {
    for (const MagicRange& m : s_magics)
        if (magic >= m.first && magic <= m.last) {
            *v = { m.major, m.minor };
            return true;
        }
    return false;
}

void pyi_magic_bytes(u16 magic, u8 out[4]) {
    out[0] = (u8)magic;
    out[1] = (u8)(magic >> 8);
    out[2] = '\r';
    out[3] = '\n';
}

u32 pyi_pyc_header_size(PyiVer v) {
    if (!v.major) return 16;                    // unknown (modified magic): assume a current Python
    if (v.major > 3 || (v.major == 3 && v.minor >= 7)) return 16;
    if (v.major == 3 && v.minor >= 3) return 12;
    return 8;
}

bool pyi_make_pyc(Arena* arena, const u8 magic4[4], PyiVer v, const u8* code, u64 n, const u8** out, u64* out_size) {
    const u32 h = pyi_pyc_header_size(v);
    u8* p = (u8*)arena_push(arena, h + n + 1);
    if (!p) return false;
    memcpy(p, magic4, 4);                       // flags / mtime / source size stay zero
    if (n) memcpy(p + h, code, n);
    *out = p;
    *out_size = h + n;
    return true;
}

static bool is_digit(u8 c) { return c >= '0' && c <= '9'; }
static u8 lower(u8 c) { return c >= 'A' && c <= 'Z' ? (u8)(c + 32) : c; }

bool pyi_ver_of_libname(const char* s, u32 len, PyiVer* v) {
    u32 i = 0;
    if (len >= 3 && !_strnicmp(s, "lib", 3)) i = 3;
    if (len < i + 7 || _strnicmp(s + i, "python", 6)) return false;
    i += 6;
    const u8* p = (const u8*)s;
    if (i >= len || !is_digit(p[i])) return false;
    const u8 major = (u8)(p[i] - '0');
    if (major != 2 && major != 3) return false;
    ++i;
    if (i < len && p[i] == '.') ++i;            // libpython3.12 / python3.12
    if (i >= len || !is_digit(p[i])) return false;
    u32 minor = 0, digits = 0;
    while (i < len && is_digit(p[i]) && digits < 3) minor = minor * 10 + (p[i++] - '0'), ++digits;
    if (i < len && is_digit(p[i])) return false;
    if (minor > 30) return false;
    // Must end the token: ".dll", "_d.dll", ".so", "m", "t" (free-threaded) or a non-name character.
    if (i < len) {
        const u8 c = lower(p[i]);
        const bool ok = c == '.' || c == '_' || c == 'm' || c == 't' || c == 0 || !((c >= 'a' && c <= 'z') || is_digit(c));
        if (!ok) return false;
    }
    *v = { major, (u8)minor };
    return true;
}

bool pyi_scan_libname(const u8* d, u64 n, PyiVer* v) {
    u32 counts[4][32] = {};
    u32 best = 0;
    PyiVer bv = {};
    for (u64 i = 0; i + 8 <= n; ++i) {
        if (lower(d[i]) != 'p' || lower(d[i + 1]) != 'y' || lower(d[i + 2]) != 't') continue;
        if (_strnicmp((const char*)d + i, "python", 6)) continue;
        u64 start = i >= 3 && !_strnicmp((const char*)d + i - 3, "lib", 3) ? i - 3 : i;
        if (start > 0) {                        // a whole token: not "cpython312" / "mypython3"
            const u8 c = lower(d[start - 1]);
            if ((c >= 'a' && c <= 'z') || is_digit(c)) continue;
        }
        const u32 len = (u32)(n - start < 32 ? n - start : 32);
        PyiVer x;
        if (!pyi_ver_of_libname((const char*)d + start, len, &x)) continue;
        // Only library names (with an extension) count: plain "python3" is an interpreter name.
        const u64 q = i + 6;
        u64 k = q;
        while (k < n && k - q < 8 && (is_digit(d[k]) || d[k] == '.')) ++k;
        if (k > q && d[k - 1] == '.') --k;      // "312.dll": the run took the extension's dot
        if (k < n && (lower(d[k]) == 'm' || lower(d[k]) == 't')) ++k;   // python313t.dll, libpython3.7m.so
        auto ext = [&](const char* e) { const u64 el = strlen(e); return n - k >= el && !_strnicmp((const char*)d + k, e, el); };
        if (!(ext(".dll") || ext("_d.dll") || ext(".so") || ext(".dylib"))) continue;
        const u32 c = ++counts[x.major & 3][x.minor & 31];
        if (c > best) { best = c; bv = x; }
    }
    if (!best) return false;
    *v = bv;
    return true;
}

bool pyi_ver_of_imports(const Image* img, PyiVer* v) {
    if (!img) return false;
    for (u32 i = 0; i < img->import_count; ++i) {
        const char* dll = img->imports[i].dll;
        if (dll && pyi_ver_of_libname(dll, (u32)strlen(dll), v)) return true;
    }
    return false;
}

const char* pyi_ver_text(PyiVer v, char* buf, u32 cap) {
    if (!v.major) snprintf(buf, cap, "?");
    else snprintf(buf, cap, "%u.%u", v.major, v.minor);
    return buf;
}

// ---- marshal ----

namespace {
constexpr u32 MSH_MAX_DEPTH = 200;
constexpr u32 MSH_MAX_OBJECTS = 1u << 22;
constexpr u8 FLAG_REF = 0x80;

struct MshReader {
    const u8* p; u64 n, pos;
    PyiVer v;
    Arena* arena;
    PyiObj** refs; u32 nrefs, cap_refs;
    PyiObj** interned; u32 ninterned, cap_interned;    // Python 2 't' strings ('R' refers to them)
    u32 objects;
    bool bad;
};

bool need(MshReader* r, u64 k) {
    if (r->bad || r->n - r->pos < k) { r->bad = true; return false; }
    return true;
}
u8 rd_u8(MshReader* r) { return need(r, 1) ? r->p[r->pos++] : 0; }
i32 rd_i32(MshReader* r) {
    if (!need(r, 4)) return 0;
    i32 x;
    memcpy(&x, r->p + r->pos, 4);
    r->pos += 4;
    return x;
}

bool push_ptr(Arena* a, PyiObj*** arr, u32* count, u32* cap, PyiObj* o) {
    if (*count == *cap) {
        const u32 nc = *cap ? *cap * 2 : 64;
        PyiObj** na = arena_push_array<PyiObj*>(a, nc);
        if (!na) return false;
        if (*count) memcpy(na, *arr, *count * sizeof(PyiObj*));
        *arr = na;
        *cap = nc;
    }
    (*arr)[(*count)++] = o;
    return true;
}

PyiObj* new_obj(MshReader* r, u8 kind) {
    if (++r->objects > MSH_MAX_OBJECTS) { r->bad = true; return nullptr; }
    PyiObj* o = arena_push_array<PyiObj>(r->arena, 1);
    if (!o) { r->bad = true; return nullptr; }
    o->kind = kind;
    return o;
}

PyiObj* rd_obj(MshReader* r, u32 depth);

// Bytes of a length-prefixed string (i32 or u8 length) as a PYO_STR / PYO_BYTES pointing into the input.
bool rd_bytes(MshReader* r, PyiObj* o, bool short_len) {
    const u64 len = short_len ? rd_u8(r) : (u64)(u32)rd_i32(r);
    if (r->bad || (!short_len && len > 0x7FFFFFFFull) || !need(r, len)) { r->bad = true; return false; }
    o->s = (const char*)r->p + r->pos;
    o->len = (u32)len;
    r->pos += len;
    return true;
}

// Sequence of `count` objects into o->items.
bool rd_items(MshReader* r, PyiObj* o, u64 count, u32 depth) {
    if (count > r->n - r->pos) { r->bad = true; return false; }     // every item takes at least one byte
    o->items = arena_push_array<PyiObj*>(r->arena, count ? count : 1);
    if (!o->items) { r->bad = true; return false; }
    for (u64 i = 0; i < count; ++i) {
        PyiObj* it = rd_obj(r, depth + 1);
        if (!it) return false;
        o->items[i] = it;
    }
    o->count = (u32)count;
    return true;
}

bool rd_code(MshReader* r, PyiObj* o, u32 depth) {
    PyiCode* c = arena_push_array<PyiCode>(r->arena, 1);
    if (!c) { r->bad = true; return false; }
    o->code = c;
    const PyiVer v = r->v;
    const bool py2 = v.major == 2;
    const bool v311 = v.major > 3 || (v.major == 3 && v.minor >= 11);
    const bool v38 = !v311 && v.major == 3 && v.minor >= 8;
    const u32 nints = py2 ? 4 : v38 ? 6 : 5;
    i32 ints[6] = {};
    for (u32 i = 0; i < nints; ++i) ints[i] = rd_i32(r);
    c->argcount = (u32)ints[0];
    c->flags = (u32)ints[nints - 1];
    auto obj = [&]() { return rd_obj(r, depth + 1); };
    if (!(c->code = obj()) || !(c->consts = obj()) || !(c->names = obj())) return false;
    if (v311) {
        if (!obj() || !obj()) return false;     // localsplusnames, localspluskinds
        if (!(c->filename = obj()) || !(c->name = obj()) || !(c->qualname = obj())) return false;
        c->firstlineno = (u32)rd_i32(r);
        if (!obj() || !obj()) return false;     // linetable, exceptiontable
    } else {
        if (!obj() || !obj() || !obj()) return false;   // varnames, freevars, cellvars
        if (!(c->filename = obj()) || !(c->name = obj())) return false;
        c->firstlineno = (u32)rd_i32(r);
        if (!obj()) return false;               // lnotab / linetable
    }
    return !r->bad;
}

PyiObj* rd_obj(MshReader* r, u32 depth) {
    if (depth > MSH_MAX_DEPTH) { r->bad = true; return nullptr; }
    const u8 code = rd_u8(r);
    if (r->bad) return nullptr;
    const u8 t = code & 0x7F;
    const bool is_singleton = t == '0' || t == 'N' || t == 'F' || t == 'T' || t == 'S' || t == '.' || t == 'r' || t == 'R';
    const bool flag = (code & FLAG_REF) != 0 && !is_singleton;
    u32 slot = 0xFFFFFFFFu;
    if (flag) {                                 // reserve the ref index before the children (CPython order)
        slot = r->nrefs;
        if (!push_ptr(r->arena, &r->refs, &r->nrefs, &r->cap_refs, nullptr)) { r->bad = true; return nullptr; }
    }
    PyiObj* o = nullptr;
    auto set_ref = [&]() { if (flag && o) r->refs[slot] = o; };
    const bool py2 = r->v.major == 2;
    const bool has_intern = py2 || (r->v.major == 3 && r->v.minor < 4);
    switch (t) {
        case '0': o = new_obj(r, PYO_NULL); break;
        case 'N': o = new_obj(r, PYO_NONE); break;
        case 'F': case 'T':
            if ((o = new_obj(r, PYO_BOOL))) o->i = t == 'T';
            break;
        case 'S': case '.': o = new_obj(r, PYO_OTHER); break;
        case 'i':
            if ((o = new_obj(r, PYO_INT))) o->i = rd_i32(r);
            break;
        case 'I': {                             // Python 2 int64
            if ((o = new_obj(r, PYO_INT)) && need(r, 8)) {
                memcpy(&o->i, r->p + r->pos, 8);
                r->pos += 8;
            }
            break;
        }
        case 'l': {                             // digits of 15 bits, sign in the count
            const i32 nd = rd_i32(r);
            const u64 ad = nd < 0 ? (u64)(-(i64)nd) : (u64)nd;
            if (r->bad || ad > (r->n - r->pos) / 2) { r->bad = true; break; }
            if (!(o = new_obj(r, ad <= 4 ? PYO_INT : PYO_OTHER))) break;
            u64 val = 0;
            for (u64 i = 0; i < ad; ++i) {
                const u16 dgt = (u16)(r->p[r->pos] | (r->p[r->pos + 1] << 8));
                r->pos += 2;
                if (i < 4) val |= (u64)(dgt & 0x7FFF) << (15 * i);
            }
            o->i = nd < 0 ? -(i64)val : (i64)val;
            break;
        }
        case 'f': {                             // text float
            const u8 len = rd_u8(r);
            if ((o = new_obj(r, PYO_FLOAT)) && need(r, len)) r->pos += len;
            break;
        }
        case 'x': {
            for (u32 k = 0; k < 2 && !r->bad; ++k) {
                const u8 len = rd_u8(r);
                if (need(r, len)) r->pos += len;
            }
            o = new_obj(r, PYO_COMPLEX);
            break;
        }
        case 'g':
            if ((o = new_obj(r, PYO_FLOAT)) && need(r, 8)) r->pos += 8;
            break;
        case 'y':
            if ((o = new_obj(r, PYO_COMPLEX)) && need(r, 16)) r->pos += 16;
            break;
        case 's':
            if ((o = new_obj(r, py2 ? PYO_STR : PYO_BYTES))) rd_bytes(r, o, false);
            break;
        case 't':
            if ((o = new_obj(r, PYO_STR)) && rd_bytes(r, o, false) && has_intern &&
                !push_ptr(r->arena, &r->interned, &r->ninterned, &r->cap_interned, o))
                r->bad = true;
            break;
        case 'u': case 'a': case 'A':
            if ((o = new_obj(r, PYO_STR))) rd_bytes(r, o, false);
            break;
        case 'z': case 'Z':
            if ((o = new_obj(r, PYO_STR))) rd_bytes(r, o, true);
            break;
        case 'R': {                             // Python 2: reference to an interned string
            const u32 idx = (u32)rd_i32(r);
            if (!r->bad && idx < r->ninterned) o = r->interned[idx];
            else r->bad = true;
            set_ref();
            return r->bad ? nullptr : o;
        }
        case 'r': {
            const u32 idx = (u32)rd_i32(r);
            if (r->bad || idx >= r->nrefs || !r->refs[idx]) { r->bad = true; return nullptr; }
            return r->refs[idx];
        }
        case '(': case '[': case '<': case '>': case ')': {
            const u8 kind = t == '[' ? PYO_LIST : t == '<' ? PYO_SET : t == '>' ? PYO_FROZENSET : PYO_TUPLE;
            const u64 count = t == ')' ? rd_u8(r) : (u64)(u32)rd_i32(r);
            if (r->bad || count > 0x7FFFFFFFull) { r->bad = true; break; }
            if (!(o = new_obj(r, kind))) break;
            set_ref();
            rd_items(r, o, count, depth);
            return r->bad ? nullptr : o;
        }
        case '{': {
            if (!(o = new_obj(r, PYO_DICT))) break;
            set_ref();
            PyiObj** items = nullptr;
            u32 n = 0, cap = 0;
            for (;;) {
                PyiObj* k = rd_obj(r, depth + 1);
                if (!k) break;
                if (k->kind == PYO_NULL) break;
                PyiObj* v = rd_obj(r, depth + 1);
                if (!v || !push_ptr(r->arena, &items, &n, &cap, k) || !push_ptr(r->arena, &items, &n, &cap, v)) {
                    r->bad = true;
                    break;
                }
            }
            o->items = items;
            o->count = n;
            return r->bad ? nullptr : o;
        }
        case ':': {                             // 3.14 slice
            if (!(o = new_obj(r, PYO_OTHER))) break;
            set_ref();
            for (u32 k = 0; k < 3 && !r->bad; ++k) rd_obj(r, depth + 1);
            return r->bad ? nullptr : o;
        }
        case 'c': {
            if (!(o = new_obj(r, PYO_CODE))) break;
            if (!rd_code(r, o, depth)) return nullptr;
            set_ref();
            return r->bad ? nullptr : o;
        }
        default: r->bad = true; break;
    }
    if (r->bad) return nullptr;
    set_ref();
    return o;
}
}  // namespace

PyiObj* pyi_marshal_read(const u8* p, u64 n, PyiVer ver, Arena* arena, u64* consumed) {
    MshReader r = {};
    r.p = p;
    r.n = n;
    r.v = ver;
    r.arena = arena;
    PyiObj* o = rd_obj(&r, 0);
    if (consumed) *consumed = r.pos;
    return r.bad ? nullptr : o;
}

bool pyi_obj_text(const PyiObj* o, const char** s, u32* len) {
    if (!o || (o->kind != PYO_STR && o->kind != PYO_BYTES)) return false;
    *s = o->s;
    *len = o->len;
    return true;
}

const char* pyi_obj_cstr(const PyiObj* o, Arena* arena) {
    const char* s;
    u32 len;
    if (!pyi_obj_text(o, &s, &len)) return nullptr;
    return arena_strdup(arena, s, len);
}

// ---- helpers ----

bool pyi_zlib(const u8* p, u64 n, u64 cap, Arena* arena, const u8** out, u64* out_size) {
    DecBuf b = {};
    const u8 st = zlib_decode(p, n, cap, &b);
    if (st != DEC_OK && st != DEC_LIMIT) {
        dec_free(&b);
        return false;
    }
    u8* q = (u8*)arena_push(arena, b.size ? b.size : 1);
    if (!q) { dec_free(&b); return false; }
    if (b.size) memcpy(q, b.data, b.size);
    *out = q;
    *out_size = b.size;
    dec_free(&b);
    return true;
}

u32 pyi_zlib_peek(const u8* p, u64 n, u8* out, u32 cap) {
    DecBuf b = {};
    const u8 st = zlib_decode(p, n, cap, &b);
    u32 got = 0;
    if ((st == DEC_OK || st == DEC_LIMIT) && b.size) {
        got = (u32)(b.size < cap ? b.size : cap);
        memcpy(out, b.data, got);
    }
    dec_free(&b);
    return got;
}

u8 pyi_classify(const u8* p, u64 n) {
    if (!n) return 0;
    if (vm_format_detect(p, n)) return CE_VM;
    if (container_detect(p, n) != CT_NONE) return CE_CONTAINER;
    const Format f = image_detect(p, n);
    return f == FMT_PE || f == FMT_ELF || f == FMT_MACHO || f == FMT_TE ? CE_IMAGE : 0;
}

bool pyi_dist_info(const char* path, char* name, u32 name_cap, char* version, u32 version_cap) {
    const char* p = path;
    while (*p) {
        const char* start = p;
        while (*p && *p != '/' && *p != '\\') ++p;
        const u32 len = (u32)(p - start);
        const u32 kd = 10, ke = 9;              // ".dist-info", ".egg-info"
        const bool dist = len > kd && !_strnicmp(start + len - kd, ".dist-info", kd);
        const bool egg = !dist && len > ke && !_strnicmp(start + len - ke, ".egg-info", ke);
        if (dist || egg) {
            const u32 stem = len - (dist ? kd : ke);
            // dist-info: "<name>-<version>" (name has no '-'); egg-info: "<name>-<version>[-pyX.Y]".
            u32 dash = 0;
            while (dash < stem && start[dash] != '-') ++dash;
            if (dash == 0 || dash >= stem) return false;
            u32 vend = stem;
            if (egg)
                for (u32 k = dash + 1; k + 3 < stem; ++k)
                    if (start[k] == '-' && start[k + 1] == 'p' && start[k + 2] == 'y') { vend = k; break; }
            snprintf(name, name_cap, "%.*s", (int)dash, start);
            snprintf(version, version_cap, "%.*s", (int)(vend - dash - 1), start + dash + 1);
            return true;
        }
        while (*p == '/' || *p == '\\') ++p;
    }
    return false;
}
