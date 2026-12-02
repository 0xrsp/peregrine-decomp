// PyInstaller PYZ archives (CT_PYZ, docs/MANAGED.md §3.8): "PYZ\0" + pyc magic + big-endian TOC offset, entries =
// zlib'd header-less marshal data (code objects), TOC = marshal'd list of (name, (typecode, offset, length)) (older
// archives: a dict, ispkg instead of the typecode). PyInstaller < 6 with --key stores every entry as a 16-byte IV +
// AES ciphertext of the zlib stream; the key lives in the enclosing CArchive (wrap_pyinstaller.cpp), which hands out
// a decrypted copy of the archive (pyz_repack_decrypted) so members open like any other PYZ.
#include "fmt/python/wrap.h"
#include "core/arena.h"
#include "core/bcrypt_util.h"
#include "core/decompress.h"
#include <stdio.h>
#include <string.h>

static u32 rd_be32(const u8* p) { return (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3]; }
static void wr_be32(u8* p, u32 v) { p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v; }
static void wr_le32(u8* p, u32 v) { memcpy(p, &v, 4); }

static constexpr u32 PYZ_HEADER = 12;
static constexpr u32 PYZ_MAX_ENTRIES = 1u << 20;

bool pyz_detect(const u8* d, u64 n) {
    if (n < PYZ_HEADER || memcmp(d, "PYZ\0", 4) || d[6] != '\r' || d[7] != '\n') return false;
    const u32 toc = rd_be32(d + 8);
    return toc >= PYZ_HEADER && toc < n;
}

static bool zlib_head(const u8* p, u64 n) { return n >= 2 && (p[0] & 0x0F) == 8 && ((p[0] << 8) | p[1]) % 31 == 0; }

static bool int_of(const PyiObj* o, u32* v) {
    if (!o || (o->kind != PYO_INT && o->kind != PYO_BOOL) || o->i < 0 || o->i > 0xFFFFFFFFll) return false;
    *v = (u32)o->i;
    return true;
}

// One TOC row: name + (typecode, offset, length).
static bool toc_row(const PyiObj* name, const PyiObj* val, Arena* arena, PyzEntry* e) {
    if (!name || !val || (val->kind != PYO_TUPLE && val->kind != PYO_LIST) || val->count < 3) return false;
    u32 tc, off, len;
    if (!int_of(val->items[0], &tc) || !int_of(val->items[1], &off) || !int_of(val->items[2], &len) || tc > 255) return false;
    if (!(e->name = pyi_obj_cstr(name, arena))) return false;
    e->typecode = (u8)tc;
    e->offset = off;
    e->length = len;
    return true;
}

bool pyz_parse(const u8* d, u64 n, Arena* arena, PyzToc* out) {
    *out = {};
    if (!pyz_detect(d, n)) return false;
    memcpy(out->magic4, d + 4, 4);
    const u16 magic = (u16)(d[4] | d[5] << 8);
    if (!pyi_ver_of_magic(magic, &out->py))
        snprintf(out->warnings, sizeof(out->warnings), "unknown pyc magic %u (modified Python?)", magic);
    const u32 toc = rd_be32(d + 8);
    // The TOC holds no code objects, so the layout version only matters for Python 2 strings.
    const PyiVer mv = out->py.major ? out->py : PyiVer{ 3, 10 };
    const PyiObj* t = pyi_marshal_read(d + toc, n - toc, mv, arena, nullptr);
    if (!t) return false;
    const bool dict = t->kind == PYO_DICT;
    if (!dict && t->kind != PYO_LIST && t->kind != PYO_TUPLE) return false;
    const u32 rows = dict ? t->count / 2 : t->count;
    if (rows > PYZ_MAX_ENTRIES) return false;
    out->entries = arena_push_array<PyzEntry>(arena, rows ? rows : 1);
    if (!out->entries) return false;
    u32 bad = 0;
    for (u32 i = 0; i < rows; ++i) {
        const PyiObj* name = dict ? t->items[2 * i] : nullptr;
        const PyiObj* val = dict ? t->items[2 * i + 1] : nullptr;
        if (!dict) {
            const PyiObj* row = t->items[i];
            if (!row || (row->kind != PYO_TUPLE && row->kind != PYO_LIST) || row->count < 2) { ++bad; continue; }
            name = row->items[0];
            val = row->items[1];
        }
        PyzEntry e;
        if (!toc_row(name, val, arena, &e)) { ++bad; continue; }
        if ((u64)e.offset + e.length > n) { ++bad; continue; }
        out->entries[out->count++] = e;
    }
    if (bad && !out->warnings[0]) snprintf(out->warnings, sizeof(out->warnings), "%u malformed TOC entries skipped", bad);
    // Encrypted archives: the first entry with data doesn't start with a zlib header.
    for (u32 i = 0; i < out->count; ++i) {
        const PyzEntry& e = out->entries[i];
        if (e.typecode == PYZ_NSPKG || e.length < 2) continue;
        out->encrypted = !zlib_head(d + e.offset, e.length) && e.length > 16;
        break;
    }
    return true;
}

// ---- key + decryption ----

namespace {
struct KeyTry {
    const u8* iv; const u8* ct; u64 ct_len;
};
}  // namespace

// The `--key` string as the bootloader uses it: first 16 characters, or str.zfill(16) when shorter.
static void normalize_key(const char* s, u32 len, u8 out[16]) {
    if (len >= 16) {
        memcpy(out, s, 16);
        return;
    }
    const u32 pad = 16 - len;
    const u32 sign = len && (s[0] == '+' || s[0] == '-') ? 1 : 0;     // zfill keeps a sign first
    u32 k = 0;
    if (sign) out[k++] = (u8)s[0];
    for (u32 i = 0; i < pad; ++i) out[k++] = '0';
    memcpy(out + k, s + sign, len - sign);
}

// The whole (smallest) entry must decrypt to a complete zlib stream with a matching Adler-32: no false positives.
static bool key_works(const u8 key[16], u8 mode, const KeyTry* t, Arena* arena) {
    u8* buf = (u8*)arena_push(arena, t->ct_len ? t->ct_len : 1);
    if (!buf || !bcr_aes_decrypt(mode, key, 16, t->iv, t->ct, t->ct_len, buf) || !zlib_head(buf, t->ct_len)) return false;
    DecBuf b = {};
    const bool ok = zlib_decode(buf, t->ct_len, 64 * MiB, &b) == DEC_OK;
    dec_free(&b);
    return ok;
}

static bool try_candidate(const char* s, u32 len, const KeyTry* t, Arena* arena, PyiKey* key) {
    if (!len || len > 64) return false;
    for (u32 i = 0; i < len; ++i)
        if ((u8)s[i] < 0x20 || (u8)s[i] > 0x7E) return false;
    u8 k[16];
    normalize_key(s, len, k);
    static const u8 modes[] = { BCR_AES_CTR, BCR_AES_CFB8 };
    for (u8 mode : modes)
        if (key_works(k, mode, t, arena)) {
            memcpy(key->key, k, 16);
            key->mode = mode;
            snprintf(key->text, sizeof(key->text), "%.*s", (int)(len < 39 ? len : 39), s);
            key->set = true;
            return true;
        }
    return false;
}

bool pyi_find_key(const u8* code, u64 n, PyiVer ver, const u8* pyz, u64 pyz_n, const PyzToc* toc, Arena* arena, PyiKey* key) {
    *key = {};
    KeyTry t = {};
    for (u32 i = 0; i < toc->count; ++i) {      // the smallest entry: each candidate decrypts and inflates it whole
        const PyzEntry& e = toc->entries[i];
        if (e.typecode == PYZ_NSPKG || e.length < 18 || e.length > 1 * MiB || (u64)e.offset + e.length > pyz_n) continue;
        if (t.iv && e.length - 16 >= t.ct_len) continue;
        t.iv = pyz + e.offset;
        t.ct = t.iv + 16;
        t.ct_len = e.length - 16;
    }
    if (!t.iv) return false;
    // The key module is `key = '<string>'`: its constants. Fall back to every short string in the stream when the
    // code object can't be parsed (unknown layout).
    const PyiObj* o = ver.major ? pyi_marshal_read(code, n, ver, arena, nullptr) : nullptr;
    if (o && o->kind == PYO_CODE && o->code->consts) {
        const PyiObj* c = o->code->consts;
        for (u32 i = 0; i < c->count; ++i) {
            const char* s;
            u32 len;
            if (pyi_obj_text(c->items[i], &s, &len) && try_candidate(s, len, &t, arena, key)) return true;
        }
    }
    u32 tried = 0;
    for (u64 p = 0; p + 2 <= n; ++p) {
        const u8 ty = code[p] & 0x7F;
        u64 len = 0, hdr = 0;
        if (ty == 'z' || ty == 'Z') { len = code[p + 1]; hdr = 2; }
        else if ((ty == 'a' || ty == 'A' || ty == 'u' || ty == 's' || ty == 't') && p + 5 <= n) { memcpy(&len, code + p + 1, 4); len &= 0xFFFFFFFFull; hdr = 5; }
        else continue;
        if (!len || len > 64 || p + hdr + len > n) continue;
        if (++tried > 256) break;
        if (try_candidate((const char*)code + p + hdr, (u32)len, &t, arena, key)) return true;
    }
    return false;
}

static u32 marshal_str_size(const char* s) { return 5 + (u32)strlen(s); }

bool pyz_repack_decrypted(const u8* pyz, u64 n, const PyzToc* toc, const PyiKey* key, Arena* arena, const u8** out,
                          u64* out_size) {
    if (!key->set) return false;
    u64 data = 0, toc_size = 5;
    for (u32 i = 0; i < toc->count; ++i) {
        const PyzEntry& e = toc->entries[i];
        data += e.length > 16 ? e.length - 16 : e.length;
        toc_size += 5 + marshal_str_size(e.name) + 5 + 3 * 5;
    }
    const u64 total = PYZ_HEADER + data + toc_size;
    if (total > 0x7FFFFFF0ull || ct_budget_cap(total) < total) return false;
    u8* p = (u8*)arena_push(arena, total);
    if (!p) return false;
    memcpy(p, "PYZ\0", 4);
    memcpy(p + 4, toc->magic4, 4);
    u64 at = PYZ_HEADER;
    u32* offs = arena_push_array<u32>(arena, toc->count ? toc->count : 1);
    u32* lens = arena_push_array<u32>(arena, toc->count ? toc->count : 1);
    if (!offs || !lens) return false;
    for (u32 i = 0; i < toc->count; ++i) {
        const PyzEntry& e = toc->entries[i];
        offs[i] = (u32)at;
        const u8* src = pyz + e.offset;
        if (e.length > 16 && (u64)e.offset + e.length <= n &&
            bcr_aes_decrypt(key->mode, key->key, 16, src, src + 16, e.length - 16, p + at)) {
            lens[i] = e.length - 16;
        } else {                                // no data (namespace package) or not decryptable: keep as is
            const u32 len = e.length > 16 ? e.length - 16 : e.length;
            if ((u64)e.offset + len <= n) memcpy(p + at, src, len);
            lens[i] = len;
        }
        at += lens[i];
    }
    wr_be32(p + 8, (u32)at);
    // TOC: [ (name, (typecode, offset, length)) ... ] with 4-byte lengths everywhere (valid for every marshal version).
    const bool py2 = toc->py.major == 2;
    p[at++] = '[';
    wr_le32(p + at, toc->count);
    at += 4;
    for (u32 i = 0; i < toc->count; ++i) {
        const PyzEntry& e = toc->entries[i];
        p[at++] = '(';
        wr_le32(p + at, 2);
        at += 4;
        const u32 len = (u32)strlen(e.name);
        p[at++] = py2 ? 's' : 'u';
        wr_le32(p + at, len);
        at += 4;
        memcpy(p + at, e.name, len);
        at += len;
        p[at++] = '(';
        wr_le32(p + at, 3);
        at += 4;
        const u32 vals[3] = { e.typecode, offs[i], lens[i] };
        for (u32 v : vals) {
            p[at++] = 'i';
            wr_le32(p + at, v);
            at += 4;
        }
    }
    *out = p;
    *out_size = at;
    return ct_budget_charge(at, n);
}

// ---- the CT_PYZ container ----

namespace {
struct PyzState {
    PyiWrapInfo info;
    PyzToc toc;
};
}  // namespace

// "a.b.c" -> "a/b/c.pyc", packages -> "a/b/__init__.pyc", namespace packages -> "a/b/".
static const char* member_path(const PyzEntry& e, Arena* arena) {
    const u64 len = strlen(e.name);
    char* p = (char*)arena_push(arena, len + 16, 1);
    if (!p) return nullptr;
    for (u64 i = 0; i < len; ++i) p[i] = e.typecode == PYZ_DATA ? e.name[i] : (e.name[i] == '.' ? '/' : e.name[i]);
    const char* suffix = e.typecode == PYZ_PKG ? "/__init__.pyc" : e.typecode == PYZ_NSPKG ? "/" : e.typecode == PYZ_DATA ? "" : ".pyc";
    memcpy(p + len, suffix, strlen(suffix) + 1);
    return p;
}

static bool pyz_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    PyzState* st = arena_push_array<PyzState>(arena, 1);
    if (!st) { snprintf(err, err_cap, "out of memory"); return false; }
    if (!pyz_parse(d, n, arena, &st->toc)) { snprintf(err, err_cap, "PYZ: TOC can't be read"); return false; }
    st->info.wrap = PYW_PYZ;
    st->info.py = st->toc.py;
    st->info.py_source = "PYZ magic";
    out->user = st;
    const PyzToc& t = st->toc;
    out->entries = arena_push_array<ContainerEntry>(arena, t.count ? t.count : 1);
    if (!out->entries) { snprintf(err, err_cap, "out of memory"); return false; }
    // Bytecode members are recognised once (all entries are code objects of the same Python).
    u8 code_flag = 0;
    if (!t.encrypted && t.py.major)
        for (u32 i = 0; i < t.count && !code_flag; ++i) {
            const PyzEntry& e = t.entries[i];
            if (e.typecode != PYZ_MODULE && e.typecode != PYZ_PKG) continue;
            u8 buf[272];
            const u32 h = pyi_pyc_header_size(t.py);
            memset(buf, 0, h);
            memcpy(buf, t.magic4, 4);
            const u32 got = pyi_zlib_peek(d + e.offset, e.length, buf + h, sizeof(buf) - h);
            if (!got) break;
            code_flag = pyi_classify(buf, h + got) & CE_VM;
        }
    for (u32 i = 0; i < t.count; ++i) {
        const PyzEntry& pe = t.entries[i];
        ContainerEntry& e = out->entries[out->count];
        if (!(e.path = member_path(pe, arena))) continue;
        e.label = pe.name;
        e.offset = pe.offset;
        e.packed = pe.length;
        e.parent = CE_NONE;
        e.method = pe.typecode;
        if (pe.typecode == PYZ_NSPKG) e.flags |= CE_DIR;
        else if (t.encrypted) e.flags |= CE_ENCRYPTED;
        else if (pe.typecode == PYZ_MODULE || pe.typecode == PYZ_PKG) e.flags |= code_flag;
        for (const char* c = e.path; *c; ++c) e.depth += *c == '/' && c[1];
        ++out->count;
    }
    char v[16];
    snprintf(out->version, sizeof(out->version), "(Python %s)%s", pyi_ver_text(t.py, v, sizeof(v)), t.encrypted ? ", encrypted" : "");
    if (t.warnings[0]) snprintf(out->warnings, sizeof(out->warnings), "%s", t.warnings);
    if (t.encrypted)
        snprintf(out->warnings + strlen(out->warnings), sizeof(out->warnings) - strlen(out->warnings),
                 "%sentries are AES-encrypted (key not available outside the PyInstaller archive)", out->warnings[0] ? "; " : "");
    return true;
}

static bool pyz_extract(const ContainerList* l, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err,
                        u32 err_cap) {
    const ContainerEntry& e = l->entries[index];
    const PyzState* st = (const PyzState*)l->user;
    if (e.flags & CE_ENCRYPTED) { snprintf(err, err_cap, "%s is encrypted", e.path); return false; }
    if (e.offset > l->src_size || e.packed > l->src_size - e.offset) { snprintf(err, err_cap, "%s: outside the archive", e.path); return false; }
    const bool code = e.method == PYZ_MODULE || e.method == PYZ_PKG;
    const u32 h = code && st ? pyi_pyc_header_size(st->toc.py) : 0;
    const u8* data;
    u64 n;
    if (!pyi_zlib(l->src + e.offset, e.packed, cap > h ? cap - h : 0, arena, &data, &n)) {
        snprintf(err, err_cap, "%s: corrupt zlib data", e.path);
        return false;
    }
    if (!code || !st) {
        *out = data;
        *out_size = n;
        return true;
    }
    if (!pyi_make_pyc(arena, st->toc.magic4, st->toc.py, data, n, out, out_size)) { snprintf(err, err_cap, "out of memory"); return false; }
    return true;
}

static const CtFormatDesc s_ct_pyz = { CT_PYZ, "PYZ", CTW_FILE, false, pyz_detect, nullptr, pyz_list, pyz_extract };
CT_REGISTER(s_ct_pyz);
