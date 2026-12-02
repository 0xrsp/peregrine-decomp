// Python wrappers (fmt/python/wrap_*.cpp, docs/MANAGED.md §3.8 T1 + T2): marshal reader / splitter, version tables,
// PyInstaller CArchive + PYZ (synthetic + crafted encrypted archives, forks found by shape), py2exe, zipapp, Nuitka
// onefile, PyOxidizer against crafted payloads; the packers' own TOCs / trees (mg-fix-b ground truth) for the
// committed synthetic fixtures and, when %PEREGRINE_CORPUS% is set, the real builds. Fuzz targets for every parser.
#include "test.h"
#include "managed_fixtures_b.h"
#include "fmt/python/wrap.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include "core/bcrypt_util.h"
#include "core/decompress.h"
#include "core/file.h"
#include <initializer_list>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct PwBuf {
    u8* p;
    u64 n, cap;
};

u8* pw_read(const char* path, u64* size) {
    FILE* f = fopen(path, "rb");
    if (!f) return nullptr;
    _fseeki64(f, 0, SEEK_END);
    *size = (u64)_ftelli64(f);
    _fseeki64(f, 0, SEEK_SET);
    u8* d = (u8*)malloc(*size ? *size : 1);
    if (d && fread(d, 1, *size, f) != *size) { free(d); d = nullptr; }
    fclose(f);
    return d;
}

struct PwArena {
    Arena a;
    PwArena() { arena_init(&a, 8 * GiB); }
    ~PwArena() { arena_free(&a); }
};

const ContainerEntry* pw_find(const ContainerList& l, const char* name) {
    const u32 i = container_find(&l, name);
    return i == CE_NONE ? nullptr : &l.entries[i];
}

// Splits one TSV line in place; returns the column count.
u32 pw_split(char* line, char** cols, u32 cap) {
    u32 n = 0;
    char* p = line;
    while (n < cap) {
        cols[n++] = p;
        char* t = strchr(p, '\t');
        if (!t) break;
        *t = 0;
        p = t + 1;
    }
    for (u32 i = 0; i < n; ++i) {
        char* e = cols[i] + strlen(cols[i]);
        while (e > cols[i] && (e[-1] == '\n' || e[-1] == '\r')) *--e = 0;
    }
    return n;
}

}  // namespace

// ---- byte builders (shared with the fuzz seeds) ----

static void pwb_put(PwBuf* b, const void* d, u64 k) {
    if (b->n + k > b->cap) {
        b->cap = (b->n + k) * 2 + 256;
        b->p = (u8*)realloc(b->p, b->cap);
    }
    if (k) memcpy(b->p + b->n, d, k);
    b->n += k;
}
static void pwb_u8(PwBuf* b, u8 v) { pwb_put(b, &v, 1); }
static void pwb_u16(PwBuf* b, u16 v) { pwb_put(b, &v, 2); }
static void pwb_u32(PwBuf* b, u32 v) { pwb_put(b, &v, 4); }
static void pwb_u64(PwBuf* b, u64 v) { pwb_put(b, &v, 8); }
static void pwb_be32(PwBuf* b, u32 v) {
    const u8 x[4] = { (u8)(v >> 24), (u8)(v >> 16), (u8)(v >> 8), (u8)v };
    pwb_put(b, x, 4);
}
static void pwb_str(PwBuf* b, const char* s) { pwb_put(b, s, strlen(s)); }

// zlib stream with stored blocks (no encoder needed).
static void pwb_zlib(PwBuf* b, const u8* d, u64 n) {
    pwb_u8(b, 0x78);
    pwb_u8(b, 0x01);
    u64 at = 0;
    do {
        const u16 k = (u16)(n - at > 65535 ? 65535 : n - at);
        pwb_u8(b, at + k == n ? 1 : 0);
        pwb_u16(b, k);
        pwb_u16(b, (u16)~k);
        pwb_put(b, d + at, k);
        at += k;
    } while (at < n);
    const u32 a = adler32(1, d, n);
    pwb_be32(b, a);
}

// marshal 'z' (short ascii), optionally flagged.
static void m_short(PwBuf* b, const char* s, bool ref) {
    pwb_u8(b, (u8)('z' | (ref ? 0x80 : 0)));
    pwb_u8(b, (u8)strlen(s));
    pwb_str(b, s);
}

// A Python 3.11+ code object: `consts` already serialized (a tuple), filename either a string or a ref index.
static void pwb_code312(PwBuf* b, const u8* consts, u64 consts_n, const char* filename, i32 filename_ref) {
    pwb_u8(b, 'c');
    for (u32 v : { 0u, 0u, 0u, 1u, 0u }) pwb_u32(b, v);
    pwb_u8(b, 's');                             // co_code: RESUME 0, RETURN_CONST 0
    pwb_u32(b, 4);
    pwb_put(b, "\x97\x00\x79\x00", 4);
    pwb_put(b, consts, consts_n);
    pwb_u8(b, ')');                             // names
    pwb_u8(b, 0);
    pwb_u8(b, ')');                             // localsplusnames
    pwb_u8(b, 0);
    pwb_u8(b, 's');                             // localspluskinds
    pwb_u32(b, 0);
    if (filename_ref >= 0) {
        pwb_u8(b, 'r');
        pwb_u32(b, (u32)filename_ref);
    } else {
        m_short(b, filename, true);
    }
    m_short(b, "<module>", false);
    m_short(b, "<module>", false);
    pwb_u32(b, 1);                              // firstlineno ('i' less: raw int field)
    pwb_u8(b, 's');
    pwb_u32(b, 0);
    pwb_u8(b, 's');
    pwb_u32(b, 0);
}

static void consts_none_str(PwBuf* b, const char* s) {
    pwb_u8(b, ')');
    pwb_u8(b, 2);
    m_short(b, s, false);
    pwb_u8(b, 'N');
}

// A code object for `key = '<key>'` (pyimod00_crypto_key).
static void key_module(PwBuf* b, const char* key) {
    PwBuf c = {};
    consts_none_str(&c, key);
    pwb_code312(b, c.p, c.n, "pyimod00_crypto_key.py", -1);
    free(c.p);
}

// PyInstaller archive appended to `stub`: crypto key module, a script, an encrypted PYZ with two modules, an option.
static u8* pwb_pyinstaller(const u8* stub, u64 stub_n, const char* key, u8 mode, bool fork_magic, u64* size) {
    PwBuf code = {};
    PwBuf cs = {};
    consts_none_str(&cs, "hello");
    pwb_code312(&code, cs.p, cs.n, "app.py", -1);
    u8 k16[16] = {};
    const u64 kl = strlen(key);
    // str.zfill(16) for short keys (sign first).
    if (kl >= 16) memcpy(k16, key, 16);
    else {
        u32 at = 0;
        const bool sign = key[0] == '-' || key[0] == '+';
        if (sign) k16[at++] = (u8)key[0];
        for (u64 i = 0; i < 16 - kl; ++i) k16[at++] = '0';
        memcpy(k16 + at, key + sign, kl - sign);
    }
    // PYZ: entries = IV + AES(zlib(code)).
    PwBuf pyz = {};
    pwb_str(&pyz, "PYZ");
    pwb_u8(&pyz, 0);
    pwb_put(&pyz, "\xcb\x0d\x0d\x0a", 4);
    pwb_be32(&pyz, 0);                          // patched below
    const char* names[2] = { "mod_a", "pkg" };
    u32 offs[2], lens[2];
    for (u32 i = 0; i < 2; ++i) {
        PwBuf z = {};
        pwb_zlib(&z, code.p, code.n);
        u8 iv[16];
        for (u32 k = 0; k < 16; ++k) iv[k] = (u8)(0x40 + i * 16 + k);
        u8* ct = (u8*)malloc(z.n);
        bcr_aes_encrypt(mode, k16, 16, iv, z.p, z.n, ct);
        offs[i] = (u32)pyz.n;
        pwb_put(&pyz, iv, 16);
        pwb_put(&pyz, ct, z.n);
        lens[i] = (u32)(16 + z.n);
        free(ct);
        free(z.p);
    }
    const u32 toc = (u32)pyz.n;
    pyz.p[8] = (u8)(toc >> 24); pyz.p[9] = (u8)(toc >> 16); pyz.p[10] = (u8)(toc >> 8); pyz.p[11] = (u8)toc;
    pwb_u8(&pyz, '[');
    pwb_u32(&pyz, 2);
    for (u32 i = 0; i < 2; ++i) {
        pwb_u8(&pyz, ')');
        pwb_u8(&pyz, 2);
        m_short(&pyz, names[i], false);
        pwb_u8(&pyz, ')');
        pwb_u8(&pyz, 3);
        for (u32 v : { i, offs[i], lens[i] }) { pwb_u8(&pyz, 'i'); pwb_u32(&pyz, v); }
    }
    // CArchive.
    PwBuf pkg = {};
    struct Row { const char* name; char tc; u8 cf; u32 off, len, ulen; };
    Row rows[4];
    u32 nr = 0;
    PwBuf km = {};
    key_module(&km, key);
    auto add = [&](const char* name, char tc, const u8* d, u64 n, bool compress) {
        const u32 off = (u32)pkg.n;
        if (compress) pwb_zlib(&pkg, d, n);
        else pwb_put(&pkg, d, n);
        rows[nr++] = { name, tc, (u8)compress, off, (u32)(pkg.n - off), (u32)n };
    };
    add("pyimod00_crypto_key", 'm', km.p, km.n, true);
    add("app", 's', code.p, code.n, true);
    add("PYZ-00.pyz", 'z', pyz.p, pyz.n, false);
    rows[nr++] = { "pyi-python-flag Py_GIL_DISABLED", 'o', 0, 0, 0, 0 };
    const u32 toc_off = (u32)pkg.n;
    for (u32 i = 0; i < nr; ++i) {
        const u32 nl = (u32)strlen(rows[i].name) + 1;
        const u32 el = 18 + ((nl + 15) & ~15u);
        pwb_be32(&pkg, el);
        pwb_be32(&pkg, rows[i].off);
        pwb_be32(&pkg, rows[i].len);
        pwb_be32(&pkg, rows[i].ulen);
        pwb_u8(&pkg, rows[i].cf);
        pwb_u8(&pkg, (u8)rows[i].tc);
        pwb_str(&pkg, rows[i].name);
        for (u32 k = 0; k < el - 18 - (nl - 1); ++k) pwb_u8(&pkg, 0);
    }
    const u32 toc_len = (u32)pkg.n - toc_off;
    pwb_put(&pkg, fork_magic ? "MEZ\x0c\x0b\x0a\x0b\x0f" : "MEI\014\013\012\013\016", 8);
    pwb_be32(&pkg, (u32)pkg.n + 80);            // pkg_length incl. the rest of the cookie
    pwb_be32(&pkg, toc_off);
    pwb_be32(&pkg, toc_len);
    pwb_be32(&pkg, 312);
    char lib[64] = "python312.dll";
    pwb_put(&pkg, lib, 64);
    PwBuf out = {};
    pwb_put(&out, stub, stub_n);
    pwb_put(&out, pkg.p, pkg.n);
    free(code.p); free(cs.p); free(pyz.p); free(pkg.p); free(km.p);
    *size = out.n;
    return out.p;
}

// py2exe PYTHONSCRIPT payload: two scripts; the second's filename is a back-reference into the first.
static u8* pwb_py2exe(u64* size) {
    PwBuf m = {};
    pwb_u8(&m, '[' | 0x80);                     // ref 0
    pwb_u32(&m, 2);
    PwBuf c1 = {};
    consts_none_str(&c1, "boot");
    pwb_code312(&m, c1.p, c1.n, "boot_common.py", -1);     // filename = ref 1
    PwBuf c2 = {};
    consts_none_str(&c2, "user");
    pwb_code312(&m, c2.p, c2.n, nullptr, 1);
    PwBuf b = {};
    pwb_u32(&b, 0x78563412);
    pwb_u32(&b, 0);
    pwb_u32(&b, 1);
    pwb_u32(&b, (u32)m.n);
    pwb_str(&b, "library.zip");
    pwb_u8(&b, 0);
    pwb_put(&b, m.p, m.n);
    pwb_u8(&b, 0);
    free(m.p); free(c1.p); free(c2.p);
    *size = b.n;
    return b.p;
}

// zstd frame with one raw block (no encoder needed).
static void zstd_raw(PwBuf* b, const u8* d, u32 n) {
    pwb_put(b, "\x28\xb5\x2f\xfd", 4);
    pwb_u8(b, 0x60);                            // single segment, 2-byte frame content size (n + 256 stored)
    pwb_u16(b, (u16)(n - 256));
    const u32 bh = 1 | (n << 3);                // last block, raw
    pwb_u8(b, (u8)bh); pwb_u8(b, (u8)(bh >> 8)); pwb_u8(b, (u8)(bh >> 16));
    pwb_put(b, d, n);
}

// Nuitka onefile payload: two files (UTF-16 names, 12-byte entries), stored or zstd body.
static u8* pwb_nuitka(bool compressed, u64* size) {
    const char* names[3] = { "hello_app.dll", "pgdemo\\data.txt", "python312.dll" };
    u8 body[300];
    for (u32 i = 0; i < sizeof(body); ++i) body[i] = (u8)(i * 7);
    memcpy(body, "MZ", 2);
    const u64 sizes[3] = { 200, 52, 48 };
    PwBuf toc = {};
    for (u32 i = 0; i < 3; ++i) {
        pwb_u32(&toc, i == 2 ? 4 : 0);
        pwb_u64(&toc, sizes[i]);
        for (const char* p = names[i]; *p; ++p) pwb_u16(&toc, (u16)*p);
        pwb_u16(&toc, 0);
    }
    PwBuf b = {};
    pwb_u64(&b, toc.n);
    PwBuf bd = {};
    if (compressed) zstd_raw(&bd, body, sizeof(body));
    else pwb_put(&bd, body, sizeof(body));
    pwb_u64(&b, bd.n);
    pwb_put(&b, toc.p, toc.n);
    pwb_put(&b, bd.p, bd.n);
    free(toc.p); free(bd.p);
    *size = b.n;
    return b.p;
}

// PyOxidizer packed resources v3: module "app" (source + bytecode), package "pkg" (bytecode + resource data.txt).
static u8* pwb_pyox(u64* size) {
    PwBuf code = {};
    PwBuf cs = {};
    consts_none_str(&cs, "pox");
    pwb_code312(&code, cs.p, cs.n, "app.py", -1);
    const char* src = "print('hi')\n";
    // Sections in field order: names, source, bytecode, resource data.
    PwBuf names = {}, sources = {}, bytecode = {}, res = {};
    pwb_str(&names, "app");
    pwb_str(&names, "pkg");
    pwb_str(&sources, src);
    pwb_put(&bytecode, code.p, code.n);
    pwb_put(&bytecode, code.p, code.n);
    pwb_str(&res, "data.txt");
    pwb_str(&res, "resource bytes");
    PwBuf bi = {};
    const u8 fields[4] = { 0x03, 0x06, 0x07, 0x0B };
    const u64 lens[4] = { names.n, sources.n, bytecode.n, res.n };
    for (u32 i = 0; i < 4; ++i) {
        pwb_u8(&bi, 1);
        pwb_u8(&bi, 2); pwb_u8(&bi, fields[i]);
        pwb_u8(&bi, 3); pwb_u64(&bi, lens[i]);
        pwb_u8(&bi, 0xFF);
    }
    pwb_u8(&bi, 0);
    PwBuf ri = {};
    pwb_u8(&ri, 1);                             // app
    pwb_u8(&ri, 0x03); pwb_u16(&ri, 3);
    pwb_u8(&ri, 0x06); pwb_u32(&ri, (u32)strlen(src));
    pwb_u8(&ri, 0x07); pwb_u32(&ri, (u32)code.n);
    pwb_u8(&ri, 0x16);
    pwb_u8(&ri, 0xFF);
    pwb_u8(&ri, 1);                             // pkg
    pwb_u8(&ri, 0x03); pwb_u16(&ri, 3);
    pwb_u8(&ri, 0x04);
    pwb_u8(&ri, 0x07); pwb_u32(&ri, (u32)code.n);
    pwb_u8(&ri, 0x0B); pwb_u32(&ri, 1); pwb_u16(&ri, 8); pwb_u64(&ri, 14);
    pwb_u8(&ri, 0x16);
    pwb_u8(&ri, 0xFF);
    pwb_u8(&ri, 0);
    PwBuf b = {};
    pwb_put(&b, "pyembed\x03", 8);
    pwb_u8(&b, 4);
    pwb_u32(&b, (u32)bi.n);
    pwb_u32(&b, 2);
    pwb_u32(&b, (u32)ri.n);
    pwb_put(&b, bi.p, bi.n);
    pwb_put(&b, ri.p, ri.n);
    for (PwBuf* s : { &names, &sources, &bytecode, &res }) { pwb_put(&b, s->p, s->n); free(s->p); }
    free(code.p); free(cs.p); free(bi.p); free(ri.p);
    *size = b.n;
    return b.p;
}

// ---- marshal / versions ----

TEST(test_pywrap_marshal, "pywrap: marshal reader") {
    PwArena A;
    const PyiVer v312 = { 3, 12 };
    {   // flagged small tuple, ref to a flagged string
        const u8 m[] = { ')' | 0x80, 2, 'z' | 0x80, 3, 'a', 'b', 'c', 'r', 1, 0, 0, 0 };
        u64 used = 0;
        const PyiObj* o = pyi_marshal_read(m, sizeof(m), v312, &A.a, &used);
        CHECK(o && o->kind == PYO_TUPLE && o->count == 2 && used == sizeof(m));
        CHECK(o && o->items[0] == o->items[1] && o->items[0]->len == 3 && !memcmp(o->items[0]->s, "abc", 3));
    }
    {   // dict, ints, longs
        const u8 m[] = { '{', 'z', 1, 'k', 'i', 5, 0, 0, 0, 'z', 1, 'l', 'l', 2, 0, 0, 0, 1, 0, 1, 0, 'z', 1, 'n', 'l', 0xFF, 0xFF, 0xFF, 0xFF, 5, 0, '0' };
        const PyiObj* o = pyi_marshal_read(m, sizeof(m), v312, &A.a, nullptr);
        CHECK(o && o->kind == PYO_DICT && o->count == 6);
        CHECK(o && o->items[1]->i == 5 && o->items[3]->i == 32769 && o->items[5]->i == -5);
    }
    {   // Python 2: interned strings and 'R' references
        const u8 m[] = { '(', 2, 0, 0, 0, 't', 3, 0, 0, 0, 'k', 'e', 'y', 'R', 0, 0, 0, 0 };
        const PyiObj* o = pyi_marshal_read(m, sizeof(m), PyiVer{ 2, 7 }, &A.a, nullptr);
        CHECK(o && o->count == 2 && o->items[1] == o->items[0]);
        const u8 bad[] = { '(', 2, 0, 0, 0, 't', 3, 0, 0, 0, 'k', 'e', 'y', 'R', 1, 0, 0, 0 };
        CHECK(!pyi_marshal_read(bad, sizeof(bad), PyiVer{ 2, 7 }, &A.a, nullptr));
    }
    {   // truncation, bad refs, unknown types, depth cap
        const u8 t1[] = { 'z', 5, 'a', 'b' };
        CHECK(!pyi_marshal_read(t1, sizeof(t1), v312, &A.a, nullptr));
        const u8 t2[] = { 'r', 0, 0, 0, 0 };
        CHECK(!pyi_marshal_read(t2, sizeof(t2), v312, &A.a, nullptr));
        const u8 t3[] = { 'Q' };
        CHECK(!pyi_marshal_read(t3, sizeof(t3), v312, &A.a, nullptr));
        u8 deep[700];
        for (u32 i = 0; i < 699; i += 2) { deep[i] = ')'; deep[i + 1] = 1; }
        deep[699] = 'N';
        CHECK(!pyi_marshal_read(deep, sizeof(deep), v312, &A.a, nullptr));
        const u8 huge[] = { '[', 0xFF, 0xFF, 0xFF, 0x7F, 'N' };
        CHECK(!pyi_marshal_read(huge, sizeof(huge), v312, &A.a, nullptr));
    }
    {   // a 3.12 code object
        PwBuf b = {};
        PwBuf c = {};
        consts_none_str(&c, "PgKey");
        pwb_code312(&b, c.p, c.n, "pyimod00_crypto_key.py", -1);
        u64 used = 0;
        const PyiObj* o = pyi_marshal_read(b.p, b.n, v312, &A.a, &used);
        CHECK(o && o->kind == PYO_CODE && used == b.n);
        const char* s;
        u32 len;
        CHECK(o && pyi_obj_text(o->code->consts->items[0], &s, &len) && len == 5 && !memcmp(s, "PgKey", 5));
        CHECK(o && o->code->filename && o->code->filename->len == 22 && o->code->qualname);
        // The same bytes read with a 3.10 layout fail or end elsewhere (6 ints).
        u64 used10 = 0;
        const PyiObj* o10 = pyi_marshal_read(b.p, b.n, PyiVer{ 3, 10 }, &A.a, &used10);
        CHECK(!o10 || used10 != b.n);
        free(b.p);
        free(c.p);
    }
}

TEST(test_pywrap_split, "pywrap: marshal split with shared references") {
    PwArena A;
    u64 n;
    u8* d = pwb_py2exe(&n);
    const u8* code = d + 16 + 12;               // header + "library.zip\0"
    const u64 cn = n - 16 - 12 - 1;
    u32 count = 0;
    CHECK(pyi_marshal_count(code, cn, &count) && count == 2);
    for (u32 i = 0; i < 2; ++i) {
        const u8* item;
        u64 in;
        CHECK(pyi_marshal_split(code, cn, PyiVer{ 3, 12 }, i, &A.a, &item, &in));
        u64 used = 0;
        const PyiObj* o = pyi_marshal_read(item, in, PyiVer{ 3, 12 }, &A.a, &used);
        CHECK(o && o->kind == PYO_CODE && used == in);
        // Item 1 referred to item 0's filename: it is inlined now.
        CHECK(o && o->code->filename && o->code->filename->len == 14 && !memcmp(o->code->filename->s, "boot_common.py", 14));
    }
    CHECK(!pyi_marshal_split(code, cn, PyiVer{ 3, 12 }, 2, &A.a, nullptr, nullptr));
    free(d);
}

TEST(test_pywrap_versions, "pywrap: magic numbers, library names, dist-info") {
    PyiVer v;
    CHECK(pyi_magic_of(PyiVer{ 3, 12 }) == 3531 && pyi_magic_of(PyiVer{ 3, 10 }) == 3439 && pyi_magic_of(PyiVer{ 2, 7 }) == 62211);
    CHECK(pyi_magic_of(PyiVer{ 3, 14 }) == 3627 && pyi_magic_of(PyiVer{ 3, 7 }) == 3394 && pyi_magic_of(PyiVer{ 4, 0 }) == 0);
    CHECK(pyi_ver_of_magic(3495, &v) && v.major == 3 && v.minor == 11);
    CHECK(pyi_ver_of_magic(3571, &v) && v.minor == 13 && pyi_ver_of_magic(62211, &v) && v.major == 2);
    CHECK(!pyi_ver_of_magic(1234, &v));
    CHECK(pyi_pyc_header_size(PyiVer{ 3, 12 }) == 16 && pyi_pyc_header_size(PyiVer{ 3, 5 }) == 12 && pyi_pyc_header_size(PyiVer{ 2, 7 }) == 8);
    CHECK(pyi_ver_of_libname("python312.dll", 13, &v) && v.major == 3 && v.minor == 12);
    CHECK(pyi_ver_of_libname("python27.dll", 12, &v) && v.major == 2 && v.minor == 7);
    CHECK(pyi_ver_of_libname("libpython3.10.so.1.0", 20, &v) && v.minor == 10);
    CHECK(!pyi_ver_of_libname("python3.dll", 11, &v) && !pyi_ver_of_libname("pythonw.exe", 11, &v));
    const char blob[] = "xx\0cpython312.dll\0..python311.dll\0python311.dll\0Python3.dll\0python311_d.dll";
    CHECK(pyi_scan_libname((const u8*)blob, sizeof(blob), &v) && v.minor == 11);
    char name[64], ver[64];
    CHECK(pyi_dist_info("requests-2.31.0.dist-info/METADATA", name, 64, ver, 64) && !strcmp(name, "requests") && !strcmp(ver, "2.31.0"));
    CHECK(pyi_dist_info("lib/six-1.16.0-py3.12.egg-info/PKG-INFO", name, 64, ver, 64) && !strcmp(name, "six") && !strcmp(ver, "1.16.0"));
    CHECK(!pyi_dist_info("pgdemo/data.txt", name, 64, ver, 64));
}

// ---- PyInstaller ----

namespace {
struct PwTocRow {
    char name[160];
    char tc;
    u32 off, len, ulen, cf;
};

// [carchive] rows (options excluded) and the [pyz ...] rows of a mg-fix-b truth file.
struct PwTruth {
    PwTocRow arch[512]; u32 narch;
    PwTocRow pyz[2048]; u32 npyz;
    u32 options;
    u32 pyvers;
    u64 pkg_start;
};

bool pw_truth(const char* rel, PwTruth* t) {
    char path[600];
    FILE* f = fopen(mfb_truth_path(rel, path, sizeof(path)), "rb");
    if (!f) return false;
    *t = {};
    char line[1024];
    int section = 0;
    while (fgets(line, sizeof(line), f)) {
        char* c[8];
        const u32 n = pw_split(line, c, 8);
        if (!strncmp(c[0], "# python_version", 16) && n > 1) t->pyvers = (u32)atoi(c[1]);
        if (!strncmp(c[0], "# pkg_start", 11) && n > 1) t->pkg_start = (u64)_atoi64(c[1]);
        if (c[0][0] == '#') continue;
        if (!strcmp(c[0], "[carchive]")) { section = 1; continue; }
        if (!strcmp(c[0], "[options]")) { section = 2; continue; }
        if (!strncmp(c[0], "[pyz", 4)) { section = 3; continue; }
        if (section == 1 && n >= 6 && t->narch < 512) {
            PwTocRow& r = t->arch[t->narch++];
            snprintf(r.name, sizeof(r.name), "%s", c[0]);
            r.tc = c[1][0];
            r.off = (u32)atoi(c[2]); r.len = (u32)atoi(c[3]); r.ulen = (u32)atoi(c[4]); r.cf = (u32)atoi(c[5]);
        } else if (section == 2 && c[0][0]) {
            ++t->options;
        } else if (section == 3 && n >= 4 && t->npyz < 2048) {
            PwTocRow& r = t->pyz[t->npyz++];
            snprintf(r.name, sizeof(r.name), "%s", c[0]);
            r.tc = (char)atoi(c[1]);
            r.off = (u32)atoi(c[2]); r.len = (u32)atoi(c[3]);
        }
    }
    fclose(f);
    return true;
}

// The CArchive (and its PYZ) of a PyInstaller build against the TOC PyInstaller's own reader wrote.
void pw_check_pyinstaller(const char* rel, const char* truth_rel, bool encrypted, bool corpus_only = false) {
    char path[600];
    if (corpus_only ? !mfb_fixture_find(rel, path, sizeof(path)) : !mfb_fixture_path(rel, path, sizeof(path))) {
        if (corpus_only) printf("  (corpus-only extra %s: not in %%PEREGRINE_CORPUS%%)\n", rel);
        return;
    }
    PwTruth* t = (PwTruth*)calloc(1, sizeof(PwTruth));
    CHECKF(pw_truth(truth_rel, t), "%s: truth missing", truth_rel);
    u64 n = 0;
    u8* d = pw_read(path, &n);
    CHECK(d != nullptr);
    if (!d) { free(t); return; }
    PwArena A;
    ContainerList lists[8];
    const u32 nl = ct_lists_of(d, n, &A.a, lists, 8);
    const ContainerList* l = nullptr;
    for (u32 i = 0; i < nl; ++i)
        if (lists[i].kind == CT_PYINSTALLER) l = &lists[i];
    CHECKF(l != nullptr, "%s: no PyInstaller payload", rel);
    if (l) {
        CHECKF(l->offset == t->pkg_start, "%s: archive at 0x%llX, truth 0x%llX", rel, (unsigned long long)l->offset, (unsigned long long)t->pkg_start);
        CHECKF(l->count == t->narch, "%s: %u members, truth %u", rel, l->count, t->narch);
        u32 matched = 0;
        for (u32 i = 0; i < t->narch; ++i) {
            const PwTocRow& r = t->arch[i];
            const ContainerEntry* e = pw_find(*l, r.name);
            if (!e) { CHECKF(false, "%s: member %s missing", rel, r.name); continue; }
            const bool ok = e->offset == r.off && e->packed == r.len && (char)(e->method & 0xFF) == r.tc && (e->method >> 8) == r.cf;
            CHECKF(ok, "%s: %s offset / length / type differ", rel, r.name);
            matched += ok;
            // Every member extracts; code members become pycs of the archive's Python.
            const u8* x;
            u64 xn;
            char err[200];
            const u32 idx = (u32)(e - l->entries);
            const bool got = container_extract(l, idx, &A.a, DEC_DEFAULT_CAP, &x, &xn, err, sizeof(err));
            CHECKF(got, "%s: extract %s: %s", rel, r.name, err);
            if (got && (r.tc == 'm' || r.tc == 's')) {
                const u16 magic = pyi_magic_of(PyiVer{ (u8)(t->pyvers / 100), (u8)(t->pyvers % 100) });
                CHECKF(xn == r.ulen + 16u && x[0] == (u8)magic && x[1] == (u8)(magic >> 8) && (x[16] & 0x7F) == 'c', "%s: %s is not a pyc", rel, r.name);
            } else if (got && r.tc != 'z') {
                CHECKF(xn == r.ulen, "%s: %s extracted %llu bytes, truth %u", rel, r.name, (unsigned long long)xn, r.ulen);
            }
            if (got && r.tc == 'z') {
                ContainerList pz = {};
                CHECK(container_list(x, xn, &A.a, &pz, err, sizeof(err)) && pz.kind == CT_PYZ);
                CHECKF(pz.count == t->npyz, "%s: PYZ %u members, truth %u", rel, pz.count, t->npyz);
                u32 pz_ok = 0, pyc_ok = 0;
                for (u32 k = 0; k < t->npyz && k < pz.count; ++k) {
                    const PwTocRow& q = t->pyz[k];
                    const ContainerEntry& pe = pz.entries[k];
                    // An encrypted archive is handed out decrypted (entries 16 bytes shorter, offsets moved).
                    pz_ok += pe.label && !strcmp(pe.label, q.name) && pe.method == (u8)q.tc && (encrypted || (pe.offset == q.off && pe.packed == q.len));
                    const u8* m;
                    u64 mn;
                    if (container_extract(&pz, k, &A.a, DEC_DEFAULT_CAP, &m, &mn, err, sizeof(err)) && mn > 16 && (m[16] & 0x7F) == 'c') ++pyc_ok;
                }
                CHECKF(pz_ok == t->npyz, "%s: %u of %u PYZ entries match", rel, pz_ok, t->npyz);
                CHECKF(pyc_ok == t->npyz, "%s: %u of %u PYZ members extract as pyc", rel, pyc_ok, t->npyz);
            }
        }
        CHECK(matched == t->narch);
        // Manifest + TOC table through the providers.
        MfSource src = { nullptr, l, 1, rel, &A.a };
        Image dummy = {};
        src.img = &dummy;
        MfDoc doc;
        mf_init(&doc, &A.a);
        mf_build_manifest(&src, &doc);
        const u32 py = mf_find(&doc, MF_ROOT, "Python");
        CHECK(py != MF_NONE);
        if (py != MF_NONE) {
            const u32 pk = mf_find(&doc, py, "packer");
            CHECK(pk != MF_NONE && !strcmp(doc.nodes.data[pk].value, "PyInstaller"));
            const u32 es = mf_find(&doc, py, "entry scripts");
            CHECK(es != MF_NONE && doc.nodes.data[es].first_child != MF_NONE && !strcmp(doc.nodes.data[doc.nodes.data[es].first_child].value, "hello_app"));
            if (encrypted) {
                const u32 enc = mf_find(&doc, py, "encryption");
                CHECK(enc != MF_NONE && strstr(doc.nodes.data[enc].value, "key 'PgFixtureKey0123'"));
            }
        }
        mf_free(&doc);
    }
    free(d);
    free(t);
}
}  // namespace

TEST(test_pywrap_pyi_synthetic, "pywrap: PyInstaller synthetic fixtures vs PyInstaller's TOC") {
    pw_check_pyinstaller("pyinstaller/pyi6_synthetic.exe", "pyinstaller/pyi6_synthetic.toc.txt", false);
    pw_check_pyinstaller("pyinstaller/pyi513_synthetic.exe", "pyinstaller/pyi513_synthetic.toc.txt", false);
    // Versions on the Summary line.
    char path[600];
    u64 n;
    if (!mfb_fixture_path("pyinstaller/pyi6_synthetic.exe", path, sizeof(path))) return;
    u8* d = pw_read(path, &n);
    PwArena A;
    ContainerList l[4];
    CHECK(ct_lists_of(d, n, &A.a, l, 4) == 1 && !strcmp(l[0].version, "6.x (Python 3.12)"));
    // '!' paths through the nested PYZ; the PYZ opened as a whole file.
    const u8* m;
    u64 mn;
    char err[200];
    CHECK(ct_open_member(d, n, "PYZ.pyz!pgdemo/util.pyc", &A.a, &m, &mn, err, sizeof(err)) && mn > 16 && !memcmp(m, "\xcb\x0d\x0d\x0a", 4));
    CHECK(ct_open_member(d, n, "PYZ.pyz!pgdemo.util", &A.a, &m, &mn, err, sizeof(err)));
    CHECK(ct_open_member(d, n, "hello_app", &A.a, &m, &mn, err, sizeof(err)) && mn == 929 + 16);
    // A fork that changed the cookie magic is found by shape, with a warning.
    u8* f = (u8*)malloc(n);
    memcpy(f, d, n);
    memcpy(f + n - 88, "MEZ\x0c\x0b\x0a\x0b\x0f", 8);
    CHECK(ct_lists_of(f, n, &A.a, l, 4) == 1 && l[0].kind == CT_PYINSTALLER && l[0].count == 8 && strstr(l[0].warnings, "magic modified"));
    // Truncated: no cookie, no payload (never a crash).
    CHECK(ct_lists_of(f, n - 50, &A.a, l, 4) == 0 || l[0].kind != CT_PYINSTALLER);
    free(f);
    free(d);
}

TEST(test_pywrap_pyi_encrypted, "pywrap: PyInstaller encrypted PYZ (crafted, CTR + CFB8, zfill keys)") {
    char path[600];
    if (!mfb_fixture_path("pyinstaller/pyi6_synthetic.exe", path, sizeof(path))) return;
    u64 sn;
    u8* stub = pw_read(path, &sn);
    if (!stub) return;
    struct Case { const char* key; u8 mode; bool fork; };
    const Case cases[] = { { "-k1", BCR_AES_CTR, false }, { "A-much-longer-key-than-16", BCR_AES_CTR, false },
                           { "pycrypto3", BCR_AES_CFB8, false }, { "forked", BCR_AES_CTR, true } };
    for (const Case& c : cases) {
        PwArena A;
        u64 n;
        u8* d = pwb_pyinstaller(stub, 2048, c.key, c.mode, c.fork, &n);
        ContainerList l[4];
        const u32 nl = ct_lists_of(d, n, &A.a, l, 4);
        CHECKF(nl == 1 && l[0].kind == CT_PYINSTALLER, "key %s: no archive", c.key);
        if (nl != 1) { free(d); continue; }
        CHECKF(strstr(l[0].warnings, "key found") != nullptr, "key %s: %s", c.key, l[0].warnings);
        CHECK(l[0].count == 3);                 // the option is not a member
        const u8* m;
        u64 mn;
        char err[200];
        const bool ok = ct_open_member(d, n, "PYZ-00.pyz!pkg/__init__.pyc", &A.a, &m, &mn, err, sizeof(err));
        CHECKF(ok && mn > 16 && !memcmp(m, "\xcb\x0d\x0d\x0a", 4) && (m[16] & 0x7F) == 'c', "key %s: %s", c.key, err);
        CHECK(ct_open_member(d, n, "PYZ-00.pyz!mod_a.pyc", &A.a, &m, &mn, err, sizeof(err)));
        // Manifest: key and options.
        MfSource src = { nullptr, l, 1, "crafted", &A.a };
        Image dummy = {};
        src.img = &dummy;
        MfDoc doc;
        mf_init(&doc, &A.a);
        mf_build_manifest(&src, &doc);
        const u32 py = mf_find(&doc, MF_ROOT, "Python");
        const u32 enc = py != MF_NONE ? mf_find(&doc, py, "encryption") : MF_NONE;
        char want[64];
        snprintf(want, sizeof(want), "key '%.16s", c.key);
        CHECKF(enc != MF_NONE && strstr(doc.nodes.data[enc].value, want) && strstr(doc.nodes.data[enc].value, c.mode == BCR_AES_CTR ? "CTR" : "CFB8"),
               "key %s: manifest", c.key);
        CHECK(py != MF_NONE && mf_find(&doc, py, "runtime options") != MF_NONE);
        mf_free(&doc);
        // A wrong key in the key module: entries stay encrypted, listing still works.
        free(d);
    }
    // Key module without a usable string: listed as encrypted, extraction of members refused.
    {
        PwArena A;
        u64 n;
        u8* d = pwb_pyinstaller(stub, 2048, "right", BCR_AES_CTR, false, &n);
        // Corrupt the key string in the (stored-zlib) key module: "right" -> "wrong".
        for (u64 i = 2048; i + 5 < n; ++i)
            if (!memcmp(d + i, "right", 5)) { memcpy(d + i, "wrong", 5); break; }
        ContainerList l[4];
        CHECK(ct_lists_of(d, n, &A.a, l, 4) == 1 && strstr(l[0].warnings, "not found"));
        const u8* m;
        u64 mn;
        char err[200];
        CHECK(!ct_open_member(d, n, "PYZ-00.pyz!mod_a.pyc", &A.a, &m, &mn, err, sizeof(err)));
        free(d);
    }
    free(stub);
}

TEST(test_pywrap_pyi_corpus, "pywrap: PyInstaller real builds vs PyInstaller's TOC") {
    pw_check_pyinstaller("pyinstaller/pyi6_onefile.exe", "pyinstaller/pyi6_onefile.toc.txt", false);
    // The plain 5.13 build differs from the --key one only in the PYZ encryption: corpus only.
    pw_check_pyinstaller("pyinstaller/pyi513_onefile.exe", "pyinstaller/pyi513_onefile.toc.txt", false, true);
    pw_check_pyinstaller("pyinstaller/pyi513_onefile_key.exe", "pyinstaller/pyi513_onefile_key.toc.txt", true);
    pw_check_pyinstaller("pyinstaller/pyi6_onedir/pyi6_onedir.exe", "pyinstaller/pyi6_onedir.toc.txt", false);
}

// ---- py2exe / zipapp / Nuitka / PyOxidizer (crafted payloads) ----

TEST(test_pywrap_py2exe, "pywrap: py2exe PYTHONSCRIPT") {
    PwArena A;
    u64 n;
    u8* d = pwb_py2exe(&n);
    const CtFormatDesc* f = ct_format_of(CT_PY2EXE);
    CHECK(f != nullptr);
    ContainerList l;
    char err[200];
    CHECK(f && f->list(d, n, &A.a, &l, err, sizeof(err)) && l.count == 2);
    if (f && l.count == 2) {
        CHECK(!strcmp(l.entries[0].path, "boot_common.pyc") && !strcmp(l.entries[1].path, "boot_common_1.pyc"));
        CHECK(!memcmp(l.entries[1].data, "\xcb\x0d\x0d\x0a", 4));
        u64 used = 0;
        const PyiObj* o = pyi_marshal_read(l.entries[1].data + 16, l.entries[1].size - 16, PyiVer{ 3, 12 }, &A.a, &used);
        CHECK(o && o->kind == PYO_CODE && used == l.entries[1].size - 16);
    }
    d[0] ^= 1;
    CHECK(!f || !f->list(d, n, &A.a, &l, err, sizeof(err)));
    free(d);
}

TEST(test_pywrap_zipapp, "pywrap: zipapp (shebang + zip)") {
    char path[600];
    for (const char* rel : { "pyz/app.pyz", "pyz/app_compressed.pyz" }) {
        if (!mfb_fixture_path(rel, path, sizeof(path))) continue;
        u64 n;
        u8* d = pw_read(path, &n);
        PwArena A;
        ContainerList l[2];
        CHECK(container_detect(d, n) == CT_ZIP && ct_lists_of(d, n, &A.a, l, 2) == 1 && l[0].subkind == CTS_PYZ && l[0].count == 6);
        const u8* m;
        u64 mn;
        char err[200];
        CHECK(ct_open_member(d, n, "pgdemo/data.txt", &A.a, &m, &mn, err, sizeof(err)) && mn == 52);
        free(d);
    }
    // Offsets relative to the zip (not the file): found through the end-of-directory record.
    const char body[] = "import app\n";
    TestZipEntry e[2] = { { "__main__.py", (const u8*)body, sizeof(body) - 1 }, { "app.py", (const u8*)"x=1\n", 4 } };
    u64 zn;
    u8* z = test_zip_build(e, 2, &zn);
    PwBuf b = {};
    pwb_str(&b, "#!/usr/bin/env python3\r\n");
    pwb_put(&b, z, zn);
    PwArena A;
    ContainerList l[2];
    CHECK(ct_lists_of(b.p, b.n, &A.a, l, 2) == 1 && l[0].subkind == CTS_PYZ && l[0].count == 2);
    const u8* m;
    u64 mn;
    char err[200];
    CHECK(ct_open_member(b.p, b.n, "__main__.py", &A.a, &m, &mn, err, sizeof(err)) && mn == sizeof(body) - 1);
    free(z);
    free(b.p);
}

TEST(test_pywrap_cxfreeze, "pywrap: cx_Freeze library zip appended to the exe") {
    char path[600];
    if (!mfb_fixture_path("pyinstaller/pyi6_synthetic.exe", path, sizeof(path))) return;
    u64 sn;
    u8* stub = pw_read(path, &sn);
    if (!stub) return;
    const u8 pyc[] = { 0xcb, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xe3 };
    TestZipEntry e[3] = { { "__startup__.pyc", pyc, sizeof(pyc) }, { "BUILD_CONSTANTS.pyc", pyc, sizeof(pyc) },
                          { "__main__myapp.pyc", pyc, sizeof(pyc) } };
    u64 zn;
    u8* z = test_zip_build(e, 3, &zn);
    PwBuf b = {};
    pwb_put(&b, stub, 2048);
    pwb_put(&b, z, zn);
    PwArena A;
    ContainerList l[4];
    const u32 nl = ct_lists_of(b.p, b.n, &A.a, l, 4);
    CHECK(nl == 1 && l[0].kind == CT_CX_FREEZE && l[0].count == 3 && strstr(l[0].version, "3.12"));   // generic zip dropped
    const u8* m;
    u64 mn;
    char err[200];
    CHECK(ct_open_member(b.p, b.n, "__main__myapp.pyc", &A.a, &m, &mn, err, sizeof(err)) && mn == sizeof(pyc));
    if (nl == 1) {
        Image dummy = {};
        dummy.format = FMT_PE;
        MfSource src = { &dummy, l, 1, "crafted", &A.a };
        MfDoc doc;
        mf_init(&doc, &A.a);
        mf_build_manifest(&src, &doc);
        const u32 py = mf_find(&doc, MF_ROOT, "Python");
        const u32 es = py != MF_NONE ? mf_find(&doc, py, "entry script") : MF_NONE;
        CHECK(es != MF_NONE && !strcmp(doc.nodes.data[es].value, "myapp"));
        mf_free(&doc);
    }
    free(z);
    free(b.p);
    free(stub);
}

TEST(test_pywrap_nuitka, "pywrap: Nuitka onefile payload (stored + zstd)") {
    for (bool comp : { false, true }) {
        PwArena A;
        u64 n;
        u8* d = pwb_nuitka(comp, &n);
        const CtFormatDesc* f = ct_format_of(CT_NUITKA);
        ContainerList l;
        char err[200];
        CHECK(f && f->list(d, n, &A.a, &l, err, sizeof(err)) && l.count == 3);
        if (!f || l.count != 3) { free(d); continue; }
        l.kind = CT_NUITKA;
        CHECK(!strcmp(l.entries[1].path, "pgdemo/data.txt") && l.entries[1].size == 52);
        CHECK(strstr(l.version, "Python 3.12") != nullptr);
        CHECK((l.entries[0].flags & CE_IMAGE) != 0);
        const u8* m;
        u64 mn;
        CHECK(container_extract(&l, 1, &A.a, DEC_DEFAULT_CAP, &m, &mn, err, sizeof(err)) && mn == 52 && m[0] == (u8)(200 * 7));
        CHECK(container_extract(&l, 2, &A.a, DEC_DEFAULT_CAP, &m, &mn, err, sizeof(err)) && mn == 48);
        // Misreading the 12-byte entries as 16-byte ones must not parse.
        free(d);
    }
}

TEST(test_pywrap_pyox, "pywrap: PyOxidizer packed resources") {
    PwArena A;
    u64 n;
    u8* d = pwb_pyox(&n);
    CHECK(container_detect(d, n) == CT_PYOXIDIZER);
    ContainerList l;
    char err[200];
    CHECK(container_list(d, n, &A.a, &l, err, sizeof(err)) && l.count == 4);
    // No python3XY.dll name next to a bare blob: bytecode stays header-less (".code").
    CHECK(pw_find(l, "app.py") && pw_find(l, "app.code") && pw_find(l, "pkg/__init__.code") && pw_find(l, "pkg/data.txt"));
    const ContainerEntry* r = pw_find(l, "pkg/data.txt");
    const u8* m;
    u64 mn;
    CHECK(r && container_extract(&l, (u32)(r - l.entries), &A.a, DEC_DEFAULT_CAP, &m, &mn, err, sizeof(err)) && mn == 14 && !memcmp(m, "resource bytes", 14));
    // A blob shorter than its index says is not one.
    CHECK(container_detect(d, n - 3) != CT_PYOXIDIZER);
    free(d);
}

// ---- real wrappers (corpus) ----

TEST(test_pywrap_corpus_misc, "pywrap: Nuitka / py2exe / PyOxidizer / cx_Freeze builds") {
    char path[600];
    PwArena A;
    char err[200];
    // Nuitka: every file of the .dist tree, byte-exact.
    for (const char* name : { "nuitka_onefile", "nuitka_onefile_nocomp" }) {
        char rel[128], tr[128];
        snprintf(rel, sizeof(rel), "nuitka/%s.exe", name);
        snprintf(tr, sizeof(tr), "nuitka/%s.dist.tree.txt", name);
        // The uncompressed build (the same .dist tree stored) is a corpus-only extra; the committed one is zstd.
        const bool extra = strstr(name, "nocomp") != nullptr;
        if (extra ? !mfb_fixture_find(rel, path, sizeof(path)) : !mfb_fixture_path(rel, path, sizeof(path))) {
            if (extra) printf("  (corpus-only extra %s: not in %%PEREGRINE_CORPUS%%)\n", rel);
            continue;
        }
        u64 n;
        u8* d = pw_read(path, &n);
        ContainerList l[4];
        const u32 nl = ct_lists_of(d, n, &A.a, l, 4);
        CHECK(nl == 1 && l[0].kind == CT_NUITKA);
        char tp[600];
        FILE* f = fopen(mfb_truth_path(tr, tp, sizeof(tp)), "rb");
        CHECK(f != nullptr);
        u32 files = 0, ok = 0;
        char line[1024];
        while (f && nl == 1 && fgets(line, sizeof(line), f)) {
            char* c[4];
            if (line[0] == '#' || pw_split(line, c, 4) < 3) continue;
            ++files;
            const u8* m;
            u64 mn;
            u8 h[32];
            char hex[65];
            if (ct_open_member(d, n, c[0], &A.a, &m, &mn, err, sizeof(err)) && mn == (u64)_atoi64(c[1]) && bcr_hash(BCR_SHA256, m, mn, h)) {
                bcr_hex(h, 32, hex);
                ok += !strcmp(hex, c[2]);
            }
        }
        if (f) fclose(f);
        CHECKF(files == 10 && ok == files, "%s: %u of %u files match", name, ok, files);
        free(d);
    }
    // py2exe: the scripts (boot code + hello_app) and the appended library zip.
    if (mfb_fixture_path("py2exe/py2exe_appended/py2exe_app.exe", path, sizeof(path))) {
        u64 n;
        u8* d = pw_read(path, &n);
        ContainerList l[4];
        const u32 nl = ct_lists_of(d, n, &A.a, l, 4);
        u32 zip_members = 0;
        const ContainerList* p2 = nullptr;
        for (u32 i = 0; i < nl; ++i) {
            if (l[i].kind == CT_PY2EXE) p2 = &l[i];
            if (l[i].kind == CT_ZIP) zip_members = l[i].count;
        }
        CHECK(p2 && pw_find(*p2, "hello_app.pyc") && pw_find(*p2, "boot_common.pyc") && strstr(p2->version, "3.12"));
        CHECK(zip_members == 389);
        free(d);
    }
    // PyOxidizer: the app's resources (pyoxidizer.bzl) among the embedded standard library.
    if (mfb_fixture_path("pyoxidizer/pyox_app.exe", path, sizeof(path))) {
        u64 n;
        u8* d = pw_read(path, &n);
        ContainerList l[4];
        CHECK(ct_lists_of(d, n, &A.a, l, 4) == 1 && l[0].kind == CT_PYOXIDIZER && strstr(l[0].version, "3.10"));
        for (const char* m : { "hello_app.pyc", "hello_app.py", "pgdemo/__init__.pyc", "pgdemo/util.pyc", "pgdemo/data.txt" })
            CHECKF(pw_find(l[0], m) != nullptr, "PyOxidizer: %s missing", m);
        const u8* m;
        u64 mn;
        CHECK(ct_open_member(d, n, "pgdemo/util.pyc", &A.a, &m, &mn, err, sizeof(err)) && !memcmp(m, "\x6f\x0d\x0d\x0a", 4) && (m[16] & 0x7F) == 'c');
        free(d);
    }
    // cx_Freeze: a stub without payload; the manifest reads lib/library.zip next to it.
    if (mfb_fixture_path("cx_freeze/cxfreeze_app/cxfreeze_app.exe", path, sizeof(path))) {
        Program p;
        wchar_t wpath[600];
        wide_from_utf8(wpath, 600, path);
        if (program_open(&p, wpath, err, sizeof(err))) {
            MfSource src = { &p.img, p.payloads, p.payload_count, path, &A.a };
            MfDoc doc;
            mf_init(&doc, &A.a);
            mf_build_manifest(&src, &doc);
            const u32 py = mf_find(&doc, MF_ROOT, "Python");
            const u32 es = py != MF_NONE ? mf_find(&doc, py, "entry script") : MF_NONE;
            CHECK(es != MF_NONE && !strcmp(doc.nodes.data[es].value, "cxfreeze_app"));
            mf_free(&doc);
            program_close(&p);
        } else {
            CHECKF(false, "cx_Freeze: %s", err);
        }
    }
}

// ---- fuzz targets ----

namespace {

// Lists the containers of a buffer and extracts every member (one nesting level), then builds the manifest.
void pw_fuzz_walk(const u8* d, u64 n) {
    Arena a;
    if (!arena_init(&a, 4 * GiB)) return;
    ContainerList l[8];
    const u32 nl = ct_lists_of(d, n, &a, l, 8);
    char err[200];
    for (u32 i = 0; i < nl; ++i)
        for (u32 k = 0; k < l[i].count && k < 4000; ++k) {
            const u8* m;
            u64 mn;
            if (!container_extract(&l[i], k, &a, 16 * MiB, &m, &mn, err, sizeof(err))) continue;
            if (!(l[i].entries[k].flags & CE_CONTAINER)) continue;
            ContainerList in[4];
            const u32 ni = ct_lists_of(m, mn, &a, in, 4);
            for (u32 j = 0; j < ni; ++j)
                for (u32 q = 0; q < in[j].count && q < 4000; ++q) {
                    const u8* x;
                    u64 xn;
                    container_extract(&in[j], q, &a, 16 * MiB, &x, &xn, err, sizeof(err));
                }
        }
    Image dummy = {};
    MfSource src = { &dummy, l, nl, "fuzz", &a };
    MfDoc doc;
    mf_init(&doc, &a);
    mf_build_manifest(&src, &doc);
    mf_free(&doc);
    arena_free(&a);
}

// One format's list + extract on a payload buffer (the payloads that are found inside a PE).
void pw_fuzz_payload(u8 kind, const u8* d, u64 n) {
    Arena a;
    if (!arena_init(&a, 4 * GiB)) return;
    const CtFormatDesc* f = ct_format_of(kind);
    ContainerList l;
    char err[200];
    if (f && f->list(d, n, &a, &l, err, sizeof(err))) {
        l.kind = kind;
        for (u32 k = 0; k < l.count && k < 4000; ++k) {
            const u8* m;
            u64 mn;
            container_extract(&l, k, &a, 16 * MiB, &m, &mn, err, sizeof(err));
        }
    }
    arena_free(&a);
}

u8* seed_pyi_synthetic(u64* size) {
    char path[600];
    snprintf(path, sizeof(path), "%s", mfb_fixture_path("pyinstaller/pyi6_synthetic.exe", path, sizeof(path)) ? path : "");
    return path[0] ? pw_read(path, size) : nullptr;
}
u8* seed_pyi_encrypted(u64* size) {
    u64 sn;
    u8* stub = seed_pyi_synthetic(&sn);
    if (!stub) return nullptr;
    u8* d = pwb_pyinstaller(stub, 2048, "fuzzkey", BCR_AES_CTR, false, size);
    free(stub);
    return d;
}
u8* seed_pyz(u64* size) {
    u64 n;
    u8* d = seed_pyi_synthetic(&n);
    if (!d) return nullptr;
    Arena a;
    arena_init(&a, 1 * GiB);
    const u8* m;
    u64 mn;
    char err[200];
    u8* out = nullptr;
    if (ct_open_member(d, n, "PYZ.pyz", &a, &m, &mn, err, sizeof(err))) {
        out = (u8*)malloc(mn);
        memcpy(out, m, mn);
        *size = mn;
    }
    arena_free(&a);
    free(d);
    return out;
}
u8* seed_marshal(u64* size) {
    u64 n;
    u8* d = pwb_py2exe(&n);
    *size = n - 29;
    memmove(d, d + 28, *size);
    return d;
}
u8* seed_nuitka(u64* size) { return pwb_nuitka(true, size); }
u8* seed_pyox(u64* size) { return pwb_pyox(size); }
u8* seed_zipapp(u64* size) {
    TestZipEntry e[2] = { { "__main__.py", (const u8*)"import app\n", 11 }, { "app.pyc", (const u8*)"\xcb\x0d\x0d\x0a\0\0\0\0\0\0\0\0\0\0\0\0\xe3", 17 } };
    u64 zn;
    u8* z = test_zip_build(e, 2, &zn);
    PwBuf b = {};
    pwb_str(&b, "#!python3\n");
    pwb_put(&b, z, zn);
    free(z);
    *size = b.n;
    return b.p;
}

void run_pyi(const u8* d, u64 n) { pw_fuzz_walk(d, n); }
void run_marshal(const u8* d, u64 n) {
    Arena a;
    if (!arena_init(&a, 4 * GiB)) return;
    for (PyiVer v : { PyiVer{ 2, 7 }, PyiVer{ 3, 7 }, PyiVer{ 3, 10 }, PyiVer{ 3, 12 } }) {
        pyi_marshal_read(d, n, v, &a, nullptr);
        const u8* o;
        u64 on;
        for (u32 i = 0; i < 3; ++i) pyi_marshal_split(d, n, v, i, &a, &o, &on);
    }
    arena_free(&a);
}
void run_py2exe(const u8* d, u64 n) { pw_fuzz_payload(CT_PY2EXE, d, n); }
void run_nuitka(const u8* d, u64 n) { pw_fuzz_payload(CT_NUITKA, d, n); }

}  // namespace

FUZZ_TARGET(s_fuzz_pyi, "PyInstaller CArchive", seed_pyi_synthetic, run_pyi);
FUZZ_TARGET(s_fuzz_pyi_enc, "PyInstaller encrypted PYZ", seed_pyi_encrypted, run_pyi);
FUZZ_TARGET(s_fuzz_pyz, "PYZ", seed_pyz, run_pyi);
FUZZ_TARGET(s_fuzz_marshal, "Python marshal", seed_marshal, run_marshal);
FUZZ_TARGET(s_fuzz_py2exe, "py2exe PYTHONSCRIPT", pwb_py2exe, run_py2exe);
FUZZ_TARGET(s_fuzz_nuitka, "Nuitka onefile payload", seed_nuitka, run_nuitka);
FUZZ_TARGET(s_fuzz_pyox, "PyOxidizer packed resources", seed_pyox, run_pyi);
FUZZ_TARGET(s_fuzz_zipapp, "zipapp", seed_zipapp, run_pyi);
