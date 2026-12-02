// marshal reader (fmt/python/marshal.*) against marshal.loads: every edge-case blob written by Python 3.5 / 3.11 / 3.14
// in every marshal format version they support (tests/fixtures/managed/python/<v>/marshal, py_marshal.py), plus
// malformed input (truncation, bad references, recursion) and the pyc header / magic API.
#include "test.h"
#include "managed_fixtures.h"
#include "core/arena.h"
#include "fmt/python/pyc_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

int cmp_i64(const void* a, const void* b) {
    const i64 x = *(const i64*)a, y = *(const i64*)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

// py_marshal.show(): sets sorted, containers recursive, code objects summarized, the rest repr().
void show(PyOut* o, const PyMarshal* m, u32 id, u32 ver, u32 depth) {
    const PyObj* x = py_obj(m, id);
    if (!x || depth > 1000) { py_puts(o, "?"); return; }
    switch (x->kind) {
        case PYT_SET: case PYT_FROZENSET: {
            i64* v = (i64*)malloc((x->n ? x->n : 1) * sizeof(i64));
            for (u32 k = 0; k < x->n; ++k) { const PyObj* e = py_obj(m, py_item(m, id, k)); v[k] = e ? e->i : 0; }
            qsort(v, x->n, sizeof(i64), cmp_i64);
            py_puts(o, x->kind == PYT_SET ? "set([" : "frozenset([");
            for (u32 k = 0; k < x->n; ++k) py_putf(o, "%s%lld", k ? ", " : "", (long long)v[k]);
            py_puts(o, "])");
            free(v);
            return;
        }
        case PYT_TUPLE: case PYT_LIST:
            py_putc(o, x->kind == PYT_TUPLE ? '(' : '[');
            for (u32 k = 0; k < x->n; ++k) { if (k) py_puts(o, ", "); show(o, m, py_item(m, id, k), ver, depth + 1); }
            if (x->kind == PYT_TUPLE && x->n == 1) py_putc(o, ',');
            py_putc(o, x->kind == PYT_TUPLE ? ')' : ']');
            return;
        case PYT_CODE: {
            const PyCode& c = m->codes[x->at];
            char name[256];
            py_str_copy(m, c.name, name, sizeof(name));
            py_putf(o, "<code %s args=%d consts=%u names=", name, c.argcount, py_len(m, c.consts));
            py_repr(o, m, c.names, ver);
            py_putc(o, '>');
            return;
        }
        default: py_repr(o, m, id, ver); return;
    }
}

}  // namespace

TEST(test_pyc_marshal_fixtures, "pyc: marshal edge cases vs marshal.loads (3.5 / 3.11 / 3.14, formats 0 - 5)") {
    static const char* const DIRS[] = { "3.5", "3.11", "3.14" };
    static const u32 VERS[] = { 0x0305, 0x030B, 0x030E };
    Arena a;
    if (!arena_init(&a, 256 * MiB)) { CHECK(false); return; }
    char* buf = (char*)malloc(1 << 20);
    u32 blobs = 0, bad = 0;
    for (u32 d = 0; d < 3; ++d) {
        char rel[128], p[600];
        snprintf(rel, sizeof(rel), "python/%s/marshal/marshal.txt", DIRS[d]);
        u64 n;
        char* txt = (char*)mgfx_read(mgfx_path(rel, p, sizeof(p)), &n);
        CHECKF(txt != nullptr, "%s", rel);
        if (!txt) continue;
        txt = (char*)realloc(txt, n + 1);
        txt[n] = 0;
        for (char* line = txt; line && *line;) {
            char* e = strchr(line, '\n');
            if (e) *e = 0;
            char file[64];
            unsigned size;
            char sha[32];
            int used = 0;
            if (line[0] != '#' && sscanf(line, "%63s %u %31s %n", file, &size, sha, &used) == 3 && used > 0) {
                const char* truth = line + used;
                snprintf(rel, sizeof(rel), "python/%s/marshal/%s", DIRS[d], file);
                u64 bn;
                u8* bin = mgfx_read(mgfx_path(rel, p, sizeof(p)), &bn);
                CHECKF(bin && bn == size, "%s size", rel);
                if (bin) {
                    arena_reset(&a);
                    PyMarshal m;
                    const bool ok = py_marshal_read(bin, (u32)bn, 0, VERS[d], &a, &m);
                    PyOut o = py_out(buf, 1 << 20);
                    if (ok) show(&o, &m, m.root, VERS[d], 0);
                    ++blobs;
                    const bool same = ok && !m.truncated && m.end == bn && !strcmp(buf, truth);
                    if (!same && bad++ < 5) printf("    %s: %s\n      mine:  %.300s\n      truth: %.300s\n", rel, m.err, buf, truth);
                    free(bin);
                }
            }
            line = e ? e + 1 : nullptr;
        }
        free(txt);
    }
    CHECKF(!bad && blobs == 241, "marshal: %u of %u blobs differ (241 expected)", bad, blobs);
    free(buf);
    arena_free(&a);
}

TEST(test_pyc_marshal_malformed, "pyc: malformed marshal (truncation, refs, depth, sizes)") {
    Arena a;
    if (!arena_init(&a, 64 * MiB)) { CHECK(false); return; }
    PyMarshal m;
    // Truncated int / string / tuple.
    const u8 t1[] = { 'i', 1, 2 };
    CHECK(!py_marshal_read(t1, sizeof(t1), 0, 0x030C, &a, &m) && m.truncated);
    const u8 t2[] = { 'u', 10, 0, 0, 0, 'a', 'b' };
    CHECK(!py_marshal_read(t2, sizeof(t2), 0, 0x030C, &a, &m) && m.truncated);
    const u8 t3[] = { '(', 0xFF, 0xFF, 0xFF, 0x7F, 'N' };       // 2^31-1 items in 6 bytes
    CHECK(!py_marshal_read(t3, sizeof(t3), 0, 0x030C, &a, &m) && m.truncated);
    // References: out of range, to a code object being read (CPython: invalid), shared object.
    const u8 r1[] = { 'r', 0, 0, 0, 0 };
    CHECK(!py_marshal_read(r1, sizeof(r1), 0, 0x030C, &a, &m));
    const u8 r2[] = { ')', 2, 'z' | 0x80, 1, 'x', 'r', 0, 0, 0, 0 };
    CHECK(py_marshal_read(r2, sizeof(r2), 0, 0x030C, &a, &m) && py_item(&m, m.root, 0) == py_item(&m, m.root, 1));
    const u8 r3[] = { '(' | 0x80, 1, 0, 0, 0, 'r', 0, 0, 0, 0 };   // tuple containing itself (allowed, a cycle)
    CHECK(py_marshal_read(r3, sizeof(r3), 0, 0x030C, &a, &m) && py_item(&m, m.root, 0) == m.root);
    {
        char out[256];
        PyOut o = py_out(out, sizeof(out));
        py_repr(&o, &m, m.root, 0x030C);                       // cycle: capped, no crash
        CHECK(o.len > 0);
    }
    // Deep nesting: 5000 single-item lists -> depth error, no stack overflow.
    u8* deep = (u8*)malloc(5000 * 5 + 1);
    for (u32 k = 0; k < 5000; ++k) { deep[k * 5] = '['; deep[k * 5 + 1] = 1; deep[k * 5 + 2] = deep[k * 5 + 3] = deep[k * 5 + 4] = 0; }
    deep[5000 * 5] = 'N';
    CHECK(!py_marshal_read(deep, 5000 * 5 + 1, 0, 0x030C, &a, &m) && strstr(m.err, "deep"));
    free(deep);
    // Unknown type code, bad long digit, Python 2 string refs.
    const u8 u1[] = { 'Q' };
    CHECK(!py_marshal_read(u1, 1, 0, 0x030C, &a, &m));
    const u8 l1[] = { 'l', 1, 0, 0, 0, 0xFF, 0xFF };
    CHECK(!py_marshal_read(l1, sizeof(l1), 0, 0x030C, &a, &m));
    const u8 p2[] = { '(', 2, 0, 0, 0, 't', 2, 0, 0, 0, 'h', 'i', 'R', 0, 0, 0, 0 };
    CHECK(py_marshal_read(p2, sizeof(p2), 0, 0x0207, &a, &m) && py_item(&m, m.root, 0) == py_item(&m, m.root, 1) &&
          py_str_eq(&m, py_item(&m, m.root, 1), "hi"));
    // Big longs print exactly; reprs of floats / strings.
    char out[512];
    PyOut o = py_out(out, sizeof(out));
    py_repr_float(&o, 1e16, true); py_putc(&o, ' ');
    py_repr_float(&o, 123456789012345.6, true); py_putc(&o, ' ');
    py_repr_float(&o, 0.0001, true); py_putc(&o, ' ');
    py_repr_float(&o, 1.5e-5, true); py_putc(&o, ' ');
    py_repr_float(&o, -0.0, true); py_putc(&o, ' ');
    py_repr_utf8(&o, "it's", 4, false); py_putc(&o, ' ');
    py_repr_utf8(&o, "a\"b'c\x01\xc2\xa0", 8, false);
    CHECKF(!strcmp(out, "1e+16 123456789012345.6 0.0001 1.5e-05 -0.0 \"it's\" 'a\"b\\'c\\x01\\xa0'"), "reprs: %s", out);
    arena_free(&a);
}

TEST(test_pyc_header_api, "pyc: magic numbers, versions, header rebuild") {
    bool exact;
    CHECK(py_version_for_magic(3531, &exact) == 0x030C && exact);
    CHECK(py_version_for_magic(3517, &exact) == 0x030C && !exact);           // 3.12a5
    CHECK(py_version_for_magic(62211, &exact) == 0x0207 && exact);
    CHECK(py_version_for_magic(3351, &exact) == 0x0305 && exact);
    CHECK(py_version_for_magic(3350, &exact) == 0x0305 && !exact);           // 3.5b3 (3.5.0 / 3.5.1)
    CHECK(py_version_for_magic(3660, &exact) == 0x030E && !exact);           // a future 3.15: newest tables
    CHECK(py_version_for_magic(20121, &exact) == 0);                          // Python 1.5: not supported
    CHECK(py_version_for_magic(1234, &exact) == 0);
    CHECK(py_magic_for_version(0x030E) == 3627 && py_magic_for_version(0x0207) == 62211 && py_magic_for_version(0x0310) == 0);
    CHECK(py_version_parse("python312.dll") == 0x030C && py_version_parse("libpython3.11.so.1.0") == 0x030B &&
          py_version_parse("3.8") == 0x0308 && py_version_parse("python27.dll") == 0x0207 && py_version_parse("abc") == 0);
    u8 h[16];
    CHECK(py_pyc_header_build(0x030C, h, sizeof(h)) == 16 && h[0] == 0xCB && h[1] == 0x0D && h[2] == '\r' && h[3] == '\n');
    CHECK(py_pyc_header_build(0x0305, h, sizeof(h)) == 12 && py_pyc_header_build(0x0207, h, sizeof(h)) == 8);
    CHECK(py_pyc_header_build(0x030C, h, 8) == 0 && py_pyc_header_build(0x0400, h, 16) == 0);
    const u8 magic[4] = { 0xF3, 0x0D, 0x0D, 0x0A };
    CHECK(py_pyc_header_from_magic(magic, h, sizeof(h)) == 16 && h[0] == 0xF3);
    // Detection: header + code object byte.
    u8 pyc[32] = {};
    py_pyc_header_build(0x030C, pyc, sizeof(pyc));
    pyc[16] = 0xE3;
    CHECK(py_pyc_detect(pyc, sizeof(pyc)));
    pyc[16] = 'N';
    CHECK(!py_pyc_detect(pyc, sizeof(pyc)));
    pyc[16] = 0xE3;
    pyc[4] = 7;                                                               // flags > 3
    CHECK(!py_pyc_detect(pyc, sizeof(pyc)));
}
