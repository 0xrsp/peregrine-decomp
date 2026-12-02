// .pyc through the whole tool: flat-file program (functions per code object, nested ones as children, strings,
// imports, EH clauses, listing text), a bundle of members from a zip (mixed Python versions, a header-less member
// given its header back with py_pyc_header_build), a hand-made Python 2.7 pyc, and the fuzz targets.
#include "test.h"
#include "managed_fixtures.h"
#include "api/api.h"
#include "fmt/python/pyc_internal.h"
#include "fmt/vm/isa.h"
#include "fmt/vm/module.h"
#include "fmt/vm/vm_format.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

u8* read_fx(const char* rel, u64* n) {
    char p[600];
    return mgfx_read(mgfx_path(rel, p, sizeof(p)), n);
}

u32 func_named(const Analysis* a, const char* name) {
    char buf[512];
    for (u32 f = 0; f < a->func_count; ++f)
        if (!strcmp(an_func_name(a, f, buf, sizeof(buf)), name)) return f;
    return NONE;
}

bool has_xref(const Analysis* a, Rva from, Rva to, u8 kind) {
    u32 first;
    const u32 n = an_xrefs_to(a, to, &first);
    for (u32 i = 0; i < n; ++i)
        if (a->xrefs[first + i].from == from && a->xrefs[first + i].kind == kind) return true;
    return false;
}

// Instructions of every code object as dis counts them (caches hidden, EXTENDED_ARG included).
u32 dis_insn_count(const Image* img) {
    const PyModuleInfo* mi = (const PyModuleInfo*)img->vm->user;
    u32 total = 0;
    for (u32 i = 0; i < mi->file_count; ++i) {
        const PyMarshal m = py_file_marshal(mi->files[i], img);
        const PyOpTable* t = mi->files[i]->ops;
        for (u32 c = 0; c < m.code_count; ++c) {
            u32 n;
            const u8* code = (const u8*)py_str(&m, m.codes[c].code, &n);
            i64 ext = 0;
            for (u32 off = 0; off < n;) {
                PyIns in;
                i64 next;
                if (!py_decode(t, mi->files[i]->ver, code, n, off, ext, &in, &next)) break;
                ++total;
                ext = next;
                off += in.size;
            }
        }
    }
    return total;
}

bool import_named(const Image* img, const char* name) {
    for (u32 i = 0; i < img->import_count; ++i)
        if (img->imports[i].name && !strcmp(img->imports[i].name, name)) return true;
    return false;
}

}  // namespace

TEST(test_pyc_program, "pyc: flat file program, analysis, listing") {
    u64 n;
    u8* d = read_fx("python/3.12/mg_py35.pyc", &n);
    if (!d) { CHECK(false); return; }
    Program p;
    char err[256];
    if (!program_open_buffer(&p, d, n, "mg_py35.pyc", err, sizeof(err))) { CHECKF(false, "open: %s", err); free(d); return; }
    const Image* img = &p.img;
    const VmModule* m = img->vm;
    CHECK(img->format == FMT_PYC && img->isa == ISA_PYC && img->layout == LAYOUT_FLAT && m && m->version == 0x030C);
    CHECK(m && m->method_count == 38 && m->by_code_count == 38 && img->entry == m->methods[0].code);
    CHECK(import_named(img, "collections.OrderedDict") && import_named(img, "os.path") && import_named(img, "..parent"));
    CHECK(m && m->eh_count > 10);
    Analysis a;
    if (analysis_run(&p, &a, nullptr)) {
        CHECKF(a.func_count == 38, "%u functions", a.func_count);
        u32 py = 0;
        for (u32 f = 0; f < a.func_count; ++f) py += a.funcs[f].isa == ISA_PYC;
        CHECK(py == 38);
        CHECKF(a.insn_count == dis_insn_count(img), "%u instructions (dis: %u)", a.insn_count, dis_insn_count(img));
        const u32 root = an_func_at(&a, img->entry);
        CHECK(root != NONE && (a.funcs[root].flags & FN_ENTRY));
        // Nested code objects are functions named by qualname; the parent's LOAD_CONST refers to them.
        const u32 inc = func_named(&a, "make_counter.<locals>.inc");
        const u32 mc = func_named(&a, "make_counter");
        CHECK(inc != NONE && mc != NONE);
        if (inc != NONE && mc != NONE) {
            u32 first;
            const u32 nx = an_xrefs_to(&a, a.funcs[inc].start, &first);
            bool from_parent = false;
            for (u32 i = 0; i < nx; ++i)
                from_parent |= a.xrefs[first + i].kind == XREF_OFFSET && a.xrefs[first + i].from >= a.funcs[mc].start &&
                               a.xrefs[first + i].from < a.funcs[mc].end;
            CHECK(from_parent);
        }
        // String constants are literals read by LOAD_CONST; the docstring is the first constant of the module.
        const Rva docstr = img->entry;
        u32 lc = NONE;
        for (u32 i = 0; i < m->string_count; ++i) {
            const char* s = (const char*)img->mem + m->strings[i].rva;
            if (!strncmp(s, "Peregrine pyc fixture: syntax valid", 35)) lc = i;
        }
        CHECK(lc != NONE);
        if (lc != NONE) {
            const Rva sr = m->strings[lc].rva;
            CHECK(an_string_at(&a, sr) != NONE && has_xref(&a, docstr + 2, sr, XREF_READ));   // RESUME, then LOAD_CONST 0
        }
        char buf[512];
        an_format_insn(&a, docstr, buf, sizeof(buf));
        CHECKF(!strncmp(buf, "RESUME 0", 8), "got '%s'", buf);
        an_format_insn(&a, docstr + 2, buf, sizeof(buf));
        CHECKF(!strncmp(buf, "LOAD_CONST 0 ('Peregrine pyc fixture", 36) && strstr(buf, "# line 1"), "got '%s'", buf);
        // Jumps resolve to labels inside the function; calls to code objects print the function name.
        if (mc != NONE) {
            bool make_fn = false;
            for (u32 i = 0; i < a.insn_count; ++i) {
                if (a.insns[i].rva < a.funcs[mc].start || a.insns[i].rva >= a.funcs[mc].end) continue;
                an_format_insn(&a, a.insns[i].rva, buf, sizeof(buf));
                if (strstr(buf, "LOAD_CONST") && strstr(buf, "(make_counter.<locals>.inc)")) make_fn = true;
            }
            CHECK(make_fn);
        }
        char dis[4096];
        CHECK(py_dis_text(img, 0, dis, sizeof(dis)) > 100 && strstr(dis, "RESUME"));
        analysis_free(&a);
    }
    program_close(&p);
    free(d);
}

TEST(test_pyc_bundle, "pyc: bundle of pyc members (mixed versions, rebuilt header)") {
    u64 n1, n2, n3;
    u8* a1 = read_fx("python/3.12/mg_py38.pyc", &n1);
    u8* a2 = read_fx("python/3.12/mg_py36.pyc", &n2);
    u8* a3 = read_fx("python/3.5/mg_py35.pyc", &n3);
    if (!a1 || !a2 || !a3) { CHECK(false); free(a1); free(a2); free(a3); return; }
    // A PYZ-style member: marshal data without a header, given the 3.12 header back.
    u8* hl = (u8*)malloc(n2);
    const u32 hs = py_pyc_header_build(0x030C, hl, 16);
    CHECK(hs == 16);
    memcpy(hl + hs, a2 + 16, n2 - 16);
    const u8 readme[] = "not code";
    const TestZipEntry es[] = { { "app/__main__.pyc", a1, n1 }, { "README.txt", readme, sizeof(readme) },
                                { "app/util.pyc", hl, n2 }, { "legacy/__pycache__/old.cpython-35.pyc", a3, n3 } };
    u64 zs;
    u8* zip = test_zip_build(es, 4, &zs);
    Program p;
    char err[256];
    if (!program_open_buffer(&p, zip, zs, "app.zip", err, sizeof(err))) {
        CHECKF(false, "open: %s", err);
    } else {
        const Image* img = &p.img;
        CHECK(img->format == FMT_BUNDLE && img->isa == ISA_PYC && img->vm && img->seg_count >= 3);
        const PyModuleInfo* mi = img->vm ? (const PyModuleInfo*)img->vm->user : nullptr;
        CHECK(mi && mi->file_count == 3);
        if (mi && mi->file_count == 3) {
            CHECK(!strcmp(mi->files[0]->module, "app.__main__") && !strcmp(mi->files[1]->module, "app.util") &&
                  !strcmp(mi->files[2]->module, "legacy.old"));
            CHECK(mi->files[2]->ver == 0x0305 && mi->files[1]->ver == 0x030C);
        }
        CHECK(img->entry != RVA_NONE && img->vm && img->entry == img->vm->methods[0].code);    // __main__ is the entry
        Analysis a;
        if (analysis_run(&p, &a, nullptr)) {
            CHECKF(a.insn_count == dis_insn_count(img), "%u instructions (dis: %u)", a.insn_count, dis_insn_count(img));
            const u32 f = func_named(&a, "app.util:fstrings");
            const u32 g = func_named(&a, "legacy.old:make_counter.<locals>.inc");
            CHECK(f != NONE && g != NONE);
            char buf[512];
            if (g != NONE) {
                an_format_insn(&a, a.funcs[g].start, buf, sizeof(buf));        // 3.5: variable-length, no RESUME
                CHECKF(!strncmp(buf, "LOAD_DEREF 0 (count)", 20), "got '%s'", buf);
            }
            analysis_free(&a);
        }
        program_close(&p);
    }
    free(zip);
    free(hl);
    free(a1);
    free(a2);
    free(a3);
}

namespace {

// A tiny Python 2.7 pyc (no 2.x interpreter in the toolchains): def f(a): return a + 1 / module: f = <code>.
u8* make_py27(u64* size) {
    static const u8 F_CODE[] = { 0x7C, 0x00, 0x00, 0x64, 0x01, 0x00, 0x17, 0x53 };   // LOAD_FAST 0; LOAD_CONST 1; BINARY_ADD; RETURN_VALUE
    static const u8 M_CODE[] = { 0x64, 0x00, 0x00, 0x84, 0x00, 0x00, 0x5A, 0x00, 0x00, 0x64, 0x01, 0x00, 0x53 };
    u8 b[512];
    u32 n = 0;
    auto u8_ = [&](u8 v) { b[n++] = v; };
    auto i32 = [&](u32 v) { for (u32 k = 0; k < 4; ++k) b[n++] = (u8)(v >> (8 * k)); };
    auto str = [&](char t, const void* s, u32 len) { u8_((u8)t); i32(len); memcpy(b + n, s, len); n += len; };
    auto code_head = [&](u32 argc, u32 nloc, u32 stack, u32 flags) { u8_('c'); i32(argc); i32(nloc); i32(stack); i32(flags); };
    const u8 hdr[] = { 0x03, 0xF3, 0x0D, 0x0A, 0, 0, 0, 0x5F };
    memcpy(b, hdr, 8);
    n = 8;
    code_head(0, 0, 1, 0x40);                       // module
    str('s', M_CODE, sizeof(M_CODE));
    u8_('('); i32(2);                               // consts: (<code f>, None)
    code_head(1, 1, 2, 0x43);                       // f
    str('s', F_CODE, sizeof(F_CODE));
    u8_('('); i32(2); u8_('N'); u8_('i'); i32(1);   // consts (None, 1)
    u8_('('); i32(0);                               // names
    u8_('('); i32(1); str('t', "a", 1);             // varnames ('a',)  (interned -> stringref 0)
    u8_('('); i32(0); u8_('('); i32(0);             // freevars, cellvars
    str('s', "m.py", 4);                            // filename
    str('t', "f", 1);                               // name (interned -> stringref 1)
    i32(1);                                         // firstlineno
    str('s', "", 0);                                // lnotab
    u8_('N');
    u8_('('); i32(1); u8_('R'); i32(1);             // names ('f',) via stringref 1
    u8_('('); i32(0); u8_('('); i32(0); u8_('('); i32(0);
    str('s', "m.py", 4);
    str('t', "<module>", 8);
    i32(1);
    str('s', "", 0);
    u8* r = (u8*)malloc(n);
    memcpy(r, b, n);
    *size = n;
    return r;
}

}  // namespace

TEST(test_pyc_py27, "pyc: Python 2.7 layout (hand-made pyc)") {
    u64 n;
    u8* d = make_py27(&n);
    CHECK(py_pyc_detect(d, n));
    Program p;
    char err[256];
    if (!program_open_buffer(&p, d, n, "m.pyc", err, sizeof(err))) { CHECKF(false, "open: %s", err); free(d); return; }
    const Image* img = &p.img;
    CHECK(img->format == FMT_PYC && img->vm && img->vm->method_count == 2 && img->vm->version == 0x0207);
    char dis[2048];
    const u32 len = py_dis_text(img, 1, dis, sizeof(dis));
    const char* want = "  1           0 LOAD_FAST                0 (a)\n"
                       "              3 LOAD_CONST               1 (1)\n"
                       "              6 BINARY_ADD\n"
                       "              7 RETURN_VALUE";
    CHECKF(len && !strcmp(dis, want), "2.7 dis:\n%s", dis);
    Analysis a;
    if (analysis_run(&p, &a, nullptr)) {
        CHECK(a.func_count == 2 && func_named(&a, "f") != NONE);
        char buf[256];
        an_format_insn(&a, img->entry + 3, buf, sizeof(buf));
        CHECKF(!strcmp(buf, "MAKE_FUNCTION 0"), "got '%s'", buf);
        analysis_free(&a);
    }
    program_close(&p);
    free(d);
}

// ---- fuzz targets: the default run opens + analyses + formats every instruction + runs every provider (manifest,
// code / consts / exceptions / dis tables), i.e. marshal, code objects, line / exception tables and repr. ----

static u8* seed_pyc312(u64* size) { return read_fx("python/3.12/mg_py36.pyc", size); }
static u8* seed_pyc314(u64* size) { return read_fx("python/3.14/mg_py311.pyc", size); }
static u8* seed_pyc35(u64* size) { return read_fx("python/3.5/mg_py35.pyc", size); }
FUZZ_TARGET(s_fuzz_pyc312, "pyc 3.12 (marshal + code objects + dis)", seed_pyc312, nullptr);
FUZZ_TARGET(s_fuzz_pyc314, "pyc 3.14 (exception / location tables)", seed_pyc314, nullptr);
FUZZ_TARGET(s_fuzz_pyc35, "pyc 3.5 (variable-length code, lnotab)", seed_pyc35, nullptr);
FUZZ_TARGET(s_fuzz_pyc27, "pyc 2.7 (string refs)", make_py27, nullptr);
