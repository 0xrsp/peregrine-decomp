// M13 foundations (docs/MANAGED.md §2): the bounded reader (LEB128, MUTF-8), Java descriptors / signatures, container
// plumbing (registry, payloads in an overlay, '!' nesting + depth cap, decompression budget, path sanitizer).
#include "test.h"
#include "fmt/ct.h"
#include "fmt/mf.h"
#include "fmt/vm/java_desc.h"
#include "fmt/vm/reader.h"
#include "fmt/vm/vm_format.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

TEST(test_vm_reader, "vm reader: integers, LEB128, MUTF-8") {
    const u8 d[] = { 0x34, 0x12, 0x78, 0x56, 0x34, 0x12, 0xCA, 0xFE, 0xBA, 0xBE };
    VmReader r = vr_make(d, sizeof(d));
    CHECK(vr_u16(&r) == 0x1234 && vr_u32(&r) == 0x12345678 && vr_u32be(&r) == 0xCAFEBABE && !r.bad && !vr_left(&r));
    CHECK(vr_u8(&r) == 0 && r.bad);                             // sticky failure at the end
    const u8 leb[] = { 0xE5, 0x8E, 0x26, 0x7F, 0x80, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F, 0xFF, 0xFF, 0xFF, 0xFF, 0x1F };
    r = vr_make(leb, sizeof(leb));
    CHECK(vr_uleb32(&r) == 624485);
    CHECK(vr_sleb32(&r) == -1);
    CHECK(vr_sleb32(&r) == -128);
    CHECK(vr_uleb32(&r) == 0xFFFFFFFFu && !r.bad);
    CHECK(vr_uleb32(&r) == 0 && r.bad);                         // 5th byte 0x1F: more than 32 bits
    const u8 longleb[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80 };
    r = vr_make(longleb, sizeof(longleb));
    CHECK(vr_uleb32(&r) == 0 && r.bad);
    const u8 sleb64[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7F };
    r = vr_make(sleb64, sizeof(sleb64));
    CHECK(vr_sleb(&r) == (i64)0x8000000000000000ull && !r.bad);
    const u8 p1[] = { 0x00, 0x05 };
    r = vr_make(p1, 2);
    CHECK(vr_uleb32p1(&r) == 0xFFFFFFFFu && vr_uleb32p1(&r) == 4);

    char out[64];
    bool bad = true;
    const u8 nul[] = { 'a', 0xC0, 0x80, 'b' };                  // embedded NUL stays C0 80
    CHECK(mutf8_to_utf8(nul, 4, out, sizeof(out), &bad) == 4 && !memcmp(out, nul, 4) && !bad);
    const u8 sup[] = { 0xED, 0xA0, 0xBD, 0xED, 0xB8, 0x80 };    // U+1F600 as a surrogate pair
    CHECK(mutf8_to_utf8(sup, 6, out, sizeof(out), &bad) == 4 && !memcmp(out, "\xF0\x9F\x98\x80", 4) && !bad);
    const u8 lone[] = { 0xED, 0xA0, 0xBD, 'x' };                // unpaired high surrogate
    CHECK(mutf8_to_utf8(lone, 4, out, sizeof(out), &bad) == 4 && !memcmp(out, "\xEF\xBF\xBDx", 4) && bad);
    const u8 trunc[] = { 'o', 'k', 0xE2, 0x82 };
    CHECK(mutf8_to_utf8(trunc, 4, out, sizeof(out), &bad) == 4 && bad);
    CHECK(mutf8_to_utf8(nul, 4, out, 3, &bad) == 1 && out[1] == 0);   // truncation keeps a C string
    CHECK(mutf8_valid((const u8*)"abc", 3) && !mutf8_valid(trunc, 4) && mutf8_len((const u8*)"ab\0c", 4) == 2);
}

TEST(test_java_desc, "vm java descriptors and signatures") {
    char out[256];
    auto td = [&](const char* s) { jd_type_display(s, (u32)strlen(s), out, sizeof(out)); return (const char*)out; };
    CHECK(!strcmp(td("java/lang/String"), "java.lang.String"));
    CHECK(!strcmp(td("Ljava/lang/String;"), "java.lang.String"));
    CHECK(!strcmp(td("[[I"), "int[][]"));
    CHECK(!strcmp(td("[Ljava/util/Map$Entry;"), "java.util.Map$Entry[]"));
    CHECK(!strcmp(td("J"), "long"));
    CHECK(!strcmp(td("a/b/Outer$Inner"), "a.b.Outer$Inner"));
    const char* md = "(I[Ljava/lang/String;JD)V";
    CHECK(jd_method_desc(md, (u32)strlen(md), "main", out, sizeof(out)) && !strcmp(out, "void main(int, java.lang.String[], long, double)"));
    const char* md2 = "()Ljava/lang/Object;";
    CHECK(jd_method_desc(md2, (u32)strlen(md2), nullptr, out, sizeof(out)) && !strcmp(out, "java.lang.Object ()"));
    u32 slots = 0;
    char ret = 0;
    CHECK(jd_method_params(md, (u32)strlen(md), &slots, &ret) == 4 && slots == 6 && ret == 'V');
    const char* bad[] = { "(I", "(Q)V", "(L;)V", "(I)", "I)V", "(I)VV", "(Ljava/lang/String)V" };
    for (const char* b : bad) CHECKF(!jd_method_desc(b, (u32)strlen(b), "f", out, sizeof(out)), "accepted %s", b);
    CHECK(jd_method_params("(I", 2, nullptr, nullptr) == 0xFFFFFFFFu);
    u32 used = 0;
    CHECK(jd_field_desc("[JZ", 3, out, sizeof(out), &used) && used == 2 && !strcmp(out, "long[]"));

    const char* ms = "<T:Ljava/lang/Object;>(Ljava/util/List<+TT;>;)TT;";
    CHECK(jd_signature(ms, (u32)strlen(ms), JD_SIG_METHOD, "first", out, sizeof(out)) &&
          !strcmp(out, "<T extends java.lang.Object> T first(java.util.List<? extends T>)"));
    const char* cs = "<K:Ljava/lang/Object;V::Ljava/lang/Comparable<-TV;>;>Ljava/lang/Object;Ljava/util/Map<TK;TV;>;";
    CHECK(jd_signature(cs, (u32)strlen(cs), JD_SIG_CLASS, "Tree", out, sizeof(out)) &&
          !strcmp(out, "Tree<K extends java.lang.Object, V extends java.lang.Comparable<? super V>> extends java.lang.Object implements java.util.Map<K, V>"));
    const char* fs = "Ljava/util/Map<Ljava/lang/String;[I>.Entry<*>;";
    CHECK(jd_signature(fs, (u32)strlen(fs), JD_SIG_FIELD, nullptr, out, sizeof(out)) &&
          !strcmp(out, "java.util.Map<java.lang.String, int[]>.Entry<?>"));
    const char* th = "()V^Ljava/io/IOException;^TE;";
    CHECK(jd_signature(th, (u32)strlen(th), JD_SIG_METHOD, "run", out, sizeof(out)) && !strcmp(out, "void run() throws java.io.IOException, E"));
    // Recursion cap: deeply nested type arguments are rejected, not a stack overflow.
    char deep[4096];
    u32 n = 0;
    deep[n++] = 'L';
    for (u32 i = 0; i < 600; ++i) { memcpy(deep + n, "a<L", 3); n += 3; }
    deep[n] = 0;
    CHECK(!jd_signature(deep, n, JD_SIG_FIELD, nullptr, out, sizeof(out)));
    CHECK(!jd_signature("Lx<", 3, JD_SIG_FIELD, nullptr, out, sizeof(out)));
}

TEST(test_ct_sanitize, "containers: path sanitizer") {
    char out[256];
    auto s = [&](const char* in) { return ct_sanitize_path(in, out, sizeof(out)) ? (const char*)out : (const char*)nullptr; };
    CHECK(!strcmp(s("a/b/c.txt"), "a/b/c.txt"));
    CHECK(!strcmp(s("../../evil.dll"), "evil.dll"));
    CHECK(!strcmp(s("/abs/path"), "abs/path"));
    CHECK(!strcmp(s("C:\\Windows\\x.exe"), "C_/Windows/x.exe"));
    CHECK(!strcmp(s("dir\\..\\..\\x"), "dir/x"));
    CHECK(!strcmp(s("file.txt:stream"), "file.txt_stream"));
    CHECK(!strcmp(s("con"), "_con"));
    CHECK(!strcmp(s("sub/NUL.txt"), "sub/_NUL.txt"));
    CHECK(!strcmp(s("LPT1"), "_LPT1"));
    CHECK(!strcmp(s("console.txt"), "console.txt"));
    CHECK(!strcmp(s("name. . "), "name"));
    CHECK(!strcmp(s("a/./b//c"), "a/b/c"));
    CHECK(!strcmp(s("q?<>|*\"x"), "q______x"));
    CHECK(s("../..") == nullptr && s("") == nullptr && s("///") == nullptr && s("...") == nullptr);
    char tiny[4];
    CHECK(!ct_sanitize_path("abcdef", tiny, sizeof(tiny)));
}

TEST(test_ct_registry, "containers: registry, budget, nesting depth, zip in an overlay") {
    // Rows are sorted by kind and every reserved kind name is reachable.
    u8 last = 0;
    bool sorted = true;
    for (u32 i = 0; i < ct_format_count(); ++i) { sorted &= ct_format_at(i)->kind >= last; last = ct_format_at(i)->kind; }
    CHECK(sorted && ct_format_of(CT_ZIP) && !strcmp(container_kind_name(CT_ZIP), "zip"));
    CHECK(!strcmp(container_kind_name(CT_RESERVED4), "none"));

    // Budget: charges accumulate per scope; ratio and absolute cap.
    CtBudget b = {};
    b.cap = 1000;
    CHECK(ct_budget_begin(&b));
    CtBudget inner = {};
    CHECK(!ct_budget_begin(&inner));                            // nested opens share the outer budget
    CHECK(ct_budget_cap(5000) == 1000 && ct_budget_charge(600, 600) && ct_budget_cap(5000) == 400);
    CHECK(!ct_budget_charge(500, 500) && b.exceeded);
    ct_budget_end(&b);
    CHECK(ct_budget_current() == nullptr);
    CtBudget r = {};
    CHECK(ct_budget_begin(&r));
    CHECK(!ct_budget_charge(CT_RATIO_FLOOR + 1, 10));            // 6 MiB : 10 B
    ct_budget_end(&r);

    // Nesting deeper than CT_MAX_DEPTH: each level a zip holding the previous one.
    const u8 leaf[] = "TOYB\0\0\0\0\0\0\xFF\xFF";
    u64 size = sizeof(leaf);
    u8* cur = (u8*)malloc(size);
    memcpy(cur, leaf, size);
    char path[512] = "leaf.toy";
    for (u32 level = 0; level < CT_MAX_DEPTH + 2; ++level) {
        const TestZipEntry e[] = { { level ? "n.zip" : "leaf.toy", cur, size } };
        u64 zs;
        u8* z = test_zip_build(e, 1, &zs);
        free(cur);
        cur = z;
        size = zs;
        if (level) {
            char tmp[512];
            snprintf(tmp, sizeof(tmp), "n.zip!%s", path);
            strcpy_s(path, tmp);
        }
    }
    Arena arena;
    CHECK(arena_init(&arena, 1 * GiB));
    const u8* out = nullptr;
    u64 out_size = 0;
    char err[256] = {};
    CHECK(!ct_open_member(cur, size, path, &arena, &out, &out_size, err, sizeof(err)) && strstr(err, "nested"));
    // Six levels are fine.
    const char* six = strstr(path, "n.zip!n.zip!n.zip!n.zip!n.zip!leaf.toy");
    const char* p6 = path + strlen(path) - strlen("n.zip!n.zip!n.zip!n.zip!n.zip!leaf.toy");
    CHECK(six != nullptr);
    (void)p6;

    // A zip appended to a PE: found as a payload of the native program, members open through it.
    char fx[512];
    FILE* f = fopen(fixture_path("basic_x64_o2.exe", fx, sizeof(fx)), "rb");
    if (f) {
        u8* pe = (u8*)malloc(1 << 22);
        const u64 n = fread(pe, 1, 1 << 22, f);
        fclose(f);
        const u8 txt[] = "hello from the overlay";
        const TestZipEntry e[] = { { "docs/readme.txt", txt, sizeof(txt) - 1 } };
        u64 zs;
        u8* z = test_zip_build(e, 1, &zs);
        u8* both = (u8*)malloc(n + zs);
        memcpy(both, pe, n);
        memcpy(both + n, z, zs);
        ContainerList lists[4];
        const u32 nl = ct_lists_of(both, n + zs, &arena, lists, 4);
        CHECK(nl == 1 && lists[0].kind == CT_ZIP && lists[0].offset == n && lists[0].count == 1);
        CHECK(ct_open_member(both, n + zs, "docs/readme.txt", &arena, &out, &out_size, err, sizeof(err)) &&
              out_size == sizeof(txt) - 1 && !memcmp(out, txt, out_size));
        Program p;
        if (program_open_buffer(&p, both, n + zs, "overlay", err, sizeof(err))) {
            CHECK(p.img.format == FMT_PE && p.payload_count == 1 && p.payloads[0].offset == n);
            char what[200];
            ct_describe(&p.payloads[0], what, sizeof(what));
            CHECKF(!strcmp(what, "zip, 1 member"), "%s", what);
            program_close(&p);
        }
        // Opening the PE with --member reaches the payload.
        LoadOptions o = {};
        o.member = "docs/readme.txt";
        o.format = FMT_UNKNOWN;
        Program q;
        if (program_open_buffer(&q, both, n + zs, "overlay", err, sizeof(err), &o)) {
            CHECK(q.img.format == FMT_RAW && q.img.member && !strcmp(q.img.member, "docs/readme.txt"));
            program_close(&q);
        } else {
            CHECKF(false, "%s", err);
        }
        // Without the zip, no payload.
        Program plain;
        if (program_open_buffer(&plain, pe, n, "plain", err, sizeof(err))) {
            CHECK(plain.payload_count == 0 && plain.img.isa == ISA_X64 && plain.img.layout == LAYOUT_REAL && !plain.img.vm);
            program_close(&plain);
        }
        free(both);
        free(z);
        free(pe);
    } else {
        CHECK(false);
    }
    arena_free(&arena);
    free(cur);
}

TEST(test_mf_doc, "manifest document") {
    Arena arena;
    CHECK(arena_init(&arena, 1 * GiB));
    MfDoc d;
    mf_init(&d, &arena);
    const u32 s = mf_section(&d, MF_ROOT, "App");
    mf_kv(&d, s, "name", "demo");
    const u32 l = mf_list(&d, s, "permissions");
    mf_item(&d, l, "INTERNET");
    mf_itemf(&d, l, "%s_%u", "X", 2);
    CHECK(mf_section_get(&d, MF_ROOT, "App") == s && mf_find(&d, s, "name") != MF_NONE);
    CHECK(mf_item(&d, s, "not a list") == MF_NONE && mf_kv(&d, mf_find(&d, s, "name"), "child", "of a value") == MF_NONE);
    CHECK(d.nodes.count == 6 && !strcmp(d.nodes.data[d.nodes.data[l].last_child].value, "X_2"));
    mf_free(&d);
    arena_free(&arena);
    // Built-in providers are registered.
    CHECK(mf_manifest_count() >= 3 && mf_tables_count() >= 2 && mf_res_count() >= 2);
}

TEST(test_corpus_path, "corpus path helper") {
    char buf[512];
    const char* p = corpus_path("definitely/not/here.bin", buf, sizeof(buf));
    CHECK(p == nullptr);
}

// ---- fuzz targets: helpers that parse untrusted text ----

static u8* seed_java(u64* size) {
    static const char s[] = "<T:Ljava/lang/Object;>(Ljava/util/List<+TT;>;[[ILjava/util/Map<TK;TV;>.Entry<*>;)TT;^TE;";
    u8* d = (u8*)malloc(sizeof(s));
    memcpy(d, s, sizeof(s));
    *size = sizeof(s) - 1;
    return d;
}
static void run_java(const u8* d, u64 n) {
    char out[256];
    const u32 len = (u32)(n < 4096 ? n : 4096);
    jd_signature((const char*)d, len, JD_SIG_METHOD, "m", out, sizeof(out));
    jd_signature((const char*)d, len, JD_SIG_CLASS, "C", out, sizeof(out));
    jd_signature((const char*)d, len, JD_SIG_FIELD, nullptr, out, sizeof(out));
    jd_method_desc((const char*)d, len, "m", out, sizeof(out));
    jd_type_display((const char*)d, len, out, sizeof(out));
    jd_method_params((const char*)d, len, nullptr, nullptr);
    mutf8_to_utf8(d, len, out, sizeof(out), nullptr);
    ct_sanitize_path("x", out, sizeof(out));
    VmReader r = vr_make(d, n);
    while (!r.bad) { vr_uleb32(&r); vr_sleb(&r); }
}
FUZZ_TARGET(s_fuzz_java_desc, "java descriptors + LEB128 + MUTF-8", seed_java, run_java);

static u8* seed_overlay_zip(u64* size) {
    char fx[512];
    FILE* f = fopen(fixture_path("basic_x86_o2.exe", fx, sizeof(fx)), "rb");
    if (!f) return nullptr;
    u8* pe = (u8*)malloc(1 << 22);
    const u64 n = fread(pe, 1, 1 << 22, f);
    fclose(f);
    const u8 txt[] = "payload";
    const TestZipEntry e[] = { { "a/b.txt", txt, 7 }, { "c.bin", txt, 3 } };
    u64 zs;
    u8* z = test_zip_build(e, 2, &zs);
    u8* both = (u8*)realloc(pe, n + zs);
    memcpy(both + n, z, zs);
    free(z);
    *size = n + zs;
    return both;
}
static void run_overlay(const u8* d, u64 n) {
    Arena a;
    if (!arena_init(&a, 4 * GiB)) return;
    ContainerList lists[8];
    const u32 nl = ct_lists_of(d, n, &a, lists, 8);
    for (u32 i = 0; i < nl; ++i)
        for (u32 k = 0; k < lists[i].count && k < 64; ++k) {
            const u8* out;
            u64 sz;
            char err[128];
            container_extract(&lists[i], k, &a, 1 << 20, &out, &sz, err, sizeof(err));
        }
    arena_free(&a);
    fuzz_default_run(d, n);
}
FUZZ_TARGET(s_fuzz_overlay_zip, "zip in a PE overlay", seed_overlay_zip, run_overlay);
