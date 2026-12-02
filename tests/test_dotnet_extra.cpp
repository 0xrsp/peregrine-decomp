// .NET beyond tables and IL (docs/MANAGED.md §3.2): .resources entries vs ResourceReader, single-file bundle members
// vs the published files, ReadyToRun entry points vs the crossgen2 map, portable-PDB local names / sequence points,
// manifest facts, P/Invoke imports, uncompressed (#-) metadata with Ptr tables, and the fuzz targets.
#include "test.h"
#include "managed_fixtures.h"
#include "fmt/ct.h"
#include "fmt/mf.h"
#include "fmt/dotnet/cli_module.h"
#include "fmt/dotnet/cli_res.h"
#include "fmt/dotnet/cli_sig.h"
#include "core/arena.h"
#include "core/bcrypt_util.h"
#include "types/convert.h"
#include "types/types.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct Text {
    char* p;
    char* end;
    char* line() {
        if (!p || p >= end) return nullptr;
        char* s = p;
        char* e = (char*)memchr(p, '\n', end - p);
        if (!e) e = end;
        *e = 0;
        if (e > s && e[-1] == '\r') e[-1] = 0;
        p = e + 1;
        return s;
    }
};

void hex(const u8* p, u32 n, char* out, u32 cap) {
    u32 k = 0;
    for (u32 i = 0; i < n && k + 3 < cap; ++i) k += (u32)snprintf(out + k, cap - k, "%02X", p[i]);
    out[k] = 0;
}

bool open_program(const char* path, Program* p, u8** data) {
    u64 n;
    *data = mgfx_read(path, &n);
    if (!*data) return false;
    char err[256];
    if (!program_open_buffer(p, *data, n, path, err, sizeof(err))) {
        CHECKF(false, "open %s: %s", path, err);
        free(*data);
        *data = nullptr;
        return false;
    }
    return true;
}

}  // namespace

TEST(test_dotnet_resources, ".NET .resources entries vs ResourceReader") {
    char path[512], tpath[512];
    u64 n, tn;
    u8* exe = mgfx_read(fixture_path("dotnet_cs_basic.exe", path, sizeof(path)), &n);
    char* truth = (char*)mgfx_read(mgfx_path("dotnet/strings.resources.txt", tpath, sizeof(tpath)), &tn);
    if (!exe || !truth) { CHECK(exe && truth); free(exe); free(truth); return; }
    Arena a;
    arena_init(&a, 1 * GiB);
    const u8* res;
    u64 rn;
    char err[256];
    // The manifest resource through the container rows ('!' member of the assembly).
    const bool ok = ct_open_member(exe, n, "Peregrine.Fixture.Strings.resources", &a, &res, &rn, err, sizeof(err));
    CHECKF(ok && rn == 897, "member: %s (%llu bytes)", err, (unsigned long long)rn);
    CliResFile f = {};
    if (ok) CHECKF(cli_res_parse(res, rn, &a, &f, err, sizeof(err)), "parse: %s", err);
    Text t = { truth, truth + tn };
    u32 idx = 0, compared = 0;
    while (char* line = t.line()) {
        if (line[0] == '#' || !line[0]) continue;
        char* cols[4] = {};
        u32 nc = 0;
        for (char* s = line; nc < 4;) {
            cols[nc++] = s;
            char* tab = strchr(s, '\t');
            if (!tab) break;
            *tab = 0;
            s = tab + 1;
        }
        if (nc < 4 || idx >= f.count) { CHECKF(false, "entry %u: '%s' missing", idx, cols[0]); ++idx; continue; }
        const CliResEntry& e = f.entries[idx++];
        char raw[512], val[512];
        hex(e.raw, e.raw_size, raw, sizeof(raw));
        cli_res_value(&e, val, sizeof(val));
        CHECKF(!strcmp(e.name, cols[0]), "name '%s' vs '%s'", e.name, cols[0]);
        CHECKF(!strcmp(e.type_name, cols[1]), "%s: type '%s' vs '%s'", e.name, e.type_name, cols[1]);
        CHECKF(!strcmp(raw, cols[3] + 4), "%s: raw %s vs %s", e.name, raw, cols[3] + 4);
        // Values: ASCII ones compare exactly (the reader escapes non-ASCII as \u).
        bool ascii = true;
        for (const char* q = cols[2]; *q; ++q) ascii &= *q != '\\';
        if (ascii) {
            CHECKF(!strcmp(val, cols[2]), "%s: value '%s' vs '%s'", e.name, val, cols[2]);
            ++compared;
        }
    }
    CHECKF(idx == f.count && f.count == 21, "%u entries, %u in the dump", f.count, idx);
    CHECKF(compared >= 19, "only %u values compared", compared);
    // The resources command's provider lists the same entries with values.
    Program p;
    u8* d;
    if (open_program(path, &p, &d)) {
        MfSource src = { &p.img, p.payloads, p.payload_count, path, &a };
        MfResList l = {};
        l.arena = &a;
        u32 found = 0;
        for (u32 i = 0; i < mf_res_count(); ++i) {
            const MfResProvider* rp = mf_res_at(i);
            if (rp->applies && !rp->applies(&src)) continue;
            l.items.count = 0;
            if (!rp->list(&src, &l)) continue;
            for (u32 k = 0; k < l.items.count; ++k)
                if (l.items.data[k].name && !strcmp(l.items.data[k].name, "Peregrine.Fixture.Strings.resources!greeting") &&
                    l.items.data[k].note && !strcmp(l.items.data[k].note, "\"Hello from Peregrine.Fixture.Strings\"")) ++found;
        }
        CHECK(found == 1);
        vec_free(&l.items);
        program_close(&p);
        free(d);
    }
    arena_free(&a);
    free(exe);
    free(truth);
}

namespace {

// Compares a bundle's members with the publish directory listing (members.txt: path, size, sha256[:16], offset).
void check_bundle(const char* exe_path, const char* members_path, bool compressed) {
    u64 n, tn;
    u8* exe = mgfx_read(exe_path, &n);
    char* truth = (char*)mgfx_read(members_path, &tn);
    if (!exe || !truth) { CHECKF(false, "missing %s", exe_path); free(exe); free(truth); return; }
    Arena a;
    arena_init(&a, 4 * GiB);
    ContainerList lists[8];
    const u32 nl = ct_lists_of(exe, n, &a, lists, 8);
    const ContainerList* b = nullptr;
    for (u32 i = 0; i < nl; ++i)
        if (lists[i].kind == CT_DOTNET_BUNDLE) b = &lists[i];
    CHECKF(b != nullptr, "%s: no bundle found", exe_path);
    Text t = { truth, truth + tn };
    u32 matched = 0, listed = 0;
    while (b && t.p) {
        char* line = t.line();
        if (!line) break;
        if (line[0] == '#' || !line[0]) continue;
        char name[260], sha[32], where[64];
        unsigned long long size;
        if (sscanf(line, "%259[^\t]\t%llu\t%31[^\t]\t%63[^\n]", name, &size, sha, where) != 4) continue;
        u32 e = container_find(b, name);
        const bool stored = !strncmp(where, "0x", 2);
        // Not in the bundle: the self-contained runtime's native DLLs are linked into the host (their bytes may still
        // occur in it, which the dump reports as an offset).
        if (e == CE_NONE) continue;
        ++listed;
        const u8* out;
        u64 on;
        char err[128];
        if (!container_extract(b, e, &a, 1ull << 30, &out, &on, err, sizeof(err))) { CHECKF(false, "%s: extract %s: %s", exe_path, name, err); continue; }
        u8 dg[32];
        char h[80];
        bcr_hash(BCR_SHA256, out, on, dg);
        hex(dg, 8, h, sizeof(h));
        for (char* q = h; *q; ++q) *q = (char)(*q >= 'A' && *q <= 'F' ? *q + 32 : *q);
        // The single-file publish rewrites deps.json: compare its presence only.
        const bool json = strstr(name, ".deps.json") != nullptr;
        CHECKF(json || (on == size && !strcmp(h, sha)), "%s: %s size %llu sha %s vs %llu %s", exe_path, name, (unsigned long long)on, h, size, sha);
        if (stored && !b->entries[e].method) {
            unsigned long long off = strtoull(where + 2, nullptr, 16);
            CHECKF(b->entries[e].offset == off, "%s: %s offset 0x%llX vs 0x%llX", exe_path, name,
                   (unsigned long long)b->entries[e].offset, off);
        }
        ++matched;
    }
    bool deflated = false;
    for (u32 i = 0; b && i < b->count; ++i) deflated |= b->entries[i].method == 8;
    CHECKF(deflated == compressed, "%s: compressed entries %d", exe_path, deflated);
    CHECKF(b && matched == listed && matched >= 3 && b->count == matched, "%s: %u of %u members matched (bundle has %u)", exe_path,
           matched, listed, b ? b->count : 0);
    arena_free(&a);
    free(exe);
    free(truth);
}

}  // namespace

TEST(test_dotnet_bundle, ".NET single-file bundles vs the published files") {
    char e[512], m[512];
    check_bundle(mgfx_path("dotnet/sdk/sf-fdd/hello.exe", e, sizeof(e)), mgfx_path("dotnet/sdk/sf-fdd/hello.exe.members.txt", m, sizeof(m)), false);
    // Bundle members open as .NET programs.
    Program p;
    u8* d;
    LoadOptions o = {};
    o.member = "hello.dll";
    u64 n;
    d = mgfx_read(e, &n);
    char err[256];
    if (d && program_open_buffer(&p, d, n, "hello.exe", err, sizeof(err), &o)) {
        const CliModule* c = cli_module_of(&p.img);
        CHECK(c && c->mod->type_count == 7 && c->mod->entry_method != VM_NONE);
        program_close(&p);
    } else {
        CHECKF(false, "member: %s", err);
    }
    free(d);
    if (!mgfx_corpus_path("dotnet/sdk/sf-sc/hello.exe", e, sizeof(e))) {
        printf("    (PEREGRINE_CORPUS not set: self-contained bundles skipped)\n");
        return;
    }
    FILE* f = fopen(e, "rb");
    if (!f) { printf("    (corpus file %s missing: skipped)\n", e); return; }
    fclose(f);
    check_bundle(e, mgfx_corpus_path("dotnet/sdk/sf-sc/hello.exe.members.txt", m, sizeof(m)), false);
    check_bundle(mgfx_corpus_path("dotnet/sdk/sf-sc-compressed/hello.exe", e, sizeof(e)),
                 mgfx_corpus_path("dotnet/sdk/sf-sc-compressed/hello.exe.members.txt", m, sizeof(m)), true);
}

TEST(test_dotnet_r2r, ".NET ReadyToRun entry points vs the crossgen2 map") {
    char path[512], mp[512];
    Program p;
    u8* d;
    if (!open_program(mgfx_path("dotnet/sdk/r2r/hello.dll", path, sizeof(path)), &p, &d)) return;
    const CliModule* c = cli_module_of(&p.img);
    CHECK(c && c->r2r && c->r2r_major == 16);
    u64 tn;
    char* map = (char*)mgfx_read(mgfx_path("dotnet/sdk/r2r/hello.map.csv.txt", mp, sizeof(mp)), &tn);
    Text t = { map, map ? map + tn : nullptr };
    u32 rows = 0, ok = 0;
    char buf[512];
    while (c && map) {
        char* line = t.line();
        if (!line) break;
        unsigned rva, size;
        char name[256];
        if (!strstr(line, ",MethodWithGCInfo") || sscanf(line, "0x%x,%u,%*u,.text,%255[^,]", &rva, &size, name) != 3) continue;
        ++rows;
        const CliR2rMethod* x = nullptr;
        for (u32 k = 0; k < c->r2r_count; ++k)
            if (c->r2r_methods[k].begin == rva) x = &c->r2r_methods[k];
        if (!x) { CHECKF(false, "no R2R method at 0x%X (%s)", rva, name); continue; }
        // Extent: main body + funclets.
        const u8* last = p.img.mem + c->r2r_rf + (x->rf_index + x->funcs - 1) * 12;
        u32 end;
        memcpy(&end, last + 4, 4);
        // Name in crossgen2's form: "<asm>_" + display with '.', '<', '>', ':', '/' -> '_'.
        const Symbol* s = program_symbol_at(&p, rva);
        snprintf(buf, sizeof(buf), "hello_%s", s && s->display ? s->display : "?");
        for (char* q = buf; *q; ++q)
            if (*q == '.' || *q == '<' || *q == '>' || *q == ':' || *q == '/' || *q == '$') *q = '_';
        // crossgen2 numbers overloads ("..._Equals_0"): compare without the suffix.
        const size_t bl = strlen(buf);
        const bool same = !strncmp(buf, name, bl) && (!name[bl] || (name[bl] == '_' && name[bl + 1] >= '0' && name[bl + 1] <= '9'));
        const bool good = end - rva == size && same;
        CHECKF(good, "R2R 0x%X: %s size %u vs %s %u", rva, buf, end - rva, name, size);
        ok += good;
    }
    CHECKF(rows == 25 && ok == rows, "%u of %u map rows matched", ok, rows);
    // Precompiled bodies are named x86 functions.
    Analysis an;
    if (c && analysis_run(&p, &an, nullptr)) {
        const u32 f = an_func_at(&an, image_rva(&p.img, p.img.base + 0x1F90));
        char nb[256];
        CHECKF(f != NONE && an.funcs[f].isa == ISA_X64 && !strcmp(an_func_name(&an, f, nb, sizeof(nb)), "Peregrine.Hello.Program::Main"),
               "R2R Main: %s", f != NONE ? an_func_name(&an, f, nb, sizeof(nb)) : "none");
        analysis_free(&an);
    }
    // Prototypes from the signatures, keyed by the native bodies.
    TypeTable tt;
    DebugTypes dt = {};
    if (c) {
        types_init(&tt, ABI_WIN64);
        CHECK(cli_r2r_types(&tt, &p.img, &dt) && dt.funcs.count == 25);
        for (u32 i = 0; i < dt.funcs.count; ++i)
            if (dt.funcs.data[i].rva == 0x1B60) {           // Person::.ctor(string Name, int32 Age)
                char text[256];
                types_print(&tt, dt.funcs.data[i].type, "f", text, sizeof(text));
                CHECKF(!strcmp(text, "void f(void *this_, void *Name, int Age)"), "proto '%s'", text);
            }
        debug_types_free(&dt);
        types_free(&tt);
    }
    free(map);
    program_close(&p);
    free(d);
}

TEST(test_dotnet_pdb, ".NET embedded portable PDB: local names, sequence points") {
    char path[512];
    Program p;
    u8* d;
    if (!open_program(mgfx_path("dotnet/sdk/il-embedded-pdb/hello.dll", path, sizeof(path)), &p, &d)) return;
    const CliModule* c = cli_module_of(&p.img);
    CHECK(c && c->has_pdb && cli_rows(&c->pdb, CLT_DOCUMENT) == 4);
    if (c && c->has_pdb) {
        // Main = 0x06000015, Sum = 0x06000016 (mdump)
        const char* g = cli_local_name(c, 0x15, 0, 0xFFFFFFFFu);
        const char* pn = cli_local_name(c, 0x15, 2, 0x70);
        const char* s = cli_local_name(c, 0x16, 0, 0);
        const char* i = cli_local_name(c, 0x16, 1, 5);
        CHECKF(g && !strcmp(g, "g") && pn && !strcmp(pn, "p") && s && !strcmp(s, "s") && i && !strcmp(i, "i"), "locals %s %s %s %s",
               g ? g : "-", pn ? pn : "-", s ? s : "-", i ? i : "-");
        CHECK(!cli_local_name(c, 0x15, 2, 0x10));        // outside the scope of p
        CHECK(!strcmp(c->pdb_path, "hello.pdb"));
        // Sequence points through the metadata provider.
        Arena a;
        arena_init(&a, 1 * GiB);
        MfSource src = { &p.img, p.payloads, p.payload_count, path, &a };
        u32 rows = 0;
        for (u32 i2 = 0; i2 < mf_tables_count(); ++i2) {
            const MfTableProvider* tp = mf_tables_at(i2);
            if (strcmp(tp->name, ".NET")) continue;
            void* st = tp->open(&src);
            for (u32 k = 0; k < tp->table_count; ++k)
                if (!strcmp(tp->tables[k].name, "SequencePoints")) {
                    rows = tp->tables[k].rows(&src, st);
                    MfCell cell = {};
                    char cb[256];
                    // Row 1: method 0x06000002 il 0xE -> Program.cs line 10 col 22 .. 10:50
                    CHECK(tp->tables[k].cell(&src, st, 1, 3, &cell, cb, sizeof(cb)) && cell.num == 10);
                    CHECK(tp->tables[k].cell(&src, st, 1, 4, &cell, cb, sizeof(cb)) && cell.num == 22);
                    CHECK(tp->tables[k].cell(&src, st, 1, 7, &cell, cb, sizeof(cb)) && cell.str && strstr(cell.str, "Program.cs"));
                }
        }
        CHECKF(rows == 36, "%u sequence points", rows);
        arena_free(&a);
    }
    program_close(&p);
    free(d);
}

TEST(test_dotnet_manifest, ".NET manifest, P/Invoke imports, markers") {
    char path[512];
    Program p;
    u8* d;
    if (!open_program(fixture_path("dotnet_cs_basic.exe", path, sizeof(path)), &p, &d)) return;
    bool mbw = false;
    for (u32 i = 0; i < p.img.import_count; ++i)
        mbw |= p.img.imports[i].dll && !strcmp(p.img.imports[i].dll, "user32.dll") && p.img.imports[i].name && !strcmp(p.img.imports[i].name, "MessageBoxW");
    CHECK(mbw);
    Arena a;
    arena_init(&a, 1 * GiB);
    MfSource src = { &p.img, p.payloads, p.payload_count, path, &a };
    MfDoc doc;
    mf_init(&doc, &a);
    mf_build_manifest(&src, &doc);
    const u32 s = mf_find(&doc, MF_ROOT, ".NET");
    auto value = [&](const char* key) -> const char* {
        const u32 n = s != MF_NONE ? mf_find(&doc, s, key) : MF_NONE;
        return n != MF_NONE ? doc.nodes.data[n].value : nullptr;
    };
    auto has_item = [&](const char* list, const char* item) {
        const u32 l = s != MF_NONE ? mf_find(&doc, s, list) : MF_NONE;
        if (l == MF_NONE) return false;
        for (u32 k = doc.nodes.data[l].first_child; k != MF_NONE; k = doc.nodes.data[k].next)
            if (doc.nodes.data[k].value && !strcmp(doc.nodes.data[k].value, item)) return true;
        return false;
    };
    const char* fw = value("target framework");
    const char* as = value("assembly");
    CHECKF(fw && !strcmp(fw, ".NETFramework,Version=v4.8"), "framework %s", fw ? fw : "-");
    CHECKF(as && !strcmp(as, "dotnet_cs_basic, Version=1.2.3.4, Culture=neutral, PublicKeyToken=null"), "assembly %s", as ? as : "-");
    CHECK(has_item("references", "mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089"));
    CHECK(has_item("InternalsVisibleTo", "Peregrine.Tests"));
    CHECK(has_item("P/Invoke modules", "user32.dll: MessageBoxW"));
    CHECK(has_item("resources", "Peregrine.Fixture.Strings.resources (897 bytes, public)"));
    const char* ep = value("entry point");
    CHECKF(ep && !strncmp(ep, "Peregrine.Fixture.Program::Main", 31), "entry %s", ep ? ep : "-");
    mf_free(&doc);
    arena_free(&a);
    const CliModule* c = cli_module_of(&p.img);
    CHECK(c && c->obfuscator_count == 0);
    program_close(&p);
    // An obfuscator's marker type (Yano renames nothing but leaves "YanoAttribute"): same-length rename in #Strings.
    u64 n;
    u8* copy = mgfx_read(path, &n);
    u8* hit = nullptr;
    for (u64 i = 0; copy && i + 14 <= n && !hit; ++i)
        if (!memcmp(copy + i, "InfoAttribute", 14)) hit = copy + i;
    CHECK(hit != nullptr);
    if (hit) {
        memcpy(hit, "YanoAttribute", 13);
        char err[256];
        if (program_open_buffer(&p, copy, n, "yano.exe", err, sizeof(err))) {
            c = cli_module_of(&p.img);
            CHECK(c && c->obfuscator_count == 1 && !strcmp(c->obfuscators[0], "Yano") && strstr(p.img.warnings, "obfuscator markers: Yano"));
            program_close(&p);
        }
    }
    free(copy);
    free(d);
}

// ---- uncompressed (#-) metadata with Ptr tables, built by hand ----

namespace {

struct MdBuild {
    u8 b[1024];
    u32 n;
    void u8_(u32 v) { b[n++] = (u8)v; }
    void u16_(u32 v) { b[n++] = (u8)v; b[n++] = (u8)(v >> 8); }
    void u32_(u32 v) { u16_(v & 0xFFFF); u16_(v >> 16); }
    void str(const char* s) { const u32 l = (u32)strlen(s) + 1; memcpy(b + n, s, l); n += l; }
    void align() { while (n & 3) b[n++] = 0; }
};

// Root with "#-" (Module, TypeDef x2, MethodPtr x3, MethodDef x3), #Strings, #Blob. The Ptr table reverses the
// physical method order: type A (list 1..2) owns MethodDefs 3 and 2, type B (list 3) owns MethodDef 1.
u32 build_uncompressed(u8* out) {
    MdBuild s = {};
    s.u8_(0);
    const u32 sA = s.n; s.str("A");
    const u32 sB = s.n; s.str("B");
    const u32 sM1 = s.n; s.str("m1");
    const u32 sM2 = s.n; s.str("m2");
    const u32 sM3 = s.n; s.str("m3");
    const u32 sMod = s.n; s.str("mod");
    s.align();
    MdBuild blob = {};
    blob.u8_(0);
    const u32 sig = blob.n;
    blob.u8_(3); blob.u8_(0); blob.u8_(0); blob.u8_(1);          // static void ()
    blob.align();
    MdBuild t = {};
    t.u32_(0); t.u8_(2); t.u8_(0); t.u8_(0); t.u8_(1);
    const u64 valid = 1ull << 0 | 1ull << 2 | 1ull << 5 | 1ull << 6;
    t.u32_((u32)valid); t.u32_(0); t.u32_(0); t.u32_(0);
    t.u32_(1); t.u32_(2); t.u32_(3); t.u32_(3);                   // rows: Module, TypeDef, MethodPtr, MethodDef
    t.u16_(0); t.u16_(sMod); t.u16_(0); t.u16_(0); t.u16_(0);     // Module
    t.u32_(0); t.u16_(sA); t.u16_(0); t.u16_(0); t.u16_(1); t.u16_(1);   // TypeDef A: fields 1, methods 1
    t.u32_(0); t.u16_(sB); t.u16_(0); t.u16_(0); t.u16_(1); t.u16_(3);   // TypeDef B: methods 3
    t.u16_(3); t.u16_(2); t.u16_(1);                              // MethodPtr
    const u32 names[3] = { sM1, sM2, sM3 };
    for (u32 i = 0; i < 3; ++i) { t.u32_(0); t.u16_(0); t.u16_(0x16); t.u16_(names[i]); t.u16_(sig); t.u16_(1); }
    t.align();
    MdBuild r = {};
    r.u32_(0x424A5342); r.u16_(1); r.u16_(1); r.u32_(0); r.u32_(12); r.str("v4.0.30319"); r.u8_(0); r.align();
    r.u16_(0); r.u16_(3);
    const u32 hdr = r.n;
    const u32 hsize = 3 * 8 + 4 + 12 + 8;                          // "#-", "#Strings", "#Blob" headers
    const u32 o1 = hdr + hsize, o2 = o1 + t.n, o3 = o2 + s.n;
    r.u32_(o1); r.u32_(t.n); r.str("#-"); r.align();
    r.u32_(o2); r.u32_(s.n); r.str("#Strings"); r.align();
    r.u32_(o3); r.u32_(blob.n); r.str("#Blob"); r.align();
    if (r.n != o1) return 0;
    memcpy(out, r.b, r.n);
    memcpy(out + o1, t.b, t.n);
    memcpy(out + o2, s.b, s.n);
    memcpy(out + o3, blob.b, blob.n);
    return o3 + blob.n;
}

}  // namespace

TEST(test_dotnet_uncompressed, ".NET #- metadata with Ptr tables") {
    u8 md[2048];
    const u32 n = build_uncompressed(md);
    CHECK(n > 0);
    CliMeta m;
    char err[128];
    if (!n || !cli_meta_parse(md, n, &m, err, sizeof(err))) { CHECKF(false, "parse: %s", err); return; }
    CHECK(m.uncompressed && cli_rows(&m, CLT_METHODPTR) == 3 && cli_rows(&m, CLT_METHODDEF) == 3 && !m.warnings[0]);
    u32 a, b;
    cli_list(&m, CLT_TYPEDEF, 1, 5, CLT_METHODDEF, &a, &b);
    CHECK(a == 1 && b == 3);
    CHECK(cli_list_row(&m, CLT_METHODDEF, 1) == 3 && cli_list_row(&m, CLT_METHODDEF, 2) == 2);
    cli_list(&m, CLT_TYPEDEF, 2, 5, CLT_METHODDEF, &a, &b);
    CHECK(a == 3 && b == 4 && cli_list_row(&m, CLT_METHODDEF, 3) == 1);
    CHECK(cli_owner_type(&m, cli_tok(CLT_METHODDEF, 3)) == 1 && cli_owner_type(&m, cli_tok(CLT_METHODDEF, 1)) == 2);
    char buf[128];
    CliOut o = cli_out(buf, sizeof(buf));
    cli_member_text(&o, &m, cli_tok(CLT_METHODDEF, 1), nullptr);
    CHECKF(!strcmp(buf, "void B::m1()"), "got '%s'", buf);
    // Truncations never read past the buffer.
    for (u32 k = 0; k < n; ++k) {
        CliMeta t;
        if (cli_meta_parse(md, k, &t, err, sizeof(err)))
            for (u8 tab = 0; tab < CLT_COUNT; ++tab)
                for (u32 r = 1; r <= cli_rows(&t, tab); ++r) cli_cell(&t, tab, r, 0);
    }
}

// ---- fuzz targets ----

namespace {

u8* seed_file(const char* rel, bool build, u64* size) {
    char path[512];
    if (build) fixture_path(rel, path, sizeof(path));
    else mgfx_path(rel, path, sizeof(path));
    return mgfx_read(path, size);
}

u8* seed_il_opcodes(u64* size) { return seed_file("dotnet_il_opcodes.dll", true, size); }
u8* seed_pdb_dll(u64* size) { return seed_file("dotnet/sdk/il-embedded-pdb/hello.dll", false, size); }
u8* seed_resources(u64* size) { return seed_file("dotnet/strings.resources", false, size); }

// Metadata root alone: every cell, signature, custom attribute and string of every table.
u8* seed_md_root(u64* size) {
    u64 n;
    u8* pe = seed_file("dotnet_cs_basic.exe", true, &n);
    if (!pe) return nullptr;
    u8* hit = nullptr;
    for (u64 i = 0; i + 4 <= n && !hit; ++i)
        if (!memcmp(pe + i, "BSJB", 4)) hit = pe + i;
    if (!hit) { free(pe); return nullptr; }
    const u64 len = n - (u64)(hit - pe) < 0x4000 ? n - (u64)(hit - pe) : 0x4000;
    u8* r = (u8*)malloc(len);
    memcpy(r, hit, len);
    free(pe);
    *size = len;
    return r;
}

void run_md_root(const u8* d, u64 n) {
    CliMeta m;
    char err[128], buf[512];
    if (!cli_meta_parse(d, (u32)(n < 0x7FFFFFFF ? n : 0x7FFFFFFF), &m, err, sizeof(err))) return;
    for (u8 t = 0; t < CLT_COUNT; ++t) {
        const CliTableDesc* desc = cli_table_desc(t);
        for (u32 r = 1; r <= cli_rows(&m, t) && r <= 400; ++r) {
            CliOut o = cli_out(buf, sizeof(buf));
            cli_member_text(&o, &m, cli_tok(t, r), nullptr);
            for (u8 c = 0; desc && c < desc->col_count; ++c) {
                const u32 v = cli_cell(&m, t, r, c);
                o = cli_out(buf, sizeof(buf));
                if (desc->cols[c].kind == CK_BLOB) {
                    cli_sig_blob(&o, &m, v, "x", nullptr);
                    const u8* p;
                    u32 bn;
                    if (t == CLT_CUSTOMATTRIBUTE && cli_blob(&m, v, &p, &bn))
                        cli_ca_text(&o, &m, cli_coded_token(CLC_CUSTOMATTRIBUTETYPE, cli_cell(&m, t, r, 1)), p, bn);
                } else if (desc->cols[c].kind == CK_STR) {
                    cli_string(&m, v);
                } else if (desc->cols[c].kind == CK_CODED) {
                    cli_type_tok(&o, &m, cli_coded_token(desc->cols[c].arg, v), nullptr);
                }
            }
        }
    }
}

void run_resources(const u8* d, u64 n) {
    Arena a;
    if (!arena_init(&a, 1 * GiB)) return;
    CliResFile f;
    char err[128], buf[512];
    if (cli_res_parse(d, n, &a, &f, err, sizeof(err)))
        for (u32 i = 0; i < f.count; ++i) cli_res_value(&f.entries[i], buf, sizeof(buf));
    arena_free(&a);
}

// A minimal bundle: marker + header offset + v6 header + two entries (one deflate-compressed).
u8* seed_bundle(u64* size) {
    static const u8 marker[32] = { 0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
                                   0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae };
    u8* d = (u8*)calloc(1, 512);
    u32 at = 0;
    auto w = [&](const void* p, u32 k) { memcpy(d + at, p, k); at += k; };
    auto w64 = [&](u64 v) { w(&v, 8); };
    auto w32 = [&](u32 v) { w(&v, 4); };
    w64(0);                                        // header offset placeholder
    w(marker, 32);
    const u32 data1 = at;
    w("hello", 5);
    const u32 data2 = at;
    static const u8 defl[] = { 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00 };   // raw deflate of "hello"
    w(defl, sizeof(defl));
    const u64 hdr = at;
    memcpy(d, &hdr, 8);
    w32(6); w32(0); w32(2);
    d[at++] = 3; w("abc", 3);                       // bundle id
    for (u32 i = 0; i < 5; ++i) w64(0);            // deps / runtimeconfig / flags
    w64(data1); w64(5); w64(0); d[at++] = 0; d[at++] = 5; w("a.txt", 5);
    w64(data2); w64(5); w64(sizeof(defl)); d[at++] = 1; d[at++] = 5; w("b.dll", 5);
    *size = at;
    return d;
}

void run_bundle(const u8* d, u64 n) {
    const CtFormatDesc* row = ct_format_of(CT_DOTNET_BUNDLE);
    Arena a;
    if (!row || !arena_init(&a, 1 * GiB)) return;
    ContainerList l;
    char err[128];
    if (row->list(d, n, &a, &l, err, sizeof(err)))
        for (u32 i = 0; i < l.count; ++i) {
            const u8* o;
            u64 on;
            row->extract(&l, i, &a, 1 << 20, &o, &on, err, sizeof(err));
        }
    arena_free(&a);
}

}  // namespace

TEST(test_dotnet_bundle_synthetic, ".NET bundle: synthetic v6 header with a compressed entry") {
    u64 n;
    u8* d = seed_bundle(&n);
    Arena a;
    arena_init(&a, 1 * GiB);
    ContainerList l;
    char err[128];
    const CtFormatDesc* row = ct_format_of(CT_DOTNET_BUNDLE);
    CHECK(row && row->list(d, n, &a, &l, err, sizeof(err)) && l.count == 2);
    if (row && l.count == 2) {
        const u8* o;
        u64 on;
        CHECK(row->extract(&l, 1, &a, 1 << 20, &o, &on, err, sizeof(err)) && on == 5 && !memcmp(o, "hello", 5));
        CHECK(!strcmp(l.entries[1].path, "b.dll") && l.entries[1].method == 8 && !strcmp(l.entries[0].path, "a.txt"));
    }
    arena_free(&a);
    free(d);
}

FUZZ_TARGET(s_fuzz_dotnet_pe, ".NET assembly (il_opcodes)", seed_il_opcodes, nullptr);
FUZZ_TARGET(s_fuzz_dotnet_pdb, ".NET assembly + embedded portable PDB", seed_pdb_dll, nullptr);
FUZZ_TARGET(s_fuzz_dotnet_md, ".NET metadata root + signatures + custom attributes", seed_md_root, run_md_root);
FUZZ_TARGET(s_fuzz_dotnet_res, ".NET .resources", seed_resources, run_resources);
FUZZ_TARGET(s_fuzz_dotnet_bundle, ".NET single-file bundle manifest", seed_bundle, run_bundle);
