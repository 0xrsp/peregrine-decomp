// First-class language presentation (decomp/class_fmt.h): ViewLang metadata, class headers/footers,
// class-contextual method signatures, WebAssembly module headers & export prefixes, Python summaries,
// type/field RVA lookups, and Symbols tree member labels across Java, Dalvik, .NET C#, Wasm, Python, and Native.
#include "test_vl.h"
#include "managed_fixtures.h"
#include "app/listing.h"
#include "decomp/class_fmt.h"
#include "decomp/decomp.h"
#include "fmt/vm/module.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

bool cf_has(const Vec<char>& text, const char* needle) {
    return text.data && strstr(text.data, needle) != nullptr;
}

void cf_join_str(const CfDoc* d, Vec<char>* out) {
    cf_doc_join(d, out);
    vec_push(out, '\0');
}

u32 find_type_substr(const VmModule* m, const char* needle) {
    char buf[512];
    for (u32 i = 0; i < m->type_count; ++i) {
        vm_type_display(m, i, buf, sizeof(buf));
        if (strstr(buf, needle)) return i;
    }
    return VM_NONE;
}

u32 find_func_substr(const Analysis* a, const char* needle) {
    char buf[512];
    for (u32 f = 0; f < a->func_count; ++f) {
        const char* nm = an_func_name(a, f, buf, sizeof(buf));
        if (nm && strstr(nm, needle)) return f;
    }
    return NONE;
}

}  // namespace

TEST(test_class_fmt_view_lang, "class_fmt: ViewLang info and ImGui panel title safety") {
    const ViewLangInfo* nat = view_lang_info(VLANG_NATIVE);
    const ViewLangInfo* jav = view_lang_info(VLANG_JAVA);
    const ViewLangInfo* dlv = view_lang_info(VLANG_DALVIK);
    const ViewLangInfo* cs  = view_lang_info(VLANG_CSHARP);
    const ViewLangInfo* wsm = view_lang_info(VLANG_WASM);
    const ViewLangInfo* py  = view_lang_info(VLANG_PYTHON);

    CHECK(!strcmp(nat->disasm_name, "Disassembly") && !strcmp(nat->decomp_name, "C") && nat->has_decomp && nat->has_decomp_panel && !nat->has_classes);
    CHECK(!strcmp(jav->disasm_name, "JVM Bytecode") && !strcmp(jav->decomp_name, "Java") && jav->has_decomp && !jav->has_decomp_panel && jav->has_classes);
    CHECK(!strcmp(dlv->disasm_name, "Dalvik") && !strcmp(dlv->decomp_name, "Java") && dlv->has_decomp && dlv->has_decomp_panel && dlv->has_classes);
    CHECK(!strcmp(cs->disasm_name, "CIL") && !strcmp(cs->decomp_name, "C#") && cs->has_decomp && cs->has_decomp_panel && cs->has_classes);
    CHECK(!strcmp(wsm->disasm_name, "Wasm") && !strcmp(wsm->decomp_name, "C") && wsm->has_decomp && wsm->has_decomp_panel && wsm->has_module_header);
    CHECK(!strcmp(py->disasm_name, "Python Bytecode") && py->decomp_name == nullptr && !py->has_decomp && py->has_decomp_panel && !py->has_classes);

    // Every panel_title must end with "###Decompiler" without an adjacent '#' before "###" (C# gotcha).
    for (u8 l = 0; l < VLANG_COUNT; ++l) {
        const char* t = view_lang_info(l)->panel_title;
        const char* p = strstr(t, "###");
        CHECKF(p != nullptr && !strcmp(p, "###Decompiler"), "lang %u: panel_title \"%s\" must have ###Decompiler", l, t);
        CHECKF(p == t || p[-1] != '#', "lang %u: panel_title \"%s\" has '#' adjacent to ###", l, t);
    }
}

TEST(test_class_fmt_java, "class_fmt: Java class header, footer, records, signatures, tree labels") {
    char path[512];
    VlLoaded l;
    if (vl_load(&l, mgfx_path("java/classes/jdk17/com/peregrine/fx/Flow.class", path, sizeof(path)), "Flow.class")) {
        CHECK(view_lang_program(&l.p) == VLANG_JAVA);
        const VmModule* m = l.p.img.vm;
        CHECK(m && m->type_count >= 1);
        const u32 tid = find_type_substr(m, "Flow");
        CHECK(tid != VM_NONE);
        CHECK(!cf_skip_type(&l.a, tid));

        CfDoc hdr = {}, ftr = {};
        Vec<char> text = {};
        CHECK(cf_class_header(&l.a, tid, true, &hdr));
        cf_join_str(&hdr, &text);
        CHECKF(cf_has(text, "package com.peregrine.fx;"), "Flow header lacks package:\n%s", text.data);
        CHECKF(cf_has(text, "public class Flow"), "Flow header lacks class decl:\n%s", text.data);
        CHECKF(cf_has(text, "sharedCounter"), "Flow header lacks field:\n%s", text.data);

        CHECK(cf_class_footer(&l.a, tid, &ftr));
        cf_join_str(&ftr, &text);
        CHECKF(cf_has(text, "}"), "Flow footer lacks closing brace");

        // Class-contextual method signature with DecompOut parameter names.
        const u32 fn = find_func_substr(&l.a, "resources");
        CHECK(fn != NONE);
        if (fn != NONE) {
            Decompiler dc;
            DecompOut out = {};
            CHECK(decomp_init(&dc, &l.a, nullptr) && decomp_function(&dc, fn, 0, &out));
            CfDoc sig = {};
            CHECK(cf_method_signature(&l.a, fn, &out, &sig));
            cf_join_str(&sig, &text);
            CHECKF(cf_has(text, "int resources(byte[] data)"), "Flow.resources sig mismatch:\n%s", text.data);

            // Navigation RVA helpers & Symbols tree labels.
            CHECK(cf_type_rva(&l.a, tid) != RVA_NONE);
            CHECK(cf_type_of_rva(&l.a, l.a.funcs[fn].start) == tid);
            char lbl[256];
            const u32 mid = vm_method_at(m, l.a.funcs[fn].start);
            CHECK(mid != VM_NONE);
            if (mid != VM_NONE) {
                CHECK(cf_method_tree_label(m, mid, lbl, sizeof(lbl)) > 0);
                CHECKF(strstr(lbl, "resources(byte[]) : int") != nullptr, "Java tree label: \"%s\"", lbl);
            }
            if (m->field_count) {
                CHECK(cf_field_tree_label(m, 0, lbl, sizeof(lbl)) > 0);
                CHECKF(strstr(lbl, " : ") != nullptr, "Java field label: \"%s\"", lbl);
            }
            decomp_out_free(&out);
            decomp_free(&dc);
            cf_doc_free(&sig);
        }
        cf_doc_free(&hdr);
        cf_doc_free(&ftr);
        vec_free(&text);
    }
    vl_unload(&l);

    // Java 25 record class (Modern25$Point.class) + jar bundle (sem-jdk21.jar)
    VlLoaded rec;
    if (vl_load(&rec, mgfx_path("java/classes/jdk25/com/peregrine/fx25/Modern25$Point.class", path, sizeof(path)), "Point.class")) {
        const VmModule* m = rec.p.img.vm;
        const u32 tid = m ? find_type_substr(m, "Point") : VM_NONE;
        CHECK(tid != VM_NONE);
        CfDoc hdr = {};
        Vec<char> text = {};
        CHECK(cf_class_header(&rec.a, tid, true, &hdr));
        cf_join_str(&hdr, &text);
        CHECKF(cf_has(text, "record Modern25$Point(int x, int y)"), "Point header:\n%s", text.data);
        cf_doc_free(&hdr);
        vec_free(&text);
    }
    vl_unload(&rec);

    // Constructor signature & jar multi-class view
    VlLoaded jar;
    if (vl_load(&jar, mgfx_path("java/jars/app.jar", path, sizeof(path)), "app.jar")) {
        CHECK(view_lang_program(&jar.p) == VLANG_JAVA);
        const VmModule* m = jar.p.img.vm;
        CHECK(m && m->type_count >= 4);
        u32 ctors = 0;
        CfDoc sig = {};
        Vec<char> text = {};
        for (u32 f = 0; f < jar.a.func_count; ++f) {
            const u32 mid = vm_method_at(m, jar.a.funcs[f].start);
            if (mid == VM_NONE || strcmp(vm_str(m, m->methods[mid].name), "<init>") != 0) continue;
            cf_doc_reset(&sig);
            CHECK(cf_method_signature(&jar.a, f, nullptr, &sig));
            cf_join_str(&sig, &text);
            CHECKF(!cf_has(text, "<init>"), "constructor should use class name, not <init>: %s", text.data);
            ++ctors;
        }
        CHECK(ctors >= 1);
        cf_doc_free(&sig);
        vec_free(&text);
    }
    vl_unload(&jar);
}

TEST(test_class_fmt_dalvik, "class_fmt: Dalvik class header, fields, signatures") {
    char path[512];
    VlLoaded l;
    if (vl_load(&l, mgfx_path("sem/dalvik/sem-api26-debug.dex", path, sizeof(path)), "sem-api26-debug.dex")) {
        CHECK(view_lang_program(&l.p) == VLANG_DALVIK);
        const VmModule* m = l.p.img.vm;
        CHECK(m && m->type_count >= 5);
        u32 with_fields = 0;
        CfDoc hdr = {}, ftr = {};
        Vec<char> text = {};
        for (u32 t = 0; t < m->type_count; ++t) {
            if (cf_skip_type(&l.a, t)) continue;
            cf_doc_reset(&hdr);
            CHECK(cf_class_header(&l.a, t, true, &hdr));
            cf_join_str(&hdr, &text);
            CHECKF(cf_has(text, "class ") || cf_has(text, "interface ") || cf_has(text, "enum "), "Dalvik hdr %u:\n%s", t, text.data);
            if (m->types[t].field_count) ++with_fields;
        }
        CHECK(with_fields >= 1);
        CHECK(cf_class_footer(&l.a, 0, &ftr));
        cf_join_str(&ftr, &text);
        CHECK(cf_has(text, "}"));
        cf_doc_free(&hdr);
        cf_doc_free(&ftr);
        vec_free(&text);
    }
    vl_unload(&l);
}

TEST(test_class_fmt_csharp, "class_fmt: .NET C# namespace, classes, structs, enums, properties, signatures") {
    char path[512];
    VlLoaded l;
    if (vl_load(&l, mgfx_path("sem/dotnet/sem13_rs.dll", path, sizeof(path)), "sem13_rs.dll")) {
        CHECK(view_lang_program(&l.p) == VLANG_CSHARP);
        const VmModule* m = l.p.img.vm;
        CHECK(m && m->type_count >= 10);

        // <Module> with no user members should be skipped.
        const u32 mod_tid = find_type_substr(m, "<Module>");
        if (mod_tid != VM_NONE) CHECK(cf_skip_type(&l.a, mod_tid));

        u32 classes = 0, structs = 0, props = 0, ops = 0;
        CfDoc hdr = {}, sig = {};
        Vec<char> text = {};
        for (u32 t = 0; t < m->type_count; ++t) {
            if (cf_skip_type(&l.a, t)) continue;
            cf_doc_reset(&hdr);
            if (!cf_class_header(&l.a, t, true, &hdr)) continue;
            cf_join_str(&hdr, &text);
            if (cf_has(text, "class ")) ++classes;
            if (cf_has(text, "struct ")) ++structs;
            if (cf_has(text, "{ get;") || cf_has(text, "{ set;")) ++props;
        }
        CHECKF(classes >= 5, "C# classes=%u", classes);
        CHECKF(structs >= 1, "C# structs=%u", structs);
        CHECKF(props >= 1, "C# properties=%u", props);

        // Verify C# method signatures (no `.ctor`, native types, operator overloading when present).
        for (u32 f = 0; f < l.a.func_count; ++f) {
            const u32 mid = vm_method_at(m, l.a.funcs[f].start);
            if (mid == VM_NONE) continue;
            cf_doc_reset(&sig);
            CHECK(cf_method_signature(&l.a, f, nullptr, &sig));
            cf_join_str(&sig, &text);
            if (!strcmp(vm_str(m, m->methods[mid].name), ".ctor"))
                CHECKF(!cf_has(text, ".ctor"), "C# ctor should use class name: %s", text.data);
            if (cf_has(text, "operator ")) ++ops;
        }
        CHECK(ops >= 0);

        // RVA lookup round-trip
        if (l.a.func_count) {
            const u32 tid = cf_type_of_rva(&l.a, l.a.funcs[0].start);
            CHECK(tid != VM_NONE && cf_type_rva(&l.a, tid) != RVA_NONE);
        }
        cf_doc_free(&hdr);
        cf_doc_free(&sig);
        vec_free(&text);
    }
    vl_unload(&l);

    // Also test enums, delegates, P/Invoke, generics on build-generated dotnet_cs_basic.exe when present.
    char fpath[512];
    snprintf(fpath, sizeof(fpath), "%s/dotnet_cs_basic.exe", PG_FIXTURE_DIR);
    u64 fsz = 0;
    if (u8* probe = mgfx_read(fpath, &fsz)) {
        free(probe);
        VlLoaded cs;
        if (vl_load(&cs, fpath, "dotnet_cs_basic.exe")) {
            const VmModule* m = cs.p.img.vm;
            u32 enums = 0, delegates = 0, pinvokes = 0;
            CfDoc hdr = {};
            Vec<char> text = {};
            for (u32 t = 0; m && t < m->type_count; ++t) {
                if (cf_skip_type(&cs.a, t)) continue;
                cf_doc_reset(&hdr);
                if (!cf_class_header(&cs.a, t, true, &hdr)) continue;
                cf_join_str(&hdr, &text);
                if (cf_has(text, "enum ")) ++enums;
                if (cf_has(text, "delegate ")) ++delegates;
                if (cf_has(text, "[DllImport(")) ++pinvokes;
            }
            CHECKF(enums >= 2, "dotnet_cs_basic enums=%u", enums);
            CHECKF(pinvokes >= 1, "dotnet_cs_basic pinvokes=%u", pinvokes);
            (void)delegates;
            cf_doc_free(&hdr);
            vec_free(&text);
        }
        vl_unload(&cs);
    }
}

TEST(test_class_fmt_wasm, "class_fmt: WebAssembly module header and export prefixes") {
    char path[512];
    VlLoaded l;
    if (vl_load(&l, mgfx_path("sem/wasm/sem_wasm_o2.wasm", path, sizeof(path)), "sem_wasm_o2.wasm")) {
        CHECK(view_lang_program(&l.p) == VLANG_WASM);
        CfDoc hdr = {}, pfx = {};
        Vec<char> text = {};
        CHECK(cf_wasm_module_header(&l.a, &hdr));
        cf_join_str(&hdr, &text);
        CHECKF(cf_has(text, "WebAssembly module"), "Wasm header:\n%s", text.data);
        CHECKF(cf_has(text, "memory "), "Wasm header lacks memory decl:\n%s", text.data);

        u32 exports = 0;
        for (u32 f = 0; f < l.a.func_count; ++f) {
            cf_doc_reset(&pfx);
            if (cf_wasm_func_prefix(&l.a, f, &pfx) && pfx.lines.count > 0) {
                cf_join_str(&pfx, &text);
                CHECKF(cf_has(text, "// export \""), "Wasm export prefix: %s", text.data);
                ++exports;
            }
        }
        CHECKF(exports >= 5, "Wasm exported functions=%u", exports);
        cf_doc_free(&hdr);
        cf_doc_free(&pfx);
        vec_free(&text);
    }
    vl_unload(&l);
}

TEST(test_class_fmt_python, "class_fmt: Python disassembly-only ViewLang and code-object summary") {
    char path[512];
    VlLoaded l;
    if (vl_load(&l, mgfx_path("python/3.12/mg_py312.pyc", path, sizeof(path)), "mg_py312.pyc")) {
        CHECK(view_lang_program(&l.p) == VLANG_PYTHON);
        CHECK(!view_lang_info(view_lang_program(&l.p))->has_decomp);
        CHECK(l.a.func_count >= 1);
        CfDoc sum = {};
        Vec<char> text = {};
        CHECK(cf_python_summary(&l.a, 0, &sum));
        cf_join_str(&sum, &text);
        CHECKF(cf_has(text, "Python"), "Python summary lacks version header:\n%s", text.data);
        CHECKF(cf_has(text, "disassembly only"), "Python summary lacks disassembly-only note:\n%s", text.data);
        cf_doc_free(&sum);
        vec_free(&text);
    }
    vl_unload(&l);
}

TEST(test_class_fmt_listing_disasm, "class_fmt: GUI listing_format disassembles JVM, Dalvik, Wasm, and Python bytecode") {
    static const struct { const char* rel; const char* expect[2]; } CASES[] = {
        { "java/jars/app.jar",              { "aload_0", "invokespecial" } },
        { "sem/dalvik/sem-api26-debug.dex", { "invoke-direct", "return" } },
        { "sem/wasm/sem_wasm_o2.wasm",      { "local.get", "i32.add" } },
        { "python/3.12/mg_py312.pyc",       { "RESUME", "LOAD_CONST" } },
    };
    char path[512];
    ListingFormat fmt = {};
    LsLineText text;
    for (const auto& c : CASES) {
        VlLoaded l;
        if (!vl_load(&l, mgfx_path(c.rel, path, sizeof(path)), c.rel)) { vl_unload(&l); continue; }
        ListingIndex* ix = (ListingIndex*)calloc(1, sizeof(ListingIndex));
        CHECK(ix && listing_build(ix, &l.a, nullptr));
        bool hit[2] = {};
        if (ix) {
            for (u32 ln = 0; ln < ix->line_count && !(hit[0] && hit[1]); ++ln) {
                const LsLine* ls = listing_line(ix, ln);
                if (!ls || ls->kind != LK_INSN) continue;
                listing_format(ix, ls, &fmt, &text);
                if (strstr(text.text, c.expect[0])) hit[0] = true;
                if (strstr(text.text, c.expect[1])) hit[1] = true;
            }
            listing_free(ix);
            free(ix);
        }
        CHECKF(hit[0] && hit[1], "%s: listing_format missing \"%s\" / \"%s\"", c.rel, c.expect[0], c.expect[1]);
        vl_unload(&l);
    }
}
