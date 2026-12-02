// Java class files / jars / JVM bytecode (docs/MANAGED.md §3.4, fmt/java/): every committed fixture class compared
// with its `javap -c -p -v` dump (constant-pool tags, method descriptors, every instruction's offset, mnemonic and
// first operand), jars as bundle images (cross-class resolution, Main-Class entry, multi-release overlays, Spring
// Boot nested jars), the CAFEBABE class / fat Mach-O split, MANIFEST.MF parsing and fuzz targets.
#include "test.h"
#include "managed_fixtures.h"
#include "analysis/program.h"
#include "fmt/ct.h"
#include "fmt/java/jvm_class.h"
#include "fmt/java/jvm_jar.h"
#include "fmt/java/jvm_module.h"
#include "fmt/vm/isa.h"
#include "fmt/vm/vm_format.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

// ---- javap dump parsing ----

struct JpInsn {
    u32 pc;
    char mn[24];
    char operand[96];
};

struct JpMethod {
    char desc[512];
    JpInsn* insns;
    u32 count, cap;
};

struct JpDump {
    char cp_names[65536][20];       // tag name per index ("" = not listed)
    JpMethod methods[512];
    u32 method_count;
};

void jp_free(JpDump* d) {
    for (u32 i = 0; i < d->method_count; ++i) free(d->methods[i].insns);
}

const char* skip_ws(const char* s) {
    while (*s == ' ' || *s == '\t') ++s;
    return s;
}

// Parses the parts of a javap -v dump the tests compare. Lines inside switch bodies and exception tables are skipped.
bool jp_parse(const char* text, JpDump* d) {
    memset(d->cp_names, 0, sizeof(d->cp_names));
    d->method_count = 0;
    JpMethod* cur = nullptr;
    bool in_code = false, in_switch = false;
    const char* p = text;
    char line[1024];
    while (*p) {
        u32 n = 0;
        while (p[n] && p[n] != '\n') ++n;
        const u32 take = n < sizeof(line) - 1 ? n : (u32)sizeof(line) - 1;
        memcpy(line, p, take);
        line[take] = 0;
        if (take && line[take - 1] == '\r') line[take - 1] = 0;
        p += n + (p[n] == '\n');
        const char* s = skip_ws(line);
        u32 idx;
        char tag[32];
        if (!cur && sscanf(s, "#%u = %31s", &idx, tag) == 2 && idx < 65536) {
            snprintf(d->cp_names[idx], sizeof(d->cp_names[idx]), "%s", tag);
            continue;
        }
        if (!strncmp(line, "    descriptor: ", 16)) {
            in_code = false;
            const char* desc = line + 16;
            if (desc[0] != '(') { cur = nullptr; continue; }       // a field
            if (d->method_count >= ARRAY_COUNT(d->methods)) return false;
            cur = &d->methods[d->method_count++];
            *cur = {};
            snprintf(cur->desc, sizeof(cur->desc), "%s", desc);
            continue;
        }
        if (cur && !strcmp(line, "    Code:")) { in_code = true; continue; }
        if (!cur || !in_code) continue;
        if (in_switch) {
            if (!strcmp(s, "}")) in_switch = false;
            continue;
        }
        u32 pc;
        char mn[64];
        int used = 0;
        if (sscanf(s, "%u: %63s%n", &pc, mn, &used) == 2 && mn[0] >= 'a' && mn[0] <= 'z') {
            if (cur->count == cur->cap) {
                cur->cap = cur->cap ? cur->cap * 2 : 64;
                cur->insns = (JpInsn*)realloc(cur->insns, cur->cap * sizeof(JpInsn));
            }
            JpInsn& in = cur->insns[cur->count++];
            in.pc = pc;
            snprintf(in.mn, sizeof(in.mn), "%s", mn);
            snprintf(in.operand, sizeof(in.operand), "%s", skip_ws(s + used));
            if (strstr(s, "switch") && strchr(s, '{')) in_switch = true;
            continue;
        }
        if (s[0] && !(s[0] >= '0' && s[0] <= '9') && strncmp(line, "      stack=", 12)) in_code = false;
    }
    return true;
}

char* read_text(const char* path) {
    u64 n = 0;
    u8* d = mgfx_read(path, &n);
    if (!d) return nullptr;
    char* s = (char*)realloc(d, n + 1);
    if (!s) { free(d); return nullptr; }
    s[n] = 0;
    return s;
}

// First integer of a javap operand ("#12,  0" -> 12, "4, 1" -> 4, "-5" -> -5); false when there is none.
bool first_int(const char* s, i64* out, const char** rest) {
    if (*s == '#') ++s;
    char* end;
    const long long v = strtoll(s, &end, 10);
    if (end == s) return false;
    *out = v;
    if (rest) *rest = end;
    return true;
}

struct JvmCompareStats {
    u32 classes, methods, insns, cp_entries;
};

// One class file + its javap dump.
void compare_class(const char* class_path, JvmCompareStats* st) {
    char dump_path[1024];
    snprintf(dump_path, sizeof(dump_path), "%s.javap.txt", class_path);
    u64 size = 0;
    u8* bytes = mgfx_read(class_path, &size);
    char* text = read_text(dump_path);
    if (!bytes || !text) { CHECKF(false, "jvm: missing %s or its dump", class_path); free(bytes); free(text); return; }
    JpDump* jp = (JpDump*)calloc(1, sizeof(JpDump));
    CHECK(jp && jp_parse(text, jp));
    CHECKF(image_detect(bytes, size) == FMT_JAVA_CLASS, "jvm detect %s", class_path);
    CHECKF(container_detect(bytes, size) == CT_NONE, "jvm: class taken for a container: %s", class_path);

    Program p;
    char err[256];
    if (!program_open_buffer(&p, bytes, size, class_path, err, sizeof(err))) {
        CHECKF(false, "jvm open %s: %s", class_path, err);
        jp_free(jp); free(jp); free(bytes); free(text);
        return;
    }
    const VmModule* m = p.img.vm;
    const JvmModState* s = jvm_state(m);
    CHECKF(s && s->class_count == 1, "jvm state %s", class_path);
    if (!s || !s->class_count) { program_close(&p); jp_free(jp); free(jp); free(bytes); free(text); return; }
    const JvmClassInfo* ci = &s->classes[0];
    const JvmClassFile& cf = ci->cf;
    const u8* d = p.img.mem + ci->base;
    ++st->classes;
    // Constant pool: every index javap lists has the same tag.
    for (u32 i = 1; i < cf.cp_count; ++i) {
        if (!jp->cp_names[i][0]) { CHECKF(cf.cp[i].tag == JCP_NONE, "%s cp #%u: extra entry", class_path, i); continue; }
        // javap 25 prints Module / Package entries as "Unknown".
        const bool mod_pkg = (cf.cp[i].tag == JCP_MODULE || cf.cp[i].tag == JCP_PACKAGE) && !strcmp(jp->cp_names[i], "Unknown");
        CHECKF(mod_pkg || !strcmp(jvm_cp_tag_name(cf.cp[i].tag), jp->cp_names[i]), "%s cp #%u: %s vs javap %s", class_path, i,
               jvm_cp_tag_name(cf.cp[i].tag), jp->cp_names[i]);
        ++st->cp_entries;
    }
    // Methods in class-file order with their instruction streams.
    CHECKF(jp->method_count == cf.method_count, "%s: %u methods vs javap %u", class_path, cf.method_count, jp->method_count);
    for (u32 mi = 0; mi < cf.method_count && mi < jp->method_count; ++mi) {
        const JvmMember& mm = cf.methods[mi];
        const JpMethod& jm = jp->methods[mi];
        char desc[512];
        jvm_cp_str(&cf, d, mm.desc, desc, sizeof(desc));
        CHECKF(!strcmp(desc, jm.desc), "%s method %u: %s vs %s", class_path, mi, desc, jm.desc);
        ++st->methods;
        if (!mm.code_len) { CHECKF(jm.count == 0, "%s method %u: no code but javap has some", class_path, mi); continue; }
        const u32 id = ci->first_method + mi;
        IsaCtx ctx;
        isa_ctx_at(&p.img, m->methods[id].code, &ctx);
        CHECK(ctx.method == id);
        u32 k = 0;
        for (u32 pc = 0; pc < mm.code_len && k < jm.count; ++k) {
            VmInsn in;
            const Rva rva = m->methods[id].code + pc;
            const bool ok = isa_decode(&ctx, ISA_JVM, rva, &in);
            const JpInsn& j = jm.insns[k];
            CHECKF(ok && j.pc == pc, "%s m%u pc %u: decode %d, javap pc %u", class_path, mi, pc, ok, j.pc);
            if (!ok || j.pc != pc) break;
            const char* name = isa_desc(ISA_JVM)->op_name(in.op);
            CHECKF(name && !strcmp(name, j.mn), "%s m%u pc %u: %s vs javap %s", class_path, mi, pc, name ? name : "?", j.mn);
            i64 v;
            const char* rest = nullptr;
            const bool sw = strstr(j.mn, "switch") != nullptr;
            if (!sw && !strcmp(j.mn, "newarray")) {
                static const char* const at[] = { "boolean", "char", "float", "double", "byte", "short", "int", "long" };
                CHECKF(in.ops[0] >= 4 && in.ops[0] <= 11 && !strncmp(j.operand, at[in.ops[0] - 4], strlen(at[in.ops[0] - 4])),
                       "%s m%u pc %u: newarray %u vs %s", class_path, mi, pc, in.ops[0], j.operand);
            } else if (!sw && first_int(j.operand, &v, &rest)) {
                CHECKF((i64)(i32)in.ops[0] == v || (i64)in.ops[0] == v, "%s m%u pc %u %s: operand %d vs javap %lld", class_path,
                       mi, pc, j.mn, (i32)in.ops[0], (long long)v);
                i64 v2;
                if (rest && *rest == ',' && first_int(skip_ws(rest + 1), &v2, nullptr) && strncmp(j.mn, "invokedynamic", 13))
                    CHECKF((i64)(i32)in.ops[1] == v2, "%s m%u pc %u %s: 2nd operand %d vs %lld", class_path, mi, pc, j.mn,
                           (i32)in.ops[1], (long long)v2);
            }
            // Every instruction formats without overflowing the token buffer for ordinary operands.
            char text_buf[1024];
            isa_format_text(&ctx, ISA_JVM, rva, text_buf, sizeof(text_buf), nullptr, nullptr);
            CHECK(text_buf[0] != 0);
            ++st->insns;
            pc += in.len;
        }
        CHECKF(k == jm.count, "%s m%u: %u of %u instructions matched", class_path, mi, k, jm.count);
    }
    // Analysis: one function per method with code, no undecodable bytes.
    Analysis a;
    if (analysis_run(&p, &a, nullptr)) {
        u32 with_code = 0;
        for (u32 i = 0; i < cf.method_count; ++i) with_code += cf.methods[i].code_len != 0;
        CHECKF(a.func_count == with_code, "%s: %u functions vs %u methods with code", class_path, a.func_count, with_code);
        for (u32 i = 0; i < a.insn_count; ++i) CHECKF(a.insns[i].flow != FLOW_INVALID, "%s: invalid insn at %X", class_path, a.insns[i].rva);
        analysis_free(&a);
    } else {
        CHECKF(false, "analysis %s", class_path);
    }
    program_close(&p);
    jp_free(jp);
    free(jp);
    free(bytes);
    free(text);
}

void walk_classes(const char* dir, JvmCompareStats* st) {
    char pattern[1024];
    snprintf(pattern, sizeof(pattern), "%s\\*", dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.cFileName[0] == '.') continue;
        char path[1024];
        snprintf(path, sizeof(path), "%s\\%s", dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { walk_classes(path, st); continue; }
        const size_t n = strlen(fd.cFileName);
        if (n > 6 && !strcmp(fd.cFileName + n - 6, ".class")) compare_class(path, st);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}

}  // namespace

TEST(test_jvm_javap, "jvm: class files vs javap") {
    char dir[1024];
    mgfx_path("java/classes", dir, sizeof(dir));
    for (char* q = dir; *q; ++q) if (*q == '/') *q = '\\';
    JvmCompareStats st = {};
    walk_classes(dir, &st);
    // jar-member fixtures that have their own dump
    char path[1024];
    compare_class(mgfx_path("java/jars/mod.jar.module-info.class", path, sizeof(path)), &st);
    compare_class(mgfx_path("java/jars/mr.jar.versions17.Strings.class", path, sizeof(path)), &st);
    CHECKF(st.classes >= 100 && st.insns > 5000, "jvm: only %u classes / %u insns compared", st.classes, st.insns);
    if (g_verbose) printf("  jvm: %u classes, %u methods, %u instructions, %u cp entries vs javap\n", st.classes, st.methods,
                          st.insns, st.cp_entries);
}

namespace {

struct JarOpen {
    Program p;
    u8* bytes;
    bool ok;
};

void jar_open(JarOpen* j, const char* rel, const char* member = nullptr) {
    char path[1024];
    u64 size = 0;
    j->bytes = mgfx_read(mgfx_path(rel, path, sizeof(path)), &size);
    j->ok = false;
    if (!j->bytes) { CHECKF(false, "missing %s", rel); return; }
    char err[256];
    LoadOptions o = {};
    o.member = member;
    j->ok = program_open_buffer(&j->p, j->bytes, size, rel, err, sizeof(err), &o);
    CHECKF(j->ok, "open %s%s%s: %s", rel, member ? "!" : "", member ? member : "", err);
}

void jar_close(JarOpen* j) {
    if (j->ok) program_close(&j->p);
    free(j->bytes);
}

u32 method_named(const VmModule* m, const char* display) {
    char buf[1024];
    for (u32 i = 0; i < m->method_count; ++i) {
        vm_method_display(m, i, buf, sizeof(buf));
        if (!strcmp(buf, display)) return i;
    }
    return VM_NONE;
}

}  // namespace

TEST(test_jvm_jars, "jvm: jars as bundle images") {
    {
        JarOpen j;
        jar_open(&j, "java/jars/app.jar");
        if (j.ok) {
            const VmModule* m = j.p.img.vm;
            CHECK(j.p.img.format == FMT_BUNDLE && j.p.img.isa == ISA_JVM && m);
            const JvmModState* s = jvm_state(m);
            CHECK(s && s->class_count == 19 && m->type_count == 19);
            CHECK(s && s->main_class && !strcmp(vm_str(m, s->main_class), "com/peregrine/fx/Main"));
            const u32 main = method_named(m, "com.peregrine.fx.Main.main(java.lang.String[])");
            CHECK(main != VM_NONE && m->entry_method == main && j.p.img.entry == m->methods[main].code);
            // Calls between classes of the jar go to the callee's code, library calls to import slots.
            Analysis a;
            if (analysis_run(&j.p, &a, nullptr)) {
                u32 direct = 0, imported = 0;
                for (u32 i = 0; i < a.xref_count; ++i) {
                    if (a.xrefs[i].kind != XREF_CALL) continue;
                    const Rva to = a.xrefs[i].to;
                    if (vm_method_starting(m, to) != VM_NONE) ++direct;
                    else if (to >= m->extern_rva && to < m->extern_rva + m->extern_size) ++imported;
                }
                CHECKF(direct >= 20 && imported >= 50, "jar call xrefs: %u direct, %u imported", direct, imported);
                CHECK(a.func_count == 63);
                analysis_free(&a);
            }
            // Imports are deduplicated across the classes.
            char buf[512];
            u32 init = 0;
            for (u32 i = 0; i < m->ref_count; ++i) {
                vm_ref_display(m, i, buf, sizeof(buf));
                init += !strcmp(buf, "java.lang.Object.<init>()");
            }
            CHECK(init == 1);
        }
        jar_close(&j);
    }
    {   // multi-release: the overlay class is a second type shown with its release
        JarOpen j;
        jar_open(&j, "java/jars/mr.jar");
        if (j.ok) {
            const VmModule* m = j.p.img.vm;
            const JvmModState* s = jvm_state(m);
            u32 overlays = 0;
            for (u32 i = 0; s && i < s->class_count; ++i) overlays += s->classes[i].overlay == 17;
            CHECK(overlays == 1);
            char buf[256];
            bool shown = false;
            for (u32 t = 0; t < m->type_count; ++t) {
                vm_type_display(m, t, buf, sizeof(buf));
                shown |= !strcmp(buf, "com.peregrine.fx.Strings[17]");
            }
            CHECK(shown);
        }
        jar_close(&j);
    }
    {   // Spring Boot: Start-Class has no main -> Main-Class (launcher); nested lib jars open with '!'
        JarOpen j;
        jar_open(&j, "java/jars/boot.jar");
        if (j.ok) {
            const VmModule* m = j.p.img.vm;
            const u32 main = method_named(m, "org.springframework.boot.loader.launch.JarLauncher.main(java.lang.String[])");
            CHECK(main != VM_NONE && m->entry_method == main);
            const JvmModState* s = jvm_state(m);
            CHECK(s && s->main_class && !strcmp(vm_str(m, s->main_class), "com/peregrine/fx17/Modern17"));
        }
        jar_close(&j);
        JarOpen n;
        jar_open(&n, "java/jars/boot.jar", "BOOT-INF/lib/app.jar");
        if (n.ok) {
            CHECK(n.p.img.format == FMT_BUNDLE && n.p.img.vm && n.p.img.vm->type_count == 19);
        }
        jar_close(&n);
        JarOpen c;
        jar_open(&c, "java/jars/boot.jar", "BOOT-INF/lib/app.jar!com/peregrine/fx/Main.class");
        if (c.ok) CHECK(c.p.img.format == FMT_JAVA_CLASS && c.p.img.vm && c.p.img.vm->type_count == 1);
        jar_close(&c);
    }
    {   // modular jar: module-info is parsed but defines no type
        JarOpen j;
        jar_open(&j, "java/jars/mod.jar");
        if (j.ok) {
            const JvmModState* s = jvm_state(j.p.img.vm);
            CHECK(s && s->module_info != VM_NONE);
        }
        jar_close(&j);
    }
}

TEST(test_jvm_exe_wrappers, "jvm: jars in exe overlays (CT_JAR_EXE)") {
    static const char* const files[] = { "jar_exe/launch4j_style_shifted.exe", "jar_exe/launch4j_style_absolute.exe" };
    for (const char* rel : files) {
        JarOpen j;
        jar_open(&j, rel);
        if (j.ok) {
            CHECKF(j.p.img.format == FMT_PE, "%s: native stub", rel);
            u32 jar_exe = 0, zips = 0;
            for (u32 i = 0; i < j.p.payload_count; ++i) {
                const ContainerList& l = j.p.payloads[i];
                if (l.kind == CT_JAR_EXE) {
                    ++jar_exe;
                    CHECK(l.count == 1 && !strcmp(l.entries[0].path, "app.jar") && (l.entries[0].flags & CE_CONTAINER));
                    CHECK(l.offset == 0x800);
                }
                zips += l.kind == CT_ZIP;
            }
            CHECKF(jar_exe == 1 && zips == 0, "%s: %u jar-exe payloads, %u generic zips", rel, jar_exe, zips);
        }
        jar_close(&j);
        JarOpen b;
        jar_open(&b, rel, "app.jar");
        if (b.ok) {
            const VmModule* m = b.p.img.vm;
            CHECK(b.p.img.format == FMT_BUNDLE && m && m->type_count == 1);
            CHECK(m && method_named(m, "pg.Hello.main(java.lang.String[])") == m->entry_method);
        }
        jar_close(&b);
        JarOpen c;
        jar_open(&c, rel, "app.jar!pg/Hello.class");
        if (c.ok) CHECK(c.p.img.format == FMT_JAVA_CLASS);
        jar_close(&c);
    }
}

TEST(test_jvm_units, "jvm: detection, manifest, synthetic code") {
    // Fat Mach-O headers (small nfat_arch, CPU types with zero bytes) are not class files and vice versa.
    const u8 fat[] = { 0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 2, 1, 0, 0, 7, 0, 0, 0, 3, 0, 0, 0x10, 0, 0, 0, 0x10, 0, 0, 0, 0, 12 };
    CHECK(!jvm_class_detect(fat, sizeof(fat)));
    const u8 fat_many[] = { 0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 50, 1, 0, 0, 7, 0, 0, 0, 3 };
    CHECK(!jvm_class_detect(fat_many, sizeof(fat_many)));
    const u8 cls_prefix[] = { 0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52, 0, 5, 10, 0, 2, 0, 3, 7 };
    CHECK(jvm_class_detect(cls_prefix, sizeof(cls_prefix)));
    const u8 bad_minor[] = { 0xCA, 0xFE, 0xBA, 0xBE, 0, 3, 0, 61, 0, 5, 10, 0, 2, 0, 3 };
    CHECK(!jvm_class_detect(bad_minor, sizeof(bad_minor)));
    const u8 preview[] = { 0xCA, 0xFE, 0xBA, 0xBE, 0xFF, 0xFF, 0, 65, 0, 5, 10, 0, 2, 0, 3 };
    CHECK(jvm_class_detect(preview, sizeof(preview)));

    // MANIFEST.MF: continuation lines, CRLF, sections, case-insensitive keys.
    const char mf[] = "Manifest-Version: 1.0\r\nMain-Class: com.example.VeryLongName\r\n Continued\r\nCreated-By: x\r\n\r\n"
                      "Name: a/b.class\r\nSHA-256-Digest: abc\r\n\r\n";
    Arena arena;
    CHECK(arena_init(&arena, 64 * MiB));
    JvmManifest man;
    CHECK(jvm_manifest_parse((const u8*)mf, sizeof(mf) - 1, &arena, &man));
    const char* main = jvm_manifest_get(&man, "main-class");
    CHECK(main && !strcmp(main, "com.example.VeryLongNameContinued"));
    CHECK(man.count == 5 && man.sections == 1);
    CHECK(!jvm_manifest_get(&man, "SHA-256-Digest"));
    CHECK(jvm_overlay_of("META-INF/versions/17/a/B.class") == 17 && jvm_overlay_of("META-INF/versions/x/B.class") == 0);

    char buf[64];
    jvm_float_text(0x3FC00000, buf, sizeof(buf));
    CHECK(!strcmp(buf, "1.5"));
    jvm_double_text(0x3FB999999999999Aull, buf, sizeof(buf));
    CHECK(!strcmp(buf, "0.1"));
    jvm_float_text(0x7FC00000, buf, sizeof(buf));
    CHECK(!strcmp(buf, "NaN"));
    CHECK(!strcmp(jvm_release_name(52), "8") && !strcmp(jvm_release_name(69), "25") && !strcmp(jvm_release_name(45), "1.1"));
    arena_free(&arena);
}

// ---- synthetic class builder (switch padding, wide, malformed code) ----

namespace {

struct ClassBuf {
    u8 d[4096];
    u32 n;
    void u1(u32 v) { if (n < sizeof(d)) d[n++] = (u8)v; }
    void u2(u32 v) { u1(v >> 8); u1(v); }
    void u4(u32 v) { u2(v >> 16); u2(v); }
    void utf8(const char* s) { u1(1); u2((u32)strlen(s)); for (const char* p = s; *p; ++p) u1((u8)*p); }
};

// class T { static void m() { <code> } } with constant pool: 1 Utf8 T, 2 Class #1, 3 Utf8 java/lang/Object,
// 4 Class #3, 5 Utf8 m, 6 Utf8 ()V, 7 Utf8 Code. `pre` nops shift the code so switch padding varies.
u32 build_class(ClassBuf* b, const u8* code, u32 code_len) {
    b->n = 0;
    b->u4(0xCAFEBABE); b->u2(0); b->u2(52); b->u2(8);
    b->utf8("T"); b->u1(7); b->u2(1); b->utf8("java/lang/Object"); b->u1(7); b->u2(3);
    b->utf8("m"); b->utf8("()V"); b->utf8("Code");
    b->u2(0x21); b->u2(2); b->u2(4); b->u2(0);      // access, this, super, interfaces
    b->u2(0);                                       // fields
    b->u2(1);                                       // methods
    b->u2(0x0009); b->u2(5); b->u2(6); b->u2(1);
    b->u2(7); b->u4(12 + code_len); b->u2(4); b->u2(4); b->u4(code_len);
    const u32 code_at = b->n;
    for (u32 i = 0; i < code_len; ++i) b->u1(code[i]);
    b->u2(0); b->u2(0);                             // exception table, code attributes
    b->u2(0);                                       // class attributes
    return code_at;
}

}  // namespace

TEST(test_jvm_synthetic, "jvm: switch padding, wide, truncated code") {
    for (u32 pre = 0; pre < 4; ++pre) {
        // pre x nop; iconst_0; tableswitch default=+X low=0 high=1 [+a, +b]; return; return
        u8 code[64];
        u32 n = 0;
        for (u32 i = 0; i < pre; ++i) code[n++] = 0x00;
        code[n++] = 0x03;
        const u32 sw = n;
        code[n++] = 0xAA;
        while (n % 4) code[n++] = 0;                // padding relative to the code start
        const u32 end = n + 20;                     // default, low, high, 2 offsets
        auto put4 = [&](u32 v) { code[n++] = (u8)(v >> 24); code[n++] = (u8)(v >> 16); code[n++] = (u8)(v >> 8); code[n++] = (u8)v; };
        put4(end - sw); put4(0); put4(1); put4(end - sw); put4(end + 1 - sw);
        code[n++] = 0xB1;
        code[n++] = 0xB1;
        ClassBuf b;
        const u32 at = build_class(&b, code, n);
        Program p;
        char err[256];
        if (!program_open_buffer(&p, b.d, b.n, "T.class", err, sizeof(err))) { CHECKF(false, "synthetic: %s", err); continue; }
        IsaCtx ctx;
        isa_ctx_at(&p.img, at + sw, &ctx);
        VmInsn in;
        CHECK(isa_decode(&ctx, ISA_JVM, at + sw, &in));
        CHECKF(in.len == end - sw && (in.flags & VMI_SWITCH) && in.ops[3] == (4 - ((sw + 1) & 3)) % 4, "pre %u: len %u pad %u", pre, in.len, in.ops[3]);
        Rva t[4];
        CHECK(isa_desc(ISA_JVM)->targets(&ctx, &in, t, 4) == 3 && t[0] == at + end && t[1] == at + end + 1 && t[2] == at + end);
        program_close(&p);
    }
    {   // wide iload 300; wide iinc 300, -1000; return
        const u8 code[] = { 0xC4, 0x15, 0x01, 0x2C, 0xC4, 0x84, 0x01, 0x2C, 0xFC, 0x18, 0xB1 };
        ClassBuf b;
        const u32 at = build_class(&b, code, sizeof(code));
        Program p;
        char err[256];
        if (program_open_buffer(&p, b.d, b.n, "T.class", err, sizeof(err))) {
            IsaCtx ctx;
            isa_ctx_at(&p.img, at, &ctx);
            VmInsn in;
            CHECK(isa_decode(&ctx, ISA_JVM, at, &in) && in.len == 4 && in.ops[0] == 300 && !strcmp(isa_desc(ISA_JVM)->op_name(in.op), "iload_w"));
            CHECK(isa_decode(&ctx, ISA_JVM, at + 4, &in) && in.len == 6 && in.ops[0] == 300 && (i32)in.ops[1] == -1000 &&
                  !strcmp(isa_desc(ISA_JVM)->op_name(in.op), "iinc_w"));
            char text[128];
            isa_format_text(&ctx, ISA_JVM, at + 4, text, sizeof(text), nullptr, nullptr);
            CHECKF(!strcmp(text, "iinc_w 300, -1000"), "wide text: %s", text);
            program_close(&p);
        } else CHECKF(false, "wide: %s", err);
    }
    {   // truncated operand at the end of the code: the rest is data, never read past the method
        const u8 code[] = { 0xB1, 0x11, 0x00 };     // return; sipush <1 byte>
        ClassBuf b;
        const u32 at = build_class(&b, code, sizeof(code));
        Program p;
        char err[256];
        if (program_open_buffer(&p, b.d, b.n, "T.class", err, sizeof(err))) {
            IsaCtx ctx;
            isa_ctx_at(&p.img, at + 1, &ctx);
            VmInsn in;
            CHECK(!isa_decode(&ctx, ISA_JVM, at + 1, &in));
            program_close(&p);
        } else CHECKF(false, "truncated: %s", err);
    }
}

TEST(test_jvm_kotlin, "jvm: Kotlin @Metadata in the manifest") {
    // class Foo with @kotlin.Metadata(k = 1, mv = {2, 0, 0}, d2 = {"Foo", "bar"})
    ClassBuf b;
    b.n = 0;
    b.u4(0xCAFEBABE); b.u2(0); b.u2(52); b.u2(15);
    b.utf8("Foo"); b.u1(7); b.u2(1); b.utf8("java/lang/Object"); b.u1(7); b.u2(3);
    b.utf8("RuntimeVisibleAnnotations"); b.utf8("Lkotlin/Metadata;"); b.utf8("k");
    b.u1(3); b.u4(1);                               // #8 Integer 1
    b.utf8("mv");
    b.u1(3); b.u4(2); b.u1(3); b.u4(0);             // #10, #11
    b.utf8("d2"); b.utf8("Foo"); b.utf8("bar");     // #12 .. #14
    b.u2(0x31); b.u2(2); b.u2(4); b.u2(0); b.u2(0); b.u2(0);
    b.u2(1);                                        // class attributes
    b.u2(5); b.u4(36);
    b.u2(1); b.u2(6); b.u2(3);
    b.u2(7); b.u1('I'); b.u2(8);
    b.u2(9); b.u1('['); b.u2(3); b.u1('I'); b.u2(10); b.u1('I'); b.u2(11); b.u1('I'); b.u2(11);
    b.u2(12); b.u1('['); b.u2(2); b.u1('s'); b.u2(13); b.u1('s'); b.u2(14);
    Program p;
    char err[256];
    if (!program_open_buffer(&p, b.d, b.n, "Foo.class", err, sizeof(err))) { CHECKF(false, "kotlin class: %s", err); return; }
    Arena arena;
    CHECK(arena_init(&arena, 256 * MiB));
    MfSource src = { &p.img, p.payloads, p.payload_count, "Foo.class", &arena };
    MfDoc doc;
    mf_init(&doc, &arena);
    mf_build_manifest(&src, &doc);
    const u32 java = mf_find(&doc, MF_ROOT, "Java");
    const u32 cls = java != MF_NONE ? mf_find(&doc, java, "Class") : MF_NONE;
    const u32 kt = cls != MF_NONE ? mf_find(&doc, cls, "Kotlin") : MF_NONE;
    CHECK(kt != MF_NONE);
    if (kt != MF_NONE) {
        const u32 kind = mf_find(&doc, kt, "kind");
        const u32 mv = mf_find(&doc, kt, "metadata version");
        const u32 names = mf_find(&doc, kt, "names");
        CHECK(kind != MF_NONE && !strcmp(doc.nodes.data[kind].value, "class"));
        CHECK(mv != MF_NONE && !strcmp(doc.nodes.data[mv].value, "2.0.0"));
        u32 count = 0;
        bool bar = false;
        for (u32 c = names != MF_NONE ? doc.nodes.data[names].first_child : MF_NONE; c != MF_NONE; c = doc.nodes.data[c].next) {
            ++count;
            bar |= !strcmp(doc.nodes.data[c].value, "bar");
        }
        CHECK(count == 2 && bar);
    }
    mf_free(&doc);
    arena_free(&arena);
    program_close(&p);
}

// ---- fuzz targets ----

namespace {

u8* seed_file(const char* rel, u64* size) {
    char path[1024];
    return mgfx_read(mgfx_path(rel, path, sizeof(path)), size);
}

u8* seed_class(u64* size) { return seed_file("java/classes/jdk17/com/peregrine/fx/Lambdas.class", size); }
u8* seed_class25(u64* size) { return seed_file("java/classes/jdk25/com/peregrine/fx/Switches.class", size); }

// A stored jar of three classes + manifest (mutations hit class bytes and the zip structure).
u8* seed_jar(u64* size) {
    static const char* const rels[] = { "java/classes/jdk8/com/peregrine/fx/Main.class",
                                        "java/classes/jdk8/com/peregrine/fx/Flow.class",
                                        "java/classes/jdk8/com/peregrine/fx/Switches.class" };
    static const char* const names[] = { "com/peregrine/fx/Main.class", "com/peregrine/fx/Flow.class",
                                         "com/peregrine/fx/Switches.class" };
    static const char mf[] = "Manifest-Version: 1.0\r\nMain-Class: com.peregrine.fx.Main\r\n\r\n";
    TestZipEntry e[4];
    u8* data[3] = {};
    for (u32 i = 0; i < 3; ++i) {
        u64 n = 0;
        data[i] = seed_file(rels[i], &n);
        e[i] = { names[i], data[i], n };
    }
    e[3] = { "META-INF/MANIFEST.MF", (const u8*)mf, sizeof(mf) - 1 };
    u8* z = data[0] && data[1] && data[2] ? test_zip_build(e, 4, size) : nullptr;
    for (u8* p : data) free(p);
    return z;
}

}  // namespace

FUZZ_TARGET(s_fuzz_jvm_class, "Java class", seed_class, nullptr);
FUZZ_TARGET(s_fuzz_jvm_class25, "Java class (25)", seed_class25, nullptr);
FUZZ_TARGET(s_fuzz_jvm_jar, "jar", seed_jar, nullptr);

namespace {
u8* seed_jar_exe(u64* size) { return seed_file("jar_exe/launch4j_style_absolute.exe", size); }

// The wrapper's payload and the jar inside it (default run opens only the stub).
void run_jar_exe(const u8* d, u64 n) {
    fuzz_default_run(d, n);
    Arena a;
    if (!arena_init(&a, 1 * GiB)) return;
    const u8* m;
    u64 mn;
    char err[160];
    if (ct_open_member(d, n, "app.jar", &a, &m, &mn, err, sizeof(err))) fuzz_default_run(m, mn);
    arena_free(&a);
}
}  // namespace

FUZZ_TARGET(s_fuzz_jvm_jar_exe, "Java exe wrapper", seed_jar_exe, run_jar_exe);
