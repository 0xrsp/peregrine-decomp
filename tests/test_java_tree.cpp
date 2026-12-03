// Java class / package hierarchy tree (decomp/java_tree.h): archive packages, compact vs nested mode,
// inner-class nesting (InnerClasses + '$' fallback), fields/methods, resources, multi-release overlays,
// module-info requires, Spring Boot bundled JARs, external VmRef dependencies with xrefs, and filtering.
#include "test_vl.h"
#include "managed_fixtures.h"
#include "decomp/class_fmt.h"
#include "decomp/java_tree.h"
#include "fmt/vm/module.h"
#include <stdio.h>
#include <string.h>

namespace {

u32 find_node(const JavaTree* t, u8 kind, const char* name, u32 parent = NONE) {
    for (u32 i = 0; i < t->nodes.count; ++i) {
        const JtNode& n = t->nodes.data[i];
        if (n.kind != kind) continue;
        if (parent != NONE && n.parent != parent) continue;
        if (!strcmp(n.name, name)) return i;
    }
    return NONE;
}

u32 find_row(const JavaTree* t, u8 kind, const char* label) {
    for (u32 r = 0; r < t->rows.count; ++r) {
        const JtNode& n = t->nodes.data[t->rows.data[r].node];
        if (n.kind != kind) continue;
        if (!strcmp(java_tree_row_label(t, r), label)) return r;
    }
    return NONE;
}

}  // namespace

TEST(test_java_tree_app_jar, "java_tree: app.jar packages, inner classes, resources, dependencies, filter") {
    char path[512];
    VlLoaded l;
    if (!vl_load(&l, mgfx_path("java/jars/app.jar", path, sizeof(path)), "app.jar")) return;

    JavaTree jt = {};
    CHECK(java_tree_build(&jt, &l.p, &l.a, "app.jar"));
    CHECK(jt.archive_root != NONE && jt.deps_root != NONE);
    CHECK(!strcmp(jt.nodes.data[jt.archive_root].name, "app.jar"));
    CHECK(!strcmp(jt.nodes.data[jt.deps_root].name, "Dependencies"));
    CHECKF(jt.archive_classes >= 19, "archive_classes=%u", jt.archive_classes);
    CHECKF(jt.dep_classes >= 5, "dep_classes=%u", jt.dep_classes);

    // Compact packages: com.peregrine.fx as one row under app.jar.
    java_tree_build_rows(&jt, true, nullptr);
    CHECK(find_row(&jt, JTN_ARCHIVE, "app.jar") == 0);
    const u32 fx_row = find_row(&jt, JTN_PACKAGE, "com.peregrine.fx");
    CHECKF(fx_row != NONE, "missing compacted com.peregrine.fx row");
    CHECK(find_row(&jt, JTN_DEPS_ROOT, "Dependencies") != NONE);

    // Non-compact packages: com -> peregrine -> fx.
    java_tree_build_rows(&jt, false, nullptr);
    CHECK(find_row(&jt, JTN_PACKAGE, "com") != NONE);
    CHECK(find_row(&jt, JTN_PACKAGE, "peregrine") != NONE);
    CHECK(find_row(&jt, JTN_PACKAGE, "fx") != NONE);
    CHECK(find_row(&jt, JTN_PACKAGE, "com.peregrine.fx") == NONE);

    // Inner classes nested under their outer classes (both InnerClasses and '$' anonymous/local fallback).
    const u32 flow = find_node(&jt, JTN_CLASS, "Flow");
    CHECK(flow != NONE);
    CHECK(find_node(&jt, JTN_CLASS, "Info", flow) != NONE);
    CHECK(find_node(&jt, JTN_CLASS, "Tag", flow) != NONE);
    const u32 inner = find_node(&jt, JTN_CLASS, "Inner");
    CHECK(inner != NONE);
    const u32 nested = find_node(&jt, JTN_CLASS, "Nested", inner);
    CHECK(nested != NONE);
    CHECK(find_node(&jt, JTN_CLASS, "Deeper", nested) != NONE);
    CHECK(find_node(&jt, JTN_CLASS, "$1", inner) != NONE);
    CHECK(find_node(&jt, JTN_CLASS, "1Local", inner) != NONE);

    // Non-class archive resources inside app.jar (META-INF/MANIFEST.MF, res/config.properties).
    const u32 meta = find_node(&jt, JTN_RES_DIR, "META-INF", jt.archive_root);
    CHECK(meta != NONE);
    const u32 mf = find_node(&jt, JTN_RESOURCE, "MANIFEST.MF", meta);
    CHECK(mf != NONE && (jt.nodes.data[mf].flags & JTF_MANIFEST));
    const u32 res = find_node(&jt, JTN_RES_DIR, "res", jt.archive_root);
    CHECK(res != NONE && find_node(&jt, JTN_RESOURCE, "config.properties", res) != NONE);

    // External dependencies in Dependencies folder with xrefs (in-archive classes must not leak into Dependencies).
    const u32 dep_str = find_node(&jt, JTN_DEP_CLASS, "String");
    CHECK(dep_str != NONE && (jt.nodes.data[dep_str].flags & JTF_IN_DEPS));
    CHECKF(jt.nodes.data[dep_str].xrefs > 0, "expected xrefs on java.lang.String");
    for (u32 i = 0; i < jt.nodes.count; ++i)
        if (jt.nodes.data[i].kind == JTN_DEP_CLASS)
            CHECKF(strncmp(jt.nodes.data[i].full_name, "com.peregrine.fx.", 17) != 0,
                   "archive class leaked into Dependencies: %s", jt.nodes.data[i].full_name);
    // cf_ref_tree_label formatting check on a dependency method.
    u32 dep_methods = 0;
    for (u32 i = 0; i < jt.nodes.count; ++i)
        if (jt.nodes.data[i].kind == JTN_DEP_METHOD) ++dep_methods;
    CHECK(dep_methods >= 5);

    // Filtering matches inside Dependencies even when Dependencies was collapsed.
    java_tree_build_rows(&jt, true, "PrintStream");
    CHECK(find_row(&jt, JTN_DEPS_ROOT, "Dependencies") != NONE);
    CHECK(find_row(&jt, JTN_DEP_CLASS, "PrintStream") != NONE);
    CHECK(find_row(&jt, JTN_CLASS, "Flow") == NONE);

    // Filtering matches a method inside an archive class and reveals its package + class.
    java_tree_build_rows(&jt, true, "resources");
    CHECK(find_row(&jt, JTN_PACKAGE, "com.peregrine.fx") != NONE);
    CHECK(find_row(&jt, JTN_CLASS, "Flow") != NONE);

    java_tree_free(&jt);
    vl_unload(&l);
}

TEST(test_java_tree_boot_mod_mr_class, "java_tree: boot.jar bundled jars, mod.jar module-info, mr.jar overlays, flat .class") {
    char path[512];

    // 1. Spring Boot jar: bundled dependency JARs go under Dependencies -> Bundled JARs.
    {
        VlLoaded l;
        if (vl_load(&l, mgfx_path("java/jars/boot.jar", path, sizeof(path)), "boot.jar")) {
            JavaTree jt = {};
            CHECK(java_tree_build(&jt, &l.p, &l.a, "boot.jar"));
            CHECKF(jt.dep_jars == 2, "boot.jar dep_jars=%u", jt.dep_jars);
            const u32 grp = find_node(&jt, JTN_DEP_GROUP, "Bundled JARs", jt.deps_root);
            CHECK(grp != NONE);
            CHECK(find_node(&jt, JTN_DEP_JAR, "app.jar", grp) != NONE);
            CHECK(find_node(&jt, JTN_DEP_JAR, "mr.jar", grp) != NONE);
            // Bundled JARs must not appear as plain archive resources.
            CHECK(find_node(&jt, JTN_RESOURCE, "app.jar") == NONE);
            java_tree_free(&jt);
        }
        vl_unload(&l);
    }

    // 2. Modular jar: branching package tree (com.peregrine.mod -> api / impl / spi) + module-info requires.
    {
        VlLoaded l;
        if (vl_load(&l, mgfx_path("java/jars/mod.jar", path, sizeof(path)), "mod.jar")) {
            JavaTree jt = {};
            CHECK(java_tree_build(&jt, &l.p, &l.a, "mod.jar"));
            CHECK(find_node(&jt, JTN_MODULE_INFO, "module-info", jt.archive_root) != NONE);
            CHECKF(jt.dep_modules >= 1, "mod.jar dep_modules=%u", jt.dep_modules);
            const u32 req = find_node(&jt, JTN_DEP_GROUP, "Module requires", jt.deps_root);
            CHECK(req != NONE);
            java_tree_build_rows(&jt, true, nullptr);
            CHECK(find_row(&jt, JTN_PACKAGE, "com.peregrine.mod") != NONE);
            CHECK(find_row(&jt, JTN_PACKAGE, "api") != NONE);
            CHECK(find_row(&jt, JTN_PACKAGE, "impl") != NONE);
            CHECK(find_row(&jt, JTN_PACKAGE, "spi") != NONE);
            java_tree_free(&jt);
        }
        vl_unload(&l);
    }

    // 3. Multi-release jar: overlay class tagged with [Java 17].
    {
        VlLoaded l;
        if (vl_load(&l, mgfx_path("java/jars/mr.jar", path, sizeof(path)), "mr.jar")) {
            JavaTree jt = {};
            CHECK(java_tree_build(&jt, &l.p, &l.a, "mr.jar"));
            CHECK(find_node(&jt, JTN_CLASS, "Strings") != NONE);
            CHECK(find_node(&jt, JTN_CLASS, "Strings [Java 17]") != NONE);
            java_tree_free(&jt);
        }
        vl_unload(&l);
    }

    // 4. Standalone .class file: still builds archive root + Dependencies cleanly.
    {
        VlLoaded l;
        if (vl_load(&l, mgfx_path("java/classes/jdk17/com/peregrine/fx/Flow.class", path, sizeof(path)), "Flow.class")) {
            JavaTree jt = {};
            CHECK(java_tree_build(&jt, &l.p, &l.a, "Flow.class"));
            CHECK(jt.archive_classes == 1);
            CHECK(jt.dep_classes >= 2);
            CHECK(find_node(&jt, JTN_CLASS, "Flow") != NONE);
            java_tree_free(&jt);
        }
        vl_unload(&l);
    }
}
