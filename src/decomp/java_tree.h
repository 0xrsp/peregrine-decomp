#pragma once
// Java class / package hierarchy tree model (pure core, no ImGui): builds a structured explorer tree for JVM
// archives (.jar / .war / .ear / Spring Boot) and standalone .class files with two top-level roots:
//   1. The JAR archive (nested packages -> classes -> inner classes / fields / methods, module-info, resources)
//   2. Dependencies (bundled nested JARs, module-info requires, MANIFEST Class-Path, and external referenced
//      packages -> classes -> fields / methods from VmModule.refs with xref counts)
// Supports compact middle packages ("com.example.app" vs "com > example > app") and hierarchical filtering.
#include "analysis/analysis.h"
#include "core/arena.h"
#include "core/vec.h"

enum JtNodeKind : u8 {
    JTN_ARCHIVE,        // top-level JAR archive / class root
    JTN_DEPS_ROOT,      // top-level "Dependencies" folder
    JTN_DEP_GROUP,      // subgroup under Dependencies ("Bundled JARs", "Module requires", "Class-Path")
    JTN_PACKAGE,        // Java package segment ("com", "peregrine", "fx", "(default package)")
    JTN_CLASS,          // in-archive class / interface / enum / annotation / record
    JTN_FIELD,          // in-archive field
    JTN_METHOD,         // in-archive method
    JTN_MODULE_INFO,    // module-info.class
    JTN_RES_DIR,        // non-class archive resource folder
    JTN_RESOURCE,       // non-class archive resource file
    JTN_DEP_JAR,        // bundled nested .jar / .war inside the archive
    JTN_DEP_MODULE,     // module-info `requires` entry
    JTN_DEP_CLASSPATH,  // MANIFEST.MF `Class-Path` entry
    JTN_DEP_CLASS,      // external referenced class (from VmRef)
    JTN_DEP_FIELD,      // external referenced field (from VmRef)
    JTN_DEP_METHOD,     // external referenced method (from VmRef)
};

enum JtClassKind : u8 {
    JTC_CLASS,
    JTC_INTERFACE,
    JTC_ENUM,
    JTC_ANNOTATION,
    JTC_RECORD,
};

enum JtNodeFlags : u8 {
    JTF_NO_CODE    = 1 << 0,    // abstract / native method without bytecode
    JTF_SYNTHETIC  = 1 << 1,    // synthetic class / member
    JTF_MAIN_CLASS = 1 << 2,    // manifest Main-Class / Start-Class
    JTF_MANIFEST   = 1 << 3,    // META-INF/MANIFEST.MF resource
    JTF_IN_DEPS    = 1 << 4,    // node belongs to the Dependencies subtree
};

struct JtNode {
    u32 parent, first_child, last_child, next;  // NONE-terminated
    const char* name;           // short label (arena)
    const char* full_name;      // qualified name or archive path (arena)
    u32 id;                     // VmType / VmField / VmMethod / VmRef / JvmClassInfo index, or NONE
    Rva rva;                    // navigation / selection address, or RVA_NONE
    u32 count;                  // subtree count (classes under package/archive, entries under group/dir)
    u32 xrefs;                  // xref count (for external dependency refs)
    u64 size;                   // uncompressed size for resources / bundled JARs
    u16 overlay;                // multi-release Java version (0 = base)
    u8 kind;                    // JtNodeKind
    u8 cls_kind;                // JtClassKind
    u8 flags;                   // JtNodeFlags
    bool open;                  // expanded state
};

struct JtRow {
    u32 node;                   // terminal JtNode id (for compact package chains, deepest package)
    u32 top_node;               // topmost JtNode id of a compact chain (same as `node` unless compacted)
    u32 label_off;              // offset in JavaTree.row_pool for compacted label, NONE -> use nodes[node].name
    u8 depth;
    bool expandable;
    bool is_open;
};

struct JavaTree {
    Arena arena;
    bool arena_ok;
    Vec<JtNode> nodes;
    u32 archive_root;           // JTN_ARCHIVE node id, or NONE
    u32 deps_root;              // JTN_DEPS_ROOT node id, or NONE
    u32 archive_classes;        // total classes in the archive
    u32 dep_classes;            // total external classes in Dependencies
    u32 dep_jars;               // total bundled JARs in Dependencies
    u32 dep_modules;            // total module-info requires in Dependencies
    u32 dep_classpath;          // total MANIFEST Class-Path entries in Dependencies
    Vec<JtRow> rows;            // visible flattened rows (built by java_tree_build_rows)
    Vec<char> row_pool;         // compacted package labels referenced by JtRow.label_off
};

void java_tree_free(JavaTree* t);

// Builds the full hierarchy for `prog` (must have a JVM VmModule). `an` may be null (xref counts stay 0).
// `archive_label` is shown on the archive root node (null -> basename of prog->path).
bool java_tree_build(JavaTree* t, const Program* prog, const Analysis* an, const char* archive_label = nullptr);

// Refreshes xref counts on dependency nodes once analysis finishes (or re-runs).
void java_tree_update_xrefs(JavaTree* t, const Analysis* an);

// Rebuilds `t->rows` / `t->row_pool` for the current open state, `compact_packages` toggle, and optional substring
// `filter` (case-insensitive, comma-separated OR terms, "-term" excludes; null/"" = unfiltered).
void java_tree_build_rows(JavaTree* t, bool compact_packages, const char* filter);

// Display text of visible row `row_idx` (compacted package chain or node->name).
const char* java_tree_row_label(const JavaTree* t, u32 row_idx);

// Finds the JTN_CLASS node id for `type_id`, or NONE.
u32 java_tree_find_type(const JavaTree* t, u32 type_id);

// Expands all ancestors of `node_id` so it becomes visible.
void java_tree_open_ancestors(JavaTree* t, u32 node_id);

// Recursively opens or closes a subtree (packages, classes, dirs; does not auto-open class bodies when expanding root).
void java_tree_set_subtree_open(JavaTree* t, u32 root, bool open, bool include_classes = false);
