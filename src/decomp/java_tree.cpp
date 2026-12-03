// Java class / package hierarchy tree model (decomp/java_tree.h).
#include "decomp/java_tree.h"
#include "decomp/class_fmt.h"
#include "core/hashmap.h"
#include "fmt/container.h"
#include "fmt/java/jvm_jar.h"
#include "fmt/java/jvm_module.h"
#include "fmt/vm/java_desc.h"
#include "fmt/vm/module.h"
#include "fmt/vm/reader.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 JT_NONE = NONE;

bool ends_with_ci(const char* s, const char* suffix) {
    if (!s || !suffix) return false;
    const size_t n = strlen(s), k = strlen(suffix);
    return n >= k && !_stricmp(s + n - k, suffix);
}

const char* path_leaf(const char* p) {
    if (!p) return "";
    const char* last = p;
    for (const char* q = p; *q; ++q)
        if (*q == '/' || *q == '\\') last = q + 1;
    return last;
}

// Case-insensitive substring search.
bool contains_ci(const char* hay, const char* needle, u32 nlen) {
    if (!nlen) return true;
    if (!hay || !hay[0]) return false;
    const u8 c0 = (u8)tolower((u8)needle[0]);
    for (const char* p = hay; *p; ++p) {
        if ((u8)tolower((u8)*p) != c0) continue;
        u32 k = 1;
        while (k < nlen && p[k] && (u8)tolower((u8)p[k]) == (u8)tolower((u8)needle[k])) ++k;
        if (k == nlen) return true;
    }
    return false;
}

// Comma-separated OR terms with optional leading '-' exclusion (matches ImGuiTextFilter syntax).
bool filter_match_text(const char* filter, const char* a, const char* b) {
    if (!filter || !filter[0]) return true;
    bool has_inc = false, matched_inc = false;
    const char* p = filter;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',') ++p;
        if (!*p) break;
        const char* st = p;
        while (*p && *p != ',') ++p;
        const char* en = p;
        while (en > st && (en[-1] == ' ' || en[-1] == '\t')) --en;
        if (en == st) continue;
        if (*st == '-') {
            ++st;
            if (en > st) {
                const u32 len = (u32)(en - st);
                if (contains_ci(a, st, len) || contains_ci(b, st, len)) return false;
            }
        } else {
            has_inc = true;
            const u32 len = (u32)(en - st);
            if (!matched_inc && (contains_ci(a, st, len) || contains_ci(b, st, len))) matched_inc = true;
        }
    }
    return !has_inc || matched_inc;
}

u32 add_node(JavaTree* t, u32 parent, u8 kind, const char* name, const char* full_name, u32 id, Rva rva, u8 flags) {
    JtNode* n = vec_push(&t->nodes);
    if (!n) return JT_NONE;
    *n = {};
    n->parent = parent;
    n->first_child = n->last_child = n->next = JT_NONE;
    n->name = name ? arena_strdup(&t->arena, name, strlen(name)) : "";
    if (!n->name) n->name = "";
    n->full_name = full_name ? arena_strdup(&t->arena, full_name, strlen(full_name)) : n->name;
    if (!n->full_name) n->full_name = n->name;
    n->id = id;
    n->rva = rva;
    n->kind = kind;
    n->flags = flags;
    const u32 nid = t->nodes.count - 1;
    if (parent != JT_NONE && parent < t->nodes.count) {
        JtNode& par = t->nodes.data[parent];
        if (par.last_child == JT_NONE) par.first_child = nid;
        else t->nodes.data[par.last_child].next = nid;
        par.last_child = nid;
    }
    return nid;
}

struct ChildMap {
    HashMap hm;     // hash(parent, kind_bucket, name) -> node id
};

u64 child_key(u32 parent, u8 bucket, const char* name, u32 len) {
    u64 h = 1469598103934665603ull ^ ((u64)parent * 0x9E3779B97F4A7C15ull) ^ ((u64)bucket << 56);
    for (u32 i = 0; i < len; ++i) h = (h ^ (u8)name[i]) * 1099511628211ull;
    return h;
}

// Finds or creates a named child folder (JTN_PACKAGE or JTN_RES_DIR) under `parent`.
u32 get_or_add_folder(JavaTree* t, ChildMap* cm, u32 parent, u8 kind, const char* seg, u32 seg_len,
                      const char* full_path, u8 flags) {
    const u64 k = child_key(parent, kind, seg, seg_len);
    u32 id;
    if (hm_get(&cm->hm, k, &id) && id < t->nodes.count) {
        const JtNode& ex = t->nodes.data[id];
        if (ex.parent == parent && ex.kind == kind && !strncmp(ex.name, seg, seg_len) && !ex.name[seg_len]) return id;
    }
    // Hash collision fallback: linear scan among parent's children.
    for (u32 c = t->nodes.data[parent].first_child; c != JT_NONE; c = t->nodes.data[c].next) {
        const JtNode& ex = t->nodes.data[c];
        if (ex.kind == kind && !strncmp(ex.name, seg, seg_len) && !ex.name[seg_len]) return c;
    }
    char nm[256];
    const u32 copy = seg_len < sizeof(nm) - 1 ? seg_len : (u32)sizeof(nm) - 1;
    memcpy(nm, seg, copy);
    nm[copy] = 0;
    const u32 nid = add_node(t, parent, kind, nm, full_path, JT_NONE, RVA_NONE, flags);
    if (nid != JT_NONE) hm_put(&cm->hm, k, nid);
    return nid;
}

// Ensures nested JTN_PACKAGE chain for an internal package prefix ("com/peregrine/fx") under `root`.
// Empty package -> "(default package)".
u32 ensure_package(JavaTree* t, ChildMap* cm, u32 root, const char* internal_cls, u8 flags) {
    const char* slash = strrchr(internal_cls, '/');
    if (!slash || slash == internal_cls) {
        return get_or_add_folder(t, cm, root, JTN_PACKAGE, "(default package)", 17, "(default package)", flags);
    }
    const u32 plen = (u32)(slash - internal_cls);
    char full[512];
    u32 full_len = 0;
    u32 par = root;
    u32 pos = 0;
    while (pos < plen) {
        u32 e = pos;
        while (e < plen && internal_cls[e] != '/') ++e;
        if (e > pos) {
            if (full_len && full_len + 1 < sizeof(full)) full[full_len++] = '.';
            const u32 sl = e - pos;
            const u32 cp = full_len + sl < sizeof(full) ? sl : (u32)sizeof(full) - 1 - full_len;
            memcpy(full + full_len, internal_cls + pos, cp);
            full_len += cp;
            full[full_len] = 0;
            par = get_or_add_folder(t, cm, par, JTN_PACKAGE, internal_cls + pos, sl, full, flags);
            if (par == JT_NONE) return root;
        }
        pos = e + 1;
    }
    return par;
}

// Ensures nested JTN_RES_DIR chain for an archive path ("META-INF/services/foo"). Returns parent dir node.
u32 ensure_res_dir(JavaTree* t, ChildMap* cm, u32 root, const char* path, u8 flags) {
    const char* slash = strrchr(path, '/');
    if (!slash || slash == path) return root;
    const u32 plen = (u32)(slash - path);
    char full[512];
    u32 full_len = 0;
    u32 par = root;
    u32 pos = 0;
    while (pos < plen) {
        u32 e = pos;
        while (e < plen && path[e] != '/') ++e;
        if (e > pos) {
            if (full_len && full_len + 1 < sizeof(full)) full[full_len++] = '/';
            const u32 sl = e - pos;
            const u32 cp = full_len + sl < sizeof(full) ? sl : (u32)sizeof(full) - 1 - full_len;
            memcpy(full + full_len, path + pos, cp);
            full_len += cp;
            full[full_len] = 0;
            par = get_or_add_folder(t, cm, par, JTN_RES_DIR, path + pos, sl, full, flags);
            if (par == JT_NONE) return root;
        }
        pos = e + 1;
    }
    return par;
}

u8 classify_jvm_class(const JvmClassFile* cf, u32 flags) {
    if (flags & JACC_ANNOTATION) return JTC_ANNOTATION;
    if (flags & JACC_INTERFACE) return JTC_INTERFACE;
    if (flags & JACC_ENUM) return JTC_ENUM;
    if (cf && jvm_class_attr(cf, JATTR_RECORD)) return JTC_RECORD;
    return JTC_CLASS;
}

bool all_digits(const char* s) {
    if (!s || !s[0]) return false;
    for (const char* p = s; *p; ++p)
        if (*p < '0' || *p > '9') return false;
    return true;
}

// Unwraps array class descriptor ("[[Ljava/lang/String;" -> "java/lang/String"). False for primitive arrays.
bool unwrap_ref_class(const char* raw, char* out, u32 cap) {
    if (!raw || !raw[0] || !cap) return false;
    const char* p = raw;
    if (*p != '[') {
        snprintf(out, cap, "%s", raw);
        return true;
    }
    while (*p == '[') ++p;
    if (*p != 'L') return false;
    ++p;
    const char* semi = strchr(p, ';');
    if (!semi || semi == p) return false;
    const u32 len = (u32)(semi - p);
    const u32 cp = len < cap - 1 ? len : cap - 1;
    memcpy(out, p, cp);
    out[cp] = 0;
    return true;
}

// Internal name "java/io/PrintStream" -> dotted "java.io.PrintStream".
void internal_to_dotted(const char* internal, char* out, u32 cap) {
    if (!cap) return;
    u32 n = 0;
    for (const char* p = internal; *p && n + 1 < cap; ++p) out[n++] = *p == '/' ? '.' : *p;
    out[n] = 0;
}

u8 kind_rank(u8 kind) {
    switch (kind) {
        case JTN_DEP_GROUP:   return 0;
        case JTN_PACKAGE:     return 1;
        case JTN_CLASS:       return 2;
        case JTN_DEP_CLASS:   return 2;
        case JTN_MODULE_INFO: return 3;
        case JTN_RES_DIR:     return 4;
        case JTN_RESOURCE:    return 5;
        case JTN_DEP_JAR:     return 2;
        case JTN_DEP_MODULE:  return 2;
        case JTN_DEP_CLASSPATH: return 2;
        case JTN_FIELD:       return 6;
        case JTN_METHOD:      return 7;
        case JTN_DEP_FIELD:   return 6;
        case JTN_DEP_METHOD:  return 7;
        default:              return 8;
    }
}

struct SortCtx {
    const JtNode* nodes;
    u8 parent_kind;
};
thread_local SortCtx s_sort_ctx;

int cmp_child_ids(const void* x, const void* y) {
    const u32 ia = *(const u32*)x;
    const u32 ib = *(const u32*)y;
    const JtNode& a = s_sort_ctx.nodes[ia];
    const JtNode& b = s_sort_ctx.nodes[ib];
    const u8 ra = kind_rank(a.kind);
    const u8 rb = kind_rank(b.kind);
    if (ra != rb) return ra < rb ? -1 : 1;
    // Keep DEP_GROUPs ("Bundled JARs", "Module requires", "Class-Path") in insertion order.
    if (a.kind == JTN_DEP_GROUP) return ia < ib ? -1 : 1;
    // Keep in-archive fields and methods in class declaration order.
    if (s_sort_ctx.parent_kind == JTN_CLASS && (a.kind == JTN_FIELD || a.kind == JTN_METHOD))
        return a.id < b.id ? -1 : (a.id > b.id ? 1 : (ia < ib ? -1 : 1));
    // Put "(default package)" after named packages.
    if (a.kind == JTN_PACKAGE) {
        const bool da = a.name[0] == '(';
        const bool db = b.name[0] == '(';
        if (da != db) return da ? 1 : -1;
    }
    const int c = _stricmp(a.name, b.name);
    if (c) return c;
    if (a.overlay != b.overlay) return a.overlay < b.overlay ? -1 : 1;
    return ia < ib ? -1 : 1;
}

void sort_tree_children(JavaTree* t) {
    Vec<u32> kids = {};
    for (u32 id = 0; id < t->nodes.count; ++id) {
        JtNode& par = t->nodes.data[id];
        if (par.first_child == JT_NONE || t->nodes.data[par.first_child].next == JT_NONE) continue;
        kids.count = 0;
        for (u32 c = par.first_child; c != JT_NONE; c = t->nodes.data[c].next) vec_push(&kids, c);
        if (kids.count <= 1) continue;
        s_sort_ctx = { t->nodes.data, par.kind };
        qsort(kids.data, kids.count, sizeof(u32), cmp_child_ids);
        par.first_child = kids.data[0];
        par.last_child = kids.data[kids.count - 1];
        for (u32 i = 0; i < kids.count; ++i)
            t->nodes.data[kids.data[i]].next = i + 1 < kids.count ? kids.data[i + 1] : JT_NONE;
    }
    vec_free(&kids);
}

// Compute summary counts bottom-up: classes per package/archive, members per class, files per resource dir.
void compute_counts(JavaTree* t) {
    // Post-order via explicit stack.
    Vec<u32> stack = {}, order = {};
    if (t->archive_root != JT_NONE) vec_push(&stack, t->archive_root);
    if (t->deps_root != JT_NONE) vec_push(&stack, t->deps_root);
    while (stack.count) {
        const u32 id = stack.data[--stack.count];
        vec_push(&order, id);
        for (u32 c = t->nodes.data[id].first_child; c != JT_NONE; c = t->nodes.data[c].next) vec_push(&stack, c);
    }
    for (u32 i = order.count; i-- > 0;) {
        const u32 id = order.data[i];
        JtNode& n = t->nodes.data[id];
        u32 cnt = 0;
        for (u32 c = n.first_child; c != JT_NONE; c = t->nodes.data[c].next) {
            const JtNode& ch = t->nodes.data[c];
            if (n.kind == JTN_PACKAGE) {
                if (ch.kind == JTN_PACKAGE) cnt += ch.count;
                else if (ch.kind == JTN_CLASS || ch.kind == JTN_DEP_CLASS) {
                    // Count class plus any nested inner classes.
                    cnt += 1;
                    // Walk nested JTN_CLASS descendants
                    Vec<u32> sub = {};
                    vec_push(&sub, c);
                    while (sub.count) {
                        const u32 s = sub.data[--sub.count];
                        for (u32 k = t->nodes.data[s].first_child; k != JT_NONE; k = t->nodes.data[k].next) {
                            if (t->nodes.data[k].kind == JTN_CLASS) { ++cnt; vec_push(&sub, k); }
                        }
                    }
                    vec_free(&sub);
                }
            } else if (n.kind == JTN_RES_DIR) {
                cnt += ch.kind == JTN_RES_DIR ? ch.count : 1;
            } else if (n.kind == JTN_DEP_GROUP || n.kind == JTN_CLASS || n.kind == JTN_DEP_CLASS) {
                ++cnt;
            }
        }
        if (n.kind == JTN_ARCHIVE) n.count = t->archive_classes;
        else if (n.kind == JTN_DEPS_ROOT) n.count = t->dep_classes + t->dep_jars + t->dep_modules + t->dep_classpath;
        else n.count = cnt;
    }
    vec_free(&stack);
    vec_free(&order);
}

// Parse module-info `requires` entries from JATTR_MODULE (JVMS §4.7.25).
void add_module_requires(JavaTree* t, const Program* prog, const JvmClassInfo* ci, u32 deps_root) {
    const JvmClassFile* cf = &ci->cf;
    const JvmAttr* a = jvm_class_attr(cf, JATTR_MODULE);
    if (!a || ci->base + a->off + a->len > prog->img.mem_size) return;
    const u8* d = prog->img.mem + ci->base;
    VmReader r = vr_make(d, (u64)a->off + a->len, a->off);
    vr_u16be(&r);   // module_name_index
    vr_u16be(&r);   // module_flags
    vr_u16be(&r);   // module_version_index
    const u16 n = vr_u16be(&r);
    if (!n || r.bad) return;
    const u32 grp = add_node(t, deps_root, JTN_DEP_GROUP, "Module requires", "Module requires", JT_NONE, RVA_NONE, JTF_IN_DEPS);
    if (grp == JT_NONE) return;
    char mod_name[256], ver[128], label[512];
    for (u32 i = 0; i < n && !r.bad; ++i) {
        const u16 mod = vr_u16be(&r), fl = vr_u16be(&r), v = vr_u16be(&r);
        jvm_cp_str(cf, d, jvm_cp_name_index(cf, d, mod), mod_name, sizeof(mod_name));
        if (!mod_name[0]) continue;
        char extra[64] = "";
        if (fl & 0x0020) strcat_s(extra, " transitive");
        if (fl & 0x0040) strcat_s(extra, " static");
        if (v) {
            jvm_cp_str(cf, d, v, ver, sizeof(ver));
            snprintf(label, sizeof(label), "%s%s @%s", mod_name, extra, ver);
        } else {
            snprintf(label, sizeof(label), "%s%s", mod_name, extra);
        }
        add_node(t, grp, JTN_DEP_MODULE, label, mod_name, i, ci->base, JTF_IN_DEPS);
        ++t->dep_modules;
    }
}

// Add JAR container resources (under archive_root), bundled JARs and MANIFEST Class-Path (under deps_root).
void add_jar_container_entries(JavaTree* t, ChildMap* cm, const Program* prog, u32 archive_root, u32 deps_root) {
    ContainerList list = {};
    bool have_list = false;
    Arena tmp = {};
    bool tmp_ok = false;

    // 1. Prefer already-listed jar payload on the program (zero re-parse).
    for (u32 i = 0; i < prog->payload_count; ++i) {
        if (jvm_is_jar_list(&prog->payloads[i])) {
            list = prog->payloads[i];
            have_list = true;
            break;
        }
    }
    // 2. Fallback for nested JARs opened as a tab (img.file holds the extracted JAR bytes).
    if (!have_list && prog->img.format == FMT_BUNDLE && prog->img.file && prog->img.file_size) {
        tmp_ok = arena_init(&tmp, 256 * MiB);
        char err[160];
        if (tmp_ok && container_list(prog->img.file, prog->img.file_size, &tmp, &list, err, sizeof(err)) && jvm_is_jar_list(&list))
            have_list = true;
    }
    if (!have_list) {
        if (tmp_ok) arena_free(&tmp);
        return;
    }

    // Parse MANIFEST.MF Class-Path entries if present.
    if (!tmp_ok) tmp_ok = arena_init(&tmp, 64 * MiB);
    if (tmp_ok) {
        u64 mfn = 0;
        const u8* mfb = jvm_zip_read(&list, "META-INF/MANIFEST.MF", &tmp, 4 * MiB, &mfn);
        JvmManifest man = {};
        if (mfb && jvm_manifest_parse(mfb, mfn, &tmp, &man)) {
            if (const char* cp = jvm_manifest_get(&man, "Class-Path"); cp && cp[0]) {
                u32 grp = JT_NONE;
                const char* p = cp;
                while (*p) {
                    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
                    if (!*p) break;
                    const char* st = p;
                    while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') ++p;
                    char entry[512];
                    const u32 len = (u32)(p - st) < sizeof(entry) - 1 ? (u32)(p - st) : (u32)sizeof(entry) - 1;
                    memcpy(entry, st, len);
                    entry[len] = 0;
                    if (grp == JT_NONE)
                        grp = add_node(t, deps_root, JTN_DEP_GROUP, "Class-Path", "Class-Path", JT_NONE, RVA_NONE, JTF_IN_DEPS);
                    if (grp != JT_NONE) {
                        add_node(t, grp, JTN_DEP_CLASSPATH, path_leaf(entry), entry, t->dep_classpath, RVA_NONE, JTF_IN_DEPS);
                        ++t->dep_classpath;
                    }
                }
            }
        }
    }

    u32 jar_grp = JT_NONE;
    for (u32 i = 0; i < list.count; ++i) {
        const ContainerEntry& e = list.entries[i];
        if (!e.path || !e.path[0] || (e.flags & CE_DIR)) continue;
        if (ends_with_ci(e.path, ".class")) continue;
        if (ends_with_ci(e.path, ".jar") || ends_with_ci(e.path, ".war")) {
            if (jar_grp == JT_NONE)
                jar_grp = add_node(t, deps_root, JTN_DEP_GROUP, "Bundled JARs", "Bundled JARs", JT_NONE, RVA_NONE, JTF_IN_DEPS);
            if (jar_grp != JT_NONE) {
                const u32 nid = add_node(t, jar_grp, JTN_DEP_JAR, path_leaf(e.path), e.path, i, RVA_NONE, JTF_IN_DEPS);
                if (nid != JT_NONE) t->nodes.data[nid].size = e.size;
                ++t->dep_jars;
            }
            continue;
        }
        const u32 dir = ensure_res_dir(t, cm, archive_root, e.path, 0);
        const u8 fl = !_stricmp(e.path, "META-INF/MANIFEST.MF") ? JTF_MANIFEST : 0;
        const u32 nid = add_node(t, dir, JTN_RESOURCE, path_leaf(e.path), e.path, i, RVA_NONE, fl);
        if (nid != JT_NONE) t->nodes.data[nid].size = e.size;
    }

    if (tmp_ok) arena_free(&tmp);
}

// Appends a compact package label to `t->row_pool` and returns its offset.
u32 push_compact_label(JavaTree* t, const u32* segs, u32 n) {
    const u32 off = t->row_pool.count;
    for (u32 i = 0; i < n; ++i) {
        if (i) vec_push(&t->row_pool, '.');
        const char* s = t->nodes.data[segs[i]].name;
        for (const char* p = s; *p; ++p) vec_push(&t->row_pool, *p);
    }
    vec_push(&t->row_pool, '\0');
    return off;
}

// For `compact_packages`, finds if package `id` has a single visible child that is also a JTN_PACKAGE.
u32 single_child_package(const JavaTree* t, u32 id, const u8* vis) {
    u32 only = JT_NONE;
    for (u32 c = t->nodes.data[id].first_child; c != JT_NONE; c = t->nodes.data[c].next) {
        if (vis && !vis[c]) continue;
        if (t->nodes.data[c].kind != JTN_PACKAGE) return JT_NONE;
        if (only != JT_NONE) return JT_NONE;
        only = c;
    }
    return only;
}

bool has_visible_child(const JavaTree* t, u32 id, const u8* vis) {
    for (u32 c = t->nodes.data[id].first_child; c != JT_NONE; c = t->nodes.data[c].next)
        if (!vis || vis[c]) return true;
    return false;
}

void emit_rows_rec(JavaTree* t, u32 id, u8 depth, bool compact, const u8* vis, bool filtering) {
    if (id == JT_NONE || (vis && !vis[id])) return;
    u32 top = id;
    u32 cur = id;
    u32 label_off = JT_NONE;
    if (compact && t->nodes.data[id].kind == JTN_PACKAGE) {
        u32 chain[64];
        u32 n = 0;
        chain[n++] = cur;
        while (n < ARRAY_COUNT(chain)) {
            const u32 next_pkg = single_child_package(t, cur, vis);
            if (next_pkg == JT_NONE) break;
            cur = next_pkg;
            chain[n++] = cur;
        }
        if (n > 1) label_off = push_compact_label(t, chain, n);
    }
    const bool exp = has_visible_child(t, cur, vis);
    const bool open = exp && (filtering ? true : t->nodes.data[cur].open);
    vec_push(&t->rows, JtRow{ cur, top, label_off, depth, exp, open });
    if (!open) return;
    const u8 child_depth = depth < 250 ? (u8)(depth + 1) : depth;
    for (u32 c = t->nodes.data[cur].first_child; c != JT_NONE; c = t->nodes.data[c].next)
        emit_rows_rec(t, c, child_depth, compact, vis, filtering);
}

// Marks visible nodes for a filter: a node matching the filter shows itself, all ancestors, and (for folders / classes)
// its descendants so searching a class name shows its fields/methods too.
void mark_filter_rec(const JavaTree* t, u32 id, const char* filter, bool ancestor_hit, u8* vis) {
    const JtNode& n = t->nodes.data[id];
    const bool self_hit = filter_match_text(filter, n.name, n.full_name);
    const bool show_kids = ancestor_hit || (self_hit && (n.kind == JTN_CLASS || n.kind == JTN_DEP_CLASS || n.kind == JTN_PACKAGE));
    bool any_child = false;
    for (u32 c = n.first_child; c != JT_NONE; c = t->nodes.data[c].next) {
        mark_filter_rec(t, c, filter, show_kids, vis);
        if (vis[c]) any_child = true;
    }
    vis[id] = (u8)(ancestor_hit || self_hit || any_child);
}

}  // namespace

void java_tree_free(JavaTree* t) {
    if (!t) return;
    vec_free(&t->nodes);
    vec_free(&t->rows);
    vec_free(&t->row_pool);
    if (t->arena_ok) arena_free(&t->arena);
    *t = {};
}

static void java_tree_reset(JavaTree* t) {
    if (t->arena_ok) arena_reset(&t->arena);
    else t->arena_ok = arena_init(&t->arena, 1ull << 34);
    t->nodes.count = 0;
    t->rows.count = 0;
    t->row_pool.count = 0;
    t->archive_root = t->deps_root = JT_NONE;
    t->archive_classes = t->dep_classes = t->dep_jars = t->dep_modules = t->dep_classpath = 0;
}

bool java_tree_build(JavaTree* t, const Program* prog, const Analysis* an, const char* archive_label) {
    if (!t) return false;
    java_tree_reset(t);
    if (!t->arena_ok || !prog || !prog->img.vm || prog->img.vm->isa != ISA_JVM) return false;
    const VmModule* m = prog->img.vm;
    const JvmModState* js = jvm_state(m);

    const char* root_name = archive_label && archive_label[0] ? archive_label : path_leaf(prog->path);
    if (!root_name || !root_name[0]) root_name = "Archive";

    t->archive_root = add_node(t, JT_NONE, JTN_ARCHIVE, root_name, prog->path[0] ? prog->path : root_name, JT_NONE, RVA_NONE, 0);
    t->deps_root = add_node(t, JT_NONE, JTN_DEPS_ROOT, "Dependencies", "Dependencies", JT_NONE, RVA_NONE, JTF_IN_DEPS);
    if (t->archive_root == JT_NONE || t->deps_root == JT_NONE) return false;

    ChildMap cm = {};

    // ---- 1. Archive classes: resolve nesting (InnerClasses + '$' prefix fallback) ----
    // Map (internal_name, overlay) -> VmType id for '$' fallback nesting.
    HashMap type_by_name = {};
    Vec<u32> outer_of = {};
    if (!vec_reserve(&outer_of, m->type_count + 1)) { hm_free(&cm.hm); return false; }
    outer_of.count = m->type_count;

    auto name_overlay_key = [](const char* s, u32 len, u16 ov) -> u64 {
        u64 h = 1469598103934665603ull ^ ((u64)ov * 0x9E3779B97F4A7C15ull);
        for (u32 i = 0; i < len; ++i) h = (h ^ (u8)s[i]) * 1099511628211ull;
        return h;
    };

    for (u32 i = 0; i < m->type_count; ++i) {
        const JvmClassInfo* ci = jvm_class_of_type(m, i);
        const u16 ov = ci ? ci->overlay : 0;
        const char* nm = vm_str(m, m->types[i].name);
        const u64 k = name_overlay_key(nm, (u32)strlen(nm), ov);
        u32 ex;
        if (!hm_get(&type_by_name, k, &ex)) hm_put(&type_by_name, k, i);
        outer_of.data[i] = m->types[i].outer < m->type_count ? m->types[i].outer : VM_NONE;
    }

    // '$' prefix fallback when InnerClasses had outer_class_info_index == 0 (anonymous / local classes).
    for (u32 i = 0; i < m->type_count; ++i) {
        if (outer_of.data[i] != VM_NONE) continue;
        const JvmClassInfo* ci = jvm_class_of_type(m, i);
        const u16 ov = ci ? ci->overlay : 0;
        const char* nm = vm_str(m, m->types[i].name);
        const char* slash = strrchr(nm, '/');
        const char* base = slash ? slash + 1 : nm;
        const char* p = base + strlen(base);
        while (p > base) {
            --p;
            if (*p != '$') continue;
            const u32 plen = (u32)(p - nm);
            u32 cand;
            if (hm_get(&type_by_name, name_overlay_key(nm, plen, ov), &cand) && cand != i && cand < m->type_count) {
                const char* cnm = vm_str(m, m->types[cand].name);
                if (!strncmp(cnm, nm, plen) && !cnm[plen]) {
                    outer_of.data[i] = cand;
                    break;
                }
            }
        }
    }

    // Break any pathological outer cycle.
    for (u32 i = 0; i < m->type_count; ++i) {
        u32 cur = outer_of.data[i];
        for (u32 step = 0; cur != VM_NONE && step < 64; ++step) {
            if (cur == i) { outer_of.data[i] = VM_NONE; break; }
            cur = cur < m->type_count ? outer_of.data[cur] : VM_NONE;
        }
    }
    hm_free(&type_by_name);

    // Create JTN_CLASS nodes top-down (outer before inner).
    Vec<u32> node_of_type = {};
    if (!vec_reserve(&node_of_type, m->type_count + 1)) {
        vec_free(&outer_of);
        hm_free(&cm.hm);
        return false;
    }
    node_of_type.count = m->type_count;
    for (u32 i = 0; i < m->type_count; ++i) node_of_type.data[i] = JT_NONE;

    // Order types by nesting depth so every outer class node exists before its inner class nodes.
    Vec<u32> depth_order = {};
    vec_reserve(&depth_order, m->type_count + 1);
    for (u32 d = 0; d < 16 && depth_order.count < m->type_count; ++d) {
        for (u32 i = 0; i < m->type_count; ++i) {
            u32 dep = 0, c = outer_of.data[i];
            while (c != VM_NONE && dep < 16) { ++dep; c = outer_of.data[c]; }
            if (dep == d) vec_push(&depth_order, i);
        }
    }

    char disp[512], label[512];
    for (u32 idx = 0; idx < depth_order.count; ++idx) {
        const u32 tid = depth_order.data[idx];
        const VmType& vt = m->types[tid];
        const JvmClassInfo* ci = jvm_class_of_type(m, tid);
        const char* internal = vm_str(m, vt.name);
        vm_type_display(m, tid, disp, sizeof(disp));

        u32 parent = JT_NONE;
        const char* short_name = nullptr;
        const u32 out_tid = outer_of.data[tid];
        if (out_tid != VM_NONE && node_of_type.data[out_tid] != JT_NONE) {
            parent = node_of_type.data[out_tid];
            const char* out_int = vm_str(m, m->types[out_tid].name);
            const size_t olen = strlen(out_int);
            if (!strncmp(internal, out_int, olen) && internal[olen] == '$' && internal[olen + 1]) {
                const char* rem = internal + olen + 1;
                if (all_digits(rem)) {
                    snprintf(label, sizeof(label), "$%s", rem);
                    short_name = label;
                } else {
                    short_name = rem;
                }
            }
        }
        if (parent == JT_NONE) {
            parent = ensure_package(t, &cm, t->archive_root, internal, 0);
        }
        if (!short_name) {
            const char* slash = strrchr(internal, '/');
            short_name = slash ? slash + 1 : internal;
        }
        if (ci && ci->overlay) {
            char ovbuf[512];
            snprintf(ovbuf, sizeof(ovbuf), "%s [Java %u]", short_name, ci->overlay);
            snprintf(label, sizeof(label), "%s", ovbuf);
            short_name = label;
        }

        u8 flags = 0;
        if (vt.flags & JACC_SYNTHETIC) flags |= JTF_SYNTHETIC;
        if (js && js->main_class && vt.name == js->main_class) flags |= JTF_MAIN_CLASS;

        // Class RVA: class file base (lands on class header in Java listing & holds class-level xrefs).
        const Rva rva = ci ? ci->base : (an ? cf_type_rva(an, tid) : RVA_NONE);
        const u32 cn = add_node(t, parent, JTN_CLASS, short_name, disp, tid, rva, flags);
        if (cn == JT_NONE) continue;
        t->nodes.data[cn].cls_kind = classify_jvm_class(ci ? &ci->cf : nullptr, vt.flags);
        t->nodes.data[cn].overlay = ci ? ci->overlay : 0;
        node_of_type.data[tid] = cn;
        ++t->archive_classes;

        // Fields of this class.
        for (u32 k = 0; k < vt.field_count && vt.first_field + k < m->field_count; ++k) {
            const u32 fid = vt.first_field + k;
            const VmField& f = m->fields[fid];
            cf_field_tree_label(m, fid, label, sizeof(label));
            char full[640];
            snprintf(full, sizeof(full), "%s.%s", disp, vm_str(m, f.name));
            const Rva frva = f.data != RVA_NONE ? f.data : rva;
            const u8 ffl = (f.flags & JACC_SYNTHETIC) ? JTF_SYNTHETIC : 0;
            add_node(t, cn, JTN_FIELD, label, full, fid, frva, ffl);
        }

        // Methods of this class.
        for (u32 k = 0; k < vt.method_count && vt.first_method + k < m->method_count; ++k) {
            const u32 mid = vt.first_method + k;
            const VmMethod& xm = m->methods[mid];
            cf_method_tree_label(m, mid, label, sizeof(label));
            char full[640];
            vm_method_display(m, mid, full, sizeof(full));
            const Rva mrva = xm.code != RVA_NONE ? xm.code : rva;
            u8 mfl = 0;
            if (xm.code == RVA_NONE) mfl |= JTF_NO_CODE;
            if (xm.flags & JACC_SYNTHETIC) mfl |= JTF_SYNTHETIC;
            add_node(t, cn, JTN_METHOD, label, full, mid, mrva, mfl);
        }
    }

    vec_free(&depth_order);
    vec_free(&node_of_type);
    vec_free(&outer_of);

    // ---- 2. module-info.class (archive node + module requires under Dependencies) ----
    if (js && js->module_info < js->class_count) {
        const JvmClassInfo* mci = &js->classes[js->module_info];
        add_node(t, t->archive_root, JTN_MODULE_INFO, "module-info", "module-info.class", js->module_info, mci->base, 0);
        add_module_requires(t, prog, mci, t->deps_root);
    }

    // ---- 3. Non-class archive resources, bundled JARs, and MANIFEST Class-Path ----
    add_jar_container_entries(t, &cm, prog, t->archive_root, t->deps_root);

    // ---- 4. External referenced dependencies from VmModule.refs ----
    // Skip references whose owning class is defined inside this archive (e.g. inherited Object/Enum methods).
    HashMap archive_types = {};
    for (u32 i = 0; i < m->type_count; ++i) {
        const char* nm = vm_str(m, m->types[i].name);
        if (nm[0]) hm_put(&archive_types, child_key(0, 0, nm, (u32)strlen(nm)), i);
    }
    auto is_archive_type = [&](const char* internal) -> bool {
        u32 tid;
        if (!hm_get(&archive_types, child_key(0, 0, internal, (u32)strlen(internal)), &tid)) return false;
        return tid < m->type_count && !strcmp(vm_str(m, m->types[tid].name), internal);
    };

    HashMap dep_class_map = {};
    auto get_dep_class = [&](const char* internal) -> u32 {
        const u32 len = (u32)strlen(internal);
        const u64 k = child_key(t->deps_root, JTN_DEP_CLASS, internal, len);
        u32 cid;
        if (hm_get(&dep_class_map, k, &cid) && cid < t->nodes.count) {
            char dot[512];
            internal_to_dotted(internal, dot, sizeof(dot));
            if (!strcmp(t->nodes.data[cid].full_name, dot)) return cid;
        }
        const u32 pkg = ensure_package(t, &cm, t->deps_root, internal, JTF_IN_DEPS);
        const char* slash = strrchr(internal, '/');
        const char* sname = slash ? slash + 1 : internal;
        char dot[512];
        internal_to_dotted(internal, dot, sizeof(dot));
        cid = add_node(t, pkg, JTN_DEP_CLASS, sname, dot, JT_NONE, RVA_NONE, JTF_IN_DEPS);
        if (cid != JT_NONE) {
            hm_put(&dep_class_map, k, cid);
            ++t->dep_classes;
        }
        return cid;
    };

    for (u32 i = 0; i < m->ref_count; ++i) {
        const VmRef& r = m->refs[i];
        char cls[512];
        if (r.kind == VREF_TYPE) {
            if (!unwrap_ref_class(vm_str(m, r.name), cls, sizeof(cls))) continue;
            if (is_archive_type(cls)) continue;
            const u32 cid = get_dep_class(cls);
            if (cid != JT_NONE && t->nodes.data[cid].rva == RVA_NONE) {
                t->nodes.data[cid].rva = r.slot;
                t->nodes.data[cid].id = i;
            }
        } else if (r.kind == VREF_METHOD || r.kind == VREF_FIELD) {
            const char* owner = vm_str(m, r.owner);
            if (!owner[0] || owner[0] == '[' || is_archive_type(owner)) continue;
            const u32 cid = get_dep_class(owner);
            if (cid == JT_NONE) continue;
            cf_ref_tree_label(m, i, label, sizeof(label));
            char full[640];
            vm_ref_display(m, i, full, sizeof(full));
            add_node(t, cid, r.kind == VREF_METHOD ? JTN_DEP_METHOD : JTN_DEP_FIELD, label, full, i, r.slot, JTF_IN_DEPS);
        }
    }
    hm_free(&archive_types);
    hm_free(&dep_class_map);
    hm_free(&cm.hm);

    // ---- 5. Sort children, compute counts & xref counts, set sensible default open state ----
    sort_tree_children(t);
    compute_counts(t);
    if (an) java_tree_update_xrefs(t, an);

    t->nodes.data[t->archive_root].open = true;
    t->nodes.data[t->deps_root].open = false;

    // Auto-expand archive packages for small/medium JARs so classes are immediately visible; for huge JARs,
    // expand only single-child top package chains down to the first branch.
    if (t->archive_classes <= 40) {
        for (u32 i = 0; i < t->nodes.count; ++i) {
            JtNode& n = t->nodes.data[i];
            if (n.kind == JTN_PACKAGE && !(n.flags & JTF_IN_DEPS)) n.open = true;
        }
    } else {
        u32 cur = t->archive_root;
        u32 pkg_child = JT_NONE, pkg_count = 0;
        for (u32 c = t->nodes.data[cur].first_child; c != JT_NONE; c = t->nodes.data[c].next)
            if (t->nodes.data[c].kind == JTN_PACKAGE) { pkg_child = c; ++pkg_count; }
        while (pkg_count == 1 && pkg_child != JT_NONE) {
            t->nodes.data[pkg_child].open = true;
            cur = pkg_child;
            pkg_child = JT_NONE;
            pkg_count = 0;
            for (u32 c = t->nodes.data[cur].first_child; c != JT_NONE; c = t->nodes.data[c].next) {
                if (t->nodes.data[c].kind == JTN_PACKAGE) { pkg_child = c; ++pkg_count; }
                else { pkg_count = 2; break; }
            }
        }
    }

    return true;
}

void java_tree_update_xrefs(JavaTree* t, const Analysis* an) {
    if (!t || !an) return;
    for (u32 i = 0; i < t->nodes.count; ++i) {
        JtNode& n = t->nodes.data[i];
        if (n.kind == JTN_DEP_CLASS || n.kind == JTN_DEP_FIELD || n.kind == JTN_DEP_METHOD) {
            u32 first = 0;
            n.xrefs = n.rva != RVA_NONE ? an_xrefs_to(an, n.rva, &first) : 0;
        }
    }
    // Roll up member xref counts into their owning JTN_DEP_CLASS when it has children.
    for (u32 i = 0; i < t->nodes.count; ++i) {
        JtNode& n = t->nodes.data[i];
        if (n.kind != JTN_DEP_CLASS) continue;
        u32 sum = n.xrefs;
        for (u32 c = n.first_child; c != JT_NONE; c = t->nodes.data[c].next) sum += t->nodes.data[c].xrefs;
        n.xrefs = sum;
    }
}

void java_tree_build_rows(JavaTree* t, bool compact_packages, const char* filter) {
    if (!t) return;
    t->rows.count = 0;
    t->row_pool.count = 0;
    if (!t->nodes.count) return;

    const bool filtering = filter && filter[0] != 0;
    Vec<u8> vis = {};
    if (filtering) {
        if (!vec_reserve(&vis, t->nodes.count)) return;
        vis.count = t->nodes.count;
        memset(vis.data, 0, t->nodes.count);
        if (t->archive_root != JT_NONE) mark_filter_rec(t, t->archive_root, filter, false, vis.data);
        if (t->deps_root != JT_NONE) mark_filter_rec(t, t->deps_root, filter, false, vis.data);
    }

    const u8* vp = filtering ? vis.data : nullptr;
    if (t->archive_root != JT_NONE && (!filtering || vis.data[t->archive_root]))
        emit_rows_rec(t, t->archive_root, 0, compact_packages, vp, filtering);
    if (t->deps_root != JT_NONE && (!filtering || has_visible_child(t, t->deps_root, vp)))
        emit_rows_rec(t, t->deps_root, 0, compact_packages, vp, filtering);

    vec_free(&vis);
}

const char* java_tree_row_label(const JavaTree* t, u32 row_idx) {
    if (!t || row_idx >= t->rows.count) return "";
    const JtRow& r = t->rows.data[row_idx];
    if (r.label_off != JT_NONE && r.label_off < t->row_pool.count) return t->row_pool.data + r.label_off;
    return r.node < t->nodes.count ? t->nodes.data[r.node].name : "";
}

u32 java_tree_find_type(const JavaTree* t, u32 type_id) {
    if (!t || type_id == VM_NONE) return JT_NONE;
    for (u32 i = 0; i < t->nodes.count; ++i)
        if (t->nodes.data[i].kind == JTN_CLASS && t->nodes.data[i].id == type_id) return i;
    return JT_NONE;
}

void java_tree_open_ancestors(JavaTree* t, u32 node_id) {
    if (!t || node_id >= t->nodes.count) return;
    for (u32 p = t->nodes.data[node_id].parent, guard = 0; p != JT_NONE && p < t->nodes.count && guard < 4096;
         p = t->nodes.data[p].parent, ++guard)
        t->nodes.data[p].open = true;
}

void java_tree_set_subtree_open(JavaTree* t, u32 root, bool open, bool include_classes) {
    if (!t || root >= t->nodes.count) return;
    Vec<u32> stack = {};
    vec_push(&stack, root);
    while (stack.count) {
        const u32 id = stack.data[--stack.count];
        JtNode& n = t->nodes.data[id];
        const bool is_cls = n.kind == JTN_CLASS || n.kind == JTN_DEP_CLASS;
        if (n.first_child != JT_NONE && (!is_cls || include_classes || id == root)) n.open = open;
        for (u32 c = n.first_child; c != JT_NONE; c = t->nodes.data[c].next) vec_push(&stack, c);
    }
    vec_free(&stack);
}
