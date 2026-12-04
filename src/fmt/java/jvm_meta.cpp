// Java manifest / metadata / resources providers (docs/MANAGED.md §2.6, §3.4 T2):
//   manifest   "Java classes": versions, entry, per-class details for a single class (flags, super / interfaces,
//              generic signature, source file, record components, permitted subclasses, nest, inner classes,
//              annotations, Kotlin @Metadata), module-info (requires / exports / opens / uses / provides)
//              "Jar": MANIFEST.MF main attributes, signature files, META-INF/services, multi-release overlays, Spring
//              Boot / war layout (nested jars), Java exe wrappers
//   metadata   classes, constant_pool, fields, methods, attributes, bootstrap_methods, inner_classes,
//              exception_handlers, line_numbers, local_variables
//   resources  non-class members of the jar
#include "fmt/java/jvm_jar.h"
#include "fmt/java/jvm_module.h"
#include "fmt/mf.h"
#include "fmt/vm/java_desc.h"
#include "fmt/vm/kotlin_meta.h"
#include "fmt/vm/reader.h"
#include "core/arena.h"
#include <stdio.h>
#include <string.h>

namespace {

const u8* class_bytes(const MfSource* src, const JvmClassInfo* ci) { return src->img->mem + ci->base; }

// Dotted display of a Class entry / internal name.
const char* class_disp(const JvmClassFile* cf, const u8* d, u16 cls_idx, char* buf, u32 cap) {
    char raw[512];
    jvm_cp_str(cf, d, jvm_cp_name_index(cf, d, cls_idx), raw, sizeof(raw));
    if (!raw[0] || !jd_type_display(raw, (u32)strlen(raw), buf, cap)) snprintf(buf, cap, "%s", raw);
    return buf;
}

const char* class_name_of(const MfSource* src, const JvmClassInfo* ci, char* buf, u32 cap) {
    const VmModule* m = src->img->vm;
    if (ci->type != VM_NONE) vm_type_display(m, ci->type, buf, cap);
    else snprintf(buf, cap, "module-info%s", ci->overlay ? " (overlay)" : "");
    return buf;
}

// ---- module-info (JVMS §4.7.25) ----

void module_doc(const JvmClassFile* cf, const u8* d, MfDoc* doc, u32 parent) {
    const JvmAttr* a = jvm_class_attr(cf, JATTR_MODULE);
    if (!a) return;
    VmReader r = vr_make(d, (u64)a->off + a->len, a->off);
    char t[512], u[512];
    const u32 s = mf_section_get(doc, parent, "Module");
    const u16 name = vr_u16be(&r), flags = vr_u16be(&r), ver = vr_u16be(&r);
    mf_kv(doc, s, "name", jvm_cp_str(cf, d, jvm_cp_name_index(cf, d, name), t, sizeof(t)));
    if (ver) mf_kv(doc, s, "version", jvm_cp_str(cf, d, ver, t, sizeof(t)));
    if (flags & 0x0020) mf_kv(doc, s, "open", "yes");
    if (flags & 0x1000) mf_kv(doc, s, "synthetic", "yes");
    u16 n = vr_u16be(&r);
    u32 l = n ? mf_list(doc, s, "requires") : MF_NONE;
    for (u32 i = 0; i < n && !r.bad; ++i) {
        const u16 mod = vr_u16be(&r), f = vr_u16be(&r), v = vr_u16be(&r);
        jvm_cp_str(cf, d, jvm_cp_name_index(cf, d, mod), t, sizeof(t));
        char extra[128] = "";
        if (f & 0x0020) strcat_s(extra, " transitive");
        if (f & 0x0040) strcat_s(extra, " static");
        if (f & 0x8000) strcat_s(extra, " (mandated)");
        if (f & 0x1000) strcat_s(extra, " (synthetic)");
        if (v) mf_itemf(doc, l, "%s%s @%s", t, extra, jvm_cp_str(cf, d, v, u, sizeof(u)));
        else mf_itemf(doc, l, "%s%s", t, extra);
    }
    for (u32 pass = 0; pass < 2; ++pass) {          // exports, opens: same layout
        n = vr_u16be(&r);
        l = n ? mf_list(doc, s, pass ? "opens" : "exports") : MF_NONE;
        for (u32 i = 0; i < n && !r.bad; ++i) {
            const u16 pkg = vr_u16be(&r);
            vr_u16be(&r);                           // flags
            const u16 to = vr_u16be(&r);
            jvm_cp_str(cf, d, jvm_cp_name_index(cf, d, pkg), t, sizeof(t));
            for (char* q = t; *q; ++q) if (*q == '/') *q = '.';
            char line[1024];
            snprintf(line, sizeof(line), "%s", t);
            for (u32 k = 0; k < to && !r.bad; ++k) {
                const size_t len = strlen(line);
                snprintf(line + len, sizeof(line) - len, "%s%s", k ? ", " : " to ",
                         jvm_cp_str(cf, d, jvm_cp_name_index(cf, d, vr_u16be(&r)), u, sizeof(u)));
            }
            mf_item(doc, l, line);
        }
    }
    n = vr_u16be(&r);
    l = n ? mf_list(doc, s, "uses") : MF_NONE;
    for (u32 i = 0; i < n && !r.bad; ++i) mf_item(doc, l, class_disp(cf, d, vr_u16be(&r), t, sizeof(t)));
    n = vr_u16be(&r);
    l = n ? mf_list(doc, s, "provides") : MF_NONE;
    for (u32 i = 0; i < n && !r.bad; ++i) {
        char line[1024];
        snprintf(line, sizeof(line), "%s with", class_disp(cf, d, vr_u16be(&r), t, sizeof(t)));
        const u16 w = vr_u16be(&r);
        for (u32 k = 0; k < w && !r.bad; ++k) {
            const size_t len = strlen(line);
            snprintf(line + len, sizeof(line) - len, "%s %s", k ? "," : "", class_disp(cf, d, vr_u16be(&r), t, sizeof(t)));
        }
        mf_item(doc, l, line);
    }
    if (r.bad) mf_kv(doc, s, "warning", "Module attribute truncated");
    if (const JvmAttr* p = jvm_class_attr(cf, JATTR_MODULE_PACKAGES); p && p->len >= 2) {
        const u16 cnt = jvm_be16(d + p->off);
        const u32 pl = mf_list(doc, s, "packages");
        for (u32 i = 0; i < cnt && 2 + (i + 1) * 2 <= p->len; ++i) {
            jvm_cp_str(cf, d, jvm_cp_name_index(cf, d, jvm_be16(d + p->off + 2 + i * 2)), t, sizeof(t));
            for (char* q = t; *q; ++q) if (*q == '/') *q = '.';
            mf_item(doc, pl, t);
        }
    }
    if (const JvmAttr* mc = jvm_class_attr(cf, JATTR_MODULE_MAIN_CLASS); mc && mc->len >= 2)
        mf_kv(doc, s, "main class", class_disp(cf, d, jvm_be16(d + mc->off), t, sizeof(t)));
}

// ---- one class in detail ----

void list_classes_attr(const JvmClassFile* cf, const u8* d, MfDoc* doc, u32 s, u8 kind, const char* key) {
    const JvmAttr* a = jvm_class_attr(cf, kind);
    if (!a || a->len < 2) return;
    const u16 n = jvm_be16(d + a->off);
    const u32 l = mf_list(doc, s, key);
    char t[512];
    for (u32 i = 0; i < n && 2 + (i + 1) * 2 <= a->len; ++i) mf_item(doc, l, class_disp(cf, d, jvm_be16(d + a->off + 2 + i * 2), t, sizeof(t)));
}

// Annotations of one attribute (RuntimeVisible / RuntimeInvisible) into list `l`.
void annotations_into(const JvmClassFile* cf, const u8* d, const JvmAttr* a, MfDoc* doc, u32 l) {
    if (!a || a->len < 2) return;
    const u16 n = jvm_be16(d + a->off);
    u32 pos = a->off + 2;
    char t[1024];
    for (u32 i = 0; i < n && i < 256; ++i) {
        if (!jvm_annotation_text(cf, d, &pos, a->off + a->len, t, sizeof(t))) { mf_item(doc, l, "(malformed annotation)"); break; }
        mf_item(doc, l, t);
    }
}

// Kotlin @kotlin.Metadata: kind (k), metadata version (mv), decoded d1 protobuf (functions, properties, enums) + d2.
void kotlin_doc(const JvmClassFile* cf, const u8* d, Arena* arena, MfDoc* doc, u32 parent) {
    const JvmAttr* a = jvm_class_attr(cf, JATTR_RT_VISIBLE_ANNOTATIONS);
    if (!a || a->len < 2) return;
    VmReader r = vr_make(d, (u64)a->off + a->len, a->off);
    const u16 n = vr_u16be(&r);
    char t[512];
    for (u32 i = 0; i < n && !r.bad; ++i) {
        const u32 start = (u32)r.pos;
        const u16 type = vr_u16be(&r);
        jvm_cp_str(cf, d, type, t, sizeof(t));
        const bool kt = !strcmp(t, "Lkotlin/Metadata;");
        if (!kt) {                                  // skip it
            u32 pos = start;
            char tmp[16];
            if (!jvm_annotation_text(cf, d, &pos, a->off + a->len, tmp, sizeof(tmp))) return;
            vr_seek(&r, pos);
            continue;
        }
        const u32 s = mf_section_get(doc, parent, "Kotlin");
        const u16 pairs = vr_u16be(&r);
        for (u32 k = 0; k < pairs && !r.bad; ++k) {
            char key[64];
            jvm_cp_str(cf, d, vr_u16be(&r), key, sizeof(key));
            const u8 tag = vr_u8(&r);
            if (tag == 'I' && !strcmp(key, "k")) {
                static const char* const kinds[] = { "?", "class", "file facade", "synthetic class", "multi-file facade",
                                                     "multi-file class part" };
                const u32 v = jvm_cp_u32(cf, d, vr_u16be(&r));
                mf_kv(doc, s, "kind", v < ARRAY_COUNT(kinds) ? kinds[v] : "?");
            } else if (tag == '[') {
                const u16 cnt = vr_u16be(&r);
                const bool names = !strcmp(key, "d2"), ver = !strcmp(key, "mv");
                char line[256] = "";
                const u32 l = names ? mf_list(doc, s, "names") : MF_NONE;
                for (u32 e = 0; e < cnt && !r.bad; ++e) {
                    const u8 et = vr_u8(&r);
                    const u16 idx = vr_u16be(&r);
                    if (et != 's' && et != 'I') { r.bad = true; break; }
                    if (names && et == 's' && e < 512) mf_item(doc, l, jvm_cp_str(cf, d, idx, t, sizeof(t)));
                    if (ver && et == 'I') {
                        const size_t len = strlen(line);
                        snprintf(line + len, sizeof(line) - len, "%s%d", e ? "." : "", (i32)jvm_cp_u32(cf, d, idx));
                    }
                }
                if (ver) mf_kv(doc, s, "metadata version", line);
            } else if (tag == 'e') {                // other elements (xi, xs, pn ...): skipped
                vr_skip(&r, 4);
            } else if (tag == '@') {
                return;                             // nested annotation: not expected in @Metadata
            } else {
                vr_skip(&r, 2);
            }
        }
        KotlinMeta km = {};
        if (arena && jvm_kotlin_meta(cf, d, arena, &km)) {
            if (km.fq_name && km.fq_name[0]) mf_kv(doc, s, "kotlin class", km.fq_name);
            if (km.prop_count) {
                const u32 pl = mf_list(doc, s, "properties");
                for (u32 p = 0; p < km.prop_count && p < 256; ++p) {
                    const KotlinProp& kp = km.props[p];
                    if (kp.type) mf_itemf(doc, pl, "%s: %s", kp.name, kp.type);
                    else mf_item(doc, pl, kp.name);
                }
            }
            if (km.func_count) {
                const u32 fl = mf_list(doc, s, "functions");
                for (u32 f = 0; f < km.func_count && f < 256; ++f) {
                    const KotlinFunc& kf = km.funcs[f];
                    char line[512];
                    u32 o = (u32)snprintf(line, sizeof(line), "%s(", kf.name ? kf.name : "?");
                    if (o >= sizeof(line)) o = sizeof(line) - 1;
                    for (u32 pi = 0; pi < kf.param_count && o + 4 < sizeof(line); ++pi) {
                        const KotlinParam& kp = kf.params[pi];
                        const int w = snprintf(line + o, sizeof(line) - o, "%s%s%s%s", pi ? ", " : "",
                                               kp.name ? kp.name : "_", kp.type ? ": " : "", kp.type ? kp.type : "");
                        if (w > 0) o = o + (u32)w < sizeof(line) ? o + (u32)w : (u32)sizeof(line) - 1;
                    }
                    snprintf(line + o, sizeof(line) - o, ")%s%s", kf.ret_type ? ": " : "", kf.ret_type ? kf.ret_type : "");
                    mf_item(doc, fl, line);
                }
            }
            if (km.enum_count) {
                const u32 el = mf_list(doc, s, "enum entries");
                for (u32 e = 0; e < km.enum_count && e < 256; ++e) mf_item(doc, el, km.enum_entries[e]);
            }
        }
        return;
    }
}

void class_doc(const MfSource* src, const JvmClassInfo* ci, MfDoc* doc, u32 parent) {
    const JvmClassFile* cf = &ci->cf;
    const u8* d = class_bytes(src, ci);
    char t[1024], u[512];
    if (cf->access & JACC_MODULE) { module_doc(cf, d, doc, parent); return; }
    const u32 s = mf_section_get(doc, parent, "Class");
    mf_kv(doc, s, "name", class_name_of(src, ci, t, sizeof(t)));
    const char* rel = jvm_release_name(cf->major);
    mf_kvf(doc, s, "version", "%u.%u (Java %s%s)", cf->major, cf->minor, rel ? rel : "?", cf->minor == 0xFFFF ? ", preview" : "");
    jvm_flags_text(cf->access, 0, t, sizeof(t));
    mf_kvf(doc, s, "flags", "0x%04X %s", cf->access, t);
    if (cf->super_class) mf_kv(doc, s, "extends", class_disp(cf, d, cf->super_class, t, sizeof(t)));
    if (cf->iface_count) {
        const u32 l = mf_list(doc, s, "implements");
        for (u32 i = 0; i < cf->iface_count; ++i) mf_item(doc, l, class_disp(cf, d, jvm_be16(d + cf->iface_off + i * 2), t, sizeof(t)));
    }
    if (const JvmAttr* a = jvm_class_attr(cf, JATTR_SOURCE_FILE); a && a->len >= 2)
        mf_kv(doc, s, "source file", jvm_cp_str(cf, d, jvm_be16(d + a->off), t, sizeof(t)));
    if (const JvmAttr* a = jvm_class_attr(cf, JATTR_SIGNATURE); a && a->len >= 2) {
        jvm_cp_str(cf, d, jvm_be16(d + a->off), u, sizeof(u));
        if (jd_signature(u, (u32)strlen(u), JD_SIG_CLASS, nullptr, t, sizeof(t))) mf_kv(doc, s, "generic signature", t);
        else mf_kv(doc, s, "signature", u);
    }
    if (const JvmAttr* a = jvm_class_attr(cf, JATTR_NEST_HOST); a && a->len >= 2)
        mf_kv(doc, s, "nest host", class_disp(cf, d, jvm_be16(d + a->off), t, sizeof(t)));
    list_classes_attr(cf, d, doc, s, JATTR_NEST_MEMBERS, "nest members");
    list_classes_attr(cf, d, doc, s, JATTR_PERMITTED_SUBCLASSES, "permitted subclasses");
    if (const JvmAttr* a = jvm_class_attr(cf, JATTR_RECORD); a && a->len >= 2) {
        VmReader r = vr_make(d, (u64)a->off + a->len, a->off);
        const u16 n = vr_u16be(&r);
        const u32 l = mf_list(doc, s, "record components");
        for (u32 i = 0; i < n && !r.bad; ++i) {
            const u16 nm = vr_u16be(&r), ds = vr_u16be(&r), ac = vr_u16be(&r);
            for (u32 k = 0; k < ac && !r.bad; ++k) { vr_u16be(&r); vr_skip(&r, vr_u32be(&r)); }
            jvm_cp_str(cf, d, ds, u, sizeof(u));
            char ty[384];
            u32 used;
            if (!jd_field_desc(u, (u32)strlen(u), ty, sizeof(ty), &used)) snprintf(ty, sizeof(ty), "%s", u);
            mf_itemf(doc, l, "%s %s", ty, jvm_cp_str(cf, d, nm, t, sizeof(t)));
        }
    }
    if (const JvmAttr* a = jvm_class_attr(cf, JATTR_ENCLOSING_METHOD); a && a->len >= 4) {
        u16 nm = 0, ds = 0;
        class_disp(cf, d, jvm_be16(d + a->off), t, sizeof(t));
        const u16 nat = jvm_be16(d + a->off + 2);
        if (nat && jvm_cp_pair(cf, d, nat, &nm, &ds)) {
            char n[256], dd[512], p[512];
            jvm_cp_str(cf, d, nm, n, sizeof(n));
            jvm_cp_str(cf, d, ds, dd, sizeof(dd));
            if (!jvm_params_text(dd, p, sizeof(p))) p[0] = 0;
            mf_kvf(doc, s, "enclosing method", "%s.%s(%s)", t, n, p);
        } else {
            mf_kv(doc, s, "enclosing class", t);
        }
    }
    if (const JvmAttr* a = jvm_class_attr(cf, JATTR_INNER_CLASSES); a && a->len >= 2) {
        const u16 n = jvm_be16(d + a->off);
        const u32 l = mf_list(doc, s, "inner classes");
        for (u32 i = 0; i < n && 2 + (i + 1) * 8 <= a->len && i < 1024; ++i) {
            const u8* e = d + a->off + 2 + i * 8;
            char fl[128];
            jvm_flags_text(jvm_be16(e + 6), 3, fl, sizeof(fl));
            class_disp(cf, d, jvm_be16(e), t, sizeof(t));
            if (jvm_be16(e + 4)) mf_itemf(doc, l, "%s (%s)%s%s", t, jvm_cp_str(cf, d, jvm_be16(e + 4), u, sizeof(u)), fl[0] ? " " : "", fl);
            else mf_itemf(doc, l, "%s (anonymous)%s%s", t, fl[0] ? " " : "", fl);
        }
    }
    const JvmAttr* va = jvm_class_attr(cf, JATTR_RT_VISIBLE_ANNOTATIONS);
    const JvmAttr* ia = jvm_class_attr(cf, JATTR_RT_INVISIBLE_ANNOTATIONS);
    if (va || ia) {
        const u32 l = mf_list(doc, s, "annotations");
        annotations_into(cf, d, va, doc, l);
        annotations_into(cf, d, ia, doc, l);
    }
    if (jvm_class_attr(cf, JATTR_DEPRECATED)) mf_kv(doc, s, "deprecated", "yes");
    mf_kvf(doc, s, "members", "%u fields, %u methods", cf->field_count, cf->method_count);
    if (cf->warnings) mf_kvf(doc, s, "warning", "%u malformed attributes skipped", cf->warnings);
    kotlin_doc(cf, d, src->arena, doc, s);
}

bool man_java(const MfSource* src, MfDoc* doc) {
    const VmModule* m = src->img->vm;
    const JvmModState* s = jvm_state(m);
    if (!s) return false;
    const u32 sec = mf_section_get(doc, MF_ROOT, "Java");
    const char* lo = jvm_release_name(s->min_major);
    const char* hi = jvm_release_name(s->max_major);
    if (s->min_major == s->max_major) mf_kvf(doc, sec, "class version", "%u (Java %s)", s->max_major, hi ? hi : "?");
    else mf_kvf(doc, sec, "class versions", "%u .. %u (Java %s .. %s)", s->min_major, s->max_major, lo ? lo : "?", hi ? hi : "?");
    u32 classes = 0, overlays = 0, interfaces = 0, enums = 0, records = 0, kotlin = 0;
    for (u32 i = 0; i < s->class_count; ++i) {
        const JvmClassInfo& ci = s->classes[i];
        if (ci.type == VM_NONE) continue;
        ++classes;
        overlays += ci.overlay != 0;
        interfaces += (ci.cf.access & JACC_INTERFACE) != 0;
        enums += (ci.cf.access & JACC_ENUM) != 0;
        records += jvm_class_attr(&ci.cf, JATTR_RECORD) != nullptr;
        if (const JvmAttr* a = jvm_class_attr(&ci.cf, JATTR_RT_VISIBLE_ANNOTATIONS); a && a->len >= 2) {
            const u8* d = class_bytes(src, &ci);
            const u16 na = jvm_be16(d + a->off);
            u32 pos = a->off + 2;
            const u32 aend = a->off + a->len;
            char t[64];
            for (u32 k = 0; k < na && pos + 2 <= aend; ++k) {
                if (!strcmp(jvm_cp_str(&ci.cf, d, jvm_be16(d + pos), t, sizeof(t)), "Lkotlin/Metadata;")) { ++kotlin; break; }
                char skip[16];
                if (!jvm_annotation_text(&ci.cf, d, &pos, aend, skip, sizeof(skip))) break;
            }
        }
    }
    mf_kvf(doc, sec, "classes", "%u (%u interfaces, %u enums, %u records)", classes, interfaces, enums, records);
    if (overlays) mf_kvf(doc, sec, "multi-release overlay classes", "%u", overlays);
    if (kotlin) mf_kvf(doc, sec, "Kotlin classes", "%u", kotlin);
    if (s->main_class) {
        char t[512];
        const char* mc = vm_str(m, s->main_class);
        jd_type_display(mc, (u32)strlen(mc), t, sizeof(t));
        mf_kv(doc, sec, "main class", t);
    }
    if (s->class_count == 1) class_doc(src, &s->classes[0], doc, sec);
    if (s->module_info < s->class_count && s->class_count > 1) {
        const JvmClassInfo* ci = &s->classes[s->module_info];
        module_doc(&ci->cf, class_bytes(src, ci), doc, sec);
    }
    return true;
}

// ---- jars ----

// The jar behind the program: a whole-file jar, or the jar inside a Java exe wrapper payload. `kind` gets the
// wrapper's payload list (null for plain jars).
bool jar_of(const MfSource* src, ContainerList* out, const ContainerList** wrapper) {
    *wrapper = nullptr;
    for (u32 i = 0; i < src->payload_count; ++i) {
        const ContainerList& l = src->payloads[i];
        if (jvm_is_jar_list(&l)) { *out = l; return true; }
        if (l.kind == CT_JAR_EXE && l.count) {
            const u8* d;
            u64 n;
            char err[160];
            if (!container_extract(&l, 0, src->arena, 1 * GiB, &d, &n, err, sizeof(err))) continue;
            if (container_list(d, n, src->arena, out, err, sizeof(err))) { *wrapper = &l; return true; }
        }
    }
    return false;
}

bool ends_with(const char* s, const char* suffix) {
    const size_t n = strlen(s), k = strlen(suffix);
    return n >= k && !_stricmp(s + n - k, suffix);
}

bool man_jar(const MfSource* src, MfDoc* doc) {
    ContainerList l;
    const ContainerList* wrapper;
    if (!jar_of(src, &l, &wrapper)) return false;
    const u32 sec = mf_section_get(doc, MF_ROOT, "Jar");
    if (wrapper) {
        mf_kv(doc, sec, "wrapper", wrapper->version[0] ? wrapper->version : "unknown (stub not recognized)");
        mf_kvf(doc, sec, "jar offset", "0x%llX", (unsigned long long)wrapper->offset);
    }
    mf_kv(doc, sec, "kind", l.subkind ? container_subkind_name(l.subkind) : "zip");
    u32 classes = 0, resources = 0, nested = 0;
    for (u32 i = 0; i < l.count; ++i) {
        const ContainerEntry& e = l.entries[i];
        if (!e.path || (e.flags & CE_DIR)) continue;
        if (ends_with(e.path, ".class")) ++classes;
        else if (ends_with(e.path, ".jar") || ends_with(e.path, ".war")) ++nested;
        else ++resources;
    }
    mf_kvf(doc, sec, "members", "%u (%u classes, %u nested archives, %u resources)", l.count, classes, nested, resources);
    // MANIFEST.MF
    u64 n;
    const u8* mfb = jvm_zip_read(&l, "META-INF/MANIFEST.MF", src->arena, 4 * MiB, &n);
    JvmManifest man = {};
    if (mfb && jvm_manifest_parse(mfb, n, src->arena, &man)) {
        const u32 ms = mf_section(doc, sec, "MANIFEST.MF");
        for (u32 i = 0; i < man.count; ++i)
            if (man.attrs[i].section == 0) mf_kv(doc, ms, man.attrs[i].key, man.attrs[i].value);
        if (man.sections) mf_kvf(doc, ms, "per-entry sections", "%u", man.sections);
    }
    // Signature files, services, multi-release overlays, nested archives.
    u32 sig = MF_NONE, nest = MF_NONE;
    u32 versions[32] = {}, version_classes[32] = {};
    u32 nversions = 0;
    for (u32 i = 0; i < l.count; ++i) {
        const ContainerEntry& e = l.entries[i];
        if (!e.path || (e.flags & CE_DIR)) continue;
        const char* p = e.path;
        if (!strncmp(p, "META-INF/", 9) && !strchr(p + 9, '/') &&
            (ends_with(p, ".SF") || ends_with(p, ".RSA") || ends_with(p, ".DSA") || ends_with(p, ".EC"))) {
            if (sig == MF_NONE) sig = mf_list(doc, sec, "signature files");
            mf_item(doc, sig, p + 9);
        }
        if (!strncmp(p, "META-INF/services/", 18) && p[18] && !strchr(p + 18, '/')) {
            u64 sn;
            const u8* sd = jvm_zip_read(&l, p, src->arena, 1 * MiB, &sn);
            const u32 sv = mf_section_get(doc, sec, "Services");
            const u32 li = mf_list(doc, sv, p + 18);
            for (u64 k = 0; sd && k < sn;) {        // one provider per line, '#' comments
                u64 e2 = k;
                while (e2 < sn && sd[e2] != '\n') ++e2;
                char line[512];
                u64 len = e2 - k;
                if (len >= sizeof(line)) len = sizeof(line) - 1;
                memcpy(line, sd + k, len);
                line[len] = 0;
                if (char* hash = strchr(line, '#')) *hash = 0;
                char* a = line;
                while (*a == ' ' || *a == '\t') ++a;
                size_t al = strlen(a);
                while (al && (a[al - 1] == ' ' || a[al - 1] == '\t' || a[al - 1] == '\r')) a[--al] = 0;
                if (*a) mf_item(doc, li, a);
                k = e2 + 1;
            }
        }
        if (const u16 v = jvm_overlay_of(p)) {
            u32 k = 0;
            while (k < nversions && versions[k] != v) ++k;
            if (k == nversions && nversions < ARRAY_COUNT(versions)) versions[nversions++] = v;
            if (k < ARRAY_COUNT(versions) && ends_with(p, ".class")) ++version_classes[k];
        }
        if (ends_with(p, ".jar") || ends_with(p, ".war")) {
            if (nest == MF_NONE) nest = mf_list(doc, sec, "nested archives");
            mf_itemf(doc, nest, "%s (%llu bytes)", p, (unsigned long long)e.size);
        }
    }
    if (nversions) {
        const u32 vl = mf_list(doc, sec, "multi-release versions");
        for (u32 k = 0; k < nversions; ++k) mf_itemf(doc, vl, "%u: %u classes", versions[k], version_classes[k]);
    }
    if (l.subkind == CTS_SPRING_BOOT) {
        const u32 sb = mf_section(doc, sec, "Spring Boot");
        if (const char* v = jvm_manifest_get(&man, "Start-Class")) mf_kv(doc, sb, "start class", v);
        if (const char* v = jvm_manifest_get(&man, "Spring-Boot-Version")) mf_kv(doc, sb, "version", v);
        if (const char* v = jvm_manifest_get(&man, "Spring-Boot-Classes")) mf_kv(doc, sb, "classes", v);
        if (const char* v = jvm_manifest_get(&man, "Spring-Boot-Lib")) mf_kv(doc, sb, "libraries", v);
    }
    // A module-info at the root of a jar opened as something else (exe wrapper): show it too.
    if (wrapper) {
        u64 mn;
        const u8* md = jvm_zip_read(&l, "module-info.class", src->arena, 16 * MiB, &mn);
        JvmClassFile cf;
        char err[128];
        if (md && mn < 0xFFFFFFFFu && jvm_class_parse(md, (u32)mn, src->arena, &cf, err, sizeof(err))) module_doc(&cf, md, doc, sec);
    }
    return true;
}

// ---- metadata tables ----

struct JvmMetaRow {
    u32 cls;        // class index
    u32 a, b;       // table specific (cp index / member index / attr index, entry index)
};

enum JvmTable : u8 { JT_CLASSES, JT_CP, JT_FIELDS, JT_METHODS, JT_ATTRS, JT_BSM, JT_INNER, JT_HANDLERS, JT_LINES, JT_LOCALS, JT_COUNT };

struct JvmMetaState {
    const JvmModState* s;
    JvmMetaRow* rows[JT_COUNT];
    u32 count[JT_COUNT];
};

bool tables_applies(const MfSource* src) { return jvm_state(src->img->vm) != nullptr; }

void* tables_open(const MfSource* src) {
    JvmMetaState* st = arena_push_array<JvmMetaState>(src->arena, 1);
    const JvmModState* s = jvm_state(src->img->vm);
    if (!st || !s) return nullptr;
    st->s = s;
    // Count, then fill (two passes over the same walk).
    for (u32 pass = 0; pass < 2; ++pass) {
        u32 n[JT_COUNT] = {};
        auto add = [&](u8 t, u32 cls, u32 a, u32 b) {
            if (pass && st->rows[t] && n[t] < st->count[t]) st->rows[t][n[t]] = { cls, a, b };
            ++n[t];
        };
        for (u32 c = 0; c < s->class_count; ++c) {
            const JvmClassInfo& ci = s->classes[c];
            const JvmClassFile& cf = ci.cf;
            const u8* d = class_bytes(src, &ci);
            add(JT_CLASSES, c, 0, 0);
            for (u32 i = 1; i < cf.cp_count; ++i) if (cf.cp[i].tag) add(JT_CP, c, i, 0);
            for (u32 i = 0; i < cf.field_count; ++i) add(JT_FIELDS, c, i, 0);
            for (u32 i = 0; i < cf.method_count; ++i) {
                add(JT_METHODS, c, i, 0);
                const JvmMember& mm = cf.methods[i];
                for (u32 k = 0; k < mm.exc_count; ++k) add(JT_HANDLERS, c, i, k);
                for (u32 ai = mm.code_attr_first; ai < mm.code_attr_first + mm.code_attr_count && ai < cf.attr_count; ++ai) {
                    const JvmAttr& ca = cf.attrs[ai];
                    if (ca.kind == JATTR_LINE_NUMBER_TABLE && ca.len >= 2)
                        for (u32 k = 0; k < jvm_be16(d + ca.off) && 2 + (k + 1) * 4 <= ca.len; ++k) add(JT_LINES, c, ai, k);
                    else if (ca.kind == JATTR_LOCAL_VARIABLE_TABLE && ca.len >= 2)
                        for (u32 k = 0; k < jvm_be16(d + ca.off) && 2 + (k + 1) * 10 <= ca.len; ++k) add(JT_LOCALS, c, ai, k);
                }
            }
            for (u32 i = 0; i < cf.attr_count; ++i) add(JT_ATTRS, c, i, 0);
            if (const JvmAttr* a = jvm_class_attr(&cf, JATTR_BOOTSTRAP_METHODS); a && a->len >= 2) {
                VmReader br = vr_make(d, (u64)a->off + a->len, a->off);
                const u16 nbsm = vr_u16be(&br);
                for (u32 k = 0; k < nbsm && !br.bad; ++k) {
                    vr_u16be(&br);
                    const u16 na = vr_u16be(&br);
                    if (!vr_skip(&br, (u64)na * 2)) break;
                    add(JT_BSM, c, k, 0);
                }
            }
            if (const JvmAttr* a = jvm_class_attr(&cf, JATTR_INNER_CLASSES); a && a->len >= 2)
                for (u32 k = 0; k < jvm_be16(d + a->off) && 2 + (k + 1) * 8 <= a->len; ++k) add(JT_INNER, c, k, 0);
        }
        if (!pass)
            for (u32 t = 0; t < JT_COUNT; ++t) {
                st->count[t] = n[t];
                st->rows[t] = arena_push_array<JvmMetaRow>(src->arena, n[t] ? n[t] : 1);
                if (!st->rows[t]) st->count[t] = 0;
            }
    }
    return st;
}

const JvmMetaRow* row_of(void* state, u8 table, u32 row) {
    const JvmMetaState* st = (const JvmMetaState*)state;
    return st && row < st->count[table] ? &st->rows[table][row] : nullptr;
}

template <u8 T> u32 rows_of(const MfSource*, void* state) { return state ? ((const JvmMetaState*)state)->count[T] : 0; }

const JvmClassInfo* ci_of(void* state, const JvmMetaRow* r) { return &((const JvmMetaState*)state)->s->classes[r->cls]; }

bool str_cell(MfCell* out, char* buf, u32 cap, const char* s) {
    snprintf(buf, cap, "%s", s);
    out->str = buf;
    return true;
}

const char* method_label(const JvmClassFile* cf, const u8* d, u32 i, char* buf, u32 cap) {
    if (i >= cf->method_count) { snprintf(buf, cap, "?"); return buf; }
    char n[256], ds[512], p[512];
    jvm_cp_str(cf, d, cf->methods[i].name, n, sizeof(n));
    jvm_cp_str(cf, d, cf->methods[i].desc, ds, sizeof(ds));
    if (!jvm_params_text(ds, p, sizeof(p))) snprintf(p, sizeof(p), "?");
    snprintf(buf, cap, "%s(%s)", n, p);
    return buf;
}

const MfColumn s_class_cols[] = { { "class", MFC_STR, -40 }, { "version", MFC_STR, -8 }, { "flags", MFC_STR, -24 },
                                  { "extends", MFC_STR, -30 }, { "fields", MFC_U64, 6 }, { "methods", MFC_U64, 7 },
                                  { "source", MFC_STR, -20 }, { "address", MFC_RVA, 0 }, { "member", MFC_STR, 0 } };
bool class_cell(const MfSource* src, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const JvmMetaRow* r = row_of(st, JT_CLASSES, row);
    if (!r) return false;
    const JvmClassInfo* ci = ci_of(st, r);
    const JvmClassFile& cf = ci->cf;
    const u8* d = class_bytes(src, ci);
    switch (col) {
        case 0: class_name_of(src, ci, buf, cap); out->str = buf; return true;
        case 1: snprintf(buf, cap, "%u.%u", cf.major, cf.minor); out->str = buf; return true;
        case 2: jvm_flags_text(cf.access, 0, buf, cap); out->str = buf; return true;
        case 3: if (!cf.super_class) return false; class_disp(&cf, d, cf.super_class, buf, cap); out->str = buf; return true;
        case 4: out->num = cf.field_count; return true;
        case 5: out->num = cf.method_count; return true;
        case 6: {
            const JvmAttr* a = jvm_class_attr(&cf, JATTR_SOURCE_FILE);
            if (!a || a->len < 2) return false;
            jvm_cp_str(&cf, d, jvm_be16(d + a->off), buf, cap);
            out->str = buf;
            return true;
        }
        case 7: out->num = ci->base; return true;
        case 8: if (!ci->path) return false; return str_cell(out, buf, cap, ci->path);
        default: return false;
    }
}

const MfColumn s_cp_cols[] = { { "class", MFC_STR, -30 }, { "index", MFC_U64, 5 }, { "tag", MFC_STR, -18 }, { "value", MFC_STR, 0 } };
bool cp_cell(const MfSource* src, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const JvmMetaRow* r = row_of(st, JT_CP, row);
    if (!r) return false;
    const JvmClassInfo* ci = ci_of(st, r);
    switch (col) {
        case 0: class_name_of(src, ci, buf, cap); out->str = buf; return true;
        case 1: out->num = r->a; return true;
        case 2: out->str = jvm_cp_tag_name(jvm_cp_tag(&ci->cf, r->a)); return true;
        case 3: jvm_cp_text(&ci->cf, class_bytes(src, ci), r->a, buf, cap); out->str = buf; return true;
        default: return false;
    }
}

const MfColumn s_field_cols[] = { { "class", MFC_STR, -30 }, { "name", MFC_STR, -24 }, { "type", MFC_STR, -24 },
                                  { "flags", MFC_STR, -24 }, { "address", MFC_RVA, 0 }, { "constant", MFC_STR, 0 } };
bool field_cell(const MfSource* src, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const JvmMetaRow* r = row_of(st, JT_FIELDS, row);
    if (!r) return false;
    const JvmClassInfo* ci = ci_of(st, r);
    const JvmClassFile& cf = ci->cf;
    const u8* d = class_bytes(src, ci);
    const JvmMember& f = cf.fields[r->a];
    char tmp[512];
    switch (col) {
        case 0: class_name_of(src, ci, buf, cap); out->str = buf; return true;
        case 1: jvm_cp_str(&cf, d, f.name, buf, cap); out->str = buf; return true;
        case 2: {
            jvm_cp_str(&cf, d, f.desc, tmp, sizeof(tmp));
            u32 used;
            if (!jd_field_desc(tmp, (u32)strlen(tmp), buf, cap, &used)) snprintf(buf, cap, "%s", tmp);
            out->str = buf;
            return true;
        }
        case 3: jvm_flags_text(f.flags, 1, buf, cap); out->str = buf; return true;
        case 4: out->num = ci->base + f.off; return true;
        case 5: {
            const JvmAttr* a = jvm_attr_find(&cf, f.attr_first, f.attr_count, JATTR_CONSTANT_VALUE);
            if (!a || a->len < 2) return false;
            jvm_cp_text(&cf, d, jvm_be16(d + a->off), buf, cap);
            out->str = buf;
            return true;
        }
        default: return false;
    }
}

const MfColumn s_method_cols[] = { { "class", MFC_STR, -30 }, { "method", MFC_STR, -40 }, { "descriptor", MFC_STR, -30 },
                                   { "flags", MFC_STR, -24 }, { "code", MFC_RVA, 0 }, { "size", MFC_U64, 6 },
                                   { "stack", MFC_U64, 5 }, { "locals", MFC_U64, 6 }, { "handlers", MFC_U64, 8 } };
bool method_cell(const MfSource* src, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const JvmMetaRow* r = row_of(st, JT_METHODS, row);
    if (!r) return false;
    const JvmClassInfo* ci = ci_of(st, r);
    const JvmClassFile& cf = ci->cf;
    const u8* d = class_bytes(src, ci);
    const JvmMember& m = cf.methods[r->a];
    switch (col) {
        case 0: class_name_of(src, ci, buf, cap); out->str = buf; return true;
        case 1: method_label(&cf, d, r->a, buf, cap); out->str = buf; return true;
        case 2: jvm_cp_str(&cf, d, m.desc, buf, cap); out->str = buf; return true;
        case 3: jvm_flags_text(m.flags, 2, buf, cap); out->str = buf; return true;
        case 4: out->num = m.code_len ? ci->base + m.code_off : RVA_NONE; return true;
        case 5: out->num = m.code_len; return true;
        case 6: out->num = m.max_stack; return true;
        case 7: out->num = m.max_locals; return true;
        case 8: out->num = m.exc_count; return true;
        default: return false;
    }
}

const MfColumn s_attr_cols[] = { { "class", MFC_STR, -30 }, { "owner", MFC_STR, -30 }, { "attribute", MFC_STR, -26 },
                                 { "address", MFC_RVA, 0 }, { "length", MFC_U64, 7 } };
bool attr_cell(const MfSource* src, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const JvmMetaRow* r = row_of(st, JT_ATTRS, row);
    if (!r) return false;
    const JvmClassInfo* ci = ci_of(st, r);
    const JvmClassFile& cf = ci->cf;
    const u8* d = class_bytes(src, ci);
    const JvmAttr& a = cf.attrs[r->a];
    char tmp[512];
    switch (col) {
        case 0: class_name_of(src, ci, buf, cap); out->str = buf; return true;
        case 1:
            switch (a.owner) {
                case JAO_CLASS: snprintf(buf, cap, "class"); break;
                case JAO_FIELD: snprintf(buf, cap, "field %s", a.owner_index < cf.field_count ? jvm_cp_str(&cf, d, cf.fields[a.owner_index].name, tmp, sizeof(tmp)) : "?"); break;
                case JAO_METHOD: snprintf(buf, cap, "method %s", method_label(&cf, d, a.owner_index, tmp, sizeof(tmp))); break;
                case JAO_CODE: snprintf(buf, cap, "code of %s", method_label(&cf, d, a.owner_index, tmp, sizeof(tmp))); break;
                default: snprintf(buf, cap, "record component %u", a.owner_index); break;
            }
            out->str = buf;
            return true;
        case 2: jvm_cp_str(&cf, d, a.name, buf, cap); out->str = buf; return true;
        case 3: out->num = ci->base + a.off; return true;
        case 4: out->num = a.len; return true;
        default: return false;
    }
}

const MfColumn s_bsm_cols[] = { { "class", MFC_STR, -30 }, { "index", MFC_U64, 5 }, { "method", MFC_STR, -50 }, { "arguments", MFC_STR, 0 } };
bool bsm_cell(const MfSource* src, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const JvmMetaRow* r = row_of(st, JT_BSM, row);
    if (!r) return false;
    const JvmClassInfo* ci = ci_of(st, r);
    const JvmClassFile& cf = ci->cf;
    const u8* d = class_bytes(src, ci);
    u16 handle, nargs;
    u32 args;
    if (col == 0) { class_name_of(src, ci, buf, cap); out->str = buf; return true; }
    if (col == 1) { out->num = r->a; return true; }
    if (!jvm_bootstrap(&cf, d, r->a, &handle, &nargs, &args)) return false;
    if (col == 2) { jvm_cp_text(&cf, d, handle, buf, cap); out->str = buf; return true; }
    if (col != 3) return false;
    u32 n = 0;
    buf[0] = 0;
    for (u32 i = 0; i < nargs && n + 8 < cap; ++i) {
        char t[256];
        jvm_cp_text(&cf, d, jvm_be16(d + args + i * 2), t, sizeof(t));
        const int w = snprintf(buf + n, cap - n, "%s%s", i ? ", " : "", t);
        if (w < 0) break;
        n += (u32)w < cap - n ? (u32)w : cap - n - 1;
    }
    out->str = buf;
    return true;
}

const MfColumn s_inner_cols[] = { { "class", MFC_STR, -30 }, { "inner", MFC_STR, -40 }, { "outer", MFC_STR, -30 },
                                  { "name", MFC_STR, -16 }, { "flags", MFC_STR, 0 } };
bool inner_cell(const MfSource* src, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const JvmMetaRow* r = row_of(st, JT_INNER, row);
    if (!r) return false;
    const JvmClassInfo* ci = ci_of(st, r);
    const JvmClassFile& cf = ci->cf;
    const u8* d = class_bytes(src, ci);
    const JvmAttr* a = jvm_class_attr(&cf, JATTR_INNER_CLASSES);
    if (!a) return false;
    const u8* e = d + a->off + 2 + r->a * 8;
    switch (col) {
        case 0: class_name_of(src, ci, buf, cap); out->str = buf; return true;
        case 1: class_disp(&cf, d, jvm_be16(e), buf, cap); out->str = buf; return true;
        case 2: if (!jvm_be16(e + 2)) return false; class_disp(&cf, d, jvm_be16(e + 2), buf, cap); out->str = buf; return true;
        case 3: if (!jvm_be16(e + 4)) return false; jvm_cp_str(&cf, d, jvm_be16(e + 4), buf, cap); out->str = buf; return true;
        case 4: jvm_flags_text(jvm_be16(e + 6), 3, buf, cap); out->str = buf; return true;
        default: return false;
    }
}

const MfColumn s_handler_cols[] = { { "class", MFC_STR, -30 }, { "method", MFC_STR, -34 }, { "start", MFC_RVA, 0 },
                                    { "end", MFC_RVA, 0 }, { "handler", MFC_RVA, 0 }, { "catch", MFC_STR, 0 } };
bool handler_cell(const MfSource* src, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const JvmMetaRow* r = row_of(st, JT_HANDLERS, row);
    if (!r) return false;
    const JvmClassInfo* ci = ci_of(st, r);
    const JvmClassFile& cf = ci->cf;
    const u8* d = class_bytes(src, ci);
    const JvmMember& m = cf.methods[r->a];
    const u8* e = d + m.exc_off + r->b * 8;
    const Rva code = ci->base + m.code_off;
    switch (col) {
        case 0: class_name_of(src, ci, buf, cap); out->str = buf; return true;
        case 1: method_label(&cf, d, r->a, buf, cap); out->str = buf; return true;
        case 2: out->num = code + jvm_be16(e); return true;
        case 3: out->num = code + jvm_be16(e + 2); return true;
        case 4: out->num = code + jvm_be16(e + 4); return true;
        case 5:
            if (!jvm_be16(e + 6)) return str_cell(out, buf, cap, "any (finally)");
            class_disp(&cf, d, jvm_be16(e + 6), buf, cap);
            out->str = buf;
            return true;
        default: return false;
    }
}

const MfColumn s_line_cols[] = { { "class", MFC_STR, -30 }, { "method", MFC_STR, -34 }, { "address", MFC_RVA, 0 }, { "line", MFC_U64, 6 } };
bool line_cell(const MfSource* src, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const JvmMetaRow* r = row_of(st, JT_LINES, row);
    if (!r) return false;
    const JvmClassInfo* ci = ci_of(st, r);
    const JvmClassFile& cf = ci->cf;
    const u8* d = class_bytes(src, ci);
    if (r->a >= cf.attr_count) return false;
    const JvmAttr* a = &cf.attrs[r->a];
    if (a->owner_index >= cf.method_count) return false;
    const JvmMember& m = cf.methods[a->owner_index];
    const u8* e = d + a->off + 2 + r->b * 4;
    switch (col) {
        case 0: class_name_of(src, ci, buf, cap); out->str = buf; return true;
        case 1: method_label(&cf, d, a->owner_index, buf, cap); out->str = buf; return true;
        case 2: out->num = ci->base + m.code_off + jvm_be16(e); return true;
        case 3: out->num = jvm_be16(e + 2); return true;
        default: return false;
    }
}

const MfColumn s_local_cols[] = { { "class", MFC_STR, -30 }, { "method", MFC_STR, -34 }, { "start", MFC_RVA, 0 },
                                  { "length", MFC_U64, 6 }, { "slot", MFC_U64, 4 }, { "name", MFC_STR, -16 }, { "type", MFC_STR, 0 } };
bool local_cell(const MfSource* src, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const JvmMetaRow* r = row_of(st, JT_LOCALS, row);
    if (!r) return false;
    const JvmClassInfo* ci = ci_of(st, r);
    const JvmClassFile& cf = ci->cf;
    const u8* d = class_bytes(src, ci);
    if (r->a >= cf.attr_count) return false;
    const JvmAttr* a = &cf.attrs[r->a];
    if (a->owner_index >= cf.method_count) return false;
    const JvmMember& m = cf.methods[a->owner_index];
    const u8* e = d + a->off + 2 + r->b * 10;
    char tmp[512];
    switch (col) {
        case 0: class_name_of(src, ci, buf, cap); out->str = buf; return true;
        case 1: method_label(&cf, d, a->owner_index, buf, cap); out->str = buf; return true;
        case 2: out->num = ci->base + m.code_off + jvm_be16(e); return true;
        case 3: out->num = jvm_be16(e + 2); return true;
        case 4: out->num = jvm_be16(e + 8); return true;
        case 5: jvm_cp_str(&cf, d, jvm_be16(e + 4), buf, cap); out->str = buf; return true;
        case 6: {
            jvm_cp_str(&cf, d, jvm_be16(e + 6), tmp, sizeof(tmp));
            u32 used;
            if (!jd_field_desc(tmp, (u32)strlen(tmp), buf, cap, &used)) snprintf(buf, cap, "%s", tmp);
            out->str = buf;
            return true;
        }
        default: return false;
    }
}

const MfTableDesc s_tables[] = {
    { "classes", "Classes of the module (version, flags, super class, member counts, source file)", MF_COLS(s_class_cols), rows_of<JT_CLASSES>, class_cell },
    { "constant_pool", "Constant-pool entries of every class", MF_COLS(s_cp_cols), rows_of<JT_CP>, cp_cell },
    { "fields", "Fields (type, flags, ConstantValue)", MF_COLS(s_field_cols), rows_of<JT_FIELDS>, field_cell },
    { "methods", "Methods (descriptor, flags, code address / size, max stack / locals)", MF_COLS(s_method_cols), rows_of<JT_METHODS>, method_cell },
    { "attributes", "Every attribute (class, field, method, Code, record component)", MF_COLS(s_attr_cols), rows_of<JT_ATTRS>, attr_cell },
    { "bootstrap_methods", "BootstrapMethods (invokedynamic / condy bootstrap handles and static arguments)", MF_COLS(s_bsm_cols), rows_of<JT_BSM>, bsm_cell },
    { "inner_classes", "InnerClasses entries", MF_COLS(s_inner_cols), rows_of<JT_INNER>, inner_cell },
    { "exception_handlers", "Exception tables of the methods (try range, handler, caught class)", MF_COLS(s_handler_cols), rows_of<JT_HANDLERS>, handler_cell },
    { "line_numbers", "LineNumberTable entries", MF_COLS(s_line_cols), rows_of<JT_LINES>, line_cell },
    { "local_variables", "LocalVariableTable entries", MF_COLS(s_local_cols), rows_of<JT_LOCALS>, local_cell },
};

// ---- resources: non-class members of a jar ----

bool res_applies(const MfSource* src) {
    ContainerList l;
    const ContainerList* w;
    return jar_of(src, &l, &w);
}

bool res_list(const MfSource* src, MfResList* out) {
    ContainerList l;
    const ContainerList* w;
    if (!jar_of(src, &l, &w)) return false;
    for (u32 i = 0; i < l.count; ++i) {
        const ContainerEntry& e = l.entries[i];
        if (!e.path || (e.flags & CE_DIR) || ends_with(e.path, ".class")) continue;
        MfResource r = {};
        r.name = e.path;
        r.type = ends_with(e.path, ".jar") || ends_with(e.path, ".war") ? "nested archive"
                 : !strncmp(e.path, "META-INF/", 9)                     ? "jar metadata"
                                                                         : "jar resource";
        r.rva = RVA_NONE;
        char note[64];
        snprintf(note, sizeof(note), "%llu bytes", (unsigned long long)e.size);
        r.note = arena_strdup(src->arena, note, strlen(note));
        r.size = e.size;
        mf_res_add(out, r);
    }
    return true;
}

const MfManifestProvider s_java_mf = { "Java classes", 100, man_java };
MF_MANIFEST_REGISTER(s_java_mf);
const MfManifestProvider s_jar_mf = { "Jar", 110, man_jar };
MF_MANIFEST_REGISTER(s_jar_mf);
const MfTableProvider s_java_tables = { "Java class", tables_applies, tables_open, MF_COLS(s_tables) };
MF_TABLES_REGISTER(s_java_tables);
const MfResProvider s_jar_res = { "Jar resources", res_applies, res_list };
MF_RES_REGISTER(s_jar_res);

}  // namespace
