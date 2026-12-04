// Java class-file reader (jvm_class.h): JVMS §4.1 ClassFile, §4.4 constant pool, §4.5 / §4.6 fields / methods,
// §4.7 attributes.
#include "fmt/java/jvm_class.h"
#include "fmt/vm/kotlin_meta.h"
#include "fmt/vm/reader.h"
#include "core/arena.h"
#include "core/vec.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct AttrName {
    const char* name;
    u8 kind;
};
const AttrName ATTR_NAMES[] = {
    { "Code", JATTR_CODE }, { "ConstantValue", JATTR_CONSTANT_VALUE }, { "StackMapTable", JATTR_STACK_MAP_TABLE },
    { "Exceptions", JATTR_EXCEPTIONS }, { "InnerClasses", JATTR_INNER_CLASSES },
    { "EnclosingMethod", JATTR_ENCLOSING_METHOD }, { "Synthetic", JATTR_SYNTHETIC }, { "Signature", JATTR_SIGNATURE },
    { "SourceFile", JATTR_SOURCE_FILE }, { "SourceDebugExtension", JATTR_SOURCE_DEBUG_EXTENSION },
    { "LineNumberTable", JATTR_LINE_NUMBER_TABLE }, { "LocalVariableTable", JATTR_LOCAL_VARIABLE_TABLE },
    { "LocalVariableTypeTable", JATTR_LOCAL_VARIABLE_TYPE_TABLE }, { "Deprecated", JATTR_DEPRECATED },
    { "RuntimeVisibleAnnotations", JATTR_RT_VISIBLE_ANNOTATIONS },
    { "RuntimeInvisibleAnnotations", JATTR_RT_INVISIBLE_ANNOTATIONS },
    { "RuntimeVisibleParameterAnnotations", JATTR_RT_VISIBLE_PARAM_ANNOTATIONS },
    { "RuntimeInvisibleParameterAnnotations", JATTR_RT_INVISIBLE_PARAM_ANNOTATIONS },
    { "RuntimeVisibleTypeAnnotations", JATTR_RT_VISIBLE_TYPE_ANNOTATIONS },
    { "RuntimeInvisibleTypeAnnotations", JATTR_RT_INVISIBLE_TYPE_ANNOTATIONS },
    { "AnnotationDefault", JATTR_ANNOTATION_DEFAULT }, { "BootstrapMethods", JATTR_BOOTSTRAP_METHODS },
    { "MethodParameters", JATTR_METHOD_PARAMETERS }, { "Module", JATTR_MODULE },
    { "ModulePackages", JATTR_MODULE_PACKAGES }, { "ModuleMainClass", JATTR_MODULE_MAIN_CLASS },
    { "NestHost", JATTR_NEST_HOST }, { "NestMembers", JATTR_NEST_MEMBERS }, { "Record", JATTR_RECORD },
    { "PermittedSubclasses", JATTR_PERMITTED_SUBCLASSES },
};

u8 attr_kind_of(const u8* s, u32 n) {
    for (const AttrName& a : ATTR_NAMES)
        if (strlen(a.name) == n && !memcmp(a.name, s, n)) return a.kind;
    return JATTR_OTHER;
}

// Size of a constant-pool entry's payload after the tag; 0 for an unknown tag.
u32 cp_payload(u8 tag) {
    switch (tag) {
        case JCP_INTEGER: case JCP_FLOAT: case JCP_FIELDREF: case JCP_METHODREF: case JCP_IMETHODREF:
        case JCP_NAME_AND_TYPE: case JCP_DYNAMIC: case JCP_INVOKE_DYNAMIC: return 4;
        case JCP_LONG: case JCP_DOUBLE: return 8;
        case JCP_CLASS: case JCP_STRING: case JCP_METHOD_TYPE: case JCP_MODULE: case JCP_PACKAGE: return 2;
        case JCP_METHOD_HANDLE: return 3;
        default: return 0;
    }
}

struct Parser {
    VmReader r;
    const u8* d;
    JvmClassFile* c;
    Vec<JvmAttr> attrs;
    u32 warnings;
};

// Attribute headers of one owner (count read from the stream); nested contents are parsed afterwards.
bool read_attrs(Parser* p, u8 owner, u16 owner_index, u32* first, u16* count) {
    const u16 n = vr_u16be(&p->r);
    if (p->r.bad) return false;
    *first = p->attrs.count;
    *count = 0;
    for (u32 i = 0; i < n; ++i) {
        const u16 name = vr_u16be(&p->r);
        const u32 len = vr_u32be(&p->r);
        const u64 off = p->r.pos;
        if (!vr_skip(&p->r, len)) return false;
        JvmAttr a = {};
        a.off = (u32)off;
        a.len = len;
        a.name = name;
        a.owner = owner;
        a.owner_index = owner_index;
        u32 nlen = 0;
        const u8* s = jvm_cp_utf8(p->c, p->d, name, &nlen);
        a.kind = s ? attr_kind_of(s, nlen) : (u8)JATTR_OTHER;
        if (!s) ++p->warnings;
        if (!vec_push(&p->attrs, a)) return false;
        ++*count;
    }
    return true;
}

// Code attribute contents (JVMS §4.7.3): fills the method's code fields and appends the nested attributes.
void parse_code(Parser* p, JvmMember* m, u16 method_index, const JvmAttr& a) {
    VmReader r = vr_make(p->d, (u64)a.off + a.len, a.off);
    const u16 max_stack = vr_u16be(&r), max_locals = vr_u16be(&r);
    const u32 code_len = vr_u32be(&r);
    const u64 code_off = r.pos;
    if (r.bad || !code_len || !vr_skip(&r, code_len)) { ++p->warnings; return; }
    const u16 exc = vr_u16be(&r);
    const u64 exc_off = r.pos;
    if (!vr_skip(&r, (u64)exc * 8)) { ++p->warnings; return; }
    m->max_stack = max_stack;
    m->max_locals = max_locals;
    m->code_off = (u32)code_off;
    m->code_len = code_len;
    m->exc_off = (u32)exc_off;
    m->exc_count = exc;
    VmReader saved = p->r;
    p->r = r;
    u32 first = 0;
    u16 count = 0;
    if (!read_attrs(p, JAO_CODE, method_index, &first, &count)) {
        ++p->warnings;
        count = (u16)(p->attrs.count - first);
    }
    m->code_attr_first = first;
    m->code_attr_count = count;
    p->r = saved;
}

// Record attribute (JVMS §4.7.30): component attributes are appended (owner JAO_RECORD, owner_index = component).
void parse_record(Parser* p, const JvmAttr& a) {
    VmReader saved = p->r;
    p->r = vr_make(p->d, (u64)a.off + a.len, a.off);
    const u16 n = vr_u16be(&p->r);
    for (u32 i = 0; i < n && !p->r.bad; ++i) {
        vr_skip(&p->r, 4);                      // name, descriptor
        u32 first;
        u16 count;
        if (!read_attrs(p, JAO_RECORD, (u16)i, &first, &count)) { ++p->warnings; break; }
    }
    if (p->r.bad) ++p->warnings;
    p->r = saved;
}

bool parse_members(Parser* p, u16 n, JvmMember* out, u8 owner, Arena* arena, char* err, u32 err_cap) {
    (void)arena;
    for (u32 i = 0; i < n; ++i) {
        JvmMember* m = &out[i];
        *m = {};
        m->off = (u32)p->r.pos;
        m->flags = vr_u16be(&p->r);
        m->name = vr_u16be(&p->r);
        m->desc = vr_u16be(&p->r);
        if (p->r.bad || !read_attrs(p, owner, (u16)i, &m->attr_first, &m->attr_count)) {
            snprintf(err, err_cap, "truncated %s %u", owner == JAO_FIELD ? "field" : "method", i);
            return false;
        }
    }
    return true;
}

}  // namespace

const char* jvm_attr_kind_name(u8 kind) {
    for (const AttrName& a : ATTR_NAMES)
        if (a.kind == kind) return a.name;
    return "?";
}

bool jvm_class_detect(const u8* d, u64 n) {
    if (n < 10 || jvm_be32(d) != 0xCAFEBABEu) return false;
    const u16 minor = jvm_be16(d + 4), major = jvm_be16(d + 6), cp = jvm_be16(d + 8);
    if (major < 45 || major > 90) return false;
    if (major >= 56 && minor != 0 && minor != 0xFFFF) return false;
    if (cp < 2) return false;
    // Every constant-pool tag inside the prefix must be valid (a fat Mach-O has zero bytes here).
    u64 pos = 10;
    for (u32 i = 1; i < cp; ++i) {
        if (pos >= n) return true;
        const u8 tag = d[pos];
        u64 len = cp_payload(tag);
        if (tag == JCP_UTF8) {
            if (pos + 3 > n) return true;
            len = 2 + (u64)jvm_be16(d + pos + 1);
        } else if (!len) {
            return false;
        }
        pos += 1 + len;
        if (tag == JCP_LONG || tag == JCP_DOUBLE) ++i;
    }
    return pos <= n || n < pos;                 // the pool may end beyond the prefix
}

bool jvm_class_parse(const u8* d, u32 n, Arena* arena, JvmClassFile* out, char* err, u32 err_cap) {
    *out = {};
    if (!jvm_class_detect(d, n)) { snprintf(err, err_cap, "not a class file"); return false; }
    Parser p = {};
    p.r = vr_make(d, n, 4);
    p.d = d;
    p.c = out;
    out->minor = vr_u16be(&p.r);
    out->major = vr_u16be(&p.r);
    out->cp_count = vr_u16be(&p.r);
    out->cp = arena_push_array<JvmCpEntry>(arena, out->cp_count ? out->cp_count : 1);
    if (!out->cp) { snprintf(err, err_cap, "out of memory"); return false; }
    for (u32 i = 1; i < out->cp_count; ++i) {
        const u64 at = p.r.pos;
        const u8 tag = vr_u8(&p.r);
        u64 len = cp_payload(tag);
        if (tag == JCP_UTF8) len = vr_u16be(&p.r);
        else if (!len) { snprintf(err, err_cap, "constant pool #%u: bad tag %u", i, tag); return false; }
        if (!vr_skip(&p.r, len)) { snprintf(err, err_cap, "constant pool truncated at #%u", i); return false; }
        out->cp[i] = { (u32)at, tag };
        if (tag == JCP_LONG || tag == JCP_DOUBLE) ++i;      // the next slot is unusable
    }
    out->access = vr_u16be(&p.r);
    out->this_class = vr_u16be(&p.r);
    out->super_class = vr_u16be(&p.r);
    out->iface_count = vr_u16be(&p.r);
    out->iface_off = (u32)p.r.pos;
    if (!vr_skip(&p.r, (u64)out->iface_count * 2)) { snprintf(err, err_cap, "truncated class header"); return false; }
    if (jvm_cp_tag(out, out->this_class) != JCP_CLASS) { snprintf(err, err_cap, "this_class is not a Class entry"); return false; }
    out->field_count = vr_u16be(&p.r);
    out->fields = arena_push_array<JvmMember>(arena, out->field_count ? out->field_count : 1);
    if (!out->fields || !parse_members(&p, out->field_count, out->fields, JAO_FIELD, arena, err, err_cap)) {
        vec_free(&p.attrs);
        if (!out->fields) snprintf(err, err_cap, "out of memory");
        return false;
    }
    out->method_count = vr_u16be(&p.r);
    out->methods = arena_push_array<JvmMember>(arena, out->method_count ? out->method_count : 1);
    if (!out->methods || !parse_members(&p, out->method_count, out->methods, JAO_METHOD, arena, err, err_cap)) {
        vec_free(&p.attrs);
        if (!out->methods) snprintf(err, err_cap, "out of memory");
        return false;
    }
    if (!read_attrs(&p, JAO_CLASS, 0, &out->class_attr_first, &out->class_attr_count)) {
        // Class attributes are optional for the code: keep what was read.
        ++p.warnings;
        out->class_attr_count = (u16)(p.attrs.count - out->class_attr_first);
    }
    out->size = (u32)p.r.pos;
    // Nested attributes (appended after every owner's own list, so each owner's range stays contiguous).
    const u32 top = p.attrs.count;
    for (u32 i = 0; i < top; ++i) {
        const JvmAttr a = p.attrs.data[i];
        if (a.kind == JATTR_CODE && a.owner == JAO_METHOD && a.owner_index < out->method_count) {
            JvmMember* m = &out->methods[a.owner_index];
            if (!m->code_len) parse_code(&p, m, a.owner_index, a);
        } else if (a.kind == JATTR_RECORD && a.owner == JAO_CLASS) {
            parse_record(&p, a);
        }
    }
    out->attr_count = p.attrs.count;
    out->attrs = arena_push_array<JvmAttr>(arena, p.attrs.count ? p.attrs.count : 1);
    if (!out->attrs) { vec_free(&p.attrs); snprintf(err, err_cap, "out of memory"); return false; }
    if (p.attrs.count) memcpy(out->attrs, p.attrs.data, (size_t)p.attrs.count * sizeof(JvmAttr));
    vec_free(&p.attrs);
    out->warnings = p.warnings;
    return true;
}

// ---- constant pool ----

u8 jvm_cp_tag(const JvmClassFile* c, u32 idx) { return idx && idx < c->cp_count ? c->cp[idx].tag : (u8)JCP_NONE; }

const u8* jvm_cp_utf8(const JvmClassFile* c, const u8* d, u32 idx, u32* len) {
    if (jvm_cp_tag(c, idx) != JCP_UTF8) { *len = 0; return nullptr; }
    const u8* p = d + c->cp[idx].off;
    *len = jvm_be16(p + 1);
    return p + 3;
}

const char* jvm_cp_str(const JvmClassFile* c, const u8* d, u32 idx, char* buf, u32 cap) {
    if (!cap) return buf;
    buf[0] = 0;
    u32 len;
    const u8* s = jvm_cp_utf8(c, d, idx, &len);
    if (s) mutf8_to_utf8(s, len, buf, cap, nullptr);
    return buf;
}

u16 jvm_cp_name_index(const JvmClassFile* c, const u8* d, u32 idx) {
    switch (jvm_cp_tag(c, idx)) {
        case JCP_CLASS: case JCP_STRING: case JCP_METHOD_TYPE: case JCP_MODULE: case JCP_PACKAGE:
            return jvm_be16(d + c->cp[idx].off + 1);
        default: return 0;
    }
}

bool jvm_cp_pair(const JvmClassFile* c, const u8* d, u32 idx, u16* a, u16* b) {
    const u8 tag = jvm_cp_tag(c, idx);
    const u8* p = idx < c->cp_count ? d + c->cp[idx].off + 1 : nullptr;
    switch (tag) {
        case JCP_FIELDREF: case JCP_METHODREF: case JCP_IMETHODREF: case JCP_NAME_AND_TYPE: case JCP_DYNAMIC:
        case JCP_INVOKE_DYNAMIC:
            *a = jvm_be16(p);
            *b = jvm_be16(p + 2);
            return true;
        case JCP_METHOD_HANDLE:
            *a = p[0];
            *b = jvm_be16(p + 1);
            return true;
        default: *a = *b = 0; return false;
    }
}

u32 jvm_cp_u32(const JvmClassFile* c, const u8* d, u32 idx) {
    const u8 tag = jvm_cp_tag(c, idx);
    return tag == JCP_INTEGER || tag == JCP_FLOAT ? jvm_be32(d + c->cp[idx].off + 1) : 0;
}

u64 jvm_cp_u64(const JvmClassFile* c, const u8* d, u32 idx) {
    const u8 tag = jvm_cp_tag(c, idx);
    if (tag != JCP_LONG && tag != JCP_DOUBLE) return 0;
    const u8* p = d + c->cp[idx].off + 1;
    return (u64)jvm_be32(p) << 32 | jvm_be32(p + 4);
}

const char* jvm_cp_tag_name(u8 tag) {
    switch (tag) {
        case JCP_UTF8: return "Utf8";
        case JCP_INTEGER: return "Integer";
        case JCP_FLOAT: return "Float";
        case JCP_LONG: return "Long";
        case JCP_DOUBLE: return "Double";
        case JCP_CLASS: return "Class";
        case JCP_STRING: return "String";
        case JCP_FIELDREF: return "Fieldref";
        case JCP_METHODREF: return "Methodref";
        case JCP_IMETHODREF: return "InterfaceMethodref";
        case JCP_NAME_AND_TYPE: return "NameAndType";
        case JCP_METHOD_HANDLE: return "MethodHandle";
        case JCP_METHOD_TYPE: return "MethodType";
        case JCP_DYNAMIC: return "Dynamic";
        case JCP_INVOKE_DYNAMIC: return "InvokeDynamic";
        case JCP_MODULE: return "Module";
        case JCP_PACKAGE: return "Package";
        default: return "?";
    }
}

const char* jvm_ref_kind_name(u8 kind) {
    static const char* const names[] = { "?", "REF_getField", "REF_getStatic", "REF_putField", "REF_putStatic",
                                         "REF_invokeVirtual", "REF_invokeStatic", "REF_invokeSpecial",
                                         "REF_newInvokeSpecial", "REF_invokeInterface" };
    return kind < ARRAY_COUNT(names) ? names[kind] : "?";
}

bool jvm_cp_member(const JvmClassFile* c, const u8* d, u32 idx, u16* cls_name, u16* name, u16* desc) {
    *cls_name = *name = *desc = 0;
    u16 a, nat;
    const u8 tag = jvm_cp_tag(c, idx);
    if (tag != JCP_FIELDREF && tag != JCP_METHODREF && tag != JCP_IMETHODREF && tag != JCP_DYNAMIC &&
        tag != JCP_INVOKE_DYNAMIC)
        return false;
    jvm_cp_pair(c, d, idx, &a, &nat);
    if (tag != JCP_DYNAMIC && tag != JCP_INVOKE_DYNAMIC) {
        if (jvm_cp_tag(c, a) != JCP_CLASS) return false;
        *cls_name = jvm_cp_name_index(c, d, a);
    }
    if (jvm_cp_tag(c, nat) != JCP_NAME_AND_TYPE) return false;
    jvm_cp_pair(c, d, nat, name, desc);
    return jvm_cp_tag(c, *name) == JCP_UTF8 && jvm_cp_tag(c, *desc) == JCP_UTF8 &&
           (!*cls_name ? tag == JCP_DYNAMIC || tag == JCP_INVOKE_DYNAMIC : jvm_cp_tag(c, *cls_name) == JCP_UTF8);
}

u32 jvm_escape(const u8* s, u32 n, char* out, u32 cap, u32 max) {
    if (!cap) return 0;
    char tmp[1024];
    const u32 take = n < max ? n : max;
    const u32 len = mutf8_to_utf8(s, take, tmp, sizeof(tmp), nullptr);
    u32 o = 0;
    auto put = [&](const char* x, u32 k) {
        if (o + k >= cap) { o = cap - 1; return; }
        memcpy(out + o, x, k);
        o += k;
    };
    for (u32 i = 0; i < len; ++i) {
        const u8 ch = (u8)tmp[i];
        char e[8];
        if (ch == '"' || ch == '\\') { e[0] = '\\'; e[1] = (char)ch; put(e, 2); }
        else if (ch == '\n') put("\\n", 2);
        else if (ch == '\r') put("\\r", 2);
        else if (ch == '\t') put("\\t", 2);
        else if (ch == 0xC0 && i + 1 < len && (u8)tmp[i + 1] == 0x80) { put("\\u0000", 6); ++i; }
        else if (ch < 0x20 || ch == 0x7F) { snprintf(e, sizeof(e), "\\u%04x", ch); put(e, 6); }
        else put((const char*)&tmp[i], 1);
    }
    if (n > take) put("...", 3);
    out[o] = 0;
    return o;
}

static void shortest(double v, int max_prec, char* buf, u32 cap, bool is_float) {
    if (isnan(v)) { snprintf(buf, cap, "NaN"); return; }
    if (isinf(v)) { snprintf(buf, cap, v < 0 ? "-Infinity" : "Infinity"); return; }
    for (int prec = 1; prec <= max_prec; ++prec) {
        snprintf(buf, cap, "%.*g", prec, v);
        const double back = strtod(buf, nullptr);
        if (is_float ? (float)back == (float)v : back == v) break;
    }
    if (!strpbrk(buf, ".eEn")) {                // keep a decimal point like javap ("1.0")
        const size_t l = strlen(buf);
        if (l + 2 < cap) memcpy(buf + l, ".0", 3);
    }
}

void jvm_float_text(u32 bits, char* buf, u32 cap) {
    float f;
    memcpy(&f, &bits, 4);
    shortest(f, 9, buf, cap, true);
}

void jvm_double_text(u64 bits, char* buf, u32 cap) {
    double v;
    memcpy(&v, &bits, 8);
    shortest(v, 17, buf, cap, false);
}

namespace {

u32 jvm_cp_text_rec(const JvmClassFile* c, const u8* d, u32 idx, char* buf, u32 cap, u32 depth) {
    if (!cap) return 0;
    buf[0] = 0;
    if (depth >= 8) return 0;
    const u8 tag = jvm_cp_tag(c, idx);
    char a[512], b[512], x[512];
    u16 p0 = 0, p1 = 0;
    switch (tag) {
        case JCP_UTF8: {
            u32 len;
            const u8* s = jvm_cp_utf8(c, d, idx, &len);
            jvm_escape(s, len, buf, cap);
            break;
        }
        case JCP_INTEGER: snprintf(buf, cap, "%d", (i32)jvm_cp_u32(c, d, idx)); break;
        case JCP_FLOAT: jvm_float_text(jvm_cp_u32(c, d, idx), a, sizeof(a)); snprintf(buf, cap, "%sf", a); break;
        case JCP_LONG: snprintf(buf, cap, "%lldl", (long long)jvm_cp_u64(c, d, idx)); break;
        case JCP_DOUBLE: jvm_double_text(jvm_cp_u64(c, d, idx), a, sizeof(a)); snprintf(buf, cap, "%sd", a); break;
        case JCP_CLASS: case JCP_MODULE: case JCP_PACKAGE: case JCP_METHOD_TYPE:
            jvm_cp_str(c, d, jvm_cp_name_index(c, d, idx), buf, cap);
            break;
        case JCP_STRING: {
            u32 len;
            const u8* s = jvm_cp_utf8(c, d, jvm_cp_name_index(c, d, idx), &len);
            jvm_escape(s, len, a, sizeof(a));
            snprintf(buf, cap, "\"%s\"", a);
            break;
        }
        case JCP_NAME_AND_TYPE:
            jvm_cp_pair(c, d, idx, &p0, &p1);
            snprintf(buf, cap, "%s:%s", jvm_cp_str(c, d, p0, a, sizeof(a)), jvm_cp_str(c, d, p1, b, sizeof(b)));
            break;
        case JCP_FIELDREF: case JCP_METHODREF: case JCP_IMETHODREF: case JCP_DYNAMIC: case JCP_INVOKE_DYNAMIC: {
            u16 cls, name, desc;
            jvm_cp_member(c, d, idx, &cls, &name, &desc);
            jvm_cp_str(c, d, name, a, sizeof(a));
            jvm_cp_str(c, d, desc, b, sizeof(b));
            if (tag == JCP_DYNAMIC || tag == JCP_INVOKE_DYNAMIC) {
                jvm_cp_pair(c, d, idx, &p0, &p1);
                snprintf(buf, cap, "#%u:%s:%s", p0, a, b);
            } else {
                snprintf(buf, cap, "%s.%s:%s", jvm_cp_str(c, d, cls, x, sizeof(x)), a, b);
            }
            break;
        }
        case JCP_METHOD_HANDLE: {
            jvm_cp_pair(c, d, idx, &p0, &p1);
            const u8 rt = jvm_cp_tag(c, p1);
            if ((u32)p1 != idx && depth + 1 < 8 &&
                (rt == JCP_FIELDREF || rt == JCP_METHODREF || rt == JCP_IMETHODREF)) {
                jvm_cp_text_rec(c, d, p1, a, sizeof(a), depth + 1);
                snprintf(buf, cap, "%s %s", jvm_ref_kind_name((u8)p0), a);
            } else {
                snprintf(buf, cap, "%s #%u", jvm_ref_kind_name((u8)p0), p1);
            }
            break;
        }
        default: break;
    }
    return (u32)strlen(buf);
}

}  // namespace

u32 jvm_cp_text(const JvmClassFile* c, const u8* d, u32 idx, char* buf, u32 cap) {
    return jvm_cp_text_rec(c, d, idx, buf, cap, 0);
}

// ---- attributes ----

const JvmAttr* jvm_attr_find(const JvmClassFile* c, u32 first, u32 count, u8 kind) {
    for (u32 i = first; i < first + count && i < c->attr_count; ++i)
        if (c->attrs[i].kind == kind) return &c->attrs[i];
    return nullptr;
}

bool jvm_bootstrap(const JvmClassFile* c, const u8* d, u32 i, u16* handle, u16* nargs, u32* args_off) {
    const JvmAttr* a = jvm_class_attr(c, JATTR_BOOTSTRAP_METHODS);
    if (!a || a->len < 2) return false;
    VmReader r = vr_make(d, (u64)a->off + a->len, a->off);
    const u16 n = vr_u16be(&r);
    if (i >= n) return false;
    for (u32 k = 0; k <= i; ++k) {
        const u16 h = vr_u16be(&r), na = vr_u16be(&r);
        const u64 at = r.pos;
        if (!vr_skip(&r, (u64)na * 2)) return false;
        if (k == i) { *handle = h; *nargs = na; *args_off = (u32)at; return true; }
    }
    return false;
}

const char* jvm_release_name(u16 major) {
    static const char* const old[] = { "1.1", "1.2", "1.3", "1.4", "5", "6", "7", "8" };
    static char names[64][4];
    if (major >= 45 && major <= 52) return old[major - 45];
    if (major > 52 && major - 44 < 100) {
        static bool init = false;
        if (!init) {
            for (u32 i = 0; i < 64; ++i) snprintf(names[i], sizeof(names[i]), "%u", i + 9);
            init = true;
        }
        return major - 53 < 64 ? names[major - 53] : nullptr;
    }
    return nullptr;
}

u32 jvm_flags_text(u16 flags, u8 kind, char* buf, u32 cap) {
    struct F { u16 bit; const char* name; u8 kinds; };     // kinds: 1 class, 2 field, 4 method, 8 inner
    static const F tab[] = {
        { JACC_PUBLIC, "public", 15 }, { JACC_PRIVATE, "private", 14 }, { JACC_PROTECTED, "protected", 14 },
        { JACC_STATIC, "static", 14 }, { JACC_FINAL, "final", 15 }, { JACC_SYNCHRONIZED, "synchronized", 4 },
        { JACC_VOLATILE, "volatile", 2 }, { JACC_BRIDGE, "bridge", 4 }, { JACC_TRANSIENT, "transient", 2 },
        { JACC_VARARGS, "varargs", 4 }, { JACC_NATIVE, "native", 4 }, { JACC_INTERFACE, "interface", 9 },
        { JACC_ABSTRACT, "abstract", 13 }, { JACC_STRICT, "strictfp", 4 }, { JACC_SYNTHETIC, "synthetic", 15 },
        { JACC_ANNOTATION, "annotation", 9 }, { JACC_ENUM, "enum", 11 }, { JACC_MODULE, "module", 1 },
    };
    const u8 k = (u8)(1u << (kind & 3));
    u32 n = 0;
    if (cap) buf[0] = 0;
    for (const F& f : tab) {
        if (!(flags & f.bit) || !(f.kinds & k)) continue;
        const int w = snprintf(buf + n, cap > n ? cap - n : 0, "%s%s", n ? " " : "", f.name);
        if (w < 0 || n + (u32)w >= cap) break;
        n += (u32)w;
    }
    return n;
}

// ---- annotations (JVMS §4.7.16) ----

namespace {
struct Out {
    char* buf;
    u32 cap, n;
    void put(const char* s) {
        const u32 len = (u32)strlen(s);
        if (!cap || n + 1 >= cap) return;
        const u32 k = len < cap - 1 - n ? len : cap - 1 - n;
        memcpy(buf + n, s, k);
        n += k;
        buf[n] = 0;
    }
};

bool element_text(const JvmClassFile* c, const u8* d, VmReader* r, Out* o, u32 depth);

bool annotation_body(const JvmClassFile* c, const u8* d, VmReader* r, Out* o, u32 depth) {
    if (depth > 16) return false;
    const u16 type = vr_u16be(r), pairs = vr_u16be(r);
    if (r->bad) return false;
    char t[384], disp[384];
    jvm_cp_str(c, d, type, t, sizeof(t));
    o->put("@");
    // Field descriptor "Lpkg/Ann;" -> pkg.Ann
    u32 len = (u32)strlen(t);
    const char* s = t;
    if (len >= 2 && t[0] == 'L' && t[len - 1] == ';') { s = t + 1; len -= 2; }
    u32 k = 0;
    for (; k < len && k + 1 < sizeof(disp); ++k) disp[k] = s[k] == '/' ? '.' : s[k];
    disp[k] = 0;
    o->put(disp);
    if (pairs) o->put("(");
    for (u32 i = 0; i < pairs && !r->bad; ++i) {
        if (i) o->put(", ");
        o->put(jvm_cp_str(c, d, vr_u16be(r), t, sizeof(t)));
        o->put("=");
        if (!element_text(c, d, r, o, depth + 1)) return false;
    }
    if (pairs) o->put(")");
    return !r->bad;
}

bool element_text(const JvmClassFile* c, const u8* d, VmReader* r, Out* o, u32 depth) {
    if (depth > 16) return false;
    const u8 tag = vr_u8(r);
    char t[512];
    switch (tag) {
        case 'B': case 'C': case 'D': case 'F': case 'I': case 'J': case 'S': case 'Z': case 's': {
            const u16 idx = vr_u16be(r);
            if (tag == 'Z') o->put(jvm_cp_u32(c, d, idx) ? "true" : "false");
            else if (tag == 'C') {
                const u32 v = jvm_cp_u32(c, d, idx);
                if (v >= 0x20 && v < 0x7F) { snprintf(t, sizeof(t), "'%c'", (char)v); o->put(t); }
                else { snprintf(t, sizeof(t), "'\\u%04x'", v & 0xFFFF); o->put(t); }
            } else if (tag == 's') {
                u32 len;
                const u8* s = jvm_cp_utf8(c, d, idx, &len);
                char e[512];
                jvm_escape(s, len, e, sizeof(e), 120);
                snprintf(t, sizeof(t), "\"%s\"", e);
                o->put(t);
            } else {
                jvm_cp_text(c, d, idx, t, sizeof(t));
                o->put(t);
            }
            return !r->bad;
        }
        case 'e': {
            const u16 type = vr_u16be(r), name = vr_u16be(r);
            char a[256], b[256];
            jvm_cp_str(c, d, type, a, sizeof(a));
            u32 len = (u32)strlen(a);
            const char* s = a;
            if (len >= 2 && a[0] == 'L' && a[len - 1] == ';') { s = a + 1; len -= 2; }
            snprintf(t, sizeof(t), "%.*s.%s", (int)len, s, jvm_cp_str(c, d, name, b, sizeof(b)));
            for (char* q = t; *q; ++q) if (*q == '/') *q = '.';
            o->put(t);
            return !r->bad;
        }
        case 'c': {
            jvm_cp_str(c, d, vr_u16be(r), t, sizeof(t));
            o->put(t);
            o->put(".class");
            return !r->bad;
        }
        case '@': return annotation_body(c, d, r, o, depth + 1);
        case '[': {
            const u16 n = vr_u16be(r);
            o->put("{");
            for (u32 i = 0; i < n && !r->bad; ++i) {
                if (i) o->put(", ");
                if (!element_text(c, d, r, o, depth + 1)) return false;
            }
            o->put("}");
            return !r->bad;
        }
        default: return false;
    }
}
}  // namespace

bool jvm_annotation_text(const JvmClassFile* c, const u8* d, u32* pos, u32 limit, char* buf, u32 cap) {
    if (cap) buf[0] = 0;
    VmReader r = vr_make(d, limit, *pos);
    Out o = { buf, cap, 0 };
    const bool ok = annotation_body(c, d, &r, &o, 0);
    *pos = (u32)r.pos;
    return ok;
}

// ---- StackMapTable (JVMS §4.7.4) ----

namespace {

bool read_verify_type(VmReader* r, JvmVerifyType* out) {
    *out = {};
    const u8 tag = vr_u8(r);
    if (r->bad || tag > JVT_UNINIT) { r->bad = true; return false; }
    out->tag = tag;
    if (tag == JVT_OBJECT || tag == JVT_UNINIT) out->data = vr_u16be(r);
    return !r->bad;
}

}  // namespace

bool jvm_stack_map_parse(const JvmClassFile* c, const u8* d, u32 method_index, Arena* arena, JvmStackMap* out) {
    *out = {};
    if (!c || !d || !arena || method_index >= c->method_count) return false;
    const JvmMember& jm = c->methods[method_index];
    const JvmAttr* attr = jvm_attr_find(c, jm.code_attr_first, jm.code_attr_count, JATTR_STACK_MAP_TABLE);
    if (!attr || attr->len < 2 || (u64)attr->off + attr->len > c->size) return false;

    VmReader r = vr_make(d, (u64)attr->off + attr->len, attr->off);
    const u16 nentries = vr_u16be(&r);
    if (r.bad || !nentries) return false;

    // Initial locals at pc = 0 from method flags + descriptor (JVMS §4.10.1.6).
    Vec<JvmVerifyType> cur_locals = {};
    if (!(jm.flags & JACC_STATIC)) {
        char mname[32];
        jvm_cp_str(c, d, jm.name, mname, sizeof(mname));
        const bool is_init = !strcmp(mname, "<init>");
        vec_push(&cur_locals, JvmVerifyType{ is_init ? (u8)JVT_UNINIT_THIS : (u8)JVT_OBJECT, is_init ? (u16)0 : c->this_class });
    }
    char desc[1024];
    jvm_cp_str(c, d, jm.desc, desc, sizeof(desc));
    if (desc[0] == '(') {
        const char* p = desc + 1;
        while (*p && *p != ')' && cur_locals.count < 1024) {
            JvmVerifyType vt = {};
            if (*p == 'J') { vt.tag = JVT_LONG; ++p; }
            else if (*p == 'D') { vt.tag = JVT_DOUBLE; ++p; }
            else if (*p == 'F') { vt.tag = JVT_FLOAT; ++p; }
            else if (*p == 'L') {
                vt.tag = JVT_OBJECT;
                while (*p && *p != ';') ++p;
                if (*p) ++p;
            } else if (*p == '[') {
                vt.tag = JVT_OBJECT;
                while (*p == '[') ++p;
                if (*p == 'L') { while (*p && *p != ';') ++p; if (*p) ++p; }
                else if (*p) ++p;
            } else {
                vt.tag = JVT_INTEGER;
                ++p;
            }
            vec_push(&cur_locals, vt);
        }
    }

    constexpr u32 MAX_SM_TYPES = 262144;
    Vec<JvmStackMapFrame> frames = {};
    Vec<JvmVerifyType> types = {};
    Vec<JvmVerifyType> cur_stack = {};
    u32 pc = 0;
    bool ok = true;

    for (u32 i = 0; i < nentries && !r.bad && ok; ++i) {
        const u8 ft = vr_u8(&r);
        if (r.bad) { ok = false; break; }
        u32 delta = 0;
        cur_stack.count = 0;
        if (ft <= 63) {                                         // same_frame
            delta = ft;
        } else if (ft <= 127) {                                 // same_locals_1_stack_item_frame
            delta = ft - 64u;
            JvmVerifyType st;
            if (!read_verify_type(&r, &st)) { ok = false; break; }
            vec_push(&cur_stack, st);
        } else if (ft == 247) {                                 // same_locals_1_stack_item_frame_extended
            delta = vr_u16be(&r);
            JvmVerifyType st;
            if (!read_verify_type(&r, &st)) { ok = false; break; }
            vec_push(&cur_stack, st);
        } else if (ft >= 248 && ft <= 250) {                    // chop_frame
            delta = vr_u16be(&r);
            const u32 k = 251u - ft;
            cur_locals.count = cur_locals.count > k ? cur_locals.count - k : 0;
        } else if (ft == 251) {                                 // same_frame_extended
            delta = vr_u16be(&r);
        } else if (ft >= 252 && ft <= 254) {                    // append_frame
            delta = vr_u16be(&r);
            const u32 k = ft - 251u;
            for (u32 j = 0; j < k; ++j) {
                JvmVerifyType lt;
                if (!read_verify_type(&r, &lt)) { ok = false; break; }
                if (cur_locals.count < 65536) vec_push(&cur_locals, lt);
            }
        } else if (ft == 255) {                                 // full_frame
            delta = vr_u16be(&r);
            const u16 nl = vr_u16be(&r);
            cur_locals.count = 0;
            for (u32 j = 0; j < nl && !r.bad; ++j) {
                JvmVerifyType lt;
                if (!read_verify_type(&r, &lt)) { ok = false; break; }
                if (cur_locals.count < 65536) vec_push(&cur_locals, lt);
            }
            if (!ok) break;
            const u16 ns = vr_u16be(&r);
            for (u32 j = 0; j < ns && !r.bad; ++j) {
                JvmVerifyType st;
                if (!read_verify_type(&r, &st)) { ok = false; break; }
                if (cur_stack.count < 4096) vec_push(&cur_stack, st);
            }
        } else {
            ok = false;
            break;
        }
        if (!ok || r.bad) break;
        pc = i == 0 ? delta : pc + delta + 1u;
        if (pc >= jm.code_len && jm.code_len > 0) { ok = false; break; }
        if (types.count + cur_locals.count + cur_stack.count > MAX_SM_TYPES) break;
        JvmStackMapFrame fr = {};
        fr.pc = pc;
        fr.local_first = types.count;
        fr.local_count = cur_locals.count < 0xFFFFu ? (u16)cur_locals.count : 0xFFFFu;
        for (u32 j = 0; j < fr.local_count; ++j) vec_push(&types, cur_locals.data[j]);
        fr.stack_first = types.count;
        fr.stack_count = cur_stack.count < 0xFFFFu ? (u16)cur_stack.count : 0xFFFFu;
        for (u32 j = 0; j < fr.stack_count; ++j) vec_push(&types, cur_stack.data[j]);
        vec_push(&frames, fr);
    }

    vec_free(&cur_locals);
    vec_free(&cur_stack);
    if (!frames.count) {
        vec_free(&frames);
        vec_free(&types);
        return false;
    }
    out->frames = arena_push_array<JvmStackMapFrame>(arena, frames.count);
    out->types = types.count ? arena_push_array<JvmVerifyType>(arena, types.count) : nullptr;
    if (!out->frames || (types.count && !out->types)) {
        vec_free(&frames);
        vec_free(&types);
        *out = {};
        return false;
    }
    memcpy(out->frames, frames.data, (size_t)frames.count * sizeof(JvmStackMapFrame));
    out->frame_count = frames.count;
    if (types.count) {
        memcpy(out->types, types.data, (size_t)types.count * sizeof(JvmVerifyType));
        out->type_count = types.count;
    }
    vec_free(&frames);
    vec_free(&types);
    return true;
}

// ---- @kotlin.Metadata extraction ----

bool jvm_kotlin_meta(const JvmClassFile* c, const u8* d, Arena* arena, KotlinMeta* out) {
    *out = {};
    if (!c || !d || !arena) return false;
    const JvmAttr* a = jvm_class_attr(c, JATTR_RT_VISIBLE_ANNOTATIONS);
    if (!a || a->len < 2 || (u64)a->off + a->len > c->size) return false;
    VmReader r = vr_make(d, (u64)a->off + a->len, a->off);
    const u16 n = vr_u16be(&r);
    char t[128];
    for (u32 i = 0; i < n && !r.bad; ++i) {
        const u32 start = (u32)r.pos;
        const u16 type = vr_u16be(&r);
        jvm_cp_str(c, d, type, t, sizeof(t));
        if (strcmp(t, "Lkotlin/Metadata;")) {
            u32 pos = start;
            char tmp[16];
            if (!jvm_annotation_text(c, d, &pos, a->off + a->len, tmp, sizeof(tmp))) return false;
            if (!vr_seek(&r, pos)) return false;
            continue;
        }
        KotlinRaw raw = {};
        Vec<const u8*> d1_ptrs = {};
        Vec<u32> d1_lens = {};
        Vec<const char*> d2_strs = {};
        const u16 pairs = vr_u16be(&r);
        for (u32 k = 0; k < pairs && !r.bad; ++k) {
            char key[32];
            jvm_cp_str(c, d, vr_u16be(&r), key, sizeof(key));
            const u8 tag = vr_u8(&r);
            if (tag == 'I') {
                const u16 idx = vr_u16be(&r);
                if (!strcmp(key, "k")) raw.kind = (u8)jvm_cp_u32(c, d, idx);
            } else if (tag == '[') {
                const u16 cnt = vr_u16be(&r);
                const bool is_d1 = !strcmp(key, "d1");
                const bool is_d2 = !strcmp(key, "d2");
                const bool is_mv = !strcmp(key, "mv");
                for (u32 e = 0; e < cnt && !r.bad; ++e) {
                    const u8 et = vr_u8(&r);
                    const u16 idx = vr_u16be(&r);
                    if (et != 's' && et != 'I') { r.bad = true; break; }
                    if (is_d1 && et == 's' && d1_ptrs.count < 4096) {
                        u32 slen = 0;
                        const u8* s = jvm_cp_utf8(c, d, idx, &slen);
                        if (s) { vec_push(&d1_ptrs, s); vec_push(&d1_lens, slen); }
                    } else if (is_d2 && et == 's' && d2_strs.count < 65536) {
                        u32 slen = 0;
                        const u8* s = jvm_cp_utf8(c, d, idx, &slen);
                        if (s) {
                            char* copy = arena_push_array<char>(arena, slen + 4);
                            if (copy) {
                                mutf8_to_utf8(s, slen, copy, slen + 4, nullptr);
                                vec_push(&d2_strs, (const char*)copy);
                            } else {
                                vec_push(&d2_strs, (const char*)"");
                            }
                        } else {
                            vec_push(&d2_strs, (const char*)"");
                        }
                    } else if (is_mv && et == 'I' && raw.mv_count < 3) {
                        raw.mv[raw.mv_count++] = (i32)jvm_cp_u32(c, d, idx);
                    }
                }
            } else if (tag == 'e') {
                vr_skip(&r, 4);
            } else if (tag == '@') {
                r.bad = true;
                break;
            } else {
                vr_skip(&r, 2);
            }
        }
        raw.d1 = d1_ptrs.data;
        raw.d1_len = d1_lens.data;
        raw.d1_count = d1_ptrs.count;
        raw.d2 = d2_strs.data;
        raw.d2_count = d2_strs.count;
        const bool ok = !r.bad && kotlin_meta_decode(&raw, arena, out);
        vec_free(&d1_ptrs);
        vec_free(&d1_lens);
        vec_free(&d2_strs);
        return ok;
    }
    return false;
}
