// IL2CPP names (il2.h): C# type names from the metadata (+ the image's Il2CppType table for generic arguments,
// arrays and pointers), method symbols `Type$$Method` and metadata-usage global names in the style Unity reverse
// engineers know from the usual dumpers (`StringLiteral_N`, `T_TypeInfo`, `T_var`, `Method$T.M()`, `Field$T.f`).
#include "fmt/il2cpp/il2.h"
#include "fmt/image.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 MAX_DEPTH = 8;
constexpr u32 MAX_NODES = 512;

struct Out {
    char* buf;
    u32 cap, n;
    u32 budget;
};

void put(Out* o, const char* s) {
    while (*s && o->n + 1 < o->cap) o->buf[o->n++] = *s++;
    if (o->cap) o->buf[o->n] = 0;
}

void put_type(const Il2Info* info, Out* o, u32 td, u32 depth) {
    const Il2Meta& m = info->meta;
    if (td >= m.type_count) { put(o, "?"); return; }
    const Il2TypeDef& t = m.types[td];
    if (t.outer != ~0u && depth < 64) {
        put_type(info, o, t.outer, depth + 1);
        put(o, ".");
    } else {
        const char* ns = il2_meta_str(&m, t.ns);
        if (ns[0]) { put(o, ns); put(o, "."); }
    }
    put(o, il2_meta_str(&m, t.name));
}

const char* prim_name(u8 type) {
    switch (type) {
    case IL2T_VOID: return "void";
    case IL2T_BOOLEAN: return "bool";
    case IL2T_CHAR: return "char";
    case IL2T_I1: return "sbyte";
    case IL2T_U1: return "byte";
    case IL2T_I2: return "short";
    case IL2T_U2: return "ushort";
    case IL2T_I4: return "int";
    case IL2T_U4: return "uint";
    case IL2T_I8: return "long";
    case IL2T_U8: return "ulong";
    case IL2T_R4: return "float";
    case IL2T_R8: return "double";
    case IL2T_STRING: return "string";
    case IL2T_OBJECT: return "object";
    case IL2T_I: return "IntPtr";
    case IL2T_U: return "UIntPtr";
    case IL2T_TYPEDBYREF: return "TypedReference";
    default: return nullptr;
    }
}

void put_ty(const Il2Info* info, Out* o, const Il2Ty* t, u32 depth);

void put_inst(const Il2Info* info, Out* o, u32 inst, u32 depth) {
    if (!o->budget || o->n + 1 >= o->cap) return;
    u64 argv;
    u32 argc;
    if (!il2_generic_inst(info, inst, &argv, &argc)) return;
    const u32 ps = image_ptr_size(info->img);
    put(o, "<");
    for (u32 i = 0; i < argc && o->budget && o->n + 1 < o->cap; ++i) {
        if (i) put(o, ",");
        u64 tp = 0;
        const Rva r = image_rva(info->img, argv + (u64)i * ps);
        Il2Ty a;
        if (r != RVA_NONE && r + (u64)ps <= info->img->mem_size) memcpy(&tp, info->img->mem + r, ps);
        if (tp && il2_read_type_at(info, tp, &a)) put_ty(info, o, &a, depth + 1);
        else put(o, "?");
    }
    put(o, ">");
}

void put_inst_va(const Il2Info* info, Out* o, u64 inst_va, u32 depth) {
    // An Il2CppGenericInst* (argc, argv) directly.
    if (!o->budget || o->n + 1 >= o->cap) return;
    --o->budget;
    const u32 ps = image_ptr_size(info->img);
    const Rva r = image_rva(info->img, inst_va);
    if (r == RVA_NONE || r + 2ull * ps > info->img->mem_size) return;
    u64 argc = 0, argv = 0;
    memcpy(&argc, info->img->mem + r, ps);
    memcpy(&argv, info->img->mem + r + ps, ps);
    if (argc > 64) return;
    put(o, "<");
    for (u32 i = 0; i < (u32)argc && o->budget && o->n + 1 < o->cap; ++i) {
        if (i) put(o, ",");
        u64 tp = 0;
        const Rva ar = image_rva(info->img, argv + (u64)i * ps);
        Il2Ty a;
        if (ar != RVA_NONE && ar + (u64)ps <= info->img->mem_size) memcpy(&tp, info->img->mem + ar, ps);
        if (tp && il2_read_type_at(info, tp, &a)) put_ty(info, o, &a, depth + 1);
        else put(o, "?");
    }
    put(o, ">");
}

void put_ty(const Il2Info* info, Out* o, const Il2Ty* t, u32 depth) {
    if (!o->budget || o->n + 1 >= o->cap) return;
    --o->budget;
    if (depth > MAX_DEPTH) { put(o, "..."); return; }
    if (const char* p = prim_name(t->type)) {
        put(o, p);
    } else if (t->type == IL2T_CLASS || t->type == IL2T_VALUETYPE) {
        put_type(info, o, il2_type_typedef(info, t), 0);
    } else if (t->type == IL2T_SZARRAY || t->type == IL2T_PTR || t->type == IL2T_ARRAY) {
        Il2Ty e;
        u64 ev = t->data;
        if (t->type == IL2T_ARRAY) {                // Il2CppArrayType: etype pointer first
            const u32 ps = image_ptr_size(info->img);
            const Rva r = image_rva(info->img, t->data);
            ev = 0;
            if (r != RVA_NONE && r + (u64)ps <= info->img->mem_size) memcpy(&ev, info->img->mem + r, ps);
        }
        if (ev && il2_read_type_at(info, ev, &e)) put_ty(info, o, &e, depth + 1);
        else put(o, "?");
        put(o, t->type == IL2T_PTR ? "*" : t->type == IL2T_ARRAY ? "[,]" : "[]");
    } else if (t->type == IL2T_GENERICINST) {
        put_type(info, o, il2_type_typedef(info, t), 0);
        // Il2CppGenericClass: typeDefinitionIndex / type, then context.class_inst
        const u32 ps = image_ptr_size(info->img);
        const Rva r = image_rva(info->img, t->data);
        u64 ci = 0;
        if (r != RVA_NONE && r + 2ull * ps <= info->img->mem_size) memcpy(&ci, info->img->mem + r + ps, ps);
        if (ci) put_inst_va(info, o, ci, depth);
    } else if (t->type == IL2T_VAR || t->type == IL2T_MVAR) {
        const u32 gp = (u32)t->data;
        const char* n = gp < info->meta.gparam_count ? il2_meta_str(&info->meta, info->meta.gparams[gp].name) : "";
        put(o, n[0] ? n : t->type == IL2T_VAR ? "T" : "TM");
    } else {
        char b[16];
        snprintf(b, sizeof(b), "type_%02X", t->type);
        put(o, b);
    }
    if (t->byref) put(o, "&");
}

}  // namespace

const char* il2_type_name(const Il2Info* info, u32 td, char* buf, u32 cap) {
    Out o = { buf, cap, 0, MAX_NODES };
    if (cap) buf[0] = 0;
    put_type(info, &o, td, 0);
    return buf;
}

const char* il2_ty_text(const Il2Info* info, const Il2Ty* t, char* buf, u32 cap, u32 depth) {
    Out o = { buf, cap, 0, MAX_NODES };
    if (cap) buf[0] = 0;
    put_ty(info, &o, t, depth);
    return buf;
}

const char* il2_method_name(const Il2Info* info, u32 method, char* buf, u32 cap) {
    Out o = { buf, cap, 0, MAX_NODES };
    if (cap) buf[0] = 0;
    if (method >= info->meta.method_count) return buf;
    const Il2Method& md = info->meta.methods[method];
    put_type(info, &o, (u32)md.declaring, 0);
    put(&o, "$$");
    put(&o, il2_meta_str(&info->meta, md.name));
    return buf;
}

const char* il2_generic_name(const Il2Info* info, const Il2GenericFn* g, char* buf, u32 cap) {
    Out o = { buf, cap, 0, MAX_NODES };
    if (cap) buf[0] = 0;
    if (g->method >= info->meta.method_count) return buf;
    const Il2Method& md = info->meta.methods[g->method];
    put_type(info, &o, (u32)md.declaring, 0);
    if (g->class_inst != ~0u) put_inst(info, &o, g->class_inst, 0);
    put(&o, "$$");
    put(&o, il2_meta_str(&info->meta, md.name));
    if (g->method_inst != ~0u) put_inst(info, &o, g->method_inst, 0);
    return buf;
}

const char* il2_usage_name(const Il2Info* info, const Il2Usage* u, char* buf, u32 cap) {
    Out o = { buf, cap, 0, MAX_NODES };
    if (cap) buf[0] = 0;
    const Il2Meta& m = info->meta;
    char tmp[16];
    switch (u->kind) {
    case IL2U_STRING:
        snprintf(tmp, sizeof(tmp), "%u", u->index);
        put(&o, "StringLiteral_");
        put(&o, tmp);
        break;
    case IL2U_TYPEINFO:
    case IL2U_TYPE: {
        Il2Ty t;
        if (il2_read_type(info, u->index, &t)) put_ty(info, &o, &t, 0);
        else { snprintf(tmp, sizeof(tmp), "type%u", u->index); put(&o, tmp); }
        put(&o, u->kind == IL2U_TYPEINFO ? "_TypeInfo" : "_var");
        break;
    }
    case IL2U_METHODDEF:
    case IL2U_METHODREF: {
        u32 def = u->index, ci = ~0u, mi = ~0u;
        if (u->kind == IL2U_METHODREF) {
            const u32 ps = 12;
            const Rva r = image_rva(info->img, info->method_specs_va + (u64)u->index * ps);
            def = ~0u;
            if (r != RVA_NONE && r + 12ull <= info->img->mem_size) {
                memcpy(&def, info->img->mem + r, 4);
                memcpy(&ci, info->img->mem + r + 4, 4);
                memcpy(&mi, info->img->mem + r + 8, 4);
            }
        }
        put(&o, "Method$");
        if (def < m.method_count) {
            put_type(info, &o, (u32)m.methods[def].declaring, 0);
            if (ci < info->generic_inst_count) put_inst(info, &o, ci, 0);
            put(&o, ".");
            put(&o, il2_meta_str(&m, m.methods[def].name));
            if (mi < info->generic_inst_count) put_inst(info, &o, mi, 0);
        } else {
            put(&o, "?");
        }
        put(&o, "()");
        break;
    }
    case IL2U_FIELDINFO: case IL2U_FIELDRVA: {
        put(&o, u->kind == IL2U_FIELDRVA ? "FieldRva$" : "Field$");
        if (u->index >= m.field_ref_count) { put(&o, "?"); break; }
        const Il2FieldRef& fr = m.field_refs[u->index];
        Il2Ty t;
        u32 td = ~0u;
        if (fr.type >= 0 && il2_read_type(info, (u32)fr.type, &t)) {
            put_ty(info, &o, &t, 0);
            td = il2_type_typedef(info, &t);
        }
        put(&o, ".");
        if (td < m.type_count && fr.field >= 0 && (u32)fr.field < m.types[td].field_count &&
            (u64)(u32)m.types[td].field_start + (u32)fr.field < m.field_count)
            put(&o, il2_meta_str(&m, m.fields[(u32)m.types[td].field_start + (u32)fr.field].name));
        else
            put(&o, "?");
        break;
    }
    default:
        snprintf(tmp, sizeof(tmp), "%u", u->index);
        put(&o, "il2cpp_usage_");
        put(&o, tmp);
        break;
    }
    return buf;
}

const char* il2_c_name(const Il2Info* info, u32 td, char* buf, u32 cap) {
    il2_type_name(info, td, buf, cap);
    for (char* p = buf; *p; ++p) {
        const char c = *p;
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
        if (!ok) *p = '_';
    }
    if (cap && buf[0] >= '0' && buf[0] <= '9') buf[0] = '_';
    if (cap && !buf[0]) snprintf(buf, cap, "Type_%u", td);
    return buf;
}
