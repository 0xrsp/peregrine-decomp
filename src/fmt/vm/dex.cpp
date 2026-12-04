// Android dex reader (dex.h, docs/MANAGED.md §3.3): header + id accessors, and the loader that maps class defs,
// fields, methods, code items, tries, literals and references onto the module tables.
//
// Loading is two-step. `dex_load` (per member) only validates the headers and records the logical files; the real
// work runs in the module's prefinish hook once every member of a bundle is in the image, so a method_id of
// classes.dex that names a class defined in classes2.dex resolves to its code, and outer classes resolve whatever
// the class order. Spec: source.android.com "Dalvik executable format".
#include "fmt/vm/dex.h"
#include "fmt/vm/vm_format.h"
#include "fmt/vm/reader.h"
#include "fmt/ldutil.h"
#include "fmt/android/apk.h"
#include "core/arena.h"
#include "core/hashmap.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
u16 rd16(const u8* p) { return (u16)(p[0] | p[1] << 8); }

// Arena-backed growable array (old blocks stay in the arena: at most 2x the final size).
template <class T> bool apush(Arena* a, T** data, u32* count, u32* cap, const T& x) {
    if (*count == *cap) {
        const u32 n = *cap ? *cap * 2 : 16;
        T* p = arena_push_array<T>(a, n);
        if (!p) return false;
        if (*count) memcpy(p, *data, (size_t)*count * sizeof(T));
        *data = p;
        *cap = n;
    }
    (*data)[(*count)++] = x;
    return true;
}
// Element `id` of a table parallel to a module table (gaps — rows other formats added — get `fill`).
template <class T> bool put_at(Arena* a, T** data, u32* count, u32* cap, u32 id, const T& x, const T& fill) {
    while (*count < id)
        if (!apush(a, data, count, cap, fill)) return false;
    if (*count == id) return apush(a, data, count, cap, x);
    (*data)[id] = x;
    return true;
}

// Bounds-checked window over the container of a logical file.
struct DexView {
    const u8* d;
    u32 n;
    bool has(u32 off, u64 len) const { return off <= n && len <= n - off; }
    u32 u32at(u32 off) const { return has(off, 4) ? rd32(d + off) : 0; }
    u16 u16at(u32 off) const { return has(off, 2) ? rd16(d + off) : 0; }
};
DexView view(const u8* mem, const DexFile* f) { return DexView{ mem + f->base, f->size }; }

}  // namespace

// ---- detection / header ----

bool dex_detect(const u8* d, u64 n) {
    if (n < 8 || memcmp(d, "dex\n0", 5) || d[7] != 0) return false;
    if (d[5] < '0' || d[5] > '9' || d[6] < '0' || d[6] > '9') return false;
    const u32 v = (u32)(d[5] - '0') * 10 + (u32)(d[6] - '0');
    if (v < 35 || v > 41) return false;
    if (n >= 0x2C && rd32(d + 0x28) != 0x12345678) return false;         // endian_tag
    return n < 0x24 || rd32(d + 0x24) >= 0x70;                            // header_size
}

bool dex_read_header(const u8* d, u32 size, u32 off, DexHeader* h, char* err, u32 err_cap) {
    *h = {};
    if (off > size || size - off < 0x70) { snprintf(err, err_cap, "dex header truncated at 0x%X", off); return false; }
    const u8* p = d + off;
    if (!dex_detect(p, size - off)) { snprintf(err, err_cap, "bad dex magic at 0x%X", off); return false; }
    h->version = (u32)(p[5] - '0') * 10 + (u32)(p[6] - '0');
    h->checksum = rd32(p + 8);
    memcpy(h->signature, p + 12, 20);
    h->file_size = rd32(p + 0x20);
    h->header_size = rd32(p + 0x24);
    h->endian_tag = rd32(p + 0x28);
    h->link_size = rd32(p + 0x2C);
    h->link_off = rd32(p + 0x30);
    h->map_off = rd32(p + 0x34);
    h->string_ids_size = rd32(p + 0x38); h->string_ids_off = rd32(p + 0x3C);
    h->type_ids_size = rd32(p + 0x40); h->type_ids_off = rd32(p + 0x44);
    h->proto_ids_size = rd32(p + 0x48); h->proto_ids_off = rd32(p + 0x4C);
    h->field_ids_size = rd32(p + 0x50); h->field_ids_off = rd32(p + 0x54);
    h->method_ids_size = rd32(p + 0x58); h->method_ids_off = rd32(p + 0x5C);
    h->class_defs_size = rd32(p + 0x60); h->class_defs_off = rd32(p + 0x64);
    h->data_size = rd32(p + 0x68); h->data_off = rd32(p + 0x6C);
    h->container_size = size;
    h->header_offset = off;
    if (h->version >= 41 && h->header_size >= 0x78 && size - off >= 0x78) {
        h->container_size = rd32(p + 0x70);
        h->header_offset = rd32(p + 0x74);
    }
    return true;
}

const char* dex_map_type_name(u16 type) {
    switch (type) {
        case DEX_TYPE_HEADER: return "header_item";
        case DEX_TYPE_STRING_ID: return "string_id_item";
        case DEX_TYPE_TYPE_ID: return "type_id_item";
        case DEX_TYPE_PROTO_ID: return "proto_id_item";
        case DEX_TYPE_FIELD_ID: return "field_id_item";
        case DEX_TYPE_METHOD_ID: return "method_id_item";
        case DEX_TYPE_CLASS_DEF: return "class_def_item";
        case DEX_TYPE_CALL_SITE_ID: return "call_site_id_item";
        case DEX_TYPE_METHOD_HANDLE: return "method_handle_item";
        case DEX_TYPE_MAP_LIST: return "map_list";
        case DEX_TYPE_TYPE_LIST: return "type_list";
        case DEX_TYPE_ANNOTATION_SET_REF_LIST: return "annotation_set_ref_list";
        case DEX_TYPE_ANNOTATION_SET: return "annotation_set_item";
        case DEX_TYPE_CLASS_DATA: return "class_data_item";
        case DEX_TYPE_CODE: return "code_item";
        case DEX_TYPE_STRING_DATA: return "string_data_item";
        case DEX_TYPE_DEBUG_INFO: return "debug_info_item";
        case DEX_TYPE_ANNOTATION: return "annotation_item";
        case DEX_TYPE_ENCODED_ARRAY: return "encoded_array_item";
        case DEX_TYPE_ANNOTATIONS_DIRECTORY: return "annotations_directory_item";
        case DEX_TYPE_HIDDENAPI_CLASS_DATA: return "hiddenapi_class_data_item";
        default: return nullptr;
    }
}

// ---- id accessors ----

bool dex_string(const u8* mem, const DexFile* f, u32 idx, const u8** bytes, u32* len, Rva* rva, u32* utf16_len) {
    const DexView v = view(mem, f);
    if (idx >= f->h.string_ids_size) return false;
    const u32 at = f->h.string_ids_off + idx * 4;
    if (!v.has(at, 4)) return false;
    const u32 off = v.u32at(at);
    if (off >= v.n) return false;
    VmReader r = vr_make(v.d, v.n, off);
    const u32 n16 = vr_uleb32(&r);
    if (r.bad) return false;
    const u32 start = (u32)r.pos;
    const u32 n = mutf8_len(v.d + start, v.n - start);
    if (bytes) *bytes = v.d + start;
    if (len) *len = n;
    if (rva) *rva = f->base + start;
    if (utf16_len) *utf16_len = n16;
    return true;
}

u32 dex_string_text(const u8* mem, const DexFile* f, u32 idx, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    const u8* p;
    u32 n;
    if (!dex_string(mem, f, idx, &p, &n, nullptr, nullptr)) return 0;
    bool bad = false;
    return mutf8_to_utf8(p, n, buf, cap, &bad);
}

u32 dex_type_string(const u8* mem, const DexFile* f, u32 type_idx) {
    if (type_idx >= f->h.type_ids_size) return DEX_NONE;
    const DexView v = view(mem, f);
    const u32 at = f->h.type_ids_off + type_idx * 4;
    return v.has(at, 4) ? v.u32at(at) : DEX_NONE;
}

u32 dex_type_text(const u8* mem, const DexFile* f, u32 type_idx, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    const u32 s = dex_type_string(mem, f, type_idx);
    return s == DEX_NONE ? 0 : dex_string_text(mem, f, s, buf, cap);
}

namespace {
struct Out {
    char* buf;
    u32 cap, n;
    void put(const char* s, u32 len) {
        if (!cap || n + 1 >= cap) return;
        if (len > cap - 1 - n) len = cap - 1 - n;
        memcpy(buf + n, s, len);
        n += len;
        buf[n] = 0;
    }
    void str(const char* s) { put(s, (u32)strlen(s)); }
};
}  // namespace

u32 dex_proto_text(const u8* mem, const DexFile* f, u32 proto_idx, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    if (proto_idx >= f->h.proto_ids_size) return 0;
    const DexView v = view(mem, f);
    const u32 at = f->h.proto_ids_off + proto_idx * 12;
    if (!v.has(at, 12)) return 0;
    const u32 ret = v.u32at(at + 4), params = v.u32at(at + 8);
    Out o = { buf, cap, 0 };
    char t[512];
    o.str("(");
    if (params && v.has(params, 4)) {
        const u32 n = v.u32at(params);
        for (u32 i = 0; i < n && i < 65536 && v.has(params + 4 + i * 2, 2); ++i) {
            dex_type_text(mem, f, v.u16at(params + 4 + i * 2), t, sizeof(t));
            o.str(t);
        }
    }
    o.str(")");
    dex_type_text(mem, f, ret, t, sizeof(t));
    o.str(t);
    return o.n;
}

u32 dex_proto_types(const u8* mem, const DexFile* f, u32 proto_idx, u32* param_types, u32 cap, u32* ret_type) {
    if (ret_type) *ret_type = DEX_NONE;
    if (!f || proto_idx >= f->h.proto_ids_size) return 0;
    const DexView v = view(mem, f);
    const u32 at = f->h.proto_ids_off + proto_idx * 12;
    if (!v.has(at, 12)) return 0;
    if (ret_type) *ret_type = v.u32at(at + 4);
    const u32 params = v.u32at(at + 8);
    if (!params || !v.has(params, 4)) return 0;
    const u32 n = v.u32at(params);
    u32 out_n = 0;
    for (u32 i = 0; i < n && i < 65536 && v.has(params + 4 + i * 2, 2); ++i) {
        if (param_types && out_n < cap) param_types[out_n] = v.u16at(params + 4 + i * 2);
        ++out_n;
    }
    return out_n < cap ? out_n : cap;
}

bool dex_method_id(const u8* mem, const DexFile* f, u32 idx, DexMethodId* out) {
    if (idx >= f->h.method_ids_size) return false;
    const DexView v = view(mem, f);
    const u32 at = f->h.method_ids_off + idx * 8;
    if (!v.has(at, 8)) return false;
    out->class_idx = v.u16at(at);
    out->proto_idx = v.u16at(at + 2);
    out->name_idx = v.u32at(at + 4);
    return true;
}

bool dex_field_id(const u8* mem, const DexFile* f, u32 idx, DexFieldId* out) {
    if (idx >= f->h.field_ids_size) return false;
    const DexView v = view(mem, f);
    const u32 at = f->h.field_ids_off + idx * 8;
    if (!v.has(at, 8)) return false;
    out->class_idx = v.u16at(at);
    out->type_idx = v.u16at(at + 2);
    out->name_idx = v.u32at(at + 4);
    return true;
}

u32 dex_method_text(const u8* mem, const DexFile* f, u32 idx, bool dexdump, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    DexMethodId id;
    if (!dex_method_id(mem, f, idx, &id)) return 0;
    char t[512];
    Out o = { buf, cap, 0 };
    dex_type_text(mem, f, id.class_idx, t, sizeof(t));
    o.str(t);
    o.str(dexdump ? "." : "->");
    dex_string_text(mem, f, id.name_idx, t, sizeof(t));
    o.str(t);
    if (dexdump) o.str(":");
    dex_proto_text(mem, f, id.proto_idx, t, sizeof(t));
    o.str(t);
    return o.n;
}

u32 dex_field_text(const u8* mem, const DexFile* f, u32 idx, bool dexdump, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    DexFieldId id;
    if (!dex_field_id(mem, f, idx, &id)) return 0;
    char t[512];
    Out o = { buf, cap, 0 };
    dex_type_text(mem, f, id.class_idx, t, sizeof(t));
    o.str(t);
    o.str(dexdump ? "." : "->");
    dex_string_text(mem, f, id.name_idx, t, sizeof(t));
    o.str(t);
    o.str(":");
    dex_type_text(mem, f, id.type_idx, t, sizeof(t));
    o.str(t);
    return o.n;
}

u32 dex_method_handle_text(const u8* mem, const DexFile* f, u32 idx, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    const DexView v = view(mem, f);
    if (idx >= f->method_handle_count) return 0;
    const u32 at = f->method_handle_off + idx * 8;
    if (!v.has(at, 8)) return 0;
    static const char* const kinds[] = { "static-put", "static-get", "instance-put", "instance-get", "invoke-static",
                                         "invoke-instance", "invoke-constructor", "invoke-direct", "invoke-interface" };
    const u16 kind = v.u16at(at), target = v.u16at(at + 4);
    Out o = { buf, cap, 0 };
    o.str(kind < 9 ? kinds[kind] : "unknown");
    o.str("@");
    char t[768];
    if (kind <= 3) dex_field_text(mem, f, target, false, t, sizeof(t));
    else dex_method_text(mem, f, target, false, t, sizeof(t));
    o.str(t);
    return o.n;
}

u32 dex_call_site_text(const u8* mem, const DexFile* f, u32 idx, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    const DexView v = view(mem, f);
    if (idx >= f->call_site_count) return 0;
    const u32 at = f->call_site_off + idx * 4;
    if (!v.has(at, 4)) return 0;
    const u32 off = v.u32at(at);
    if (off >= v.n) return 0;
    VmReader r = vr_make(v.d, v.n, off);
    const u32 n = vr_uleb32(&r);
    Out o = { buf, cap, 0 };
    char t[1024];
    snprintf(t, sizeof(t), "call_site_%u(", idx);
    o.str(t);
    for (u32 i = 0; i < n && i < 256 && !r.bad; ++i) {
        if (i) o.str(", ");
        if (!dex_encoded_value_text(mem, f, &r, t, sizeof(t))) break;
        o.str(t);
    }
    o.str(")");
    return o.n;
}

// ---- module state ----

const DexModule* dex_module(const VmModule* m) {
    const DexModule* dm = m ? (const DexModule*)m->user : nullptr;
    return dm && dm->magic == DEX_MODULE_MAGIC && dm->resolved ? dm : nullptr;
}

const DexFile* dex_file_at(const DexModule* dm, const VmModule* m, u32 method, Rva rva) {
    if (!dm) return nullptr;
    if (method < dm->method_count && m && method < m->method_count) {
        const u32 fi = dm->methods[method].file;
        if (fi < dm->file_count) return &dm->files[fi];
    }
    // By address: the last file whose container holds rva (041 containers: the first header of that container).
    const DexFile* best = nullptr;
    for (u32 i = 0; i < dm->file_count; ++i) {
        const DexFile* f = &dm->files[i];
        if (rva >= f->base && rva - f->base < f->size && (!best || f->base + f->h.header_offset <= rva)) best = f;
    }
    return best;
}

// ---- loading ----

namespace {

constexpr u32 MAX_FILES = 4096;             // logical files per image

struct Key3 { u32 a, b, c; };

struct DexBuild {
    HashMap types;                          // class descriptor string id -> VmType id (first definition wins)
    HashMap methods;                        // hash(type, name, sig) -> VmMethod id
    HashMap fields;                         // hash(type, name, sig) -> VmField id
    HashMap refs;                           // hash(kind, owner, name, sig) -> VmRef id
    Key3* method_keys; u32 method_key_count, method_key_cap;  // by VmMethod id (verification of hash hits)
    Key3* field_keys; u32 field_key_count, field_key_cap;
    bool (*prev_prefinish)(VmModule*, Image*, Arena*);
    void (*prev_release)(VmModule*);
};

u64 key3(u32 kind, u32 a, u32 b, u32 c) {
    const u32 k[4] = { kind, a, b, c };
    return hash64(k, sizeof(k));
}

void dex_release(VmModule* m) {
    DexModule* dm = (DexModule*)m->user;
    if (!dm || dm->magic != DEX_MODULE_MAGIC || !dm->build) return;
    DexBuild* b = (DexBuild*)dm->build;
    hm_free(&b->types);
    hm_free(&b->methods);
    hm_free(&b->fields);
    hm_free(&b->refs);
    void (*prev)(VmModule*) = b->prev_release;
    dm->build = nullptr;
    if (prev) prev(m);
}

// Interned string id of a dex string (MUTF-8 converted).
u32 intern_str(VmModule* m, const u8* mem, const DexFile* f, u32 idx) {
    const u8* p;
    u32 n;
    if (!dex_string(mem, f, idx, &p, &n, nullptr, nullptr)) return 0;
    return vm_intern_mutf8(m, p, n);
}
u32 intern_type(VmModule* m, const u8* mem, const DexFile* f, u32 type_idx) {
    const u32 s = dex_type_string(mem, f, type_idx);
    return s == DEX_NONE ? 0 : intern_str(m, mem, f, s);
}
u32 intern_proto(VmModule* m, const u8* mem, const DexFile* f, u32 proto_idx) {
    char t[2048];
    const u32 n = dex_proto_text(mem, f, proto_idx, t, sizeof(t));
    return n ? vm_intern(m, t, n) : 0;
}

struct Loader {
    VmModule* m;
    DexModule* dm;
    DexBuild* b;
    Image* img;
    Arena* arena;
    u32 warned;
};

void warn(Loader* L, const char* fmt, const char* what, u32 a) {
    if (L->warned++ < 8) img_warn(L->img, fmt, what, a);
}

// Hidden-api flags of class def `ci`: reader positioned at its flag array, or bad when there is none.
VmReader hiddenapi_reader(const DexView& v, const DexFile* f, u32 ci) {
    VmReader r = vr_make(v.d, 0, 0);
    r.bad = true;
    if (!f->hiddenapi_off || !v.has(f->hiddenapi_off, 4)) return r;
    const u32 at = f->hiddenapi_off + 4 + ci * 4;
    if (ci >= f->h.class_defs_size || !v.has(at, 4)) return r;
    const u32 rel = v.u32at(at);
    if (!rel || rel >= f->hiddenapi_size || !v.has(f->hiddenapi_off, f->hiddenapi_size)) return r;
    return vr_make(v.d, (u64)f->hiddenapi_off + f->hiddenapi_size, (u64)f->hiddenapi_off + rel);
}

// Encoded catch handlers -> VmEh rows of a method.
void add_ehs(Loader* L, const DexFile* f, u32 code_off, u32 insns, Rva code, VmMethod* x) {
    DexTry tries[256];
    const u32 nt = dex_tries(L->img->mem, f, code_off, tries, 256);
    x->first_eh = L->m->eh_count;
    u32 count = 0;
    for (u32 i = 0; i < nt && i < 256; ++i) {
        const DexTry& t = tries[i];
        if (t.start >= insns || t.count > insns - t.start) continue;
        DexCatch cs[64];
        const u32 nc = dex_try_handlers(L->img->mem, f, code_off, &t, cs, 64);
        for (u32 k = 0; k < nc && k < 64 && count < 0xFFFF; ++k) {
            if (cs[k].addr >= insns) continue;
            VmEh e = {};
            e.try_start = code + t.start * 2;
            e.try_end = code + (t.start + t.count) * 2;
            e.handler = code + cs[k].addr * 2;
            e.filter = RVA_NONE;
            e.kind = VEH_CATCH;
            e.catch_type = cs[k].type_idx == DEX_NONE ? 0 : intern_type(L->m, L->img->mem, f, cs[k].type_idx);
            if (vm_add_eh(L->m, e) != VM_NONE) ++count;
        }
    }
    x->eh_count = (u16)count;
    if (!count) x->first_eh = 0;
}

// Class def `ci` of file f: methods, fields, then the type (ids predicted: types are added in class def order).
void load_class(Loader* L, DexFile* f, u32 ci, u32 tid, const u32* outer_of) {
    VmModule* m = L->m;
    const u8* mem = L->img->mem;
    const DexView v = view(mem, f);
    const u32 at = f->h.class_defs_off + ci * 32;
    const u32 class_idx = v.u32at(at), access = v.u32at(at + 4), super_idx = v.u32at(at + 8);
    const u32 class_data = v.u32at(at + 24), static_values = v.u32at(at + 28);
    VmType t = vm_type_init();
    t.name = intern_type(m, mem, f, class_idx);
    t.flags = access;
    t.base = super_idx != DEX_NONE ? intern_type(m, mem, f, super_idx) : 0;
    t.member = f->member;
    t.outer = outer_of ? outer_of[ci] : VM_NONE;
    t.first_method = m->method_count;
    t.first_field = m->field_count;
    if (class_data && class_data < v.n) {
        VmReader r = vr_make(v.d, v.n, class_data);
        const u32 nsf = vr_uleb32(&r), nif = vr_uleb32(&r), ndm = vr_uleb32(&r), nvm = vr_uleb32(&r);
        VmReader hr = hiddenapi_reader(v, f, ci);
        // Static values: positions of the encoded values (field data = the value's Rva).
        VmReader sv = vr_make(v.d, v.n, static_values ? static_values : v.n);
        u32 sv_left = static_values && static_values < v.n ? vr_uleb32(&sv) : 0;
        if (sv.bad) sv_left = 0;
        u32 idx = 0;
        const u64 nf = (u64)nsf + nif;
        for (u64 i = 0; i < nf && !r.bad && i < (1u << 20); ++i) {
            if (i == nsf) idx = 0;
            idx += vr_uleb32(&r);
            const u32 facc = vr_uleb32(&r);
            if (r.bad) break;
            const u32 hflags = hr.bad ? DEX_NONE : vr_uleb32(&hr);
            DexFieldId fid;
            if (!dex_field_id(mem, f, idx, &fid)) { warn(L, "dex: %s index %u out of range", "field", idx); continue; }
            VmField x = vm_field_init();
            x.type = tid;
            x.name = intern_str(m, mem, f, fid.name_idx);
            x.sig = intern_type(m, mem, f, fid.type_idx);
            x.flags = facc;
            if (i < nsf && sv_left) {
                x.data = f->base + (Rva)sv.pos;
                --sv_left;
                if (!dex_encoded_value_skip(&sv)) sv_left = 0;
            }
            const u32 id = vm_add_field(m, x);
            if (id == VM_NONE) continue;
            const DexFieldInfo info = { f->index, idx, ci, facc, hflags };
            const Key3 k = { t.name, x.name, x.sig };
            if (!put_at(L->arena, &L->dm->fields, &L->dm->field_count, &L->dm->field_cap, id, info, DexFieldInfo{ DEX_NONE, 0, 0, 0, DEX_NONE }) ||
                !put_at(L->arena, &L->b->field_keys, &L->b->field_key_count, &L->b->field_key_cap, id, k, Key3{}))
                continue;
            u32 old;
            const u64 key = key3(1, k.a, k.b, k.c);
            if (!hm_get(&L->b->fields, key, &old)) hm_put(&L->b->fields, key, id);
            ++t.field_count;
        }
        idx = 0;
        const u64 nm = (u64)ndm + nvm;
        for (u64 i = 0; i < nm && !r.bad && i < (1u << 20); ++i) {
            if (i == ndm) idx = 0;
            idx += vr_uleb32(&r);
            const u32 macc = vr_uleb32(&r);
            const u32 code_off = vr_uleb32(&r);
            if (r.bad) break;
            const u32 hflags = hr.bad ? DEX_NONE : vr_uleb32(&hr);
            DexMethodId mid;
            if (!dex_method_id(mem, f, idx, &mid)) { warn(L, "dex: %s index %u out of range", "method", idx); continue; }
            VmMethod x = vm_method_init();
            x.type = tid;
            x.name = intern_str(m, mem, f, mid.name_idx);
            x.sig = intern_proto(m, mem, f, mid.proto_idx);
            x.flags = macc;
            x.isa = ISA_DALVIK;
            DexMethodInfo info = { f->index, idx, ci, macc, 0, 0, 0, 0, 0, 0, hflags };
            if (code_off && v.has(code_off, 16)) {
                const u32 insns = v.u32at(code_off + 12);
                if (v.has(code_off + 16, (u64)insns * 2) && insns) {
                    info.code_off = code_off;
                    info.registers = v.u16at(code_off);
                    info.ins = v.u16at(code_off + 2);
                    info.outs = v.u16at(code_off + 4);
                    info.tries = v.u16at(code_off + 6);
                    info.debug_off = v.u32at(code_off + 8);
                    x.code = f->base + code_off + 16;
                    x.code_size = insns * 2;
                    x.locals = info.registers;
                    x.max_stack = info.outs;
                    if (info.tries) add_ehs(L, f, code_off, insns, x.code, &x);
                } else {
                    warn(L, "dex: %s code item at 0x%X out of range", "method", code_off);
                }
            } else if (code_off) {
                warn(L, "dex: %s code item at 0x%X out of range", "method", code_off);
            }
            const u32 id = vm_add_method(m, x);
            if (id == VM_NONE) continue;
            const Key3 k = { t.name, x.name, x.sig };
            DexMethodInfo none = {};
            none.file = DEX_NONE;
            none.hiddenapi = DEX_NONE;
            if (!put_at(L->arena, &L->dm->methods, &L->dm->method_count, &L->dm->method_cap, id, info, none) ||
                !put_at(L->arena, &L->b->method_keys, &L->b->method_key_count, &L->b->method_key_cap, id, k, Key3{}))
                continue;
            u32 old;
            const u64 key = key3(2, k.a, k.b, k.c);
            if (!hm_get(&L->b->methods, key, &old)) hm_put(&L->b->methods, key, id);
            ++t.method_count;
        }
        if (r.bad) warn(L, "dex: %s data of class def %u truncated", "class", ci);
    }
    if (vm_add_type(m, t) == VM_NONE) warn(L, "dex: %s table full at class def %u", "type", ci);
}

// Outer class of class def ci: dalvik.annotation.EnclosingClass (or the class of EnclosingMethod), else the
// javac "Outer$Inner" naming. Returns a string id of the outer's descriptor, 0 if none.
u32 outer_name(Loader* L, const DexFile* f, u32 ci, u32 name_sid) {
    struct Ctx { const u8* mem; const DexFile* f; char out[512]; };
    Ctx c = { L->img->mem, f, {} };
    dex_class_annotations(L->img->mem, f, ci, [](void* user, const DexAnnotation* a) {
        Ctx* c = (Ctx*)user;
        if (a->target_kind != 0 || c->out[0]) return;
        char t[64];
        dex_type_text(c->mem, c->f, a->type_idx, t, sizeof(t));
        if (strcmp(t, "Ldalvik/annotation/EnclosingClass;") && strcmp(t, "Ldalvik/annotation/EnclosingMethod;")) return;
        const char* p = strstr(a->text, "value=L");     // "value=Lcom/a/Outer;" or "value=Lcom/a/Outer;->m()V"
        if (!p) return;
        p += 6;
        const char* e = strchr(p, ';');
        if (!e || (u32)(e - p + 1) >= sizeof(c->out)) return;
        memcpy(c->out, p, (size_t)(e - p + 1));
        c->out[e - p + 1] = 0;
    }, &c, true);
    if (c.out[0]) return vm_intern(L->m, c.out);
    const char* nm = vm_str(L->m, name_sid);
    const char* dollar = strrchr(nm, '$');
    char name[512];
    if (!dollar || nm[0] != 'L' || dollar - nm + 2 > (int)sizeof(name)) return 0;
    const u32 len = (u32)(dollar - nm);
    memcpy(name, nm, len);
    name[len] = ';';
    name[len + 1] = 0;
    return vm_intern(L->m, name);
}

// A ref for an id that isn't defined in the module (deduplicated across the files of a bundle).
u32 get_ref(Loader* L, u8 kind, u32 owner, u32 name, u32 sig) {
    const u64 key = key3(16 + kind, owner, name, sig);
    u32 id;
    if (hm_get(&L->b->refs, key, &id)) return id;
    VmRef r = {};
    r.kind = kind;
    r.owner = owner;
    r.name = name;
    r.sig = sig;
    id = vm_add_ref(L->m, r);
    if (id != VM_NONE) hm_put(&L->b->refs, key, id);
    return id;
}

bool is_class_desc(const char* s) { return s[0] == 'L' && strchr(s, ';'); }

// type / method / field maps of one file.
bool resolve_file(Loader* L, DexFile* f) {
    VmModule* m = L->m;
    const u8* mem = L->img->mem;
    DexBuild* b = L->b;
    f->type_map = arena_push_array<u32>(L->arena, f->h.type_ids_size + 1);
    f->method_map = arena_push_array<u32>(L->arena, f->h.method_ids_size + 1);
    f->field_map = arena_push_array<u32>(L->arena, f->h.field_ids_size + 1);
    if (!f->type_map || !f->method_map || !f->field_map) return false;
    for (u32 i = 0; i < f->h.type_ids_size; ++i) {
        const u32 sid = intern_type(m, mem, f, i);
        u32 id;
        f->type_map[i] = DEX_NONE;
        if (!sid) continue;
        if (hm_get(&b->types, sid, &id)) { f->type_map[i] = id; continue; }
        if (!is_class_desc(vm_str(m, sid))) continue;       // primitives / arrays: no import slot
        const u32 r = get_ref(L, VREF_TYPE, 0, sid, 0);
        if (r != VM_NONE && r < DEX_REF) f->type_map[i] = DEX_REF | r;
    }
    for (u32 i = 0; i < f->h.method_ids_size; ++i) {
        DexMethodId id;
        f->method_map[i] = DEX_NONE;
        if (!dex_method_id(mem, f, i, &id)) continue;
        const u32 cls = intern_type(m, mem, f, id.class_idx), name = intern_str(m, mem, f, id.name_idx);
        const u32 sig = intern_proto(m, mem, f, id.proto_idx);
        u32 x;
        if (hm_get(&b->methods, key3(2, cls, name, sig), &x) && x < b->method_key_count && b->method_keys[x].a == cls &&
            b->method_keys[x].b == name && b->method_keys[x].c == sig) {
            f->method_map[i] = x;
            continue;
        }
        const u32 r = get_ref(L, VREF_METHOD, cls, name, sig);
        if (r != VM_NONE && r < DEX_REF) f->method_map[i] = DEX_REF | r;
    }
    for (u32 i = 0; i < f->h.field_ids_size; ++i) {
        DexFieldId id;
        f->field_map[i] = DEX_NONE;
        if (!dex_field_id(mem, f, i, &id)) continue;
        const u32 cls = intern_type(m, mem, f, id.class_idx), name = intern_str(m, mem, f, id.name_idx);
        const u32 sig = intern_type(m, mem, f, id.type_idx);
        u32 x;
        if (hm_get(&b->fields, key3(1, cls, name, sig), &x) && x < b->field_key_count && b->field_keys[x].a == cls &&
            b->field_keys[x].b == name && b->field_keys[x].c == sig) {
            f->field_map[i] = x;
            continue;
        }
        const u32 r = get_ref(L, VREF_FIELD, cls, name, sig);
        if (r != VM_NONE && r < DEX_REF) f->field_map[i] = DEX_REF | r;
    }
    return true;
}

// String literals: the strings const-string / const-string/jumbo load (the rest of string_ids are names and
// descriptors, which the Strings view should not drown in), plus String static field initial values.
void add_literals(Loader* L, const DexFile* f, u32 first_method, u32 end_method) {
    const u32 n = f->h.string_ids_size;
    if (!n) return;
    u8* seen = arena_push_array<u8>(L->arena, (n + 7) / 8);
    if (!seen) return;
    auto add = [&](u32 idx) {
        if (idx >= n || (seen[idx >> 3] & (1 << (idx & 7)))) return;
        seen[idx >> 3] |= (u8)(1 << (idx & 7));
        Rva rva;
        u32 len;
        if (dex_string(L->img->mem, f, idx, nullptr, &len, &rva, nullptr)) vm_add_string(L->m, VmString{ rva, len, VSE_MUTF8 });
    };
    const DexView v = view(L->img->mem, f);
    for (u32 mi = first_method; mi < end_method; ++mi) {
        const DexMethodInfo& info = L->dm->methods[mi];
        if (!info.code_off) continue;
        const u32 insns = v.u32at(info.code_off + 12);
        const u8* p = v.d + info.code_off + 16;
        for (u32 pc = 0; pc < insns;) {
            DexInsn in;
            if (!dex_insn_parse(p + pc * 2, (insns - pc) * 2, &in)) break;
            if (in.idx_kind == DI_STRING) add(in.index);
            pc += in.units;
        }
    }
    // String constants inside call_site_id items (e.g. StringConcatFactory recipes).
    for (u32 i = 0; i < f->call_site_count && i < 65536; ++i) {
        DexCallSite cs;
        if (!dex_call_site_parse(L->img->mem, f, i, &cs)) continue;
        for (u32 k = 0; k < cs.arg_count; ++k)
            if (cs.args[k].type == 0x17) add(cs.args[k].value);
    }
    // String-typed static values (VALUE_STRING in the classes' static_values arrays).
    for (u32 ci = 0; ci < f->class_count; ++ci) {
        const u32 sv = v.u32at(f->h.class_defs_off + ci * 32 + 28);
        if (!sv || sv >= v.n) continue;
        VmReader r = vr_make(v.d, v.n, sv);
        const u32 count = vr_uleb32(&r);
        for (u32 k = 0; k < count && k < 65536 && !r.bad; ++k) {
            const u64 at = r.pos;
            const u8 hdr = vr_u8(&r);
            if ((hdr & 0x1F) == 0x17 && !r.bad) {
                u32 idx = 0;
                for (u32 i = 0; i <= (u32)(hdr >> 5) && i < 4; ++i) idx |= (u32)vr_u8(&r) << (8 * i);
                if (!r.bad) add(idx);
                continue;
            }
            r.pos = at;
            if (!dex_encoded_value_skip(&r)) break;
        }
    }
}

// "~~D8{...}" / "~~R8{...}" marker string -> producer text.
void find_producer(Loader* L, const DexFile* f) {
    if (L->dm->producer[0]) return;
    const u32 n = f->h.string_ids_size;
    for (u32 k = 0; k < n && k < 16; ++k) {             // markers sort near the end ('~' = 0x7E)
        char s[256];
        dex_string_text(L->img->mem, f, n - 1 - k, s, sizeof(s));
        if (strncmp(s, "~~", 2) || s[3] != '8' || s[4] != '{') continue;
        auto field = [&](const char* key, char* out, u32 cap) {
            out[0] = 0;
            const char* p = strstr(s, key);
            if (!p) return;
            p += strlen(key);
            if (*p == '"') ++p;
            u32 i = 0;
            while (*p && *p != '"' && *p != ',' && *p != '}' && i + 1 < cap) out[i++] = *p++;
            out[i] = 0;
        };
        char ver[32], mode[32], api[16];
        field("\"version\":", ver, sizeof(ver));
        field("\"compilation-mode\":", mode, sizeof(mode));
        field("\"min-api\":", api, sizeof(api));
        // Several markers (D8 output of R8-built code, L8 desugared libraries): all of them, the dexer's first.
        char one[96];
        snprintf(one, sizeof(one), "%c8 %s (%s%s%s%s)", s[2], ver[0] ? ver : "?", mode, mode[0] && api[0] ? ", " : "",
                 api[0] ? "min-api " : "", api);
        char* p = L->dm->producer;
        const size_t used = strlen(p);
        if (s[2] == 'D' && used) {                       // D8 wrote this dex: first
            char rest[sizeof(L->dm->producer)];
            snprintf(rest, sizeof(rest), "%s", p);
            snprintf(p, sizeof(L->dm->producer), "%s; %s", one, rest);
        } else {
            snprintf(p + used, sizeof(L->dm->producer) - used, "%s%s", used ? "; " : "", one);
        }
        L->m->producer = L->dm->producer;
    }
}

// Entry of an apk bundle: onCreate of the launcher activity (resolving activity-alias targetActivity, else of the
// Application class) named by the manifest of the container the bundle came from (Image.file = the apk bytes).
void set_apk_entry(Loader* L) {
    Arena tmp;
    if (!L->img->file || !arena_init(&tmp, 1 * GiB)) return;
    ApkView v;
    char cls[300] = "", app_cls[300] = "";
    if (apk_view_from_bytes(L->img->file, L->img->file_size, &tmp, &v)) {
        struct C { char* out; };
        C c = { cls };
        apk_components(&v, [](void* user, const ApkComponent* x) {
            C* c = (C*)user;
            if (c->out[0] || strncmp(x->kind, "activity", 8) || !strstr(x->filters, "MAIN/LAUNCHER")) return;
            const char* tgt = !strcmp(x->kind, "activity-alias") ? strstr(x->extra, "target=") : nullptr;
            if (tgt) {
                tgt += 7;
                u32 n = 0;
                while (tgt[n] && tgt[n] != ' ' && n + 1 < 300) { c->out[n] = tgt[n]; ++n; }
                c->out[n] = 0;
            } else {
                snprintf(c->out, 300, "%s", x->name);
            }
        }, &c);
        if (v.have_manifest) {
            char pkg[256] = "";
            apk_package(&v, pkg, sizeof(pkg));
            for (u32 i = 0; i < v.manifest.node_count && !app_cls[0]; ++i) {
                char tag[32];
                if (v.manifest.nodes[i].kind != AXN_ELEMENT) continue;
                axml_pool_str(&v.manifest.pool, v.manifest.nodes[i].name, tag, sizeof(tag));
                if (strcmp(tag, "application")) continue;
                const AxmlAttr* nm = axml_find_attr(&v.manifest, i, "name");
                if (!nm) break;
                char raw[256] = "";
                if (nm->value.type == AXV_STRING) axml_pool_str(&v.manifest.pool, nm->value.data, raw, sizeof(raw));
                if (!raw[0]) break;
                if (raw[0] == '.' && pkg[0]) snprintf(app_cls, sizeof(app_cls), "%s%s", pkg, raw);
                else if (!strchr(raw, '.') && pkg[0]) snprintf(app_cls, sizeof(app_cls), "%s.%s", pkg, raw);
                else snprintf(app_cls, sizeof(app_cls), "%s", raw);
            }
        }
    }
    arena_free(&tmp);
    const char* cands[2] = { cls, app_cls };
    const u32 name = vm_intern(L->m, "onCreate");
    for (const char* cand : cands) {
        if (!cand[0]) continue;
        char desc[320];
        u32 k = 0;
        desc[k++] = 'L';
        for (const char* p = cand; *p && k + 2 < sizeof(desc); ++p) desc[k++] = *p == '.' ? '/' : *p;
        desc[k++] = ';';
        desc[k] = 0;
        const u32 sid = vm_intern(L->m, desc);
        for (u32 i = 0; i < L->b->method_key_count; ++i)
            if (L->b->method_keys[i].a == sid && L->b->method_keys[i].b == name && L->dm->methods[i].code_off) {
                L->m->entry_method = i;
                return;
            }
    }
}

bool dex_prefinish(VmModule* m, Image* img, Arena* arena) {
    DexModule* dm = (DexModule*)m->user;
    if (!dm || dm->magic != DEX_MODULE_MAGIC || !dm->build) return true;
    DexBuild* b = (DexBuild*)dm->build;
    bool ok = !b->prev_prefinish || b->prev_prefinish(m, img, arena);
    Loader L = { m, dm, b, img, arena, 0 };
    // Pass 1: class descriptors -> the type ids they will get (types are added in file / class def order).
    u32 next = m->type_count;
    for (u32 fi = 0; fi < dm->file_count; ++fi) {
        DexFile* f = &dm->files[fi];
        f->first_type = f->class_count ? next : VM_NONE;
        const DexView v = view(img->mem, f);
        for (u32 ci = 0; ci < f->class_count; ++ci, ++next) {
            const u32 sid = intern_type(m, img->mem, f, v.u32at(f->h.class_defs_off + ci * 32));
            u32 old;
            if (sid && !hm_get(&b->types, sid, &old)) hm_put(&b->types, sid, next);
        }
    }
    // Pass 2: members + types, outer classes resolved through the descriptor map.
    for (u32 fi = 0; fi < dm->file_count; ++fi) {
        DexFile* f = &dm->files[fi];
        u32* outer = f->class_count ? arena_push_array<u32>(arena, f->class_count) : nullptr;
        const DexView v = view(img->mem, f);
        for (u32 ci = 0; ci < f->class_count && outer; ++ci) {
            outer[ci] = VM_NONE;
            const u32 sid = intern_type(m, img->mem, f, v.u32at(f->h.class_defs_off + ci * 32));
            const u32 on = sid ? outer_name(&L, f, ci, sid) : 0;
            u32 tid;
            if (on && on != sid && hm_get(&b->types, on, &tid)) outer[ci] = tid;
        }
        const u32 first_method = dm->method_count;
        for (u32 ci = 0; ci < f->class_count; ++ci) load_class(&L, f, ci, f->first_type + ci, outer);
        add_literals(&L, f, first_method, dm->method_count);
        find_producer(&L, f);
    }
    // Pass 3: id maps (definitions anywhere in the bundle, else refs).
    for (u32 fi = 0; fi < dm->file_count; ++fi)
        if (!resolve_file(&L, &dm->files[fi])) ok = false;
    dm->resolved = ok;
    if (img->format == FMT_BUNDLE && m->entry_method == VM_NONE) set_apk_entry(&L);
    if (L.warned > 8) img_warn(img, "dex: %u more problems", L.warned - 8);
    return ok;
}

// Map list: call sites, method handles, hidden-api data.
void read_map(const DexView& v, DexFile* f) {
    const u32 off = f->h.map_off;
    if (!off || !v.has(off, 4)) return;
    const u32 n = v.u32at(off);
    for (u32 i = 0; i < n && i < 64 && v.has(off + 4 + i * 12, 12); ++i) {
        const u32 at = off + 4 + i * 12;
        const u16 type = v.u16at(at);
        const u32 size = v.u32at(at + 4), item = v.u32at(at + 8);
        if (type == DEX_TYPE_CALL_SITE_ID && v.has(item, (u64)size * 4)) { f->call_site_count = size; f->call_site_off = item; }
        if (type == DEX_TYPE_METHOD_HANDLE && v.has(item, (u64)size * 8)) { f->method_handle_count = size; f->method_handle_off = item; }
        if (type == DEX_TYPE_HIDDENAPI_CLASS_DATA && v.has(item, 4)) {
            const u32 sz = v.u32at(item);
            if (v.has(item, sz)) { f->hiddenapi_off = item; f->hiddenapi_size = sz; }
        }
    }
}

// Clamps a table to the container; warns when it was cut.
void clamp(VmLoadCtx* c, const DexView& v, u32* count, u32 off, u32 item, const char* what) {
    if (!*count) return;
    if (!v.has(off, (u64)*count * item)) {
        const u32 fit = off < v.n ? (v.n - off) / item : 0;
        vm_warn(c, "dex: %s table cut from %u to %u entries", what, *count, fit);
        *count = fit;
    }
}

bool dex_load(VmLoadCtx* c, Rva base, u32 size) {
    VmModule* m = c->mod;
    DexModule* dm = (DexModule*)m->user;
    if (!dm) {
        dm = arena_push_array<DexModule>(c->arena, 1);
        DexBuild* b = arena_push_array<DexBuild>(c->arena, 1);
        if (!dm || !b) return false;
        dm->magic = DEX_MODULE_MAGIC;
        dm->build = b;
        b->prev_prefinish = m->prefinish;
        b->prev_release = m->release;
        m->user = dm;
        m->prefinish = dex_prefinish;
        m->release = dex_release;
    } else if (dm->magic != DEX_MODULE_MAGIC || !dm->build) {
        vm_warn(c, "dex: module state taken by another format");
        return false;
    }
    const u8* d = c->img->mem + base;
    const DexView v = { d, size };
    u32 off = 0, loaded = 0;
    for (u32 guard = 0; off < size && guard < MAX_FILES; ++guard) {
        DexHeader h;
        char err[128];
        if (!dex_read_header(d, size, off, &h, err, sizeof(err))) {
            if (!loaded) { vm_warn(c, "dex: %s", err); return false; }
            vm_warn(c, "dex: %s", err);
            break;
        }
        if (h.header_size > size - off) { vm_warn(c, "dex: header size 0x%X past the end", h.header_size); return loaded > 0; }
        if (h.file_size > size - off) vm_warn(c, "dex: file_size %u larger than the file (%u)", h.file_size, size - off);
        DexFile f = {};
        f.base = base;
        f.size = size;
        f.member = c->member_index;
        f.index = dm->file_count;
        f.h = h;
        clamp(c, v, &f.h.string_ids_size, h.string_ids_off, 4, "string_ids");
        clamp(c, v, &f.h.type_ids_size, h.type_ids_off, 4, "type_ids");
        clamp(c, v, &f.h.proto_ids_size, h.proto_ids_off, 12, "proto_ids");
        clamp(c, v, &f.h.field_ids_size, h.field_ids_off, 8, "field_ids");
        clamp(c, v, &f.h.method_ids_size, h.method_ids_off, 8, "method_ids");
        clamp(c, v, &f.h.class_defs_size, h.class_defs_off, 32, "class_defs");
        f.class_count = f.h.class_defs_size;
        f.first_type = VM_NONE;
        read_map(v, &f);
        if (!apush(c->arena, &dm->files, &dm->file_count, &dm->file_cap, f)) return false;
        if (!m->version) m->version = h.version;
        ++loaded;
        if (h.version < 41 || h.header_size < 0x78 || !h.file_size || h.file_size > size - off) break;
        off += h.file_size;                             // 041: the next logical file of the container
    }
    return loaded > 0;
}

bool dex_bundle_member(const char* path) {
    // classes.dex, classes2.dex ... at the root of an apk (also any other root *.dex: some packers add more).
    if (!path || strchr(path, '/')) return false;
    const size_t n = strlen(path);
    return n > 4 && !_stricmp(path + n - 4, ".dex");
}

const VmFormatDesc s_dex = { "dex", FMT_DEX, ISA_DALVIK, VNS_JAVA, VFF_BUNDLE, dex_detect, dex_bundle_member, dex_load };
VM_FORMAT_REGISTER(s_dex);

}  // namespace
