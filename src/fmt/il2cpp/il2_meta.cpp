// global-metadata.dat reader (il2.h). The file is a header of (offset, size) section pairs followed by flat record
// arrays. The stored version (24, 27, 29, 31) does not tell every layout apart (24.0 / 24.1 / 24.2 / 24.4 differ in
// record fields), so each version maps to candidate layouts and the first one whose header size, section sizes and
// cross-references all validate is used. Field lists are tables keyed by layout version (version * 10), from the
// libil2cpp headers of each Unity release: no per-version branches in the decoder.
#include "fmt/il2cpp/il2.h"
#include <stddef.h>
#include <stdio.h>
#include <string.h>

namespace {

constexpr u16 ANY = 0xFFFF;
constexpr u16 SKIP = 0xFFFF;

struct SecSpec { u16 min, max; };

// Header sections in file order (Il2Sec), with the layout versions that have them.
const SecSpec k_secs[IL2S_COUNT] = {
    { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY },
    { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY },
    { 0, ANY }, { 0, ANY },
    { 0, 241 },                 // rgctxEntries
    { 0, ANY }, { 0, ANY },     // images, assemblies
    { 0, 245 }, { 0, 245 },     // metadataUsageLists / Pairs
    { 0, ANY }, { 0, ANY },     // fieldRefs, referencedAssemblies
    { 0, 272 }, { 0, 272 },     // attributesInfo, attributeTypes
    { 290, ANY }, { 290, ANY }, // attributeData, attributeDataRange
    { 0, ANY }, { 0, ANY }, { 0, ANY },     // unresolved virtual call types / ranges, WinRT type names
    { 270, ANY },               // windowsRuntimeStrings
    { 0, ANY },                 // exportedTypeDefinitions
};

struct FieldSpec {
    u16 out;                    // offsetof in the decoded record, SKIP = not kept
    u8 size;                    // 2 or 4 (8 for the public key token)
    u16 min, max;               // layout versions that have the field
};

#define F(T, m) (u16)offsetof(T, m)

const FieldSpec k_typedef[] = {
    { F(Il2TypeDef, name), 4, 0, ANY }, { F(Il2TypeDef, ns), 4, 0, ANY },
    { SKIP, 4, 0, 240 },                            // customAttributeIndex
    { F(Il2TypeDef, byval_type), 4, 0, ANY },
    { SKIP, 4, 0, 245 },                            // byrefTypeIndex
    { F(Il2TypeDef, declaring), 4, 0, ANY }, { F(Il2TypeDef, parent), 4, 0, ANY }, { F(Il2TypeDef, element), 4, 0, ANY },
    { SKIP, 4, 0, 241 }, { SKIP, 4, 0, 241 },       // rgctxStartIndex, rgctxCount
    { F(Il2TypeDef, generic_container), 4, 0, ANY }, { F(Il2TypeDef, flags), 4, 0, ANY },
    { F(Il2TypeDef, field_start), 4, 0, ANY }, { F(Il2TypeDef, method_start), 4, 0, ANY },
    { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY },       // eventStart, propertyStart
    { F(Il2TypeDef, nested_start), 4, 0, ANY },
    { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY },  // interfacesStart, vtableStart, interfaceOffsetsStart
    { F(Il2TypeDef, method_count), 2, 0, ANY }, { SKIP, 2, 0, ANY },  // property_count
    { F(Il2TypeDef, field_count), 2, 0, ANY }, { SKIP, 2, 0, ANY },   // event_count
    { F(Il2TypeDef, nested_count), 2, 0, ANY }, { F(Il2TypeDef, vtable_count), 2, 0, ANY },
    { SKIP, 2, 0, ANY }, { SKIP, 2, 0, ANY },       // interfaces_count, interface_offsets_count
    { F(Il2TypeDef, bitfield), 4, 0, ANY }, { F(Il2TypeDef, token), 4, 0, ANY },
};

const FieldSpec k_method[] = {
    { F(Il2Method, name), 4, 0, ANY }, { F(Il2Method, declaring), 4, 0, ANY }, { F(Il2Method, ret_type), 4, 0, ANY },
    { SKIP, 4, 310, ANY },                          // returnParameterToken
    { F(Il2Method, param_start), 4, 0, ANY },
    { SKIP, 4, 0, 240 },                            // customAttributeIndex
    { F(Il2Method, generic_container), 4, 0, ANY },
    { F(Il2Method, method_index), 4, 0, 241 },
    { SKIP, 4, 0, 241 }, { SKIP, 4, 0, 241 }, { SKIP, 4, 0, 241 }, { SKIP, 4, 0, 241 },  // invoker, delegateWrapper, rgctx
    { F(Il2Method, token), 4, 0, ANY },
    { F(Il2Method, flags), 2, 0, ANY }, { F(Il2Method, iflags), 2, 0, ANY }, { F(Il2Method, slot), 2, 0, ANY },
    { F(Il2Method, param_count), 2, 0, ANY },
};

const FieldSpec k_param[] = {
    { F(Il2Param, name), 4, 0, ANY }, { F(Il2Param, token), 4, 0, ANY }, { SKIP, 4, 0, 240 }, { F(Il2Param, type), 4, 0, ANY },
};

const FieldSpec k_field[] = {
    { F(Il2Field, name), 4, 0, ANY }, { F(Il2Field, type), 4, 0, ANY }, { SKIP, 4, 0, 240 }, { F(Il2Field, token), 4, 0, ANY },
};

const FieldSpec k_image[] = {
    { F(Il2ImageDef, name), 4, 0, ANY }, { F(Il2ImageDef, assembly), 4, 0, ANY }, { F(Il2ImageDef, type_start), 4, 0, ANY },
    { F(Il2ImageDef, type_count), 4, 0, ANY }, { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY },   // exported types
    { F(Il2ImageDef, entry_point), 4, 0, ANY }, { F(Il2ImageDef, token), 4, 0, ANY },
    { SKIP, 4, 241, ANY }, { SKIP, 4, 241, ANY },   // customAttributeStart / Count
};

struct AsmDef { i32 image; };
const FieldSpec k_assembly[] = {
    { F(AsmDef, image), 4, 0, ANY }, { SKIP, 4, 0, ANY },               // token (24.1+) / customAttributeIndex (24.0)
    { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY },                           // referencedAssemblyStart / Count
    { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY }, { SKIP, 4, 0, 243 },      // aname: name, culture, hashValueIndex
    { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY },  // publicKey, hash_alg / len, flags
    { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY },  // major, minor, build, revision
    { SKIP, 8, 0, ANY },                                                // public_key_token
};

const FieldSpec k_strlit[] = { { F(Il2StrLit, len), 4, 0, ANY }, { F(Il2StrLit, data), 4, 0, ANY } };
const FieldSpec k_field_ref[] = { { F(Il2FieldRef, type), 4, 0, ANY }, { F(Il2FieldRef, field), 4, 0, ANY } };
const FieldSpec k_usage_pair[] = { { F(Il2UsagePair, dest), 4, 0, ANY }, { F(Il2UsagePair, src), 4, 0, ANY } };
const FieldSpec k_usage_list[] = { { F(Il2UsageList, start), 4, 0, ANY }, { F(Il2UsageList, count), 4, 0, ANY } };
const FieldSpec k_gparam[] = {
    { F(Il2GenericParam, owner), 4, 0, ANY }, { F(Il2GenericParam, name), 4, 0, ANY }, { F(Il2GenericParam, cstart), 2, 0, ANY },
    { F(Il2GenericParam, ccount), 2, 0, ANY }, { F(Il2GenericParam, num), 2, 0, ANY }, { F(Il2GenericParam, flags), 2, 0, ANY },
};
#undef F

inline bool has(u16 ver, u16 min, u16 max) { return ver >= min && ver <= max; }

u32 rec_size(const FieldSpec* s, u32 n, u16 ver) {
    u32 size = 0;
    for (u32 i = 0; i < n; ++i)
        if (has(ver, s[i].min, s[i].max)) size += s[i].size;
    return size;
}

// Decodes `count` records of section `sec` into `out` (records of `out_size` bytes, initialized to `init` first so
// absent signed fields read -1 where the init record says so).
bool decode(const Il2Meta* m, u32 sec, const FieldSpec* s, u32 n, u16 ver, void* out, u32 out_size, u32 count, const void* init) {
    const u32 rs = rec_size(s, n, ver);
    const u8* p = m->data + m->sec_off[sec];
    for (u32 r = 0; r < count; ++r, p += rs) {
        u8* o = (u8*)out + (u64)r * out_size;
        memcpy(o, init, out_size);
        const u8* q = p;
        for (u32 i = 0; i < n; ++i) {
            if (!has(ver, s[i].min, s[i].max)) continue;
            if (s[i].out != SKIP) memcpy(o + s[i].out, q, s[i].size);
            q += s[i].size;
        }
    }
    return true;
}

u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }

// Candidate layouts per stored version, most likely first is not required: the first that validates wins, and the
// candidates differ in sizes the validation sees.
u32 candidates(u32 raw, u16* out) {
    switch (raw) {
    case 24: out[0] = 240; out[1] = 241; out[2] = 242; out[3] = 244; return 4;
    case 27: out[0] = 270; return 1;
    case 29: out[0] = 290; return 1;
    case 31: out[0] = 310; return 1;
    default: return 0;
    }
}

struct Layout {
    u32 off[IL2S_COUNT], size[IL2S_COUNT];
    u32 header;
};

bool read_header(const u8* d, u64 size, u16 ver, Layout* l) {
    u32 pos = 8;
    for (u32 s = 0; s < IL2S_COUNT; ++s) {
        l->off[s] = l->size[s] = 0;
        if (!has(ver, k_secs[s].min, k_secs[s].max)) continue;
        if (pos + 8 > size) return false;
        l->off[s] = rd32(d + pos);
        l->size[s] = rd32(d + pos + 4);
        pos += 8;
    }
    l->header = pos;
    return true;
}

struct Counts { u32 types, methods, params, fields, images, assemblies; };

// Does the layout for `ver` describe this file? Header size, sections inside the file, record sizes dividing the
// section sizes, one assembly per image, and image / type ranges inside their tables.
bool validate(const u8* d, u64 size, u16 ver, Layout* l, Counts* c) {
    if (!read_header(d, size, ver, l)) return false;
    if (l->off[IL2S_STRLIT] != l->header) return false;     // data starts right after the header
    for (u32 s = 0; s < IL2S_COUNT; ++s)
        if (l->size[s] && ((u64)l->off[s] + l->size[s] > size || (i32)l->size[s] < 0)) return false;
    struct Rec { u32 sec; u32 rs; u32* count; } recs[] = {
        { IL2S_TYPEDEFS, rec_size(k_typedef, ARRAY_COUNT(k_typedef), ver), &c->types },
        { IL2S_METHODS, rec_size(k_method, ARRAY_COUNT(k_method), ver), &c->methods },
        { IL2S_PARAMS, rec_size(k_param, ARRAY_COUNT(k_param), ver), &c->params },
        { IL2S_FIELDS, rec_size(k_field, ARRAY_COUNT(k_field), ver), &c->fields },
        { IL2S_IMAGES, rec_size(k_image, ARRAY_COUNT(k_image), ver), &c->images },
        { IL2S_ASSEMBLIES, rec_size(k_assembly, ARRAY_COUNT(k_assembly), ver), &c->assemblies },
    };
    for (const Rec& r : recs) {
        if (l->size[r.sec] % r.rs) return false;
        *r.count = l->size[r.sec] / r.rs;
    }
    if (!c->images || c->images != c->assemblies) return false;
    // image type ranges and typedef member ranges (sampled: the first / last records and a stride through the rest)
    const u32 irs = rec_size(k_image, ARRAY_COUNT(k_image), ver);
    for (u32 i = 0; i < c->images; ++i) {
        const u8* p = d + l->off[IL2S_IMAGES] + (u64)i * irs;
        const i32 start = (i32)rd32(p + 8);
        const u32 count = rd32(p + 12);
        if (start < 0 || (u64)(u32)start + count > c->types) return false;
    }
    const u32 trs = rec_size(k_typedef, ARRAY_COUNT(k_typedef), ver);
    Il2TypeDef td;
    const u32 step = c->types > 256 ? c->types / 256 : 1;
    for (u32 i = 0; i < c->types; i += step) {
        static const Il2TypeDef init = {};
        Il2Meta tmp = {};
        tmp.data = d;
        tmp.sec_off[IL2S_TYPEDEFS] = l->off[IL2S_TYPEDEFS] + i * trs;
        decode(&tmp, IL2S_TYPEDEFS, k_typedef, ARRAY_COUNT(k_typedef), ver, &td, sizeof(td), 1, &init);
        if (td.method_count && (td.method_start < 0 || (u64)(u32)td.method_start + td.method_count > c->methods)) return false;
        if (td.field_count && (td.field_start < 0 || (u64)(u32)td.field_start + td.field_count > c->fields)) return false;
        if (l->size[IL2S_STRING] && td.name >= l->size[IL2S_STRING]) return false;
    }
    return true;
}

template <class T> T* table(Il2Meta* m, Arena* a, u32 sec, const FieldSpec* s, u32 n, u16 ver, u32* count, const T& init) {
    const u32 rs = rec_size(s, n, ver);
    *count = rs ? m->sec_size[sec] / rs : 0;
    if (!*count) return nullptr;
    T* out = arena_push_array<T>(a, *count);
    if (!out) { *count = 0; return nullptr; }
    decode(m, sec, s, n, ver, out, sizeof(T), *count, &init);
    return out;
}

void warn(Il2Meta* m, const char* text) {
    const size_t n = strlen(m->warnings);
    snprintf(m->warnings + n, sizeof(m->warnings) - n, "%s%s", n ? "; " : "", text);
}

}  // namespace

const char* il2_ver_text(u16 ver, char* buf, u32 cap) {
    if (ver % 10) snprintf(buf, cap, "%u.%u", ver / 10, ver % 10);
    else snprintf(buf, cap, "%u", ver / 10);
    return buf;
}

bool il2_meta_parse(Il2Meta* m, Arena* arena, const u8* data, u64 size, char* err, u32 err_cap) {
    *m = {};
    m->data = data;
    m->size = size;
    if (!data || size < 16) { snprintf(err, err_cap, "metadata file too small"); return false; }
    if (size > 0x7FFFFFFFu) { snprintf(err, err_cap, "metadata file too large (%llu bytes)", (unsigned long long)size); return false; }
    const u32 magic = rd32(data);
    if (magic != IL2_SANITY) {
        snprintf(err, err_cap, "global-metadata.dat has no IL2CPP magic (%08X instead of FAB11BAF): encrypted or modified", magic);
        return false;
    }
    m->raw_version = rd32(data + 4);
    u16 cand[8];
    const u32 nc = candidates(m->raw_version, cand);
    if (!nc) {
        snprintf(err, err_cap, "unsupported IL2CPP metadata version %d (supported: 24, 27, 29, 31)", (i32)m->raw_version);
        return false;
    }
    Layout l = {};
    Counts c = {};
    u16 ver = 0;
    for (u32 i = 0; i < nc && !ver; ++i)
        if (validate(data, size, cand[i], &l, &c)) ver = cand[i];
    if (!ver) {
        snprintf(err, err_cap, "IL2CPP metadata version %u: no known layout matches (scrambled header or record fields?)",
                 m->raw_version);
        return false;
    }
    m->ver = ver;
    memcpy(m->sec_off, l.off, sizeof(l.off));
    memcpy(m->sec_size, l.size, sizeof(l.size));

    static const Il2TypeDef td_init = { 0, 0, -1, -1, -1, -1, -1, 0, -1, -1, -1, 0, 0, 0, 0, 0, 0, 0, ~0u };
    static const Il2Method m_init = { 0, -1, -1, -1, -1, -1, 0, 0, 0, 0, 0 };
    static const Il2Param p_init = { 0, 0, -1 };
    static const Il2Field f_init = { 0, -1, 0 };
    static const Il2ImageDef i_init = { 0, -1, 0, 0, -1, 0 };
    static const Il2StrLit s_init = {};
    static const Il2FieldRef r_init = { -1, -1 };
    static const Il2UsagePair up_init = {};
    static const Il2UsageList ul_init = {};
    static const Il2GenericParam g_init = { -1, 0, 0, 0, 0, 0 };
    m->types = table(m, arena, IL2S_TYPEDEFS, k_typedef, ARRAY_COUNT(k_typedef), ver, &m->type_count, td_init);
    m->methods = table(m, arena, IL2S_METHODS, k_method, ARRAY_COUNT(k_method), ver, &m->method_count, m_init);
    m->params = table(m, arena, IL2S_PARAMS, k_param, ARRAY_COUNT(k_param), ver, &m->param_count, p_init);
    m->fields = table(m, arena, IL2S_FIELDS, k_field, ARRAY_COUNT(k_field), ver, &m->field_count, f_init);
    m->images = table(m, arena, IL2S_IMAGES, k_image, ARRAY_COUNT(k_image), ver, &m->image_count, i_init);
    m->strlits = table(m, arena, IL2S_STRLIT, k_strlit, ARRAY_COUNT(k_strlit), ver, &m->strlit_count, s_init);
    m->field_refs = table(m, arena, IL2S_FIELD_REFS, k_field_ref, ARRAY_COUNT(k_field_ref), ver, &m->field_ref_count, r_init);
    m->usage_pairs = table(m, arena, IL2S_USAGE_PAIRS, k_usage_pair, ARRAY_COUNT(k_usage_pair), ver, &m->usage_pair_count, up_init);
    m->usage_lists = table(m, arena, IL2S_USAGE_LISTS, k_usage_list, ARRAY_COUNT(k_usage_list), ver, &m->usage_list_count, ul_init);
    m->gparams = table(m, arena, IL2S_GENERIC_PARAMS, k_gparam, ARRAY_COUNT(k_gparam), ver, &m->gparam_count, g_init);
    m->nested_count = m->sec_size[IL2S_NESTED] / 4;
    if (m->nested_count) {
        m->nested = arena_push_array<i32>(arena, m->nested_count);
        if (m->nested) memcpy(m->nested, data + m->sec_off[IL2S_NESTED], (size_t)m->nested_count * 4);
        else m->nested_count = 0;
    }
    if ((m->type_count && !m->types) || (m->method_count && !m->methods)) {
        snprintf(err, err_cap, "out of memory reading the IL2CPP metadata");
        return false;
    }
    // Owning image of each type, declaring type of nested types.
    u32 bad = 0;
    for (u32 i = 0; i < m->image_count; ++i) {
        const Il2ImageDef& im = m->images[i];
        for (u32 t = 0; t < im.type_count; ++t) m->types[(u32)im.type_start + t].image = i;   // ranges validated
    }
    for (u32 t = 0; t < m->type_count; ++t) {
        const Il2TypeDef& td = m->types[t];
        if (!td.nested_count) continue;
        if (td.nested_start < 0 || (u64)(u32)td.nested_start + td.nested_count > m->nested_count) { ++bad; continue; }
        for (u32 k = 0; k < td.nested_count; ++k) {
            const i32 n = m->nested[(u32)td.nested_start + k];
            if (n >= 0 && (u32)n < m->type_count && (u32)n != t && m->types[n].outer == ~0u) m->types[n].outer = t;
            else ++bad;
        }
    }
    // Cycles in the nesting would loop name building: drop links that lead back to the start (bounded walk).
    for (u32 t = 0; t < m->type_count; ++t) {
        u32 o = m->types[t].outer;
        for (u32 depth = 0; o != ~0u && depth < 64; ++depth) {
            if (o == t || depth == 63) { m->types[t].outer = ~0u; ++bad; break; }
            o = m->types[o].outer;
        }
    }
    if (bad) {
        char w[96];
        snprintf(w, sizeof(w), "%u bad nested-type links", bad);
        warn(m, w);
    }
    return true;
}

const char* il2_meta_str(const Il2Meta* m, u32 off) {
    const u32 size = m->sec_size[IL2S_STRING];
    if (off >= size) return "";
    const char* p = (const char*)m->data + m->sec_off[IL2S_STRING] + off;
    return memchr(p, 0, size - off) ? p : "";
}

bool il2_meta_literal(const Il2Meta* m, u32 index, const char** text, u32* len) {
    if (index >= m->strlit_count) return false;
    const Il2StrLit& s = m->strlits[index];
    const u32 size = m->sec_size[IL2S_STRLIT_DATA];
    if (s.data < 0 || (u64)(u32)s.data + s.len > size) return false;
    *text = (const char*)m->data + m->sec_off[IL2S_STRLIT_DATA] + (u32)s.data;
    *len = s.len;
    return true;
}
