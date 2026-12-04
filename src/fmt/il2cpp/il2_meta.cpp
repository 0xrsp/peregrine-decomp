// global-metadata.dat reader (il2.h). The file is a header of section descriptors followed by flat record arrays:
// (offset, size) pairs up to version 35, (offset, size, count) triples from 38. The stored version does not tell every
// layout apart (24.0 / 24.1 / 24.2 / 24.4 differ in record fields), so each version maps to candidate layouts and the
// first one whose header size, section sizes and cross-references all validate is used. From 38 on, some index fields
// are 1, 2 or 4 bytes wide depending on the size of the table they index (TypeIndex, TypeDefinitionIndex,
// GenericContainerIndex; ParameterIndex from 39); a narrow index stores -1 as all ones.
// Field lists are tables keyed by layout version (version * 10), from the libil2cpp headers of each Unity release and
// the published descriptions of the 35+ layouts: no per-version branches in the decoder.
#include "fmt/il2cpp/il2.h"
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u16 ANY = 0xFFFF;
constexpr u16 SKIP = 0xFFFF;

// Variable-width index fields (38+): the size comes from Il2Meta.isz.
enum : u8 { SZ_TI = 0xF0, SZ_TDI = 0xF1, SZ_GCI = 0xF2, SZ_PI = 0xF3 };

struct SecSpec { u16 min, max; };

// Header sections in file order (Il2Sec), with the layout versions that have them.
const SecSpec k_secs[IL2S_COUNT] = {
    { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY },
    { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY }, { 0, ANY },
    { 0, ANY }, { 0, ANY },
    { 0, 241 },                 // rgctxEntries
    { 0, ANY }, { 0, ANY },     // images, assemblies
    { 190, 245 }, { 190, 245 }, // metadataUsageLists / Pairs (v19..24.5)
    { 190, ANY }, { 200, ANY }, // fieldRefs (v19+), referencedAssemblies (v20+)
    { 210, 272 }, { 210, 272 }, // attributesInfo, attributeTypes (v21..27.2)
    { 290, ANY }, { 290, ANY }, // attributeData, attributeDataRange (v29+)
    { 220, ANY }, { 220, ANY }, { 230, ANY },   // unresolved virtual call types / ranges (v22+), WinRT type names (v23+)
    { 270, ANY },               // windowsRuntimeStrings (v27+)
    { 240, ANY },               // exportedTypeDefinitions (v24+)
};

struct FieldSpec {
    u16 out;                    // offsetof in the decoded record, SKIP = not kept
    u8 size;                    // 2, 4, 8, or SZ_* (a variable index, decoded into an i32)
    u16 min, max;               // layout versions that have the field
};

#define F(T, m) (u16)offsetof(T, m)

const FieldSpec k_typedef[] = {
    { F(Il2TypeDef, name), 4, 0, ANY }, { F(Il2TypeDef, ns), 4, 0, ANY },
    { SKIP, 4, 210, 240 },                          // customAttributeIndex (v21..24.0)
    { F(Il2TypeDef, byval_type), SZ_TI, 0, ANY },
    { SKIP, SZ_TI, 0, 245 },                        // byrefTypeIndex
    { F(Il2TypeDef, declaring), SZ_TI, 0, ANY }, { F(Il2TypeDef, parent), SZ_TI, 0, ANY },
    { F(Il2TypeDef, element), SZ_TI, 0, 310 },
    { SKIP, 4, 0, 241 }, { SKIP, 4, 0, 241 },       // rgctxStartIndex, rgctxCount
    { F(Il2TypeDef, generic_container), SZ_GCI, 0, ANY }, { F(Il2TypeDef, flags), 4, 0, ANY },
    { F(Il2TypeDef, field_start), 4, 0, ANY }, { F(Il2TypeDef, method_start), 4, 0, ANY },
    { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY },       // eventStart, propertyStart
    { F(Il2TypeDef, nested_start), 4, 0, ANY },
    { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY },  // interfacesStart, vtableStart, interfaceOffsetsStart
    { F(Il2TypeDef, method_count), 2, 0, ANY }, { SKIP, 2, 0, ANY },  // property_count
    { F(Il2TypeDef, field_count), 2, 0, ANY }, { SKIP, 2, 0, ANY },   // event_count
    { F(Il2TypeDef, nested_count), 2, 0, ANY }, { F(Il2TypeDef, vtable_count), 2, 0, ANY },
    { SKIP, 2, 0, ANY }, { SKIP, 2, 0, ANY },       // interfaces_count, interface_offsets_count
    { F(Il2TypeDef, bitfield), 4, 0, ANY }, { F(Il2TypeDef, token), 4, 190, ANY },
};

const FieldSpec k_method[] = {
    { F(Il2Method, name), 4, 0, ANY }, { F(Il2Method, declaring), SZ_TDI, 0, ANY }, { F(Il2Method, ret_type), SZ_TI, 0, ANY },
    { SKIP, 4, 310, ANY },                          // returnParameterToken
    { F(Il2Method, param_start), SZ_PI, 0, ANY },
    { SKIP, 4, 210, 240 },                          // customAttributeIndex (v21..24.0)
    { F(Il2Method, generic_container), SZ_GCI, 0, ANY },
    { F(Il2Method, method_index), 4, 0, 241 },
    { SKIP, 4, 0, 241 }, { SKIP, 4, 0, 241 }, { SKIP, 4, 0, 241 }, { SKIP, 4, 0, 241 },  // invoker, delegateWrapper, rgctx
    { F(Il2Method, token), 4, 190, ANY },
    { F(Il2Method, flags), 2, 0, ANY }, { F(Il2Method, iflags), 2, 0, ANY }, { F(Il2Method, slot), 2, 0, ANY },
    { F(Il2Method, param_count), 2, 0, ANY },
};

const FieldSpec k_param[] = {
    { F(Il2Param, name), 4, 0, ANY }, { F(Il2Param, token), 4, 190, ANY }, { SKIP, 4, 210, 240 }, { F(Il2Param, type), SZ_TI, 0, ANY },
};

const FieldSpec k_field[] = {
    { F(Il2Field, name), 4, 0, ANY }, { F(Il2Field, type), SZ_TI, 0, ANY }, { SKIP, 4, 210, 240 }, { F(Il2Field, token), 4, 190, ANY },
};

const FieldSpec k_image[] = {
    { F(Il2ImageDef, name), 4, 0, ANY }, { F(Il2ImageDef, assembly), 4, 0, ANY }, { F(Il2ImageDef, type_start), SZ_TDI, 0, ANY },
    { F(Il2ImageDef, type_count), 4, 0, ANY }, { SKIP, SZ_TDI, 240, ANY }, { SKIP, 4, 240, ANY },   // exported types (v24+)
    { F(Il2ImageDef, entry_point), 4, 0, ANY }, { F(Il2ImageDef, token), 4, 190, ANY },
    { SKIP, 4, 241, ANY }, { SKIP, 4, 241, ANY },   // customAttributeStart / Count
};

struct AsmDef { i32 image; };
const FieldSpec k_assembly[] = {
    { F(AsmDef, image), 4, 0, ANY }, { SKIP, 4, 210, ANY },             // token (24.1+) / customAttributeIndex (21..24.0)
    { SKIP, 4, 380, ANY },                                              // moduleToken
    { SKIP, 4, 200, ANY }, { SKIP, 4, 200, ANY },                       // referencedAssemblyStart / Count (v20+)
    { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY }, { SKIP, 4, 0, 243 },      // aname: name, culture, hashValueIndex
    { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY },  // publicKey, hash_alg / len, flags
    { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY }, { SKIP, 4, 0, ANY },  // major, minor, build, revision
    { SKIP, 8, 0, ANY },                                                // public_key_token
};

// 35+: no length; a literal ends where the next one starts (the table has one extra end entry).
const FieldSpec k_strlit[] = { { F(Il2StrLit, len), 4, 0, 310 }, { F(Il2StrLit, data), 4, 0, ANY } };
const FieldSpec k_field_ref[] = { { F(Il2FieldRef, type), SZ_TI, 0, ANY }, { F(Il2FieldRef, field), 4, 0, ANY } };
const FieldSpec k_usage_pair[] = { { F(Il2UsagePair, dest), 4, 0, ANY }, { F(Il2UsagePair, src), 4, 0, ANY } };
const FieldSpec k_usage_list[] = { { F(Il2UsageList, start), 4, 0, ANY }, { F(Il2UsageList, count), 4, 0, ANY } };
const FieldSpec k_gparam[] = {
    { F(Il2GenericParam, owner), SZ_GCI, 0, ANY }, { F(Il2GenericParam, name), 4, 0, ANY }, { F(Il2GenericParam, cstart), 2, 0, ANY },
    { F(Il2GenericParam, ccount), 2, 0, ANY }, { F(Il2GenericParam, num), 2, 0, ANY }, { F(Il2GenericParam, flags), 2, 0, ANY },
};
const FieldSpec k_field_defval[] = {
    { F(Il2FieldDefVal, field), 4, 0, ANY }, { F(Il2FieldDefVal, type), SZ_TI, 0, ANY }, { F(Il2FieldDefVal, data), 4, 0, ANY },
};
#undef F

inline bool has(u16 ver, u16 min, u16 max) { return ver >= min && ver <= max; }

struct Layout {
    u16 ver;
    u8 isz[4];                  // TypeIndex, TypeDefinitionIndex, GenericContainerIndex, ParameterIndex widths
    u32 off[IL2S_COUNT], size[IL2S_COUNT], count[IL2S_COUNT];
    u32 header;
};

inline u32 fsize(const FieldSpec& f, const Layout& l) { return f.size >= SZ_TI ? l.isz[f.size - SZ_TI] : f.size; }

u32 rec_size(const FieldSpec* s, u32 n, const Layout& l) {
    u32 size = 0;
    for (u32 i = 0; i < n; ++i)
        if (has(l.ver, s[i].min, s[i].max)) size += fsize(s[i], l);
    return size;
}

// Decodes `count` records starting at `p` into `out` (records of `out_size` bytes, initialized from `init` so absent
// fields keep their defaults). Variable indices become i32 (all ones = -1).
void decode(const u8* p, const FieldSpec* s, u32 n, const Layout& l, void* out, u32 out_size, u32 count, const void* init) {
    const u32 rs = rec_size(s, n, l);
    for (u32 r = 0; r < count; ++r, p += rs) {
        u8* o = (u8*)out + (u64)r * out_size;
        memcpy(o, init, out_size);
        const u8* q = p;
        for (u32 i = 0; i < n; ++i) {
            if (!has(l.ver, s[i].min, s[i].max)) continue;
            const u32 sz = fsize(s[i], l);
            if (s[i].out != SKIP) {
                if (s[i].size >= SZ_TI) {
                    u32 v = 0;
                    memcpy(&v, q, sz);
                    const i32 x = sz < 4 && v == (1u << (8 * sz)) - 1 ? -1 : (i32)v;
                    memcpy(o + s[i].out, &x, 4);
                } else {
                    memcpy(o + s[i].out, q, sz);
                }
            }
            q += sz;
        }
    }
}

u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }

u32 candidates(u32 raw, u16* out) {
    if (raw >= 104 && raw <= 120) {
        out[0] = (u16)(raw * 10);
        out[1] = (u16)(raw * 10 + 1);
        return 2;
    }
    switch (raw) {
    case 16: out[0] = 160; return 1;
    case 19: out[0] = 190; return 1;
    case 20: out[0] = 200; return 1;
    case 21: out[0] = 210; return 1;
    case 22: out[0] = 220; return 1;
    case 23: out[0] = 230; return 1;
    case 24: out[0] = 240; out[1] = 241; out[2] = 242; out[3] = 244; return 4;
    case 27: out[0] = 270; return 1;
    case 29: out[0] = 290; return 1;
    case 31: out[0] = 310; return 1;
    case 35: out[0] = 350; return 1;
    case 38: out[0] = 380; return 1;
    case 39: out[0] = 390; return 1;
    default: return 0;
    }
}

u8 index_size(u32 count) { return count <= 0xFF ? 1 : count <= 0xFFFF ? 2 : 4; }

bool read_header(const u8* d, u64 size, Layout* l) {
    const u32 desc = l->ver >= 380 ? 12 : 8;
    u32 pos = 8;
    for (u32 s = 0; s < IL2S_COUNT; ++s) {
        l->off[s] = l->size[s] = l->count[s] = 0;
        if (!has(l->ver, k_secs[s].min, k_secs[s].max)) continue;
        if (pos + desc > size) return false;
        l->off[s] = rd32(d + pos);
        l->size[s] = rd32(d + pos + 4);
        if (desc == 12) l->count[s] = rd32(d + pos + 8);
        pos += desc;
    }
    l->header = pos;
    // Unity 6.x (104+): allow 1..8 extra trailing 12-byte section descriptors before the first section's bytes.
    if (l->ver >= 1040 && (l->ver % 10) == 1) {
        u32 min_off = 0xFFFFFFFFu;
        for (u32 s = 0; s < IL2S_COUNT; ++s)
            if (l->size[s] && l->off[s] < min_off) min_off = l->off[s];
        if (min_off != 0xFFFFFFFFu && min_off > pos && min_off <= size && (min_off - pos) % 12 == 0 && (min_off - pos) <= 12 * 8)
            l->header = min_off;
    }
    l->isz[0] = l->isz[1] = l->isz[2] = l->isz[3] = 4;
    if (l->ver < 380) return true;
    // 38+: widths from the table sizes; TypeIndex's from the parameter records (name, token, TypeIndex), else the
    // interface-offset pairs (TypeIndex, offset).
    l->isz[1] = index_size(l->count[IL2S_TYPEDEFS]);
    l->isz[2] = index_size(l->count[IL2S_GENERIC_CONTAINERS]);
    if (l->ver >= 390) l->isz[3] = index_size(l->count[IL2S_PARAMS]);
    u32 ti = 0;
    if (l->count[IL2S_PARAMS] && l->size[IL2S_PARAMS] % l->count[IL2S_PARAMS] == 0) ti = l->size[IL2S_PARAMS] / l->count[IL2S_PARAMS] - 8;
    else if (l->count[IL2S_IFACE_OFFSETS] && l->size[IL2S_IFACE_OFFSETS] % l->count[IL2S_IFACE_OFFSETS] == 0)
        ti = l->size[IL2S_IFACE_OFFSETS] / l->count[IL2S_IFACE_OFFSETS] - 4;
    else if (!l->count[IL2S_PARAMS] && !l->count[IL2S_IFACE_OFFSETS]) ti = 4;
    if (ti != 1 && ti != 2 && ti != 4) return false;
    l->isz[0] = (u8)ti;
    return true;
}

struct Counts { u32 types, methods, params, fields, images, assemblies; };

// Does the layout describe this file? Header size, sections inside the file, record sizes dividing the section
// sizes (and matching the header's counts from 38 on), one assembly per image, image / type ranges inside their tables.
bool validate(const u8* d, u64 size, Layout* l, Counts* c) {
    if (!read_header(d, size, l)) return false;
    bool any_sec = false;
    for (u32 s = 0; s < IL2S_COUNT; ++s) {
        if (!l->size[s]) continue;
        any_sec = true;
        if (l->off[s] < l->header || (u64)l->off[s] + l->size[s] > size || (i32)l->size[s] < 0) return false;
    }
    if (!any_sec) return false;
    struct Rec { u32 sec; u32 rs; u32* count; } recs[] = {
        { IL2S_TYPEDEFS, rec_size(k_typedef, ARRAY_COUNT(k_typedef), *l), &c->types },
        { IL2S_METHODS, rec_size(k_method, ARRAY_COUNT(k_method), *l), &c->methods },
        { IL2S_PARAMS, rec_size(k_param, ARRAY_COUNT(k_param), *l), &c->params },
        { IL2S_FIELDS, rec_size(k_field, ARRAY_COUNT(k_field), *l), &c->fields },
        { IL2S_IMAGES, rec_size(k_image, ARRAY_COUNT(k_image), *l), &c->images },
        { IL2S_ASSEMBLIES, rec_size(k_assembly, ARRAY_COUNT(k_assembly), *l), &c->assemblies },
    };
    for (const Rec& r : recs) {
        if (l->size[r.sec] % r.rs) return false;
        *r.count = l->size[r.sec] / r.rs;
        if (l->ver >= 380 && *r.count != l->count[r.sec]) return false;
    }
    if (!c->images || c->images != c->assemblies) return false;
    static const Il2ImageDef i_init = {};
    const u32 irs = recs[4].rs;
    for (u32 i = 0; i < c->images; ++i) {
        Il2ImageDef im;
        decode(d + l->off[IL2S_IMAGES] + (u64)i * irs, k_image, ARRAY_COUNT(k_image), *l, &im, sizeof(im), 1, &i_init);
        if (im.type_start < 0 || (u64)(u32)im.type_start + im.type_count > c->types) return false;
    }
    // typedef member ranges (sampled: a stride through the table)
    static const Il2TypeDef td_init = {};
    const u32 trs = recs[0].rs;
    const u32 step = c->types > 256 ? c->types / 256 : 1;
    for (u32 i = 0; i < c->types; i += step) {
        Il2TypeDef td;
        decode(d + l->off[IL2S_TYPEDEFS] + (u64)i * trs, k_typedef, ARRAY_COUNT(k_typedef), *l, &td, sizeof(td), 1, &td_init);
        if (td.method_count && (td.method_start < 0 || (u64)(u32)td.method_start + td.method_count > c->methods)) return false;
        if (td.field_count && (td.field_start < 0 || (u64)(u32)td.field_start + td.field_count > c->fields)) return false;
        if (l->size[IL2S_STRING] && td.name >= l->size[IL2S_STRING]) return false;
    }
    return true;
}

template <class T> T* table(Il2Meta* m, Arena* a, u32 sec, const FieldSpec* s, u32 n, const Layout& l, u32* count, const T& init) {
    const u32 rs = rec_size(s, n, l);
    *count = rs ? m->sec_size[sec] / rs : 0;
    if (!*count) return nullptr;
    T* out = arena_push_array<T>(a, *count);
    if (!out) { *count = 0; return nullptr; }
    decode(m->data + m->sec_off[sec], s, n, l, out, sizeof(T), *count, &init);
    return out;
}

void warn(Il2Meta* m, const char* text) {
    const size_t n = strlen(m->warnings);
    snprintf(m->warnings + n, sizeof(m->warnings) - n, "%s%s", n ? "; " : "", text);
}

f64 shannon_entropy(const u8* d, u64 size) {
    const u64 n = size < 65536 ? size : 65536;
    if (!n) return 0.0;
    u32 freq[256] = {};
    for (u64 i = 0; i < n; ++i) ++freq[d[i]];
    f64 h = 0.0;
    const f64 inv = 1.0 / (f64)n;
    for (u32 c : freq) {
        if (!c) continue;
        const f64 p = (f64)c * inv;
        h -= p * log2(p);
    }
    return h;
}

bool match_candidates(const u8* d, u64 size, u32* raw_out, Layout* l_out, Counts* c_out) {
    if (size < 16 || rd32(d) != IL2_SANITY) return false;
    const u32 raw = rd32(d + 4);
    u16 cand[8];
    const u32 nc = candidates(raw, cand);
    if (!nc) return false;
    for (u32 i = 0; i < nc; ++i) {
        Layout l = {};
        Counts c = {};
        l.ver = cand[i];
        if (validate(d, size, &l, &c)) {
            *raw_out = raw;
            *l_out = l;
            *c_out = c;
            return true;
        }
    }
    return false;
}

// Auto-probes light obfuscation (1-byte XOR, 4-byte repeating XOR, or shifted header within 256 bytes),
// accepting only candidates that pass full layout validation.
bool probe_obfuscated(Il2Meta* m, Arena* arena, const u8* data, u64 size, u32* raw_out, Layout* l_out, Counts* c_out) {
    constexpr u64 MAX_XOR_PROBE = 256ull << 20;
    if (size >= 16 && size <= MAX_XOR_PROBE) {
        const u32 m0 = rd32(data);
        const u32 key4 = m0 ^ IL2_SANITY;
        const u8 b0 = (u8)(key4 & 0xFF);
        const bool is_xor1 = key4 == (u32)(b0 | (b0 << 8) | (b0 << 16) | (b0 << 24));
        const u32 raw_x = rd32(data + 4) ^ key4;
        u16 cand[8];
        if (key4 && candidates(raw_x, cand) > 0) {
            u8* tmp = (u8*)malloc((size_t)size);
            if (tmp) {
                const u8 kb[4] = { (u8)(key4 & 0xFF), (u8)((key4 >> 8) & 0xFF), (u8)((key4 >> 16) & 0xFF), (u8)((key4 >> 24) & 0xFF) };
                for (u64 i = 0; i < size; ++i) tmp[i] = data[i] ^ kb[i & 3];
                if (match_candidates(tmp, size, raw_out, l_out, c_out)) {
                    u8* copy = (u8*)arena_push_raw(arena, size, 8);
                    if (copy) {
                        memcpy(copy, tmp, (size_t)size);
                        free(tmp);
                        m->data = copy;
                        m->size = size;
                        char w[96];
                        if (is_xor1) snprintf(w, sizeof(w), "decoded 1-byte XOR obfuscation (key 0x%02X)", b0);
                        else snprintf(w, sizeof(w), "decoded 4-byte XOR obfuscation (key 0x%08X)", key4);
                        warn(m, w);
                        return true;
                    }
                }
                free(tmp);
            }
        }
    }
    const u64 max_shift = size > 16 ? (size - 16 < 256 ? size - 16 : 256) : 0;
    for (u64 off = 1; off <= max_shift; ++off) {
        if (rd32(data + off) != IL2_SANITY) continue;
        if (match_candidates(data + off, size - off, raw_out, l_out, c_out)) {
            m->data = data + off;
            m->size = size - off;
            char w[64];
            snprintf(w, sizeof(w), "skipped %llu-byte leading header", (unsigned long long)off);
            warn(m, w);
            return true;
        }
    }
    return false;
}

// Unity IL2CPP v29+ compressed unsigned / signed 32-bit integer (libil2cpp/utils/MemoryRead.h).
bool read_compressed_u32(const u8* p, const u8* end, u32* out) {
    if (p >= end) return false;
    const u8 b = p[0];
    if (b < 0x80) { *out = b; return true; }
    if ((b & 0xC0) == 0x80) {
        if (end - p < 2) return false;
        *out = ((u32)(b & ~0x80u) << 8) | p[1];
        return true;
    }
    if ((b & 0xE0) == 0xC0) {
        if (end - p < 4) return false;
        *out = ((u32)(b & ~0xC0u) << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
        return true;
    }
    if (b == 0xF0) {
        if (end - p < 5) return false;
        memcpy(out, p + 1, 4);
        return true;
    }
    if (b == 0xFE) { *out = 0xFFFFFFFEu; return true; }
    if (b == 0xFF) { *out = 0xFFFFFFFFu; return true; }
    return false;
}

bool read_compressed_i32(const u8* p, const u8* end, i32* out) {
    u32 u = 0;
    if (!read_compressed_u32(p, end, &u)) return false;
    if (u == 0xFFFFFFFFu) { *out = (-2147483647 - 1); return true; }
    const bool neg = (u & 1u) != 0;
    u >>= 1;
    *out = neg ? -(i32)(u + 1u) : (i32)u;
    return true;
}

}  // namespace

const char* il2_ver_text(u16 ver, char* buf, u32 cap) {
    if (ver >= 1040) { snprintf(buf, cap, "%u", ver / 10); return buf; }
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
    Layout l = {};
    Counts c = {};
    bool ok = false;
    const u32 magic = rd32(data);
    if (magic != IL2_SANITY) {
        if (!probe_obfuscated(m, arena, data, size, &m->raw_version, &l, &c)) {
            const f64 ent = shannon_entropy(data, size);
            snprintf(err, err_cap, "global-metadata.dat has no IL2CPP magic (%08X instead of FAB11BAF, entropy %.2f bits/byte): %s",
                     magic, ent, ent >= 7.5 ? "likely strongly encrypted or compressed" : "encrypted or modified");
            return false;
        }
        ok = true;
    } else {
        m->raw_version = rd32(data + 4);
        u16 cand[8];
        const u32 nc = candidates(m->raw_version, cand);
        if (!nc) {
            snprintf(err, err_cap, "unsupported IL2CPP metadata version %d (supported: 16, 19-24, 27, 29, 31, 35, 38, 39, 104+)",
                     (i32)m->raw_version);
            return false;
        }
        for (u32 i = 0; i < nc && !ok; ++i) {
            l.ver = cand[i];
            ok = validate(data, size, &l, &c);
        }
        if (!ok) {
            snprintf(err, err_cap, "IL2CPP metadata version %u: no known layout matches (scrambled header or record fields?)",
                     m->raw_version);
            return false;
        }
    }
    const u16 ver = l.ver;
    m->ver = ver;
    memcpy(m->isz, l.isz, sizeof(l.isz));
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
    static const Il2FieldDefVal fdv_init = { -1, -1, -1 };
    m->types = table(m, arena, IL2S_TYPEDEFS, k_typedef, ARRAY_COUNT(k_typedef), l, &m->type_count, td_init);
    m->methods = table(m, arena, IL2S_METHODS, k_method, ARRAY_COUNT(k_method), l, &m->method_count, m_init);
    m->params = table(m, arena, IL2S_PARAMS, k_param, ARRAY_COUNT(k_param), l, &m->param_count, p_init);
    m->fields = table(m, arena, IL2S_FIELDS, k_field, ARRAY_COUNT(k_field), l, &m->field_count, f_init);
    m->images = table(m, arena, IL2S_IMAGES, k_image, ARRAY_COUNT(k_image), l, &m->image_count, i_init);
    m->strlits = table(m, arena, IL2S_STRLIT, k_strlit, ARRAY_COUNT(k_strlit), l, &m->strlit_count, s_init);
    m->field_refs = table(m, arena, IL2S_FIELD_REFS, k_field_ref, ARRAY_COUNT(k_field_ref), l, &m->field_ref_count, r_init);
    m->usage_pairs = table(m, arena, IL2S_USAGE_PAIRS, k_usage_pair, ARRAY_COUNT(k_usage_pair), l, &m->usage_pair_count, up_init);
    m->usage_lists = table(m, arena, IL2S_USAGE_LISTS, k_usage_list, ARRAY_COUNT(k_usage_list), l, &m->usage_list_count, ul_init);
    m->gparams = table(m, arena, IL2S_GENERIC_PARAMS, k_gparam, ARRAY_COUNT(k_gparam), l, &m->gparam_count, g_init);
    m->field_defvals = table(m, arena, IL2S_FIELD_DEFVALS, k_field_defval, ARRAY_COUNT(k_field_defval), l, &m->field_defval_count, fdv_init);
    const u32 nsz = l.isz[1];
    m->nested_count = nsz ? m->sec_size[IL2S_NESTED] / nsz : 0;
    if (m->nested_count) {
        m->nested = arena_push_array<i32>(arena, m->nested_count);
        if (m->nested) {
            const u8* np = m->data + m->sec_off[IL2S_NESTED];
            if (nsz == 4) {
                memcpy(m->nested, np, (size_t)m->nested_count * 4);
            } else {
                for (u32 k = 0; k < m->nested_count; ++k) {
                    u32 v = 0;
                    memcpy(&v, np + (u64)k * nsz, nsz);
                    const u32 mask = nsz == 1 ? 0xFFu : 0xFFFFu;
                    m->nested[k] = v == mask ? -1 : (i32)v;
                }
            }
        } else {
            m->nested_count = 0;
        }
    }
    if ((m->type_count && !m->types) || (m->method_count && !m->methods)) {
        snprintf(err, err_cap, "out of memory reading the IL2CPP metadata");
        return false;
    }
    // 35+: literal lengths from the next entry's start (the last entry only ends the data).
    if (ver >= 350 && m->strlit_count) {
        for (u32 i = 0; i + 1 < m->strlit_count; ++i) {
            const i64 len = (i64)m->strlits[i + 1].data - m->strlits[i].data;
            m->strlits[i].len = len > 0 && len < 0x7FFFFFFF ? (u32)len : 0;
        }
        --m->strlit_count;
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

bool il2_field_defval_int(const Il2Meta* m, u32 field_index, u8 elem_type, i64* out) {
    if (!m || !m->field_defvals || !m->field_defval_count || !m->sec_size[IL2S_DEFVAL_DATA]) return false;
    // FieldDefaultValues is sorted by fieldIndex in standard metadata; binary search first, linear fallback if unsorted.
    u32 lo = 0, hi = m->field_defval_count;
    while (lo < hi) {
        const u32 mid = lo + (hi - lo) / 2;
        if (m->field_defvals[mid].field < (i32)field_index) lo = mid + 1;
        else hi = mid;
    }
    const Il2FieldDefVal* dv = (lo < m->field_defval_count && m->field_defvals[lo].field == (i32)field_index) ? &m->field_defvals[lo] : nullptr;
    if (!dv) {
        for (u32 i = 0; i < m->field_defval_count; ++i)
            if (m->field_defvals[i].field == (i32)field_index) { dv = &m->field_defvals[i]; break; }
    }
    if (!dv || dv->data < 0 || (u32)dv->data >= m->sec_size[IL2S_DEFVAL_DATA]) return false;
    const u8* p = m->data + m->sec_off[IL2S_DEFVAL_DATA] + (u32)dv->data;
    const u8* end = m->data + m->sec_off[IL2S_DEFVAL_DATA] + m->sec_size[IL2S_DEFVAL_DATA];
    switch (elem_type) {
    case IL2T_BOOLEAN: case IL2T_U1:
        if (end - p < 1) return false;
        *out = (i64)p[0];
        return true;
    case IL2T_I1:
        if (end - p < 1) return false;
        *out = (i64)(i8)p[0];
        return true;
    case IL2T_U2: case IL2T_CHAR: {
        if (end - p < 2) return false;
        u16 v; memcpy(&v, p, 2);
        *out = (i64)v;
        return true;
    }
    case IL2T_I2: {
        if (end - p < 2) return false;
        i16 v; memcpy(&v, p, 2);
        *out = (i64)v;
        return true;
    }
    case IL2T_I4: {
        if (m->ver >= 290) {
            i32 v = 0;
            if (!read_compressed_i32(p, end, &v)) return false;
            *out = (i64)v;
            return true;
        }
        if (end - p < 4) return false;
        i32 v; memcpy(&v, p, 4);
        *out = (i64)v;
        return true;
    }
    case IL2T_U4: {
        if (m->ver >= 290) {
            u32 v = 0;
            if (!read_compressed_u32(p, end, &v)) return false;
            *out = (i64)v;
            return true;
        }
        if (end - p < 4) return false;
        u32 v; memcpy(&v, p, 4);
        *out = (i64)v;
        return true;
    }
    case IL2T_I8: {
        if (end - p < 8) return false;
        i64 v; memcpy(&v, p, 8);
        *out = v;
        return true;
    }
    case IL2T_U8: {
        if (end - p < 8) return false;
        u64 v; memcpy(&v, p, 8);
        *out = (i64)v;
        return true;
    }
    default: return false;
    }
}
