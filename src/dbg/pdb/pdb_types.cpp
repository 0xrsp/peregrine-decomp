// TPI / IPI streams: every type record decoded into one PdbType (fields per leaf documented in pdb.h), field lists and
// method lists into PdbMember rows, argument / substring lists into `refs`. Forward references to UDTs and enums are
// resolved through a name hash (unique name when present). Also: simple types, sizes, C-like names.
#include "dbg/pdb/pdb_internal.h"
#include <stdio.h>
#include <stdlib.h>

static void skip_padding(Rd* r) {
    while (r->ok && rd_left(r) && *r->p >= 0xF0) {
        const u32 n = *r->p & 0x0F;
        rd_skip(r, n ? n : 1);
    }
}

static bool is_intro(u16 attr) {
    const u32 mprop = (attr >> 2) & 7;
    return mprop == 4 || mprop == 6;
}

namespace {
struct TypeBuild {
    Pdb* pdb;
    PdbTypeTable* t;
    Vec<PdbMember> members;
    Vec<u32> refs;
};
}

// One field-list entry; false when the leaf is unknown (its size can't be known: the rest of the list is dropped).
static bool parse_member(TypeBuild* tb, Rd* r) {
    Arena* a = &tb->pdb->arena;
    PdbMember m = {};
    m.leaf = rd_u16(r);
    switch (m.leaf) {
        case LF_MEMBER:
            m.attr = rd_u16(r); m.type = rd_u32(r); rd_numeric(r, &m.value); m.name = rd_str(r, a); break;
        case LF_STMEMBER:
            m.attr = rd_u16(r); m.type = rd_u32(r); m.name = rd_str(r, a); break;
        case LF_ENUMERATE:
            m.attr = rd_u16(r); rd_numeric(r, &m.value); m.name = rd_str(r, a); break;
        case LF_BCLASS: case LF_BINTERFACE:
            m.attr = rd_u16(r); m.type = rd_u32(r); rd_numeric(r, &m.value); break;
        case LF_VBCLASS: case LF_IVBCLASS:
            m.attr = rd_u16(r); m.type = rd_u32(r); m.type2 = rd_u32(r); rd_numeric(r, &m.value); rd_numeric(r, &m.value2); break;
        case LF_VFUNCTAB: case LF_INDEX: case 0x140A:     // LF_FRIENDCLS
            rd_u16(r); m.type = rd_u32(r); break;
        case 0x140C:                                       // LF_VFUNCOFF
            rd_u16(r); m.type = rd_u32(r); m.value = (u64)(i64)rd_i32(r); break;
        case LF_ONEMETHOD:
            m.attr = rd_u16(r); m.type = rd_u32(r);
            if (is_intro(m.attr)) m.value = rd_u32(r);
            m.name = rd_str(r, a);
            break;
        case LF_METHOD:
            m.value = rd_u16(r); m.type = rd_u32(r); m.name = rd_str(r, a); break;
        case LF_NESTTYPE: case LF_FRIENDFCN:
            rd_u16(r); m.type = rd_u32(r); m.name = rd_str(r, a); break;
        case LF_NESTTYPEEX:
            m.attr = rd_u16(r); m.type = rd_u32(r); m.name = rd_str(r, a); break;
        default:
            return false;
    }
    if (!r->ok) return false;
    if (!m.name) m.name = "";
    return vec_push(&tb->members, m);
}

static void parse_fieldlist(TypeBuild* tb, PdbType* ty, Rd* r) {
    ty->first = tb->members.count;
    while (r->ok && rd_left(r) >= 2) {
        skip_padding(r);
        if (rd_left(r) < 2) break;
        if (!parse_member(tb, r)) { ++tb->pdb->stats.unknown_leaves; break; }
        skip_padding(r);
    }
    ty->count = tb->members.count - ty->first;
}

static void parse_methodlist(TypeBuild* tb, PdbType* ty, Rd* r) {
    ty->first = tb->members.count;
    while (r->ok && rd_left(r) >= 8) {
        PdbMember m = {};
        m.leaf = LF_ONEMETHOD;
        m.attr = rd_u16(r);
        rd_u16(r);
        m.type = rd_u32(r);
        if (is_intro(m.attr)) m.value = rd_u32(r);
        m.name = "";
        if (!r->ok || !vec_push(&tb->members, m)) break;
    }
    ty->count = tb->members.count - ty->first;
}

static void parse_list(TypeBuild* tb, PdbType* ty, Rd* r, bool count16) {
    const u32 n = count16 ? rd_u16(r) : rd_u32(r);
    ty->first = tb->refs.count;
    for (u32 i = 0; i < n && r->ok && rd_left(r) >= 4; ++i) vec_push(&tb->refs, rd_u32(r));
    ty->count = tb->refs.count - ty->first;
}

static void parse_type(TypeBuild* tb, PdbType* ty, u16 leaf, Rd* r, u32 rec_off) {
    Arena* a = &tb->pdb->arena;
    ty->leaf = leaf;
    ty->def = 0;
    switch (leaf) {
        case LF_MODIFIER:
            ty->ref = rd_u32(r); ty->props = rd_u16(r); break;
        case LF_POINTER:
            ty->ref = rd_u32(r);
            ty->attr = rd_u32(r);
            ty->size = (ty->attr >> 13) & 0x3F;
            if (((ty->attr >> 5) & 7) == 2 || ((ty->attr >> 5) & 7) == 3) { ty->ref2 = rd_u32(r); rd_u16(r); }
            break;
        case LF_PROCEDURE:
            ty->ref = rd_u32(r);
            ty->attr = rd_u8(r);
            ty->attr |= (u32)rd_u8(r) << 8;
            ty->count = rd_u16(r);
            ty->ref3 = rd_u32(r);
            break;
        case LF_MFUNCTION:
            ty->ref = rd_u32(r);
            ty->ref2 = rd_u32(r);
            ty->this_type = rd_u32(r);
            ty->attr = rd_u8(r);
            ty->attr |= (u32)rd_u8(r) << 8;
            ty->count = rd_u16(r);
            ty->ref3 = rd_u32(r);
            ty->this_adjust = rd_i32(r);
            break;
        case LF_ARGLIST: case LF_SUBSTR_LIST:
            parse_list(tb, ty, r, false); break;
        case LF_BUILDINFO:
            parse_list(tb, ty, r, true); break;
        case LF_FIELDLIST:
            parse_fieldlist(tb, ty, r); break;
        case LF_METHODLIST:
            parse_methodlist(tb, ty, r); break;
        case LF_ARRAY:
            ty->ref = rd_u32(r); ty->ref2 = rd_u32(r); rd_numeric(r, &ty->size); ty->name = rd_str(r, a); break;
        case LF_CLASS: case LF_STRUCTURE: case LF_INTERFACE: case LF_UNION: case LF_ENUM: {
            ty->count = rd_u16(r);
            ty->props = rd_u16(r);
            if (leaf == LF_ENUM) {
                ty->ref2 = rd_u32(r);
                ty->ref = rd_u32(r);
            } else {
                ty->ref = rd_u32(r);
                if (leaf != LF_UNION) { ty->ref2 = rd_u32(r); ty->ref3 = rd_u32(r); }
                rd_numeric(r, &ty->size);
            }
            ty->name = rd_str(r, a);
            if (ty->props & PROP_HAS_UNIQUE_NAME) ty->unique_name = rd_str(r, a);
            break;
        }
        case LF_BITFIELD:
            ty->ref = rd_u32(r);
            ty->attr = (u32)rd_u8(r) << 8;          // length
            ty->attr |= rd_u8(r);                    // position
            break;
        case LF_VTSHAPE:
            ty->count = rd_u16(r);
            ty->first = rec_off + 6;                 // descriptors follow the count in the record
            rd_skip(r, (ty->count + 1) / 2);
            break;
        case LF_VFTABLE:
            ty->ref = rd_u32(r); ty->ref2 = rd_u32(r); ty->size = rd_u32(r); rd_u32(r); ty->name = rd_str(r, a); break;
        case LF_LABEL:
            ty->attr = rd_u16(r); break;
        case LF_FUNC_ID:
            ty->ref2 = rd_u32(r); ty->ref = rd_u32(r); ty->name = rd_str(r, a); break;
        case LF_MFUNC_ID:
            ty->ref2 = rd_u32(r); ty->ref = rd_u32(r); ty->name = rd_str(r, a); break;
        case LF_STRING_ID:
            ty->ref = rd_u32(r); ty->name = rd_str(r, a); break;
        case LF_UDT_SRC_LINE:
            ty->ref = rd_u32(r); ty->ref2 = rd_u32(r); ty->attr = rd_u32(r); break;
        case LF_UDT_MOD_SRC_LINE:
            ty->ref = rd_u32(r); ty->ref2 = rd_u32(r); ty->attr = rd_u32(r); ty->count = rd_u16(r); break;
        case LF_TYPESERVER2:
            rd_skip(r, 20); ty->name = rd_str(r, a); break;
        case LF_PRECOMP:
            rd_skip(r, 12); ty->name = rd_str(r, a); break;
        case LF_ENDPRECOMP:
            ty->attr = rd_u32(r); break;
        default:
            ty->leaf = 0;
            ++tb->pdb->stats.unknown_leaves;
            return;
    }
    if (!r->ok) {                                    // truncated record: keep what's decoded, flag it unknown
        ty->leaf = 0;
        ++tb->pdb->stats.unknown_leaves;
    }
}

// ---- forward reference resolution -------------------------------------------------------------------------------

static u32 hash_str(const char* s) {
    u32 h = 2166136261u;
    for (; *s; ++s) h = (h ^ (u8)*s) * 16777619u;
    return h;
}

static bool is_udt(u16 leaf) {
    return leaf == LF_CLASS || leaf == LF_STRUCTURE || leaf == LF_INTERFACE || leaf == LF_UNION || leaf == LF_ENUM;
}

static const char* unique_key(const PdbType* t) {
    return (t->props & PROP_HAS_UNIQUE_NAME) && t->unique_name && t->unique_name[0] ? t->unique_name : nullptr;
}

// Open-addressing index of full UDT / enum definitions by one string key (first definition wins).
namespace {
struct UdtIndex {
    u32* slots;                // type offsets (ti - begin), 0xFFFFFFFF = empty
    u32 cap;
    bool unique;               // keyed by unique name (else by plain name)
};
}

static const char* index_key(const UdtIndex* x, const PdbType* t) { return x->unique ? unique_key(t) : t->name; }

static void index_put(UdtIndex* x, const PdbTypeTable* t, u32 i) {
    const PdbType* ty = &t->types[i];
    const char* key = index_key(x, ty);
    if (!key || !key[0]) return;
    u32 h = hash_str(key) & (x->cap - 1);
    while (x->slots[h] != 0xFFFFFFFFu) {
        const PdbType* o = &t->types[x->slots[h]];
        if ((o->leaf == LF_ENUM) == (ty->leaf == LF_ENUM) && !strcmp(index_key(x, o), key)) return;
        h = (h + 1) & (x->cap - 1);
    }
    x->slots[h] = i;
}

static u32 index_get(const UdtIndex* x, const PdbTypeTable* t, const char* key, bool is_enum) {
    if (!key || !key[0]) return 0xFFFFFFFFu;
    u32 h = hash_str(key) & (x->cap - 1);
    while (x->slots[h] != 0xFFFFFFFFu) {
        const PdbType* o = &t->types[x->slots[h]];
        if ((o->leaf == LF_ENUM) == is_enum && !strcmp(index_key(x, o), key)) return x->slots[h];
        h = (h + 1) & (x->cap - 1);
    }
    return 0xFFFFFFFFu;
}

// Forward references -> full definitions: by unique name when the reference has one, else by plain name (a C forward
// reference without unique name still finds a C++ definition with one, like llvm-pdbutil does).
static void resolve_forward_refs(PdbTypeTable* t) {
    const u32 n = t->end - t->begin;
    u32 defs = 0;
    for (u32 i = 0; i < n; ++i) {
        PdbType* ty = &t->types[i];
        ty->def = t->begin + i;
        defs += is_udt(ty->leaf) && !(ty->props & PROP_FWDREF);
    }
    if (!defs) return;
    u32 cap = 64;
    while (cap < defs * 2) cap *= 2;
    UdtIndex by_unique = { (u32*)malloc((size_t)cap * 4), cap, true };
    UdtIndex by_name = { (u32*)malloc((size_t)cap * 4), cap, false };
    if (by_unique.slots && by_name.slots) {
        memset(by_unique.slots, 0xFF, (size_t)cap * 4);
        memset(by_name.slots, 0xFF, (size_t)cap * 4);
        for (u32 i = 0; i < n; ++i) {
            const PdbType* ty = &t->types[i];
            if (!is_udt(ty->leaf) || (ty->props & PROP_FWDREF) || !ty->name) continue;
            index_put(&by_unique, t, i);
            index_put(&by_name, t, i);
        }
        for (u32 i = 0; i < n; ++i) {
            PdbType* ty = &t->types[i];
            if (!is_udt(ty->leaf) || !(ty->props & PROP_FWDREF) || !ty->name) continue;
            const bool is_enum = ty->leaf == LF_ENUM;
            u32 d = index_get(&by_unique, t, unique_key(ty), is_enum);
            if (d == 0xFFFFFFFFu && !unique_key(ty)) d = index_get(&by_name, t, ty->name, is_enum);
            if (d != 0xFFFFFFFFu) ty->def = t->begin + d;
        }
    }
    free(by_unique.slots);
    free(by_name.slots);
}

// ---- stream ---------------------------------------------------------------------------------------------------

bool pdb_parse_types(Pdb* pdb, PdbTypeTable* t, u32 stream, bool ipi) {
    *t = {};
    u32 size;
    const u8* d = msf_stream(&pdb->msf, stream, &pdb->arena, &size);
    Rd r = rd_make(d, size);
    const u32 version = rd_u32(&r), header_size = rd_u32(&r), begin = rd_u32(&r), end = rd_u32(&r);
    u32 bytes = rd_u32(&r);
    const u16 hash_stream = rd_u16(&r), hash_aux = rd_u16(&r);
    if (!r.ok || (version != 20040203u && version != 19990903u) || header_size < 56 || header_size > size || begin > end) {
        if (d) pdb_warn(pdb, "%s stream has an unknown header", ipi ? "IPI" : "TPI");
        return false;
    }
    if (bytes > size - header_size) { pdb_warn(pdb, "%s records truncated", ipi ? "IPI" : "TPI"); bytes = size - header_size; }
    const u8* recs = d + header_size;
    u32 n = end - begin;
    if (n > bytes / 4) { pdb_warn(pdb, "%s type count exceeds its records", ipi ? "IPI" : "TPI"); n = bytes / 4; }
    t->begin = begin;
    t->hash_stream = hash_stream;
    t->hash_aux_stream = hash_aux;
    t->data = recs;
    t->data_size = bytes;
    t->types = arena_push_array<PdbType>(&pdb->arena, (u64)n + 1);
    t->offsets = arena_push_array<u32>(&pdb->arena, (u64)n + 1);
    if (!t->types || !t->offsets) return false;

    TypeBuild tb = {};
    tb.pdb = pdb;
    tb.t = t;
    u32 off = 0, i = 0;
    for (; i < n; ++i) {
        if (bytes - off < 4) break;
        u16 len, leaf;
        memcpy(&len, recs + off, 2);
        memcpy(&leaf, recs + off + 2, 2);
        if (len < 2 || (u64)off + 2 + len > bytes) break;
        Rd body = rd_make(recs + off + 4, len - 2u);
        t->offsets[i] = off;
        parse_type(&tb, &t->types[i], leaf, &body, off);
        off += 2u + len;
    }
    if (i < n) pdb_warn(pdb, "%s records end early (%u of %u)", ipi ? "IPI" : "TPI", i, n);
    t->end = begin + i;
    pdb_finish(&pdb->arena, &tb.members, &t->members, &t->member_count);
    pdb_finish(&pdb->arena, &tb.refs, &t->refs, &t->ref_count);
    if (!ipi) resolve_forward_refs(t);
    return true;
}

// ---- queries --------------------------------------------------------------------------------------------------

void pdb_members_begin(PdbMemberIter* it, const PdbTypeTable* t, u32 fieldlist) {
    it->t = t;
    it->cur = it->end = 0;
    it->list = fieldlist;
    const PdbType* ty = pdb_type(t, fieldlist);
    if (ty && ty->leaf == LF_FIELDLIST && ty->first + ty->count <= t->member_count) {
        it->cur = ty->first;
        it->end = ty->first + ty->count;
    }
}

const PdbMember* pdb_members_next(PdbMemberIter* it) {
    while (it->cur < it->end) {
        const PdbMember* m = &it->t->members[it->cur++];
        if (m->leaf != LF_INDEX) return m;
        if (m->type >= it->list) break;              // compilers emit continuations first; anything else may loop
        pdb_members_begin(it, it->t, m->type);
    }
    return nullptr;
}

u32 pdb_type_resolve(const Pdb* pdb, u32 ti) {
    const PdbType* t = pdb_type(&pdb->tpi, ti);
    return t && t->def ? t->def : ti;
}

static const char* simple_name(u32 kind) {
    switch (kind) {
        case 0x00: return "<no type>";
        case 0x03: return "void";
        case 0x07: return "<not translated>";
        case 0x08: return "HRESULT";
        case 0x10: return "signed char";
        case 0x20: return "unsigned char";
        case 0x70: return "char";
        case 0x71: return "wchar_t";
        case 0x7A: return "char16_t";
        case 0x7B: return "char32_t";
        case 0x7C: return "char8_t";
        case 0x68: return "__int8";
        case 0x69: return "unsigned __int8";
        case 0x11: return "short";
        case 0x21: return "unsigned short";
        case 0x72: return "__int16";
        case 0x73: return "unsigned __int16";
        case 0x12: return "long";
        case 0x22: return "unsigned long";
        case 0x74: return "int";
        case 0x75: return "unsigned";
        case 0x13: case 0x76: return "__int64";
        case 0x23: case 0x77: return "unsigned __int64";
        case 0x14: case 0x78: return "__int128";
        case 0x24: case 0x79: return "unsigned __int128";
        case 0x46: return "__half";
        case 0x40: case 0x45: return "float";
        case 0x44: return "__float48";
        case 0x41: return "double";
        case 0x42: return "long double";
        case 0x43: return "__float128";
        case 0x50: return "_Complex float";
        case 0x51: return "_Complex double";
        case 0x52: return "_Complex long double";
        case 0x53: return "_Complex __float128";
        case 0x30: return "bool";
        case 0x31: return "__bool16";
        case 0x32: return "__bool32";
        case 0x33: return "__bool64";
    }
    return nullptr;
}

const char* pdb_simple_type_name(u32 ti) { return ti < 0x1000 ? simple_name(ti & 0xFF) : nullptr; }

u32 pdb_simple_type_size(u32 ti, bool x64) {
    if (ti >= 0x1000) return 0;
    switch ((ti >> 8) & 0xF) {
        case 0: break;
        case 1: return 2;
        case 2: case 3: case 4: return 4;
        case 5: return 6;
        case 6: return 8;
        case 7: return 16;
        default: return x64 ? 8 : 4;
    }
    switch (ti & 0xFF) {
        case 0x10: case 0x20: case 0x70: case 0x68: case 0x69: case 0x30: case 0x7C: return 1;
        case 0x11: case 0x21: case 0x72: case 0x73: case 0x71: case 0x7A: case 0x31: case 0x46: return 2;
        case 0x12: case 0x22: case 0x74: case 0x75: case 0x40: case 0x45: case 0x7B: case 0x32: case 0x08: return 4;
        case 0x44: return 6;
        case 0x13: case 0x23: case 0x76: case 0x77: case 0x41: case 0x33: case 0x50: return 8;
        case 0x42: return 10;
        case 0x14: case 0x24: case 0x78: case 0x79: case 0x43: case 0x51: return 16;
    }
    return 0;
}

static u64 type_size(const Pdb* pdb, u32 ti, u32 depth) {
    const bool x64 = pdb->machine == 0x8664 || pdb->machine == 0xAA64;
    if (ti < 0x1000) return pdb_simple_type_size(ti, x64);
    if (depth > 32) return 0;
    const PdbType* t = pdb_type(&pdb->tpi, pdb_type_resolve(pdb, ti));
    if (!t) return 0;
    switch (t->leaf) {
        case LF_POINTER: return t->size ? t->size : (x64 ? 8 : 4);
        case LF_MODIFIER: case LF_BITFIELD: return type_size(pdb, t->ref, depth + 1);
        case LF_ENUM: return type_size(pdb, t->ref2, depth + 1);
        case LF_ARRAY: case LF_CLASS: case LF_STRUCTURE: case LF_INTERFACE: case LF_UNION: return t->size;
    }
    return 0;
}

u64 pdb_type_size(const Pdb* pdb, u32 ti) { return type_size(pdb, ti, 0); }

// ---- names (LLVM's TypeNameComputer spelling, so tests can compare with llvm-pdbutil) ----------------------

namespace {
struct NameOut {
    char* buf;
    u32 cap, len;
    u32 steps;         // recursion budget: cyclic or fan-out-heavy type graphs (malformed input) stay linear
};
}

static void put(NameOut* o, const char* s) {
    while (*s && o->len + 1 < o->cap) o->buf[o->len++] = *s++;
    o->buf[o->len] = 0;
}

static void type_name(const Pdb* pdb, const PdbTypeTable* t, u32 ti, NameOut* o, u32 depth);

static void arg_list(const Pdb* pdb, u32 ti, NameOut* o, u32 depth) {
    put(o, "(");
    const PdbType* al = pdb_type(&pdb->tpi, ti);
    if (al && al->leaf == LF_ARGLIST && al->first + al->count <= pdb->tpi.ref_count)
        for (u32 i = 0; i < al->count && o->steps; ++i) {
            if (i) put(o, ", ");
            type_name(pdb, &pdb->tpi, pdb->tpi.refs[al->first + i], o, depth + 1);
        }
    put(o, ")");
}

static void type_name(const Pdb* pdb, const PdbTypeTable* t, u32 ti, NameOut* o, u32 depth) {
    if (depth > 24 || !o->steps || o->len + 1 >= o->cap) { put(o, "..."); return; }
    --o->steps;
    if (ti < 0x1000) {
        if (ti == 0x0103) { put(o, "std::nullptr_t"); return; }      // T_NULLPTR (void, near-pointer mode)
        const char* n = simple_name(ti & 0xFF);
        if (!n) { put(o, "<unknown simple type>"); return; }
        put(o, n);
        if ((ti >> 8) & 0xF) put(o, "*");
        return;
    }
    const PdbType* ty = pdb_type(t, ti);
    if (!ty) { put(o, "<unknown type>"); return; }
    switch (ty->leaf) {
        case LF_MODIFIER:
            if (ty->props & 1) put(o, "const ");
            if (ty->props & 2) put(o, "volatile ");
            if (ty->props & 4) put(o, "__unaligned ");
            type_name(pdb, t, ty->ref, o, depth + 1);
            return;
        case LF_POINTER: {
            const u32 mode = (ty->attr >> 5) & 7;
            if (mode == 2 || mode == 3) {
                type_name(pdb, t, ty->ref, o, depth + 1);
                put(o, " ");
                type_name(pdb, t, ty->ref2, o, depth + 1);
                put(o, "::*");
                return;
            }
            type_name(pdb, t, ty->ref, o, depth + 1);
            put(o, mode == 1 ? "&" : mode == 4 ? "&&" : "*");
            if (ty->attr & (1u << 10)) put(o, " const");          // qualifiers of the pointer itself
            if (ty->attr & (1u << 9)) put(o, " volatile");
            if (ty->attr & (1u << 11)) put(o, " __unaligned");
            if (ty->attr & (1u << 12)) put(o, " __restrict");
            return;
        }
        case LF_PROCEDURE:
            type_name(pdb, t, ty->ref, o, depth + 1);
            put(o, " ");
            arg_list(pdb, ty->ref3, o, depth);
            return;
        case LF_MFUNCTION:
            type_name(pdb, t, ty->ref, o, depth + 1);
            put(o, " ");
            type_name(pdb, t, ty->ref2, o, depth + 1);
            put(o, "::");
            arg_list(pdb, ty->ref3, o, depth);
            return;
        case LF_ARGLIST:
            arg_list(pdb, ti, o, depth);
            return;
        case LF_FIELDLIST: put(o, "<field list>"); return;
        case LF_METHODLIST: put(o, "<method list>"); return;
        case LF_BITFIELD: put(o, "<bitfield>"); return;
        case LF_VTSHAPE: put(o, "<vtshape>"); return;
    }
    put(o, ty->name ? ty->name : "<unnamed>");
}

u32 pdb_type_name(const Pdb* pdb, u32 ti, char* buf, u32 cap) {
    if (!cap) return 0;
    NameOut o = { buf, cap, 0, 4096 };
    buf[0] = 0;
    type_name(pdb, &pdb->tpi, ti, &o, 0);
    return o.len;
}
