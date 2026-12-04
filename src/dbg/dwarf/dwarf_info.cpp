// DWARF .debug_info / .debug_types walker: unit headers, abbreviations, forms, DIE tree -> flat tables
// (dwarf.h). One pass over the DIEs; references are collected as fix-ups and resolved at the end.
#include "dbg/dwarf/internal.h"
#include "dbg/dwarf/consts.h"
#include "core/sort.h"
#include "core/timer.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static constexpr u32 MAX_DEPTH = 256;
static constexpr u32 MAX_ATTRS = 64;

void dw_warn(Dwarf* d, const char* fmt, ...) {
    const size_t n = strlen(d->warnings);
    if (n + 4 >= sizeof(d->warnings)) return;
    char msg[160];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (strstr(d->warnings, msg)) return;              // each distinct message once
    snprintf(d->warnings + n, sizeof(d->warnings) - n, "%s%s", n ? "; " : "", msg);
}

// ---- string pool --------------------------------------------------------------------------------------------

static u64 hash64(u64 k) {
    k ^= k >> 33; k *= 0xFF51AFD7ED558CCDull; k ^= k >> 33; k *= 0xC4CEB9FE1A85EC53ull; k ^= k >> 33;
    return k;
}

static bool strmap_grow(StrMap* m) {
    const u32 cap = m->cap ? m->cap * 2 : 4096;
    u64* keys = (u64*)calloc(cap, sizeof(u64));
    u32* vals = (u32*)malloc(cap * sizeof(u32));
    if (!keys || !vals) { free(keys); free(vals); return false; }
    for (u32 i = 0; i < m->cap; ++i) {
        if (!m->keys[i]) continue;
        u32 h = (u32)hash64(m->keys[i]) & (cap - 1);
        while (keys[h]) h = (h + 1) & (cap - 1);
        keys[h] = m->keys[i];
        vals[h] = m->vals[i];
    }
    free(m->keys);
    free(m->vals);
    m->keys = keys;
    m->vals = vals;
    m->cap = cap;
    return true;
}

// Open-addressing u64 -> u32 map (strings, abbreviation sets, line tables share it with distinct key ranges).
bool dw_map_get(DwBuild* b, u64 key, u32* val) {
    const StrMap* m = &b->strmap;
    if (!m->cap) return false;
    for (u32 h = (u32)hash64(key + 1) & (m->cap - 1); m->keys[h]; h = (h + 1) & (m->cap - 1))
        if (m->keys[h] == key + 1) { *val = m->vals[h]; return true; }
    return false;
}

void dw_map_put(DwBuild* b, u64 key, u32 val) {
    StrMap* m = &b->strmap;
    if (m->count * 2 >= m->cap && !strmap_grow(m)) { b->oom = true; return; }
    u32 h = (u32)hash64(key + 1) & (m->cap - 1);
    while (m->keys[h] && m->keys[h] != key + 1) h = (h + 1) & (m->cap - 1);
    if (!m->keys[h]) ++m->count;
    m->keys[h] = key + 1;
    m->vals[h] = val;
}

u32 dw_intern(DwBuild* b, const char* s, u32 len) {
    if (!len) return 0;
    if (!vec_reserve(&b->strs, b->strs.count + len + 1) || b->strs.count + (u64)len + 1 > 0xFFFFFFF0u) {
        b->oom = true;
        return 0;
    }
    const u32 off = b->strs.count;
    memcpy(b->strs.data + off, s, len);
    b->strs.data[off + len] = 0;
    b->strs.count += len + 1;
    return off;
}

u32 dw_intern_sec(DwBuild* b, u8 sec, const DwarfSections* secs, u64 off) {
    const DwSection* s = &secs->sec[sec];
    if (!s->data || off >= s->size) return 0;
    const u64 key = dw_map_key((u64)(sec + 1) << 56, b->dwo_index, off);
    u32 v;
    if (dw_map_get(b, key, &v)) return v;
    const u8* p = s->data + off;
    const u8* nul = (const u8*)memchr(p, 0, (size_t)(s->size - off));
    const u32 len = nul ? (u32)(nul - p) : 0;
    v = dw_intern(b, (const char*)p, len);
    dw_map_put(b, key, v);
    return v;
}

bool dw_addrx(const Unit* u, u64 index, u64* out) {
    const DwSection* s = &u->addr_secs->sec[DWS_ADDR];
    const u64 off = u->addr_base + index * u->addr_size;
    if (!s->data || index > s->size || off < u->addr_base || off > s->size || s->size - off < u->addr_size) return false;
    Cur c = cur_make(s->data + off, u->addr_size);
    *out = cur_uN(&c, u->addr_size);
    return !c.bad;
}

u32 dw_attr_str(DwBuild* b, const Unit* u, const Attr* a) {
    if (!a) return 0;
    switch (a->cls) {
    case AC_STR_INLINE: return dw_intern(b, (const char*)a->ptr, (u32)a->len);
    case AC_STRP: return dw_intern_sec(b, DWS_STR, u->secs, a->u);
    case AC_LINE_STRP: return dw_intern_sec(b, DWS_LINE_STR, u->secs, a->u);
    case AC_STRX: {
        const DwSection* so = &u->secs->sec[DWS_STR_OFFSETS];
        const u64 off = u->str_offsets_base + a->u * u->offset_size;
        if (!so->data || a->u > so->size || off < u->str_offsets_base || off > so->size || so->size - off < u->offset_size) return 0;
        Cur c = cur_make(so->data + off, u->offset_size);
        return dw_intern_sec(b, DWS_STR, u->secs, cur_uN(&c, u->offset_size));
    }
    default: return 0;
    }
}

// ---- abbreviations ------------------------------------------------------------------------------------------

// Returns the AbbrevSet index for the table at `off`, parsing it on first use; DW_NONE if unreadable.
static u32 abbrev_set(DwBuild* b, const DwarfSections* secs, u64 off) {
    const u64 key = dw_map_key(DW_MAP_ABBREV, b->dwo_index, off);
    u32 cached;
    if (dw_map_get(b, key, &cached)) return cached;
    const DwSection* s = &secs->sec[DWS_ABBREV];
    if (!s->data || off >= s->size) return DW_NONE;
    Cur c = cur_make(s->data + off, s->size - off);
    AbbrevSet set = { secs, off, b->abbrevs.count, 0, true };
    while (!c.bad && set.count < 1000000) {
        const u64 code = cur_uleb(&c);
        if (code == 0 || c.bad) break;
        Abbrev ab = {};
        ab.code = code > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)code;
        const u64 tag = cur_uleb(&c);
        ab.tag = tag > 0xFFFF ? 0 : (u16)tag;
        ab.children = cur_u8(&c);
        ab.first_spec = b->specs.count;
        for (;;) {
            const u64 at = cur_uleb(&c), form = cur_uleb(&c);
            if (c.bad || (at == 0 && form == 0)) break;
            if (ab.spec_count >= 4096) { dw_warn(b->d, "abbreviation with too many attributes"); return DW_NONE; }
            AttrSpec sp = {};
            sp.at = at > 0xFFFF ? 0 : (u16)at;
            sp.form = form > 0xFFFF ? 0 : (u16)form;
            if (form == DW_FORM_implicit_const) sp.implicit = cur_sleb(&c);
            if (!vec_push(&b->specs, sp)) { b->oom = true; return DW_NONE; }
            ++ab.spec_count;
        }
        if (!vec_push(&b->abbrevs, ab)) { b->oom = true; return DW_NONE; }
        if (ab.code != set.count + 1) set.dense = false;
        ++set.count;
    }
    if (!set.dense) {                                   // sort by code for binary search
        Abbrev* a = b->abbrevs.data + set.first;
        qsort(a, set.count, sizeof(Abbrev), [](const void* x, const void* y) {
            const u32 p = ((const Abbrev*)x)->code, q = ((const Abbrev*)y)->code;
            return p < q ? -1 : p > q ? 1 : 0;
        });
    }
    if (!vec_push(&b->abbrev_sets, set)) { b->oom = true; return DW_NONE; }
    dw_map_put(b, key, b->abbrev_sets.count - 1);
    return b->abbrev_sets.count - 1;
}

static const Abbrev* abbrev_find(const DwBuild* b, u32 set_id, u64 code) {
    const AbbrevSet* set = &b->abbrev_sets.data[set_id];
    const Abbrev* a = b->abbrevs.data + set->first;
    if (set->dense) return code >= 1 && code <= set->count ? &a[code - 1] : nullptr;
    u32 lo = 0, hi = set->count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a[mid].code < code) lo = mid + 1;
        else hi = mid;
    }
    return lo < set->count && a[lo].code == code ? &a[lo] : nullptr;
}

// ---- forms --------------------------------------------------------------------------------------------------

static void read_form(const Unit* u, Cur* c, u32 form, i64 implicit, Attr* a, u32 depth) {
    a->form = (u16)form;
    a->ptr = nullptr;
    a->len = 0;
    a->u = 0;
    switch (form) {
    case DW_FORM_addr: a->cls = AC_ADDR; a->u = cur_uN(c, u->addr_size); break;
    case DW_FORM_block2: a->cls = AC_BLOCK; a->len = cur_u16(c); break;
    case DW_FORM_block4: a->cls = AC_BLOCK; a->len = cur_u32(c); break;
    case DW_FORM_data2: a->cls = AC_CONST; a->u = cur_u16(c); break;
    case DW_FORM_data4: a->cls = AC_CONST; a->u = cur_u32(c); break;
    case DW_FORM_data8: a->cls = AC_CONST; a->u = cur_u64(c); break;
    case DW_FORM_data16: a->cls = AC_DATA16; a->ptr = c->p; cur_skip(c, 16); a->u = 0; break;
    case DW_FORM_string: {
        a->cls = AC_STR_INLINE;
        u32 len = 0;
        a->ptr = (const u8*)cur_cstr(c, &len);
        a->len = len;
        break;
    }
    case DW_FORM_block: case DW_FORM_exprloc:
        a->cls = form == DW_FORM_block ? AC_BLOCK : AC_EXPRLOC;
        a->len = cur_uleb(c);
        break;
    case DW_FORM_block1: a->cls = AC_BLOCK; a->len = cur_u8(c); break;
    case DW_FORM_data1: a->cls = AC_CONST; a->u = cur_u8(c); break;
    case DW_FORM_flag: a->cls = AC_FLAG; a->u = cur_u8(c); break;
    case DW_FORM_sdata: a->cls = AC_SCONST; a->u = (u64)cur_sleb(c); break;
    case DW_FORM_strp: a->cls = AC_STRP; a->u = cur_uN(c, u->offset_size); break;
    case DW_FORM_line_strp: a->cls = AC_LINE_STRP; a->u = cur_uN(c, u->offset_size); break;
    case DW_FORM_udata: a->cls = AC_CONST; a->u = cur_uleb(c); break;
    case DW_FORM_ref_addr:
        a->cls = AC_REF;
        a->u = (u->key_base & ~DW_KEY_TYPES) + cur_uN(c, u->version <= 2 ? u->addr_size : u->offset_size);
        break;
    case DW_FORM_ref1: a->cls = AC_REF; a->u = u->key_base + u->off + cur_u8(c); break;
    case DW_FORM_ref2: a->cls = AC_REF; a->u = u->key_base + u->off + cur_u16(c); break;
    case DW_FORM_ref4: a->cls = AC_REF; a->u = u->key_base + u->off + cur_u32(c); break;
    case DW_FORM_ref8: a->cls = AC_REF; a->u = u->key_base + u->off + cur_u64(c); break;
    case DW_FORM_ref_udata: a->cls = AC_REF; a->u = u->key_base + u->off + cur_uleb(c); break;
    case DW_FORM_indirect: {
        const u64 f = cur_uleb(c);
        if (depth < 4 && f != DW_FORM_indirect && f != DW_FORM_implicit_const && f <= 0xFFFF) read_form(u, c, (u32)f, 0, a, depth + 1);
        else { c->bad = true; a->cls = AC_UNSUPPORTED; }
        return;
    }
    case DW_FORM_sec_offset: a->cls = AC_SECOFF; a->u = cur_uN(c, u->offset_size); break;
    case DW_FORM_flag_present: a->cls = AC_FLAG; a->u = 1; break;
    case DW_FORM_strx: case DW_FORM_GNU_str_index: a->cls = AC_STRX; a->u = cur_uleb(c); break;
    case DW_FORM_strx1: a->cls = AC_STRX; a->u = cur_u8(c); break;
    case DW_FORM_strx2: a->cls = AC_STRX; a->u = cur_u16(c); break;
    case DW_FORM_strx3: a->cls = AC_STRX; a->u = cur_u24(c); break;
    case DW_FORM_strx4: a->cls = AC_STRX; a->u = cur_u32(c); break;
    case DW_FORM_addrx: case DW_FORM_GNU_addr_index: a->cls = AC_ADDRX; a->u = cur_uleb(c); break;
    case DW_FORM_addrx1: a->cls = AC_ADDRX; a->u = cur_u8(c); break;
    case DW_FORM_addrx2: a->cls = AC_ADDRX; a->u = cur_u16(c); break;
    case DW_FORM_addrx3: a->cls = AC_ADDRX; a->u = cur_u24(c); break;
    case DW_FORM_addrx4: a->cls = AC_ADDRX; a->u = cur_u32(c); break;
    case DW_FORM_ref_sup4: a->cls = AC_UNSUPPORTED; cur_skip(c, 4); break;
    case DW_FORM_ref_sup8: a->cls = AC_UNSUPPORTED; cur_skip(c, 8); break;
    case DW_FORM_strp_sup: case DW_FORM_GNU_strp_alt: case DW_FORM_GNU_ref_alt:
        a->cls = AC_UNSUPPORTED; cur_skip(c, u->offset_size); break;
    case DW_FORM_ref_sig8: a->cls = AC_SIG; a->u = cur_u64(c); break;
    case DW_FORM_implicit_const: a->cls = AC_SCONST; a->u = (u64)implicit; break;
    case DW_FORM_loclistx: a->cls = AC_LOCLISTX; a->u = cur_uleb(c); break;
    case DW_FORM_rnglistx: a->cls = AC_RNGLISTX; a->u = cur_uleb(c); break;
    default: a->cls = AC_UNSUPPORTED; c->bad = true; return;         // unknown form: size unknown, unit lost
    }
    if (a->cls == AC_BLOCK || a->cls == AC_EXPRLOC) {
        a->ptr = c->p;
        cur_skip(c, a->len);
    }
}

static bool attr_const(const Attr* a, u64* v) {
    if (!a || (a->cls != AC_CONST && a->cls != AC_SCONST && a->cls != AC_FLAG)) return false;
    *v = a->u;
    return true;
}

static bool attr_addr(const Unit* u, const Attr* a, u64* v) {
    if (!a) return false;
    if (a->cls == AC_ADDR) { *v = a->u; return true; }
    if (a->cls == AC_ADDRX) return dw_addrx(u, a->u, v);
    return false;
}

// ---- per-DIE attribute summary ----------------------------------------------------------------------------

namespace {
struct DieInfo {
    const Attr *name, *linkage, *type, *low, *high, *ranges, *location, *frame_base, *origin, *spec, *const_value,
        *member_loc, *lower, *upper, *count, *containing, *signature, *byte_size, *bit_size, *data_bit_offset,
        *bit_offset, *decl_file, *decl_line, *call_file, *call_line, *encoding, *access, *virtuality, *inl, *dwo_id,
        *stmt_list, *comp_dir, *producer, *language, *dwo_name;
    bool external, declaration, artificial, noreturn, prototyped, main, enum_class;
};
}  // namespace

static void die_info(const Attr* attrs, u32 n, DieInfo* di) {
    memset(di, 0, sizeof(*di));
    for (u32 i = 0; i < n; ++i) {
        const Attr* a = &attrs[i];
        const bool flag = a->cls == AC_FLAG && a->u != 0;
        switch (a->at) {
        case DW_AT_name: di->name = a; break;
        case DW_AT_linkage_name: case DW_AT_MIPS_linkage_name: di->linkage = a; break;
        case DW_AT_type: di->type = a; break;
        case DW_AT_low_pc: di->low = a; break;
        case DW_AT_high_pc: di->high = a; break;
        case DW_AT_ranges: di->ranges = a; break;
        case DW_AT_location: di->location = a; break;
        case DW_AT_frame_base: di->frame_base = a; break;
        case DW_AT_abstract_origin: di->origin = a; break;
        case DW_AT_specification: di->spec = a; break;
        case DW_AT_const_value: di->const_value = a; break;
        case DW_AT_data_member_location: di->member_loc = a; break;
        case DW_AT_lower_bound: di->lower = a; break;
        case DW_AT_upper_bound: di->upper = a; break;
        case DW_AT_count: di->count = a; break;
        case DW_AT_containing_type: di->containing = a; break;
        case DW_AT_signature: di->signature = a; break;
        case DW_AT_byte_size: di->byte_size = a; break;
        case DW_AT_bit_size: di->bit_size = a; break;
        case DW_AT_data_bit_offset: di->data_bit_offset = a; break;
        case DW_AT_bit_offset: di->bit_offset = a; break;
        case DW_AT_decl_file: di->decl_file = a; break;
        case DW_AT_decl_line: di->decl_line = a; break;
        case DW_AT_call_file: di->call_file = a; break;
        case DW_AT_call_line: di->call_line = a; break;
        case DW_AT_encoding: di->encoding = a; break;
        case DW_AT_accessibility: di->access = a; break;
        case DW_AT_virtuality: di->virtuality = a; break;
        case DW_AT_inline: di->inl = a; break;
        case DW_AT_GNU_dwo_id: di->dwo_id = a; break;
        case DW_AT_stmt_list: di->stmt_list = a; break;
        case DW_AT_comp_dir: di->comp_dir = a; break;
        case DW_AT_producer: di->producer = a; break;
        case DW_AT_language: di->language = a; break;
        case DW_AT_dwo_name: case DW_AT_GNU_dwo_name: di->dwo_name = a; break;
        case DW_AT_external: di->external = flag; break;
        case DW_AT_declaration: di->declaration = flag; break;
        case DW_AT_artificial: di->artificial = flag; break;
        case DW_AT_noreturn: di->noreturn = flag; break;
        case DW_AT_prototyped: di->prototyped = flag; break;
        case DW_AT_main_subprogram: di->main = flag; break;
        case DW_AT_enum_class: di->enum_class = flag; break;
        default: break;
        }
    }
}

static u32 cval(const Attr* a, u32 dflt) {
    u64 v;
    return attr_const(a, &v) ? (v > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)v) : dflt;
}

static u32 map_file(const Unit* u, const Attr* a) {
    u64 idx;
    if (!attr_const(a, &idx)) return DW_NONE;
    if (!u->files_zero_based) {
        if (idx == 0) return DW_NONE;
        --idx;
    }
    return idx < u->file_count ? u->first_file + (u32)idx : DW_NONE;
}

static void add_fixup(DwBuild* b, const Attr* a, u32 rec, u8 kind) {
    if (!a || (a->cls != AC_REF && a->cls != AC_SIG)) return;
    Fixup f = { a->u, rec, kind, a->cls == AC_SIG };
    if (!vec_push(&b->fixups, f)) b->oom = true;
}

static bool tombstone(const Unit* u, u64 v) {
    const u64 all = u->addr_size >= 8 ? ~0ull : (1ull << (u->addr_size * 8)) - 1;
    return v >= all - 1 || (v == 0 && u->secs->image_base != 0);
}

// low/high or ranges -> extent + range slice. True if the DIE covers code.
static bool die_pc(DwBuild* b, const Unit* u, const DieInfo* di, u64* lo, u64* hi, u32* first, u32* count) {
    *first = DW_NONE;
    *count = 0;
    *lo = *hi = 0;
    if (di->ranges) {
        if (!dw_read_ranges(b, u, di->ranges, first, count, lo, hi)) return false;
        return *count > 0;
    }
    u64 low;
    if (!attr_addr(u, di->low, &low)) return false;
    u64 high = low;
    if (di->high) {
        u64 v;
        if (di->high->cls == AC_ADDR || di->high->cls == AC_ADDRX) { if (attr_addr(u, di->high, &v)) high = v; }
        else if (attr_const(di->high, &v)) high = low + v;
    }
    *lo = low;
    *hi = high;
    return high > low && !tombstone(u, low);
}

// ---- type records -----------------------------------------------------------------------------------------

static int type_kind_of(u16 tag) {
    switch (tag) {
    case DW_TAG_base_type: return DWT_BASE;
    case DW_TAG_pointer_type: return DWT_POINTER;
    case DW_TAG_reference_type: return DWT_REFERENCE;
    case DW_TAG_rvalue_reference_type: return DWT_RVALUE_REF;
    case DW_TAG_const_type: return DWT_CONST;
    case DW_TAG_volatile_type: return DWT_VOLATILE;
    case DW_TAG_restrict_type: return DWT_RESTRICT;
    case DW_TAG_atomic_type: return DWT_ATOMIC;
    case DW_TAG_typedef: return DWT_TYPEDEF;
    case DW_TAG_structure_type: return DWT_STRUCT;
    case DW_TAG_class_type: return DWT_CLASS;
    case DW_TAG_union_type: return DWT_UNION;
    case DW_TAG_enumeration_type: return DWT_ENUM;
    case DW_TAG_array_type: return DWT_ARRAY;
    case DW_TAG_subroutine_type: return DWT_FUNCTION;
    case DW_TAG_ptr_to_member_type: return DWT_PTR_TO_MEMBER;
    case DW_TAG_unspecified_type: return DWT_UNSPECIFIED;
    case DW_TAG_subrange_type: return DWT_SUBRANGE;
    default: return -1;
    }
}

// Member offset from DW_AT_data_member_location: a constant, or (DWARF 2) DW_OP_plus_uconst / DW_OP_constu.
static u64 member_location(const Attr* a) {
    u64 v;
    if (attr_const(a, &v)) return v;
    if (a && (a->cls == AC_BLOCK || a->cls == AC_EXPRLOC) && a->len > 1) {
        Cur c = cur_make(a->ptr, a->len);
        const u8 op = cur_u8(&c);
        if (op == DW_OP_plus_uconst || op == DW_OP_constu) {
            const u64 x = cur_uleb(&c);
            if (!c.bad) return x;
        }
    }
    return 0;
}

// ---- the walk ------------------------------------------------------------------------------------------------

enum Role : u8 { R_UNIT, R_FUNC, R_BLOCK, R_AGG, R_ENUM, R_FUNC_TYPE, R_ARRAY, R_SCOPE, R_OTHER };

namespace {
struct Ctx {
    u32 func, block, type;
    u16 tag;
    u8 role;
};

struct Walk {
    DwBuild* b;
    Unit* u;
    DieInfo di;
    Attr attrs[MAX_ATTRS];
    u32 attr_count;
};
}  // namespace

static u32 new_func(Walk* w, const Ctx* parent, u16 tag, u64 key) {
    DwBuild* b = w->b;
    const Unit* u = w->u;
    const DieInfo* di = &w->di;
    DwFunc f = {};
    f.die = key;
    f.cu = u->cu;
    f.name = dw_attr_str(b, u, di->name);
    f.linkage = dw_attr_str(b, u, di->linkage);
    f.type = DW_NONE;
    f.decl_file = map_file(u, di->decl_file);
    f.decl_line = cval(di->decl_line, 0);
    f.call_file = map_file(u, di->call_file);
    f.call_line = cval(di->call_line, 0);
    f.parent = parent->func;
    f.origin = DW_NONE;
    f.scope_type = (parent->role == R_AGG) ? parent->type : DW_NONE;
    f.first_var = b->vars.count;
    f.frame_base = DW_NONE;
    if (die_pc(b, u, di, &f.low, &f.high, &f.first_range, &f.range_count)) f.flags |= DWF_HAS_PC;
    if (di->external) f.flags |= DWF_EXTERNAL;
    if (di->noreturn) f.flags |= DWF_NORETURN;
    if (di->declaration) f.flags |= DWF_DECLARATION;
    if (di->artificial) f.flags |= DWF_ARTIFICIAL;
    if (di->prototyped) f.flags |= DWF_PROTOTYPED;
    if (di->main) f.flags |= DWF_MAIN;
    if (tag == DW_TAG_inlined_subroutine) f.flags |= DWF_INLINED;
    if (tag == DW_TAG_entry_point) f.flags |= DWF_ENTRY_POINT;
    u64 v;
    if (attr_const(di->inl, &v) && v != 0) f.flags |= DWF_INLINE;
    if (attr_const(di->virtuality, &v) && v != 0) f.flags |= DWF_VIRTUAL;
    if (di->frame_base) dw_read_location(b, u, di->frame_base, &f.frame_base, &f.frame_base_count);
    const u32 id = b->funcs.count;
    if (!vec_push(&b->funcs, f) || !vec_push(&b->func_keys, KeyId{ key, id })) { b->oom = true; return DW_NONE; }
    add_fixup(b, di->type, id, FIX_FUNC_TYPE);
    add_fixup(b, di->origin ? di->origin : di->spec, id, FIX_FUNC_ORIGIN);
    return id;
}

static void new_var(Walk* w, const Ctx* parent, u16 tag, u64 key) {
    DwBuild* b = w->b;
    const Unit* u = w->u;
    const DieInfo* di = &w->di;
    DwVar v = {};
    v.die = key;
    v.cu = u->cu;
    v.name = dw_attr_str(b, u, di->name);
    v.type = DW_NONE;
    v.func = parent->func;
    v.block = parent->block;
    v.decl_file = map_file(u, di->decl_file);
    v.decl_line = cval(di->decl_line, 0);
    v.first_loc = DW_NONE;
    v.origin = DW_NONE;
    if (di->external) v.flags |= DWVF_EXTERNAL;
    if (di->artificial) v.flags |= DWVF_ARTIFICIAL;
    if (di->declaration) v.flags |= DWVF_DECLARATION;
    u64 cv;
    if (attr_const(di->const_value, &cv)) { v.flags |= DWVF_CONST_VALUE; v.const_value = (i64)cv; }
    if (di->location) dw_read_location(b, u, di->location, &v.first_loc, &v.loc_count);
    if (tag == DW_TAG_formal_parameter) v.kind = DWV_PARAM;
    else if (parent->func == DW_NONE) v.kind = DWV_GLOBAL;
    else if (v.loc_count && (b->locs.data[v.first_loc].kind == DWL_ADDR || b->locs.data[v.first_loc].kind == DWL_TLS))
        v.kind = DWV_STATIC;
    else v.kind = DWV_LOCAL;
    const u32 id = b->vars.count;
    if (!vec_push(&b->vars, v) || !vec_push(&b->var_keys, KeyId{ key, id })) { b->oom = true; return; }
    add_fixup(b, di->type, id, FIX_VAR_TYPE);
    add_fixup(b, di->origin ? di->origin : di->spec, id, FIX_VAR_ORIGIN);
}

static u32 new_type(Walk* w, int kind, u64 key) {
    DwBuild* b = w->b;
    const Unit* u = w->u;
    const DieInfo* di = &w->di;
    DwType t = {};
    t.die = key;
    t.kind = (u8)kind;
    t.cu = u->cu;
    t.name = dw_attr_str(b, u, di->name);
    t.target = DW_NONE;
    t.containing = DW_NONE;
    t.first = 0;
    t.decl_file = map_file(u, di->decl_file);
    t.decl_line = cval(di->decl_line, 0);
    u64 v;
    if (attr_const(di->byte_size, &v)) { t.size = v; t.flags |= DWTF_SIZE_KNOWN; }
    else if (attr_const(di->bit_size, &v)) { t.size = (v + 7) / 8; t.flags |= DWTF_SIZE_KNOWN; }
    if (attr_const(di->encoding, &v)) t.encoding = (u8)v;
    if (di->declaration) t.flags |= DWTF_DECLARATION;
    if (di->prototyped) t.flags |= DWTF_PROTOTYPED;
    if (di->enum_class) t.flags |= DWTF_ENUM_CLASS;
    if ((kind == DWT_POINTER || kind == DWT_REFERENCE || kind == DWT_RVALUE_REF || kind == DWT_PTR_TO_MEMBER) &&
        !(t.flags & DWTF_SIZE_KNOWN)) {
        t.size = u->addr_size;
        t.flags |= DWTF_SIZE_KNOWN;
    }
    const u32 id = b->types.count;
    if (!vec_push(&b->types, t) || !vec_push(&b->type_keys, KeyId{ key, id })) { b->oom = true; return DW_NONE; }
    add_fixup(b, di->type, id, FIX_TYPE_TARGET);
    add_fixup(b, di->containing, id, FIX_TYPE_CONTAINING);
    if (di->declaration && di->signature) add_fixup(b, di->signature, id, FIX_TYPE_TARGET);
    return id;
}

static void new_member(Walk* w, const Ctx* parent, u16 tag, u64 key) {
    DwBuild* b = w->b;
    const DieInfo* di = &w->di;
    DwMember m = {};
    m.owner = parent->type;
    m.name = dw_attr_str(b, w->u, di->name);
    m.type = DW_NONE;
    m.bit_size = cval(di->bit_size, 0);
    m.access = (u8)cval(di->access, 0);
    if (tag == DW_TAG_inheritance) {
        m.flags |= DWM_BASE;
        if (cval(di->virtuality, 0)) m.flags |= DWM_VIRTUAL_BASE;
    }
    if (tag == DW_TAG_variable || (di->external && di->declaration)) m.flags |= DWM_STATIC;
    if (di->artificial) m.flags |= DWM_ARTIFICIAL;
    u64 v;
    const u64 byte_off = member_location(di->member_loc);
    m.bit_offset = byte_off * 8;
    if (attr_const(di->data_bit_offset, &v)) m.bit_offset = v;
    const u32 id = b->members.count;
    if (!vec_push(&b->members, m) || !vec_push(&b->member_keys, KeyId{ key, id })) { b->oom = true; return; }
    add_fixup(b, di->type, id, FIX_MEMBER_TYPE);
    if (m.bit_size && attr_const(di->bit_offset, &v)) {          // DWARF 2/3: MSB-relative within the storage unit
        OldBitOff o = { id, cval(di->byte_size, 0), v };
        if (!vec_push(&b->old_bitoffs, o)) b->oom = true;
    }
}

static void new_dim(Walk* w, const Ctx* parent) {
    DwBuild* b = w->b;
    const DieInfo* di = &w->di;
    DwDim d = {};
    d.owner = parent->type;
    d.index_type = DW_NONE;
    d.count = ~0ull;
    u64 v;
    if (attr_const(di->lower, &v)) d.lower = (i64)v;
    if (attr_const(di->count, &v)) d.count = v;
    else if (attr_const(di->upper, &v)) {
        // upper_bound of -1 (data forms with all bits set) marks a flexible array.
        const bool minus1 = v == ~0ull || (di->upper->form == DW_FORM_data4 && v == 0xFFFFFFFFull) ||
                            (di->upper->form == DW_FORM_data1 && v == 0xFF) || (di->upper->form == DW_FORM_data2 && v == 0xFFFF);
        if (!minus1 && (i64)v >= d.lower) d.count = v - (u64)d.lower + 1;
        else if (minus1) d.count = 0;
    }
    const u32 id = b->dims.count;
    if (!vec_push(&b->dims, d)) { b->oom = true; return; }
    add_fixup(b, di->type, id, FIX_DIM_INDEX);
}

// Handles one DIE; returns the context its children see.
static Ctx handle_die(Walk* w, const Ctx* parent, u16 tag, u64 key) {
    DwBuild* b = w->b;
    Ctx self = *parent;
    self.tag = tag;
    self.role = R_OTHER;
    switch (tag) {
    case DW_TAG_subprogram: case DW_TAG_inlined_subroutine: case DW_TAG_entry_point: {
        const u32 f = new_func(w, parent, tag, key);
        self.func = f;
        self.block = DW_NONE;
        self.role = f == DW_NONE ? R_OTHER : R_FUNC;
        return self;
    }
    case DW_TAG_lexical_block: {
        if (parent->func == DW_NONE) return self;
        DwBlock bl = {};
        bl.func = parent->func;
        bl.parent = parent->block;
        die_pc(b, w->u, &w->di, &bl.low, &bl.high, &bl.first_range, &bl.range_count);
        self.block = b->blocks.count;
        if (!vec_push(&b->blocks, bl)) b->oom = true;
        self.role = R_BLOCK;
        return self;
    }
    case DW_TAG_variable: case DW_TAG_formal_parameter:
        if (parent->role == R_FUNC_TYPE) {
            if (tag == DW_TAG_formal_parameter) {
                const u32 id = b->params.count;
                if (!vec_push(&b->params, DW_NONE) || !vec_push(&b->param_owner, parent->type)) { b->oom = true; break; }
                add_fixup(b, w->di.type, id, FIX_PARAM_TYPE);
            }
        } else if (parent->role == R_AGG && tag == DW_TAG_variable) {
            new_member(w, parent, tag, key);                 // DWARF 5 static data member
        } else if (parent->role != R_OTHER && parent->role != R_ENUM && parent->role != R_ARRAY) {
            new_var(w, parent, tag, key);
        }
        return self;
    case DW_TAG_member: case DW_TAG_inheritance:
        if (parent->role == R_AGG) new_member(w, parent, tag, key);
        return self;
    case DW_TAG_enumerator:
        if (parent->role == R_ENUM) {
            DwEnumerator e = {};
            e.owner = parent->type;
            e.name = dw_attr_str(b, w->u, w->di.name);
            u64 v;
            if (attr_const(w->di.const_value, &v)) e.value = (i64)v;
            if (!vec_push(&b->enums, e)) b->oom = true;
        }
        return self;
    case DW_TAG_unspecified_parameters:
        if (parent->role == R_FUNC_TYPE) b->types.data[parent->type].flags |= DWTF_VARARGS;
        else if (parent->role == R_FUNC) b->funcs.data[parent->func].flags |= DWF_VARARGS;
        return self;
    case DW_TAG_subrange_type:
        if (parent->role == R_ARRAY) { new_dim(w, parent); return self; }
        break;
    case DW_TAG_namespace: case DW_TAG_compile_unit: case DW_TAG_type_unit: case DW_TAG_partial_unit:
        self.role = R_SCOPE;
        return self;
    default: break;
    }
    const int kind = type_kind_of(tag);
    if (kind < 0) return self;
    const u32 t = new_type(w, kind, key);
    if (t == DW_NONE) return self;
    self.type = t;
    switch (kind) {
    case DWT_STRUCT: case DWT_CLASS: case DWT_UNION: self.role = R_AGG; break;
    case DWT_ENUM: self.role = R_ENUM; break;
    case DWT_FUNCTION: self.role = R_FUNC_TYPE; break;
    case DWT_ARRAY: self.role = R_ARRAY; break;
    default: break;
    }
    return self;
}

// Reads the attributes of one DIE (its abbreviation code already consumed).
static void read_attrs(Walk* w, Cur* c, const Abbrev* ab) {
    const AttrSpec* sp = w->b->specs.data + ab->first_spec;
    w->attr_count = 0;
    Attr scratch;
    for (u32 i = 0; i < ab->spec_count && !c->bad; ++i) {
        Attr* a = w->attr_count < MAX_ATTRS ? &w->attrs[w->attr_count++] : &scratch;
        a->at = sp[i].at;
        read_form(w->u, c, sp[i].form, sp[i].implicit, a, 0);
    }
}

// Unit header at `off` in `sec`; sets the unit fields and returns the offset of the first DIE (0 = bad).
static u64 unit_header(const u8* base, u64 size, u64 off, u8 sec, Unit* u) {
    Cur c = cur_make(base + off, size - off);
    u32 osz;
    const u64 len = cur_initial_length(&c, &osz);
    if (c.bad || len > cur_left(&c) || len < 7) return 0;
    const u64 hdr = (u64)(c.p - (base + off));
    u->off = off;
    u->end = off + hdr + len;
    u->offset_size = (u8)osz;
    c.end = c.p + len;
    u->version = cur_u16(&c);
    if (u->version < 2 || u->version > 5) return 0;
    if (u->version >= 5) {
        u->unit_type = cur_u8(&c);
        u->addr_size = cur_u8(&c);
        u->abbrev_off = cur_uN(&c, osz);
        if (u->unit_type == DW_UT_type || u->unit_type == DW_UT_split_type) {
            u->type_sig = cur_u64(&c);
            u->type_off = cur_uN(&c, osz);
        } else if (u->unit_type == DW_UT_skeleton || u->unit_type == DW_UT_split_compile) {
            u->dwo_id = cur_u64(&c);
        } else if (u->unit_type != DW_UT_compile && u->unit_type != DW_UT_partial) {
            return 0;
        }
    } else {
        u->abbrev_off = cur_uN(&c, osz);
        u->addr_size = cur_u8(&c);
        u->unit_type = sec == DWS_TYPES ? DW_UT_type : DW_UT_compile;
        if (sec == DWS_TYPES) {
            u->type_sig = cur_u64(&c);
            u->type_off = cur_uN(&c, osz);
        }
    }
    if (c.bad || (u->addr_size != 4 && u->addr_size != 8 && u->addr_size != 2)) return 0;
    return (u64)(c.p - base);
}

static void unit_bases(Unit* u, const DieInfo* di, const Attr* attrs, u32 n) {
    for (u32 i = 0; i < n; ++i) {
        const Attr* a = &attrs[i];
        if (a->cls != AC_SECOFF && a->cls != AC_CONST) continue;
        switch (a->at) {
        case DW_AT_str_offsets_base: u->str_offsets_base = a->u; u->has_str_base = true; break;
        case DW_AT_addr_base: case DW_AT_GNU_addr_base: u->addr_base = a->u; u->has_addr_base = true; break;
        case DW_AT_rnglists_base: u->rnglists_base = a->u; u->has_rng_base = true; break;
        case DW_AT_loclists_base: u->loclists_base = a->u; u->has_loc_base = true; break;
        case DW_AT_GNU_ranges_base: u->ranges_base = a->u; break;
        default: break;
        }
    }
    (void)di;
    // Defaults: DWARF 5 contributions start after their 8 / 16-byte headers (split units have no base attrs).
    const u64 hdr = u->offset_size == 8 ? 16 : 8;
    if (!u->has_str_base && u->version >= 5) u->str_offsets_base = hdr;
    if (!u->has_rng_base && u->version >= 5 && u->split) u->rnglists_base = hdr + 4;
    if (!u->has_loc_base && u->version >= 5 && u->split) u->loclists_base = hdr + 4;
}

static u32 find_skeleton(DwBuild* b, u64 dwo_id) {
    for (u32 i = 0; i < b->cus.count; ++i)
        if (dwo_id && b->cus.data[i].dwo_id == dwo_id && b->cus.data[i].unit_type != DW_UT_split_compile)
            return i;
    return DW_NONE;
}

static void walk_unit(DwBuild* b, Unit* u, u64 die_off) {
    Walk* w = (Walk*)malloc(sizeof(Walk));
    Ctx* stack = (Ctx*)malloc(MAX_DEPTH * sizeof(Ctx));
    if (!w || !stack) { free(w); free(stack); b->oom = true; return; }
    w->b = b;
    w->u = u;
    Cur c = cur_make(u->base + die_off, u->end - die_off);

    // Root DIE: unit attributes first (bases are needed to read the others).
    const u64 root_key = u->key_base + die_off;
    const u64 code = cur_uleb(&c);
    const Abbrev* ab = c.bad || code == 0 ? nullptr : abbrev_find(b, u->abbrevs, code);
    if (!ab) { dw_warn(b->d, "unit at 0x%llx: bad root DIE", (unsigned long long)u->off); ++b->d->stats.bad_units; free(w); free(stack); return; }
    read_attrs(w, &c, ab);
    ++b->dies;
    die_info(w->attrs, w->attr_count, &w->di);
    const DieInfo* di = &w->di;
    unit_bases(u, di, w->attrs, w->attr_count);
    u64 v;
    if (u->version < 5 && attr_const(di->dwo_id, &v)) u->dwo_id = v;

    DwCu cu = {};
    cu.offset = u->key_base + u->off;
    cu.die = root_key;
    cu.version = u->version;
    cu.unit_type = u->unit_type;
    cu.addr_size = u->addr_size;
    cu.offset_size = u->offset_size;
    cu.type_sig = u->type_sig;
    cu.dwo_id = u->dwo_id;
    cu.first_range = DW_NONE;
    cu.first_file = 0;
    cu.first_func = b->funcs.count;
    if (u->split) {                                     // inherit from the skeleton
        const u32 sk = find_skeleton(b, u->dwo_id);
        if (sk == DW_NONE && u->unit_type != DW_UT_split_type && u->unit_type != DW_UT_type) {
            dw_warn(b->d, "split unit without a matching skeleton");
        } else if (sk != DW_NONE) {
            DwCu* s = &b->cus.data[sk];
            s->flags |= DWCU_SPLIT_DONE;
            u->addr_base = s->addr_base;
            u->low_pc = s->low_pc;
            u->first_file = s->first_file;
            u->file_count = s->file_count;
            u->files_zero_based = s->version >= 5;
            cu.comp_dir = s->comp_dir;
        }
    }
    cu.addr_base = u->addr_base;
    u64 lo = 0, hi = 0;
    if (attr_addr(u, di->low, &v)) u->low_pc = v;
    cu.low_pc = u->low_pc;
    u->cu = b->cus.count;
    if (di->ranges || di->low) {
        die_pc(b, u, di, &lo, &hi, &cu.first_range, &cu.range_count);
        if (!di->ranges && hi > lo) {
            cu.first_range = b->ranges.count;
            cu.range_count = 1;
            if (!vec_push(&b->ranges, DwRange{ lo, hi })) b->oom = true;
        }
    }
    cu.name = dw_attr_str(b, u, di->name);
    if (di->comp_dir) cu.comp_dir = dw_attr_str(b, u, di->comp_dir);
    cu.producer = dw_attr_str(b, u, di->producer);
    cu.dwo_name = dw_attr_str(b, u, di->dwo_name);
    cu.language = (u16)cval(di->language, 0);
    if (di->stmt_list && (di->stmt_list->cls == AC_SECOFF || di->stmt_list->cls == AC_CONST))
        dw_line_table(b, u, di->stmt_list->u, cu.comp_dir);
    cu.first_file = u->first_file;
    cu.file_count = u->file_count;
    if (!vec_push(&b->cus, cu)) { b->oom = true; free(w); free(stack); return; }
    if (u->type_sig) {
        SigKey sk = { u->type_sig, u->key_base + u->off + u->type_off };
        if (!vec_push(&b->sigs, sk)) b->oom = true;
    }

    Ctx root = { DW_NONE, DW_NONE, DW_NONE, ab->tag, R_SCOPE };
    u32 depth = 0;
    if (ab->children) {
        while (!c.bad && c.p < c.end && !b->oom) {
            const u64 key = u->key_base + (u64)(c.p - u->base);
            const u64 cd = cur_uleb(&c);
            if (c.bad) break;
            if (cd == 0) {                              // end of a sibling list
                if (depth == 0) break;
                --depth;
                if (depth < MAX_DEPTH && stack[depth].role == R_FUNC) {
                    DwFunc* f = &b->funcs.data[stack[depth].func];
                    f->var_count = b->vars.count - f->first_var;
                }
                continue;
            }
            const Abbrev* a = abbrev_find(b, u->abbrevs, cd);
            if (!a) { dw_warn(b->d, "unknown abbreviation code"); c.bad = true; break; }
            read_attrs(w, &c, a);
            if (c.bad) break;
            ++b->dies;
            die_info(w->attrs, w->attr_count, &w->di);
            const Ctx* parent = depth == 0 ? &root : depth <= MAX_DEPTH ? &stack[depth - 1] : nullptr;
            Ctx self;
            if (parent && parent->role != R_OTHER) self = handle_die(w, parent, a->tag, key);
            else {
                // Children of DIEs we don't model (call sites, template parameters, ...) are skipped.
                self = parent ? *parent : root;
                self.role = R_OTHER;
            }
            if (a->children) {
                if (depth < MAX_DEPTH) stack[depth] = self;
                else dw_warn(b->d, "DIE tree deeper than %u", MAX_DEPTH);
                ++depth;
            }
        }
        // Close functions left open by a truncated unit.
        for (u32 i = depth < MAX_DEPTH ? depth : MAX_DEPTH; i-- > 0;)
            if (stack[i].role == R_FUNC) {
                DwFunc* f = &b->funcs.data[stack[i].func];
                f->var_count = b->vars.count - f->first_var;
            }
    }
    if (c.bad) { dw_warn(b->d, "unit at 0x%llx is truncated or malformed", (unsigned long long)u->off); ++b->d->stats.bad_units; }
    DwCu* cr = &b->cus.data[u->cu];
    cr->func_count = b->funcs.count - cr->first_func;
    free(w);
    free(stack);
}

static void walk_section(DwBuild* b, const DwarfSections* secs, u8 sec, u64 key_base, bool split) {
    const DwSection* s = &secs->sec[sec];
    if (!s->data) return;
    u64 off = 0;
    u32 n = 0;
    while (off + 11 <= s->size && !b->oom && n < 10000000) {
        Unit u = {};
        u.secs = secs;
        u.addr_secs = split ? b->main_secs : secs;
        u.base = s->data;
        u.sec_size = s->size;
        u.key_base = key_base;
        u.sec = sec;
        u.split = split;
        const u64 die = unit_header(s->data, s->size, off, sec, &u);
        if (!die) {
            dw_warn(b->d, "bad unit header at 0x%llx in %s", (unsigned long long)off, dwarf_section_name(sec));
            ++b->d->stats.bad_units;
            if (u.end > off && u.end <= s->size) { off = u.end; continue; }
            break;
        }
        ++n;
        u.abbrevs = abbrev_set(b, secs, u.abbrev_off);
        if (u.abbrevs == DW_NONE) { dw_warn(b->d, "bad abbreviation offset"); ++b->d->stats.bad_units; }
        else if (die < u.end) walk_unit(b, &u, die);
        off = u.end;
    }
    b->d->stats.units += n;
}

// ---- resolution ------------------------------------------------------------------------------------------------

static u32 key_lookup(const Vec<KeyId>* t, u64 key) {
    u32 lo = 0, hi = t->count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (t->data[mid].key < key) lo = mid + 1;
        else hi = mid;
    }
    return lo < t->count && t->data[lo].key == key ? t->data[lo].id : DW_NONE;
}

static bool sort_keys(Vec<KeyId>* v) {
    if (v->count < 2) return true;
    KeyId* tmp = (KeyId*)malloc((size_t)v->count * sizeof(KeyId));
    if (!tmp) return false;
    radix_sort(v->data, tmp, v->count, [](const KeyId& k) { return k.key; });
    free(tmp);
    return true;
}

// Element / storage size behind typedefs and qualifiers (0 if unknown).
static u64 type_size(const Vec<DwType>* types, u32 t) {
    for (u32 guard = 0; t != DW_NONE && t < types->count && guard < 32; ++guard) {
        const DwType* ty = &types->data[t];
        if (ty->flags & DWTF_SIZE_KNOWN) return ty->size;
        if (ty->kind == DWT_TYPEDEF || ty->kind == DWT_CONST || ty->kind == DWT_VOLATILE || ty->kind == DWT_RESTRICT ||
            ty->kind == DWT_ATOMIC || ((ty->flags & DWTF_DECLARATION) && ty->kind != DWT_ARRAY))
            t = ty->target;
        else return 0;
    }
    return 0;
}

// Groups side-table records by owner (stable) and sets first / count on the owners.
template <class T> static bool group_by_owner(Vec<T>* v, Vec<DwType>* types) {
    if (v->count > 1) {
        T* tmp = (T*)malloc((size_t)v->count * sizeof(T));
        if (!tmp) return false;
        radix_sort(v->data, tmp, v->count, [](const T& x) { return x.owner; });
        free(tmp);
    }
    for (u32 i = 0; i < v->count; ++i) {
        const u32 o = v->data[i].owner;
        if (o >= types->count) continue;
        if (types->data[o].count == 0) types->data[o].first = i;
        ++types->data[o].count;
    }
    return true;
}

static void resolve(DwBuild* b) {
    if (!sort_keys(&b->type_keys) || !sort_keys(&b->func_keys) || !sort_keys(&b->var_keys) || !sort_keys(&b->member_keys)) {
        b->oom = true;
        return;
    }
    if (b->sigs.count > 1)
        qsort(b->sigs.data, b->sigs.count, sizeof(SigKey), [](const void* x, const void* y) {
            const u64 p = ((const SigKey*)x)->sig, q = ((const SigKey*)y)->sig;
            return p < q ? -1 : p > q ? 1 : 0;
        });
    for (u32 i = 0; i < b->fixups.count; ++i) {
        const Fixup* f = &b->fixups.data[i];
        u64 key = f->key;
        if (f->sig) {
            u32 lo = 0, hi = b->sigs.count;
            while (lo < hi) {
                const u32 mid = (lo + hi) / 2;
                if (b->sigs.data[mid].sig < key) lo = mid + 1;
                else hi = mid;
            }
            if (lo >= b->sigs.count || b->sigs.data[lo].sig != key) continue;
            key = b->sigs.data[lo].key;
        }
        switch (f->kind) {
        case FIX_TYPE_TARGET: {
            const u32 t = key_lookup(&b->type_keys, key);
            if (t != f->rec) b->types.data[f->rec].target = t;
            break;
        }
        case FIX_TYPE_CONTAINING: b->types.data[f->rec].containing = key_lookup(&b->type_keys, key); break;
        case FIX_MEMBER_TYPE: b->members.data[f->rec].type = key_lookup(&b->type_keys, key); break;
        case FIX_PARAM_TYPE: b->params.data[f->rec] = key_lookup(&b->type_keys, key); break;
        case FIX_DIM_INDEX: b->dims.data[f->rec].index_type = key_lookup(&b->type_keys, key); break;
        case FIX_FUNC_TYPE: b->funcs.data[f->rec].type = key_lookup(&b->type_keys, key); break;
        case FIX_VAR_TYPE: b->vars.data[f->rec].type = key_lookup(&b->type_keys, key); break;
        case FIX_FUNC_ORIGIN: {
            const u32 o = key_lookup(&b->func_keys, key);
            if (o != f->rec) b->funcs.data[f->rec].origin = o;
            break;
        }
        case FIX_VAR_ORIGIN: {
            const u32 o = key_lookup(&b->var_keys, key);
            if (o != DW_NONE && o != f->rec) { b->vars.data[f->rec].origin = o; break; }
            // Definition of a static data member: name / type come from the member declaration.
            const u32 m = key_lookup(&b->member_keys, key);
            DwVar* v = &b->vars.data[f->rec];
            if (m != DW_NONE) {
                if (!v->name) v->name = b->members.data[m].name;
                if (v->type == DW_NONE) v->type = b->members.data[m].type;
            }
            break;
        }
        default: break;
        }
    }

    // Declarations completed through a type signature take the definition's name.
    for (u32 i = 0; i < b->types.count; ++i) {
        DwType* t = &b->types.data[i];
        if ((t->flags & DWTF_DECLARATION) && !t->name && t->target < b->types.count) t->name = b->types.data[t->target].name;
    }

    // Inherit names / types / declarations along abstract-origin and specification chains.
    for (u32 i = 0; i < b->funcs.count; ++i) {
        DwFunc* f = &b->funcs.data[i];
        u32 o = f->origin;
        for (u32 guard = 0; o != DW_NONE && o < b->funcs.count && guard < 8; ++guard) {
            const DwFunc* src = &b->funcs.data[o];
            if (!f->name) f->name = src->name;
            if (!f->linkage) f->linkage = src->linkage;
            if (f->type == DW_NONE) f->type = src->type;
            if (f->decl_file == DW_NONE) { f->decl_file = src->decl_file; f->decl_line = src->decl_line; }
            if (f->scope_type == DW_NONE) f->scope_type = src->scope_type;
            f->flags |= src->flags & (DWF_EXTERNAL | DWF_NORETURN | DWF_PROTOTYPED | DWF_VARARGS | DWF_VIRTUAL | DWF_MAIN);
            o = src->origin;
        }
    }
    for (u32 i = 0; i < b->vars.count; ++i) {
        DwVar* v = &b->vars.data[i];
        u32 o = v->origin;
        for (u32 guard = 0; o != DW_NONE && o < b->vars.count && guard < 8; ++guard) {
            const DwVar* src = &b->vars.data[o];
            if (!v->name) v->name = src->name;
            if (v->type == DW_NONE) v->type = src->type;
            if (v->decl_file == DW_NONE) { v->decl_file = src->decl_file; v->decl_line = src->decl_line; }
            v->flags |= src->flags & DWVF_EXTERNAL;
            if (!(v->flags & DWVF_CONST_VALUE) && (src->flags & DWVF_CONST_VALUE)) {
                v->flags |= DWVF_CONST_VALUE;
                v->const_value = src->const_value;
            }
            o = src->origin;
        }
    }

    // DWARF 2/3 bitfields: DW_AT_bit_offset counts from the MSB of the storage unit.
    for (u32 i = 0; i < b->old_bitoffs.count; ++i) {
        const OldBitOff* o = &b->old_bitoffs.data[i];
        DwMember* m = &b->members.data[o->member];
        const u64 storage = o->byte_size ? o->byte_size : type_size(&b->types, m->type);
        if (storage && storage * 8 >= o->bit_offset + m->bit_size) m->bit_offset += storage * 8 - o->bit_offset - m->bit_size;
    }

    // Side tables grouped by owner; params carry their owner in a parallel array.
    if (!group_by_owner(&b->members, &b->types) || !group_by_owner(&b->enums, &b->types) ||
        !group_by_owner(&b->dims, &b->types)) { b->oom = true; return; }
    struct ParamRec { u32 owner, type; };
    if (b->params.count) {
        ParamRec* pr = (ParamRec*)malloc((size_t)b->params.count * 2 * sizeof(ParamRec));
        if (!pr) { b->oom = true; return; }
        for (u32 i = 0; i < b->params.count; ++i) pr[i] = { b->param_owner.data[i], b->params.data[i] };
        radix_sort(pr, pr + b->params.count, b->params.count, [](const ParamRec& x) { return x.owner; });
        for (u32 i = 0; i < b->params.count; ++i) {
            b->params.data[i] = pr[i].type;
            const u32 o = pr[i].owner;
            if (o >= b->types.count) continue;
            if (b->types.data[o].count == 0) b->types.data[o].first = i;
            ++b->types.data[o].count;
        }
        free(pr);
    }

    // Array sizes from their dimensions.
    for (u32 i = 0; i < b->types.count; ++i) {
        DwType* t = &b->types.data[i];
        if (t->kind != DWT_ARRAY || (t->flags & DWTF_SIZE_KNOWN)) continue;
        u64 n = type_size(&b->types, t->target);
        if (!n) continue;
        bool known = true;
        for (u32 k = 0; k < t->count && t->first + k < b->dims.count; ++k) {
            const u64 cnt = b->dims.data[t->first + k].count;
            if (cnt == ~0ull || (cnt && n > ~0ull / cnt)) { known = false; break; }
            n *= cnt;
        }
        if (known) { t->size = n; t->flags |= DWTF_SIZE_KNOWN; }
    }
}

// ---- assembly --------------------------------------------------------------------------------------------------

template <class T> static bool freeze(Arena* a, Vec<T>* v, T** out, u32* count) {
    *count = v->count;
    *out = nullptr;
    if (v->count) {
        *out = arena_push_array<T>(a, v->count);
        if (!*out) return false;
        memcpy(*out, v->data, (size_t)v->count * sizeof(T));
    }
    vec_free(v);
    return true;
}

static void build_free(DwBuild* b) {
    vec_free(&b->strs); vec_free(&b->cus); vec_free(&b->funcs); vec_free(&b->vars); vec_free(&b->locs);
    vec_free(&b->blocks); vec_free(&b->ranges); vec_free(&b->types); vec_free(&b->members); vec_free(&b->enums);
    vec_free(&b->params); vec_free(&b->param_owner); vec_free(&b->dims); vec_free(&b->files); vec_free(&b->lines);
    vec_free(&b->seqs); vec_free(&b->type_keys); vec_free(&b->func_keys); vec_free(&b->var_keys); vec_free(&b->member_keys);
    vec_free(&b->fixups); vec_free(&b->sigs); vec_free(&b->old_bitoffs); vec_free(&b->line_cache);
    vec_free(&b->abbrevs); vec_free(&b->specs); vec_free(&b->abbrev_sets);
    free(b->strmap.keys);
    free(b->strmap.vals);
    b->strmap = {};
}

bool dwarf_open(Dwarf* d, const DwarfSections* secs, const DwarfSections* const* dwos, u32 dwo_count) {
    *d = {};
    const f64 t0 = timer_now();
    if (!secs || (!secs->sec[DWS_INFO].data && !secs->sec[DWS_LINE].data && !secs->sec[DWS_TYPES].data)) return false;
    if (!arena_init(&d->arena, 64 * GiB)) return false;
    d->secs = secs;
    DwBuild* b = (DwBuild*)calloc(1, sizeof(DwBuild));
    if (!b) { arena_free(&d->arena); return false; }
    b->d = d;
    b->main_secs = secs;
    vec_push(&b->strs, '\0');

    walk_section(b, secs, DWS_INFO, 0, secs->dwo);
    walk_section(b, secs, DWS_TYPES, DW_KEY_TYPES, secs->dwo);
    for (u32 i = 0; i < dwo_count && i < 0x3FFF && !b->oom; ++i) {
        if (!dwos || !dwos[i]) continue;
        b->dwo_index = i + 1;
        const u64 kb = 1ull << 62 | (u64)(i + 1) << 44;
        walk_section(b, dwos[i], DWS_INFO, kb, true);
        walk_section(b, dwos[i], DWS_TYPES, kb | DW_KEY_TYPES, true);
    }
    // A line table nobody references (e.g. stripped .debug_info): read it standalone.
    if (!secs->sec[DWS_INFO].data && secs->sec[DWS_LINE].data) {
        Unit u = {};
        u.secs = u.addr_secs = secs;
        u.addr_size = secs->addr_size ? secs->addr_size : 8;
        u.offset_size = 4;
        u.cu = DW_NONE;
        u64 off = 0;
        const DwSection* ls = &secs->sec[DWS_LINE];
        while (off + 4 < ls->size) {
            Cur c = cur_make(ls->data + off, ls->size - off);
            u32 osz;
            const u64 len = cur_initial_length(&c, &osz);
            if (c.bad || len > cur_left(&c)) break;
            dw_line_table(b, &u, off, 0);
            off += (u64)(c.p - (ls->data + off)) + len;
        }
    }
    if (!b->oom) resolve(b);
    if (!b->oom) dw_lines_finish(b);

    // Top-level functions with code, sorted by start.
    Vec<u32> by_addr = {};
    for (u32 i = 0; i < b->funcs.count && !b->oom; ++i) {
        const DwFunc* f = &b->funcs.data[i];
        if ((f->flags & DWF_HAS_PC) && !(f->flags & DWF_INLINED) && f->parent == DW_NONE && !vec_push(&by_addr, i)) b->oom = true;
    }
    if (by_addr.count > 1 && !b->oom) {
        struct Pair { u64 lo; u32 id; };
        Pair* p = (Pair*)malloc((size_t)by_addr.count * 2 * sizeof(Pair));
        if (p) {
            for (u32 i = 0; i < by_addr.count; ++i) p[i] = { b->funcs.data[by_addr.data[i]].low, by_addr.data[i] };
            radix_sort(p, p + by_addr.count, by_addr.count, [](const Pair& x) { return x.lo; });
            for (u32 i = 0; i < by_addr.count; ++i) by_addr.data[i] = p[i].id;
            free(p);
        } else b->oom = true;
    }

    // File-scope / static DW_TAG_variable records with DWL_ADDR, sorted by address.
    Vec<DwGlobal> globals = {};
    for (u32 i = 0; i < b->vars.count && !b->oom; ++i) {
        const DwVar& v = b->vars.data[i];
        if ((v.kind != DWV_GLOBAL && v.kind != DWV_STATIC) || (v.flags & DWVF_DECLARATION) || !v.name ||
            !v.loc_count || v.first_loc >= b->locs.count)
            continue;
        const DwLoc& l = b->locs.data[v.first_loc];
        if (l.kind != DWL_ADDR) continue;
        if (!vec_push(&globals, DwGlobal{ (u64)l.value, i, v.name, v.type })) b->oom = true;
    }
    if (globals.count > 1 && !b->oom) {
        DwGlobal* tmp = (DwGlobal*)malloc((size_t)globals.count * sizeof(DwGlobal));
        if (tmp) {
            radix_sort(globals.data, tmp, globals.count, [](const DwGlobal& g) { return g.addr; });
            free(tmp);
        } else b->oom = true;
    }

    d->stats.dies = (u32)(b->dies > 0xFFFFFFFFull ? 0xFFFFFFFFu : b->dies);
    bool ok = !b->oom;
    Arena* a = &d->arena;
    ok = ok && freeze(a, &b->strs, &d->strs, &d->strs_size) && freeze(a, &b->cus, &d->cus, &d->cu_count) &&
         freeze(a, &b->funcs, &d->funcs, &d->func_count) && freeze(a, &b->vars, &d->vars, &d->var_count) &&
         freeze(a, &b->locs, &d->locs, &d->loc_count) && freeze(a, &b->blocks, &d->blocks, &d->block_count) &&
         freeze(a, &b->ranges, &d->ranges, &d->range_count) && freeze(a, &b->types, &d->types, &d->type_count) &&
         freeze(a, &b->members, &d->members, &d->member_count) &&
         freeze(a, &b->enums, &d->enumerators, &d->enumerator_count) &&
         freeze(a, &b->params, &d->type_params, &d->type_param_count) && freeze(a, &b->dims, &d->dims, &d->dim_count) &&
         freeze(a, &b->files, &d->files, &d->file_count) && freeze(a, &b->lines, &d->lines, &d->line_count) &&
         freeze(a, &by_addr, &d->funcs_by_addr, &d->funcs_by_addr_count) &&
         freeze(a, &globals, &d->globals, &d->global_count);
    vec_free(&globals);
    vec_free(&by_addr);
    build_free(b);
    free(b);
    if (!ok) {
        dw_warn(d, "out of memory");
        arena_free(&d->arena);
        const DwarfStats st = d->stats;
        char w[sizeof(d->warnings)];
        memcpy(w, d->warnings, sizeof(w));
        *d = {};
        d->stats = st;
        memcpy(d->warnings, w, sizeof(w));
        return false;
    }
    d->stats.parse_ms = (timer_now() - t0) * 1000.0;
    return true;
}

void dwarf_free(Dwarf* d) {
    arena_free(&d->arena);
    *d = {};
}

// ---- queries -----------------------------------------------------------------------------------------------------

u32 dwarf_func_at(const Dwarf* d, u64 addr) {
    u32 lo = 0, hi = d->funcs_by_addr_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (d->funcs[d->funcs_by_addr[mid]].low <= addr) lo = mid + 1;
        else hi = mid;
    }
    // Walk back over a few candidates: extents may nest (ranges) or overlap.
    for (u32 i = lo, n = 0; i-- > 0 && n < 8; ++n) {
        const DwFunc* f = &d->funcs[d->funcs_by_addr[i]];
        if (addr < f->high) {
            if (!f->range_count) return d->funcs_by_addr[i];
            for (u32 r = 0; r < f->range_count; ++r) {
                const DwRange* rg = &d->ranges[f->first_range + r];
                if (addr >= rg->lo && addr < rg->hi) return d->funcs_by_addr[i];
            }
        }
    }
    return DW_NONE;
}

template <class T> static u32 by_die(const T* recs, u32 n, u64 die) {
    // Records are appended in DIE order per section, so binary search works within the main .debug_info range.
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (recs[mid].die < die) lo = mid + 1;
        else hi = mid;
    }
    if (lo < n && recs[lo].die == die) return lo;
    for (u32 i = 0; i < n; ++i)
        if (recs[i].die == die) return i;
    return DW_NONE;
}

u32 dwarf_func_by_die(const Dwarf* d, u64 die) { return by_die(d->funcs, d->func_count, die); }
u32 dwarf_type_by_die(const Dwarf* d, u64 die) { return by_die(d->types, d->type_count, die); }

u32 dwarf_type_complete(const Dwarf* d, u32 t) {
    for (u32 guard = 0; t < d->type_count && guard < 4; ++guard) {
        const DwType* ty = &d->types[t];
        const bool agg = ty->kind == DWT_STRUCT || ty->kind == DWT_CLASS || ty->kind == DWT_UNION || ty->kind == DWT_ENUM;
        if (!agg || !(ty->flags & DWTF_DECLARATION) || ty->target == DW_NONE) return t;
        t = ty->target;
    }
    return t;
}

const char* dwarf_type_kind_name(u8 kind) {
    static const char* const names[DWT_COUNT] = { "base", "pointer", "reference", "rvalue_ref", "const", "volatile",
        "restrict", "atomic", "typedef", "struct", "class", "union", "enum", "array", "function", "ptr_to_member",
        "unspecified", "subrange" };
    return kind < DWT_COUNT ? names[kind] : "?";
}

static void append(char* buf, u32 cap, u32* n, const char* s) {
    while (*s && *n + 1 < cap) buf[(*n)++] = *s++;
    buf[*n] = 0;
}

static void type_text(const Dwarf* d, u32 t, char* buf, u32 cap, u32* n, u32 depth) {
    if (t == DW_NONE || t >= d->type_count) { append(buf, cap, n, "void"); return; }
    if (depth > 16) { append(buf, cap, n, "..."); return; }
    const DwType* ty = &d->types[t];
    const char* name = dwarf_str(d, ty->name);
    switch (ty->kind) {
    case DWT_POINTER: case DWT_REFERENCE: case DWT_RVALUE_REF:
        type_text(d, ty->target, buf, cap, n, depth + 1);
        append(buf, cap, n, ty->kind == DWT_POINTER ? " *" : ty->kind == DWT_REFERENCE ? " &" : " &&");
        return;
    case DWT_CONST: case DWT_VOLATILE: case DWT_RESTRICT: case DWT_ATOMIC:
        append(buf, cap, n, ty->kind == DWT_CONST ? "const " : ty->kind == DWT_VOLATILE ? "volatile " :
                            ty->kind == DWT_RESTRICT ? "restrict " : "_Atomic ");
        type_text(d, ty->target, buf, cap, n, depth + 1);
        return;
    case DWT_STRUCT: case DWT_CLASS: case DWT_UNION: case DWT_ENUM:
        append(buf, cap, n, ty->kind == DWT_STRUCT ? "struct " : ty->kind == DWT_CLASS ? "class " :
                            ty->kind == DWT_UNION ? "union " : "enum ");
        append(buf, cap, n, *name ? name : "<anonymous>");
        return;
    case DWT_ARRAY: {
        type_text(d, ty->target, buf, cap, n, depth + 1);
        append(buf, cap, n, " ");
        for (u32 k = 0; k < ty->count && ty->first + k < d->dim_count; ++k) {
            char dim[32];
            const u64 c = d->dims[ty->first + k].count;
            if (c == ~0ull) snprintf(dim, sizeof(dim), "[]");
            else snprintf(dim, sizeof(dim), "[%llu]", (unsigned long long)c);
            append(buf, cap, n, dim);
        }
        return;
    }
    case DWT_FUNCTION: {
        type_text(d, ty->target, buf, cap, n, depth + 1);
        append(buf, cap, n, " (");
        for (u32 k = 0; k < ty->count && ty->first + k < d->type_param_count; ++k) {
            if (k) append(buf, cap, n, ", ");
            type_text(d, d->type_params[ty->first + k], buf, cap, n, depth + 1);
        }
        if (ty->flags & DWTF_VARARGS) append(buf, cap, n, ty->count ? ", ..." : "...");
        append(buf, cap, n, ")");
        return;
    }
    case DWT_PTR_TO_MEMBER:
        type_text(d, ty->target, buf, cap, n, depth + 1);
        append(buf, cap, n, " ");
        type_text(d, ty->containing, buf, cap, n, depth + 1);
        append(buf, cap, n, "::*");
        return;
    default:
        append(buf, cap, n, *name ? name : "void");
        return;
    }
}

const char* dwarf_type_name(const Dwarf* d, u32 type, char* buf, u32 cap) {
    if (!cap) return buf;
    u32 n = 0;
    buf[0] = 0;
    type_text(d, type, buf, cap, &n, 0);
    return buf;
}
