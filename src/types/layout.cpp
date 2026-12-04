// Per-ABI layout: builtin sizes / alignments and struct / union member placement. Two rule sets, checked against
// clang's -fdump-record-layouts in the tests:
//  - MSVC (Win32 / Win64 / UEFI): bitfields share a unit only with bitfields of the same declared size; `:0`
//    only acts after a bitfield; __declspec(align) is a "required" alignment that #pragma pack can't lower.
//  - SysV / Darwin (Itanium): bitfields are packed bit by bit and only move to the next alignment unit when
//    they would span more units than their type; #pragma pack lets them straddle; unnamed bitfields don't
//    align the record.
#include "types/internal.h"
#include <stdlib.h>
#include <string.h>

void types_builtin_layout(Abi abi, u32 b, u32* size, u32* align) {
    const bool msvc = tt_is_msvc(abi);
    const bool p64 = types_pointer_size(abi) == 8;
    const bool darwin = tt_is_darwin(abi);
    u32 s = 0, a = 0;
    switch (b) {
    case T_VOID: s = 0; a = 1; break;
    case T_BOOL: case T_CHAR: case T_SCHAR: case T_UCHAR: case T_CHAR8: s = 1; break;
    case T_SHORT: case T_USHORT: case T_CHAR16: case T_FLOAT16: case T_BF16: s = 2; break;
    case T_INT: case T_UINT: case T_CHAR32: case T_FLOAT: s = 4; break;
    case T_LONG: case T_ULONG: s = msvc || !p64 ? 4 : 8; break;
    case T_LLONG: case T_ULLONG: case T_DOUBLE: s = 8; a = msvc || p64 || abi == ABI_AAPCS32 ? 8 : 4; break;
    case T_INT128: case T_UINT128: case T_FLOAT128: s = 16; break;
    case T_WCHAR: s = msvc ? 2 : 4; break;
    case T_LDOUBLE:
        if (msvc || abi == ABI_DARWIN_ARM64 || abi == ABI_DARWIN_ARM32 || abi == ABI_AAPCS32) s = 8;
        else if (p64 || darwin) s = 16;
        else { s = 12; a = 4; }
        break;
    default: s = 0; a = 1; break;
    }
    *size = s;
    *align = a ? a : (s ? s : 1);
}

static u64 align_up(u64 x, u64 a) { return a > 1 ? (x + a - 1) / a * a : x; }
static u32 max_u32(u32 a, u32 b) { return a > b ? a : b; }
static u32 min_u32(u32 a, u32 b) { return a < b ? a : b; }

// Type carries an alignment attribute itself (typedef with explicit alignment, record with __declspec(align)).
static bool align_attr(const TypeTable* t, u32 id) {
    for (u32 guard = 0; guard < 64 && id && id < t->types.count; ++guard) {
        const Type& ty = t->types.data[id];
        if (ty.kind == TK_TYPEDEF && ty.count) return true;
        if ((ty.kind == TK_STRUCT || ty.kind == TK_UNION) && ty.base) return true;
        if (ty.kind != TK_TYPEDEF && ty.kind != TK_QUAL && ty.kind != TK_ARRAY) return false;
        id = ty.base;
    }
    return false;
}

namespace {
struct ReqAlignCache {
    static constexpr u32 CAP = 1024;    // power of two
    static constexpr u32 MAX_STEPS = 8192;
    u32 key[CAP];                       // type id (0 = empty)
    u32 val[CAP];                       // cached required alignment when state == 2
    u8 state[CAP];                      // 0 = empty, 1 = visiting, 2 = done
    u32 count;
    u32 steps;
};
}   // namespace

// MSVC "required alignment" of a record (its own attribute or one of a member, recursively); 0 = none.
static u32 required_align(const TypeTable* t, u32 id, u32 depth, ReqAlignCache* cache) {
    for (u32 guard = 0; guard < 64 && id && id < t->types.count && depth < 64; ++guard) {
        const Type& ty = t->types.data[id];
        if (ty.kind == TK_TYPEDEF || ty.kind == TK_QUAL || ty.kind == TK_ARRAY) { id = ty.base; continue; }
        if ((ty.kind != TK_STRUCT && ty.kind != TK_UNION) || !(ty.flags & TF_REQALIGN)) return 0;
        if ((u64)ty.first + ty.count > t->members.count) return ty.base;
        u32 slot = ~0u;
        if (cache) {
            if (cache->steps >= ReqAlignCache::MAX_STEPS) return ty.base;
            u32 h = tt_hash_u32(id) & (ReqAlignCache::CAP - 1);
            for (u32 probe = 0; probe < ReqAlignCache::CAP; ++probe) {
                const u32 k = cache->key[h];
                if (k == id) return cache->state[h] == 2 ? cache->val[h] : 0;
                if (!k) {
                    if (cache->count < ReqAlignCache::CAP * 3 / 4) {
                        cache->key[h] = id;
                        cache->state[h] = 1;
                        ++cache->count;
                        slot = h;
                    }
                    break;
                }
                h = (h + 1) & (ReqAlignCache::CAP - 1);
            }
            ++cache->steps;
        }
        u32 r = ty.base;
        const Member* ms = t->members.data + ty.first;
        for (u32 i = 0; i < ty.count; ++i) {
            if (cache && cache->steps >= ReqAlignCache::MAX_STEPS) break;
            if (ms[i].flags & MF_BITFIELD) continue;
            if (ms[i].align && ms[i].align <= 17) r = max_u32(r, 1u << (ms[i].align - 1));
            if (align_attr(t, ms[i].type)) r = max_u32(r, type_align(t, ms[i].type));
            r = max_u32(r, required_align(t, ms[i].type, depth + 1, cache));
        }
        if (cache && slot != ~0u) {
            cache->val[slot] = r;
            cache->state[slot] = 2;
        }
        return r;
    }
    return 0;
}

static void layout_ms(TypeTable* t, Type* ty, Member* ms) {
    const bool uni = ty->kind == TK_UNION;
    u32 max_field = ty->extra && ty->extra <= 17 ? 1u << (ty->extra - 1) : 0;
    if (ty->flags & TF_PACKED) max_field = 1;
    u64 size = 0;
    u32 align = 1, req = ty->base, cur_bf_size = 0, remaining = 0;
    bool last_bf = false;
    ReqAlignCache req_cache = {};
    for (u32 i = 0; i < ty->count; ++i) {
        Member& m = ms[i];
        const u32 tsz = type_size(t, m.type);
        const u32 tal = type_align(t, m.type);
        u32 freq = m.align && m.align <= 17 ? 1u << (m.align - 1) : 0;
        if (align_attr(t, m.type)) freq = max_u32(freq, tal);
        const bool bf = (m.flags & MF_BITFIELD) != 0;
        u32 al = tal;
        if (bf) {
            al = max_u32(al, freq);
        } else {
            freq = max_u32(freq, required_align(t, m.type, 0, &req_cache));
            req = max_u32(req, freq);
        }
        if (max_field) al = min_u32(al, max_field);
        al = max_u32(al, freq);
        m.bit_offset = 0;
        if (bf && m.bit_width == 0) {
            if (!last_bf) { m.offset = uni ? 0 : (u32)size; continue; }     // ignored
            last_bf = false;
            if (uni) {
                m.offset = 0;
                if (tsz > size) size = tsz;
            } else {
                size = align_up(size, al);
                m.offset = (u32)size;
                align = max_u32(align, al);
            }
            continue;
        }
        if (bf) {
            if (!uni && last_bf && cur_bf_size == tsz && m.bit_width <= remaining) {
                m.offset = (u32)(size - cur_bf_size);
                m.bit_offset = (u8)(tsz * 8 - remaining);
                remaining -= m.bit_width;
                continue;
            }
            last_bf = true;
            cur_bf_size = tsz;
            if (uni) {
                m.offset = 0;
                if (tsz > size) size = tsz;
            } else {
                size = align_up(size, al);
                m.offset = (u32)size;
                size += tsz;
                align = max_u32(align, al);
                remaining = tsz * 8 > m.bit_width ? tsz * 8 - m.bit_width : 0;
            }
            continue;
        }
        last_bf = false;
        if (uni) {
            m.offset = 0;
            if (tsz > size) size = tsz;
        } else {
            size = align_up(size, al);
            m.offset = (u32)size;
            size += tsz;
        }
        align = max_u32(align, al);
    }
    if (req) {
        align = max_u32(align, req);
        ty->flags |= TF_REQALIGN;
    }
    if (size == 0) size = req >= 4 ? align : 4;         // MSVC C: an empty record has size 4
    size = align_up(size, align);
    ty->size = size > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)size;
    ty->align_log2 = tt_log2(align);
}

static void layout_sysv(TypeTable* t, Type* ty, Member* ms) {
    const bool uni = ty->kind == TK_UNION;
    const bool packed = (ty->flags & TF_PACKED) != 0;
    const u32 pack = ty->extra && ty->extra <= 17 ? 1u << (ty->extra - 1) : 0;
    u64 bits = 0;               // exact end of the data so far
    u32 align = 1;
    for (u32 i = 0; i < ty->count; ++i) {
        Member& m = ms[i];
        const u32 tsz = type_size(t, m.type);
        const u32 tal = type_align(t, m.type);
        const u32 explicit_align = m.align && m.align <= 17 ? 1u << (m.align - 1) : 0;
        if (m.flags & MF_BITFIELD) {
            // Alignments in bits: a packed bitfield has a 1-bit alignment (never padded).
            const u32 w = m.bit_width;
            u64 fab = packed ? 1 : (u64)tal * 8;
            u64 unpacked = (u64)tal * 8;
            if (explicit_align) fab = fab > (u64)explicit_align * 8 ? fab : (u64)explicit_align * 8;
            if (pack && w) {
                unpacked = unpacked < (u64)pack * 8 ? unpacked : (u64)pack * 8;
                fab = packed ? unpacked : (fab < (u64)pack * 8 ? fab : (u64)pack * 8);
            }
            u64 off = uni ? 0 : bits;
            if (w == 0 || (!pack && (off & (fab - 1)) + w > (u64)tsz * 8)) off = align_up(off, fab);
            else if (explicit_align && (!pack || explicit_align <= pack)) off = align_up(off, (u64)explicit_align * 8);
            m.offset = (u32)(off / 8);
            m.bit_offset = (u8)(off % 8);
            if (uni) { if (w > bits) bits = w; }
            else bits = off + w;
            if (m.name) align = max_u32(align, fab >= 8 ? (u32)(fab / 8) : 1);
            continue;
        }
        u32 fa = packed ? 1 : tal;
        if (explicit_align) fa = max_u32(fa, explicit_align);
        if (pack) fa = min_u32(fa, pack);
        const u64 off = uni ? 0 : align_up(align_up(bits, 8), (u64)fa * 8);
        m.offset = (u32)(off / 8);
        m.bit_offset = 0;
        const u64 end = off + (u64)tsz * 8;
        if (end > bits) bits = end;
        align = max_u32(align, fa);
    }
    if (ty->base) align = max_u32(align, ty->base);
    const u64 size = align_up(align_up(bits, 8) / 8, align);
    ty->size = size > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)size;
    ty->align_log2 = tt_log2(align);
}

bool types_layout_record(TypeTable* t, u32 id) {
    if (!id || id >= t->types.count) return false;
    Type* ty = &t->types.data[id];
    if (ty->kind != TK_STRUCT && ty->kind != TK_UNION) return false;
    if (ty->flags & TF_FORWARD) return true;
    if ((u64)ty->first + ty->count > t->members.count) return false;
    if (tt_is_msvc(t->abi)) layout_ms(t, ty, t->members.data + ty->first);
    else layout_sysv(t, ty, t->members.data + ty->first);
    return true;
}

static void relayout_one(TypeTable* t, u32 id, u8* state, u32 depth) {
    if (!id || id >= t->types.count || state[id] || depth > 256) return;
    state[id] = 1;
    Type* ty = &t->types.data[id];
    if (id < T_BUILTIN_COUNT) {
        u32 s, a;
        types_builtin_layout(t->abi, id, &s, &a);
        ty->size = s;
        ty->align_log2 = tt_log2(a);
    } else {
        switch (ty->kind) {
        case TK_POINTER:
            ty->size = (ty->flags & TF_PTR32) ? 4 : (ty->flags & TF_PTR64) ? 8 : types_pointer_size(t->abi);
            ty->align_log2 = tt_log2(ty->size);
            break;
        case TK_ARRAY: {
            relayout_one(t, ty->base, state, depth + 1);
            const u64 s = (u64)type_size(t, ty->base) * ty->count;
            ty->size = s > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)s;
            ty->align_log2 = tt_log2(type_align(t, ty->base));
            break;
        }
        case TK_TYPEDEF: case TK_QUAL: case TK_ENUM:
            relayout_one(t, ty->base, state, depth + 1);
            ty->size = type_size(t, ty->base);
            ty->align_log2 = tt_log2(ty->kind == TK_TYPEDEF ? type_align(t, id) : type_align(t, ty->base));
            if (ty->kind == TK_ENUM) {
                for (u32 i = 0; i < ty->count && ty->first + i < t->consts.count; ++i)
                    t->consts.data[ty->first + i].info = const_info(id, ty->size ? ty->size : 4, const_flags(t->consts.data[ty->first + i]));
            }
            break;
        case TK_STRUCT: case TK_UNION:
            if (!(ty->flags & TF_FORWARD)) {
                for (u32 i = 0; i < ty->count && ty->first + i < t->members.count; ++i)
                    relayout_one(t, t->members.data[ty->first + i].type, state, depth + 1);
                types_layout_record(t, id);
            }
            break;
        default:
            break;
        }
    }
    state[id] = 2;
}

void types_relayout(TypeTable* t, Abi abi) {
    if (!types_make_writable(t)) return;
    t->abi = abi == ABI_NONE ? ABI_WIN64 : abi;
    u8* state = (u8*)calloc(t->types.count ? t->types.count : 1, 1);
    if (!state) return;
    for (u32 id = 1; id < t->types.count; ++id) relayout_one(t, id, state, 0);
    free(state);
}
