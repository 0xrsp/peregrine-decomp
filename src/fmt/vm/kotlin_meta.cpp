// Kotlin @kotlin.Metadata (d1/d2) decoder (kotlin_meta.h):
//   1. BitEncoding 7-to-8 bit unpacking on MUTF-8 d1[] strings (handling '\u0000' raw mode and '\uFFFF' drop marker).
//   2. JvmProtoBuf.StringTableTypes resolution over d2[] + Kotlin's 44 predefined stdlib names.
//   3. Bounded protobuf walker for ProtoBuf.Class, ProtoBuf.Package, ProtoBuf.Function, ProtoBuf.Constructor,
//      ProtoBuf.Property, ProtoBuf.ValueParameter, ProtoBuf.TypeParameter, and ProtoBuf.Type.
#include "fmt/vm/kotlin_meta.h"
#include "core/arena.h"
#include "core/vec.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 KT_MAX_D1_UNITS = 2u * 1024u * 1024u;
constexpr u32 KT_MAX_RECORDS = 65536;
constexpr u32 KT_MAX_MEMBERS = 16384;
constexpr u32 KT_MAX_PARAMS = 256;
constexpr u32 KT_MAX_DEPTH = 12;

// Kotlin JvmNameResolver.PREDEFINED_STRINGS (indices 0..43).
const char* const KT_PREDEFINED[] = {
    "kotlin/Any", "kotlin/Nothing", "kotlin/Unit", "kotlin/Throwable", "kotlin/Number",
    "kotlin/Byte", "kotlin/Double", "kotlin/Float", "kotlin/Int", "kotlin/Long",
    "kotlin/Short", "kotlin/Boolean", "kotlin/Char", "kotlin/CharSequence", "kotlin/String",
    "kotlin/Comparable", "kotlin/Enum", "kotlin/Array",
    "kotlin/ByteArray", "kotlin/DoubleArray", "kotlin/FloatArray", "kotlin/IntArray",
    "kotlin/LongArray", "kotlin/ShortArray", "kotlin/BooleanArray", "kotlin/CharArray",
    "kotlin/Cloneable", "kotlin/Annotation",
    "kotlin/collections/Iterable", "kotlin/collections/MutableIterable",
    "kotlin/collections/Collection", "kotlin/collections/MutableCollection",
    "kotlin/collections/List", "kotlin/collections/MutableList",
    "kotlin/collections/Set", "kotlin/collections/MutableSet",
    "kotlin/collections/Map", "kotlin/collections/MutableMap",
    "kotlin/collections/Map.Entry", "kotlin/collections/MutableMap.Entry",
    "kotlin/collections/Iterator", "kotlin/collections/MutableIterator",
    "kotlin/collections/ListIterator", "kotlin/collections/MutableListIterator",
};

// ---- BitEncoding (org.jetbrains.kotlin.metadata.jvm.deserialization.BitEncoding) ----

bool decode_d1_bytes(const KotlinRaw* raw, Vec<u8>* out) {
    out->count = 0;
    if (!raw || !raw->d1 || !raw->d1_len || !raw->d1_count) return false;
    Vec<u16> cu = {};
    for (u32 i = 0; i < raw->d1_count; ++i) {
        const u8* s = raw->d1[i];
        const u32 n = raw->d1_len[i];
        if (!s && n) { vec_free(&cu); return false; }
        for (u32 k = 0; k < n;) {
            if (cu.count >= KT_MAX_D1_UNITS) { vec_free(&cu); return false; }
            const u8 b0 = s[k];
            u16 u = b0;
            if (b0 < 0x80) {
                ++k;
            } else if ((b0 & 0xE0) == 0xC0 && k + 1 < n) {
                u = (u16)(((u16)(b0 & 0x1F) << 6) | (u16)(s[k + 1] & 0x3F));
                k += 2;
            } else if ((b0 & 0xF0) == 0xE0 && k + 2 < n) {
                u = (u16)(((u16)(b0 & 0x0F) << 12) | ((u16)(s[k + 1] & 0x3F) << 6) | (u16)(s[k + 2] & 0x3F));
                k += 3;
            } else {
                ++k;
            }
            if (!vec_push(&cu, u)) { vec_free(&cu); return false; }
        }
    }
    if (!cu.count) { vec_free(&cu); return false; }
    // Mode 1: leading '\u0000' -> raw bytes (drop first char, low 8 bits of each code unit).
    if (cu.data[0] == 0x0000) {
        const u32 n = cu.count - 1;
        if (!vec_reserve(out, n + 1)) { vec_free(&cu); return false; }
        for (u32 i = 0; i < n; ++i) out->data[i] = (u8)(cu.data[i + 1] & 0xFF);
        out->count = n;
        vec_free(&cu);
        return n > 0;
    }
    // Mode 2: 7-bit packed encoding (optional leading '\uFFFF' drop marker).
    const u32 start = cu.data[0] == 0xFFFF ? 1u : 0u;
    const u32 n = cu.count - start;
    if (n < 2) { vec_free(&cu); return false; }
    Vec<u8> tmp = {};
    if (!vec_reserve(&tmp, n)) { vec_free(&cu); return false; }
    for (u32 i = 0; i < n; ++i) tmp.data[i] = (u8)(((cu.data[start + i] & 0xFF) + 0x7Fu) & 0x7Fu);
    tmp.count = n;
    vec_free(&cu);

    const u32 res_len = (u32)(((u64)7 * n) / 8);
    if (!res_len || !vec_reserve(out, res_len + 1)) { vec_free(&tmp); return false; }
    u32 byte_idx = 0;
    u32 bit = 0;
    for (u32 i = 0; i < res_len; ++i) {
        if (byte_idx + 1 >= n) { vec_free(&tmp); return false; }
        const u8 first_part = (u8)(tmp.data[byte_idx] >> bit);
        ++byte_idx;
        const u8 mask = (u8)((1u << (bit + 1)) - 1u);
        const u8 second_part = (u8)((tmp.data[byte_idx] & mask) << (7u - bit));
        out->data[i] = (u8)(first_part | second_part);
        if (bit == 6) {
            bit = 0;
            ++byte_idx;
        } else {
            ++bit;
        }
    }
    out->count = res_len;
    vec_free(&tmp);
    return true;
}

// ---- minimal bounded protobuf wire reader ----

struct PbReader {
    const u8* p;
    u32 size;
    u32 pos;
    bool bad;
};

PbReader pb_make(const u8* p, u32 size) { return PbReader{ p, size, 0, false }; }
bool pb_eof(const PbReader* r) { return r->bad || r->pos >= r->size; }

u64 pb_varint(PbReader* r) {
    u64 v = 0;
    for (u32 shift = 0; shift < 64; shift += 7) {
        if (r->bad || r->pos >= r->size) { r->bad = true; return 0; }
        const u8 b = r->p[r->pos++];
        v |= (u64)(b & 0x7Fu) << shift;
        if (!(b & 0x80u)) return v;
    }
    r->bad = true;
    return 0;
}

bool pb_tag(PbReader* r, u32* field, u8* wire) {
    if (pb_eof(r)) return false;
    const u64 t = pb_varint(r);
    if (r->bad) return false;
    *field = (u32)(t >> 3);
    *wire = (u8)(t & 7u);
    if (!*field) { r->bad = true; return false; }
    return true;
}

bool pb_sub(PbReader* r, PbReader* sub) {
    const u64 len = pb_varint(r);
    if (r->bad || len > (u64)(r->size - r->pos)) { r->bad = true; return false; }
    *sub = PbReader{ r->p + r->pos, (u32)len, 0, false };
    r->pos += (u32)len;
    return true;
}

void pb_skip(PbReader* r, u8 wire) {
    switch (wire) {
        case 0: pb_varint(r); break;
        case 1:
            if (r->size - r->pos < 8) r->bad = true;
            else r->pos += 8;
            break;
        case 2: {
            const u64 len = pb_varint(r);
            if (r->bad || len > (u64)(r->size - r->pos)) r->bad = true;
            else r->pos += (u32)len;
            break;
        }
        case 5:
            if (r->size - r->pos < 4) r->bad = true;
            else r->pos += 4;
            break;
        default: r->bad = true; break;
    }
}

// ---- StringTableTypes (JvmProtoBuf.StringTableTypes) ----

struct StrRecord {
    i32 predefined;             // -1 if unset
    const char* explicit_str;   // arena copy if field 6 set, else null
    u8 op;                      // 0 NONE, 1 INTERNAL_TO_CLASS_ID, 2 DESC_TO_CLASS_ID
    bool has_sub;
    u32 sub_lo, sub_hi;
    bool has_rep;
    u8 rep_old, rep_new;
};

struct NameTable {
    Arena* ar;
    const char* const* d2;
    u32 d2_count;
    Vec<StrRecord> recs;
};

void parse_string_table(PbReader* r, NameTable* nt) {
    u32 field;
    u8 wire;
    while (pb_tag(r, &field, &wire)) {
        if (field == 1 && wire == 2) {
            PbReader rr;
            if (!pb_sub(r, &rr)) break;
            u32 range = 1;
            StrRecord rec = {};
            rec.predefined = -1;
            u32 sub_n = 0, rep_n = 0;
            u32 rf;
            u8 rw;
            while (pb_tag(&rr, &rf, &rw)) {
                if (rf == 1 && rw == 0) {
                    const u64 v = pb_varint(&rr);
                    range = v > 0 && v <= 4096 ? (u32)v : 1u;
                } else if (rf == 2 && rw == 0) {
                    rec.predefined = (i32)pb_varint(&rr);
                } else if (rf == 3 && rw == 0) {
                    rec.op = (u8)pb_varint(&rr);
                } else if (rf == 4 && rw == 0) {
                    const u32 v = (u32)pb_varint(&rr);
                    if (sub_n == 0) rec.sub_lo = v;
                    else if (sub_n == 1) { rec.sub_hi = v; rec.has_sub = true; }
                    ++sub_n;
                } else if (rf == 4 && rw == 2) {
                    PbReader pr;
                    if (!pb_sub(&rr, &pr)) break;
                    while (!pb_eof(&pr)) {
                        const u32 v = (u32)pb_varint(&pr);
                        if (sub_n == 0) rec.sub_lo = v;
                        else if (sub_n == 1) { rec.sub_hi = v; rec.has_sub = true; }
                        ++sub_n;
                    }
                } else if (rf == 5 && rw == 0) {
                    const u32 v = (u32)pb_varint(&rr);
                    if (rep_n == 0) rec.rep_old = (u8)v;
                    else if (rep_n == 1) { rec.rep_new = (u8)v; rec.has_rep = true; }
                    ++rep_n;
                } else if (rf == 5 && rw == 2) {
                    PbReader pr;
                    if (!pb_sub(&rr, &pr)) break;
                    while (!pb_eof(&pr)) {
                        const u32 v = (u32)pb_varint(&pr);
                        if (rep_n == 0) rec.rep_old = (u8)v;
                        else if (rep_n == 1) { rec.rep_new = (u8)v; rec.has_rep = true; }
                        ++rep_n;
                    }
                } else if (rf == 6 && rw == 2) {
                    PbReader sr;
                    if (!pb_sub(&rr, &sr)) break;
                    rec.explicit_str = arena_strdup(nt->ar, (const char*)sr.p, sr.size);
                } else {
                    pb_skip(&rr, rw);
                }
            }
            for (u32 k = 0; k < range && nt->recs.count < KT_MAX_RECORDS; ++k)
                if (!vec_push(&nt->recs, rec)) break;
        } else {
            pb_skip(r, wire);
        }
    }
}

const char* nt_get(const NameTable* nt, u32 idx) {
    const char* base = idx < nt->d2_count && nt->d2[idx] ? nt->d2[idx] : "";
    if (idx >= nt->recs.count) return base;
    const StrRecord& rec = nt->recs.data[idx];
    if (rec.explicit_str) base = rec.explicit_str;
    else if (rec.predefined >= 0 && (u32)rec.predefined < ARRAY_COUNT(KT_PREDEFINED)) base = KT_PREDEFINED[rec.predefined];
    if (!rec.has_sub && !rec.has_rep && !rec.op) return base;
    char buf[512];
    u32 len = (u32)strlen(base);
    u32 lo = 0, hi = len;
    if (rec.has_sub && rec.sub_lo <= rec.sub_hi && rec.sub_hi <= len) {
        lo = rec.sub_lo;
        hi = rec.sub_hi;
    }
    u32 out_len = hi - lo;
    if (out_len >= sizeof(buf)) out_len = sizeof(buf) - 1;
    memcpy(buf, base + lo, out_len);
    buf[out_len] = 0;
    if (rec.has_rep) {
        for (u32 i = 0; i < out_len; ++i)
            if ((u8)buf[i] == rec.rep_old) buf[i] = (char)rec.rep_new;
    }
    if (rec.op == 1 || rec.op == 2) {
        if (rec.op == 2 && out_len >= 2 && buf[0] == 'L' && buf[out_len - 1] == ';') {
            memmove(buf, buf + 1, out_len - 2);
            out_len -= 2;
            buf[out_len] = 0;
        }
        for (u32 i = 0; i < out_len; ++i)
            if (buf[i] == '$') buf[i] = '.';
    }
    const char* copy = arena_strdup(nt->ar, buf, out_len);
    return copy ? copy : base;
}

// ---- ProtoBuf walkers ----

struct TypeParamEntry {
    u32 id;
    const char* name;
};

struct WalkCtx {
    Arena* ar;
    const NameTable* nt;
    Vec<TypeParamEntry> tparams;
    Vec<KotlinFunc> funcs;
    Vec<KotlinProp> props;
    Vec<const char*> enums;
};

const char* find_tparam(const WalkCtx* w, u32 id) {
    for (u32 i = w->tparams.count; i-- > 0;)
        if (w->tparams.data[i].id == id) return w->tparams.data[i].name;
    return nullptr;
}

void parse_type_param(WalkCtx* w, PbReader* r) {
    u32 id = 0, name_idx = 0;
    bool has_id = false, has_name = false;
    u32 field;
    u8 wire;
    while (pb_tag(r, &field, &wire)) {
        if (field == 1 && wire == 0) { id = (u32)pb_varint(r); has_id = true; }
        else if (field == 2 && wire == 0) { name_idx = (u32)pb_varint(r); has_name = true; }
        else pb_skip(r, wire);
    }
    if (has_id && has_name && w->tparams.count < 256) {
        const char* nm = nt_get(w->nt, name_idx);
        if (nm && nm[0]) vec_push(&w->tparams, TypeParamEntry{ id, nm });
    }
}

struct StrBuf {
    char* b;
    u32 cap, n;
    void put(const char* s) {
        if (!s || !cap || n + 1 >= cap) return;
        const u32 l = (u32)strlen(s);
        const u32 k = l < cap - 1 - n ? l : cap - 1 - n;
        memcpy(b + n, s, k);
        n += k;
        b[n] = 0;
    }
};

// Maps a Kotlin class name ("kotlin/Int", "kotlin/String", "java/util/List") into a short Java/Kotlin display name.
void format_kt_class(const char* raw, bool nullable, char* buf, u32 cap) {
    if (!cap) return;
    buf[0] = 0;
    if (!raw || !raw[0]) return;
    struct Map { const char* kt; const char* nonnull; const char* boxed; };
    static const Map MAPS[] = {
        { "kotlin/Int", "int", "Integer" },
        { "kotlin/Long", "long", "Long" },
        { "kotlin/Float", "float", "Float" },
        { "kotlin/Double", "double", "Double" },
        { "kotlin/Boolean", "boolean", "Boolean" },
        { "kotlin/Byte", "byte", "Byte" },
        { "kotlin/Short", "short", "Short" },
        { "kotlin/Char", "char", "Character" },
        { "kotlin/Unit", "void", "Unit" },
        { "kotlin/Any", "Object", "Object" },
        { "kotlin/String", "String", "String" },
        { "kotlin/IntArray", "int[]", "int[]" },
        { "kotlin/LongArray", "long[]", "long[]" },
        { "kotlin/FloatArray", "float[]", "float[]" },
        { "kotlin/DoubleArray", "double[]", "double[]" },
        { "kotlin/BooleanArray", "boolean[]", "boolean[]" },
        { "kotlin/ByteArray", "byte[]", "byte[]" },
        { "kotlin/ShortArray", "short[]", "short[]" },
        { "kotlin/CharArray", "char[]", "char[]" },
    };
    for (const Map& m : MAPS) {
        if (!strcmp(raw, m.kt)) {
            snprintf(buf, cap, "%s", nullable ? m.boxed : m.nonnull);
            return;
        }
    }
    const char* last = raw;
    for (const char* q = raw; *q; ++q)
        if (*q == '/' || *q == '.') last = q + 1;
    snprintf(buf, cap, "%s", last);
}

bool parse_type(WalkCtx* w, PbReader* r, char* buf, u32 cap, bool* nullable_out, u32 depth = 0) {
    if (cap) buf[0] = 0;
    if (nullable_out) *nullable_out = false;
    if (depth > KT_MAX_DEPTH) return false;
    bool nullable = false;
    i32 class_idx = -1, tp_id = -1, tp_name_idx = -1;
    char arg_buf[256] = "";
    u32 arg_count = 0;
    char abbrev[128] = "";
    bool has_abbrev = false;
    u32 field;
    u8 wire;
    while (pb_tag(r, &field, &wire)) {
        if (field == 1 && wire == 0) {
            nullable = pb_varint(r) != 0;
        } else if (field == 2 && wire == 2) {
            PbReader ar;
            if (!pb_sub(r, &ar)) break;
            u32 proj = 2;                   // INV
            char aty[128] = "";
            bool has_aty = false;
            u32 af;
            u8 aw;
            while (pb_tag(&ar, &af, &aw)) {
                if (af == 1 && aw == 0) proj = (u32)pb_varint(&ar);
                else if (af == 2 && aw == 2) {
                    PbReader tr;
                    if (!pb_sub(&ar, &tr)) break;
                    has_aty = parse_type(w, &tr, aty, sizeof(aty), nullptr, depth + 1);
                } else pb_skip(&ar, aw);
            }
            if (arg_count < 8) {
                const size_t cur = strlen(arg_buf);
                if (proj == 3) snprintf(arg_buf + cur, sizeof(arg_buf) - cur, "%s?", arg_count ? ", " : "");
                else if (has_aty) {
                    const char* pre = proj == 0 ? "? super " : proj == 1 ? "? extends " : "";
                    snprintf(arg_buf + cur, sizeof(arg_buf) - cur, "%s%s%s", arg_count ? ", " : "", pre, aty);
                }
                ++arg_count;
            }
        } else if (field == 4 && wire == 0) {
            class_idx = (i32)pb_varint(r);
        } else if (field == 5 && wire == 0) {
            tp_id = (i32)pb_varint(r);
        } else if (field == 7 && wire == 0) {
            tp_name_idx = (i32)pb_varint(r);
        } else if (field == 10 && wire == 2) {
            PbReader tr;
            if (!pb_sub(r, &tr)) break;
            has_abbrev = parse_type(w, &tr, abbrev, sizeof(abbrev), nullptr, depth + 1);
        } else {
            pb_skip(r, wire);
        }
    }
    if (nullable_out) *nullable_out = nullable;
    StrBuf o = { buf, cap, 0 };
    if (has_abbrev && abbrev[0]) {
        o.put(abbrev);
    } else if (class_idx >= 0) {
        const char* cls = nt_get(w->nt, (u32)class_idx);
        if (!strcmp(cls, "kotlin/Array") && arg_count == 1 && arg_buf[0]) {
            o.put(arg_buf);
            o.put("[]");
        } else {
            char simp[128];
            format_kt_class(cls, nullable, simp, sizeof(simp));
            o.put(simp);
            if (arg_count && arg_buf[0]) { o.put("<"); o.put(arg_buf); o.put(">"); }
        }
    } else if (tp_id >= 0) {
        const char* nm = find_tparam(w, (u32)tp_id);
        o.put(nm ? nm : "T");
    } else if (tp_name_idx >= 0) {
        const char* nm = nt_get(w->nt, (u32)tp_name_idx);
        o.put(nm && nm[0] ? nm : "T");
    } else {
        return false;
    }
    if (nullable && buf[0] && strcmp(buf, "void")) o.put("?");
    return buf[0] != 0;
}

void parse_jvm_method_sig(const NameTable* nt, PbReader* r, const char** name_out, const char** desc_out) {
    u32 field;
    u8 wire;
    while (pb_tag(r, &field, &wire)) {
        if (field == 1 && wire == 0) *name_out = nt_get(nt, (u32)pb_varint(r));
        else if (field == 2 && wire == 0) *desc_out = nt_get(nt, (u32)pb_varint(r));
        else pb_skip(r, wire);
    }
}

bool parse_value_param(WalkCtx* w, PbReader* r, KotlinParam* out) {
    *out = {};
    char tb[160] = "";
    bool has_type = false;
    u32 field;
    u8 wire;
    while (pb_tag(r, &field, &wire)) {
        if (field == 2 && wire == 0) {
            const char* nm = nt_get(w->nt, (u32)pb_varint(r));
            if (nm && nm[0]) out->name = nm;
        } else if (field == 3 && wire == 2) {
            PbReader tr;
            if (!pb_sub(r, &tr)) break;
            has_type = parse_type(w, &tr, tb, sizeof(tb), &out->nullable);
        } else {
            pb_skip(r, wire);
        }
    }
    if (has_type && tb[0]) out->type = arena_strdup(w->ar, tb, (u32)strlen(tb));
    return out->name != nullptr || out->type != nullptr;
}

void parse_function(WalkCtx* w, PbReader* r, bool is_ctor) {
    if (w->funcs.count >= KT_MAX_MEMBERS) return;
    const u32 tp_mark = w->tparams.count;
    KotlinFunc fn = {};
    fn.is_ctor = is_ctor;
    if (is_ctor) fn.name = "<init>";
    Vec<KotlinParam> params = {};
    char rt[160] = "";
    bool has_rt = false;
    u32 field;
    u8 wire;
    while (pb_tag(r, &field, &wire)) {
        if (!is_ctor && field == 3 && wire == 2) {
            PbReader tr;
            if (!pb_sub(r, &tr)) break;
            has_rt = parse_type(w, &tr, rt, sizeof(rt), &fn.ret_nullable);
        } else if (!is_ctor && field == 4 && wire == 0) {
            fn.name = nt_get(w->nt, (u32)pb_varint(r));
        } else if (!is_ctor && field == 5 && wire == 2) {
            PbReader tpr;
            if (!pb_sub(r, &tpr)) break;
            parse_type_param(w, &tpr);
        } else if (((!is_ctor && field == 7) || (is_ctor && field == 2)) && wire == 2) {
            PbReader pr;
            if (!pb_sub(r, &pr)) break;
            KotlinParam kp;
            if (parse_value_param(w, &pr, &kp) && params.count < KT_MAX_PARAMS) vec_push(&params, kp);
        } else if (field == 100 && wire == 2) {
            PbReader sr;
            if (!pb_sub(r, &sr)) break;
            parse_jvm_method_sig(w->nt, &sr, &fn.jvm_name, &fn.jvm_desc);
        } else {
            pb_skip(r, wire);
        }
    }
    w->tparams.count = tp_mark;
    if (has_rt && rt[0]) fn.ret_type = arena_strdup(w->ar, rt, (u32)strlen(rt));
    if (params.count) {
        fn.params = arena_push_array<KotlinParam>(w->ar, params.count);
        if (fn.params) {
            memcpy(fn.params, params.data, (size_t)params.count * sizeof(KotlinParam));
            fn.param_count = params.count;
        }
    }
    vec_free(&params);
    if (fn.name && fn.name[0]) vec_push(&w->funcs, fn);
}

void parse_property(WalkCtx* w, PbReader* r) {
    if (w->props.count >= KT_MAX_MEMBERS) return;
    const u32 tp_mark = w->tparams.count;
    KotlinProp pr = {};
    char tb[160] = "";
    bool has_ty = false;
    u32 field;
    u8 wire;
    while (pb_tag(r, &field, &wire)) {
        if (field == 3 && wire == 2) {
            PbReader tr;
            if (!pb_sub(r, &tr)) break;
            has_ty = parse_type(w, &tr, tb, sizeof(tb), &pr.nullable);
        } else if (field == 4 && wire == 0) {
            pr.name = nt_get(w->nt, (u32)pb_varint(r));
        } else if (field == 5 && wire == 2) {
            PbReader tpr;
            if (!pb_sub(r, &tpr)) break;
            parse_type_param(w, &tpr);
        } else if (field == 7 && wire == 2) {
            PbReader sr;
            if (!pb_sub(r, &sr)) break;
            KotlinParam kp;
            if (parse_value_param(w, &sr, &kp)) pr.setter_param = kp.name;
        } else if (field == 100 && wire == 2) {
            // JvmPropertySignature: 1=field, 3=getter, 4=setter
            PbReader ps;
            if (!pb_sub(r, &ps)) break;
            u32 pf;
            u8 pw;
            while (pb_tag(&ps, &pf, &pw)) {
                if (pf == 1 && pw == 2) {
                    PbReader fr;
                    if (!pb_sub(&ps, &fr)) break;
                    const char* dummy = nullptr;
                    parse_jvm_method_sig(w->nt, &fr, &pr.field_name, &dummy);
                } else if (pf == 3 && pw == 2) {
                    PbReader gr;
                    if (!pb_sub(&ps, &gr)) break;
                    parse_jvm_method_sig(w->nt, &gr, &pr.getter_name, &pr.getter_desc);
                } else if (pf == 4 && pw == 2) {
                    PbReader sr;
                    if (!pb_sub(&ps, &sr)) break;
                    parse_jvm_method_sig(w->nt, &sr, &pr.setter_name, &pr.setter_desc);
                } else {
                    pb_skip(&ps, pw);
                }
            }
        } else {
            pb_skip(r, wire);
        }
    }
    w->tparams.count = tp_mark;
    if (has_ty && tb[0]) pr.type = arena_strdup(w->ar, tb, (u32)strlen(tb));
    if (pr.name && pr.name[0]) vec_push(&w->props, pr);
}

void parse_class(WalkCtx* w, PbReader* r, const char** fq_out) {
    // First pass for class-level type parameters (field 5) & fq_name (field 3) so functions/properties can resolve T.
    PbReader scan = *r;
    u32 field;
    u8 wire;
    while (pb_tag(&scan, &field, &wire)) {
        if (field == 3 && wire == 0) *fq_out = nt_get(w->nt, (u32)pb_varint(&scan));
        else if (field == 5 && wire == 2) {
            PbReader tpr;
            if (!pb_sub(&scan, &tpr)) break;
            parse_type_param(w, &tpr);
        } else {
            pb_skip(&scan, wire);
        }
    }
    while (pb_tag(r, &field, &wire)) {
        if (field == 8 && wire == 2) {
            PbReader cr;
            if (!pb_sub(r, &cr)) break;
            parse_function(w, &cr, true);
        } else if (field == 9 && wire == 2) {
            PbReader fr;
            if (!pb_sub(r, &fr)) break;
            parse_function(w, &fr, false);
        } else if (field == 10 && wire == 2) {
            PbReader pr;
            if (!pb_sub(r, &pr)) break;
            parse_property(w, &pr);
        } else if (field == 13 && wire == 2 && w->enums.count < KT_MAX_MEMBERS) {
            PbReader er;
            if (!pb_sub(r, &er)) break;
            u32 ef;
            u8 ew;
            while (pb_tag(&er, &ef, &ew)) {
                if (ef == 1 && ew == 0) {
                    const char* nm = nt_get(w->nt, (u32)pb_varint(&er));
                    if (nm && nm[0]) vec_push(&w->enums, nm);
                } else {
                    pb_skip(&er, ew);
                }
            }
        } else {
            pb_skip(r, wire);
        }
    }
}

void parse_package(WalkCtx* w, PbReader* r) {
    u32 field;
    u8 wire;
    while (pb_tag(r, &field, &wire)) {
        if (field == 3 && wire == 2) {
            PbReader fr;
            if (!pb_sub(r, &fr)) break;
            parse_function(w, &fr, false);
        } else if (field == 4 && wire == 2) {
            PbReader pr;
            if (!pb_sub(r, &pr)) break;
            parse_property(w, &pr);
        } else {
            pb_skip(r, wire);
        }
    }
}

// Capitalized property accessor name match ("foo" -> "getFoo" / "setFoo" / "isFoo").
bool default_accessor_match(const char* prop, const char* jvm_name, bool setter) {
    if (!prop || !prop[0] || !jvm_name) return false;
    const char* pre = setter ? "set" : "get";
    if (!strncmp(jvm_name, pre, 3)) {
        const char c0 = prop[0] >= 'a' && prop[0] <= 'z' ? (char)(prop[0] - 'a' + 'A') : prop[0];
        if (jvm_name[3] == c0 && !strcmp(jvm_name + 4, prop + 1)) return true;
    }
    if (!setter && !strncmp(prop, "is", 2) && prop[2] >= 'A' && prop[2] <= 'Z' && !strcmp(jvm_name, prop)) return true;
    return false;
}

}  // namespace

bool kotlin_meta_decode(const KotlinRaw* raw, Arena* arena, KotlinMeta* out) {
    *out = {};
    if (!raw || !arena) return false;
    out->kind = raw->kind;
    out->mv_count = raw->mv_count < 3 ? raw->mv_count : 3;
    for (u8 i = 0; i < out->mv_count; ++i) out->mv[i] = raw->mv[i];
    if (raw->kind != KT_CLASS && raw->kind != KT_FILE_FACADE && raw->kind != KT_SYNTHETIC_CLASS &&
        raw->kind != KT_MULTI_FILE_PART)
        return false;

    Vec<u8> bytes = {};
    if (!decode_d1_bytes(raw, &bytes)) { vec_free(&bytes); return false; }

    PbReader root = pb_make(bytes.data, bytes.count);
    PbReader st_reader;
    if (!pb_sub(&root, &st_reader)) { vec_free(&bytes); return false; }

    NameTable nt = {};
    nt.ar = arena;
    nt.d2 = raw->d2;
    nt.d2_count = raw->d2_count;
    parse_string_table(&st_reader, &nt);

    PbReader body = pb_make(root.p + root.pos, root.size - root.pos);
    WalkCtx w = {};
    w.ar = arena;
    w.nt = &nt;
    if (raw->kind == KT_CLASS) parse_class(&w, &body, &out->fq_name);
    else if (raw->kind == KT_FILE_FACADE || raw->kind == KT_MULTI_FILE_PART) parse_package(&w, &body);
    else if (raw->kind == KT_SYNTHETIC_CLASS) parse_function(&w, &body, false);

    if (w.funcs.count) {
        out->funcs = arena_push_array<KotlinFunc>(arena, w.funcs.count);
        if (out->funcs) {
            memcpy(out->funcs, w.funcs.data, (size_t)w.funcs.count * sizeof(KotlinFunc));
            out->func_count = w.funcs.count;
        }
    }
    if (w.props.count) {
        out->props = arena_push_array<KotlinProp>(arena, w.props.count);
        if (out->props) {
            memcpy(out->props, w.props.data, (size_t)w.props.count * sizeof(KotlinProp));
            out->prop_count = w.props.count;
        }
    }
    if (w.enums.count) {
        out->enum_entries = arena_push_array<const char*>(arena, w.enums.count);
        if (out->enum_entries) {
            memcpy(out->enum_entries, w.enums.data, (size_t)w.enums.count * sizeof(const char*));
            out->enum_count = w.enums.count;
        }
    }

    vec_free(&w.tparams);
    vec_free(&w.funcs);
    vec_free(&w.props);
    vec_free(&w.enums);
    vec_free(&nt.recs);
    vec_free(&bytes);
    return out->fq_name != nullptr || out->func_count > 0 || out->prop_count > 0 || out->enum_count > 0;
}

const KotlinFunc* kotlin_meta_find_func(const KotlinMeta* km, const char* jvm_name, const char* jvm_desc) {
    if (!km || !jvm_name || !jvm_name[0]) return nullptr;
    const KotlinFunc* name_only = nullptr;
    for (u32 i = 0; i < km->func_count; ++i) {
        const KotlinFunc& f = km->funcs[i];
        const char* nm = f.jvm_name && f.jvm_name[0] ? f.jvm_name : f.name;
        if (!nm || strcmp(nm, jvm_name)) continue;
        if (jvm_desc && f.jvm_desc && f.jvm_desc[0]) {
            if (!strcmp(f.jvm_desc, jvm_desc)) return &f;
            continue;
        }
        if (!name_only) name_only = &f;
    }
    return name_only;
}

const KotlinProp* kotlin_meta_find_accessor(const KotlinMeta* km, const char* jvm_name, const char* jvm_desc, bool* is_setter) {
    if (is_setter) *is_setter = false;
    if (!km || !jvm_name || !jvm_name[0]) return nullptr;
    for (u32 i = 0; i < km->prop_count; ++i) {
        const KotlinProp& p = km->props[i];
        if (p.getter_name && !strcmp(p.getter_name, jvm_name) &&
            (!jvm_desc || !p.getter_desc || !p.getter_desc[0] || !strcmp(p.getter_desc, jvm_desc))) {
            if (is_setter) *is_setter = false;
            return &p;
        }
        if (p.setter_name && !strcmp(p.setter_name, jvm_name) &&
            (!jvm_desc || !p.setter_desc || !p.setter_desc[0] || !strcmp(p.setter_desc, jvm_desc))) {
            if (is_setter) *is_setter = true;
            return &p;
        }
        if (!p.getter_name && default_accessor_match(p.name, jvm_name, false)) {
            if (is_setter) *is_setter = false;
            return &p;
        }
        if (!p.setter_name && default_accessor_match(p.name, jvm_name, true)) {
            if (is_setter) *is_setter = true;
            return &p;
        }
    }
    return nullptr;
}
