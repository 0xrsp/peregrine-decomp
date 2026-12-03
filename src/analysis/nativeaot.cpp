// .NET NativeAOT runtime metadata (nativeaot.h). Formats from the dotnet/runtime sources used as documentation:
// ModuleHeaders.h (ReadyToRunHeader + ModuleInfoRow), DehydratedData.cs (command stream), MethodTable.h (header),
// MetadataBlob.cs (ReflectionMapBlob ids), NativeFormatReader (compressed integers, NativeHashtable) and the
// generated metadata reader (record field order), StackTraceMethodMappingNode.cs (stack-trace map). Every value
// read from the image is bounds-checked; malformed tables end the parse of that table with a warning.
#include "analysis/nativeaot.h"
#include "core/arena.h"
#include "core/hashmap.h"
#include "core/sort.h"
#include "core/vec.h"
#include "fmt/image.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 RTR_SIGNATURE = 0x00525452;       // 'RTR\0'
constexpr u32 MAX_SECTIONS = 1024;
constexpr u32 MAX_VTABLE_SLOTS = 4096;
constexpr u32 MAX_INTERFACES = 1024;
constexpr u32 MAX_NAME = 512;
constexpr u32 MAX_NAME_DEPTH = 12;
constexpr u32 MAX_TYPE_VISITS = 256;

// Handle types of the native-format metadata (NativeFormatReaderCommonGen.cs, same values in .NET 8 / 9 / 10 for
// the records read here).
enum NaoHandleType : u32 {
    NH_ARRAY_SIG = 0x01, NH_BYREF_SIG = 0x02, NH_CONST_STRING = 0x1A, NH_FNPTR_SIG = 0x22,
    NH_METHOD_TYPE_VAR = 0x2C, NH_MODIFIED_TYPE = 0x2E, NH_NAMESPACE_DEF = 0x2F, NH_NAMESPACE_REF = 0x30,
    NH_POINTER_SIG = 0x32, NH_SZARRAY_SIG = 0x37, NH_SCOPE_DEF = 0x38, NH_SCOPE_REF = 0x39,
    NH_TYPE_DEF = 0x3A, NH_TYPE_INST = 0x3C, NH_TYPE_REF = 0x3D, NH_TYPE_SPEC = 0x3E, NH_TYPE_VAR = 0x3F,
};

struct Mem {
    u8* mem;
    u32 size;
    u64 base;
    u32 ptr;
};

bool rd32(const Mem& m, Rva r, u32* v) {
    if (r > m.size || m.size - r < 4) return false;
    memcpy(v, m.mem + r, 4);
    return true;
}

bool rd16(const Mem& m, Rva r, u16* v) {
    if (r > m.size || m.size - r < 2) return false;
    memcpy(v, m.mem + r, 2);
    return true;
}

// Pointer field -> RVA (RVA_NONE for null / outside the image).
Rva rdptr(const Mem& m, Rva r) {
    if (r > m.size || m.size - r < m.ptr) return RVA_NONE;
    u64 v = 0;
    memcpy(&v, m.mem + r, m.ptr);
    return v >= m.base && v - m.base < m.size ? (Rva)(v - m.base) : RVA_NONE;
}

// 32-bit relative pointer at r -> RVA.
Rva rdrel(const Mem& m, Rva r) {
    u32 v;
    if (!rd32(m, r, &v)) return RVA_NONE;
    const i64 t = (i64)r + (i32)v;
    return t >= 0 && t < (i64)m.size ? (Rva)t : RVA_NONE;
}

struct Sb {                         // bounded string builder
    char buf[MAX_NAME];
    u32 n;
};

void sb_put(Sb* s, const char* t, u32 len) {
    for (u32 i = 0; i < len && s->n + 1 < sizeof(s->buf); ++i) s->buf[s->n++] = t[i];
    s->buf[s->n] = 0;
}
void sb_str(Sb* s, const char* t) { sb_put(s, t, (u32)strlen(t)); }

// Native-format metadata blob.
struct Md {
    const u8* p;
    u32 size;
    u32 shift;                      // handle = type << shift | offset (25 since .NET 10, 24 before)
    u32 raw_bits;                   // untyped handle in a record: offset << raw_bits | type (7 / 8)
};

u32 md_u(const Md* m, u32* off) {
    u32 v = 0;
    const u32 n = *off < m->size ? nao_read_unsigned(m->p + *off, m->p + m->size, &v) : 0;
    *off = n ? *off + n : m->size;
    return v;
}

void md_raw(const Md* m, u32 raw, u32* type, u32* off) {
    *type = raw & ((1u << m->raw_bits) - 1);
    *off = raw >> m->raw_bits;
}

void md_token(const Md* m, u32 tok, u32* type, u32* off) {
    *type = tok >> m->shift;
    *off = tok & ((1u << m->shift) - 1);
}

// ConstantStringValue record: length + UTF-8 bytes.
void md_string(const Md* m, u32 off, Sb* s) {
    if (!off || off >= m->size) return;
    const u32 len = md_u(m, &off);
    if (off >= m->size || len > m->size - off) return;
    sb_put(s, (const char*)m->p + off, len);
}

// Namespace chain (definition or reference records: parent, name) -> "A.B.C." (empty for the root).
void md_namespace(const Md* m, u32 off, Sb* s) {
    u32 names[32];
    u32 count = 0;
    for (u32 depth = 0; depth < 32 && off && off < m->size; ++depth) {
        u32 o = off;
        const u32 parent = md_u(m, &o);
        const u32 name = md_u(m, &o);
        if (name) names[count++] = name;
        u32 pt, po;
        md_raw(m, parent, &pt, &po);
        if ((pt != NH_NAMESPACE_DEF && pt != NH_NAMESPACE_REF) || po == off) break;
        off = po;
    }
    for (u32 i = count; i-- > 0;) {
        md_string(m, names[i], s);
        sb_put(s, ".", 1);
    }
}

void md_type(const Md* m, u32 type, u32 off, Sb* s, u32 depth, u32* budget);

void md_raw_type(const Md* m, u32 raw, Sb* s, u32 depth, u32* budget) {
    u32 t, o;
    md_raw(m, raw, &t, &o);
    md_type(m, t, o, s, depth, budget);
}

// Type name in C# reflection notation without assembly: Namespace.Outer+Inner, Name`1<System.String>, T[].
void md_type(const Md* m, u32 type, u32 off, Sb* s, u32 depth, u32* budget) {
    if (!*budget || s->n + 1 >= sizeof(s->buf)) return;
    --(*budget);
    if (depth > MAX_NAME_DEPTH || !off || off >= m->size) { sb_str(s, "?"); return; }
    u32 o = off;
    switch (type) {
        case NH_TYPE_DEF: {
            md_u(m, &o);                            // flags
            md_u(m, &o);                            // base type
            const u32 ns = md_u(m, &o);
            const u32 name = md_u(m, &o);
            md_u(m, &o);                            // size
            md_u(m, &o);                            // packing size
            const u32 enclosing = md_u(m, &o);
            if (enclosing && enclosing != off) {
                md_type(m, NH_TYPE_DEF, enclosing, s, depth + 1, budget);
                sb_put(s, "+", 1);
            } else {
                md_namespace(m, ns, s);
            }
            md_string(m, name, s);
            return;
        }
        case NH_TYPE_REF: {
            const u32 parent = md_u(m, &o);
            const u32 name = md_u(m, &o);
            u32 pt, po;
            md_raw(m, parent, &pt, &po);
            if (pt == NH_TYPE_REF && po != off) {
                md_type(m, NH_TYPE_REF, po, s, depth + 1, budget);
                sb_put(s, "+", 1);
            } else if (pt == NH_NAMESPACE_REF) {
                md_namespace(m, po, s);
            }
            md_string(m, name, s);
            return;
        }
        case NH_TYPE_SPEC:
            md_raw_type(m, md_u(m, &o), s, depth + 1, budget);
            return;
        case NH_TYPE_INST: {
            md_raw_type(m, md_u(m, &o), s, depth + 1, budget);
            u32 count = md_u(m, &o);
            if (count > 64) count = 64;
            sb_put(s, "<", 1);
            for (u32 i = 0; i < count && o < m->size && *budget && s->n + 1 < sizeof(s->buf); ++i) {
                if (i) sb_put(s, ",", 1);
                md_raw_type(m, md_u(m, &o), s, depth + 1, budget);
            }
            sb_put(s, ">", 1);
            return;
        }
        case NH_SZARRAY_SIG:
            md_raw_type(m, md_u(m, &o), s, depth + 1, budget);
            sb_str(s, "[]");
            return;
        case NH_ARRAY_SIG: {
            md_raw_type(m, md_u(m, &o), s, depth + 1, budget);
            u32 rank = md_u(m, &o);
            if (rank > 32) rank = 32;
            sb_put(s, "[", 1);
            for (u32 i = 1; i < rank; ++i) sb_put(s, ",", 1);
            sb_put(s, "]", 1);
            return;
        }
        case NH_POINTER_SIG:
            md_raw_type(m, md_u(m, &o), s, depth + 1, budget);
            sb_put(s, "*", 1);
            return;
        case NH_BYREF_SIG:
            md_raw_type(m, md_u(m, &o), s, depth + 1, budget);
            sb_put(s, "&", 1);
            return;
        case NH_MODIFIED_TYPE:
            md_u(m, &o);                            // isOptional
            md_u(m, &o);                            // modifierType
            md_raw_type(m, md_u(m, &o), s, depth + 1, budget);
            return;
        case NH_FNPTR_SIG:
            sb_str(s, "delegate*");
            return;
        case NH_TYPE_VAR:
        case NH_METHOD_TYPE_VAR: {
            char t[16];
            snprintf(t, sizeof(t), "%s%u", type == NH_TYPE_VAR ? "!" : "!!", md_u(m, &o));
            sb_str(s, t);
            return;
        }
        default:
            sb_str(s, "?");
            return;
    }
}

struct MapEntry {                   // TypeMap: MethodTable -> metadata token
    Rva mt;
    u32 tok;
};

struct Ctx {
    NaoInfo* n;
    Arena* arena;
    Image* img;
    Mem m;
    Vec<Rva> sites;
    Vec<NaoMethodTable> mts;
    Vec<MapEntry> map;
    Md md;
    bool have_md;
};

void warn(NaoInfo* n, const char* text) {
    const size_t len = strlen(n->warnings);
    snprintf(n->warnings + len, sizeof(n->warnings) - len, "%s%s", len ? "; " : "", text);
}

const char* keep(Ctx* c, const char* s) {
    return arena_strdup(c->arena, s, strlen(s));
}

bool seg_has_file_data(const Segment* s) {
    return s->file_size && !(s->flags & (SEG_EXEC | SEG_CODE));
}

// The module header: 'RTR\0', a known major version and rows of { id, flags, start, end } that fit the image.
bool find_rtr(Ctx* c) {
    const Image* img = c->img;
    const u32 entry = 8 + 2 * c->m.ptr;
    for (u32 s = 0; s < img->seg_count; ++s) {
        const Segment* seg = &img->segs[s];
        if (!seg_has_file_data(seg)) continue;
        const u64 end64 = (u64)seg->rva + (seg->file_size < seg->vsize ? seg->file_size : seg->vsize);
        const Rva end = (Rva)(end64 < img->mem_size ? end64 : img->mem_size);
        for (Rva r = (seg->rva + 3) & ~3u; r + 16 <= end; r += 4) {
            u32 sig;
            memcpy(&sig, img->mem + r, 4);
            if (sig != RTR_SIGNATURE) continue;
            u16 major, minor, count;
            rd16(c->m, r + 4, &major);
            rd16(c->m, r + 6, &minor);
            rd16(c->m, r + 12, &count);
            const u8 esize = img->mem[r + 14];
            if (major < 7 || major > 64 || esize != entry || !count || count > MAX_SECTIONS) continue;
            if ((u64)r + 16 + (u64)count * entry > end) continue;
            u32 known = 0;
            bool ok = true;
            for (u32 i = 0; i < count && ok; ++i) {
                const Rva row = r + 16 + i * entry;
                u32 id;
                rd32(c->m, row, &id);
                const Rva start = rdptr(c->m, row + 8);
                ok = (i32)id >= 100 && (i32)id < 10000 && start != RVA_NONE;
                known += (i32)id >= 200 && (i32)id < 400;
            }
            if (!ok || !known) continue;
            c->n->rtr = r;
            c->n->rtr_major = major;
            c->n->rtr_minor = minor;
            NaoSection* secs = arena_push_array<NaoSection>(c->arena, count);
            if (!secs) return false;
            for (u32 i = 0; i < count; ++i) {
                const Rva row = r + 16 + i * entry;
                u32 id, flags;
                rd32(c->m, row, &id);
                rd32(c->m, row + 4, &flags);
                secs[i] = { (i32)id, flags, rdptr(c->m, row + 8), 0 };
                if (flags & 1) {
                    const Rva e = rdptr(c->m, row + 8 + c->m.ptr);
                    if (e != RVA_NONE && e >= secs[i].start) secs[i].size = e - secs[i].start;
                }
            }
            c->n->secs = secs;
            c->n->sec_count = count;
            return true;
        }
    }
    return false;
}

u8 dotnet_of(u16 rtr_major) {
    switch (rtr_major) {
        case 8: return 7;
        case 9: return 8;
        case 10: return 9;
        case 16: return 10;
        default: return 0;
    }
}

// The runtime's version string: "<major>.<minor>.<patch>" followed by '+' (assembly informational version, .NET 8 /
// 9) or NUL (.NET 10), in the read-only data.
void find_version(Ctx* c) {
    NaoInfo* n = c->n;
    char want[8] = {};
    const int wl = n->dotnet ? snprintf(want, sizeof(want), "%u.", n->dotnet) : 0;
    const Image* img = c->img;
    for (u32 s = 0; s < img->seg_count && !n->version[0]; ++s) {
        const Segment* seg = &img->segs[s];
        if (!seg_has_file_data(seg) || (seg->flags & SEG_WRITE)) continue;
        const u64 end64 = (u64)seg->rva + (seg->file_size < seg->vsize ? seg->file_size : seg->vsize);
        const Rva end = (Rva)(end64 < img->mem_size ? end64 : img->mem_size);
        for (Rva r = seg->rva + 1; r + 6 < end; ++r) {
            const u8* p = img->mem + r;
            u32 k = 0, dots = 0;
            if (wl) {
                if (r + (u32)wl + 4 >= end || p[0] != (u8)want[0] || memcmp(p, want, (size_t)wl)) continue;
                k = (u32)wl;
                dots = 1;
            } else {
                if (p[0] < '1' || p[0] > '9') continue;
                u32 maj = 0;
                while (k < 2 && r + k < end && p[k] >= '0' && p[k] <= '9') maj = maj * 10 + (p[k++] - '0');
                if (maj < 7 || maj > 30 || r + k >= end || p[k] != '.') continue;
                ++k;
                dots = 1;
            }
            const u8 prev = p[-1];
            if ((prev >= '0' && prev <= '9') || prev == '.' || (prev >= 'A' && prev <= 'z')) continue;
            while (r + k < end && k < 24 && ((p[k] >= '0' && p[k] <= '9') || p[k] == '.')) dots += p[k++] == '.';
            if (dots != 2 || p[k - 1] == '.' || r + k >= end) continue;
            if (wl ? (p[k] != '+' && p[k] != 0) : (p[k] != '+')) continue;
            memcpy(n->version, p, k);
            n->version[k] = 0;
            break;
        }
    }
}

void debug_header(Ctx* c) {
    const Image* img = c->img;
    c->n->debug_header = RVA_NONE;
    for (u32 i = 0; i < img->export_count; ++i) {
        const Export& e = img->exports[i];
        if (!e.name || strcmp(e.name, "DotNetRuntimeDebugHeader") || e.rva == RVA_NONE) continue;
        u32 cookie;
        if (!rd32(c->m, e.rva, &cookie) || memcmp(&cookie, "DNDH", 4)) continue;
        c->n->debug_header = e.rva;
        rd16(c->m, e.rva + 4, &c->n->dbg_major);
        rd16(c->m, e.rva + 6, &c->n->dbg_minor);
    }
}

void add_site(void* user, Rva rva) { vec_push(&((Ctx*)user)->sites, rva); }

bool all_zero(const u8* p, u32 n) {
    for (u32 i = 0; i < n; ++i)
        if (p[i]) return false;
    return true;
}

void rehydrate(Ctx* c) {
    const NaoSection* s = nao_section(c->n, NAO_SEC_DEHYDRATED);
    if (!s) return;
    if (!s->size) { warn(c->n, "dehydrated data without an end pointer"); return; }
    Rva dest;
    u32 size;
    if (!nao_rehydrate(c->m.mem, c->m.size, c->m.base, c->m.ptr, s->start, s->size, false, &dest, &size, nullptr, nullptr)) {
        warn(c->n, "malformed dehydrated data");
        return;
    }
    c->n->hydrated = dest;
    c->n->hydrated_size = size;
    // The destination is bss in the file. Anything else there (a memory dump, overlapping sections) is kept as is.
    const bool write = all_zero(c->m.mem + dest, size);
    if (!write) warn(c->n, "hydrated region not empty: kept as in the image");
    nao_rehydrate(c->m.mem, c->m.size, c->m.base, c->m.ptr, s->start, s->size, write, &dest, &size, add_site, c);
    c->n->hydrated_written = write;
}

// ---- MethodTables ----

u32 mt_header(const Mem& m) { return 16 + m.ptr; }

// Reads the fixed header; `strict`: a scan candidate (vtable entries must all be code, at least one slot).
bool read_mt(const Ctx* c, Rva r, bool strict, NaoMethodTable* out) {
    const Mem& m = c->m;
    if (r == RVA_NONE || (r & (m.ptr - 1)) || r > m.size || m.size - r < mt_header(m)) return false;
    u32 flags, base_size;
    u16 slots, ifaces;
    rd32(m, r, &flags);
    rd32(m, r + 4, &base_size);
    rd16(m, r + 8 + m.ptr, &slots);
    rd16(m, r + 10 + m.ptr, &ifaces);
    if (slots > MAX_VTABLE_SLOTS || ifaces > MAX_INTERFACES) return false;
    if (((flags & NAO_MT_ELEMENT_TYPE_MASK) >> 26) > 0x1B) return false;
    if (base_size > (64u << 20)) return false;
    const u64 end = (u64)r + mt_header(m) + ((u64)slots + ifaces) * m.ptr;
    if (end > m.size) return false;
    u64 rel = 0;
    memcpy(&rel, m.mem + r + 8, m.ptr);
    const bool is_fnptr = (flags & NAO_MT_KIND_MASK) == 0x00010000u;
    const Rva related = is_fnptr ? RVA_NONE : rdptr(m, r + 8);
    if (!is_fnptr && rel && related == RVA_NONE) return false;
    if (strict && !slots) return false;
    // Vtable slots point at code; generic types also keep their dictionary pointer there (data).
    const Rva vt = r + mt_header(m);
    // Slots of virtuals that are never called are left null.
    u32 code = 0, data = 0, null = 0;
    for (u32 i = 0; i < slots; ++i) {
        const Rva t = rdptr(m, vt + i * m.ptr);
        if (t == RVA_NONE) {
            u64 raw = 0;
            memcpy(&raw, m.mem + vt + i * m.ptr, m.ptr);
            if (raw) return false;
            ++null;
            continue;
        }
        if (image_is_exec(c->img, t)) ++code;
        else ++data;
    }
    if (strict && (!code || data > 2 || null > code)) return false;
    for (u32 i = 0; i < ifaces; ++i)
        if (rdptr(m, vt + (slots + i) * m.ptr) == RVA_NONE) return false;
    *out = { r, flags, base_size, related, slots, ifaces, nullptr };
    return true;
}

int find_mt(const Vec<NaoMethodTable>& v, Rva r) {
    u32 lo = 0, hi = v.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (v.data[mid].rva < r) lo = mid + 1;
        else hi = mid;
    }
    return lo < v.count && v.data[lo].rva == r ? (int)lo : -1;
}

void sort_mts(Vec<NaoMethodTable>* v) {
    if (v->count < 2) return;
    NaoMethodTable* tmp = (NaoMethodTable*)malloc((size_t)v->count * sizeof(NaoMethodTable));
    if (tmp) radix_sort(v->data, tmp, v->count, [](const NaoMethodTable& t) { return t.rva; });
    free(tmp);
    u32 k = 0;
    for (u32 i = 0; i < v->count; ++i)
        if (!k || v->data[k - 1].rva != v->data[i].rva) v->data[k++] = v->data[i];
    v->count = k;
}

// Adds r (and, transitively, its related type and interfaces) when it reads as a MethodTable.
void add_mt_closure(Ctx* c, Vec<NaoMethodTable>* known, HashMap* seen, Rva r) {
    Vec<Rva> work = {};
    vec_push(&work, r);
    for (u32 guard = 0; work.count && guard < 1u << 20; ++guard) {
        const Rva x = work.data[--work.count];
        u32 dummy;
        if (x == RVA_NONE || hm_get(seen, x, &dummy)) continue;
        hm_put(seen, x, 1);
        NaoMethodTable mt;
        if (!read_mt(c, x, false, &mt)) continue;
        vec_push(known, mt);
        if (mt.related != RVA_NONE) vec_push(&work, mt.related);
        const Rva vt = x + mt_header(c->m) + mt.slots * c->m.ptr;
        for (u32 i = 0; i < mt.ifaces; ++i) vec_push(&work, rdptr(c->m, vt + i * c->m.ptr));
    }
    vec_free(&work);
}

// Strict scan of the hydrated region (or, without one, of the writable data): headers whose base type is already
// known, with code in every vtable slot. Repeated while it finds more (derived types after their bases).
void scan_mts(Ctx* c, Vec<NaoMethodTable>* known) {
    Rva lo = c->n->hydrated, hi = c->n->hydrated + c->n->hydrated_size;
    if (!c->n->hydrated_size) return;
    for (u32 pass = 0; pass < 16; ++pass) {
        sort_mts(known);
        const u32 before = known->count;
        Vec<NaoMethodTable> found = {};
        for (Rva r = (lo + c->m.ptr - 1) & ~(c->m.ptr - 1); r + mt_header(c->m) <= hi; r += c->m.ptr) {
            NaoMethodTable mt;
            if (find_mt(*known, r) >= 0 || !read_mt(c, r, true, &mt)) continue;
            if (mt.related == RVA_NONE || find_mt(*known, mt.related) < 0) continue;
            vec_push(&found, mt);
        }
        for (u32 i = 0; i < found.count; ++i) vec_push(known, found.data[i]);
        vec_free(&found);
        sort_mts(known);
        if (known->count == before) break;
    }
}

// ---- frozen objects ----

void frozen_objects(Ctx* c, Vec<NaoString>* strs) {
    const NaoSection* s = nao_section(c->n, NAO_SEC_FROZEN);
    if (!s || !s->size) return;
    const Mem& m = c->m;
    const Rva end = s->start + s->size <= m.size ? s->start + s->size : m.size;
    // System.String: component size 2, base size = sync block + MethodTable pointer + length + terminator.
    const u32 string_base = 2 * m.ptr + 4 + 2;
    Rva string_mt = RVA_NONE;
    u32 objects = 0;
    for (Rva r = s->start; r + 2 * m.ptr + 4 <= end && objects < (1u << 24);) {
        const Rva obj = r + m.ptr;
        u64 raw = 0;
        memcpy(&raw, m.mem + obj, m.ptr);
        if (!raw) { r += m.ptr; continue; }       // padding / alignment
        NaoMethodTable mt;
        if (!read_mt(c, rdptr(m, obj), false, &mt)) { warn(c->n, "frozen region: unknown object"); break; }
        u64 size = mt.base_size;
        u32 count = 0;
        if (mt.flags & NAO_MT_HAS_COMPONENT_SIZE) {
            rd32(m, obj + m.ptr, &count);
            size += (u64)count * (mt.flags & 0xFFFF);
        }
        size = (size + m.ptr - 1) & ~(u64)(m.ptr - 1);
        if (size < 2 * m.ptr || r + size > end) break;
        ++objects;
        const bool is_string = (mt.flags & NAO_MT_HAS_COMPONENT_SIZE) && (mt.flags & 0xFFFF) == 2 && mt.base_size == string_base;
        if (is_string && string_mt == RVA_NONE) string_mt = mt.rva;
        if (is_string && mt.rva == string_mt) vec_push(strs, NaoString{ obj, obj + m.ptr + 4, count });
        r += (Rva)size;
    }
    c->n->frozen_objects = objects;
    c->n->string_mt = string_mt;
}

// ---- reflection metadata: TypeMap ----

void read_type_map(Ctx* c) {
    const NaoSection* t = nao_section(c->n, nao_blob_section(NAO_BLOB_TYPE_MAP));
    const NaoSection* x = nao_section(c->n, nao_blob_section(NAO_BLOB_COMMON_FIXUPS));
    if (!t || !x || t->size < 2 || !x->size) return;
    const Mem& m = c->m;
    if ((u64)t->start + t->size > m.size || (u64)x->start + x->size > m.size) return;
    const u8* p = m.mem + t->start;
    const u8* pend = p + t->size;
    const u32 header = p[0];
    const u32 shift = header >> 2, esize = header & 3;
    if (shift > 24 || esize > 2) { warn(c->n, "malformed type map"); return; }
    const u32 buckets = 1u << shift, isz = 1u << esize;
    const u8* base = p + 1;
    const u64 limit = (u64)(pend - base);
    if ((u64)(buckets + 1) * isz > limit) { warn(c->n, "malformed type map"); return; }
    auto bucket = [&](u32 i) -> u32 {
        u32 v = 0;
        memcpy(&v, base + (u64)i * isz, isz);
        return v;
    };
    u64 prev_e = 0;
    for (u32 b = 0; b < buckets && c->map.count < t->size; ++b) {
        u64 q = bucket(b);
        const u64 e = bucket(b + 1);
        if (q < prev_e || e < q || e > limit) break;
        prev_e = e;
        while (q < e && c->map.count < t->size) {
            ++q;                                    // low byte of the hash code
            const u8* at = base + q;
            i32 delta;
            const u32 n = q < e ? nao_read_signed(at, base + e, &delta) : 0;
            if (!n) break;
            q += n;
            const i64 entry = (at - p) + (i64)delta;
            if (entry <= 0 || entry >= (i64)t->size) continue;
            u32 idx, tok;
            const u8* ep = p + entry;
            const u32 n1 = nao_read_unsigned(ep, pend, &idx);
            const u32 n2 = n1 ? nao_read_unsigned(ep + n1, pend, &tok) : 0;
            if (!n2 || (u64)idx * 4 + 4 > x->size) continue;
            const Rva mt = rdrel(m, x->start + idx * 4);
            if (mt != RVA_NONE) vec_push(&c->map, MapEntry{ mt, tok });
        }
    }
}

// Handle layout of the metadata: from the module-header version, confirmed on the type map's tokens.
void setup_metadata(Ctx* c) {
    const NaoSection* s = nao_section(c->n, nao_blob_section(NAO_BLOB_METADATA));
    if (!s || s->size < 8 || s->start + s->size > c->m.size)
        s = nao_section(c->n, nao_blob_section(NAO_BLOB_STACKTRACE_METADATA));
    if (!s || s->size < 8 || s->start + s->size > c->m.size) return;
    u32 sig;
    rd32(c->m, s->start, &sig);
    if (sig != 0xDEADDFFDu) { warn(c->n, "reflection metadata: bad signature"); return; }
    c->md = { c->m.mem + s->start, s->size, 25, 7 };
    if (c->n->rtr_major && c->n->rtr_major <= 10) c->md = { c->m.mem + s->start, s->size, 24, 8 };
    u32 hits[2] = {};
    for (u32 i = 0; i < c->map.count && i < 256; ++i) {
        hits[0] += c->map.data[i].tok >> 24 == NH_TYPE_DEF;
        hits[1] += c->map.data[i].tok >> 25 == NH_TYPE_DEF;
    }
    if (hits[0] > hits[1] && c->md.shift == 25) c->md.shift = 24, c->md.raw_bits = 8;
    if (hits[1] > hits[0] && c->md.shift == 24) c->md.shift = 25, c->md.raw_bits = 7;
    c->have_md = true;
    c->n->metadata_size = s->size;
}

void name_types(Ctx* c, Vec<NaoMethodTable>* mts) {
    if (!c->have_md) return;
    for (u32 i = 0; i < c->map.count; ++i) {
        const int k = find_mt(*mts, c->map.data[i].mt);
        if (k < 0 || mts->data[k].name) continue;
        u32 type, off;
        md_token(&c->md, c->map.data[i].tok, &type, &off);
        Sb s = {};
        u32 budget = MAX_TYPE_VISITS;
        md_type(&c->md, type, off, &s, 0, &budget);
        if (s.n && !strchr(s.buf, '?')) mts->data[k].name = keep(c, s.buf);
    }
    // Arrays: the element type's name + "[]" (two rounds cover arrays of arrays).
    for (u32 round = 0; round < 2; ++round)
        for (u32 i = 0; i < mts->count; ++i) {
            NaoMethodTable& mt = mts->data[i];
            const u32 et = (mt.flags & NAO_MT_ELEMENT_TYPE_MASK) >> 26;
            if (mt.name || (mt.flags & NAO_MT_KIND_MASK) != 0x00020000 || (et != 0x17 && et != 0x18)) continue;
            const int e = find_mt(*mts, mt.related);
            if (e < 0 || !mts->data[e].name) continue;
            char buf[MAX_NAME];
            snprintf(buf, sizeof(buf), "%s[]", mts->data[e].name);
            mt.name = keep(c, buf);
        }
}

// ---- stack-trace metadata ----

void read_stack_trace_map(Ctx* c, Vec<NaoMethod>* out) {
    const NaoSection* s = nao_section(c->n, nao_blob_section(NAO_BLOB_STACKTRACE_MAP));
    if (!s || s->size < 4 || !c->have_md || s->start + s->size > c->m.size) return;
    const u8* p = c->m.mem + s->start;
    const u8* end = p + s->size;
    u32 count;
    memcpy(&count, p, 4);
    if (count > s->size) { warn(c->n, "malformed stack-trace map"); return; }
    p += 4;
    u32 owner = 0, name = 0, last_owner = ~0u;
    Sb owner_name = {};
    for (u32 i = 0; i < count && p < end; ++i) {
        const u8 cmd = *p++;
        if (cmd & 0x01) {
            if (end - p < 4) break;
            memcpy(&owner, p, 4);
            p += 4;
        }
        u32 v, n = 1;
        if (cmd & 0x02) { n = nao_read_unsigned(p, end, &name); p += n; }
        if (n && (cmd & 0x04)) { n = nao_read_unsigned(p, end, &v); p += n; }
        if (n && (cmd & 0x08)) {
            n = nao_read_unsigned(p, end, &v);
            p += n;
            if (n) { n = nao_read_unsigned(p, end, &v); p += n; }
        }
        if (!n || end - p < 4) break;
        const Rva method = rdrel(c->m, (Rva)(p - c->m.mem));
        p += 4;
        u32 type, off;
        md_token(&c->md, owner, &type, &off);
        if (method == RVA_NONE || !off || !name) continue;      // hidden entries carry no names
        if (owner != last_owner) {
            owner_name = {};
            u32 budget = MAX_TYPE_VISITS;
            md_type(&c->md, type, off, &owner_name, 0, &budget);
            last_owner = owner;
        }
        Sb full = owner_name;
        sb_str(&full, "::");
        md_string(&c->md, name, &full);
        vec_push(out, NaoMethod{ method, keep(c, full.buf) });
    }
}

}  // namespace

u32 nao_read_unsigned(const u8* p, const u8* end, u32* out) {
    if (p >= end) return 0;
    const u32 v = p[0];
    const u32 len = (v & 1) == 0 ? 1 : (v & 2) == 0 ? 2 : (v & 4) == 0 ? 3 : (v & 8) == 0 ? 4 : (v & 16) == 0 ? 5 : 0;
    if (!len || end - p < (i64)len) return 0;
    switch (len) {
        case 1: *out = v >> 1; break;
        case 2: *out = (v >> 2) | ((u32)p[1] << 6); break;
        case 3: *out = (v >> 3) | ((u32)p[1] << 5) | ((u32)p[2] << 13); break;
        case 4: *out = (v >> 4) | ((u32)p[1] << 4) | ((u32)p[2] << 12) | ((u32)p[3] << 20); break;
        default: memcpy(out, p + 1, 4); break;
    }
    return len;
}

u32 nao_read_signed(const u8* p, const u8* end, i32* out) {
    if (p >= end) return 0;
    const u32 v = p[0];
    const u32 len = (v & 1) == 0 ? 1 : (v & 2) == 0 ? 2 : (v & 4) == 0 ? 3 : (v & 8) == 0 ? 4 : (v & 16) == 0 ? 5 : 0;
    if (!len || end - p < (i64)len) return 0;
    switch (len) {
        case 1: *out = (i32)(i8)v >> 1; break;
        case 2: *out = (i32)(v >> 2) | ((i32)(i8)p[1] << 6); break;
        case 3: *out = (i32)(v >> 3) | ((i32)p[1] << 5) | ((i32)(i8)p[2] << 13); break;
        case 4: *out = (i32)(v >> 4) | ((i32)p[1] << 4) | ((i32)p[2] << 12) | ((i32)(i8)p[3] << 20); break;
        default: memcpy(out, p + 1, 4); break;
    }
    return len;
}

bool nao_rehydrate(u8* mem, u32 mem_size, u64 base, u32 ptr_size, Rva src, u32 len, bool write, Rva* dest_out,
                   u32* dest_size, void (*site)(void* user, Rva rva), void* user) {
    *dest_out = RVA_NONE;
    *dest_size = 0;
    if ((ptr_size != 4 && ptr_size != 8) || len < 4 || src > mem_size || len > mem_size - src) return false;
    const Mem m = { mem, mem_size, base, ptr_size };
    const Rva dest = rdrel(m, src);
    if (dest == RVA_NONE) return false;
    const Rva end = src + len;
    const Rva fixups = end;
    Rva cur = src + 4;
    u64 out = dest;
    constexpr u32 MAX_SHORT = 31 - 3;
    auto put_ptr = [&](Rva target) -> bool {
        if (out + ptr_size > mem_size) return false;
        if (write) {
            const u64 va = base + target;
            memcpy(mem + out, &va, ptr_size);
        }
        if (site) site(user, (Rva)out);
        out += ptr_size;
        return true;
    };
    auto put_rel = [&](Rva target) -> bool {
        if (out + 4 > mem_size) return false;
        if (write) {
            const i32 v = (i32)((i64)target - (i64)out);
            memcpy(mem + out, &v, 4);
        }
        out += 4;
        return true;
    };
    while (cur < end) {
        const u8 b = mem[cur++];
        const u32 cmd = b & 7;
        u32 payload = b >> 3;
        if (payload > MAX_SHORT) {
            const u32 extra = payload - MAX_SHORT;
            if (end - cur < extra) return false;
            payload = mem[cur++];
            if (extra > 1) payload += (u32)mem[cur++] << 8;
            if (extra > 2) payload += (u32)mem[cur++] << 16;
            payload += MAX_SHORT;
        }
        switch (cmd) {
            case 0:     // copy
                if (end - cur < payload || out + payload > mem_size) return false;
                if (write) memmove(mem + out, mem + cur, payload);
                out += payload;
                cur += payload;
                break;
            case 1:     // zero fill
                if (out + payload > mem_size) return false;
                if (write) memset(mem + out, 0, payload);
                out += payload;
                break;
            case 2:     // 32-bit relative pointer through the fixup table
            case 3: {   // pointer through the fixup table
                if ((u64)fixups + (u64)payload * 4 + 4 > mem_size) return false;
                const Rva t = rdrel(m, fixups + payload * 4);
                if (t == RVA_NONE || !(cmd == 3 ? put_ptr(t) : put_rel(t))) return false;
                break;
            }
            case 4:     // inline 32-bit relative pointers
            case 5:     // inline pointers
                for (u32 i = 0; i < payload; ++i) {
                    if (end - cur < 4) return false;
                    const Rva t = rdrel(m, cur);
                    cur += 4;
                    if (t == RVA_NONE || !(cmd == 5 ? put_ptr(t) : put_rel(t))) return false;
                }
                break;
            default:
                return false;
        }
    }
    *dest_out = dest;
    *dest_size = (u32)(out - dest);
    return true;
}

const NaoSection* nao_section(const NaoInfo* n, i32 id) {
    for (u32 i = 0; i < n->sec_count; ++i)
        if (n->secs[i].id == id) return &n->secs[i];
    return nullptr;
}

const NaoMethodTable* nao_mt_at(const NaoInfo* n, Rva rva) {
    u32 lo = 0, hi = n->mt_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (n->mts[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < n->mt_count && n->mts[lo].rva == rva ? &n->mts[lo] : nullptr;
}

const char* nao_section_name(i32 id) {
    switch (id) {
        case 200: return "StringTable";
        case NAO_SEC_GC_STATICS: return "GCStaticRegion";
        case NAO_SEC_THREAD_STATICS: return "ThreadStaticRegion";
        case NAO_SEC_TYPE_MANAGER: return "TypeManagerIndirection";
        case NAO_SEC_EAGER_CCTOR: return "EagerCctor";
        case NAO_SEC_FROZEN: return "FrozenObjectRegion";
        case NAO_SEC_DEHYDRATED: return "DehydratedData";
        case NAO_SEC_THREAD_STATIC_OFFSETS: return "ThreadStaticOffsetRegion";
        case NAO_SEC_IMPORT_TABLES: return "ImportAddressTables";
        case NAO_SEC_MODULE_INITIALIZERS: return "ModuleInitializerList";
        default: break;
    }
    static const char* const blobs[] = {
        nullptr, "TypeMap", "ArrayMap", "PointerTypeMap", "FunctionPointerTypeMap", nullptr, "InvokeMap",
        "VirtualInvokeMap", "CommonFixupsTable", "FieldAccessMap", "CCtorContextMap", "ByRefTypeMap", nullptr,
        "EmbeddedMetadata", nullptr, "UnboxingAndInstantiatingStubMap", "StructMarshallingStubMap",
        "DelegateMarshallingStubMap", "GenericVirtualMethodTable", "InterfaceGenericVirtualMethodTable", nullptr,
        "TypeTemplateMap", "GenericMethodsTemplateMap", nullptr, "ResourceIndex", "ResourceData",
        "StackTraceEmbeddedMetadata", "StackTraceMethodRvaToTokenMapping", nullptr, nullptr, "NativeLayoutInfo",
        "NativeReferences", "GenericsHashtable", "NativeStatics", "StaticsInfoHashtable", "GenericMethodsHashtable",
        "ExactMethodInstantiationsHashtable", nullptr, nullptr, nullptr, "ExternalTypeMap", "ProxyTypeMap",
    };
    const i32 b = id - NAO_SEC_BLOB_BASE;
    return b >= 0 && b < (i32)ARRAY_COUNT(blobs) ? blobs[b] : nullptr;
}

bool nao_open(NaoInfo* n, Arena* arena, Image* img) {
    *n = {};
    n->debug_header = n->rtr = n->hydrated = n->string_mt = RVA_NONE;
    if ((img->format != FMT_PE && img->format != FMT_ELF && img->format != FMT_MACHO) ||
        (img->arch != ARCH_X64 && img->arch != ARCH_X86) || !img->mem) return false;
    Ctx c = {};
    c.n = n;
    c.arena = arena;
    c.img = img;
    c.m = { img->mem, img->mem_size, img->base, image_ptr_size(img) };
    if (!find_rtr(&c)) return false;
    n->dotnet = dotnet_of(n->rtr_major);
    if (!n->dotnet) warn(n, "unknown module header version: layouts of the newest known version used");
    debug_header(&c);
    find_version(&c);
    rehydrate(&c);
    if (c.sites.count) {
        Rva* tmp = (Rva*)malloc((size_t)c.sites.count * sizeof(Rva));
        if (tmp) radix_sort_u32(c.sites.data, tmp, c.sites.count);
        free(tmp);
        vec_unique(&c.sites);
        n->ptr_sites = arena_push_array<Rva>(arena, c.sites.count);
        if (n->ptr_sites) {
            memcpy(n->ptr_sites, c.sites.data, (size_t)c.sites.count * sizeof(Rva));
            n->ptr_site_count = c.sites.count;
        }
    }
    vec_free(&c.sites);

    Vec<NaoString> strs = {};
    frozen_objects(&c, &strs);
    read_type_map(&c);
    setup_metadata(&c);
    // MethodTables: frozen objects' types, the type map, their bases / interfaces, then the strict scan.
    HashMap seen_mts = {};
    if (n->string_mt != RVA_NONE) add_mt_closure(&c, &c.mts, &seen_mts, n->string_mt);
    for (u32 i = 0; i < c.map.count; ++i) add_mt_closure(&c, &c.mts, &seen_mts, c.map.data[i].mt);
    hm_free(&seen_mts);
    sort_mts(&c.mts);
    scan_mts(&c, &c.mts);
    name_types(&c, &c.mts);
    Vec<NaoMethod> methods = {};
    read_stack_trace_map(&c, &methods);
    if (methods.count > 1) {
        NaoMethod* tmp = (NaoMethod*)malloc((size_t)methods.count * sizeof(NaoMethod));
        if (tmp) radix_sort(methods.data, tmp, methods.count, [](const NaoMethod& x) { return x.rva; });
        free(tmp);
        u32 k = 0;
        for (u32 i = 0; i < methods.count; ++i)
            if (!k || methods.data[k - 1].rva != methods.data[i].rva) methods.data[k++] = methods.data[i];
        methods.count = k;
    }
    n->mts = c.mts.count ? arena_push_array<NaoMethodTable>(arena, c.mts.count) : nullptr;
    if (n->mts) {
        memcpy(n->mts, c.mts.data, (size_t)c.mts.count * sizeof(NaoMethodTable));
        n->mt_count = c.mts.count;
        for (u32 i = 0; i < n->mt_count; ++i) n->named_types += n->mts[i].name != nullptr;
    }
    n->strs = strs.count ? arena_push_array<NaoString>(arena, strs.count) : nullptr;
    if (n->strs) {
        memcpy(n->strs, strs.data, (size_t)strs.count * sizeof(NaoString));
        n->str_count = strs.count;
    }
    n->methods = methods.count ? arena_push_array<NaoMethod>(arena, methods.count) : nullptr;
    if (n->methods) {
        memcpy(n->methods, methods.data, (size_t)methods.count * sizeof(NaoMethod));
        n->method_count = methods.count;
    }
    vec_free(&strs);
    vec_free(&methods);
    vec_free(&c.mts);
    vec_free(&c.map);
    return true;
}
