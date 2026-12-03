// GraalVM native-image runtime metadata (graalvm.h). Object layout facts from the SubstrateVM sources used as
// documentation (ObjectHeaderImpl: hub = heap base + (header >> reserved bits << alignment bits), 3 reserved bits
// with an identity-hash field in the header, 5 without; java.lang.String = value byte[] + hash + coder) and
// measured on the GraalVM CE 21 / 25 fixtures (heap base 0x80000 below the image heap section, see the notes).
// Nothing is taken from version tables: each step is verified on the heap, so other releases degrade to "no
// layout" with a warning instead of wrong names.
#include "analysis/graalvm.h"
#include "core/arena.h"
#include "core/sort.h"
#include "core/vec.h"
#include "fmt/image.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 MAX_STRING = 1u << 20;

struct Heap {
    const u8* mem;
    u32 mem_size;
    Rva lo, hi;                     // image heap [lo, hi)
};

bool in_heap(const Heap& h, i64 r, u32 n) { return r >= (i64)h.lo && r + (i64)n <= (i64)h.hi; }

u32 rd32(const Heap& h, Rva r) {
    u32 v = 0;
    if (in_heap(h, r, 4)) memcpy(&v, h.mem + r, 4);
    return v;
}

struct Layout {
    i64 base;
    u32 hub_shift, ref_shift;
    u32 alo;                        // array length offset (contents follow at alo + 4)
    u32 class_hub, bytes_hub, string_hub;
    u32 value_off, hash_off, coder_off;
    u32 name_off;
};

i64 hub_of(const Layout& l, u32 header) { return l.base + (i64)((u64)(header >> l.hub_shift) << 3); }
i64 ref_of(const Layout& l, u32 ref) { return l.base + (i64)((u64)ref << l.ref_shift); }
bool same_hub(const Layout& l, u32 a, u32 b) { return a >> l.hub_shift == b >> l.hub_shift; }

// Reads a String object (header must be the String hub): contents of its byte[] and the coder.
bool read_string(const Heap& h, const Layout& l, Rva s, GvmString* out) {
    if (!in_heap(h, s, l.coder_off + 1) || !same_hub(l, rd32(h, s), l.string_hub)) return false;
    const u32 ref = rd32(h, s + l.value_off);
    const i64 arr = ref_of(l, ref);
    if (!ref || !in_heap(h, arr, l.alo + 4) || !same_hub(l, rd32(h, (Rva)arr), l.bytes_hub)) return false;
    const u32 bytes = rd32(h, (Rva)arr + l.alo);
    const u8 coder = h.mem[s + l.coder_off];
    if (bytes > MAX_STRING || coder > 1 || (coder && (bytes & 1)) || !in_heap(h, arr + l.alo + 4, bytes)) return false;
    *out = { s, (Rva)arr + l.alo + 4, coder ? bytes / 2 : bytes, coder };
    return true;
}

// Finds heap base, hub / reference shifts and the String / DynamicHub field offsets, anchored on the byte[]
// "java.lang.String", its String object (hash field = its hash code) and the String hub naming it.
bool derive_layout(const Heap& h, Layout* out, char* why, u32 why_cap) {
    static const char key[] = "java.lang.String";
    const i32 key_hash = gvm_java_hash((const u8*)key, 16, false);
    // Candidate arrays: the 16 bytes preceded by a 32-bit length 16. Crafted heaps can repeat the anchor and pass
    // the hub checks often: the anchors and the heap scans they cost are capped.
    u32 anchors = 0, scans = 0;
    for (Rva d = h.lo + 8; d + 16 <= h.hi && anchors < 16 && scans < 64; ++d) {
        if (h.mem[d] != 'j' || memcmp(h.mem + d, key, 16) || rd32(h, d - 4) != 16) continue;
        ++anchors;
        static const u32 ALOS[] = { 4, 8, 12 }, HUB_SHIFTS[] = { 2, 3, 4, 5 }, REF_SHIFTS[] = { 0, 3 };
        for (u32 alo : ALOS) {
            if (scans >= 64) break;
            if (d < h.lo + alo + 4) continue;
            const Rva arr = d - 4 - alo;
            const u32 bytes_hub = rd32(h, arr);
            if (!bytes_hub) continue;
            for (u32 hub_shift : HUB_SHIFTS) {
                if (scans >= 64) break;
                // Heap base: 0x80000 below the section on the measured builds, then other page offsets.
                for (i64 x = -1; x < 0x400 && scans < 64; ++x) {
                    const i64 off = x < 0 ? 0x80000 : x * 0x1000;
                    if (x >= 0 && off == 0x80000) continue;
                    Layout l = {};
                    l.base = (i64)h.lo - off;
                    l.hub_shift = hub_shift;
                    l.alo = alo;
                    l.bytes_hub = bytes_hub;
                    const i64 bh = hub_of(l, bytes_hub);
                    if (!in_heap(h, bh, 8)) continue;
                    const u32 c = rd32(h, (Rva)bh);
                    if (!c || same_hub(l, c, bytes_hub)) continue;
                    const i64 ch = hub_of(l, c);
                    if (!in_heap(h, ch, 8) || !same_hub(l, rd32(h, (Rva)ch), c)) continue;
                    l.class_hub = c;
                    // A String object referencing the array: its hash field holds hash("java.lang.String").
                    for (u32 rs : REF_SHIFTS) {
                        const i64 delta = (i64)arr - l.base;
                        if (delta <= 0 || (delta & ((1 << rs) - 1)) || (delta >> rs) > 0xFFFFFFFFll) continue;
                        const u32 want = (u32)(delta >> rs);
                        l.ref_shift = rs;
                        if (++scans > 64) break;
                        for (Rva p = (h.lo + 3) & ~3u; p + 4 <= h.hi; p += 4) {
                            if (rd32(h, p) != want) continue;
                            for (u32 vo = 4; vo <= 24; vo += 4) {
                                if (p < vo) continue;
                                const Rva s = p - vo;
                                if (!in_heap(h, s, 16) || (s & 7)) continue;
                                const u32 sh = rd32(h, s);
                                const i64 shub = hub_of(l, sh);
                                if (!sh || !in_heap(h, shub, 8) || !same_hub(l, rd32(h, (Rva)shub), c)) continue;
                                u32 ho = 0;
                                for (u32 k = 4; k <= 24 && !ho; k += 4)
                                    if (k != vo && (i32)rd32(h, s + k) == key_hash) ho = k;
                                if (!ho) continue;
                                l.string_hub = sh;
                                l.value_off = vo;
                                l.hash_off = ho;
                                l.coder_off = (vo > ho ? vo : ho) + 4;
                                // DynamicHub.name: a field of the String hub that references this String object.
                                const i64 sd = (i64)s - l.base;
                                if (sd & ((1 << rs) - 1)) continue;
                                const u32 sref = (u32)(sd >> rs);
                                for (u32 f = 4; f < 1024 && !l.name_off; f += 4)
                                    if (in_heap(h, shub + f, 4) && rd32(h, (Rva)shub + f) == sref) l.name_off = f;
                                if (!l.name_off) continue;
                                *out = l;
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    snprintf(why, why_cap, "image heap layout not recognized (no java.lang.String anchor)");
    return false;
}

// String.coder sits after value / hash, sometimes behind padding (GraalVM 21: +24 after value at +16). Votes over
// the String objects: the offset whose byte, read as the coder, makes the stored hash codes match.
void vote_coder(const Heap& h, Layout* l) {
    const u32 first = (l->value_off > l->hash_off ? l->value_off : l->hash_off) + 4;
    u32 best = first, best_score = 0;
    for (u32 k = 4; k < first + 16; ++k) {
        if ((k >= l->value_off && k < l->value_off + 4) || (k >= l->hash_off && k < l->hash_off + 4)) continue;
        Layout t = *l;
        t.coder_off = k;
        u32 score = 0, seen = 0;
        for (Rva r = (h.lo + 7) & ~7u; r + 8 <= h.hi && seen < 4000; r += 8) {
            if (!same_hub(t, rd32(h, r), t.string_hub)) continue;
            GvmString s;
            if (!read_string(h, t, r, &s)) continue;
            const i32 stored = (i32)rd32(h, r + t.hash_off);
            if (!stored) continue;
            ++seen;
            score += stored == gvm_java_hash(h.mem + s.data, s.len, s.utf16) ? (s.utf16 ? 4 : 1) : 0;
        }
        if (score > best_score) best_score = score, best = k;
    }
    l->coder_off = best;
}

void find_versions(GvmInfo* g, const Heap& h) {
    static const char jv[] = "-jvmci-";
    auto ok = [](u8 c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '.' || c == '+' || c == '-'; };
    for (Rva r = h.lo; r + 7 <= h.hi && !g->vm_version[0]; ++r) {
        if (h.mem[r] != '-' || memcmp(h.mem + r, jv, 7)) continue;
        Rva a = r, e = r + 7;
        while (a > h.lo && r - a < 40 && ok(h.mem[a - 1])) --a;
        while (e < h.hi && e - r < 40 && ok(h.mem[e])) ++e;
        if (a == r || h.mem[a] < '0' || h.mem[a] > '9') continue;
        const u32 n = e - a < sizeof(g->vm_version) - 1 ? e - a : (u32)sizeof(g->vm_version) - 1;
        memcpy(g->vm_version, h.mem + a, n);
        g->vm_version[n] = 0;
        u32 k = 0;
        while (k < n && k + 1 < sizeof(g->java_version) && g->vm_version[k] != '+') { g->java_version[k] = g->vm_version[k]; ++k; }
        g->java_version[k] = 0;
    }
    static const char* const products[] = {
        "GraalVM CE ", "Oracle GraalVM ", "GraalVM EE ", "Mandrel ", "Liberica Native Image Kit ",
    };
    for (const char* pr : products) {
        const u32 pl = (u32)strlen(pr);
        for (Rva r = h.lo; r + pl + 1 <= h.hi && !g->graal_version[0]; ++r) {
            if (h.mem[r] != (u8)pr[0] || memcmp(h.mem + r, pr, pl) || h.mem[r + pl] < '0' || h.mem[r + pl] > '9') continue;
            Rva e = r + pl;
            while (e < h.hi && e - r < sizeof(g->graal_version) - 1 && ok(h.mem[e])) ++e;
            memcpy(g->graal_version, h.mem + r, e - r);
            g->graal_version[e - r] = 0;
        }
    }
}

void warn(GvmInfo* g, const char* text) {
    const size_t len = strlen(g->warnings);
    snprintf(g->warnings + len, sizeof(g->warnings) - len, "%s%s", len ? "; " : "", text);
}

}  // namespace

i32 gvm_java_hash(const u8* data, u32 len, bool utf16) {
    u32 h = 0;
    for (u32 i = 0; i < len; ++i) h = 31 * h + (utf16 ? (u32)(data[2 * i] | data[2 * i + 1] << 8) : data[i]);
    return (i32)h;
}

bool gvm_open(GvmInfo* g, Arena* arena, const Image* img) {
    *g = {};
    if (!img->mem || (img->format != FMT_PE && img->format != FMT_ELF && img->format != FMT_MACHO)) return false;
    const Segment* heap = nullptr;
    for (u32 s = 0; s < img->seg_count && !heap; ++s)
        if (!strcmp(img->segs[s].name, ".svm_hea") || !strcmp(img->segs[s].name, ".svm_heap") ||
            !strcmp(img->segs[s].name, "__svm_heap")) heap = &img->segs[s];
    for (u32 i = 0; i < img->export_count; ++i) {
        const char* n = img->exports[i].name;
        if (n && (!strncmp(n, "IsolateEnterStub__", 18) || !strncmp(n, "graal_create_isolate", 20))) g->isolate_exports = true;
    }
    for (u32 i = 0; i < img->sym_count && !g->isolate_exports; ++i) {
        const char* n = img->syms[i].name;
        if (n && (!strncmp(n, "IsolateEnterStub__", 18) || !strncmp(n, "graal_create_isolate", 20))) g->isolate_exports = true;
    }
    if (!heap && !g->isolate_exports) return false;
    g->is_dll = img->is_dll;
    g->heap_base = -1;
    if (!heap) {
        warn(g, "no image heap section");
        return true;
    }
    const u64 hend = (u64)heap->rva + (heap->file_size < heap->vsize ? heap->file_size : heap->vsize);
    Heap h = { img->mem, img->mem_size, heap->rva, (Rva)(hend < img->mem_size ? hend : img->mem_size) };
    if (h.hi <= h.lo) return true;
    g->heap = h.lo;
    g->heap_size = h.hi - h.lo;
    find_versions(g, h);
    Layout l;
    char why[128];
    if (!derive_layout(h, &l, why, sizeof(why))) {
        warn(g, why);
        return true;
    }
    vote_coder(h, &l);
    g->heap_base = l.base;
    g->hub_shift = (u8)l.hub_shift;
    g->ref_shift = (u8)l.ref_shift;
    g->array_length_off = (u8)l.alo;
    g->header_size = (u8)(l.alo == 12 ? 8 : 4);
    g->str_value_off = (u8)l.value_off;
    g->str_hash_off = (u8)l.hash_off;
    g->str_coder_off = (u8)l.coder_off;
    g->hub_name_off = (u16)l.name_off;
    g->class_hub = l.class_hub;
    g->string_hub = l.string_hub;
    g->bytes_hub = l.bytes_hub;

    // Objects are 8-byte aligned: headers that decode to the String hub / the Class hub.
    Vec<GvmString> strs = {};
    Vec<GvmHub> hubs = {};
    for (Rva r = (h.lo + 7) & ~7u; r + 8 <= h.hi; r += 8) {
        const u32 w = rd32(h, r);
        if (!w) continue;
        if (same_hub(l, w, l.string_hub)) {
            GvmString s;
            if (!read_string(h, l, r, &s)) continue;
            const i32 stored = (i32)rd32(h, r + l.hash_off);
            if (stored && stored != gvm_java_hash(img->mem + s.data, s.len, s.utf16)) { ++g->bad_hash; continue; }
            vec_push(&strs, s);
        } else if (same_hub(l, w, l.class_hub)) {
            const u32 ref = rd32(h, r + l.name_off);
            const i64 s = ref_of(l, ref);
            GvmString name;
            if (!ref || s < (i64)h.lo || s >= (i64)h.hi || !read_string(h, l, (Rva)s, &name)) continue;
            char buf[512];
            u32 n = 0;
            for (u32 i = 0; i < name.len && n + 1 < sizeof(buf); ++i) {
                const u32 c = name.utf16 ? (u32)(img->mem[name.data + 2 * i] | img->mem[name.data + 2 * i + 1] << 8) : img->mem[name.data + i];
                buf[n++] = c >= 0x20 && c < 0x7F ? (char)c : '?';
            }
            buf[n] = 0;
            if (!n) continue;
            vec_push(&hubs, GvmHub{ r, arena_strdup(arena, buf, n) });
        }
    }
    g->strs = strs.count ? arena_push_array<GvmString>(arena, strs.count) : nullptr;
    if (g->strs) {
        memcpy(g->strs, strs.data, (size_t)strs.count * sizeof(GvmString));
        g->str_count = strs.count;
    }
    g->hubs = hubs.count ? arena_push_array<GvmHub>(arena, hubs.count) : nullptr;
    if (g->hubs) {
        memcpy(g->hubs, hubs.data, (size_t)hubs.count * sizeof(GvmHub));
        g->hub_count = hubs.count;
    }
    vec_free(&strs);
    vec_free(&hubs);
    if (g->bad_hash) warn(g, "some String objects with a mismatched hash skipped");
    return true;
}

const GvmHub* gvm_hub_at(const GvmInfo* g, Rva rva) {
    u32 lo = 0, hi = g->hub_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (g->hubs[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < g->hub_count && g->hubs[lo].rva == rva ? &g->hubs[lo] : nullptr;
}

const GvmString* gvm_string_at(const GvmInfo* g, Rva obj) {
    u32 lo = 0, hi = g->str_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (g->strs[mid].obj < obj) lo = mid + 1;
        else hi = mid;
    }
    return lo < g->str_count && g->strs[lo].obj == obj ? &g->strs[lo] : nullptr;
}
