// GraalVM native-image runtime metadata (graalvm.h). Object layout facts from the SubstrateVM sources used as
// documentation (ObjectHeaderImpl: hub = heap base + (header >> reserved bits << alignment bits), 3 reserved bits
// with an identity-hash field in the header, 5 without; java.lang.String = value byte[] + hash + coder;
// ImageCodeInfo: chunked codeInfoIndex / codeInfoEncodings / frameInfoEncodings; DynamicHub: trailing vtable)
// and verified on GraalVM CE 21 / 25 fixtures. Nothing is taken from version tables: each step is derived from
// and verified on the heap itself, so unrecognized layouts degrade cleanly with a warning.
#include "analysis/graalvm.h"
#include "core/arena.h"
#include "core/sort.h"
#include "core/vec.h"
#include "fmt/elf.h"
#include "fmt/image.h"
#include "types/convert.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_STRING = 1u << 20;
constexpr u32 MAX_VTABLE_SLOTS = 1024;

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

u64 rd64(const Heap& h, Rva r) {
    u64 v = 0;
    if (in_heap(h, r, 8)) memcpy(&v, h.mem + r, 8);
    return v;
}

struct Layout {
    bool uncompressed;              // true: 64-bit absolute VAs in object headers & ref fields
    u64 img_base;
    i64 base;                       // compressed heap base RVA
    u32 hub_shift, ref_shift;
    u32 alo;                        // array length offset (contents follow at alo + 4)
    u32 class_hub, bytes_hub, string_hub;       // compressed encoded header words
    Rva class_hub64, bytes_hub64, string_hub64; // uncompressed hub RVAs
    u32 value_off, hash_off, coder_off;
    u32 name_off;
};

i64 hub_of(const Layout& l, u32 header) { return l.base + (i64)((u64)(header >> l.hub_shift) << 3); }
i64 ref_of(const Layout& l, u32 ref) { return l.base + (i64)((u64)ref << l.ref_shift); }
bool same_hub(const Layout& l, u32 a, u32 b) { return (a >> l.hub_shift) == (b >> l.hub_shift); }

Rva obj_hub_rva(const Heap& h, const Layout& l, Rva obj) {
    if (l.uncompressed) {
        if (!in_heap(h, obj, 8)) return RVA_NONE;
        const u64 va = rd64(h, obj) & ~7ull;
        if (va < l.img_base) return RVA_NONE;
        const u64 rva = va - l.img_base;
        return rva < h.mem_size && in_heap(h, (i64)rva, 8) ? (Rva)rva : RVA_NONE;
    }
    if (!in_heap(h, obj, 4)) return RVA_NONE;
    const u32 w = rd32(h, obj);
    if (!w) return RVA_NONE;
    const i64 hr = hub_of(l, w);
    return in_heap(h, hr, 8) ? (Rva)hr : RVA_NONE;
}

Rva read_ref_rva(const Heap& h, const Layout& l, Rva field_addr) {
    if (l.uncompressed) {
        if (!in_heap(h, field_addr, 8)) return RVA_NONE;
        const u64 va = rd64(h, field_addr);
        if (!va || va < l.img_base) return RVA_NONE;
        const u64 rva = va - l.img_base;
        return rva < h.mem_size && in_heap(h, (i64)rva, 4) ? (Rva)rva : RVA_NONE;
    }
    if (!in_heap(h, field_addr, 4)) return RVA_NONE;
    const u32 ref = rd32(h, field_addr);
    if (!ref) return RVA_NONE;
    const i64 t = ref_of(l, ref);
    return in_heap(h, t, 4) ? (Rva)t : RVA_NONE;
}

bool obj_is_hub(const Heap& h, const Layout& l, Rva obj, u32 comp_hub, Rva hub64) {
    if (l.uncompressed) return obj_hub_rva(h, l, obj) == hub64;
    return in_heap(h, obj, 4) && same_hub(l, rd32(h, obj), comp_hub);
}

// Reads a String object (header must be the String hub): contents of its byte[] and the coder.
bool read_string(const Heap& h, const Layout& l, Rva s, GvmString* out) {
    if (!in_heap(h, s, l.coder_off + 1) || !obj_is_hub(h, l, s, l.string_hub, l.string_hub64)) return false;
    const Rva arr = read_ref_rva(h, l, s + l.value_off);
    if (arr == RVA_NONE || !in_heap(h, arr, l.alo + 4) || !obj_is_hub(h, l, arr, l.bytes_hub, l.bytes_hub64)) return false;
    const u32 bytes = rd32(h, arr + l.alo);
    const u8 coder = h.mem[s + l.coder_off];
    if (bytes > MAX_STRING || coder > 1 || (coder && (bytes & 1)) || !in_heap(h, (i64)arr + l.alo + 4, bytes)) return false;
    *out = { s, arr + l.alo + 4, coder ? bytes / 2 : bytes, coder };
    return true;
}

// Finds heap base, hub / reference shifts and the String / DynamicHub field offsets (compressed refs),
// anchored on the byte[] "java.lang.String", its String object and the String hub naming it.
bool derive_layout(const Heap& h, Layout* out) {
    static const char key[] = "java.lang.String";
    const i32 key_hash = gvm_java_hash((const u8*)key, 16, false);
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
    return false;
}

// Fallback for uncompressed 64-bit references (-H:-UseCompressedReferences): headers hold 64-bit hub VAs
// (with low 3 mark/reserved bits masked out) and object reference fields hold 64-bit absolute VAs.
bool derive_layout_uncompressed(const Heap& h, u64 img_base, Layout* out) {
    static const char key[] = "java.lang.String";
    const i32 key_hash = gvm_java_hash((const u8*)key, 16, false);
    u32 anchors = 0, scans = 0;
    for (Rva d = h.lo + 12; d + 16 <= h.hi && anchors < 16 && scans < 32; ++d) {
        if (h.mem[d] != 'j' || memcmp(h.mem + d, key, 16) || rd32(h, d - 4) != 16) continue;
        ++anchors;
        static const u32 ALOS[] = { 8, 12, 16 };
        for (u32 alo : ALOS) {
            if (scans >= 32 || d < h.lo + alo + 4) continue;
            const Rva arr = d - 4 - alo;
            if (arr & 7) continue;
            const u64 bh_va = rd64(h, arr) & ~7ull;
            if (bh_va < img_base || bh_va - img_base >= h.mem_size) continue;
            const Rva bh = (Rva)(bh_va - img_base);
            if (!in_heap(h, bh, 16)) continue;
            const u64 ch_va = rd64(h, bh) & ~7ull;
            if (ch_va < img_base || ch_va - img_base >= h.mem_size) continue;
            const Rva ch = (Rva)(ch_va - img_base);
            if (!in_heap(h, ch, 16) || ch == bh || (rd64(h, ch) & ~7ull) != ch_va) continue;

            const u64 want_va = img_base + arr;
            if (++scans > 32) break;
            for (Rva p = (h.lo + 7) & ~7u; p + 8 <= h.hi; p += 8) {
                if (rd64(h, p) != want_va) continue;
                for (u32 vo = 8; vo <= 32; vo += 8) {
                    if (p < vo) continue;
                    const Rva s = p - vo;
                    if (!in_heap(h, s, 24) || (s & 7)) continue;
                    const u64 sh_va = rd64(h, s) & ~7ull;
                    if (sh_va < img_base || sh_va - img_base >= h.mem_size) continue;
                    const Rva sh = (Rva)(sh_va - img_base);
                    if (!in_heap(h, sh, 16) || (rd64(h, sh) & ~7ull) != ch_va) continue;
                    u32 ho = 0;
                    for (u32 k = 8; k <= 32 && !ho; k += 4)
                        if ((k < vo || k >= vo + 8) && (i32)rd32(h, s + k) == key_hash) ho = k;
                    if (!ho) continue;
                    const u64 sva = img_base + s;
                    u32 name_off = 0;
                    for (u32 f = 8; f < 1024 && !name_off; f += 8)
                        if (in_heap(h, (i64)sh + f, 8) && rd64(h, sh + f) == sva) name_off = f;
                    if (!name_off) continue;
                    Layout l = {};
                    l.uncompressed = true;
                    l.img_base = img_base;
                    l.base = -1;
                    l.alo = alo;
                    l.class_hub64 = ch;
                    l.bytes_hub64 = bh;
                    l.string_hub64 = sh;
                    l.value_off = vo;
                    l.hash_off = ho;
                    l.coder_off = (vo + 8 > ho + 4 ? vo + 8 : ho + 4);
                    l.name_off = name_off;
                    *out = l;
                    return true;
                }
            }
        }
    }
    return false;
}

// String.coder sits after value / hash, sometimes behind padding (GraalVM 21: +24 after value at +16). Votes over
// the String objects: the offset whose byte, read as the coder, makes the stored hash codes match.
void vote_coder(const Heap& h, Layout* l) {
    const u32 val_end = l->value_off + (l->uncompressed ? 8u : 4u);
    const u32 first = (val_end > l->hash_off + 4 ? val_end : l->hash_off + 4);
    const u32 min_k = l->uncompressed ? 8u : 4u;
    u32 best = first, best_score = 0;
    for (u32 k = min_k; k < first + 16; ++k) {
        if ((k >= l->value_off && k < val_end) || (k >= l->hash_off && k < l->hash_off + 4)) continue;
        Layout t = *l;
        t.coder_off = k;
        u32 score = 0, seen = 0;
        for (Rva r = (h.lo + 7) & ~7u; r + 8 <= h.hi && seen < 4000; r += 8) {
            if (!obj_is_hub(h, t, r, t.string_hub, t.string_hub64)) continue;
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

// Formats a GvmString into an ASCII-safe buffer; returns length written.
u32 format_gvm_str(const Heap& h, const GvmString& s, char* buf, u32 cap) {
    u32 n = 0;
    for (u32 i = 0; i < s.len && n + 1 < cap; ++i) {
        const u32 c = s.utf16 ? (u32)(h.mem[s.data + 2 * i] | (h.mem[s.data + 2 * i + 1] << 8)) : h.mem[s.data + i];
        buf[n++] = c >= 0x20 && c < 0x7F ? (char)c : '?';
    }
    buf[n] = 0;
    return n;
}

// ---- ImageCodeInfo / CodeInfo decoder (stripped-image method names) ----

struct ByteArrField {
    u32 field_off;
    Rva data;
    u32 len;
};

Rva read_array_elem_ref(const Heap& h, const Layout& l, Rva arr, u32 idx, u32 stride) {
    const u64 off = (u64)arr + l.alo + 4 + (u64)idx * stride;
    if (off + stride > h.hi) return RVA_NONE;
    if (l.uncompressed) {
        const u64 va = rd64(h, (Rva)off);
        if (!va || va < l.img_base) return RVA_NONE;
        const u64 rva = va - l.img_base;
        return rva < h.mem_size && in_heap(h, (i64)rva, 8) ? (Rva)rva : RVA_NONE;
    }
    u64 raw = 0;
    memcpy(&raw, h.mem + off, stride);
    if (!raw || raw > 0xFFFFFFFFull) return RVA_NONE;
    const i64 t = ref_of(l, (u32)raw);
    return in_heap(h, t, 8) ? (Rva)t : RVA_NONE;
}

u32 detect_ref_array_stride(const Heap& h, const Layout& l, Rva arr, u32 len, bool is_string_arr, const GvmInfo* g) {
    if (l.uncompressed) return 8;
    const u32 first = l.ref_shift ? 4u : 8u;
    const u32 alt = first == 4 ? 8u : 4u;
    auto score = [&](u32 stride) -> u32 {
        u32 hits = 0;
        const u32 lim = len < 32 ? len : 32;
        for (u32 i = 0; i < lim; ++i) {
            const Rva elem = read_array_elem_ref(h, l, arr, i, stride);
            if (elem == RVA_NONE) continue;
            if (is_string_arr) {
                GvmString s;
                if (read_string(h, l, elem, &s) && s.len > 0) ++hits;
            } else {
                if (gvm_hub_at(g, elem)) ++hits;
            }
        }
        return hits;
    };
    const u32 s1 = score(first);
    const u32 s2 = score(alt);
    return s2 > s1 ? alt : first;
}

const char* array_class_name(const GvmInfo* g, const Heap& h, const Layout& l, Rva cls_arr, u32 cls_len, u32 stride, i64 idx) {
    if (idx <= 0 || idx >= (i64)cls_len) return nullptr;
    const Rva hub = read_array_elem_ref(h, l, cls_arr, (u32)idx, stride);
    if (hub == RVA_NONE) return nullptr;
    const GvmHub* gh = gvm_hub_at(g, hub);
    return gh ? gh->name : nullptr;
}

bool array_method_name(const Heap& h, const Layout& l, Rva mth_arr, u32 mth_len, u32 stride, i64 idx, char* buf, u32 cap) {
    if (idx <= 0 || idx >= (i64)mth_len) return false;
    const Rva sobj = read_array_elem_ref(h, l, mth_arr, (u32)idx, stride);
    if (sobj == RVA_NONE) return false;
    GvmString s;
    if (!read_string(h, l, sobj, &s) || !s.len) return false;
    return format_gvm_str(h, s, buf, cap) != 0;
}

u32 rd_le_n(const u8* p, u32 sz) {
    u32 v = 0;
    memcpy(&v, p, sz);
    return v;
}

void decode_code_info(GvmInfo* g, Arena* arena, const Image* img, const Heap& h, const Layout& l) {
    const GvmHub* ici_hub = nullptr;
    for (u32 i = 0; i < g->hub_count; ++i) {
        if (!strcmp(g->hubs[i].name, "com.oracle.svm.core.code.ImageCodeInfo")) { ici_hub = &g->hubs[i]; break; }
    }
    if (!ici_hub) {
        for (u32 i = 0; i < g->hub_count; ++i) {
            if (!strcmp(g->hubs[i].name, "com.oracle.svm.core.code.CodeInfo")) { ici_hub = &g->hubs[i]; break; }
        }
    }
    if (!ici_hub) return;

    const u32 ref_step = l.uncompressed ? 8u : 4u;
    // Scan heap for the ImageCodeInfo singleton carrying codeStart, codeSize, byte[] tables, Class[] and String[].
    for (Rva obj = (h.lo + 7) & ~7u; obj + 0x80 <= h.hi; obj += 8) {
        if (obj_hub_rva(h, l, obj) != ici_hub->rva) continue;

        Rva code_start = RVA_NONE;
        u32 code_size = 0;
        for (u32 off = 8; off <= 0x60 && obj + off + 16 <= h.hi; off += 8) {
            const u64 va = rd64(h, obj + off);
            const Rva r = image_rva(img, va);
            if (r == RVA_NONE || !image_is_exec(img, r)) continue;
            const u64 csz = rd64(h, obj + off + 8);
            if (csz >= 0x1000 && csz <= 0x40000000ull && (u64)r + csz <= img->mem_size) {
                code_start = r;
                code_size = (u32)csz;
                break;
            }
        }
        if (code_start == RVA_NONE || !code_size) continue;

        ByteArrField pre_bytes[16];
        u32 pre_count = 0;
        ByteArrField post_bytes[8];
        u32 post_count = 0;
        Rva cls_arr = RVA_NONE, mth_arr = RVA_NONE;
        u32 cls_len = 0, mth_len = 0;
        u32 cls_field_off = 0;

        for (u32 off = ref_step; off <= 0xA0 && obj + off + ref_step <= h.hi; off += ref_step) {
            const Rva target = read_ref_rva(h, l, obj + off);
            if (target == RVA_NONE || (target & 7) != 0) continue;
            const Rva th = obj_hub_rva(h, l, target);
            if (th == RVA_NONE) continue;
            const GvmHub* thub = gvm_hub_at(g, th);
            if (!thub || !thub->name) continue;
            if (!in_heap(h, target, l.alo + 4)) continue;
            const u32 alen = rd32(h, target + l.alo);
            if (!strcmp(thub->name, "[B")) {
                if (alen == 0 || !in_heap(h, (i64)target + l.alo + 4, alen)) continue;
                ByteArrField bf = { off, target + l.alo + 4, alen };
                if (!cls_field_off) {
                    if (pre_count < ARRAY_COUNT(pre_bytes)) pre_bytes[pre_count++] = bf;
                } else {
                    if (post_count < ARRAY_COUNT(post_bytes)) post_bytes[post_count++] = bf;
                }
            } else if (!strcmp(thub->name, "[Ljava.lang.Class;") && cls_arr == RVA_NONE) {
                if (alen > 0 && alen < 1000000) {
                    cls_arr = target;
                    cls_len = alen;
                    cls_field_off = off;
                }
            } else if (!strcmp(thub->name, "[Ljava.lang.String;") && cls_field_off && mth_arr == RVA_NONE) {
                if (alen > 0 && alen < 2000000) {
                    mth_arr = target;
                    mth_len = alen;
                }
            }
        }
        if (pre_count < 4 || cls_arr == RVA_NONE || mth_arr == RVA_NONE) continue;

        const u32 n_chunks = (code_size + 255u) / 256u;
        const u32 flat_idx_len = n_chunks * 4u;
        const u32 packed_idx_len = (n_chunks / 8u) * 18u + ((n_chunks & 7u) ? 4u + ((n_chunks & 7u) - 1u) * 2u : 0u);

        bool packed_index = false;
        int idx_i = -1, enc_i = -1, cfb_i = -1;
        for (u32 i = 0; i + 1 < pre_count; ++i) {
            if (pre_bytes[i].len == flat_idx_len) {
                idx_i = (int)i;
                enc_i = (int)i + 1;
                packed_index = false;
                break;
            }
            if (pre_bytes[i].len == packed_idx_len || pre_bytes[i].len == ((n_chunks + 7u) / 8u) * 18u) {
                idx_i = (int)i;
                enc_i = (int)i + 1;
                packed_index = true;
                break;
            }
        }
        if (idx_i < 0 || enc_i < 0) continue;
        if (packed_index) {
            for (u32 i = (u32)enc_i + 1; i < pre_count; ++i) {
                if (pre_bytes[i].len == flat_idx_len) { cfb_i = (int)i; break; }
            }
        }
        const int frm_i = (int)pre_count - 1;
        if (frm_i <= enc_i) continue;

        const u8* idx_p = h.mem + pre_bytes[idx_i].data;
        const u32 idx_len = pre_bytes[idx_i].len;
        const u8* enc_p = h.mem + pre_bytes[enc_i].data;
        const u32 enc_len = pre_bytes[enc_i].len;
        const u8* cfb_p = cfb_i >= 0 ? h.mem + pre_bytes[cfb_i].data : nullptr;
        const u32 cfb_len = cfb_i >= 0 ? pre_bytes[cfb_i].len : 0;
        const u8* frm_p = h.mem + pre_bytes[frm_i].data;
        const u32 frm_len = pre_bytes[frm_i].len;
        const u8* mtbl_p = post_count ? h.mem + post_bytes[0].data : nullptr;
        const u32 mtbl_len = post_count ? post_bytes[0].len : 0;

        const u32 cls_stride = detect_ref_array_stride(h, l, cls_arr, cls_len, false, g);
        const u32 mth_stride = detect_ref_array_stride(h, l, mth_arr, mth_len, true, g);

        auto chunk_off = [&](u32 ch) -> u32 {
            if (!packed_index) {
                if ((u64)ch * 4 + 4 > idx_len) return enc_len;
                u32 v = 0;
                memcpy(&v, idx_p + (u64)ch * 4, 4);
                return v < enc_len ? v : enc_len;
            }
            const u32 grp = ch >> 3;
            const u32 rem = ch & 7u;
            const u64 go = (u64)grp * 18u;
            if (go + 4 > idx_len) return enc_len;
            u32 base_o = 0;
            memcpy(&base_o, idx_p + go, 4);
            if (!rem) return base_o < enc_len ? base_o : enc_len;
            const u64 ro = go + 4 + (u64)(rem - 1u) * 2u;
            if (ro + 2 > idx_len) return enc_len;
            u16 delta = 0;
            memcpy(&delta, idx_p + ro, 2);
            const u64 res = (u64)base_o + delta;
            return res < enc_len ? (u32)res : enc_len;
        };

        static const u8 SZ_FS[4] = { 0, 1, 2, 4 };
        static const u8 SZ_EX[4] = { 0, 1, 2, 4 };
        static const u8 SZ_RM[4] = { 0, 0, 2, 4 };
        static const u8 SZ_FI[4] = { 0, 0, 4, 4 };

        Vec<GvmMethod> methods = {};
        char mname[256], full[600];
        for (u32 ch = 0; ch < n_chunks; ++ch) {
            u32 p = chunk_off(ch);
            const u32 pe = ch + 1 < n_chunks ? chunk_off(ch + 1) : enc_len;
            if (p >= pe || pe > enc_len) continue;
            u32 ip = ch * 256u;
            u32 fbase = 0;
            if (cfb_p && (u64)ch * 4 + 4 <= cfb_len) memcpy(&fbase, cfb_p + (u64)ch * 4, 4);

            while (p + 2 <= pe && ip < code_size) {
                const u8 fl = enc_p[p];
                const u8 ipd = enc_p[p + 1];
                p += 2;
                const u32 step = ipd ? ipd : 256u;
                bool is_ep = false;
                u32 fi = ~0u;

                if ((fl & 0x0Fu) == 0x0Fu && packed_index) {
                    if (p >= pe) break;
                    const u8 fl2 = enc_p[p++];
                    const u32 fsz = SZ_FS[fl2 & 3u];
                    if (fsz) {
                        if (p + fsz > pe) break;
                        const u32 fs = rd_le_n(enc_p + p, fsz);
                        p += fsz;
                        is_ep = (fs & 1u) != 0;
                    }
                    const u32 skip = (u32)SZ_EX[(fl2 >> 2) & 3u] + SZ_RM[(fl2 >> 4) & 3u];
                    if (p + skip > pe) break;
                    p += skip;
                    const u32 fm = fl >> 4;
                    if (fm == 2) {
                        fi = fbase;
                    } else if (fm == 3) {
                        if (p + 1 > pe) break;
                        fi = fbase + enc_p[p++];
                    } else if (fm == 4) {
                        if (p + 2 > pe) break;
                        u16 d = 0;
                        memcpy(&d, enc_p + p, 2);
                        p += 2;
                        fi = fbase + d;
                    } else if (fm == 5) {
                        if (p + 4 > pe) break;
                        memcpy(&fi, enc_p + p, 4);
                        p += 4;
                    }
                } else {
                    const u32 fsz = SZ_FS[fl & 3u];
                    if (fsz) {
                        if (p + fsz > pe) break;
                        const u32 fs = rd_le_n(enc_p + p, fsz);
                        p += fsz;
                        is_ep = (fs & 1u) != 0;
                    }
                    const u32 skip = (u32)SZ_EX[(fl >> 2) & 3u] + SZ_RM[(fl >> 4) & 3u];
                    if (p + skip > pe) break;
                    p += skip;
                    const u32 fisz = SZ_FI[(fl >> 6) & 3u];
                    if (fisz == 4) {
                        if (p + 4 > pe) break;
                        memcpy(&fi, enc_p + p, 4);
                        p += 4;
                    }
                }

                if (is_ep && fi < frm_len) {
                    const u8* fp = frm_p + fi;
                    const u8* fend = frm_p + frm_len;
                    i64 cls_idx = 0, mth_idx = 0;
                    bool ok = false;
                    if (mtbl_p) {
                        i64 mid = 0;
                        if (gvm_read_sv5(fp, fend, &mid) && mid >= 0 && (u64)mid * 4 + 4 <= mtbl_len) {
                            u16 ci = 0, mi = 0;
                            memcpy(&ci, mtbl_p + (u64)mid * 4, 2);
                            memcpy(&mi, mtbl_p + (u64)mid * 4 + 2, 2);
                            cls_idx = ci;
                            mth_idx = mi;
                            ok = true;
                        }
                    } else {
                        const u32 n1 = gvm_read_sv5(fp, fend, &cls_idx);
                        const u32 n2 = n1 ? gvm_read_sv5(fp + n1, fend, &mth_idx) : 0;
                        ok = n2 != 0;
                    }
                    if (ok) {
                        const char* cname = array_class_name(g, h, l, cls_arr, cls_len, cls_stride, cls_idx);
                        if (cname && array_method_name(h, l, mth_arr, mth_len, mth_stride, mth_idx, mname, sizeof(mname))) {
                            const Rva target = code_start + ip;
                            if (image_is_exec(img, target)) {
                                snprintf(full, sizeof(full), "%s::%s", cname, mname);
                                vec_push(&methods, GvmMethod{ target, arena_strdup(arena, full, strlen(full)) });
                            }
                        }
                    }
                }
                ip += step;
            }
        }

        g->code_start = code_start;
        g->code_size = code_size;
        if (methods.count > 1) {
            GvmMethod* tmp = (GvmMethod*)malloc((size_t)methods.count * sizeof(GvmMethod));
            if (tmp) radix_sort(methods.data, tmp, methods.count, [](const GvmMethod& m) { return m.rva; });
            free(tmp);
            u32 k = 0;
            for (u32 i = 0; i < methods.count; ++i)
                if (!k || methods.data[k - 1].rva != methods.data[i].rva) methods.data[k++] = methods.data[i];
            methods.count = k;
        }
        if (methods.count) {
            g->methods = arena_push_array<GvmMethod>(arena, methods.count);
            if (g->methods) {
                memcpy(g->methods, methods.data, (size_t)methods.count * sizeof(GvmMethod));
                g->method_count = methods.count;
            }
        }
        vec_free(&methods);
        return;
    }
}

// ---- DynamicHub vtable derivation ----

Rva decode_vtable_entry(const Image* img, Rva site, Rva code_base, u32 code_span, u8 esz, bool relative) {
    if (site > img->mem_size || img->mem_size - site < esz) return RVA_NONE;
    if (!relative) {
        u64 va = 0;
        memcpy(&va, img->mem + site, esz);
        const Rva r = image_rva(img, va);
        return r != RVA_NONE && image_is_exec(img, r) ? r : RVA_NONE;
    }
    u64 off = 0;
    memcpy(&off, img->mem + site, esz);
    if (!off || off >= code_span) return RVA_NONE;
    // Relative code pointers target aligned compiled method entrypoints (16-byte on x64, 4-byte on ARM/other).
    const u32 align_mask = img->arch == ARCH_X64 ? 15u : 3u;
    if (off & align_mask) return RVA_NONE;
    const u64 r = (u64)code_base + off;
    return r < img->mem_size && image_is_exec(img, (Rva)r) ? (Rva)r : RVA_NONE;
}

void derive_vtables(GvmInfo* g, const Image* img, const Heap& h) {
    if (!g->hub_count) return;
    Rva code_base = g->code_start;
    u32 code_span = g->code_size;
    if (code_base == RVA_NONE || !code_span) {
        for (u32 s = 0; s < img->seg_count; ++s) {
            if (img->segs[s].flags & (SEG_EXEC | SEG_CODE)) {
                code_base = img->segs[s].rva;
                code_span = img->segs[s].vsize ? img->segs[s].vsize : img->segs[s].file_size;
                break;
            }
        }
    }
    if (code_base == RVA_NONE || !code_span) return;

    // Anchor hubs: java.lang.Object first (for inherited-slot verification), java.lang.String, plus non-array classes.
    const GvmHub* anchors[16];
    u32 anchor_count = 0;
    const GvmHub* obj_hub = nullptr;
    for (u32 i = 0; i < g->hub_count; ++i) {
        if (!strcmp(g->hubs[i].name, "java.lang.Object")) {
            obj_hub = &g->hubs[i];
            anchors[anchor_count++] = obj_hub;
            break;
        }
    }
    for (u32 i = 0; i < g->hub_count && anchor_count < ARRAY_COUNT(anchors); ++i) {
        if (!strcmp(g->hubs[i].name, "java.lang.String")) {
            anchors[anchor_count++] = &g->hubs[i];
            break;
        }
    }
    for (u32 i = 0; i < g->hub_count && anchor_count < ARRAY_COUNT(anchors); ++i) {
        const char* nm = g->hubs[i].name;
        if (nm && nm[0] != '[' && (strchr(nm, '.') || strchr(nm, '$')) &&
            strcmp(nm, "java.lang.Object") && strcmp(nm, "java.lang.String"))
            anchors[anchor_count++] = &g->hubs[i];
    }
    if (!anchor_count) return;

    struct Mode { u8 esz; bool rel; };
    static const Mode MODES[3] = { { 8, false }, { 8, true }, { 4, true } };
    const u32 ps = image_ptr_size(img);

    u16 best_off = 0;
    u8 best_esz = 0;
    bool best_rel = false;
    u32 best_score = 0;

    for (const Mode& mode : MODES) {
        if (!mode.rel && mode.esz != ps) continue;
        for (u32 voff = 0x30; voff <= 0x140; voff += mode.esz) {
            Rva obj_t[3] = { RVA_NONE, RVA_NONE, RVA_NONE };
            bool obj_ok = false;
            if (obj_hub && in_heap(h, (i64)obj_hub->rva + voff, mode.esz * 3u)) {
                obj_t[0] = decode_vtable_entry(img, obj_hub->rva + voff, code_base, code_span, mode.esz, mode.rel);
                obj_t[1] = decode_vtable_entry(img, obj_hub->rva + voff + mode.esz, code_base, code_span, mode.esz, mode.rel);
                obj_t[2] = decode_vtable_entry(img, obj_hub->rva + voff + 2 * mode.esz, code_base, code_span, mode.esz, mode.rel);
                obj_ok = obj_t[0] != RVA_NONE && obj_t[1] != RVA_NONE && obj_t[2] != RVA_NONE &&
                         !(obj_t[0] == obj_t[1] && obj_t[1] == obj_t[2]);
            }

            u32 score = 0;
            u32 valid_anchors = 0;
            u32 method_hits = 0;
            for (u32 a = 0; a < anchor_count; ++a) {
                const Rva base = anchors[a]->rva;
                if (!in_heap(h, (i64)base + voff, mode.esz * 3u)) continue;
                // Don't start mid-vtable if the previous slot is also a valid vtable entry.
                if (voff >= mode.esz) {
                    const Rva prev = decode_vtable_entry(img, base + voff - mode.esz, code_base, code_span, mode.esz, mode.rel);
                    if (prev != RVA_NONE && (!g->method_count || gvm_method_at(g, prev) != nullptr))
                        continue;
                }
                const Rva t0 = decode_vtable_entry(img, base + voff, code_base, code_span, mode.esz, mode.rel);
                const Rva t1 = decode_vtable_entry(img, base + voff + mode.esz, code_base, code_span, mode.esz, mode.rel);
                const Rva t2 = decode_vtable_entry(img, base + voff + 2 * mode.esz, code_base, code_span, mode.esz, mode.rel);
                if (t0 == RVA_NONE || t1 == RVA_NONE || t2 == RVA_NONE) continue;
                if (t0 == t1 && t1 == t2) continue;
                ++valid_anchors;
                u32 ascore = mode.rel ? 1u : 4u;
                if (g->method_count) {
                    const u32 mh = (gvm_method_at(g, t0) != nullptr ? 1u : 0u) +
                                   (gvm_method_at(g, t1) != nullptr ? 1u : 0u) +
                                   (gvm_method_at(g, t2) != nullptr ? 1u : 0u);
                    method_hits += mh;
                    ascore += mh * 16u;
                }
                if (obj_ok && anchors[a] != obj_hub) {
                    const u32 shared = (t0 == obj_t[0] ? 1u : 0u) +
                                       (t1 == obj_t[1] ? 1u : 0u) +
                                       (t2 == obj_t[2] ? 1u : 0u);
                    ascore += shared * 6u;
                }
                score += ascore;
            }
            if (g->method_count && !method_hits) continue;
            if (anchor_count >= 2 && valid_anchors < 2) continue;
            if (score > best_score) {
                best_score = score;
                best_off = (u16)voff;
                best_esz = mode.esz;
                best_rel = mode.rel;
            }
        }
    }
    if (!best_score || !best_off) return;

    g->hub_vtable_off = best_off;
    g->vtable_entry_size = best_esz;
    g->vtable_relative = best_rel;
    if (g->code_start == RVA_NONE) {
        g->code_start = code_base;
        g->code_size = code_span;
    }

    for (u32 i = 0; i < g->hub_count; ++i) {
        const Rva rva = g->hubs[i].rva;
        const Rva next_hub = i + 1 < g->hub_count ? g->hubs[i + 1].rva : h.hi;
        const Rva lim = next_hub < h.hi ? next_hub : h.hi;
        u32 slots = 0;
        for (; slots < MAX_VTABLE_SLOTS; ++slots) {
            const u64 site = (u64)rva + best_off + (u64)slots * best_esz;
            if (site + best_esz > lim) break;
            const Rva t = decode_vtable_entry(img, (Rva)site, code_base, code_span, best_esz, best_rel);
            if (t == RVA_NONE) break;
            if (best_rel && g->method_count && !gvm_method_at(g, t)) break;
        }
        g->hubs[i].vtable_count = (u16)slots;
    }
}

void gvm_sanitize_ident(const char* src, char* dst, u32 cap) {
    u32 k = 0;
    for (const char* p = src; p && *p && k + 1 < cap; ++p) {
        const char ch = *p;
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_') {
            dst[k++] = ch;
        } else if (k && dst[k - 1] != '_') {
            dst[k++] = '_';
        }
    }
    while (k && dst[k - 1] == '_') --k;
    if (!k) {
        dst[0] = '_';
        k = 1;
    } else if (dst[0] >= '0' && dst[0] <= '9' && k + 1 < cap) {
        memmove(dst + 1, dst, k);
        dst[0] = '_';
        ++k;
    }
    dst[k] = 0;
}

bool contains_bytes(const u8* data, u32 len, const char* needle, u32 nlen) {
    if (!nlen || len < nlen) return false;
    for (u32 i = 0; i + nlen <= len; ++i)
        if (data[i] == (u8)needle[0] && !memcmp(data + i, needle, nlen)) return true;
    return false;
}

// Finds the image heap range [lo, hi) across PE (.svm_hea), Mach-O (__svm_heap), and Linux ELF
// (img->elf->sections ".svm_heap", or RW PT_LOAD fallback containing "java.lang.String").
bool find_heap_range(const Image* img, bool has_isolate, Rva* lo_out, Rva* hi_out) {
    for (u32 s = 0; s < img->seg_count; ++s) {
        const Segment& seg = img->segs[s];
        if (!strcmp(seg.name, ".svm_hea") || !strcmp(seg.name, ".svm_heap") || !strcmp(seg.name, "__svm_heap")) {
            const u64 hend = (u64)seg.rva + (seg.file_size < seg.vsize ? seg.file_size : seg.vsize);
            *lo_out = seg.rva;
            *hi_out = (Rva)(hend < img->mem_size ? hend : img->mem_size);
            return *hi_out > *lo_out;
        }
    }
    if (img->format == FMT_ELF && img->elf) {
        for (u32 i = 0; i < img->elf->section_count; ++i) {
            const ElfSection& es = img->elf->sections[i];
            if (es.name && !strcmp(es.name, ".svm_heap") && es.rva != RVA_NONE && es.size > 0) {
                const u64 hend = (u64)es.rva + es.size;
                *lo_out = es.rva;
                *hi_out = (Rva)(hend < img->mem_size ? hend : img->mem_size);
                return *hi_out > *lo_out;
            }
        }
        // Stripped ELF without section headers (or .svm_heap merged into a writable PT_LOAD):
        // look for an RW non-exec segment holding both the "java.lang.String" anchor and SVM markers.
        for (u32 s = 0; s < img->seg_count; ++s) {
            const Segment& seg = img->segs[s];
            if ((seg.flags & (SEG_EXEC | SEG_CODE)) || !(seg.flags & SEG_WRITE)) continue;
            const u32 sz = seg.file_size < seg.vsize ? seg.file_size : seg.vsize;
            if (sz < 64 || seg.rva >= img->mem_size) continue;
            const u32 avail = sz < img->mem_size - seg.rva ? sz : img->mem_size - seg.rva;
            if (!contains_bytes(img->mem + seg.rva, avail, "java.lang.String", 16)) continue;
            if (!has_isolate && !contains_bytes(img->mem + seg.rva, avail, "com.oracle.svm.", 15)) continue;
            *lo_out = seg.rva;
            *hi_out = seg.rva + avail;
            return true;
        }
    }
    return false;
}

}  // namespace

i32 gvm_java_hash(const u8* data, u32 len, bool utf16) {
    u32 h = 0;
    for (u32 i = 0; i < len; ++i) h = 31 * h + (utf16 ? (u32)(data[2 * i] | (data[2 * i + 1] << 8)) : data[i]);
    return (i32)h;
}

u32 gvm_read_uv5(const u8* p, const u8* end, u64* out) {
    if (p >= end) return 0;
    const u8 b0 = p[0];
    if (b0 < 192) {
        *out = b0;
        return 1;
    }
    u64 sum = b0;
    for (u32 i = 1; i < 10; ++i) {
        if (p + i >= end) return 0;
        const u8 b = p[i];
        sum += (u64)b << (6u * i);
        if (b < 192) {
            *out = sum;
            return i + 1;
        }
    }
    *out = sum;
    return 10;
}

u32 gvm_read_sv5(const u8* p, const u8* end, i64* out) {
    u64 uv = 0;
    const u32 n = gvm_read_uv5(p, end, &uv);
    if (!n) return 0;
    *out = (i64)((uv >> 1) ^ (0ull - (uv & 1ull)));
    return n;
}

bool gvm_open(GvmInfo* g, Arena* arena, const Image* img) {
    *g = {};
    g->heap_base = -1;
    g->code_start = RVA_NONE;
    if (!img->mem || (img->format != FMT_PE && img->format != FMT_ELF && img->format != FMT_MACHO)) return false;

    for (u32 i = 0; i < img->export_count; ++i) {
        const char* n = img->exports[i].name;
        if (n && (!strncmp(n, "IsolateEnterStub__", 18) || !strncmp(n, "graal_create_isolate", 20))) g->isolate_exports = true;
    }
    for (u32 i = 0; i < img->sym_count && !g->isolate_exports; ++i) {
        const char* n = img->syms[i].name;
        if (n && (!strncmp(n, "IsolateEnterStub__", 18) || !strncmp(n, "graal_create_isolate", 20))) g->isolate_exports = true;
    }

    Rva heap_lo = 0, heap_hi = 0;
    const bool found_heap = find_heap_range(img, g->isolate_exports, &heap_lo, &heap_hi);
    if (!found_heap && !g->isolate_exports) return false;
    g->is_dll = img->is_dll;
    if (!found_heap) {
        warn(g, "no image heap section");
        return true;
    }

    Heap h = { img->mem, img->mem_size, heap_lo, heap_hi };
    g->heap = h.lo;
    g->heap_size = h.hi - h.lo;
    find_versions(g, h);

    Layout l = {};
    if (!derive_layout(h, &l) && !(image_ptr_size(img) == 8 && derive_layout_uncompressed(h, img->base, &l))) {
        warn(g, "image heap layout not recognized (no java.lang.String anchor)");
        return true;
    }
    vote_coder(h, &l);
    g->uncompressed_refs = l.uncompressed;
    g->heap_base = l.base;
    g->hub_shift = (u8)l.hub_shift;
    g->ref_shift = (u8)l.ref_shift;
    g->array_length_off = (u8)l.alo;
    g->header_size = l.uncompressed ? 8u : (u8)(l.alo == 12 ? 8 : 4);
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
        if (!l.uncompressed && !rd32(h, r)) continue;
        if (l.uncompressed && !rd64(h, r)) continue;
        if (obj_is_hub(h, l, r, l.string_hub, l.string_hub64)) {
            GvmString s;
            if (!read_string(h, l, r, &s)) continue;
            const i32 stored = (i32)rd32(h, r + l.hash_off);
            if (stored && stored != gvm_java_hash(img->mem + s.data, s.len, s.utf16)) { ++g->bad_hash; continue; }
            vec_push(&strs, s);
        } else if (obj_is_hub(h, l, r, l.class_hub, l.class_hub64)) {
            const Rva s = read_ref_rva(h, l, r + l.name_off);
            GvmString name;
            if (s == RVA_NONE || !read_string(h, l, s, &name)) continue;
            char buf[512];
            const u32 n = format_gvm_str(h, name, buf, sizeof(buf));
            if (!n) continue;
            vec_push(&hubs, GvmHub{ r, arena_strdup(arena, buf, n), 0, 0 });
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

    // Decode stripped-image method names from ImageCodeInfo, then derive DynamicHub vtables.
    decode_code_info(g, arena, img, h, l);
    derive_vtables(g, img, h);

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

const GvmMethod* gvm_method_at(const GvmInfo* g, Rva rva) {
    if (!g || !g->method_count) return nullptr;
    u32 lo = 0, hi = g->method_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (g->methods[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < g->method_count && g->methods[lo].rva == rva ? &g->methods[lo] : nullptr;
}

Rva gvm_vtable_slot(const GvmInfo* g, const Image* img, const GvmHub* hub, u32 slot) {
    if (!g || !img || !hub || !g->hub_vtable_off || !g->vtable_entry_size || slot >= hub->vtable_count) return RVA_NONE;
    const u64 site = (u64)hub->rva + g->hub_vtable_off + (u64)slot * g->vtable_entry_size;
    if (site + g->vtable_entry_size > img->mem_size) return RVA_NONE;
    return decode_vtable_entry(img, (Rva)site, g->code_start, g->code_size, g->vtable_entry_size, g->vtable_relative);
}

bool gvm_types_build(TypeTable* t, const GvmInfo* g, const Image* img, DebugTypes* out) {
    if (!t || !g || !img || !g->hub_count || !g->hub_vtable_off || !g->vtable_entry_size) return false;
    const u32 ps = image_ptr_size(img);
    const u32 esz = g->vtable_entry_size;
    Vec<Member> members = {};
    Vec<u32> used_names = {};
    u32 built = 0;

    for (u32 i = 0; i < g->hub_count; ++i) {
        const GvmHub& h = g->hubs[i];
        if (!h.name || !h.vtable_count || h.name[0] == '[') continue;

        char cname[240];
        gvm_sanitize_ident(h.name, cname, sizeof(cname));
        if (types_find_tag(t, cname)) {
            char dis[260];
            snprintf(dis, sizeof(dis), "%s_%X", cname, h.rva);
            memcpy(cname, dis, sizeof(cname) - 1);
            cname[sizeof(cname) - 1] = 0;
        }
        char vt_name[260];
        snprintf(vt_name, sizeof(vt_name), "%s_vtable", cname);

        const u32 obj_id = types_tag(t, TK_STRUCT, cname);
        const u32 vt_id = types_tag(t, TK_STRUCT, vt_name);
        if (!obj_id || !vt_id) continue;

        const u32 self_ptr = types_pointer(t, obj_id);
        Param self_p = {};
        self_p.type = self_ptr;
        self_p.name = types_intern(t, "__this", 6);
        const u32 slot_ty = (esz == ps && !g->vtable_relative)
                                ? types_pointer(t, types_func(t, T_VOID, &self_p, 1, CC_DEFAULT, 0))
                                : (esz == 4 ? (u32)T_UINT : (u32)T_ULLONG);

        members.count = 0;
        used_names.count = 0;
        const u32 slot_cap = h.vtable_count < 512 ? h.vtable_count : 512;
        for (u32 s = 0; s < slot_cap; ++s) {
            const Rva target = gvm_vtable_slot(g, img, &h, s);
            const GvmMethod* gm = target != RVA_NONE ? gvm_method_at(g, target) : nullptr;
            char mname[160];
            if (gm && gm->name) {
                const char* col = strstr(gm->name, "::");
                gvm_sanitize_ident(col ? col + 2 : gm->name, mname, sizeof(mname));
            } else {
                snprintf(mname, sizeof(mname), "vslot_%u", s);
            }
            u32 nm_id = types_intern(t, mname, (u32)strlen(mname));
            bool dup = false;
            for (u32 u = 0; u < used_names.count; ++u)
                if (used_names.data[u] == nm_id) { dup = true; break; }
            if (dup) {
                char alt[180];
                snprintf(alt, sizeof(alt), "%s_%u", mname, s);
                nm_id = types_intern(t, alt, (u32)strlen(alt));
            }
            vec_push(&used_names, nm_id);
            Member m = {};
            m.name = nm_id;
            m.type = slot_ty;
            m.offset = g->hub_vtable_off + s * esz;
            vec_push(&members, m);
        }
        const u32 vt_size = g->hub_vtable_off + slot_cap * esz;
        types_define_record_explicit(t, vt_id, members.data, members.count, vt_size, esz);

        Member obj_m = {};
        obj_m.name = types_intern(t, "__hub", 5);
        obj_m.type = g->uncompressed_refs ? types_pointer(t, vt_id) : (u32)T_UINT;
        obj_m.offset = 0;
        const u32 obj_sz = g->header_size ? g->header_size : ps;
        types_define_record_explicit(t, obj_id, &obj_m, 1, obj_sz, obj_sz >= 8 ? 8u : 4u);
        ++built;
        if (out) {
            out->stats.records += 2;
            vec_push(&out->data, DebugTyped{ h.rva, vt_id });
        }
    }
    vec_free(&members);
    vec_free(&used_names);
    if (out && out->data.count) debug_typed_sort(&out->data);
    return built != 0;
}
