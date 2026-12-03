// Compound file writer for one storage of a compound file (cfb.h): the storage's streams and nested storages become
// a standalone v3 compound file (512-byte sectors, contiguous chains, every stream in regular sectors when it is at
// least 4096 bytes, else in the mini stream). Used to extract the transforms embedded in MSI / MSP files as .mst.
#include "fmt/installer/cfb.h"
#include "core/arena.h"
#include <string.h>

namespace {

constexpr u32 ENDC = 0xFFFFFFFEu, FREE = 0xFFFFFFFFu, FATS = 0xFFFFFFFDu, DIFS = 0xFFFFFFFCu, NOS = 0xFFFFFFFFu;
constexpr u32 SSZ = 512, PER = SSZ / 4;

void w16(u8* p, u32 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); }
void w32(u8* p, u32 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24); }

struct WNode {
    u32 src;                    // entry in the source file
    u32 parent;                 // index into the node array (0 = new root)
    const u8* data; u64 size;   // streams
    u32 start;                  // sector / mini sector
    u32 child, left, right;
};

}  // namespace

u8* cfb_build_storage(const CfbFile* f, u32 storage, Arena* arena, u64 cap, u64* out_size) {
    *out_size = 0;
    if (storage >= f->entry_count || (f->entries[storage].type != CFB_STORAGE && f->entries[storage].type != CFB_ROOT))
        return nullptr;
    // Nodes: the new root, then every entry below `storage` (order[] lists parents before children).
    WNode* nodes = arena_push_array<WNode>(arena, (u64)f->order_count + 1);
    u32* map = arena_push_array<u32>(arena, f->entry_count);       // source entry -> node + 1
    if (!nodes || !map) return nullptr;
    u32 n = 1;
    nodes[0] = { storage, NOS, nullptr, 0, 0, NOS, NOS, NOS };
    map[storage] = 1;
    u64 total = 0;
    for (u32 i = 0; i < f->order_count; ++i) {
        const u32 e = f->order[i];
        const CfbEntry& ce = f->entries[e];
        if (ce.parent >= f->entry_count || !map[ce.parent]) continue;
        WNode& w = nodes[n];
        w = { e, map[ce.parent] - 1, nullptr, 0, 0, NOS, NOS, NOS };
        if (ce.type == CFB_STREAM) {
            const u64 rem = cap - total;
            const u64 ask = rem < ~0ull ? rem + 1 : ~0ull;
            if (!cfb_stream(f, e, arena, ask, &w.data, &w.size, nullptr)) return nullptr;
            if (w.size > rem || w.size > 0x7FFFFFFF) return nullptr;
            total += w.size;
        }
        map[e] = ++n;
    }
    // Sibling links: MS-CFB directory order (shorter name first, then uppercase UTF-16 code-unit order) so
    // standard binary-search readers (StgOpenStorage / Windows Installer) find every entry.
    auto cfb_less = [&](u32 a, u32 b) {
        const CfbEntry& ea = f->entries[nodes[a].src];
        const CfbEntry& eb = f->entries[nodes[b].src];
        if (ea.name_len != eb.name_len) return ea.name_len < eb.name_len;
        for (u32 k = 0; k < ea.name_len; ++k) {
            u16 ca = ea.name[k], cb = eb.name[k];
            if (ca >= 'a' && ca <= 'z') ca -= 32;
            if (cb >= 'a' && cb <= 'z') cb -= 32;
            if (ca != cb) return ca < cb;
        }
        return a < b;
    };
    u32* kids = arena_push_array<u32>(arena, n);
    if (!kids) return nullptr;
    for (u32 p = 0; p < n; ++p) {
        u32 nk = 0;
        for (u32 i = 1; i < n; ++i)
            if (nodes[i].parent == p) kids[nk++] = i;
        if (!nk) continue;
        // Insertion sort (typical storages have < 200 direct children; O(n log n) via heapsort for large ones).
        for (u32 i = 1; i < nk; ++i) {
            const u32 v = kids[i];
            u32 j = i;
            while (j > 0 && cfb_less(v, kids[j - 1])) { kids[j] = kids[j - 1]; --j; }
            kids[j] = v;
        }
        // Build balanced BST from sorted kids[0..nk).
        auto build = [&](auto& self, u32 lo, u32 hi) -> u32 {
            if (lo >= hi) return NOS;
            const u32 mid = lo + (hi - lo) / 2;
            const u32 idx = kids[mid];
            nodes[idx].left = self(self, lo, mid);
            nodes[idx].right = self(self, mid + 1, hi);
            return idx;
        };
        nodes[p].child = build(build, 0, nk);
    }
    // Sector plan: big streams, mini stream, mini FAT, directory, FAT, DIFAT.
    u64 next64 = 0, mini64 = 0;
    for (u32 i = 1; i < n; ++i) {
        if (f->entries[nodes[i].src].type != CFB_STREAM || !nodes[i].size) continue;
        if (nodes[i].size >= 4096) {
            if (next64 > 0xFFFFFFF0ull) return nullptr;
            nodes[i].start = (u32)next64;
            next64 += (nodes[i].size + SSZ - 1) / SSZ;
        } else {
            if (mini64 > 0x3FFFFFFu) return nullptr;
            nodes[i].start = (u32)mini64;
            mini64 += (nodes[i].size + 63) / 64;
        }
    }
    if (mini64 > 0x3FFFFFFu) return nullptr;
    const u32 mini = (u32)mini64;
    const u64 ms_secs64 = (mini64 * 64 + SSZ - 1) / SSZ;
    const u64 mf_secs64 = (mini64 * 4 + SSZ - 1) / SSZ;
    const u64 dir_secs64 = ((u64)n * 128 + SSZ - 1) / SSZ;
    if (next64 + ms_secs64 + mf_secs64 + dir_secs64 > 0xFFFFFFF0ull) return nullptr;
    const u32 ms_start = (u32)next64, ms_secs = (u32)ms_secs64;
    next64 += ms_secs64;
    const u32 mf_start = (u32)next64, mf_secs = (u32)mf_secs64;
    next64 += mf_secs64;
    const u32 dir_start = (u32)next64, dir_secs = (u32)dir_secs64;
    next64 += dir_secs64;
    const u32 next = (u32)next64;
    u32 F = 0, D = 0;
    for (u32 it = 0; it < 8; ++it) {
        const u64 t = (u64)next + F + D;
        if (t > 0xFFFFFFF0ull) return nullptr;
        const u32 nf = (u32)((t + PER - 1) / PER);
        const u32 nd = nf > 109 ? (nf - 109 + PER - 2) / (PER - 1) : 0;
        if (nf == F && nd == D) break;
        F = nf;
        D = nd;
    }
    if ((u64)next + F + D >= 0xFFFFFFFAu) return nullptr;
    const u32 fat_start = next, dif_start = next + F, sectors = next + F + D;
    const u64 size = ((u64)sectors + 1) * SSZ;
    if (size > cap) return nullptr;
    u8* o = (u8*)arena_push(arena, size, 16);
    u32* fat = arena_push_array<u32>(arena, (u64)F * PER + 1);
    u32* mfat = arena_push_array<u32>(arena, (u64)mf_secs * PER + 1);
    if (!o || !fat || !mfat) return nullptr;
    for (u64 i = 0; i < (u64)F * PER; ++i) fat[i] = FREE;
    for (u64 i = 0; i < (u64)mf_secs * PER; ++i) mfat[i] = FREE;
    auto sec = [&](u32 s) { return o + ((u64)s + 1) * SSZ; };
    auto chain = [&](u32* t, u32 s0, u32 k) {
        for (u32 j = 0; j < k; ++j) t[s0 + j] = j + 1 < k ? s0 + j + 1 : ENDC;
    };
    for (u32 i = 1; i < n; ++i) {
        const WNode& w = nodes[i];
        if (f->entries[w.src].type != CFB_STREAM || !w.size) continue;
        if (w.size >= 4096) {
            memcpy(sec(w.start), w.data, (size_t)w.size);
            chain(fat, w.start, (u32)((w.size + SSZ - 1) / SSZ));
        } else {
            memcpy(sec(ms_start) + (u64)w.start * 64, w.data, (size_t)w.size);
            chain(mfat, w.start, (u32)((w.size + 63) / 64));
        }
    }
    chain(fat, ms_start, ms_secs);
    for (u32 j = 0; j < mf_secs; ++j)
        for (u32 k = 0; k < PER; ++k) w32(sec(mf_start + j) + k * 4, mfat[j * PER + k]);
    chain(fat, mf_start, mf_secs);
    for (u32 i = 0; i < n; ++i) {
        const WNode& w = nodes[i];
        const CfbEntry& ce = f->entries[w.src];
        u8* p = sec(dir_start) + (u64)i * 128;
        if (!i) {
            static const char root[] = "Root Entry";
            for (u32 k = 0; k < 10; ++k) w16(p + k * 2, (u8)root[k]);
            w16(p + 0x40, 22);
            p[0x42] = CFB_ROOT;
            w32(p + 0x74, ms_secs ? ms_start : ENDC);
            w32(p + 0x78, mini * 64);
        } else {
            for (u32 k = 0; k < ce.name_len; ++k) w16(p + k * 2, ce.name[k]);
            w16(p + 0x40, (u32)(ce.name_len + 1) * 2);
            p[0x42] = ce.type;
            w32(p + 0x74, ce.type == CFB_STREAM && w.size ? w.start : ce.type == CFB_STREAM ? ENDC : 0);
            w32(p + 0x78, ce.type == CFB_STREAM ? (u32)w.size : 0);
        }
        p[0x43] = 1;                                                // black
        w32(p + 0x44, w.left);
        w32(p + 0x48, w.right);
        w32(p + 0x4C, w.child);
        memcpy(p + 0x50, ce.clsid, 16);
    }
    for (u32 i = n; i < dir_secs * (SSZ / 128); ++i) {              // unused directory slots
        u8* p = sec(dir_start) + (u64)i * 128;
        w32(p + 0x44, NOS); w32(p + 0x48, NOS); w32(p + 0x4C, NOS);
    }
    chain(fat, dir_start, dir_secs);
    for (u32 j = 0; j < F; ++j) fat[fat_start + j] = FATS;
    for (u32 j = 0; j < D; ++j) fat[dif_start + j] = DIFS;
    for (u32 j = 0; j < F; ++j)
        for (u32 k = 0; k < PER; ++k) w32(sec(fat_start + j) + k * 4, fat[j * PER + k]);
    static const u8 sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
    memcpy(o, sig, 8);
    w16(o + 0x18, 0x3E);
    w16(o + 0x1A, 3);
    w16(o + 0x1C, 0xFFFE);
    w16(o + 0x1E, 9);
    w16(o + 0x20, 6);
    w32(o + 0x2C, F);
    w32(o + 0x30, dir_start);
    w32(o + 0x38, 4096);
    w32(o + 0x3C, mf_secs ? mf_start : ENDC);
    w32(o + 0x40, mf_secs);
    w32(o + 0x44, D ? dif_start : ENDC);
    w32(o + 0x48, D);
    for (u32 i = 0; i < 109; ++i) w32(o + 0x4C + i * 4, i < F ? fat_start + i : FREE);
    u32 fi = 109;
    for (u32 j = 0; j < D; ++j) {
        u8* p = sec(dif_start + j);
        for (u32 k = 0; k + 1 < PER; ++k, ++fi) w32(p + k * 4, fi < F ? fat_start + fi : FREE);
        w32(p + (PER - 1) * 4, j + 1 < D ? dif_start + j + 1 : ENDC);
    }
    *out_size = size;
    return o;
}
