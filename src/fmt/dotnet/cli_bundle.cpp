// .NET single-file bundles (docs/MANAGED.md §3.2 T1): the apphost carries a 32-byte marker (SHA-256 of ".net core
// bundle") preceded by the 64-bit offset of the bundle header. Header: major / minor version, file count, bundle id
// (BinaryWriter string); since version 2 the deps.json / runtimeconfig.json locations and flags. Entries: offset,
// size, compressed size (version 6+, 0 = stored; deflate since .NET 6), type, relative path. Members open as programs
// (assemblies as .NET images, native DLLs as PE).
#include "fmt/ct.h"
#include "core/arena.h"
#include "core/decompress.h"
#include "search/search.h"
#include <stdio.h>
#include <string.h>

namespace {

const u8 MARKER[32] = { 0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
                        0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae };
constexpr u32 MAX_FILES = 1u << 20;

const char* const TYPE_NAMES[] = { "unknown", "assembly", "native binary", "deps.json", "runtimeconfig.json", "symbols" };

struct Rd {
    const u8* p;
    u64 n, pos;
    bool bad;
    bool has(u64 k) { if (bad || k > n - pos) { bad = true; return false; } return true; }
    u64 u(u32 k) { if (k > 8 || !has(k)) { bad = true; return 0; } u64 v = 0; memcpy(&v, p + pos, k); pos += k; return v; }
    const char* str(Arena* a) {
        u32 len = 0;
        for (u32 shift = 0;; shift += 7) {
            if (shift > 28) { bad = true; return nullptr; }
            const u8 b = (u8)u(1);
            if (bad) return nullptr;
            len |= (u32)(b & 0x7F) << shift;
            if (!(b & 0x80)) break;
        }
        if (!has(len)) return nullptr;
        const char* s = arena_strdup(a, (const char*)p + pos, len);
        pos += len;
        return s;
    }
};

// Header offset from the marker in the apphost (0 / not found: not a bundle).
u64 find_header(const u8* d, u64 n) {
    if (n < 40) return 0;
    BytePattern pat = {};
    pat.len = 32;
    memcpy(pat.value, MARKER, 32);
    memset(pat.mask, 0xFF, 32);
    u64 at = 8, hit;
    while (at + 32 <= n && pattern_scan(&pat, d, n, at, &hit, 1)) {
        u64 off;
        memcpy(&off, d + hit - 8, 8);
        if (off && off + 12 <= n) {
            u32 major;
            memcpy(&major, d + off, 4);
            if (major >= 1 && major <= 64) return off;
        }
        at = hit + 1;
    }
    return 0;
}

bool bundle_probe(CtProbeIn* in, CtSpan* out) {
    if (!in->img || (in->img->format != FMT_PE && in->img->format != FMT_ELF && in->img->format != FMT_MACHO) ||
        in->overlay_off >= in->size) return false;   // bundles are appended
    const u64 h = find_header(in->file, in->size);
    if (!h || h + 12 > in->size) return false;
    u32 major, minor;
    memcpy(&major, in->file + h, 4);
    memcpy(&minor, in->file + h + 4, 4);
    if (major == 0 || major > 64) return false;
    out->data = in->file;                       // entry offsets are file offsets
    out->size = in->size;
    snprintf(out->version, sizeof(out->version), "bundle v%u.%u", major, minor);
    return true;
}

bool bundle_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    const u64 h = find_header(d, n);
    if (!h) { snprintf(err, err_cap, "no bundle marker"); return false; }
    Rd r = { d, n, h, false };
    const u32 major = (u32)r.u(4), minor = (u32)r.u(4), count = (u32)r.u(4);
    const char* id = r.str(arena);
    if (r.bad || count > MAX_FILES) { snprintf(err, err_cap, "bad bundle header"); return false; }
    if (major >= 2) {
        if (!r.has(8 * 4 + 8)) { snprintf(err, err_cap, "truncated bundle v%u header", major); return false; }
        r.pos += 8 * 4 + 8;   // deps.json + runtimeconfig.json (offset, size), flags
    }
    out->entries = arena_push_array<ContainerEntry>(arena, count ? count : 1);
    if (!out->entries) { snprintf(err, err_cap, "out of memory"); return false; }
    u32 bad = 0;
    bool truncated = false;
    for (u32 i = 0; i < count; ++i) {
        const u64 off = r.u(8), size = r.u(8), packed = major >= 6 ? r.u(8) : 0;
        const u8 type = (u8)r.u(1);
        const char* path = r.str(arena);
        if (r.bad) { snprintf(err, err_cap, "bundle manifest truncated at entry %u", i); truncated = true; break; }
        const u64 stored = packed ? packed : size;
        ContainerEntry& e = out->entries[out->count];
        e = {};
        e.parent = CE_NONE;
        e.path = path;
        e.label = type < ARRAY_COUNT(TYPE_NAMES) ? TYPE_NAMES[type] : "?";
        e.size = size;
        e.packed = stored;
        e.offset = off;
        e.method = packed ? 8 : 0;
        if (off > n || stored > n - off) { e.flags = CE_UNSUPPORTED; ++bad; ++out->count; continue; }
        if (!packed) {
            e.data = d + off;
            if (size > 2 && e.data[0] == 'M' && e.data[1] == 'Z') e.flags |= CE_IMAGE;
        } else if (type == 1 || type == 2) {
            e.flags |= CE_IMAGE;                    // assemblies / native binaries (compressed: classified by type)
        }
        ++out->count;
    }
    snprintf(out->version, sizeof(out->version), "v%u.%u%s%.20s", major, minor, id ? ", id " : "", id ? id : "");
    if (truncated && bad) snprintf(out->warnings, sizeof(out->warnings), "manifest truncated; %u entries outside the file", bad);
    else if (truncated) snprintf(out->warnings, sizeof(out->warnings), "manifest truncated at entry %u", out->count);
    else if (bad) snprintf(out->warnings, sizeof(out->warnings), "%u entries outside the file", bad);
    return out->count > 0 || !count;
}

bool bundle_extract(const ContainerList* l, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err, u32 err_cap) {
    if (index >= l->count) { snprintf(err, err_cap, "no entry %u", index); return false; }
    const ContainerEntry& e = l->entries[index];
    if (e.flags & CE_UNSUPPORTED) { snprintf(err, err_cap, "entry outside the file"); return false; }
    if (!e.method) {
        *out = l->src + e.offset;
        *out_size = e.size < cap ? e.size : cap;
        return true;
    }
    DecBuf b = {};
    const u64 want = e.size < cap ? e.size : cap;
    const u8 st = inflate_raw(l->src + e.offset, e.packed, ct_budget_cap(want), &b, nullptr);
    if ((st != DEC_OK && st != DEC_LIMIT) || !ct_budget_charge(b.size, e.packed)) {
        snprintf(err, err_cap, "deflate: %s", dec_status_name(st));
        dec_free(&b);
        return false;
    }
    u8* copy = (u8*)arena_push(arena, b.size ? b.size : 1, 16);
    if (!copy) { dec_free(&b); snprintf(err, err_cap, "out of memory"); return false; }
    memcpy(copy, b.data, b.size);
    *out = copy;
    *out_size = b.size;
    dec_free(&b);
    return true;
}

const CtFormatDesc s_bundle = { CT_DOTNET_BUNDLE, ".NET bundle", CTW_OVERLAY, false, nullptr, bundle_probe, bundle_list, bundle_extract };
CT_REGISTER(s_bundle);

}  // namespace
