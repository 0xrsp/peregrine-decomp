// Java exe wrappers (docs/MANAGED.md §2.2, §3.4 T1): CT_JAR_EXE. A jar in the overlay of a PE (Launch4j, exe4j,
// JSmooth: the jar appended unchanged, so its offsets are relative to the overlay start, or rewritten to absolute
// file offsets like `zip -A`) or in a resource (WinRun4J). The payload lists one member, the jar itself ("app.jar",
// CE_CONTAINER), so `--member app.jar` opens it as a bundle image and `app.jar!pkg/Main.class` a class. Absolute-
// offset jars are rebased into a copy whose offsets start at 0.
//
// Wrapper names come from stub strings; a jar without a recognizable stub is reported as "Java exe wrapper". Only jars
// (MANIFEST.MF or .class entries) are claimed: other appended zips stay with the generic zip-overlay row.
#include "fmt/ct.h"
#include "fmt/java/jvm_jar.h"
#include "fmt/pe_extra.h"
#include "core/arena.h"
#include <stdio.h>
#include <string.h>

namespace {

u16 le16(const u8* p) { return (u16)(p[0] | p[1] << 8); }
u32 le32(const u8* p) { return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24; }
u64 le64(const u8* p) { return (u64)le32(p) | (u64)le32(p + 4) << 32; }
void put32(u8* p, u32 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24); }

struct Eocd {
    u64 at;             // offset of the record in the buffer
    u64 cd_size, cd_off;
    u64 entries;
    bool zip64;
};

// End of central directory record (scanning back over at most a 64 KiB comment), including ZIP64.
bool find_eocd(const u8* d, u64 n, Eocd* out) {
    if (n < 22) return false;
    const u64 lowest = n > 22 + 65535 ? n - 22 - 65535 : 0;
    for (u64 p = n - 22 + 1; p-- > lowest;) {
        if (d[p] != 'P' || d[p + 1] != 'K' || d[p + 2] != 5 || d[p + 3] != 6) continue;
        if (p + 22 + le16(d + p + 20) != n) continue;               // the comment must end the buffer
        *out = {};
        out->at = p;
        out->entries = le16(d + p + 10);
        out->cd_size = le32(d + p + 12);
        out->cd_off = le32(d + p + 16);
        if (out->cd_off == 0xFFFFFFFFu || out->cd_size == 0xFFFFFFFFu || out->entries == 0xFFFF) {
            if (p < 20 || le32(d + p - 20) != 0x07064B50u) continue;
            // ZIP64 EOCD record immediately precedes the locator in appended/shifted zips (or sits at eocd64_off).
            const u64 z64_rel = le64(d + p - 12);
            u64 z64 = p >= 76 && le32(d + p - 76) == 0x06064B50u ? p - 76 : z64_rel;
            if (z64 + 56 > p - 20 || le32(d + z64) != 0x06064B50u) continue;
            out->entries = le64(d + z64 + 32);
            out->cd_size = le64(d + z64 + 40);
            out->cd_off = le64(d + z64 + 48);
            out->at = z64;
            out->zip64 = true;
        }
        return out->cd_size <= out->at && out->entries <= 0x1000000ull;
    }
    return false;
}

bool ends_with(const char* s, u32 n, const char* suffix) {
    const u32 k = (u32)strlen(suffix);
    return n >= k && !memcmp(s + n - k, suffix, k);
}

// Walks the central directory at `cd` (size bytes). Reports whether it names a jar and the lowest local header offset.
bool cd_scan(const u8* cd, u64 size, u64 entries, bool* jar, u64* min_local) {
    *jar = false;
    *min_local = ~0ull;
    u64 p = 0;
    for (u64 i = 0; i < entries; ++i) {
        if (p + 46 > size || le32(cd + p) != 0x02014B50u) return false;
        const u16 nlen = le16(cd + p + 28), xlen = le16(cd + p + 30), clen = le16(cd + p + 32);
        const u32 local = le32(cd + p + 42);
        if (p + 46 + nlen + xlen + clen > size) return false;
        const char* name = (const char*)cd + p + 46;
        if ((nlen == 20 && !memcmp(name, "META-INF/MANIFEST.MF", 20)) || ends_with(name, nlen, ".class")) *jar = true;
        if (local != 0xFFFFFFFFu && local < *min_local) *min_local = local;
        p += 46 + nlen + xlen + clen;
    }
    return true;
}

// Case-insensitive search for an ASCII marker in d[0 .. n).
bool contains_ci(const u8* d, u64 n, const char* marker) {
    const u32 k = (u32)strlen(marker);
    if (n < k) return false;
    const u8 first = (u8)marker[0];
    for (u64 i = 0; i + k <= n; ++i) {
        if ((d[i] | 0x20) != first) continue;
        u32 j = 1;
        while (j < k && (d[i + j] | 0x20) == (u8)marker[j]) ++j;
        if (j == k) return true;
    }
    return false;
}

const char* wrapper_name(const u8* stub, u64 n) {
    if (n > 16 * MiB) n = 16 * MiB;
    if (contains_ci(stub, n, "launch4j")) return "Launch4j";
    if (contains_ci(stub, n, "winrun4j")) return "WinRun4J";
    if (contains_ci(stub, n, "exe4j")) return "exe4j";
    if (contains_ci(stub, n, "jsmooth")) return "JSmooth";
    return "";                                       // stub not recognized: the kind name says enough
}

// A jar at the end of `d` (overlay or resource): its span (offset of the zip's offset 0, the bytes up to the end), true
// when it is a jar. `file_base` = where d starts in the file (the central directory offset may be absolute).
bool jar_span(const u8* d, u64 n, u64 file_base, u64* start, u64* size) {
    Eocd e;
    if (!find_eocd(d, n, &e)) return false;
    const u64 cd_at = e.at - e.cd_size;                 // where the central directory really is (in d)
    bool jar;
    u64 min_local;
    if (!cd_scan(d + cd_at, e.cd_size, e.entries, &jar, &min_local) || !jar) return false;
    // Offset 0 of the zip: relative to d (shifted / appended unchanged) or to the file (absolute offsets).
    const u64 cd_file = file_base + cd_at;
    if (e.cd_off > cd_file) return false;
    const u64 zero_file = cd_file - e.cd_off;           // file offset of the zip's offset 0
    if (zero_file < file_base) {                        // absolute offsets reaching before d: span from the first local header
        if (e.zip64 || min_local == ~0ull) return false;
        const u64 first = zero_file + min_local;
        if (first < file_base) return false;
        *start = first - file_base;
    } else {
        *start = zero_file - file_base;
    }
    *size = n - *start;
    return *size >= 22;
}

bool try_res_jar(const u8* r, u64 rn, CtSpan* out) {
    u64 start, size;
    for (u32 skip = 0; skip <= 16 && skip + 4 <= rn; ++skip) {      // optional magic before the zip
        if (r[skip] == 'P' && r[skip + 1] == 'K' && r[skip + 2] == 3 && r[skip + 3] == 4 &&
            jar_span(r + skip, rn - skip, 0, &start, &size) && start == 0) {
            out->data = r + skip;
            out->size = size;
            return true;
        }
    }
    return false;
}

bool jarexe_probe(CtProbeIn* in, CtSpan* out) {
    if (!in->img || in->img->format != FMT_PE) return false;
    const char* what = nullptr;
    const u8* ov;
    u64 ov_size;
    u64 start, size;
    bool ok_ov = false;
    if (ct_overlay(in, &ov, &ov_size)) {
        const u64 eff = ct_pe_signed_end(in->file, in->size);
        if (eff > in->overlay_off && eff < in->size && jar_span(ov, eff - in->overlay_off, in->overlay_off, &start, &size)) {
            out->data = ov + start;
            out->size = size;
            ok_ov = true;
        } else if (jar_span(ov, ov_size, in->overlay_off, &start, &size)) {
            out->data = ov + start;
            out->size = size;
            ok_ov = true;
        }
    }
    if (ok_ov) {
        what = wrapper_name(in->file, in->overlay_off);
    } else {
        // WinRun4J and friends: scan ALL resources of custom type 688 ("RT_JAR_FILE"), RCDATA (10), or "JAR".
        const u8* dummy = nullptr;
        u64 dsz = 0;
        ct_find_resource(in, 688, nullptr, 0, nullptr, &dummy, &dsz);   // ensures in->pe is populated
        bool found = false;
        if (in->pe) {
            for (u32 i = 0; i < in->pe->res_count && !found; ++i) {
                const PeResource& res = in->pe->res[i];
                const bool match = (!res.type_name && (res.type_id == 688 || res.type_id == 10)) ||
                                   (res.type_name && !_stricmp(res.type_name, "JAR"));
                if (!match || !res.size || res.rva >= in->img->mem_size || res.size > in->img->mem_size - res.rva) continue;
                found = try_res_jar(in->img->mem + res.rva, res.size, out);
            }
        }
        if (!found) return false;
        what = contains_ci(in->file, in->size < 16 * MiB ? in->size : 16 * MiB, "winrun4j") ? "WinRun4J" : "jar in a resource";
    }
    snprintf(out->version, sizeof(out->version), "%s", what);
    return true;
}

// The payload is the jar: one member. A jar whose offsets are absolute (they don't start at 0 in the span) is rebased
// into a copy (local header offsets in the central directory and the EOCD's directory offset shifted down).
bool jarexe_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    Eocd e;
    if (!find_eocd(d, n, &e)) { snprintf(err, err_cap, "jar wrapper: no end of central directory"); return false; }
    const u64 cd_at = e.at - e.cd_size;
    bool jar;
    u64 min_local;
    if (!cd_scan(d + cd_at, e.cd_size, e.entries, &jar, &min_local)) { snprintf(err, err_cap, "jar wrapper: bad central directory"); return false; }
    const u8* jar_bytes = d;
    if (e.cd_off != cd_at) {                            // absolute offsets: delta = how far the zip's offsets are shifted
        if (e.zip64 || e.cd_off < cd_at || e.cd_off - cd_at > 0xFFFFFFFFull) {
            snprintf(err, err_cap, "jar wrapper: inconsistent offsets");
            return false;
        }
        const u32 delta = (u32)(e.cd_off - cd_at);
        if (min_local < delta) { snprintf(err, err_cap, "jar wrapper: inconsistent offsets"); return false; }
        u8* copy = (u8*)arena_push(arena, n, 16);
        if (!copy) { snprintf(err, err_cap, "out of memory"); return false; }
        memcpy(copy, d, n);
        u64 p = cd_at;
        for (u64 i = 0; i < e.entries; ++i) {
            put32(copy + p + 42, le32(copy + p + 42) - delta);
            p += 46 + le16(copy + p + 28) + le16(copy + p + 30) + le16(copy + p + 32);
        }
        put32(copy + e.at + 16, (u32)(e.cd_off - delta));
        jar_bytes = copy;
    }
    out->entries = arena_push_array<ContainerEntry>(arena, 1);
    if (!out->entries) { snprintf(err, err_cap, "out of memory"); return false; }
    ContainerEntry& x = out->entries[0];
    x = {};
    x.path = "app.jar";
    x.size = x.packed = n;
    x.offset = 0;
    x.parent = CE_NONE;
    x.flags = CE_CONTAINER;
    x.data = jar_bytes;
    out->count = 1;
    return true;
}

const CtFormatDesc s_jar_exe = { CT_JAR_EXE, "Java exe wrapper", CTW_OVERLAY | CTW_RESOURCE, false, nullptr, jarexe_probe,
                                 jarexe_list, nullptr };
CT_REGISTER(s_jar_exe);

}  // namespace
