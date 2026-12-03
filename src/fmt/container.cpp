// Container table (zip, UEFI firmware, PCI option ROMs; ar / fat rows are filled by their loaders) and the zip
// reader: central directory (+ zip64), stored / deflate / LZMA / zstd members, CRC-32 checked on full extraction.
#include "fmt/container.h"
#include "fmt/archive.h"
#include "fmt/ct.h"
#include "fmt/vm/vm_format.h"
#include "fmt/uefi.h"
#include "core/arena.h"
#include "core/bzip2.h"
#include "core/decompress.h"
#include "core/vec.h"
#include <stdio.h>
#include <string.h>

static u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }
static u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
static u64 rd64(const u8* p) { u64 v; memcpy(&v, p, 8); return v; }

static constexpr u32 MAX_ENTRIES = 1u << 20;
static constexpr u64 PEEK = 256;        // bytes decoded to recognize a member (image, bytecode, nested container)

// Copies decoded bytes into the arena (container entries must outlive the decoder's heap buffer).
static const u8* to_arena(Arena* arena, DecBuf* b) {
    u8* p = (u8*)arena_push(arena, b->size ? b->size : 1, 16);
    if (p && b->size) memcpy(p, b->data, b->size);
    dec_free(b);
    return p;
}

// ---- zip ----

namespace {
struct ZipEocd {
    u64 entries, cd_size, cd_off, eocd_pos, pre_cd_end;
};
}  // namespace

static bool parse_eocd_at(const u8* d, u64 n, u64 p, ZipEocd* e) {
    e->entries = rd16(d + p + 10);
    e->cd_size = rd32(d + p + 12);
    e->cd_off = rd32(d + p + 16);
    e->eocd_pos = p;
    e->pre_cd_end = p;
    // zip64: locator right before the EOCD points at the zip64 EOCD record.
    if ((e->entries == 0xFFFF || e->cd_size == 0xFFFFFFFF || e->cd_off == 0xFFFFFFFF) && p >= 20 &&
        !memcmp(d + p - 20, "PK\x06\x07", 4)) {
        const u64 z = rd64(d + p - 20 + 8);
        if (z <= p - 20 && p - 20 - z >= 56 && !memcmp(d + z, "PK\x06\x06", 4)) {
            e->entries = rd64(d + z + 32);
            e->cd_size = rd64(d + z + 40);
            e->cd_off = rd64(d + z + 48);
            e->pre_cd_end = z;
        }
    }
    return true;
}

static bool find_eocd(const u8* d, u64 n, ZipEocd* e) {
    if (n < 22) return false;
    const u64 lowest = n > 65557 ? n - 65557 : 0;
    // First pass: exact EOCD comment length matching EOF and plausible CD location.
    for (u64 p = n - 22 + 1; p-- > lowest;) {
        if (d[p] != 'P' || d[p + 1] != 'K' || d[p + 2] != 5 || d[p + 3] != 6) continue;
        if (p + 22 + rd16(d + p + 20) != n) continue;
        ZipEocd c;
        parse_eocd_at(d, n, p, &c);
        if (c.cd_off > n || c.cd_size > n - c.cd_off) continue;
        if (c.entries && c.cd_size >= 4 && memcmp(d + c.cd_off, "PK\x01\x02", 4)) continue;
        *e = c;
        return true;
    }
    // Second pass: tolerate trailing bytes / shifted offsets (overlays, signed wrappers).
    for (u64 p = n - 22 + 1; p-- > lowest;) {
        if (d[p] != 'P' || d[p + 1] != 'K' || d[p + 2] != 5 || d[p + 3] != 6) continue;
        parse_eocd_at(d, n, p, e);
        return true;
    }
    return false;
}

static bool zip_detect(const u8* d, u64 n) {
    if (n < 22) return false;
    if (d[0] == 'P' && d[1] == 'K' && ((d[2] == 3 && d[3] == 4) || (d[2] == 5 && d[3] == 6))) return true;
    return false;
}

static bool looks_like_image(const u8* p, u64 n) {
    return image_detect(p, n) != FMT_UNKNOWN || (n >= 2 && p[0] == 0x55 && p[1] == 0xAA);
}

// What a member is, from its first bytes (PEEK): bytecode module, nested zip, or a program image.
static u8 classify_member(const u8* p, u64 n) {
    if (vm_format_detect(p, n)) return CE_VM;
    if (n >= 4 && p[0] == 'P' && p[1] == 'K' && p[2] == 3 && p[3] == 4) return CE_CONTAINER;
    return looks_like_image(p, n) ? CE_IMAGE : 0;
}

static bool member_data(const ContainerList* list, const ContainerEntry* e, const u8** p, u64* n) {
    const u8* d = list->src;
    const u64 size = list->src_size;
    const u64 lh = e->offset;
    if (lh > size || size - lh < 30 || memcmp(d + lh, "PK\x03\x04", 4)) return false;
    const u64 start = lh + 30 + rd16(d + lh + 26) + rd16(d + lh + 28);
    if (start > size || e->packed > size - start) return false;
    *p = d + start;
    *n = e->packed;
    return true;
}

static u8 zip_decode(const ContainerEntry* e, const u8* p, u64 n, u64 cap, DecBuf* out) {
    switch (e->method) {
        case 8: return inflate_raw(p, n, cap, out, nullptr);
        case 12: return bzip2_decode(p, n, cap, out);
        case 14: {                                  // version (2) + props size (2) + props (5) + raw LZMA
            if (n < 9 || rd16(p + 2) != 5) return DEC_BAD;
            return lzma_raw_decode(p + 4, p + 9, n - 9, e->size ? e->size : ~0ull, cap, out);
        }
        case 93: return zstd_decode(p, n, cap, out);
        default: return DEC_BAD;
    }
}

bool zip_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->kind = CT_ZIP;
    out->src = d;
    out->src_size = n;
    ZipEocd eo;
    if (!find_eocd(d, n, &eo)) {
        snprintf(err, err_cap, "zip: no end of central directory record");
        return false;
    }
    if (eo.cd_off > n || eo.cd_size > n - eo.cd_off) {
        snprintf(err, err_cap, "zip: central directory outside the file");
        return false;
    }
    u64 count = eo.entries;
    if (count > MAX_ENTRIES) count = MAX_ENTRIES;
    if (count > eo.cd_size / 46) count = eo.cd_size / 46;
    out->entries = arena_push_array<ContainerEntry>(arena, count ? count : 1);
    if (!out->entries) { snprintf(err, err_cap, "out of memory"); return false; }
    u64 p = eo.cd_off;
    const u64 end = eo.cd_off + eo.cd_size;
    for (u64 i = 0; i < count; ++i) {
        if (end - p < 46 || memcmp(d + p, "PK\x01\x02", 4)) {
            snprintf(out->warnings, sizeof(out->warnings), "central directory ends after %llu of %llu entries",
                     (unsigned long long)i, (unsigned long long)eo.entries);
            break;
        }
        const u8* c = d + p;
        const u16 flags = rd16(c + 8), method = rd16(c + 10);
        u64 csize = rd32(c + 20), usize = rd32(c + 24);
        const u32 name_len = rd16(c + 28), extra_len = rd16(c + 30), comment_len = rd16(c + 32);
        u64 local = rd32(c + 42);
        if (end - p < 46ull + name_len + extra_len + comment_len) break;
        // zip64 extended information: the 0xFFFFFFFF fields, in order.
        for (u64 x = 0; x + 4 <= extra_len;) {
            const u8* ex = c + 46 + name_len + x;
            const u16 id = rd16(ex), len = rd16(ex + 2);
            if (x + 4 + len > extra_len) break;
            if (id == 1) {
                u32 k = 0;
                if (usize == 0xFFFFFFFF && k + 8 <= len) { usize = rd64(ex + 4 + k); k += 8; }
                if (csize == 0xFFFFFFFF && k + 8 <= len) { csize = rd64(ex + 4 + k); k += 8; }
                if (local == 0xFFFFFFFF && k + 8 <= len) { local = rd64(ex + 4 + k); k += 8; }
            }
            x += 4 + len;
        }
        ContainerEntry* e = &out->entries[out->count++];
        u32 nl = 0;
        while (nl < name_len && c[46 + nl]) ++nl;
        e->path = arena_strdup(arena, (const char*)c + 46, nl);
        e->size = usize;
        e->packed = csize;
        e->offset = local;
        e->parent = CE_NONE;
        e->method = method;
        if (nl && c[46 + nl - 1] == '/') e->flags |= CE_DIR;
        if (flags & 1) e->flags |= CE_ENCRYPTED;
        if (method != 0 && method != 8 && method != 12 && method != 14 && method != 93) e->flags |= CE_UNSUPPORTED;
        for (u32 k = 0; k < nl; ++k) if (c[46 + k] == '/') ++e->depth;
        if (e->flags & CE_DIR && e->depth) --e->depth;
        // Recognize program images from the first bytes of the member.
        const u8* mp = nullptr;
        u64 mn = 0;
        if (!(e->flags & (CE_DIR | CE_ENCRYPTED | CE_UNSUPPORTED)) && member_data(out, e, &mp, &mn)) {
            if (method == 0) {
                e->flags |= classify_member(mp, mn < PEEK ? mn : PEEK);
            } else {
                DecBuf b = {};
                const u8 st = zip_decode(e, mp, mn, PEEK, &b);
                if (st == DEC_OK || st == DEC_LIMIT) e->flags |= classify_member(b.data, b.size);
                dec_free(&b);
            }
        }
        p += 46ull + name_len + extra_len + comment_len;
    }
    return true;
}

// Central-directory record of entry `index` (its CRC). Records are walked from the last one found on this thread
// (extract-all goes in order), so extracting every member of a big jar is linear, not quadratic.
static const u8* zip_cd_record(const ContainerList* list, u32 index) {
    struct Hint { const u8* src; u64 src_size; u32 index; u64 q; };
    static thread_local Hint t_hint;
    ZipEocd eo;
    if (!find_eocd(list->src, list->src_size, &eo) || eo.cd_off > list->src_size) return nullptr;
    const u8* d = list->src;
    const u64 end = eo.cd_size <= list->src_size - eo.cd_off ? eo.cd_off + eo.cd_size : list->src_size;
    auto walk = [&](u32 i, u64 q) -> const u8* {
        for (; q + 46 <= end; ++i) {
            if (memcmp(d + q, "PK\x01\x02", 4)) return nullptr;
            if (i == index) return d + q;
            q += 46ull + rd16(d + q + 28) + rd16(d + q + 30) + rd16(d + q + 32);
        }
        return nullptr;
    };
    // The hint is only a start position: the record found from it must name the entry's local header, else the
    // buffer was reused for another zip and the walk restarts at the directory start.
    const u8* c = nullptr;
    if (t_hint.src == d && t_hint.src_size == list->src_size && t_hint.index <= index && t_hint.q >= eo.cd_off &&
        t_hint.q < end) {
        c = walk(t_hint.index, t_hint.q);
        const u32 local = c ? rd32(c + 42) : 0;
        if (c && local != (u32)list->entries[index].offset && local != 0xFFFFFFFFu) c = nullptr;
    }
    if (!c) c = walk(0, eo.cd_off);
    if (c) t_hint = { d, list->src_size, index, (u64)(c - d) };
    return c;
}

bool zip_extract(const ContainerList* list, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err,
                 u32 err_cap) {
    *out = nullptr;
    *out_size = 0;
    if (index >= list->count) { snprintf(err, err_cap, "no such entry"); return false; }
    const ContainerEntry* e = &list->entries[index];
    if (e->flags & CE_ENCRYPTED) { snprintf(err, err_cap, "%s is encrypted", e->path); return false; }
    if (e->flags & CE_UNSUPPORTED) { snprintf(err, err_cap, "%s: compression method %u not supported", e->path, e->method); return false; }
    const u8* p = nullptr;
    u64 n = 0;
    if (!member_data(list, e, &p, &n)) { snprintf(err, err_cap, "%s: local header / data outside the file", e->path); return false; }
    const u8* bytes = p;
    u64 size = n < cap ? n : cap;
    DecBuf b = {};
    u8 dec_st = DEC_OK;
    if (e->method != 0) {
        // Never past the central directory's size: a member lying about it can't unpack more than it declares.
        dec_st = zip_decode(e, p, n, e->size < cap ? e->size : cap, &b);
        if (dec_st != DEC_OK && dec_st != DEC_LIMIT) {
            ct_budget_charge(b.size, n);            // what a corrupt member unpacked still counts (bombs)
            dec_free(&b);
            snprintf(err, err_cap, "%s: %s", e->path, dec_status_name(dec_st));
            return false;
        }
        bytes = b.data;
        size = b.size;
    }
    // CRC-32 from the central directory, when decoding was not capped (catches truncated streams too).
    if ((e->method == 0 && size == e->size) || (e->method != 0 && dec_st == DEC_OK)) {
        const u8* c = zip_cd_record(list, index);
        if (c && (size != e->size || crc32_ieee(0, bytes, size) != rd32(c + 16))) {
            if (e->method != 0) ct_budget_charge(b.size, n);
            dec_free(&b);
            snprintf(err, err_cap, "%s: %s", e->path, size != e->size ? "truncated stream" : "CRC-32 mismatch");
            return false;
        }
    }
    *out_size = size;
    if (e->method == 0) {
        *out = p;
        return true;
    }
    *out = to_arena(arena, &b);
    if (!*out) { snprintf(err, err_cap, "out of memory"); return false; }
    return true;
}

// ---- UEFI firmware ----

static bool uefi_detect(const u8* d, u64 n) {
    if (uefi_is_volume(d, n) || uefi_is_capsule(d, n)) return true;
    if (n > 256 * MiB || n < 0x48) return false;
    // Volumes have signature "_FVH" at offset +40 on an 8-byte aligned base: jump straight to '_' via memchr.
    const u64 end = n - 0x48 + 41;
    for (u64 q = 40; q < end;) {
        const u8* hit = (const u8*)memchr(d + q, '_', (size_t)(end - q));
        if (!hit) return false;
        const u64 at = (u64)(hit - d);
        if (at >= 40 && ((at - 40) & 7) == 0 && uefi_is_volume(d + at - 40, n - (at - 40))) return true;
        q = at + 1;
    }
    return false;
}

static bool uefi_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->kind = CT_UEFI;
    out->src = d;
    out->src_size = n;
    UefiTree t;
    if (!uefi_parse(d, n, arena, &t, ct_budget_cap(DEC_DEFAULT_CAP))) {
        snprintf(err, err_cap, "no UEFI firmware volume or capsule found");
        return false;
    }
    memcpy(out->warnings, t.warnings, sizeof(out->warnings) - 1);
    out->entries = arena_push_array<ContainerEntry>(arena, t.count);
    if (!out->entries) { snprintf(err, err_cap, "out of memory"); return false; }
    for (u32 i = 0; i < t.count; ++i) {
        const UefiNode* nd = &t.nodes[i];
        ContainerEntry* e = &out->entries[i];
        char part[96];
        char gtext[37];
        uefi_guid_format(&nd->guid, gtext);
        switch (nd->kind) {
            case UN_CAPSULE: snprintf(part, sizeof(part), "capsule"); break;
            case UN_VOLUME: snprintf(part, sizeof(part), "fv@%llX", (unsigned long long)nd->offset); break;
            case UN_FILE: snprintf(part, sizeof(part), "%s", nd->name ? nd->name : gtext); break;
            default: snprintf(part, sizeof(part), "%s@%llX", uefi_section_type_name(nd->type), (unsigned long long)nd->offset); break;
        }
        char path[512];
        if (nd->parent != CE_NONE && nd->parent < i) snprintf(path, sizeof(path), "%s/%s", out->entries[nd->parent].path, part);
        else snprintf(path, sizeof(path), "%s", part);
        e->path = arena_strdup(arena, path, strlen(path));
        if (nd->kind == UN_CAPSULE || nd->kind == UN_FILE || (nd->kind == UN_SECTION && nd->type == 0x02))
            e->label = arena_strdup(arena, gtext, 36);
        e->parent = nd->parent;
        e->depth = nd->depth;
        e->method = nd->type;
        e->data = nd->body;
        e->size = nd->body_size;
        e->packed = nd->size;
        e->offset = nd->data >= d && nd->data < d + n ? (u64)(nd->data - d) : 0;
        if (nd->kind != UN_SECTION) e->flags |= CE_DIR;
        if (nd->kind == UN_SECTION && (nd->type == 0x10 || nd->type == 0x11 || nd->type == 0x12)) e->flags |= CE_IMAGE;
        if (nd->flags & (UF_DECODE_FAILED | UF_UNSUPPORTED)) e->flags |= CE_UNSUPPORTED;
    }
    out->count = t.count;
    return true;
}

static bool data_extract(const ContainerList* list, u32 index, Arena*, u64 cap, const u8** out, u64* out_size, char* err,
                         u32 err_cap) {
    if (index >= list->count || !list->entries[index].data) {
        snprintf(err, err_cap, "entry has no data");
        return false;
    }
    *out = list->entries[index].data;
    *out_size = list->entries[index].size < cap ? list->entries[index].size : cap;
    return true;
}

// ---- PCI option ROMs (several images: legacy x86, EFI) ----

namespace {
struct RomImage {
    u64 off, size;
    u8 code_type;               // 0 x86 PC-AT, 3 EFI
    bool last;
};
}  // namespace

// Walks the image chain via the PCI data structures. Returns the number of images found.
static u32 rom_images(const u8* d, u64 n, RomImage* out, u32 max) {
    u32 count = 0;
    u64 off = 0;
    while (count < max && off + 0x1A <= n && d[off] == 0x55 && d[off + 1] == 0xAA) {
        const u64 pcir = off + rd16(d + off + 0x18);
        RomImage im = { off, (u64)d[off + 2] * 512, 0, true };
        if (pcir + 0x18 <= n && !memcmp(d + pcir, "PCIR", 4) && rd16(d + pcir + 0x0A) >= 0x18) {
            const u64 len = (u64)rd16(d + pcir + 0x10) * 512;
            if (len) im.size = len;
            im.code_type = d[pcir + 0x14];
            im.last = (d[pcir + 0x15] & 0x80) != 0;
        }
        if (!im.size || im.size > n - off) im.size = n - off;
        out[count++] = im;
        if (im.last) break;
        off += im.size;
    }
    return count;
}

bool optrom_first_image_is_efi(const u8* d, u64 n) {
    RomImage im[1];
    return rom_images(d, n, im, 1) == 1 && im[0].code_type == 3;
}

static bool optrom_detect(const u8* d, u64 n) {
    RomImage im[16];
    const u32 count = rom_images(d, n, im, 16);
    if (count > 1) return true;
    return count == 1 && im[0].code_type == 3;
}

static bool optrom_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->kind = CT_OPTION_ROM;
    out->src = d;
    out->src_size = n;
    RomImage im[16];
    const u32 count = rom_images(d, n, im, 16);
    if (!count) { snprintf(err, err_cap, "not an option ROM"); return false; }
    out->entries = arena_push_array<ContainerEntry>(arena, count);
    if (!out->entries) { snprintf(err, err_cap, "out of memory"); return false; }
    for (u32 i = 0; i < count; ++i) {
        ContainerEntry* e = &out->entries[out->count++];
        const u8* p = d + im[i].off;
        e->offset = im[i].off;
        e->packed = im[i].size;
        e->size = im[i].size;
        e->data = p;
        e->parent = CE_NONE;
        e->method = im[i].code_type;
        e->flags = CE_IMAGE;
        char name[32];
        if (im[i].code_type == 3 && im[i].size >= 0x18 && rd32(p + 4) == 0x0EF1) {
            // EFI image: PE at EfiImageHeaderOffset, EFI-compressed when CompressionType == 1.
            const u64 pe = rd16(p + 0x16);
            const u64 init = (u64)rd16(p + 2) * 512;
            const u64 end = init && init <= im[i].size ? init : im[i].size;
            snprintf(name, sizeof(name), "image%u.efi", i);
            const u16 ctype = rd16(p + 0xC);
            if (pe >= end || ctype > 1) { e->flags = CE_UNSUPPORTED; e->data = nullptr; }
            else if (ctype == 1) {
                DecBuf b = {};
                const u64 src_len = end - pe;
                u64 cap = ct_budget_cap(DEC_DEFAULT_CAP);
                u8 st = cap ? efi_decompress(p + pe, src_len, false, cap, &b) : DEC_LIMIT;
                bool ok = ct_budget_charge(b.size ? b.size : b.cap, src_len);
                if (st != DEC_OK && ok) {
                    dec_free(&b);
                    cap = ct_budget_cap(DEC_DEFAULT_CAP);
                    st = cap ? efi_decompress(p + pe, src_len, true, cap, &b) : DEC_LIMIT;
                    ok = ct_budget_charge(b.size ? b.size : b.cap, src_len);
                }
                if (st == DEC_OK && ok) {
                    e->size = b.size;
                    e->data = to_arena(arena, &b);
                } else {
                    dec_free(&b);
                    e->flags = CE_UNSUPPORTED;
                    e->data = nullptr;
                }
            } else {
                e->data = p + pe;
                e->size = end - pe;
            }
        } else {
            snprintf(name, sizeof(name), im[i].code_type == 0 ? "image%u.rom" : "image%u.bin", i);
            if (im[i].code_type != 0) e->flags = 0;
        }
        e->path = arena_strdup(arena, name, strlen(name));
    }
    return true;
}

// ---- zip subkinds and zips appended to native programs ----

static bool ends_with(const char* s, const char* suffix) {
    const size_t n = strlen(s), k = strlen(suffix);
    return n >= k && !_stricmp(s + n - k, suffix);
}

// What a zip holds, from its entry names (jar / apk / xapk / msix / zipapp ...).
static u8 zip_subkind(const ContainerList* l) {
    bool manifest = false, classes = false, axml = false, dex = false, appx = false, main_py = false, apks = false;
    bool nuspec = false, web_inf = false, ear = false, boot = false, aar = false;
    for (u32 i = 0; i < l->count; ++i) {
        const char* p = l->entries[i].path;
        if (!p) continue;
        if (!strcmp(p, "META-INF/MANIFEST.MF")) manifest = true;
        else if (!strcmp(p, "AndroidManifest.xml")) axml = true;
        else if (!strcmp(p, "AppxManifest.xml") || !strcmp(p, "AppxMetadata/AppxBundleManifest.xml")) appx = true;
        else if (!strcmp(p, "__main__.py") || !strcmp(p, "__main__.pyc")) main_py = true;
        else if (!strncmp(p, "WEB-INF/", 8)) web_inf = true;
        else if (!strcmp(p, "META-INF/application.xml")) ear = true;
        else if (!strncmp(p, "BOOT-INF/", 9)) boot = true;
        else if (!strcmp(p, "classes.jar") || !strcmp(p, "R.txt")) aar = true;
        if (!strchr(p, '/') && ends_with(p, ".dex")) dex = true;
        if (ends_with(p, ".class")) classes = true;
        if (ends_with(p, ".apk")) apks = true;
        if (!strchr(p, '/') && ends_with(p, ".nuspec")) nuspec = true;
    }
    if (axml && dex) return CTS_APK;
    if (axml && aar) return CTS_AAR;
    if (axml) return CTS_APK;                                       // config split APKs have AndroidManifest.xml without classes.dex
    if (apks) {
        for (u32 i = 0; i < l->count; ++i)
            if (l->entries[i].path && !strcmp(l->entries[i].path, "manifest.json")) return CTS_XAPK;
        return CTS_APKS;
    }
    if (appx) return CTS_MSIX;
    if (nuspec) return CTS_NUPKG;
    if (boot) return CTS_SPRING_BOOT;
    if (ear) return CTS_EAR;
    if (web_inf) return CTS_WAR;
    if (manifest || classes) return CTS_JAR;
    if (main_py) return CTS_PYZ;
    return CTS_NONE;
}

const char* container_subkind_name(u8 subkind) {
    static const char* const names[CTS_COUNT] = { "", "jar", "war", "ear", "apk", "apks", "xapk", "aar", "msix",
                                                  "zipapp", "nupkg", "Spring Boot jar", "", "" };
    return subkind < CTS_COUNT ? names[subkind] : "";
}

static bool zip_list_any(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    if (!zip_list(d, n, arena, out, err, err_cap)) return false;
    out->subkind = zip_subkind(out);
    return true;
}

// A zip appended to a native program (self-extractors, cx_Freeze / py2exe library.zip, jar exe wrappers): the end of
// central directory record at the end of the file, offsets relative to the file start or to the zip's own start.
static bool zip_overlay_probe(CtProbeIn* in, CtSpan* out) {
    const u8* ov;
    u64 ov_size;
    if (!ct_overlay(in, &ov, &ov_size)) return false;
    const u64 eff_end = ct_pe_signed_end(in->file, in->size);
    if (eff_end <= in->overlay_off) return false;
    const u64 ov_eff = eff_end - in->overlay_off;
    ZipEocd eo;
    if (!find_eocd(in->file, eff_end, &eo)) return false;
    if (eo.eocd_pos < in->overlay_off || eo.cd_size > eo.pre_cd_end) return false;
    u64 pre_cd = eo.pre_cd_end;
    // Shifted ZIP64 overlay: if locator points relative to zip base rather than file start, locate PK\x06\x06 before locator.
    if (pre_cd == eo.eocd_pos && (eo.entries == 0xFFFF || eo.cd_size == 0xFFFFFFFF || eo.cd_off == 0xFFFFFFFF) &&
        eo.eocd_pos >= 76 && !memcmp(in->file + eo.eocd_pos - 20, "PK\x06\x07", 4)) {
        for (u64 z = eo.eocd_pos - 20 - 56 + 1; z-- > in->overlay_off && eo.eocd_pos - z <= 4096;) {
            if (!memcmp(in->file + z, "PK\x06\x06", 4)) {
                eo.entries = rd64(in->file + z + 32);
                eo.cd_size = rd64(in->file + z + 40);
                eo.cd_off = rd64(in->file + z + 48);
                pre_cd = z;
                break;
            }
        }
    }
    if (eo.cd_size > pre_cd) return false;
    const u64 cd_file = pre_cd - eo.cd_size;             // where the central directory really is
    if (eo.cd_off > cd_file) return false;
    const u64 base = cd_file - eo.cd_off;                // file offset of the zip's offset 0
    if (ov_eff < 22 || base >= eff_end) return false;
    out->data = in->file + base;
    out->size = eff_end - base;
    return out->size >= 22;
}

// ---- table ----

static const CtFormatDesc s_ct_zip = { CT_ZIP, "zip", CTW_FILE, false, zip_detect, nullptr, zip_list_any, zip_extract };
static const CtFormatDesc s_ct_zip_overlay = { CT_ZIP, "zip", CTW_OVERLAY, true, nullptr, zip_overlay_probe, zip_list_any,
                                               zip_extract };
static const CtFormatDesc s_ct_uefi = { CT_UEFI, "UEFI firmware", CTW_FILE, false, uefi_detect, nullptr, uefi_list, data_extract };
static const CtFormatDesc s_ct_optrom = { CT_OPTION_ROM, "option ROM", CTW_FILE, false, optrom_detect, nullptr, optrom_list,
                                          data_extract };
static const CtFormatDesc s_ct_ar = { CT_AR, "ar archive", CTW_FILE, false, ar_container_detect, nullptr, ar_container_list,
                                      data_extract };       // fmt/ar_container.cpp
static const CtFormatDesc s_ct_fat = { CT_FAT, "fat Mach-O", CTW_FILE, false, fat_container_detect, nullptr,
                                       fat_container_list, data_extract };
CT_REGISTER(s_ct_zip);
CT_REGISTER(s_ct_zip_overlay);
CT_REGISTER(s_ct_uefi);
CT_REGISTER(s_ct_optrom);
CT_REGISTER(s_ct_ar);
CT_REGISTER(s_ct_fat);

const char* container_kind_name(u8 kind) {
    const CtFormatDesc* f = ct_format_of(kind);
    return f ? f->name : "none";
}

u8 container_detect(const u8* d, u64 n) {
    for (u32 i = 0; i < ct_format_count(); ++i) {
        const CtFormatDesc* f = ct_format_at(i);
        if (f->detect && f->list && f->detect(d, n)) return f->kind;
    }
    return CT_NONE;
}

bool container_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    for (u32 i = 0; i < ct_format_count(); ++i) {
        const CtFormatDesc* f = ct_format_at(i);
        if (!f->detect || !f->list || !f->detect(d, n)) continue;
        if (!f->list(d, n, arena, out, err, err_cap)) return false;
        out->kind = f->kind;
        return true;
    }
    snprintf(err, err_cap, "not a container");
    return false;
}

bool container_extract(const ContainerList* list, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size,
                       char* err, u32 err_cap) {
    *out = nullptr;
    *out_size = 0;
    if (index >= list->count) { snprintf(err, err_cap, "no such entry"); return false; }
    const ContainerEntry* e = &list->entries[index];
    if (e->flags & CE_DIR && !e->data) { snprintf(err, err_cap, "%s is a directory", e->path ? e->path : "entry"); return false; }
    const CtFormatDesc* f = nullptr;
    for (u32 i = 0; i < ct_format_count() && !f; ++i) {        // a row of this kind with an extractor (or the first)
        const CtFormatDesc* r = ct_format_at(i);
        if (r->kind == list->kind && r->list && (r->extract || !f)) f = r;
    }
    const u64 limit = ct_budget_cap(cap);
    bool ok;
    if (f && f->extract) ok = f->extract(list, index, arena, limit, out, out_size, err, err_cap);
    else ok = data_extract(list, index, arena, limit, out, out_size, err, err_cap);
    if (!ok) return false;
    if (e->size > *out_size && *out_size == limit && limit < cap) {
        snprintf(err, err_cap, "%s: decompression budget exceeded", e->path ? e->path : "entry");
        return false;
    }
    // Stored members (bytes inside the container) cost nothing; decoded ones count against the budget.
    const bool inside = *out >= list->src && *out < list->src + list->src_size;
    if (!inside && !ct_budget_charge(*out_size, e->packed ? e->packed : list->src_size)) {
        snprintf(err, err_cap, "%s: decompression budget exceeded (%llu bytes so far)", e->path ? e->path : "entry",
                 (unsigned long long)(ct_budget_current() ? ct_budget_current()->used : *out_size));
        return false;
    }
    return true;
}

static bool ieq(const char* a, const char* b) {
    for (; *a && *b; ++a, ++b) {
        char x = *a, y = *b;
        if (x >= 'A' && x <= 'Z') x = (char)(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = (char)(y - 'A' + 'a');
        if (x != y) return false;
    }
    return *a == *b;
}

static const char* last_component(const char* path) {
    const char* s = strrchr(path, '/');
    return s && s[1] ? s + 1 : path;
}

// From a matching directory-like entry (a UEFI file), the first image below it.
static u32 image_below(const ContainerList* list, u32 i) {
    if (list->entries[i].flags & CE_IMAGE) return i;
    for (u32 k = i + 1; k < list->count && list->entries[k].depth > list->entries[i].depth; ++k)
        if (list->entries[k].flags & CE_IMAGE) return k;
    return i;
}

u32 container_find(const ContainerList* list, const char* member) {
    if (!member || !*member) return CE_NONE;
    if (member[0] == '#') {
        u32 v = 0;
        const char* p = member + 1;
        if (!*p) return CE_NONE;
        for (; *p; ++p) {
            if (*p < '0' || *p > '9' || v > 100000000) return CE_NONE;
            v = v * 10 + (u32)(*p - '0');
        }
        return v < list->count ? v : CE_NONE;
    }
    for (u32 i = 0; i < list->count; ++i)
        if (!strcmp(list->entries[i].path, member)) return image_below(list, i);
    for (u32 i = 0; i < list->count; ++i)
        if (ieq(list->entries[i].path, member)) return image_below(list, i);
    for (u32 i = 0; i < list->count; ++i)
        if (ieq(last_component(list->entries[i].path), member)) return image_below(list, i);
    for (u32 i = 0; i < list->count; ++i)
        if (list->entries[i].label && ieq(list->entries[i].label, member)) return image_below(list, i);
    if (list->kind == CT_UEFI) {             // an EDK2 GUID name for a file GUID
        UefiGuid g;
        if (uefi_guid_lookup(member, &g)) {
            char text[37];
            uefi_guid_format(&g, text);
            for (u32 i = 0; i < list->count; ++i)
                if (list->entries[i].label && !strcmp(list->entries[i].label, text)) return image_below(list, i);
        }
    }
    return CE_NONE;
}

u32 container_default_member(const ContainerList* list) {
    for (u32 i = 0; i < list->count; ++i)
        if (list->entries[i].flags & CE_IMAGE) return i;
    // Split apks (.xapk / .apks): the base apk (opens as its dex bundle), else the first nested apk.
    if (list->subkind == CTS_XAPK || list->subkind == CTS_APKS) {
        u32 first = CE_NONE;
        for (u32 i = 0; i < list->count; ++i) {
            const char* p = list->entries[i].path;
            if (!(list->entries[i].flags & CE_CONTAINER) || !p) continue;
            const char* leaf = strrchr(p, '/') ? strrchr(p, '/') + 1 : p;
            if (!strncmp(leaf, "base", 4)) return i;
            if (first == CE_NONE && strncmp(leaf, "config.", 7) && strncmp(leaf, "split_config", 12)) first = i;
        }
        if (first != CE_NONE) return first;
    }
    for (u32 i = 0; i < list->count; ++i)
        if (!(list->entries[i].flags & (CE_DIR | CE_UNSUPPORTED | CE_ENCRYPTED))) return i;
    return CE_NONE;
}
