// Cabinet reader + CT_CAB container row, see cab.h.
#include "fmt/installer/cab.h"
#include "fmt/installer/installer_util.h"
#include "fmt/ct.h"
#include "core/arena.h"
#include "core/lzx.h"
#include <stdio.h>
#include <string.h>

namespace {

constexpr u32 CAB_MAGIC = 0x4643534D;          // "MSCF"
constexpr u32 STATE_MAGIC = 0x53424143;        // CabState tag
constexpr u16 IFOLD_CONT_PREV = 0xFFFD;        // 0xFFFD..0xFFFF: the file continues across cabinets

u16 rd16(const u8* p) { return (u16)(p[0] | p[1] << 8); }
u32 rd32(const u8* p) { return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24; }

struct CabState {                               // ContainerList.user
    u32 magic;
    Arena* list_arena;                          // owning arena of ContainerList (cache only when extract uses same arena)
    CabInfo info;
    const u8* src; u64 n;
    u8** cache; u64* cached;                    // per folder: decoded prefix
    u8* failed;                                 // per folder: decode failed
};

// NUL-terminated string at `off` (at most 256 bytes); null when it runs past the end.
const char* cstr(const u8* d, u64 n, u64* off, Arena* arena, bool utf8) {
    const u64 start = *off;
    u64 e = start;
    while (e < n && d[e] && e - start < 256) ++e;
    if (e >= n || d[e]) return nullptr;
    *off = e + 1;
    return inst_to_utf8(d + start, (u32)(e - start), utf8 ? 65001 : 1252, arena);
}

void warn(CabInfo* c, const char* msg) {
    const size_t used = strlen(c->warnings);
    if (strstr(c->warnings, msg) || used + strlen(msg) + 3 >= sizeof(c->warnings)) return;
    snprintf(c->warnings + used, sizeof(c->warnings) - used, "%s%s", used ? "; " : "", msg);
}

// The CFDATA blocks of a folder (payload pointers), stopping at the first one that leaves the file.
u32 folder_blocks(const CabState* s, const CabFolder& f, LzxBlockRef* out, u32 cap) {
    u64 p = f.data_off;
    u32 k = 0;
    for (u32 i = 0; i < f.blocks && k < cap; ++i) {
        if (p > s->n || s->n - p < 8u + s->info.data_reserve) break;
        const u32 cb = rd16(s->src + p + 4), ub = rd16(s->src + p + 6);
        const u64 at = p + 8 + s->info.data_reserve;
        if (cb > s->n - at || !ub) break;
        out[k++] = { s->src + at, cb, ub };
        p = at + cb;
    }
    return k;
}

bool is_state(const ContainerList* l) { return l && l->user && ((const CabState*)l->user)->magic == STATE_MAGIC; }

}  // namespace

bool cab_detect(const u8* d, u64 n) {
    if (n < 36 || rd32(d) != CAB_MAGIC || rd32(d + 4) != 0) return false;
    const u32 size = rd32(d + 8), files = rd32(d + 16);
    return d[25] == 1 && size >= 36 && files >= 36 && files < size && rd16(d + 26) && rd16(d + 28);
}

const char* cab_method_text(u16 type, char* buf, u32 cap) {
    switch (type & 0xF) {
        case LZX_CAB_NONE: snprintf(buf, cap, "none"); break;
        case LZX_CAB_MSZIP: snprintf(buf, cap, "MSZIP"); break;
        case LZX_CAB_QUANTUM: snprintf(buf, cap, "Quantum:%u", (type >> 8) & 0x1F); break;
        case LZX_CAB_LZX: snprintf(buf, cap, "LZX:%u", (type >> 8) & 0x1F); break;
        default: snprintf(buf, cap, "method %u", type & 0xF); break;
    }
    return buf;
}

bool cab_parse(const u8* d, u64 n, Arena* arena, CabInfo* c, char* err, u32 err_cap) {
    *c = {};
    if (!cab_detect(d, n)) {
        snprintf(err, err_cap, "not a cabinet");
        return false;
    }
    c->size = rd32(d + 8);
    if (c->size > n) warn(c, "cabinet is truncated");
    c->version = (u16)(d[25] << 8 | d[24]);
    c->flags = rd16(d + 30);
    c->set_id = rd16(d + 32);
    c->index = rd16(d + 34);
    u64 p = 36;
    u32 hdr_reserve = 0;
    u8 fold_reserve = 0;
    if (c->flags & 4) {
        if (n < 40) { snprintf(err, err_cap, "cabinet header truncated"); return false; }
        hdr_reserve = rd16(d + 36);
        fold_reserve = d[38];
        c->data_reserve = d[39];
        p = 40 + (u64)hdr_reserve;
    }
    if (c->flags & 1) {
        c->prev_cab = cstr(d, n, &p, arena, false);
        if (!c->prev_cab || !cstr(d, n, &p, arena, false)) warn(c, "truncated prev cabinet name");
    }
    if (c->flags & 2) {
        c->next_cab = cstr(d, n, &p, arena, false);
        if (!c->next_cab || !cstr(d, n, &p, arena, false)) warn(c, "truncated next cabinet name");
    }
    const u32 nf = rd16(d + 26), nfiles = rd16(d + 28);
    c->folders = arena_push_array<CabFolder>(arena, nf);
    c->files = arena_push_array<CabFile>(arena, nfiles);
    if (!c->folders || !c->files) { snprintf(err, err_cap, "out of memory"); return false; }
    for (u32 i = 0; i < nf; ++i) {
        if (p > n || n - p < 8u + fold_reserve) { warn(c, "folder table truncated"); break; }
        CabFolder* f = &c->folders[c->folder_count++];
        f->data_off = rd32(d + p);
        f->blocks = rd16(d + p + 4);
        f->type = rd16(d + p + 6);
        p += 8 + fold_reserve;
        // Sizes from the CFDATA headers.
        u64 q = f->data_off;
        u32 k = 0;
        for (; k < f->blocks; ++k) {
            if (q > n || n - q < 8u + c->data_reserve) break;
            const u32 cb = rd16(d + q + 4), ub = rd16(d + q + 6);
            if (cb > n - q - 8 - c->data_reserve) break;
            if (!ub) { f->continued = true; break; }
            f->packed += cb;
            f->unpacked += ub;
            q += 8 + c->data_reserve + cb;
        }
        if (k < f->blocks && !f->continued) { f->continued = true; warn(c, "folder data truncated"); }
    }
    p = rd32(d + 16);
    for (u32 i = 0; i < nfiles; ++i) {
        if (p > n || n - p < 16) { warn(c, "file table truncated"); break; }
        CabFile* f = &c->files[c->file_count];
        f->size = rd32(d + p);
        f->offset = rd32(d + p + 4);
        f->folder = rd16(d + p + 8);
        f->date = rd16(d + p + 10);
        f->time = rd16(d + p + 12);
        f->attribs = rd16(d + p + 14);
        p += 16;
        f->name = cstr(d, n, &p, arena, (f->attribs & 0x80) != 0);
        if (!f->name) { warn(c, "file name runs past the end"); break; }
        ++c->file_count;
    }
    return true;
}

bool cab_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    CabState* s = arena_push_array<CabState>(arena, 1);
    if (!s) { snprintf(err, err_cap, "out of memory"); return false; }
    if (!cab_parse(d, n, arena, &s->info, err, err_cap)) return false;
    s->magic = STATE_MAGIC;
    s->list_arena = arena;
    s->src = d;
    s->n = n;
    const CabInfo& c = s->info;
    s->cache = arena_push_array<u8*>(arena, (u64)c.folder_count + 1);
    s->cached = arena_push_array<u64>(arena, (u64)c.folder_count + 1);
    s->failed = arena_push_array<u8>(arena, (u64)c.folder_count + 1);
    out->entries = arena_push_array<ContainerEntry>(arena, (u64)c.file_count + 1);
    if (!s->cache || !s->cached || !s->failed || !out->entries) { snprintf(err, err_cap, "out of memory"); return false; }
    out->src = d;
    out->src_size = n;
    out->user = s;
    for (u32 i = 0; i < c.file_count; ++i) {
        const CabFile& f = c.files[i];
        ContainerEntry* e = &out->entries[out->count++];
        *e = {};
        char* path = arena_strdup(arena, f.name, strlen(f.name));
        if (!path) { snprintf(err, err_cap, "out of memory"); return false; }
        for (char* q = path; *q; ++q)
            if (*q == '\\') *q = '/';
        e->path = path;
        e->size = f.size;
        e->parent = CE_NONE;
        e->flags = inst_classify_name(f.name);
        if (f.folder >= IFOLD_CONT_PREV || f.folder >= c.folder_count) {
            e->flags |= CE_UNSUPPORTED;
            e->label = f.folder >= IFOLD_CONT_PREV ? "spans cabinets" : "bad folder index";
            continue;
        }
        const CabFolder& fo = c.folders[f.folder];
        e->offset = fo.data_off;
        e->method = (u16)(fo.type & 0xF);
        e->packed = fo.unpacked ? (u64)((double)fo.packed * f.size / (double)fo.unpacked) : 0;
        const u32 m = fo.type & 0xF;
        if (m == LZX_CAB_QUANTUM || m > LZX_CAB_LZX || (m == LZX_CAB_LZX && (((fo.type >> 8) & 0x1F) < 15 || ((fo.type >> 8) & 0x1F) > 21))) {
            e->flags |= CE_UNSUPPORTED;
            e->label = m == LZX_CAB_QUANTUM ? "Quantum (not supported)" : "unknown compression";
        } else if ((u64)f.offset + f.size > fo.unpacked) {
            e->flags |= CE_UNSUPPORTED;
            e->label = fo.continued ? "continues in the next cabinet" : "past the folder end";
        }
    }
    // Version text: the folders' methods ("LZX:21", "MSZIP + LZX:18 + none").
    u32 o = 0;
    for (u32 i = 0; i < c.folder_count && o + 16 < sizeof(out->version); ++i) {
        char m[24];
        cab_method_text(c.folders[i].type, m, sizeof(m));
        if (o && strstr(out->version, m)) continue;
        const int w = snprintf(out->version + o, sizeof(out->version) - o, "%s%s", o ? " + " : "", m);
        if (w > 0) o = (u32)w < sizeof(out->version) - o ? o + (u32)w : (u32)sizeof(out->version) - 1;
    }
    if ((c.prev_cab || c.next_cab) && o < sizeof(out->version))
        snprintf(out->version + o, sizeof(out->version) - o, ", set %u #%u", c.set_id, c.index);
    snprintf(out->warnings, sizeof(out->warnings), "%s", c.warnings);
    return true;
}

bool cab_extract(const ContainerList* list, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err,
                 u32 err_cap) {
    *out = nullptr;
    *out_size = 0;
    if (!is_state(list) || index >= list->count) { snprintf(err, err_cap, "no such entry"); return false; }
    CabState* s = (CabState*)list->user;
    s->src = list->src;                         // the list may have been moved (resource payloads are copied)
    s->n = list->src_size;
    const ContainerEntry& e = list->entries[index];
    if (e.flags & CE_UNSUPPORTED) { snprintf(err, err_cap, "%s: %s", e.path, e.label ? e.label : "not supported"); return false; }
    const CabFile& f = s->info.files[index];
    const CabFolder& fo = s->info.folders[f.folder];
    const u64 want_len = f.size < cap ? f.size : cap;
    const u64 need = (u64)f.offset + want_len;
    const u8* folder_data = s->cache[f.folder];
    u64 folder_len = s->cached[f.folder];
    if (folder_len < need) {
        if (s->failed[f.folder]) {
            snprintf(err, err_cap, "%s: folder %u decode failed", e.path, f.folder);
            return false;
        }
        LzxBlockRef* blocks = arena_push_array<LzxBlockRef>(arena, (u64)fo.blocks + 1);
        if (!blocks) { snprintf(err, err_cap, "out of memory"); return false; }
        u32 nb = folder_blocks(s, fo, blocks, fo.blocks);
        // Decode at least twice what is cached (and 16 MiB): extracting a big folder file by file re-decodes O(size)
        // in total instead of O(size^2) (folders restart at their first block; the decoder state is not kept).
        u64 target = folder_len * 2;
        if (target < need) target = need;
        if (target < 16 * MiB) target = 16 * MiB;
        u64 sum = 0, packed = 0;
        u32 use = 0;
        while (use < nb && sum < target) { sum += blocks[use].out_size; packed += blocks[use].size; ++use; }
        const u64 allowed = ct_budget_cap(sum);
        if (allowed < need) { snprintf(err, err_cap, "decompression budget exceeded"); return false; }
        DecBuf b = {};
        const u8 st = cab_folder_decode(fo.type, blocks, use, allowed, &b);
        const u64 new_bytes = b.size > folder_len ? b.size - folder_len : 0;
        const bool within_budget = !new_bytes || ct_budget_charge(new_bytes, packed);
        if (st != DEC_OK && st != DEC_LIMIT) {
            s->failed[f.folder] = 1;
            dec_free(&b);
            snprintf(err, err_cap, "%s: %s data in folder %u", e.path, dec_status_name(st), f.folder);
            return false;
        }
        if (!within_budget) { dec_free(&b); snprintf(err, err_cap, "decompression budget exceeded"); return false; }
        u8* keep = (u8*)arena_push(arena, b.size ? b.size : 1, 16);
        if (!keep) { dec_free(&b); snprintf(err, err_cap, "out of memory"); return false; }
        if (b.size) memcpy(keep, b.data, (size_t)b.size);
        folder_data = keep;
        folder_len = b.size;
        if (arena == s->list_arena) { s->cache[f.folder] = keep; s->cached[f.folder] = b.size; }
        dec_free(&b);
        if (folder_len < need) {
            s->failed[f.folder] = 1;
            snprintf(err, err_cap, "%s: folder %u ends early", e.path, f.folder);
            return false;
        }
    }
    *out = folder_data + f.offset;
    *out_size = want_len;
    return true;
}

const CabInfo* cab_info_of(const ContainerList* list) { return is_state(list) ? &((const CabState*)list->user)->info : nullptr; }

// ---- container row: whole .cab files, IExpress (RCDATA "CABINET"), cabinet SFX stubs (MSCF at the overlay start) ----

static bool cab_probe(CtProbeIn* in, CtSpan* out) {
    const u8* d = nullptr;
    u64 n = 0;
    if (ct_find_resource(in, 10, nullptr, 0, "CABINET", &d, &n) && cab_detect(d, n)) {
        out->data = d;
        out->size = n;
        snprintf(out->version, sizeof(out->version), "IExpress");
        return true;
    }
    if (!ct_overlay(in, &d, &n)) return false;
    // The overlay may start with section padding or a signature block: look for the header in its first 1 MiB.
    const u64 lim = n < (1u << 20) ? n : (1u << 20);
    for (u64 i = 0; i + 36 <= lim; ++i) {
        if (d[i] != 'M' || !cab_detect(d + i, n - i)) continue;
        const u32 size = rd32(d + i + 8);
        out->data = d + i;
        out->size = size <= n - i ? size : n - i;
        return true;
    }
    return false;
}

static const CtFormatDesc s_ct_cab = { CT_CAB, "cabinet", CTW_FILE | CTW_OVERLAY | CTW_RESOURCE, false, cab_detect, cab_probe,
                                       cab_list, cab_extract };
CT_REGISTER(s_ct_cab);
