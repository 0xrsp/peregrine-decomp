// Container registry, payload probing in native programs, '!' member paths, the decompression budget and path
// sanitizing (fmt/ct.h).
#include "fmt/ct.h"
#include "fmt/elf.h"
#include "fmt/macho.h"
#include "fmt/pe_extra.h"
#include "core/arena.h"
#include "core/decompress.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- registry ----

static CtReg* s_first;

void ct_register(CtReg* r) {
    r->next = s_first;
    s_first = r;
}

namespace {
struct CtTable {
    const CtFormatDesc* rows[128];
    u32 count;
};

const CtTable* table() {
    // Built once (thread-safe static init), sorted by kind then name: deterministic whatever the static-init order.
    static const CtTable t = [] {
        CtTable x = {};
        for (CtReg* r = s_first; r && x.count < ARRAY_COUNT(x.rows); r = r->next)
            if (r->desc) x.rows[x.count++] = r->desc;
        for (u32 i = 1; i < x.count; ++i)
            for (u32 j = i; j > 0; --j) {
                const CtFormatDesc* a = x.rows[j - 1];
                const CtFormatDesc* b = x.rows[j];
                const bool swap = a->kind > b->kind || (a->kind == b->kind && a->generic && !b->generic) ||
                                  (a->kind == b->kind && a->generic == b->generic && strcmp(a->name, b->name) > 0);
                if (!swap) break;
                x.rows[j - 1] = b;
                x.rows[j] = a;
            }
        return x;
    }();
    return &t;
}
}  // namespace

u32 ct_format_count() { return table()->count; }
const CtFormatDesc* ct_format_at(u32 i) { return i < table()->count ? table()->rows[i] : nullptr; }

const CtFormatDesc* ct_format_of(u8 kind) {
    const CtTable* t = table();
    for (u32 i = 0; i < t->count; ++i)
        if (t->rows[i]->kind == kind && t->rows[i]->list) return t->rows[i];
    return nullptr;
}

// ---- budget ----

static thread_local CtBudget* t_budget;

bool ct_budget_begin(CtBudget* b) {
    if (t_budget) return false;
    if (!b->cap) b->cap = CT_BUDGET_DEFAULT;
    if (!b->ratio) b->ratio = CT_RATIO_DEFAULT;
    t_budget = b;
    return true;
}

void ct_budget_end(CtBudget* b) {
    if (t_budget == b) t_budget = nullptr;
}

const CtBudget* ct_budget_current() { return t_budget; }

u64 ct_budget_cap(u64 want) {
    const CtBudget* b = t_budget;
    if (!b) return want < CT_BUDGET_DEFAULT ? want : CT_BUDGET_DEFAULT;
    const u64 left = b->used < b->cap ? b->cap - b->used : 0;
    return want < left ? want : left;
}

bool ct_budget_charge(u64 unpacked, u64 packed) {
    CtBudget* b = t_budget;
    if (!b) return unpacked <= CT_BUDGET_DEFAULT;
    b->used += unpacked;
    if (b->used > b->cap) b->exceeded = true;
    if (unpacked > CT_RATIO_FLOOR && unpacked / (packed ? packed : 1) > b->ratio) b->exceeded = true;
    return !b->exceeded;
}

// ---- probing helpers ----

bool ct_overlay(const CtProbeIn* in, const u8** data, u64* size) {
    if (in->overlay_off >= in->size) return false;
    *data = in->file + in->overlay_off;
    *size = in->size - in->overlay_off;
    return true;
}

static bool name_eq(const char* a, const char* b) { return a && b && !_stricmp(a, b); }

bool ct_find_resource(CtProbeIn* in, u32 type_id, const char* type_name, u32 name_id, const char* name, const u8** data,
                      u64* size) {
    if (!in->img || in->img->format != FMT_PE) return false;
    if (!in->pe) {
        PeExtra* x = arena_push_array<PeExtra>(in->arena, 1);
        if (!x || !pe_extra_parse(in->img, in->arena, x)) return false;
        in->pe = x;
    }
    const PeExtra* x = in->pe;
    for (u32 i = 0; i < x->res_count; ++i) {
        const PeResource& r = x->res[i];
        if (type_name ? !name_eq(r.type_name, type_name) : (r.type_name || r.type_id != type_id)) continue;
        if (name && !name_eq(r.name, name)) continue;
        if (!name && name_id && (r.name || r.name_id != name_id)) continue;
        if (r.rva >= in->img->mem_size || r.size > in->img->mem_size - r.rva) continue;
        *data = in->img->mem + r.rva;
        *size = r.size;
        return true;
    }
    return false;
}

static bool file_span(const CtProbeIn* in, u64 off, u64 size, const u8** data, u64* out_size) {
    if (off >= in->size || !size) return false;
    *data = in->file + off;
    *out_size = size < in->size - off ? size : in->size - off;
    return true;
}

bool ct_find_section(const CtProbeIn* in, const char* name, const u8** data, u64* size) {
    const Image* img = in->img;
    if (!img) return false;
    if (img->elf) {
        for (u32 i = 0; i < img->elf->section_count; ++i) {
            const ElfSection& s = img->elf->sections[i];
            if (s.type != 8 /* SHT_NOBITS */ && !strcmp(s.name, name)) return file_span(in, s.offset, s.size, data, size);
        }
        return false;
    }
    if (img->macho) {
        const MachoInfo* m = img->macho;
        for (u32 i = 0; i < m->sect_count; ++i) {
            char full[40];
            snprintf(full, sizeof(full), "%s,%s", m->sects[i].segname, m->sects[i].sectname);
            if (!strcmp(full, name) || !strcmp(m->sects[i].sectname, name))
                return file_span(in, m->slice_offset + m->sects[i].offset, m->sects[i].size, data, size);
        }
        for (u32 i = 0; i < m->seg_count; ++i)
            if (!strcmp(m->segs[i].name, name))
                return file_span(in, m->slice_offset + m->segs[i].fileoff, m->segs[i].filesize, data, size);
        return false;
    }
    for (u32 i = 0; i < img->seg_count; ++i)
        if (!strncmp(img->segs[i].name, name, sizeof(img->segs[i].name)) && img->segs[i].file_size)
            return file_span(in, img->segs[i].file_off, img->segs[i].file_size, data, size);
    return false;
}

static u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }
static u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }
static u64 rd64(const u8* p) { u64 v; memcpy(&v, p, 8); return v; }

u64 ct_pe_signed_end(const u8* file, u64 size) {
    if (!file || size < 0x40 || file[0] != 'M' || file[1] != 'Z') return size;
    const u64 nt = rd32(file + 0x3C);
    if (nt > size || size - nt < 24 || memcmp(file + nt, "PE\0\0", 4)) return size;
    const u32 opt_size = rd16(file + nt + 20);
    const u64 opt = nt + 24;
    if (opt + 2 > size) return size;
    const u16 magic = rd16(file + opt);
    if (magic != 0x10B && magic != 0x20B) return size;
    const u64 nd_off = opt + (magic == 0x20B ? 108 : 92);
    if (nd_off + 4 > size || nd_off + 4 > opt + opt_size) return size;
    const u32 ndirs = rd32(file + nd_off);
    const u64 sec_dir = nd_off + 4 + 4 * 8;                     // IMAGE_DIRECTORY_ENTRY_SECURITY (4)
    if (ndirs <= 4 || sec_dir + 8 > size || sec_dir + 8 > opt + opt_size) return size;
    const u64 cert_off = rd32(file + sec_dir), cert_size = rd32(file + sec_dir + 4);
    if (cert_off && cert_size && cert_off < size && cert_size <= size - cert_off &&
        cert_off + cert_size + 8 >= size)
        return cert_off;
    return size;
}

// End of the file data a native image accounts for (sections / segments / ELF section headers / PE certificates).
static u64 image_file_end(const Image* img, const u8* file, u64 size) {
    u64 end = 0;
    for (u32 i = 0; i < img->seg_count; ++i) {
        const Segment& s = img->segs[i];
        if (s.file_size && (u64)s.file_off + s.file_size > end) end = (u64)s.file_off + s.file_size;
    }
    if (img->elf) {
        for (u32 i = 0; i < img->elf->section_count; ++i) {
            const ElfSection& s = img->elf->sections[i];
            if (s.type != 8 && s.offset <= size && s.size <= size - s.offset && s.offset + s.size > end)
                end = s.offset + s.size;
        }
        if (size >= 64 && file[4] == 2) {                       // ELF64 section header table
            const u64 sh = rd64(file + 0x28);
            const u64 shnum = img->elf->section_count ? img->elf->section_count : rd16(file + 0x3C);
            const u64 n = shnum * rd16(file + 0x3A);
            if (sh < size && n <= size - sh && sh + n > end) end = sh + n;
        } else if (size >= 52 && file[4] == 1) {
            const u64 sh = rd32(file + 0x20);
            const u64 shnum = img->elf->section_count ? img->elf->section_count : rd16(file + 0x30);
            const u64 n = shnum * rd16(file + 0x2E);
            if (sh < size && n <= size - sh && sh + n > end) end = sh + n;
        }
    }
    if (img->macho && img->macho->codesig_size) {
        const u64 e = img->macho->slice_offset + img->macho->codesig_off + img->macho->codesig_size;
        if (e > end && e <= size) end = e;
    }
    if (img->format == FMT_PE && size >= 0x40) {               // headers count too (tiny images)
        const u32 lfanew = rd32(file + 0x3C);
        if (lfanew < size && end < lfanew) end = lfanew;
    }
    return end < size ? end : size;
}

static bool spans_overlap(const ContainerList& a, const ContainerList& b) {
    const u64 a0 = a.offset, a1 = a.offset + a.src_size, b0 = b.offset, b1 = b.offset + b.src_size;
    return a0 < b1 && b0 < a1;
}

u32 ct_probe_payloads(const u8* file, u64 size, const Image* img, Arena* arena, ContainerList* out, u32 cap) {
    Image tmp = {};
    bool own = false;
    if (!img) {
        const Format f = image_detect(file, size);
        if (f != FMT_PE && f != FMT_ELF && f != FMT_MACHO) return 0;
        if (f == FMT_MACHO && size >= 4 && (rd32(file) == 0xBEBAFECA || rd32(file) == 0xBFBAFECA)) return 0;   // fat
        char err[128];
        LoadOptions o = {};
        o.no_debug_info = true;
        if (!image_load(&tmp, arena, file, size, &o, err, sizeof(err))) return 0;
        img = &tmp;
        own = true;
    }
    CtProbeIn in = { file, size, img, image_file_end(img, file, size), arena, nullptr };
    u32 n = 0;
    u64 in_res = 0;                             // bit k: out[k] came from a resource (image memory)
    const CtTable* t = table();
    bool generic_pass = false;
    for (u32 pass = 0; pass < 2; ++pass, generic_pass = true) {
        for (u32 i = 0; i < t->count && n < cap; ++i) {
            const CtFormatDesc* row = t->rows[i];
            if (!row->probe || !row->list || row->generic != generic_pass) continue;
            CtSpan sp = {};
            if (!row->probe(&in, &sp) || !sp.data || !sp.size) continue;
            if (sp.data < file || sp.data >= file + size || sp.size > (u64)(file + size - sp.data)) {
                // Spans inside the image (resources) are fine too.
                if (!(sp.data >= img->mem && sp.data < img->mem + img->mem_size && sp.size <= (u64)(img->mem + img->mem_size - sp.data)))
                    continue;
            }
            ContainerList l;
            char err[128];
            if (!row->list(sp.data, sp.size, arena, &l, err, sizeof(err))) continue;
            l.kind = row->kind;
            l.offset = sp.data >= file && sp.data < file + size ? (u64)(sp.data - file) : 0;
            if (sp.data >= img->mem && sp.data < img->mem + img->mem_size) {   // a resource: its file offset
                const Rva r = (Rva)(sp.data - img->mem);
                for (u32 s = 0; s < img->seg_count; ++s) {
                    const Segment& g = img->segs[s];
                    if (r >= g.rva && r - g.rva < g.file_size) { l.offset = (u64)g.file_off + (r - g.rva); break; }
                }
            }
            if (sp.version[0] && !l.version[0]) memcpy(l.version, sp.version, sizeof(l.version));
            bool dup = false;
            // Payloads in resources (py2exe's script) don't hide a generic zip whose offsets start at the file start.
            for (u32 k = 0; k < n && !dup; ++k) dup = generic_pass && !(in_res >> (k & 63) & 1) && spans_overlap(out[k], l);
            if (!dup) {
                if (sp.data >= img->mem && sp.data < img->mem + img->mem_size && n < 64) in_res |= 1ull << n;
                out[n++] = l;
            }
        }
    }
    if (own) {
        // Entries point into the file or the arena, never into the temporary image's memory... except resource
        // payloads: copy those spans into the arena before the image goes away.
        for (u32 k = 0; k < n; ++k) {
            if (out[k].src >= file && out[k].src < file + size) continue;
            u8* copy = (u8*)arena_push(arena, out[k].src_size ? out[k].src_size : 1);
            if (!copy) { out[k].count = 0; out[k].src = nullptr; out[k].src_size = 0; continue; }
            memcpy(copy, out[k].src, out[k].src_size);
            const u8* old = out[k].src;
            for (u32 e = 0; e < out[k].count; ++e)
                if (out[k].entries[e].data >= old && out[k].entries[e].data < old + out[k].src_size)
                    out[k].entries[e].data = copy + (out[k].entries[e].data - old);
            out[k].src = copy;
        }
        image_free(&tmp);
    }
    return n;
}

u32 ct_lists_of(const u8* data, u64 size, Arena* arena, ContainerList* out, u32 cap) {
    if (!cap) return 0;
    char err[256];
    if (container_detect(data, size) != CT_NONE) return container_list(data, size, arena, &out[0], err, sizeof(err)) ? 1 : 0;
    return ct_probe_payloads(data, size, nullptr, arena, out, cap);
}

// ---- nesting ----

bool ct_find_in(const ContainerList* lists, u32 count, const char* member, u32* list, u32* entry) {
    for (u32 i = 0; i < count; ++i) {
        const u32 e = container_find(&lists[i], member);
        if (e != CE_NONE) { *list = i; *entry = e; return true; }
    }
    return false;
}

namespace {
struct NestStep {
    const u8* data; u64 size;
    const char* rest;           // remaining path after this level (null = done)
};
}  // namespace

// One level: finds the longest leading part of `path` that names a member of the containers in data.
static bool step(const u8* data, u64 size, const char* path, Arena* arena, NestStep* out, char* err, u32 err_cap) {
    ContainerList lists[8];
    const u32 n = ct_lists_of(data, size, arena, lists, ARRAY_COUNT(lists));
    if (!n) { snprintf(err, err_cap, "'%s': not inside a container", path); return false; }
    char head[1024];
    const u64 len = strlen(path);
    // Try the whole remaining path first (member names may contain '!'), then shorter prefixes at each '!'.
    for (i64 cut = (i64)len; cut > 0;) {
        if ((u64)cut >= sizeof(head)) { cut = sizeof(head) - 1; }
        memcpy(head, path, (size_t)cut);
        head[cut] = 0;
        u32 li, ei;
        if (ct_find_in(lists, n, head, &li, &ei)) {
            if (!container_extract(&lists[li], ei, arena, DEC_DEFAULT_CAP, &out->data, &out->size, err, err_cap)) return false;
            out->rest = (u64)cut < len ? path + cut + 1 : nullptr;
            return true;
        }
        i64 k = cut - 1;
        while (k > 0 && path[k] != '!') --k;
        cut = k;
    }
    char what[160];
    ct_describe(&lists[0], what, sizeof(what));
    snprintf(err, err_cap, "%s has no member '%s'", what, path);
    return false;
}

bool ct_open_member(const u8* data, u64 size, const char* path, Arena* arena, const u8** out, u64* out_size, char* err,
                    u32 err_cap) {
    CtBudget budget = {};
    const bool mine = ct_budget_begin(&budget);
    const u8* d = data;
    u64 n = size;
    const char* rest = path;
    bool ok = false;
    for (u32 depth = 0; rest && *rest; ++depth) {
        if (depth >= CT_MAX_DEPTH) { snprintf(err, err_cap, "containers nested deeper than %u levels", CT_MAX_DEPTH); break; }
        NestStep s;
        if (!step(d, n, rest, arena, &s, err, err_cap)) break;
        d = s.data;
        n = s.size;
        rest = s.rest;
        ok = !rest;
    }
    if (ok) { *out = d; *out_size = n; }
    if (mine) ct_budget_end(&budget);
    return ok;
}

u32 ct_lists_at(const u8* data, u64 size, const char* path, Arena* arena, ContainerList* out, u32 cap, char* err, u32 err_cap) {
    const u8* d = data;
    u64 n = size;
    if (path && *path && !ct_open_member(data, size, path, arena, &d, &n, err, err_cap)) return 0;
    const u32 c = ct_lists_of(d, n, arena, out, cap);
    if (!c) snprintf(err, err_cap, "not a container and no payload found");
    return c;
}

// ---- paths ----

static bool is_device_name(const char* s, u32 len) {
    u32 base = 0;
    while (base < len && s[base] != '.') ++base;
    char up[8] = {};
    if (base < 3 || base > 4) return false;
    for (u32 i = 0; i < base; ++i) up[i] = (char)(s[i] >= 'a' && s[i] <= 'z' ? s[i] - 32 : s[i]);
    if (base == 3) return !strcmp(up, "CON") || !strcmp(up, "PRN") || !strcmp(up, "AUX") || !strcmp(up, "NUL");
    return (!memcmp(up, "COM", 3) || !memcmp(up, "LPT", 3)) && up[3] >= '0' && up[3] <= '9';
}

bool ct_sanitize_path(const char* in, char* out, u32 cap) {
    if (!cap) return false;
    u32 n = 0;
    out[0] = 0;
    const char* p = in;
    while (*p) {
        while (*p == '/' || *p == '\\') ++p;
        const char* start = p;
        while (*p && *p != '/' && *p != '\\') ++p;
        u32 len = (u32)(p - start);
        if (!len || (len == 1 && start[0] == '.') || (len == 2 && start[0] == '.' && start[1] == '.')) continue;
        char comp[204];
        u32 c = 0;
        for (u32 i = 0; i < len && c < 200; ++i) {
            const u8 ch = (u8)start[i];
            const bool bad = ch < 0x20 || ch == ':' || ch == '<' || ch == '>' || ch == '"' || ch == '|' || ch == '?' || ch == '*';
            comp[c++] = bad ? '_' : (char)ch;
        }
        while (c && (comp[c - 1] == '.' || comp[c - 1] == ' ')) --c;
        if (!c) continue;
        const bool dev = is_device_name(comp, c);
        const u32 need = (n ? 1 : 0) + (dev ? 1 : 0) + c;
        if (n + need + 1 > cap) return false;
        if (n) out[n++] = '/';
        if (dev) out[n++] = '_';
        memcpy(out + n, comp, c);
        n += c;
        out[n] = 0;
    }
    return n > 0;
}

void ct_describe(const ContainerList* l, char* buf, u32 cap) {
    const char* sub = l->kind == CT_ZIP && l->subkind ? container_subkind_name(l->subkind) : nullptr;
    snprintf(buf, cap, "%s%s%s%s%s, %u member%s", sub ? sub : container_kind_name(l->kind), sub ? " (zip)" : "",
             l->version[0] ? " " : "", l->version, "", l->count, l->count == 1 ? "" : "s");
}
