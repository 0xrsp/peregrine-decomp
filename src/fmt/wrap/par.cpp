// Perl wrappers (docs/MANAGED.md §3.13).
//
// PAR::Packer (`pp`): [stub exe (embeds the perl DLL)][FILE records][zip][40-byte cache id "\0CACHE"][u32 BE length]
//   ["\nPAR.pm\n"]. length = bytes from the first FILE record to the end of "\0CACHE" (older pp: to the end of the zip).
//   FILE record: "FILE", u32 BE name length, name ("<crc32 hex>/Some/Module.pm" or a shared library), u32 BE size,
//   bytes. The zip (MANIFEST, META.yml, script/main.pl + the user's script, lib/**) has offsets relative to the start of
//   the file (pp fixes them up) or to its own start; both are handled by locating the central directory.
// FILE records list as "FILE/<name>" (crc in the label), zip members under their own paths.
// perl2exe and ActiveState PerlApp are detected from stub strings only (payloads are obfuscated): listed with no
// members and a "detected only" version note.
#include "fmt/wrap/node_wrap.h"
#include "core/arena.h"
#include <stdio.h>

namespace {

const char TRAILER[] = "\nPAR.pm\n";
constexpr u32 MAX_FILES = 1u << 16;

struct ParInfo {                // ContainerList.user
    bool detect_only;
    u64 files_off;              // first FILE record (in the span)
    u32 file_records;
    u32 zip_first;              // entries [zip_first, ...) delegate to `zip`
    ContainerList* zip;
    char cache_id[48];
};

struct ParTrailer { u64 files_off, payload_end; const u8* cache; };

bool par_trailer(const u8* d, u64 n, ParTrailer* t) {
    if (n < 12 || memcmp(d + n - 8, TRAILER, 8)) return false;
    const u64 len = node_rd32be(d + n - 12);
    if (len > n - 12) return false;
    t->files_off = n - 12 - len;
    t->payload_end = n - 12;
    t->cache = nullptr;
    if (n - 12 >= 46 && !memcmp(d + n - 18, "\0CACHE", 6)) t->cache = d + n - 58;
    return true;
}

// Locates the zip ending before `end`: EOCD (and ZIP64 EOCD), then where its offset 0 is (absolute offsets: file start).
bool find_zip(const u8* d, u64 end, u64* base, u64* zip_end) {
    const u64 lo = end > 65557 + 64 ? end - 65557 - 64 : 0;
    for (u64 p = end >= 22 ? end - 22 + 1 : 0; p-- > lo;) {
        if (d[p] != 'P' || d[p + 1] != 'K' || d[p + 2] != 5 || d[p + 3] != 6) continue;
        u64 cd_size = node_rd32(d + p + 12), cd_off = node_rd32(d + p + 16);
        const u64 comment = (u64)d[p + 20] | (u64)d[p + 21] << 8;
        u64 cd_end = p;
        // ZIP64 EOCD locator sits 20 bytes before EOCD when fields saturate to 0xFFFFFFFF.
        if ((cd_size == 0xFFFFFFFFu || cd_off == 0xFFFFFFFFu) && p >= 20 &&
            d[p - 20] == 'P' && d[p - 19] == 'K' && d[p - 18] == 6 && d[p - 17] == 7) {
            const u64 z64_off = node_rd64(d + p - 12);
            if (z64_off <= p - 20 && p - 20 - z64_off >= 56 &&
                d[z64_off] == 'P' && d[z64_off + 1] == 'K' && d[z64_off + 2] == 6 && d[z64_off + 3] == 6) {
                cd_size = node_rd64(d + z64_off + 40);
                cd_off = node_rd64(d + z64_off + 48);
                cd_end = z64_off;
            }
        }
        if (cd_size > cd_end || cd_off > cd_end - cd_size) continue;
        const u64 cd_pos = cd_end - cd_size;
        if (cd_size >= 4 && (d[cd_pos] != 'P' || d[cd_pos + 1] != 'K' || d[cd_pos + 2] != 1 || d[cd_pos + 3] != 2))
            continue;
        *base = cd_pos - cd_off;
        *zip_end = p + 22 + comment <= end ? p + 22 + comment : end;
        return true;
    }
    return false;
}

// Masked (every byte + 1, node_memmem_masked): "perl2exe", "Perl2Exe", "PerlApp"; plus "Perl_sv_" (an embedded perl).
struct PerlMarker { const char* masked; const char* name; };
const PerlMarker PERL_MARKERS[] = { { "qfsm3fyf", "perl2exe" }, { "Qfsm3Fyf", "perl2exe" }, { "QfsmBqq", "PerlApp" } };
const char PERL_API_MASKED[] = "Qfsm`tw`";
constexpr u64 PERL_SCAN = 16 * MiB;         // stub strings are searched in the first 16 MiB

bool par_probe(CtProbeIn* in, CtSpan* out) {
    ParTrailer t;
    u64 end = in->size;
    bool hit = par_trailer(in->file, end, &t);
    if (!hit) {
        end = ct_pe_signed_end(in->file, in->size);
        hit = end < in->size && par_trailer(in->file, end, &t);
    }
    if (hit) {
        u64 base = t.files_off, zend;
        u64 zb;
        if (find_zip(in->file, t.payload_end, &zb, &zend) && zb < base) base = zb;
        out->data = in->file + base;
        out->size = end - base;
        // Perl version from the embedded / imported perl5xx.dll name.
        const u8* f = in->file;
        const u64 lim = t.files_off;
        static const char* const pats[] = { "perl5", "Perl5", "PERL5" };
        for (const char* pat : pats) {
            u64 p = 0;
            while (p < lim) {
                const u8* h = node_memmem(f + p, lim - p, pat, 5);
                if (!h) break;
                const u64 at = (u64)(h - f);
                u32 k = 5;
                while (at + k < lim && k < 8 && h[k] >= '0' && h[k] <= '9') ++k;
                if (k > 5 && at + k + 4 <= lim && !_strnicmp((const char*)h + k, ".dll", 4)) {
                    snprintf(out->version, sizeof(out->version), "PAR::Packer (Perl 5.%.*s)", (int)(k - 5), (const char*)h + 5);
                    break;
                }
                p = at + 1;
            }
            if (out->version[0]) break;
        }
        if (!out->version[0]) snprintf(out->version, sizeof(out->version), "PAR::Packer");
        return true;
    }
    // perl2exe / PerlApp: a marker string and an embedded perl in the first 16 MiB (detect only).
    if (!in->img || in->img->format != FMT_PE) return false;
    const u64 scan = in->size < PERL_SCAN ? in->size : PERL_SCAN;
    for (const PerlMarker& m : PERL_MARKERS) {
        if (!node_memmem_masked(in->file, scan, m.masked)) continue;
        if (!node_memmem_masked(in->file, scan, PERL_API_MASKED)) return false;
        out->data = in->file;
        out->size = in->size;
        snprintf(out->version, sizeof(out->version), "%s (detected only, not decoded)", m.name);
        return true;
    }
    return false;
}

bool par_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    *out = {};
    out->src = d;
    out->src_size = n;
    ParInfo* info = arena_push_array<ParInfo>(arena, 1);
    if (!info) { snprintf(err, err_cap, "out of memory"); return false; }
    out->user = info;
    ParTrailer t;
    if (!par_trailer(d, n, &t)) {
        info->detect_only = true;           // perl2exe / PerlApp: nothing to list
        return true;
    }
    if (t.cache) {
        u32 k = 0;
        while (k < 40 && t.cache[k] >= 0x21 && t.cache[k] < 0x7F) { info->cache_id[k] = (char)t.cache[k]; ++k; }
    }
    info->files_off = t.files_off;
    NodeListBuf l;
    node_list_init(&l, arena);
    u64 p = t.files_off;
    char label[32];
    while (p + 8 <= t.payload_end && !memcmp(d + p, "FILE", 4) && info->file_records < MAX_FILES) {
        const u64 nl = node_rd32be(d + p + 4);
        if (nl == 0 || nl > 4096 || nl > t.payload_end - p - 8 || t.payload_end - p - 8 - nl < 4) break;
        const char* name = (const char*)d + p + 8;
        const u64 sz = node_rd32be(d + p + 8 + nl);
        const u64 data = p + 12 + nl;
        if (sz > t.payload_end - data) break;
        // "<8 hex>/name": crc prefix into the label.
        u32 skip = 0;
        label[0] = 0;
        if (nl > 9 && name[8] == '/') {
            bool hex = true;
            for (u32 k = 0; k < 8 && hex; ++k) hex = (name[k] >= '0' && name[k] <= '9') || ((name[k] | 0x20) >= 'a' && (name[k] | 0x20) <= 'f');
            if (hex) { skip = 9; snprintf(label, sizeof(label), "crc %.8s", name); }
        }
        char path[4200];
        snprintf(path, sizeof(path), "FILE/%.*s", (int)(nl - skip), name + skip);
        node_add(&l, path, (u32)strlen(path), sz, sz, data, node_classify(d + data, sz), d + data,
                 label[0] ? arena_strdup(arena, label, strlen(label)) : "FILE record");
        ++info->file_records;
        p = data + sz;
    }
    u64 zb, zend;
    if (find_zip(d, t.payload_end, &zb, &zend)) {
        ContainerList* z = arena_push_array<ContainerList>(arena, 1);
        char zerr[128] = "out of memory";
        if (z && zip_list(d + zb, zend - zb, arena, z, zerr, sizeof(zerr))) {
            info->zip = z;
            info->zip_first = l.e.count;
            for (u32 i = 0; i < z->count; ++i) {
                const ContainerEntry& e = z->entries[i];
                const u32 k = node_add(&l, e.path, (u32)strlen(e.path), e.size, e.packed, zb + e.offset, e.flags, nullptr, e.label);
                if (k != CE_NONE) {
                    l.e.data[k].method = e.method;
                    if (e.flags & CE_DIR) l.e.data[k].flags |= CE_DIR;
                }
            }
        } else {
            snprintf(out->warnings, sizeof(out->warnings), "PAR: embedded zip: %s", zerr);
        }
    } else {
        snprintf(out->warnings, sizeof(out->warnings), "PAR: no embedded zip");
    }
    if (!node_list_finish(&l, out)) { snprintf(err, err_cap, "out of memory"); return false; }
    return true;
}

bool par_extract(const ContainerList* list, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size, char* err,
                 u32 err_cap) {
    *out = nullptr;
    *out_size = 0;
    if (index >= list->count) { snprintf(err, err_cap, "no such entry"); return false; }
    const ParInfo* info = (const ParInfo*)list->user;
    if (info && info->zip && index >= info->zip_first && index - info->zip_first < info->zip->count)
        return zip_extract(info->zip, index - info->zip_first, arena, cap, out, out_size, err, err_cap);
    const ContainerEntry& e = list->entries[index];
    if (!e.data) { snprintf(err, err_cap, "%s has no data", e.path); return false; }
    *out = e.data;
    *out_size = e.size < cap ? e.size : cap;
    return true;
}

// "key: value" at the start of a line of a small YAML text (top level or one indented level under `parent`).
bool yaml_value(const u8* p, u64 n, const char* parent, const char* key, char* out, u32 cap) {
    const u32 kl = (u32)strlen(key);
    bool in_parent = parent == nullptr;
    u64 i = 0;
    while (i < n) {
        u64 e = i;
        while (e < n && p[e] != '\n') ++e;
        const u8* line = p + i;
        const u64 ll = e - i;
        const bool indented = ll && (line[0] == ' ' || line[0] == '\t');
        if (parent && !indented) in_parent = ll > strlen(parent) && !memcmp(line, parent, strlen(parent)) && line[strlen(parent)] == ':';
        u64 s = 0;
        while (s < ll && (line[s] == ' ' || line[s] == '\t')) ++s;
        const bool level_ok = parent ? (in_parent && indented) : !indented;
        if (level_ok && ll - s > kl && !memcmp(line + s, key, kl) && line[s + kl] == ':') {
            u64 v = s + kl + 1;
            while (v < ll && line[v] == ' ') ++v;
            u64 ve = ll;
            while (ve > v && (line[ve - 1] == '\r' || line[ve - 1] == ' ')) --ve;
            if (ve > v + 1 && (line[v] == '\'' || line[v] == '"') && line[ve - 1] == line[v]) { ++v; --ve; }
            snprintf(out, cap, "%.*s", (int)(ve - v), (const char*)line + v);
            return true;
        }
        i = e + 1;
    }
    return false;
}

bool par_manifest(const MfSource* src, MfDoc* doc) {
    bool any = false;
    for (u32 i = 0; i < src->payload_count; ++i) {
        const ContainerList& l = src->payloads[i];
        if (l.kind != CT_PAR || !l.user) continue;
        const ParInfo* info = (const ParInfo*)l.user;
        const u32 s = mf_section_get(doc, MF_ROOT, "Perl");
        mf_kv(doc, s, "packer", l.version[0] ? l.version : "PAR::Packer");
        any = true;
        if (info->detect_only) continue;
        mf_kvf(doc, s, "FILE records", "%u", info->file_records);
        if (info->cache_id[0]) mf_kv(doc, s, "cache id", info->cache_id);
        const u8* p;
        u64 n;
        char v[512];
        u32 k = node_find_shallow(&l, "META.yml");
        if (k != CE_NONE && node_member_bytes(&l, k, src->arena, 256 * KiB, &p, &n)) {
            if (yaml_value(p, n, nullptr, "generated_by", v, sizeof(v))) mf_kv(doc, s, "generated by", v);
            if (yaml_value(p, n, "par", "version", v, sizeof(v))) mf_kv(doc, s, "PAR version", v);
            if (yaml_value(p, n, nullptr, "dist_name", v, sizeof(v))) mf_kv(doc, s, "dist name", v);
            if (yaml_value(p, n, "par", "clean", v, sizeof(v))) mf_kv(doc, s, "clean", v);
        }
        // Main script: script/main.pl names it with memberNamed('script/...').
        k = node_find_shallow(&l, "script/main.pl");
        if (k != CE_NONE && node_member_bytes(&l, k, src->arena, 1 * MiB, &p, &n)) {
            const u8* h = node_memmem(p, n, "memberNamed('", 13);
            if (h) {
                const u8* b = h + 13;
                const u8* e = b;
                while (e < p + n && *e != '\'' && e - b < 400) ++e;
                if (e < p + n && *e == '\'') mf_kvf(doc, s, "main script", "%.*s", (int)(e - b), (const char*)b);
            }
        }
        u32 scripts = 0, mods = 0, manifest_lines = 0;
        for (u32 e = 0; e < l.count; ++e) {
            const char* path = l.entries[e].path;
            if (!(l.entries[e].flags & CE_DIR) && !strncmp(path, "script/", 7)) ++scripts;
            const size_t pl = strlen(path);
            if (pl > 7 && !strncmp(path, "lib/", 4) && !strcmp(path + pl - 3, ".pm")) ++mods;
        }
        k = node_find_shallow(&l, "MANIFEST");
        if (k != CE_NONE && node_member_bytes(&l, k, src->arena, 4 * MiB, &p, &n))
            for (u64 q = 0; q < n; ++q) manifest_lines += p[q] == '\n';
        mf_kvf(doc, s, "scripts", "%u", scripts);
        if (manifest_lines) mf_kvf(doc, s, "MANIFEST lines", "%u", manifest_lines);
        const u32 ml = mf_list(doc, s, "modules");
        u32 shown = 0;
        for (u32 e = 0; e < l.count && shown < 4096; ++e) {
            const char* path = l.entries[e].path;
            const size_t pl = strlen(path);
            if (pl <= 7 || strncmp(path, "lib/", 4) || strcmp(path + pl - 3, ".pm")) continue;
            char mod[512];
            u32 o = 0;
            for (size_t c = 4; c < pl - 3 && o + 3 < sizeof(mod); ++c) {
                if (path[c] == '/') { mod[o++] = ':'; mod[o++] = ':'; }
                else mod[o++] = path[c];
            }
            mod[o] = 0;
            mf_item(doc, ml, mod);
            ++shown;
        }
        (void)mods;
    }
    return any;
}

const CtFormatDesc s_ct_par = { CT_PAR, "Perl packer", CTW_TRAILER, false, nullptr, par_probe, par_list, par_extract };
const MfManifestProvider s_mf_par = { "Perl PAR", 150, par_manifest };

}   // namespace

CT_REGISTER(s_ct_par);
MF_MANIFEST_REGISTER(s_mf_par);
