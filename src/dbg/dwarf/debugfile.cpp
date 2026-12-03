// Separate debug file lookup (see debugfile.h).
#include "dbg/dwarf/debugfile.h"
#include "core/file.h"
#include <stdio.h>
#include <string.h>

u32 gnu_debuglink_crc32(const u8* data, u64 size, u32 crc) {
    static u32 table[256];
    static bool init;
    if (!init) {
        for (u32 i = 0; i < 256; ++i) {
            u32 c = i;
            for (u32 k = 0; k < 8; ++k) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            table[i] = c;
        }
        init = true;
    }
    crc = ~crc;
    for (u64 i = 0; i < size; ++i) crc = table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    return ~crc;
}

static bool valid_debuglink_name(const char* name) {
    if (!name || !name[0]) return false;
    if (!strcmp(name, ".") || !strcmp(name, "..")) return false;
    for (const char* p = name; *p; ++p)
        if (*p == '/' || *p == '\\' || *p == ':') return false;
    return true;
}

bool gnu_debuglink(const DwarfSections* secs, char* name, u32 cap, u32* crc) {
    const DwSection* s = &secs->sec[DWS_DEBUGLINK];
    if (!s->data || s->size < 6 || !cap) return false;
    const u8* nul = (const u8*)memchr(s->data, 0, (size_t)s->size);
    if (!nul || nul == s->data) return false;
    const u64 len = (u64)(nul - s->data);
    const u64 crc_at = (len + 4) & ~3ull;               // name, NUL, padding to 4
    if (crc_at + 4 > s->size || len + 1 > cap) return false;
    if (!valid_debuglink_name((const char*)s->data)) return false;
    memcpy(name, s->data, len + 1);
    memcpy(crc, s->data + crc_at, 4);
    return true;
}

u32 elf_build_id(const DwarfSections* secs, u8* id, u32 cap) {
    const DwSection* s = &secs->sec[DWS_BUILD_ID];
    if (!s->data) return 0;
    u64 o = 0;
    while (o + 12 <= s->size) {
        u32 nsz, dsz, type;
        memcpy(&nsz, s->data + o, 4);
        memcpy(&dsz, s->data + o + 4, 4);
        memcpy(&type, s->data + o + 8, 4);
        const u64 desc = o + 12 + (((u64)nsz + 3) & ~3ull);
        const u64 next = desc + (((u64)dsz + 3) & ~3ull);
        if (desc > s->size || dsz > s->size - desc) return 0;
        if (type == 3 && nsz == 4 && memcmp(s->data + o + 12, "GNU", 4) == 0) {
            if (dsz > cap) return 0;
            memcpy(id, s->data + desc, dsz);
            return dsz;
        }
        o = next;
    }
    return 0;
}

bool build_id_debug_path(const u8* id, u32 len, const char* root, char* out, u32 cap) {
    if (len < 2 || !cap) return false;
    if (!root) root = "/usr/lib/debug";
    int n = snprintf(out, cap, "%s/.build-id/%02x/", root, id[0]);
    for (u32 i = 1; i < len && n > 0 && (u32)n + 3 < cap; ++i) n += snprintf(out + n, cap - (u32)n, "%02x", id[i]);
    if (n <= 0 || (u32)n + 7 > cap) return false;
    snprintf(out + n, cap - (u32)n, ".debug");
    return true;
}

static const char* base_name(const char* p) {
    const char* b = p;
    for (const char* q = p; *q; ++q)
        if (*q == '/' || *q == '\\') b = q + 1;
    return b;
}

bool dsym_debug_path(const char* binary_path, char* out, u32 cap) {
    const int n = snprintf(out, cap, "%s.dSYM/Contents/Resources/DWARF/%s", binary_path, base_name(binary_path));
    return n > 0 && (u32)n < cap;
}

static bool map_utf8(MappedFile* m, const char* path) {
    wchar_t w[1024];
    return wide_from_utf8(w, 1024, path) && file_map(m, w);
}

static bool check_build_id(const char* path, const u8* id, u32 len) {
    MappedFile m;
    if (!map_utf8(&m, path)) return false;
    DwarfSections s;
    u8 other[64];
    const bool ok = dwarf_sections_from_file(&s, m.data, m.size, nullptr) && elf_build_id(&s, other, sizeof(other)) == len &&
                    memcmp(other, id, len) == 0;
    file_unmap(&m);
    return ok;
}

static bool check_crc(const char* path, u32 crc) {
    MappedFile m;
    if (!map_utf8(&m, path)) return false;
    const bool ok = m.data && gnu_debuglink_crc32(m.data, m.size) == crc;
    file_unmap(&m);
    return ok;
}

bool debug_file_find(const char* binary_path, const u8* file, u64 size, const char* debug_root, char* out, u32 cap) {
    DwarfSections secs;
    if (!dwarf_sections_from_file(&secs, file, size, nullptr)) return false;
    char path[1024];
    u8 id[64];
    const u32 idlen = elf_build_id(&secs, id, sizeof(id));
    if (idlen && build_id_debug_path(id, idlen, debug_root, path, sizeof(path)) && check_build_id(path, id, idlen)) {
        snprintf(out, cap, "%s", path);
        return true;
    }
    char link[256];
    u32 crc;
    if (gnu_debuglink(&secs, link, sizeof(link), &crc) && valid_debuglink_name(link)) {
        char dir[1024];
        snprintf(dir, sizeof(dir), "%s", binary_path);
        const u64 dl = (u64)(base_name(dir) - dir);
        dir[dl] = 0;                                    // keeps the trailing separator ("" for a bare name)
        const char* root = debug_root ? debug_root : "/usr/lib/debug";
        const char* fmts[] = { "%s%s", "%s.debug/%s" };
        for (const char* f : fmts) {
            snprintf(path, sizeof(path), f, dir, link);
            if (check_crc(path, crc)) { snprintf(out, cap, "%s", path); return true; }
        }
        const char* rel = dir;
        if (rel[0] && rel[1] == ':') rel += 2;          // drive letter
        snprintf(path, sizeof(path), "%s/%s%s", root, rel[0] == '/' || rel[0] == '\\' ? rel + 1 : rel, link);
        if (check_crc(path, crc)) { snprintf(out, cap, "%s", path); return true; }
    }
    if (secs.container == DWC_MACHO && dsym_debug_path(binary_path, path, sizeof(path))) {
        MappedFile m;
        if (map_utf8(&m, path)) {
            file_unmap(&m);
            snprintf(out, cap, "%s", path);
            return true;
        }
    }
    return false;
}
