// ar archives: GNU / SysV ("/" index, "//" long names, "name/"), BSD ("#1/len" names, __.SYMDEF), MSVC .lib (two
// linker members, long names terminated by NUL, short import objects) and thin archives (listed only). Member
// headers come from an untrusted file: sizes are parsed as bounded decimal fields and checked against the file.
#include "fmt/archive.h"
#include "fmt/ldutil.h"
#include "core/arena.h"
#include "core/vec.h"
#include <stdio.h>
#include <stdlib.h>

static constexpr u32 MAX_MEMBERS = 1u << 20;
static constexpr u32 NONE_IDX = 0xFFFFFFFFu;

bool archive_detect(const u8* data, u64 size) {
    return size >= 8 && (!memcmp(data, "!<arch>\n", 8) || !memcmp(data, "!<thin>\n", 8));
}

static bool parse_dec(const u8* p, u32 n, u64* out) {
    u64 v = 0;
    bool any = false;
    for (u32 i = 0; i < n; ++i) {
        if (p[i] == ' ') { if (any) break; continue; }
        if (p[i] < '0' || p[i] > '9') return false;
        v = v * 10 + (p[i] - '0');
        any = true;
    }
    *out = v;
    return any;
}

static const char* dup_name(Arena* arena, const u8* p, u64 n) {
    while (n && (p[n - 1] == ' ' || p[n - 1] == 0)) --n;
    if (n > 1024) n = 1024;
    return arena_strdup(arena, (const char*)p, n);
}

static u8 member_kind(const u8* d, u64 n, ArMember* m) {
    if (n >= 20 && !memcmp(d, "\x7F" "ELF", 4)) { memcpy(&m->machine, d + 18, 2); return ARM_ELF; }
    if (n >= 4) {
        u32 magic;
        memcpy(&magic, d, 4);
        if (magic == 0xFEEDFACE || magic == 0xFEEDFACF || magic == 0xCEFAEDFE || magic == 0xCFFAEDFE) return ARM_MACHO;
    }
    if (n >= 20) {
        u16 sig1, sig2, ver;
        memcpy(&sig1, d, 2); memcpy(&sig2, d + 2, 2); memcpy(&ver, d + 4, 2);
        if (sig1 == 0 && sig2 == 0xFFFF) {
            if (ver == 0) return coff_parse_import(d, n, m) ? ARM_COFF_IMPORT : ARM_OTHER;
            memcpy(&m->machine, d + 6, 2);
            return ARM_COFF;                                    // bigobj (or another anonymous object)
        }
        u16 machine;
        memcpy(&machine, d, 2);
        if (machine == 0x14C || machine == 0x8664 || machine == 0xAA64 || machine == 0x1C4 || machine == 0xA641) {
            m->machine = machine;
            return ARM_COFF;
        }
    }
    return ARM_OTHER;
}

bool archive_list(const u8* data, u64 size, Arena* arena, Archive* out, char* err, u32 err_cap) {
    *out = {};
    if (!archive_detect(data, size)) {
        snprintf(err, err_cap, "not an ar archive");
        return false;
    }
    out->thin = data[2] == 't';
    const View file = { data, size };
    View names = {};
    Vec<ArMember> list = {};
    u64 off = 8;
    err[0] = 0;
    while (off + 60 <= size && list.count < MAX_MEMBERS) {
        const u8* h = data + off;
        u64 msize = 0;
        if (h[58] != '`' || h[59] != '\n' || !parse_dec(h + 48, 10, &msize)) {
            snprintf(err, err_cap, "bad member header at offset 0x%llX", (unsigned long long)off);
            break;
        }
        u64 doff = off + 60;
        const u8* nm = h;
        const bool special = nm[0] == '/' && (nm[1] == ' ' || nm[1] == '/' || !memcmp(nm, "/SYM64/", 7) || nm[1] == '<');
        const bool inline_data = !out->thin || special;
        if (inline_data && msize > size - doff) {
            snprintf(err, err_cap, "member at offset 0x%llX runs past the end of the file", (unsigned long long)off);
            msize = size - doff;
        }
        ArMember m = {};
        u64 dsize = msize;
        if (nm[0] == '/' && nm[1] == ' ') {
            m.kind = ARM_SYMTAB;
            m.name = "/";
            if (!out->symbol_count && msize >= 4)            // first linker member: big-endian count
                out->symbol_count = (u32)data[doff] << 24 | (u32)data[doff + 1] << 16 | (u32)data[doff + 2] << 8 | data[doff + 3];
        } else if (nm[0] == '/' && nm[1] == '/') {
            m.kind = ARM_NAMES;
            m.name = "//";
            names = view_sub(file, doff, msize);
        } else if (special) {
            m.kind = ARM_SYMTAB;
            m.name = dup_name(arena, nm, 16);
            if (!memcmp(nm, "/SYM64/", 7) && !out->symbol_count && msize >= 8) {
                u64 cnt = 0;
                for (u32 k = 0; k < 8; ++k) cnt = (cnt << 8) | data[doff + k];
                out->symbol_count = cnt > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)cnt;
            }
        } else if (nm[0] == '/' && nm[1] >= '0' && nm[1] <= '9') {
            u64 at = 0;
            const bool ok = parse_dec(nm + 1, 15, &at);
            const char* s = ok && names.p && at < names.n ? (const char*)names.p + at : nullptr;
            u64 len = 0;
            while (s && len < 4096 && at + len < names.n && s[len] && s[len] != '\n' && !(s[len] == '/' && (at + len + 1 >= names.n || s[len + 1] == '\n')))
                ++len;
            m.name = s ? dup_name(arena, (const u8*)s, len) : dup_name(arena, nm, 16);
        } else if (!memcmp(nm, "#1/", 3)) {                    // BSD: name stored in front of the data
            u64 len = 0;
            if (parse_dec(nm + 3, 13, &len)) {
                if (len > dsize) len = dsize;
                if (inline_data && len <= size - doff) {
                    m.name = dup_name(arena, data + doff, len);
                    doff += len;
                    dsize -= len;
                }
            }
            if (!m.name) m.name = dup_name(arena, nm, 16);
        } else {
            u64 len = 16;
            while (len && (nm[len - 1] == ' ')) --len;
            if (len && nm[len - 1] == '/') --len;              // GNU / MSVC short name terminator
            m.name = dup_name(arena, nm, len);
        }
        if (!m.name) m.name = "?";
        if (!strncmp(m.name, "__.SYMDEF", 9)) {               // BSD: byte size of the ranlib array, then entries
            m.kind = ARM_SYMTAB;
            const bool w64 = strstr(m.name, "_64") != nullptr;
            const View d = view_sub(file, doff, dsize);
            if (!out->symbol_count) out->symbol_count = w64 ? (u32)(rd_u64(d, 0) / 16) : rd_u32(d, 0) / 8;
        }
        if (m.kind == ARM_OTHER) {
            if (out->thin) {
                dsize = 0;                                     // data lives in the named file
            } else {
                m.offset = doff;
                m.size = dsize;
                m.kind = member_kind(data + doff, dsize, &m);
            }
        } else {
            m.offset = doff;
            m.size = dsize;
        }
        vec_push(&list, m);
        // Thin archives store only the index / name tables inline.
        const u64 skip = out->thin && (m.kind != ARM_SYMTAB && m.kind != ARM_NAMES) ? 0 : msize;
        off = off + 60 + skip;
        off += off & 1;                                        // members are 2-byte aligned
    }
    if (list.count >= MAX_MEMBERS) snprintf(err, err_cap, "more than %u members, the rest ignored", MAX_MEMBERS);
    out->members = arena_push_array<ArMember>(arena, list.count ? list.count : 1);
    if (out->members && list.count) {
        memcpy(out->members, list.data, (size_t)list.count * sizeof(ArMember));
        out->count = list.count;
    }
    vec_free(&list);
    return out->members != nullptr;
}

static bool is_object(u8 kind) { return kind == ARM_COFF || kind == ARM_ELF || kind == ARM_MACHO; }

u32 archive_find(const Archive* ar, const char* name) {
    if (!name || !name[0]) {
        for (u32 i = 0; i < ar->count; ++i)
            if (is_object(ar->members[i].kind)) return i;
        return NONE_IDX;
    }
    if (name[0] == '#' && name[1] >= '0' && name[1] <= '9') {
        const u32 i = (u32)strtoul(name + 1, nullptr, 10);
        return i < ar->count ? i : NONE_IDX;
    }
    for (u32 i = 0; i < ar->count; ++i)
        if (!strcmp(ar->members[i].name, name)) return i;
    for (u32 i = 0; i < ar->count; ++i) {             // without directories
        const char* n = ar->members[i].name;
        const char* slash = strrchr(n, '/');
        const char* bslash = strrchr(n, '\\');
        if (bslash > slash) slash = bslash;
        if (slash && !strcmp(slash + 1, name)) return i;
    }
    return NONE_IDX;
}

bool archive_load(Image* img, Arena* arena, const u8* data, u64 size, const LoadOptions* opts, char* err, u32 err_cap) {
    *img = {};
    Archive ar;
    char list_err[128];
    if (!archive_list(data, size, arena, &ar, list_err, sizeof(list_err))) {
        snprintf(err, err_cap, "%s", list_err);
        return false;
    }
    const char* want = opts ? opts->member : nullptr;
    u32 idx = archive_find(&ar, want);
    // An import library's only objects are its descriptor stubs: without a member name, open the imports.
    u32 objects = 0, imports = 0;
    for (u32 i = 0; i < ar.count; ++i) {
        objects += is_object(ar.members[i].kind);
        imports += ar.members[i].kind == ARM_COFF_IMPORT;
    }
    if ((!want || !want[0]) && imports >= objects) idx = NONE_IDX;
    if (idx == NONE_IDX) {
        if (want && want[0]) {
            snprintf(err, err_cap, "archive has no member '%s' (%u members)", want, ar.count);
            return false;
        }
        // Import library without objects: one image with every short import as an import slot.
        u32 n = 0;
        for (u32 i = 0; i < ar.count; ++i) n += ar.members[i].kind == ARM_COFF_IMPORT;
        if (!n) {
            snprintf(err, err_cap, ar.thin ? "thin archive: members are separate files" : "archive has no object members");
            return false;
        }
        ArMember* imps = arena_push_array<ArMember>(arena, n);
        if (!imps) { snprintf(err, err_cap, "out of memory"); return false; }
        u32 k = 0;
        for (u32 i = 0; i < ar.count; ++i)
            if (ar.members[i].kind == ARM_COFF_IMPORT) imps[k++] = ar.members[i];
        if (!coff_import_image(img, arena, imps, n, imps[0].machine, err, err_cap)) return false;
        if (list_err[0]) img_warn(img, "%s", list_err);
        return true;
    }
    const ArMember& m = ar.members[idx];
    LoadOptions sub = opts ? *opts : LoadOptions{};
    sub.member = nullptr;
    sub.format = FMT_UNKNOWN;
    const u8* d = data + m.offset;
    bool ok;
    switch (m.kind) {
        case ARM_ELF: ok = elf_load(img, arena, d, m.size, &sub, err, err_cap); break;
        case ARM_MACHO: ok = macho_load(img, arena, d, m.size, &sub, err, err_cap); break;
        case ARM_COFF: ok = coff_obj_load(img, arena, d, m.size, &sub, err, err_cap); break;
        case ARM_COFF_IMPORT: ok = coff_import_image(img, arena, &m, 1, m.machine, err, err_cap); break;
        default:
            snprintf(err, err_cap, "member '%s' is not an object file", m.name);
            return false;
    }
    if (!ok) return false;
    img->member = m.name;
    if (list_err[0]) img_warn(img, "%s", list_err);
    return true;
}
