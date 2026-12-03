// Zip-based Python packagings (docs/MANAGED.md §3.8): zipapp / .pyz ("#!" line + zip: CT_ZIP, subkind zipapp) and
// cx_Freeze (CT_CX_FREEZE: library zip appended to the exe, or lib/library.zip next to it, recognised by
// __startup__ / BUILD_CONSTANTS / __main__<name> modules). The members are listed and extracted by the generic zip
// code (fmt/container.cpp); this file finds the zips and describes them in the manifest.
#include "fmt/python/wrap.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include "core/file.h"
#include <stdio.h>
#include <string.h>

static u16 rd16(const u8* p) { u16 v; memcpy(&v, p, 2); return v; }
static u32 rd32(const u8* p) { u32 v; memcpy(&v, p, 4); return v; }

// End of central directory near the end of [d, d + n): its position and the zip's offset 0 (base).
static bool zip_base(const u8* d, u64 n, u64* base) {
    if (n < 22) return false;
    const u64 lowest = n > 65557 ? n - 65557 : 0;
    for (u64 p = n - 22 + 1; p-- > lowest;) {
        if (d[p] != 'P' || d[p + 1] != 'K' || d[p + 2] != 5 || d[p + 3] != 6) continue;
        const u64 cd_size = rd32(d + p + 12), cd_off = rd32(d + p + 16);
        if (cd_size == 0xFFFFFFFF || cd_off == 0xFFFFFFFF) {            // zip64: offsets are taken as absolute
            *base = 0;
            return true;
        }
        if (cd_size > p || cd_off > p - cd_size) continue;
        *base = p - cd_size - cd_off;
        return true;
    }
    return false;
}

static bool ends_with(const char* s, const char* suffix) {
    const u64 n = strlen(s), k = strlen(suffix);
    return n >= k && !_stricmp(s + n - k, suffix);
}

// ---- zipapp ----

namespace {
struct ZipappState {
    PyiWrapInfo info;
    const char* shebang;
};
}  // namespace

// Length of the "#!" line including its newline (0 when there is none).
static u64 shebang_len(const u8* d, u64 n) {
    if (n < 4 || d[0] != '#' || d[1] != '!') return 0;
    for (u64 i = 2; i < n && i < 1024; ++i)
        if (d[i] == '\n') return i + 1;
    return 0;
}

static bool zipapp_detect(const u8* d, u64 n) {
    const u64 s = shebang_len(d, n);
    if (!s || n - s < 22 || memcmp(d + s, "PK\x03\x04", 4)) return false;
    u64 base;
    return zip_base(d, n, &base);
}

static bool zipapp_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    u64 base = 0;
    const u64 s = shebang_len(d, n);
    if (!zip_base(d, n, &base) || base > n) { snprintf(err, err_cap, "zipapp: no zip directory"); return false; }
    if (!zip_list(d + base, n - base, arena, out, err, err_cap)) return false;
    ZipappState* st = arena_push_array<ZipappState>(arena, 1);
    if (!st) { snprintf(err, err_cap, "out of memory"); return false; }
    st->info.wrap = PYW_ZIPAPP;
    u64 sl = s;
    while (sl > 2 && (d[sl - 1] == '\n' || d[sl - 1] == '\r')) --sl;
    st->shebang = arena_strdup(arena, (const char*)d + 2, sl > 2 ? sl - 2 : 0);
    out->subkind = CTS_PYZ;
    out->user = st;
    return true;
}

static const CtFormatDesc s_ct_zipapp = { CT_ZIP, "zipapp", CTW_FILE, false, zipapp_detect, nullptr, zipapp_list, zip_extract };
CT_REGISTER(s_ct_zipapp);

// ---- cx_Freeze ----

namespace {
struct CxfState {
    PyiWrapInfo info;
};
}  // namespace

static bool cxf_names(const ContainerList* l) {
    for (u32 i = 0; i < l->count; ++i) {
        const char* p = l->entries[i].path;
        if (!p) continue;
        if (!strcmp(p, "__startup__.pyc") || !strcmp(p, "BUILD_CONSTANTS.pyc") || !strcmp(p, "cx_Freeze__init__.pyc") ||
            (!strchr(p, '/') && !strncmp(p, "__main__", 8) && strlen(p) > 12 && ends_with(p, ".pyc")))
            return true;
    }
    return false;
}

// A zip whose directory is in the overlay; offset 0 may be the file start (absolute offsets) or the zip's start.
// cxf_list rejects zips without cx_Freeze's startup modules.
static bool cxf_probe(CtProbeIn* in, CtSpan* out) {
    if (in->overlay_off >= in->size) return false;
    const u64 ends[2] = { ct_pe_signed_end(in->file, in->size), in->size };
    for (u32 i = 0; i < 2; ++i) {
        const u64 end = ends[i];
        if (i && end == ends[0]) continue;
        if (end <= in->overlay_off) continue;
        u64 base;
        if (zip_base(in->file, end, &base) && base < end) {
            out->data = in->file + base;
            out->size = end - base;
            return true;
        }
    }
    return false;
}

static bool cxf_list(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap) {
    if (!zip_list(d, n, arena, out, err, err_cap)) return false;
    if (!cxf_names(out)) { snprintf(err, err_cap, "cx_Freeze: no startup modules"); return false; }
    CxfState* st = arena_push_array<CxfState>(arena, 1);
    if (!st) { snprintf(err, err_cap, "out of memory"); return false; }
    st->info.wrap = PYW_CX_FREEZE;
    // The Python version from the first .pyc's header.
    for (u32 i = 0; i < out->count && !st->info.py.major; ++i) {
        if (!ends_with(out->entries[i].path, ".pyc")) continue;
        const u8* p;
        u64 pn;
        char e[64];
        if (zip_extract(out, i, arena, 16, &p, &pn, e, sizeof(e)) && pn >= 4 && pyi_ver_of_magic(rd16(p), &st->info.py))
            st->info.py_source = "pyc magic";
    }
    char v[16];
    snprintf(out->version, sizeof(out->version), "(Python %s)", pyi_ver_text(st->info.py, v, sizeof(v)));
    out->user = st;
    return true;
}

static const CtFormatDesc s_ct_cxfreeze = { CT_CX_FREEZE, "cx_Freeze", CTW_OVERLAY, false, nullptr, cxf_probe, cxf_list, zip_extract };
CT_REGISTER(s_ct_cxfreeze);

// ---- manifest ----

// "name 1.2" for dist-info METADATA members of a zip listing.
static void list_packages(const ContainerList* z, MfDoc* doc, u32 sec) {
    u32 pk = MF_NONE;
    for (u32 k = 0; k < z->count; ++k) {
        char name[64], ver[64];
        const char* p = z->entries[k].path;
        if (!p || !pyi_dist_info(p, name, sizeof(name), ver, sizeof(ver))) continue;
        if (!ends_with(p, "/METADATA") && !ends_with(p, "/PKG-INFO")) continue;
        if (pk == MF_NONE) pk = mf_list(doc, sec, "packages (dist-info)");
        mf_itemf(doc, pk, "%s %s", name, ver);
    }
}

// cx_Freeze entry modules: __main__<name>.pyc (cx_Freeze >= 6: also __init__<name>.pyc), BUILD_CONSTANTS.
static void cxf_entries(const ContainerList* z, MfDoc* doc, u32 sec) {
    u32 li = MF_NONE;
    for (u32 k = 0; k < z->count; ++k) {
        const char* p = z->entries[k].path;
        if (!p || strchr(p, '/') || !ends_with(p, ".pyc")) continue;
        if (strncmp(p, "__main__", 8) && strncmp(p, "__init__", 8) && strcmp(p, "__startup__.pyc") && strcmp(p, "BUILD_CONSTANTS.pyc"))
            continue;
        if (!strcmp(p, "__init__.pyc") || !strcmp(p, "__main__.pyc")) continue;
        if (li == MF_NONE) li = mf_list(doc, sec, "startup modules");
        mf_item(doc, li, p);
        if (!strncmp(p, "__main__", 8) && strlen(p) > 12) mf_kvf(doc, sec, "entry script", "%.*s", (int)(strlen(p) - 12), p + 8);
    }
}

static bool has_bytes(const u8* d, u64 n, const char* s) {
    const u64 k = strlen(s);
    for (u64 i = 0; i + k <= n; ++i)
        if (d[i] == (u8)s[0] && !memcmp(d + i, s, k)) return true;
    return false;
}

static bool man_zip_python(const MfSource* s, MfDoc* doc) {
    bool any = false;
    for (u32 i = 0; i < s->payload_count; ++i) {
        const ContainerList& l = s->payloads[i];
        const PyiWrapInfo* w = (const PyiWrapInfo*)l.user;
        // A zip with __main__ inside a native program is a library zip (py2exe), not a zipapp.
        const bool native = s->img && (s->img->format == FMT_PE || s->img->format == FMT_ELF || s->img->format == FMT_MACHO);
        if (l.kind == CT_ZIP && l.subkind == CTS_PYZ && ((w && w->wrap == PYW_ZIPAPP) || !native)) {
            const u32 sec = mf_section_get(doc, MF_ROOT, "Python");
            mf_kv(doc, sec, "packer", "zipapp");
            if (w && w->wrap == PYW_ZIPAPP) mf_kv(doc, sec, "interpreter", ((const ZipappState*)w)->shebang);
            for (u32 k = 0; k < l.count; ++k)
                if (l.entries[k].path && (!strcmp(l.entries[k].path, "__main__.py") || !strcmp(l.entries[k].path, "__main__.pyc")))
                    mf_kv(doc, sec, "entry", l.entries[k].path);
            list_packages(&l, doc, sec);
            any = true;
        } else if (l.kind == CT_CX_FREEZE && w) {
            const u32 sec = mf_section_get(doc, MF_ROOT, "Python");
            char v[16];
            mf_kv(doc, sec, "packer", "cx_Freeze");
            mf_kvf(doc, sec, "Python version", "%s (%s)", pyi_ver_text(w->py, v, sizeof(v)), w->py_source ? w->py_source : "?");
            mf_kv(doc, sec, "library", "zip appended to the executable");
            cxf_entries(&l, doc, sec);
            list_packages(&l, doc, sec);
            any = true;
        }
    }
    if (any || !s->img || s->img->format != FMT_PE || !s->img->file) return any;
    // A cx_Freeze stub without a payload: the library is lib/library.zip next to it (cx_Freeze >= 6).
    const u64 scan = s->img->file_size < 4 * MiB ? s->img->file_size : 4 * MiB;
    if (!has_bytes(s->img->file, scan, "BUILD_CONSTANTS") || !has_bytes(s->img->file, scan, "__startup__")) return false;
    const u32 sec = mf_section_get(doc, MF_ROOT, "Python");
    mf_kv(doc, sec, "packer", "cx_Freeze");
    PyiVer v = {};
    char vt[16];
    if (pyi_ver_of_imports(s->img, &v) || pyi_scan_libname(s->img->file, scan, &v)) mf_kv(doc, sec, "Python version", pyi_ver_text(v, vt, sizeof(vt)));
    if (!s->path) return true;
    // lib/library.zip (cx_Freeze 6+) or library.zip (older) in the executable's directory.
    static const char* const rel[] = { "lib/library.zip", "library.zip" };
    const char* slash = nullptr;
    for (const char* p = s->path; *p; ++p)
        if (*p == '/' || *p == '\\') slash = p;
    for (const char* r : rel) {
        char path[1024];
        snprintf(path, sizeof(path), "%.*s%s", slash ? (int)(slash - s->path + 1) : 0, s->path, r);
        wchar_t w[1024];
        MappedFile f = {};
        if (!wide_from_utf8(w, 1024, path) || !file_map(&f, w)) continue;
        ContainerList z;
        char err[128];
        if (zip_list(f.data, f.size, s->arena, &z, err, sizeof(err))) {
            mf_kvf(doc, sec, "library", "%s (next to the executable, %u members)", r, z.count);
            cxf_entries(&z, doc, sec);
            list_packages(&z, doc, sec);
        }
        file_unmap(&f);                         // listing strings were copied into the arena
        return true;
    }
    mf_kv(doc, sec, "library", "lib/library.zip (not found next to the executable)");
    return true;
}
static const MfManifestProvider s_mf_zip_python = { "Python zip packagings", 150, man_zip_python };
MF_MANIFEST_REGISTER(s_mf_zip_python);
