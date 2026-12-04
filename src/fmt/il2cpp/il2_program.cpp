// IL2CPP program integration (il2.h): finds global-metadata.dat next to GameAssembly.dll / libil2cpp.so like a PDB,
// parses it, locates the registrations and adds what it gives as program data: SYM_DEBUG names for method bodies,
// generic method instantiations and metadata-usage globals, and the bodies as analysis seeds (Program.dbg_funcs).
// A metadata file that can't be used (encrypted, unknown version, registrations not found) only adds a warning.
#include "fmt/il2cpp/il2.h"
#include "analysis/program.h"
#include "core/hashmap.h"
#include "core/sort.h"
#include "core/timer.h"
#include "fmt/ldutil.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u64 ARENA_RESERVE = 4ull << 30;

struct Il2Name {
    Rva rva;
    const char* name;
};

void add_warning(Program* p, const char* text) {
    char* w = p->img.warnings;
    const size_t n = strlen(w);
    snprintf(w + n, sizeof(p->img.warnings) - n, "%s%s", n ? "; " : "", text);
}

bool file_exists(const char* utf8) {
    wchar_t w[1024];
    if (!wide_from_utf8(w, ARRAY_COUNT(w), utf8)) return false;
    const DWORD a = GetFileAttributesW(w);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

// Directory of a path (with the trailing separator), "" when it has none.
void dir_of(const char* path, char* out, u32 cap) {
    const char* s = strrchr(path, '\\');
    const char* f = strrchr(path, '/');
    if (!s || (f && f > s)) s = f;
    const u32 n = s ? (u32)(s - path + 1) : 0;
    snprintf(out, cap, "%.*s", (int)n, path);
}

// "<dir><X>_Data" directories (Unity's player data folder next to the executable / GameAssembly.dll).
u32 data_dirs(const char* dir, char out[][1024], u32 max) {
    char pat[1100];
    snprintf(pat, sizeof(pat), "%s*_Data", dir);
    wchar_t w[1100];
    if (!wide_from_utf8(w, ARRAY_COUNT(w), pat)) return 0;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(w, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    u32 n = 0;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        char name[512];
        utf8_from_wide(name, sizeof(name), fd.cFileName);
        snprintf(out[n++], 1024, "%s%s", dir, name);
    } while (n < max && FindNextFileW(h, &fd));
    FindClose(h);
    return n;
}

bool find_metadata(const char* bin_path, char* out, u32 cap) {
    char dir[1024];
    dir_of(bin_path, dir, sizeof(dir));
    char dd[4][1024];
    const u32 n = data_dirs(dir, dd, 4);
    for (u32 i = 0; i < n; ++i) {
        snprintf(out, cap, "%s/il2cpp_data/Metadata/global-metadata.dat", dd[i]);
        if (file_exists(out)) return true;
    }
    static const char* const rel[] = {
        "global-metadata.dat",
        "Data/Managed/Metadata/global-metadata.dat",
        "../Resources/Data/Managed/Metadata/global-metadata.dat",           // macOS .app bundle
        "../../assets/bin/Data/Managed/Metadata/global-metadata.dat",       // Android: lib/<abi>/libil2cpp.so
    };
    for (const char* r : rel) {
        snprintf(out, cap, "%s%s", dir, r);
        if (file_exists(out)) return true;
    }
    return false;
}

// "2021.3.5f1"-style version strings: major.minor.patch + release letter + number (+ a custom-build suffix),
// NUL-terminated. In globalgamemanagers / data.unity3d it is in the SerializedFile header (first 256 bytes).
bool version_at(const u8* p, u64 n, char* out, u32 cap) {
    u64 i = 0;
    u32 dots = 0;
    auto digits = [&]() { const u64 s = i; while (i < n && p[i] >= '0' && p[i] <= '9' && i - s < 5) ++i; return i - s; };
    const u64 major = digits();
    if (!major || major > 4) return false;
    for (; dots < 2; ++dots) {
        if (i >= n || p[i] != '.') return false;
        ++i;
        if (!digits()) return false;
    }
    if (i >= n || !strchr("abfpcx", p[i]) || !p[i]) return false;
    ++i;
    if (!digits()) return false;
    // custom builds append a suffix ("6000.3.26x1-2")
    while (i < n && i < 40 && ((p[i] >= '0' && p[i] <= '9') || (p[i] >= 'a' && p[i] <= 'z') || (p[i] >= 'A' && p[i] <= 'Z') ||
                               p[i] == '-' || p[i] == '_' || p[i] == '.'))
        ++i;
    if (i >= n || p[i] != 0 || i >= cap) return false;
    // plausible majors: 4.x, 5.x, 20xx, 6000+
    const bool ok = (major == 1 && (p[0] == '4' || p[0] == '5')) || (major == 4 && (p[0] == '2' || p[0] == '6'));
    if (!ok) return false;
    memcpy(out, p, i);
    out[i] = 0;
    return true;
}

bool scan_version(const u8* p, u64 n, char* out, u32 cap) {
    for (u64 i = 0; i + 6 < n; ++i) {
        if (p[i] < '2' && p[i] != '4' && p[i] != '5') continue;
        if (i && p[i - 1] >= '0' && p[i - 1] <= '9') continue;
        if (version_at(p + i, n - i, out, cap)) return true;
    }
    return false;
}

bool version_from_file(const char* path, u64 max_scan, char* out, u32 cap) {
    wchar_t w[1100];
    MappedFile f = {};
    if (!wide_from_utf8(w, ARRAY_COUNT(w), path) || !file_map(&f, w)) return false;
    const bool ok = f.data && scan_version(f.data, f.size < max_scan ? f.size : max_scan, out, cap);
    file_unmap(&f);
    return ok;
}

// Unity version: the player data's globalgamemanagers / data.unity3d header, else UnityPlayer.dll's strings.
void detect_unity_version(Il2Info* info, const char* bin_path) {
    char dir[1024], path[1100];
    dir_of(bin_path, dir, sizeof(dir));
    char dd[4][1024];
    const u32 n = data_dirs(dir, dd, 4);
    static const char* const files[] = { "globalgamemanagers", "data.unity3d", "mainData" };
    for (u32 i = 0; i < n; ++i)
        for (const char* f : files) {
            snprintf(path, sizeof(path), "%s/%s", dd[i], f);
            if (version_from_file(path, 256, info->unity_version, sizeof(info->unity_version))) return;   // header only
        }
    snprintf(path, sizeof(path), "%sUnityPlayer.dll", dir);
    version_from_file(path, 256ull << 20, info->unity_version, sizeof(info->unity_version));
}

// Does the image look like an IL2CPP runtime binary (worth searching for a metadata file)?
bool looks_like_il2cpp(const Program* p) {
    const Image* img = &p->img;
    if ((img->format != FMT_PE && img->format != FMT_ELF && img->format != FMT_MACHO) ||
        (img->arch != ARCH_X64 && img->arch != ARCH_X86 && img->arch != ARCH_ARM64 && img->arch != ARCH_ARM32)) return false;
    for (u32 i = 0; i < img->export_count; ++i)
        if (img->exports[i].name && !strncmp(img->exports[i].name, "il2cpp_", 7)) return true;
    for (u32 i = 0; i < img->sym_count; ++i)
        if (img->syms[i].name && !strncmp(img->syms[i].name, "il2cpp_", 7)) return true;
    const char* base = strrchr(p->path, '\\');
    const char* f = strrchr(p->path, '/');
    if (!base || (f && f > base)) base = f;
    base = base ? base + 1 : p->path;
    return !_stricmp(base, "GameAssembly.dll") || !_stricmp(base, "GameAssembly.so") ||
           !_stricmp(base, "GameAssembly.dylib") || !_stricmp(base, "libil2cpp.so");
}

// Adds the names (first per address) as SYM_DEBUG symbols; repeated names at other addresses get _2, _3, ...
void merge_names(Program* p, Vec<Il2Name>* v) {
    if (!v->count) return;
    Il2Name* tmp = (Il2Name*)malloc((size_t)v->count * sizeof(Il2Name));
    if (!tmp) return;
    radix_sort(v->data, tmp, v->count, [](const Il2Name& x) { return x.rva; });     // stable
    free(tmp);
    u32 unique = 0;
    for (u32 i = 0; i < v->count; ++i)
        if (!unique || v->data[unique - 1].rva != v->data[i].rva) v->data[unique++] = v->data[i];
    HashMap seen = {};
    for (u32 i = 0; i < unique; ++i) {
        const u64 h = hash64_str(v->data[i].name);
        u32 n = 0;
        if (hm_get(&seen, h, &n)) {
            char buf[1100];
            snprintf(buf, sizeof(buf), "%s_%u", v->data[i].name, n + 1);
            v->data[i].name = arena_strdup(&p->arena, buf, strlen(buf));
        }
        hm_put(&seen, h, n + 1);
    }
    hm_free(&seen);
    Symbol* syms = arena_push_array<Symbol>(&p->arena, (u64)p->sym_count + unique + 1);
    if (!syms) return;
    u32 a = 0, b = 0, k = 0;
    while (a < p->sym_count || b < unique) {        // SYM_DEBUG sorts after the other kinds at one address
        if (b == unique || (a < p->sym_count && p->syms[a].rva <= v->data[b].rva)) syms[k++] = p->syms[a++];
        else { syms[k] = { v->data[b].rva, SYM_DEBUG, v->data[b].name, v->data[b].name }; ++k; ++b; }
    }
    p->syms = syms;
    p->sym_count = k;
}

void add_seeds(Program* p, const Il2Info* info) {
    Vec<Rva> seeds = {};
    for (u32 i = 0; i < p->dbg_func_count; ++i) vec_push(&seeds, p->dbg_funcs[i]);
    for (u32 i = 0; i < info->meta.method_count; ++i)
        if (info->method_rva[i] != RVA_NONE) vec_push(&seeds, info->method_rva[i]);
    for (u32 i = 0; i < info->generic_fn_count; ++i) vec_push(&seeds, info->generic_fns[i].rva);
    seeds.count = ld_sort_unique(seeds.data, seeds.count);
    Rva* out = seeds.count ? arena_push_array<Rva>(&p->arena, seeds.count) : nullptr;
    if (out) {
        memcpy(out, seeds.data, (size_t)seeds.count * sizeof(Rva));
        p->dbg_funcs = out;
        p->dbg_func_count = seeds.count;
    }
    vec_free(&seeds);
}

void add_names(Program* p, const Il2Info* info) {
    Vec<Il2Name> names = {};
    char buf[1024];
    for (u32 i = 0; i < info->meta.method_count; ++i) {
        if (info->method_rva[i] == RVA_NONE) continue;
        il2_method_name(info, i, buf, sizeof(buf));
        vec_push(&names, Il2Name{ info->method_rva[i], arena_strdup(&p->arena, buf, strlen(buf)) });
    }
    for (u32 i = 0; i < info->generic_fn_count; ++i) {
        il2_generic_name(info, &info->generic_fns[i], buf, sizeof(buf));
        vec_push(&names, Il2Name{ info->generic_fns[i].rva, arena_strdup(&p->arena, buf, strlen(buf)) });
    }
    for (u32 i = 0; i < info->usage_count; ++i) {
        il2_usage_name(info, &info->usages[i], buf, sizeof(buf));
        vec_push(&names, Il2Name{ info->usages[i].slot, arena_strdup(&p->arena, buf, strlen(buf)) });
    }
    merge_names(p, &names);
    vec_free(&names);
}

Il2Info* attach(Program* p, const u8* data, u64 size, char* err, u32 err_cap) {
    Il2Info* info = (Il2Info*)calloc(1, sizeof(Il2Info));
    if (!info) { snprintf(err, err_cap, "out of memory"); return nullptr; }
    if (!arena_init(&info->arena, ARENA_RESERVE)) { free(info); snprintf(err, err_cap, "out of address space"); return nullptr; }
    const f64 t0 = timer_now();
    if (!il2_meta_parse(&info->meta, &info->arena, data, size, err, err_cap)) {
        // Even when metadata is encrypted/unreadable, try partial il2_bin probe via il2cpp_init to report any found registrations.
        u64 cr = 0, mr = 0;
        if (il2_locate_from_init(&p->img, &cr, &mr)) {
            const size_t n = strlen(err);
            snprintf(err + n, err_cap - n, " (partial il2_bin: code_reg=0x%llX, meta_reg=0x%llX)",
                     (unsigned long long)cr, (unsigned long long)mr);
        }
        arena_free(&info->arena);
        free(info);
        return nullptr;
    }
    const f64 t1 = timer_now();
    info->parse_ms = (t1 - t0) * 1000.0;
    const bool ok = il2_locate(info, &p->img);
    info->locate_ms = (timer_now() - t1) * 1000.0;
    if (!ok) {
        snprintf(err, err_cap, "%s", info->warnings[0] ? info->warnings : "IL2CPP registrations not found");
        arena_free(&info->arena);
        free(info);
        return nullptr;
    }
    p->il2 = info;
    add_names(p, info);
    add_seeds(p, info);
    if (info->meta.warnings[0]) {
        char w[300];
        snprintf(w, sizeof(w), "IL2CPP metadata: %s", info->meta.warnings);
        add_warning(p, w);
    }
    if (info->warnings[0]) add_warning(p, info->warnings);
    return info;
}

}  // namespace

bool program_attach_il2cpp_buffer(Program* p, const u8* data, u64 size, char* err, u32 err_cap) {
    if (p->il2) program_detach_il2cpp(p);
    return attach(p, data, size, err, err_cap) != nullptr;
}

void program_attach_il2cpp(Program* p, const char* metadata_path) {
    const bool given = metadata_path && metadata_path[0];
    char path[1100];
    if (given) snprintf(path, sizeof(path), "%s", metadata_path);
    else if (!looks_like_il2cpp(p) || !find_metadata(p->path, path, sizeof(path))) return;
    wchar_t w[1100];
    MappedFile map = {};
    if (!wide_from_utf8(w, ARRAY_COUNT(w), path) || !file_map(&map, w) || !map.data) {
        char msg[1200];
        snprintf(msg, sizeof(msg), "IL2CPP: can't open %s", path);
        add_warning(p, msg);
        file_unmap(&map);
        return;
    }
    char err[300];
    Il2Info* info = attach(p, map.data, map.size, err, sizeof(err));
    if (!info) {
        char msg[400];
        snprintf(msg, sizeof(msg), "IL2CPP: %s (native analysis only)", err);
        add_warning(p, msg);
        file_unmap(&map);
        return;
    }
    info->map = map;
    snprintf(info->path, sizeof(info->path), "%s", path);
    detect_unity_version(info, p->path);
}

void program_detach_il2cpp(Program* p) {
    Il2Info* info = p->il2;
    if (!info) return;
    file_unmap(&info->map);
    arena_free(&info->arena);
    free(info);
    p->il2 = nullptr;
}
