// Cross-program navigation: lazily loaded programs of a project, import -> export links, callers across programs.
#include "db/workspace.h"
#include "db/an_cache.h"
#include "analysis/apihash.h"
#include "analysis/dynimport.h"
#include "core/file.h"
#include "core/sort.h"
#include "fmt/elf.h"
#include "fmt/macho.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_FORWARD_DEPTH = 8;

const char* leaf_of(const char* path) {
    const char* leaf = path;
    for (const char* p = path; *p; ++p)
        if (*p == '/' || *p == '\\') leaf = p + 1;
    return leaf;
}

// Library names match on the leaf, case-insensitively; "foo" also matches "foo.dll" (forwarders omit the extension).
bool same_library(const char* a, const char* b) {
    a = leaf_of(a);
    b = leaf_of(b);
    if (!_stricmp(a, b)) return true;
    const size_t na = strlen(a), nb = strlen(b);
    if (na + 4 == nb && !_strnicmp(a, b, na) && !_stricmp(b + na, ".dll")) return true;
    if (nb + 4 == na && !_strnicmp(a, b, nb) && !_stricmp(a + nb, ".dll")) return true;
    return false;
}

void free_program(WsProgram* w) {
    if (w->owned) {
        if (w->db) db_set_analysis(w->db, nullptr);
        if (w->an) { analysis_free(w->an); free(w->an); }
        if (w->db) { db_free(w->db); free(w->db); }
        if (w->prog) { program_close(w->prog); free(w->prog); }
    }
    hm_free(&w->exports);
    *w = {};
}

}  // namespace

// ---- programs ------------------------------------------------------------------------------------------

static void sync_progs(Workspace* ws) {
    while (ws->progs.count < ws->project.programs.count) vec_push(&ws->progs);
}

bool ws_open(Workspace* ws, const char* project_path, char* err, u32 err_cap) {
    *ws = {};
    if (!project_load(&ws->project, project_path, err, err_cap)) return false;
    sync_progs(ws);
    return true;
}

bool ws_init(Workspace* ws, const char* project_path) {
    *ws = {};
    return project_init(&ws->project, project_path);
}

void ws_free(Workspace* ws) {
    for (u32 i = 0; i < ws->progs.count; ++i) free_program(&ws->progs.data[i]);
    vec_free(&ws->progs);
    vec_free(&ws->links);
    vec_free(&ws->by_target);
    project_free(&ws->project);
    *ws = {};
}

u32 ws_add(Workspace* ws, const char* path, const char* member) {
    u32 existing = WS_NONE;
    const u32 id = project_add(&ws->project, path, &existing, member);
    sync_progs(ws);
    ws->links_ok = false;
    return id != WS_NONE ? id : existing;
}

u32 ws_add_dependencies(Workspace* ws, u32 id, u32 max) {
    char err[256];
    const u32 n = project_add_dependencies(&ws->project, id, max, err, sizeof(err));
    sync_progs(ws);
    if (n) ws->links_ok = false;
    return n;
}

template <class F>
static bool for_each_dyn_lib(const char* lib, F&& fn) {
    if (!lib || !lib[0]) return false;
    const char* sep = strstr(lib, " | ");
    if (!sep) return strcmp(lib, "(process)") != 0 && fn(lib);
    char part[300];
    for (const char* p = lib;;) {
        sep = strstr(p, " | ");
        const size_t n = sep ? (size_t)(sep - p) : strlen(p);
        if (n > 0 && n < sizeof(part)) {
            memcpy(part, p, n);
            part[n] = 0;
            if (strcmp(part, "(process)") != 0 && fn(part)) return true;
        }
        if (!sep) return false;
        p = sep + 3;
    }
}

u32 ws_add_runtime_dependencies(Workspace* ws, u32 id, u32 max) {
    const Analysis* a = id < ws->progs.count ? ws->progs.data[id].an : nullptr;
    if (!a || !a->dynimport_count) return 0;
    char bin[1024];
    ws_paths(ws, id, bin, sizeof(bin), nullptr, 0);
    const char* leaf = leaf_of(bin);
    u32 added = 0;
    for (u32 i = 0; i < a->dynimport_count && added < max; ++i) {
        const char* dlib = a->dynimports[i].lib;
        if (!dlib || !dlib[0]) continue;
        for_each_dyn_lib(dlib, [&](const char* lib) {
            if (added >= max || ws_find_library(ws, lib) != WS_NONE) return false;
            // Next to the program, by the library's leaf name ("user32" is "user32.dll" for LoadLibrary).
            const char* ll = leaf_of(lib);
            const bool ext = strchr(ll, '.') != nullptr;
            char cand[1300];
            snprintf(cand, sizeof(cand), "%.*s%s%s", (int)(leaf - bin), bin, ll, ext ? "" : ".dll");
            wchar_t wc[1300];
            wide_from_utf8(wc, ARRAY_COUNT(wc), cand);
            const DWORD attr = GetFileAttributesW(wc);
            if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) return false;
            u32 existing = WS_NONE;
            const u32 k = project_add(&ws->project, cand, &existing);
            if (k == WS_NONE) return false;
            ++added;
            char err[256];
            added += project_add_dependencies(&ws->project, k, max - added, err, sizeof(err));
            return false;
        });
    }
    sync_progs(ws);
    if (added) ws->links_ok = false;
    return added;
}

const char* ws_name(const Workspace* ws, u32 id) {
    return id < ws->project.programs.count ? strpool_get(&ws->project.pool, ws->project.programs.data[id].name) : "?";
}

void ws_paths(const Workspace* ws, u32 id, char* bin, u32 bin_cap, char* db, u32 db_cap) {
    if (bin) project_program_path(&ws->project, id, bin, bin_cap);
    if (db) project_db_path(&ws->project, id, db, db_cap);
}

u32 ws_find(const Workspace* ws, const char* key) {
    return project_find(&ws->project, key);
}

static void full_path(const char* in, char* out, u32 cap) {
    wchar_t w[1024], full[1024];
    wide_from_utf8(w, ARRAY_COUNT(w), in);
    if (GetFullPathNameW(w, ARRAY_COUNT(full), full, nullptr)) utf8_from_wide(out, cap, full);
    else strncpy_s(out, cap, in, _TRUNCATE);
}

u32 ws_find_file(const Workspace* ws, const char* path, const char* member) {
    char want[1024];
    full_path(path, want, sizeof(want));
    if (!member) member = "";
    for (u32 i = 0; i < ws->project.programs.count; ++i) {
        char p[1024], full[1024];
        project_program_path(&ws->project, i, p, sizeof(p));
        full_path(p, full, sizeof(full));
        if (!_stricmp(full, want) && !strcmp(project_member(&ws->project, i), member)) return i;
    }
    return WS_NONE;
}

void ws_attach(Workspace* ws, u32 id, Program* p, Analysis* a, Database* db) {
    if (id >= ws->progs.count) return;
    WsProgram* w = &ws->progs.data[id];
    if (w->owned || w->prog != p) {
        free_program(w);
        ws->links_ok = false;           // a different image: rebuild links
    }
    if (w->an != a) ws->links_ok = false;  // another generation: its run-time lookups may differ
    w->prog = p;
    w->an = a;
    w->db = db;
    w->owned = false;
    w->tried = w->an_tried = true;
}

void ws_detach(Workspace* ws, u32 id) {
    if (id >= ws->progs.count || ws->progs.data[id].owned) return;
    free_program(&ws->progs.data[id]);
    ws->links_ok = false;
}

Program* ws_program(Workspace* ws, u32 id) {
    if (id >= ws->progs.count) return nullptr;
    WsProgram* w = &ws->progs.data[id];
    if (w->prog || w->tried) return w->prog;
    w->tried = true;
    char bin[1024], dbp[1100];
    ws_paths(ws, id, bin, sizeof(bin), dbp, sizeof(dbp));
    wchar_t wbin[1024];
    wide_from_utf8(wbin, ARRAY_COUNT(wbin), bin);
    LoadOptions lo = {};
    const char* member = project_member(&ws->project, id);
    lo.member = member[0] ? member : nullptr;
    Program* p = (Program*)calloc(1, sizeof(Program));
    Database* db = (Database*)calloc(1, sizeof(Database));
    char err[256];
    if (!p || !db || !program_open(p, wbin, err, sizeof(err), &lo)) {
        snprintf(w->err, sizeof(w->err), "%s", p && db ? err : "out of memory");
        free(p);
        free(db);
        return nullptr;
    }
    db_init(db);
    wchar_t wdb[1100];
    wide_from_utf8(wdb, ARRAY_COUNT(wdb), dbp);
    if (GetFileAttributesW(wdb) != INVALID_FILE_ATTRIBUTES && !db_load(db, p, dbp, err, sizeof(err)))
        snprintf(w->err, sizeof(w->err), "%s", err);         // keep going without the user edits
    db_bind(db, p);
    w->prog = p;
    w->db = db;
    w->owned = true;
    ws_install_hooks(ws, id, db);
    return p;
}

Database* ws_database(Workspace* ws, u32 id) {
    return ws_program(ws, id) ? ws->progs.data[id].db : nullptr;
}

const Analysis* ws_analysis(Workspace* ws, u32 id) {
    if (!ws_program(ws, id)) return nullptr;
    WsProgram* w = &ws->progs.data[id];
    if (w->an || w->an_tried) return w->an;
    w->an_tried = true;
    Analysis* a = (Analysis*)calloc(1, sizeof(Analysis));
    if (!a) return nullptr;
    DbAnalysisOpts o = {};
    db_analysis_options(w->db, &o);
    char dbp[1100];
    ws_paths(ws, id, nullptr, 0, dbp, sizeof(dbp));
    const bool ok = analysis_run_cached(w->prog, a, nullptr, &o.opts, dbp);     // the program's .pgdb cache
    db_analysis_options_free(&o);
    if (!ok) {
        free(a);
        snprintf(w->err, sizeof(w->err), "analysis failed");
        return nullptr;
    }
    w->an = a;
    if (w->owned) db_set_analysis(w->db, a);
    if (a->dynimport_count) ws->links_ok = false;      // its run-time lookups can link now
    return a;
}

u32 ws_save_dirty(Workspace* ws, char* err, u32 err_cap) {
    u32 saved = 0;
    for (u32 i = 0; i < ws->progs.count; ++i) {
        WsProgram* w = &ws->progs.data[i];
        if (!w->owned || !w->db || !w->db->dirty) continue;
        char dbp[1100];
        ws_paths(ws, i, nullptr, 0, dbp, sizeof(dbp));
        if (db_save(w->db, dbp, err, err_cap)) ++saved;
    }
    return saved;
}

// ---- libraries -----------------------------------------------------------------------------------------

u32 image_dependencies(const Image* img, const char** out, u32 max) {
    u32 n = 0;
    auto add = [&](const char* lib) {
        if (!lib || !lib[0] || n >= max) return;
        for (u32 i = 0; i < n; ++i)
            if (!_stricmp(out[i], lib)) return;
        out[n++] = lib;
    };
    if (img->elf)
        for (u32 i = 0; i < img->elf->needed_count; ++i) add(img->elf->needed[i]);
    if (img->macho)
        for (u32 i = 0; i < img->macho->dylib_count; ++i) add(img->macho->dylibs[i].path);
    for (u32 i = 0; i < img->import_count; ++i) add(img->imports[i].dll);
    return n;
}

static bool provides(const Image* img, const char* lib, const char* file) {
    if (same_library(file, lib)) return true;
    if (img->elf && img->elf->soname && same_library(img->elf->soname, lib)) return true;
    if (img->macho && img->macho->id_dylib && same_library(img->macho->id_dylib, lib)) return true;
    return false;
}

u32 ws_find_library(Workspace* ws, const char* lib) {
    if (!lib || !lib[0]) return WS_NONE;
    // File names first (no loading), then sonames / install names of the loaded images.
    for (u32 i = 0; i < ws->project.programs.count; ++i) {
        if (project_member(&ws->project, i)[0]) continue;
        if (same_library(strpool_get(&ws->project.pool, ws->project.programs.data[i].path), lib)) return i;
    }
    for (u32 i = 0; i < ws->project.programs.count; ++i) {
        const Program* p = ws_program(ws, i);
        if (p && provides(&p->img, lib, p->path)) return i;
    }
    return WS_NONE;
}

// ---- exports -------------------------------------------------------------------------------------------

static u32 export_named(Workspace* ws, u32 id, const char* name) {
    Program* p = ws_program(ws, id);
    if (!p || !name || !name[0]) return WS_NONE;
    WsProgram* w = &ws->progs.data[id];
    const Image* img = &p->img;
    if (!w->exports_ok) {
        hm_clear(&w->exports);
        for (u32 i = 0; i < img->export_count; ++i)
            if (img->exports[i].name) hm_put(&w->exports, hash64_str(img->exports[i].name), i);
        w->exports_ok = true;
    }
    u32 e;
    if (hm_get(&w->exports, hash64_str(name), &e) && e < img->export_count && !strcmp(img->exports[e].name, name)) return e;
    for (u32 i = 0; i < img->export_count; ++i)      // hash collision: rare
        if (img->exports[i].name && !strcmp(img->exports[i].name, name)) return i;
    return WS_NONE;
}

static u32 export_ordinal(Workspace* ws, u32 id, u16 ordinal) {
    const Program* p = ws_program(ws, id);
    if (!p) return WS_NONE;
    for (u32 i = 0; i < p->img.export_count; ++i)
        if (p->img.exports[i].ordinal == ordinal) return i;
    return WS_NONE;
}

// Follows forwarders ("OTHER.Func", "OTHER.#7") to an export with an address.
static bool final_export(Workspace* ws, u32 id, u32 e, u32 depth, ProgAddr* out, u32* export_index, bool* forwarded) {
    const Program* p = ws_program(ws, id);
    if (!p || e >= p->img.export_count) return false;
    const Export& x = p->img.exports[e];
    if (!x.forward) {
        if (x.rva == RVA_NONE) return false;
        *out = ProgAddr{ id, x.rva };
        *export_index = e;
        return true;
    }
    if (depth >= MAX_FORWARD_DEPTH) return false;
    const char* dot = strrchr(x.forward, '.');
    if (!dot) return false;
    char lib[300];
    snprintf(lib, sizeof(lib), "%.*s", (int)(dot - x.forward), x.forward);
    const u32 to = ws_find_library(ws, lib);
    if (to == WS_NONE) return false;
    const char* fn = dot + 1;
    const u32 e2 = fn[0] == '#' ? export_ordinal(ws, to, (u16)strtoul(fn + 1, nullptr, 10)) : export_named(ws, to, fn);
    if (e2 == WS_NONE) return false;
    *forwarded = true;
    return final_export(ws, to, e2, depth + 1, out, export_index, forwarded);
}

// The export an import of `id` binds to. ELF imports without a library name try every DT_NEEDED library.
static bool resolve_import(Workspace* ws, u32 id, u32 imp, XLink* link) {
    const Program* p = ws_program(ws, id);
    if (!p || imp >= p->img.import_count) return false;
    const Import& im = p->img.imports[imp];
    const char* libs[256];
    u32 nlibs = 0;
    if (im.dll && im.dll[0]) libs[nlibs++] = im.dll;
    else nlibs = image_dependencies(&p->img, libs, ARRAY_COUNT(libs));
    for (u32 l = 0; l < nlibs; ++l) {
        const u32 to = ws_find_library(ws, libs[l]);
        if (to == WS_NONE || to == id) continue;
        u32 e = WS_NONE;
        u8 kind = XL_NAME;
        if (im.by_ordinal || !im.name) {
            e = export_ordinal(ws, to, im.ordinal);
            kind = XL_ORDINAL;
        } else {
            e = export_named(ws, to, im.name);
            if (e == WS_NONE && im.version) {           // ELF non-default version: "name@VER"
                char v[512];
                snprintf(v, sizeof(v), "%s@%s", im.name, im.version);
                e = export_named(ws, to, v);
            }
        }
        if (e == WS_NONE) continue;
        bool forwarded = false;
        ProgAddr t;
        u32 final_e;
        if (!final_export(ws, to, e, 0, &t, &final_e, &forwarded)) continue;
        *link = XLink{ id, im.iat, imp, t.prog, t.rva, final_e, forwarded ? (u8)XL_FORWARDED : kind, XV_SLOT };
        return true;
    }
    return false;
}

// ---- run-time lookups ----------------------------------------------------------------------------------

// The export a run-time lookup of `id` (Analysis.dynimports[di]) finds: by name / ordinal in its library, by name in
// any other program when the library isn't known (what lazy_importer's module walk does), or by cracking its hash
// against the export names of the other programs.
static bool resolve_dynamic(Workspace* ws, u32 id, const Analysis* a, u32 di, ProgAddr* out, u32* export_index, u8* kind) {
    const DynImport& d = a->dynimports[di];
    if (d.kind == DI_MODULE || (d.flags & DIF_MODULE_HASH)) return false;
    auto finish = [&](u32 to, u32 e) {
        bool forwarded = false;
        return e != WS_NONE && final_export(ws, to, e, 0, out, export_index, &forwarded);
    };
    *kind = d.kind == DI_HASH ? (u8)XL_HASH : (u8)XL_DYNAMIC;
    if (d.name || (d.flags & DIF_ORDINAL)) {
        if (d.lib) {
            return for_each_dyn_lib(d.lib, [&](const char* lib) {
                const u32 to = ws_find_library(ws, lib);
                if (to == WS_NONE || to == id) return false;
                return finish(to, d.name ? export_named(ws, to, d.name) : export_ordinal(ws, to, d.ordinal));
            });
        }
        if (!d.name) return false;
        for (u32 p = 0; p < ws->progs.count; ++p)
            if (p != id && finish(p, export_named(ws, p, d.name))) return true;
        return false;
    }
    if (d.kind != DI_HASH) return false;
    // The program's scheme (FNV-1a when none cracked locally) with the seeds of the hash's function: lazy_importer's
    // basis differs per call site, so the scheme's own seed may belong to another site.
    ApiHashScheme base;
    dynimport_scheme(d, &base);
    if (!base.algo) base = ApiHashScheme{ apihash_algo_find("fnv1a"), 0, FNV1A_BASIS, 0 };
    u64 seeds[33];
    u32 ns = 0;
    seeds[ns++] = base.seed;
    ns += dyn_hash_seeds(a, d.func, seeds + ns, ARRAY_COUNT(seeds) - ns);
    const u8 forms[] = { base.form, 0, AHN_LOWER };
    const bool wide = (d.flags & DIF_WIDE) != 0;
    // gcc compares an FNV-1a hash before its last multiply: `x == H * prime^-1` (the constant times the prime is H)
    const bool fnv = base.algo == apihash_algo_find("fnv1a") && !wide;
    for (u32 p = 0; p < ws->progs.count; ++p) {
        const Program* tp = p != id ? ws_program(ws, p) : nullptr;
        if (!tp) continue;
        const char* mod = leaf_of(tp->path);
        for (u32 e = 0; e < tp->img.export_count; ++e) {
            const char* n = tp->img.exports[e].name;
            if (!n || !n[0]) continue;
            for (u32 s = 0; s < ns; ++s)
                for (u8 f : forms) {
                    const ApiHashScheme sc = { base.algo, f, seeds[s], s ? 0u : base.key };
                    if (apihash_match(&sc, d.hash, wide, n, mod)) return finish(p, e);
                    if (fnv && apihash_match(&sc, (u32)d.hash * FNV1A_PRIME, false, n, mod)) return finish(p, e);
                }
        }
    }
    return false;
}

static void add_dynamic_links(Workspace* ws, u32 id) {
    const Analysis* a = ws->progs.data[id].an;
    if (!a) return;
    for (u32 i = 0; i < a->dynimport_count; ++i) {
        ProgAddr t;
        u32 e;
        u8 kind;
        if (!resolve_dynamic(ws, id, a, i, &t, &e, &kind)) continue;
        const DynImport& d = a->dynimports[i];
        // One link per place a reference can be followed from: the pointer global, the indirect call through the
        // result; the resolving site only when neither was found.
        if (d.slot != RVA_NONE) vec_push(&ws->links, XLink{ id, d.slot, i, t.prog, t.rva, e, kind, XV_GLOBAL });
        if (d.use != RVA_NONE) vec_push(&ws->links, XLink{ id, d.use, i, t.prog, t.rva, e, kind, XV_CALL });
        if (d.slot == RVA_NONE && d.use == RVA_NONE) vec_push(&ws->links, XLink{ id, d.site, i, t.prog, t.rva, e, kind, XV_SITE });
    }
}

// ---- links ---------------------------------------------------------------------------------------------

const XLink* ws_links(Workspace* ws, u32* count) {
    if (!ws->links_ok) {
        ws->links.count = 0;
        for (u32 id = 0; id < ws->progs.count; ++id) {
            const Program* p = ws_program(ws, id);
            if (!p) continue;
            for (u32 i = 0; i < p->img.import_count; ++i) {
                XLink l;
                if (resolve_import(ws, id, i, &l)) vec_push(&ws->links, l);
            }
            add_dynamic_links(ws, id);
        }
        // (from, slot) order: per program the imports aren't sorted by slot. One link per key: an import slot wins
        // over a run-time lookup stored to the same address (radix sort is stable: static links come first).
        XLink* tmp = (XLink*)malloc((size_t)(ws->links.count ? ws->links.count : 1) * sizeof(XLink));
        if (tmp) radix_sort(ws->links.data, tmp, ws->links.count, [](const XLink& l) { return ((u64)l.from << 32) | l.slot; });
        free(tmp);
        u32 nl = 0;
        for (u32 i = 0; i < ws->links.count; ++i) {
            const XLink& l = ws->links.data[i];
            if (nl && ws->links.data[nl - 1].from == l.from && ws->links.data[nl - 1].slot == l.slot) continue;
            ws->links.data[nl++] = l;
        }
        ws->links.count = nl;
        ws->by_target.count = 0;
        for (u32 i = 0; i < ws->links.count; ++i) vec_push(&ws->by_target, i);
        u32* t2 = (u32*)malloc((size_t)(ws->by_target.count ? ws->by_target.count : 1) * sizeof(u32));
        const XLink* L = ws->links.data;
        if (t2) radix_sort(ws->by_target.data, t2, ws->by_target.count, [L](u32 i) { return ((u64)L[i].to << 32) | L[i].target; });
        free(t2);
        ws->links_ok = true;
    }
    if (count) *count = ws->links.count;
    return ws->links.data;
}

const XLink* ws_link_at(Workspace* ws, u32 from, Rva slot) {
    u32 n;
    const XLink* L = ws_links(ws, &n);
    const u64 key = ((u64)from << 32) | slot;
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if ((((u64)L[mid].from << 32) | L[mid].slot) < key) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && L[lo].from == from && L[lo].slot == slot ? &L[lo] : nullptr;
}

bool ws_link_primary(const Workspace* ws, const XLink& l) {
    if (l.via != XV_CALL) return true;
    const Analysis* a = l.from < ws->progs.count ? ws->progs.data[l.from].an : nullptr;
    return !a || l.import >= a->dynimport_count || a->dynimports[l.import].slot == RVA_NONE;
}

u32 ws_links_to(Workspace* ws, ProgAddr t, u32* first) {
    u32 n;
    const XLink* L = ws_links(ws, &n);
    const u32* by = ws->by_target.data;
    const u64 key = ((u64)t.prog << 32) | t.rva;
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if ((((u64)L[by[mid]].to << 32) | L[by[mid]].target) < key) lo = mid + 1;
        else hi = mid;
    }
    u32 c = 0;
    while (lo + c < n && L[by[lo + c]].to == t.prog && L[by[lo + c]].target == t.rva) ++c;
    *first = lo;
    return c;
}

// The import slot behind an address: the slot itself, a j_ thunk (one jmp [slot]), or a call / jmp [slot].
static Rva slot_behind(Workspace* ws, u32 prog, Rva rva) {
    if (ws_link_at(ws, prog, rva)) return rva;
    const Analysis* a = ws_analysis(ws, prog);
    if (!a) return RVA_NONE;
    u32 i = an_insn_at(a, rva);
    const u32 f = an_func_at(a, rva);
    if (f != NONE && a->funcs[f].insn_count == 1) i = a->blocks[a->funcs[f].first_block].first_insn;
    if (i == NONE) return RVA_NONE;
    const Insn& in = a->insns[i];
    if (in.target != RVA_NONE && ws_link_at(ws, prog, in.target)) return in.target;
    // call thunk -> the thunk's slot
    const u32 g = in.target != RVA_NONE ? an_func_at(a, in.target) : NONE;
    if (g != NONE && a->funcs[g].insn_count == 1) {
        const Insn& t = a->insns[a->blocks[a->funcs[g].first_block].first_insn];
        if (t.target != RVA_NONE && ws_link_at(ws, prog, t.target)) return t.target;
    }
    return RVA_NONE;
}

bool ws_resolve(Workspace* ws, u32 prog, Rva rva, ProgAddr* out) {
    const Rva slot = slot_behind(ws, prog, rva);
    const XLink* l = slot != RVA_NONE ? ws_link_at(ws, prog, slot) : nullptr;
    if (!l) return false;
    *out = ProgAddr{ l->to, l->target };
    return true;
}

u32 ws_find_import(Workspace* ws, u32 prog, const char* text) {
    const Program* p = ws_program(ws, prog);
    if (!p || !text || !text[0]) return WS_NONE;
    const Image* img = &p->img;
    const char* bang = strchr(text, '!');
    char lib[300] = {};
    const char* name = text;
    if (bang) {
        snprintf(lib, sizeof(lib), "%.*s", (int)(bang - text), text);
        name = bang + 1;
    }
    const bool by_ord = name[0] == '#';
    const u16 ord = by_ord ? (u16)strtoul(name + 1, nullptr, 10) : 0;
    for (u32 i = 0; i < img->import_count; ++i) {
        const Import& im = img->imports[i];
        if (lib[0] && (!im.dll || !same_library(im.dll, lib))) continue;
        if (by_ord ? ((im.by_ordinal || !im.name) && im.ordinal == ord) : (im.name && !strcmp(im.name, name))) return i;
    }
    // A slot / thunk / call site address.
    const char* hex = text[0] == '0' && (text[1] == 'x' || text[1] == 'X') ? text + 2 : text;
    char* end = nullptr;
    const u64 va = _strtoui64(hex, &end, 16);
    if (!end || end == hex || *end) return WS_NONE;
    const Rva rva = image_rva(img, va);
    if (rva == RVA_NONE) return WS_NONE;
    const Rva slot = slot_behind(ws, prog, rva);
    const Rva want = slot != RVA_NONE ? slot : rva;
    for (u32 i = 0; i < img->import_count; ++i)
        if (img->imports[i].iat == want) return i;
    return WS_NONE;
}

u32 ws_dependencies(Workspace* ws, u32 id, WsDep* out, u32 max) {
    const Program* p = ws_program(ws, id);
    if (!p) return 0;
    const char* libs[256];
    const u32 n = image_dependencies(&p->img, libs, ARRAY_COUNT(libs));
    u32 lc;
    const XLink* L = ws_links(ws, &lc);
    u32 k = 0;
    for (u32 i = 0; i < n && k < max; ++i) {
        WsDep d = { libs[i], ws_find_library(ws, libs[i]), 0, 0, false };
        for (u32 j = 0; j < lc && d.prog != WS_NONE; ++j) {
            if (L[j].from != id) continue;
            if (xlink_dynamic(L[j])) { d.dynamic += L[j].to == d.prog && ws_link_primary(ws, L[j]); continue; }
            const Import& im = p->img.imports[L[j].import];
            d.imports += im.dll && im.dll[0] ? same_library(im.dll, libs[i]) : L[j].to == d.prog;
        }
        out[k++] = d;
    }
    // Libraries only loaded at run time (LoadLibrary / dlopen / GetModuleHandle / GetProcAddress with a module).
    const Analysis* a = id < ws->progs.count ? ws->progs.data[id].an : nullptr;
    for (u32 i = 0; a && i < a->dynimport_count && k < max; ++i) {
        const char* lib = a->dynimports[i].lib;
        if (!lib || strstr(lib, " | ") || (a->dynimports[i].kind == DI_HASH && !(a->dynimports[i].flags & DIF_MODULE_HASH) && !a->dynimports[i].name)) continue;
        bool dup = false;
        for (u32 j = 0; j < k && !dup; ++j) dup = same_library(out[j].lib, lib);
        if (dup) continue;
        WsDep d = { lib, ws_find_library(ws, lib), 0, 0, true };
        for (u32 j = 0; j < lc && d.prog != WS_NONE; ++j)
            d.dynamic += L[j].from == id && xlink_dynamic(L[j]) && L[j].to == d.prog && ws_link_primary(ws, L[j]);
        out[k++] = d;
    }
    return k;
}

// ---- callers -------------------------------------------------------------------------------------------

u32 ws_callers(Workspace* ws, ProgAddr target, ProgCaller* out, u32 max) {
    for (u32 id = 0; id < ws->progs.count; ++id) ws_analysis(ws, id);   // run-time lookups need every analysis
    u32 first;
    const u32 n = ws_links_to(ws, target, &first);
    u32 total = 0;
    // Copy the links first: analysing a program doesn't rebuild links, but keep the loop independent of them.
    XLink links[64];
    const u32 nl = n < ARRAY_COUNT(links) ? n : (u32)ARRAY_COUNT(links);
    for (u32 i = 0; i < nl; ++i) links[i] = ws->links.data[ws->by_target.data[first + i]];
    auto emit = [&](u32 prog, const Xref& x, const Analysis* a, Rva slot, bool thunk, u8 link) {
        if (total < max) {
            const u32 f = an_func_containing(a, x.from);
            out[total] = ProgCaller{ ProgAddr{ prog, x.from }, f != NONE ? a->funcs[f].start : RVA_NONE, slot, x.kind, thunk, link };
        }
        ++total;
    };
    for (u32 i = 0; i < nl; ++i) {
        const XLink& l = links[i];
        const Analysis* a = ws_analysis(ws, l.from);
        if (!a) continue;
        if (l.via == XV_CALL || l.via == XV_SITE) {     // the instruction itself
            emit(l.from, Xref{ l.slot, l.target, (u8)(l.via == XV_CALL ? XREF_CALL : XREF_OFFSET) }, a, l.slot, false, l.kind);
            continue;
        }
        u32 xf;
        const u32 nx = an_xrefs_to(a, l.slot, &xf);
        for (u32 k = 0; k < nx; ++k) {
            const Xref& x = a->xrefs[xf + k];
            const u32 f = an_func_containing(a, x.from);
            const bool thunk = f != NONE && a->funcs[f].insn_count == 1 && a->funcs[f].start == x.from;
            if (!thunk) {
                emit(l.from, x, a, l.slot, false, l.kind);
                continue;
            }
            // j_ thunk: its callers call the import.
            u32 tf;
            const u32 nt = an_xrefs_to(a, x.from, &tf);
            for (u32 t = 0; t < nt; ++t) emit(l.from, a->xrefs[tf + t], a, l.slot, true, l.kind);
        }
    }
    return total;
}

// ---- names / prototypes from the library ---------------------------------------------------------------

const char* ws_export_name(Workspace* ws, ProgAddr t, char* buf, u32 cap) {
    Database* db = ws_database(ws, t.prog);
    if (db)
        if (const char* n = db_user_name(db, t.rva)) return n;
    const Program* p = ws_program(ws, t.prog);
    if (!p) return nullptr;
    for (u32 i = 0; i < p->img.export_count; ++i)
        if (p->img.exports[i].rva == t.rva) {
            if (p->img.exports[i].name) return p->img.exports[i].name;
            snprintf(buf, cap, "ord_%u", p->img.exports[i].ordinal);
            return buf;
        }
    return nullptr;
}

const char* ws_export_proto(Workspace* ws, ProgAddr t) {
    Database* db = ws_database(ws, t.prog);
    if (!db) return nullptr;
    const UserRec* r = db_find(db, UT_PROTO, t.rva);
    return r ? db_str(db, r->v0) : nullptr;
}

static const char* hook_name(void* user, u32 prog, Rva rva, char* buf, u32 cap) {
    Workspace* ws = (Workspace*)user;
    const XLink* l = ws_link_at(ws, prog, rva);
    if (!l || l->via == XV_CALL || l->via == XV_SITE) return nullptr;     // instructions keep their own labels
    Database* db = ws_database(ws, l->to);
    const char* n = db ? db_user_name(db, l->target) : nullptr;     // only user names flow; auto names stay local
    if (!n) return nullptr;
    snprintf(buf, cap, "%s", n);
    return buf;
}

static const char* hook_proto(void* user, u32 prog, Rva rva) {
    Workspace* ws = (Workspace*)user;
    const XLink* l = ws_link_at(ws, prog, rva);
    return l && l->via != XV_CALL && l->via != XV_SITE ? ws_export_proto(ws, ProgAddr{ l->to, l->target }) : nullptr;
}

// Only programs with a table-filling function are analysed for this.
static bool fills_tables(Workspace* ws, u32 id) {
    const Program* p = ws_program(ws, id);
    if (!p) return false;
    WsProgram& w = ws->progs.data[id];
    if (w.tables) return w.tables == 2;
    w.tables = 1;
    for (u32 i = 0; i < p->img.export_count && w.tables == 1; ++i)
        if (dynimport_table_loader(p->img.exports[i].name)) w.tables = 2;
    for (u32 i = 0; i < p->img.import_count && w.tables == 1; ++i)
        if (dynimport_table_loader(p->img.imports[i].name)) w.tables = 2;
    return w.tables == 2;
}

static bool hook_table(void* user, u32 prog, Rva target, u32 off, char* name, u32 cap) {
    Workspace* ws = (Workspace*)user;
    ProgAddr t;
    if (!ws_resolve(ws, prog, target, &t) || t.prog == prog || !fills_tables(ws, t.prog)) return false;
    const Analysis* a = ws_analysis(ws, t.prog);
    const DynImport* m = a ? an_table_member(a, t.rva, off) : nullptr;
    if (m) snprintf(name, cap, "%s", m->name);
    return m != nullptr;
}

void ws_install_hooks(Workspace* ws, u32 id, Database* db) {
    db->xtable = hook_table;
    db->xname = hook_name;
    db->xproto = hook_proto;
    db->xuser = ws;
    db->xprog = id;
    db->xcount = ws->progs.count;
}
