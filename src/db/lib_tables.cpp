#include "db/lib_tables.h"
#include "analysis/analysis.h"
#include "analysis/dynimport.h"
#include "core/arena.h"
#include "core/file.h"
#include "core/vec.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct LibMember {                      // one entry of a table, per export returning it
    const char* getter;                 // export name, null: by ordinal
    const char* name;
    u32 off;
    u16 ordinal;
};

struct LibTables {                      // one DLL looked at
    const char* path;
    u32 first, count;                   // s_members
};

}  // namespace

static SRWLOCK s_lock = SRWLOCK_INIT;   // held while a DLL is analysed: others asking for tables wait, nobody else
static Arena s_arena;
static Vec<LibTables> s_libs;
static Vec<LibMember> s_members;

static bool loads_tables(const Image* img) {
    for (u32 i = 0; i < img->export_count; ++i)
        if (dynimport_table_loader(img->exports[i].name)) return true;
    for (u32 i = 0; i < img->import_count; ++i)
        if (dynimport_table_loader(img->imports[i].name)) return true;
    return false;
}

// The imports and exports alone: most DLLs end here.
static bool worth_analysing(const wchar_t* path) {
    MappedFile f = {};
    if (!file_map(&f, path)) return false;
    Arena arena = {};
    Image img = {};
    char err[256];
    bool ok = arena_init(&arena, 4 * GiB) && image_detect(f.data, f.size) == FMT_PE && image_load(&img, &arena, f.data, f.size, nullptr, err, sizeof(err));
    if (ok) {
        ok = loads_tables(&img);
        image_free(&img);
    }
    if (arena.base) arena_free(&arena);
    file_unmap(&f);
    return ok;
}

static const char* keep(const char* s) { return s ? arena_strdup(&s_arena, s, strlen(s)) : nullptr; }

static void read_tables(const wchar_t* path) {
    Program* p = (Program*)calloc(1, sizeof(Program));
    Analysis* a = (Analysis*)calloc(1, sizeof(Analysis));
    LoadOptions opts = {};
    opts.no_debug_info = true;
    char err[256];
    if (p && a && program_open(p, path, err, sizeof(err), &opts)) {
        if (analysis_run(p, a, nullptr)) {
            const u32 ps = p->img.arch == ARCH_X64 ? 8 : 4;
            for (u32 i = 0; i < a->dynimport_count; ++i) {
                const DynImport& t = a->dynimports[i];
                if (t.kind != DI_TABLE || t.use == RVA_NONE) continue;
                for (u32 e = 0; e < p->img.export_count; ++e) {
                    const Export& x = p->img.exports[e];
                    if (x.rva != t.use) continue;
                    const char* getter = keep(x.name);
                    for (u32 k = 0; k < t.hash; ++k)
                        if (const DynImport* m = an_table_member(a, t.use, k * ps))
                            if (m->name) vec_push(&s_members, LibMember{ getter, keep(m->name), k * ps, x.ordinal });
                }
            }
            analysis_free(a);
        }
        program_close(p);
    }
    free(a);
    free(p);
}

static const LibTables* lib_for(const char* path) {
    for (u32 i = 0; i < s_libs.count; ++i)
        if (!_stricmp(s_libs.data[i].path, path)) return &s_libs.data[i];
    if (!s_arena.base && !arena_init(&s_arena, 1 * GiB)) return nullptr;
    const u32 first = s_members.count;
    wchar_t w[1200];
    wide_from_utf8(w, ARRAY_COUNT(w), path);
    if (worth_analysing(w)) read_tables(w);
    if (!vec_push(&s_libs, LibTables{ keep(path), first, s_members.count - first })) return nullptr;
    return &s_libs.data[s_libs.count - 1];
}

bool lib_table_member(const Program* p, Rva slot, u32 off, char* name, u32 cap) {
    if (!p || p->img.format != FMT_PE || slot == RVA_NONE) return false;
    const Import* im = nullptr;
    for (u32 i = 0; i < p->img.import_count && !im; ++i)
        if (p->img.imports[i].iat == slot) im = &p->img.imports[i];
    if (!im || !im->dll || !im->dll[0] || strpbrk(im->dll, "/\\:")) return false;      // a file name, never a path
    const char* base = p->path;
    for (const char* s = p->path; *s; ++s)
        if (*s == '/' || *s == '\\') base = s + 1;
    char path[1200];
    const int n = snprintf(path, sizeof(path), "%.*s%s", (int)(base - p->path), p->path, im->dll);
    if (n <= 0 || n >= (int)sizeof(path)) return false;
    AcquireSRWLockExclusive(&s_lock);
    bool found = false;
    const LibTables* l = lib_for(path);
    for (u32 i = 0; l && i < l->count && !found; ++i) {
        const LibMember& m = s_members.data[l->first + i];
        if (m.off != off || !m.name) continue;
        if (im->by_ordinal || !im->name ? m.ordinal != im->ordinal : !m.getter || strcmp(m.getter, im->name)) continue;
        snprintf(name, cap, "%s", m.name);
        found = true;
    }
    ReleaseSRWLockExclusive(&s_lock);
    return found;
}
