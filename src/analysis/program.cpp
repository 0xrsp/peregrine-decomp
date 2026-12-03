#include "analysis/program.h"
#include "analysis/aot.h"
#include "fmt/il2cpp/il2.h"
#include "core/timer.h"
#include "demangle/demangle.h"
#include "fmt/ct.h"
#include "fmt/macho.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static constexpr u64 ARENA_RESERVE = 16 * GiB;     // address space only; committed as used

static int cmp_symbol(const void* a, const void* b) {
    const Symbol* x = (const Symbol*)a;
    const Symbol* y = (const Symbol*)b;
    if (x->rva != y->rva) return x->rva < y->rva ? -1 : 1;
    return (int)x->kind - (int)y->kind;
}

// Containers of the opened bytes (whole-file container, else payloads of a native program). A whole-file container
// opened without --member (a zip / MSIX showing its first program) keeps the container as its payload.
static void find_payloads(Program* p, const LoadOptions* opts) {
    const bool outer = !(opts && opts->member && opts->member[0]) && p->file.data &&
                       container_detect(p->file.data, p->file.size) != CT_NONE;
    const u8* d = p->img.file && !outer ? p->img.file : p->file.data;
    const u64 n = p->img.file && !outer ? p->img.file_size : p->file.size;
    if (!d || !n) return;
    ContainerList tmp[8];
    char err[160];
    u32 count = 0;
    if (container_detect(d, n) != CT_NONE) count = container_list(d, n, &p->arena, &tmp[0], err, sizeof(err)) ? 1 : 0;
    else if (p->img.layout == LAYOUT_REAL) count = ct_probe_payloads(d, n, &p->img, &p->arena, tmp, ARRAY_COUNT(tmp));
    if (!count) return;
    p->payloads = arena_push_array<ContainerList>(&p->arena, count);
    if (!p->payloads) return;
    memcpy(p->payloads, tmp, count * sizeof(ContainerList));
    p->payload_count = count;
}

static const char* demangle_display(Program* p, const char* name, bool windows, char* buf, u32 cap) {
    if (!name || !name[0]) return name;
    const DemangleKind k = demangle_kind(name);
    if (k == DEM_NONE || (k == DEM_MSVC_C && !windows)) return name;
    if (!demangle(name, buf, cap, DEM_NAME_ONLY | DEM_TRUNCATE) || !buf[0]) return name;
    if (!strcmp(buf, name)) return name;
    const char* d = arena_strdup(&p->arena, buf, strlen(buf));
    return d ? d : name;
}

static void build_symbols(Program* p) {
    Image* img = &p->img;
    // x86 C decorations (_f@8) only mean something in Windows binaries; elsewhere '@' is a symbol version.
    const Format f = img->format;
    const bool windows = f == FMT_PE || f == FMT_COFF_OBJ || f == FMT_TE;
    char buf[1024];
    for (u32 i = 0; i < img->export_count; ++i) {
        Export* e = &img->exports[i];
        if (!e->display && e->name) e->display = demangle_display(p, e->name, windows, buf, sizeof(buf));
    }
    for (u32 i = 0; i < img->import_count; ++i) {
        Import* im = &img->imports[i];
        if (!im->display && im->name && !im->by_ordinal)
            im->display = demangle_display(p, im->name, windows, buf, sizeof(buf));
    }
    const u32 cap = img->import_count + img->export_count + img->sym_count + 1;
    p->syms = arena_push_array<Symbol>(&p->arena, cap);
    if (!p->syms) {
        demangle_thread_release();
        return;
    }
    u32 n = 0;
    if (img->entry != RVA_NONE) p->syms[n++] = { img->entry, SYM_ENTRY, "entry" };
    for (u32 i = 0; i < img->export_count; ++i) {
        const Export* e = &img->exports[i];
        if (e->rva == RVA_NONE) continue;
        const char* name = e->name;
        const char* display = e->display;
        if (!name) {
            char tmp[32];
            const int len = snprintf(tmp, sizeof(tmp), "ord_%u", e->ordinal);
            name = arena_strdup(&p->arena, tmp, (u64)len);
            display = name;
        }
        p->syms[n++] = { e->rva, SYM_EXPORT, name, display };
    }
    for (u32 i = 0; i < img->import_count; ++i) {
        const Import* im = &img->imports[i];
        const char* name = im->name;
        const char* display = im->display;
        if (!name || im->by_ordinal) {
            char tmp[300];
            const int len = snprintf(tmp, sizeof(tmp), "%s#%u", im->dll, im->ordinal);
            name = arena_strdup(&p->arena, tmp, (u64)(len < (int)sizeof(tmp) ? len : (int)sizeof(tmp) - 1));
            display = name;
        }
        p->syms[n++] = { im->iat, SYM_IMPORT, name, display };
    }
    for (u32 i = 0; i < img->sym_count; ++i) {
        const ImgSym* s = &img->syms[i];
        if (s->name && s->name[0] && s->rva != RVA_NONE)
            p->syms[n++] = { s->rva, s->kind == ISYM_IMPORT ? (u8)SYM_IMPORT : (u8)SYM_FILE, s->name, s->display };
    }
    qsort(p->syms, n, sizeof(Symbol), cmp_symbol);
    p->sym_count = n;
    program_demangle_symbols(p);
}

void program_demangle_symbols(Program* p) {
    // x86 C decorations (_f@8) only mean something in Windows binaries; elsewhere '@' is a symbol version.
    const Format f = p->img.format;
    const bool windows = f == FMT_PE || f == FMT_COFF_OBJ || f == FMT_TE;
    char buf[1024];
    for (u32 i = 0; i < p->img.export_count; ++i) {
        Export* e = &p->img.exports[i];
        if (!e->display && e->name) e->display = demangle_display(p, e->name, windows, buf, sizeof(buf));
    }
    for (u32 i = 0; i < p->img.import_count; ++i) {
        Import* im = &p->img.imports[i];
        if (!im->display && im->name && !im->by_ordinal)
            im->display = demangle_display(p, im->name, windows, buf, sizeof(buf));
    }
    for (u32 i = 0; i < p->sym_count; ++i) {
        Symbol* s = &p->syms[i];
        if (s->display) continue;
        s->display = demangle_display(p, s->name, windows, buf, sizeof(buf));
    }
    demangle_thread_release();      // program loads run on short-lived worker threads
}

static bool valid_cache_suffix(const char* s, u32 cap) {
    if (!s || s[0] != '.' || !s[1]) return false;
    bool nul = false;
    for (u32 i = 0; i < cap; ++i) {
        const unsigned char c = (unsigned char)s[i];
        if (!c) { nul = true; break; }
        if (c < 0x20 || c == '/' || c == '\\' || c == ':') return false;
        if (c == '.' && i + 1 < cap && s[i + 1] == '.') return false;
    }
    return nul;
}

// Split dyld shared cache: maps the sub-caches / .symbols file next to the main file and hands them to the loader.
static bool map_cache_subfiles(Program* p, const wchar_t* path, const LoadOptions* opts, LoadOptions* out) {
    char suffix[64][32];
    u32 n = macho_cache_subfile_suffixes(p->file.data, p->file.size, suffix, 64);
    if (!n) return false;
    if (n > ARRAY_COUNT(suffix)) n = ARRAY_COUNT(suffix);
    p->subfiles = arena_push_array<MappedFile>(&p->arena, n);
    const u8** data = arena_push_array<const u8*>(&p->arena, n);
    u64* sizes = arena_push_array<u64>(&p->arena, n);
    if (!p->subfiles || !data || !sizes) return false;
    u32 seen[64];
    u32 nseen = 0;
    for (u32 i = 0; i < n; ++i) {
        if (!valid_cache_suffix(suffix[i], (u32)sizeof(suffix[i]))) continue;
        bool dup = false;
        for (u32 j = 0; j < nseen; ++j)
            if (!strcmp(suffix[i], suffix[seen[j]])) { dup = true; break; }
        if (dup) continue;
        seen[nseen++] = i;
        wchar_t w[1100], ws[64];
        if (!wide_from_utf8(ws, ARRAY_COUNT(ws), suffix[i])) continue;
        if (swprintf(w, ARRAY_COUNT(w), L"%ls%ls", path, ws) < 0) continue;
        if (!file_map(&p->subfiles[p->subfile_count], w)) continue;
        data[p->subfile_count] = p->subfiles[p->subfile_count].data;
        sizes[p->subfile_count] = p->subfiles[p->subfile_count].size;
        ++p->subfile_count;
    }
    if (opts) *out = *opts;
    out->subfiles = data;
    out->subfile_sizes = sizes;
    out->subfile_count = p->subfile_count;
    return true;
}

bool program_open(Program* p, const wchar_t* path, char* err, u32 err_cap, const LoadOptions* opts) {
    *p = {};
    const f64 t0 = timer_now();
    utf8_from_wide(p->path, sizeof(p->path), path);
    if (!arena_init(&p->arena, ARENA_RESERVE)) {
        snprintf(err, err_cap, "out of address space");
        return false;
    }
    if (!file_map(&p->file, path)) {
        snprintf(err, err_cap, "can't open the file (error %lu)", GetLastError());
        program_close(p);
        return false;
    }
    LoadOptions sub = {};
    if (map_cache_subfiles(p, path, opts, &sub)) opts = &sub;
    if (!image_load(&p->img, &p->arena, p->file.data, p->file.size, opts, err, err_cap)) {
        program_close(p);
        return false;
    }
    build_symbols(p);
    find_payloads(p, opts);
    if (!opts || (!opts->no_debug_info && !opts->no_pdb)) {
        char pdb_err[256];
        wchar_t wpdb[1024];
        const bool given = opts && opts->pdb_path && opts->pdb_path[0] && wide_from_utf8(wpdb, 1024, opts->pdb_path);
        if (!program_attach_pdb(p, given ? wpdb : nullptr, pdb_err, sizeof(pdb_err)) && given)
            snprintf(p->img.warnings + strlen(p->img.warnings), sizeof(p->img.warnings) - strlen(p->img.warnings),
                     "%s--pdb: %s", p->img.warnings[0] ? "; " : "", pdb_err);
    }
    char dw_err[256];
    program_attach_dwarf(p, !opts || !opts->no_debug_info, true, dw_err, sizeof(dw_err));
    program_attach_il2cpp(p, opts ? opts->il2cpp_metadata : nullptr);     // after DWARF: extends its seeds
    program_attach_aot(p);
    p->load_ms = (timer_now() - t0) * 1000.0;
    return true;
}

bool program_open_buffer(Program* p, const u8* data, u64 size, const char* name, char* err, u32 err_cap,
                         const LoadOptions* opts) {
    *p = {};
    const f64 t0 = timer_now();
    strncpy_s(p->path, name, _TRUNCATE);
    if (!arena_init(&p->arena, ARENA_RESERVE)) {
        snprintf(err, err_cap, "out of address space");
        return false;
    }
    p->file.data = data;
    p->file.size = size;
    if (!image_load(&p->img, &p->arena, data, size, opts, err, err_cap)) {
        program_close(p);
        return false;
    }
    build_symbols(p);
    find_payloads(p, opts);
    char dw_err[256];
    program_attach_dwarf(p, !opts || !opts->no_debug_info, false, dw_err, sizeof(dw_err));
    program_attach_aot(p);
    p->load_ms = (timer_now() - t0) * 1000.0;
    return true;
}

void program_close(Program* p) {
    program_detach_il2cpp(p);
    program_detach_aot(p);
    program_detach_dwarf(p);
    program_detach_pdb(p);
    image_free(&p->img);
    file_unmap(&p->file);
    for (u32 i = 0; i < p->subfile_count; ++i) file_unmap(&p->subfiles[i]);
    arena_free(&p->arena);
    *p = {};
}

const Symbol* program_symbol_at(const Program* p, Rva rva) {
    u32 lo = 0, hi = p->sym_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (p->syms[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < p->sym_count && p->syms[lo].rva == rva ? &p->syms[lo] : nullptr;
}

const Symbol* program_symbol_named(const Program* p, const char* name) {
    for (u32 i = 0; i < p->sym_count; ++i)
        if (!strcmp(p->syms[i].name, name)) return &p->syms[i];
    for (u32 i = 0; i < p->sym_count; ++i)
        if (p->syms[i].display != p->syms[i].name && !strcmp(p->syms[i].display, name)) return &p->syms[i];
    return nullptr;
}
