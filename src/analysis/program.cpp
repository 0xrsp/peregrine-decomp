#include "analysis/program.h"
#include "core/timer.h"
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

static void build_symbols(Program* p) {
    const Image* img = &p->img;
    const u32 cap = img->import_count + img->export_count + img->sym_count + 1;
    p->syms = arena_push_array<Symbol>(&p->arena, cap);
    if (!p->syms) return;
    u32 n = 0;
    if (img->entry != RVA_NONE) p->syms[n++] = { img->entry, SYM_ENTRY, "entry" };
    for (u32 i = 0; i < img->export_count; ++i) {
        const Export* e = &img->exports[i];
        if (e->rva == RVA_NONE) continue;
        const char* name = e->name;
        if (!name) {
            char tmp[32];
            const int len = snprintf(tmp, sizeof(tmp), "ord_%u", e->ordinal);
            name = arena_strdup(&p->arena, tmp, (u64)len);
        }
        p->syms[n++] = { e->rva, SYM_EXPORT, name };
    }
    for (u32 i = 0; i < img->import_count; ++i) {
        const Import* im = &img->imports[i];
        const char* name = im->name;
        if (!name || im->by_ordinal) {
            char tmp[300];
            const int len = snprintf(tmp, sizeof(tmp), "%s#%u", im->dll, im->ordinal);
            name = arena_strdup(&p->arena, tmp, (u64)(len < (int)sizeof(tmp) ? len : (int)sizeof(tmp) - 1));
        }
        p->syms[n++] = { im->iat, SYM_IMPORT, name };
    }
    for (u32 i = 0; i < img->sym_count; ++i) {
        const ImgSym* s = &img->syms[i];
        if (s->name && s->name[0] && s->rva != RVA_NONE)
            p->syms[n++] = { s->rva, s->kind == ISYM_IMPORT ? (u8)SYM_IMPORT : (u8)SYM_FILE, s->name };
    }
    qsort(p->syms, n, sizeof(Symbol), cmp_symbol);
    p->sym_count = n;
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
    if (!image_load(&p->img, &p->arena, p->file.data, p->file.size, opts, err, err_cap)) {
        program_close(p);
        return false;
    }
    build_symbols(p);
    if (!opts || !opts->no_debug_info) {
        char pdb_err[256];
        program_attach_pdb(p, nullptr, pdb_err, sizeof(pdb_err));
    }
    char dw_err[256];
    program_attach_dwarf(p, !opts || !opts->no_debug_info, true, dw_err, sizeof(dw_err));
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
    char dw_err[256];
    program_attach_dwarf(p, !opts || !opts->no_debug_info, false, dw_err, sizeof(dw_err));
    p->load_ms = (timer_now() - t0) * 1000.0;
    return true;
}

void program_close(Program* p) {
    program_detach_dwarf(p);
    program_detach_pdb(p);
    image_free(&p->img);
    file_unmap(&p->file);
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
    return nullptr;
}
