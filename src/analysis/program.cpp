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
    return (int)x->kind - (int)y->kind;     // entry before export before import at the same address
}

static void build_symbols(Program* p) {
    const Image* img = &p->img;
    const u32 cap = img->import_count + img->export_count + 1;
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
    qsort(p->syms, n, sizeof(Symbol), cmp_symbol);
    p->sym_count = n;
}

// M0: linear sweep over executable segments. Undecodable bytes become 1-byte FLOW_INVALID records.
static void sweep_linear(Program* p) {
    const Image* img = &p->img;
    p->insns = (Insn*)(p->insn_arena.base);
    for (u32 s = 0; s < img->seg_count; ++s) {
        const Segment* seg = &img->segs[s];
        if (!(seg->flags & (SEG_EXEC | SEG_CODE)) || !seg->vsize) continue;
        const Rva end = seg->rva + seg->vsize;
        for (Rva rva = seg->rva; rva < end;) {
            Insn* in = arena_push_array<Insn>(&p->insn_arena, 1);
            if (!in) return;
            const u32 avail = end - rva < 15 ? end - rva : 15;
            x86_decode(img->arch, img->mem + rva, avail, img->base, rva, in);
            rva += in->len;
            ++p->insn_count;
        }
    }
}

bool program_open(Program* p, const wchar_t* path, char* err, u32 err_cap) {
    *p = {};
    const f64 t0 = timer_now();
    utf8_from_wide(p->path, sizeof(p->path), path);
    if (!arena_init(&p->arena, ARENA_RESERVE) || !arena_init(&p->insn_arena, ARENA_RESERVE)) {
        snprintf(err, err_cap, "out of address space");
        program_close(p);
        return false;
    }
    if (!file_map(&p->file, path)) {
        snprintf(err, err_cap, "can't open the file (error %lu)", GetLastError());
        program_close(p);
        return false;
    }
    if (!pe_load(&p->img, &p->arena, p->file.data, p->file.size, err, err_cap)) {
        program_close(p);
        return false;
    }
    build_symbols(p);
    const f64 t1 = timer_now();
    sweep_linear(p);
    const f64 t2 = timer_now();
    p->load_ms = (t1 - t0) * 1000.0;
    p->sweep_ms = (t2 - t1) * 1000.0;
    return true;
}

void program_close(Program* p) {
    image_free(&p->img);
    file_unmap(&p->file);
    arena_free(&p->insn_arena);
    arena_free(&p->arena);
    *p = {};
}

Rva program_rva(const Program* p, u64 va) {
    if (va < p->img.base || va - p->img.base >= p->img.mem_size) return RVA_NONE;
    return (Rva)(va - p->img.base);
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

u32 program_insn_lower_bound(const Program* p, Rva rva) {
    u32 lo = 0, hi = p->insn_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (p->insns[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

const char* program_symbolize(void* user, u64 va) {
    const Program* p = (const Program*)user;
    const Rva rva = program_rva(p, va);
    if (rva == RVA_NONE) return nullptr;
    const Symbol* s = program_symbol_at(p, rva);
    return s ? s->name : nullptr;
}

u32 program_format_insn(const Program* p, Rva rva, char* buf, u32 cap) {
    const Image* img = &p->img;
    if (rva >= img->mem_size) { snprintf(buf, cap, "??"); return 0; }
    const u32 left = img->mem_size - rva;
    return x86_format(img->arch, img->mem + rva, left < 15 ? left : 15, img->base + rva, buf, cap,
                      program_symbolize, (void*)p);
}
