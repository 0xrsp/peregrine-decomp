// Program integration: load the image's matching PDB and turn its procedures / publics / data into program symbols
// (SYM_PDB) plus analysis seeds (procedure starts, function publics) and known never-returning procedures.
#include "analysis/program.h"
#include "core/sort.h"
#include "dbg/pdb/pdb.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct Cand {
    Rva rva;
    u32 prio;          // lower wins per address: procedure, data, thunk, public
    const char* name;
};
}  // namespace

// x86 C decoration: "_name", "_name@8" (stdcall), "@name@8" (fastcall) -> "name". C++ ("?...") names stay decorated:
// their display form comes from the demangler (program_demangle_symbols).
static const char* undecorate_c(Arena* a, const char* name, bool x86) {
    if (!x86 || !name[0] || name[0] == '?') return name;
    if (name[0] != '_' && name[0] != '@') return name;
    const char* s = name + 1;
    size_t n = strlen(s);
    const char* at = strrchr(s, '@');
    if (at && at[1]) {
        bool digits = true;
        for (const char* c = at + 1; *c; ++c) digits &= *c >= '0' && *c <= '9';
        if (digits) n = (size_t)(at - s);
    } else if (name[0] == '@') {
        return name;
    }
    if (!n) return name;
    const char* out = arena_strdup(a, s, n);
    return out ? out : name;
}

static bool in_image(const Program* p, Rva rva) { return rva != RVA_NONE && rva < p->img.mem_size; }

static void sort_unique_rvas(Rva* v, u32* n) {
    if (*n < 2) return;
    Rva* tmp = (Rva*)malloc((size_t)*n * sizeof(Rva));
    if (tmp) radix_sort_u32(v, tmp, *n);
    free(tmp);
    u32 k = 0;
    for (u32 i = 0; i < *n; ++i)
        if (!k || v[k - 1] != v[i]) v[k++] = v[i];
    *n = k;
}

static void add_pdb_symbols(Program* p) {
    const Pdb* pdb = p->pdb;
    const bool x86 = p->img.arch == ARCH_X86;
    const u32 cap = pdb->proc_count + pdb->data_count + pdb->thunk_count + pdb->public_count;
    Cand* c = (Cand*)malloc(((size_t)cap + 1) * sizeof(Cand) * 2);
    if (!c) return;
    u32 n = 0;
    for (u32 i = 0; i < pdb->proc_count; ++i)
        if (in_image(p, pdb->procs[i].rva) && pdb->procs[i].name[0]) c[n++] = { pdb->procs[i].rva, 0, pdb->procs[i].name };
    for (u32 i = 0; i < pdb->data_count; ++i) {
        const PdbData& d = pdb->data[i];
        if ((d.kind == S_GDATA32 || d.kind == S_LDATA32) && in_image(p, d.rva) && d.name[0]) c[n++] = { d.rva, 1, d.name };
    }
    for (u32 i = 0; i < pdb->thunk_count; ++i)
        if (in_image(p, pdb->thunks[i].rva) && pdb->thunks[i].name[0]) c[n++] = { pdb->thunks[i].rva, 2, pdb->thunks[i].name };
    for (u32 i = 0; i < pdb->public_count; ++i)
        if (in_image(p, pdb->publics[i].rva) && pdb->publics[i].name[0])
            c[n++] = { pdb->publics[i].rva, 3, pdb->publics[i].name };
    radix_sort(c, c + n, n, [](const Cand& x) { return ((u64)x.rva << 8) | x.prio; });

    u32 unique = 0;
    for (u32 i = 0; i < n; ++i)
        if (!unique || c[unique - 1].rva != c[i].rva) c[unique++] = c[i];
    Symbol* syms = arena_push_array<Symbol>(&p->arena, (u64)p->sym_count + unique + 1);
    if (!syms) { free(c); return; }
    // Merge the (rva, kind)-sorted program symbols with the rva-sorted PDB names (SYM_PDB sorts last per address).
    u32 a = 0, b = 0, k = 0;
    while (a < p->sym_count || b < unique) {
        if (b == unique || (a < p->sym_count && p->syms[a].rva <= c[b].rva)) syms[k++] = p->syms[a++];
        else {
            const Cand& x = c[b++];
            syms[k++] = { x.rva, SYM_PDB, x.prio == 3 ? undecorate_c(&p->arena, x.name, x86) : x.name };
        }
    }
    p->syms = syms;
    p->sym_count = k;
    program_demangle_symbols(p);

    // Seeds: procedure starts and function publics (asm routines without procedure records).
    p->pdb_funcs = arena_push_array<Rva>(&p->arena, (u64)pdb->proc_count + pdb->public_count + 1);
    p->pdb_noreturn = arena_push_array<Rva>(&p->arena, (u64)pdb->proc_count + 1);
    if (p->pdb_funcs && p->pdb_noreturn) {
        for (u32 i = 0; i < pdb->proc_count; ++i) {
            const PdbProc& pr = pdb->procs[i];
            if (!in_image(p, pr.rva)) continue;
            p->pdb_funcs[p->pdb_func_count++] = pr.rva;
            if (pr.flags & PROC_NEVER_RETURNS) p->pdb_noreturn[p->pdb_noreturn_count++] = pr.rva;
        }
        for (u32 i = 0; i < pdb->public_count; ++i)
            if ((pdb->publics[i].flags & PUB_FUNCTION) && in_image(p, pdb->publics[i].rva))
                p->pdb_funcs[p->pdb_func_count++] = pdb->publics[i].rva;
        sort_unique_rvas(p->pdb_funcs, &p->pdb_func_count);
        sort_unique_rvas(p->pdb_noreturn, &p->pdb_noreturn_count);
    }
    free(c);
}

bool program_attach_pdb(Program* p, const wchar_t* pdb_path, char* err, u32 err_cap) {
    if (p->pdb) return true;
    wchar_t found[1024];
    if (!pdb_path) {
        if (p->img.format != FMT_PE || !p->img.debug.present) {
            snprintf(err, err_cap, "the image names no PDB");
            return false;
        }
        if (!pdb_find(&p->img.debug, p->path, found, ARRAY_COUNT(found))) {
            snprintf(err, err_cap, "no matching PDB found for %s", p->img.debug.pdb_path);
            return false;
        }
        pdb_path = found;
    }
    Pdb* pdb = (Pdb*)malloc(sizeof(Pdb));
    if (!pdb) { snprintf(err, err_cap, "out of memory"); return false; }
    if (!pdb_open(pdb, pdb_path, PDB_LOAD_ALL, err, err_cap)) {
        free(pdb);
        return false;
    }
    p->pdb = pdb;
    add_pdb_symbols(p);
    return true;
}

void program_detach_pdb(Program* p) {
    if (!p->pdb) return;
    pdb_close(p->pdb);
    free(p->pdb);
    p->pdb = nullptr;
}
