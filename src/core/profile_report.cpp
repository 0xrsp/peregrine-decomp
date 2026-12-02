// Profile report: symbols (dbghelp, loaded on demand), aggregation into a call tree and flat tables, TOON / folded text.
#include "core/profile_int.h"
#include "core/hashmap.h"
#include "core/toon.h"
#include "core/vec.h"
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <string.h>

constexpr f64 TREE_MIN_SHARE = 0.002;       // call tree nodes below this share of all CPU time are left out
constexpr f64 MIN_SAMPLE_MS = 0.02;         // less is the cost of being suspended: the thread was waiting
constexpr u32 TOP_FUNCS = 100;              // per phase
constexpr u32 TOP_PAIRS = 120;              // callers, lines

namespace {
struct DbgHelp {
    HMODULE dll;
    decltype(&SymInitializeW) init;
    decltype(&SymCleanup) cleanup;
    decltype(&SymSetOptions) set_options;
    decltype(&SymFromAddr) from_addr;
    decltype(&SymGetLineFromAddr64) line_from_addr;
    decltype(&SymAddrIncludeInlineTrace) inline_count;
    decltype(&SymQueryInlineTrace) inline_query;
    decltype(&SymFromInlineContext) from_inline;
    decltype(&SymGetLineFromInlineContext) line_from_inline;
};

struct ProfPc {                             // one sampled address
    u32 first, count;                       // ProfRep.chain: function name ids, innermost (inlined) first
    u32 line;                               // name id of "file:line"
};
struct ProfNode {
    u32 func, parent, child, next;          // node 0 is the invisible root
    f64 self, total;                        // ms
};
struct ProfPair {                           // weighted (a, b): (phase, func), (func, line), (callee, caller)
    u32 a, b;
    f64 self, total;
    u32 stamp;                              // last sample that counted into total
};
struct ProfTable {
    Vec<ProfPair> rows;
    HashMap map;
};
struct ProfRep {
    DbgHelp sym;
    Vec<char> pool;                         // interned names; ids are offsets, 0 = unknown
    HashMap names;
    Vec<ProfPc> pcs;
    HashMap pc_map;
    Vec<u32> chain;
    Vec<ProfNode> nodes;
    HashMap node_map;
    ProfTable funcs, lines, callers;
    f64 total;
    f64 phase_ms[PROF_MAX_PHASES];
};
}  // namespace

// ---- symbols ----

static bool load_dbghelp(DbgHelp* s) {
    s->dll = LoadLibraryExW(L"dbghelp.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!s->dll) return false;
#define PG_SYM(field, name) s->field = (decltype(s->field))(void*)GetProcAddress(s->dll, name)
    PG_SYM(init, "SymInitializeW");
    PG_SYM(cleanup, "SymCleanup");
    PG_SYM(set_options, "SymSetOptions");
    PG_SYM(from_addr, "SymFromAddr");
    PG_SYM(line_from_addr, "SymGetLineFromAddr64");
    PG_SYM(inline_count, "SymAddrIncludeInlineTrace");
    PG_SYM(inline_query, "SymQueryInlineTrace");
    PG_SYM(from_inline, "SymFromInlineContext");
    PG_SYM(line_from_inline, "SymGetLineFromInlineContext");
#undef PG_SYM
    wchar_t dir[1024];
    const DWORD n = GetModuleFileNameW(nullptr, dir, ARRAY_COUNT(dir));
    if (s->init && s->cleanup && s->set_options && s->from_addr && s->line_from_addr && s->inline_count && s->inline_query &&
        s->from_inline && s->line_from_inline && n && n < ARRAY_COUNT(dir)) {
        if (wchar_t* slash = wcsrchr(dir, L'\\')) *slash = 0;
        s->set_options(SYMOPT_UNDNAME | SYMOPT_LOAD_LINES | SYMOPT_DEFERRED_LOADS | SYMOPT_FAIL_CRITICAL_ERRORS);
        if (s->init(GetCurrentProcess(), dir, TRUE)) return true;   // PDBs next to the exe, never a symbol server
    }
    FreeLibrary(s->dll);
    *s = {};
    return false;
}

static u32 intern(ProfRep* r, const char* s) {
    const u64 h = hash64_str(s);
    u32 id;
    if (hm_get(&r->names, h, &id)) return id;
    const u32 len = (u32)strlen(s) + 1;
    id = r->pool.count;
    if (!vec_reserve(&r->pool, id + len)) return 0;
    memcpy(r->pool.data + id, s, len);
    r->pool.count += len;
    hm_put(&r->names, h, id);
    return id;
}

static u32 intern_line(ProfRep* r, const IMAGEHLP_LINE64* l) {
    const char* file = l->FileName ? l->FileName : "?";
    if (const char* src = strstr(file, "\\src\\")) file = src + 1;  // repository-relative
    char buf[600];
    snprintf(buf, sizeof(buf), "%s:%lu", file, l->LineNumber);
    for (char* p = buf; *p; ++p)
        if (*p == '\\') *p = '/';
    return intern(r, buf);
}

static const ProfPc* resolve(ProfRep* r, u64 pc) {
    u32 id;
    if (hm_get(&r->pc_map, pc, &id)) return &r->pcs.data[id];
    ProfPc info = { r->chain.count, 0, 0 };
    const DbgHelp& s = r->sym;
    const HANDLE p = GetCurrentProcess();
    alignas(SYMBOL_INFO) char buf[sizeof(SYMBOL_INFO) + 1024];
    SYMBOL_INFO* si = (SYMBOL_INFO*)buf;
    IMAGEHLP_LINE64 line = { sizeof(line) };
    u64 disp = 0;
    DWORD line_disp = 0, ictx = 0, index = 0;
    const DWORD inlined = s.dll ? s.inline_count(p, pc) : 0;
    if (inlined && s.inline_query(p, pc, 0, pc, pc, &ictx, &index)) {
        for (DWORD i = 0; i < inlined; ++i) {
            memset(si, 0, sizeof(SYMBOL_INFO));
            si->SizeOfStruct = sizeof(SYMBOL_INFO);
            si->MaxNameLen = 1024;
            if (!s.from_inline(p, pc, ictx + i, &disp, si)) continue;
            vec_push(&r->chain, intern(r, si->Name));
            if (!info.line && s.line_from_inline(p, pc, ictx + i, 0, &line_disp, &line)) info.line = intern_line(r, &line);
        }
    }
    memset(si, 0, sizeof(SYMBOL_INFO));
    si->SizeOfStruct = sizeof(SYMBOL_INFO);
    si->MaxNameLen = 1024;
    if (s.dll && s.from_addr(p, pc, &disp, si)) {
        vec_push(&r->chain, intern(r, si->Name));
        if (!info.line && s.line_from_addr(p, pc, &line_disp, &line)) info.line = intern_line(r, &line);
    } else {
        HMODULE m = nullptr;
        char path[MAX_PATH] = "?", name[MAX_PATH + 32];
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCWSTR)pc, &m))
            GetModuleFileNameA(m, path, sizeof(path));
        const char* slash = strrchr(path, '\\');
        snprintf(name, sizeof(name), "%s+0x%llX", slash ? slash + 1 : path, (unsigned long long)(pc - (u64)m));
        vec_push(&r->chain, intern(r, name));
    }
    info.count = r->chain.count - info.first;
    id = r->pcs.count;
    vec_push(&r->pcs, info);
    hm_put(&r->pc_map, pc, id);
    return &r->pcs.data[id];
}

// ---- aggregation ----

static ProfPair* table_row(ProfTable* t, u32 a, u32 b) {
    const u64 key = (u64)a << 32 | b;
    u32 i;
    if (hm_get(&t->map, key, &i)) return &t->rows.data[i];
    i = t->rows.count;
    vec_push(&t->rows, ProfPair{ a, b, 0, 0, 0 });
    hm_put(&t->map, key, i);
    return &t->rows.data[i];
}

static u32 child_node(ProfRep* r, u32 parent, u32 func) {
    const u64 key = (u64)parent << 32 | func;
    u32 i;
    if (hm_get(&r->node_map, key, &i)) return i;
    i = r->nodes.count;
    vec_push(&r->nodes, ProfNode{ func, parent, 0, 0, 0, 0 });
    hm_put(&r->node_map, key, i);
    return i;
}

static void add_sample(ProfRep* r, const ProfData* d, const ProfSample* s, u32 stamp) {
    const f64 ms = (f64)s->cycles * d->ms_per_cycle;
    if (ms < MIN_SAMPLE_MS) return;
    const u64* pcs = (const u64*)d->frames.base + s->first;
    r->total += ms;
    r->phase_ms[s->phase] += ms;
    u32 node = child_node(r, 0, intern(r, d->phases[s->phase]));
    u32 func = 0, caller = 0, line = 0;                             // end up as those of the innermost frame
    for (u32 i = s->count; i-- > 0;) {
        const ProfPc info = *resolve(r, pcs[i] - (i ? 1 : 0));      // return addresses: the call is one byte back
        line = info.line;
        for (u32 k = info.count; k-- > 0;) {
            caller = func;
            func = r->chain.data[info.first + k];
            node = child_node(r, node, func);
            ProfPair* f = table_row(&r->funcs, s->phase, func);
            if (f->stamp != stamp) f->total += ms;
            f->stamp = stamp;
        }
    }
    r->nodes.data[node].self += ms;
    table_row(&r->funcs, s->phase, func)->self += ms;
    table_row(&r->callers, func, caller)->self += ms;
    table_row(&r->lines, func, line)->self += ms;
}

static int by_self(const void* a, const void* b) {
    const f64 x = ((const ProfPair*)a)->self, y = ((const ProfPair*)b)->self;
    return x < y ? 1 : x > y ? -1 : 0;
}
static int by_phase_self(const void* a, const void* b) {
    const u32 x = ((const ProfPair*)a)->a, y = ((const ProfPair*)b)->a;
    return x != y ? (x < y ? -1 : 1) : by_self(a, b);
}

static int by_phase_total(const void* a, const void* b) {
    const ProfPair *x = (const ProfPair*)a, *y = (const ProfPair*)b;
    return x->a != y->a ? (x->a < y->a ? -1 : 1) : x->total < y->total ? 1 : x->total > y->total ? -1 : 0;
}

// Totals bottom-up (children have higher ids than their parents) and child lists, biggest first.
static void link_tree(ProfRep* r) {
    ProfNode* n = r->nodes.data;
    for (u32 i = 0; i < r->nodes.count; ++i) n[i].total = n[i].self;
    for (u32 i = r->nodes.count; i-- > 1;) n[n[i].parent].total += n[i].total;
    for (u32 i = 1; i < r->nodes.count; ++i) {
        u32* at = &n[n[i].parent].child;
        while (*at && n[*at].total >= n[i].total) at = &n[*at].next;
        n[i].next = *at;
        *at = i;
    }
}

// ---- output ----

static const char* name_of(const ProfRep* r, u32 id) { return id ? r->pool.data + id : "?"; }
static f64 round2(f64 v) { return (f64)(i64)(v * 100.0 + 0.5) / 100.0; }
static f64 percent(f64 v, f64 of) { return of > 0 ? round2(v * 100.0 / of) : 0; }

// Preorder walk without recursion (stacks can be hundreds of frames deep). Returns the row count; a null file only counts.
static u32 write_tree(const ProfRep* r, FILE* f) {
    const ProfNode* n = r->nodes.data;
    u32 rows = 0, depth = 0, i = n[0].child;
    while (i) {
        const bool shown = n[i].total >= r->total * TREE_MIN_SHARE;
        if (shown) ++rows;
        if (shown && f) {
            ToonRow row = toon_row(f, 1);
            toon_cell_num(&row, depth);
            toon_cell_num(&row, round2(n[i].total));
            toon_cell_num(&row, round2(n[i].self));
            toon_cell_str(&row, name_of(r, n[i].func));
            toon_row_end(&row);
        }
        if (shown && n[i].child) {
            i = n[i].child;
            ++depth;
            continue;
        }
        while (i && !n[i].next) {
            i = n[i].parent;
            if (depth) --depth;
        }
        if (i) i = n[i].next;
    }
    return rows;
}

static void write_pairs(const ProfRep* r, FILE* f, ProfTable* t, const char* key, const char* fields) {
    qsort(t->rows.data, t->rows.count, sizeof(ProfPair), by_self);
    const u32 n = t->rows.count < TOP_PAIRS ? t->rows.count : TOP_PAIRS;
    toon_table(f, 0, key, n, fields);
    for (u32 i = 0; i < n; ++i) {
        const ProfPair& p = t->rows.data[i];
        ToonRow row = toon_row(f, 1);
        toon_cell_num(&row, round2(p.self));
        toon_cell_num(&row, percent(p.self, r->total));
        toon_cell_str(&row, name_of(r, p.a));
        toon_cell_str(&row, name_of(r, p.b));
        toon_row_end(&row);
    }
}

// The first TOP_FUNCS rows of each phase in the table's order; percentages of the phase. total counts a recursive function once per sample.
static u32 write_funcs(const ProfRep* r, const ProfData* d, FILE* f) {
    u32 rows = 0, in_phase = 0;
    for (u32 i = 0; i < r->funcs.rows.count; ++i) {
        const ProfPair& p = r->funcs.rows.data[i];
        if (i && p.a != r->funcs.rows.data[i - 1].a) in_phase = 0;
        if (in_phase++ >= TOP_FUNCS) continue;
        ++rows;
        if (!f) continue;
        ToonRow row = toon_row(f, 1);
        toon_cell_str(&row, d->phases[p.a]);
        toon_cell_num(&row, round2(p.self));
        toon_cell_num(&row, percent(p.self, r->phase_ms[p.a]));
        toon_cell_num(&row, round2(p.total));
        toon_cell_num(&row, percent(p.total, r->phase_ms[p.a]));
        toon_cell_str(&row, name_of(r, p.b));
        toon_row_end(&row);
    }
    return rows;
}

static void write_toon(ProfRep* r, const ProfData* d, FILE* f, const char* what) {
    toon_str(f, 0, "format", "peregrine-profile");
    toon_num(f, 0, "version", 1);
    toon_str(f, 0, "run", what);
    toon_num(f, 0, "hz", d->hz);
    toon_num(f, 0, "samples", d->sample_count);
    toon_num(f, 0, "threads", d->threads);
    toon_num(f, 0, "wall_ms", round2(d->wall_ms));
    toon_num(f, 0, "cpu_ms", round2(r->total));
    toon_table(f, 0, "phases", d->phase_count, "phase,cpu_ms");
    for (u32 i = 0; i < d->phase_count; ++i) {
        ToonRow row = toon_row(f, 1);
        toon_cell_str(&row, d->phases[i]);
        toon_cell_num(&row, round2(r->phase_ms[i]));
        toon_row_end(&row);
    }
    qsort(r->funcs.rows.data, r->funcs.rows.count, sizeof(ProfPair), by_phase_self);
    toon_table(f, 0, "functions", write_funcs(r, d, nullptr), "phase,self_ms,self_pct,total_ms,total_pct,name");
    write_funcs(r, d, f);
    qsort(r->funcs.rows.data, r->funcs.rows.count, sizeof(ProfPair), by_phase_total);
    toon_table(f, 0, "inclusive", write_funcs(r, d, nullptr), "phase,self_ms,self_pct,total_ms,total_pct,name");
    write_funcs(r, d, f);
    write_pairs(r, f, &r->callers, "callers", "self_ms,self_pct,function,called_by");
    write_pairs(r, f, &r->lines, "lines", "self_ms,self_pct,function,line");
    toon_table(f, 0, "tree", write_tree(r, nullptr), "depth,total_ms,self_ms,name");        // the flame graph, preorder
    write_tree(r, f);
}

// One line per distinct stack: "phase;outer;...;inner <microseconds>".
static void write_folded(const ProfRep* r, FILE* f) {
    const ProfNode* n = r->nodes.data;
    static u32 path[PROF_MAX_FRAMES * 8];
    for (u32 i = 1; i < r->nodes.count; ++i) {
        const u64 us = (u64)(n[i].self * 1000.0 + 0.5);
        if (!us) continue;
        u32 depth = 0;
        for (u32 k = i; k && depth < ARRAY_COUNT(path); k = n[k].parent) path[depth++] = n[k].func;
        while (depth--) {
            for (const char* c = name_of(r, path[depth]); *c; ++c) fputc(*c == ';' ? ':' : *c, f);
            fputc(depth ? ';' : ' ', f);
        }
        fprintf(f, "%llu\n", (unsigned long long)us);
    }
}

bool prof_report(const ProfData* d, const wchar_t* path, const char* what, char* err, u32 err_cap) {
    FILE* f = nullptr;
    if (_wfopen_s(&f, path, L"wb") || !f) {
        snprintf(err, err_cap, "cannot write the profile");
        return false;
    }
    static ProfRep s_rep;
    s_rep = {};
    ProfRep* r = &s_rep;
    load_dbghelp(&r->sym);                  // without it: module+offset names
    vec_push(&r->pool, '\0');
    vec_push(&r->nodes, ProfNode{});
    const ProfSample* s = (const ProfSample*)d->samples.base;
    for (u32 i = 0; i < d->sample_count; ++i) add_sample(r, d, &s[i], i + 1);
    link_tree(r);
    const size_t len = wcslen(path);
    if (len > 7 && !_wcsicmp(path + len - 7, L".folded")) write_folded(r, f);
    else write_toon(r, d, f, what);
    const bool ok = !ferror(f);
    fclose(f);
    if (!ok) snprintf(err, err_cap, "writing the profile failed");

    if (r->sym.dll) {
        r->sym.cleanup(GetCurrentProcess());
        FreeLibrary(r->sym.dll);
    }
    vec_free(&r->pool);
    vec_free(&r->pcs);
    vec_free(&r->chain);
    vec_free(&r->nodes);
    hm_free(&r->names);
    hm_free(&r->pc_map);
    hm_free(&r->node_map);
    ProfTable* const tables[] = { &r->funcs, &r->lines, &r->callers };
    for (ProfTable* t : tables) {
        vec_free(&t->rows);
        hm_free(&t->map);
    }
    return ok;
}
