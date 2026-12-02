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
constexpr u32 TOP_PAIRS = 120;              // callers
constexpr u32 TOP_LINES_PER_PHASE = 60;     // hot lines per phase
constexpr u32 TOP_FILES_PER_PHASE = 25;     // hot source files per phase
constexpr u32 TOP_THREADS = 24;

enum ProfCat : u8 {
    PCAT_COMPUTE,
    PCAT_MEM_BULK,
    PCAT_HEAP_ALLOC,
    PCAT_SYNC_WAIT,
    PCAT_DECODE,
    PCAT_COUNT,
};

static const char* const s_cat_names[PCAT_COUNT] = {
    "compute", "mem_bulk", "heap_alloc", "sync_wait", "decode",
};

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
    u32 file;                               // name id of "file"
};
struct ProfNode {
    u32 func, parent, child, next;          // node 0 is the invisible root
    f64 self, total;                        // ms
};
struct ProfPair {                           // weighted (a, b): (phase, func), (phase, file), (callee, caller)
    u32 a, b;
    f64 self, total;
    u32 stamp;                              // last sample that counted into total
};
struct ProfLineRow {
    u32 phase, func, line;
    f64 self;
};
struct ProfThreadRow {
    u32 tid;
    u32 samples;
    f64 active_ms, wait_ms;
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
    ProfTable funcs, files, callers;
    Vec<ProfLineRow> lines;
    HashMap line_map;
    Vec<ProfThreadRow> thread_rows;
    HashMap thread_map;
    HashMap phase_pages;                    // (phase << 48) | (pc >> 12) -> 1 (distinct 4 KiB code pages per phase)
    f64 total;
    f64 total_active, total_wait;
    f64 phase_ms[PROF_MAX_PHASES];
    f64 phase_active_ms[PROF_MAX_PHASES];
    f64 phase_wait_ms[PROF_MAX_PHASES];
    f64 phase_cat_ms[PROF_MAX_PHASES][PCAT_COUNT];
    u32 phase_samples[PROF_MAX_PHASES];
    u32 phase_code_pages[PROF_MAX_PHASES];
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

static u32 intern_line(ProfRep* r, const IMAGEHLP_LINE64* l, u32* out_file) {
    const char* file = l->FileName ? l->FileName : "?";
    if (const char* src = strstr(file, "\\src\\")) file = src + 1;  // repository-relative
    else if (const char* tp = strstr(file, "\\third_party\\")) file = tp + 1;
    char fbuf[540], buf[600];
    snprintf(fbuf, sizeof(fbuf), "%s", file);
    for (char* p = fbuf; *p; ++p)
        if (*p == '\\') *p = '/';
    if (out_file) *out_file = intern(r, fbuf);
    snprintf(buf, sizeof(buf), "%s:%lu", fbuf, l->LineNumber);
    return intern(r, buf);
}

static const ProfPc* resolve(ProfRep* r, u64 pc) {
    u32 id;
    if (hm_get(&r->pc_map, pc, &id)) return &r->pcs.data[id];
    ProfPc info = { r->chain.count, 0, 0, 0 };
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
            if (!info.line && s.line_from_inline(p, pc, ictx + i, 0, &line_disp, &line))
                info.line = intern_line(r, &line, &info.file);
        }
    }
    memset(si, 0, sizeof(SYMBOL_INFO));
    si->SizeOfStruct = sizeof(SYMBOL_INFO);
    si->MaxNameLen = 1024;
    if (s.dll && s.from_addr(p, pc, &disp, si)) {
        vec_push(&r->chain, intern(r, si->Name));
        if (!info.line && s.line_from_addr(p, pc, &line_disp, &line))
            info.line = intern_line(r, &line, &info.file);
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

static ProfCat classify_func(const char* name) {
    if (!name) return PCAT_COMPUTE;
    if (!strncmp(name, "Zydis", 5)) return PCAT_DECODE;
    if (!strncmp(name, "NtWait", 6) || !strncmp(name, "ZwWait", 6) || !strncmp(name, "WaitFor", 7) ||
        !strncmp(name, "SleepConditionVariable", 22) || !strncmp(name, "RtlSleepConditionVariable", 25) ||
        !strncmp(name, "RtlAcquireSRWLock", 17) || !strncmp(name, "NtAlertThread", 13) ||
        !strncmp(name, "RtlWake", 7) || !strncmp(name, "ZwSetEvent", 10) || !strncmp(name, "NtSetEvent", 10))
        return PCAT_SYNC_WAIT;
    if (!strncmp(name, "RtlAllocateHeap", 15) || !strncmp(name, "RtlFreeHeap", 11) ||
        !strncmp(name, "RtlReAllocateHeap", 17) || !strncmp(name, "RtlSizeHeap", 11) ||
        !strncmp(name, "_malloc_base", 12) || !strncmp(name, "_realloc_base", 13) || !strncmp(name, "_free_base", 10) ||
        !strncmp(name, "NtAllocateVirtualMemory", 23) || !strncmp(name, "NtFreeVirtualMemory", 19) ||
        !strcmp(name, "vec_reserve"))
        return PCAT_HEAP_ALLOC;
    if (!strncmp(name, "memset", 6) || !strncmp(name, "memcpy", 6) || !strncmp(name, "memmove", 7) ||
        !strncmp(name, "memcmp", 6) || !strncmp(name, "memchr", 6) || !strcmp(name, "RtlMoveMemory") ||
        !strcmp(name, "strlen") || !strcmp(name, "strcmp") || !strncmp(name, "strncpy", 7))
        return PCAT_MEM_BULK;
    return PCAT_COMPUTE;
}

static ProfLineRow* line_row(ProfRep* r, u32 phase, u32 func, u32 line) {
    const u64 h = ((u64)phase << 44) ^ ((u64)func << 22) ^ line;
    const u64 key = h == HM_EMPTY ? 0 : h;
    u32 i;
    if (hm_get(&r->line_map, key, &i)) return &r->lines.data[i];
    i = r->lines.count;
    vec_push(&r->lines, ProfLineRow{ phase, func, line, 0 });
    hm_put(&r->line_map, key, i);
    return &r->lines.data[i];
}

static ProfThreadRow* thread_row(ProfRep* r, u32 tid) {
    u32 i;
    if (hm_get(&r->thread_map, tid, &i)) return &r->thread_rows.data[i];
    i = r->thread_rows.count;
    vec_push(&r->thread_rows, ProfThreadRow{ tid, 0, 0, 0 });
    hm_put(&r->thread_map, tid, i);
    return &r->thread_rows.data[i];
}

static void add_sample(ProfRep* r, const ProfData* d, const ProfSample* s, u32 stamp) {
    const f64 ms = (f64)s->cycles * d->ms_per_cycle;
    if (ms < MIN_SAMPLE_MS) return;
    const u64* pcs = (const u64*)d->frames.base + s->first;
    r->total += ms;
    r->phase_ms[s->phase] += ms;
    r->phase_samples[s->phase]++;
    if (s->count) {
        const u64 page_key = ((u64)s->phase << 48) | ((pcs[0] >> 12) & 0xFFFFFFFFFFFFull);
        u32 dummy;
        if (!hm_get(&r->phase_pages, page_key, &dummy)) {
            hm_put(&r->phase_pages, page_key, 1);
            r->phase_code_pages[s->phase]++;
        }
    }
    u32 node = child_node(r, 0, intern(r, d->phases[s->phase].name));
    u32 func = 0, caller = 0, line = 0, file = 0;                   // end up as those of the innermost frame
    for (u32 i = s->count; i-- > 0;) {
        const ProfPc info = *resolve(r, pcs[i] - (i ? 1 : 0));      // return addresses: the call is one byte back
        line = info.line;
        file = info.file;
        for (u32 k = info.count; k-- > 0;) {
            caller = func;
            func = r->chain.data[info.first + k];
            node = child_node(r, node, func);
            ProfPair* f = table_row(&r->funcs, s->phase, func);
            if (f->stamp != stamp) f->total += ms;
            f->stamp = stamp;
        }
    }
    const char* leaf_name = func ? r->pool.data + func : "?";
    const ProfCat cat = classify_func(leaf_name);
    r->phase_cat_ms[s->phase][cat] += ms;
    ProfThreadRow* tr = thread_row(r, s->tid);
    tr->samples++;
    if (cat == PCAT_SYNC_WAIT) {
        r->total_wait += ms;
        r->phase_wait_ms[s->phase] += ms;
        tr->wait_ms += ms;
    } else {
        r->total_active += ms;
        r->phase_active_ms[s->phase] += ms;
        tr->active_ms += ms;
    }
    r->nodes.data[node].self += ms;
    table_row(&r->funcs, s->phase, func)->self += ms;
    table_row(&r->callers, func, caller)->self += ms;
    line_row(r, s->phase, func, line)->self += ms;
    if (file) table_row(&r->files, s->phase, file)->self += ms;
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

static int by_line_phase_self(const void* a, const void* b) {
    const ProfLineRow *x = (const ProfLineRow*)a, *y = (const ProfLineRow*)b;
    return x->phase != y->phase ? (x->phase < y->phase ? -1 : 1) : x->self < y->self ? 1 : x->self > y->self ? -1 : 0;
}

static int by_thread_total(const void* a, const void* b) {
    const ProfThreadRow *x = (const ProfThreadRow*)a, *y = (const ProfThreadRow*)b;
    const f64 xt = x->active_ms + x->wait_ms, yt = y->active_ms + y->wait_ms;
    return xt < yt ? 1 : xt > yt ? -1 : 0;
}

static u32 write_phase_lines(const ProfRep* r, const ProfData* d, FILE* f) {
    u32 rows = 0, in_phase = 0;
    for (u32 i = 0; i < r->lines.count; ++i) {
        const ProfLineRow& l = r->lines.data[i];
        if (i && l.phase != r->lines.data[i - 1].phase) in_phase = 0;
        if (in_phase++ >= TOP_LINES_PER_PHASE) continue;
        ++rows;
        if (!f) continue;
        ToonRow row = toon_row(f, 1);
        toon_cell_str(&row, d->phases[l.phase].name);
        toon_cell_num(&row, round2(l.self));
        toon_cell_num(&row, percent(l.self, r->phase_ms[l.phase]));
        toon_cell_str(&row, name_of(r, l.func));
        toon_cell_str(&row, name_of(r, l.line));
        toon_row_end(&row);
    }
    return rows;
}

static u32 write_phase_files(const ProfRep* r, const ProfData* d, FILE* f) {
    u32 rows = 0, in_phase = 0;
    for (u32 i = 0; i < r->files.rows.count; ++i) {
        const ProfPair& p = r->files.rows.data[i];
        if (i && p.a != r->files.rows.data[i - 1].a) in_phase = 0;
        if (in_phase++ >= TOP_FILES_PER_PHASE) continue;
        ++rows;
        if (!f) continue;
        ToonRow row = toon_row(f, 1);
        toon_cell_str(&row, d->phases[p.a].name);
        toon_cell_num(&row, round2(p.self));
        toon_cell_num(&row, percent(p.self, r->phase_ms[p.a]));
        toon_cell_str(&row, name_of(r, p.b));
        toon_row_end(&row);
    }
    return rows;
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
        toon_cell_str(&row, d->phases[p.a].name);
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
    toon_num(f, 0, "active_ms", round2(r->total_active));
    toon_num(f, 0, "wait_ms", round2(r->total_wait));
    toon_num(f, 0, "page_faults", (f64)d->total_faults);
    toon_num(f, 0, "peak_ws_mib", round2((f64)d->peak_ws_bytes / (f64)MiB));
    toon_table(f, 0, "phases", d->phase_count, "phase,wall_ms,cpu_ms,active_ms,wait_ms,conc,samples,faults,ws_delta_kib,code_kb");
    for (u32 i = 0; i < d->phase_count; ++i) {
        const f64 wall = (f64)d->phases[i].wall_ticks * d->tick_ms;
        const f64 conc = wall > 0.01 ? round2(r->phase_active_ms[i] / wall) : 0.0;
        ToonRow row = toon_row(f, 1);
        toon_cell_str(&row, d->phases[i].name);
        toon_cell_num(&row, round2(wall));
        toon_cell_num(&row, round2(r->phase_ms[i]));
        toon_cell_num(&row, round2(r->phase_active_ms[i]));
        toon_cell_num(&row, round2(r->phase_wait_ms[i]));
        toon_cell_num(&row, conc);
        toon_cell_num(&row, r->phase_samples[i]);
        toon_cell_num(&row, (f64)d->phases[i].page_faults);
        toon_cell_num(&row, (f64)(d->phases[i].ws_delta_bytes / 1024));
        toon_cell_num(&row, (f64)r->phase_code_pages[i] * 4.0);
        toon_row_end(&row);
    }
    u32 cat_rows = 0;
    for (u32 i = 0; i < d->phase_count; ++i)
        if (r->phase_ms[i] > 0)
            for (u32 c = 0; c < PCAT_COUNT; ++c)
                if (r->phase_cat_ms[i][c] > 0) ++cat_rows;
    toon_table(f, 0, "categories", cat_rows, "phase,category,self_ms,self_pct");
    for (u32 i = 0; i < d->phase_count; ++i) {
        if (r->phase_ms[i] <= 0) continue;
        for (u32 c = 0; c < PCAT_COUNT; ++c) {
            if (r->phase_cat_ms[i][c] <= 0) continue;
            ToonRow row = toon_row(f, 1);
            toon_cell_str(&row, d->phases[i].name);
            toon_cell_str(&row, s_cat_names[c]);
            toon_cell_num(&row, round2(r->phase_cat_ms[i][c]));
            toon_cell_num(&row, percent(r->phase_cat_ms[i][c], r->phase_ms[i]));
            toon_row_end(&row);
        }
    }
    if (d->counter_count) {
        toon_table(f, 0, "counters", d->counter_count, "name,value");
        for (u32 i = 0; i < d->counter_count; ++i) {
            ToonRow row = toon_row(f, 1);
            toon_cell_str(&row, d->counters[i].name);
            toon_cell_num(&row, (f64)d->counters[i].value);
            toon_row_end(&row);
        }
    }
    qsort(r->thread_rows.data, r->thread_rows.count, sizeof(ProfThreadRow), by_thread_total);
    const u32 nthreads = r->thread_rows.count < TOP_THREADS ? r->thread_rows.count : TOP_THREADS;
    toon_table(f, 0, "threads_top", nthreads, "tid,active_ms,wait_ms,samples");
    for (u32 i = 0; i < nthreads; ++i) {
        const ProfThreadRow& tr = r->thread_rows.data[i];
        ToonRow row = toon_row(f, 1);
        toon_cell_num(&row, tr.tid);
        toon_cell_num(&row, round2(tr.active_ms));
        toon_cell_num(&row, round2(tr.wait_ms));
        toon_cell_num(&row, tr.samples);
        toon_row_end(&row);
    }
    qsort(r->files.rows.data, r->files.rows.count, sizeof(ProfPair), by_phase_self);
    toon_table(f, 0, "files", write_phase_files(r, d, nullptr), "phase,self_ms,self_pct,file");
    write_phase_files(r, d, f);
    qsort(r->funcs.rows.data, r->funcs.rows.count, sizeof(ProfPair), by_phase_self);
    toon_table(f, 0, "functions", write_funcs(r, d, nullptr), "phase,self_ms,self_pct,total_ms,total_pct,name");
    write_funcs(r, d, f);
    qsort(r->funcs.rows.data, r->funcs.rows.count, sizeof(ProfPair), by_phase_total);
    toon_table(f, 0, "inclusive", write_funcs(r, d, nullptr), "phase,self_ms,self_pct,total_ms,total_pct,name");
    write_funcs(r, d, f);
    write_pairs(r, f, &r->callers, "callers", "self_ms,self_pct,function,called_by");
    qsort(r->lines.data, r->lines.count, sizeof(ProfLineRow), by_line_phase_self);
    toon_table(f, 0, "lines", write_phase_lines(r, d, nullptr), "phase,self_ms,self_pct,function,line");
    write_phase_lines(r, d, f);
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
    vec_free(&r->lines);
    hm_free(&r->line_map);
    vec_free(&r->thread_rows);
    hm_free(&r->thread_map);
    hm_free(&r->phase_pages);
    ProfTable* const tables[] = { &r->funcs, &r->files, &r->callers };
    for (ProfTable* t : tables) {
        vec_free(&t->rows);
        hm_free(&t->map);
    }
    return ok;
}
