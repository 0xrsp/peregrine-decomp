// Go pclntab reader (see gopclntab.h). Layouts (runtime/symtab.go of each version):
//   1.2  (magic FFFFFFFB): nfunc, functab {entry, funcoff} (ptr-size), filetab; offsets relative to the table
//   1.16 (FFFFFFFA): header with funcname / cu / filetab / pctab / pcln offsets; functab ptr-size pairs
//   1.18 (FFFFFFF0): + textStart; functab {entryoff u32, funcoff u32}
//   1.20 (FFFFFFF1): _func gains startLine
#include "analysis/gopclntab.h"
#include "dbg/dwarf/cursor.h"
#include "dbg/dwarf/elf_sections.h"
#include "core/sort.h"
#include "core/timer.h"
#include "core/vec.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static constexpr u32 MAX_FUNCS = 4u << 20;
static constexpr u32 MAX_FUNC_NAME = 4096;
static constexpr u32 MAX_POOL_BYTES = 128u << 20;
static constexpr u32 MAX_SCAN_CANDIDATES = 16;

static u8 version_of(u32 magic) {
    switch (magic) {
    case 0xFFFFFFFBu: return GOPCLN_12;
    case 0xFFFFFFFAu: return GOPCLN_116;
    case 0xFFFFFFF0u: return GOPCLN_118;
    case 0xFFFFFFF1u: return GOPCLN_120;
    default: return GOPCLN_NONE;
    }
}

static u64 rdN(const u8* p, u32 n) {
    u64 v = 0;
    memcpy(&v, p, n);
    return v;
}

// Header sanity: magic, pads, quantum, pointer size, a plausible function count and in-range offsets.
static bool header_ok(const u8* d, u64 size) {
    if (size < 16) return false;
    const u8 ver = version_of((u32)rdN(d, 4));
    const u8 q = d[6], ps = d[7];
    if (!ver || d[4] != 0 || d[5] != 0 || (q != 1 && q != 2 && q != 4) || (ps != 4 && ps != 8)) return false;
    const u32 words = ver == GOPCLN_12 ? 1 : ver == GOPCLN_116 ? 7 : 8;
    if (size < 8 + (u64)words * ps) return false;
    const u64 nfunc = rdN(d + 8, ps);
    if (nfunc == 0 || nfunc > MAX_FUNCS) return false;
    if (ver == GOPCLN_12) return 8 + ps + (nfunc * 2 + 1) * ps + 4 <= size;
    for (u32 i = ver == GOPCLN_116 ? 2 : 3; i < words; ++i)
        if (rdN(d + 8 + i * ps, ps) >= size) return false;
    return true;
}

u64 gopcln_find(const u8* data, u64 size, u64 start) {
    if (!data || size < 16) return ~0ull;
    for (u64 o = (start + 3) & ~3ull; o + 16 <= size; o += 4) {
        const u8* p = data + o;
        if (p[1] != 0xFF || p[2] != 0xFF || p[3] != 0xFF || p[4] != 0 || p[5] != 0) continue;
        if (header_ok(p, size - o)) return o;
    }
    return ~0ull;
}

// ---- pc-value tables ----------------------------------------------------------------------------------------

static u64 uvarint(Cur* c) {
    u64 v = 0;
    for (u32 shift = 0; shift < 35; shift += 7) {
        const u8 b = cur_u8(c);
        if (c->bad) return 0;
        v |= (u64)(b & 0x7F) << shift;
        if (!(b & 0x80)) return v;
    }
    c->bad = true;
    return 0;
}

// Value of the table at `off` (offset in g->data, 0 = none) for `target`, starting from the function entry.
static bool pcvalue(const GoPcln* g, u64 off, u64 entry, u64 target, i32* out) {
    if (!off || off >= g->size) return false;
    Cur c = cur_make(g->data + off, g->size - off);
    u64 pc = entry;
    i32 val = -1;
    for (u32 n = 0; n < 1000000; ++n) {
        const u64 uv = uvarint(&c);
        if (c.bad || (uv == 0 && n > 0)) return false;
        const i32 vd = (uv & 1) ? (i32) ~(u32)(uv >> 1) : (i32)(u32)(uv >> 1);
        val += vd;
        pc += uvarint(&c) * g->quantum;
        if (c.bad) return false;
        if (target < pc) { *out = val; return true; }
    }
    return false;
}

// NUL-terminated string at data[off], or null. When max_len > 0, scans at most max_len bytes and truncates if longer.
static const char* table_str(const GoPcln* g, u64 off, u32* len, u32 max_len = 0) {
    if (off >= g->size) return nullptr;
    const u8* p = g->data + off;
    const u64 rem = g->size - off;
    const u64 scan = max_len && rem > max_len ? (u64)max_len : rem;
    const u8* nul = (const u8*)memchr(p, 0, (size_t)scan);
    if (!nul) {
        if (max_len && rem > max_len) { *len = max_len; return (const char*)p; }
        return nullptr;
    }
    *len = (u32)(nul - p);
    return (const char*)p;
}

// File name for file number `fileno` of a function (offset in data, or ~0).
static u64 file_off(const GoPcln* g, const GoFunc* f, i32 fileno) {
    if (fileno < 0) return ~0ull;
    if (g->version == GOPCLN_12) {
        if (fileno <= 0) return ~0ull;   // filetab[0] is the entry count
        const u64 t = g->filetab_off;
        if (t + 4 > g->size) return ~0ull;
        const u32 n = (u32)rdN(g->data + t, 4);
        if ((u32)fileno >= n || t + 4ull * fileno + 4 > g->size) return ~0ull;
        return rdN(g->data + t + 4ull * fileno, 4);
    }
    const u64 at = g->cu_off + 4ull * ((u64)f->cu + (u32)fileno);
    if (at + 4 > g->size) return ~0ull;
    const u32 rel = (u32)rdN(g->data + at, 4);
    if (rel == 0xFFFFFFFFu) return ~0ull;
    return g->filetab_off + rel;
}

// ---- parse ----------------------------------------------------------------------------------------------------

namespace {
struct Pool {
    Vec<char> s;
    u64* keys; u32* vals; u32 cap, count;           // table offset -> pool offset (file names repeat)
    bool oom;
};
}  // namespace

static u32 pool_add(Pool* p, const char* s, u32 len) {
    if (!len || p->oom) return 0;
    if (len >= 0xFFFFFFFFu - p->s.count || p->s.count + len + 1 > MAX_POOL_BYTES) { p->oom = true; return 0; }
    if (!vec_reserve(&p->s, p->s.count + len + 1)) { p->oom = true; return 0; }
    const u32 off = p->s.count;
    memcpy(p->s.data + off, s, len);
    p->s.data[off + len] = 0;
    p->s.count += len + 1;
    return off;
}

static u32 pool_add_cached(Pool* p, const GoPcln* g, u64 off, u32 max_len = MAX_FUNC_NAME) {
    if (p->oom || off >= g->size) return 0;
    if (p->count * 2 >= p->cap) {
        if (p->cap >= (1u << 28)) { p->oom = true; return 0; }
        const u32 cap = p->cap ? p->cap * 2 : 1024;
        u64* k = (u64*)calloc(cap, sizeof(u64));
        u32* v = (u32*)malloc((size_t)cap * sizeof(u32));
        if (!k || !v) { free(k); free(v); p->oom = true; return 0; }
        for (u32 i = 0; i < p->cap; ++i) {
            if (!p->keys[i]) continue;
            u32 h = (u32)(p->keys[i] * 0x9E3779B97F4A7C15ull >> 40) & (cap - 1);
            while (k[h]) h = (h + 1) & (cap - 1);
            k[h] = p->keys[i];
            v[h] = p->vals[i];
        }
        free(p->keys);
        free(p->vals);
        p->keys = k;
        p->vals = v;
        p->cap = cap;
    }
    const u64 key = off + 1;
    u32 h = (u32)(key * 0x9E3779B97F4A7C15ull >> 40) & (p->cap - 1);
    while (p->keys[h]) {
        if (p->keys[h] == key) return p->vals[h];
        h = (h + 1) & (p->cap - 1);
    }
    u32 len = 0;
    const char* s = table_str(g, off, &len, max_len);
    const u32 v = s ? pool_add(p, s, len) : 0;
    p->keys[h] = key;
    p->vals[h] = v;
    ++p->count;
    return v;
}

static void pool_free(Pool* p) {
    vec_free(&p->s);
    free(p->keys);
    free(p->vals);
    *p = {};
}

bool gopcln_parse(GoPcln* g, const u8* data, u64 size, u64 va, u64 text_start) {
    *g = {};
    const f64 t0 = timer_now();
    if (!data || !header_ok(data, size)) return false;
    g->version = version_of((u32)rdN(data, 4));
    g->quantum = data[6];
    g->ptr_size = data[7];
    g->data = data;
    g->size = size;
    g->va = va;
    const u32 ps = g->ptr_size;
    const u64 nfunc = rdN(data + 8, ps);
    u64 functab, entry_size;
    if (g->version == GOPCLN_12) {
        functab = 8 + ps;
        entry_size = 2ull * ps;
    } else {
        const u32 w = g->version == GOPCLN_116 ? 2 : 3;      // first offset word
        if (g->version >= GOPCLN_118) {
            g->text_start = rdN(data + 8 + 2 * ps, ps);
            if (!g->text_start) g->text_start = text_start;
        }
        g->funcname_off = rdN(data + 8 + (w + 0) * ps, ps);
        g->cu_off = rdN(data + 8 + (w + 1) * ps, ps);
        g->filetab_off = rdN(data + 8 + (w + 2) * ps, ps);
        g->pctab_off = rdN(data + 8 + (w + 3) * ps, ps);
        functab = rdN(data + 8 + (w + 4) * ps, ps);
        entry_size = g->version >= GOPCLN_118 ? 8 : 2ull * ps;
    }
    g->functab_off = functab;
    const u32 esz = (u32)entry_size / 2;
    if (functab > size || nfunc > (size - functab) / entry_size || size - functab - nfunc * entry_size < esz) {
        snprintf(g->warnings, sizeof(g->warnings), "functab outside the table");
        return false;
    }
    if (g->version == GOPCLN_12) {
        const u64 ft = functab + nfunc * entry_size + ps;
        if (ft + 4 > size) {
            snprintf(g->warnings, sizeof(g->warnings), "filetab offset outside the table");
            return false;
        }
        g->filetab_off = rdN(data + ft, 4);
    }
    const u64 entry_base = g->version >= GOPCLN_118 ? g->text_start : 0;
    const u64 func_base = g->version == GOPCLN_12 ? 0 : functab;     // _func offsets are relative to this
    const u64 pc_base = g->version == GOPCLN_12 ? 0 : g->pctab_off;  // pc-value offsets are relative to this
    const u64 name_base = g->version == GOPCLN_12 ? 0 : g->funcname_off;
    g->end_pc = entry_base + rdN(data + functab + nfunc * entry_size, esz);

    const u32 fe = g->version >= GOPCLN_118 ? 4 : ps;
    const u64 need = fe + 4 * 7 + (g->version >= GOPCLN_116 ? 4 : 0) + (g->version >= GOPCLN_120 ? 4 : 0) + 4;
    // Validate the first _func entries before committing large allocations for nfunc entries.
    const u64 probe = nfunc < 64 ? nfunc : 64;
    bool probe_ok = false;
    for (u64 i = 0; i < probe; ++i) {
        const u8* e = data + functab + i * entry_size;
        const u64 raw_fo = rdN(e + esz, esz);
        if (raw_fo > size || func_base > size - raw_fo) continue;
        const u64 fo = func_base + raw_fo;
        if (size - fo < need) continue;
        if (rdN(data + fo, fe) == rdN(e, esz)) { probe_ok = true; break; }
    }
    if (!probe_ok) return false;

    if (!arena_init(&g->arena, 4 * GiB)) return false;
    GoFunc* funcs = arena_push_array<GoFunc>(&g->arena, nfunc);
    Pool pool = {};
    vec_push(&pool.s, '\0');
    u32 n = 0, bad = 0;
    bool unsorted = false;
    for (u64 i = 0; i < nfunc && funcs && !pool.oom; ++i) {
        const u8* e = data + functab + i * entry_size;
        GoFunc f = {};
        f.entry = entry_base + rdN(e, esz);
        f.end = entry_base + rdN(e + entry_size, esz);
        const u64 raw_fo = rdN(e + esz, esz);
        if (raw_fo > size || func_base > size - raw_fo) { ++bad; continue; }
        const u64 fo = func_base + raw_fo;
        // _func: entry (ptr-size, 1.18+: u32), nameoff, args, frame / deferreturn, pcsp, pcfile, pcln, npcdata,
        // [1.16+] cuOffset, [1.20+] startLine, funcID, flag, pad, nfuncdata.
        if (size - fo < need) { ++bad; continue; }
        const u8* p = data + fo;
        if (rdN(p, fe) != rdN(e, esz)) { ++bad; continue; }      // _func.entry must match the functab
        const i32 nameoff = (i32)rdN(p + fe, 4);
        f.args = (i32)rdN(p + fe + 4, 4);
        const u32 pcsp = (u32)rdN(p + fe + 12, 4), pcfile = (u32)rdN(p + fe + 16, 4), pcln = (u32)rdN(p + fe + 20, 4);
        f.pcsp = pcsp ? (u32)(pc_base + pcsp) : 0;
        f.pcfile = pcfile ? (u32)(pc_base + pcfile) : 0;
        f.pcln = pcln ? (u32)(pc_base + pcln) : 0;
        u64 tail = fe + 28;
        if (g->version >= GOPCLN_116) { f.cu = (u32)rdN(p + tail, 4); tail += 4; }
        if (g->version >= GOPCLN_120) { f.start_line = (u32)rdN(p + tail, 4); tail += 4; }
        if (g->version >= GOPCLN_116) { f.func_id = p[tail]; f.flag = p[tail + 1]; }
        if (nameoff >= 0) {
            const u64 noff = name_base + (u64)nameoff;
            if (noff >= name_base && noff < size) f.name = pool_add_cached(&pool, g, noff, MAX_FUNC_NAME);
        }
        i32 v;
        if (pcvalue(g, f.pcln, f.entry, f.entry, &v) && v > 0) f.line = (u32)v;
        if (pcvalue(g, f.pcfile, f.entry, f.entry, &v)) {
            const u64 fo2 = file_off(g, &f, v);
            if (fo2 != ~0ull) f.file = pool_add_cached(&pool, g, fo2, MAX_FUNC_NAME);
        }
        if (n && f.entry < funcs[n - 1].entry) { ++bad; unsorted = true; }         // must be sorted
        funcs[n++] = f;
    }
    if (!funcs || pool.oom) { pool_free(&pool); arena_free(&g->arena); *g = {}; return false; }
    if (unsorted && n > 1) {
        GoFunc* tmp = (GoFunc*)malloc((size_t)n * sizeof(GoFunc));
        if (tmp) radix_sort(funcs, tmp, n, [](const GoFunc& x) { return x.entry; });
        free(tmp);
    }
    g->funcs = funcs;
    g->func_count = n;
    g->strs_size = pool.s.count;
    g->strs = arena_push_array<char>(&g->arena, pool.s.count);
    if (g->strs) memcpy(g->strs, pool.s.data, pool.s.count);
    else g->strs_size = 0;
    pool_free(&pool);
    if (bad) snprintf(g->warnings, sizeof(g->warnings), "%u malformed function entries", bad);
    g->parse_ms = (timer_now() - t0) * 1000.0;
    return n > 0;
}

void gopcln_free(GoPcln* g) {
    arena_free(&g->arena);
    *g = {};
}

const GoFunc* gopcln_func_at(const GoPcln* g, u64 pc) {
    u32 lo = 0, hi = g->func_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (g->funcs[mid].entry <= pc) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return nullptr;
    const GoFunc* f = &g->funcs[lo - 1];
    return pc < f->end ? f : nullptr;
}

bool gopcln_line_at(const GoPcln* g, u64 pc, const char** file, u32* line) {
    const GoFunc* f = gopcln_func_at(g, pc);
    if (!f) return false;
    i32 ln, fn;
    if (!pcvalue(g, f->pcln, f->entry, pc, &ln) || !pcvalue(g, f->pcfile, f->entry, pc, &fn)) return false;
    *line = ln > 0 ? (u32)ln : 0;
    *file = "";
    const u64 fo = file_off(g, f, fn);
    u32 len;
    const char* s = fo != ~0ull ? table_str(g, fo, &len) : nullptr;
    if (s) *file = s;
    return true;
}

// ---- files -------------------------------------------------------------------------------------------------------

bool gopcln_open_file(GoPcln* g, const u8* file, u64 size) {
    *g = {};
    DwarfSections secs;
    u64 text = 0;
    if (dwarf_sections_from_file(&secs, file, size, nullptr)) {
        text = secs.sec[DWS_TEXT].addr;
        const DwSection* s = &secs.sec[DWS_GOPCLNTAB];
        if (s->data && gopcln_parse(g, s->data, s->size, s->addr, text)) return true;
    }
    // No dedicated section (PE, stripped section names): scan the read-only data sections for the magic.
    static const char* const names[] = { ".rdata", ".rodata", ".data.rel.ro", ".noptrdata", ".data", ".text" };
    u32 attempts = 0;
    for (const char* name : names) {
        if (attempts >= MAX_SCAN_CANDIDATES) break;
        DwSection s;
        if (!dwarf_find_section(file, size, name, &s)) continue;
        for (u64 o = gopcln_find(s.data, s.size); o != ~0ull && attempts < MAX_SCAN_CANDIDATES; o = gopcln_find(s.data, s.size, o + 4)) {
            ++attempts;
            if (gopcln_parse(g, s.data + o, s.size - o, s.addr + o, text)) return true;
        }
    }
    for (u64 o = gopcln_find(file, size); o != ~0ull && attempts < MAX_SCAN_CANDIDATES; o = gopcln_find(file, size, o + 4)) {
        ++attempts;
        if (gopcln_parse(g, file + o, size - o, 0, text)) return true;
    }
    return false;
}

// ---- moduledata --------------------------------------------------------------------------------------------------

bool go_find_moduledata(const GoPcln* g, const u8* file, u64 size, GoModuledata* out) {
    *out = {};
    if (!g->va || !g->func_count) return false;
    const u32 ps = g->ptr_size;
    static const char* const names[] = { ".go.module", ".noptrdata", ".data" };
    for (const char* name : names) {
        DwSection s;
        if (!dwarf_find_section(file, size, name, &s) || s.size < 32ull * ps) continue;
        for (u64 o = 0; o + 48ull * ps <= s.size; o += ps) {
            const u8* p = s.data + o;
            if (rdN(p, ps) != g->va) continue;
            auto w = [&](u32 i) { return o + (u64)(i + 1) * ps <= s.size ? rdN(p + (u64)i * ps, ps) : 0; };
            GoModuledata md = {};
            md.va = s.addr + o;
            if (g->version == GOPCLN_12) {
                md.minpc = w(10); md.maxpc = w(11); md.text = w(12); md.etext = w(13);
            } else {
                if (w(1) != g->va + g->funcname_off || w(4) != g->va + g->cu_off) continue;
                md.minpc = w(20); md.maxpc = w(21); md.text = w(22); md.etext = w(23);
                const u32 t = g->version == GOPCLN_120 ? 37 : g->version == GOPCLN_118 ? 35 : 35;
                const u32 tl = g->version == GOPCLN_120 ? 44 : g->version == GOPCLN_118 ? 42 : 40;
                md.types = w(t); md.etypes = w(t + 1);
                md.typelinks = w(tl); md.ntypelinks = w(tl + 1);
                // Go 1.26+ inserts fields after `types` (etypes moves) and leaves typelinks empty.
                for (u32 k = 2; md.etypes < md.types && k <= 3; ++k) md.etypes = w(t + k);
                if (md.types > md.etypes) md.types = md.etypes = 0;
                // A real []int32 slice: len <= cap, at most one entry per 8 bytes of type data.
                if (md.ntypelinks > w(tl + 2) || md.ntypelinks > (md.etypes - md.types) / 8) md.typelinks = md.ntypelinks = 0;
            }
            if (md.minpc != g->funcs[0].entry || md.maxpc < md.minpc || md.text > md.minpc) continue;
            *out = md;
            return true;
        }
    }
    return false;
}

u32 go_type_names(GoPcln* g, const GoModuledata* md, const u8* file, u64 size) {
    if (!md->types || !md->ntypelinks || g->version < GOPCLN_116) return 0;
    const u32 ps = g->ptr_size;
    Pool pool = {};
    if (!vec_reserve(&pool.s, g->strs_size + 1)) return 0;
    memcpy(pool.s.data, g->strs, g->strs_size);
    pool.s.count = g->strs_size;
    Vec<u32> names = {};
    for (u64 i = 0; i < md->ntypelinks && !pool.oom; ++i) {
        u8 b4[4];
        if (!dwarf_file_read_va(file, size, md->typelinks + 4 * i, b4, 4)) break;
        const u64 t = md->types + (u64)(i64)(i32)rdN(b4, 4);
        u8 hdr[64];
        if (!dwarf_file_read_va(file, size, t, hdr, 4 * ps + 16)) continue;
        const u8 tflag = hdr[2 * ps + 4];
        const i32 str = (i32)rdN(hdr + 4 * ps + 8, 4);
        const u64 na = md->types + (u64)(i64)str;
        u8 nh[6] = {};
        u32 nh_len = 6;
        while (nh_len >= 2 && !dwarf_file_read_va(file, size, na, nh, nh_len)) --nh_len;
        if (nh_len < 2) continue;
        // Go 1.17+: flags, uvarint length; 1.16: flags, big-endian u16 length (1.16 / 1.17 share the table
        // magic: a zero high byte means the old form).
        u32 len = 0, skip = 0;
        if (g->version >= GOPCLN_118 || nh[1] != 0) {
            u32 j = 1;
            for (u32 shift = 0; shift < 35 && j < nh_len; shift += 7, ++j) {
                len |= (u32)(nh[j] & 0x7F) << shift;
                if (!(nh[j] & 0x80)) { skip = j + 1; break; }
            }
            if (!skip) continue;
        } else {
            if (nh_len < 3) continue;
            len = (u32)nh[1] << 8 | nh[2];
            skip = 3;
        }
        if (!len || len > 4096) continue;
        char buf[4096];
        if (!dwarf_file_read_va(file, size, na + skip, (u8*)buf, len)) continue;
        const u32 drop = (tflag & 2) && buf[0] == '*' ? 1 : 0;            // TFlagExtraStar
        vec_push(&names, pool_add(&pool, buf + drop, len - drop));
    }
    u32 count = 0;
    char* strs = pool.oom ? nullptr : arena_push_array<char>(&g->arena, pool.s.count);
    u32* ids = names.count && strs ? arena_push_array<u32>(&g->arena, names.count) : nullptr;
    if (strs && (ids || !names.count)) {
        memcpy(strs, pool.s.data, pool.s.count);
        g->strs = strs;
        g->strs_size = pool.s.count;
        if (ids) memcpy(ids, names.data, (size_t)names.count * sizeof(u32));
        g->type_names = ids;
        g->type_count = count = names.count;
    }
    vec_free(&names);
    pool_free(&pool);
    return count;
}
