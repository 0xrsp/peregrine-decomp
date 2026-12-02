// `bench`: opens binaries without their databases, runs commands on each and times them (DESIGN.md §6.20). The output of
// every command is hashed, so a comparison with an earlier run (--baseline) shows speed and changed output together.
// Under `peregrine-cli bench ... --profile <file>` every operation is one phase of the profile.
#include "api/api.h"
#include "core/file.h"
#include "core/profile.h"
#include "core/timer.h"
#include "core/toon.h"
#include <windows.h>
#include <intrin.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>

static const char* DEFAULT_OPS = "export-pseudo-c;export-listing;export-json";

namespace {
struct BenchRow {
    char file[64];                  // base name (+ "#2" ... for the same name again)
    char op[96];
    f64 ms, cpu_ms;                 // best of the repeats
    u64 hash;                       // of the command's output; 0 for "open"
    u32 bytes;
};
struct BenchClock {
    u64 ticks, cycles;
};
struct BenchOps {
    char line[16][256];
    u32 count;
};
}  // namespace

static BenchClock clock_now() {
    BenchClock c = { timer_ticks(), 0 };
    QueryProcessCycleTime(GetCurrentProcess(), &c.cycles);
    return c;
}

// Process cycle times count at the TSC rate.
static f64 ms_per_cycle() {
    static f64 rate;
    if (rate > 0) return rate;
    const u64 t = timer_ticks(), c = __rdtsc();
    Sleep(50);
    rate = (f64)(timer_ticks() - t) * timer_tick_seconds() * 1000.0 / (f64)(__rdtsc() - c);
    return rate;
}

static void keep_best(BenchRow* r, BenchClock from, bool first) {
    const BenchClock to = clock_now();
    const f64 ms = (f64)(to.ticks - from.ticks) * timer_tick_seconds() * 1000.0;
    const f64 cpu = (f64)(to.cycles - from.cycles) * ms_per_cycle();
    if (first || ms < r->ms) r->ms = ms;
    if (first || cpu < r->cpu_ms) r->cpu_ms = cpu;
}

static BenchRow* row_for(Vec<BenchRow>* rows, u32 at, const char* file, const char* op) {
    if (at < rows->count) return &rows->data[at];
    BenchRow* r = vec_push(rows);
    if (!r) return nullptr;
    strncpy_s(r->file, file, _TRUNCATE);
    strncpy_s(r->op, op, _TRUNCATE);
    return r;
}

static bool bench_file(const char* path, const char* name, const BenchOps* ops, u32 repeat, Vec<BenchRow>* rows, CmdOut* o) {
    const u32 base = rows->count;
    bool ok = true;
    for (u32 k = 0; k < repeat && ok; ++k) {
        CmdCtx* ctx = (CmdCtx*)calloc(1, sizeof(CmdCtx));
        if (!ctx) return out_error(o, "out of memory");
        ctx_init(ctx, SRC_CLI);
        char err[512];
        prof_phase("open");
        BenchRow* r = row_for(rows, base, name, "open");
        BenchClock t = clock_now();
        ok = r && ctx_open(ctx, path, nullptr, false, err, sizeof(err));
        if (!ok) out_error(o, "%s", r ? err : "out of memory");
        else keep_best(r, t, k == 0);
        for (u32 i = 0; i < ops->count && ok; ++i) {
            r = row_for(rows, base + 1 + i, name, ops->line[i]);
            if (!r) { ok = out_error(o, "out of memory"); break; }
            prof_phase(ops->line[i]);
            CmdOut out;
            out_init(&out, false, 0);
            t = clock_now();
            ok = cmd_run_line(ctx, ops->line[i], &out);
            keep_best(r, t, k == 0);
            const u64 h = hash64(out.buf.data ? out.buf.data : "", out.buf.count);
            if (!ok) out_error(o, "%s: %s: %s", name, ops->line[i], out.err);
            else if (k && h != r->hash) ok = out_error(o, "%s: %s: output differs between repeats", name, ops->line[i]);
            r->hash = h;
            r->bytes = out.buf.count;
            out_free(&out);
        }
        prof_phase("close");
        ctx_free(ctx);
        free(ctx);
    }
    return ok;
}

// ---- results as TOON ----

static bool bench_save(const Vec<BenchRow>* rows, u32 repeat, const char* path, CmdOut* o) {
    wchar_t w[1024];
    wide_from_utf8(w, ARRAY_COUNT(w), path);
    FILE* f = nullptr;
    if (_wfopen_s(&f, w, L"wb") || !f) return out_error(o, "cannot write %s", path);
    PROCESS_MEMORY_COUNTERS mem = {};
    K32GetProcessMemoryInfo(GetCurrentProcess(), &mem, sizeof(mem));
    toon_str(f, 0, "format", "peregrine-bench");
    toon_num(f, 0, "version", 1);
    toon_num(f, 0, "repeat", repeat);
    toon_num(f, 0, "peak_mib", (f64)(mem.PeakWorkingSetSize / MiB));
    toon_table(f, 0, "runs", rows->count, "file,op,ms,cpu_ms,bytes,hash");
    for (u32 i = 0; i < rows->count; ++i) {
        const BenchRow& r = rows->data[i];
        char hash[24];
        snprintf(hash, sizeof(hash), "h%016llx", (unsigned long long)r.hash);
        ToonRow row = toon_row(f, 1);
        toon_cell_str(&row, r.file);
        toon_cell_str(&row, r.op);
        toon_cell_num(&row, (f64)(i64)(r.ms * 100 + 0.5) / 100);
        toon_cell_num(&row, (f64)(i64)(r.cpu_ms * 100 + 0.5) / 100);
        toon_cell_num(&row, r.bytes);
        toon_cell_str(&row, hash);
        toon_row_end(&row);
    }
    const bool ok = !ferror(f);
    fclose(f);
    return ok ? true : out_error(o, "writing %s failed", path);
}

static bool bench_load(const char* path, Vec<BenchRow>* rows, CmdOut* o) {
    wchar_t w[1024];
    wide_from_utf8(w, ARRAY_COUNT(w), path);
    ToonReader r;
    char err[256];
    char* buf = toon_read_file(w, &r, err, sizeof(err));
    if (!buf) return out_error(o, "%s: %s", path, err);
    const char *s, *e;
    u32 indent, left = 0;
    bool ok = false;
    while (toon_next_line(&r, &s, &e, &indent)) {
        if (left) {
            char c[6][TOON_CELL];
            --left;
            BenchRow* row = toon_split(s, e, c, 6) == 6 ? vec_push(rows) : nullptr;
            if (!row) { ok = false; break; }
            strncpy_s(row->file, c[0], _TRUNCATE);
            strncpy_s(row->op, c[1], _TRUNCATE);
            row->ms = atof(c[2]);
            row->cpu_ms = atof(c[3]);
            row->bytes = (u32)strtoul(c[4], nullptr, 10);
            row->hash = c[5][0] ? strtoull(c[5] + 1, nullptr, 16) : 0;
            continue;
        }
        ToonLine l;
        if (!toon_parse_key(s, e, &l) || strcmp(l.key, "runs")) continue;
        ok = l.field_count == 6;
        left = ok ? l.count : 0;
    }
    toon_free_file(buf);
    return ok ? true : out_error(o, "%s is not a bench result", path);
}

// ---- command ----

static const BenchRow* find_row(const Vec<BenchRow>* rows, const BenchRow* like) {
    for (u32 i = 0; i < rows->count; ++i)
        if (!strcmp(rows->data[i].file, like->file) && !strcmp(rows->data[i].op, like->op)) return &rows->data[i];
    return nullptr;
}

static void print_ms(CmdOut* o, const char* key, f64 v) {
    char b[32];
    snprintf(b, sizeof(b), "%.1f", v);
    out_str(o, key, b, 10);
    out_text(o, " ");
}

static void print_row(CmdOut* o, const BenchRow* r, const BenchRow* old, bool changed) {
    out_obj_begin(o, nullptr);
    out_str(o, "file", r->file, -24);
    out_text(o, " ");
    out_str(o, "op", r->op, -20);
    out_text(o, " ");
    print_ms(o, "ms", r->ms);
    print_ms(o, "cpu_ms", r->cpu_ms);
    if (old) {
        char b[32];
        print_ms(o, "old_ms", old->ms);
        print_ms(o, "old_cpu_ms", old->cpu_ms);
        snprintf(b, sizeof(b), "%.2fx", r->ms > 0 ? old->ms / r->ms : 0.0);
        out_str(o, "speedup", b, 8);
        out_bool(o, "changed", changed);
        if (changed) out_text(o, "  OUTPUT CHANGED");
    }
    out_text(o, "\n");
    out_obj_end(o);
}

static void add_bench_path(void* user, const char* word, u32 len) {
    Vec<char>* v = (Vec<char>*)user;        // NUL-terminated paths
    for (u32 i = 0; i < len; ++i) vec_push(v, word[i]);
    vec_push(v, '\0');
}

static const ArgDesc s_bench_args[] = {
    { "files", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL | ARGF_REST, "Binaries to open" },
    { "ops", ARG_STRING, 0, "Commands to run on each, separated by ';' (default: export-pseudo-c;export-listing;export-json)" },
    { "repeat", ARG_U32, 0, "Runs per file, each from a fresh open; the best time counts (default 1)" },
    { "output", ARG_STRING, 0, "Write the results to a TOON file" },
    { "baseline", ARG_STRING, 0, "Results of an earlier run to compare with" },
};

static bool cmd_bench(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    (void)ctx;
    BenchOps ops = {};
    for (const char* s = arg_str(args, "ops", DEFAULT_OPS); *s;) {
        const size_t n = strcspn(s, ";");
        if (n && ops.count == ARRAY_COUNT(ops.line)) return out_error(o, "too many operations");
        if (n) strncpy_s(ops.line[ops.count++], s, n < 255 ? n : 255);
        s += n + (s[n] == ';');
    }
    u32 repeat = arg_u32(args, "repeat", 1);
    if (!repeat) repeat = 1;
    Vec<char> paths = {};
    Vec<BenchRow> rows = {}, old = {};
    arg_words(args, "files", add_bench_path, &paths);
    const char* baseline = arg_str(args, "baseline");
    bool ok = !baseline || bench_load(baseline, &old, o);
    for (u32 at = 0; at < paths.count && ok; at += (u32)strlen(paths.data + at) + 1) {
        const char* path = paths.data + at;
        const char* name = path;
        for (const char* p = path; *p; ++p)
            if (*p == '\\' || *p == '/') name = p + 1;
        char label[64];
        u32 same = 1;
        snprintf(label, sizeof(label), "%s", name);
        for (u32 i = 0; i < rows.count; ++i)
            if (!strcmp(rows.data[i].file, label)) snprintf(label, sizeof(label), "%.56s#%u", name, ++same);
        ok = bench_file(path, label, &ops, repeat, &rows, o);
    }
    if (ok) {
        out_text(o, "%-24s %-20s %10s %10s%s\n", "file", "operation", "ms", "cpu ms", baseline ? "     old ms old cpu ms  speedup" : "");
        out_list_begin(o, "runs");
        for (u32 i = 0; i < rows.count; ++i) {
            const BenchRow* was = find_row(&old, &rows.data[i]);
            print_row(o, &rows.data[i], was, was && (was->hash != rows.data[i].hash || was->bytes != rows.data[i].bytes));
        }
        for (u32 k = 0; k <= ops.count; ++k) {      // totals per operation, over the files both runs have
            BenchRow sum = {}, was = {};
            strcpy_s(sum.file, "total");
            strncpy_s(sum.op, k ? ops.line[k - 1] : "open", _TRUNCATE);
            bool changed = false;
            for (u32 i = k; i < rows.count; i += ops.count + 1) {
                const BenchRow* w = find_row(&old, &rows.data[i]);
                if (baseline && !w) continue;
                sum.ms += rows.data[i].ms;
                sum.cpu_ms += rows.data[i].cpu_ms;
                if (!w) continue;
                was.ms += w->ms;
                was.cpu_ms += w->cpu_ms;
                changed |= w->hash != rows.data[i].hash;
            }
            print_row(o, &sum, baseline ? &was : nullptr, changed);
        }
        out_list_end(o);
        if (const char* path = arg_str(args, "output")) ok = bench_save(&rows, repeat, path, o);
    }
    vec_free(&paths);
    vec_free(&rows);
    vec_free(&old);
    return ok;
}

static const CmdDesc s_bench = { "bench", "bench", "Time commands over binaries (no databases); compare with an earlier run", CG_PROGRAM,
                                 CMD_ARGS(s_bench_args), CMD_NO_PROGRAM | CMD_SLOW | CMD_WRITES | CMD_MCP_HIDDEN, cmd_bench };
CMD_REGISTER(s_bench);
