// Diffing commands (DESIGN.md §6.17): diff against another file, block / instruction diff of one function, porting
// annotations from another file's database, the similarity corpus, and op-log export / import / merge.
// The other program is opened (with its .pgdb) into a cached context that is reused while its files are unchanged.
#include "api/api.h"
#include "core/file.h"
#include "db/store.h"
#include "diff/corpus.h"
#include "diff/oplog.h"
#include "diff/port_db.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

struct OtherProg {
    bool open;
    char path[1024];
    u64 stamp;                    // size + write time of the binary and its .pgdb
    CmdCtx ctx;
};

}   // namespace

static OtherProg s_other;

static u64 file_stamp(const char* path) {
    wchar_t w[1024];
    if (!wide_from_utf8(w, 1024, path)) return 0;
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExW(w, GetFileExInfoStandard, &d)) return 0;
    const u64 t = ((u64)d.ftLastWriteTime.dwHighDateTime << 32) | d.ftLastWriteTime.dwLowDateTime;
    return t * 31 + (((u64)d.nFileSizeHigh << 32) | d.nFileSizeLow);
}

static u64 other_stamp(const char* path) {
    char db[1100];
    store_db_path(path, nullptr, db, sizeof(db));
    return file_stamp(path) * 131 + file_stamp(db) + 1;
}

// The other program (+ its database), cached by path and file stamps.
static CmdCtx* other_open(const char* path, CmdOut* o) {
    const u64 stamp = other_stamp(path);
    if (s_other.open && !strcmp(s_other.path, path) && s_other.stamp == stamp) return &s_other.ctx;
    if (s_other.open) ctx_free(&s_other.ctx);
    s_other.open = false;
    ctx_init(&s_other.ctx, SRC_CLI);
    char err[512];
    if (!ctx_open(&s_other.ctx, path, nullptr, true, err, sizeof(err))) {
        ctx_free(&s_other.ctx);
        out_error(o, "%s: %s", path, err);
        return nullptr;
    }
    s_other.open = true;
    s_other.stamp = stamp;
    snprintf(s_other.path, sizeof(s_other.path), "%s", path);
    return &s_other.ctx;
}

static void json_f32(CmdOut* o, const char* key, f32 v) {
    if (!o->json) return;
    jw_key(&o->jw, key);
    char num[32];
    const int n = snprintf(num, sizeof(num), "%.3f", (f64)v);
    jw_raw(&o->jw, num, n > 0 ? (u32)n : 0);
}

static void json_hex(CmdOut* o, const char* key, u64 va) {
    if (!o->json) return;
    jw_key(&o->jw, key);
    jw_hex(&o->jw, va);
}

static const char* fname(const CmdCtx* c, u32 f, char* buf, u32 cap) { return db_func_name(c->db, c->an, f, buf, cap); }

static bool write_file(const char* path, const Vec<char>& text) {
    wchar_t w[1024];
    if (!wide_from_utf8(w, 1024, path)) return false;
    HANDLE h = CreateFileW(w, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD n = 0;
    const bool ok = WriteFile(h, text.data, text.count, &n, nullptr) && n == text.count;
    CloseHandle(h);
    return ok;
}

// ---- diff ----

static const ArgDesc s_diff_args[] = {
    { "other", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "The other version (binary, .pgdb or project program path)" },
    { "show", ARG_STRING, 0, "Rows: changes (default: changed + removed + added), changed, removed, added, matched, all" },
    { "filter", ARG_STRING, 0, "Only functions whose name (either side) contains this" },
    PAGING_ARGS,
};

enum DiffRowKind : u8 { DR_CHANGED, DR_SAME, DR_REMOVED, DR_ADDED };

static bool cmd_diff(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    CmdCtx* other = other_open(arg_str(args, "other"), o);
    if (!other) return false;
    const char* show = arg_str(args, "show", "changes");
    bool want[4] = {};
    if (!strcmp(show, "changes")) want[DR_CHANGED] = want[DR_REMOVED] = want[DR_ADDED] = true;
    else if (!strcmp(show, "changed")) want[DR_CHANGED] = true;
    else if (!strcmp(show, "removed")) want[DR_REMOVED] = true;
    else if (!strcmp(show, "added")) want[DR_ADDED] = true;
    else if (!strcmp(show, "matched")) want[DR_CHANGED] = want[DR_SAME] = true;
    else if (!strcmp(show, "all")) want[0] = want[1] = want[2] = want[3] = true;
    else return out_error(o, "show must be changes, changed, removed, added, matched or all");
    DiffResult r;
    if (!diff_run(&r, ctx->an, other->an, nullptr)) return out_error(o, "diff failed (out of memory?)");

    const u32 identical = r.matches.count - r.changed;
    out_text(o, "A %s: %u functions\nB %s: %u functions\n", ctx->prog->path, r.fa.count, other->prog->path, r.fb.count);
    out_text(o, "matched %u (identical %u, changed %u), only in A %u, only in B %u\nrounds:", r.matches.count, identical, r.changed,
             r.unmatched_a.count, r.unmatched_b.count);
    out_json_str(o, "a", ctx->prog->path);
    out_json_str(o, "b", other->prog->path);
    out_json_u64(o, "functions_a", r.fa.count);
    out_json_u64(o, "functions_b", r.fb.count);
    out_json_u64(o, "matched", r.matches.count);
    out_json_u64(o, "identical", identical);
    out_json_u64(o, "changed", r.changed);
    out_json_u64(o, "only_a", r.unmatched_a.count);
    out_json_u64(o, "only_b", r.unmatched_b.count);
    out_obj_begin(o, "rounds");
    for (u32 i = 0; i < MR_COUNT; ++i) {
        if (!r.per_round[i]) continue;
        out_text(o, " %s %u", match_round_name((u8)i), r.per_round[i]);
        out_json_u64(o, match_round_name((u8)i), r.per_round[i]);
    }
    out_obj_end(o);
    out_text(o, "\n");
    if (!ctx->deterministic) out_text(o, "features %.1f ms, matching %.1f ms\n", r.ms_features, r.ms_match);

    Pager pg;
    pager_init(&pg, ctx, args);
    const char* filter = arg_str(args, "filter");
    static const char* kind_names[4] = { "changed", "same", "removed", "added" };
    u8 last_kind = 0xFF;
    char na[256], nb[256];
    out_list_begin(o, "functions");
    // Matches in A's address order (match index via a_to_b), then the unmatched ones of each side.
    for (u32 pass = 0; pass < 3; ++pass) {
        const u32 n = pass == 0 ? r.fa.count : pass == 1 ? r.unmatched_a.count : r.unmatched_b.count;
        for (u32 i = 0; i < n; ++i) {
            u32 fa = NONE, fb = NONE;
            const DiffMatch* m = nullptr;
            u8 kind;
            if (pass == 0) {
                if (r.a_to_b[i] == NONE) continue;
                m = &r.matches.data[r.a_to_b[i]];
                fa = m->a;
                fb = m->b;
                kind = m->identical ? DR_SAME : DR_CHANGED;
            } else if (pass == 1) {
                fa = r.unmatched_a.data[i];
                kind = DR_REMOVED;
            } else {
                fb = r.unmatched_b.data[i];
                kind = DR_ADDED;
            }
            if (!want[kind]) continue;
            const char* sa = fa != NONE ? fname(ctx, fa, na, sizeof(na)) : nullptr;
            const char* sb = fb != NONE ? fname(other, fb, nb, sizeof(nb)) : nullptr;
            if (filter && !text_matches(sa, filter) && !text_matches(sb, filter)) continue;
            if (!pager_take(&pg, o)) continue;
            if (kind != last_kind) {
                out_text(o, "%s:\n", kind == DR_REMOVED ? "removed (only in A)" : kind == DR_ADDED ? "added (only in B)" : kind_names[kind]);
                last_kind = kind;
            }
            out_obj_begin(o, nullptr);
            out_json_str(o, "kind", kind_names[kind]);
            if (fa != NONE) {
                out_text(o, "  %016llX %-32s", (unsigned long long)ctx_va(ctx, ctx->an->funcs[fa].start), sa);
                json_hex(o, "a", ctx_va(ctx, ctx->an->funcs[fa].start));
                out_json_str(o, "a_name", sa);
            } else {
                out_text(o, "  %16s %-32s", "", "");
            }
            if (fb != NONE) {
                out_text(o, " %s %016llX %-32s", fa != NONE ? "->" : "  ", (unsigned long long)program_va(other->prog, other->an->funcs[fb].start), sb);
                if (o->json) {
                    jw_key(&o->jw, "b");
                    jw_hex(&o->jw, program_va(other->prog, other->an->funcs[fb].start));
                }
                out_json_str(o, "b_name", sb);
            }
            if (m) {
                out_text(o, " %-12s %.3f", match_round_name(m->round), m->score);
                out_json_str(o, "round", match_round_name(m->round));
                json_f32(o, "score", m->score);
            } else {
                const Analysis* an = fa != NONE ? ctx->an : other->an;
                out_text(o, " (%u insns)", an->funcs[fa != NONE ? fa : fb].insn_count);
            }
            out_text(o, "\n");
            out_obj_end(o);
        }
    }
    out_list_end(o);
    pager_end(&pg, o, "functions listed");
    diff_free(&r);
    return true;
}

static const CmdDesc s_diff = { "diff", "diff", "Match the functions of this program against another version: changed / removed / added",
                                CG_PROJECT, CMD_ARGS(s_diff_args), CMD_PAGED | CMD_SLOW, cmd_diff };
CMD_REGISTER(s_diff);

// ---- diff_function ----

static const ArgDesc s_dfunc_args[] = {
    { "function", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function of this program (address or name)" },
    { "other", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "The other version" },
    { "func", ARG_STRING, 0, "Function of the other program to compare with (default: the matched one)" },
    PAGING_ARGS,
};

static bool cmd_diff_function(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "function", &rva, o)) return false;
    u32 fa = an_func_at(ctx->an, rva);
    if (fa == NONE) fa = an_func_containing(ctx->an, rva);
    if (fa == NONE) return out_error(o, "no function at %016llX", (unsigned long long)ctx_va(ctx, rva));
    CmdCtx* other = other_open(arg_str(args, "other"), o);
    if (!other) return false;
    u32 fb = NONE;
    const DiffMatch* m = nullptr;
    DiffResult r = {};
    bool have_r = false;
    if (arg_has(args, "func")) {
        const Rva rb = db_resolve(other->db, other->an, arg_str(args, "func"));
        fb = rb == RVA_NONE ? NONE : an_func_at(other->an, rb);
        if (fb == NONE && rb != RVA_NONE) fb = an_func_containing(other->an, rb);
        if (fb == NONE) return out_error(o, "'%s' is not a function of the other program", arg_str(args, "func"));
    } else {
        if (!diff_run(&r, ctx->an, other->an, nullptr)) return out_error(o, "diff failed (out of memory?)");
        have_r = true;
        fb = diff_partner_of_a(&r, fa);
        if (fb == NONE) {
            diff_free(&r);
            return out_error(o, "function has no match in the other program (only in A); compare with --func");
        }
        m = &r.matches.data[r.a_to_b[fa]];
    }
    FuncDiff d;
    if (!func_diff(&d, ctx->an, fa, other->an, fb)) {
        if (have_r) diff_free(&r);
        return out_error(o, "diff failed (out of memory?)");
    }
    char na[256], nb[256];
    const u64 va_a = ctx_va(ctx, ctx->an->funcs[fa].start), va_b = program_va(other->prog, other->an->funcs[fb].start);
    out_text(o, "A %016llX %s\nB %016llX %s\n", (unsigned long long)va_a, fname(ctx, fa, na, sizeof(na)), (unsigned long long)va_b,
             fname(other, fb, nb, sizeof(nb)));
    json_hex(o, "a", va_a);
    out_json_str(o, "a_name", na);
    if (o->json) { jw_key(&o->jw, "b"); jw_hex(&o->jw, va_b); }
    out_json_str(o, "b_name", nb);
    if (m) {
        out_text(o, "match: %s, score %.3f, %s\n", match_round_name(m->round), m->score, m->identical ? "identical" : "changed");
        out_json_str(o, "round", match_round_name(m->round));
        json_f32(o, "score", m->score);
        out_bool(o, "identical", m->identical != 0);
    }
    out_text(o, "blocks %u, lines: same %u, changed %u, removed %u, added %u\n", d.blocks.count, d.same, d.changed, d.removed, d.added);
    out_json_u64(o, "blocks", d.blocks.count);
    out_json_u64(o, "same", d.same);
    out_json_u64(o, "changed", d.changed);
    out_json_u64(o, "removed", d.removed);
    out_json_u64(o, "added", d.added);
    Pager pg;
    pager_init(&pg, ctx, args);
    char ta[192], tb[192];
    u32 last_block = NONE;
    out_list_begin(o, "lines");
    for (u32 i = 0; i < d.lines.count; ++i) {
        const LineDiff& l = d.lines.data[i];
        if (!pager_take(&pg, o)) continue;
        if (l.block_match != last_block) {
            const BlockMatch& bm = d.blocks.data[l.block_match];
            out_text(o, "-- block %s / %s\n", bm.a == NONE ? "-" : "A", bm.b == NONE ? "-" : "B");
            last_block = l.block_match;
        }
        ta[0] = tb[0] = 0;
        if (l.a != RVA_NONE) db_format_insn(ctx->db, ctx->an, l.a, ta, sizeof(ta));
        if (l.b != RVA_NONE) db_format_insn(other->db, other->an, l.b, tb, sizeof(tb));
        const char mark = l.kind == LINE_SAME ? ' ' : l.kind == LINE_CHANGED ? '~' : l.kind == LINE_REMOVED ? '-' : '+';
        if (!o->json) {
            char a_addr[20] = "", b_addr[20] = "";
            if (l.a != RVA_NONE) snprintf(a_addr, sizeof(a_addr), "%016llX", (unsigned long long)ctx_va(ctx, l.a));
            if (l.b != RVA_NONE) snprintf(b_addr, sizeof(b_addr), "%016llX", (unsigned long long)program_va(other->prog, l.b));
            out_text(o, "%c %16s  %-40s | %16s  %s\n", mark, a_addr, ta, b_addr, tb);
            continue;
        }
        out_obj_begin(o, nullptr);
        out_json_str(o, "kind", line_kind_name(l.kind));
        if (l.a != RVA_NONE) { json_hex(o, "a", ctx_va(ctx, l.a)); out_json_str(o, "a_text", ta); }
        if (l.b != RVA_NONE) { jw_key(&o->jw, "b"); jw_hex(&o->jw, program_va(other->prog, l.b)); out_json_str(o, "b_text", tb); }
        out_obj_end(o);
    }
    out_list_end(o);
    pager_end(&pg, o, "lines");
    func_diff_free(&d);
    if (have_r) diff_free(&r);
    return true;
}

static const CmdDesc s_diff_function = { "diff_function", "diff-function",
                                         "Side-by-side block / instruction diff of a function and its match in another version",
                                         CG_PROJECT, CMD_ARGS(s_dfunc_args), CMD_PAGED | CMD_SLOW, cmd_diff_function };
CMD_REGISTER(s_diff_function);

// ---- port_annotations ----

static const ArgDesc s_port_args[] = {
    { "other", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "The other version whose database (<file>.pgdb) holds the annotations" },
    { "apply", ARG_BOOL, 0, "Write the ported annotations into this database (one undo step); default: only list them" },
    { "overwrite", ARG_BOOL, 0, "With --apply: also replace different user values here (conflicts)" },
    PAGING_ARGS,
};

static const char* port_table_label(u8 table, u8 sub) {
    if (table == UT_NAME) return "name";
    if (table == UT_PROTO) return "prototype";
    switch (sub) {
        case CMT_PRE: return "comment-pre";
        case CMT_FUNC: return "comment-func";
        case CMT_DECOMP: return "comment-decomp";
        default: return "comment";
    }
}

static bool cmd_port_annotations(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    CmdCtx* other = other_open(arg_str(args, "other"), o);
    if (!other) return false;
    DiffResult r;
    if (!diff_run(&r, other->an, ctx->an, nullptr)) return out_error(o, "diff failed (out of memory?)");
    const bool apply = arg_bool(args, "apply");
    DbPort port;
    const bool ok = diff_port_db(&r, false, other->db, ctx->db, apply, arg_bool(args, "overwrite"), ctx->source, &port);
    if (!ok) { diff_free(&r); return out_error(o, "out of memory"); }
    Pager pg;
    pager_init(&pg, ctx, args);
    out_list_begin(o, "annotations");
    for (u32 i = 0; i < port.items.count; ++i) {
        const PortItem& it = port.items.data[i];
        if (!pager_take(&pg, o)) continue;
        out_obj_begin(o, nullptr);
        out_str(o, "action", port_action_name(it.action), -10);
        out_text(o, " ");
        out_str(o, "kind", port_table_label(it.table, it.sub), -14);
        out_text(o, " %016llX -> ", (unsigned long long)program_va(other->prog, it.src));
        if (o->json) { jw_key(&o->jw, "from"); jw_hex(&o->jw, program_va(other->prog, it.src)); }
        if (it.dst != RVA_NONE) {
            out_text(o, "%016llX", (unsigned long long)ctx_va(ctx, it.dst));
            json_hex(o, "to", ctx_va(ctx, it.dst));
            out_json_str(o, "match", port_status_name(it.status));
        } else {
            out_text(o, "%16s", "-");
        }
        out_text(o, "  %s", it.text);
        out_json_str(o, "text", it.text);
        if (it.existing) {
            out_text(o, "  (here: %s)", it.existing);
            out_json_str(o, "existing", it.existing);
        }
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    pager_end(&pg, o, "annotations");
    out_text(o, "set %u, same %u, conflict %u, name taken %u, unmapped %u\n", port.counts[PA_SET], port.counts[PA_SAME],
             port.counts[PA_CONFLICT], port.counts[PA_NAME_TAKEN], port.counts[PA_UNMAPPED]);
    out_obj_begin(o, "counts");
    for (u32 i = 0; i < PA_COUNT; ++i) out_json_u64(o, port_action_name((u8)i), port.counts[i]);
    out_obj_end(o);
    if (apply) out_text(o, "applied %u annotations (one undo step)\n", port.applied);
    else out_text(o, "nothing written: add --apply\n");
    out_json_u64(o, "applied", port.applied);
    diff_port_db_free(&port);
    diff_free(&r);
    return true;
}

static const CmdDesc s_port = { "port_annotations", "port-annotations",
                                "Port user names, comments and prototypes from another version's database to this one",
                                CG_PROJECT, CMD_ARGS(s_port_args), CMD_MUTATES | CMD_PAGED | CMD_SLOW, cmd_port_annotations };
CMD_REGISTER(s_port);

// ---- corpus ----

static const ArgDesc s_corpus_args[] = {
    { "action", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "add (this program's functions), query, or info" },
    { "corpus", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Corpus file (created by add)" },
    { "func", ARG_STRING, 0, "query: one function (address or name); default: every function, best hit each" },
    { "top", ARG_U32, 0, "query --func: number of hits (default 5)" },
    { "min_score", ARG_U32, 0, "query: minimum score in percent (default 50)" },
    { "min_insns", ARG_U32, 0, "add / query: skip functions with fewer instructions (default 5)" },
    { "label", ARG_STRING, 0, "add: program label (default: its path)" },
    PAGING_ARGS,
};

static bool corpus_path(const CmdArgs* args, wchar_t* w) { return wide_from_utf8(w, 1024, arg_str(args, "corpus")) != 0; }

static void hit_row(CmdOut* o, const Corpus* c, const CorpusHit& h) {
    const CorpusEntry& e = c->entries.data[h.entry];
    const char* name = e.name ? corpus_name(c, e.name) : "";
    const char* prog = corpus_name(c, c->progs.data[e.prog].name);
    out_text(o, "%.3f  %016llX %-32s %s\n", h.score, (unsigned long long)e.va, name, prog);
    out_obj_begin(o, nullptr);
    json_f32(o, "score", h.score);
    json_hex(o, "va", e.va);
    out_json_str(o, "name", name);
    out_json_str(o, "program", prog);
    out_obj_end(o);
}

static bool cmd_corpus(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const char* action = arg_str(args, "action");
    wchar_t path[1024];
    if (!corpus_path(args, path)) return out_error(o, "bad corpus path");
    const u32 min_insns = arg_u32(args, "min_insns", 5);
    Corpus c;
    char err[256];
    const bool exists = GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
    if (!strcmp(action, "add")) {
        if (exists) {
            if (!corpus_load(&c, path, err, sizeof(err))) return out_error(o, "%s", err);
        } else {
            corpus_init(&c);
        }
        FeatSet fs;
        if (!feat_build(&fs, ctx->an)) { corpus_free(&c); return out_error(o, "out of memory"); }
        for (u32 i = 0; i < fs.count; ++i)      // user names win over the analysis' names
            if (const char* un = db_user_name(ctx->db, fs.f[i].start)) fs.f[i].name = un;
        const char* label = arg_str(args, "label", ctx->prog->path);
        const u32 before = c.entries.count;
        const bool ok = corpus_add(&c, &fs, label, min_insns) && corpus_save(&c, path);
        feat_free(&fs);
        if (ok) {
            out_text(o, "added %u functions of %s; corpus: %u programs, %u functions\n", c.entries.count - before, label, c.progs.count,
                     c.entries.count);
            out_json_u64(o, "added", c.entries.count - before);
            out_json_u64(o, "programs", c.progs.count);
            out_json_u64(o, "functions", c.entries.count);
        }
        corpus_free(&c);
        return ok ? true : out_error(o, "cannot write the corpus file");
    }
    if (strcmp(action, "query") && strcmp(action, "info")) return out_error(o, "action must be add, query or info");
    if (!exists) return out_error(o, "no corpus file %s", arg_str(args, "corpus"));
    if (!corpus_load(&c, path, err, sizeof(err))) return out_error(o, "%s", err);
    if (!strcmp(action, "info")) {
        out_text(o, "%u programs, %u functions\n", c.progs.count, c.entries.count);
        out_json_u64(o, "functions", c.entries.count);
        out_list_begin(o, "programs");
        for (u32 i = 0; i < c.progs.count; ++i) {
            const CorpusProg& p = c.progs.data[i];
            out_obj_begin(o, nullptr);
            out_u64(o, "functions", p.func_count, 7);
            out_text(o, "  %-6s ", p.arch == ARCH_X64 ? "x64" : p.arch == ARCH_X86 ? "x86" : p.arch == ARCH_X86_16 ? "x86-16"
                                 : p.arch == ARCH_ARM64 ? "arm64" : p.arch == ARCH_ARM32 ? "arm32" : "?");
            out_str(o, "label", corpus_name(&c, p.name));
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
        corpus_free(&c);
        return true;
    }
    if (!corpus_index(&c)) { corpus_free(&c); return out_error(o, "out of memory"); }
    FeatSet fs;
    if (!feat_build(&fs, ctx->an)) { corpus_free(&c); return out_error(o, "out of memory"); }
    const f32 min_score = (f32)arg_u32(args, "min_score", 50) / 100.0f;
    char name[256];
    bool ok = true;
    if (arg_has(args, "func")) {
        Rva rva;
        u32 f = NONE;
        if (arg_addr(ctx, args, "func", &rva, o)) {
            f = an_func_at(ctx->an, rva);
            if (f == NONE) f = an_func_containing(ctx->an, rva);
            if (f == NONE) ok = out_error(o, "no function at %016llX", (unsigned long long)ctx_va(ctx, rva));
        } else {
            ok = false;
        }
        if (ok) {
            CorpusEntry q;
            corpus_entry_from(&q, &fs, f);
            CorpusHit hits[64];
            const u32 top = arg_u32(args, "top", 5);
            const u32 n = corpus_query(&c, &q, hits, top < 64 ? (top ? top : 1) : 64, min_score);
            out_text(o, "%s (%u insns): %u hits\n", fname(ctx, f, name, sizeof(name)), fs.f[f].insn_count, n);
            out_list_begin(o, "hits");
            for (u32 i = 0; i < n; ++i) hit_row(o, &c, hits[i]);
            out_list_end(o);
        }
    } else {
        Pager pg;
        pager_init(&pg, ctx, args);
        out_list_begin(o, "functions");
        for (u32 f = 0; f < fs.count; ++f) {
            if (fs.f[f].insn_count < min_insns) continue;
            CorpusEntry q;
            corpus_entry_from(&q, &fs, f);
            CorpusHit h;
            if (!corpus_query(&c, &q, &h, 1, min_score)) continue;
            if (!pager_take(&pg, o)) continue;
            out_obj_begin(o, nullptr);
            out_text(o, "%016llX %-32s ", (unsigned long long)ctx_va(ctx, fs.f[f].start), fname(ctx, f, name, sizeof(name)));
            json_hex(o, "address", ctx_va(ctx, fs.f[f].start));
            out_json_str(o, "function", name);
            out_list_begin(o, "hits");
            hit_row(o, &c, h);
            out_list_end(o);
            out_obj_end(o);
        }
        out_list_end(o);
        pager_end(&pg, o, "functions with a hit");
    }
    feat_free(&fs);
    corpus_free(&c);
    return ok;
}

static const CmdDesc s_corpus = { "corpus", "corpus",
                                  "Similarity corpus file: add this program's functions, query similar functions, or info",
                                  CG_PROJECT, CMD_ARGS(s_corpus_args), CMD_WRITES | CMD_PAGED | CMD_SLOW, cmd_corpus };
CMD_REGISTER(s_corpus);

// ---- oplog ----
// File: {"format": "peregrine-oplog", "version": 1, "input": path, "sha256": hex,
//        "ops": [{"time": "<FILETIME decimal>", "author": s, "rva": "0x..", "table": "name", "sub": n, "value": s | null}]}
// Only text annotations travel: names, comments, prototypes, bookmarks.

static bool oplog_table(u8 t) { return t == UT_NAME || t == UT_COMMENT || t == UT_PROTO || t == UT_BOOKMARK; }
static u8 op_kind(u8 table, u32 sub) { return (u8)((table << 4) | (sub & 15)); }

// Applied text ops of the database as AnnOps (values point into the database pool).
static void local_ops(const Database* db, const char* author, Vec<AnnOp>* out) {
    for (u32 i = 0; i < db->undo_pos; ++i) {
        const Op& op = db->ops.data[i];
        if (!oplog_table(op.table) || op.sub >= 16) continue;
        AnnOp a = {};
        a.time = op.time;
        a.rva = op.rva;
        a.kind = op_kind(op.table, op.sub);
        a.author = author ? author : source_name(op.source);
        a.value = (op.flags & OP_HAS_NEW) ? (op.new_v0 ? db_str(db, op.new_v0) : "") : nullptr;
        vec_push(out, a);
    }
}

static void write_oplog(const CmdCtx* ctx, const AnnOp* ops, u32 n, Vec<char>* text) {
    JsonWriter w;
    jw_init(&w, text);
    jw_obj_begin(&w);
    jw_key(&w, "format");
    jw_str(&w, "peregrine-oplog");
    jw_key(&w, "version");
    jw_u64(&w, 1);
    jw_key(&w, "input");
    jw_str(&w, ctx->db->input_path);
    jw_key(&w, "sha256");
    char hex[65];
    for (u32 i = 0; i < 32; ++i) snprintf(hex + i * 2, 3, "%02x", ctx->db->input_sha256[i]);
    jw_str(&w, hex);
    jw_key(&w, "ops");
    jw_arr_begin(&w);
    for (u32 i = 0; i < n; ++i) {
        const AnnOp& a = ops[i];
        jw_obj_begin(&w);
        char t[24];
        snprintf(t, sizeof(t), "%llu", (unsigned long long)a.time);
        jw_key(&w, "time");
        jw_str(&w, t);
        jw_key(&w, "author");
        jw_str(&w, a.author ? a.author : "");
        jw_key(&w, "rva");
        jw_hex(&w, a.rva);
        jw_key(&w, "table");
        jw_str(&w, table_name((u8)(a.kind >> 4)));
        jw_key(&w, "sub");
        jw_u64(&w, a.kind & 15);
        jw_key(&w, "value");
        if (a.value) jw_str(&w, a.value);
        else jw_null(&w);
        jw_obj_end(&w);
    }
    jw_arr_end(&w);
    jw_obj_end(&w);
    buf_append(text, "\n", 1);
}

// Reads an op-log file into `ops` (strings point into `doc`).
static bool read_oplog(const char* path, JsonDoc* doc, Vec<AnnOp>* ops, char* err, u32 cap) {
    wchar_t w[1024];
    MappedFile f = {};
    if (!wide_from_utf8(w, 1024, path) || !file_map(&f, w)) { snprintf(err, cap, "cannot read %s", path); return false; }
    *doc = {};
    const bool parsed = f.size < 0x7FFFFFFF && json_parse(doc, (const char*)f.data, (u32)f.size);
    file_unmap(&f);
    if (!parsed) { snprintf(err, cap, "%s: %s", path, doc->err[0] ? doc->err : "too large"); return false; }
    if (strcmp(json_str(doc, json_get(doc, 0, "format")), "peregrine-oplog")) { snprintf(err, cap, "%s: not an op log", path); return false; }
    const u32 arr = json_get(doc, 0, "ops");
    if (json_kind(doc, arr) != JSON_ARRAY) { snprintf(err, cap, "%s: no ops", path); return false; }
    for (u32 n = json_node(doc, arr)->first; n != JSON_NONE; n = json_node(doc, n)->next) {
        if (json_kind(doc, n) != JSON_OBJECT) continue;
        u8 table = UT_COUNT;
        const char* tn = json_str(doc, json_get(doc, n, "table"));
        for (u8 t = 0; t < UT_COUNT; ++t)
            if (!strcmp(tn, table_name(t))) table = t;
        u64 time = 0, sub = 0;
        const char* rs = json_str(doc, json_get(doc, n, "rva"));
        char* end = nullptr;
        const u64 rva = _strtoui64(rs, &end, 16);
        if (table == UT_COUNT || !oplog_table(table) || !json_u64(doc, json_get(doc, n, "time"), &time) ||
            !json_u64(doc, json_get(doc, n, "sub"), &sub) || sub >= 16 || !rs[0] || end == rs || rva >= RVA_NONE)
            continue;                       // unknown / malformed op: skipped
        if (table == UT_COMMENT ? sub >= CMT_KIND_COUNT : sub != 0) continue;
        const u32 v = json_get(doc, n, "value");
        AnnOp a = {};
        a.time = time;
        a.rva = (Rva)rva;
        a.kind = op_kind(table, (u32)sub);
        a.author = json_str(doc, json_get(doc, n, "author"));
        a.value = json_kind(doc, v) == JSON_STRING ? json_str(doc, v) : nullptr;
        vec_push(ops, a);
    }
    return true;
}

static const ArgDesc s_oplog_args[] = {
    { "action", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL,
      "export (this database's log to the file), import (merge the file's log in and apply it), merge (merge only, "
      "list conflicts; --out writes the merged log)" },
    { "file", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Op-log file (JSON)" },
    { "author", ARG_STRING, 0, "Author recorded for this database's ops (default: the edit source: gui / cli / agent)" },
    { "out", ARG_STRING, 0, "merge: write the merged log here" },
    { "keep_local", ARG_BOOL, 0, "import: conflicts keep this database's value (default: the later edit wins)" },
};

static bool cmd_oplog(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const char* action = arg_str(args, "action");
    const char* file = arg_str(args, "file");
    const char* author = arg_str(args, "author");
    Vec<AnnOp> local = {};
    local_ops(ctx->db, author, &local);
    if (!strcmp(action, "export")) {
        Vec<char> text = {};
        write_oplog(ctx, local.data, local.count, &text);
        const bool ok = write_file(file, text);
        vec_free(&text);
        const u32 n = local.count;
        vec_free(&local);
        if (!ok) return out_error(o, "cannot write %s", file);
        out_text(o, "exported %u ops to %s\n", n, file);
        out_json_u64(o, "ops", n);
        return true;
    }
    const bool import = !strcmp(action, "import");
    if (!import && strcmp(action, "merge")) { vec_free(&local); return out_error(o, "action must be export, import or merge"); }
    JsonDoc doc;
    Vec<AnnOp> remote = {};
    char err[600];
    if (!read_oplog(file, &doc, &remote, err, sizeof(err))) {
        vec_free(&local);
        json_free(&doc);
        return out_error(o, "%s", err);
    }
    OpMerge m;
    bool ok = oplog_merge(local.data, local.count, remote.data, remote.count, &m);
    if (ok) {
        out_text(o, "local %u ops, file %u ops, shared %u, merged %u, conflicts %u\n", local.count, remote.count, m.shared, m.ops.count,
                 m.conflicts.count);
        out_json_u64(o, "local", local.count);
        out_json_u64(o, "remote", remote.count);
        out_json_u64(o, "shared", m.shared);
        out_json_u64(o, "merged", m.ops.count);
        const bool keep_local = arg_bool(args, "keep_local");
        out_list_begin(o, "conflicts");
        for (u32 i = 0; i < m.conflicts.count; ++i) {
            const OpConflict& c = m.conflicts.data[i];
            const u8 winner = import && keep_local ? 0 : c.winner;
            out_text(o, "  conflict %016llX %-8s here: %s (%s)  file: %s (%s)  -> %s\n", (unsigned long long)ctx_va(ctx, c.rva),
                     table_name((u8)(c.kind >> 4)), c.a.value ? c.a.value : "(removed)", c.a.author, c.b.value ? c.b.value : "(removed)",
                     c.b.author, winner ? "file" : "here");
            out_obj_begin(o, nullptr);
            json_hex(o, "address", ctx_va(ctx, c.rva));
            out_json_str(o, "table", table_name((u8)(c.kind >> 4)));
            out_json_str(o, "here", c.a.value);
            out_json_str(o, "file", c.b.value);
            out_json_str(o, "winner", winner ? "file" : "here");
            out_obj_end(o);
        }
        out_list_end(o);
        if (import) {
            // Final value per key after the merge vs what the database holds now.
            AnnOp* fin = (AnnOp*)malloc(((size_t)m.ops.count + 1) * sizeof(AnnOp));
            Vec<TextEdit> edits = {};
            const u32 nf = fin ? oplog_final_state(m.ops.data, m.ops.count, fin, true) : 0;
            ok = fin != nullptr;
            for (u32 i = 0; i < nf; ++i) {
                const u8 table = (u8)(fin[i].kind >> 4), sub = fin[i].kind & 15;
                if (keep_local) {
                    bool conflict = false;
                    for (u32 k = 0; k < m.conflicts.count && !conflict; ++k)
                        conflict = m.conflicts.data[k].rva == fin[i].rva && m.conflicts.data[k].kind == fin[i].kind;
                    if (conflict) continue;
                }
                const UserRec* cur = db_find(ctx->db, table, fin[i].rva, sub);
                const char* now = cur ? (cur->v0 ? db_str(ctx->db, cur->v0) : "") : nullptr;
                const bool same = (!now && !fin[i].value) || (now && fin[i].value && !strcmp(now, fin[i].value));
                if (!same) vec_push(&edits, TextEdit{ fin[i].rva, table, sub, fin[i].value });
            }
            const u32 applied = edits.count ? db_set_texts(ctx->db, edits.data, edits.count, ctx->source) : 0;
            out_text(o, "applied %u changes (one undo step)\n", applied);
            out_json_u64(o, "applied", applied);
            vec_free(&edits);
            free(fin);
        } else if (arg_has(args, "out")) {
            Vec<char> text = {};
            write_oplog(ctx, m.ops.data, m.ops.count, &text);
            ok = write_file(arg_str(args, "out"), text);
            vec_free(&text);
            if (ok) out_text(o, "merged log written to %s\n", arg_str(args, "out"));
            else out_error(o, "cannot write %s", arg_str(args, "out"));
        }
        oplog_merge_free(&m);
    } else {
        out_error(o, "out of memory");
    }
    vec_free(&local);
    vec_free(&remote);
    json_free(&doc);
    return ok;
}

static const CmdDesc s_oplog = { "oplog", "oplog",
                                 "Annotation op log: export this database's edits, import / merge another user's log (conflicts listed)",
                                 CG_DATABASE, CMD_ARGS(s_oplog_args), CMD_MUTATES | CMD_WRITES, cmd_oplog };
CMD_REGISTER(s_oplog);
