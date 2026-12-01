// Diff commands (src/api/cmds_diff.cpp): golden outputs of diff / diff-function on the version fixtures, annotation
// porting between two databases as one undo step, op-log export / import with a conflict, corpus add / query / info.
// Goldens: tests/golden/diff_*.txt (missing ones are created; PG_UPDATE_GOLDEN=1 rewrites them).
#include "test.h"
#include "api/api.h"
#include "diff/port_db.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool dapi_open(CmdCtx* ctx, const char* file, u8 source) {
    ctx_init(ctx, source);
    ctx->deterministic = true;
    char path[512], err[512];
    if (!ctx_open(ctx, fixture_path(file, path, sizeof(path)), nullptr, false, err, sizeof(err))) {
        CHECKF(false, "open %s: %s", file, err);
        return false;
    }
    ctx->db_path[0] = 0;
    return true;
}

static bool dapi_run(CmdCtx* ctx, const char* line, CmdOut* out, bool json = false) {
    out_init(out, json, 0);
    const bool ok = cmd_run_line(ctx, line, out);
    if (!out->buf.data) buf_append(&out->buf, "", 0);
    return ok;
}

static void dapi_temp(const char* name, char* out, u32 cap) {
    char dir[MAX_PATH];
    GetTempPathA(MAX_PATH, dir);
    snprintf(out, cap, "%spg_diffapi_%lu_%s", dir, GetCurrentProcessId(), name);
    for (char* p = out; *p; ++p)
        if (*p == '\\') *p = '/';
}

static Rva dapi_rva(CmdCtx* ctx, const char* name) {
    const Rva r = db_resolve(ctx->db, ctx->an, name);
    CHECKF(r != RVA_NONE, "%s not found", name);
    return r;
}

// ---- goldens ----

static void dapi_replace(Vec<char>* text, const char* from, const char* to) {
    const u32 n = (u32)strlen(from), m = (u32)strlen(to);
    Vec<char> out = {};
    for (u32 i = 0; i < text->count;) {
        if (n && i + n <= text->count && !_strnicmp(text->data + i, from, n)) { buf_append(&out, to, m); i += n; }
        else { buf_append(&out, text->data + i, 1); ++i; }
    }
    vec_free(text);
    *text = out;
}

static void dapi_golden(const char* name, const char* fixture, const char* line_fmt) {
    CmdCtx ctx;
    if (!dapi_open(&ctx, fixture, SRC_CLI)) return;
    char line[1024];
    snprintf(line, sizeof(line), line_fmt, PG_FIXTURE_DIR);
    CmdOut o;
    CHECKF(dapi_run(&ctx, line, &o), "%s: %s", name, o.err);
    Vec<char> text = {};
    buf_printf(&text, "# %s: %s\n", fixture, line_fmt);
    buf_append(&text, o.buf.data, o.buf.count);
    out_free(&o);
    ctx_free(&ctx);
    char dir[512];
    snprintf(dir, sizeof(dir), "%s", PG_FIXTURE_DIR);
    dapi_replace(&text, dir, "<fixtures>");
    for (char* p = dir; *p; ++p)
        if (*p == '/') *p = '\\';
    dapi_replace(&text, dir, "<fixtures>");
    dapi_replace(&text, "%s", "<fixtures>");

    char path[700];
    snprintf(path, sizeof(path), "%s", __FILE__);
    char* slash = strrchr(path, '\\');
    if (!slash) slash = strrchr(path, '/');
    if (slash) snprintf(slash + 1, sizeof(path) - (u32)(slash + 1 - path), "golden\\%s.txt", name);
    char env[8] = {};
    const bool update = GetEnvironmentVariableA("PG_UPDATE_GOLDEN", env, sizeof(env)) && env[0] == '1';
    Vec<char> want = {};
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        char buf[65536];
        DWORD n;
        while (ReadFile(h, buf, sizeof(buf), &n, nullptr) && n)
            for (DWORD i = 0; i < n; ++i)
                if (buf[i] != '\r') buf_append(&want, buf + i, 1);
        CloseHandle(h);
    }
    if (h == INVALID_HANDLE_VALUE || update) {
        HANDLE w = CreateFileA(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        DWORD n;
        if (w != INVALID_HANDLE_VALUE) { WriteFile(w, text.data, text.count, &n, nullptr); CloseHandle(w); }
        printf("  golden %s written\n", name);
    } else {
        CHECKF(want.count == text.count && !memcmp(want.data, text.data, text.count), "golden %s differs (PG_UPDATE_GOLDEN=1 rewrites)",
               name);
    }
    vec_free(&want);
    vec_free(&text);
}

TEST(test_diff_cmd_golden, "diff commands golden") {
    dapi_golden("diff_versions_x64", "diff_a_x64_o2.exe", "diff %s/diff_b_x64_o2.exe");
    dapi_golden("diff_versions_x86_all_json", "diff_a_x86_o2.exe", "diff %s/diff_b_x86_o2.exe --show changes --json");
    dapi_golden("diff_function_branch", "diff_a_x64_o2.exe", "diff-function fx_change_branch %s/diff_b_x64_o2.exe");
}

// ---- porting + op logs ----

TEST(test_diff_cmd_port, "diff commands port + oplog") {
    char pgdb_a[600], log_a[600], log_m[600], line[1500];
    dapi_temp("a.pgdb", pgdb_a, sizeof(pgdb_a));
    dapi_temp("a.oplog.json", log_a, sizeof(log_a));
    dapi_temp("m.oplog.json", log_m, sizeof(log_m));

    // User A annotates version A and saves the database.
    CmdCtx a;
    if (!dapi_open(&a, "diff_a_x64_o2.exe", SRC_GUI)) return;
    const Rva a_branch = dapi_rva(&a, "fx_change_branch"), a_gcd = dapi_rva(&a, "fx_gcd"), a_matrix = dapi_rva(&a, "fx_matrix");
    const u32 fm = an_func_at(a.an, a_matrix);
    const Rva a_insn2 = fm == NONE ? RVA_NONE : a.an->insns[a.an->blocks[a.an->funcs[fm].entry_block].first_insn + 1].rva;
    CHECK(db_set_name(a.db, a_branch, "branchy_v1", SRC_GUI));
    CHECK(db_set_proto(a.db, a_gcd, "int fx_gcd(int a, int b)", SRC_GUI));
    CHECK(db_set_comment(a.db, a_insn2, CMT_EOL, "second instruction", SRC_GUI));
    CHECK(db_set_comment(a.db, a_branch, CMT_FUNC, "changed in B", SRC_GUI));
    char err[256];
    CHECKF(db_save(a.db, pgdb_a, err, sizeof(err)), "save: %s", err);
    CmdOut o;
    snprintf(line, sizeof(line), "oplog export %s --author alice", log_a);
    CHECKF(dapi_run(&a, line, &o), "export: %s", o.err);
    CHECKF(strstr(o.buf.data, "exported 4 ops"), "%s", o.buf.data);
    out_free(&o);

    // Version B, agent: list, then apply as one undo step.
    CmdCtx b;
    if (dapi_open(&b, "diff_b_x64_o2.exe", SRC_AGENT)) {
        const Rva b_branch = dapi_rva(&b, "fx_change_branch"), b_gcd = dapi_rva(&b, "fx_gcd"), b_matrix = dapi_rva(&b, "fx_matrix");
        snprintf(line, sizeof(line), "port-annotations %s", pgdb_a);
        CHECKF(dapi_run(&b, line, &o), "port: %s", o.err);
        CHECKF(strstr(o.buf.data, "branchy_v1") && strstr(o.buf.data, "set 4,") && strstr(o.buf.data, "nothing written"), "%s", o.buf.data);
        out_free(&o);
        CHECK(!db_user_name(b.db, b_branch));
        const u32 ops_before = b.db->ops.count;
        snprintf(line, sizeof(line), "port-annotations %s --apply --json", pgdb_a);
        CHECKF(dapi_run(&b, line, &o, true), "port apply: %s", o.err);
        CHECKF(strstr(o.buf.data, "\"applied\":4"), "%s", o.buf.data);
        out_free(&o);
        const char* nm = db_user_name(b.db, b_branch);
        CHECKF(nm && !strcmp(nm, "branchy_v1"), "name %s", nm ? nm : "(none)");
        const UserRec* pr = db_find(b.db, UT_PROTO, b_gcd);
        CHECK(pr && !strcmp(db_str(b.db, pr->v0), "int fx_gcd(int a, int b)"));
        const u32 fbm = an_func_at(b.an, b_matrix);
        const Rva b_insn2 = fbm == NONE ? RVA_NONE : b.an->insns[b.an->blocks[b.an->funcs[fbm].entry_block].first_insn + 1].rva;
        const char* cm = db_comment_at(b.db, b_insn2, CMT_EOL);
        CHECK(cm && !strcmp(cm, "second instruction"));
        CHECK(db_comment_at(b.db, b_branch, CMT_FUNC) != nullptr);
        bool one_group = b.db->ops.count == ops_before + 4;
        for (u32 i = ops_before; i < b.db->ops.count; ++i)
            one_group &= b.db->ops.data[i].group == b.db->ops.data[ops_before].group && b.db->ops.data[i].source == SRC_AGENT;
        CHECK(one_group);
        CHECK(db_undo(b.db) == 4 && !db_user_name(b.db, b_branch));
        // Running it again on an already ported database: everything "same".
        db_redo(b.db);
        snprintf(line, sizeof(line), "port-annotations %s", pgdb_a);
        CHECK(dapi_run(&b, line, &o) && strstr(o.buf.data, "set 0, same 4"));
        out_free(&o);
        ctx_free(&b);
    }

    // User B on version A: own edits (one conflicting with alice), then imports alice's log.
    CmdCtx c;
    if (dapi_open(&c, "diff_a_x64_o2.exe", SRC_CLI)) {
        Sleep(30);                                   // bob's edits are clearly later than alice's
        CHECK(db_set_name(c.db, a_branch, "bob_name", SRC_CLI));
        CHECK(db_set_name(c.db, a_gcd, "gcd_bob", SRC_CLI));
        snprintf(line, sizeof(line), "oplog merge %s --author bob --out %s", log_a, log_m);
        CHECKF(dapi_run(&c, line, &o), "merge: %s", o.err);
        CHECKF(strstr(o.buf.data, "conflicts 1") && strstr(o.buf.data, "branchy_v1") && strstr(o.buf.data, "-> here"), "%s", o.buf.data);
        out_free(&o);
        CHECK(GetFileAttributesA(log_m) != INVALID_FILE_ATTRIBUTES);
        snprintf(line, sizeof(line), "oplog import %s --author bob", log_a);
        CHECKF(dapi_run(&c, line, &o), "import: %s", o.err);
        CHECKF(strstr(o.buf.data, "applied 3 changes"), "%s", o.buf.data);
        out_free(&o);
        const char* n1 = db_user_name(c.db, a_branch);
        const char* n2 = db_user_name(c.db, a_gcd);
        CHECK(n1 && !strcmp(n1, "bob_name") && n2 && !strcmp(n2, "gcd_bob"));
        CHECK(db_find(c.db, UT_PROTO, a_gcd) && db_comment_at(c.db, a_insn2, CMT_EOL));
        // Importing the same log again changes nothing.
        CHECK(dapi_run(&c, line, &o) && strstr(o.buf.data, "applied 0 changes"));
        out_free(&o);
        ctx_free(&c);
    }
    // GUI direction: the open file is side A of the diff, the annotated other version side B (diff_port_db from_b).
    CmdCtx d;
    if (dapi_open(&d, "diff_b_x64_o2.exe", SRC_GUI)) {
        const Rva d_branch = dapi_rva(&d, "fx_change_branch");
        DiffResult r;
        CHECK(diff_run(&r, d.an, a.an, nullptr));
        DbPort port;
        CHECK(diff_port_db(&r, true, a.db, d.db, true, false, SRC_GUI, &port));
        CHECKF(port.applied == 4 && port.counts[PA_SET] == 4, "from_b: applied %u", port.applied);
        const char* nm = db_user_name(d.db, d_branch);
        CHECK(nm && !strcmp(nm, "branchy_v1"));
        diff_port_db_free(&port);
        diff_free(&r);
        ctx_free(&d);
    }
    ctx_free(&a);
    DeleteFileA(pgdb_a);
    DeleteFileA(log_a);
    DeleteFileA(log_m);
}

TEST(test_diff_cmd_corpus, "diff commands corpus") {
    char corpus[600], line[800];
    dapi_temp("c.pgsim", corpus, sizeof(corpus));
    DeleteFileA(corpus);
    CmdOut o;
    const char* files[] = { "diff_b_x64_o2.exe", "basic_x64_o2.exe" };
    for (const char* f : files) {
        CmdCtx ctx;
        if (!dapi_open(&ctx, f, SRC_CLI)) continue;
        snprintf(line, sizeof(line), "corpus add %s --label %s", corpus, f);
        CHECKF(dapi_run(&ctx, line, &o) && strstr(o.buf.data, "added "), "corpus add: %s", o.err);
        out_free(&o);
        ctx_free(&ctx);
    }
    CmdCtx a;
    if (dapi_open(&a, "diff_a_x64_o2.exe", SRC_CLI)) {
        snprintf(line, sizeof(line), "corpus info %s", corpus);
        CHECK(dapi_run(&a, line, &o) && strstr(o.buf.data, "2 programs") && strstr(o.buf.data, "basic_x64_o2.exe"));
        out_free(&o);
        // fx_gcd is identical in B: its best hit is B's fx_gcd with score 1.
        snprintf(line, sizeof(line), "corpus query %s --func fx_gcd --top 3", corpus);
        CHECKF(dapi_run(&a, line, &o), "query: %s", o.err);
        CHECKF(strstr(o.buf.data, "1.000  ") && strstr(o.buf.data, "fx_gcd"), "%s", o.buf.data);
        out_free(&o);
        snprintf(line, sizeof(line), "corpus query %s --limit 5 --json", corpus);
        CHECK(dapi_run(&a, line, &o, true) && strstr(o.buf.data, "\"next_cursor\":5"));
        out_free(&o);
        ctx_free(&a);
    }
    DeleteFileA(corpus);
}
