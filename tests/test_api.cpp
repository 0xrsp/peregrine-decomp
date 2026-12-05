// Command table, golden CLI outputs, the MCP server (scripted sessions in-process, over stdio and over the
// named-pipe host + bridge).
//
// Golden files: tests/golden/<case>.txt hold the text output of a command line on a fixture. Missing files are
// created; set PG_UPDATE_GOLDEN=1 to rewrite them all after an intended output change (analysis improvements,
// fixture edits), then review the diff.
#include "test.h"
#include "api/api.h"
#include "mcp/host.h"
#include "mcp/mcp.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- helpers ----

static bool open_fixture(CmdCtx* ctx, const char* file, u8 source = SRC_CLI) {
    ctx_init(ctx, source);
    ctx->deterministic = true;
    char path[512], err[512];
    if (!ctx_open(ctx, fixture_path(file, path, sizeof(path)), nullptr, false, err, sizeof(err))) {
        CHECKF(false, "open %s: %s", file, err);
        return false;
    }
    ctx->db_path[0] = 0;            // tests never write next to the fixtures
    return true;
}

// Runs a CLI-style line; returns the output (caller frees with out_free).
static bool run(CmdCtx* ctx, const char* line, CmdOut* out, bool json = false) {
    out_init(out, json, ctx->out_cap);
    return cmd_run_line(ctx, line, out);
}

static bool contains(const CmdOut& o, const char* s) {
    return o.buf.data && strstr(o.buf.data, s);
}

static const char* golden_dir() {
    static char dir[512];
    if (!dir[0]) {
        snprintf(dir, sizeof(dir), "%s", __FILE__);
        char* slash = strrchr(dir, '\\');
        char* slash2 = strrchr(dir, '/');
        if (slash2 > slash) slash = slash2;
        if (slash) snprintf(slash + 1, sizeof(dir) - (u32)(slash + 1 - dir), "golden");
    }
    return dir;
}

static void replace_all(Vec<char>* text, const char* from, const char* to) {
    const u32 n = (u32)strlen(from), m = (u32)strlen(to);
    if (!n || !text->data) return;
    Vec<char> out = {};
    for (u32 i = 0; i < text->count;) {
        if (i + n <= text->count && !_strnicmp(text->data + i, from, n)) {
            buf_append(&out, to, m);
            i += n;
        } else {
            buf_append(&out, text->data + i, 1);
            ++i;
        }
    }
    vec_free(text);
    *text = out;
}

// Machine-specific bits: the fixture directory (both slash styles) and lines that depend on it (timestamp and
// sizes change with the embedded PDB path).
static void normalize(Vec<char>* text) {
    char dir[512];
    snprintf(dir, sizeof(dir), "%s", PG_FIXTURE_DIR);
    replace_all(text, dir, "<fixtures>");
    for (char* p = dir; *p; ++p)
        if (*p == '/') *p = '\\';
    replace_all(text, dir, "<fixtures>");
    Vec<char> out = {};
    for (u32 i = 0; i < text->count;) {
        u32 end = i;
        while (end < text->count && text->data[end] != '\n') ++end;
        const char* line = text->data + i;
        const bool drop = !strncmp(line, "timestamp ", 10) || !strncmp(line, "pdb ", 4) || !strncmp(line, "size ", 5);
        if (!drop) buf_append(&out, line, end - i + (end < text->count ? 1 : 0));
        i = end + 1;
    }
    vec_free(text);
    *text = out;
}

static bool read_text(const char* path, Vec<char>* out) {
    HANDLE h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    char buf[65536];
    DWORD n;
    while (ReadFile(h, buf, sizeof(buf), &n, nullptr) && n)
        for (DWORD i = 0; i < n; ++i)
            if (buf[i] != '\r') buf_append(out, buf + i, 1);     // checkouts may have CRLF
    CloseHandle(h);
    if (!out->data) buf_append(out, "", 0);
    return true;
}

static void write_text(const char* path, const Vec<char>& text) {
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD n;
    WriteFile(h, text.data, text.count, &n, nullptr);
    CloseHandle(h);
}

namespace {
struct GoldenCase {
    const char* name;       // tests/golden/<name>.txt
    const char* fixture;
    const char* line;       // command line after the file
};
}  // namespace

static const GoldenCase GOLDEN[] = {
    { "dll_x64_exports", "dll_x64_o2.dll", "exports" },
    { "dll_x64_imports", "dll_x64_o2.dll", "imports" },
    { "dll_x64_segments", "dll_x64_o2.dll", "segments" },
    { "dll_x64_info", "dll_x64_o2.dll", "info" },
    { "dll_x64_disasm_add", "dll_x64_o2.dll", "disasm fx_exported_add --func" },
    { "dll_x64_disasm_entry", "dll_x64_o2.dll", "disasm --count 24" },
    { "dll_x64_func_mul", "dll_x64_o2.dll", "func fx_exported_mul" },
    { "dll_x64_xrefs_mul", "dll_x64_o2.dll", "xrefs fx_exported_mul" },
    { "dll_x64_bytes", "dll_x64_o2.dll", "bytes fx_exported_add 40" },
    { "dll_x64_names", "dll_x64_o2.dll", "names fx" },
    { "dll_x64_exports_json", "dll_x64_o2.dll", "exports --json" },
    { "dll_x64_disasm_json", "dll_x64_o2.dll", "disasm fx_exported_mul --func --json" },
    { "demangle", "dll_x64_o2.dll", "demangle ?f@@YAXXZ _ZN1A1fEPKc _RNvCs1234_7mycrate3foo _f@8 plain" },
    { "demangle_name_only_json", "dll_x64_o2.dll", "demangle ??0?$Box@H@@QEAA@XZ _ZNK1A1fEv --name-only --json" },
    { "dll_x86_exports", "dll_x86_o2.dll", "exports" },
    { "dll_x86_disasm_add", "dll_x86_o2.dll", "disasm fx_exported_add --func" },
    { "basic_x64_funcs", "basic_x64_o2.exe", "funcs --limit 25" },
    { "basic_x64_strings", "basic_x64_o2.exe", "strings --limit 20" },
    { "basic_x64_strings_json", "basic_x64_o2.exe", "strings --limit 5 --json" },
    { "basic_x86_funcs", "basic_x86_o2.exe", "funcs --limit 25" },
    { "cpp_x64_names_mangled", "cpp_x64_o2.exe", "names FxCircle --mangled" },
    { "cpp_x64_names_json", "cpp_x64_o2.exe", "names fx_max --json" },
    { "cpp_x64_disasm_make", "cpp_x64_o2.exe", "disasm fx_make --func" },
    { "decomp_x64_div7", "decomp_x64_o2.exe", "decompile dc_div7" },
    { "decomp_x64_branch", "decomp_x64_o2.exe", "decompile dc_branch" },
    { "decomp_x64_buffer_json", "decomp_x64_o2.exe", "decompile dc_buffer --json" },
    { "decomp_x64_il_mod5", "decomp_x64_o2.exe", "il dc_mod5 --level ssa" },
    { "decomp_x86_switch", "decomp_x86_o2.exe", "decompile dc_switch" },
    { "decomp_x86_fma_final", "decomp_x86_o2.exe", "decompile dc_fma --il final" },
    { "decomp_x64_struct", "decomp_x64_o2.exe", "decompile dc_struct" },
    { "decomp_x64_find", "decomp_x64_o2.exe", "decompile dc_find" },
    { "decomp_x64_rename_var", "decomp_x64_o2.exe", "rename_var dc_div7 a total" },      // stored in the database
    { "decomp_x64_renamed", "decomp_x64_o2.exe", "decompile dc_div7" },
    { "decomp_x64_set_equate", "decomp_x64_o2.exe", "set_equate 0x14000148B 1 FILE_SHARE_DELETE" },
    { "decomp_x64_equate", "decomp_x64_o2.exe", "decompile dc_struct" },          // the immediate prints the equate
    { "decomp_x64_find_top", "decomp_x64_o2.exe", "decompile dc_find --decls top --no-fold --inline none" },   // the old layout
    { "decomp_x64_inline_small", "decomp_x64_o2.exe", "decompile dc_use_inline --inline small" },
    { "decomp_x64_set_inline", "decomp_x64_o2.exe", "set_inline dc_small on" },    // always inline (UT_INLINE)
    { "decomp_x64_inline_func", "decomp_x64_o2.exe", "decompile dc_use_inline" },
    { "decomp_cpp_x64_total", "cpp_x64_o2.exe", "decompile fx_total" },
    { "decomp_cpp_x64_catches", "cpp_x64_o2.exe", "decompile fx_catches" },
    { "decomp_elf_cpp_guarded", "dwarf_cpp_x64_o0_d4_tu.elf", "decompile guarded" },     // Itanium LSDA
    { "decomp_seh_x64_seh", "tls_seh_x64_o2.exe", "decompile fx_seh" },
    // search / assembler / patch / export rows (M11); the patch rows come last: they change the open program
    { "dll_x86_search_insn", "dll_x86_o2.dll", "search-insn \"push ebp; mov ebp, esp\" --limit 5" },
    { "dll_x86_search_text", "dll_x86_o2.dll", "search-text fx_exported --encoding ascii --limit 10" },
    { "dll_x86_search_scalar", "dll_x86_o2.dll", "search-scalar 0x10 --limit 8" },
    { "dll_x86_search_bytes_json", "dll_x86_o2.dll", "search-bytes \"55 8B EC\" --limit 3 --json" },
    { "dll_x86_asm", "dll_x86_o2.dll", "asm fx_exported_add \"push ebp; mov ebp, esp; call fx_exported_mul; ret\"" },
    { "dll_x86_listing_add", "dll_x86_o2.dll", "export-listing --function fx_exported_add" },
    { "dll_x86_patch", "dll_x86_o2.dll", "patch fx_exported_add \"CC 90\"" },
    { "dll_x86_patches", "dll_x86_o2.dll", "patches" },
    { "dll_x86_disasm_patched", "dll_x86_o2.dll", "disasm fx_exported_add --count 3" },
};

TEST(test_golden, "golden cli outputs") {
    char update_env[8] = {};
    const bool update = GetEnvironmentVariableA("PG_UPDATE_GOLDEN", update_env, sizeof(update_env)) && update_env[0] == '1';
    CreateDirectoryA(golden_dir(), nullptr);
    const char* open_file = nullptr;
    CmdCtx ctx = {};
    u32 created = 0, updated = 0;
    for (u32 i = 0; i < ARRAY_COUNT(GOLDEN); ++i) {
        const GoldenCase& g = GOLDEN[i];
        if (!open_file || strcmp(open_file, g.fixture)) {
            ctx_free(&ctx);
            if (!open_fixture(&ctx, g.fixture)) return;
            open_file = g.fixture;
        }
        CmdOut o;
        const bool ok = run(&ctx, g.line, &o);
        CHECKF(ok, "%s: %s", g.name, o.err);
        Vec<char> text = {};
        buf_printf(&text, "# %s: %s\n", g.fixture, g.line);
        buf_append(&text, o.buf.data ? o.buf.data : "", o.buf.count);
        if (o.json) buf_append(&text, "\n", 1);
        normalize(&text);
        out_free(&o);

        char path[600];
        snprintf(path, sizeof(path), "%s\\%s.txt", golden_dir(), g.name);
        Vec<char> want = {};
        if (!read_text(path, &want) || update) {
            const bool existed = want.count > 0;
            write_text(path, text);
            if (existed) ++updated;
            else ++created;
        } else if (want.count != text.count || memcmp(want.data, text.data, text.count)) {
            // Report the first differing line.
            u32 line = 1, start = 0, k = 0;
            while (k < want.count && k < text.count && want.data[k] == text.data[k]) {
                if (want.data[k++] == '\n') { ++line; start = k; }
            }
            u32 we = start, ge = start;
            while (we < want.count && want.data[we] != '\n') ++we;
            while (ge < text.count && text.data[ge] != '\n') ++ge;
            CHECKF(false, "golden %s differs at line %u (PG_UPDATE_GOLDEN=1 rewrites):\n    want: %.*s\n    got:  %.*s", g.name, line,
                   (int)(we - start), want.data + start, (int)(ge - start), text.data + start);
        }
        vec_free(&want);
        vec_free(&text);
    }
    ctx_free(&ctx);
    if (created || updated) printf("  golden: %u created, %u updated in %s\n", created, updated, golden_dir());
}

// ---- command table ----

TEST(test_cmd_table, "command table") {
    CHECK(cmd_count() >= 25);
    const char* must[] = { "program_info", "list_segments", "list_imports", "list_exports", "list_functions", "disassemble",
                           "xrefs", "list_strings", "rename", "set_comment", "bookmark", "tag", "define", "create_function",
                           "delete_function", "set_function_end", "set_function_type", "undo", "redo", "save", "list_names",
                           "read_bytes", "history", "open_binary", "get_function", "list_annotations" };
    for (u32 i = 0; i < ARRAY_COUNT(must); ++i) CHECKF(cmd_find(must[i]) != nullptr, "missing command %s", must[i]);
    CHECK(cmd_find("funcs") == cmd_find("list_functions"));
    // Names unique, args well-formed.
    for (u32 i = 0; i < cmd_count(); ++i) {
        const CmdDesc* c = cmd_at(i);
        CHECKF(c->arg_count <= MAX_ARGS && c->help && c->fn, "bad row %s", c->name);
        for (u32 j = i + 1; j < cmd_count(); ++j) {
            CHECKF(strcmp(c->name, cmd_at(j)->name) && strcmp(cmd_cli_name(c), cmd_cli_name(cmd_at(j))), "duplicate %s", c->name);
        }
        if (i) CHECK(cmd_at(i - 1)->group <= c->group);
    }
    // Argument parsing: positional, --name, --name=value, aliases, '-' / '_' equivalence, errors.
    const CmdDesc* d = cmd_find("disasm");
    CmdArgs a;
    char err[256];
    char* argv1[] = { (char*)"0x1000", (char*)"--count=5", (char*)"--func" };
    CHECK(cmd_parse_argv(d, 3, argv1, &a, err, sizeof(err)));
    CHECK(!strcmp(arg_str(&a, "address"), "0x1000") && arg_u32(&a, "count", 0) == 5 && arg_bool(&a, "func"));
    char* argv2[] = { (char*)"--at", (char*)"main" };
    CHECK(cmd_parse_argv(d, 2, argv2, &a, err, sizeof(err)) && !strcmp(arg_str(&a, "address"), "main"));
    char* argv3[] = { (char*)"--count", (char*)"x" };
    CHECK(!cmd_parse_argv(d, 2, argv3, &a, err, sizeof(err)));
    char* argv4[] = { (char*)"a", (char*)"b" };
    CHECK(!cmd_parse_argv(d, 2, argv4, &a, err, sizeof(err)));
    char* argv5[] = { (char*)"--bogus", (char*)"1" };
    CHECK(!cmd_parse_argv(d, 2, argv5, &a, err, sizeof(err)));
    const CmdDesc* sfe = cmd_find("set_function_end");
    char* argv6[] = { (char*)"--no_such" };
    CHECK(!cmd_parse_argv(sfe, 1, argv6, &a, err, sizeof(err)));
    JsonDoc doc = {};
    const char* js = "{\"address\":\"0x10\",\"count\":7,\"func\":true,\"json\":true}";
    CHECK(json_parse(&doc, js, (u32)strlen(js)));
    CHECK(cmd_parse_json(d, &doc, 0, &a, err, sizeof(err)) && arg_u32(&a, "count", 0) == 7 && arg_bool(&a, "func"));
    const char* js2 = "{\"count\":\"many\"}";
    CHECK(json_parse(&doc, js2, (u32)strlen(js2)) && !cmd_parse_json(d, &doc, 0, &a, err, sizeof(err)));
    json_free(&doc);
}

TEST(test_cmd_edits, "commands: edits, paging, errors") {
    CmdCtx ctx;
    if (!open_fixture(&ctx, "dll_x64_o2.dll", SRC_AGENT)) return;
    CmdOut o;
    CHECK(run(&ctx, "rename fx_exported_add my_add", &o) && contains(o, "fx_exported_add -> my_add"));
    out_free(&o);
    CHECK(!run(&ctx, "rename fx_exported_mul my_add", &o) && strstr(o.err, "already refers"));   // duplicate name
    out_free(&o);
    CHECK(!run(&ctx, "rename my_add \"has space\"", &o));
    out_free(&o);
    CHECK(run(&ctx, "comment my_add \"sums two ints\"", &o));
    out_free(&o);
    CHECK(run(&ctx, "comment my_add \"multi\\\\nline\" --kind pre", &o));
    out_free(&o);
    CHECK(run(&ctx, "disasm my_add --func", &o) && contains(o, "my_add:") && contains(o, "; sums two ints"));
    out_free(&o);
    CHECK(run(&ctx, "funcs my_", &o) && contains(o, "my_add") && contains(o, "1 of"));
    out_free(&o);
    CHECK(run(&ctx, "names my_add", &o) && contains(o, "user"));
    out_free(&o);
    CHECK(run(&ctx, "history --source agent", &o) && contains(o, "(agent)"));
    out_free(&o);
    for (u32 i = 0; i < 3; ++i) {
        CHECK(run(&ctx, "undo", &o));
        out_free(&o);
    }
    CHECK(run(&ctx, "funcs my_", &o) && contains(o, "0 of"));
    out_free(&o);
    CHECK(run(&ctx, "undo", &o) && contains(o, "nothing to undo"));
    out_free(&o);
    // Function edits re-run the analysis.
    const u32 before = ctx.an->func_count;
    CHECK(run(&ctx, "func-delete fx_exported_mul", &o));
    out_free(&o);
    CHECK(ctx.an->func_count == before - 1 && an_func_at(ctx.an, 0x1010) == NONE);
    CHECK(run(&ctx, "undo", &o) && ctx.an->func_count == before);
    out_free(&o);
    CHECK(!run(&ctx, "func-create 0x180001001", &o) && strstr(o.err, "inside the instruction"));
    out_free(&o);
    // Paging: cursor / limit and next_cursor.
    CHECK(run(&ctx, "imports --limit 2 --json", &o, true));
    JsonDoc d = {};
    CHECK(json_parse(&d, o.buf.data, o.buf.count));
    u64 next = 0, total = 0;
    CHECK(json_u64(&d, json_get(&d, 0, "next_cursor"), &next) && next == 2);
    CHECK(json_u64(&d, json_get(&d, 0, "total"), &total) && total == ctx.prog->img.import_count);
    CHECK(d.nodes.data[json_get(&d, 0, "imports")].count == 2);
    json_free(&d);
    out_free(&o);
    // Size cap: pagers stop at the cap.
    ctx.out_cap = 300;
    CHECK(run(&ctx, "imports", &o) && contains(o, "--cursor"));
    out_free(&o);
    ctx.out_cap = 0;
    // Errors.
    CHECK(!run(&ctx, "xrefs nowhere_at_all", &o) && strstr(o.err, "not found"));
    out_free(&o);
    CHECK(!run(&ctx, "bogus", &o));
    out_free(&o);
    CHECK(!run(&ctx, "define 0x180001000 sideways", &o));
    out_free(&o);
    CHECK(!run(&ctx, "xrefs", &o) && strstr(o.err, "missing"));
    out_free(&o);
    CHECK(!run(&ctx, "xrefs nowhere --json", &o, true) && contains(o, "\"error\""));
    out_free(&o);
    ctx_free(&ctx);
    // No program open.
    CmdCtx empty;
    ctx_init(&empty, SRC_AGENT);
    CHECK(!run(&empty, "funcs", &o) && strstr(o.err, "no program"));
    out_free(&o);
    ctx_free(&empty);
}

// Save from one context, reopen through the .pgdb in another: edits and the op log come back.
TEST(test_cmd_save_reopen, "commands: save + reopen") {
    char dir[MAX_PATH], src[512], bin[MAX_PATH], dbp[MAX_PATH], err[512];
    wchar_t w[MAX_PATH];
    GetTempPathW(MAX_PATH, w);
    utf8_from_wide(dir, sizeof(dir), w);
    snprintf(bin, sizeof(bin), "%speregrine-api-%lu.dll", dir, GetCurrentProcessId());
    snprintf(dbp, sizeof(dbp), "%s.pgdb", bin);
    CHECK(CopyFileA(fixture_path("dll_x64_o2.dll", src, sizeof(src)), bin, FALSE));
    CmdCtx ctx;
    ctx_init(&ctx, SRC_CLI);
    CHECK(ctx_open(&ctx, bin, nullptr, true, err, sizeof(err)));
    CmdOut o;
    const char* edits[] = { "rename 0x180001010 times", "define 0x180001020 data --size 4", "save" };
    for (u32 i = 0; i < ARRAY_COUNT(edits); ++i) {
        CHECKF(run(&ctx, edits[i], &o), "%s: %s", edits[i], o.err);
        out_free(&o);
    }
    CHECK(!ctx.db->dirty);
    const u32 funcs = ctx.an->func_count;
    ctx_free(&ctx);

    ctx_init(&ctx, SRC_CLI);
    CHECK(ctx_open(&ctx, dbp, nullptr, true, err, sizeof(err)));     // open by the .pgdb
    CHECK(ctx.db && !strcmp(db_user_name(ctx.db, 0x1010), "times") && ctx.db->ops.count == 2);
    CHECK(ctx.an->func_count == funcs && an_insn_at(ctx.an, 0x1020) == NONE);   // the define applied on load
    CHECK(run(&ctx, "undo", &o) && an_insn_at(ctx.an, 0x1020) != NONE);
    out_free(&o);
    ctx_free(&ctx);

    // Project: add the binary, open it through the project.
    char proj[MAX_PATH];
    snprintf(proj, sizeof(proj), "%speregrine-api-%lu.pgproj", dir, GetCurrentProcessId());
    char line[1200];
    ctx_init(&ctx, SRC_CLI);
    snprintf(line, sizeof(line), "project-new \"%s\"", proj);
    CHECKF(run(&ctx, line, &o), "project-new: %s", o.err);
    out_free(&o);
    snprintf(line, sizeof(line), "project-add \"%s\" \"%s\"", proj, bin);
    CHECKF(run(&ctx, line, &o) && contains(o, "added program 0"), "project-add: %s%s", o.err,
           o.buf.data ? o.buf.data : "");
    out_free(&o);
    snprintf(line, sizeof(line), "project-list \"%s\"", proj);
    CHECKF(run(&ctx, line, &o) && contains(o, "1 programs"), "project-list: %s%s", o.err, o.buf.data ? o.buf.data : "");
    out_free(&o);
    snprintf(line, sizeof(line), "open \"%s\" --program 0", proj);
    CHECK(run(&ctx, line, &o) && ctx.db && !strcmp(db_user_name(ctx.db, 0x1010), "times"));
    out_free(&o);
    ctx_free(&ctx);
    DeleteFileA(bin);
    DeleteFileA(dbp);
    DeleteFileA(proj);
}

// ---- MCP ----

namespace {
struct McpSession {
    McpServer server;
    Vec<char> reply;
    JsonDoc doc;
};
}  // namespace

// Sends one line; parses the reply (if any) into s->doc. Returns the reply's root node or JSON_NONE.
static u32 mcp_send(McpSession* s, const char* line) {
    s->reply.count = 0;
    mcp_handle(&s->server, line, (u32)strlen(line), &s->reply);
    if (!s->reply.count) return JSON_NONE;
    CHECKF(s->reply.data[s->reply.count - 1] == '\n', "reply not newline-terminated");
    CHECKF(memchr(s->reply.data, '\n', s->reply.count - 1) == nullptr, "reply spans lines");
    const bool ok = json_parse(&s->doc, s->reply.data, s->reply.count);
    CHECKF(ok, "bad reply JSON: %s", s->reply.data);
    return ok ? 0 : JSON_NONE;
}

static const char* result_text(McpSession* s) {
    const u32 content = json_get(&s->doc, json_get(&s->doc, 0, "result"), "content");
    if (json_kind(&s->doc, content) != JSON_ARRAY || !s->doc.nodes.data[content].count) return "";
    return json_str(&s->doc, json_get(&s->doc, s->doc.nodes.data[content].first, "text"));
}

static bool result_is_error(McpSession* s) {
    bool b = false;
    json_bool(&s->doc, json_get(&s->doc, json_get(&s->doc, 0, "result"), "isError"), &b);
    return b;
}

TEST(test_mcp_session, "mcp scripted session") {
    CmdCtx ctx;
    ctx_init(&ctx, SRC_AGENT);
    ctx.default_limit = 100;
    ctx.out_cap = 32 * 1024;
    McpSession s = {};
    mcp_init(&s.server, &ctx);

    // initialize: known version echoed, unknown -> latest.
    CHECK(mcp_send(&s, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\","
                       "\"capabilities\":{},\"clientInfo\":{\"name\":\"test\",\"version\":\"1\"}}}") == 0);
    const u32 res = json_get(&s.doc, 0, "result");
    CHECK(!strcmp(json_str(&s.doc, json_get(&s.doc, res, "protocolVersion")), "2025-06-18"));
    CHECK(json_get(&s.doc, json_get(&s.doc, res, "capabilities"), "tools") != JSON_NONE);
    CHECK(!strcmp(json_str(&s.doc, json_get(&s.doc, json_get(&s.doc, res, "serverInfo"), "name")), "peregrine"));
    u64 id = 0;
    CHECK(json_u64(&s.doc, json_get(&s.doc, 0, "id"), &id) && id == 1);
    mcp_send(&s, "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"1999-01-01\"}}");
    CHECK(!strcmp(json_str(&s.doc, json_get(&s.doc, json_get(&s.doc, 0, "result"), "protocolVersion")), MCP_SERVER_VERSIONS[1]));     // newest legacy version
    CHECK(!strcmp(json_str(&s.doc, json_get(&s.doc, 0, "id")), "x"));
    CHECK(mcp_send(&s, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}") == JSON_NONE && s.server.session.ready);

    // tools/list: one tool per listed row, each with an object inputSchema.
    CHECK(mcp_send(&s, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}") == 0);
    const u32 tools = json_get(&s.doc, json_get(&s.doc, 0, "result"), "tools");
    u32 listed = 0;
    for (u32 i = 0; i < cmd_count(); ++i) listed += !(cmd_at(i)->flags & CMD_MCP_HIDDEN);
    CHECK(json_kind(&s.doc, tools) == JSON_ARRAY && s.doc.nodes.data[tools].count == listed);
    bool schemas = true, found_rename = false;
    for (u32 t = s.doc.nodes.data[tools].first; t != JSON_NONE; t = s.doc.nodes.data[t].next) {
        const u32 schema = json_get(&s.doc, t, "inputSchema");
        schemas &= !strcmp(json_str(&s.doc, json_get(&s.doc, schema, "type")), "object");
        if (!strcmp(json_str(&s.doc, json_get(&s.doc, t, "name")), "rename")) {
            found_rename = true;
            const u32 req = json_get(&s.doc, schema, "required");
            CHECK(json_kind(&s.doc, req) == JSON_ARRAY && !strcmp(json_str(&s.doc, s.doc.nodes.data[req].first), "address"));
            bool ro = true;
            json_bool(&s.doc, json_get(&s.doc, json_get(&s.doc, t, "annotations"), "readOnlyHint"), &ro);
            CHECK(!ro);
        }
    }
    CHECK(schemas && found_rename);

    // Tools before a program is open fail softly; open_binary opens one.
    mcp_send(&s, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"list_functions\",\"arguments\":{}}}");
    CHECK(result_is_error(&s) && strstr(result_text(&s), "open_binary"));
    char path[512], line[1200];
    fixture_path("dll_x64_o2.dll", path, sizeof(path));
    snprintf(line, sizeof(line), "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"open_binary\","
                                 "\"arguments\":{\"path\":\"%s\",\"no_db\":true}}}", path);
    mcp_send(&s, line);
    CHECK(!result_is_error(&s) && strstr(result_text(&s), "opened"));
    ctx.db_path[0] = 0;
    mcp_send(&s, "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"list_functions\",\"arguments\":{\"limit\":2}}}");
    CHECK(!result_is_error(&s) && strstr(result_text(&s), "2 of") && strstr(result_text(&s), "--cursor 2"));

    // Agent edits: recorded with source agent, undoable.
    mcp_send(&s, "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"rename\",\"arguments\":{\"address\":\"0x180001000\",\"name\":\"agent_add\"}}}");
    CHECK(!result_is_error(&s) && ctx.db->ops.count == 1 && ctx.db->ops.data[0].source == SRC_AGENT);
    mcp_send(&s, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"disassemble\",\"arguments\":{\"address\":\"agent_add\",\"func\":true,\"json\":true}}}");
    CHECK(!result_is_error(&s));
    const u32 sc = json_get(&s.doc, json_get(&s.doc, 0, "result"), "structuredContent");
    CHECK(json_kind(&s.doc, json_get(&s.doc, sc, "lines")) == JSON_ARRAY);
    mcp_send(&s, "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\",\"params\":{\"name\":\"undo\"}}");
    CHECK(!result_is_error(&s) && !db_user_name(ctx.db, 0x1000));

    // Errors: unknown tool (protocol error), bad arguments (tool error), unknown method, parse error, batch.
    mcp_send(&s, "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"no_such_tool\"}}");
    CHECK(json_get(&s.doc, 0, "error") != JSON_NONE);
    mcp_send(&s, "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{\"name\":\"rename\",\"arguments\":{\"bogus\":1}}}");
    CHECK(result_is_error(&s));
    mcp_send(&s, "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/call\",\"params\":{\"name\":\"funcs\"}}");   // CLI alias isn't a tool name
    CHECK(json_get(&s.doc, 0, "error") != JSON_NONE);
    mcp_send(&s, "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"resources/list\"}");
    const u32 err = json_get(&s.doc, 0, "error");
    CHECK(err != JSON_NONE && s.doc.nodes.data[json_get(&s.doc, err, "code")].num == -32601);
    mcp_send(&s, "{not json");
    CHECK(s.doc.nodes.data[json_get(&s.doc, json_get(&s.doc, 0, "error"), "code")].num == -32700);
    mcp_send(&s, "[{\"jsonrpc\":\"2.0\",\"id\":13,\"method\":\"ping\"},{\"jsonrpc\":\"2.0\",\"method\":\"notifications/x\"},{\"jsonrpc\":\"2.0\",\"id\":14,\"method\":\"ping\"}]");
    CHECK(json_kind(&s.doc, 0) == JSON_ARRAY && s.doc.nodes.data[0].count == 2);
    CHECK(mcp_send(&s, "[{\"jsonrpc\":\"2.0\",\"method\":\"notifications/x\"}]") == JSON_NONE);
    CHECK(mcp_send(&s, "   ") == JSON_NONE);

    json_free(&s.doc);
    vec_free(&s.reply);
    ctx_free(&ctx);
}

// ---- named-pipe host + bridge ----

static SRWLOCK s_host_lock = SRWLOCK_INIT;
static CmdCtx s_host_ctx;

static void host_with_ctx(void*, McpCtxFn fn, void* arg) {
    AcquireSRWLockExclusive(&s_host_lock);
    fn(&s_host_ctx, arg);
    ReleaseSRWLockExclusive(&s_host_lock);
}

static HANDLE temp_handle(const char* name, bool write, char* path, u32 cap) {
    wchar_t w[MAX_PATH];
    GetTempPathW(MAX_PATH, w);
    char dir[MAX_PATH];
    utf8_from_wide(dir, sizeof(dir), w);
    snprintf(path, cap, "%speregrine-%s-%lu.txt", dir, name, GetCurrentProcessId());
    return CreateFileA(path, write ? GENERIC_WRITE : GENERIC_READ, FILE_SHARE_READ, nullptr, write ? CREATE_ALWAYS : OPEN_EXISTING, 0, nullptr);
}

TEST(test_mcp_pipe, "mcp pipe host + bridge") {
    if (!open_fixture(&s_host_ctx, "dll_x64_o2.dll", SRC_AGENT)) return;
    McpHostCallbacks cb = { nullptr, host_with_ctx };
    char pipe[256];
    CHECK(mcp_host_start(&cb, pipe, sizeof(pipe)));
    CHECK(strstr(pipe, "peregrine-mcp-") != nullptr);

    char in_path[MAX_PATH], out_path[MAX_PATH];
    HANDLE in = temp_handle("bridge-in", true, in_path, sizeof(in_path));
    const char* script =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\"}}\n"
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"rename\",\"arguments\":{\"address\":\"0x180001010\",\"name\":\"piped\"}}}\n"
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"list_exports\",\"arguments\":{}}}\n";
    DWORD n;
    WriteFile(in, script, (DWORD)strlen(script), &n, nullptr);
    CloseHandle(in);
    in = temp_handle("bridge-in", false, in_path, sizeof(in_path));
    HANDLE out = temp_handle("bridge-out", true, out_path, sizeof(out_path));
    wchar_t wpipe[256];
    wide_from_utf8(wpipe, 256, pipe);
    CHECK(mcp_bridge(in, out, wpipe) == 0);
    CloseHandle(in);
    CloseHandle(out);
    // A second client in parallel with nothing: just connect and leave.
    HANDLE c2 = INVALID_HANDLE_VALUE;
    for (u32 tries = 0; tries < 100 && c2 == INVALID_HANDLE_VALUE; ++tries) {     // the next instance may not exist yet
        c2 = CreateFileW(wpipe, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (c2 == INVALID_HANDLE_VALUE) Sleep(10);
    }
    CHECK(c2 != INVALID_HANDLE_VALUE);
    mcp_host_stop();
    if (c2 != INVALID_HANDLE_VALUE) CloseHandle(c2);

    Vec<char> text = {};
    CHECK(read_text(out_path, &text));
    u32 lines = 0;
    for (u32 i = 0; i < text.count; ++i) lines += text.data[i] == '\n';
    CHECKF(lines == 3, "bridge output has %u lines:\n%s", lines, text.data);
    CHECK(text.data && strstr(text.data, "\"2025-11-25\"") && strstr(text.data, "piped") && !strstr(text.data, "flush"));
    CHECK(db_user_name(s_host_ctx.db, 0x1010) && !strcmp(db_user_name(s_host_ctx.db, 0x1010), "piped"));
    vec_free(&text);
    DeleteFileA(in_path);
    DeleteFileA(out_path);
    ctx_free(&s_host_ctx);
}

// The real executable over stdio: newline-delimited replies, stdout carries only protocol messages.
TEST(test_mcp_stdio_exe, "mcp stdio (peregrine-cli)") {
    char exe[600];
    snprintf(exe, sizeof(exe), "%s/../peregrine-cli.exe", PG_FIXTURE_DIR);
    if (GetFileAttributesA(exe) == INVALID_FILE_ATTRIBUTES) {
        printf("  (skipped: %s not built)\n", exe);
        return;
    }
    char in_path[MAX_PATH], out_path[MAX_PATH], fx[512];
    HANDLE in = temp_handle("stdio-in", true, in_path, sizeof(in_path));
    const char* script =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\"}}\r\n"
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n"
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"program_info\",\"arguments\":{}}}\n"
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\"}";      // last line without a newline
    DWORD n;
    WriteFile(in, script, (DWORD)strlen(script), &n, nullptr);
    CloseHandle(in);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), nullptr, TRUE };
    in = CreateFileA(in_path, GENERIC_READ, FILE_SHARE_READ, &sa, OPEN_EXISTING, 0, nullptr);
    HANDLE out = temp_handle("stdio-out", true, out_path, sizeof(out_path));
    CloseHandle(out);
    out = CreateFileA(out_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, 0, nullptr);
    char cmd[1600];
    snprintf(cmd, sizeof(cmd), "\"%s\" mcp \"%s\" --no-db", exe, fixture_path("dll_x64_o2.dll", fx, sizeof(fx)));
    STARTUPINFOA si = { sizeof(si) };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in;
    si.hStdOutput = out;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi = {};
    const bool started = CreateProcessA(nullptr, cmd, nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CHECK(started);
    DWORD rc = 1;
    if (started) {
        CHECK(WaitForSingleObject(pi.hProcess, 30000) == WAIT_OBJECT_0);
        GetExitCodeProcess(pi.hProcess, &rc);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    CloseHandle(in);
    CloseHandle(out);
    CHECK(rc == 0);
    Vec<char> text = {};
    CHECK(read_text(out_path, &text));
    u32 lines = 0;
    JsonDoc d = {};
    for (u32 i = 0, start = 0; i < text.count; ++i) {
        if (text.data[i] != '\n') continue;
        CHECKF(json_parse(&d, text.data + start, i - start), "stdout line %u is not JSON", lines);
        ++lines;
        start = i + 1;
    }
    CHECKF(lines == 3, "%u reply lines:\n%s", lines, text.data);
    CHECK(text.data && strstr(text.data, "2025-03-26") && strstr(text.data, "functions"));
    json_free(&d);
    vec_free(&text);
    DeleteFileA(in_path);
    DeleteFileA(out_path);
}
