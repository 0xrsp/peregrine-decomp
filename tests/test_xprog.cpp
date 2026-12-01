// Cross-program navigation (DESIGN.md §6.15): projects with dependencies, import -> export links across programs,
// callers from other programs, names / prototypes flowing from a library to its callers, the commands and MCP.
#include "test.h"
#include "api/api.h"
#include "db/workspace.h"
#include "mcp/mcp.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

namespace {

bool open_ctx(CmdCtx* ctx, const char* file) {
    ctx_init(ctx, SRC_CLI);
    ctx->deterministic = true;
    char path[512], err[512];
    const bool ok = ctx_open(ctx, fixture_path(file, path, sizeof(path)), nullptr, false, err, sizeof(err));
    CHECKF(ok, "open %s: %s", file, err);
    if (ok) ctx->db_path[0] = 0;            // never write next to the fixtures
    return ok;
}

Rva slot_of(const Program* p, const char* name) {
    for (u32 i = 0; i < p->img.import_count; ++i)
        if (p->img.imports[i].name && !strcmp(p->img.imports[i].name, name)) return p->img.imports[i].iat;
    return RVA_NONE;
}

Rva export_of(const Program* p, const char* name) {
    for (u32 i = 0; i < p->img.export_count; ++i)
        if (p->img.exports[i].name && !strcmp(p->img.exports[i].name, name)) return p->img.exports[i].rva;
    return RVA_NONE;
}

bool run_line(CmdCtx* ctx, const char* line, CmdOut* o, bool json = false) {
    out_init(o, json, 0);
    return cmd_run_line(ctx, line, o);
}

void temp_path(const char* name, char* out, u32 cap) {
    wchar_t w[MAX_PATH];
    GetTempPathW(MAX_PATH, w);
    char dir[MAX_PATH];
    utf8_from_wide(dir, sizeof(dir), w);
    snprintf(out, cap, "%speregrine-xprog-%lu-%s", dir, GetCurrentProcessId(), name);
}

}  // namespace

// PE: the exe's implicit project finds the dll next to it; imports by name and by ordinal resolve to its exports.
TEST(test_xprog_pe_links, "xprog: pe links + callers") {
    const char* exes[] = { "xprog_x64_o2.exe", "xprog_x86_o2.exe" };
    for (u32 e = 0; e < ARRAY_COUNT(exes); ++e) {
        CmdCtx ctx;
        if (!open_ctx(&ctx, exes[e])) continue;
        const char* deps[16];
        const u32 nd = image_dependencies(&ctx.prog->img, deps, 16);
        bool has_dll = false;
        for (u32 i = 0; i < nd; ++i) has_dll |= strstr(deps[i], "dll_x") != nullptr;
        CHECK(has_dll);

        Workspace* ws = ctx_workspace(&ctx, true);
        CHECK(ws && ws_count(ws) == 2 && ctx.ws_prog == 0);
        if (!ws || ws_count(ws) != 2) { ctx_free(&ctx); continue; }
        u32 nlinks;
        const XLink* L = ws_links(ws, &nlinks);
        CHECKF(nlinks == 3, "%s: %u links", exes[e], nlinks);
        u32 by_ord = 0;
        for (u32 i = 0; i < nlinks; ++i) by_ord += L[i].kind == XL_ORDINAL && L[i].from == 0 && L[i].to == 1;
        CHECK(by_ord == 1);

        const Program* dll = ws_program(ws, 1);
        const Rva add_slot = slot_of(ctx.prog, "fx_exported_add");
        const Rva add = export_of(dll, "fx_exported_add");
        const Rva mul = export_of(dll, "fx_exported_mul");
        ProgAddr t;
        CHECK(ws_resolve(ws, 0, add_slot, &t) && t.prog == 1 && t.rva == add);
        // From a call site through the slot (x64: call [rip+slot]) or a j_ thunk (x86 may use either).
        u32 xf;
        const u32 nx = an_xrefs_to(ctx.an, add_slot, &xf);
        CHECK(nx >= 1);
        if (nx) CHECK(ws_resolve(ws, 0, ctx.an->xrefs[xf].from, &t) && t.rva == add);
        CHECK(ws_find_import(ws, 0, "#7") != WS_NONE && ws_find_import(ws, 0, "dll_nope.dll!fx_exported_add") == WS_NONE);

        // Callers of the dll's exports from the exe: fx_exported_add twice (main, use_both), mul once.
        ProgCaller c[16];
        CHECKF(ws_callers(ws, ProgAddr{ 1, add }, c, 16) >= 2, "%s: callers of add", exes[e]);
        const u32 nm = ws_callers(ws, ProgAddr{ 1, mul }, c, 16);
        CHECK(nm >= 1 && c[0].site.prog == 0 && c[0].func != RVA_NONE);
        MapFile map;
        char mp[512];
        char base[64];
        snprintf(base, sizeof(base), "%.*s.map", (int)(strlen(exes[e]) - 4), exes[e]);
        if (map_load(&map, fixture_path(base, mp, sizeof(mp)))) {
            const Rva use_both = map_find(&map, "use_both");
            CHECKF(nm >= 1 && c[0].func == use_both, "%s: mul called from %X, use_both at %X", exes[e], c[0].func, use_both);
            map_free(&map);
        }

        // Library -> caller flow: a user name / prototype on the dll's export shows at the exe's import slot.
        const Rva mul_slot = slot_of(ctx.prog, "fx_exported_mul");
        Database* ddb = ws_database(ws, 1);
        CHECK(ddb && db_set_name(ddb, mul, "lib_multiply", SRC_CLI) && db_set_proto(ddb, mul, "int lib_multiply(int, int)", SRC_CLI));
        char buf[256];
        const char* n = db_name_at(ctx.db, ctx.an, mul_slot, buf, sizeof(buf));
        CHECK(n && !strcmp(n, "lib_multiply"));
        const char* proto = db_proto_at(ctx.db, mul_slot);
        CHECK(proto && !strcmp(proto, "int lib_multiply(int, int)"));
        n = db_name_at(ctx.db, ctx.an, add_slot, buf, sizeof(buf));
        CHECK(n && !strcmp(n, "fx_exported_add"));      // no user name: the import's own name stays
        ddb->dirty = false;         // never saved next to the fixtures
        ctx_free(&ctx);
    }
}

// ELF: libfx_<arch>.so has DT_SONAME libfx.so, which the PIE's DT_NEEDED names.
TEST(test_xprog_elf, "xprog: elf soname links") {
    char proj[MAX_PATH], fx[512];
    temp_path("elf.pgproj", proj, sizeof(proj));
    Workspace ws;
    CHECK(ws_init(&ws, proj));
    CHECK(ws_add(&ws, fixture_path("elf_dyn_x64.elf", fx, sizeof(fx)), nullptr) == 0);
    CHECK(ws_add(&ws, fixture_path("libfx_x64.so", fx, sizeof(fx)), nullptr) == 1);
    CHECK(ws_find_library(&ws, "libfx.so") == 1);
    u32 n;
    ws_links(&ws, &n);
    CHECKF(n >= 3, "elf links: %u", n);         // fx_lib_add, fx_lib_mul, fx_lib_counter (+ versioned)
    const Program* exe = ws_program(&ws, 0);
    const Program* lib = ws_program(&ws, 1);
    ProgAddr t;
    CHECK(exe && lib && ws_resolve(&ws, 0, slot_of(exe, "fx_lib_add"), &t) && t.prog == 1 && t.rva == export_of(lib, "fx_lib_add"));
    WsDep deps[8];
    const u32 nd = ws_dependencies(&ws, 0, deps, 8);
    CHECK(nd >= 1 && deps[0].prog == 1);
    ws_free(&ws);
}

TEST(test_xprog_project_file, "xprog: project deps + members") {
    char dir[MAX_PATH], src[512], exe[MAX_PATH], dll[MAX_PATH], proj[MAX_PATH], err[512];
    temp_path("dir", dir, sizeof(dir));
    CreateDirectoryA(dir, nullptr);
    snprintf(exe, sizeof(exe), "%s\\app.exe", dir);
    snprintf(dll, sizeof(dll), "%s\\dll_x64_o2.dll", dir);
    snprintf(proj, sizeof(proj), "%s\\app.pgproj", dir);
    CHECK(CopyFileA(fixture_path("xprog_x64_o2.exe", src, sizeof(src)), exe, FALSE));
    CHECK(CopyFileA(fixture_path("dll_x64_o2.dll", src, sizeof(src)), dll, FALSE));

    Project pr;
    CHECK(project_init(&pr, proj));
    u32 existing;
    CHECK(project_add(&pr, exe, &existing) == 0);
    CHECK(project_add_dependencies(&pr, 0, 16, err, sizeof(err)) == 1 && pr.programs.count == 2);
    CHECK(project_add(&pr, dll, &existing, "member.o") == 2);      // a member is a separate program
    char db[1100];
    project_db_path(&pr, 2, db, sizeof(db));
    CHECK(strstr(db, "dll_x64_o2.dll#member.o.pgdb") != nullptr);
    CHECK(project_save(&pr, err, sizeof(err)));
    project_free(&pr);
    CHECK(project_load(&pr, proj, err, sizeof(err)) && pr.programs.count == 3 && !strcmp(project_member(&pr, 2), "member.o"));
    project_remove(&pr, 2);
    CHECK(project_save(&pr, err, sizeof(err)));
    project_free(&pr);

    // Commands: open the exe through the project, resolve, rename in the dll, see it from the exe.
    CmdCtx ctx;
    ctx_init(&ctx, SRC_CLI);
    CHECK(ctx_open(&ctx, proj, "app.exe", true, err, sizeof(err)));
    CmdOut o;
    CHECK(run_line(&ctx, "resolve fx_exported_mul", &o) && strstr(o.buf.data, "dll_x64_o2.dll [1]") && strstr(o.buf.data, "by name"));
    out_free(&o);
    CHECK(run_line(&ctx, "resolve --json", &o, true));
    JsonDoc d = {};
    CHECK(json_parse(&d, o.buf.data, o.buf.count));
    u64 resolved = 0;
    CHECK(json_u64(&d, json_get(&d, 0, "resolved"), &resolved) && resolved == 3);
    json_free(&d);
    out_free(&o);
    CHECK(run_line(&ctx, "programs", &o) && strstr(o.buf.data, "2 programs, 3 cross-program links"));
    out_free(&o);
    CHECK(run_line(&ctx, "open-program dll_x64_o2.dll --address fx_exported_mul", &o) && strstr(o.buf.data, "opened program 1"));
    out_free(&o);
    CHECK(run_line(&ctx, "rename fx_exported_mul dll_mul", &o) && run_line(&ctx, "save", &o));
    out_free(&o);
    CHECK(run_line(&ctx, "xrefs dll_mul --project --direction to", &o) && strstr(o.buf.data, "1 references from other programs") &&
          strstr(o.buf.data, "app.exe [0]"));
    out_free(&o);
    CHECK(run_line(&ctx, "open-program 0", &o));
    out_free(&o);
    CHECK(run_line(&ctx, "disasm 0x140001040 --func", &o) && strstr(o.buf.data, "call [dll_mul]"));   // name flowed from the dll
    out_free(&o);
    CHECK(run_line(&ctx, "xrefs fx_exported_add --project --json", &o, true));
    CHECK(json_parse(&d, o.buf.data, o.buf.count));
    const u32 rt = json_get(&d, json_get(&d, 0, "project"), "resolves_to");
    u64 pid = 99;
    CHECK(json_u64(&d, json_get(&d, rt, "program_id"), &pid) && pid == 1);
    json_free(&d);
    out_free(&o);
    ctx_free(&ctx);

    // MCP: open_binary with a project, then resolve_import.
    CmdCtx mctx;
    ctx_init(&mctx, SRC_AGENT);
    McpServer s;
    mcp_init(&s, &mctx);
    Vec<char> reply = {};
    char line[3000], ejs[MAX_PATH * 2], pjs[MAX_PATH * 2];
    u32 k = 0;
    for (const char* p = exe; *p; ++p) { if (*p == '\\') ejs[k++] = '\\'; ejs[k++] = *p; }
    ejs[k] = 0;
    k = 0;
    for (const char* p = proj; *p; ++p) { if (*p == '\\') pjs[k++] = '\\'; pjs[k++] = *p; }
    pjs[k] = 0;
    snprintf(line, sizeof(line), "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"open_binary\","
                                 "\"arguments\":{\"path\":\"%s\",\"project\":\"%s\"}}}", ejs, pjs);
    mcp_handle(&s, line, (u32)strlen(line), &reply);
    CHECKF(reply.data && strstr(reply.data, "\"isError\":false"), "%s", reply.data);
    reply.count = 0;
    const char* call = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"resolve_import\",\"arguments\":{\"import\":\"fx_exported_mul\"}}}";
    mcp_handle(&s, call, (u32)strlen(call), &reply);
    CHECKF(reply.data && strstr(reply.data, "dll_mul") && strstr(reply.data, "\"isError\":false"), "%s", reply.data);
    vec_free(&reply);
    ctx_free(&mctx);

    char db2[MAX_PATH];
    snprintf(db2, sizeof(db2), "%s.pgdb", dll);
    DeleteFileA(db2);
    snprintf(db2, sizeof(db2), "%s.pgdb", exe);
    DeleteFileA(db2);
    DeleteFileA(exe);
    DeleteFileA(dll);
    DeleteFileA(proj);
    RemoveDirectoryA(dir);
}
