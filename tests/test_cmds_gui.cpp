// GUI view commands (gui_state / gui_goto / gui_tab, open_binary in the GUI): registered MCP / palette only, clean
// errors without the GUI's hooks, and routed through CmdCtx.ui with a fake set of hooks.
#include "test.h"
#include "api/api.h"
#include "api/ui_hooks.h"
#include <stdio.h>
#include <string.h>

namespace {
struct FakeGui {
    u32 cur;
    u32 nav_calls;
    Rva nav_rva;
    u8 nav_panel;
    u32 select_calls;
    u32 opens;
    char opened[1024];
    LoadOptions lo;
    char member[512];
    Rva cursor;
};
}  // namespace

static FakeGui s_fake;

static const char* const FAKE_PATHS[2] = { "C:\\bins\\first.exe", "C:\\bins\\second.dll" };

static u32 fake_tab_count(void*) { return 2; }

static bool fake_tab_info(void*, u32 i, CmdUiTab* out) {
    *out = {};
    if (i >= 2) return false;
    snprintf(out->path, sizeof(out->path), "%s", FAKE_PATHS[i]);
    snprintf(out->name, sizeof(out->name), "%s", i ? "second.dll" : "first.exe");
    out->active = i == s_fake.cur;
    out->state = i ? CUT_ANALYSING : CUT_READY;
    return true;
}

static bool fake_view(void*, CmdUiView* v) {
    *v = {};
    snprintf(v->focus, sizeof(v->focus), "Decompiler");
    v->cursor = s_fake.cursor;
    v->sel_lo = s_fake.cursor;
    v->sel_hi = s_fake.cursor + 8;
    v->back = 3;
    v->decomp = true;
    v->decomp_func = s_fake.cursor;
    v->decomp_line = 4;
    v->decomp_rva = s_fake.cursor;
    snprintf(v->decomp_text, sizeof(v->decomp_text), "return fake_line;");
    return true;
}

static bool fake_navigate(void*, Rva rva, u8 panel, char*, u32) {
    ++s_fake.nav_calls;
    s_fake.nav_rva = rva;
    s_fake.nav_panel = panel;
    return true;
}

static bool fake_select_tab(void*, u32 i) {
    ++s_fake.select_calls;
    s_fake.cur = i;
    return i < 2;
}

static bool fake_open_file(void*, const char* path, const LoadOptions* opts, bool* already, char*, u32) {
    ++s_fake.opens;
    snprintf(s_fake.opened, sizeof(s_fake.opened), "%s", path);
    s_fake.lo = opts ? *opts : LoadOptions{};
    snprintf(s_fake.member, sizeof(s_fake.member), "%s", opts && opts->member ? opts->member : "");
    s_fake.lo.member = nullptr;         // points into the command's scratch context
    *already = !_stricmp(path, FAKE_PATHS[0]);
    s_fake.cur = *already ? 0 : 1;
    return true;
}

static CmdUi s_fake_ui = { nullptr, fake_tab_count, fake_tab_info, fake_view, fake_navigate, fake_select_tab, fake_open_file };

static bool gui_run(CmdCtx* ctx, const char* line, CmdOut* out, bool json = false) {
    out_init(out, json, 0);
    const bool ok = cmd_run_line(ctx, line, out);
    if (!ok && g_verbose) printf("    '%s': %s\n", line, out->err);
    return ok;
}

static bool out_has(const CmdOut& o, const char* s) { return o.buf.data && strstr(o.buf.data, s); }

TEST(test_cmds_gui_registered, "commands: gui_* registered, CLI-hidden, error without the GUI") {
    static const char* const names[] = { "gui_state", "gui_goto", "gui_tab", "open_binary" };
    for (const char* n : names) {
        const CmdDesc* c = cmd_find(n);
        CHECKF(c && (c->flags & CMD_CLI_HIDDEN) && !(c->flags & CMD_MCP_HIDDEN), "%s", n);
    }
    CHECK(!(cmd_find("gui_state")->flags & (CMD_MUTATES | CMD_WRITES)));
    CHECK(!(cmd_find("gui_goto")->flags & (CMD_MUTATES | CMD_WRITES)));
    CHECK(cmd_find("gui_tab")->flags & CMD_WRITES);
    CmdCtx ctx;
    ctx_init(&ctx, SRC_AGENT);
    CHECK(!ctx.ui);
    static const char* const lines[] = { "gui_state", "gui_goto 0x1000", "gui_goto main --panel hex", "gui_tab --index 0" };
    for (const char* line : lines) {
        CmdOut o;
        CHECKF(!gui_run(&ctx, line, &o) && strstr(o.err, "only in a GUI session"), "%s: %s", line, o.err);
        out_free(&o);
    }
    ctx_free(&ctx);
}

TEST(test_cmds_gui_hooks, "commands: gui_state / gui_goto / gui_tab / open_binary route through CmdCtx.ui") {
    s_fake = {};
    CmdCtx ctx;
    ctx_init(&ctx, SRC_AGENT);
    ctx.deterministic = true;
    ctx.ui = &s_fake_ui;
    CmdOut o;

    // No file open (the GUI's no-file context): open_binary goes to the hook with the parsed load options.
    CHECK(gui_run(&ctx, "open_binary C:\\bins\\other.bin --format raw --arch x64 --base 0x10000 --member a/b --no-pdb", &o));
    CHECK(s_fake.opens == 1 && !strcmp(s_fake.opened, "C:\\bins\\other.bin"));
    CHECK(s_fake.lo.format == FMT_RAW && s_fake.lo.arch == ARCH_X64 && s_fake.lo.has_base && s_fake.lo.base == 0x10000);
    CHECK(s_fake.lo.no_pdb && !strcmp(s_fake.member, "a/b"));
    CHECK(out_has(o, "opened a new tab 1") && out_has(o, "analysing"));
    CHECK(!ctx.prog && !ctx.owned);     // the context itself opened nothing
    out_free(&o);
    CHECK(gui_run(&ctx, "open_binary C:\\bins\\first.exe", &o) && out_has(o, "switched to the open tab 0"));
    out_free(&o);
    CHECK(!gui_run(&ctx, "open_binary C:\\bins\\x.exe --pdb C:\\x.pdb", &o) && strstr(o.err, "pdb"));
    out_free(&o);
    CHECK(!gui_run(&ctx, "open_binary C:\\bins\\x.exe --format nope", &o));
    out_free(&o);
    CHECK(s_fake.opens == 2);
    // gui_goto needs the program; gui_state still lists the tabs.
    CHECK(!gui_run(&ctx, "gui_goto 0x1000", &o) && strstr(o.err, "no file is open"));
    out_free(&o);
    CHECK(gui_run(&ctx, "gui_state", &o) && out_has(o, "first.exe") && out_has(o, "second.dll") && out_has(o, "analysing"));
    out_free(&o);

    // Tabs by index, path and file name.
    CHECK(gui_run(&ctx, "gui_tab --index 1", &o) && s_fake.cur == 1 && out_has(o, "second.dll"));
    out_free(&o);
    CHECK(gui_run(&ctx, "gui_tab --path c:\\BINS\\first.exe", &o) && s_fake.cur == 0);
    out_free(&o);
    CHECK(gui_run(&ctx, "gui_tab --path second.dll", &o) && s_fake.cur == 1);
    out_free(&o);
    CHECK(!gui_run(&ctx, "gui_tab --index 7", &o));
    out_free(&o);
    CHECK(!gui_run(&ctx, "gui_tab --path nothing.exe", &o));
    out_free(&o);
    CHECK(!gui_run(&ctx, "gui_tab", &o));
    out_free(&o);

    // With a program: addresses resolve against it and go to the hooks as Rvas.
    char path[512], err[512];
    if (!ctx_open(&ctx, fixture_path("basic_x64_o2.exe", path, sizeof(path)), nullptr, false, err, sizeof(err))) {
        CHECKF(false, "open: %s", err);
        ctx_free(&ctx);
        return;
    }
    ctx.db_path[0] = 0;
    const Rva entry = ctx.prog->img.entry;
    s_fake.cursor = entry;
    char line[128];
    snprintf(line, sizeof(line), "gui_goto 0x%llX --panel decompiler", (unsigned long long)ctx_va(&ctx, entry));
    CHECK(gui_run(&ctx, line, &o) && s_fake.nav_calls == 1 && s_fake.nav_rva == entry && s_fake.nav_panel == CUP_DECOMPILER);
    out_free(&o);
    CHECK(gui_run(&ctx, "gui_goto main", &o) && s_fake.nav_calls == 2 && s_fake.nav_panel == CUP_LISTING);
    out_free(&o);
    CHECK(!gui_run(&ctx, "gui_goto main --panel nowhere", &o) && s_fake.nav_calls == 2);
    out_free(&o);
    CHECK(!gui_run(&ctx, "gui_goto no_such_name_here", &o) && s_fake.nav_calls == 2);
    out_free(&o);
    CHECK(gui_run(&ctx, "gui_state", &o) && out_has(o, "Decompiler") && out_has(o, "return fake_line;") &&
          out_has(o, "(8 bytes)"));
    out_free(&o);
    CHECK(gui_run(&ctx, "gui_state --json", &o, true));
    JsonDoc d = {};
    CHECK(o.buf.data && json_parse(&d, o.buf.data, o.buf.count));
    const u32 cur = json_get(&d, 0, "cursor");
    char want[32];
    snprintf(want, sizeof(want), "0x%llX", (unsigned long long)ctx_va(&ctx, entry));
    const char* got = cur != JSON_NONE ? json_str(&d, json_get(&d, cur, "address")) : nullptr;
    CHECKF(got && !_stricmp(got, want), "cursor %s, want %s", got ? got : "-", want);
    const u32 tabs = json_get(&d, 0, "tabs");
    CHECK(json_kind(&d, tabs) == JSON_ARRAY && json_node(&d, tabs)->count == 2);
    const u32 dec = json_get(&d, 0, "decompiler");
    u64 dline = 0;
    CHECK(dec != JSON_NONE && json_u64(&d, json_get(&d, dec, "line"), &dline) && dline == 5);
    json_free(&d);
    out_free(&o);
    // An owned context keeps the CLI behaviour (open_binary replaces its program), hooks or not.
    CHECK(ctx.owned);
    ctx_free(&ctx);
}
