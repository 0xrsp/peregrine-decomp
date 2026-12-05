// search_decomp (src/api/cmds_search_decomp.cpp) on the decompiler fixture: substring / regex / case, one function,
// line addresses, paging by function and by hit, the time budget.
#include "test.h"
#include "api/api.h"
#include "zc/json.h"
#include <stdio.h>
#include <string.h>

static bool sdt_open(CmdCtx* ctx) {
    ctx_init(ctx, SRC_CLI);
    ctx->deterministic = true;
    char path[512], err[512];
    if (!ctx_open(ctx, fixture_path("decomp_x64_o2.exe", path, sizeof(path)), nullptr, false, err, sizeof(err))) {
        CHECKF(false, "open decomp_x64_o2.exe: %s", err);
        ctx_free(ctx);
        return false;
    }
    ctx->db_path[0] = 0;
    return true;
}

// Runs a command line with --json and parses the output.
static bool sdt_json(CmdCtx* ctx, const char* line, JsonDoc* d) {
    CmdOut o;
    out_init(&o, true, ctx->out_cap);
    const bool ok = cmd_run_line(ctx, line, &o);
    CHECKF(ok, "%s: %s", line, o.err);
    *d = {};
    const bool parsed = ok && json_parse(d, o.buf.data, o.buf.count);
    CHECKF(!ok || parsed, "%s: bad JSON", line);
    out_free(&o);
    return parsed;
}

static u64 sdt_u64(const JsonDoc* d, u32 obj, const char* key, u64 def = ~0ull) {
    u64 v;
    return json_u64(d, json_get(d, obj, key), &v) ? v : def;
}

// The `functions` entry named `name`, or JSON_NONE.
static u32 sdt_func(const JsonDoc* d, const char* name) {
    const JsonNode* fs = json_node(d, json_get(d, 0, "functions"));
    if (!fs) return JSON_NONE;
    for (u32 n = fs->first; n != JSON_NONE; n = d->nodes.data[n].next)
        if (!strcmp(json_str(d, json_get(d, n, "name")), name)) return n;
    return JSON_NONE;
}

// Hit `k` of a `functions` entry, or JSON_NONE.
static u32 sdt_hit(const JsonDoc* d, u32 fn, u32 k) {
    const JsonNode* hs = json_node(d, json_get(d, fn, "hits"));
    u32 n = hs ? hs->first : JSON_NONE;
    for (u32 i = 0; i < k && n != JSON_NONE; ++i) n = d->nodes.data[n].next;
    return n;
}

TEST(test_search_decomp_text, "search_decomp: substring, line, address, case") {
    CmdCtx ctx;
    if (!sdt_open(&ctx)) return;
    JsonDoc d;
    if (sdt_json(&ctx, "search-decomp \"/ 7\"", &d)) {
        const u32 fn = sdt_func(&d, "dc_div7");
        CHECK(fn != JSON_NONE);
        const u32 h = sdt_hit(&d, fn, 0);
        CHECK(h != JSON_NONE);
        CHECK(!strcmp(json_str(&d, json_get(&d, h, "text")), "return (a * b + c) / 7;"));
        CHECK(sdt_u64(&d, h, "line") == 3);
        const u64 fva = sdt_u64(&d, fn, "address"), lva = sdt_u64(&d, h, "address");
        CHECKF(lva != ~0ull && lva >= fva && lva < fva + 0x100, "line address %llX, function %llX",
               (unsigned long long)lva, (unsigned long long)fva);
        CHECK(!strcmp(json_str(&d, json_get(&d, 0, "stopped")), "done"));
        CHECK(json_get(&d, 0, "next_cursor") == JSON_NONE);
        CHECK(sdt_u64(&d, 0, "searched") == ctx.an->func_count);
        json_free(&d);
    }
    // ASCII case-insensitive by default; --case is exact.
    if (sdt_json(&ctx, "search-decomp DC_DIV7 --function dc_div7", &d)) {
        CHECK(sdt_u64(&d, 0, "shown") >= 1);
        json_free(&d);
    }
    if (sdt_json(&ctx, "search-decomp DC_DIV7 --function dc_div7 --case", &d)) {
        CHECK(sdt_u64(&d, 0, "shown") == 0);
        json_free(&d);
    }
    // Text output: function header, then line / address / text.
    CmdOut o;
    out_init(&o, false, 0);
    CHECK(cmd_run_line(&ctx, "search-decomp \"/ 7\" --filter dc_div", &o));
    CHECK(o.buf.data && strstr(o.buf.data, "dc_div7  (1 match)") && strstr(o.buf.data, "return (a * b + c) / 7;"));
    CHECK(o.buf.data && strstr(o.buf.data, "names containing 'dc_div'"));
    out_free(&o);
    out_init(&o, false, 0);
    CHECK(!cmd_run_line(&ctx, "search-decomp \"(\" --regex", &o));       // bad regex: an error, no crash
    out_free(&o);
    ctx_free(&ctx);
}

TEST(test_search_decomp_function, "search_decomp: one function, regex, paging by hit") {
    CmdCtx ctx;
    if (!sdt_open(&ctx)) return;
    JsonDoc d;
    if (sdt_json(&ctx, "search-decomp return --function dc_find", &d)) {
        const JsonNode* fs = json_node(&d, json_get(&d, 0, "functions"));
        CHECK(fs && fs->count == 1);
        const u32 fn = sdt_func(&d, "dc_find");
        CHECK(fn != JSON_NONE);
        CHECK(sdt_u64(&d, 0, "total") >= 2);
        bool minus1 = false;
        for (u32 k = 0; sdt_hit(&d, fn, k) != JSON_NONE; ++k)
            minus1 |= !strcmp(json_str(&d, json_get(&d, sdt_hit(&d, fn, k), "text")), "return -1;");
        CHECK(minus1);
        json_free(&d);
    }
    // Paging inside one function: the cursor counts hits.
    char first[256] = {};
    if (sdt_json(&ctx, "search-decomp return --function dc_find --limit 1", &d)) {
        CHECK(sdt_u64(&d, 0, "shown") == 1 && sdt_u64(&d, 0, "next_cursor") == 1);
        snprintf(first, sizeof(first), "%s", json_str(&d, json_get(&d, sdt_hit(&d, sdt_func(&d, "dc_find"), 0), "text")));
        json_free(&d);
    }
    if (sdt_json(&ctx, "search-decomp return --function dc_find --limit 1 --cursor 1", &d)) {
        const char* second = json_str(&d, json_get(&d, sdt_hit(&d, sdt_func(&d, "dc_find"), 0), "text"));
        CHECKF(second[0] && strcmp(second, first), "hit 1 '%s' vs hit 0 '%s'", second, first);
        json_free(&d);
    }
    // Regex (per line).
    if (sdt_json(&ctx, "search-decomp \"dc_div[0-9]+\\(int a\" --regex", &d)) {
        const u32 fn = sdt_func(&d, "dc_div7");
        CHECK(fn != JSON_NONE && sdt_u64(&d, sdt_hit(&d, fn, 0), "line") == 1);
        json_free(&d);
    }
    if (sdt_json(&ctx, "search-decomp \"^\\s+return \\(a\" --regex --function dc_div7", &d)) {
        CHECK(sdt_u64(&d, 0, "shown") == 1);
        json_free(&d);
    }
    ctx_free(&ctx);
}

TEST(test_search_decomp_paging, "search_decomp: paging by function, time budget") {
    CmdCtx ctx;
    if (!sdt_open(&ctx)) return;
    JsonDoc d;
    u64 next = ~0ull, first_va = 0;
    if (sdt_json(&ctx, "search-decomp return --limit 1", &d)) {
        CHECK(sdt_u64(&d, 0, "shown") == 1);
        next = sdt_u64(&d, 0, "next_cursor");
        CHECK(next != ~0ull && next > 0 && next < ctx.an->func_count);
        CHECK(!strcmp(json_str(&d, json_get(&d, 0, "stopped")), "limit"));
        const JsonNode* fs = json_node(&d, json_get(&d, 0, "functions"));
        if (fs && fs->first != JSON_NONE) first_va = sdt_u64(&d, fs->first, "address");
        json_free(&d);
    }
    if (next != ~0ull) {
        char line[128];
        snprintf(line, sizeof(line), "search-decomp return --limit 1 --cursor %llu", (unsigned long long)next);
        if (sdt_json(&ctx, line, &d)) {
            CHECK(sdt_u64(&d, 0, "first_function") == next);
            const JsonNode* fs = json_node(&d, json_get(&d, 0, "functions"));
            CHECK(fs && fs->count == 1);
            const u64 va = fs && fs->first != JSON_NONE ? sdt_u64(&d, fs->first, "address") : 0;
            const u32 fi = an_func_at(ctx.an, (Rva)(va - ctx.prog->img.base));
            CHECK(va && va != first_va && fi != NONE && fi >= next);
            json_free(&d);
        }
    }
    // The time budget stops a page after a function with a cursor to continue from.
    if (sdt_json(&ctx, "search-decomp zz_not_in_any_function --time-ms 1", &d)) {
        const u64 searched = sdt_u64(&d, 0, "searched");
        CHECK(searched >= 1 && searched < ctx.an->func_count);
        CHECK(sdt_u64(&d, 0, "next_cursor") == searched);
        CHECK(!strcmp(json_str(&d, json_get(&d, 0, "stopped")), "time"));
        json_free(&d);
    }
    ctx_free(&ctx);
}
