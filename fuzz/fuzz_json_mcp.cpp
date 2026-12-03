// libFuzzer harness: RFC 8259 JSON parser and MCP JSON-RPC 2.0 handler (scratch CmdCtx, no open file).
#include "api/api.h"
#include "arch/x86.h"
#include "core/json.h"
#include "mcp/mcp.h"
#include <string.h>

namespace {
constexpr u32 FUZZ_MAX_MSG = 1024u * 1024u;
constexpr u32 FUZZ_MAX_WALK = 64u;

bool req_invokes_unsafe_tool(const JsonDoc* d, u32 obj) {
    if (json_kind(d, obj) != JSON_OBJECT) return false;
    const u32 method = json_get(d, obj, "method");
    if (json_kind(d, method) != JSON_STRING) return false;
    if (strcmp(json_str(d, method), "tools/call") != 0) return false;
    const u32 params = json_get(d, obj, "params");
    if (json_kind(d, params) != JSON_OBJECT) return false;
    const u32 name = json_get(d, params, "name");
    if (json_kind(d, name) != JSON_STRING) return false;
    const CmdDesc* c = cmd_find(json_str(d, name));
    // Skip tools that write files or invoke slow/filesystem-touching operations during fuzzing.
    return c && ((c->flags & (CMD_WRITES | CMD_SLOW)) != 0);
}

bool has_unsafe_tool(const JsonDoc* d) {
    if (!d->nodes.count) return false;
    if (json_kind(d, 0) == JSON_OBJECT) return req_invokes_unsafe_tool(d, 0);
    if (json_kind(d, 0) == JSON_ARRAY) {
        for (u32 ch = d->nodes.data[0].first; ch != JSON_NONE; ch = d->nodes.data[ch].next) {
            if (req_invokes_unsafe_tool(d, ch)) return true;
        }
    }
    return false;
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const u8* data, size_t size) {
    static const bool s_init = (x86_init(), true);
    (void)s_init;
    if (!data) return 0;

    const u32 len = size > FUZZ_MAX_MSG ? FUZZ_MAX_MSG : (u32)size;

    // 1. Direct JSON parser + accessors + escaper.
    JsonDoc doc = {};
    bool skip_mcp = false;
    if (json_parse(&doc, (const char*)data, len)) {
        const u32 limit = doc.nodes.count < FUZZ_MAX_WALK ? doc.nodes.count : FUZZ_MAX_WALK;
        Vec<char> esc = {};
        for (u32 i = 0; i < limit; ++i) {
            u64 uv = 0;
            bool bv = false;
            (void)json_u64(&doc, i, &uv);
            (void)json_bool(&doc, i, &bv);
            const char* s = json_str(&doc, i);
            if (s && s[0]) json_escape(&esc, s, (u32)strlen(s));
        }
        vec_free(&esc);
        skip_mcp = has_unsafe_tool(&doc);
    }
    json_free(&doc);

    // 2. MCP JSON-RPC 2.0 dispatch with a scratch CmdCtx (no open file).
    if (!skip_mcp) {
        CmdCtx ctx = {};
        ctx_init(&ctx, SRC_AGENT);
        ctx.out_cap = 64u * 1024u;

        McpServer srv = {};
        mcp_init(&srv, &ctx);
        srv.hard_cap = 64u * 1024u;

        Vec<char> out = {};
        mcp_handle(&srv, (const char*)data, len, &out);
        vec_free(&out);
        ctx_free(&ctx);
    }

    return 0;
}
