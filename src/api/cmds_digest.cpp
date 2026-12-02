// `analysis-digest`: a hash per analysis table (db/an_cache.h; timings left out), to check that a change keeps the
// analysis identical: `bench <files> --ops analysis-digest` before and after (DESIGN.md §6.20).
#include "api/api.h"
#include "db/an_cache.h"
#include <stdio.h>

namespace {

bool cmd_analysis_digest(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    (void)args;
    AnDigest d[64];
    const u32 n = an_cache_digest(ctx->an, d, 64);
    out_list_begin(o, "tables");
    for (u32 i = 0; i < n; ++i) {
        out_obj_begin(o, nullptr);
        out_u64(o, "id", d[i].id, 3);
        out_text(o, "  ");
        out_u64(o, "count", d[i].count, 10);
        out_text(o, "  ");
        char h[20];
        snprintf(h, sizeof(h), "%016llx", (unsigned long long)d[i].hash);
        out_str(o, "hash", h);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    return true;
}

const CmdDesc s_digest = { "analysis_digest", "analysis-digest", "Hash of every analysis table (identical-output checks)",
                           CG_PROGRAM, CMD_NO_ARGS, CMD_MCP_HIDDEN, cmd_analysis_digest };

}  // namespace

CMD_REGISTER(s_digest);
