// `crypto` / list_crypto: crypto tables and constants found by the analysis (analysis/crypto.h).
#include "api/api.h"
#include "analysis/crypto.h"

namespace {

const ArgDesc s_crypto_args[] = {
    { "filter", ARG_STRING, ARGF_POSITIONAL, "Only hits whose label or algorithm contains this text (case-insensitive)" },
    PAGING_ARGS,
};

bool cmd_crypto(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Analysis* a = ctx->an;
    const char* filter = arg_str(args, "filter");
    Pager pg;
    pager_init(&pg, ctx, args);
    out_list_begin(o, "crypto");
    char buf[256];
    for (u32 i = 0; i < a->crypto_count; ++i) {
        const CryptoHit& h = a->crypto[i];
        if (filter && !text_matches(h.name, filter) && !text_matches(h.algorithm, filter)) continue;
        if (!pager_take(&pg, o)) continue;
        const bool data = h.kind == CRYPTO_DATA;
        out_obj_begin(o, nullptr);
        out_hex(o, "address", ctx_va(ctx, h.rva));
        out_text(o, "  ");
        out_str(o, "kind", data ? "table" : "code", -5);
        out_text(o, "  ");
        out_str(o, "algorithm", h.algorithm, -18);
        out_text(o, "  ");
        if (data) {
            out_str(o, "label", h.name, -20);
            out_text(o, "  ");
            out_u64(o, "size", h.size);
            out_text(o, " bytes, %u x u%u%s", h.count, h.width * 8, h.big_endian ? " big-endian" : "");
            out_json_u64(o, "elements", h.count);
            out_json_u64(o, "width", h.width);
            out_bool(o, "big_endian", h.big_endian != 0);
        } else {
            out_str(o, "function", an_func_name(a, h.func, buf, sizeof(buf)), -20);
            out_text(o, "  ");
            out_u64(o, "constants", h.count);
            out_text(o, " distinct constants");
        }
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    pager_end(&pg, o, "crypto hits");
    return true;
}

const CmdDesc s_crypto = { "list_crypto", "crypto",
                           "Crypto tables (AES, DES, Blowfish, SHA / MD5, CRC, Base64, ...) and functions using crypto constants",
                           CG_LISTS, CMD_ARGS(s_crypto_args), CMD_PAGED, cmd_crypto };

}  // namespace

CMD_REGISTER(s_crypto);
