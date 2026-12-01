// export_c_header: the user's prototypes as a C header (types/; a file of its own because types.h and decomp.h
// both define CallConv / TK_FUNC).
#include "api/m11.h"
#include "export/export.h"
#include "types/types.h"

// ---- export_c_header ----

namespace {
struct HeaderJob {
    CmdCtx* ctx;
    u32 protos, errors;
    char first_error[256];
};
}  // namespace

// The user's prototypes (UT_PROTO) parsed into a table (bundled type libraries resolve their type names), printed
// as a header.
static bool header_from_protos(void* user, OutBuf* out, char* err, u32 err_cap) {
    HeaderJob* job = (HeaderJob*)user;
    CmdCtx* ctx = job->ctx;
    const Abi abi = ctx->prog->img.abi;
    TypeTable t;
    types_init(&t, abi);
    TypeLibSet libs = {};
    typelibs_open(&libs, abi);
    const TypeTable* lib_ptrs[8];
    for (u32 i = 0; i < libs.count; ++i) lib_ptrs[i] = &libs.libs[i];
    ParseOptions po = {};
    po.libs = lib_ptrs;
    po.lib_count = libs.count;
    po.flags = PARSE_REPLACE;
    po.filename = "prototype";
    const Vec<UserRec>& protos = ctx->db->tables[UT_PROTO];
    Vec<char> text = {};
    for (u32 i = 0; i < protos.count; ++i) {
        const char* p = db_str(ctx->db, protos.data[i].v0);
        if (!p || !p[0]) continue;
        text.count = 0;
        buf_printf(&text, "%s;\n", p);
        ParseResult res = {};
        types_parse(&t, text.data, text.count, &po, &res);
        ++job->protos;
        if (res.errors) {
            if (!job->errors) snprintf(job->first_error, sizeof(job->first_error), "%s", res.messages);
            ++job->errors;
        }
    }
    vec_free(&text);
    Vec<char> hdr = {};
    types_export_header(&t, &hdr);
    out_write(out, hdr.data ? hdr.data : "", hdr.count);
    vec_free(&hdr);
    typelibs_close(&libs);
    types_free(&t);
    (void)err; (void)err_cap;
    return true;
}

static const ArgDesc s_header_args[] = {
    { "output", ARG_STRING, 0, "File to write (default: the command output)" },
};

static bool cmd_export_c_header(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    HeaderJob job = {};
    job.ctx = ctx;
    OutBuf ob = {};
    char err[256];
    if (!export_c_header(ctx->an, header_from_protos, &job, &ob, err, sizeof(err))) {
        out_free(&ob);
        return out_error(o, "%s", err);
    }
    if (job.errors) {
        char* nl = strchr(job.first_error, '\n');
        if (nl) *nl = 0;
        out_text(o, "// %u of %u prototypes didn't parse, first: %s\n", job.errors, job.protos, job.first_error);
        out_json_u64(o, "parse_errors", job.errors);
    }
    const bool ok = m11_deliver(ctx, args, &ob, o, "C header");
    out_free(&ob);
    return ok;
}

static const CmdDesc s_export_c_header = { "export_c_header", "export-c-header", "C header of the program's user types "
                                           "(function prototypes)", CG_DATABASE, CMD_ARGS(s_header_args), CMD_WRITES,
                                           cmd_export_c_header };
CMD_REGISTER(s_export_c_header);

