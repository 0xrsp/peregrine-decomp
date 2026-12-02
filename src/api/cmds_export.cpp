// Export commands (export/export.h) with the database's user names and comments, C header of the user prototypes
// (types/), pseudo-C (decomp/), and symbol-map import as user names (one undo step).
#include "api/m11.h"
#include "core/file.h"
#include "core/jobs.h"
#include "decomp/decomp.h"
#include "export/export.h"
#include "export/symmap.h"

#include <stdlib.h>

const char* m11_name_at(void* user, Rva rva, char* buf, u32 cap) {
    CmdCtx* ctx = (CmdCtx*)user;
    return db_name_at(ctx->db, ctx->an, rva, buf, cap);
}

const char* m11_func_name(void* user, u32 func, char* buf, u32 cap) {
    CmdCtx* ctx = (CmdCtx*)user;
    return db_func_name(ctx->db, ctx->an, func, buf, cap);
}

u32 m11_format_insn(void* user, Rva rva, char* buf, u32 cap) {
    CmdCtx* ctx = (CmdCtx*)user;
    return db_format_insn(ctx->db, ctx->an, rva, buf, cap);
}

const char* m11_comment(void* user, Rva rva, u8 kind) {
    CmdCtx* ctx = (CmdCtx*)user;
    const u8 k = kind == EC_EOL ? CMT_EOL : kind == EC_PRE ? CMT_PRE : CMT_FUNC;
    return db_comment_at(ctx->db, rva, k);
}

// Writes the export to `output` when given, else into the command output (text; JSON: a "text" member), cut at the
// context's output cap.
bool m11_deliver(CmdCtx* ctx, const CmdArgs* args, OutBuf* ob, CmdOut* o, const char* what) {
    if (ob->failed) return out_error(o, "out of memory");
    const char* path = arg_str(args, "output");
    if (path && path[0]) {
        wchar_t w[1024];
        wide_path(path, w, ARRAY_COUNT(w));
        char err[256];
        if (!out_save(ob, w, err, sizeof(err))) return out_error(o, "%s: %s", path, err);
        out_text(o, "wrote %s: %s (%u bytes)\n", what, path, ob->v.count);
        out_bool(o, "ok", true);
        out_json_str(o, "path", path);
        out_json_u64(o, "bytes", ob->v.count);
        return true;
    }
    u32 n = ob->v.count;
    const bool cut = ctx->out_cap && n > ctx->out_cap;
    if (cut) n = ctx->out_cap;
    if (o->json) {
        Vec<char> tmp = {};
        buf_append(&tmp, ob->v.data ? ob->v.data : "", n);
        buf_append(&tmp, "", 1);
        out_json_str(o, "text", tmp.data);
        out_bool(o, "truncated", cut);
        vec_free(&tmp);
    } else if (!cut && !o->buf.count && ob->v.data) {     // the whole export is the output: hand the buffer over
        vec_free(&o->buf);
        o->buf = ob->v;
        ob->v = {};
    } else {
        buf_append(&o->buf, ob->v.data ? ob->v.data : "", n);
        if (cut) out_text(o, "\n(truncated at %u bytes: use --output)\n", n);
    }
    return true;
}

// ---- export_listing ----

static const ArgDesc s_listing_args[] = {
    { "output", ARG_STRING, 0, "File to write (default: the command output)" },
    { "function", ARG_ADDR, 0, "Only this function (VA or name)" },
    { "from", ARG_ADDR, 0, "Range start (VA or name)" },
    { "to", ARG_ADDR, 0, "Range end, exclusive" },
    { "no_bytes", ARG_BOOL, 0, "Leave out the instruction bytes column" },
    { "no_xrefs", ARG_BOOL, 0, "Leave out the XREF lines" },
};

static bool cmd_export_listing(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    ListingOpts lo;
    if (arg_has(args, "from") && !arg_addr(ctx, args, "from", &lo.from, o)) return false;
    if (arg_has(args, "to") && !arg_addr(ctx, args, "to", &lo.to, o)) return false;
    if (arg_has(args, "function")) {
        Rva rva;
        if (!arg_addr(ctx, args, "function", &rva, o)) return false;
        u32 f = an_func_at(ctx->an, rva);
        if (f == NONE) f = an_func_containing(ctx->an, rva);
        if (f == NONE) return out_error(o, "no function at %016llX", (unsigned long long)ctx_va(ctx, rva));
        lo.from = ctx->an->funcs[f].start;
        lo.to = ctx->an->funcs[f].end;
    }
    lo.bytes = !arg_bool(args, "no_bytes");
    lo.xrefs = !arg_bool(args, "no_xrefs");
    lo.comment = m11_comment;
    lo.user = ctx;
    const ExportNames names = { m11_name_at, m11_func_name, m11_format_insn, ctx };
    lo.names = &names;
    lo.parallel = !ctx->db->xname;          // workspace name hooks build their link tables lazily
    OutBuf ob = {};
    export_listing(ctx->an, &lo, &ob);
    const bool ok = m11_deliver(ctx, args, &ob, o, "listing");
    out_free(&ob);
    return ok;
}

static const CmdDesc s_export_listing = { "export_listing", "export-listing", "Listing text (whole program, a range or a "
                                          "function) with user names and comments", CG_DATABASE, CMD_ARGS(s_listing_args),
                                          CMD_WRITES | CMD_SLOW, cmd_export_listing };
CMD_REGISTER(s_export_listing);

// ---- export_json ----

static const ArgDesc s_json_args[] = {
    { "output", ARG_STRING, 0, "File to write (default: the command output)" },
    { "max_strings", ARG_U32, 0, "Limit the strings list" },
};

static bool cmd_export_json(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    JsonExportOpts jo;
    jo.max_strings = arg_u32(args, "max_strings", 0xFFFFFFFFu);
    jo.comment = m11_comment;
    jo.user = ctx;
    const ExportNames names = { m11_name_at, m11_func_name, m11_format_insn, ctx };
    jo.names = &names;
    OutBuf ob = {};
    export_json(ctx->an, &jo, &ob);
    const bool ok = m11_deliver(ctx, args, &ob, o, "project JSON");
    out_free(&ob);
    return ok;
}

static const CmdDesc s_export_json = { "export_json", "export-json", "Project JSON: segments, functions (user names), imports, "
                                       "exports, strings, xref summary, comments", CG_DATABASE, CMD_ARGS(s_json_args),
                                       CMD_WRITES | CMD_SLOW, cmd_export_json };
CMD_REGISTER(s_export_json);

// ---- export_binexport ----

static const ArgDesc s_binexport_args[] = {
    { "output", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "File to write (.BinExport, for BinDiff)" },
};

static bool cmd_export_binexport(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    OutBuf ob = {};
    char err[256];
    if (!export_binexport(ctx->an, &ob, err, sizeof(err))) {
        out_free(&ob);
        return out_error(o, "%s", err);
    }
    const bool ok = m11_deliver(ctx, args, &ob, o, "BinExport2");
    out_free(&ob);
    return ok;
}

static const CmdDesc s_export_binexport = { "export_binexport", "export-binexport", "BinExport2 protobuf for BinDiff",
                                            CG_DATABASE, CMD_ARGS(s_binexport_args), CMD_WRITES | CMD_SLOW, cmd_export_binexport };
CMD_REGISTER(s_export_binexport);

// ---- export_pseudo_c ----

namespace {
struct DecompJob {
    Decompiler d;
    DecompPar* par;                 // all functions: worker threads decompile ahead (same output)
    DecompOut out;
    Vec<char> text;
};
}  // namespace

static bool decompile_one(void* user, const Analysis* a, u32 func, OutBuf* out, char* err, u32 err_cap) {
    (void)a;
    DecompJob* job = (DecompJob*)user;
    decomp_out_reset(&job->out);
    job->text.count = 0;
    const bool ok = job->par ? decomp_par_text(job->par, func, &job->out, &job->text) : decomp_function(&job->d, func, 0, &job->out);
    if (!ok) {
        snprintf(err, err_cap, "out of memory");
        return false;
    }
    if (!job->par) decomp_join(&job->out, &job->text);
    out_write(out, job->text.data ? job->text.data : "", job->text.count);
    if (job->text.count && job->text.data[job->text.count - 1] != '\n') out_write(out, "\n", 1);
    return true;
}

static const ArgDesc s_pseudo_args[] = {
    { "function", ARG_ADDR, ARGF_POSITIONAL, "One function (VA or name); default: all functions" },
    { "output", ARG_STRING, 0, "File to write (default: the command output)" },
};

static bool cmd_export_pseudo_c(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    u32 one = NONE;
    if (arg_has(args, "function")) {
        Rva rva;
        if (!arg_addr(ctx, args, "function", &rva, o)) return false;
        one = an_func_at(ctx->an, rva);
        if (one == NONE) one = an_func_containing(ctx->an, rva);
        if (one == NONE) return out_error(o, "no function at %016llX", (unsigned long long)ctx_va(ctx, rva));
    }
    DecompJob* job = (DecompJob*)calloc(1, sizeof(DecompJob));
    if (!job) return out_error(o, "out of memory");
    if (!api_decomp_init(ctx, &job->d)) {      // same prototypes, names and types as `decompile`
        free(job);
        return out_error(o, "decompiler init failed (out of memory)");
    }
    if (one == NONE) job->par = decomp_par_start(&job->d, job_threads(64));
    OutBuf ob = {};
    char err[256];
    const ExportNames names = { m11_name_at, m11_func_name, m11_format_insn, ctx };
    bool ok = export_pseudo_c(ctx->an, one == NONE ? nullptr : &one, one == NONE ? 0 : 1, decompile_one, job, &ob, err, sizeof(err),
                              &names);
    decomp_par_stop(job->par, nullptr);
    decomp_out_free(&job->out);
    vec_free(&job->text);
    decomp_free(&job->d);
    free(job);
    ok = ok ? m11_deliver(ctx, args, &ob, o, "pseudo-C") : out_error(o, "%s", err);
    out_free(&ob);
    return ok;
}

static const CmdDesc s_export_pseudo_c = { "export_pseudo_c", "export-pseudo-c", "Pseudo-C of one or all functions", CG_DATABASE,
                                           CMD_ARGS(s_pseudo_args), CMD_WRITES | CMD_SLOW, cmd_export_pseudo_c };
CMD_REGISTER(s_export_pseudo_c);

// ---- import_symbols ----

static const ArgDesc s_import_args[] = {
    { "path", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Symbol map: MSVC / lld .map, nm output or \"address name\" lines" },
    { "format", ARG_STRING, 0, "auto (default), map, nm or list" },
    { "no_rebase", ARG_BOOL, 0, "Keep .map addresses even when its preferred base differs from the image base" },
};

static bool cmd_import_symbols(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const char* path = arg_str(args, "path", "");
    const char* fmt_s = arg_str(args, "format", "auto");
    u8 fmt;
    if (!_stricmp(fmt_s, "auto")) fmt = SMF_AUTO;
    else if (!_stricmp(fmt_s, "map")) fmt = SMF_MSVC_MAP;
    else if (!_stricmp(fmt_s, "nm")) fmt = SMF_NM;
    else if (!_stricmp(fmt_s, "list")) fmt = SMF_LIST;
    else return out_error(o, "format must be auto, map, nm or list");
    wchar_t w[1024];
    wide_path(path, w, ARRAY_COUNT(w));
    MappedFile f = {};
    if (!file_map(&f, w)) return out_error(o, "can't read %s", path);
    SymMap m;
    char err[256];
    const bool parsed = symmap_parse(&m, (const char*)f.data, f.size, fmt, err, sizeof(err));
    file_unmap(&f);
    if (!parsed) {
        symmap_free(&m);
        return out_error(o, "%s: %s", path, err);
    }
    if (!arg_bool(args, "no_rebase")) symmap_rebase(&m, ctx->prog->img.base);
    Vec<Rva> rvas = {};
    Vec<const char*> names = {};
    u32 outside = 0;
    for (u32 i = 0; i < m.entries.count; ++i) {
        const Rva rva = symmap_rva(&m, i, &ctx->prog->img);
        if (rva == RVA_NONE) { ++outside; continue; }
        vec_push(&rvas, rva);
        vec_push(&names, symmap_name(&m, i));
    }
    const u32 set = rvas.count ? db_set_names(ctx->db, rvas.data, names.data, rvas.count, ctx->source) : 0;
    out_text(o, "%s (%s): %u symbols, %u names set, %u outside the image, %u invalid\n", path, symmap_format_name(m.format),
             m.entries.count, set, outside, rvas.count - set);
    out_bool(o, "ok", true);
    out_json_str(o, "format", symmap_format_name(m.format));
    out_json_u64(o, "symbols", m.entries.count);
    out_json_u64(o, "set", set);
    out_json_u64(o, "outside", outside);
    out_json_u64(o, "invalid", rvas.count - set);
    vec_free(&rvas);
    vec_free(&names);
    symmap_free(&m);
    return true;
}

static const CmdDesc s_import_symbols = { "import_symbols", "import-symbols", "Apply a symbol map (.map, nm output, address-name "
                                          "list) as user names; one undo step", CG_EDIT, CMD_ARGS(s_import_args), CMD_MUTATES,
                                          cmd_import_symbols };
CMD_REGISTER(s_import_symbols);
