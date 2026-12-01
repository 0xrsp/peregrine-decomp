// Library signatures: `sigs make` (object files / libraries -> .pgsig), `sigs info` and `apply_sigs` (re-run the
// analysis with an extra set). DESIGN.md §6.13.
#include "api/api.h"
#include "sig/sig.h"
#include <stdio.h>
#include <string.h>

namespace {

struct SigCmdInputs {
    SigBuilder* b;
    const char* first;          // first input word (info: the file)
    char first_buf[1024];
    u32 count, failed;
    CmdOut* o;
};

void sig_cmd_word(void* user, const char* word, u32 len) {
    SigCmdInputs* in = (SigCmdInputs*)user;
    char path[1024];
    const u32 n = len < sizeof(path) - 1 ? len : (u32)sizeof(path) - 1;
    memcpy(path, word, n);
    path[n] = 0;
    if (!in->count) {
        memcpy(in->first_buf, path, n + 1);
        in->first = in->first_buf;
    }
    ++in->count;
    if (!in->b) return;
    char err[400];
    if (!sigb_add_path(in->b, path, err, sizeof(err))) {
        ++in->failed;
        out_text(in->o, "  skipped: %s\n", err);
    }
}

const char* family_name(u8 f) {
    return f == SIGF_COFF ? "coff" : f == SIGF_ELF ? "elf" : f == SIGF_MACHO ? "macho" : "?";
}

void sig_flag_text(u16 f, char* buf) {
    u32 n = 0;
    if (f & SF_NORETURN) buf[n++] = 'N';
    if (f & SF_LOCAL) buf[n++] = 'L';
    if (f & SF_AMBIGUOUS) buf[n++] = 'A';
    if (f & SF_WILD_HEAD) buf[n++] = 'W';
    buf[n] = 0;
}

bool sigs_make(const CmdArgs* args, CmdOut* o) {
    const char* outp = arg_str(args, "out");
    if (!outp || !outp[0]) return out_error(o, "sigs make needs --out <file.pgsig>");
    SigCmdInputs in = {};
    in.o = o;
    in.b = sigb_create(arg_str(args, "name", nullptr));
    if (!in.b) return out_error(o, "out of memory");
    arg_words(args, "inputs", sig_cmd_word, &in);
    if (!in.count) {
        sigb_destroy(in.b);
        return out_error(o, "sigs make needs object files, libraries or directories");
    }
    SigBuildStats st = {};
    char err[400];
    const bool ok = sigb_write(in.b, outp, &st, err, sizeof(err));
    sigb_destroy(in.b);
    if (!ok) return out_error(o, "%s", err);
    out_text(o, "wrote %s: ", outp);
    out_u64(o, "signatures", st.written);
    out_text(o, " signatures from ");
    out_u64(o, "objects", st.sources);
    out_text(o, " objects (");
    out_u64(o, "functions", st.functions);
    out_text(o, " functions; ");
    out_u64(o, "duplicates", st.duplicates);
    out_text(o, " duplicates, ");
    out_u64(o, "ambiguous", st.ambiguous);
    out_text(o, " in ambiguous groups, ");
    out_u64(o, "dropped_collisions", st.dropped_collisions);
    out_text(o, " dropped collisions, ");
    out_u64(o, "too_short", st.too_short);
    out_text(o, " too short; ");
    out_u64(o, "skipped_objects", st.skipped_sources);
    out_text(o, " objects skipped)\n");
    return true;
}

bool sigs_info(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    SigCmdInputs in = {};
    in.o = o;
    arg_words(args, "inputs", sig_cmd_word, &in);
    if (!in.first) return out_error(o, "sigs info needs a .pgsig file");
    SigSet s;
    char err[400];
    if (!sig_open_file(&s, in.first, err, sizeof(err))) return out_error(o, "%s", err);
    const SigHeader* h = s.hdr;
    out_text(o, "set         ");
    out_str(o, "name", sig_str(&s, h->name));
    out_text(o, "\narch        ");
    out_str(o, "arch", arch_name((Arch)h->arch));
    out_text(o, "\nformat      ");
    out_str(o, "format", family_name(h->family));
    out_text(o, "\nfunctions   ");
    out_u64(o, "functions", h->func_count);
    out_text(o, "  (");
    out_u64(o, "sources", h->source_count);
    out_text(o, " objects, ");
    out_u64(o, "dropped", h->dropped);
    out_text(o, " dropped at generation)\nfixups      ");
    out_u64(o, "fixups", h->fix_count);
    out_text(o, "\nrefs        ");
    out_u64(o, "refs", h->ref_count);
    out_text(o, "\nsize        ");
    out_u64(o, "size", h->total_size);
    out_text(o, " bytes, checksum ");
    out_str(o, "checksum", sig_verify(&s) ? "ok" : "BAD");
    out_text(o, "\n");
    if (arg_bool(args, "list")) {
        const char* filter = arg_str(args, "filter");
        Pager pg;
        pager_init(&pg, ctx, args);
        out_text(o, "\n  %-6s  %-5s  %s\n", "length", "flags", "name");
        out_list_begin(o, "signatures");
        for (u32 i = 0; i < s.func_count; ++i) {
            const SigFunc& f = s.funcs[i];
            const char* disp = sig_str(&s, f.display);
            const char* raw = sig_str(&s, f.name);
            if (filter && !text_matches(disp, filter) && !text_matches(raw, filter)) continue;
            if (!pager_take(&pg, o)) continue;
            char flags[8];
            sig_flag_text(f.flags, flags);
            out_obj_begin(o, nullptr);
            out_text(o, "  ");
            out_u64(o, "length", f.len, 6);
            out_text(o, "  ");
            out_str(o, "flags", flags, -5);
            out_text(o, "  ");
            out_str(o, "name", disp);
            if (strcmp(raw, disp)) {
                out_text(o, "  [");
                out_str(o, "raw", raw);
                out_text(o, "]");
            }
            out_json_str(o, "lib", sig_str(&s, f.lib));
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
        pager_end(&pg, o, "signatures");
    }
    sig_close(&s);
    return true;
}

bool cmd_sigs(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const char* action = arg_str(args, "action", "");
    if (!strcmp(action, "make")) return sigs_make(args, o);
    if (!strcmp(action, "info")) return sigs_info(ctx, args, o);
    return out_error(o, "unknown action '%s' (make, info)", action);
}

const ArgDesc s_sigs_args[] = {
    { "action", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "make: build a set from objects / libraries; info: show a set" },
    { "inputs", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL | ARGF_REST,
      "make: .obj / .o / .lib / .a files or directories (space-separated); info: the .pgsig file" },
    { "out", ARG_STRING, 0, "make: output .pgsig file", "o" },
    { "name", ARG_STRING, 0, "make: set (library) name stored in the file" },
    { "list", ARG_BOOL, 0, "info: list the signatures" },
    { "filter", ARG_STRING, 0, "info --list: only names containing this text" },
    PAGING_ARGS,
};
const CmdDesc s_sigs = { "signatures", "sigs", "Library signature sets: make one from object files / libraries, or show one",
                         CG_PROGRAM, CMD_ARGS(s_sigs_args), CMD_NO_PROGRAM | CMD_WRITES | CMD_PAGED, cmd_sigs };
CMD_REGISTER(s_sigs);

// ---- apply_sigs ----

bool cmd_apply_sigs(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const char* file = arg_str(args, "file");
    if (!file || !file[0]) return out_error(o, "missing file");
    char err[400];
    if (_stricmp(file, "none") && !sig_cache_open(file, err, sizeof(err))) return out_error(o, "%s", err);
    u32 before = 0;
    for (u32 f = 0; f < ctx->an->func_count; ++f) before += (ctx->an->funcs[f].flags & FN_SIG) != 0;
    if (!ctx_add_sigs(ctx, file)) return out_error(o, "too many signature files");
    const bool ok = ctx->reanalyze ? ctx->reanalyze(ctx) : ctx_reanalyze(ctx);
    if (!ok) return out_error(o, "re-analysis failed");
    u32 after = 0;
    for (u32 f = 0; f < ctx->an->func_count; ++f) after += (ctx->an->funcs[f].flags & FN_SIG) != 0;
    out_text(o, "functions named by signatures: ");
    out_u64(o, "sig_functions", after);
    out_text(o, " (before: ");
    out_u64(o, "before", before);
    out_text(o, "), ");
    out_u64(o, "sig_sets", ctx->an->stats.sig_sets);
    out_text(o, " sets in use\n");
    return true;
}

const ArgDesc s_apply_args[] = {
    { "file", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, ".pgsig file to use (\"none\": no signatures, not even the bundled ones)" },
};
const CmdDesc s_apply = { "apply_sigs", "apply-sigs", "Re-run the analysis with an extra library signature set",
                          CG_CODE, CMD_ARGS(s_apply_args), CMD_WRITES, cmd_apply_sigs };
CMD_REGISTER(s_apply);

}  // namespace
