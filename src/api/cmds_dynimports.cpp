// `dynimports` / list_dynamic_imports (analysis/dynimport.h): functions the program looks up at run time
// (LoadLibrary / GetModuleHandle / dlopen, GetProcAddress / dlsym, export-name hashes: analysis/apihash.h), with `--project` where each
// one goes in the project (db/workspace.h).
#include "api/api.h"
#include "analysis/apihash.h"
#include "analysis/dynimport.h"
#include <stdio.h>
#include <string.h>

namespace {

const ArgDesc s_args[] = {
    { "filter", ARG_STRING, ARGF_POSITIONAL, "Only lookups whose library / name contains this text" },
    { "kind", ARG_STRING, 0, "Only this kind: module, proc, hash or table" },
    { "all", ARG_BOOL, 0, "Also list export-hash candidates that were not cracked" },
    { "project", ARG_BOOL, 0, "Resolve each lookup to the export of a program in the project (implicit: the libraries "
                              "next to the binary)" },
    PAGING_ARGS,
};

void write_addr(CmdCtx* ctx, CmdOut* o, const char* key, Rva rva) {
    if (rva == RVA_NONE) {
        out_text(o, "%-16s", "-");
        return;
    }
    out_hex(o, key, ctx_va(ctx, rva));
}

bool cmd_dynimports(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Analysis* a = ctx->an;
    const char* filter = arg_str(args, "filter");
    const char* kind = arg_str(args, "kind");
    const bool all = arg_bool(args, "all");
    Workspace* ws = arg_bool(args, "project") ? ctx_workspace(ctx, true) : nullptr;
    if (arg_bool(args, "project") && !ws) return out_error(o, "no project for %s", ctx->prog->path);
    u32 nlinks = 0;
    const XLink* L = ws ? ws_links(ws, &nlinks) : nullptr;
    Pager pg;
    pager_init(&pg, ctx, args);
    out_text(o, "%-16s  %-6s  %-40s  %-16s  %-16s  %s\n", "site", "kind", "lookup", "slot", "use", "function");
    out_list_begin(o, "dynimports");
    u32 cracked = 0, candidates = 0;
    for (u32 i = 0; i < a->dynimport_count; ++i) {
        const DynImport& d = a->dynimports[i];
        const bool uncracked = d.kind == DI_HASH && !d.name && !d.lib;
        candidates += uncracked;
        cracked += d.kind == DI_HASH && !uncracked;
        // A project link may crack a candidate the local dictionary didn't.
        const XLink* link = nullptr;
        for (u32 k = 0; L && k < nlinks; ++k)
            if (L[k].from == ctx->ws_prog && xlink_dynamic(L[k]) && L[k].import == i) { link = &L[k]; break; }
        if (uncracked && !all && !link) continue;
        if (kind && strcmp(kind, dynimport_kind_name(d.kind))) continue;
        char text[1024];
        dynimport_text(&d, text, sizeof(text));
        if (filter && !text_matches(text, filter)) continue;
        if (!pager_take(&pg, o)) continue;
        out_obj_begin(o, nullptr);
        out_hex(o, "site", ctx_va(ctx, d.site));
        out_text(o, "  ");
        out_str(o, "kind", dynimport_kind_name(d.kind), -6);
        out_text(o, "  ");
        out_str(o, "lookup", text, -40);
        if (d.name) out_json_str(o, "name", d.name);
        if (d.lib) out_json_str(o, "library", d.lib);
        if (d.flags & DIF_ORDINAL) out_json_u64(o, "ordinal", d.ordinal);
        char scheme[128] = "";
        if (d.kind == DI_HASH) {
            out_json_u64(o, "hash", d.hash);
            ApiHashScheme s;
            dynimport_scheme(d, &s);
            if (s.algo) {
                apihash_scheme_text(&s, scheme, sizeof(scheme));
                out_json_str(o, "scheme", scheme);
                out_json_str(o, "algorithm", apihash_algo_name(s.algo));
                out_json_u64(o, "seed", s.seed);
                if (s.key) out_json_u64(o, "key", s.key);
            }
        }
        out_text(o, "  ");
        write_addr(ctx, o, "slot", d.slot);
        out_text(o, "  ");
        write_addr(ctx, o, "use", d.use);
        out_text(o, "  ");
        char fb[256];
        out_str(o, "function", d.func != NONE ? an_func_name(a, d.func, fb, sizeof(fb)) : "");
        if (d.flags & DIF_WRAPPER) out_text(o, "  (wrapper)");
        if (scheme[0] && dynimport_cracked(d)) out_text(o, "  (%s)", scheme);
        if (d.flags & DIF_SYSCALL) out_text(o, "  (syscall)");
        out_bool(o, "syscall", (d.flags & DIF_SYSCALL) != 0);
        out_bool(o, "wrapper", (d.flags & DIF_WRAPPER) != 0);
        out_bool(o, "process", (d.flags & DIF_PROCESS) != 0);
        if (link) {
            const Program* tp = ws_program(ws, link->to);
            char nb[300];
            const char* n = ws_export_name(ws, ProgAddr{ link->to, link->target }, nb, sizeof(nb));
            out_text(o, "\n      -> ");
            out_str(o, "program", ws_name(ws, link->to));
            out_json_u64(o, "program_id", link->to);
            out_text(o, " ");
            out_hex(o, "address", tp ? program_va(tp, link->target) : link->target);
            out_text(o, "  ");
            out_str(o, "export", n ? n : "?");
        } else if (ws && d.kind != DI_MODULE && d.kind != DI_TABLE) {
            out_text(o, "\n      -> (not in the project)");
        }
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    char extra[96];
    snprintf(extra, sizeof(extra), "(%u export hashes cracked, %u uncracked candidates%s)", cracked, candidates,
             all || !candidates ? "" : ": --all lists them");
    out_json_u64(o, "hash_candidates", candidates);
    pager_end(&pg, o, "run-time lookups", extra);
    return true;
}

const CmdDesc s_dynimports = { "list_dynamic_imports", "dynimports",
                               "Run-time imports: LoadLibrary / GetModuleHandle / dlopen libraries, GetProcAddress / dlsym "
                               "names, export-name hashes (lazy_importer, Metasploit, SysWhispers, HashDB schemes); --project resolves "
                               "them across programs",
                               CG_LISTS, CMD_ARGS(s_args), CMD_PAGED, cmd_dynimports };
CMD_REGISTER(s_dynimports);

}  // namespace
