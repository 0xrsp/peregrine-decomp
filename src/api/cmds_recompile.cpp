// C recompile commands (the GUI's Edit function panel): recompile_source gives the editable C of a function and the
// compilers found; recompile_function compiles edited C (external clang / MSVC / gcc or the vendored TinyCC), links
// it against the program and records it in the patch history exactly like the panel (export/patch_history.h).
#include "api/api.h"
#include "api/m11.h"
#include "arch/x86.h"
#include "db/patch_vcs.h"
#include "decomp/decomp.h"
#include "export/crecompile.h"
#include "export/patch_history.h"
#include <stdio.h>
#include <string.h>

namespace {
struct RcSym {              // symbolizer state of the disassembly preview
    CmdCtx* ctx;
    char buf[256];
};
}  // namespace

static const u32 RC_MAX_SOURCE = 4u << 20;     // source_file cap
static const u32 RC_MAX_INSNS = 400;           // per disassembly block

// The function an address names: the one starting there, else the one containing it.
static bool rc_func(CmdCtx* ctx, const CmdArgs* args, u32* fi, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    u32 f = an_func_at(ctx->an, rva);
    if (f == NONE) f = an_func_containing(ctx->an, rva);
    if (f == NONE) return out_error(o, "no function at %016llX", (unsigned long long)ctx_va(ctx, rva));
    if (!recompile_supported(ctx->prog, ctx->an, f))
        return out_error(o, "C recompiling is only supported for x86 / x64 PE and ELF code");
    *fi = f;
    return true;
}

// The decompiled C of the function prepared for editing (recompile_prepare_source; a stub when it doesn't decompile).
static bool rc_decompiled(CmdCtx* ctx, u32 fi, Vec<char>* out) {
    Vec<char> text = {};
    Decompiler d;
    if (api_decomp_init(ctx, &d)) {
        DecompOut dout = {};
        if (decomp_function(&d, fi, 0, &dout)) decomp_join(&dout, &text);
        decomp_out_free(&dout);
        decomp_free(&d);
    }
    if (text.count && vec_push(&text, '\0')) --text.count;
    const bool ok = recompile_prepare_source(ctx->an, ctx->db, fi, text.count ? text.data : nullptr, out);
    vec_free(&text);
    return ok;
}

static bool rc_set(Vec<char>* v, const char* s) {
    const u32 n = (u32)strlen(s);
    if (!vec_reserve(v, n + 1)) return false;
    memcpy(v->data, s, n + 1);
    v->count = n;
    return true;
}

// The function's sources as the panel opens them: `orig` = the original C of its latest C recompile change (else the
// decompiled C), `edited` = that change's edited C (else `orig`). Returns the change id, 0 when there is none.
static u32 rc_sources(CmdCtx* ctx, u32 fi, Vec<char>* orig, Vec<char>* edited, bool* ok) {
    const PatchVcs* v = &ctx->db->vcs;
    const u32 idx = vcs_find_crecompile(v, ctx->an->funcs[fi].start);
    const PatchChange* ch = idx < v->changes.count ? &v->changes.data[idx] : nullptr;
    const char* prev_orig = ch ? vcs_str(v, ch->src_orig_off) : "";
    const char* prev_new = ch ? vcs_str(v, ch->src_new_off) : "";
    *ok = prev_orig[0] ? rc_set(orig, prev_orig) : rc_decompiled(ctx, fi, orig);
    if (*ok && edited) *ok = rc_set(edited, prev_new[0] ? prev_new : (orig->data ? orig->data : ""));
    return ch ? ch->id : 0;
}

static const char* rc_opt_str(const CmdArgs* args, const char* name, const char* def) {
    const char* s = arg_str(args, name);
    if (!s) s = def;
    return s && s[0] ? s : nullptr;
}

// ---- recompile_source ----

static const ArgDesc s_rc_source_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function (VA or name, any address inside it)" },
    { "original", ARG_BOOL, 0, "The original (decompiled) C instead of the edited C of an existing recompile" },
    { "compiler", ARG_STRING, 0, "Custom compiler executable to probe (default: the configured one)" },
    { "compiler_dirs", ARG_STRING, 0, "Extra compiler folders, ';'-separated (default: the configured ones)" },
};

static bool cmd_recompile_source(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    u32 fi;
    if (!rc_func(ctx, args, &fi, o)) return false;
    Vec<char> orig = {}, edited = {};
    bool ok;
    const bool want_orig = arg_bool(args, "original");
    const u32 change_id = rc_sources(ctx, fi, &orig, want_orig ? nullptr : &edited, &ok);
    if (!ok) {
        vec_free(&orig);
        vec_free(&edited);
        return out_error(o, "out of memory");
    }
    const Vec<char>& src = want_orig ? orig : edited;
    char compilers[2048], name[256];
    recompile_detect_summary(rc_opt_str(args, "compiler", ctx->compiler_path),
                             rc_opt_str(args, "compiler_dirs", ctx->compiler_dirs), compilers, sizeof(compilers));
    const char* fname = db_func_name(ctx->db, ctx->an, fi, name, sizeof(name));
    out_text(o, "// ");
    out_str(o, "function", fname);
    out_text(o, " at ");
    out_hex(o, "address", ctx_va(ctx, ctx->an->funcs[fi].start));
    if (change_id && !want_orig) out_text(o, ": edited source of change #%u\n", change_id);
    else if (change_id) out_text(o, ": original source recorded with change #%u\n", change_id);
    else out_text(o, ": decompiled source, prepared for recompiling\n");
    out_json_str(o, "origin", change_id && !want_orig ? "change" : "decompiled");
    if (change_id) out_json_u64(o, "change_id", change_id);
    out_text(o, "// span %u bytes in place; compilers: ", recompile_func_span(ctx->an, fi));
    out_json_u64(o, "span", recompile_func_span(ctx->an, fi));
    out_str(o, "compilers", compilers);
    out_text(o, "\n");
    out_str(o, "source", src.data ? src.data : "");
    vec_free(&orig);
    vec_free(&edited);
    return true;
}

static const CmdDesc s_recompile_source = {
    "recompile_source", "recompile-source",
    "Editable C of a function for recompile_function (the decompiled C, or the edited C of its existing recompile) "
    "and the compilers found (TinyCC is always there)",
    CG_CODE, CMD_ARGS(s_rc_source_args), CMD_SLOW, cmd_recompile_source };
CMD_REGISTER(s_recompile_source);

// ---- recompile_function ----

static const char* rc_symbolize(void* user, u64 va) {
    RcSym* s = (RcSym*)user;
    const Rva r = image_rva(&s->ctx->prog->img, va);
    if (r == RVA_NONE) return nullptr;
    return db_name_at(s->ctx->db, s->ctx->an, r, s->buf, sizeof(s->buf));
}

static void rc_disasm(CmdCtx* ctx, const u8* bytes, u32 len, u64 va, Vec<char>* out) {
    RcSym sym = { ctx, {} };
    const Arch arch = ctx->prog->img.arch;
    char text[192];
    u32 off = 0, count = 0;
    while (off < len && count < RC_MAX_INSNS) {
        text[0] = 0;
        const u32 n = x86_format(arch, bytes + off, len - off, va + off, text, sizeof(text), rc_symbolize, &sym);
        const u32 step = n > 0 && n <= len - off ? n : 1u;
        char hex[40];
        u32 hw = 0;
        hex[0] = 0;
        for (u32 i = 0; i < step && i < 10 && hw + 4 < sizeof(hex); ++i)
            hw += (u32)snprintf(hex + hw, sizeof(hex) - hw, "%02X ", bytes[off + i]);
        if (step > 10 && hw + 3 < sizeof(hex)) snprintf(hex + hw, sizeof(hex) - hw, "..");
        buf_printf(out, "%016llX  %-32s %s\n", (unsigned long long)(va + off), hex, text);
        off += step;
        ++count;
    }
    if (off < len) buf_printf(out, "... (%u more bytes)\n", len - off);
}

// Compiler diagnostics into the error message (512 bytes): whole lines while they fit, then how many were left out.
static bool rc_compile_error(CmdOut* o, const char* diag) {
    if (!diag || !diag[0]) return out_error(o, "compile failed");
    char head[400];
    u32 n = 0, left = 0;
    for (const char* p = diag; *p;) {
        const char* nl = strchr(p, '\n');
        const u32 len = nl ? (u32)(nl - p) + 1 : (u32)strlen(p);
        if (!left && n + len < sizeof(head)) {
            memcpy(head + n, p, len);
            n += len;
        } else {
            ++left;
        }
        p += len;
    }
    if (!n) {                                   // one very long first line
        memcpy(head, diag, sizeof(head) - 1);
        n = sizeof(head) - 1;
    }
    head[n] = 0;
    if (left) return out_error(o, "compile failed:\n%s(%u more lines)", head, left);
    return out_error(o, "compile failed:\n%s", head);
}

static void rc_report(CmdCtx* ctx, const RecompileResult* r, CmdOut* o) {
    out_text(o, "compiled with ");
    out_str(o, "backend", r->backend_used);
    out_text(o, ": ");
    out_json_str(o, "placement", r->grew ? "pgpatch" : "in_place");
    out_u64(o, "code_size", r->code_bytes.count);
    if (r->grew) {
        out_text(o, " B in .pgpatch at ");
        out_hex(o, "code_address", ctx_va(ctx, r->alloc_rva));
        out_text(o, ", ");
        out_u64(o, "trampoline_size", r->tramp_bytes.count);
        out_text(o, " B trampoline at ");
    } else {
        out_text(o, " B in place at ");
    }
    out_hex(o, "address", ctx_va(ctx, r->func_rva));
    out_text(o, " (original span ");
    out_u64(o, "orig_span", r->orig_func_size);
    out_text(o, " B)\n");
    if (r->data_bytes.count) {
        out_text(o, "writable data: ");
        out_u64(o, "data_size", r->data_bytes.count);
        out_text(o, " B in .pgdata at ");
        out_hex(o, "data_address", ctx_va(ctx, r->data_rva));
        out_text(o, "\n");
    }
    out_json_u64(o, "relocations", r->base_relocs.count);
    if (r->base_relocs.count) out_text(o, "ASLR relocations: %u\n", r->base_relocs.count);
    if (r->warn[0]) {
        out_text(o, "warnings:\n");
        out_str(o, "warnings", r->warn);
        if (r->warn[strlen(r->warn) - 1] != '\n') out_text(o, "\n");
    }
    Vec<char> dis = {};
    if (r->grew && r->tramp_bytes.count) {
        buf_printf(&dis, "; trampoline at %016llX\n", (unsigned long long)ctx_va(ctx, r->func_rva));
        rc_disasm(ctx, r->tramp_bytes.data, r->tramp_bytes.count, ctx_va(ctx, r->func_rva), &dis);
        buf_printf(&dis, "; body in .pgpatch at %016llX\n", (unsigned long long)ctx_va(ctx, r->alloc_rva));
    }
    const Rva code_rva = r->grew ? r->alloc_rva : r->func_rva;
    rc_disasm(ctx, r->code_bytes.data, r->code_bytes.count, ctx_va(ctx, code_rva), &dis);
    out_text(o, "disassembly:\n");
    out_str(o, "disasm", dis.data ? dis.data : "");
    vec_free(&dis);
}

static const ArgDesc s_rc_function_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function to replace (VA or name, any address inside it)" },
    { "source", ARG_STRING, 0, "The full edited C (start from recompile_source); this or source_file is required" },
    { "source_file", ARG_STRING, 0, "Read the edited C from this file instead" },
    { "backend", ARG_STRING, 0, "auto (default: the configured one), clang, msvc, gcc or tcc (vendored, always available)" },
    { "opt", ARG_U32, 0, "Optimization level 0-2 (default 2)" },
    { "no_in_place", ARG_BOOL, 0, "Always place the body in .pgpatch with a trampoline (default: in place when it fits)" },
    { "compiler", ARG_STRING, 0, "Custom compiler executable (default: the configured one)" },
    { "compiler_dirs", ARG_STRING, 0, "Extra compiler folders, ';'-separated (default: the configured ones)" },
    { "dry_run", ARG_BOOL, 0, "Compile and link only: report placement, warnings and disassembly, record nothing" },
};

static bool rc_read_source(const CmdArgs* args, Vec<char>* out, CmdOut* o) {
    if (const char* s = arg_str(args, "source")) return rc_set(out, s) || out_error(o, "out of memory");
    const char* path = arg_str(args, "source_file");
    if (!path || !path[0]) return out_error(o, "give the edited C with source or source_file (recompile_source prints it)");
    wchar_t w[1024];
    MappedFile f = {};
    if (!wide_from_utf8(w, ARRAY_COUNT(w), path) || !file_map(&f, w)) return out_error(o, "can't read %s", path);
    bool ok = f.size <= RC_MAX_SOURCE && vec_reserve(out, (u32)f.size + 1);
    if (ok) {
        if (f.size) memcpy(out->data, f.data, (size_t)f.size);
        out->data[f.size] = 0;
        out->count = (u32)f.size;
    }
    file_unmap(&f);
    return ok || out_error(o, "%s is too large", path);
}

static bool cmd_recompile_function(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    u32 fi;
    if (!rc_func(ctx, args, &fi, o)) return false;
    RecompileOpts opts = {};
    opts.backend = ctx->compiler_backend < RECOMP_BACKEND_COUNT ? ctx->compiler_backend : (u8)RECOMP_AUTO;
    if (const char* b = arg_str(args, "backend")) {
        u8 k = 0;
        while (k < RECOMP_BACKEND_COUNT && _stricmp(b, recompile_backend_name(k))) ++k;
        if (k == RECOMP_BACKEND_COUNT) return out_error(o, "backend must be auto, clang, msvc, gcc or tcc");
        opts.backend = k;
    }
    const u32 opt = arg_u32(args, "opt", 2);
    if (opt > 2) return out_error(o, "opt must be 0, 1 or 2");
    opts.opt_level = (u8)opt;
    opts.prefer_in_place = !arg_bool(args, "no_in_place");
    opts.custom_compiler = rc_opt_str(args, "compiler", ctx->compiler_path);
    opts.search_dirs = rc_opt_str(args, "compiler_dirs", ctx->compiler_dirs);
    Vec<char> src = {};
    if (!rc_read_source(args, &src, o)) {
        vec_free(&src);
        return false;
    }

    const GrowCursor grow = patch_grow_cursor(ctx->prog, ctx->db, nullptr, nullptr);
    RecompileResult res = {};
    if (!recompile_function(ctx->prog, ctx->an, ctx->db, fi, src.data, &grow, &opts, &res) || !res.ok) {
        rc_compile_error(o, res.err);
        recompile_result_free(&res);
        vec_free(&src);
        return false;
    }
    char name[256];
    const char* fname = db_func_name(ctx->db, ctx->an, fi, name, sizeof(name));
    out_json_str(o, "function", fname);
    rc_report(ctx, &res, o);
    const bool dry = arg_bool(args, "dry_run");
    out_bool(o, "dry_run", dry);
    bool ok = true;
    if (dry) {
        out_text(o, "dry run: nothing recorded\n");
    } else {
        Vec<char> orig = {};
        bool src_ok;
        rc_sources(ctx, fi, &orig, nullptr, &src_ok);
        char err[256];
        const u32 id = src_ok ? recompile_commit(ctx->db, ctx->prog, &res, fname, orig.data ? orig.data : "", src.data,
                                                 err, sizeof(err))
                              : 0;
        vec_free(&orig);
        if (!id) {
            ok = out_error(o, "%s", src_ok ? err : "out of memory");
        } else {
            out_text(o, "recorded change #%u (list_changes / change; export_patched writes the patched file)\n", id);
            out_json_u64(o, "change_id", id);
        }
    }
    recompile_result_free(&res);
    vec_free(&src);
    return ok;
}

static const CmdDesc s_recompile_function = {
    "recompile_function", "recompile",
    "Replace a function with edited C: compile, link against the program and record it in the patch history like the "
    "Edit function panel (in place when it fits, else .pgpatch + trampoline; new data in .pgdata). The program is "
    "rebuilt with the new code; undo with `change disable|remove`. dry_run only compiles",
    CG_EDIT, CMD_ARGS(s_rc_function_args), CMD_MUTATES | CMD_SLOW, cmd_recompile_function };
CMD_REGISTER(s_recompile_function);
