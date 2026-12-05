// Program-level commands: info, segments, imports, exports, read_bytes, open_binary.
#include "api/api.h"
#include "api/ui_hooks.h"
#include "fmt/entropy.h"
#include <stdio.h>
#include <string.h>

static void segment_flags(const Segment* s, char* buf, u32 cap) {
    snprintf(buf, cap, "%c%c%c%s", (s->flags & SEG_READ) ? 'r' : '-', (s->flags & SEG_WRITE) ? 'w' : '-',
             (s->flags & SEG_EXEC) ? 'x' : '-', (s->flags & SEG_CODE) ? " code" : "");
}

// with_entropy: bits per byte of each segment's file-backed bytes (list_segments; `info` skips that pass).
static void write_segments(CmdCtx* ctx, CmdOut* o, bool with_entropy) {
    const Image* img = &ctx->prog->img;
    out_text(o, "\nSegments (%u)\n  %-8s  %-16s  %-10s  %-10s  %-10s  %sflags\n", img->seg_count, "name", "va", "vsize",
             "file_off", "file_size", with_entropy ? "entropy  " : "");
    out_list_begin(o, "segments");
    for (u32 i = 0; i < img->seg_count; ++i) {
        const Segment* s = &img->segs[i];
        char flags[16];
        segment_flags(s, flags, sizeof(flags));
        out_obj_begin(o, nullptr);
        out_text(o, "  ");
        out_str(o, "name", seg_display_name(s), -8);
        out_text(o, "  ");
        out_hex(o, "va", ctx_va(ctx, s->rva));
        out_text(o, "  0x%08X  0x%08X  0x%08X  ", s->vsize, s->file_off, s->file_size);
        out_json_u64(o, "vsize", s->vsize);
        out_json_u64(o, "file_offset", s->file_off);
        out_json_u64(o, "file_size", s->file_size);
        if (with_entropy) {
            const f32 e = image_segment_entropy(img, i);
            char num[16] = "-";
            if (e >= 0.0f) snprintf(num, sizeof(num), "%.2f", e);
            if (!o->json) out_text(o, "%-7s  ", num);
            else {
                jw_key(&o->jw, "entropy");
                if (e >= 0.0f) jw_raw(&o->jw, num, (u32)strlen(num));
                else jw_null(&o->jw);
            }
        }
        out_str(o, "flags", flags);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
}

static bool cmd_info(CmdCtx* ctx, const CmdArgs*, CmdOut* o) {
    const Program* p = ctx->prog;
    const Image* img = &p->img;
    const Analysis* a = ctx->an;
    const AnalysisStats& s = a->stats;
    u32 delayed = 0;
    for (u32 i = 0; i < img->import_count; ++i) delayed += img->imports[i].delayed;
    char fmt[64];
    snprintf(fmt, sizeof(fmt), "%s%s", format_name(img->format), img->is_dll ? " DLL" : "");
    char guid[64] = {};
    if (img->debug.present) {
        const u8* g = img->debug.guid;
        snprintf(guid, sizeof(guid), "{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g[3], g[2],
                 g[1], g[0], g[5], g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
    }
    EntryMain em;
    const bool has_main = an_find_main(a, &em);
    const Database* db = ctx->db;
    u32 user = 0;
    for (u32 t = 0; t < UT_COUNT; ++t) user += db->tables[t].count;

    if (o->json) {
        JsonWriter* w = &o->jw;
        jw_key(w, "file"); jw_str(w, p->path);
        jw_key(w, "format"); jw_str(w, format_name(img->format));
        jw_key(w, "dll"); jw_bool(w, img->is_dll);
        jw_key(w, "arch"); jw_str(w, arch_name(img->arch));
        jw_key(w, "abi"); jw_str(w, abi_name(img->abi));
        jw_key(w, "subsystem"); jw_u64(w, img->subsystem);
        jw_key(w, "base"); jw_hex(w, img->base);
        jw_key(w, "entry"); if (img->entry != RVA_NONE) jw_hex(w, ctx_va(ctx, img->entry)); else jw_null(w);
        jw_key(w, "main"); if (has_main) jw_hex(w, ctx_va(ctx, em.rva)); else jw_null(w);
        jw_key(w, "main_kind"); if (has_main) jw_str(w, entry_main_name(em.kind)); else jw_null(w);
        jw_key(w, "mem_size"); jw_u64(w, img->mem_size);
        jw_key(w, "file_size"); jw_u64(w, img->file_size);
        jw_key(w, "timestamp"); jw_u64(w, img->timestamp);
        jw_key(w, "imports"); jw_u64(w, img->import_count);
        jw_key(w, "delay_imports"); jw_u64(w, delayed);
        jw_key(w, "exports"); jw_u64(w, img->export_count);
        jw_key(w, "pdata"); jw_u64(w, img->rtfunc_count);
        jw_key(w, "relocs"); jw_u64(w, img->reloc_count);
        jw_key(w, "tls_callbacks"); jw_u64(w, img->tls_count);
        jw_key(w, "cfg_targets"); jw_u64(w, img->guard_count);
        jw_key(w, "safeseh_handlers"); jw_u64(w, img->seh_count);
        if (img->security_cookie != RVA_NONE) { jw_key(w, "security_cookie"); jw_hex(w, ctx_va(ctx, img->security_cookie)); }
        if (img->debug.present) {
            jw_key(w, "pdb"); jw_obj_begin(w);
            jw_key(w, "path"); jw_str(w, img->debug.pdb_path);
            jw_key(w, "guid"); jw_str(w, guid);
            jw_key(w, "age"); jw_u64(w, img->debug.age);
            jw_obj_end(w);
        }
        info_pdb_status(ctx, o);
        if (img->warnings[0]) { jw_key(w, "warnings"); jw_str(w, img->warnings); }
        jw_key(w, "functions"); jw_u64(w, a->func_count);
        jw_key(w, "noreturn_functions"); jw_u64(w, s.noreturn_funcs);
        jw_key(w, "blocks"); jw_u64(w, a->block_count);
        jw_key(w, "instructions"); jw_u64(w, a->insn_count);
        jw_key(w, "xrefs"); jw_u64(w, a->xref_count);
        jw_key(w, "strings"); jw_u64(w, a->string_count);
        jw_key(w, "switches"); jw_u64(w, s.switches);
        jw_key(w, "unresolved_indirect_jumps"); jw_u64(w, s.indirect_jumps);
        jw_key(w, "computed_jumps"); jw_u64(w, s.computed_jumps);
        jw_key(w, "bad_paths"); jw_u64(w, s.bad_paths);
        jw_key(w, "signature_functions"); jw_u64(w, s.sig_matches);
        jw_key(w, "signature_sets"); jw_u64(w, s.sig_sets);
        jw_key(w, "user_annotations"); jw_u64(w, user);
        jw_key(w, "undo_steps"); jw_u64(w, db->undo_pos);
        if (db->warning[0]) { jw_key(w, "database_warning"); jw_str(w, db->warning); }
        if (!ctx->deterministic) {
            jw_key(w, "timing_ms"); jw_obj_begin(w);
            jw_key(w, "load"); jw_f64(w, p->load_ms);
            jw_key(w, "discovery"); jw_f64(w, s.ms_discover);
            jw_key(w, "cfg"); jw_f64(w, s.ms_cfg);
            jw_key(w, "rounds"); jw_u64(w, s.rounds);
            jw_key(w, "xrefs"); jw_f64(w, s.ms_xrefs);
            jw_key(w, "strings"); jw_f64(w, s.ms_strings);
            jw_key(w, "signatures"); jw_f64(w, s.ms_sigs);
            jw_key(w, "depth"); jw_f64(w, s.ms_depth);
            jw_key(w, "total"); jw_f64(w, p->load_ms + s.ms_total);
            jw_key(w, "passes"); jw_obj_begin(w);
            for (u32 i = 0; i < PASS_COUNT; ++i) { jw_key(w, analysis_pass_name(i)); jw_f64(w, s.ms_pass[i]); }
            jw_obj_end(w);
            jw_obj_end(w);
        }
        jw_key(w, "symbols"); jw_u64(w, img->sym_count);
        jw_key(w, "function_starts"); jw_u64(w, img->func_start_count);
        info_format_details(ctx, o);
        write_segments(ctx, o, false);
        return true;
    }

    const bool pe = img->format == FMT_PE || img->format == FMT_TE;
    out_text(o, "file        %s\n", p->path);
    if (pe) out_text(o, "format      %s, %s, subsystem %u\n", fmt, arch_name(img->arch), img->subsystem);
    else out_text(o, "format      %s, %s, %s ABI\n", fmt, arch_name(img->arch), abi_name(img->abi));
    out_text(o, "base        %016llX\n", (unsigned long long)img->base);
    if (img->entry != RVA_NONE) out_text(o, "entry       %016llX\n", (unsigned long long)ctx_va(ctx, img->entry));
    else out_text(o, "entry       none\n");
    if (has_main) {
        char nb[300];
        out_text(o, "main        %016llX %s (%s)\n", (unsigned long long)ctx_va(ctx, em.rva),
                 an_func_name(a, an_func_at(a, em.rva), nb, sizeof(nb)), entry_main_name(em.kind));
    }
    out_text(o, "size        0x%X in memory, %llu bytes on disk\n", img->mem_size, (unsigned long long)img->file_size);
    if (pe) out_text(o, "timestamp   0x%08X\n", img->timestamp);
    out_text(o, "imports     %u (%u delay-loaded)\nexports     %u\n", img->import_count, delayed, img->export_count);
    if (pe)
        out_text(o, "pdata       %u entries\nrelocs      %u\ntls         %u callbacks\ncfg         %u targets\nsafeseh     %u handlers\n",
                 img->rtfunc_count, img->reloc_count, img->tls_count, img->guard_count, img->seh_count);
    else
        out_text(o, "relocs      %u pointer sites\nsymbols     %u\nseeds       %u function starts, %u unwind entries\n",
                 img->reloc_count, img->sym_count, img->func_start_count, img->rtfunc_count);
    info_format_details(ctx, o);
    if (img->security_cookie != RVA_NONE) out_text(o, "cookie      %016llX\n", (unsigned long long)ctx_va(ctx, img->security_cookie));
    if (img->debug.present) out_text(o, "pdb         %s  %s age %u\n", img->debug.pdb_path, guid, img->debug.age);
    if (pe) info_pdb_status(ctx, o);
    if (img->warnings[0]) out_text(o, "warnings    %s\n", img->warnings);
    out_text(o, "\nfunctions   %u (%u noreturn)\nblocks      %u\ninstructions %u\nxrefs       %u\nstrings     %u\n",
             a->func_count, s.noreturn_funcs, a->block_count, a->insn_count, a->xref_count, a->string_count);
    out_text(o, "switches    %u recovered, %u indirect jumps unresolved, %u computed, %u bad paths\n", s.switches, s.indirect_jumps,
             s.computed_jumps, s.bad_paths);
    out_text(o, "signatures  %u functions named by %u library signature sets\n", s.sig_matches, s.sig_sets);
    out_text(o, "database    %u user annotations, %u undo steps%s%s\n", user, db->undo_pos, db->warning[0] ? "; " : "", db->warning);
    if (!ctx->deterministic)
        out_text(o, "timing      load %.2f ms, discovery %.2f ms, cfg %.2f ms (%u rounds), xrefs %.2f ms, strings %.2f ms, "
                    "depth %.2f ms, signatures %.2f ms, total %.2f ms\n",
                 p->load_ms, s.ms_discover, s.ms_cfg, s.rounds, s.ms_xrefs, s.ms_strings, s.ms_depth, s.ms_sigs, p->load_ms + s.ms_total);
    if (!ctx->deterministic) {
        out_text(o, "passes     ");
        for (u32 i = 0; i < PASS_COUNT; ++i) out_text(o, " %s %.1f%s", analysis_pass_name(i), s.ms_pass[i], i + 1 < PASS_COUNT ? "," : "\n");
    }
    write_segments(ctx, o, false);
    return true;
}

static const CmdDesc s_info = { "program_info", "info", "Headers, directories, analysis summary and timings", CG_PROGRAM,
                                CMD_NO_ARGS, 0, cmd_info };
CMD_REGISTER(s_info);

static bool cmd_segments(CmdCtx* ctx, const CmdArgs*, CmdOut* o) {
    write_segments(ctx, o, true);
    return true;
}

static const CmdDesc s_segments = { "list_segments", "segments", "Segment (section) table with entropy (bits per byte)",
                                    CG_PROGRAM, CMD_NO_ARGS, 0, cmd_segments };
CMD_REGISTER(s_segments);

static const ArgDesc s_filter_args[] = {
    { "filter", ARG_STRING, ARGF_POSITIONAL, "Only items whose name contains this text (case-insensitive)" },
    { "mangled", ARG_BOOL, 0, "Text output: also show the raw (mangled) name of demangled symbols (JSON always has it)" },
    PAGING_ARGS,
};

static bool cmd_imports(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Image* img = &ctx->prog->img;
    const char* filter = arg_str(args, "filter");
    const bool mangled = arg_bool(args, "mangled");
    Pager pg;
    pager_init(&pg, ctx, args);
    out_list_begin(o, "imports");
    for (u32 i = 0; i < img->import_count; ++i) {
        const Import* im = &img->imports[i];
        const char* disp = (!im->by_ordinal && im->name) ? import_display_name(im) : nullptr;
        if (!text_matches(disp, filter) && !text_matches(im->name, filter) && !text_matches(im->dll, filter)) continue;
        if (!pager_take(&pg, o)) continue;
        out_obj_begin(o, nullptr);
        out_hex(o, "iat", ctx_va(ctx, im->iat));
        out_text(o, "  ");
        out_str(o, "dll", im->dll);
        out_text(o, "  ");
        if (im->by_ordinal || !im->name) {
            out_text(o, "#");
            out_u64(o, "ordinal", im->ordinal);
        } else {
            out_str(o, "name", disp);
            if (disp != im->name) {
                out_json_str(o, "mangled", im->name);
                if (mangled) out_text(o, "  [%s]", im->name);
            }
        }
        if (im->delayed) out_text(o, "  (delay)");
        out_bool(o, "delayed", im->delayed != 0);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    pager_end(&pg, o, "imports");
    return true;
}

static const CmdDesc s_imports = { "list_imports", "imports", "Imported functions with their IAT slots", CG_LISTS,
                                   CMD_ARGS(s_filter_args), CMD_PAGED, cmd_imports };
CMD_REGISTER(s_imports);

static bool cmd_exports(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Image* img = &ctx->prog->img;
    const char* filter = arg_str(args, "filter");
    const bool mangled = arg_bool(args, "mangled");
    Pager pg;
    pager_init(&pg, ctx, args);
    out_list_begin(o, "exports");
    for (u32 i = 0; i < img->export_count; ++i) {
        const Export* e = &img->exports[i];
        const char* raw = e->name ? e->name : "";
        const char* disp = e->name ? export_display_name(e) : "";
        if (!text_matches(disp, filter) && !text_matches(raw, filter)) continue;
        if (!pager_take(&pg, o)) continue;
        out_obj_begin(o, nullptr);
        if (e->forward) out_text(o, "%-16s", "forward");
        else out_hex(o, "address", ctx_va(ctx, e->rva));
        out_text(o, "  ");
        out_u64(o, "ordinal", e->ordinal, 5);
        out_text(o, "  ");
        out_str(o, "name", disp);
        if (e->name && disp != e->name) {
            out_json_str(o, "mangled", e->name);
            if (mangled) out_text(o, "  [%s]", e->name);
        }
        if (e->forward) {
            out_text(o, " -> ");
            out_str(o, "forward", e->forward);
        }
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    pager_end(&pg, o, "exports");
    return true;
}

static const CmdDesc s_exports = { "list_exports", "exports", "Exported functions (and forwarders)", CG_LISTS,
                                   CMD_ARGS(s_filter_args), CMD_PAGED, cmd_exports };
CMD_REGISTER(s_exports);

// ---- read_bytes ----

static const ArgDesc s_bytes_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Start address (VA) or name" },
    { "count", ARG_U32, ARGF_POSITIONAL, "Number of bytes (default 64, max 65536)" },
};

static bool cmd_read_bytes(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    const Image* img = &ctx->prog->img;
    u32 count = arg_u32(args, "count", 64);
    if (count > 65536) count = 65536;
    if ((u64)rva + count > img->mem_size) count = img->mem_size - rva;
    if (o->json) {
        out_hex(o, "address", ctx_va(ctx, rva));
        out_u64(o, "count", count);
        Vec<char> hex = {};
        for (u32 i = 0; i < count; ++i) buf_printf(&hex, "%02X", img->mem[rva + i]);
        out_str(o, "hex", hex.data ? hex.data : "");
        vec_free(&hex);
        return true;
    }
    for (u32 line = 0; line < count; line += 16) {
        out_text(o, "%016llX  ", (unsigned long long)ctx_va(ctx, rva + line));
        char ascii[17] = {};
        for (u32 k = 0; k < 16; ++k) {
            if (line + k < count) {
                const u8 b = img->mem[rva + line + k];
                out_text(o, "%02X ", b);
                ascii[k] = b >= 0x20 && b < 0x7F ? (char)b : '.';
            } else {
                out_text(o, "   ");
                ascii[k] = ' ';
            }
            if (k == 7) out_text(o, " ");
        }
        out_text(o, " %s\n", ascii);
    }
    return true;
}

static const CmdDesc s_read_bytes = { "read_bytes", "bytes", "Hex dump of the image bytes at an address", CG_PROGRAM,
                                      CMD_ARGS(s_bytes_args), 0, cmd_read_bytes };
CMD_REGISTER(s_read_bytes);

// ---- open_binary ----

static const ArgDesc s_open_args[] = {
    { "path", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Binary, .pgdb database or .pgproj project to open" },
    { "program", ARG_STRING, 0, "Program of a project to open (name, path or index; default: the first)" },
    { "no_db", ARG_BOOL, 0, "Don't load the database saved next to the binary" },
    { "member", ARG_STRING, 0, "Archive / container member or fat slice to open (name, path or #index)" },
    { "format", ARG_STRING, 0, "Force the format: pe, te, elf, macho, coff, raw" },
    { "arch", ARG_STRING, 0, "Architecture for raw files: x86-16, x86, x64, arm32, thumb, arm64" },
    { "base", ARG_STRING, 0, "Base address (hex) for raw files / objects" },
    { "entry", ARG_STRING, 0, "Entry point (hex VA) for raw files" },
    { "no_debug_info", ARG_BOOL, 0, "Don't load PDB / DWARF / separate debug files" },
    { "pdb", ARG_STRING, 0, "PDB file to load instead of searching by the image's RSDS record" },
    { "no_pdb", ARG_BOOL, 0, "Don't load a PDB" },
    { "metadata", ARG_STRING, 0, "Unity IL2CPP global-metadata.dat to use instead of searching next to the binary" },
    { "project", ARG_STRING, 0, "Project (.pgproj) the binary belongs to, for cross-program navigation (resolve_import, "
                                "xrefs project=true)" },
};

static bool cmd_open(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    if (ctx->ui && !ctx->owned) return gui_open_binary(ctx, args, o);     // the GUI: a new visible tab
    if (!ctx->owned && ctx->prog) return out_error(o, "this front end manages its open program itself");
    char err[512];
    // Edits are never dropped: the open program's database is saved before switching.
    if (ctx->db && ctx->db->dirty && ctx->db_path[0] && !db_save(ctx->db, ctx->db_path, err, sizeof(err)))
        return out_error(o, "%s", err);
    ctx->load = {};                                     // load options apply to this open only
    static const char* const load_args[] = { "member", "format", "arch", "base", "entry", "pdb", "metadata" };
    for (const char* name : load_args)
        if (arg_has(args, name) && !ctx_load_option(ctx, name, arg_str(args, name), err, sizeof(err))) return out_error(o, "%s", err);
    if (arg_bool(args, "no_debug_info")) ctx->load.no_debug_info = true;
    if (arg_bool(args, "no_pdb")) ctx->load.no_pdb = true;
    if (!ctx_open(ctx, arg_str(args, "path"), arg_str(args, "program"), !arg_bool(args, "no_db"), err, sizeof(err)))
        return out_error(o, "%s", err);
    if (const char* proj = arg_str(args, "project"))
        if (!ctx_attach_project(ctx, proj, err, sizeof(err))) return out_error(o, "%s", err);
    const Image* img = &ctx->prog->img;
    out_text(o, "opened %s: %s %s, %u functions, %u strings\n", ctx->prog->path, format_name(img->format), arch_name(img->arch),
             ctx->an->func_count, ctx->an->string_count);
    out_json_str(o, "file", ctx->prog->path);
    out_json_str(o, "format", format_name(img->format));
    out_json_str(o, "arch", arch_name(img->arch));
    out_json_u64(o, "functions", ctx->an->func_count);
    out_json_u64(o, "strings", ctx->an->string_count);
    out_json_str(o, "database", ctx->db_path);
    if (ctx->db->warning[0]) {
        out_text(o, "warning: %s\n", ctx->db->warning);
        out_json_str(o, "warning", ctx->db->warning);
    }
    return true;
}

static const CmdDesc s_open = { "open_binary", "open", "Open a binary (or .pgdb / .pgproj) for the following commands",
                                CG_PROGRAM, CMD_ARGS(s_open_args), CMD_NO_PROGRAM | CMD_CLI_HIDDEN | CMD_WRITES, cmd_open };
CMD_REGISTER(s_open);
