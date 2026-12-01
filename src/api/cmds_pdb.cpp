// PDB commands: `pdb` (which PDB, does it match, what it holds), `locals` (parameters / locals of a function with
// their locations) and `inlines` (calls inlined into a function with their source lines). dbg/pdb/pdb.h.
#include "api/api.h"
#include "dbg/pdb/pdb.h"
#include <stdio.h>
#include <string.h>

static void guid_text(const u8* g, char* out, u32 cap) {
    snprintf(out, cap, "{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g[3], g[2], g[1], g[0],
             g[5], g[4], g[7], g[6], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
}

// "matched", "mismatch", "not found", "disabled", "none" (no RSDS record) and a one-line explanation.
static const char* pdb_status(const CmdCtx* ctx, char* why, u32 cap) {
    const Program* p = ctx->prog;
    const DebugInfo& d = p->img.debug;
    why[0] = 0;
    if (p->pdb) {
        const bool guid = d.present && !memcmp(p->pdb->guid, d.guid, 16);
        const bool age = d.present && (p->pdb->age == d.age || p->pdb->dbi_age == d.age);
        if (guid && age) return "matched";
        snprintf(why, cap, d.present ? "the PDB's GUID / age differ from the image's RSDS record (loaded with --pdb)"
                                     : "the image has no RSDS record (loaded with --pdb)");
        return "mismatch";
    }
    if (ctx->load.no_debug_info || ctx->load.no_pdb) {
        snprintf(why, cap, "--%s", ctx->load.no_pdb ? "no-pdb" : "no-debug-info");
        return "disabled";
    }
    if (p->img.format != FMT_PE || !d.present) {
        snprintf(why, cap, "the image names no PDB");
        return "none";
    }
    snprintf(why, cap, "searched next to the image, %s and the local _NT_SYMBOL_PATH directories (no downloads)", d.pdb_path);
    return "not found";
}

// `info` and `pdb` share these lines / members.
void info_pdb_status(CmdCtx* ctx, CmdOut* o) {
    char why[400];
    const char* st = pdb_status(ctx, why, sizeof(why));
    if (o->json) {
        JsonWriter* w = &o->jw;
        jw_key(w, "pdb_status"); jw_str(w, st);
        if (ctx->prog->pdb) { jw_key(w, "pdb_file"); jw_str(w, ctx->prog->pdb->path); }
        if (why[0]) { jw_key(w, "pdb_note"); jw_str(w, why); }
        return;
    }
    if (ctx->prog->pdb) out_text(o, "pdb file    %s (%s%s%s)\n", ctx->prog->pdb->path, st, why[0] ? ": " : "", why);
    else out_text(o, "pdb file    %s%s%s\n", st, why[0] ? ": " : "", why);
}

// ---- pdb ----

static bool cmd_pdb(CmdCtx* ctx, const CmdArgs*, CmdOut* o) {
    const Program* p = ctx->prog;
    const DebugInfo& d = p->img.debug;
    char g[64];
    if (d.present) {
        guid_text(d.guid, g, sizeof(g));
        out_text(o, "image       %s  %s age %u\n", d.pdb_path, g, d.age);
        out_obj_begin(o, "image");
        out_json_str(o, "pdb_path", d.pdb_path);
        out_json_str(o, "guid", g);
        out_json_u64(o, "age", d.age);
        out_obj_end(o);
    }
    info_pdb_status(ctx, o);
    const Pdb* pdb = p->pdb;
    if (!pdb) return true;
    guid_text(pdb->guid, g, sizeof(g));
    out_text(o, "identity    %s age %u (DBI age %u), machine 0x%X\n", g, pdb->age, pdb->dbi_age, pdb->machine);
    out_obj_begin(o, "identity");
    out_json_str(o, "guid", g);
    out_json_u64(o, "age", pdb->age);
    out_json_u64(o, "dbi_age", pdb->dbi_age);
    out_json_u64(o, "machine", pdb->machine);
    out_obj_end(o);
    out_text(o, "contents    ");
    out_obj_begin(o, "counts");
    const struct { const char* key; u32 n; } counts[] = {
        { "modules", pdb->module_count }, { "procedures", pdb->proc_count }, { "publics", pdb->public_count },
        { "data", pdb->data_count }, { "udts", pdb->udt_count }, { "constants", pdb->const_count },
        { "locals", pdb->local_count }, { "blocks", pdb->block_count }, { "inline_sites", pdb->inline_count },
        { "thunks", pdb->thunk_count }, { "labels", pdb->label_count }, { "source_files", pdb->file_count },
        { "lines", pdb->line_count }, { "types", pdb->tpi.end - pdb->tpi.begin }, { "ids", pdb->ipi.end - pdb->ipi.begin },
        { "sections", pdb->section_count }, { "omap", pdb->omap_count },
    };
    for (u32 i = 0; i < ARRAY_COUNT(counts); ++i) {
        out_text(o, "%s%u %s", i ? ", " : "", counts[i].n, counts[i].key);
        out_json_u64(o, counts[i].key, counts[i].n);
    }
    out_obj_end(o);
    out_text(o, "\n");
    if (pdb->warnings[0]) {
        out_text(o, "warnings    %s\n", pdb->warnings);
        out_json_str(o, "warnings", pdb->warnings);
    }
    if (pdb->stats.unknown_symbols || pdb->stats.unknown_leaves) {
        out_text(o, "skipped     %u symbol records, %u type records of unknown kinds\n", pdb->stats.unknown_symbols,
                 pdb->stats.unknown_leaves);
        out_json_u64(o, "unknown_symbols", pdb->stats.unknown_symbols);
        out_json_u64(o, "unknown_types", pdb->stats.unknown_leaves);
    }
    if (!ctx->deterministic) {
        const PdbStats& s = pdb->stats;
        out_text(o, "timing      %.2f ms (msf %.2f, dbi %.2f, modules %.2f, publics %.2f, types %.2f)\n", s.ms_total,
                 s.ms_msf, s.ms_dbi, s.ms_modules, s.ms_publics, s.ms_types);
        if (o->json) { jw_key(&o->jw, "load_ms"); jw_f64(&o->jw, s.ms_total); }
    }
    return true;
}

static const CmdDesc s_pdb = { "pdb_info", "pdb", "The program's PDB: path, GUID / age match, contents, warnings, timings",
                               CG_PROGRAM, CMD_NO_ARGS, 0, cmd_pdb };
CMD_REGISTER(s_pdb);

// ---- shared: function argument -> PDB procedure ----

static const ArgDesc s_func_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function (address or name; any address inside it)" },
};

static u32 proc_for(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return PDB_NONE;
    const Pdb* pdb = ctx->prog->pdb;
    if (!pdb) { out_error(o, "no PDB loaded (see `pdb`)"); return PDB_NONE; }
    const u32 f = an_func_containing(ctx->an, rva);
    const Rva start = f != NONE ? ctx->an->funcs[f].start : rva;
    u32 id = pdb_proc_at(pdb, start);
    if (id == PDB_NONE) id = pdb_proc_at(pdb, rva);
    if (id == PDB_NONE) out_error(o, "the PDB has no procedure there");
    return id;
}

static void va_range(CmdCtx* ctx, CmdOut* o, Rva rva, u32 size) {
    if (rva == RVA_NONE) { out_text(o, "whole function"); return; }
    out_text(o, "%llX..%llX", (unsigned long long)ctx_va(ctx, rva), (unsigned long long)ctx_va(ctx, rva + size));
    out_json_str(o, "scope", "range");
    if (o->json) {
        jw_key(&o->jw, "start"); jw_hex(&o->jw, ctx_va(ctx, rva));
        jw_key(&o->jw, "end"); jw_hex(&o->jw, ctx_va(ctx, rva + size));
    }
}

// `frame_off` is read after `known` was computed (a pointer: argument evaluation order is unspecified).
static void frame_note(CmdOut* o, bool known, const i32* frame_off_p) {
    if (!known) return;
    const i32 frame_off = *frame_off_p;
    out_text(o, " (frame %s0x%X)", frame_off < 0 ? "-" : "+", (u32)(frame_off < 0 ? -frame_off : frame_off));
    if (o->json) { jw_key(&o->jw, "frame_offset"); jw_i64(&o->jw, frame_off); }
}

static void reg_off(CmdOut* o, const char* reg, i32 off) {
    out_text(o, "[%s%s0x%X]", reg, off < 0 ? "-" : "+", (u32)(off < 0 ? -off : off));
    out_json_str(o, "register", reg);
    if (o->json) { jw_key(&o->jw, "offset"); jw_i64(&o->jw, off); }
}

static const char* reg_text(u16 cv, char* buf, u32 cap) {
    const char* n = pdb_reg_name(cv);
    if (n) return n;
    snprintf(buf, cap, "reg%u", cv);
    return buf;
}

// One def-range: "ecx 140001000..140001020", "[rsp+0x28] (frame -0x14) whole function", ...
static void write_range(CmdCtx* ctx, CmdOut* o, u32 proc, const PdbLocal& l, const PdbDefRange& d) {
    const Pdb* pdb = ctx->prog->pdb;
    char rb[16];
    i32 fo = 0;
    out_obj_begin(o, nullptr);
    out_text(o, "      ");
    switch (d.kind) {
        case S_DEFRANGE_REGISTER: case S_DEFRANGE_SUBFIELD_REGISTER: {
            const char* r = reg_text(d.reg, rb, sizeof(rb));
            out_json_str(o, "kind", "register");
            out_text(o, "%s", r);
            out_json_str(o, "register", r);
            break;
        }
        case S_DEFRANGE_FRAMEPOINTER_REL: case S_DEFRANGE_FRAMEPOINTER_REL_FULL_SCOPE: {
            out_json_str(o, "kind", "frame");
            const u16 fp = pdb_frame_reg(pdb, proc, (l.flags & LOCAL_PARAM) != 0);
            reg_off(o, fp ? reg_text(fp, rb, sizeof(rb)) : "fp", d.offset);
            frame_note(o, pdb_fp_frame_offset(pdb, proc, (l.flags & LOCAL_PARAM) != 0, d.offset, &fo), &fo);
            break;
        }
        case S_DEFRANGE_REGISTER_REL: case S_DEFRANGE_REGISTER_REL_INDIR:
            out_json_str(o, "kind", d.kind == S_DEFRANGE_REGISTER_REL ? "memory" : "indirect");
            reg_off(o, reg_text(d.reg, rb, sizeof(rb)), d.offset);
            if (d.kind == S_DEFRANGE_REGISTER_REL_INDIR) out_text(o, " -> +0x%X", (u32)d.indir_offset);
            else frame_note(o, pdb_frame_offset(pdb, proc, d.reg, d.offset, &fo), &fo);
            break;
        default:
            out_json_str(o, "kind", "other");
            out_text(o, "(record 0x%X)", d.kind);
            break;
    }
    if (d.parent_offset) {
        out_text(o, " piece at +%u", d.parent_offset);
        out_json_u64(o, "piece_offset", d.parent_offset);
    }
    out_text(o, "  ");
    va_range(ctx, o, d.rva, d.size);
    if (d.gap_count) {
        out_text(o, " (%u gaps)", d.gap_count);
        out_json_u64(o, "gaps", d.gap_count);
    }
    out_text(o, "\n");
    out_obj_end(o);
}

// ---- locals ----

static bool cmd_locals(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const u32 proc = proc_for(ctx, args, o);
    if (proc == PDB_NONE) return false;
    const Pdb* pdb = ctx->prog->pdb;
    const PdbProc& p = pdb->procs[proc];
    out_text(o, "%s  %llX  %u bytes, frame %u + %u saved", p.name, (unsigned long long)ctx_va(ctx, p.rva), p.size,
             p.frame_size, p.frame_saved_regs);
    out_json_str(o, "procedure", p.name);
    if (o->json) { jw_key(&o->jw, "address"); jw_hex(&o->jw, ctx_va(ctx, p.rva)); }
    out_json_u64(o, "size", p.size);
    out_json_u64(o, "frame_size", p.frame_size);
    out_json_u64(o, "saved_registers_size", p.frame_saved_regs);
    char rb[16];
    const u16 lfp = pdb_frame_reg(pdb, proc, false), pfp = pdb_frame_reg(pdb, proc, true);
    if (lfp) out_text(o, ", locals via %s", reg_text(lfp, rb, sizeof(rb)));
    if (pfp && pfp != lfp) out_text(o, ", params via %s", reg_text(pfp, rb, sizeof(rb)));
    out_text(o, "\n");
    // Decompiler view: what program_debug_vars hands the decompiler (parameter order, frame slots, registers).
    DebugVar dv[64];
    const u32 ndv = program_debug_vars(ctx->prog, p.rva, dv, 64);
    out_list_begin(o, "locals");
    char tn[512];
    for (u32 i = 0; i < p.local_count; ++i) {
        const PdbLocal& l = pdb->locals[p.first_local + i];
        out_obj_begin(o, nullptr);
        pdb_type_name(pdb, l.type, tn, sizeof(tn));
        bool param = (l.flags & LOCAL_PARAM) != 0;
        for (u32 k = 0; k < ndv && k < 64; ++k)
            if (dv[k].name == l.name) param |= (dv[k].flags & DV_PARAM) != 0;
        const char* scope = l.inline_site != PDB_NONE ? "inlined" : l.block != PDB_NONE ? "block" : "";
        out_text(o, "  %-6s %-24s %s", param ? "param" : "local", l.name, tn);
        out_json_str(o, "name", l.name);
        out_bool(o, "param", param);
        out_json_str(o, "type", tn);
        out_json_u64(o, "type_index", l.type);
        if (scope[0]) { out_text(o, "  [%s]", scope); out_json_str(o, "scope", scope); }
        if (l.flags & LOCAL_OPTIMIZED_OUT) { out_text(o, "  optimized out"); out_bool(o, "optimized_out", true); }
        i32 fo = 0;
        out_list_begin(o, "locations");
        switch (l.kind) {
            case PLOC_REGREL: case PLOC_BPREL: case PLOC_REGREL_INDIR: {
                out_obj_begin(o, nullptr);
                out_text(o, "\n      ");
                const bool bp = l.kind == PLOC_BPREL;
                const u16 reg = bp ? (u16)(pdb->machine == 0x8664 ? 334 : 22) : l.reg;
                out_json_str(o, "kind", l.kind == PLOC_REGREL_INDIR ? "indirect" : "memory");
                reg_off(o, reg_text(reg, rb, sizeof(rb)), l.offset);
                if (l.kind == PLOC_REGREL_INDIR) out_text(o, " -> +0x%X", (u32)l.indir_offset);
                else frame_note(o, pdb_frame_offset(pdb, proc, reg, l.offset, &fo), &fo);
                out_text(o, "  whole function\n");
                out_obj_end(o);
                break;
            }
            case PLOC_REGISTER: {
                out_obj_begin(o, nullptr);
                const char* r = reg_text(l.reg, rb, sizeof(rb));
                out_text(o, "\n      %s  whole function\n", r);
                out_json_str(o, "kind", "register");
                out_json_str(o, "register", r);
                out_obj_end(o);
                break;
            }
            default:
                out_text(o, "\n");
                if (!l.range_count) out_text(o, "      (no location)\n");
                for (u32 k = 0; k < l.range_count; ++k) write_range(ctx, o, proc, l, pdb->ranges[l.first_range + k]);
                break;
        }
        out_list_end(o);
        out_obj_end(o);
    }
    out_list_end(o);
    out_text(o, "(frame offsets: from the stack pointer at entry, return address at 0; as in `frame` and the decompiler)\n");
    return true;
}

static const CmdDesc s_locals = { "get_locals", "locals",
                                  "PDB parameters and locals of a function with their locations (registers, frame slots, ranges)",
                                  CG_CODE, CMD_ARGS(s_func_args), 0, cmd_locals };
CMD_REGISTER(s_locals);

// ---- inlines ----

// "Class::method" / "function" of an IPI function id.
static void inlinee_name(const Pdb* pdb, u32 id, char* out, u32 cap) {
    const PdbType* t = pdb_type(&pdb->ipi, id);
    if (!t || !t->name) { snprintf(out, cap, "<id 0x%X>", id); return; }
    if (t->leaf == LF_MFUNC_ID && t->ref2) {
        char cls[256];
        pdb_type_name(pdb, t->ref2, cls, sizeof(cls));
        snprintf(out, cap, "%s::%s", cls, t->name);
        return;
    }
    snprintf(out, cap, "%s", t->name);
}

static bool cmd_inlines(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const u32 proc = proc_for(ctx, args, o);
    if (proc == PDB_NONE) return false;
    const Pdb* pdb = ctx->prog->pdb;
    const PdbProc& p = pdb->procs[proc];
    out_text(o, "%s  %llX  %u inline sites\n", p.name, (unsigned long long)ctx_va(ctx, p.rva), p.inline_count);
    out_json_str(o, "procedure", p.name);
    out_list_begin(o, "inline_sites");
    PdbLineInfo lines[512];
    char name[512];
    for (u32 i = 0; i < p.inline_count; ++i) {
        const u32 site = p.first_inline + i;
        const PdbInline& s = pdb->inlines[site];
        u32 depth = 0;
        for (u32 q = s.parent; q != PDB_NONE && q < pdb->inline_count && depth < 64; q = pdb->inlines[q].parent) ++depth;
        inlinee_name(pdb, s.inlinee, name, sizeof(name));
        out_obj_begin(o, nullptr);
        out_text(o, "%*s%s\n", (int)(2 + depth * 2), "", name);
        out_json_str(o, "inlinee", name);
        out_json_u64(o, "depth", depth);
        const u32 n = pdb_inline_lines(pdb, site, lines, ARRAY_COUNT(lines));
        out_list_begin(o, "lines");
        for (u32 k = 0; k < n && k < ARRAY_COUNT(lines); ++k) {
            const PdbLineInfo& li = lines[k];
            out_obj_begin(o, nullptr);
            out_text(o, "%*s", (int)(4 + depth * 2), "");
            out_hex(o, "address", ctx_va(ctx, li.rva));
            out_text(o, " +%-4u ", li.size);
            out_json_u64(o, "size", li.size);
            out_str(o, "file", li.file_name ? li.file_name : "");
            out_text(o, ":");
            out_u64(o, "line", li.line);
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
        if (n > ARRAY_COUNT(lines)) out_text(o, "%*s(%u more)\n", (int)(4 + depth * 2), "", n - (u32)ARRAY_COUNT(lines));
        out_obj_end(o);
        if (out_full(o)) { out_text(o, "(output truncated)\n"); break; }
    }
    out_list_end(o);
    return true;
}

static const CmdDesc s_inlines = { "get_inlines", "inlines", "Calls inlined into a function (PDB inline sites) with their source lines",
                                   CG_CODE, CMD_ARGS(s_func_args), 0, cmd_inlines };
CMD_REGISTER(s_inlines);
