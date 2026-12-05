// Assembler and patch commands. Patches are database ops (UT_PATCH, one undo step per command, source from the
// context); owned contexts write them into the image and re-analyse after the command (ctx_sync_patches), the GUI
// session does the same between frames.
#include "api/m11.h"
#include "arch/asm.h"
#include "export/patch.h"
#include "export/patch_history.h"
#include "search/search.h"
#include <stdlib.h>

static bool resolve_symbol(void* user, const char* name, u64* va) {
    CmdCtx* ctx = (CmdCtx*)user;
    const Rva r = db_resolve(ctx->db, ctx->an, name);
    if (r == RVA_NONE) return false;
    *va = ctx_va(ctx, r);
    return true;
}

static bool assemble_at(CmdCtx* ctx, Rva rva, const char* text, u8* out, u32 cap, u32* len, u32* stmts, CmdOut* o) {
    AsmOpts ao;
    ao.arch = ctx->prog->img.arch;
    ao.va = ctx_va(ctx, rva);
    ao.resolve = resolve_symbol;
    ao.user = ctx;
    AsmResult res;
    if (!asm_assemble(&ao, text, out, cap, &res)) return out_error(o, "line %u: %s", res.err_line, res.err);
    if (!res.size) return out_error(o, "nothing to assemble");
    *len = res.size;
    if (stmts) *stmts = res.statements;
    return true;
}

static void hex_text(const u8* b, u32 n, char* out, u32 cap) {
    u32 k = 0;
    out[0] = 0;
    for (u32 i = 0; i < n && k + 4 < cap; ++i) k += (u32)snprintf(out + k, cap - k, i ? " %02X" : "%02X", b[i]);
    if (n && k + 4 >= cap && cap > 4) snprintf(out + cap - 4, 4, "...");
}

// Current (patched) bytes and the file's original bytes of [rva, rva + len).
static void current_and_original(CmdCtx* ctx, Rva rva, u32 len, u8* cur, u8* orig) {
    const Image* img = &ctx->prog->img;
    for (u32 i = 0; i < len; ++i) {
        cur[i] = img->mem[rva + i];
        u8 ob;
        orig[i] = db_patch_original(ctx->db, rva + i, &ob) ? ob : cur[i];
    }
}

// Records the patch (one undo step) and reports it.
static bool apply_patch(CmdCtx* ctx, Rva rva, const u8* data, u32 len, CmdOut* o, const char* what) {
    const Image* img = &ctx->prog->img;
    if (!len || rva >= img->mem_size || len > img->mem_size - rva) return out_error(o, "patch outside the image");
    // Bytecode is read-only (docs/MANAGED.md §2.3): bundle images aren't the file's bytes, patching is x86 only.
    if (img->layout == LAYOUT_BUNDLE) return out_error(o, "bundle images are read-only");
    if (!isa_is_x86(image_isa_at(img, rva))) return out_error(o, "bytecode is read-only (patching is x86 only)");
    u8* cur = (u8*)malloc(len * 2);
    if (!cur) return out_error(o, "out of memory");
    u8* orig = cur + len;
    current_and_original(ctx, rva, len, cur, orig);
    char before[100], after[100];
    hex_text(cur, len, before, sizeof(before));
    hex_text(data, len, after, sizeof(after));
    const bool ok = db_patch_bytes(ctx->db, rva, data, orig, len, ctx->source);
    free(cur);
    if (!ok) return out_error(o, "patch failed (out of memory)");
    out_text(o, "%s %u bytes at %016llX: %s -> %s\n", what, len, (unsigned long long)ctx_va(ctx, rva), before, after);
    out_bool(o, "ok", true);
    out_json_str(o, "kind", what);
    if (o->json) out_hex(o, "address", ctx_va(ctx, rva));
    out_json_u64(o, "length", len);
    out_json_str(o, "old", before);
    out_json_str(o, "new", after);
    return true;
}

// Length of the instruction at rva in the current bytes (0 if none decodes).
static u32 insn_len_at(CmdCtx* ctx, Rva rva) {
    const Image* img = &ctx->prog->img;
    if (rva >= img->mem_size) return 0;
    const u32 avail = img->mem_size - rva < 15 ? img->mem_size - rva : 15;
    Insn in;
    return x86_decode(img->arch, img->mem + rva, avail, img->base, rva, &in);
}

// ---- assemble ----

static const ArgDesc s_assemble_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Address the code is assembled for (VA or name)" },
    { "text", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL | ARGF_REST,
      "Intel syntax; statements separated by ';' or newlines; labels, db/dw/dd/dq, symbols by name" },
};

static bool cmd_assemble(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    char text[4096], hex[2048];
    u8 code[4096];
    u32 len, stmts;
    if (!assemble_at(ctx, rva, arg_text(args, "text", text, sizeof(text)), code, sizeof(code), &len, &stmts, o)) return false;
    hex_text(code, len, hex, sizeof(hex));
    out_hex(o, "address", ctx_va(ctx, rva));
    out_text(o, "  ");
    out_u64(o, "length", len);
    out_text(o, " bytes, ");
    out_u64(o, "statements", stmts);
    out_text(o, " statements: ");
    out_str(o, "bytes", hex);
    out_text(o, "\n");
    return true;
}

static const CmdDesc s_assemble = { "assemble", "asm", "Assemble Intel-syntax code at an address (no change to the program)",
                                    CG_CODE, CMD_ARGS(s_assemble_args), 0, cmd_assemble };
CMD_REGISTER(s_assemble);

// ---- patch ----

static const ArgDesc s_patch_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Address (VA or name)" },
    { "data", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL | ARGF_REST, "Hex bytes (\"90 90\"), or assembly with --asm" },
    { "asm", ARG_BOOL, 0, "data is Intel-syntax assembly (statements separated by ';')" },
    { "no_pad", ARG_BOOL, 0, "--asm: don't fill the rest of the last overwritten instruction with NOPs" },
};

static bool cmd_patch(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    char text[4096], err[256];
    const char* data = arg_text(args, "data", text, sizeof(text));
    u8 code[4096];
    u32 len = 0;
    if (arg_bool(args, "asm")) {
        if (!assemble_at(ctx, rva, data, code, sizeof(code) - 16, &len, nullptr, o)) return false;
        if (!arg_bool(args, "no_pad")) {
            // NOPs up to the end of the instruction the new code ends in.
            Rva at = rva;
            while (at < rva + len) {
                const u32 l = insn_len_at(ctx, at);
                if (!l) break;
                at += l;
            }
            if (at > rva + len && at - (rva + len) < 16) {
                nop_fill(code + len, at - (rva + len));
                len = at - rva;
            }
        }
    } else {
        BytePattern pat;
        if (!pattern_compile(&pat, data, err, sizeof(err))) return out_error(o, "%s", err);
        for (u32 i = 0; i < pat.len; ++i)
            if (pat.mask[i] != 0xFF) return out_error(o, "wildcards are not allowed in patch data");
        memcpy(code, pat.value, pat.len);
        len = pat.len;
    }
    return apply_patch(ctx, rva, code, len, o, arg_bool(args, "asm") ? "assembled" : "patched");
}

static const CmdDesc s_patch = { "patch", "patch", "Patch bytes (hex) or assembled code at an address; undoable", CG_EDIT,
                                 CMD_ARGS(s_patch_args), CMD_MUTATES, cmd_patch };
CMD_REGISTER(s_patch);

// ---- quick patches ----

static const ArgDesc s_nop_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "First instruction (VA or name)" },
    { "count", ARG_U32, 0, "Number of instructions (default 1)" },
    { "size", ARG_U32, 0, "Number of bytes instead of instructions" },
};

static bool cmd_patch_nop(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    u32 len = arg_u32(args, "size", 0);
    if (!len) {
        const u32 count = arg_u32(args, "count", 1);
        for (u32 i = 0; i < count; ++i) {
            const u32 l = insn_len_at(ctx, rva + len);
            if (!l) return out_error(o, "no instruction at %016llX", (unsigned long long)ctx_va(ctx, rva + len));
            len += l;
        }
    }
    if (len > 1 << 20) return out_error(o, "size too large");
    u8* buf = (u8*)malloc(len ? len : 1);
    if (!buf) return out_error(o, "out of memory");
    nop_fill(buf, len);
    const bool ok = apply_patch(ctx, rva, buf, len, o, "nop");
    free(buf);
    return ok;
}

static const CmdDesc s_patch_nop = { "patch_nop", "patch-nop", "Replace instructions (or bytes) with NOPs; undoable", CG_EDIT,
                                     CMD_ARGS(s_nop_args), CMD_MUTATES, cmd_patch_nop };
CMD_REGISTER(s_patch_nop);

static const ArgDesc s_branch_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Conditional branch (VA or name)" },
};

static bool quick(CmdCtx* ctx, const CmdArgs* args, CmdOut* o, u8 kind, const char* what) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    PatchSet none = {};
    u8 code[16];
    char err[256];
    const u32 n = quick_patch_bytes(&none, &ctx->prog->img, rva, kind, code, err, sizeof(err));
    if (!n) return out_error(o, "%s", err);
    return apply_patch(ctx, rva, code, n, o, what);
}

static bool cmd_patch_invert(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) { return quick(ctx, args, o, QP_INVERT, "inverted"); }
static bool cmd_patch_always(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) { return quick(ctx, args, o, QP_ALWAYS, "always"); }
static bool cmd_patch_never(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) { return quick(ctx, args, o, QP_NEVER, "never"); }

static const CmdDesc s_patch_invert = { "patch_invert", "patch-invert", "Invert a conditional branch (jz <-> jnz); undoable",
                                        CG_EDIT, CMD_ARGS(s_branch_args), CMD_MUTATES, cmd_patch_invert };
static const CmdDesc s_patch_always = { "patch_always", "patch-always", "Make a conditional branch unconditional (jmp); undoable",
                                        CG_EDIT, CMD_ARGS(s_branch_args), CMD_MUTATES, cmd_patch_always };
static const CmdDesc s_patch_never = { "patch_never", "patch-never", "Make a conditional branch never taken (NOPs); undoable",
                                       CG_EDIT, CMD_ARGS(s_branch_args), CMD_MUTATES, cmd_patch_never };
CMD_REGISTER(s_patch_invert);
CMD_REGISTER(s_patch_always);
CMD_REGISTER(s_patch_never);

// ---- revert / list ----

static const ArgDesc s_revert_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Patched address (VA or name)" },
    { "size", ARG_U32, 0, "Bytes to restore (default: the whole patched run at the address)" },
};

static bool cmd_patch_revert(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    u32 size = arg_u32(args, "size", 0);
    const Vec<UserRec>& t = ctx->db->tables[UT_PATCH];
    if (!size) {
        u32 i = db_lower_bound(ctx->db, UT_PATCH, rva);
        if (i >= t.count || t.data[i].rva != rva) return out_error(o, "no patch at %016llX", (unsigned long long)ctx_va(ctx, rva));
        while (i > 0 && t.data[i - 1].rva + 1 == t.data[i].rva) --i;      // start of the run
        u32 j = i;
        while (j + 1 < t.count && t.data[j + 1].rva == t.data[j].rva + 1) ++j;
        rva = t.data[i].rva;
        size = t.data[j].rva - rva + 1;
    }
    const u32 before = t.count;
    if (!db_revert_patch(ctx->db, rva, size, ctx->source)) return out_error(o, "out of memory");
    const u32 restored = before - ctx->db->tables[UT_PATCH].count;
    out_text(o, "restored %u bytes at %016llX\n", restored, (unsigned long long)ctx_va(ctx, rva));
    out_bool(o, "ok", true);
    if (o->json) out_hex(o, "address", ctx_va(ctx, rva));
    out_json_u64(o, "restored", restored);
    return true;
}

static const CmdDesc s_patch_revert = { "patch_revert", "patch-revert", "Restore the original bytes of a patch; undoable", CG_EDIT,
                                        CMD_ARGS(s_revert_args), CMD_MUTATES, cmd_patch_revert };
CMD_REGISTER(s_patch_revert);

static const ArgDesc s_plist_args[] = { PAGING_ARGS };

static bool cmd_patch_list(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Vec<UserRec>& t = ctx->db->tables[UT_PATCH];
    Pager pg;
    pager_init(&pg, ctx, args);
    out_list_begin(o, "patches");
    u8 cur[64], orig[64];
    char newh[200], oldh[200], name[256];
    for (u32 i = 0; i < t.count;) {
        u32 n = 1;
        while (i + n < t.count && t.data[i + n].rva == t.data[i].rva + n) ++n;
        const Rva rva = t.data[i].rva;
        if (pager_take(&pg, o)) {
            const u32 show = n < 64 ? n : 64;
            for (u32 k = 0; k < show; ++k) { cur[k] = (u8)t.data[i + k].v0; orig[k] = (u8)t.data[i + k].v1; }
            hex_text(cur, show, newh, sizeof(newh));
            hex_text(orig, show, oldh, sizeof(oldh));
            const u32 f = an_func_containing(ctx->an, rva);
            out_obj_begin(o, nullptr);
            out_hex(o, "address", ctx_va(ctx, rva));
            out_text(o, "  ");
            out_u64(o, "length", n, 4);
            out_text(o, "  ");
            out_str(o, "new", newh);
            out_text(o, "  (was ");
            out_str(o, "old", oldh);
            out_text(o, ")");
            if (f != NONE) {
                out_text(o, "  in ");
                out_str(o, "function", db_func_name(ctx->db, ctx->an, f, name, sizeof(name)));
            }
            out_text(o, "\n");
            out_obj_end(o);
        }
        i += n;
    }
    out_list_end(o);
    pager_end(&pg, o, "patches");
    return true;
}

static const CmdDesc s_patch_list = { "list_patches", "patches", "Patched byte runs with their original bytes", CG_LISTS,
                                      CMD_ARGS(s_plist_args), CMD_PAGED, cmd_patch_list };
CMD_REGISTER(s_patch_list);

// ---- export_patched ----

static const ArgDesc s_export_patched_args[] = {
    { "output", ARG_STRING, ARGF_POSITIONAL, "Path of the patched file to write (default: the patch history's output "
                                             "path, `change output`)" },
};

static bool cmd_export_patched(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    if (ctx->prog->img.layout == LAYOUT_BUNDLE) return out_error(o, "bundle images are read-only (no patched file to write)");
    PatchVcs* vcs = &ctx->db->vcs;
    const char* out_path = arg_str(args, "output", "");
    const bool to_history_path = !out_path[0];
    if (to_history_path) out_path = vcs->output_path;
    if (!out_path[0]) return out_error(o, "no output path (give one, or set it with `change output --path P`)");
    char path8[1024];
    strncpy_s(path8, out_path, _TRUNCATE);
    wchar_t path[1024];
    wide_path(path8, path, ARRAY_COUNT(path));
    // Byte patches + patch history (in-place bytes, trampolines, grown .pgpatch / .pgdata area, PE relocations), the
    // same writer as the GUI's Save Patched Exe (export/patch_history.h).
    char err[256], warn[256];
    PatchedExportStats st;
    if (!patch_export_binary(ctx->db, ctx->prog, path, &st, err, sizeof(err), warn, sizeof(warn)))
        return out_error(o, "%s", err);
    if (to_history_path || !strcmp(path8, vcs->output_path)) vcs->binary_dirty = false;
    out_text(o, "wrote %s (%u patched bytes in %u runs, %u changes", path8, st.bytes, st.runs, st.changes);
    if (st.grow_bytes) out_text(o, ", %u B patch area, %u relocations", st.grow_bytes, st.relocs);
    out_text(o, ")%s%s\n", warn[0] ? "; " : "", warn);
    out_bool(o, "ok", true);
    out_json_str(o, "path", path8);
    out_json_u64(o, "bytes", st.bytes);
    out_json_u64(o, "runs", st.runs);
    out_json_u64(o, "changes", st.changes);
    out_json_u64(o, "grow_bytes", st.grow_bytes);
    out_json_u64(o, "relocations", st.relocs);
    if (warn[0]) out_json_str(o, "warning", warn);
    return true;
}

static const CmdDesc s_export_patched = { "export_patched", "export-patched", "Write the input file with the byte patches "
                                          "and the patch history applied (C recompiles with their grown area and "
                                          "relocations; PE checksum updated)", CG_DATABASE, CMD_ARGS(s_export_patched_args),
                                          CMD_WRITES, cmd_export_patched };
CMD_REGISTER(s_export_patched);
