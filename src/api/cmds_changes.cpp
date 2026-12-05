// Patch history commands (the GUI's Changes panel): list_changes lists / inspects the structured changes in
// Database.vcs (quick patches, assembly / hex edits, C recompiles with their grown-area payloads), `change` toggles,
// removes or reverts them and sets the patched output path. The history is outside the undo log (like the panel);
// owned contexts rebuild the image after a change (ctx_sync_image), the GUI session between frames.
#include "api/api.h"
#include "db/patch_vcs.h"
#include <stdio.h>
#include <string.h>

// Stable kind identifiers for agents (patch_change_kind_name is the GUI label).
static const char* change_kind_id(u8 kind) {
    static const char* const ids[PCHG_KIND_COUNT] = { "assemble", "nop", "invert", "always", "never", "hex", "recompile" };
    return kind < PCHG_KIND_COUNT ? ids[kind] : "unknown";
}

static void change_hex(const u8* b, u32 n, u32 max, char* out, u32 cap) {
    u32 k = 0;
    out[0] = 0;
    const u32 show = n < max ? n : max;
    for (u32 i = 0; i < show && k + 4 < cap; ++i) k += (u32)snprintf(out + k, cap - k, i ? " %02X" : "%02X", b[i]);
    if (show < n && k + 24 < cap) snprintf(out + k, cap - k, " ... (%u bytes)", n);
}

static const char* change_title(const PatchVcs* v, const PatchChange& ch) {
    const char* t = vcs_str(v, ch.title_off);
    return t[0] ? t : patch_change_kind_name(ch.kind);
}

// Placement: "in place", "-> .pgpatch <va> +N B" (moved code) or "+ .pgdata <va> +N B" (new writable data only).
static void out_placement(CmdCtx* ctx, const PatchChange& ch, CmdOut* o) {
    out_bool(o, "grew", ch.grew != 0);
    if (!vcs_has_alloc(ch)) return;
    out_text(o, ch.grew ? " -> .pgpatch " : " + .pgdata ");
    out_hex(o, "alloc", ctx_va(ctx, ch.alloc_rva));
    out_text(o, " +");
    out_u64(o, "alloc_size", ch.alloc_bytes_len);
    out_text(o, " B");
}

// ---- list_changes ----

static const ArgDesc s_list_changes_args[] = {
    { "id", ARG_U32, ARGF_POSITIONAL, "Show one change in detail: bytes, allocation, relocations, C sources" },
    PAGING_ARGS,
};

static bool show_change(CmdCtx* ctx, const PatchVcs* v, u32 idx, CmdOut* o) {
    const PatchChange& ch = v->changes.data[idx];
    char hex[1100];
    out_text(o, "change #");
    out_u64(o, "id", ch.id);
    out_text(o, "  ");
    out_str(o, "kind", change_kind_id(ch.kind));
    out_text(o, "  %s  ", ch.enabled ? "enabled" : "disabled");
    out_bool(o, "enabled", ch.enabled != 0);
    out_str(o, "title", change_title(v, ch));
    out_text(o, "\naddress ");
    out_hex(o, "address", ctx_va(ctx, ch.rva));
    const u32 f = an_func_containing(ctx->an, ch.rva);
    if (f != NONE) {
        char name[256];
        out_text(o, "  in ");
        out_str(o, "function", db_func_name(ctx->db, ctx->an, f, name, sizeof(name)));
    }
    out_text(o, "\nin place: ");
    out_u64(o, "bytes", ch.new_bytes_len);
    out_text(o, " bytes%s\noriginal: ", ch.grew ? " (trampoline)" : "");
    const u8* ob = vcs_bytes(v, ch.orig_bytes_off, ch.orig_bytes_len);
    change_hex(ob, ob ? ch.orig_bytes_len : 0, 256, hex, sizeof(hex));
    out_str(o, "original", hex);
    out_text(o, "\nnew:      ");
    const u8* nb = vcs_bytes(v, ch.new_bytes_off, ch.new_bytes_len);
    change_hex(nb, nb ? ch.new_bytes_len : 0, 256, hex, sizeof(hex));
    out_str(o, "new", hex);
    out_text(o, "\n");
    out_bool(o, "grew", ch.grew != 0);
    if (vcs_has_alloc(ch)) {
        out_text(o, "allocation: ");
        out_hex(o, "alloc", ctx_va(ctx, ch.alloc_rva));
        out_text(o, " +");
        out_u64(o, "alloc_size", ch.alloc_bytes_len);
        out_text(o, " B (%s", ch.grew ? "code in .pgpatch" : "data in .pgdata");
        if ((ch.flags & PCF_RW) && ch.grew) {
            out_text(o, ", writable data from +0x%X", ch.rw_off);
            out_json_u64(o, "data_offset", ch.rw_off);
        }
        out_text(o, ")\npayload:  ");
        const u8* ab = vcs_bytes(v, ch.alloc_bytes_off, ch.alloc_bytes_len);
        change_hex(ab, ab ? ch.alloc_bytes_len : 0, 256, hex, sizeof(hex));
        out_str(o, "payload", hex);
        out_text(o, "\n");
    }
    out_text(o, "relocations: ");
    out_u64(o, "relocations", ch.reloc_count);
    out_text(o, "\n");
    const char* src_new = vcs_str(v, ch.src_new_off);
    const char* src_orig = vcs_str(v, ch.src_orig_off);
    if (src_new[0]) {
        out_text(o, "--- edited source ---\n");
        out_str(o, "source", src_new);
        if (src_new[strlen(src_new) - 1] != '\n') out_text(o, "\n");
    }
    if (src_orig[0]) {
        out_text(o, "--- original source ---\n");
        out_str(o, "original_source", src_orig);
        if (src_orig[strlen(src_orig) - 1] != '\n') out_text(o, "\n");
    }
    return true;
}

static void out_vcs_summary(const PatchVcs* v, CmdOut* o) {
    u32 active = 0, in_b = 0, grow_b = 0;
    vcs_stats(v, &active, &in_b, &grow_b);
    out_text(o, "%u of %u active, %u B in place, %u B in the patch area; output: %s%s\n", active, v->changes.count, in_b,
             grow_b, v->output_path[0] ? v->output_path : "(not set)", v->binary_dirty ? " (unsaved changes)" : "");
    out_json_u64(o, "active", active);
    out_json_u64(o, "inplace_bytes", in_b);
    out_json_u64(o, "grow_bytes", grow_b);
    out_json_str(o, "output_path", v->output_path);
    out_bool(o, "unsaved", v->binary_dirty);
}

static bool cmd_list_changes(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const PatchVcs* v = &ctx->db->vcs;
    if (arg_has(args, "id")) {
        const u32 id = arg_u32(args, "id", 0);
        const u32 idx = vcs_find_id(v, id);
        if (idx == NONE || idx >= v->changes.count) return out_error(o, "no change #%u (list_changes lists them)", id);
        return show_change(ctx, v, idx, o);
    }
    Pager pg;
    pager_init(&pg, ctx, args);
    out_list_begin(o, "changes");
    for (u32 i = 0; i < v->changes.count; ++i) {
        const PatchChange& ch = v->changes.data[i];
        if (!pager_take(&pg, o)) continue;
        out_obj_begin(o, nullptr);
        out_text(o, "#");
        out_u64(o, "id", ch.id, -4);
        out_text(o, " ");
        out_str(o, "kind", change_kind_id(ch.kind), -10);
        out_text(o, " %-4s", ch.enabled ? "on" : "off");
        out_bool(o, "enabled", ch.enabled != 0);
        out_hex(o, "address", ctx_va(ctx, ch.rva));
        out_text(o, "  ");
        out_u64(o, "bytes", ch.new_bytes_len, 5);
        out_text(o, " B");
        out_placement(ctx, ch, o);
        out_text(o, "  ");
        out_str(o, "title", change_title(v, ch));
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    pager_end(&pg, o, "changes");
    out_vcs_summary(v, o);
    return true;
}

static const CmdDesc s_list_changes = { "list_changes", "changes",
                                        "Patch history (the Changes panel): assembly / quick / hex patches and C recompiles "
                                        "with their state and placement; with an id, one change in detail",
                                        CG_LISTS, CMD_ARGS(s_list_changes_args), CMD_PAGED, cmd_list_changes };
CMD_REGISTER(s_list_changes);

// ---- change ----

static const ArgDesc s_change_args[] = {
    { "action", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "enable, disable, remove, revert_all or output" },
    { "id", ARG_U32, ARGF_POSITIONAL, "Change id (list_changes) for enable / disable / remove" },
    { "path", ARG_STRING, 0, "output: the patched binary's path (empty clears it); export_patched writes there by default" },
};

static bool cmd_change(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    PatchVcs* v = &ctx->db->vcs;
    const char* action = arg_str(args, "action", "");
    const bool enable = !strcmp(action, "enable"), disable = !strcmp(action, "disable");
    const bool remove = !strcmp(action, "remove");
    if (enable || disable || remove) {
        if (!arg_has(args, "id")) return out_error(o, "%s needs a change id (list_changes lists them)", action);
        const u32 id = arg_u32(args, "id", 0);
        const u32 idx = vcs_find_id(v, id);
        if (idx == NONE || idx >= v->changes.count) return out_error(o, "no change #%u (list_changes lists them)", id);
        char title[320];
        snprintf(title, sizeof(title), "%s", change_title(v, v->changes.data[idx]));
        const bool ok = remove ? vcs_remove_change(v, id) : vcs_set_enabled(v, id, enable);
        if (!ok) return out_error(o, "%s of change #%u failed", action, id);
        out_text(o, "change #%u %s: %s\n", id, remove ? "removed" : enable ? "enabled" : "disabled", title);
        out_json_u64(o, "id", id);
        out_json_str(o, "title", title);
    } else if (!strcmp(action, "revert_all") || !strcmp(action, "revert-all")) {
        const u32 n = v->changes.count;
        vcs_revert_all(v);
        out_text(o, "removed all %u changes (the original bytes are back)\n", n);
        out_json_u64(o, "removed", n);
    } else if (!strcmp(action, "output")) {
        if (!arg_has(args, "path")) return out_error(o, "output needs --path (empty clears it)");
        const char* path = arg_str(args, "path", "");
        if (strlen(path) >= sizeof(v->output_path)) return out_error(o, "path too long");
        for (const u8* p = (const u8*)path; *p; ++p)
            if (*p < 0x20) return out_error(o, "invalid character in the path");
        vcs_set_output_path(v, path);
        out_text(o, "output path: %s\n", v->output_path[0] ? v->output_path : "(not set)");
        out_json_str(o, "output_path", v->output_path);
    } else {
        return out_error(o, "unknown action '%s' (enable, disable, remove, revert_all, output)", action);
    }
    // Like the Changes panel: saved with the database; the image follows (ctx_sync_image / session_sync_image).
    ctx->db->dirty = true;
    ++ctx->db->version;
    out_bool(o, "ok", true);
    out_json_str(o, "action", action);
    out_vcs_summary(v, o);
    return true;
}

static const CmdDesc s_change = { "change", "change",
                                  "Edit the patch history: enable / disable / remove one change, revert_all, or set the "
                                  "patched output path. Not undoable (the history is outside the undo log); the "
                                  "program is rebuilt from the file with the remaining changes",
                                  CG_EDIT, CMD_ARGS(s_change_args), CMD_MUTATES, cmd_change };
CMD_REGISTER(s_change);
