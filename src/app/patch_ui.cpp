// Patching from the GUI (M11): assemble at the cursor, quick patches (NOP, invert / force / never branch), hex
// editing, C function recompilation entry point, and revert. Edits are recorded in the database's PatchVcs
// (db/patch_vcs.h); the session replays them into the image and re-runs analysis (session_sync_vcs), while the
// source binary on disk stays untouched until the user explicitly saves to their chosen patched output path.
#include "app/crecompile_ui.h"
#include "app/listing.h"
#include "app/theme.h"
#include "app/ui.h"
#include "arch/asm.h"
#include "core/file.h"
#include "db/patch_vcs.h"
#include "export/patch.h"
#include "imgui.h"
#include <stdio.h>
#include <string.h>

namespace {

enum PendingEditKind : u8 {
    PE_NONE = 0,
    PE_ASSEMBLE_POPUP,
    PE_ASSEMBLE_TEXT,
    PE_QUICK,
    PE_HEX,
    PE_EDIT_FUNC,
};

struct PendingEdit {
    u8 kind;
    Rva rva;
    u8 quick_kind;
    u8 hex_val;
    u32 func_idx;
    char asm_text[256];
};

}  // namespace

static PendingEdit s_pending;

static bool ensure_output_path(const PendingEdit& pe) {
    Session* s = ui_ses();
    if (!s || !s->loaded) return false;
    if (s->db.vcs.output_path[0] || g_ui.scripted) return true;
    s_pending = pe;
    ui_request_file_dialog(FD_CHOOSE_PATCH_OUTPUT);
    return false;
}

void patch_ui_output_chosen(const wchar_t* path) {
    Session* s = ui_ses();
    const PendingEdit pe = s_pending;
    s_pending = {};
    if (!s || !s->loaded || !path || !path[0]) return;
    char path8[1024];
    if (!utf8_from_wide(path8, sizeof(path8), path)) {
        ui_status("Invalid patched output path.");
        return;
    }
    vcs_set_output_path(&s->db.vcs, path8);
    s->db.dirty = true;
    ++s->db.version;
    switch (pe.kind) {
        case PE_NONE:
            ui_status("Patched output path set to %s", path8);
            break;
        case PE_ASSEMBLE_POPUP:
            patch_ui_assemble();
            break;
        case PE_ASSEMBLE_TEXT:
            patch_ui_assemble_text(pe.rva, pe.asm_text);
            break;
        case PE_QUICK:
            patch_ui_quick(pe.quick_kind);
            break;
        case PE_HEX:
            patch_ui_write_byte(pe.rva, pe.hex_val);
            break;
        case PE_EDIT_FUNC:
            crecompile_ui_open_confirmed(pe.func_idx);
            break;
        default:
            break;
    }
}

void patch_ui_output_cancelled() {
    if (s_pending.kind != PE_NONE) {
        s_pending = {};
        ui_status("Edit cancelled: no patched output path chosen.");
    }
}

bool patch_ui_request_edit_func(u32 func_idx) {
    PendingEdit pe = {};
    pe.kind = PE_EDIT_FUNC;
    pe.func_idx = func_idx;
    if (!ensure_output_path(pe)) return false;
    crecompile_ui_open_confirmed(func_idx);
    return true;
}

static bool write_patch(Rva rva, const u8* data, u32 len, u8 chg_kind, const char* title, const char* src_text) {
    Session* s = ui_ses();
    if (!s || !s->loaded || !len) { ui_status("Can't patch there."); return false; }
    const u32 lim = s->vcs_orig_mem_size ? s->vcs_orig_mem_size : s->prog.img.mem_size;
    if ((u64)rva + len > lim) {
        ui_status(rva >= lim && rva < s->prog.img.mem_size
                      ? "Can't raw-patch inside .pgpatch; edit the function's C source instead."
                      : "Can't patch there.");
        return false;
    }
    u8 orig[256];
    if (len > sizeof(orig)) { ui_status("Patch too long."); return false; }
    if (!session_original_bytes(s, rva, orig, len)) { ui_status("Can't patch there."); return false; }

    PatchChangeInput in = {};
    in.kind = chg_kind;
    in.rva = rva;
    in.alloc_rva = RVA_NONE;
    in.grew = false;
    in.title = title;
    in.orig_bytes = orig;
    in.orig_bytes_len = len;
    in.new_bytes = data;
    in.new_bytes_len = len;
    in.src_new = src_text;
    if (!vcs_add_change(&s->db.vcs, &in)) { ui_status("Patch failed (out of memory?)"); return false; }
    s->db.dirty = true;
    ++s->db.version;
    ui_status("%s at %llX: %u byte%s (Ctrl+S to write patched exe)", title ? title : "Patched",
              (unsigned long long)ui_va(rva), len, len == 1 ? "" : "s");
    return true;
}

bool patch_ui_write_byte(Rva rva, u8 value) {
    Session* s = ui_ses();
    if (!s || !s->loaded) { ui_status("Can't patch there."); return false; }
    const u32 lim = s->vcs_orig_mem_size ? s->vcs_orig_mem_size : s->prog.img.mem_size;
    if (rva >= lim) {
        ui_status(rva < s->prog.img.mem_size
                      ? "Can't raw-patch inside .pgpatch; edit the function's C source instead."
                      : "Can't patch there.");
        return false;
    }
    PendingEdit pe = {};
    pe.kind = PE_HEX;
    pe.rva = rva;
    pe.hex_val = value;
    if (!ensure_output_path(pe)) return false;
    char title[32];
    snprintf(title, sizeof(title), "Hex edit %02X", (unsigned)value);
    return write_patch(rva, &value, 1, PCHG_HEX, title, nullptr);
}

static Rva cursor_insn(const Session* s, u32* len) {
    const Nav* nv = ui_nav();
    if (!s || !s->an || !nv) return RVA_NONE;
    const u32 i = an_insn_containing(s->an, nv->cursor);
    if (i == NONE) return RVA_NONE;
    *len = s->an->insns[i].len;
    return s->an->insns[i].rva;
}

bool patch_ui_quick(u8 kind) {
    Session* s = ui_ses();
    u32 len = 0;
    const Rva rva = cursor_insn(s, &len);
    if (rva == RVA_NONE) { ui_status("No instruction at the cursor."); return false; }
    PatchSet none = {};         // the image already holds the patched bytes
    u8 out[16];
    char err[160];
    const u32 n = quick_patch_bytes(&none, &s->prog.img, rva, kind, out, err, sizeof(err));
    patch_free(&none);
    if (!n) { ui_status("%s", err); return false; }

    PendingEdit pe = {};
    pe.kind = PE_QUICK;
    pe.rva = rva;
    pe.quick_kind = kind;
    if (!ensure_output_path(pe)) return false;

    static const u8 kinds[] = { PCHG_NOP, PCHG_INVERT, PCHG_ALWAYS, PCHG_NEVER };
    static const char* const names[] = { "NOP", "Invert branch", "Always jump", "Never jump" };
    const u8 chg_kind = kind < ARRAY_COUNT(kinds) ? kinds[kind] : (u8)PCHG_NOP;
    const char* title = kind < ARRAY_COUNT(names) ? names[kind] : "Patched";
    return write_patch(rva, out, n, chg_kind, title, nullptr);
}

void patch_ui_revert() {
    Session* s = ui_ses();
    Nav* nv = ui_nav();
    if (!s || !s->loaded || !nv) return;
    Rva start = nv->cursor;
    u32 size = 1;
    if (nv->c_mode && s->an) {
        const u32 f = an_func_containing(s->an, nv->cursor);
        if (f != NONE) {
            const Func& fn = s->an->funcs[f];
            start = fn.start;
            size = fn.end > fn.start ? fn.end - fn.start : 1;
        }
    } else if (s->lix) {
        listing_item_at(s->lix, nv->cursor, &start, &size);
    }
    if (!size) size = 1;
    const u32 vcs_removed = vcs_remove_range(&s->db.vcs, start, size);
    const u32 before = s->db.tables[UT_PATCH].count;
    db_revert_patch(&s->db, start, size, SRC_GUI);
    const bool legacy_removed = before != s->db.tables[UT_PATCH].count;
    if (vcs_removed) {
        s->db.dirty = true;
        ++s->db.version;
    }
    ui_status(vcs_removed || legacy_removed ? "Patch reverted." : "No patch here.");
}

static bool asm_resolve(void* user, const char* name, u64* va) {
    Session* s = (Session*)user;
    const Rva r = s->an ? db_resolve(&s->db, s->an, name) : RVA_NONE;
    if (r == RVA_NONE) return false;
    *va = ui_va(r);
    return true;
}

// Assembles `text` at rva. Shorter code is padded with NOPs to the end of the instruction there; longer code is
// padded to the end of the last instruction it overwrites (no half instructions left behind).
bool patch_ui_assemble_text(Rva rva, const char* text) {
    Session* s = ui_ses();
    if (!s || !s->an) { ui_status("Wait for the analysis to finish."); return false; }
    AsmOpts o;
    o.arch = s->prog.img.arch;
    o.va = ui_va(rva);
    o.resolve = asm_resolve;
    o.user = s;
    u8 code[256];
    AsmResult r = {};
    if (!asm_assemble(&o, text, code, 128, &r)) { ui_status("Assembler: %s", r.err); return false; }

    PendingEdit pe = {};
    pe.kind = PE_ASSEMBLE_TEXT;
    pe.rva = rva;
    if (text) strncpy_s(pe.asm_text, text, _TRUNCATE);
    if (!ensure_output_path(pe)) return false;

    u32 len = r.size;
    const u32 first = an_insn_containing(s->an, rva);
    u32 end = first != NONE ? s->an->insns[first].rva + s->an->insns[first].len - rva : len;
    if (len > end) {
        const u32 last = an_insn_containing(s->an, rva + len - 1);
        end = last != NONE ? s->an->insns[last].rva + s->an->insns[last].len - rva : len;
    }
    if (end > len && end <= sizeof(code)) {
        nop_fill(code + len, end - len);
        len = end;
    }
    return write_patch(rva, code, len, PCHG_ASSEMBLE, "Assemble", text);
}

// ---- assemble popup ----

static bool s_request, s_open;
static Rva s_target;
static char s_text[256];

void patch_ui_assemble() {
    Session* s = ui_ses();
    Nav* nv = ui_nav();
    if (!s || !s->an || !nv) return;
    PendingEdit pe = {};
    pe.kind = PE_ASSEMBLE_POPUP;
    if (!ensure_output_path(pe)) return;
    u32 len = 0;
    const Rva at = cursor_insn(s, &len);
    s_target = at != RVA_NONE ? at : nv->cursor;
    s_text[0] = 0;
    if (at != RVA_NONE) db_format_insn(&s->db, s->an, at, s_text, sizeof(s_text));
    s_request = true;
}

void patch_ui_draw() {
    if (s_request) {
        ImGui::OpenPopup("Assemble");
        s_request = false;
        s_open = true;
    }
    if (!s_open) return;
    ImGui::SetNextWindowSize(ImVec2(ImGui::GetFontSize() * 36.0f, 0.0f));
    if (!ImGui::BeginPopupModal("Assemble", nullptr, ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoSavedSettings)) {
        s_open = false;
        return;
    }
    ImGui::TextDisabled("%llX   instructions separated by ';' or new lines; names resolve", (unsigned long long)ui_va(s_target));
    if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
    ImGui::SetNextItemWidth(-FLT_MIN);
    ImGui::PushFont(ui_mono(), 0.0f);
    const bool enter = ImGui::InputText("##asm", s_text, sizeof(s_text), ImGuiInputTextFlags_EnterReturnsTrue | ImGuiInputTextFlags_AutoSelectAll);
    ImGui::PopFont();
    bool close = false;
    if (enter || theme_button_primary("Patch")) close = patch_ui_assemble_text(s_target, s_text);
    ImGui::SameLine();
    if (theme_button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape)) close = true;
    if (const char* msg = ui_status_text(); msg[0] && !strncmp(msg, "Assembler:", 10)) ImGui::TextColored(g_pal.error, "%s", msg);
    if (close) {
        ImGui::CloseCurrentPopup();
        s_open = false;
    }
    ImGui::EndPopup();
}

// ---- listing context menu ----

static bool has_patch_at(const Session* s, Rva rva) {
    if (!s || !s->loaded) return false;
    u8 o;
    if (db_patch_original(&s->db, rva, &o)) return true;
    if (patch_find(&s->vcs_applied, rva) != 0xFFFFFFFFu) return true;
    for (u32 i = 0; i < s->db.vcs.changes.count; ++i) {
        const PatchChange& ch = s->db.vcs.changes.data[i];
        if (!ch.enabled) continue;
        const u32 n = ch.new_bytes_len ? ch.new_bytes_len : (ch.orig_size ? ch.orig_size : 1u);
        if (rva >= ch.rva && rva - ch.rva < n) return true;
        if (ch.grew && ch.alloc_rva != RVA_NONE && ch.alloc_bytes_len > 0 &&
            rva >= ch.alloc_rva && rva - ch.alloc_rva < ch.alloc_bytes_len) return true;
    }
    return false;
}

static bool func_has_patch(const Session* s, u32 func_idx) {
    if (!s || !s->an || func_idx == NONE || func_idx >= s->an->func_count) return false;
    const Func& fn = s->an->funcs[func_idx];
    const u32 flen = fn.end > fn.start ? fn.end - fn.start : 1u;
    const u64 fn_end = (u64)fn.start + flen;
    for (u32 i = 0; i < s->db.vcs.changes.count; ++i) {
        const PatchChange& ch = s->db.vcs.changes.data[i];
        if (!ch.enabled) continue;
        const u32 n = ch.new_bytes_len ? ch.new_bytes_len : (ch.orig_size ? ch.orig_size : 1u);
        if ((u64)ch.rva < fn_end && (u64)fn.start < (u64)ch.rva + n) return true;
        if (ch.grew && ch.alloc_rva != RVA_NONE && ch.alloc_bytes_len > 0 &&
            (u64)ch.alloc_rva < fn_end && (u64)fn.start < (u64)ch.alloc_rva + ch.alloc_bytes_len) return true;
    }
    const u32 lb = db_lower_bound(&s->db, UT_PATCH, fn.start);
    if (lb < s->db.tables[UT_PATCH].count && (u64)s->db.tables[UT_PATCH].data[lb].rva < fn_end) return true;
    return false;
}

void listing_context_menu(Rva item, bool c_view) {
    Session* s = ui_ses();
    if (!s || !s->an) return;
    char keys[64];
    auto text_command = [](u8 cmd) { if (!clisting_command(ui_nav(), cmd)) listing_view_command(cmd); };
    if (ImGui::MenuItem("Copy", cmd_keys(CMD_COPY, keys, sizeof(keys)))) text_command(CMD_COPY);
    if (ImGui::MenuItem("Select function", cmd_keys(CMD_SELECT_FUNC, keys, sizeof(keys)))) text_command(CMD_SELECT_FUNC);
    ImGui::Separator();
    if (ImGui::MenuItem("Rename...", cmd_keys(CMD_RENAME, keys, sizeof(keys)))) edit_ui_command(CMD_RENAME);
    if (ImGui::MenuItem("Comment...", cmd_keys(CMD_COMMENT, keys, sizeof(keys)))) edit_ui_command(CMD_COMMENT);
    if (ImGui::MenuItem("Bookmark...", cmd_keys(CMD_BOOKMARK, keys, sizeof(keys)))) edit_ui_command(CMD_BOOKMARK);
    ImGui::Separator();
    if (c_view) {
        const u32 f = an_func_containing(s->an, item);
        if (ImGui::MenuItem("Edit function...", nullptr, false, f != NONE)) crecompile_ui_open(f);
        const bool can_revert = has_patch_at(s, item) || func_has_patch(s, f);
        if (ImGui::MenuItem("Revert patch", cmd_keys(CMD_REVERT_PATCH, keys, sizeof(keys)), false, can_revert))
            patch_ui_revert();
    } else {
        const bool insn = an_insn_at(s->an, item) != NONE;
        if (ImGui::MenuItem("Assemble...", cmd_keys(CMD_ASSEMBLE, keys, sizeof(keys)), false, insn)) patch_ui_assemble();
        if (ImGui::MenuItem("NOP out", cmd_keys(CMD_PATCH_NOP, keys, sizeof(keys)), false, insn)) patch_ui_quick(QP_NOP);
        if (ImGui::MenuItem("Invert branch", nullptr, false, insn)) patch_ui_quick(QP_INVERT);
        if (ImGui::MenuItem("Always jump", nullptr, false, insn)) patch_ui_quick(QP_ALWAYS);
        if (ImGui::MenuItem("Never jump", nullptr, false, insn)) patch_ui_quick(QP_NEVER);
        if (ImGui::MenuItem("Revert patch", cmd_keys(CMD_REVERT_PATCH, keys, sizeof(keys)), false, has_patch_at(s, item)))
            patch_ui_revert();
    }
}
