// Patching from the GUI (M11): assemble at the cursor, quick patches (NOP, invert / force / never branch), hex
// editing, revert. Patched bytes are database ops (UT_PATCH, undoable with the rest); the session writes them into
// the image and re-runs the analysis (session_sync_patches), so the listing, hex view and graphs show the new code.
#include "app/listing.h"
#include "app/theme.h"
#include "app/ui.h"
#include "arch/asm.h"
#include "export/patch.h"
#include "imgui.h"
#include <stdio.h>
#include <string.h>

// Original bytes of [rva, rva + len): the database keeps the first original of every patched byte.
static void original_bytes(const Session* s, Rva rva, u8* out, u32 len) {
    const Image* img = &s->prog.img;
    for (u32 i = 0; i < len; ++i) {
        u8 o;
        out[i] = db_patch_original(&s->db, rva + i, &o) ? o : rva + i < img->mem_size ? img->mem[rva + i] : 0;
    }
}

static bool write_patch(Rva rva, const u8* data, u32 len, const char* what) {
    Session* s = ui_ses();
    if (!s || !s->loaded || !len || (u64)rva + len > s->prog.img.mem_size) { ui_status("Can't patch there."); return false; }
    u8 orig[256];
    if (len > sizeof(orig)) { ui_status("Patch too long."); return false; }
    original_bytes(s, rva, orig, len);
    if (!db_patch_bytes(&s->db, rva, data, orig, len, SRC_GUI)) { ui_status("Patch failed (out of memory?)"); return false; }
    ui_status("%s at %llX: %u byte%s", what, (unsigned long long)ui_va(rva), len, len == 1 ? "" : "s");
    return true;
}

bool patch_ui_write_byte(Rva rva, u8 value) {
    return write_patch(rva, &value, 1, "Patched");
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
    static const char* const names[] = { "NOP", "Inverted branch", "Always jump", "Never jump" };
    return write_patch(rva, out, n, kind < ARRAY_COUNT(names) ? names[kind] : "Patched");
}

void patch_ui_revert() {
    Session* s = ui_ses();
    Nav* nv = ui_nav();
    if (!s || !s->loaded || !nv) return;
    Rva start = nv->cursor;
    u32 size = 1;
    if (s->lix) listing_item_at(s->lix, nv->cursor, &start, &size);
    const u32 before = s->db.tables[UT_PATCH].count;
    db_revert_patch(&s->db, start, size ? size : 1, SRC_GUI);
    ui_status(before != s->db.tables[UT_PATCH].count ? "Patch reverted." : "No patch here.");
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
    return write_patch(rva, code, len, "Assembled");
}

// ---- assemble popup ----

static bool s_request, s_open;
static Rva s_target;
static char s_text[256];

void patch_ui_assemble() {
    Session* s = ui_ses();
    Nav* nv = ui_nav();
    if (!s || !s->an || !nv) return;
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

void listing_context_menu(Rva item) {
    Session* s = ui_ses();
    if (!s || !s->an) return;
    char keys[64];
    const bool insn = an_insn_at(s->an, item) != NONE;
    auto text_command = [](u8 cmd) { if (!clisting_command(ui_nav(), cmd)) listing_view_command(cmd); };
    if (ImGui::MenuItem("Copy", cmd_keys(CMD_COPY, keys, sizeof(keys)))) text_command(CMD_COPY);
    if (ImGui::MenuItem("Select function", cmd_keys(CMD_SELECT_FUNC, keys, sizeof(keys)))) text_command(CMD_SELECT_FUNC);
    ImGui::Separator();
    if (ImGui::MenuItem("Rename...", cmd_keys(CMD_RENAME, keys, sizeof(keys)))) edit_ui_command(CMD_RENAME);
    if (ImGui::MenuItem("Comment...", cmd_keys(CMD_COMMENT, keys, sizeof(keys)))) edit_ui_command(CMD_COMMENT);
    if (ImGui::MenuItem("Bookmark...", cmd_keys(CMD_BOOKMARK, keys, sizeof(keys)))) edit_ui_command(CMD_BOOKMARK);
    ImGui::Separator();
    if (ImGui::MenuItem("Assemble...", cmd_keys(CMD_ASSEMBLE, keys, sizeof(keys)), false, insn)) patch_ui_assemble();
    if (ImGui::MenuItem("NOP out", cmd_keys(CMD_PATCH_NOP, keys, sizeof(keys)), false, insn)) patch_ui_quick(QP_NOP);
    if (ImGui::MenuItem("Invert branch", nullptr, false, insn)) patch_ui_quick(QP_INVERT);
    if (ImGui::MenuItem("Always jump", nullptr, false, insn)) patch_ui_quick(QP_ALWAYS);
    if (ImGui::MenuItem("Never jump", nullptr, false, insn)) patch_ui_quick(QP_NEVER);
    u8 o;
    if (ImGui::MenuItem("Revert patch", cmd_keys(CMD_REVERT_PATCH, keys, sizeof(keys)), false, db_patch_original(&s->db, item, &o)))
        patch_ui_revert();
    ImGui::Separator();
    if (ImGui::MenuItem("Define code", "C")) edit_ui_command(CMD_DEFINE_CODE);
    if (ImGui::MenuItem("Define data", "D")) edit_ui_command(CMD_DEFINE_DATA);
    if (ImGui::MenuItem("Define string", "A")) edit_ui_command(CMD_DEFINE_STRING);
    if (ImGui::MenuItem("Undefine", "U")) edit_ui_command(CMD_UNDEFINE);
    if (ImGui::MenuItem("Create function", "P")) edit_ui_command(CMD_CREATE_FUNCTION);
}
