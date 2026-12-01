// Stack frame panel (Ctrl+K): the frame of the cursor's function from the analysis (an_frame_of: allocation, saved
// registers, frame register, stack slots with their access kinds). Each slot can be named and typed in place; the
// edits are UT_STACKVAR records written through the `set_stack_var` command row (undoable, saved in the .pgdb).
#include "app/theme.h"
#include "app/ui.h"
#include "db/db_types.h"
#include "imgui.h"
#include <stdio.h>
#include <string.h>

namespace {
constexpr u32 FRAME_ROWS_MAX = 512;

struct FrameRow {
    char name[64];
    char type[128];
};

struct FrameUi {
    const Analysis* an;
    Rva func;
    u32 db_version;
    FrameRow rows[FRAME_ROWS_MAX];
    u32 count;
};
}  // namespace

static FrameUi s_fr;

static const char* const SLOT_KIND_NAMES[] = { "local", "arg", "saved", "retaddr", "cookie", "home" };
static const char* const REG_NAMES[16] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                           "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };

static const char* reg_name(u32 r, bool x64, char* buf, u32 cap) {
    if (r >= 16) return "?";
    if (!x64 && r < 8) { snprintf(buf, cap, "e%s", REG_NAMES[r] + 1); return buf; }
    return REG_NAMES[r];
}

// Reloads the edit buffers from the database (on a new function or after an edit, while nothing is being typed).
static void load_rows(Session* s, const Frame* fr, Rva func) {
    s_fr.an = s->an;
    s_fr.func = func;
    s_fr.db_version = s->db.version;
    s_fr.count = fr->slot_count < FRAME_ROWS_MAX ? fr->slot_count : FRAME_ROWS_MAX;
    for (u32 i = 0; i < s_fr.count; ++i) {
        const FrameSlot& sl = s->an->frames.slots[fr->first_slot + i];
        const UserRec* r = db_stack_var(&s->db, func, sl.offset);
        snprintf(s_fr.rows[i].name, sizeof(s_fr.rows[i].name), "%s", r && r->v0 ? db_str(&s->db, r->v0) : "");
        snprintf(s_fr.rows[i].type, sizeof(s_fr.rows[i].type), "%s", r && r->v1 ? db_str(&s->db, r->v1) : "");
    }
}

static void commit_row(Rva func, i32 offset, const FrameRow& row) {
    char off[24], func_va[24];
    snprintf(off, sizeof(off), "%d", offset);
    snprintf(func_va, sizeof(func_va), "0x%llX", (unsigned long long)ui_va(func));
    const char* argv[5] = { func_va, off, row.name, "--type", row.type };
    ui_run_args("set_stack_var", row.type[0] ? 5 : 3, argv);
}

void frame_view_draw() {
    if (!ui_begin_panel(PANEL_FRAME)) return;
    Session* s = ui_ses();
    Nav* nv = ui_nav();
    if (!s || !s->an || !nv) { ui_waiting_text(); ImGui::End(); return; }
    const Analysis* a = s->an;
    const u32 f = an_func_containing(a, nv->cursor);
    if (f == NONE) { ImGui::TextDisabled("The cursor is not in a function."); ImGui::End(); return; }
    const Frame* fr = an_frame_of(a, f);
    if (!fr) { ImGui::TextDisabled("No frame information for this function."); ImGui::End(); return; }
    const Rva func = a->funcs[f].start;
    const bool x64 = s->prog.img.arch == ARCH_X64;
    if ((s_fr.an != a || s_fr.func != func || s_fr.db_version != s->db.version) && !ImGui::IsAnyItemActive()) load_rows(s, fr, func);

    char name[256], rb[8];
    ImGui::Text("%s", db_func_name(&s->db, a, f, name, sizeof(name)));
    ImGui::SameLine();
    ImGui::TextDisabled("frame 0x%X bytes, alloc 0x%X, saved registers 0x%X", (u32)-fr->min_offset, fr->alloc, fr->saved_size);
    char regs[128] = {};
    u32 n = 0;
    for (u32 r = 0; r < 16; ++r)
        if (fr->saved_regs & (1u << r)) n += (u32)snprintf(regs + n, sizeof(regs) - n, "%s%s", n ? " " : "", reg_name(r, x64, rb, sizeof(rb)));
    if (regs[0]) ImGui::TextDisabled("saved: %s", regs);
    if (fr->frame_reg < 16) {
        if (regs[0]) ImGui::SameLine();
        ImGui::TextDisabled("  frame register %s = entry sp %+d", reg_name(fr->frame_reg, x64, rb, sizeof(rb)), fr->frame_reg_offset);
    }
    if (s_fr.an != a || s_fr.func != func) { ImGui::End(); return; }      // loads once typing ends

    if (ImGui::BeginTable("##slots", 6, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Offset", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 4.5f);
        ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 3.0f);
        ImGui::TableSetupColumn("Access", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 3.5f);
        ImGui::TableSetupColumn("Kind", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 4.0f);
        ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthStretch, 1.2f);
        ImGui::TableHeadersRow();
        ImGui::PushFont(ui_mono(), 0.0f);
        for (u32 i = 0; i < s_fr.count; ++i) {
            const FrameSlot& sl = a->frames.slots[fr->first_slot + i];
            FrameRow& row = s_fr.rows[i];
            ImGui::PushID((int)i);
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::Text("%+d", sl.offset);
            ImGui::TableNextColumn();
            ImGui::Text("%u", sl.size);
            ImGui::TableNextColumn();
            ImGui::Text("%c%c%c", (sl.access & SLA_READ) ? 'r' : '-', (sl.access & SLA_WRITE) ? 'w' : '-', (sl.access & SLA_ADDR) ? '&' : '-');
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(sl.kind < ARRAY_COUNT(SLOT_KIND_NAMES) ? SLOT_KIND_NAMES[sl.kind] : "?");
            // Name: the automatic one as the hint (IDA style var_ / arg_ by distance from the entry sp).
            char hint[32];
            if (sl.offset < 0) snprintf(hint, sizeof(hint), "var_%X", (u32)-sl.offset);
            else snprintf(hint, sizeof(hint), "arg_%X", (u32)sl.offset);
            const bool editable = sl.kind == SLK_LOCAL || sl.kind == SLK_ARG || sl.kind == SLK_HOME;
            ImGui::TableNextColumn();
            ImGui::BeginDisabled(!editable);
            ImGui::SetNextItemWidth(-FLT_MIN);
            ImGui::InputTextWithHint("##n", hint, row.name, sizeof(row.name));
            const bool name_done = ImGui::IsItemDeactivatedAfterEdit();
            ImGui::TableNextColumn();
            ImGui::SetNextItemWidth(-FLT_MIN);
            char type_hint[32];
            snprintf(type_hint, sizeof(type_hint), sl.size == 8 ? "__int64" : sl.size == 4 ? "int" : sl.size == 2 ? "short" : sl.size == 1 ? "char" : "");
            ImGui::InputTextWithHint("##t", type_hint, row.type, sizeof(row.type));
            const bool type_done = ImGui::IsItemDeactivatedAfterEdit();
            ImGui::EndDisabled();
            if (name_done || type_done) commit_row(func, sl.offset, row);
            ImGui::PopID();
        }
        ImGui::PopFont();
        ImGui::EndTable();
    }
    ImGui::End();
}
