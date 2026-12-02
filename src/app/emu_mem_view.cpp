// Emu memory panel (emu_ui.h): a hex view over the target's memory (not the file): an address expression box
// (registers, names, hex), the region under the cursor (allocation, protection, label), bytes changed by the last run
// in the error color, unreadable bytes as "??". Actions on the cursor: a write / access data breakpoint, and dumping the
// region (its allocation) as a new program: emu_dump, then the dump opens in a new tab.
#include "app/emu_ui_int.h"
#include "app/theme.h"
#include "app/views.h"
#include "core/file.h"
#include "imgui.h"
#include <stdio.h>
#include <string.h>

namespace {

void dump_cursor(EmuAppSess* s, u64 va) {
    char line[128];
    snprintf(line, sizeof(line), "emu_dump 0x%llX", (unsigned long long)va);
    CmdOut o;
    out_init(&o, true, 0);
    const bool ok = cmd_run_line(s->ctx, line, &o);
    if (!ok) {
        ui_status("Emulator: %s", o.err);
        out_free(&o);
        return;
    }
    // The JSON result names the file: open it in a new tab.
    const char* p = o.buf.data ? strstr(o.buf.data, "\"path\":\"") : nullptr;
    char path[1024] = {};
    if (p) {
        p += 8;
        u32 n = 0;
        for (; *p && *p != '"' && n + 1 < sizeof(path); ++p) {
            if (*p == '\\' && p[1]) ++p;
            path[n++] = *p;
        }
        path[n] = 0;
    }
    out_free(&o);
    wchar_t w[1024];
    if (path[0] && wide_from_utf8(w, 1024, path)) {
        ui_status("Emulator: dumped to %s", path);
        views_open(w);
    }
}

}  // namespace

void emu_mem_view_draw() {
    if (!emu_panel_begin(EMP_MEM)) return;
    EmuAppSess* s = emu_ui_sess();
    EmuUiState& u = g_emu_ui;
    if (!s) {
        ImGui::TextDisabled(emu_ui_running() ? "Running... (F12 breaks)" : "No emulator session.");
        ImGui::End();
        return;
    }
    if (u.mem_sess != s) {          // a new session: start at the stack
        u.mem_sess = s;
        u.mem_cur = tg_sp(&s->t);
        u.mem_top = u.mem_cur & ~0xFull;
    }
    ImGui::SetNextItemWidth(ImGui::GetFontSize() * 14.0f);
    if (ImGui::InputTextWithHint("##goto", "address / name / rsp+20", u.mem_goto, sizeof(u.mem_goto), ImGuiInputTextFlags_EnterReturnsTrue)) {
        u64 va;
        char err[200];
        if (emu_app_eval(s, u.mem_goto, &va, err, sizeof(err))) {
            u.mem_cur = va;
            u.mem_top = va & ~0xFull;
        } else {
            ui_status("Emulator: %s", err);
        }
    }
    ImGui::SameLine();
    if (theme_button("rsp")) u.mem_top = (u.mem_cur = tg_sp(&s->t)) & ~0xFull;
    ImGui::SameLine();
    if (theme_button("pc")) u.mem_top = (u.mem_cur = tg_pc(&s->t)) & ~0xFull;
    ImGui::SameLine();
    if (theme_button("Watch writes")) {
        if (tg_bp_add(&s->t, u.mem_cur, TG_BP_HW_WRITE, 8)) ++s->version;
        emu_ui_open(EMP_BPS, false);
    }
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("Data breakpoint: stop after a write to the 8 bytes at the cursor");
    ImGui::SameLine();
    if (theme_button("Dump region")) dump_cursor(s, u.mem_cur);
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("Dump the allocation under the cursor as a PE that loads at the same address, add it to the project "
                          "and open it (emu_dump)");
    TgRegion rg;
    if (tg_query(&s->t, u.mem_cur, &rg)) {
        char prot[5];
        tg_prot_text(rg.prot, prot);
        ImGui::TextDisabled("cursor %016llX  region %llX +%llX  %s %s %s  %s", (unsigned long long)u.mem_cur, (unsigned long long)rg.base,
                            (unsigned long long)rg.size, tg_mem_state_name(rg.state), rg.state == TG_MEM_COMMITTED ? prot : "",
                            rg.state == TG_MEM_FREE ? "" : tg_mem_type_name(rg.type), rg.label);
    }

    ImGui::PushFont(ui_mono(), 0.0f);
    const f32 lh = ImGui::GetTextLineHeightWithSpacing();
    const f32 cw = ImGui::CalcTextSize("0").x;
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const ImVec2 avail = ImGui::GetContentRegionAvail();
    u32 rows = (u32)(avail.y / lh);
    if (rows < 1) rows = 1;
    if (rows > 256) rows = 256;
    u.mem_rows = rows;
    ImGui::InvisibleButton("##hex", ImVec2(avail.x > 1 ? avail.x : 1, avail.y > 1 ? avail.y : 1));
    const bool hovered = ImGui::IsItemHovered();
    ImGuiIO& io = ImGui::GetIO();
    if (hovered && io.MouseWheel != 0.0f) {
        const i64 d = (i64)(-io.MouseWheel * 3.0f) * 16;
        u.mem_top = d < 0 && (u64)-d > u.mem_top ? 0 : u.mem_top + (u64)d;
    }
    if (ImGui::IsWindowFocused()) {
        if (ImGui::IsKeyPressed(ImGuiKey_PageDown)) u.mem_top += 16ull * rows;
        if (ImGui::IsKeyPressed(ImGuiKey_PageUp)) u.mem_top = u.mem_top > 16ull * rows ? u.mem_top - 16ull * rows : 0;
    }
    const f32 x_hex = p0.x + cw * 18, x_asc = x_hex + cw * (16 * 3 + 1);
    if (ImGui::IsItemClicked()) {
        const u32 row = (u32)((io.MousePos.y - p0.y) / lh);
        i32 col = -1;
        if (io.MousePos.x >= x_hex && io.MousePos.x < x_hex + cw * 48) col = (i32)((io.MousePos.x - x_hex) / (cw * 3));
        else if (io.MousePos.x >= x_asc && io.MousePos.x < x_asc + cw * 16) col = (i32)((io.MousePos.x - x_asc) / cw);
        if (col >= 0 && col < 16) u.mem_cur = u.mem_top + 16ull * row + (u32)col;
    }
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImU32 dim = g_syn.dim, text = g_syn.text, changed = ImGui::ColorConvertFloat4ToU32(g_pal.error);
    const bool have_prev = u.prev_sess == s && u.mem_prev_n;
    for (u32 r = 0; r < rows; ++r) {
        const u64 va = u.mem_top + 16ull * r;
        u8 b[16];
        bool ok[16];
        for (u32 k = 0; k < 16; ++k) ok[k] = tg_read(&s->t, va + k, &b[k], 1) == 1;
        const f32 y = p0.y + r * lh;
        char a[24];
        snprintf(a, sizeof(a), "%016llX", (unsigned long long)va);
        dl->AddText(ImVec2(p0.x, y), dim, a);
        for (u32 k = 0; k < 16; ++k) {
            const u64 at = va + k;
            const f32 x = x_hex + cw * (3 * k + (k >= 8 ? 1 : 0));
            if (at == u.mem_cur) dl->AddRectFilled(ImVec2(x - 1, y), ImVec2(x + cw * 2 + 1, y + lh), g_syn.cursor_bg);
            char h[4];
            if (ok[k]) snprintf(h, sizeof(h), "%02X", b[k]);
            else snprintf(h, sizeof(h), "??");
            const bool diff = have_prev && ok[k] && at >= u.mem_prev_va && at - u.mem_prev_va < u.mem_prev_n && u.mem_prev[at - u.mem_prev_va] != b[k];
            dl->AddText(ImVec2(x, y), !ok[k] ? dim : diff ? changed : text, h);
            const char c[2] = { ok[k] && b[k] >= 0x20 && b[k] < 0x7F ? (char)b[k] : '.', 0 };
            dl->AddText(ImVec2(x_asc + cw * k, y), diff ? changed : dim, c);
        }
    }
    ImGui::PopFont();
    ImGui::End();
}
