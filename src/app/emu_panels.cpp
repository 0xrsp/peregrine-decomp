// Emulator panels (emu_ui.h): Emulator (state, toolbar, code at pc), Registers, Call stack, Breakpoints, Emu trace
// (imports called, indirect targets), Emu threads (threads, modules, memory regions), Snapshots, Console. They read
// the current tab's session only while no run is in progress; clicks on addresses show them in the listing (inside
// the program) and the memory view.
#include "app/emu_ui_int.h"
#include "app/theme.h"
#include "emu/win/apitrace.h"
#include "target/tg_sandbox.h"
#include "imgui.h"
#include <stdio.h>
#include <string.h>

namespace {

bool no_session_text() {
    EmuAppSess* s = emu_ui_sess();
    if (s) return false;
    if (emu_ui_running()) ImGui::TextDisabled("Running... (F12 breaks)");
    else ImGui::TextDisabled("No emulator session. Emulator > Emulate function (Shift+F9) on a function of an x64 program.");
    return true;
}

// An address cell: hex and (with_where) the location in one column (docked panels are narrow); click shows it.
void addr_cell(EmuAppSess* s, u64 va, bool with_where, const char* id) {
    char w[300] = "", text[400];
    if (with_where) emu_app_where(s, va, w, sizeof(w));
    snprintf(text, sizeof(text), "%016llX  %s##%s", (unsigned long long)va, w, id);
    if (ImGui::Selectable(text, false, ImGuiSelectableFlags_AllowOverlap)) emu_ui_show(va, true);
}

bool begin_table(const char* id, int cols) {
    return ImGui::BeginTable(id, cols, ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable);
}

// ---- Emulator ----

void main_panel() {
    if (!emu_panel_begin(EMP_MAIN)) return;
    EmuUiState& u = g_emu_ui;
    if (no_session_text()) {
        if (!emu_ui_running() && theme_button_primary("Emulate the cursor's function")) emu_ui_command(CMD_EMU_START);
        ImGui::End();
        return;
    }
    EmuAppSess* s = emu_ui_sess();
    ImGui::TextUnformatted(s->desc);
    const TgEvent& ev = s->t.last;
    const ImVec4 col = ev.kind == TG_EV_EXCEPTION || ev.kind == TG_EV_ERROR ? g_pal.error
                       : ev.kind == TG_EV_BREAKPOINT || (ev.kind == TG_EV_STOPPED && ev.why != TG_WHY_UNTIL) ? g_pal.warn
                       : ev.kind == TG_EV_RETURNED || ev.kind == TG_EV_PROCESS_EXIT ? g_pal.ok : g_pal.on_surface_variant;
    char text[300];
    if (ev.kind == TG_EV_NONE) snprintf(text, sizeof(text), "%s", ev.msg);
    else tg_event_text(&ev, text, sizeof(text));
    ImGui::TextColored(col, "%s", text);
    if (ev.kind == TG_EV_RETURNED) {
        ImGui::SameLine();
        ImGui::Text("  rax = 0x%llX (%lld)", (unsigned long long)ev.value, (long long)ev.value);
    }
    struct Btn {
        const char* label;
        u8 cmd;
    };
    static const Btn btns[] = { { "Run", CMD_EMU_RUN }, { "Step", CMD_EMU_STEP }, { "Over", CMD_EMU_STEP_OVER },
                                { "Out", CMD_EMU_STEP_OUT }, { "To cursor", CMD_EMU_RUN_TO } };
    const bool over = ev.kind == TG_EV_RETURNED || ev.kind == TG_EV_PROCESS_EXIT;
    ImGui::BeginDisabled(over);
    for (u32 i = 0; i < ARRAY_COUNT(btns); ++i) {
        if (i) ImGui::SameLine();
        if (theme_button(btns[i].label)) emu_ui_command(btns[i].cmd);
        if (ImGui::IsItemHovered()) {
            char keys[64];
            ImGui::SetTooltip("%s  %s", g_ui_cmds[btns[i].cmd].name, cmd_keys(btns[i].cmd, keys, sizeof(keys)));
        }
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (theme_button("Snapshot")) emu_ui_command(CMD_EMU_SNAPSHOT);
    ImGui::TextDisabled("%u runs, %llu instructions, %u covered, %u breakpoints, %u snapshots", s->runs,
                        (unsigned long long)s->insns_total, s->cov_insns, s->t.bps.count, s->snaps.count);
    ImGui::Separator();
    // Code at pc (guest memory: also code that is not in the program, unpacked code, import stubs).
    ImGui::PushFont(ui_mono(), 0.0f);
    u64 va = tg_pc(&s->t);
    const f32 lh = ImGui::GetTextLineHeightWithSpacing();
    const u32 lines = (u32)(ImGui::GetContentRegionAvail().y / lh);
    for (u32 i = 0; i < lines && i < 64; ++i) {
        char ins[256], w[200];
        u32 len = 0;
        emu_app_disasm(s, va, ins, sizeof(ins), &len);
        emu_app_where(s, va, w, sizeof(w));
        Rva rva;
        const bool cov = emu_app_to_static(s, va, &rva) && emu_app_covered(s, rva);
        const bool bp = tg_bp_find(&s->t, va, TG_BP_SOFTWARE) != nullptr;
        char row[600];
        snprintf(row, sizeof(row), "%s%c %016llX  %-40s %s##c%u", i ? "  " : "> ", bp ? '*' : cov ? '.' : ' ', (unsigned long long)va, ins, w, i);
        if (i == 0) ImGui::PushStyleColor(ImGuiCol_Text, g_pal.primary);
        if (ImGui::Selectable(row, false)) emu_ui_show(va, false);
        if (i == 0) ImGui::PopStyleColor();
        if (!len) break;
        va += len;
    }
    ImGui::PopFont();
    (void)u;
    ImGui::End();
}

// ---- Registers ----

void regs_panel() {
    if (!emu_panel_begin(EMP_REGS)) return;
    if (no_session_text()) {
        ImGui::End();
        return;
    }
    EmuAppSess* s = emu_ui_sess();
    EmuUiState& u = g_emu_ui;
    static char edit[64];
    static u32 edit_reg = 0;
    ImGui::PushFont(ui_mono(), 0.0f);
    if (begin_table("##regs", 3)) {
        ImGui::TableSetupColumn("Reg", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 4.0f);
        ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 10.0f);
        ImGui::TableSetupColumn("Points to", ImGuiTableColumnFlags_WidthStretch);
        for (u32 i = 0; i < EMU_UI_REGS; ++i) {
            u64 v = 0;
            tg_reg_get(&s->t, 0, g_emu_reg_names[i], &v);
            const bool changed = u.prev_sess == s && u.prev_regs[i] != v;
            ImGui::PushID((int)i);
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(g_emu_reg_names[i]);
            ImGui::TableNextColumn();
            if (changed) ImGui::PushStyleColor(ImGuiCol_Text, g_pal.error);
            char text[40];
            snprintf(text, sizeof(text), "%016llX", (unsigned long long)v);
            if (ImGui::Selectable(text, false, ImGuiSelectableFlags_AllowDoubleClick)) {
                if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) {
                    edit_reg = i;
                    snprintf(edit, sizeof(edit), "0x%llX", (unsigned long long)v);
                    ImGui::OpenPopup("##edit");
                } else if (i != 17) {
                    emu_ui_show(v, true);
                }
            }
            if (changed) ImGui::PopStyleColor();
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Click: show in the memory view / listing. Double-click: edit.");
            ImGui::TableNextColumn();
            if (i == 17) {          // rflags
                static const char fl[] = "C.P.A.ZSTIDO";
                char f[16];
                u32 k = 0;
                for (u32 b = 0; b < 12; ++b)
                    if (fl[b] != '.' && (v >> b) & 1) f[k++] = fl[b];
                f[k] = 0;
                ImGui::TextDisabled("%s", f);
            } else {
                char w[200];
                emu_app_where(s, v, w, sizeof(w));
                char str[64];
                u8 enc;
                if (w[0]) ImGui::TextDisabled("%s", w);
                else if (v > 0xFFFF && tg_string_at(&s->t, v, 4, str, sizeof(str), &enc)) ImGui::TextDisabled("%s\"%s\"", enc == TG_STR_UTF16 ? "L" : "", str);
            }
            if (ImGui::BeginPopup("##edit")) {
                ImGui::Text("%s =", g_emu_reg_names[edit_reg]);
                ImGui::SameLine();
                if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
                ImGui::SetNextItemWidth(ImGui::GetFontSize() * 12.0f);
                if (ImGui::InputText("##v", edit, sizeof(edit), ImGuiInputTextFlags_EnterReturnsTrue)) {
                    u64 nv;
                    char err[200];
                    if (emu_parse_num(edit, &nv) || emu_app_eval(s, edit, &nv, err, sizeof(err))) {
                        tg_reg_set(&s->t, 0, g_emu_reg_names[edit_reg], nv);
                        ++s->version;
                    }
                    ImGui::CloseCurrentPopup();
                }
                ImGui::EndPopup();
            }
            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    if (ImGui::CollapsingHeader("xmm")) {
        for (u32 i = 0; i < 16; ++i) {
            char name[8];
            snprintf(name, sizeof(name), "xmm%u", i);
            const EmuRegDesc* d = tg_reg_find(&s->t, name);
            u8 v[16] = {};
            if (d && d->size == 16) s->t.ops->reg_get(&s->t, 0, d, v);
            u64 lo, hi;
            memcpy(&lo, v, 8);
            memcpy(&hi, v + 8, 8);
            ImGui::Text("%-5s %016llX %016llX", name, (unsigned long long)hi, (unsigned long long)lo);
        }
    }
    ImGui::PopFont();
    ImGui::End();
}

// ---- Call stack ----

void stack_panel() {
    if (!emu_panel_begin(EMP_STACK)) return;
    if (no_session_text()) {
        ImGui::End();
        return;
    }
    EmuAppSess* s = emu_ui_sess();
    static const char* const how[] = { "", "unwind", "epilog", "leaf", "machine frame" };
    TgFrame f[64];
    const u32 n = tg_unwind(&s->t, 0, f, 64);
    ImGui::PushFont(ui_mono(), 0.0f);
    const f32 h = ImGui::GetContentRegionAvail().y * 0.55f;
    if (ImGui::BeginChild("##frames", ImVec2(0, h)) && begin_table("##st", 3)) {
        ImGui::TableSetupColumn("#", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 1.5f);
        ImGui::TableSetupColumn("Frame", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("rsp", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 6.5f);
        ImGui::TableHeadersRow();
        for (u32 i = 0; i < n; ++i) {
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::Text("%u", i);
            ImGui::TableNextColumn();
            char id[16];
            snprintf(id, sizeof(id), "f%u", i);
            addr_cell(s, f[i].pc, true, id);
            ImGui::TableNextColumn();
            ImGui::TextDisabled("%llX", (unsigned long long)f[i].sp);
            if (ImGui::IsItemHovered() && f[i].how < ARRAY_COUNT(how) && how[f[i].how][0]) ImGui::SetTooltip("reached by %s", how[f[i].how]);
        }
        ImGui::EndTable();
    }
    ImGui::EndChild();
    // Raw stack: qwords from rsp with what they point at.
    ImGui::TextDisabled("stack from rsp");
    if (begin_table("##raw", 2)) {
        ImGui::TableSetupColumn("Slot", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 4.0f);
        ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch);
        const u64 sp = tg_sp(&s->t);
        for (u32 i = 0; i < 64; ++i) {
            u64 v;
            if (tg_read(&s->t, sp + 8ull * i, &v, 8) != 8) break;
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextDisabled("rsp+%02X", i * 8);
            ImGui::TableNextColumn();
            char id[16];
            snprintf(id, sizeof(id), "r%u", i);
            addr_cell(s, v, true, id);
        }
        ImGui::EndTable();
    }
    ImGui::PopFont();
    ImGui::End();
}

// ---- Breakpoints ----

void bps_panel() {
    if (!emu_panel_begin(EMP_BPS)) return;
    if (no_session_text()) {
        ImGui::End();
        return;
    }
    EmuAppSess* s = emu_ui_sess();
    EmuUiState& u = g_emu_ui;
    static const char* const kinds[] = { "execute", "write", "read", "access" };
    static const u8 kind_ids[] = { TG_BP_SOFTWARE, TG_BP_HW_WRITE, TG_BP_HW_READ, TG_BP_HW_ACCESS };
    ImGui::SetNextItemWidth(ImGui::GetFontSize() * 14.0f);
    bool add = ImGui::InputTextWithHint("##addr", "address / name / rsp+8", u.bp_addr, sizeof(u.bp_addr), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(ImGui::GetFontSize() * 6.0f);
    ImGui::Combo("##kind", &u.bp_kind, kinds, 4);
    if (u.bp_kind) {
        ImGui::SameLine();
        ImGui::SetNextItemWidth(theme_int_input_width(1));
        if (!u.bp_size) u.bp_size = 8;
        ImGui::InputInt("bytes", &u.bp_size);
        u.bp_size = u.bp_size < 1 ? 1 : u.bp_size > 8 ? 8 : u.bp_size;
    }
    ImGui::SameLine();
    add |= theme_button("Add");
    if (add && u.bp_addr[0]) {
        u64 va;
        char err[200];
        if (!emu_app_eval(s, u.bp_addr, &va, err, sizeof(err))) ui_status("Emulator: %s", err);
        else if (tg_bp_add(&s->t, va, kind_ids[u.bp_kind & 3], (u8)(u.bp_kind ? u.bp_size : 1))) ++s->version;
    }
    u32 remove = 0;
    if (begin_table("##bps", 5)) {
        ImGui::TableSetupColumn("On", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 2.0f);
        ImGui::TableSetupColumn("Id", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 2.0f);
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Kind / hits", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 7.0f);
        ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 2.0f);
        ImGui::TableHeadersRow();
        for (u32 i = 0; i < s->t.bps.count; ++i) {
            TgBreakpoint bp = s->t.bps.data[i];
            ImGui::PushID((int)bp.id);
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            bool on = bp.enabled;
            if (ImGui::Checkbox("##on", &on)) {
                tg_bp_enable(&s->t, bp.id, on);
                ++s->version;
            }
            ImGui::TableNextColumn();
            ImGui::Text("%u", bp.id);
            ImGui::TableNextColumn();
            ImGui::PushFont(ui_mono(), 0.0f);
            addr_cell(s, bp.va, true, "a");
            ImGui::PopFont();
            ImGui::TableNextColumn();
            if (bp.kind == TG_BP_SOFTWARE || bp.kind == TG_BP_HW_EXEC) ImGui::Text("exec  %u", bp.hits);
            else ImGui::Text("%s %u  %u", tg_bp_kind_name(bp.kind), bp.size, bp.hits);
            ImGui::TableNextColumn();
            if (ImGui::SmallButton("x")) remove = bp.id;
            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    if (remove) {
        tg_bp_remove(&s->t, remove);
        ++s->version;
    }
    ImGui::End();
}

// ---- Emu trace ----

// Sandbox: the system call trace (clock, thread, call, arguments, object name, status, caller).
void syscalls_table(EmuAppSess* s) {
    u32 n;
    u64 total;
    const TgSyscallRec* r = tg_sandbox_syscalls(&s->t, &n, &total);
    ImGui::TextDisabled("%llu system calls%s", (unsigned long long)total, total > n ? " (the first ones are listed)" : "");
    if (!begin_table("##sys", 5)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Clock", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 5.5f);
    ImGui::TableSetupColumn("Call", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 13.0f);
    ImGui::TableSetupColumn("Arguments / object", ImGuiTableColumnFlags_WidthStretch);
    ImGui::TableSetupColumn("Status", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 5.5f);
    ImGui::TableSetupColumn("From", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 12.0f);
    ImGui::TableHeadersRow();
    ImGuiListClipper clip;
    clip.Begin((int)n);
    while (clip.Step()) {
        for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
            const TgSyscallRec& c = r[i];
            char w[200];
            ImGui::PushID(i);
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextDisabled("%llu", (unsigned long long)c.icount);
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(c.name);
            ImGui::TableNextColumn();
            if (c.object[0]) ImGui::Text("\"%s\"", c.object);
            else ImGui::TextDisabled("%llX, %llX, %llX, %llX", (unsigned long long)c.args[0], (unsigned long long)c.args[1],
                                     (unsigned long long)c.args[2], (unsigned long long)c.args[3]);
            ImGui::TableNextColumn();
            if (c.status == ~0u) ImGui::TextDisabled("-");
            else if (c.status >= 0xC0000000u) ImGui::TextColored(g_pal.warn, "%08X", c.status);
            else ImGui::Text("%08X", c.status);
            ImGui::TableNextColumn();
            emu_app_where(s, c.caller, w, sizeof(w));
            if (ImGui::Selectable(w[0] ? w : "?", false, ImGuiSelectableFlags_SpanAllColumns)) emu_ui_show(c.caller, false);
            ImGui::PopID();
        }
    }
    ImGui::EndTable();
}

// Sandbox: the typed DLL-boundary API trace (clock, thread, call with arguments and result, caller).
void api_table(EmuAppSess* s, const WinApiTrace* t) {
    const u32 n = t->calls.count;
    ImGui::TextDisabled("%llu API calls%s", (unsigned long long)t->total, t->total > n ? " (the first ones are listed)" : "");
    if (!begin_table("##api", 3)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("Clock", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 5.5f);
    ImGui::TableSetupColumn("Call", ImGuiTableColumnFlags_WidthStretch);
    ImGui::TableSetupColumn("From", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 12.0f);
    ImGui::TableHeadersRow();
    ImGuiListClipper clip;
    clip.Begin((int)n);
    while (clip.Step()) {
        for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
            const WinApiCall& c = t->calls.data[i];
            char line[512], w[200];
            win_api_call_format(t, &c, line, sizeof(line));
            ImGui::PushID(i);
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::TextDisabled("%llu", (unsigned long long)c.icount);
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(line);
            ImGui::TableNextColumn();
            emu_app_where(s, c.ret, w, sizeof(w));
            if (ImGui::Selectable(w[0] ? w : "?", false, ImGuiSelectableFlags_SpanAllColumns)) emu_ui_show(c.ret, false);
            ImGui::PopID();
        }
    }
    ImGui::EndTable();
}

void trace_panel() {
    if (!emu_panel_begin(EMP_TRACE)) return;
    if (no_session_text()) {
        ImGui::End();
        return;
    }
    EmuAppSess* s = emu_ui_sess();
    const TgEmuRec* rec = tg_emu_rec(&s->t);
    u32 nind = 0;
    const TgIndirect* ind = emu_app_indirect(s, &nind);
    if (ImGui::BeginTabBar("##tr")) {
        char label[64];
        const WinApiTrace* api = s->mode == EMU_APP_SANDBOX ? tg_sandbox_api(&s->t) : nullptr;
        if (api && ImGui::BeginTabItem("API calls###api")) {
            api_table(s, api);
            ImGui::EndTabItem();
        }
        if (s->mode == EMU_APP_SANDBOX && ImGui::BeginTabItem("System calls###sys")) {
            syscalls_table(s);
            ImGui::EndTabItem();
        }
        snprintf(label, sizeof(label), "Imports (%u)###imp", rec ? rec->calls.count : 0);
        if (rec && ImGui::BeginTabItem(label)) {
            if (begin_table("##calls", 4)) {
                ImGui::TableSetupColumn("Import", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 14.0f);
                ImGui::TableSetupColumn("Arguments", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Result", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 8.0f);
                ImGui::TableSetupColumn("From", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 12.0f);
                ImGui::TableHeadersRow();
                ImGuiListClipper clip;
                clip.Begin((int)rec->calls.count);
                while (clip.Step()) {
                    for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
                        const TgImportCall& c = rec->calls.data[i];
                        char name[200], args[400], w[200];
                        tg_emu_import_name(&s->t, c.import, name, sizeof(name));
                        u32 n = 0;
                        for (u32 k = 0; k < 4; ++k) {
                            char str[48];
                            u8 enc;
                            n += (u32)snprintf(args + n, sizeof(args) - n, "%s0x%llX", k ? ", " : "", (unsigned long long)c.args[k]);
                            if (c.args[k] > 0xFFFF && n < sizeof(args) - 60 && tg_string_at(&s->t, c.args[k], 2, str, sizeof(str), &enc))
                                n += (u32)snprintf(args + n, sizeof(args) - n, " %s\"%s\"", enc == TG_STR_UTF16 ? "L" : "", str);
                        }
                        ImGui::PushID(i);
                        ImGui::TableNextRow();
                        ImGui::TableNextColumn();
                        ImGui::TextUnformatted(name);
                        ImGui::TableNextColumn();
                        ImGui::TextUnformatted(args);
                        ImGui::TableNextColumn();
                        if (c.answered) ImGui::Text("0x%llX", (unsigned long long)c.ret);
                        else ImGui::TextColored(g_pal.warn, "stopped");
                        ImGui::TableNextColumn();
                        emu_app_where(s, c.from, w, sizeof(w));
                        if (ImGui::Selectable(w, false, ImGuiSelectableFlags_SpanAllColumns)) emu_ui_show(c.from, false);
                        ImGui::PopID();
                    }
                }
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }
        snprintf(label, sizeof(label), "Indirect targets (%u)###ind", nind);
        if (ImGui::BeginTabItem(label)) {
            if (theme_button("Apply to the program")) ui_run("emu_apply_targets");
            ImGui::SameLine();
            theme_help("Call targets become functions, jump targets code, and each site gets an \"emu: -> target\" comment "
                       "(one undo step; sites with a comment keep it).");
            if (begin_table("##ind", 4)) {
                ImGui::TableSetupColumn("Kind", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 3.0f);
                ImGui::TableSetupColumn("Site", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Target", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Hits", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 4.0f);
                ImGui::TableHeadersRow();
                for (u32 i = 0; i < nind && i < 10000; ++i) {
                    const TgIndirect& x = ind[i];
                    char a[200], b[200];
                    emu_app_where(s, x.site, a, sizeof(a));
                    emu_app_where(s, x.target, b, sizeof(b));
                    ImGui::PushID((int)i);
                    ImGui::TableNextRow();
                    ImGui::TableNextColumn();
                    ImGui::TextUnformatted(x.kind == TG_IND_CALL ? "call" : "jump");
                    ImGui::TableNextColumn();
                    if (ImGui::Selectable(a[0] ? a : "?", false)) emu_ui_show(x.site, false);
                    ImGui::TableNextColumn();
                    if (ImGui::Selectable(b[0] ? b : "?##t", false)) emu_ui_show(x.target, false);
                    ImGui::TableNextColumn();
                    ImGui::Text("%u", x.hits);
                    ImGui::PopID();
                }
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    ImGui::End();
}

// ---- Emu threads (threads, modules, regions) ----

struct RegionList {
    EmuAppSess* s;
    u32 n;
};

bool region_row(void* user, const TgRegion* r) {
    RegionList* l = (RegionList*)user;
    if (r->state == TG_MEM_FREE) return true;
    char prot[5];
    tg_prot_text(r->prot, prot);
    ImGui::PushID((int)l->n);
    ImGui::TableNextRow();
    ImGui::TableNextColumn();
    char id[8];
    snprintf(id, sizeof(id), "g%u", l->n);
    addr_cell(l->s, r->base, false, id);
    ImGui::TableNextColumn();
    ImGui::Text("%llX", (unsigned long long)r->size);
    ImGui::TableNextColumn();
    ImGui::Text("%s %s %s", tg_mem_state_name(r->state), r->state == TG_MEM_COMMITTED ? prot : "", tg_mem_type_name(r->type));
    ImGui::TableNextColumn();
    ImGui::TextUnformatted(r->label);
    ImGui::PopID();
    return ++l->n < 5000;
}

void threads_panel() {
    if (!emu_panel_begin(EMP_THREADS)) return;
    if (no_session_text()) {
        ImGui::End();
        return;
    }
    EmuAppSess* s = emu_ui_sess();
    if (ImGui::BeginTabBar("##th")) {
        if (ImGui::BeginTabItem("Threads")) {
            if (begin_table("##t", 4)) {
                ImGui::TableSetupColumn("Tid", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 3.0f);
                ImGui::TableSetupColumn("pc", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("TEB", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 10.0f);
                ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 6.0f);
                ImGui::TableHeadersRow();
                for (u32 i = 0; i < s->t.threads.count; ++i) {
                    const TgThread& th = s->t.threads.data[i];
                    char w[200];
                    emu_app_where(s, th.pc, w, sizeof(w));
                    ImGui::TableNextRow();
                    ImGui::TableNextColumn();
                    ImGui::Text("%u%s", th.tid, th.tid == s->t.cur_tid ? "*" : "");
                    ImGui::TableNextColumn();
                    ImGui::Text("%016llX %s", (unsigned long long)th.pc, w);
                    ImGui::TableNextColumn();
                    ImGui::Text("%016llX", (unsigned long long)th.teb);
                    ImGui::TableNextColumn();
                    ImGui::TextUnformatted(th.name);
                }
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Modules")) {
            if (begin_table("##m", 4)) {
                ImGui::TableSetupColumn("Base", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 10.0f);
                ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 6.0f);
                ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 10.0f);
                ImGui::TableSetupColumn("Path", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableHeadersRow();
                for (u32 i = 0; i < s->t.modules.count; ++i) {
                    const TgModule& m = s->t.modules.data[i];
                    ImGui::PushID((int)i);
                    ImGui::TableNextRow();
                    ImGui::TableNextColumn();
                    addr_cell(s, m.base, false, "b");
                    ImGui::TableNextColumn();
                    ImGui::Text("%llX", (unsigned long long)m.size);
                    ImGui::TableNextColumn();
                    ImGui::Text("%s%s", m.name, m.loaded ? "" : " (unloaded)");
                    ImGui::TableNextColumn();
                    ImGui::TextUnformatted(m.path);
                    ImGui::PopID();
                }
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Memory")) {
            if (begin_table("##r", 4)) {
                ImGui::TableSetupColumn("Base", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 10.0f);
                ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 6.0f);
                ImGui::TableSetupColumn("State", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 11.0f);
                ImGui::TableSetupColumn("Label", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableHeadersRow();
                RegionList l = { s, 0 };
                tg_regions(&s->t, region_row, &l);
                ImGui::EndTable();
            }
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    ImGui::End();
}

// ---- Snapshots ----

void snaps_panel() {
    if (!emu_panel_begin(EMP_SNAPS)) return;
    if (no_session_text()) {
        ImGui::End();
        return;
    }
    EmuAppSess* s = emu_ui_sess();
    EmuUiState& u = g_emu_ui;
    ImGui::SetNextItemWidth(ImGui::GetFontSize() * 12.0f);
    const bool enter = ImGui::InputTextWithHint("##name", "name (optional)", u.snap_name, sizeof(u.snap_name), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    char err[256];
    if (theme_button("Take snapshot") || enter) {
        if (!emu_app_snap_take(s, u.snap_name, err, sizeof(err))) ui_status("Emulator: %s", err);
        u.snap_name[0] = 0;
    }
    ImGui::SameLine();
    theme_help("Copy-on-write: CPU state and guest memory (pages are shared until written). Restoring brings both back; "
               "breakpoints, coverage and the trace stay.");
    u32 restore = 0, del = 0;
    if (begin_table("##snaps", 5)) {
        ImGui::TableSetupColumn("Id", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 2.0f);
        ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Clock", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 6.0f);
        ImGui::TableSetupColumn("pc", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, ImGui::GetFontSize() * 8.0f);
        ImGui::TableHeadersRow();
        for (u32 i = 0; i < s->snaps.count; ++i) {
            const EmuAppSnap& p = s->snaps.data[i];
            char w[200];
            emu_app_where(s, p.pc, w, sizeof(w));
            ImGui::PushID((int)p.id);
            ImGui::TableNextRow();
            ImGui::TableNextColumn();
            ImGui::Text("%u", p.id);
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(p.name);
            ImGui::TableNextColumn();
            ImGui::Text("%llu", (unsigned long long)p.icount);
            ImGui::TableNextColumn();
            ImGui::TextUnformatted(w);
            ImGui::TableNextColumn();
            if (ImGui::SmallButton("Restore")) restore = p.id;
            ImGui::SameLine();
            if (ImGui::SmallButton("x")) del = p.id;
            ImGui::PopID();
        }
        ImGui::EndTable();
    }
    if (restore) {
        if (emu_app_snap_restore(s, restore, err, sizeof(err))) {
            ui_status("Emulator: restored snapshot %u", restore);
            Rva rva;
            if (emu_app_to_static(s, tg_pc(&s->t), &rva)) ui_move_to(rva);
        } else {
            ui_status("Emulator: %s", err);
        }
    }
    if (del) emu_app_snap_delete(s, del);
    ImGui::End();
}

// ---- Console ----

void console_panel() {
    if (!emu_panel_begin(EMP_CONSOLE)) return;
    if (no_session_text()) {
        ImGui::End();
        return;
    }
    EmuAppSess* s = emu_ui_sess();
    if (s->mode == EMU_APP_SANDBOX) {           // what the process wrote to its standard handles
        ImGui::PushFont(ui_mono(), 0.0f);
        static const char* const names[2] = { "stdout", "stderr" };
        for (u32 k = 0; k < 2; ++k) {
            u32 n = 0;
            const u8* d = tg_sandbox_console(&s->t, k + 1, &n);
            if (!n && k) continue;
            ImGui::TextDisabled("---- %s (%u bytes) ----", names[k], n);
            if (n) ImGui::TextUnformatted((const char*)d, (const char*)d + n);
        }
        ImGui::PopFont();
        ImGui::End();
        return;
    }
    // Function mode has no console: imports are answered by stubs (Emu trace lists them with their string
    // arguments, e.g. OutputDebugStringA / WriteConsoleA text).
    const TgEmuRec* rec = tg_emu_rec(&s->t);
    ImGui::TextDisabled("Function mode: text the program handed to output imports (Run the program in the sandbox for a console).");
    ImGui::PushFont(ui_mono(), 0.0f);
    for (u32 i = 0; rec && i < rec->calls.count; ++i) {
        const TgImportCall& c = rec->calls.data[i];
        char name[200];
        tg_emu_import_name(&s->t, c.import, name, sizeof(name));
        const char* fn = strchr(name, '!') ? strchr(name, '!') + 1 : name;
        const bool out = strstr(fn, "OutputDebugString") || strstr(fn, "WriteConsole") || strstr(fn, "WriteFile") ||
                         strstr(fn, "printf") || strstr(fn, "puts") || strstr(fn, "MessageBox");
        if (!out) continue;
        for (u32 k = 0; k < 4; ++k) {
            char str[256];
            u8 enc;
            if (c.args[k] > 0xFFFF && tg_string_at(&s->t, c.args[k], 1, str, sizeof(str), &enc)) {
                ImGui::TextDisabled("%s:", fn);
                ImGui::SameLine();
                ImGui::TextUnformatted(str);
                break;
            }
        }
    }
    ImGui::PopFont();
    ImGui::End();
}

}  // namespace

void emu_panels_draw() {
    main_panel();
    regs_panel();
    stack_panel();
    bps_panel();
    trace_panel();
    threads_panel();
    snaps_panel();
    console_panel();
}
