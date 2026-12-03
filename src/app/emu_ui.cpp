// Emulator in the GUI (emu_ui.h): state, the worker thread, hotkey commands, the Emulator menu, the Emulate popup,
// following pc in the listing and the listing / graph overlay. Panels: emu_panels.cpp, emu_mem_view.cpp.
#include "app/emu_ui_int.h"
#include "app/settings.h"
#include "app/theme.h"
#include "app/views.h"
#include "core/crash.h"
#include "core/file.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <stdio.h>
#include <string.h>
#include <windows.h>

EmuUiState g_emu_ui;

const char* const g_emu_panel_names[EMP_COUNT] = { "Emulator", "Registers", "Emu memory", "Call stack", "Breakpoints",
                                                 "Emu trace", "Emu threads", "Snapshots", "Console" };
const char* const g_emu_reg_names[EMU_UI_REGS] = { "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8",  "r9",
                                                   "r10", "r11", "r12", "r13", "r14", "r15", "rip", "rflags", "fs_base", "gs_base" };

namespace {

constexpr u64 GUI_MAX_INSNS = 100000000ull;     // per run from the GUI (Break stops it earlier)
constexpr u32 GUI_TIME_MS = 120000;

// The dock node id of a window (live, else saved ini settings), or 0.
ImGuiID win_dock_id(const char* name) {
    if (const ImGuiWindow* w = ImGui::FindWindowByName(name)) return w->DockId;
    const ImGuiWindowSettings* ws = ImGui::FindWindowSettingsByID(ImHashStr(name));
    return ws ? ws->DockId : 0;
}

// A live leaf dock node inside the main dock space (not floating, not pruned, not a split container).
bool valid_dock(ImGuiID id) {
    const ImGuiID ds = ui_dockspace();
    if (!id || !ds) return false;
    const ImGuiDockNode* n = ImGui::DockBuilderGetNode(id);
    if (!n || n->IsSplitNode()) return false;
    while (n->ParentNode) n = n->ParentNode;
    return n->ID == ds;
}

// The right-pane dock node currently hosting the emulator tabs (Emulator / Registers, or the node we created), or 0.
ImGuiID emu_right_dock() {
    static const u8 anchors[] = { EMP_MAIN, EMP_REGS };
    for (u8 p : anchors)
        if (const ImGuiID id = win_dock_id(g_emu_panel_names[p]); valid_dock(id)) return id;
    return valid_dock(g_emu_ui.dock_id) ? g_emu_ui.dock_id : 0;
}

// Older saved layouts (LAYOUT_VERSION < 3) split the emulator panels across several panes or left them floating:
// consolidate their saved DockIds onto the right pane once on startup (or clear them so place_panels creates one).
void migrate_layout() {
    if (g_emu_ui.migrated || !ui_dockspace()) return;
    g_emu_ui.migrated = true;
    if (g_settings.layout_version >= LAYOUT_VERSION) return;
    const ImGuiID target = emu_right_dock();
    for (u8 p = 0; p < EMP_COUNT; ++p)
        if (ImGuiWindowSettings* ws = ImGui::FindWindowSettingsByID(ImHashStr(g_emu_panel_names[p]))) ws->DockId = target;
    if (target) g_emu_ui.dock_id = target;
}

DWORD WINAPI worker_main(void*) {
#ifdef PG_CRASH_REPORT
    crash_thread_init(L"emu-worker");
#endif
    EmuUiState& u = g_emu_ui;
    // keep_busy = true: s->busy stays true until the UI thread joins u.worker (emu_ui_poll / wait_worker), so no
    // command can free u.run_sess while this thread is still alive.
    u.run_ok = emu_app_exec(u.run_sess, u.run_op, u.run_arg, u.max_insns ? u.max_insns : GUI_MAX_INSNS, GUI_TIME_MS,
                            &u.run_ev, true);
    u.done.store(true, std::memory_order_release);
    session_notify();
    return 0;
}

void wait_worker() {
    EmuUiState& u = g_emu_ui;
    if (!u.worker) return;
    EmuAppSess* s = u.run_sess;
    if (s) emu_app_interrupt(s);
    WaitForSingleObject((HANDLE)u.worker, INFINITE);
    CloseHandle((HANDLE)u.worker);
    u.worker = nullptr;
    u.run_sess = nullptr;
    u.done.store(false, std::memory_order_release);
    if (s) s->busy.store(false, std::memory_order_release);
}

// Per-frame cache of what the overlay needs (pc / breakpoints as static RVAs).
struct MarkCache {
    const EmuAppSess* s;
    u32 serial;
    u32 version;
    Rva pc;
    Rva bps[64];
    bool bp_on[64];
    u32 bp_count;
};
MarkCache s_marks;

void clear_cached_sess(const EmuAppSess* only = nullptr) {
    if (!only || g_emu_ui.prev_sess == only) g_emu_ui.prev_sess = nullptr;
    if (!only || g_emu_ui.mem_sess == only) g_emu_ui.mem_sess = nullptr;
    if (!only || s_marks.s == only) {
        s_marks.s = nullptr;
        s_marks.serial = 0;
    }
}

EmuAppSess* cur_sess_any() {          // the current tab's session, also while it runs
    Session* s = ui_ses();
    return s && s->loaded ? emu_app_get(&s->ctx) : nullptr;
}

bool cursor_va(EmuAppSess* s, u64* va) {
    const Nav* nv = ui_nav();
    return nv && emu_app_from_static(s, nv->cursor, va);
}

void follow_pc(EmuAppSess* s) {
    Rva rva;
    if (s && s == emu_ui_sess() && emu_app_to_static(s, tg_pc(&s->t), &rva)) ui_move_to(rva);
}

void start_from_popup(bool restart) {
    EmuUiState& u = g_emu_ui;
    Session* ses = ui_ses();
    u.popup_err[0] = 0;
    if (!ses || !ses->loaded || !ses->an) {
        snprintf(u.popup_err, sizeof(u.popup_err), "no program open");
        return;
    }
    if (u.worker) {
        snprintf(u.popup_err, sizeof(u.popup_err), "the emulator is running: break it first (F12)");
        return;
    }
    CmdOut o;
    out_init(&o, false, 0);
    EmuAppSess* s = nullptr;
    if (u.process) {
        EmuAppProcStart ps = {};
        ps.args = u.cmdline;
        ps.stdin_text = u.stdin_text;
        ps.console = u.console;
        ps.api_trace = 1;   // the sample's API calls (Emu trace panel)
        ps.max_insns = u.max_insns;
        s = emu_app_start_process(&ses->ctx, &ps, &o);
    } else {
        EmuAppStart st = {};
        st.fn = db_resolve(&ses->db, ses->an, u.fn);
        st.args = u.args;
        st.stubs = u.stubs;
        st.unhooked = u.unhooked;
        st.max_insns = u.max_insns;
        if (st.fn == RVA_NONE) {
            snprintf(u.popup_err, sizeof(u.popup_err), "'%s' is not an address or a name of the program", u.fn);
            out_free(&o);
            return;
        }
        s = emu_app_start(&ses->ctx, &st, &o);
    }
    if (!s) snprintf(u.popup_err, sizeof(u.popup_err), "%s", o.err);
    out_free(&o);
    if (!s) return;
    clear_cached_sess();
    snprintf(u.last_event, sizeof(u.last_event), "%s", s->t.last.msg);
    ui_status("Emulator: %s %s", restart ? "restarted" : "prepared", s->desc);
    if (!restart) {
        static const u8 panels[] = { EMP_MAIN, EMP_REGS, EMP_STACK, EMP_MEM, EMP_BPS, EMP_TRACE };
        for (u8 p : panels) emu_ui_open(p, false);
        if (u.process) {
            emu_ui_open(EMP_CONSOLE, false);
            emu_ui_open(EMP_THREADS, false);
        }
        emu_ui_open(EMP_MAIN, true);
    }
    follow_pc(s);
}

void draw_popup() {
    EmuUiState& u = g_emu_ui;
    if (u.popup_req) {
        ImGui::OpenPopup("Emulate function");
        u.popup_req = false;
    }
    ImGui::SetNextWindowSize(ImVec2(ImGui::GetFontSize() * 34.0f, 0.0f), ImGuiCond_Appearing);
    u.popup_open = ImGui::BeginPopupModal("Emulate function", nullptr, ImGuiWindowFlags_AlwaysAutoResize);
    if (!u.popup_open) return;
    if (ImGui::RadioButton("Function (no OS: imports answered by stubs)", !u.process)) u.process = false;
    ImGui::SameLine();
    if (ImGui::RadioButton("Program in the sandbox", u.process)) u.process = true;
    if (ImGui::IsWindowAppearing()) ImGui::SetKeyboardFocusHere();
    bool go = false;
    const f32 w = ImGui::GetFontSize() * 30.0f;
    if (!u.process) {
        ImGui::SetNextItemWidth(w);
        go |= ImGui::InputText("Function", u.fn, sizeof(u.fn), ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SetNextItemWidth(w);
        go |= ImGui::InputTextWithHint("Arguments", "1, 0x20, main, buf:64, str:text, wstr:text, hex:0011aa", u.args, sizeof(u.args),
                                       ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SetNextItemWidth(w);
        go |= ImGui::InputTextWithHint("Stubs", "GetTickCount=5, kernel32!Sleep=0, sub_140001000=1", u.stubs, sizeof(u.stubs),
                                       ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SetNextItemWidth(ImGui::GetFontSize() * 8.0f);
        go |= ImGui::InputTextWithHint("Unanswered imports return", "stop", u.unhooked, sizeof(u.unhooked), ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SameLine();
        theme_help("Imports without a stub stop the run (answer them by setting rax in Registers and continuing), or all return "
                   "this value.");
    } else {
        ImGui::SetNextItemWidth(w);
        go |= ImGui::InputTextWithHint("Command line", "arguments after the program name", u.cmdline, sizeof(u.cmdline),
                                       ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::SetNextItemWidth(w);
        go |= ImGui::InputTextWithHint("Standard input", "text the program reads", u.stdin_text, sizeof(u.stdin_text),
                                       ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::Checkbox("Console handles (ConDrv) instead of pipes", &u.console);
        ImGui::SameLine();
        theme_help("The real ntdll / kernel32 / CRT DLLs of System32 run inside the emulator (only read from disk); system "
                   "calls, files, registry and console are emulated: nothing reaches the host.");
    }
    int mi = (int)(u.max_insns / 1000000ull);
    ImGui::SetNextItemWidth(theme_int_input_width(5));
    if (ImGui::InputInt("Instruction limit per run (millions)", &mi)) u.max_insns = (u64)(mi < 1 ? 1 : mi > 10000 ? 10000 : mi) * 1000000ull;
    if (u.popup_err[0]) ImGui::TextColored(g_pal.error, "%s", u.popup_err);
    ImGui::TextDisabled(u.process ? "The process stops at its first instruction (ntdll): set breakpoints (F2), then run (F9)."
                                  : "The function is prepared at its entry: set breakpoints (F2), then run (F9) or step (F7 / F8).");
    if (theme_button_primary("Start") || go) {
        start_from_popup(false);
        if (!u.popup_err[0]) ImGui::CloseCurrentPopup();
    }
    ImGui::SameLine();
    if (theme_button("Cancel") || ImGui::IsKeyPressed(ImGuiKey_Escape)) ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

void open_popup() {
    EmuUiState& u = g_emu_ui;
    Session* s = ui_ses();
    const Nav* nv = ui_nav();
    if (!s || !s->an || !nv) {
        ui_status("Emulator: open a file first");
        return;
    }
    if (s->prog.img.arch != ARCH_X64) {
        ui_status("Emulator: x64 code only (this image is %s)", arch_name(s->prog.img.arch));
        return;
    }
    const u32 f = an_func_containing(s->an, nv->cursor);
    char name[256];
    if (f != NONE) snprintf(u.fn, sizeof(u.fn), "%s", db_func_name(&s->db, s->an, f, name, sizeof(name)));
    else snprintf(u.fn, sizeof(u.fn), "0x%llX", (unsigned long long)ui_va(nv->cursor));
    if (!u.max_insns) u.max_insns = GUI_MAX_INSNS;
    u.popup_err[0] = 0;
    u.popup_req = true;
    u.process = false;
}

void toggle_bp() {
    EmuAppSess* s = emu_ui_sess();
    u64 va;
    if (!s) {
        ui_status(cur_sess_any() ? "Emulator: running (F12 breaks)" : "Emulator: start a session first (Shift+F9)");
        return;
    }
    if (!cursor_va(s, &va)) return;
    if (TgBreakpoint* bp = tg_bp_find(&s->t, va, TG_BP_SOFTWARE)) {
        tg_bp_remove(&s->t, bp->id);
        ui_status("Emulator: breakpoint removed at 0x%llX", (unsigned long long)va);
    } else if (tg_bp_add(&s->t, va, TG_BP_SOFTWARE, 1)) {
        ui_status("Emulator: breakpoint at 0x%llX", (unsigned long long)va);
    }
    ++s->version;
}

void take_snapshot(const char* name) {
    EmuAppSess* s = emu_ui_sess();
    if (!s) return;
    char err[256];
    const u32 id = emu_app_snap_take(s, name, err, sizeof(err));
    if (id) ui_status("Emulator: snapshot %u taken", id);
    else ui_status("Emulator: %s", err);
}

void menu_cmd(const char* label, u8 cmd, bool enabled) {
    char keys[64];
    if (ImGui::MenuItem(label, cmd_keys(cmd, keys, sizeof(keys)), false, enabled)) emu_ui_command(cmd);
}

}  // namespace

// ---- shared helpers (emu_ui_int.h) ----

EmuAppSess* emu_ui_sess() {
    EmuAppSess* s = cur_sess_any();
    return s && !s->busy && !(g_emu_ui.worker && g_emu_ui.run_sess == s) ? s : nullptr;
}

void emu_ui_remember(EmuAppSess* s) {
    EmuUiState& u = g_emu_ui;
    u.prev_sess = s;
    for (u32 i = 0; i < EMU_UI_REGS; ++i) tg_reg_get(&s->t, 0, g_emu_reg_names[i], &u.prev_regs[i]);
    u.mem_prev_va = u.mem_top;
    u32 n = u.mem_rows * 16;
    if (n > EMU_UI_MEM_PREV) n = EMU_UI_MEM_PREV;
    u.mem_prev_n = s == u.mem_sess ? (u32)tg_read(&s->t, u.mem_top, u.mem_prev, n) : 0;
}

bool emu_ui_exec(u8 op, u64 arg) {
    EmuUiState& u = g_emu_ui;
    EmuAppSess* s = emu_ui_sess();
    if (u.worker) return false;
    if (!s) {
        ui_status("Emulator: start a session first (Shift+F9)");
        return false;
    }
    if (s->t.last.kind == TG_EV_RETURNED || s->t.last.kind == TG_EV_PROCESS_EXIT) {
        ui_status("Emulator: the call is over: restart it (Emulator > Restart) or restore a snapshot");
        return false;
    }
    emu_ui_remember(s);
    u.run_sess = s;
    u.run_op = op;
    u.run_arg = arg;
    u.done.store(false, std::memory_order_release);
    s->busy.store(true, std::memory_order_release);         // cleared only after u.worker is joined (emu_ui_poll / wait_worker)
    u.worker = CreateThread(nullptr, 0, worker_main, nullptr, 0, nullptr);
    if (!u.worker) {
        s->busy.store(false, std::memory_order_release);
        u.run_sess = nullptr;
        ui_status("Emulator: can't start a thread");
        return false;
    }
    snprintf(u.last_event, sizeof(u.last_event), "running (%s)...", emu_app_op_name(op));
    return true;
}

void emu_ui_show(u64 va, bool mem) {
    EmuAppSess* s = emu_ui_sess();
    if (!s) return;
    Rva rva;
    if (emu_app_to_static(s, va, &rva)) ui_navigate(rva);
    if (mem) {
        g_emu_ui.mem_top = va & ~0xFull;
        g_emu_ui.mem_cur = va;
        g_emu_ui.mem_sess = s;
        emu_ui_open(EMP_MEM, false);
    }
}

void emu_ui_open(u8 p, bool focus) {
    if (p >= EMP_COUNT) return;
    if (!emu_right_dock()) {
        g_emu_ui.layout_pending = true;
        for (u8 i = 0; i < EMP_COUNT; ++i) g_emu_ui.placed[i] = false;
    } else if (!g_emu_ui.open[p]) {
        g_emu_ui.placed[p] = false;
    }
    g_emu_ui.open[p] = true;
    if (focus) g_emu_ui.focus[p] = true;
}

bool emu_panel_begin(u8 p) {
    EmuUiState& u = g_emu_ui;
    if (!u.open[p] || u.layout_pending) return false;     // placed between frames first
    const char* name = g_emu_panel_names[p];
    if (!u.placed[p]) {
        u.placed[p] = true;
        const ImGuiID cur = win_dock_id(name);
        const ImGuiID target = emu_right_dock();
        if (target && (!valid_dock(cur) || g_settings.layout_version < LAYOUT_VERSION))
            ImGui::SetNextWindowDockID(target, ImGuiCond_Always);
    }
    if (u.focus[p]) {
        ImGui::SetNextWindowFocus();
    }
    if (!ImGui::Begin(name, &u.open[p])) {
        ImGui::End();
        return false;
    }
    if (const ImGuiID id = ImGui::GetWindowDockID(); valid_dock(id) && (p == EMP_MAIN || p == EMP_REGS || !valid_dock(u.dock_id)))
        u.dock_id = id;
    return true;
}

// ---- public ----

// Places all emulator panels together as tabs in one right-hand pane next to the listing. DockBuilder runs between
// frames, before the windows are submitted, so no panel ever flashes or pops out as a floating window.
void place_panels() {
    EmuUiState& u = g_emu_ui;
    if (!ui_dockspace()) return;
    u.layout_pending = false;
    ImGuiID target = emu_right_dock();
    if (!target) {
        ImGuiID base = 0;
        static const u8 centers[] = { PANEL_LISTING, PANEL_DECOMP, PANEL_GRAPH, PANEL_IL, PANEL_METADATA };
        for (u8 p : centers)
            if (const ImGuiID id = win_dock_id(panel_name(p)); valid_dock(id)) { base = id; break; }
        if (!base) base = ui_dockspace();
        ImGuiDockNode* node = ImGui::DockBuilderGetNode(base);
        if (!node) return;
        ImGuiDockNode* root = node;
        while (root->ParentNode) root = root->ParentNode;
        ImGuiID right = 0, rest = 0;
        ImGui::DockBuilderSplitNode(node->ID, ImGuiDir_Right, 0.40f, &right, &rest);
        for (u8 p = 0; p < EMP_COUNT; ++p) ImGui::DockBuilderDockWindow(g_emu_panel_names[p], right);
        ImGui::DockBuilderFinish(root->ID);
        target = right;
    } else {
        ImGuiDockNode* root = ImGui::DockBuilderGetNode(target);
        while (root && root->ParentNode) root = root->ParentNode;
        for (u8 p = 0; p < EMP_COUNT; ++p) ImGui::DockBuilderDockWindow(g_emu_panel_names[p], target);
        if (root) ImGui::DockBuilderFinish(root->ID);
    }
    u.dock_id = target;
    for (u8 p = 0; p < EMP_COUNT; ++p) u.placed[p] = true;
}

void emu_ui_layout_reset() {
    EmuUiState& u = g_emu_ui;
    u.dock_id = 0;
    bool any_open = false;
    for (u8 p = 0; p < EMP_COUNT; ++p) {
        u.placed[p] = false;
        any_open |= u.open[p];
    }
    if (any_open) u.layout_pending = true;
}

bool emu_ui_poll() {
    EmuUiState& u = g_emu_ui;
    if (u.layout_pending) place_panels();
    if (!u.worker || !u.done.load(std::memory_order_acquire)) return false;
    WaitForSingleObject((HANDLE)u.worker, INFINITE);
    CloseHandle((HANDLE)u.worker);
    u.worker = nullptr;
    EmuAppSess* s = u.run_sess;
    u.run_sess = nullptr;
    u.done.store(false, std::memory_order_release);
    if (s) s->busy.store(false, std::memory_order_release);
    char text[300];
    tg_event_text(&u.run_ev, text, sizeof(text));
    if (!u.run_ok && u.run_ev.kind != TG_EV_ERROR) snprintf(text, sizeof(text), "%s", u.run_ev.msg);
    snprintf(u.last_event, sizeof(u.last_event), "%s (%llu instructions)", text, (unsigned long long)u.run_ev.insns);
    ui_status("Emulator: %s", u.last_event);
    follow_pc(s);
    return true;
}

bool emu_ui_running() { return g_emu_ui.worker != nullptr; }

void emu_ui_doc_closing(Session* s) {
    if (!s) return;
    if (g_emu_ui.worker && g_emu_ui.run_sess && g_emu_ui.run_sess->ctx == &s->ctx) wait_worker();
    EmuAppSess* e = emu_app_get(&s->ctx);
    clear_cached_sess(e);       // when e is null (stale session just freed), clears all cached session pointers
    emu_app_close(&s->ctx);
}

void emu_ui_shutdown() {
    wait_worker();
    clear_cached_sess();
    emu_app_close_all();
}

bool emu_ui_command(u8 cmd) {
    if (cmd < CMD_EMU_START || cmd > CMD_EMU_SHOW) return false;
    EmuAppSess* s = emu_ui_sess();
    u64 va;
    switch (cmd) {
        case CMD_EMU_START: open_popup(); break;
        case CMD_EMU_RUN: emu_ui_exec(EMU_OP_RUN, 0); break;
        case CMD_EMU_STEP: emu_ui_exec(EMU_OP_STEP, 1); break;
        case CMD_EMU_STEP_OVER: emu_ui_exec(EMU_OP_STEP_OVER, 0); break;
        case CMD_EMU_STEP_OUT: emu_ui_exec(EMU_OP_STEP_OUT, 0); break;
        case CMD_EMU_RUN_TO:
            if (s && cursor_va(s, &va)) emu_ui_exec(EMU_OP_RUN_TO, va);
            break;
        case CMD_EMU_BREAK:
            if (g_emu_ui.worker && g_emu_ui.run_sess) emu_app_interrupt(g_emu_ui.run_sess);
            break;
        case CMD_EMU_TOGGLE_BP: toggle_bp(); break;
        case CMD_EMU_SNAPSHOT: take_snapshot(nullptr); break;
        case CMD_EMU_SHOW:
            for (u8 p = 0; p < EMP_COUNT; ++p)
                if (p != EMP_CONSOLE && p != EMP_THREADS && p != EMP_SNAPS) emu_ui_open(p, false);
            emu_ui_open(EMP_MAIN, true);
            break;
    }
    return true;
}

void emu_ui_menu() {
    if (!ImGui::BeginMenu("Emulator")) return;
    EmuAppSess* any = cur_sess_any();
    EmuAppSess* s = emu_ui_sess();
    const bool running = g_emu_ui.worker != nullptr;
    const Session* ses = ui_ses();
    menu_cmd("Emulate function...", CMD_EMU_START, ses && ses->an && !running);
    if (ImGui::MenuItem("Run the program in the sandbox...", nullptr, false, ses && ses->an && !running)) {
        open_popup();
        g_emu_ui.process = true;
    }
    if (ImGui::MenuItem("Restart", nullptr, false, s && g_emu_ui.fn[0])) start_from_popup(true);
    ImGui::Separator();
    menu_cmd("Run / continue", CMD_EMU_RUN, s != nullptr);
    menu_cmd("Step into", CMD_EMU_STEP, s != nullptr);
    menu_cmd("Step over", CMD_EMU_STEP_OVER, s != nullptr);
    menu_cmd("Step out", CMD_EMU_STEP_OUT, s != nullptr);
    menu_cmd("Run to cursor", CMD_EMU_RUN_TO, s != nullptr);
    menu_cmd("Break", CMD_EMU_BREAK, running);
    ImGui::Separator();
    menu_cmd("Toggle breakpoint", CMD_EMU_TOGGLE_BP, s != nullptr);
    menu_cmd("Take snapshot", CMD_EMU_SNAPSHOT, s != nullptr);
    if (ImGui::MenuItem("Apply resolved targets to the program", nullptr, false, s != nullptr)) ui_run("emu_apply_targets");
    if (ImGui::MenuItem("Clear coverage", nullptr, false, s != nullptr)) ui_run("emu_coverage --clear --limit 1");
    if (ImGui::MenuItem("Close session", nullptr, false, s != nullptr)) {
        clear_cached_sess(s);
        ui_run("emu_close");
    }
    ImGui::Separator();
    menu_cmd("Show the emulator panels", CMD_EMU_SHOW, true);
    if (ImGui::BeginMenu("Panels")) {
        for (u8 p = 0; p < EMP_COUNT; ++p)
            if (ImGui::MenuItem(g_emu_panel_names[p], nullptr, g_emu_ui.open[p])) emu_ui_open(p, true);
        ImGui::EndMenu();
    }
    (void)any;
    ImGui::EndMenu();
}

// A session the panels haven't seen (started from the palette or by an agent on the GUI's MCP pipe) opens the panels;
// runs made there move the listing to pc like the GUI's own.
void watch_session() {
    EmuUiState& u = g_emu_ui;
    EmuAppSess* s = emu_ui_sess();
    if (!s) {
        if (!u.worker) clear_cached_sess();
        return;
    }
    if (s->serial != u.seen_serial) {
        clear_cached_sess();
        u.seen_serial = s->serial;
        u.seen_runs = s->runs;
        static const u8 panels[] = { EMP_MAIN, EMP_REGS, EMP_STACK, EMP_MEM, EMP_BPS, EMP_TRACE };
        for (u8 p : panels) emu_ui_open(p, false);
        if (s->mode == EMU_APP_SANDBOX) {
            emu_ui_open(EMP_CONSOLE, false);
            emu_ui_open(EMP_THREADS, false);
        }
        emu_ui_open(EMP_MAIN, true);
        if (!u.last_event[0] || u.prev_sess != s) snprintf(u.last_event, sizeof(u.last_event), "%s", s->t.last.msg);
        follow_pc(s);
    } else if (s->runs != u.seen_runs) {
        u.seen_runs = s->runs;
        follow_pc(s);
    }
}

void emu_ui_draw() {
    migrate_layout();
    watch_session();
    draw_popup();
    emu_panels_draw();
    if (!g_emu_ui.layout_pending) {
        for (u8 p = 0; p < EMP_COUNT; ++p) {
            if (!g_emu_ui.focus[p]) continue;
            g_emu_ui.focus[p] = false;
            ImGui::SetWindowFocus(g_emu_panel_names[p]);
        }
    }
}

// ---- overlay ----

u8 emu_ui_mark(Rva rva) {
    EmuAppSess* s = emu_ui_sess();
    if (!s) return 0;
    if (s_marks.s != s || s_marks.serial != s->serial || s_marks.version != s->version) {
        s_marks.s = s;
        s_marks.serial = s->serial;
        s_marks.version = s->version;
        if (!emu_app_to_static(s, tg_pc(&s->t), &s_marks.pc) || s->t.last.kind == TG_EV_RETURNED) s_marks.pc = RVA_NONE;
        s_marks.bp_count = 0;
        for (u32 i = 0; i < s->t.bps.count && s_marks.bp_count < 64; ++i) {
            const TgBreakpoint& bp = s->t.bps.data[i];
            Rva r;
            if ((bp.kind == TG_BP_SOFTWARE || bp.kind == TG_BP_HW_EXEC) && emu_app_to_static(s, bp.va, &r)) {
                s_marks.bp_on[s_marks.bp_count] = bp.enabled;
                s_marks.bps[s_marks.bp_count++] = r;
            }
        }
    }
    u8 m = 0;
    if (rva == s_marks.pc) m |= EMU_MARK_PC;
    for (u32 i = 0; i < s_marks.bp_count; ++i)
        if (s_marks.bps[i] == rva) m |= s_marks.bp_on[i] ? EMU_MARK_BP : EMU_MARK_BP_OFF;
    if (emu_app_covered(s, rva)) m |= EMU_MARK_COVERED;
    return m;
}

// Translucent row tints (pc yellow, breakpoint red; drawn over the cursor line, under the text) and a gutter bar:
// pc orange > breakpoint red (hollow when disabled) > executed green. Nothing covers the text.
void emu_ui_draw_marks(ImDrawList* dl, f32 x0, f32 y, f32 x1, f32 h, u8 marks) {
    const f32 bar = theme_scale() * 3.0f;
    if (marks & EMU_MARK_PC) dl->AddRectFilled(ImVec2(x0, y), ImVec2(x1, y + h), IM_COL32(250, 200, 30, 80));
    if (marks & EMU_MARK_BP) dl->AddRectFilled(ImVec2(x0, y), ImVec2(x1, y + h), IM_COL32(230, 60, 60, 60));
    const ImU32 col = (marks & EMU_MARK_PC)      ? IM_COL32(245, 150, 0, 255)
                      : (marks & EMU_MARK_BP)    ? IM_COL32(220, 50, 50, 255)
                      : (marks & EMU_MARK_COVERED) ? IM_COL32(60, 190, 90, 230)
                                                 : 0;
    if (col) dl->AddRectFilled(ImVec2(x0, y), ImVec2(x0 + bar, y + h), col);
    if ((marks & EMU_MARK_BP_OFF) && !(marks & (EMU_MARK_PC | EMU_MARK_BP)))
        dl->AddRect(ImVec2(x0, y), ImVec2(x1, y + h), IM_COL32(220, 50, 50, 160));
}

const char* emu_ui_state() {
    static char buf[512];
    EmuAppSess* s = cur_sess_any();
    const EmuUiState& u = g_emu_ui;
    char panels[EMP_COUNT + 1];
    for (u32 i = 0; i < EMP_COUNT; ++i) panels[i] = u.open[i] ? '1' : '0';
    panels[EMP_COUNT] = 0;
    if (!s) {
        snprintf(buf, sizeof(buf), "session=0 running=%d panels=%s popup=%d", u.worker != nullptr, panels, u.popup_open);
        return buf;
    }
    if (s->busy || u.worker) {
        snprintf(buf, sizeof(buf), "session=1 running=1 panels=%s", panels);
        return buf;
    }
    char where[200];
    const u64 pc = tg_pc(&s->t);
    emu_app_where(s, pc, where, sizeof(where));
    snprintf(buf, sizeof(buf), "session=1 running=0 event=%s pc=0x%llX at=\"%s\" covered=%u bps=%u snaps=%u insns=%llu panels=%s popup=%d last=\"%s\"",
             s->t.last.kind == TG_EV_NONE ? "prepared" : tg_event_name(s->t.last.kind), (unsigned long long)pc, where, s->cov_insns,
             s->t.bps.count, s->snaps.count, (unsigned long long)s->insns_total, panels, u.popup_open, u.last_event);
    return buf;
}
