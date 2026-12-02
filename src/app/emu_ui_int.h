#pragma once
// Internals shared by the emulator GUI files (emu_ui.cpp: state, worker, commands, menu, overlay; emu_panels.cpp:
// the panels; emu_mem_view.cpp: guest memory hex view).
#include "api/emu_app.h"
#include "app/emu_ui.h"
#include "app/ui.h"
#include <atomic>

enum EmuUiPanel : u8 {
    EMP_MAIN, EMP_REGS, EMP_MEM, EMP_STACK, EMP_BPS, EMP_TRACE, EMP_THREADS, EMP_SNAPS, EMP_CONSOLE, EMP_COUNT
};

constexpr u32 EMU_UI_REGS = 20;        // registers compared for change highlighting (EmuUiState.prev_regs)
constexpr u32 EMU_UI_MEM_PREV = 4096;  // bytes of the memory view remembered for change highlighting

struct EmuUiState {
    bool open[EMP_COUNT];
    bool focus[EMP_COUNT];
    bool placed[EMP_COUNT];
    bool layout_pending;                // place the panels (DockBuilder) before the next frame
    bool migrated;                      // one-time LAYOUT_VERSION < 3 consolidation applied
    u32 dock_id;                        // right-pane dock node hosting the emulator tabs
    // worker (one run at a time over every tab)
    void* worker;                       // HANDLE
    std::atomic<bool> done;
    EmuAppSess* run_sess;
    u8 run_op;
    u64 run_arg;
    TgEvent run_ev;
    bool run_ok;
    // the Emulate popup (also the parameters Restart reuses)
    bool popup_req, popup_open;
    char fn[256], args[512], stubs[512], unhooked[32];
    bool process;                       // run the program in the sandbox instead of one function
    char cmdline[512], stdin_text[1024];
    bool console;
    u64 max_insns;
    char popup_err[300];
    // state before the last run, for change highlighting
    const EmuAppSess* prev_sess;
    u64 prev_regs[EMU_UI_REGS];
    u64 mem_prev_va;
    u32 mem_prev_n;
    u8 mem_prev[EMU_UI_MEM_PREV];
    // memory view
    u64 mem_top, mem_cur;
    char mem_goto[128];
    u32 mem_rows;                       // rows shown in the last frame
    const EmuAppSess* mem_sess;
    // breakpoints panel
    char bp_addr[128];
    int bp_kind, bp_size;
    // snapshots panel
    char snap_name[48];
    char last_event[300];
    // sessions started / runs made elsewhere (palette, an agent on the MCP pipe): show them
    u32 seen_serial;
    u32 seen_runs;
};
extern EmuUiState g_emu_ui;

extern const char* const g_emu_panel_names[EMP_COUNT];
extern const char* const g_emu_reg_names[EMU_UI_REGS];

// The current tab's session (null when none or while a run is in progress).
EmuAppSess* emu_ui_sess();
// A run of `op` on the current tab's session on the worker thread (false when one is running / no session).
bool emu_ui_exec(u8 op, u64 arg);
// Shows a target address: the listing moves there (inside the program), the memory view too when `mem`.
void emu_ui_show(u64 va, bool mem);
void emu_ui_open(u8 panel, bool focus);
bool emu_panel_begin(u8 panel);         // ImGui::Begin of an emulator panel (End is the caller's when true)
void emu_mem_view_draw();
void emu_panels_draw();
// Bytes of the memory view as of the last stop (remembered before each run).
void emu_ui_remember(EmuAppSess* s);
