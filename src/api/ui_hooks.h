#pragma once
// Front-end hooks of a command context (CmdCtx.ui, DESIGN.md §6.9): what the user is looking at and how to move it,
// for the gui_* commands and open_binary in the GUI (cmds_gui.cpp, cmds_program.cpp). Plain function pointers over
// `user`; the GUI fills them in (app/gui_hooks.cpp) and they run on its UI thread, like every command there. Null in
// the CLI and the MCP stdio server. Rvas are the active tab's (the program of the context the command runs with).
#include "api/api.h"

enum CmdUiPanel : u8 { CUP_LISTING, CUP_DECOMPILER, CUP_GRAPH, CUP_HEX, CUP_COUNT };

enum CmdUiTabState : u8 {
    CUT_CLOSED,             // the file went away (a reload failed)
    CUT_ANALYSING,          // no analysis yet: commands on it fail until the first one is ready
    CUT_PREVIEW,            // a partial analysis while the full one runs
    CUT_READY,
};

struct CmdUiTab {
    char name[260];         // tab label
    char path[1024];        // the file (UTF-8)
    char member[512];       // container member, "" = none
    bool active;
    bool busy;              // the analysis worker runs (first analysis or a re-analysis after edits)
    u8 state;               // CmdUiTabState
};

struct CmdUiView {          // the active tab's view
    char focus[64];         // panel focused during the last frame ("Listing", "Decompiler", "Hex", ...), "" = none
    Rva cursor;             // the active listing's cursor
    u32 listing;            // that listing instance (0 = "Listing", 1 = "Listing 2", ...)
    bool c_mode;            // it shows decompiled C
    u32 back, fwd;          // its navigation history depth
    Rva sel_lo, sel_hi;     // its selection [lo, hi) (disassembly mode), RVA_NONE = none
    bool decomp;            // the Decompiler panel is open and shows a function:
    Rva decomp_func;        //   its start
    i32 decomp_line;        //   cursor line (0-based), -1 = none
    Rva decomp_rva;         //   the line's code address, RVA_NONE = none
    char decomp_text[256];  //   the line as shown
};

struct CmdUi {
    void* user;
    u32 (*tab_count)(void* user);
    bool (*tab_info)(void* user, u32 index, CmdUiTab* out);
    bool (*view)(void* user, CmdUiView* out);           // false: no tab is open
    // Jumps the active listing to `rva` (onto its Back history, so the user's Alt+Left returns) and brings `panel`
    // (CmdUiPanel) to the front once the next frame draws.
    bool (*navigate)(void* user, Rva rva, u8 panel, char* err, u32 err_cap);
    bool (*select_tab)(void* user, u32 index);
    // Opens a file (binary, .pgdb, .pgproj) in a new tab, or switches to its tab when it is open (*already_open).
    // `opts` may be null. The analysis starts on the GUI's worker thread: the new tab is the active one from the next
    // command on, and commands on it fail until its first analysis is ready.
    bool (*open_file)(void* user, const char* path, const LoadOptions* opts, bool* already_open, char* err, u32 err_cap);
};

const char* cmd_ui_panel_name(u8 panel);                // "listing", "decompiler", "graph", "hex"
const char* cmd_ui_tab_state_name(u8 state);            // "closed", "analysing", "preview", "ready"
// open_binary with ctx->ui set (and a context that doesn't own its program): the file opens in a visible tab through
// ui->open_file instead of replacing the context's program (cmds_gui.cpp).
bool gui_open_binary(CmdCtx* ctx, const CmdArgs* args, CmdOut* o);
