#pragma once
// Emulator in the GUI (DESIGN.md §6.18 step 5): debugger-style panels over the current file
// tab's emulator session (api/emu_app.h: the same session the emu_* commands and MCP agents on the GUI's pipe use).
// Runs go to a worker thread; the panels read the session only while no run is in progress. When a run stops, the
// active listing (and the graph, which follows it) moves to pc rebased to the program; the listing and the graph
// mark pc, breakpoints and the instructions the runs executed (coverage from the emulator's block cache).
#include "core/types.h"

struct Session;
struct ImDrawList;

void emu_ui_draw();                     // panels + the Emulate popup (every frame)
void emu_ui_menu();                     // the Emulator menu of the main menu bar
bool emu_ui_command(u8 cmd);            // CMD_EMU_* (hotkeys.h); false for other commands
bool emu_ui_poll();                     // between frames: adopts a finished run (true: redraw)
bool emu_ui_running();                  // a run is in progress (the shell keeps rendering)
void emu_ui_doc_closing(Session* s);    // before a tab's session is destroyed: stops a run, closes the emulator
void emu_ui_layout_reset();             // after the main dock space is rebuilt: re-dock open emulator panels
void emu_ui_shutdown();
const char* emu_ui_state();             // dev: one line for the --state-out script

// Listing / graph overlay of the current file tab: marks of an instruction, drawn in its row.
enum EmuMark : u8 { EMU_MARK_PC = 1, EMU_MARK_BP = 2, EMU_MARK_COVERED = 4, EMU_MARK_BP_OFF = 8 };
u8 emu_ui_mark(Rva rva);
// Row backgrounds / gutter for `marks`: [x0, x1) x [y, y + h).
void emu_ui_draw_marks(ImDrawList* dl, f32 x0, f32 y, f32 x1, f32 h, u8 marks);
