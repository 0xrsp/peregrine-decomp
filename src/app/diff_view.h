#pragma once
// Diff window (DESIGN.md §6.17, M12): matched / unmatched function tables and a side-by-side instruction diff of the
// selected match. The caller owns the DiffResult (and both analyses) and keeps them alive while the window shows.
#include "diff/diff.h"

struct ImFont;

// One frame of the "Diff" window. `open` (may be null) gets the window's close button. `mono` is the listing font.
// Selection and the cached block diff live in the view; a different `r` resets them.
void diff_view_draw(const DiffResult* r, ImFont* mono, bool* open);
// True once after a match row was clicked: *match = its index (the GUI navigates to function A).
bool diff_view_take_click(u32* match);
// True once after "Port annotations from B" was clicked; *overwrite = the checkbox next to it. The caller ports with
// diff_port_db(r, /*from_b*/ true, B's database, the session's database, /*apply*/ true, overwrite, SRC_GUI, &port)
// (diff/port_db.h; B's database: db_load of <B>.pgdb) and reports back with diff_view_set_port_result.
bool diff_view_take_port(bool* overwrite);
void diff_view_set_port_result(const char* text);      // shown next to the button
// Forgets the selection and cached block diff (before the caller frees a DiffResult).
void diff_view_reset();
