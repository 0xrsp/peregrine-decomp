#pragma once
// Pseudo mini-VCS panel ("Changes", PANEL_CHANGES): displays all logical code changes made against the unmodified
// source binary, lets the user toggle individual changes on/off, inspect hex/disassembly/C-source diffs, re-edit C
// functions, revert individual or all changes, change the target `.patched.exe` path, and explicitly save.

void changes_view_draw();
