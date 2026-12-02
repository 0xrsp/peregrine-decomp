#pragma once
// Helpers shared by the bytecode CFG / lifting tests (test_vl_*.cpp, docs/notes/mg-t4.md): load a fixture into a
// program + analysis, find a function by name.
#include "test.h"
#include "analysis/program.h"

struct VlLoaded {
    Program p;
    Analysis a;
    u8* file;
    bool ok, analysed;
};

// Loads `path` (null-safe: a missing file is one failed check). False when it did not load / analyse.
bool vl_load(VlLoaded* l, const char* path, const char* name);
void vl_unload(VlLoaded* l);
// Analysis function whose name is `name` (exact), else the first whose name starts with `name`; NONE.
u32 vl_func(const Analysis* a, const char* name);
// Runs one CLI command line on the file at `path` (database / types as the CLI has them; nothing is written).
// Returns the text output (malloc'd, free() it), null when the file does not open; `ok` = the command succeeded.
char* vl_cmd(const char* path, const char* line, bool* ok);
