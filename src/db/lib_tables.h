#pragma once
// Run-time import tables (analysis/dynimport.h DI_TABLE) that the DLLs next to a program hand out: engine2.dll calls
// tier0's Plat_LoadSDL and uses the table of SDL functions it returns. Works without a project: the DLL an import comes
// from is looked for in the program's folder only, and analysed once per process (without debug info) when it has a
// table-filling function at all. Any thread.
#include "analysis/program.h"

// Name of the function pointer at byte offset `off` of the table that the function imported at `slot` returns.
bool lib_table_member(const Program* p, Rva slot, u32 off, char* name, u32 cap);
