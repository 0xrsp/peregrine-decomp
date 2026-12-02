#pragma once
// Export names of addresses in the images mapped in a target (docs/notes/emu-app.md): the nearest exported function
// at or below an address, read from the module's export directory in target memory (works for every DLL a sandboxed
// process mapped, and for a debuggee alike). Every header value is untrusted and bounds-checked.
#include "target/target.h"

// Export of module `module` (t->modules index) at or below `va`: its name ("CreateFileW", "#12" for ordinal-only
// exports) and address. False when the module has no export directory or nothing precedes va.
bool tg_export_at(TgTarget* t, u32 module, u64 va, char* name, u32 cap, u64* sym_va);
