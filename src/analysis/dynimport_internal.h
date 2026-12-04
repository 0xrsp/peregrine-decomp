#pragma once
// Between the dynimports pass (dynimports.cpp), export followers (dynhash.cpp), syscalls (syscalls.cpp),
// and emulator-assisted dynamic import resolution (dynemu.cpp).
#include "analysis/dynimport.h"
#include "core/vec.h"

// The result of the call at instruction `call` followed forwards through registers, stack slots and globals: the
// first indirect call / jump through it (`use`) and the first global it is stored in (`slot`), RVA_NONE when none.
void dyn_follow_result(const Analysis* a, u32 call, Rva* use, Rva* slot);
// Where the export of a hash lookup goes: from the path taken when the hash constant at `site` (a compare, or a
// constant compared later / passed to the lookup) matches, the first indirect call through the export's address
// (`use`) and the first global it is stored in (`slot`), also through returns to the callers. RVA_NONE when unknown.
void dyn_hash_use(const Analysis* a, Rva site, Rva* use, Rva* slot);
// The constant moved / pushed at `site` reaches a compare followed by a conditional jump (match_start of dyn_hash_use).
bool dyn_hash_compared(const Analysis* a, Rva site);

// Name of a Windows NT system call number from the local System32 ntdll.dll + win32u.dll map, or null.
const char* an_nt_syscall_name(u32 ssn);

// ---- emulator-assisted resolution (dynemu.cpp) ----

struct DynEmuHashProbe {
    Rva site;                   // hash constant site
    Rva use;                    // indirect call site if known, else RVA_NONE
    Rva slot;                   // global slot if known, else RVA_NONE
    u64 value;                  // hash constant
    u32 func;                   // containing function
    u32 call_insn;              // call to resolver, or NONE for inline walker
    Rva callee;                 // resolver function start RVA, or RVA_NONE
    u64 args[4];                // static constant arguments at call_insn
    u8 argc;                    // count of captured static arguments (0..4)
    bool wide;                  // 64-bit hash constant
    bool call_is_use;
};

struct DynEmuStrProbe {
    Rva site;                   // call instruction RVA
    u32 func;                   // containing function
    u32 call_insn;              // instruction index
    const char* lib;            // statically known library (for GetProcAddress), or nullptr
    u8 kind;                    // 0 = proc (GetProcAddress / dlsym), 1 = module (LoadLibrary / GetModuleHandle)
    u8 name_arg;                // argument index holding the string pointer
    bool wide;                  // UTF-16LE
};

struct DynEmuCtx {
    Analysis* a;
    const DynEmuHashProbe* hash_probes;
    u32 hash_probe_count;
    const DynEmuStrProbe* str_probes;
    u32 str_probe_count;
    bool has_walker;            // binary has a PEB/export walker
    Vec<DynImport>* out;        // existing records updated in-place or new records appended
};

// Emulator-assisted resolution (x64 only; cleanly no-ops on x86 / non-x64).
void dyn_emu_resolve(DynEmuCtx* ctx);
