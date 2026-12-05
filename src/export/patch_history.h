#pragma once
// Patch history operations shared by the GUI (Edit function panel, Changes panel, Export) and the command table
// (recompile_function, change, export_patched), so the two can't drift: the original bytes under every patch, the
// patched output file (byte patches + patch history + grown area) and recording a C recompile as a change.
#include "db/db.h"
#include "export/crecompile.h"
#include "export/grow.h"

// Bytes of the unmodified input at [rva, rva + len): the image bytes with the UT_PATCH byte patches undone
// (db_patch_original) and the patch history changes undone (the original bytes each change stores; also for
// disabled ones, so an image not yet synced with the history reads right). False outside the image.
bool patch_original_bytes(const Database* db, const Image* img, Rva rva, u8* out, u32 len);

// Where the next allocation in the grown area goes: the patch history's cursor, or the area this binary would get
// (`suggested` / `align` receive grow_section_rva / grow_align; base RVA_NONE when growth is unavailable).
GrowCursor patch_grow_cursor(const Program* prog, const Database* db, Rva* suggested, u32* align);

struct PatchedExportStats {
    u32 bytes;              // patched in-place bytes (byte patches + enabled changes, overlaps counted once)
    u32 runs;               // contiguous runs of them
    u32 changes;            // enabled patch history changes
    u32 grow_bytes;         // size of the grown area (.pgpatch / .pgdata), 0 = none
    u32 relocs;             // PE base relocations added for it
};

// Writes the input file with every edit applied: UT_PATCH byte patches, then the enabled patch history changes
// (in-place bytes and trampolines win over byte patches at the same address), the grown area and its PE ASLR
// relocations; PE checksum updated. `prog` may hold any of these edits already (the image is only used for its
// layout). `stats` may be null.
bool patch_export_binary(const Database* db, const Program* prog, const wchar_t* path, PatchedExportStats* stats,
                         char* err, u32 err_cap, char* warn, u32 warn_cap);

// True when `func_idx` can be recompiled from C: x86 / x64 PE or ELF code (binary growth supported), not bytecode.
bool recompile_supported(const Program* prog, const Analysis* a, u32 func_idx);

// Records a successful recompile (`res` from recompile_function with patch_grow_cursor's cursor) as a
// PCHG_CRECOMPILE change titled "Recompile <func_name>", replacing (disabling) the function's earlier ones:
// original bytes, the grown-area allocation (code if it moved, then writable data), relocations, the original and
// edited C. Marks the database dirty. Returns the change id, 0 with `err` on failure.
u32 recompile_commit(Database* db, const Program* prog, const RecompileResult* res, const char* func_name,
                     const char* src_orig, const char* src_new, char* err, u32 err_cap);
