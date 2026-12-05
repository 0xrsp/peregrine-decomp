#pragma once
// Structured patch history ("pseudo mini-VCS") stored inside Database (.pgdb). Tracks every logical code change
// made against the unmodified source binary (quick patches, assembly edits, hex edits, and C function recompiles
// including payloads in the grown `.pgpatch` / `.pgdata` area and PE ASLR relocations). Changes can be toggled on/off, inspected as diffs,
// re-edited, or reverted individually, and explicitly saved out to the user's chosen patched binary path.
#include "core/vec.h"
#include "export/grow.h"
#include "export/patch.h"

enum PatchChangeKind : u8 {
    PCHG_ASSEMBLE = 0,
    PCHG_NOP = 1,
    PCHG_INVERT = 2,
    PCHG_ALWAYS = 3,
    PCHG_NEVER = 4,
    PCHG_HEX = 5,
    PCHG_CRECOMPILE = 6,
    PCHG_KIND_COUNT = 7,
};

const char* patch_change_kind_name(u8 kind);
const char* patch_change_kind_badge(u8 kind);

struct PatchRelocRec {      // 8 bytes, saved as is in .pgdb
    Rva rva;
    u8 width;               // 4 or 8
    u8 pad[3];
};
static_assert(sizeof(PatchRelocRec) == 8, "file format");

enum PatchChangeFlags : u8 {
    PCF_RW = 1,             // the allocation's bytes from `rw_off` on are writable data (`.pgdata`)
};

struct PatchChange {        // 88 bytes, saved as is in .pgdb
    u32 id;
    u32 rw_off;             // PCF_RW: offset in the allocation where writable data starts (multiple of grow_align)
    u64 time;               // FILETIME (UTC)
    Rva rva;                // target address / function start
    u32 orig_size;          // in-place bytes replaced (or trampoline byte length if grew)
    Rva alloc_rva;          // allocation in the grown area (code if grew, then data), RVA_NONE if none
    u32 alloc_size;         // bytes allocated in the grown area (0 if none)
    u8 kind;                // PatchChangeKind
    u8 enabled;             // 1 = active/staged, 0 = disabled/unstaged
    u8 grew;                // 1 = code placed at alloc_rva with a trampoline at rva
    u8 flags;               // PatchChangeFlags
    u32 title_off;          // NUL-terminated string offset into PatchVcs.blobs
    u32 orig_bytes_off;     // original source-binary bytes at [rva, rva + orig_bytes_len)
    u32 orig_bytes_len;
    u32 new_bytes_off;      // replacement bytes at rva (or trampoline bytes if grew)
    u32 new_bytes_len;
    u32 alloc_bytes_off;    // compiled/relocated payload bytes at alloc_rva (code, zero gap, data)
    u32 alloc_bytes_len;
    u32 src_orig_off;       // NUL-terminated original C text (for PCHG_CRECOMPILE), 0 = none
    u32 src_orig_len;
    u32 src_new_off;        // NUL-terminated edited C or assembly text, 0 = none
    u32 src_new_len;
    u32 reloc_first;        // index into PatchVcs.relocs
    u32 reloc_count;
};
static_assert(sizeof(PatchChange) == 88, "file format");

struct PatchVcsMeta {       // saved in .pgdb TBL_PATCH_META
    Rva grow_base;          // section-aligned RVA where the grown area begins (RVA_NONE if not yet grown)
    u32 grow_cursor;        // next free byte offset inside the grown area
    u32 next_id;
    u32 output_path_off;    // NUL-terminated UTF-8 output path in PatchVcs.blobs (0 = not chosen)
    u32 grow_align;         // alignment of writable runs (0 = 0x1000)
    u32 reserved[3];
};
static_assert(sizeof(PatchVcsMeta) == 32, "file format");

struct PatchChangeInput {
    u8 kind;
    Rva rva;
    Rva alloc_rva;          // RVA_NONE if nothing was allocated in the grown area
    bool grew;
    bool has_rw;            // alloc bytes from rw_off on are writable data
    u32 rw_off;
    const char* title;
    const u8* orig_bytes;
    u32 orig_bytes_len;
    const u8* new_bytes;
    u32 new_bytes_len;
    const u8* alloc_bytes;
    u32 alloc_bytes_len;
    const char* src_orig;   // nullable
    const char* src_new;    // nullable
    const PatchRelocRec* relocs;
    u32 reloc_count;
};

struct PatchVcs {
    Vec<PatchChange> changes;
    Vec<u8> blobs;          // index 0 is always '\0'
    Vec<PatchRelocRec> relocs;
    Rva grow_base;          // RVA_NONE until first grown change
    u32 grow_cursor;        // next aligned offset within the grown area
    u32 grow_align;         // alignment of writable runs (0 = 0x1000)
    u32 next_id;
    char output_path[1024]; // UTF-8 path of the patched output binary ("" = not yet chosen)
    u32 version;            // bumped on every mutation
    bool binary_dirty;      // true when enabled changes differ from last explicit binary write
};

void vcs_init(PatchVcs* v);
void vcs_free(PatchVcs* v);

// Blob accessors (bounds-checked; return "" / nullptr on invalid offsets).
const char* vcs_str(const PatchVcs* v, u32 off);
const u8* vcs_bytes(const PatchVcs* v, u32 off, u32 len);

// Output binary path management.
void vcs_set_output_path(PatchVcs* v, const char* path8);

// True when the change owns bytes in the grown area.
inline bool vcs_has_alloc(const PatchChange& ch) { return ch.alloc_rva != RVA_NONE && ch.alloc_bytes_len > 0; }

// Allocation state for the next change (`grow_base` / `grow_align` fall back to the suggested values until the
// first allocation). `base` is RVA_NONE when growth is unavailable.
GrowCursor vcs_grow_cursor(const PatchVcs* v, Rva suggested_base, u32 suggested_align);

// Allocates `rx_size` code bytes and `rw_size` writable bytes via `grow_place` (initializing `grow_base` /
// `grow_align` on first use) and returns their RVAs (RVA_NONE for an empty part). Returns false (nothing allocated)
// on overflow or when growth is unavailable.
bool vcs_alloc(PatchVcs* v, Rva suggested_base, u32 suggested_align, u32 rx_size, u32 rw_size,
               Rva* rx_rva, Rva* rw_rva);

// Appends a new change (returns its id, or 0 on OOM). If a previous PCHG_CRECOMPILE exists at the same `rva`,
// disables or replaces it cleanly when `replace_same_func` is true.
u32 vcs_add_change(PatchVcs* v, const PatchChangeInput* in, bool replace_same_func = false);

// Finds change index by id, by target rva (latest), or latest PCHG_CRECOMPILE for a function rva (NONE if missing).
u32 vcs_find_id(const PatchVcs* v, u32 id);
u32 vcs_find_at(const PatchVcs* v, Rva rva);
u32 vcs_find_crecompile(const PatchVcs* v, Rva func_rva);

// Enables / disables a single change without deleting it.
bool vcs_set_enabled(PatchVcs* v, u32 id, bool enabled);
// Removes a single change permanently.
bool vcs_remove_change(PatchVcs* v, u32 id);
// Removes all changes covering [rva, rva + len) (for Revert patch). Returns how many were removed.
u32 vcs_remove_range(PatchVcs* v, Rva rva, u32 len);
// Removes all changes and resets growth cursor.
void vcs_revert_all(PatchVcs* v);

// Builds the effective PatchSet (in-place patches + trampolines over the original image), the effective grown
// area (empty if no enabled change allocated in it) with its writable spans, and the active ASLR relocs.
// `orig_img` must hold the UNMODIFIED original image bytes (or caller supplies orig bytes via PatchChange).
bool vcs_build_effective(const PatchVcs* v, const Image* orig_img, PatchSet* out_ps,
                         Rva* out_grow_rva, Vec<u8>* out_grow_sec, Vec<GrowSpan>* out_rw, Vec<GrowReloc>* out_relocs,
                         char* err, u32 err_cap);

// Counts active (enabled) changes and total patched / grown bytes for UI summaries.
void vcs_stats(const PatchVcs* v, u32* active_count, u32* inplace_bytes, u32* grow_bytes);
