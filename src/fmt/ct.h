#pragma once
// Container plumbing for wrappers / installers / packers (docs/MANAGED.md §2.2, §2.10), on top of fmt/container.h:
//
//  - Registration: a format adds its container kind from its own file with CT_REGISTER (a CtFormatDesc row). Whole-
//    file containers set `detect`; payloads inside a native program (PE / ELF / Mach-O overlay, RCDATA resource,
//    named section, trailer) set `probe`, which gets a CtProbeIn and returns the payload bytes (CtSpan). `list`
//    then gets exactly those bytes. Rows are consulted in ContainerKind order (deterministic).
//  - Nesting: member paths use '!' between levels ("a.xapk!base.apk!classes.dex"), depth <= CT_MAX_DEPTH.
//  - Decompression budget: one per opened file, shared by every level (ratio + absolute cap, default 4 GiB).
//    container_extract charges it; decoders inside `list` call ct_budget_cap / ct_budget_charge themselves.
//  - Paths from containers are sanitized before they touch the file system (ct_sanitize_path).
#include "fmt/container.h"

struct Arena;
struct PeExtra;

constexpr u32 CT_MAX_DEPTH = 8;

// ---- payload probing in native programs ----

enum CtWhere : u8 {
    CTW_FILE = 1,               // the whole buffer (detect)
    CTW_OVERLAY = 2,            // bytes after the image's file data
    CTW_RESOURCE = 4,           // PE resource (RCDATA by name / id)
    CTW_SECTION = 8,            // named section (PE / ELF / Mach-O)
    CTW_TRAILER = 16,           // signature at the end of the file
};

struct CtProbeIn {
    const u8* file; u64 size;   // the whole file
    const Image* img;           // its native image (PE / ELF / Mach-O)
    u64 overlay_off;            // first byte after the image's file data (== size when there is no overlay)
    Arena* arena;               // scratch for the helpers below
    PeExtra* pe;                // parsed on first use by ct_find_resource
};

struct CtSpan {
    const u8* data; u64 size;   // the payload (what `list` gets)
    char version[48];           // optional: version text for the Summary line
};

// Overlay bytes (false when there are none).
bool ct_overlay(const CtProbeIn* in, const u8** data, u64* size);
// PE resource by type (id, or name when type_name is set) and name (id, or name when `name` is set; both null / 0 =
// the first of that type). Data points into the image.
bool ct_find_resource(CtProbeIn* in, u32 type_id, const char* type_name, u32 name_id, const char* name, const u8** data,
                      u64* size);
// File bytes of a section / segment by name (PE section, ELF section, Mach-O "__SEG,__sect" or segment name).
bool ct_find_section(const CtProbeIn* in, const char* name, const u8** data, u64* size);
// Effective end of a PE file before any trailing Authenticode certificate table (returns `size` if none at EOF).
u64 ct_pe_signed_end(const u8* file, u64 size);

struct CtFormatDesc {
    u8 kind;                    // ContainerKind
    const char* name;           // "PyInstaller"
    u8 where;                   // CtWhere bits (documentation + which callers consult it)
    bool generic;               // a fallback (zip in an overlay): dropped when a specific row claims an overlapping span
    // Whole buffer is this container (CTW_FILE). Must be strict: it runs on every opened file.
    bool (*detect)(const u8* d, u64 n);
    // Payload inside a native program: fills out->data / size. Null for whole-file-only kinds.
    bool (*probe)(CtProbeIn* in, CtSpan* out);
    bool (*list)(const u8* d, u64 n, Arena* arena, ContainerList* out, char* err, u32 err_cap);
    // Null = the entries' `data` pointers (set by list) are returned as they are.
    bool (*extract)(const ContainerList* list, u32 index, Arena* arena, u64 cap, const u8** out, u64* out_size,
                    char* err, u32 err_cap);
};

struct CtReg {
    const CtFormatDesc* desc;
    CtReg* next;
};
void ct_register(CtReg* r);
struct CtAutoReg {
    CtAutoReg(CtReg* r) { ct_register(r); }
};
#define CT_REGISTER(desc)                                    \
    static CtReg desc##_ct_reg = { &desc, nullptr };         \
    static CtAutoReg desc##_ct_auto(&desc##_ct_reg)

// Registered rows (built-in zip / UEFI / option ROM / ar / fat first), in ContainerKind order.
u32 ct_format_count();
const CtFormatDesc* ct_format_at(u32 i);
const CtFormatDesc* ct_format_of(u8 kind);

// Every payload of a native program (probe rows), listed into `arena`. Returns the count (at most `cap`).
// `img` is the program's image (null: loaded here from the bytes when they are a PE / ELF / Mach-O).
u32 ct_probe_payloads(const u8* file, u64 size, const Image* img, Arena* arena, ContainerList* out, u32 cap);
// The containers of a buffer: the whole-file container, else the payloads of a native program. Returns the count.
u32 ct_lists_of(const u8* data, u64 size, Arena* arena, ContainerList* out, u32 cap);

// ---- nesting ----

// Bytes of a member path ("a!b!c": '!' between levels; each level: exact path, "#index", file name ...). Searches
// every container of each level (whole file or payloads); the whole remaining path is tried before splitting at '!'.
// Installs a budget when none is active; depth capped at CT_MAX_DEPTH.
bool ct_open_member(const u8* data, u64 size, const char* path, Arena* arena, const u8** out, u64* out_size, char* err,
                    u32 err_cap);
// Lists the container reached by a member path (null / "" = the file itself): the lists of that level.
u32 ct_lists_at(const u8* data, u64 size, const char* path, Arena* arena, ContainerList* out, u32 cap, char* err,
                u32 err_cap);
// Finds `member` (one level, no '!') in several lists: list index + entry index, false if none matches.
bool ct_find_in(const ContainerList* lists, u32 count, const char* member, u32* list, u32* entry);

// ---- decompression budget ----

struct CtBudget {
    u64 used;                   // unpacked bytes produced so far
    u64 cap;                    // absolute cap (CT_BUDGET_DEFAULT)
    u32 ratio;                  // max unpacked : packed per member once it is larger than CT_RATIO_FLOOR
    bool exceeded;
};
constexpr u64 CT_BUDGET_DEFAULT = 4 * GiB;
constexpr u32 CT_RATIO_DEFAULT = 1100;              // deflate tops out near 1032:1; bombs nest or use LZMA / bzip2
constexpr u64 CT_RATIO_FLOOR = 64 * MiB;
// Makes `b` the thread's current budget unless one is active (nested opens share the outer one). Returns true when
// it was installed (then call ct_budget_end).
bool ct_budget_begin(CtBudget* b);
void ct_budget_end(CtBudget* b);
// Bytes a decoder may still produce (min of `want` and what is left).
u64 ct_budget_cap(u64 want);
// Charges `unpacked` bytes decoded from `packed` input; false (and the budget marked exceeded) when the absolute cap or
// the ratio is exceeded.
bool ct_budget_charge(u64 unpacked, u64 packed);
const CtBudget* ct_budget_current();

// ---- paths ----

// A container path made safe as a relative path below an output directory: '\' -> '/', no empty / "." / ".."
// components, no drive letters or absolute paths, ':' (alternate data streams) and other characters invalid in
// Windows names replaced with '_', trailing dots / spaces trimmed, device names (CON, NUL, COM1, LPT1 ...)
// prefixed with '_', components capped at 200 bytes. False when nothing usable is left.
bool ct_sanitize_path(const char* in, char* out, u32 cap);

// "PyInstaller 6.x (Python 3.12), 214 members" (kind name, version, member count).
void ct_describe(const ContainerList* l, char* buf, u32 cap);
