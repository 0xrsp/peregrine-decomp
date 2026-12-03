#pragma once
// Library signatures (DESIGN.md §6.13): recognise statically linked library functions (CRT, STL, libc) in stripped
// binaries by their code. A signature set (.pgsig) is generated from object files / static libraries: per function
// the first 32 bytes as a masked pattern (relocated operand bytes are wildcards), its length, a hash of the whole
// body with the relocated bytes zeroed (stronger than FLIRT's CRC of a prefix), a mnemonic hash, the names it
// references (tie-breaks between identical bodies) and its name (raw + demangled, noreturn / local flags, source
// library). The analysis matches every function start against the sets for the image's format / arch.
//
// .pgsig layout (little-endian POD, every offset / count validated on open, so a damaged file is refused rather
// than trusted): SigHeader, then SigFunc[] sorted by (key, length descending) with wildcard-headed functions last,
// u32 fixups (offset << 5 | pcrel << 4 | width), SigRef[], and a NUL-terminated string pool.
#include "core/file.h"
#include "fmt/image.h"

constexpr u32 SIG_PATTERN = 32;                 // bytes in the masked prefix pattern
constexpr u32 SIG_MAX_HASHED = 64 * 1024;       // longer bodies are hashed over their first 64 KiB
constexpr u32 SIG_VERSION = 1;

enum SigFamily : u8 { SIGF_NONE, SIGF_COFF, SIGF_ELF, SIGF_MACHO };   // object family = binary format family

enum SigFuncFlags : u16 {
    SF_NORETURN = 1,            // never returns (exit, abort, _invoke_watson, ...)
    SF_LOCAL = 2,               // static / local symbol in its object
    SF_AMBIGUOUS = 4,           // other functions with the same body and different names follow (tie-break by refs)
    SF_WILD_HEAD = 8,           // one of the first 4 bytes is a wildcard: not in the key index
};

struct SigHeader {              // 96 bytes
    char magic[8];              // "PGSIG\r\n\x1A"
    u32 version;
    u32 header_size;
    u8 arch;                    // Arch
    u8 family;                  // SigFamily
    u16 flags;
    u32 func_count, funcs_off;
    u32 fix_count, fixes_off;
    u32 ref_count, refs_off;
    u32 str_size, str_off;
    u32 name;                   // set name (string offset)
    u32 source_count;           // object files that went into the set
    u32 dropped;                // functions dropped at generation (collisions without a tie-break, too short)
    u32 head_end;               // funcs[0 .. head_end) have a fixed 4-byte key; the rest are SF_WILD_HEAD
    u32 total_size;             // file size
    u32 crc;                    // CRC-32 of everything after the header
    u32 reserved[5];
};
static_assert(sizeof(SigHeader) == 96, "SigHeader is an on-disk record");

struct SigFunc {                // 88 bytes
    u8 pat[SIG_PATTERN];        // first min(len, 32) bytes; wildcard bytes are 0
    u32 mask;                   // bit i: pat[i] must match
    u32 key;                    // first 4 bytes (little-endian), 0 for SF_WILD_HEAD
    u32 len;                    // function length in bytes
    u32 mnem_hash;              // hash of the mnemonic sequence (fuzzy comparisons, tools)
    u64 hash;                   // hash64 of the first min(len, SIG_MAX_HASHED) bytes with relocated bytes zeroed
    u32 name;                   // raw (mangled) name
    u32 display;                // demangled short name
    u32 lib;                    // library / object it came from
    u32 first_fix;
    u32 first_ref;
    u16 fix_count;
    u16 ref_count;
    u16 flags;                  // SigFuncFlags
    u16 reserved;
    u32 reserved2;
};
static_assert(sizeof(SigFunc) == 88, "SigFunc is an on-disk record");

struct SigRef {                 // a relocated operand of a function that refers to a named symbol
    u32 offset;                 // field offset in the function
    u32 name;                   // display name of the target (string offset)
};

inline u32 sig_fix_offset(u32 fix) { return fix >> 5; }
inline u32 sig_fix_width(u32 fix) { return fix & 15; }
inline bool sig_fix_pcrel(u32 fix) { return (fix >> 4) & 1; }
inline u32 sig_fix_make(u32 offset, u32 width, bool pcrel) { return offset << 5 | (pcrel ? 16u : 0u) | width; }

// Prefix index over all signatures: grouped by which of their first 12 bytes pattern_ok checks (the mask clipped
// to the length), each group sorted by those bytes, so a lookup visits only signatures whose fixed prefix bytes
// equal the code's. Built at open; matching visits the survivors in index order, as the linear scan did.
constexpr u32 SIG_PREFIX = 12;
struct SigPrefixEntry {
    u64 lo;                     // masked bytes 0..7
    u32 hi;                     // masked bytes 8..11
    u32 func;                   // index into funcs
};
struct SigPrefixGroup {
    u64 mask_lo;                // 0xFF per checked byte 0..7
    u32 mask_hi;                // 0xFF per checked byte 8..11
    u32 first, count;           // entries in SigSet.prefix
    u64* filter;                // larger groups: 64 Ki-bit membership filter over the masked bytes (null: none)
};
inline u32 sig_prefix_slot(u64 lo, u32 hi) {
    const u64 h = (lo ^ ((u64)hi << 29) ^ (lo >> 31)) * 0x9E3779B97F4A7C15ull;
    return (u32)(h >> 48);
}

// An opened set (read-only; points into the mapped file or a caller's buffer).
struct SigSet {
    const u8* data; u64 size;
    const SigHeader* hdr;
    const SigFunc* funcs; u32 func_count, head_end;
    const u32* fixes; u32 fix_count;
    const SigRef* refs; u32 ref_count;
    const char* str; u32 str_size;
    MappedFile file;            // when opened from a file
    SigPrefixEntry* prefix;     // built at open (malloc), freed by sig_close; null: linear matching
    SigPrefixGroup* prefix_groups;
    u32 prefix_group_count;
};

// Validates and opens a set (every table bound; the checksum is left to sig_verify, opening stays cheap). `data`
// must stay valid while the set is used.
bool sig_open_memory(SigSet* s, const u8* data, u64 size, char* err, u32 err_cap);
bool sig_open_file(SigSet* s, const char* path, char* err, u32 err_cap);    // UTF-8 path
void sig_close(SigSet* s);
bool sig_verify(const SigSet* s);       // CRC-32 of the file matches the header (corruption, not safety: see above)
inline const char* sig_str(const SigSet* s, u32 off) { return off < s->str_size ? s->str + off : ""; }
u8 sig_family_of(Format f);

// ---- generation ----

struct SigBuildStats {
    u32 sources;                // object files read
    u32 skipped_sources;        // other arch / format, import members, unreadable
    u32 functions;              // function symbols seen
    u32 too_short;
    u32 duplicates;             // same body and name as another function (kept once)
    u32 ambiguous;              // kept in SF_AMBIGUOUS groups
    u32 dropped_collisions;     // same body, different names, no refs to tell them apart
    u32 written;
};

struct SigBuilder;
SigBuilder* sigb_create(const char* set_name);
void sigb_destroy(SigBuilder* b);
// Adds an object file, static library / archive, or every .obj / .o / .lib / .a file in a directory (recursive).
// The first object fixes the set's arch and family; objects of another arch / family are skipped (counted).
bool sigb_add_path(SigBuilder* b, const char* path, char* err, u32 err_cap);
bool sigb_add_buffer(SigBuilder* b, const u8* data, u64 size, const char* source_name, char* err, u32 err_cap);
// Resolves collisions and serializes the set. The blob is malloc'ed (free with free()).
bool sigb_finish(SigBuilder* b, u8** blob, u64* size, SigBuildStats* stats, char* err, u32 err_cap);
bool sigb_write(SigBuilder* b, const char* out_path, SigBuildStats* stats, char* err, u32 err_cap);

// ---- matching ----

struct SigHit {
    Rva rva;
    u32 len;
    const char* name;           // raw name (points into the set: sets stay loaded for the process lifetime)
    const char* display;        // demangled short name
    const char* lib;
    u16 flags;                  // SigFuncFlags
};

// Name of an address in the binary being matched (display form), or null: used to compare signature refs.
typedef const char* (*SigNameFn)(void* user, Rva rva);

// Matches the function starting at `rva` (`func_end` = analysed end or RVA_NONE) against the sets. Picks the
// longest matching signature; identical bodies with different names are told apart by their refs through
// `name_at` (may be null). False when nothing (or nothing unambiguous) matches; *ambiguous (optional) then tells
// whether several names matched (worth retrying once more names are known).
bool sig_match(const SigSet* const* sets, u32 set_count, const Image* img, Rva rva, Rva func_end, SigNameFn name_at,
               void* user, SigHit* out, bool* ambiguous = nullptr);

// Process-wide cache of opened sets (never unloaded, safe from any thread).
const SigSet* sig_cache_open(const char* path, char* err, u32 err_cap);
const SigSet* sig_cache_open_embedded(const char* res_name, char* err, u32 err_cap);
// The bundled sets (data/sigs/*.pgsig next to the executable, the repository's data/sigs, or embedded RT_RCDATA
// resources when running standalone; PEREGRINE_SIGS overrides the directory) for an arch and family.
u32 sig_default_sets(Arch arch, u8 family, const SigSet** out, u32 max);
const char* sig_default_dir();          // the directory in use, "" when none was found
