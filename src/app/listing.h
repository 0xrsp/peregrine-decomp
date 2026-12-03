#pragma once
// Listing line model (DESIGN.md §6.7). The listing shows every byte of every segment as *items* — instructions,
// strings, pointers, import slots, byte runs (`db` lines, `dup` runs, `dup(?)` for uninitialized memory) — and
// header lines in front of them: segment headers, function separators, labels (sub_ / loc_ / names) and their
// xrefs. No ImGui in here (the tests compile it).
//
// LsLine index: the address space is cut into chunks of ~LISTING_CHUNK_LINES lines (chunk = rva -> first line),
// built once per analysis generation on the worker thread. The lines of a chunk are generated on demand into a
// small cache (item generation is deterministic from any item start), so a lookup — line -> item, address ->
// line — costs two binary searches plus at most one chunk walk, for any binary size.
//
// The same walk fills the overview bins (byte class + entropy per bin over all segments) and per-segment entropy.
//
// User edits (db/db.h): with ListingIndex.db set, user names add labels, pre / function comments add comment lines,
// data defines become `db` / `dw` / `dd` / `dq` items, and names come from the database. The worker builds without
// the database (in pieces, on jobs); the UI thread then calls listing_recount whenever db->version changed: it walks
// again only the build's chunks that hold an address the database adds lines at (names, comments, defines, applied
// and debug-info types, expanded items) and keeps the others.
#include "analysis/analysis.h"
#include "db/db.h"
#include <atomic>

enum ListingLineKind : u8 {
    LK_SEGMENT,             // "; segment .text ..." (first item of a segment)
    LK_BLANK,
    LK_RULE,                // function separator (drawn as a rule)
    LK_LABEL,               // "sub_xxx:" — the item's name
    LK_XREF,                // one reference to the item (LsLine.sub = index among the item's xrefs)
    LK_XREF_MORE,           // "; ... N more"
    LK_COMMENT,             // a user comment line above the item (sub: line index, | 0x80 = function comment)
    // Item lines: one per item, the line a cursor sits on.
    LK_INSN, LK_STRING, LK_PTR, LK_IMPORT, LK_BYTES, LK_DUP, LK_UNINIT,
    LK_DATA,                // user-defined data (sub: element size 1 / 2 / 4 / 8)
    LK_TYPED,               // data with an applied type (db_type_at): one line, its fields follow when expanded
    LK_FIELD,               // a field of the typed item above (LsLine.field = db_data_lines index), not an item line
    LK_OVERLAP,             // `~` an instruction of an overlapping stream inside the one above (LsLine.field = index
                            // among an_overlaps_in of the item), not an item line
    LK_COUNT
};
inline bool lk_is_item(u8 kind) { return kind >= LK_INSN && kind != LK_FIELD && kind != LK_OVERLAP; }

struct LsLine {
    Rva rva;                // the item's start
    u32 size;               // the item's size in bytes
    u8 kind;                // ListingLineKind
    u8 sub;                 // LK_XREF: xref index; LK_COMMENT: line; LK_DATA: element size; others 0
    u16 field;              // LK_FIELD: index into the item's db_data_lines; LK_OVERLAP: overlap index
};

struct ListingRange {       // one segment's bytes, clipped to the image; sorted, never overlapping
    Rva start, end;
    Rva init_end;           // bytes from here on are not backed by the file (shown as dup(?))
    u32 seg;                // index into Image.segs
};

struct ListingChunk {
    Rva start;              // first item
    u32 first_line;
    u32 line_count;
    u32 range;
    u32 items;
};

constexpr u32 LISTING_CHUNK_LINES = 256;
constexpr u32 LISTING_FIELD_LINES = 200;          // fields shown of an expanded typed item
constexpr u32 LISTING_OVERLAP_LINES = 8;           // overlapping instructions shown under one instruction
constexpr u32 LISTING_ITEM_MAX_LINES = 24 + LISTING_FIELD_LINES + LISTING_OVERLAP_LINES;
constexpr u32 LISTING_COMMENT_LINES = 4;        // lines shown of a multi-line pre / function comment
constexpr u32 LISTING_CHUNK_MAX = LISTING_CHUNK_LINES + LISTING_ITEM_MAX_LINES;
constexpr u32 LISTING_CACHE = 16;
constexpr u32 LISTING_XREF_LINES = 3;           // xref lines under a label before "... N more"
constexpr u32 OV_BINS_MAX = 4096;

enum ByteClass : u8 { BC_UNEXPLORED, BC_CODE, BC_DATA, BC_STRING, BC_UNINIT, BC_COUNT };
struct OvBin {
    u8 cls;                 // dominant ByteClass
    u8 entropy;             // 0..255 = 0..1 of the maximum for the bin's size
};

struct ListingCacheEntry {
    u32 chunk;              // NONE = empty
    u32 stamp;
    LsLine lines[LISTING_CHUNK_MAX];
};

struct LsFuncLines {        // a function's lines: its header lines, its start's item line, the end (exclusive)
    u32 head, item, end;    // item NONE: the start is not an item start (inside data or another item)
};

struct ListingIndex {
    const Analysis* an;
    const Database* db;     // user edits (UI thread), null while building on the worker
    const Vec<Rva>* expanded;   // typed items whose fields are shown (UI state), may be null
    u32 db_version;         // db->version the chunks were counted with
    Arena arena;
    ListingRange* ranges; u32 range_count;
    ListingChunk* chunks; u32 chunk_count;      // malloc'd (recounts replace it)
    ListingChunk* base_chunks; u32 base_count;  // the build's (no database): recounts start from them
    u32* base_map;          // base chunk -> its index in `chunks` when the last recount kept it as is, else NONE
    LsFuncLines* func_lines;    // per function, in the base chunks' lines (end NONE: the last line)
    u32 line_count;
    u32 ptr_size;
    u32 addr_digits;        // 8 or 16 hex digits for addresses
    u64* range_offset;      // range_count + 1 prefix sums of range sizes: the overview's axis
    u64 byte_count;
    OvBin* bins; u32 bin_count; u32 bin_bytes;
    f32* seg_entropy;       // per Image segment, bits per byte over its file bytes; < 0 when it has none
    u32 item_count;
    u32 class_bytes[BC_COUNT];
    // UI-thread cache of generated chunk lines (the rest is immutable after listing_build).
    ListingCacheEntry* cache;
    u32 stamp;
};

// Builds the index for analysis `a`. False when cancelled or out of memory (the index is then freed).
bool listing_build(ListingIndex* ix, const Analysis* a, const std::atomic<bool>* cancel);
void listing_free(ListingIndex* ix);
// Re-counts the lines with ix->db (after user edits); keeps the overview data. False when out of memory. `full`
// walks every chunk again (tests: the reference for the partial recount).
bool listing_recount(ListingIndex* ix, bool full = false);

const LsLine* listing_line(ListingIndex* ix, u32 line);      // null past the end
// Generates all lines of chunk `c` into `out` (room for LISTING_CHUNK_MAX); thread-safe when `ix` is immutable.
u32 listing_chunk_fill(const ListingIndex* ix, u32 c, LsLine* out);
// Item line of the item containing `rva` (or the next item when rva is outside every segment); NONE if empty.
u32 listing_line_of(ListingIndex* ix, Rva rva);
// Item line at or after (dir > 0) / at or before (dir < 0) `line`; NONE if none.
u32 listing_item_line(ListingIndex* ix, u32 line, int dir);
// The item containing `rva`: its start and size; false outside every segment.
bool listing_item_at(ListingIndex* ix, Rva rva, Rva* start, u32* size);
// First header line (segment, rule, label, xrefs, comments) of the item at `item_line`.
u32 listing_header_start(ListingIndex* ix, u32 item_line);
// Lines of function `f` (Analysis.funcs): from its header lines to the next function's (or its end). Taken from the
// build's spans where the recount kept their chunks, looked up otherwise (`lookup`: always; tests). False (item
// NONE) when its start is not an item start.
bool listing_func_lines(ListingIndex* ix, u32 f, LsFuncLines* out, bool lookup = false);

// ---- regions: what a line's item is part of (the view tints row backgrounds by it) ----

enum ListingRegion : u8 {
    LR_NONE,                // segment headers and the blank lines between items
    LR_FUNC_A, LR_FUNC_B,   // instructions of a function; functions alternate by index so neighbours differ
    LR_CODE,                // instructions outside every function
    LR_PAD,                 // alignment padding in executable segments: int3 / nop / zero bytes nothing references
    LR_DATA,                // pointers, defined / typed data, bytes of non-executable segments (globals)
    LR_STRING,
    LR_IMPORT,              // import address slots
    LR_UNINIT,              // not backed by the file (.bss)
    LR_UNEXPLORED,          // bytes nothing claims in an executable segment
    LR_COUNT
};
// Region of line `line`; header lines (rule, label, xrefs, comments) take their item's.
u8 listing_region(ListingIndex* ix, u32 line);
inline u8 listing_func_region(u32 func) { return func & 1 ? LR_FUNC_B : LR_FUNC_A; }     // function index -> tint
const char* listing_region_name(u8 region);

// ---- overview axis (all ranges back to back) ----
u64 listing_offset_of(const ListingIndex* ix, Rva rva);    // position of rva on the axis (clamped)
Rva listing_rva_of_offset(const ListingIndex* ix, u64 off);

// ---- line text ----

enum LsTokKind : u8 {
    LT_ADDR, LT_BYTES, LT_MNEMONIC, LT_CALL, LT_JUMP, LT_RET, LT_TRAP, LT_REG, LT_NUM, LT_NAME, LT_FUNC, LT_LABEL,
    LT_IMPORT, LT_STRING, LT_COMMENT, LT_KEYWORD, LT_PUNCT, LT_SEGMENT, LT_PATCH /* patched item: address + bytes */, LT_COUNT
};

struct LsTok {
    u16 start, len;         // in LsLineText.text
    u8 kind;                // LsTokKind
    u8 family;              // registers: same family = same register (rax / eax / ax / al); 0 = compare text
    u8 operand;             // instruction tokens: operand index (0 = first), 0xFF = mnemonic / not an operand
    u8 equate;              // an LT_NUM shown with its equate name
    Rva ref;                // address the token names (names, addresses, xref sources), RVA_NONE otherwise
};

constexpr u32 LINE_TEXT_MAX = 480;
constexpr u32 LINE_TOKS_MAX = 64;

struct LsLineText {
    char text[LINE_TEXT_MAX];
    u32 len;
    LsTok toks[LINE_TOKS_MAX];
    u32 tok_count;
    u32 body_col;           // column where the label / item text starts (after address and bytes)
};

struct ListingFormat {
    bool show_bytes;        // opcode bytes column
    bool no_equates;        // numbers as numbers (the equate picker reads the values)
    bool search_text;       // text-only fast path for find (same canonical text, no LsTok / column padding)
};

void listing_format(ListingIndex* ix, const LsLine* line, const ListingFormat* fmt, LsLineText* out);
// Register family of a register name (1..), or 0 when it isn't a general / vector register.
u8 listing_reg_family(const char* s, u32 len);
// Address -> name for previews / hover: same names the listing prints.
const char* listing_name_at(const ListingIndex* ix, Rva rva, char* buf, u32 cap);
const char* byte_class_name(u8 cls);
