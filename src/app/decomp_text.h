#pragma once
// Compact, chunk-compressed rendered C text store for Ctrl+F search (used by app/decomp_pool.cpp, tested directly).
//
// No per-character token kind array is stored (displayed Find rows are syntax-colored on the fly by find_c_color_line).
// Completed functions append their lines[], refs[], and text[] into an uncompressed staging buffer; once the staging
// buffer reaches DC_TEXT_CHUNK_RAW (64 KiB), it is sealed and LZ4-compressed into a DcTextChunk (~3.5-5x compression
// on pseudo-C, zero per-function heap allocations). Reads go through a caller-owned LRU decompressed-chunk cache keyed
// by monotonic (store_id, chunk_id, chunk_gen), making concurrent reads under ui_db_lock_shared lock-free and ABA-safe.
#include "core/types.h"
#include "db/db.h"
#include "decomp/decomp.h"

struct FindQuery;

constexpr u32 DC_TEXT_CHUNK_RAW = 64 * KiB;     // seal & LZ4-compress staging buffer at 64 KiB raw
constexpr u32 DC_TEXT_CHUNK_NONE = NONE;        // no compact C text stored for this function
constexpr u32 DC_TEXT_CHUNK_OPEN = 0xFFFFFFFEu; // currently in DcTextStore.open_buf (uncompressed)
constexpr u32 DC_TEXT_CACHE_SLOTS = 8;          // LRU decompressed chunks (~512 KiB max per cache)

// One line of compact rendered C text (for find.cpp).
struct DcPoolLine {
    u32 off;                    // byte offset in text; line ends where the next starts
    Rva lo;                     // first instruction of the statement, or RVA_NONE
};

struct DcTextSlot {
    u32 chunk_id;               // DC_TEXT_CHUNK_NONE, DC_TEXT_CHUNK_OPEN, or index into DcTextStore.chunks
    u32 chunk_off;              // 4-byte aligned byte offset within chunk's raw payload
    u32 text_len;               // bytes of text (== lines[line_count].off)
    u32 line_count;
    u32 ref_count;
    u32 sig;                    // user names + comments the rendered text was built with
};

struct DcTextChunk {
    u8* data;                   // compressed (or raw if !compressed) bytes; null if freed
    mutable u64* bloom;         // lazily built FIND_BLOOM_WORDS u64s trigram Bloom (published via atomic release)
    u32 stored_size;            // bytes in `data`
    u32 raw_size;               // uncompressed bytes
    u32 live_count;             // live functions referencing this chunk
    u32 gen;                    // monotonically bumped on reuse/free to invalidate cache slots
    u64 stamp;                  // LRU timestamp for distant chunk unloading
    u8 compressed;              // 1 = LZ4 raw block, 0 = raw
};

struct DcTextScanHit {
    u32 func;
    u32 line;
    Rva lo;                     // line's instruction RVA, or RVA_NONE
};

struct DcTextCacheSlot {
    u64 store_id;               // 0 = empty; matches DcTextStore.store_id
    u32 chunk_id;
    u32 chunk_gen;
    u64 stamp;
    Vec<u8> raw;
};

struct DcTextCache {
    DcTextCacheSlot slots[DC_TEXT_CACHE_SLOTS];
    u64 clock;
};

struct DcTextStore {
    u64 store_id;               // monotonic unique id (never reused across init / clear)
    DcTextSlot* slots;          // [count]
    u32 count;
    Vec<DcTextChunk> chunks;
    Vec<u8> open_buf;           // uncompressed staging buffer for incoming functions
    Vec<u32> open_funcs;        // function indices currently residing in `open_buf`
    u32 open_live;              // live functions in `open_buf`
    u64 open_stamp;             // LRU timestamp of open staging buffer
    u64 stored_bytes;           // exact bytes held (sealed chunks' stored_size + open_buf.count)
    u64 raw_bytes;              // uncompressed payload bytes (sealed chunks' raw_size + open_buf.count)
    u32 next_gen;               // chunk generation counter
};

bool dc_text_store_init(DcTextStore* ts, u32 func_count);
void dc_text_store_free(DcTextStore* ts, DcTextCache* cache);
// Drops all stored chunks and staging data while keeping `ts->slots` allocated (used for inactive-tab eviction).
void dc_text_store_clear(DcTextStore* ts, DcTextCache* cache);

void dc_text_cache_free(DcTextCache* cache);
void dc_text_cache_invalidate_store(DcTextCache* cache, const DcTextStore* ts);

// Renders `o` into compact line offsets, address refs, and plain text (no per-char kinds).
void dc_text_render(const DecompOut* o, const Database* db, Rva start,
                    Vec<DcPoolLine>* lines, Vec<Rva>* refs, Vec<char>* text);
// Signature over user names and comments referenced by a rendered function.
u32 dc_text_sig(const Database* db, const Rva* refs, u32 nrefs, const DcPoolLine* lines, u32 nlines);

// Packs a rendered function into an aligned entry appended to `dst` (callable off-lock by workers).
// Returns entry byte size (0 on failure); writes start offset into `*off_out`.
u32 dc_text_pack_entry(u32 func, const Vec<DcPoolLine>& lines, const Vec<Rva>& refs, const Vec<char>& text,
                       Vec<u8>* dst, u32* off_out);

// Seals and LZ4-compresses `ts->open_buf` into a chunk (if non-empty). Updates `ts->stored_bytes` / `ts->raw_bytes`.
void dc_text_seal(DcTextStore* ts, Vec<u8>* comp_scratch);

// Drops a single function's stored text; reclaims its chunk when `live_count` hits 0.
void dc_text_drop(DcTextStore* ts, u32 func, DcTextCache* cache);

// Stores rendered text for `func`, sealing `open_buf` into an LZ4 chunk whenever it reaches DC_TEXT_CHUNK_RAW.
bool dc_text_install(DcTextStore* ts, u32 func, const Vec<DcPoolLine>& lines, const Vec<Rva>& refs,
                     const Vec<char>& text, u32 sig, DcTextCache* cache, Vec<u8>* comp_scratch, u64 stamp = 0);

// Installs a pre-packed entry produced by `dc_text_pack_entry`.
bool dc_text_install_entry(DcTextStore* ts, u32 func, const u8* entry, u32 entry_size, u32 line_count,
                           u32 ref_count, u32 text_len, u32 sig, DcTextCache* cache, Vec<u8>* comp_scratch,
                           u64 stamp = 0);

// Updates LRU stamp of the chunk holding `func`.
void dc_text_touch(DcTextStore* ts, u32 func, u64 stamp);

// Retrieves lines, text, and optional refs for `func` (decompressing its chunk through `cache` if needed).
// Returned pointers stay valid until the next `dc_text_get` on the same `cache` or a store mutation.
bool dc_text_get(const DcTextStore* ts, u32 func, DcTextCache* cache, const DcPoolLine** lines, u32* line_count,
                 const char** text, const Rva** refs = nullptr, u32* ref_count = nullptr);

// Scans a single chunk (`cid < ts->chunks.count`, or `DC_TEXT_CHUNK_OPEN` for the staging buffer) against `q`
// without touching any shared cache: checks the per-chunk Bloom filter first, LZ4-decompresses at most once into
// thread-private `raw_buf`, SIMD-prefilters each live function's text before decoding line offsets, and appends
// matching lines to `out` (up to `cap`; excess counted in `*more`). Thread-safe under ui_db_lock_shared.
void dc_text_scan_chunk(const DcTextStore* ts, u32 cid, const FindQuery* q, Vec<u8>* raw_buf, Vec<u32>* line_hits,
                        Vec<DcTextScanHit>* out, u32 cap, u32* more);

inline bool dc_text_has(const DcTextStore* ts, u32 func) {
    return ts && ts->slots && func < ts->count && ts->slots[func].chunk_id != DC_TEXT_CHUNK_NONE;
}
