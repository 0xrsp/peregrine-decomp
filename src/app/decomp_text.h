#pragma once
// Compact, chunk-compressed rendered C text store for Ctrl+F search (used by app/decomp_pool.cpp, tested directly).
//
// No per-character token kind array is stored (displayed Find rows are syntax-colored on the fly by find_c_color_line).
// Completed functions append into an uncompressed staging buffer (`open_buf`); once it reaches DC_TEXT_CHUNK_RAW
// (128 KiB), it is sealed into a columnar two-stream Zstd chunk (core/zstd_block.h):
//   - Stream A: `\n`-delimited line text (level 3 across full 128 KiB window; lossless fallback if any line has `\n`)
//   - Stream B: columnar varints (level 1: line/ref counts, zigzag-delta RVAs with 0 = RVA_NONE, sorted/deduped refs)
//
// Reads go through a caller-owned LRU decompressed-chunk cache keyed by monotonic (store_id, chunk_id, chunk_gen),
// making concurrent reads under ui_db_lock_shared lock-free and ABA-safe. Ctrl+F scans decompress Stream A first and
// run a whole-chunk SIMD anchor check, skipping Stream B decompression and per-line decoding on non-matching chunks.
#include "core/types.h"
#include "db/db.h"
#include "decomp/decomp.h"

struct FindQuery;
struct ZstdBlockC;
struct ZstdBlockD;

constexpr u32 DC_TEXT_CHUNK_RAW = 128 * KiB;    // seal & Zstd-compress staging buffer at 128 KiB raw
constexpr u32 DC_TEXT_CHUNK_NONE = NONE;        // no compact C text stored for this function
constexpr u32 DC_TEXT_CHUNK_OPEN = 0xFFFFFFFEu; // currently in DcTextStore.open_buf (uncompressed)
constexpr u32 DC_TEXT_CACHE_SLOTS = 8;          // LRU decompressed chunks (~1 MiB max per cache)

// One line of compact rendered C text (for find.cpp).
struct DcPoolLine {
    u32 off;                    // byte offset in text; line ends where the next starts
    Rva lo;                     // first instruction of the statement, or RVA_NONE
};

// Slim 12-byte per-function slot (7.2 MiB on 632k-function libcef.dll; was 24 bytes / 14.5 MiB).
struct DcTextSlot {
    u32 chunk_id;               // DC_TEXT_CHUNK_NONE, DC_TEXT_CHUNK_OPEN, or index into DcTextStore.chunks
    u32 slot_ref;               // OPEN or uncompressed chunk: byte offset; sealed compressed chunk: entry index
    u32 sig;                    // user names + comments the rendered text was built with
};
static_assert(sizeof(DcTextSlot) == 12, "DcTextSlot must stay 12 bytes");

struct DcTextChunk {
    u8* data;                   // compressed columnar chunk (compressed==1) or raw open_buf format (compressed==0); null if freed
    mutable u64* bloom;         // lazily built FIND_BLOOM_WORDS u64s trigram Bloom (published via atomic release)
    u32 stored_size;            // bytes in `data`
    u32 raw_size;               // uncompressed staging bytes represented by this chunk
    u32 live_count;             // live functions referencing this chunk
    u32 gen;                    // monotonically bumped on reuse/free/compress to invalidate cache slots
    u64 stamp;                  // LRU timestamp for distant chunk unloading
    u8 compressed;              // 1 = columnar Zstd wire format, 0 = raw staging format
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
    Vec<u8> raw;                // reconstructed flat entries (DcTextHdr + DcPoolLine + Rva + text)
    Vec<u32> entry_off;         // [n_entries]: byte offset of each entry in `raw`
};

struct DcTextCache {
    DcTextCacheSlot slots[DC_TEXT_CACHE_SLOTS];
    u64 clock;
    // Reusable scratch for chunk decompression + whole-chunk Ctrl+F anchor pre-screening.
    ZstdBlockD* zd;
    Vec<u8> text_tmp;
    Vec<u8> meta_tmp;
    u64 skip_store_id;          // last chunk checked by dc_text_chunk_may_match
    u32 skip_chunk_id;
    u32 skip_chunk_gen;
    u64 skip_qhash;
    bool skip_matched;          // true = text_tmp holds decompressed text for this chunk; false = 0 matches in chunk
    bool skip_has_text;         // true = text_tmp currently holds valid decompressed text of (skip_store_id, skip_chunk_id, skip_chunk_gen)
};

// Reusable compression scratch (Zstd CCtx + columnar staging/output buffers) so off-lock chunk compression performs
// zero per-chunk heap allocations. Zero-initialize or call `dc_text_comp_scratch_init`; free with `dc_text_comp_scratch_free`.
struct DcTextCompScratch {
    ZstdBlockC* zc;
    Vec<u8> text_raw;
    Vec<u8> meta_raw;
    Vec<u8> text_comp;
    Vec<u8> meta_comp;
};

// Descriptor for compressing a sealed chunk off-lock on a pool worker thread.
struct DcTextPendingChunk {
    u64 store_id;
    u32 chunk_id;
    u32 gen;
    u8* raw_copy;               // heap copy of raw staging bytes to compress off-lock (freed by caller)
    u32 raw_size;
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

void dc_text_comp_scratch_init(DcTextCompScratch* sc);
void dc_text_comp_scratch_free(DcTextCompScratch* sc);

// Renders `o` into compact line offsets, sorted+deduplicated address refs, and plain text (no per-char kinds).
void dc_text_render(const DecompOut* o, const Database* db, Rva start,
                    Vec<DcPoolLine>* lines, Vec<Rva>* refs, Vec<char>* text);
// Signature over user names and comments referenced by a rendered function.
u32 dc_text_sig(const Database* db, const Rva* refs, u32 nrefs, const DcPoolLine* lines, u32 nlines);

// Packs a rendered function into an aligned entry appended to `dst` (callable off-lock by workers).
// Returns entry byte size (0 on failure); writes start offset into `*off_out`.
u32 dc_text_pack_entry(u32 func, const Vec<DcPoolLine>& lines, const Vec<Rva>& refs, const Vec<char>& text,
                       Vec<u8>* dst, u32* off_out);

// Synchronously seals and columnar-Zstd-compresses `ts->open_buf` into a chunk (if non-empty).
void dc_text_seal(DcTextStore* ts, Vec<u8>* comp_scratch, DcTextCompScratch* comp = nullptr);

// Off-lock compression workflow (for decomp_pool.cpp workers):
// 1. Under lock (O(N_open), microseconds): detaches `open_buf` into an immediately-readable uncompressed chunk and
//    hands back a live-filtered raw staging copy in `out` for off-lock compression.
bool dc_text_detach_open(DcTextStore* ts, DcTextPendingChunk* out);
// 2. Off-lock: encodes raw staging buffer into columnar Zstd wire format (`comp_out`).
bool dc_text_compress_raw(const u8* raw, u32 raw_size, Vec<u8>* comp_out, DcTextCompScratch* comp = nullptr);
// 3. Under lock (O(1)): installs `comp_out` into chunk `p.chunk_id` iff `p.gen` still matches; returns old raw buffer
//    in `*old_buf_out` so caller can free it off-lock.
bool dc_text_commit_compressed(DcTextStore* ts, const DcTextPendingChunk& p, const u8* comp_data, u32 comp_size,
                               DcTextCache* cache, void** old_buf_out);

// Drops a single function's stored text; reclaims its chunk when `live_count` hits 0.
void dc_text_drop(DcTextStore* ts, u32 func, DcTextCache* cache);

// Stores rendered text for `func`, sealing `open_buf` into a compressed chunk whenever it reaches DC_TEXT_CHUNK_RAW.
bool dc_text_install(DcTextStore* ts, u32 func, const Vec<DcPoolLine>& lines, const Vec<Rva>& refs,
                     const Vec<char>& text, u32 sig, DcTextCache* cache, Vec<u8>* comp_scratch, u64 stamp = 0,
                     DcTextCompScratch* comp = nullptr);

// Installs a pre-packed entry produced by `dc_text_pack_entry`. If `defer_seal` is true, does NOT run Zstd
// inline when `open_buf` hits DC_TEXT_CHUNK_RAW (caller calls `dc_text_detach_open` and compresses off-lock).
bool dc_text_install_entry(DcTextStore* ts, u32 func, const u8* entry, u32 entry_size, u32 sig,
                           DcTextCache* cache, Vec<u8>* comp_scratch, u64 stamp = 0, bool defer_seal = false,
                           DcTextCompScratch* comp = nullptr);

// Updates LRU stamp of the chunk holding `func`.
void dc_text_touch(DcTextStore* ts, u32 func, u64 stamp);

// Fast whole-chunk SIMD anchor pre-screen for Ctrl+F: returns false when `func`'s sealed compressed chunk is proven
// to contain zero matches for `q` (skipping Stream B decompression and per-line scanning for every function in the
// chunk). `qhash` uniquely identifies `q` for per-chunk caching inside `cache`.
bool dc_text_chunk_may_match(const DcTextStore* ts, u32 func, DcTextCache* cache, const FindQuery* q, u64 qhash);

// Retrieves lines, text, and optional refs for `func` (decompressing its chunk through `cache` if needed).
// Returned pointers stay valid until the next `dc_text_get` on the same `cache` or a store mutation.
bool dc_text_get(const DcTextStore* ts, u32 func, DcTextCache* cache, const DcPoolLine** lines, u32* line_count,
                 const char** text, const Rva** refs = nullptr, u32* ref_count = nullptr);

// Scans a single chunk (`cid < ts->chunks.count`, or `DC_TEXT_CHUNK_OPEN` for the staging buffer) against `q`
// without touching any shared cache: checks the per-chunk Bloom filter first, Zstd-decompresses Stream A at most once
// into thread-private `raw_buf` (reusing `zd` when provided), SIMD-prefilters the chunk and each live function before
// decoding metadata, and appends matching lines to `out` (up to `cap`; excess counted in `*more`). Thread-safe under
// ui_db_lock_shared.
void dc_text_scan_chunk(const DcTextStore* ts, u32 cid, const FindQuery* q, Vec<u8>* raw_buf, Vec<u32>* line_hits,
                        Vec<DcTextScanHit>* out, u32 cap, u32* more, ZstdBlockD* zd = nullptr);

inline bool dc_text_has(const DcTextStore* ts, u32 func) {
    return ts && ts->slots && func < ts->count && ts->slots[func].chunk_id != DC_TEXT_CHUNK_NONE;
}
