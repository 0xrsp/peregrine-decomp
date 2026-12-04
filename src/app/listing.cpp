#include "app/listing.h"
#include "analysis/lowlevel.h"
#include "app/stack_names.h"
#include "arch/arch.h"
#include "db/db_types.h"
#include "core/jobs.h"
#include "core/vec.h"
#include "fmt/vm/isa.h"
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static constexpr u32 RUN_CAP = 1u << 20;        // longest dup / dup(?) item (bounds the scan for its end)
static constexpr u32 BYTES_PER_LINE = 8;        // mixed `db` lines
static constexpr u32 MIN_DUP = 4;               // same byte this many times: one `dup` line
static constexpr u32 BYTES_SHOWN = 6;           // opcode bytes column ("+" when the item has more)

// ---- item walk -------------------------------------------------------------------------------------
// Items are generated from any item start by looking at the byte flags and four sorted tables (instructions,
// strings, relocations, symbols). A walker keeps a cursor per table (first entry >= the walk position), so a
// walk is linear; starting a walk anywhere costs four binary searches. The build pass and the chunk cache use
// the same functions, which is what keeps the cached lines identical to the counted ones.

namespace {
struct Walker {
    const ListingIndex* ix;
    const Database* db;
    const Analysis* a;
    const Program* p;
    const Image* img;
    u32 insn, str, reloc, sym;
};
}  // namespace

namespace {
struct Item {
    u8 kind;
    u32 size;
};
}  // namespace

template <class T, class Key> static u32 lower_bound(const T* arr, u32 n, Rva rva, Key key) {
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (key(arr[mid]) < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static void walker_seek(Walker* w, const ListingIndex* ix, Rva r) {
    w->ix = ix;
    w->db = ix->db;
    w->a = ix->an;
    w->p = ix->an->prog;
    w->img = &w->p->img;
    w->insn = an_insn_lower_bound(w->a, r);
    w->str = lower_bound(w->a->strings, w->a->string_count, r, [](const StrLit& s) { return s.rva; });
    w->reloc = lower_bound(w->img->relocs, w->img->reloc_count, r, [](Rva x) { return x; });
    w->sym = lower_bound(w->p->syms, w->p->sym_count, r, [](const Symbol& s) { return s.rva; });
}

static void walker_advance(Walker* w, Rva r) {
    const Analysis* a = w->a;
    while (w->insn < a->insn_count && a->insns[w->insn].rva < r) ++w->insn;
    while (w->str < a->string_count && a->strings[w->str].rva < r) ++w->str;
    while (w->reloc < w->img->reloc_count && w->img->relocs[w->reloc] < r) ++w->reloc;
    while (w->sym < w->p->sym_count && w->p->syms[w->sym].rva < r) ++w->sym;
}

static bool import_slot_at(const Walker* w, Rva r) {
    for (u32 i = w->sym; i < w->p->sym_count && w->p->syms[i].rva == r; ++i)
        if (w->p->syms[i].kind == SYM_IMPORT) return true;
    return false;
}

// User-defined data containing r (defines never overlap), or null.
static const UserRec* data_define_at(const Database* db, Rva r) {
    if (!db || !db->tables[UT_DEFINE].count) return nullptr;
    const u32 i = db_lower_bound(db, UT_DEFINE, r + 1);
    if (i == 0) return nullptr;
    const UserRec& d = db->tables[UT_DEFINE].data[i - 1];
    return (d.v0 & 0xFF) == DEF_DATA && r - d.rva < d.v1 ? &d : nullptr;
}

// First record of a user table starting after r (RVA_NONE if none).
static Rva next_user(const Database* db, u8 table, Rva r) {
    const u32 i = db_lower_bound(db, table, r + 1);
    return i < db->tables[table].count ? db->tables[table].data[i].rva : RVA_NONE;
}

static u32 comment_lines(const char* text) {
    if (!text || !text[0]) return 0;
    u32 n = 1;
    for (const char* p = text; *p && n < LISTING_COMMENT_LINES; ++p) n += *p == '\n' && p[1];
    return n;
}

static Item next_item(Walker* w, const ListingRange* rg, Rva r) {
    walker_advance(w, r);
    const Analysis* a = w->a;
    const u32 avail = rg->end - r;
    if (w->insn < a->insn_count && a->insns[w->insn].rva == r) {
        u32 len = a->insns[w->insn].len;
        if (len == 0) len = 1;
        return { LK_INSN, len < avail ? len : avail };
    }
    if (w->str < a->string_count && a->strings[w->str].rva == r) {
        const StrLit& s = a->strings[w->str];
        u64 bytes = ((u64)s.len + 1) * (s.enc == STR_UTF16 ? 2 : 1);
        if (bytes > avail) bytes = avail;
        return { LK_STRING, (u32)bytes };
    }
    if (w->db) {        // data with an applied type (the user's, or the debug info's global variable type)
        Database* db = (Database*)w->db;        // UI thread: db_types builds its table on demand
        Rva st = RVA_NONE;
        const u32 ty = db_type_at(db, r, &st);
        if (ty && st == r) {
            u64 size = type_size(db_types(db), ty);
            if (!size) size = 1;
            if (size > avail) size = avail;
            return { LK_TYPED, (u32)size };
        }
    }
    if (const UserRec* d = data_define_at(w->db, r)) {         // rows of user-defined data
        const u32 elem = (d->v0 >> 8) & 0xFF ? (d->v0 >> 8) & 0xFF : 1;
        const u32 row = elem >= 8 ? 8 : 16;
        u64 size = (u64)d->rva + d->v1 - r;
        const u32 in_row = row - (r - d->rva) % row;
        if (size > in_row) size = in_row;
        if (size > avail) size = avail;
        return { LK_DATA, (u32)(size ? size : 1) };
    }
    const bool init = r < rg->init_end;
    // The item ends before the next thing that starts an item of its own.
    u64 limit = rg->end;
    if (init && rg->init_end < limit) limit = rg->init_end;
    if (w->insn < a->insn_count && a->insns[w->insn].rva < limit) limit = a->insns[w->insn].rva;
    if (w->str < a->string_count && a->strings[w->str].rva < limit) limit = a->strings[w->str].rva;
    u32 rl = w->reloc;
    while (rl < w->img->reloc_count && w->img->relocs[rl] <= r) ++rl;
    if (rl < w->img->reloc_count && w->img->relocs[rl] < limit) limit = w->img->relocs[rl];
    u32 sy = w->sym;
    while (sy < w->p->sym_count && w->p->syms[sy].rva <= r) ++sy;
    if (sy < w->p->sym_count && w->p->syms[sy].rva < limit) limit = w->p->syms[sy].rva;
    if (limit > (u64)r + RUN_CAP) limit = (u64)r + RUN_CAP;
    if (w->db) {        // user names, comments and defines start items of their own
        static const u8 tables[] = { UT_NAME, UT_COMMENT, UT_DEFINE, UT_DATATYPE };
        for (u8 t : tables) {
            const Rva n = next_user(w->db, t, r);
            if (n != RVA_NONE && n < limit) limit = n;
        }
    }

    const u32 ps = w->ix->ptr_size;
    if (init && (u64)r + ps <= limit && !(a->bytes[r] & BF_CODE_TAIL)) {
        if (import_slot_at(w, r)) return { LK_IMPORT, ps };
        if (w->reloc < w->img->reloc_count && w->img->relocs[w->reloc] == r) return { LK_PTR, ps };
    }
    // Byte runs stop at the next referenced address (it gets a label) or instruction start.
    const u8 STOP = BF_XREF_TO | BF_CODE;
    const u8* mem = w->img->mem;
    u64 s = (u64)r + 1;
    if (!init) {
        while (s < limit && !(a->bytes[s] & STOP)) ++s;
        return { LK_UNINIT, (u32)(s - r) };
    }
    const u8 v = mem[r];
    while (s < limit && mem[s] == v && !(a->bytes[s] & STOP)) ++s;
    if (s - r >= MIN_DUP) return { LK_DUP, (u32)(s - r) };
    // Mixed bytes: up to the next 8-byte boundary, or before a run that becomes a dup line.
    u64 e = ((u64)r | (BYTES_PER_LINE - 1)) + 1;
    if (e > limit) e = limit;
    for (s = (u64)r + 1; s < e; ++s) {
        if (a->bytes[s] & STOP) break;
        if (s + MIN_DUP <= limit && mem[s] == mem[s + 1] && mem[s] == mem[s + 2] && mem[s] == mem[s + 3]) break;
    }
    return { LK_BYTES, (u32)(s - r) };
}

static bool ends_flow(u8 flow) {
    return flow == FLOW_JMP || flow == FLOW_JMP_IND || flow == FLOW_JMP_TABLE || flow == FLOW_RET ||
           flow == FLOW_CALL_NORET || flow == FLOW_TRAP;
}

static bool item_expanded(const ListingIndex* ix, Rva r) {
    if (!ix->expanded) return false;
    for (u32 i = 0; i < ix->expanded->count; ++i)
        if (ix->expanded->data[i] == r) return true;
    return false;
}

// db_data_lines of the typed item at r, cached for the last item (formatting asks once per field line).
static const DataLine* typed_lines(const ListingIndex* ix, Rva r, u32* count) {
    static thread_local DataLine lines[LISTING_FIELD_LINES + 1];
    static thread_local const Database* c_db;
    static thread_local const Analysis* c_an;
    static thread_local u32 c_ver, c_n;
    static thread_local Rva c_rva = RVA_NONE;
    if (!ix->db) { *count = 0; return lines; }
    if (c_db != ix->db || c_an != ix->an || c_ver != ix->db->version || c_rva != r) {
        const u32 n = db_data_lines((Database*)ix->db, ix->an, r, lines, LISTING_FIELD_LINES + 1);
        c_n = n < LISTING_FIELD_LINES + 1 ? n : LISTING_FIELD_LINES + 1;
        c_db = ix->db;
        c_an = ix->an;
        c_ver = ix->db->version;
        c_rva = r;
    }
    *count = c_n;
    return lines;
}

// Lines of the item at `r` (in order); writes them to `out` when given. At most LISTING_ITEM_MAX_LINES.
static u32 item_lines(const Walker* w, const ListingRange* rg, Rva r, Item it, LsLine* out) {
    const Analysis* a = w->a;
    u32 n = 0;
    auto emit = [&](u8 kind, u8 sub) {
        if (out) out[n] = { r, it.size, kind, sub, 0 };
        ++n;
    };
    const u8 bf = a->bytes[r];
    const bool seg_start = r == rg->start;
    if (seg_start) {
        if (w->ix->range_count && r != w->ix->ranges[0].start) emit(LK_BLANK, 0);
        emit(LK_SEGMENT, 0);
        emit(LK_BLANK, 0);
    }
    const bool func = it.kind == LK_INSN && (bf & BF_FUNC_START);
    if (func) {
        if (!seg_start) emit(LK_BLANK, 0);
        emit(LK_RULE, 0);
    }
    const Database* db = w->db;
    if (func && db) {
        const u32 k = comment_lines(db_comment_at(db, r, CMT_FUNC));
        for (u32 i = 0; i < k; ++i) emit(LK_COMMENT, (u8)(0x80 | i));
    }
    const bool sym = w->sym < w->p->sym_count && w->p->syms[w->sym].rva == r;
    if (func || (bf & BF_XREF_TO) || sym || (db && db_user_name(db, r))) {
        emit(LK_LABEL, 0);
        u32 first;
        const u32 nx = an_xrefs_to(a, r, &first);
        for (u32 i = 0; i < nx && i < LISTING_XREF_LINES; ++i) emit(LK_XREF, (u8)i);
        if (nx > LISTING_XREF_LINES) emit(LK_XREF_MORE, 0);
    }
    if (db) {
        const u32 k = comment_lines(db_comment_at(db, r, CMT_PRE));
        for (u32 i = 0; i < k; ++i) emit(LK_COMMENT, (u8)i);
    }
    u8 sub = 0;
    if (it.kind == LK_DATA) {
        const UserRec* d = data_define_at(db, r);
        sub = d && (d->v0 >> 8) & 0xFF ? (u8)((d->v0 >> 8) & 0xFF) : 1;
    }
    emit(it.kind, sub);
    if (it.kind == LK_INSN) {
        // Instructions of an overlapping stream starting inside this one (anti-disassembly): `~` lines.
        u32 first;
        const u32 nov = an_overlaps_in(a, r, r + it.size, &first);
        for (u32 k = 0; k < nov && k < LISTING_OVERLAP_LINES; ++k) {
            if (out) out[n] = { r, it.size, LK_OVERLAP, 0, (u16)k };
            ++n;
        }
        if (ends_flow(a->insns[w->insn].flow)) emit(LK_BLANK, 1);
    }
    if (it.kind == LK_TYPED && item_expanded(w->ix, r)) {      // its fields
        DataLine one[1];
        const u32 nf = db_data_lines((Database*)db, a, r, one, 0);
        for (u32 i = 1; i < nf && i <= LISTING_FIELD_LINES; ++i) {
            if (out) out[n] = { r, it.size, LK_FIELD, 0, (u16)i };
            ++n;
        }
    }
    return n;
}

static u8 item_class(const Analysis* a, Rva r, u8 kind) {
    switch (kind) {
        case LK_INSN: return BC_CODE;
        case LK_STRING: return BC_STRING;
        case LK_PTR: case LK_IMPORT: case LK_DATA: case LK_TYPED: case LK_FIELD: return BC_DATA;
        case LK_OVERLAP: return BC_CODE;
        case LK_UNINIT: return BC_UNINIT;
        default: return (a->bytes[r] & (BF_XREF_TO | BF_DATA)) ? BC_DATA : BC_UNEXPLORED;
    }
}

// ---- build -----------------------------------------------------------------------------------------

static bool build_ranges(ListingIndex* ix, const Image* img) {
    ix->ranges = arena_push_array<ListingRange>(&ix->arena, img->seg_count ? img->seg_count : 1);
    if (!ix->ranges) return false;
    u32 n = 0;
    for (u32 i = 0; i < img->seg_count; ++i) {
        const Segment& s = img->segs[i];
        if (s.rva >= img->mem_size || !s.vsize) continue;
        const u64 end = (u64)s.rva + s.vsize < img->mem_size ? (u64)s.rva + s.vsize : img->mem_size;
        const u64 init = (u64)s.rva + (s.file_size < s.vsize ? s.file_size : s.vsize);
        ListingRange r = { s.rva, (Rva)end, (Rva)(init < end ? init : end), i };
        // Insertion sort by start (segments are few, usually already sorted).
        u32 at = n;
        while (at > 0 && ix->ranges[at - 1].start > r.start) { ix->ranges[at] = ix->ranges[at - 1]; --at; }
        ix->ranges[at] = r;
        ++n;
    }
    // Overlapping segments: each byte is shown once, in the first segment that covers it.
    u32 m = 0;
    for (u32 i = 0; i < n; ++i) {
        ListingRange r = ix->ranges[i];
        if (m && r.start < ix->ranges[m - 1].end) r.start = ix->ranges[m - 1].end;
        if (r.start >= r.end) continue;
        if (r.init_end < r.start) r.init_end = r.start;
        ix->ranges[m++] = r;
    }
    ix->range_count = m;
    ix->range_offset = arena_push_array<u64>(&ix->arena, m + 1);
    if (!ix->range_offset) return false;
    u64 off = 0;
    for (u32 i = 0; i < m; ++i) {
        ix->range_offset[i] = off;
        off += ix->ranges[i].end - ix->ranges[i].start;
    }
    ix->range_offset[m] = off;
    ix->byte_count = off;
    return true;
}

static void add_class(const ListingIndex* ix, u32* counts, u64 off, u64 size, u8 cls) {
    while (size) {
        const u64 b = off / ix->bin_bytes;
        if (b >= ix->bin_count) break;
        u64 take = (b + 1) * ix->bin_bytes - off;
        if (take > size) take = size;
        counts[b * BC_COUNT + cls] += (u32)take;
        off += take;
        size -= take;
    }
}

static f32 entropy_bits(const u32* hist, u64 n) {
    if (!n) return 0.0f;
    f64 h = 0.0;
    for (u32 i = 0; i < 256; ++i) {
        if (!hist[i]) continue;
        const f64 p = (f64)hist[i] / (f64)n;
        h -= p * log2(p);
    }
    return (f32)h;
}

// Entropy per overview bin (normalized to the maximum a bin of that many bytes can have) and per segment.
static void build_entropy(ListingIndex* ix, const Image* img) {
    u32 bin_hist[256], seg_hist[256];
    u64 bin_n = 0;
    u32 cur_bin = 0;
    memset(bin_hist, 0, sizeof(bin_hist));
    auto finish_bin = [&]() {
        if (cur_bin < ix->bin_count && bin_n) {
            const f64 max = log2((f64)(bin_n < 256 ? bin_n : 256));
            const f64 e = max > 0.0 ? entropy_bits(bin_hist, bin_n) / max : 0.0;
            ix->bins[cur_bin].entropy = (u8)(e >= 1.0 ? 255 : e * 255.0);
        }
        memset(bin_hist, 0, sizeof(bin_hist));
        bin_n = 0;
    };
    for (u32 ri = 0; ri < ix->range_count; ++ri) {
        const ListingRange& rg = ix->ranges[ri];
        memset(seg_hist, 0, sizeof(seg_hist));
        u64 seg_n = 0;
        Rva r = rg.start;
        while (r < rg.init_end) {
            const u64 off = ix->range_offset[ri] + (r - rg.start);
            const u32 b = (u32)(off / ix->bin_bytes);
            if (b != cur_bin) { finish_bin(); cur_bin = b; }
            u64 span = (u64)(b + 1) * ix->bin_bytes - off;
            if (span > rg.init_end - r) span = rg.init_end - r;
            const u8* p = img->mem + r;
            for (u64 i = 0; i < span; ++i) { ++bin_hist[p[i]]; ++seg_hist[p[i]]; }
            bin_n += span;
            seg_n += span;
            r += (Rva)span;
        }
        if (seg_n) ix->seg_entropy[rg.seg] = entropy_bits(seg_hist, seg_n);
    }
    finish_bin();
}

// A walk over part of a range: its chunks (first_line relative to the walk), lines and items.
namespace {
struct LsWalk {
    Vec<ListingChunk> chunks;
    u64 lines;
    u32 items;
    bool ok;
};
}  // namespace

// Walks the items of range ri from `from` (an item start) while r < to: chunks of ~LISTING_CHUNK_LINES lines, and with
// `counts` the byte classes per overview bin (class_bytes: per class). Returns where it stopped (>= to, or the
// range end).
static Rva walk_items(const ListingIndex* ix, u32 ri, Rva from, Rva to, u32* counts, u32* class_bytes, LsWalk* o,
                      const std::atomic<bool>* cancel) {
    const Analysis* a = ix->an;
    const ListingRange& rg = ix->ranges[ri];
    Walker w;
    walker_seek(&w, ix, from);
    ListingChunk cur = { from, (u32)o->lines, 0, ri, 0 };
    Rva r = from;
    for (u32 k = 0; r < rg.end && r < to; ++k) {
        const Item it = next_item(&w, &rg, r);
        const u32 n = item_lines(&w, &rg, r, it, nullptr);
        if (cur.line_count >= LISTING_CHUNK_LINES) {
            if (!vec_push(&o->chunks, cur)) { o->ok = false; return r; }
            cur = { r, (u32)o->lines, 0, ri, 0 };
        }
        cur.line_count += n;
        ++cur.items;
        o->lines += n;
        ++o->items;
        if (counts) {
            const u8 cls = item_class(a, r, it.kind);
            class_bytes[cls] += it.size;
            add_class(ix, counts, ix->range_offset[ri] + (r - rg.start), it.size, cls);
        }
        r += it.size;
        if (o->lines > 0xF0000000ull) { o->ok = false; return r; }     // > 4 G lines: not a real binary
        if (cancel && !(k & 0xFFFF) && cancel->load(std::memory_order_relaxed)) { o->ok = false; return r; }
    }
    if (cur.line_count && !vec_push(&o->chunks, cur)) o->ok = false;
    return r;
}

// Appends a walk's chunks to `out` after `*total` lines.
static bool append_walk(Vec<ListingChunk>* out, const LsWalk& wk, u64* total, u32* items) {
    if (!vec_reserve(out, out->count + wk.chunks.count)) return false;
    for (u32 i = 0; i < wk.chunks.count; ++i) {
        ListingChunk c = wk.chunks.data[i];
        c.first_line = (u32)(*total + c.first_line);
        out->data[out->count++] = c;
    }
    *total += wk.lines;
    *items += wk.items;
    return *total <= 0xF0000000ull;
}

static void set_chunks(ListingIndex* ix, Vec<ListingChunk>* chunks, u64 total, u32 items) {
    if (ix->chunks != ix->base_chunks) free(ix->chunks);
    ix->chunks = chunks->data;
    ix->chunk_count = chunks->count;
    ix->line_count = (u32)total;
    ix->item_count = items;
    for (u32 i = 0; i < LISTING_CACHE; ++i) ix->cache[i].chunk = NONE;
}

// The build walk (no database) in pieces: ranges split at function starts, walked on jobs, each with its own bin
// counts. Pieces must meet (each ends where the next starts); they do unless an item runs over a function start
// (an overlapping instruction, a string), and then the walk is redone in one piece. Chunks start anew at each piece:
// the lines are the same as one walk's.
namespace {
struct LsPiece {
    u32 range;
    Rva from, to, end;
    LsWalk walk;
};
struct LsBuildWork {
    const ListingIndex* ix;
    LsPiece* pieces;
    u32 piece_count;
    std::atomic<u32>* next;
    u32* counts;            // this worker's bins x classes
    u32 class_bytes[BC_COUNT];
    const std::atomic<bool>* cancel;
};
}  // namespace

static void build_worker(void* p) {
    LsBuildWork* w = (LsBuildWork*)p;
    for (u32 i; (i = w->next->fetch_add(1, std::memory_order_relaxed)) < w->piece_count;) {
        LsPiece& pc = w->pieces[i];
        pc.walk.ok = true;
        pc.end = walk_items(w->ix, pc.range, pc.from, pc.to, w->counts, w->class_bytes, &pc.walk, w->cancel);
    }
}

static bool split_point(const Analysis* a, Rva r) {
    if (!(a->bytes[r] & BF_CODE) || (a->bytes[r] & BF_CODE_TAIL)) return false;
    const u32 s = lower_bound(a->strings, a->string_count, r + 1, [](const StrLit& x) { return x.rva; });
    if (!s) return true;
    const StrLit& st = a->strings[s - 1];
    return (u64)st.rva + ((u64)st.len + 1) * (st.enc == STR_UTF16 ? 2 : 1) <= r;
}

static bool walk_build(ListingIndex* ix, u32* counts, const std::atomic<bool>* cancel) {
    const Analysis* a = ix->an;
    const u32 bins = (ix->bin_count ? ix->bin_count : 1) * BC_COUNT;
    const u32 threads = job_threads(16);
    const u64 target = ix->byte_count / ((u64)threads * 8) > (1u << 12) ? ix->byte_count / ((u64)threads * 8) : (1u << 12);
    Vec<LsPiece> pieces = {};
    u32 f = 0;
    for (u32 ri = 0; ri < ix->range_count; ++ri) {
        const ListingRange& rg = ix->ranges[ri];
        Rva from = rg.start;
        while (f < a->func_count && a->funcs[f].start < rg.start) ++f;
        for (; threads > 1 && f < a->func_count && a->funcs[f].start < rg.end; ++f) {
            const Rva s = a->funcs[f].start;
            if (s - from < target || !split_point(a, s)) continue;
            vec_push(&pieces, LsPiece{ ri, from, s, 0, {} });
            from = s;
        }
        vec_push(&pieces, LsPiece{ ri, from, rg.end, 0, {} });
    }
    std::atomic<u32> next{ 0 };
    const u32 nw = threads < pieces.count ? threads : pieces.count ? pieces.count : 1;
    LsBuildWork* work = (LsBuildWork*)calloc(nw, sizeof(LsBuildWork));
    u32* wcounts = (u32*)calloc((size_t)nw * bins, sizeof(u32));
    Job* jobs = (Job*)calloc(nw, sizeof(Job));
    bool ok = work && wcounts && jobs;
    if (ok) {
        for (u32 t = 0; t < nw; ++t) work[t] = LsBuildWork{ ix, pieces.data, pieces.count, &next, wcounts + (size_t)t * bins, {}, cancel };
        for (u32 t = 1; t < nw; ++t) job_start(&jobs[t], build_worker, &work[t]);
        build_worker(&work[0]);
        for (u32 t = 1; t < nw; ++t) job_wait(&jobs[t]);
    }
    bool meet = ok;
    for (u32 i = 0; ok && i < pieces.count; ++i) {
        ok = pieces.data[i].walk.ok;
        if (i + 1 < pieces.count && pieces.data[i + 1].range == pieces.data[i].range && pieces.data[i].end != pieces.data[i + 1].from)
            meet = false;
    }
    if (cancel && cancel->load(std::memory_order_relaxed)) ok = false;
    Vec<ListingChunk> chunks = {};
    u64 total = 0;
    u32 items = 0;
    memset(ix->class_bytes, 0, sizeof(ix->class_bytes));
    if (ok && meet) {
        for (u32 i = 0; ok && i < pieces.count; ++i) ok = append_walk(&chunks, pieces.data[i].walk, &total, &items);
        for (u32 t = 0; ok && t < nw; ++t) {
            for (u32 k = 0; k < bins; ++k) counts[k] += work[t].counts[k];
            for (u32 c = 0; c < BC_COUNT; ++c) ix->class_bytes[c] += work[t].class_bytes[c];
        }
    } else if (ok) {        // the pieces don't meet: one walk per range
        for (u32 ri = 0; ok && ri < ix->range_count; ++ri) {
            LsWalk wk = { {}, 0, 0, true };
            walk_items(ix, ri, ix->ranges[ri].start, ix->ranges[ri].end, counts, ix->class_bytes, &wk, cancel);
            ok = wk.ok && append_walk(&chunks, wk, &total, &items);
            vec_free(&wk.chunks);
        }
    }
    for (u32 i = 0; i < pieces.count; ++i) vec_free(&pieces.data[i].walk.chunks);
    vec_free(&pieces);
    free(work);
    free(wcounts);
    free(jobs);
    if (!ok) { vec_free(&chunks); return false; }
    set_chunks(ix, &chunks, total, items);
    return true;
}

static bool build_func_lines(ListingIndex* ix, const std::atomic<bool>* cancel);

bool listing_build(ListingIndex* ix, const Analysis* a, const std::atomic<bool>* cancel) {
    *ix = {};
    ix->an = a;
    const Image* img = &a->prog->img;
    if (!arena_init(&ix->arena, 4 * GiB)) return false;
    ix->ptr_size = image_ptr_size(img);
    // As many hex digits as the highest address needs, at least 8.
    ix->addr_digits = 8;
    for (u64 top = img->base + (img->mem_size ? img->mem_size - 1 : 0); ix->addr_digits < 16 && (top >> (ix->addr_digits * 4));) ++ix->addr_digits;
    if (!build_ranges(ix, img)) { listing_free(ix); return false; }

    ix->bin_bytes = (u32)((ix->byte_count + OV_BINS_MAX - 1) / OV_BINS_MAX);
    if (ix->bin_bytes < 64) ix->bin_bytes = 64;
    ix->bin_count = (u32)((ix->byte_count + ix->bin_bytes - 1) / ix->bin_bytes);
    ix->bins = arena_push_array<OvBin>(&ix->arena, ix->bin_count ? ix->bin_count : 1);
    ix->seg_entropy = arena_push_array<f32>(&ix->arena, img->seg_count ? img->seg_count : 1);
    ix->cache = arena_push_array<ListingCacheEntry>(&ix->arena, LISTING_CACHE);
    u32* counts = (u32*)calloc((size_t)(ix->bin_count ? ix->bin_count : 1) * BC_COUNT, sizeof(u32));
    if (!ix->bins || !ix->seg_entropy || !ix->cache || !counts) { free(counts); listing_free(ix); return false; }
    for (u32 i = 0; i < img->seg_count; ++i) ix->seg_entropy[i] = -1.0f;
    for (u32 i = 0; i < LISTING_CACHE; ++i) ix->cache[i].chunk = NONE;

    // Entropy (bins[].entropy, seg_entropy) reads only the image: on a job next to the walk.
    struct EntropyArg { ListingIndex* ix; const Image* img; } ea = { ix, img };
    Job entropy_job;
    job_start(&entropy_job, [](void* p) { build_entropy(((EntropyArg*)p)->ix, ((EntropyArg*)p)->img); }, &ea);
    bool ok = walk_build(ix, counts, cancel);
    job_wait(&entropy_job);
    if (ok) {
        // The recounts start from these chunks.
        ix->base_chunks = (ListingChunk*)malloc((size_t)(ix->chunk_count ? ix->chunk_count : 1) * sizeof(ListingChunk));
        ok = ix->base_chunks != nullptr;
        if (ok) memcpy(ix->base_chunks, ix->chunks, (size_t)ix->chunk_count * sizeof(ListingChunk));
        ix->base_count = ok ? ix->chunk_count : 0;
        ix->base_map = ok ? (u32*)malloc((size_t)(ix->base_count ? ix->base_count : 1) * sizeof(u32)) : nullptr;
        ok = ok && ix->base_map;
        for (u32 i = 0; ok && i < ix->base_count; ++i) ix->base_map[i] = i;
        ok = ok && build_func_lines(ix, cancel);
    }
    if (ok) {
        // Dominant class per bin; ties go to the more specific class (code > string > data > unexplored).
        static const u8 prio[BC_COUNT] = { BC_CODE, BC_STRING, BC_DATA, BC_UNEXPLORED, BC_UNINIT };
        for (u32 b = 0; b < ix->bin_count; ++b) {
            u8 best = BC_UNINIT;
            u32 best_n = 0;
            for (u32 k = 0; k < BC_COUNT; ++k) {
                const u32 c = counts[b * BC_COUNT + prio[k]];
                if (c > best_n) { best_n = c; best = prio[k]; }
            }
            ix->bins[b].cls = best;
        }
    }
    free(counts);
    if (!ok) listing_free(ix);
    return ok;
}

void listing_free(ListingIndex* ix) {
    if (ix->chunks != ix->base_chunks) free(ix->chunks);
    free(ix->base_chunks);
    free(ix->base_map);
    free(ix->func_lines);
    arena_free(&ix->arena);
    *ix = {};
}

// Marks the build chunks that [rva, rva + size) touches.
static void mark_chunks(const ListingIndex* ix, u8* mark, Rva rva, u64 size) {
    const ListingChunk* b = ix->base_chunks;
    u32 c = lower_bound(b, ix->base_count, rva + 1, [](const ListingChunk& x) { return x.start; });
    if (c) --c;                     // the last chunk starting at or before rva
    const u64 end = (u64)rva + (size ? size : 1);
    for (; c < ix->base_count && b[c].start < end; ++c) mark[c] = 1;
}

bool listing_recount(ListingIndex* ix, bool full) {
    if (!ix->an || !ix->cache || !ix->base_chunks || !ix->base_map) return false;
    ix->db_version = ix->db ? ix->db->version : 0;
    const u32 nb = ix->base_count;
    u8* mark = (u8*)calloc(nb ? nb : 1, 1);
    if (!mark) return false;
    if (full) memset(mark, 1, nb);
    // Where the database adds or changes lines (next_item / item_lines): user names, comments, defines, applied types,
    // the debug info's typed globals and expanded items.
    Database* db = (Database*)ix->db;
    if (db) {
        static const u8 tables[] = { UT_NAME, UT_COMMENT, UT_DEFINE, UT_DATATYPE };
        for (u8 t : tables) {
            const Vec<UserRec>& v = db->tables[t];
            for (u32 i = 0; i < v.count; ++i)
                mark_chunks(ix, mark, v.data[i].rva, t == UT_DEFINE || t == UT_DATATYPE ? v.data[i].v1 : 1);
        }
        u32 ng = 0;
        const DebugTyped* g = db_debug_globals(db, &ng);
        const TypeTable* tt = ng ? db_types(db) : nullptr;
        for (u32 i = 0; i < ng; ++i) mark_chunks(ix, mark, g[i].rva, type_size(tt, g[i].type));
        for (u32 i = 0; ix->expanded && i < ix->expanded->count; ++i) mark_chunks(ix, mark, ix->expanded->data[i], 1);
    }
    // Marked chunks are walked again up to the next build chunk; a walk that runs past it (an item reaching over the
    // boundary) continues into that chunk.
    Vec<ListingChunk> out = {};
    u64 total = 0;
    u32 items = 0;
    bool ok = vec_reserve(&out, nb);
    Rva carry = RVA_NONE;           // where the last walk stopped, in range carry_range
    u32 carry_range = NONE;
    for (u32 i = 0; i < nb; ++i) ix->base_map[i] = NONE;
    for (u32 i = 0; ok && i < nb; ++i) {
        const ListingChunk& b = ix->base_chunks[i];
        const bool same_next = i + 1 < nb && ix->base_chunks[i + 1].range == b.range;
        const Rva next = same_next ? ix->base_chunks[i + 1].start : ix->ranges[b.range].end;
        const bool carried = carry_range == b.range && carry != RVA_NONE && carry > b.start;
        if (carried && carry >= next) continue;     // the previous walk covered this chunk
        if (!mark[i] && !carried) {
            ListingChunk c = b;
            c.first_line = (u32)total;
            ix->base_map[i] = out.count;
            ok = vec_push(&out, c);
            total += b.line_count;
            items += b.items;
            carry = RVA_NONE;
            continue;
        }
        LsWalk wk = { {}, 0, 0, true };
        carry = walk_items(ix, b.range, carried ? carry : b.start, next, nullptr, nullptr, &wk, nullptr);
        carry_range = b.range;
        ok = wk.ok && append_walk(&out, wk, &total, &items);
        vec_free(&wk.chunks);
    }
    free(mark);
    if (!ok) {
        for (u32 i = 0; i < nb; ++i) ix->base_map[i] = NONE;     // the old chunks stay: every span is looked up
        vec_free(&out);
        return false;
    }
    set_chunks(ix, &out, total, items);
    return true;
}

// ---- lookups ---------------------------------------------------------------------------------------

u32 listing_chunk_fill(const ListingIndex* ix, u32 c, LsLine* out) {
    if (c >= ix->chunk_count) return 0;
    const ListingChunk& ch = ix->chunks[c];
    const ListingRange& rg = ix->ranges[ch.range];
    Walker w;
    walker_seek(&w, ix, ch.start);
    u32 n = 0;
    LsLine tmp[LISTING_ITEM_MAX_LINES];
    for (Rva r = ch.start; n < ch.line_count && r < rg.end;) {
        const Item it = next_item(&w, &rg, r);
        const u32 k = item_lines(&w, &rg, r, it, tmp);
        for (u32 i = 0; i < k && n < ch.line_count; ++i) out[n++] = tmp[i];
        r += it.size;
    }
    while (n < ch.line_count) out[n++] = { ch.start, 0, LK_BLANK, 0, 0 };     // never: the walk is deterministic
    return n;
}

static ListingCacheEntry* chunk_lines(ListingIndex* ix, u32 c) {
    ListingCacheEntry* victim = &ix->cache[0];
    for (u32 i = 0; i < LISTING_CACHE; ++i) {
        ListingCacheEntry* e = &ix->cache[i];
        if (e->chunk == c) { e->stamp = ++ix->stamp; return e; }
        if (victim->chunk != NONE && (e->chunk == NONE || e->stamp < victim->stamp)) victim = e;
    }
    listing_chunk_fill(ix, c, victim->lines);
    victim->chunk = c;
    victim->stamp = ++ix->stamp;
    return victim;
}

static u32 chunk_of_line(const ListingIndex* ix, u32 line) {
    u32 lo = 0, hi = ix->chunk_count;
    while (hi - lo > 1) {
        const u32 mid = (lo + hi) / 2;
        if (ix->chunks[mid].first_line <= line) lo = mid;
        else hi = mid;
    }
    return lo;
}

const LsLine* listing_line(ListingIndex* ix, u32 line) {
    if (line >= ix->line_count) return nullptr;
    const u32 c = chunk_of_line(ix, line);
    return &chunk_lines(ix, c)->lines[line - ix->chunks[c].first_line];
}

u32 listing_item_line(ListingIndex* ix, u32 line, int dir) {
    if (!ix->line_count) return NONE;
    if (line >= ix->line_count) {
        if (dir > 0) return NONE;
        line = ix->line_count - 1;
    }
    for (;;) {
        const LsLine* l = listing_line(ix, line);
        if (l && lk_is_item(l->kind)) return line;
        if (dir > 0) { if (++line >= ix->line_count) return NONE; }
        else { if (line == 0) return NONE; --line; }
    }
}

u32 listing_line_of(ListingIndex* ix, Rva rva) {
    if (!ix->chunk_count) return NONE;
    if (rva < ix->chunks[0].start) return listing_item_line(ix, 0, 1);
    u32 lo = 0, hi = ix->chunk_count;
    while (hi - lo > 1) {
        const u32 mid = (lo + hi) / 2;
        if (ix->chunks[mid].start <= rva) lo = mid;
        else hi = mid;
    }
    const ListingChunk& ch = ix->chunks[lo];
    if (rva >= ix->ranges[ch.range].end) {      // in a gap between segments: the next item
        if (lo + 1 < ix->chunk_count) return listing_item_line(ix, ix->chunks[lo + 1].first_line, 1);
        return listing_item_line(ix, ix->line_count - 1, -1);
    }
    const ListingCacheEntry* e = chunk_lines(ix, lo);
    u32 best = NONE;
    for (u32 i = 0; i < ch.line_count; ++i) {
        const LsLine& l = e->lines[i];
        if (l.rva > rva) break;
        if (lk_is_item(l.kind)) best = i;
    }
    if (best == NONE) return listing_item_line(ix, ch.first_line, 1);
    return ch.first_line + best;
}

bool listing_item_at(ListingIndex* ix, Rva rva, Rva* start, u32* size) {
    const u32 line = listing_line_of(ix, rva);
    const LsLine* l = line != NONE ? listing_line(ix, line) : nullptr;
    if (!l || rva < l->rva || rva - l->rva >= (l->size ? l->size : 1)) return false;
    *start = l->rva;
    *size = l->size;
    return true;
}

u32 listing_header_start(ListingIndex* ix, u32 item_line) {
    const LsLine* it = listing_line(ix, item_line);
    if (!it) return item_line;
    const Rva r = it->rva;
    u32 s = item_line;
    while (s > 0) {
        const LsLine* p = listing_line(ix, s - 1);
        if (!p || p->rva != r || lk_is_item(p->kind)) break;
        --s;
    }
    return s;
}

// ---- function lines ------------------------------------------------------------------------------
// The C mode cuts the listing at every function (clisting_view.cpp): two address lookups per function, a chunk walk
// each. The build does them on jobs (lookups through a cache of each job's own); after a recount, a span whose chunks
// were kept moves with them and only the others are looked up again.

static void lookup_func_lines(ListingIndex* ix, u32 f, LsFuncLines* out) {
    const Analysis* a = ix->an;
    const Func& fn = a->funcs[f];
    *out = { NONE, NONE, NONE };
    const u32 item = listing_line_of(ix, fn.start);
    const LsLine* il = item != NONE ? listing_line(ix, item) : nullptr;
    if (!il || il->rva != fn.start) return;
    Rva er = fn.end > fn.start ? fn.end : fn.start + 1;
    if (f + 1 < a->func_count && a->funcs[f + 1].start < er) er = a->funcs[f + 1].start;
    u32 el = listing_line_of(ix, er);
    if (el != NONE) {
        el = listing_header_start(ix, el);
        if (el <= item) el = item + 1;
    }
    out->head = listing_header_start(ix, item);
    out->item = item;
    out->end = el;
}

namespace {
struct LsSpanWork {
    const ListingIndex* ix;
    std::atomic<u32>* next;
    const std::atomic<bool>* cancel;
    bool ok;
};
}  // namespace

static void span_worker(void* p) {
    LsSpanWork* w = (LsSpanWork*)p;
    ListingIndex local = *w->ix;        // the build's tables (read only), lookups through a cache of its own
    local.cache = (ListingCacheEntry*)malloc(LISTING_CACHE * sizeof(ListingCacheEntry));
    if (!local.cache) { w->ok = false; return; }
    for (u32 i = 0; i < LISTING_CACHE; ++i) local.cache[i].chunk = NONE;
    local.stamp = 0;
    const u32 n = local.an->func_count;
    constexpr u32 BLOCK = 2048;         // neighbours share chunks
    for (u32 b; (b = w->next->fetch_add(BLOCK, std::memory_order_relaxed)) < n;) {
        if (w->cancel && w->cancel->load(std::memory_order_relaxed)) { w->ok = false; break; }
        for (u32 f = b; f < n && f - b < BLOCK; ++f) lookup_func_lines(&local, f, &w->ix->func_lines[f]);
    }
    free(local.cache);
}

static bool build_func_lines(ListingIndex* ix, const std::atomic<bool>* cancel) {
    const u32 n = ix->an->func_count;
    ix->func_lines = (LsFuncLines*)malloc((size_t)(n ? n : 1) * sizeof(LsFuncLines));
    if (!ix->func_lines) return false;
    const u32 nw = job_threads(16);
    LsSpanWork* work = (LsSpanWork*)calloc(nw, sizeof(LsSpanWork));
    Job* jobs = (Job*)calloc(nw, sizeof(Job));
    std::atomic<u32> next{ 0 };
    bool ok = work && jobs;
    if (ok) {
        for (u32 t = 0; t < nw; ++t) work[t] = LsSpanWork{ ix, &next, cancel, true };
        for (u32 t = 1; t < nw; ++t) job_start(&jobs[t], span_worker, &work[t]);
        span_worker(&work[0]);
        for (u32 t = 1; t < nw; ++t) job_wait(&jobs[t]);
        for (u32 t = 0; t < nw; ++t) ok = ok && work[t].ok;
    }
    free(work);
    free(jobs);
    return ok;
}

// Line of the base chunks -> line now, NONE when its chunk was walked again.
static u32 map_base_line(const ListingIndex* ix, u32 line) {
    if (line == NONE) return ix->line_count;
    const ListingChunk* b = ix->base_chunks;
    u32 lo = 0, hi = ix->base_count;
    if (!hi || line < b[0].first_line) return NONE;
    while (hi - lo > 1) {
        const u32 mid = (lo + hi) / 2;
        if (b[mid].first_line <= line) lo = mid;
        else hi = mid;
    }
    const u32 m = ix->base_map[lo];
    if (m == NONE || line - b[lo].first_line >= b[lo].line_count) return NONE;
    return ix->chunks[m].first_line + (line - b[lo].first_line);
}

bool listing_func_lines(ListingIndex* ix, u32 f, LsFuncLines* out, bool lookup) {
    *out = { NONE, NONE, NONE };
    if (!ix->an || f >= ix->an->func_count || !ix->chunk_count) return false;
    if (!lookup && ix->func_lines && ix->base_map) {
        const LsFuncLines& b = ix->func_lines[f];
        if (b.item != NONE) {
            const u32 h = map_base_line(ix, b.head), i = map_base_line(ix, b.item), e = map_base_line(ix, b.end);
            if (h != NONE && i != NONE && e != NONE) {
                *out = { h, i, e };
                return true;
            }
        } else {
            // Not an item start in the build: still so when the chunk holding the start was kept.
            const Rva r = ix->an->funcs[f].start;
            const ListingChunk* bc = ix->base_chunks;
            const u32 c = lower_bound(bc, ix->base_count, r + 1, [](const ListingChunk& x) { return x.start; });
            if (c && ix->base_map[c - 1] != NONE && r < ix->ranges[bc[c - 1].range].end) return false;
        }
    }
    lookup_func_lines(ix, f, out);
    if (out->item == NONE) return false;
    if (out->end == NONE) out->end = ix->line_count;
    return true;
}

u64 listing_offset_of(const ListingIndex* ix, Rva rva) {
    if (!ix->range_count) return 0;
    u32 lo = 0, hi = ix->range_count;
    while (hi - lo > 1) {
        const u32 mid = (lo + hi) / 2;
        if (ix->ranges[mid].start <= rva) lo = mid;
        else hi = mid;
    }
    const ListingRange& r = ix->ranges[lo];
    if (rva < r.start) return ix->range_offset[lo];
    if (rva >= r.end) return ix->range_offset[lo + 1];
    return ix->range_offset[lo] + (rva - r.start);
}

Rva listing_rva_of_offset(const ListingIndex* ix, u64 off) {
    if (!ix->range_count) return RVA_NONE;
    if (off >= ix->byte_count) off = ix->byte_count ? ix->byte_count - 1 : 0;
    u32 lo = 0, hi = ix->range_count;
    while (hi - lo > 1) {
        const u32 mid = (lo + hi) / 2;
        if (ix->range_offset[mid] <= off) lo = mid;
        else hi = mid;
    }
    return ix->ranges[lo].start + (Rva)(off - ix->range_offset[lo]);
}

// ---- regions ----

// Alignment filler: int3 / nop runs, zeros, and the bytes of the multi-byte nops compilers pad with
// (0F 1F /0, 66 prefixes, 2E in `66 2E 0F 1F 84 00 ...`). Only asked about bytes nothing references.
static bool padding_bytes(const Image* img, Rva r, u32 size) {
    if (!size || (u64)r + size > img->mem_size) return false;
    for (u32 i = 0; i < size; ++i) {
        switch (img->mem[r + i]) {
            case 0xCC: case 0x90: case 0x00: case 0x0F: case 0x1F: case 0x66: case 0x2E:
            case 0x40: case 0x44: case 0x80: case 0x84: break;
            default: return false;
        }
    }
    return true;
}

static u8 item_region(const ListingIndex* ix, const LsLine& l) {
    const Analysis* a = ix->an;
    const Image* img = &a->prog->img;
    switch (l.kind) {
        case LK_INSN: case LK_OVERLAP: {
            const u32 f = an_func_containing(a, l.rva);
            if (f != NONE) return listing_func_region(f);
            return padding_bytes(img, l.rva, l.size < 16 ? l.size : 16) ? LR_PAD : LR_CODE;
        }
        case LK_STRING: return LR_STRING;
        case LK_IMPORT: return LR_IMPORT;
        case LK_UNINIT: return LR_UNINIT;
        case LK_PTR: case LK_DATA: case LK_TYPED: case LK_FIELD: return LR_DATA;
        case LK_BYTES: case LK_DUP: {
            if (!image_is_exec(img, l.rva) || (a->bytes[l.rva] & (BF_XREF_TO | BF_DATA))) return LR_DATA;
            // A dup run repeats its first byte: one byte says it all.
            return padding_bytes(img, l.rva, l.kind == LK_DUP ? 1 : l.size) ? LR_PAD : LR_UNEXPLORED;
        }
        default: return LR_NONE;
    }
}

u8 listing_region(ListingIndex* ix, u32 line) {
    const LsLine* l = listing_line(ix, line);
    if (!l) return LR_NONE;
    if (l->kind == LK_SEGMENT || (l->kind == LK_BLANK && l->sub == 0)) return LR_NONE;
    if (l->kind == LK_BLANK) {      // the gap after a flow end: its instruction's
        LsLine insn = *l;
        insn.kind = LK_INSN;
        return item_region(ix, insn);
    }
    if (lk_is_item(l->kind) || l->kind == LK_FIELD || l->kind == LK_OVERLAP) return item_region(ix, *l);
    // Header lines (rule, label, xrefs, comments): the item line below them, in the same chunk.
    for (u32 k = 1; k <= LISTING_ITEM_MAX_LINES; ++k) {
        const LsLine* n = listing_line(ix, line + k);
        if (!n) break;
        if (lk_is_item(n->kind)) return item_region(ix, *n);
    }
    return LR_NONE;
}

const char* listing_region_name(u8 region) {
    static const char* const names[LR_COUNT] = { "none", "function", "function", "code", "padding", "data",
                                                 "string", "import", "uninitialized", "unexplored" };
    return region < LR_COUNT ? names[region] : "?";
}

const char* byte_class_name(u8 cls) {
    static const char* const names[BC_COUNT] = { "unexplored", "code", "data", "string", "uninitialized" };
    return cls < BC_COUNT ? names[cls] : "?";
}

const char* listing_name_at(const ListingIndex* ix, Rva rva, char* buf, u32 cap) {
    return ix->db ? db_name_at(ix->db, ix->an, rva, buf, cap) : an_name_at(ix->an, rva, buf, cap);
}

// ---- registers -------------------------------------------------------------------------------------

static bool eq_lower(const char* s, u32 len, const char* lit) {
    for (u32 i = 0; i < len; ++i) {
        char c = s[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        if (c != lit[i] || !lit[i]) return false;
    }
    return lit[len] == 0;
}

static i32 parse_num(const char* s, u32 len) {
    if (!len || len > 2) return -1;
    i32 v = 0;
    for (u32 i = 0; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') return -1;
        v = v * 10 + (s[i] - '0');
    }
    return v;
}

u8 listing_reg_family(const char* s, u32 len) {
    // Legacy registers: families 1..8 (rax rcx rdx rbx rsp rbp rsi rdi), 17 = instruction pointer.
    static const char* const gpr[8][5] = {
        { "rax", "eax", "ax", "al", "ah" }, { "rcx", "ecx", "cx", "cl", "ch" }, { "rdx", "edx", "dx", "dl", "dh" },
        { "rbx", "ebx", "bx", "bl", "bh" }, { "rsp", "esp", "sp", "spl", nullptr }, { "rbp", "ebp", "bp", "bpl", nullptr },
        { "rsi", "esi", "si", "sil", nullptr }, { "rdi", "edi", "di", "dil", nullptr },
    };
    if (len < 2 || len > 6) return 0;
    for (u32 f = 0; f < 8; ++f)
        for (u32 k = 0; k < 5 && gpr[f][k]; ++k)
            if (eq_lower(s, len, gpr[f][k])) return (u8)(1 + f);
    if (eq_lower(s, len, "rip") || eq_lower(s, len, "eip") || eq_lower(s, len, "ip") || eq_lower(s, len, "pc")) return 17;
    if (eq_lower(s, len, "wsp")) return 5;
    if (eq_lower(s, len, "fp")) return 169;
    if (eq_lower(s, len, "lr")) return 170;
    if (eq_lower(s, len, "xzr") || eq_lower(s, len, "wzr")) return 171;
    if (eq_lower(s, len, "cpsr") || eq_lower(s, len, "apsr") || eq_lower(s, len, "spsr") ||
        eq_lower(s, len, "fpscr") || eq_lower(s, len, "nzcv"))
        return 172;
    const char c0 = (char)(s[0] | 0x20);
    if (c0 == 'r') {        // r8..r15 with optional d / w / b suffix, or ARM r0..r7
        u32 n = len;
        const char last = (char)(s[len - 1] | 0x20);
        if (last == 'd' || last == 'w' || last == 'b') --n;
        const i32 v = parse_num(s + 1, n - 1);
        if (v >= 8 && v <= 15) return (u8)(9 + (v - 8));
        if (n == len && v >= 0 && v <= 7) return (u8)(140 + v);
        return 0;
    }
    if (c0 == 'x' || c0 == 'w') {           // ARM64 x0..x30 / w0..w30 (same family per register number)
        const i32 v = parse_num(s + 1, len - 1);
        if (v >= 0 && v <= 30) return (u8)(140 + v);
    }
    if (c0 == 'v' || c0 == 'q' || c0 == 'd' || c0 == 's' || c0 == 'h' || c0 == 'b') {    // ARM FP/SIMD v0..v31 etc.
        const i32 v = parse_num(s + 1, len - 1);
        if (v >= 0 && v <= 31) return (u8)(180 + v);
    }
    struct Bank { const char* prefix; u32 plen; i32 max; u8 base; };
    static const Bank banks[] = {
        { "xmm", 3, 31, 32 }, { "ymm", 3, 31, 32 }, { "zmm", 3, 31, 32 }, { "k", 1, 7, 64 }, { "st", 2, 7, 72 },
        { "mm", 2, 7, 80 }, { "cr", 2, 15, 96 }, { "dr", 2, 15, 112 }, { "tmm", 3, 7, 128 },
    };
    for (const Bank& b : banks) {
        if (len <= b.plen) continue;
        bool pre = true;
        for (u32 i = 0; i < b.plen; ++i)
            if ((char)(s[i] | 0x20) != b.prefix[i]) { pre = false; break; }
        if (!pre) continue;
        const i32 v = parse_num(s + b.plen, len - b.plen);
        if (v >= 0 && v <= b.max) return (u8)(b.base + v);
    }
    static const char* const segs[] = { "es", "cs", "ss", "ds", "fs", "gs" };
    for (u32 i = 0; i < ARRAY_COUNT(segs); ++i)
        if (eq_lower(s, len, segs[i])) return (u8)(88 + i);
    return 0;
}

// ---- formatting ------------------------------------------------------------------------------------

static constexpr char HEX_UPPER[16] = { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F' };

static void put(LsLineText* t, const char* s, u32 n, u8 kind, Rva ref = RVA_NONE, u8 family = 0) {
    if (t->len + 1 >= LINE_TEXT_MAX) return;
    if (n > LINE_TEXT_MAX - 1 - t->len) n = LINE_TEXT_MAX - 1 - t->len;
    if (!n) return;
    memcpy(t->text + t->len, s, n);
    if (kind != 0xFF && t->tok_count < LINE_TOKS_MAX) t->toks[t->tok_count++] = { (u16)t->len, (u16)n, kind, family, 0xFF, 0, ref };
    t->len += n;
    t->text[t->len] = 0;
}

static void put_hex_padded(LsLineText* t, u64 v, u32 digits, u8 kind, Rva ref = RVA_NONE) {
    char buf[20];
    u32 n = 0;
    u64 x = v;
    do { buf[n++] = HEX_UPPER[x & 15]; x >>= 4; } while (x && n < 16);
    while (n < digits && n < 16) buf[n++] = '0';
    for (u32 i = 0; i < n / 2; ++i) { const char c = buf[i]; buf[i] = buf[n - 1 - i]; buf[n - 1 - i] = c; }
    put(t, buf, n, kind, ref);
}

static void put_hex_0x(LsLineText* t, u64 v, u32 min_digits, u8 kind, Rva ref = RVA_NONE) {
    char buf[22];
    buf[0] = '0';
    buf[1] = 'x';
    u32 n = 0;
    u64 x = v;
    do { buf[2 + n++] = HEX_UPPER[x & 15]; x >>= 4; } while (x && n < 16);
    while (n < min_digits && n < 16) buf[2 + n++] = '0';
    for (u32 i = 0; i < n / 2; ++i) { const char c = buf[2 + i]; buf[2 + i] = buf[2 + n - 1 - i]; buf[2 + n - 1 - i] = c; }
    put(t, buf, 2 + n, kind, ref);
}

static void putf(LsLineText* t, u8 kind, Rva ref, const char* fmt, ...) {
    char buf[300];
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) put(t, buf, (u32)n < sizeof(buf) ? (u32)n : (u32)sizeof(buf) - 1, kind, ref);
}

static void pad_to(LsLineText* t, u32 col) {
    if (t->len >= col) col = t->len + 1;
    while (t->len < col && t->len + 1 < LINE_TEXT_MAX) t->text[t->len++] = ' ';
    t->text[t->len] = 0;
}

static void put_sp(LsLineText* t) {
    if (t->len + 1 < LINE_TEXT_MAX) { t->text[t->len++] = ' '; t->text[t->len] = 0; }
}

static constexpr u8 RAW = 0xFF;      // text without a token (spaces)

static const char* func_name_of(const ListingIndex* ix, u32 f, char* buf, u32 cap) {
    return ix->db ? db_func_name(ix->db, ix->an, f, buf, cap) : an_func_name(ix->an, f, buf, cap);
}

namespace {
struct Captured {               // names the formatter printed for addresses (one instruction prints few)
    const ListingIndex* ix;
    const Analysis* a;
    const char* name[4];
    Rva rva[4];
    char buf[4][256];
    u32 n;
};
}  // namespace

static const char* capture_symbolize(void* user, u64 va) {
    Captured* c = (Captured*)user;
    const Rva rva = image_rva(&c->a->prog->img, va);
    if (rva == RVA_NONE || c->n >= 4) return nullptr;
    const char* name = listing_name_at(c->ix, rva, c->buf[c->n], sizeof(c->buf[0]));
    if (!name) return nullptr;
    c->name[c->n] = name;
    c->rva[c->n] = rva;
    ++c->n;
    return name;
}

static bool ident_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '?' || c == '@' ||
           c == '$' || c == '.';
}

static bool is_prefix_word(const char* s, u32 len) {
    static const char* const prefixes[] = { "rep", "repe", "repz", "repne", "repnz", "lock", "bnd", "notrack", "xacquire", "xrelease" };
    for (const char* p : prefixes)
        if (eq_lower(s, len, p)) return true;
    return false;
}

static bool is_keyword(const char* s, u32 len) {
    static const char* const words[] = { "ptr", "byte", "word", "dword", "qword", "tbyte", "fword", "oword", "xmmword", "ymmword",
                                         "zmmword", "far", "near", "short", "offset", "dup" };
    for (const char* w : words)
        if (eq_lower(s, len, w)) return true;
    return false;
}

static u8 flow_token(u8 flow) {
    switch (flow) {
        case FLOW_CALL: case FLOW_CALL_IND: case FLOW_CALL_NORET: return LT_CALL;
        case FLOW_JMP: case FLOW_JCC: case FLOW_JMP_IND: case FLOW_JMP_TABLE: return LT_JUMP;
        case FLOW_RET: return LT_RET;
        case FLOW_TRAP: case FLOW_INVALID: return LT_TRAP;
        default: return LT_MNEMONIC;
    }
}

// Name token kind for an address: functions, imports, other names.
static u8 name_kind(const Analysis* a, Rva rva) {
    if (rva < a->prog->img.mem_size && (a->bytes[rva] & BF_FUNC_START)) return LT_FUNC;
    if (const Symbol* s = program_symbol_at(a->prog, rva)) return s->kind == SYM_IMPORT ? LT_IMPORT : LT_FUNC;
    if (rva < a->prog->img.mem_size && (a->bytes[rva] & BF_STRING)) return LT_STRING;
    return LT_NAME;
}

static bool is_vm_reg(const char* s, u32 len) {
    if (len < 2 || len > 4 || (s[0] != 'v' && s[0] != 'p')) return false;
    for (u32 i = 1; i < len; ++i)
        if (s[i] < '0' || s[i] > '9') return false;
    return true;
}

// Tokenizes an instruction's formatted text into `t`, padding the mnemonic to 8 columns (16 for bytecode).
static void put_insn_text(LsLineText* t, const ListingIndex* ix, Rva insn, const ListingFormat* fmt, const char* s, const Captured* cap,
                          u8 flow, bool is_vm) {
    const Analysis* a = ix->an;
    Database* db = (Database*)ix->db;
    const bool equates = !is_vm && db && !fmt->no_equates && db->tables[UT_EQUATE].count &&
                         db_lower_bound(db, UT_EQUATE, insn) < db->tables[UT_EQUATE].count &&
                         db->tables[UT_EQUATE].data[db_lower_bound(db, UT_EQUATE, insn)].rva == insn;
    const bool stack_vars = !is_vm && db && !fmt->no_equates && (db->tables[UT_STACKVAR].count || db->tables[UT_VARNAME].count);
    u8 operand = 0;
    int depth = 0;
    const Image* img = &a->prog->img;
    const u32 n = (u32)strlen(s);
    u32 i = 0;
    // Mnemonic, with prefixes ("rep stosb", "lock xadd").
    while (i < n && s[i] != ' ') ++i;
    u32 m = i;
    if (!is_vm && is_prefix_word(s, m) && m < n) {
        u32 j = m + 1;
        while (j < n && s[j] != ' ') ++j;
        m = j;
    }
    const u32 col = t->len;
    put(t, s, m, flow_token(flow));
    i = m;
    while (i < n && s[i] == ' ') ++i;
    if (i < n) pad_to(t, col + (is_vm ? 16u : 8u));
    while (i < n) {
        const char c = s[i];
        if (c == ' ') { put(t, " ", 1, RAW); ++i; continue; }
        if (c == '[') ++depth;
        else if (c == ']') --depth;
        else if (c == ',' && depth == 0) ++operand;
        const u32 tok_before = t->tok_count;
        // Inline comments in bytecode disassembly (`// localName` in JVM, `# line N` in Python).
        if (is_vm && ((c == '/' && i + 1 < n && s[i + 1] == '/') || (c == '#' && i > 0 && s[i - 1] == ' '))) {
            put(t, s + i, n - i, LT_COMMENT, RVA_NONE);
            break;
        }
        // Quoted string literal inside bytecode operands (ldc "...", ldstr "...", LOAD_CONST ('...')).
        if (is_vm && (c == '"' || c == '\'')) {
            u32 j = i + 1;
            while (j < n && s[j] != c) {
                if (s[j] == '\\' && j + 1 < n) ++j;
                ++j;
            }
            if (j < n) ++j;
            put(t, s + i, j - i, LT_STRING, RVA_NONE);
            i = j;
            continue;
        }
        // A name the formatter printed for an address (may contain any characters).
        bool named = false;
        for (u32 k = 0; k < cap->n && !named; ++k) {
            const u32 len = (u32)strlen(cap->name[k]);
            if (len && i + len <= n && !memcmp(s + i, cap->name[k], len) && (i + len == n || !ident_char(s[i + len]))) {
                put(t, s + i, len, name_kind(a, cap->rva[k]), cap->rva[k]);
                i += len;
                named = true;
            }
        }
        if (named) continue;
        if (c >= '0' && c <= '9') {
            u32 j = i;
            while (j < n && ident_char(s[j]) && s[j] != '.') ++j;
            char tmp[32];
            const u32 len = j - i < 31 ? j - i : 31;
            memcpy(tmp, s + i, len);
            tmp[len] = 0;
            const u64 v = _strtoui64(tmp, nullptr, 0);
            Rva ref = is_vm ? RVA_NONE : image_rva(img, v);
            if (ref != RVA_NONE && img->base == 0 && v < 0x100) ref = RVA_NONE;     // small constants in raw images
            char eq[128];
            const char* name = equates ? db_equate_for(db, insn, operand, v, v > 0xFFFFFFFFull ? 8 : 4, eq, sizeof(eq)) : nullptr;
            const char* slot = !name && depth > 0 && stack_vars ? stack_operand_name(db, a, insn, operand, eq, sizeof(eq)) : nullptr;
            if (slot) {
                // [rbp-0x10] -> [rbp+name], [x29, #-0x10] -> [x29, #name]: the name stands for the whole displacement.
                if (t->len >= 2 && t->text[t->len - 2] == '#' && t->text[t->len - 1] == '-') {
                    --t->len;
                    t->text[t->len] = 0;
                    if (t->tok_count && t->toks[t->tok_count - 1].start == t->len) --t->tok_count;
                } else if (t->len && t->text[t->len - 1] == '-') {
                    t->text[t->len - 1] = '+';
                }
                put(t, slot, (u32)strlen(slot), LT_LABEL, RVA_NONE);
            } else if (name) put(t, name, (u32)strlen(name), LT_NUM, RVA_NONE);
            else put(t, s + i, j - i, LT_NUM, ref);
            if (t->tok_count > tok_before) {
                t->toks[t->tok_count - 1].operand = operand;
                t->toks[t->tok_count - 1].equate = name != nullptr;
            }
            i = j;
            continue;
        }
        if (ident_char(c)) {
            u32 j = i;
            while (j < n && ident_char(s[j])) ++j;
            const u8 fam = is_vm ? 0 : listing_reg_family(s + i, j - i);
            const u8 kind = is_vm ? (is_vm_reg(s + i, j - i) ? LT_REG : LT_NAME)
                                  : (fam ? LT_REG : is_keyword(s + i, j - i) ? LT_KEYWORD : LT_NAME);
            put(t, s + i, j - i, kind, RVA_NONE, fam);
            if (t->tok_count > tok_before) t->toks[t->tok_count - 1].operand = operand;
            i = j;
            continue;
        }
        put(t, s + i, 1, LT_PUNCT);
        ++i;
    }
}

// Any patched byte in [rva, rva + size) (database UT_PATCH records).
static bool item_patched(const ListingIndex* ix, Rva rva, u32 size) {
    if (!ix->db || !ix->db->tables[UT_PATCH].count) return false;
    const Vec<UserRec>& t = ix->db->tables[UT_PATCH];
    const u32 i = db_lower_bound(ix->db, UT_PATCH, rva);
    return i < t.count && t.data[i].rva - rva < (size ? size : 1);
}

// C type text on one line: an anonymous record prints its whole definition, so whitespace runs become one space and
// long text is cut ("union { unsigned long long value; }").
static void put_type(LsLineText* t, const char* s) {
    char buf[96];
    u32 n = 0;
    bool space = false;
    for (const char* p = s; *p && n < sizeof(buf) - 4; ++p) {
        if (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t') { space = n != 0; continue; }
        if (space) buf[n++] = ' ';
        space = false;
        buf[n++] = *p;
    }
    if (n >= sizeof(buf) - 4) { memcpy(buf + n, "...", 3); n += 3; }
    put(t, buf, n, LT_KEYWORD);
}

static void put_addr(LsLineText* t, const ListingIndex* ix, Rva rva, bool patched = false, bool raw = false) {
    if (raw) {
        const u64 v = ix->an->prog->img.base + rva;
        const u32 digits = ix->addr_digits;
        char buf[20];
        u32 n = 0;
        u64 x = v;
        do { buf[n++] = HEX_UPPER[x & 15]; x >>= 4; } while (x && n < 16);
        while (n < digits && n < 16) buf[n++] = '0';
        if (t->len + n < LINE_TEXT_MAX) {
            char* dst = t->text + t->len;
            for (u32 i = 0; i < n; ++i) dst[i] = buf[n - 1 - i];
            t->len += n;
            t->text[t->len] = 0;
            return;
        }
    }
    put_hex_padded(t, ix->an->prog->img.base + rva, ix->addr_digits, raw ? RAW : (patched ? LT_PATCH : LT_ADDR));
}

static void put_bytes(LsLineText* t, const Image* img, Rva rva, u32 size, bool patched, bool raw = false) {
    char buf[32];
    u32 n = 0;
    const u32 shown = size < BYTES_SHOWN ? size : BYTES_SHOWN;
    for (u32 i = 0; i < shown && rva + i < img->mem_size; ++i) {
        if (i) buf[n++] = ' ';
        const u8 b = img->mem[rva + i];
        buf[n++] = HEX_UPPER[b >> 4];
        buf[n++] = HEX_UPPER[b & 15];
    }
    if (size > BYTES_SHOWN && n < sizeof(buf) - 1) buf[n++] = '+';
    if (raw) {
        if (n && t->len + n < LINE_TEXT_MAX) {
            memcpy(t->text + t->len, buf, n);
            t->len += n;
            t->text[t->len] = 0;
        }
        return;
    }
    if (n) put(t, buf, n, patched ? LT_PATCH : LT_BYTES);
}

// Fast sequential lookup for an_insn_at (hits in O(1) during linear listing / search scans).
static u32 fast_insn_at(const Analysis* a, Rva r) {
    static thread_local const Analysis* t_an;
    static thread_local const Insn* t_ptr;
    static thread_local u32 t_cnt;
    static thread_local u32 t_idx;
    if (t_an == a && t_ptr == a->insns && t_cnt == a->insn_count) {
        if (t_idx < t_cnt && a->insns[t_idx].rva == r) return t_idx;
        if (t_idx + 1 < t_cnt && a->insns[t_idx + 1].rva == r) return ++t_idx;
        if (t_idx + 2 < t_cnt && a->insns[t_idx + 2].rva == r) { t_idx += 2; return t_idx; }
    }
    const u32 i = an_insn_at(a, r);
    t_an = a;
    t_ptr = a->insns;
    t_cnt = a->insn_count;
    if (i != NONE) t_idx = i;
    return i;
}

static const char* xref_word(u8 kind) {
    switch (kind) {
        case XREF_CALL: return "call";
        case XREF_JUMP: return "jump";
        case XREF_READ: return "read";
        case XREF_WRITE: return "write";
        case XREF_OFFSET: return "offset";
        case XREF_DATA_PTR: return "ptr";
        default: return "ref";
    }
}

// "sub_140001000+1C" for an address inside a function, else the address's name or hex.
static void put_location(LsLineText* t, const ListingIndex* ix, Rva rva) {
    const Analysis* a = ix->an;
    char name[256], text[300];
    const u32 f = an_func_containing(a, rva);
    if (f != NONE) {
        const char* fn = func_name_of(ix, f, name, sizeof(name));
        const Rva start = a->funcs[f].start;
        if (rva == start) snprintf(text, sizeof(text), "%s", fn);
        else if (rva > start) snprintf(text, sizeof(text), "%s+%X", fn, rva - start);
        else snprintf(text, sizeof(text), "%s-%X", fn, start - rva);
        put(t, text, (u32)strlen(text), LT_NAME, rva);
        return;
    }
    if (const char* n = listing_name_at(ix, rva, name, sizeof(name))) {
        put(t, n, (u32)strlen(n), LT_NAME, rva);
        return;
    }
    putf(t, LT_NUM, rva, "%llX", (unsigned long long)(a->prog->img.base + rva));
}

void listing_format(ListingIndex* ix, const LsLine* line, const ListingFormat* fmt, LsLineText* t) {
    t->len = 0;
    t->tok_count = 0;
    t->text[0] = 0;
    const Analysis* a = ix->an;
    const Program* p = a->prog;
    const Image* img = &p->img;
    const Rva r = line->rva;
    const bool raw = fmt->search_text;
    const u32 bytes_w = fmt->show_bytes ? BYTES_SHOWN * 3 + 2 : 0;
    t->body_col = ix->addr_digits + 2 + bytes_w;
    const u32 item_col = t->body_col + 4;
    const u32 comment_col = item_col + 40;
    auto pad = [&](u32 col) { if (raw) put_sp(t); else pad_to(t, col); };
    auto tok = [&](u8 k) -> u8 { return raw ? RAW : k; };
    char name[256], buf[512];

    if (line->kind == LK_BLANK) return;
    if (line->kind == LK_RULE) {     // drawn as a rule by the view; text for copies
        pad(t->body_col);
        put(t, "; ---------------------------------------------------------------", 65, tok(LT_COMMENT));
        return;
    }
    const bool patched = !raw && lk_is_item(line->kind) && item_patched(ix, r, line->size);
    put_addr(t, ix, r, patched, raw);
    switch (line->kind) {
        case LK_SEGMENT: {
            const Segment* s = image_segment_at(img, r);
            pad(t->body_col);
            put(t, "; segment ", 10, tok(LT_COMMENT));
            if (s) {
                put(t, seg_display_name(s), (u32)strlen(seg_display_name(s)), tok(LT_SEGMENT), r);
                putf(t, tok(LT_COMMENT), RVA_NONE, "  %llX-%llX  size 0x%X  %c%c%c%s", (unsigned long long)(img->base + s->rva),
                     (unsigned long long)(img->base + s->rva + s->vsize), s->vsize, (s->flags & SEG_READ) ? 'r' : '-',
                     (s->flags & SEG_WRITE) ? 'w' : '-', (s->flags & SEG_EXEC) ? 'x' : '-',
                     s->file_size < s->vsize ? (s->file_size ? "  (partly uninitialized)" : "  (uninitialized)") : "");
            }
            return;
        }
        case LK_LABEL: {
            pad(t->body_col);
            const char* n = listing_name_at(ix, r, name, sizeof(name));
            if (!n) { snprintf(name, sizeof(name), "loc_%llX", (unsigned long long)(img->base + r)); n = name; }
            const bool func = (a->bytes[r] & BF_FUNC_START) != 0;
            u8 kind = RAW;
            if (!raw) {
                const Symbol* sym = program_symbol_at(p, r);
                kind = func ? LT_FUNC : sym && sym->kind == SYM_IMPORT ? LT_IMPORT : sym ? LT_FUNC
                     : ix->db && db_user_name(ix->db, r) ? LT_FUNC : LT_LABEL;
            }
            put(t, n, (u32)strlen(n), kind, r);
            put(t, ":", 1, tok(LT_PUNCT));
            u32 first;
            const u32 nx = an_xrefs_to(a, r, &first);
            const u32 f = func ? an_func_at(a, r) : NONE;
            const u32 label_comment = t->len + 4 > item_col + 20 ? t->len + 4 : item_col + 20;
            if (f != NONE) {
                pad(label_comment);
                putf(t, tok(LT_COMMENT), RVA_NONE, "; function, 0x%X bytes, %u xref%s%s%s", a->funcs[f].end - a->funcs[f].start, nx, nx == 1 ? "" : "s",
                     (a->funcs[f].flags & FN_NORETURN) ? ", noreturn" : "", (a->funcs[f].flags & FN_THUNK) ? ", thunk" : "");
            } else if (nx) {
                pad(label_comment);
                putf(t, tok(LT_COMMENT), RVA_NONE, "; %u xref%s", nx, nx == 1 ? "" : "s");
            }
            return;
        }
        case LK_XREF: {
            u32 first;
            const u32 nx = an_xrefs_to(a, r, &first);
            if (line->sub >= nx) return;
            const Xref& x = a->xrefs[first + line->sub];
            pad(item_col);
            put(t, "; xref ", 7, tok(LT_COMMENT));
            if (raw) {
                const char* w = xref_word(x.kind);
                put(t, w, (u32)strlen(w), RAW);
                put_sp(t);
            } else {
                putf(t, LT_KEYWORD, RVA_NONE, "%-6s ", xref_word(x.kind));
            }
            put_location(t, ix, x.from);
            return;
        }
        case LK_COMMENT: {
            const char* c = ix->db ? db_comment_at(ix->db, r, (line->sub & 0x80) ? CMT_FUNC : CMT_PRE) : nullptr;
            const u32 want = line->sub & 0x7F;
            for (u32 i = 0; c && i < want; ++i) {       // the line-th line of the comment
                c = strchr(c, '\n');
                if (c) ++c;
            }
            if (!c) return;
            const char* e = strchr(c, '\n');
            u32 len = e ? (u32)(e - c) : (u32)strlen(c);
            if (want + 1 == LISTING_COMMENT_LINES && e && e[1]) len = (u32)strlen(c);     // the rest on the last line
            pad((line->sub & 0x80) ? t->body_col : item_col);
            put(t, "; ", 2, tok(LT_COMMENT));
            for (u32 i = 0; i < len && t->len + 2 < LINE_TEXT_MAX; ++i) {      // newlines folded into the last line
                const char ch = c[i] == '\n' || c[i] == '\r' ? ' ' : c[i];
                put(t, &ch, 1, tok(LT_COMMENT));
            }
            return;
        }
        case LK_OVERLAP: {
            u32 first;
            const u32 nov = an_overlaps_in(a, r, r + line->size, &first);
            if (line->field >= nov) return;
            const OverlapInsn& ov = a->overlaps[first + line->field];
            t->len = 0;
            t->tok_count = 0;
            put_addr(t, ix, ov.rva, false, raw);
            if (fmt->show_bytes) {
                pad(ix->addr_digits + 2);
                put_bytes(t, img, ov.rva, ov.len, false, raw);
            }
            pad(t->body_col + 2);
            put(t, "~", 1, tok(LT_COMMENT));
            pad(item_col);
            an_format_insn(a, ov.rva, buf, sizeof(buf));
            const char* sp = strchr(buf, ' ');
            const u32 mn = sp ? (u32)(sp - buf) : (u32)strlen(buf);
            put(t, buf, mn, tok(LT_COMMENT));
            if (sp) {
                while (*sp == ' ') ++sp;
                pad(item_col + 8);
                put(t, sp, (u32)strlen(sp), tok(LT_COMMENT), ov.target);
            }
            pad(comment_col);
            putf(t, tok(LT_COMMENT), RVA_NONE, "; overlapping, inside %llX", (unsigned long long)(img->base + ov.overlapped));
            return;
        }
        case LK_FIELD: {
            u32 nf = 0;
            const DataLine* fields = typed_lines(ix, r, &nf);
            if (line->field >= nf) return;
            const DataLine& f = fields[line->field];
            t->len = 0;
            t->tok_count = 0;
            put_addr(t, ix, f.rva, false, raw);
            if (fmt->show_bytes && f.value[0]) {
                pad(ix->addr_digits + 2);
                put_bytes(t, img, f.rva, f.size, false, raw);
            }
            pad(item_col + 2 * f.depth);
            if (f.name[0]) put(t, f.name, (u32)strlen(f.name), tok(LT_LABEL));
            pad(item_col + 24);
            put_type(t, f.type);
            if (f.value[0]) {
                pad(comment_col);
                put(t, "= ", 2, tok(LT_PUNCT));
                put(t, f.value, (u32)strlen(f.value), tok(f.value[0] == '"' ? LT_STRING : LT_NUM));
            }
            return;
        }
        case LK_XREF_MORE: {
            u32 first;
            const u32 nx = an_xrefs_to(a, r, &first);
            pad(item_col);
            putf(t, tok(LT_COMMENT), RVA_NONE, "; ... %u more (Xrefs panel)", nx > LISTING_XREF_LINES ? nx - LISTING_XREF_LINES : 0);
            return;
        }
        default: break;
    }

    // Item lines.
    if (fmt->show_bytes && line->kind != LK_UNINIT) {
        pad(ix->addr_digits + 2);
        put_bytes(t, img, r, line->size, patched, raw);
    }
    pad(item_col);
    const char* dx = ix->ptr_size == 8 ? "dq" : ix->ptr_size == 2 ? "dw" : "dd";
    switch (line->kind) {
        case LK_INSN: {
            const u32 i = fast_insn_at(a, r);
            const u8 flow = i != NONE ? a->insns[i].flow : FLOW_NONE;
            Captured cap;
            cap.ix = ix;
            cap.a = a;
            cap.n = 0;
            const u32 left = img->mem_size - r;
            const bool is_vm = an_is_vm_code(a, r);
            if (is_vm) {          // bytecode: the ISA table (fmt/vm/isa.h)
                IsaCtx ic;
                const u8 isa = isa_ctx_at(img, r, &ic);
                isa_format_text(&ic, isa, r, buf, sizeof(buf), capture_symbolize, &cap);
            } else {
                const u8 isa = an_isa_at(a, r);
                if (isa_is_arm(isa)) {
                    IsaCtx ic;
                    isa_ctx_at(img, r, &ic);
                    if (!isa_desc(isa) || !isa_format_text(&ic, isa, r, buf, sizeof(buf), capture_symbolize, &cap))
                        arch_format(isa, img->mem + r, left < 4 ? left : 4, img->base + r, buf, sizeof(buf),
                                    capture_symbolize, &cap);
                } else {
                    const u64 cs = a->seg_run_count ? an_cs_base(a, r) : X86_CS_UNKNOWN;
                    x86_format_cs(img->arch, img->mem + r, left < 15 ? left : 15, img->base + r, cs, buf, sizeof(buf),
                                  capture_symbolize, &cap);
                }
            }
            const Database* db = ix->db;
            const bool need_tok = !raw || (db && !fmt->no_equates && (
                (db->tables[UT_EQUATE].count && db_lower_bound(db, UT_EQUATE, r) < db->tables[UT_EQUATE].count &&
                 db->tables[UT_EQUATE].data[db_lower_bound(db, UT_EQUATE, r)].rva == r) ||
                db->tables[UT_STACKVAR].count || db->tables[UT_VARNAME].count));
            if (need_tok) put_insn_text(t, ix, r, fmt, buf, &cap, flow, is_vm);
            else put(t, buf, (u32)strlen(buf), RAW);
            const Rva target = i != NONE ? a->insns[i].target : RVA_NONE;
            if (target != RVA_NONE && target < img->mem_size && (a->bytes[target] & BF_STRING)) {
                const u32 s = an_string_at(a, target);
                if (s != NONE) {
                    an_string_text(a, s, buf, 100);
                    pad(comment_col);
                    put(t, "; ", 2, tok(LT_COMMENT));
                    putf(t, tok(LT_STRING), target, "%s\"%s\"", a->strings[s].enc == STR_UTF16 ? "L" : "", buf);
                }
            }
            break;
        }
        case LK_STRING: {
            const u32 s = an_string_at(a, r);
            put(t, s != NONE && a->strings[s].enc == STR_UTF16 ? "du" : "db", 2, tok(LT_KEYWORD));
            put(t, " ", 1, RAW);
            if (s != NONE) {
                an_string_text(a, s, buf, 300);
                putf(t, tok(LT_STRING), RVA_NONE, "\"%s\"", buf);
                put(t, ", ", 2, tok(LT_PUNCT));
                put(t, "0", 1, tok(LT_NUM));
            }
            break;
        }
        case LK_PTR: {
            u64 v = 0;
            image_read_ptr(img, r, &v);
            if (ix->ptr_size == 2) v &= 0xFFFF;
            put(t, dx, 2, tok(LT_KEYWORD));
            put(t, " ", 1, RAW);
            const Rva target = image_rva(img, v);
            const char* n = target != RVA_NONE ? listing_name_at(ix, target, name, sizeof(name)) : nullptr;
            if (n) {
                put(t, "offset", 6, tok(LT_KEYWORD));
                put(t, " ", 1, RAW);
                put(t, n, (u32)strlen(n), raw ? RAW : name_kind(a, target), target);
            } else {
                put_hex_0x(t, v, 1, tok(LT_NUM), target);
            }
            break;
        }
        case LK_IMPORT: {
            put(t, dx, 2, tok(LT_KEYWORD));
            put(t, " ", 1, RAW);
            put(t, "?", 1, tok(LT_PUNCT));
            for (u32 i = 0; i < img->import_count; ++i) {
                const Import& im = img->imports[i];
                if (im.iat != r) continue;
                pad(comment_col);
                put(t, "; import ", 9, tok(LT_COMMENT));
                if (im.name && !im.by_ordinal) putf(t, tok(LT_IMPORT), r, "%s!%s", im.dll ? im.dll : "?", import_display_name(&im));
                else putf(t, tok(LT_IMPORT), r, "%s#%u", im.dll ? im.dll : "?", im.ordinal);
                if (im.delayed) put(t, " (delay-load)", 13, tok(LT_COMMENT));
                break;
            }
            break;
        }
        case LK_BYTES: {
            if (raw) {
                char outb[96];
                u32 on = 0;
                outb[on++] = 'd'; outb[on++] = 'b'; outb[on++] = ' ';
                char ascii[16];
                u32 na = 0;
                for (u32 i = 0; i < line->size && r + i < img->mem_size && on + 8 < sizeof(outb); ++i) {
                    const u8 b = img->mem[r + i];
                    if (i) { outb[on++] = ','; outb[on++] = ' '; }
                    outb[on++] = '0'; outb[on++] = 'x';
                    outb[on++] = HEX_UPPER[b >> 4];
                    outb[on++] = HEX_UPPER[b & 15];
                    if (na < sizeof(ascii) - 1) ascii[na++] = b >= 0x20 && b < 0x7F ? (char)b : '.';
                }
                if (on + 3 + na < sizeof(outb)) {
                    outb[on++] = ' '; outb[on++] = ';'; outb[on++] = ' ';
                    memcpy(outb + on, ascii, na);
                    on += na;
                }
                put(t, outb, on, RAW);
                break;
            }
            put(t, "db", 2, tok(LT_KEYWORD));
            put(t, " ", 1, RAW);
            char ascii[16];
            u32 na = 0;
            for (u32 i = 0; i < line->size && r + i < img->mem_size; ++i) {
                const u8 b = img->mem[r + i];
                if (i) put(t, ", ", 2, tok(LT_PUNCT));
                char hx[4] = { '0', 'x', HEX_UPPER[b >> 4], HEX_UPPER[b & 15] };
                put(t, hx, 4, tok(LT_NUM));
                if (na < sizeof(ascii) - 1) ascii[na++] = b >= 0x20 && b < 0x7F ? (char)b : '.';
            }
            ascii[na] = 0;
            pad(comment_col);
            put(t, "; ", 2, tok(LT_COMMENT));
            put(t, ascii, na, tok(LT_COMMENT));
            break;
        }
        case LK_DUP:
            put(t, "db", 2, tok(LT_KEYWORD));
            put(t, " ", 1, RAW);
            put_hex_0x(t, line->size, 1, tok(LT_NUM));
            put(t, " ", 1, RAW);
            put(t, "dup", 3, tok(LT_KEYWORD));
            put(t, "(", 1, tok(LT_PUNCT));
            put_hex_0x(t, r < img->mem_size ? img->mem[r] : 0, 2, tok(LT_NUM));
            put(t, ")", 1, tok(LT_PUNCT));
            break;
        case LK_UNINIT:
            put(t, "db", 2, tok(LT_KEYWORD));
            put(t, " ", 1, RAW);
            put_hex_0x(t, line->size, 1, tok(LT_NUM));
            put(t, " ", 1, RAW);
            put(t, "dup", 3, tok(LT_KEYWORD));
            put(t, "(?)", 3, tok(LT_PUNCT));
            break;
        case LK_TYPED: {
            DataLine head;              // the item's own line (the fields are rendered only when expanded)
            Database* db = (Database*)ix->db;
            const u32 nl = db ? db_data_lines(db, a, r, &head, 1) : 0;
            if (!nl) { put(t, "?", 1, tok(LT_PUNCT)); break; }
            put_type(t, head.type);
            put(t, " ", 1, RAW);
            if (head.value[0]) {
                put(t, head.value, (u32)strlen(head.value), tok(head.value[0] == '"' ? LT_STRING : LT_NUM));
                break;
            }
            const bool open = item_expanded(ix, r);
            put(t, open ? "{" : "{...}", open ? 1 : 5, tok(LT_PUNCT));
            pad(comment_col);
            const TypeTable* tt = db_types(db);
            const Type* x = type_get(tt, types_resolve(tt, db_type_at(db, r, nullptr)));
            const char* what = x->kind == TK_ARRAY ? "element" : "field";
            putf(t, tok(LT_COMMENT), RVA_NONE, "; %u %s%s, 0x%X bytes", x->count, what, x->count == 1 ? "" : "s", line->size);
            if (open && nl > LISTING_FIELD_LINES + 1) putf(t, tok(LT_COMMENT), RVA_NONE, " (first %u lines shown)", LISTING_FIELD_LINES);
            break;
        }
        case LK_DATA: {
            const u32 elem = line->sub == 2 || line->sub == 4 || line->sub == 8 ? line->sub : 1;
            static const char* const dir[9] = { "db", "db", "dw", "db", "dd", "db", "db", "db", "dq" };
            put(t, dir[elem], 2, tok(LT_KEYWORD));
            put(t, " ", 1, RAW);
            for (u32 off = 0; off + elem <= line->size && r + off + elem <= img->mem_size; off += elem) {
                u64 v = 0;
                memcpy(&v, img->mem + r + off, elem);
                if (off) put(t, ", ", 2, tok(LT_PUNCT));
                const Rva target = elem == ix->ptr_size ? image_rva(img, v) : RVA_NONE;
                const char* n = target != RVA_NONE ? listing_name_at(ix, target, name, sizeof(name)) : nullptr;
                if (n) {
                    put(t, "offset", 6, tok(LT_KEYWORD));
                    put(t, " ", 1, RAW);
                    put(t, n, (u32)strlen(n), raw ? RAW : name_kind(a, target), target);
                } else {
                    put_hex_0x(t, v, elem * 2, tok(LT_NUM));
                }
            }
            break;
        }
        default: break;
    }
    // The user's end-of-line comment, else the analysis' automatic one (syscall name / number, overlap note).
    if (const char* c = ix->db && ix->db->tables[UT_COMMENT].count ? db_comment_at(ix->db, r, CMT_EOL) : nullptr) {
        pad(t->len < comment_col ? comment_col : t->len + 2);
        put(t, "; ", 2, tok(LT_COMMENT));
        u32 len = (u32)strlen(c);
        if (const char* e = strchr(c, '\n')) len = (u32)(e - c);
        put(t, c, len, tok(LT_COMMENT));
    } else if (line->kind == LK_INSN &&
               (a->syscall_count || a->dynimport_count || (r < img->mem_size && (a->bytes[r] & BF_OVERLAP)))) {
        char ab[160];
        if (const char* ac = an_auto_comment(a, r, ab, sizeof(ab))) {
            pad(t->len < comment_col ? comment_col : t->len + 2);
            put(t, "; ", 2, tok(LT_COMMENT));
            put(t, ac, (u32)strlen(ac), tok(LT_COMMENT));
        }
    }
}
