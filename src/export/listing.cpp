// Listing text export: one line per instruction / string / data row, in address order per segment. A listing is tens
// of MiB for a large program: rows are written straight into the buffer (no printf for the common rows) and, when the
// callbacks allow it, pieces of the address range are formatted on jobs and joined in order.
#include "export/export.h"
#include "core/jobs.h"
#include <atomic>
#include <string.h>

constexpr u32 LISTING_XREFS = 4;        // xrefs shown above a function / label
constexpr u32 LISTING_THREADS = 16;
constexpr Rva PIECE = 64 * 1024;        // image bytes per job piece
constexpr u32 BYTES_COL = 24;           // width of the instruction bytes column
constexpr u32 INSN_TEXT = 256;          // capacity for one formatted instruction
constexpr u32 STRING_TEXT = 512;        // capacity for one escaped string literal

// ---- row writers: room() for the longest result, append through the pointer, then end_at() ----

static char* room(OutBuf* o, u32 n) {
    if (o->failed) return nullptr;
    const u64 need = (u64)o->v.count + n + 1;
    if (need >= 0xFFFFFFFFull || !vec_reserve(&o->v, (u32)need)) { o->failed = true; return nullptr; }
    return o->v.data + o->v.count;
}

static void end_at(OutBuf* o, char* p) {
    o->v.count = (u32)(p - o->v.data);
    *p = 0;
}

static constexpr char HEX[] = "0123456789ABCDEF";

namespace {
struct HexPairTable {
    u16 pair[256];
};
constexpr HexPairTable make_hex2() {
    HexPairTable t = {};
    for (u32 i = 0; i < 256; ++i)
        t.pair[i] = (u16)((u8)HEX[i >> 4] | ((u16)(u8)HEX[i & 15] << 8));
    return t;
}
constexpr HexPairTable HEX2 = make_hex2();
}  // namespace

static inline char* put_byte(char* p, u8 v) {   // %02X
    memcpy(p, &HEX2.pair[v], 2);
    return p + 2;
}

static inline char* put_va(char* p, u64 v) {    // %016llX and two spaces
    for (u32 i = 0; i < 8; ++i) p = put_byte(p, (u8)(v >> (56 - i * 8)));
    p[0] = p[1] = ' ';
    return p + 2;
}

static char* put_hex(char* p, u64 v) {          // %llX
    u32 digits = 1;
    while (digits < 16 && v >> (digits * 4)) ++digits;
    for (u32 i = digits; i-- > 0; v >>= 4) p[i] = HEX[v & 15];
    return p + digits;
}

static char* put_text(char* p, const char* s, u32 len) {
    memcpy(p, s, len);
    return p + len;
}
template <u32 N> static char* put(char* p, const char (&s)[N]) { return put_text(p, s, N - 1); }

static char* put_spaces(char* p, u32 n) {
    memset(p, ' ', n);
    return p + n;
}

// ---- lines ----

static void xref_lines(const Analysis* a, Rva rva, OutBuf* out) {
    u32 first;
    const u32 n = an_xrefs_to(a, rva, &first);
    if (!n) return;
    const u64 base = a->prog->img.base;
    out_str(out, "                                ; XREF:");
    for (u32 i = 0; i < n && i < LISTING_XREFS; ++i) {
        const Xref& x = a->xrefs[first + i];
        const char* kind = xref_kind_name(x.kind);
        const u32 len = (u32)strlen(kind);
        char* p = room(out, 32 + len);
        if (!p) return;
        *p++ = ' ';
        p = put(put_hex(p, base + x.from), " (");
        p = put_text(p, kind, len);
        *p++ = ')';
        end_at(out, p);
    }
    if (n > LISTING_XREFS) out_printf(out, " +%u more", n - LISTING_XREFS);
    out_str(out, "\n");
}

static void comment_line(const ListingOpts* o, Rva rva, u8 kind, OutBuf* out) {
    if (!o->comment) return;
    const char* c = o->comment(o->user, rva, kind);
    if (c && c[0]) out_printf(out, "                                ; %s\n", c);
}

static void label_line(u64 va, const char* label, OutBuf* out) {
    const u32 len = (u32)strlen(label);
    char* p = room(out, 24 + len);
    if (!p) return;
    p = put_text(put_va(p, va), label, len);
    end_at(out, put(p, ":\n"));
}

// Printable string literal (quotes and escapes), truncated for very long strings.
static void string_line(const Analysis* a, u32 s, u64 va, const char* label, OutBuf* out) {
    if (label) label_line(va, label, out);
    char* p = room(out, 32 + BYTES_COL + STRING_TEXT);
    if (!p) return;
    p = put_spaces(put_va(p, va), BYTES_COL);
    p = a->strings[s].enc == STR_UTF16 ? put(p, " du \"") : put(p, " db \"");
    p += an_string_text(a, s, p, STRING_TEXT);
    end_at(out, put(p, "\", 0\n"));
}

// Data bytes [rva, end): rows of 16, runs of >= 16 identical bytes as "N dup(X)".
static void data_lines(const Image* img, Rva rva, Rva end, OutBuf* out) {
    const u8* mem = img->mem;
    while (rva < end) {
        char* p = room(out, 32 + BYTES_COL + 16 * 6);
        if (!p) return;
        p = put(put_spaces(put_va(p, img->base + rva), BYTES_COL), " db");
        Rva run = rva;
        while (run < end && mem[run] == mem[rva]) ++run;
        if (run - rva >= 16) {
            end_at(out, p);
            out_printf(out, " %u dup(0x%02X)\n", run - rva, mem[rva]);
            rva = run;
            continue;
        }
        // Stop the row before a long run so it gets collapsed: the first k in the row starting 16 equal bytes.
        Rva row_end = end - rva > 16 ? rva + 16 : end;
        for (Rva k = rva + 1, s = k; k < end && s < row_end; ++k) {
            if (mem[k] != mem[s]) s = k;            // s: start of the run holding k
            else if (k - s == 15) { row_end = s; break; }
        }
        for (Rva k = rva; k < row_end; ++k) p = put_byte(k == rva ? put(p, " 0x") : put(p, ", 0x"), mem[k]);
        *p++ = '\n';
        end_at(out, p);
        rva = row_end;
    }
}

static void insn_line(const Analysis* a, const ListingOpts* o, const Insn& in, OutBuf* out) {
    const Image* img = &a->prog->img;
    const Rva rva = in.rva;
    char* p = room(out, 64 + BYTES_COL + INSN_TEXT);
    if (!p) return;
    p = put_va(p, img->base + rva);
    char* const col = p;
    if (o->bytes) {
        for (u32 k = 0; k < in.len && k < 8 && rva + k < img->mem_size; ++k) {
            p = put_byte(p, img->mem[rva + k]);
            *p++ = ' ';
        }
        if (in.len > 8) *p++ = '+';
    }
    if (p < col + BYTES_COL) p = put_spaces(p, (u32)(col + BYTES_COL - p));
    *p++ = ' ';
    *p = 0;
    ex_format_insn(o->names, a, rva, p, INSN_TEXT);
    const u32 len = (u32)strlen(p);
    p += len;
    const char* eol = o->comment ? o->comment(o->user, rva, EC_EOL) : nullptr;
    if (eol && eol[0]) {
        if (len < 40) p = put_spaces(p, 40 - len);
        end_at(out, p);
        out_printf(out, " ; %s\n", eol);
        return;
    }
    *p++ = '\n';
    end_at(out, p);
}

static u32 string_lower_bound(const Analysis* a, Rva rva) {
    u32 lo = 0, hi = a->string_count;
    while (lo < hi) {
        const u32 m = (lo + hi) / 2;
        if (a->strings[m].rva < rva) lo = m + 1;
        else hi = m;
    }
    return lo;
}

// Lines of the items (instruction, string, data up to the next of them) starting in [rva, stop); `end` is the end of
// the segment. The text of an item depends on its address alone. Returns where the item after the last one starts.
static Rva list_items(const Analysis* a, const ListingOpts* o, Rva rva, Rva stop, Rva end, OutBuf* out) {
    const Image* img = &a->prog->img;
    char name[256];
    u32 ii = an_insn_lower_bound(a, rva);
    u32 str = string_lower_bound(a, rva);
    while (rva < stop && !out->failed) {
        while (ii < a->insn_count && a->insns[ii].rva < rva) ++ii;
        while (str < a->string_count && a->strings[str].rva < rva) ++str;
        const u64 va = img->base + rva;
        if (ii < a->insn_count && a->insns[ii].rva == rva) {
            const Insn& in = a->insns[ii];
            const u8 bf = a->bytes[rva];
            const u32 f = (bf & BF_FUNC_START) ? an_func_at(a, rva) : NONE;
            if (f != NONE) {
                char flags[32];
                // the result may be a stable name rather than `name`
                const char* fname = ex_func_name(o->names, a, f, name, sizeof(name));
                if (!fname) fname = "?";
                out_printf(out, "\n                                ; ==== function %s (%s) ====\n", fname,
                           func_flag_letters(a->funcs[f].flags, flags, sizeof(flags)));
                comment_line(o, rva, EC_FUNC, out);
                if (o->xrefs) xref_lines(a, rva, out);
                label_line(va, fname, out);
            } else if (bf & BF_XREF_TO) {
                if (o->xrefs) xref_lines(a, rva, out);
                if (const char* l = ex_name_at(o->names, a, rva, name, sizeof(name))) label_line(va, l, out);
            }
            comment_line(o, rva, EC_PRE, out);
            insn_line(a, o, in, out);
            rva += in.len ? in.len : 1;
            continue;
        }
        if (str < a->string_count && a->strings[str].rva == rva) {
            const StrLit& sl = a->strings[str];
            const char* label = (a->bytes[rva] & BF_XREF_TO) ? ex_name_at(o->names, a, rva, name, sizeof(name)) : nullptr;
            if (label && o->xrefs) xref_lines(a, rva, out);
            string_line(a, str, va, label, out);
            const u64 size = ((u64)sl.len + 1) * (sl.enc == STR_UTF16 ? 2 : 1);
            rva = (u64)rva + size < end ? rva + (Rva)size : end;
            continue;
        }
        // Data up to the next instruction / string / referenced address.
        Rva next = end;
        if (ii < a->insn_count && a->insns[ii].rva < next) next = a->insns[ii].rva;
        if (str < a->string_count && a->strings[str].rva < next) next = a->strings[str].rva;
        if (a->bytes[rva] & BF_XREF_TO) {
            if (o->xrefs) xref_lines(a, rva, out);
            if (const char* l = ex_name_at(o->names, a, rva, name, sizeof(name))) label_line(va, l, out);
            comment_line(o, rva, EC_PRE, out);
        }
        for (Rva k = rva + 1; k < next; ++k)
            if (a->bytes[k] & BF_XREF_TO) { next = k; break; }
        data_lines(img, rva, next, out);
        rva = next;
    }
    return rva;
}

// ---- pieces ----

namespace {
struct ListPiece {
    const Segment* header;              // print this segment's header first (its first piece), or null
    Rva from, stop, end;                // items starting in [from, stop); end of the segment
    Rva next;                           // result: where the item after the last one starts
    u32 at;                             // offset in the joined text
    OutBuf out;
};
struct ListJob {
    const Analysis* a;
    const ListingOpts* o;
    ListPiece* pieces;
    u32 count;
    char* joined;                       // set: copy the finished pieces into it
    std::atomic<u32> next;
};
}  // namespace

static void list_piece(const Analysis* a, const ListingOpts* o, ListPiece* p, OutBuf* out) {
    if (!out->v.cap && p->stop > p->from) {
        const u64 est = (u64)(p->stop - p->from) * 16 + 4096;
        vec_reserve(&out->v, (u32)(est < (8u << 20) ? est : (8u << 20)));
    }
    if (p->header) {
        const Segment& s = *p->header;
        const u64 base = a->prog->img.base;
        out_printf(out, "\n; ---- segment %s  %llX - %llX  %c%c%c ----\n", seg_display_name(&s), (unsigned long long)(base + s.rva),
                   (unsigned long long)(base + s.rva + s.vsize), s.flags & SEG_READ ? 'r' : '-',
                   s.flags & SEG_WRITE ? 'w' : '-', s.flags & (SEG_EXEC | SEG_CODE) ? 'x' : '-');
    }
    p->next = list_items(a, o, p->from, p->stop, p->end, out);
}

static void list_job(void* arg) {
    ListJob* j = (ListJob*)arg;
    for (;;) {
        const u32 i = j->next.fetch_add(1, std::memory_order_relaxed);
        if (i >= j->count) return;
        ListPiece* p = &j->pieces[i];
        if (!j->joined) {
            list_piece(j->a, j->o, p, &p->out);
            continue;
        }
        if (p->out.v.count) memcpy(j->joined + p->at, p->out.v.data, p->out.v.count);
        out_free(&p->out);
    }
}

static void run_list_jobs(ListJob* j, u32 threads) {
    Job jobs[LISTING_THREADS] = {};
    j->next.store(0, std::memory_order_relaxed);
    for (u32 t = 1; t < threads; ++t) job_start(&jobs[t], list_job, j);
    list_job(j);
    for (u32 t = 1; t < threads; ++t) job_wait(&jobs[t]);
}

// An address in [from, from + PIECE) where an item most likely starts, or RVA_NONE.
static Rva piece_start(const Analysis* a, Rva from, Rva end) {
    const Rva stop = end - from > PIECE ? from + PIECE : end;
    const u32 s = string_lower_bound(a, from);
    const Rva str = s < a->string_count ? a->strings[s].rva : RVA_NONE;
    for (Rva k = from; k < stop; ++k) {
        const u8 f = a->bytes[k];
        if (k == str || (f & BF_CODE) || ((f & BF_XREF_TO) && !(f & (BF_CODE_TAIL | BF_STRING)))) return k;
    }
    return RVA_NONE;
}

// Pieces formatted on jobs, then joined in order. A piece that doesn't start where the one before ended (its start
// was inside an item) is formatted again from there: the text is that of one pass over the segment.
static void list_parallel(const Analysis* a, const ListingOpts* o, Vec<ListPiece>* pieces, u32 threads, OutBuf* out) {
    ListJob j = { a, o, pieces->data, pieces->count, nullptr, {} };
    run_list_jobs(&j, threads);
    u64 total = out->v.count;
    for (u32 i = 0; i < pieces->count; ++i) {
        ListPiece* p = &pieces->data[i];
        if (!p->header && p->from != p[-1].next) {
            p->out.v.count = 0;
            p->from = p[-1].next;
            list_piece(a, o, p, &p->out);
        }
        p->at = (u32)total;
        total += p->out.v.count;
        out->failed |= p->out.failed || total >= 0xFFFFFFFFull;
    }
    if (!out->failed && !vec_reserve(&out->v, (u32)total + 1)) out->failed = true;
    if (out->failed) {
        for (u32 i = 0; i < pieces->count; ++i) out_free(&pieces->data[i].out);
        return;
    }
    j.joined = out->v.data;
    run_list_jobs(&j, threads);
    end_at(out, out->v.data + total);
}

bool export_listing(const Analysis* a, const ListingOpts* o, OutBuf* out) {
    const Program* p = a->prog;
    const Image* img = &p->img;
    out_printf(out, "; %s\n; %s %s, base 0x%llX, entry 0x%llX\n; %u functions, %u instructions, %u strings\n\n", p->path,
               format_name(img->format), arch_name(img->arch), (unsigned long long)img->base,
               (unsigned long long)(img->entry != RVA_NONE ? img->base + img->entry : 0), a->func_count, a->insn_count,
               a->string_count);
    // Segments in address order.
    u32 order[256];
    u32 nseg = img->seg_count < 256 ? img->seg_count : 256;
    for (u32 i = 0; i < nseg; ++i) order[i] = i;
    for (u32 i = 1; i < nseg; ++i)
        for (u32 j = i; j > 0 && img->segs[order[j - 1]].rva > img->segs[order[j]].rva; --j) {
            const u32 t = order[j]; order[j] = order[j - 1]; order[j - 1] = t;
        }
    // Bytecode formatters read module tables shared with other code: those images stay on this thread.
    const bool shared_ok = (o->parallel || (!o->comment && !o->names)) && !img->vm && !img->isa_range_count;
    const u32 threads = shared_ok ? job_threads(LISTING_THREADS) : 1;
    Vec<ListPiece> pieces = {};
    u32 splits = 0;
    Rva done = 0;                       // everything below was printed (overlapping segments)
    for (u32 si = 0; si < nseg && !out->failed; ++si) {
        const Segment& s = img->segs[order[si]];
        Rva rva = s.rva > o->from ? s.rva : o->from;
        if (rva < done) rva = done;
        u64 end64 = (u64)s.rva + s.vsize;
        if (end64 > img->mem_size) end64 = img->mem_size;
        if (end64 > o->to) end64 = o->to;
        const Rva end = (Rva)end64;
        if (rva >= end) continue;
        if (!vec_push(&pieces, ListPiece{ &s, rva, end, end, RVA_NONE, 0, {} })) out->failed = true;
        for (Rva k = rva; threads > 1 && !out->failed && end - k > PIECE;) {
            k += PIECE;
            const Rva from = piece_start(a, k, end);
            if (from == RVA_NONE) continue;
            if (!vec_push(&pieces, ListPiece{ nullptr, from, end, end, RVA_NONE, 0, {} })) out->failed = true;
            else pieces.data[pieces.count - 2].stop = from, ++splits;
        }
        if (end > done) done = end;
    }
    if (splits && !out->failed) list_parallel(a, o, &pieces, threads, out);
    else for (u32 i = 0; i < pieces.count && !out->failed; ++i) list_piece(a, o, &pieces.data[i], out);
    vec_free(&pieces);
    return !out->failed;
}
