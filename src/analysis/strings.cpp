// String literals (DESIGN.md §6.5 step 9): NUL-terminated ASCII and UTF-16LE runs in initialized, non-executable
// data. Minimum 4 characters, or 2 when something references the start. Plain loops for now; an AVX2 scanner
// comes when profiling says so.
#include "analysis/internal.h"
#include "core/jobs.h"
#include "core/sort.h"

static constexpr u32 MIN_CHARS = 4;
static constexpr u32 MIN_CHARS_REFERENCED = 2;
static constexpr u32 MAX_CHARS = 1u << 16;

// End of a segment's file-backed bytes, clipped to the image (malformed headers can describe more).
static Rva seg_data_end(const Image* img, const Segment* seg) {
    const u64 end = (u64)seg->rva + (seg->file_size < seg->vsize ? seg->file_size : seg->vsize);
    return end > img->mem_size ? img->mem_size : (Rva)end;
}

static const u8 s_print[256] = {
    0,0,0,0,0,0,0,0,0,1,1,0,0,1,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
};

static FORCE_INLINE bool printable(u32 c) { return s_print[c & 0xFF] != 0; }

// ASCII run starting at `rva`, ending in a NUL before `end`: returns the length in characters, or 0.
static u32 ascii_len(const u8* mem, Rva rva, Rva end) {
    u32 n = 0;
    while (rva + n < end && n < MAX_CHARS && printable(mem[rva + n])) ++n;
    return rva + n < end && mem[rva + n] == 0 ? n : 0;
}

static u32 utf16_len(const u8* mem, Rva rva, Rva end) {
    u32 n = 0;
    while (rva + n * 2 + 1 < end && n < MAX_CHARS && mem[rva + n * 2 + 1] == 0 && printable(mem[rva + n * 2])) ++n;
    const Rva t = rva + n * 2;
    return t + 1 < end && mem[t] == 0 && mem[t + 1] == 0 ? n : 0;
}

static bool add_string(Builder* b, Rva rva, u32 len, u8 enc) {
    if (rva >= b->img->mem_size) return false;
    const u64 need = ((u64)len + 1) * (enc == STR_UTF16 ? 2u : 1u);
    const u32 avail = b->img->mem_size - rva;
    const u32 bytes = need > avail ? avail : (u32)need;
    for (u32 k = 0; k < bytes; ++k) b->bytes[rva + k] |= BF_STRING;
    return vec_push(&b->strings, StrLit{ rva, len, enc });
}

static bool any_string(const u8* bytes, Rva rva, u32 n) {
    for (u32 k = 0; k < n; ++k)
        if (bytes[rva + k] & BF_STRING) return true;
    return false;
}

// User-defined strings (database, any segment) come first and win over the scans: UTF-16 when the second byte is 0,
// else ASCII; up to the terminator or the given size.
static bool add_user_strings(Builder* b) {
    const Image* img = b->img;
    const u8* mem = img->mem;
    for (u32 i = 0; i < b->opts->string_count; ++i) {
        const AnalysisRange& u = b->opts->strings[i];
        const Rva r = u.rva;
        if (r >= img->mem_size || (b->bytes[r] & BF_STRING)) continue;
        const u64 lim = (u64)r + (u.size ? u.size : MAX_CHARS * 2);
        const Rva end = (Rva)(lim < img->mem_size ? lim : img->mem_size);
        const bool wide = r + 1 < end && mem[r] && !mem[r + 1];
        u32 n = 0;
        if (wide) while (r + n * 2 + 1 < end && n < MAX_CHARS && (mem[r + n * 2] | mem[r + n * 2 + 1])) ++n;
        else while (r + n < end && n < MAX_CHARS && mem[r + n]) ++n;
        u32 bytes = (n + 1) * (wide ? 2 : 1);
        if (bytes > end - r) bytes = end - r;           // no terminator inside the given size
        if (n && !any_string(b->bytes, r, bytes) && !add_string(b, r, n, wide ? STR_UTF16 : STR_ASCII)) return false;
    }
    return true;
}

namespace {
struct StrScanJob {
    const u8* mem;
    const u8* bytes;
    Rva lo, end;
    bool check_existing;
    bool utf16;
    Vec<StrLit> out;
};
}  // namespace

static void scan_ascii_range(StrScanJob* j) {
    const u8* mem = j->mem;
    const u8* bytes = j->bytes;
    const Rva end = j->end;
    const bool chk = j->check_existing;
    for (Rva r = j->lo; r < end;) {
        if (!printable(mem[r])) { ++r; continue; }
        const u32 n = ascii_len(mem, r, end);
        if (n >= MIN_CHARS && (!chk || !any_string(bytes, r, n + 1))) {
            vec_push(&j->out, StrLit{ r, n, STR_ASCII });
            r += n + 1;
        } else if (!n) {
            u32 m = 0;
            while (r + m < end && printable(mem[r + m])) ++m;
            r += m < MAX_CHARS ? m : m - (MAX_CHARS - 1);
        } else {
            ++r;
        }
    }
}

static void scan_utf16_range(StrScanJob* j) {
    const u8* mem = j->mem;
    const u8* bytes = j->bytes;
    const Rva end = j->end;
    for (Rva r = j->lo; r + 1 < end;) {
        if (mem[r + 1] != 0 || mem[r] < 0x20 || mem[r] >= 0x7F) { r += 2; continue; }
        const u32 n = utf16_len(mem, r, end);
        if (n >= MIN_CHARS && !any_string(bytes, r, (n + 1) * 2)) {
            vec_push(&j->out, StrLit{ r, n, STR_UTF16 });
            r += (n + 1) * 2;
        } else if (!n) {
            u32 m = 0;
            while (r + m * 2 + 1 < end && mem[r + m * 2 + 1] == 0 && printable(mem[r + m * 2])) ++m;
            r += m < MAX_CHARS ? m * 2 : (m - (MAX_CHARS - 1)) * 2;
        } else {
            r += 2;
        }
    }
}

static void str_scan_worker(void* arg) {
    StrScanJob* j = (StrScanJob*)arg;
    if (j->utf16) scan_utf16_range(j);
    else scan_ascii_range(j);
}

static bool scan_segment_parallel(Builder* b, Rva lo, Rva end, bool utf16, bool check_existing) {
    const u8* mem = b->img->mem;
    const Rva start = utf16 ? ((lo + 1) & ~1u) : lo;
    if (start >= end) return true;
    const u32 span = end - start;
    const u32 nt = span >= (128u << 10) ? job_threads(8) : 1;
    if (nt <= 1) {
        StrScanJob j = { mem, b->bytes, start, end, check_existing, utf16, {} };
        str_scan_worker(&j);
        bool ok = true;
        for (u32 i = 0; i < j.out.count && ok; ++i)
            ok = add_string(b, j.out.data[i].rva, j.out.data[i].len, utf16 ? STR_UTF16 : STR_ASCII);
        vec_free(&j.out);
        return ok;
    }
    // Split at non-printable (ASCII) or non-UTF16-printable (UTF-16LE) boundaries so chunk results are 100% identical to serial.
    Rva cuts[9];
    u32 nparts = 0;
    cuts[nparts++] = start;
    const u32 step = span / nt;
    for (u32 t = 1; t < nt; ++t) {
        Rva p = start + t * step;
        if (utf16) {
            p = (p + 1) & ~1u;
            while (p + 1 < end && mem[p + 1] == 0 && printable(mem[p])) p += 2;
            p = p + 2 <= end ? p + 2 : end;
        } else {
            while (p < end && printable(mem[p])) ++p;
            p = p + 1 <= end ? p + 1 : end;
        }
        if (p > cuts[nparts - 1] && p < end) cuts[nparts++] = p;
    }
    cuts[nparts] = end;
    StrScanJob sj[8] = {};
    Job jobs[8];
    for (u32 t = 0; t < nparts; ++t)
        sj[t] = StrScanJob{ mem, b->bytes, cuts[t], cuts[t + 1], check_existing, utf16, {} };
    for (u32 t = 1; t < nparts; ++t) job_start(&jobs[t], str_scan_worker, &sj[t]);
    str_scan_worker(&sj[0]);
    for (u32 t = 1; t < nparts; ++t) job_wait(&jobs[t]);
    bool ok = true;
    for (u32 t = 0; t < nparts; ++t) {
        for (u32 i = 0; i < sj[t].out.count && ok; ++i)
            ok = add_string(b, sj[t].out.data[i].rva, sj[t].out.data[i].len, utf16 ? STR_UTF16 : STR_ASCII);
        vec_free(&sj[t].out);
    }
    return ok;
}

bool find_strings(Builder* b) {
    const Image* img = b->img;
    const u8* mem = img->mem;
    b->strings.count = 0;
    if (!add_user_strings(b)) return false;
    for (u32 s = 0; s < img->seg_count; ++s) {
        const Segment* seg = &img->segs[s];
        if (seg->flags & (SEG_EXEC | SEG_CODE)) continue;
        if (!scan_segment_parallel(b, seg->rva, seg_data_end(img, seg), false, b->opts->string_count != 0)) return false;
        if (cancelled(b)) return false;
    }

    // Short strings that code or data points at.
    for (u32 i = 0; i < b->xrefs.count; ++i) {
        const Rva r = b->xrefs.data[i].to;
        if (i && b->xrefs.data[i - 1].to == r) continue;
        if (b->bytes[r] & (BF_STRING | BF_CODE | BF_CODE_TAIL)) continue;
        const u32 ps = image_ptr_size(img);
        u64 pva = 0;
        if (ps >= 4 && (r & (ps - 1)) == 0 && image_read_ptr(img, r, &pva)) {
            const Rva pr = image_rva(img, pva);
            if (pr != RVA_NONE && (b->bytes[pr] & BF_FUNC_START)) continue;
        }
        const Segment* seg = image_segment_at(img, r);
        if (!seg || (seg->flags & (SEG_EXEC | SEG_CODE))) continue;
        const Rva end = seg_data_end(img, seg);
        if (r >= end) continue;
        u32 n = ascii_len(mem, r, end);
        if (n >= MIN_CHARS_REFERENCED && b->opts->string_count && any_string(b->bytes, r, n + 1)) continue;   // user string
        if (n >= MIN_CHARS_REFERENCED) {
            if (!add_string(b, r, n, STR_ASCII)) return false;
            continue;
        }
        n = (r & 1) ? 0 : utf16_len(mem, r, end);
        if (n >= MIN_CHARS_REFERENCED && !any_string(b->bytes, r, (n + 1) * 2) && !add_string(b, r, n, STR_UTF16)) return false;
    }

    // UTF-16LE, after the referenced short strings. The first character must not be a control character:
    // otherwise the newline ending a neighbouring ASCII string ("%d\n" then L"text") would start the run.
    for (u32 s = 0; s < img->seg_count; ++s) {
        const Segment* seg = &img->segs[s];
        if (seg->flags & (SEG_EXEC | SEG_CODE)) continue;
        if (!scan_segment_parallel(b, seg->rva, seg_data_end(img, seg), true, true)) return false;
        if (cancelled(b)) return false;
    }

    StrLit* tmp = (StrLit*)malloc((size_t)(b->strings.count ? b->strings.count : 1) * sizeof(StrLit));
    if (!tmp) return false;
    radix_sort(b->strings.data, tmp, b->strings.count, [](const StrLit& s) { return s.rva; });
    free(tmp);
    return true;
}
