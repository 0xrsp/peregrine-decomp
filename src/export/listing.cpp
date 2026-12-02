// Listing text export: one line per instruction / string / data row, in address order per segment.
#include "export/export.h"
#include <stdio.h>
#include <string.h>

constexpr u32 LISTING_XREFS = 4;        // xrefs shown above a function / label

static void xref_lines(const Analysis* a, Rva rva, OutBuf* out) {
    u32 first;
    const u32 n = an_xrefs_to(a, rva, &first);
    if (!n) return;
    const u64 base = a->prog->img.base;
    out_str(out, "                                ; XREF:");
    for (u32 i = 0; i < n && i < LISTING_XREFS; ++i) {
        const Xref& x = a->xrefs[first + i];
        out_printf(out, " %llX (%s)", (unsigned long long)(base + x.from), xref_kind_name(x.kind));
    }
    if (n > LISTING_XREFS) out_printf(out, " +%u more", n - LISTING_XREFS);
    out_str(out, "\n");
}

static void comment_line(const ListingOpts* o, Rva rva, u8 kind, OutBuf* out) {
    if (!o->comment) return;
    const char* c = o->comment(o->user, rva, kind);
    if (c && c[0]) out_printf(out, "                                ; %s\n", c);
}

// Printable string literal (quotes and escapes), truncated for very long strings.
static void string_line(const Analysis* a, u32 s, u64 va, const char* label, OutBuf* out) {
    char text[512];
    an_string_text(a, s, text, sizeof(text));
    const StrLit& sl = a->strings[s];
    if (label) out_printf(out, "%016llX  %s:\n", (unsigned long long)va, label);
    out_printf(out, "%016llX  %-24s %s \"%s\", 0\n", (unsigned long long)va, "", sl.enc == STR_UTF16 ? "du" : "db", text);
}

// Data bytes [rva, end): rows of 16, runs of >= 16 identical bytes as "N dup(X)".
static void data_lines(const Image* img, Rva rva, Rva end, OutBuf* out) {
    while (rva < end) {
        const u8 b = img->mem[rva];
        Rva run = rva;
        while (run < end && img->mem[run] == b) ++run;
        if (run - rva >= 16) {
            out_printf(out, "%016llX  %-24s db %u dup(0x%02X)\n", (unsigned long long)(img->base + rva), "", run - rva, b);
            rva = run;
            continue;
        }
        Rva row_end = rva + 16 < end ? rva + 16 : end;
        // stop the row before a long run so it gets collapsed
        for (Rva k = rva + 1; k < row_end; ++k) {
            Rva r = k;
            while (r < end && img->mem[r] == img->mem[k]) ++r;
            if (r - k >= 16) { row_end = k; break; }
        }
        out_printf(out, "%016llX  %-24s db", (unsigned long long)(img->base + rva), "");
        for (Rva k = rva; k < row_end; ++k) out_printf(out, "%s0x%02X", k == rva ? " " : ", ", img->mem[k]);
        out_str(out, "\n");
        rva = row_end;
    }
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
    char name[256], text[256];
    Rva done = 0;                       // everything below was printed (overlapping segments)
    for (u32 si = 0; si < nseg; ++si) {
        const Segment& s = img->segs[order[si]];
        Rva rva = s.rva > o->from ? s.rva : o->from;
        if (rva < done) rva = done;
        u64 end64 = (u64)s.rva + s.vsize;
        if (end64 > img->mem_size) end64 = img->mem_size;
        if (end64 > o->to) end64 = o->to;
        const Rva end = (Rva)end64;
        if (rva >= end) continue;
        out_printf(out, "\n; ---- segment %s  %llX - %llX  %c%c%c ----\n", seg_display_name(&s),(unsigned long long)(img->base + s.rva),
                   (unsigned long long)(img->base + s.rva + s.vsize), s.flags & SEG_READ ? 'r' : '-',
                   s.flags & SEG_WRITE ? 'w' : '-', s.flags & (SEG_EXEC | SEG_CODE) ? 'x' : '-');
        u32 ii = an_insn_lower_bound(a, rva);
        u32 str = 0;
        {
            u32 lo = 0, hi = a->string_count;
            while (lo < hi) { const u32 m = (lo + hi) / 2; if (a->strings[m].rva < rva) lo = m + 1; else hi = m; }
            str = lo;
        }
        while (rva < end && !out->failed) {
            while (ii < a->insn_count && a->insns[ii].rva < rva) ++ii;
            while (str < a->string_count && a->strings[str].rva < rva) ++str;
            const u64 va = img->base + rva;
            if (ii < a->insn_count && a->insns[ii].rva == rva) {
                const Insn& in = a->insns[ii];
                const u32 f = an_func_at(a, rva);
                if (f != NONE) {
                    char flags[32];
                    // the result may be a stable name rather than `name`
                    const char* fname = ex_func_name(o->names, a, f, name, sizeof(name));
                    if (!fname) fname = "?";
                    out_printf(out, "\n                                ; ==== function %s (%s) ====\n", fname,
                               func_flag_letters(a->funcs[f].flags, flags, sizeof(flags)));
                    comment_line(o, rva, EC_FUNC, out);
                    if (o->xrefs) xref_lines(a, rva, out);
                    out_printf(out, "%016llX  %s:\n", (unsigned long long)va, fname);
                } else if (a->bytes[rva] & BF_XREF_TO) {
                    if (o->xrefs) xref_lines(a, rva, out);
                    if (const char* l = ex_name_at(o->names, a, rva, name, sizeof(name))) out_printf(out, "%016llX  %s:\n", (unsigned long long)va, l);
                }
                comment_line(o, rva, EC_PRE, out);
                ex_format_insn(o->names, a, rva, text, sizeof(text));
                char bytes[32] = "";
                if (o->bytes) {
                    u32 n = 0;
                    for (u32 k = 0; k < in.len && k < 8 && rva + k < img->mem_size; ++k)
                        n += (u32)snprintf(bytes + n, sizeof(bytes) - n, "%02X ", img->mem[rva + k]);
                    if (in.len > 8) snprintf(bytes + n, sizeof(bytes) - n, "+");
                }
                const char* eol = o->comment ? o->comment(o->user, rva, EC_EOL) : nullptr;
                if (eol && eol[0]) out_printf(out, "%016llX  %-24s %-40s ; %s\n", (unsigned long long)va, bytes, text, eol);
                else out_printf(out, "%016llX  %-24s %s\n", (unsigned long long)va, bytes, text);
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
                if (const char* l = ex_name_at(o->names, a, rva, name, sizeof(name))) out_printf(out, "%016llX  %s:\n", (unsigned long long)va, l);
                comment_line(o, rva, EC_PRE, out);
            }
            for (Rva k = rva + 1; k < next; ++k)
                if (a->bytes[k] & BF_XREF_TO) { next = k; break; }
            data_lines(img, rva, next, out);
            rva = next;
        }
        if (end > done) done = end;
    }
    return !out->failed;
}
