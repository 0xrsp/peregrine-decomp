// Project JSON export with a small private JSON writer (the mcp/ area has its own core JSON writer; these can be
// merged later, PLAN.md §12).
#include "export/export.h"
#include "core/sort.h"
#include <stdio.h>
#include <string.h>

namespace {
struct JsonW {
    OutBuf* out;
    u32 depth;
    bool first[64];     // no element written yet at this depth
};
}  // namespace

static void jw_sep(JsonW* w) {
    if (w->depth && !w->first[w->depth]) out_str(w->out, ",");
    if (w->depth) w->first[w->depth] = false;
    if (w->depth <= 2) {
        out_str(w->out, "\n");
        for (u32 i = 0; i < w->depth; ++i) out_str(w->out, "  ");
    }
}

static void jw_escape(JsonW* w, const char* s) {
    out_str(w->out, "\"");
    const char* run = s;
    for (; *s; ++s) {
        const u8 c = (u8)*s;
        if (c >= 0x80) {                // names come from the binary: pass valid UTF-8, replace the rest
            const u32 n = c >= 0xC2 && c <= 0xDF ? 1 : c >= 0xE0 && c <= 0xEF ? 2 : c >= 0xF0 && c <= 0xF4 ? 3 : 0;
            u32 k = 0;
            while (n && k < n && ((u8)s[k + 1] & 0xC0) == 0x80) ++k;
            if (n && k == n) { s += n; continue; }
            out_write(w->out, run, (u32)(s - run));
            out_str(w->out, "\\ufffd");
            run = s + 1;
            continue;
        }
        if (c >= 0x20 && c != '"' && c != '\\') continue;
        out_write(w->out, run, (u32)(s - run));
        char esc[8];
        if (c == '"') out_str(w->out, "\\\"");
        else if (c == '\\') out_str(w->out, "\\\\");
        else if (c == '\n') out_str(w->out, "\\n");
        else if (c == '\r') out_str(w->out, "\\r");
        else if (c == '\t') out_str(w->out, "\\t");
        else { snprintf(esc, sizeof(esc), "\\u%04x", c); out_str(w->out, esc); }
        run = s + 1;
    }
    out_write(w->out, run, (u32)(s - run));
    out_str(w->out, "\"");
}

static void jw_key(JsonW* w, const char* key) {
    jw_sep(w);
    if (key) {
        jw_escape(w, key);
        out_str(w->out, ":");
    }
}

static void jw_open(JsonW* w, const char* key, char c) {
    jw_key(w, key);
    out_write(w->out, &c, 1);
    if (w->depth + 1 < ARRAY_COUNT(w->first)) ++w->depth;
    w->first[w->depth] = true;
}

static void jw_close(JsonW* w, char c) {
    const bool empty = w->first[w->depth];
    if (w->depth) --w->depth;
    if (!empty && w->depth + 1 <= 2) {
        out_str(w->out, "\n");
        for (u32 i = 0; i < w->depth; ++i) out_str(w->out, "  ");
    }
    out_write(w->out, &c, 1);
}

static void jw_str(JsonW* w, const char* key, const char* v) {
    jw_key(w, key);
    if (v) jw_escape(w, v);
    else out_str(w->out, "null");
}

static void jw_u64(JsonW* w, const char* key, u64 v) {
    jw_key(w, key);
    out_printf(w->out, "%llu", (unsigned long long)v);
}

static void jw_hex(JsonW* w, const char* key, u64 v) {
    jw_key(w, key);
    out_printf(w->out, "\"0x%llX\"", (unsigned long long)v);
}

static void jw_bool(JsonW* w, const char* key, bool v) {
    jw_key(w, key);
    out_str(w->out, v ? "true" : "false");
}

// Raw text of a string literal as UTF-8 (truncated to cap - 1 bytes on a character boundary).
static void string_utf8(const Image* img, const StrLit& s, char* buf, u32 cap) {
    const u32 unit = s.enc == STR_UTF16 ? 2 : 1;
    u32 n = 0;
    for (u32 i = 0; i < s.len; ++i) {
        const u64 at = (u64)s.rva + (u64)i * unit;
        if (at + unit > img->mem_size) break;
        u32 c = unit == 2 ? (u32)(img->mem[at] | img->mem[at + 1] << 8) : img->mem[at];
        if (c >= 0xD800 && c <= 0xDFFF) c = 0xFFFD;            // keep the output valid UTF-8
        else if (unit == 1 && c >= 0x80) c = 0xFFFD;           // ASCII strings: no Latin-1 guessing
        const u32 need = c < 0x80 ? 1 : c < 0x800 ? 2 : 3;
        if (n + need + 1 > cap) break;
        if (c < 0x80) buf[n++] = (char)c;
        else if (c < 0x800) { buf[n++] = (char)(0xC0 | c >> 6); buf[n++] = (char)(0x80 | (c & 63)); }
        else { buf[n++] = (char)(0xE0 | c >> 12); buf[n++] = (char)(0x80 | ((c >> 6) & 63)); buf[n++] = (char)(0x80 | (c & 63)); }
    }
    buf[n] = 0;
}

static void comments(JsonW* w, const Analysis* a, const JsonExportOpts* o) {
    if (!o->comment) return;
    jw_open(w, "comments", '[');
    const u64 base = a->prog->img.base;
    for (u32 i = 0; i < a->insn_count; ++i) {
        const Rva rva = a->insns[i].rva;
        for (u8 kind = EC_EOL; kind <= EC_PRE; ++kind) {
            const char* c = o->comment(o->user, rva, kind);
            if (!c || !c[0]) continue;
            jw_open(w, nullptr, '{');
            jw_hex(w, "va", base + rva);
            jw_str(w, "kind", kind == EC_EOL ? "eol" : "pre");
            jw_str(w, "text", c);
            jw_close(w, '}');
        }
    }
    jw_close(w, ']');
}

bool export_json(const Analysis* a, const JsonExportOpts* o, OutBuf* out) {
    const Program* p = a->prog;
    const Image* img = &p->img;
    const u64 base = img->base;
    JsonW w = {};
    w.out = out;
    char name[256], buf[1024];
    jw_open(&w, nullptr, '{');
    jw_str(&w, "generator", "peregrine");
    jw_u64(&w, "version", 1);
    jw_str(&w, "file", p->path);
    jw_str(&w, "format", format_name(img->format));
    jw_str(&w, "arch", arch_name(img->arch));
    jw_str(&w, "abi", abi_name(img->abi));
    jw_hex(&w, "base", base);
    if (img->entry != RVA_NONE) jw_hex(&w, "entry", base + img->entry);
    else jw_str(&w, "entry", nullptr);

    if (o->segments) {
        jw_open(&w, "segments", '[');
        for (u32 i = 0; i < img->seg_count; ++i) {
            const Segment& s = img->segs[i];
            jw_open(&w, nullptr, '{');
            jw_str(&w, "name", s.name);
            jw_hex(&w, "va", base + s.rva);
            jw_u64(&w, "size", s.vsize);
            jw_u64(&w, "file_offset", s.file_off);
            jw_u64(&w, "file_size", s.file_size);
            snprintf(buf, sizeof(buf), "%c%c%c", s.flags & SEG_READ ? 'r' : '-', s.flags & SEG_WRITE ? 'w' : '-',
                     s.flags & (SEG_EXEC | SEG_CODE) ? 'x' : '-');
            jw_str(&w, "perm", buf);
            jw_close(&w, '}');
        }
        jw_close(&w, ']');
    }

    if (o->functions) {
        // callers / callees from the call edges
        Vec<ExportCallEdge> edges = {};
        export_call_edges(a, &edges);
        Vec<u32> callers = {}, callees = {};
        if (vec_reserve(&callers, a->func_count) && vec_reserve(&callees, a->func_count)) {
            memset(callers.data, 0, (size_t)a->func_count * 4);
            memset(callees.data, 0, (size_t)a->func_count * 4);
            for (u32 i = 0; i < edges.count; ++i) {
                ++callees.data[edges.data[i].from_func];
                const u32 t = an_func_at(a, edges.data[i].to);
                if (t != NONE) ++callers.data[t];
            }
        }
        jw_open(&w, "functions", '[');
        for (u32 f = 0; f < a->func_count; ++f) {
            const Func& fn = a->funcs[f];
            jw_open(&w, nullptr, '{');
            jw_hex(&w, "va", base + fn.start);
            jw_hex(&w, "end", base + fn.end);
            jw_str(&w, "name", ex_func_name(o->names, a, f, name, sizeof(name)));
            jw_str(&w, "flags", func_flag_letters(fn.flags, buf, sizeof(buf)));
            jw_u64(&w, "blocks", fn.block_count);
            jw_u64(&w, "instructions", fn.insn_count);
            if (callers.data) {
                jw_u64(&w, "callers", callers.data[f]);
                jw_u64(&w, "callees", callees.data[f]);
            }
            if (fn.flags & FN_NORETURN) jw_bool(&w, "noreturn", true);
            if (fn.flags & FN_THUNK) jw_bool(&w, "thunk", true);
            if (o->comment) {
                const char* c = o->comment(o->user, fn.start, EC_FUNC);
                if (c && c[0]) jw_str(&w, "comment", c);
            }
            jw_close(&w, '}');
        }
        jw_close(&w, ']');
        vec_free(&edges);
        vec_free(&callers);
        vec_free(&callees);
    }

    if (o->imports) {
        jw_open(&w, "imports", '[');
        for (u32 i = 0; i < img->import_count; ++i) {
            const Import& im = img->imports[i];
            jw_open(&w, nullptr, '{');
            jw_str(&w, "dll", im.dll);
            if (im.name) jw_str(&w, "name", im.name);
            else jw_u64(&w, "ordinal", im.ordinal);
            jw_hex(&w, "slot", base + im.iat);
            if (im.delayed) jw_bool(&w, "delayed", true);
            jw_close(&w, '}');
        }
        jw_close(&w, ']');
    }

    if (o->exports) {
        jw_open(&w, "exports", '[');
        for (u32 i = 0; i < img->export_count; ++i) {
            const Export& ex = img->exports[i];
            jw_open(&w, nullptr, '{');
            jw_str(&w, "name", ex.name);
            jw_u64(&w, "ordinal", ex.ordinal);
            if (ex.forward) jw_str(&w, "forward", ex.forward);
            else jw_hex(&w, "va", base + ex.rva);
            jw_close(&w, '}');
        }
        jw_close(&w, ']');
    }

    if (o->strings) {
        jw_open(&w, "strings", '[');
        const u32 n = a->string_count < o->max_strings ? a->string_count : o->max_strings;
        for (u32 i = 0; i < n; ++i) {
            const StrLit& s = a->strings[i];
            jw_open(&w, nullptr, '{');
            jw_hex(&w, "va", base + s.rva);
            jw_str(&w, "enc", s.enc == STR_UTF16 ? "utf16" : "ascii");
            jw_u64(&w, "len", s.len);
            string_utf8(img, s, buf, sizeof(buf));
            jw_str(&w, "text", buf);
            jw_close(&w, '}');
        }
        jw_close(&w, ']');
    }

    if (o->xrefs) {
        u32 kinds[XREF_DATA_PTR + 1] = {};
        for (u32 i = 0; i < a->xref_count; ++i)
            if (a->xrefs[i].kind <= XREF_DATA_PTR) ++kinds[a->xrefs[i].kind];
        jw_open(&w, "xrefs", '{');
        jw_u64(&w, "total", a->xref_count);
        jw_open(&w, "by_kind", '{');
        for (u32 k = 0; k <= XREF_DATA_PTR; ++k) jw_u64(&w, xref_kind_name((u8)k), kinds[k]);
        jw_close(&w, '}');
        // Most referenced targets: xrefs are sorted by `to`, so runs give the counts.
        struct Top { Rva to; u32 count; };
        Vec<Top> runs = {};
        for (u32 i = 0; i < a->xref_count;) {
            u32 j = i;
            while (j < a->xref_count && a->xrefs[j].to == a->xrefs[i].to) ++j;
            vec_push(&runs, Top{ a->xrefs[i].to, j - i });
            i = j;
        }
        Vec<Top> tmp = {};
        if (runs.count > 1 && vec_reserve(&tmp, runs.count))
            radix_sort(runs.data, tmp.data, runs.count, [](const Top& t) { return 0xFFFFFFFFu - t.count; });
        jw_open(&w, "most_referenced", '[');
        for (u32 i = 0; i < runs.count && i < o->top_referenced; ++i) {
            jw_open(&w, nullptr, '{');
            jw_hex(&w, "va", base + runs.data[i].to);
            const char* nm = ex_name_at(o->names, a, runs.data[i].to, name, sizeof(name));
            if (!nm) {
                const Import* im = export_import_at(img, runs.data[i].to);
                nm = im ? im->name : nullptr;
            }
            jw_str(&w, "name", nm);
            jw_u64(&w, "count", runs.data[i].count);
            jw_close(&w, '}');
        }
        jw_close(&w, ']');
        jw_close(&w, '}');
        vec_free(&runs);
        vec_free(&tmp);
    }
    comments(&w, a, o);
    jw_close(&w, '}');
    out_str(out, "\n");
    return !out->failed;
}
