
// Project JSON export on the core JSON writer (core/json.h: escaping, invalid UTF-8 → U+FFFD), through keyed
// helpers: a null key writes a list element.
#include "export/export.h"
#include "core/json.h"
#include "core/sort.h"
#include <stdio.h>
#include <string.h>

namespace {
struct JsonW {
    JsonWriter jw;
};
}  // namespace

static void js_key(JsonW* w, const char* key) {
    if (key) jw_key(&w->jw, key);
}

static void js_open(JsonW* w, const char* key, char c) {
    js_key(w, key);
    if (c == '{') jw_obj_begin(&w->jw);
    else jw_arr_begin(&w->jw);
}

static void js_close(JsonW* w, char c) {
    if (c == '}') jw_obj_end(&w->jw);
    else jw_arr_end(&w->jw);
}

static void js_str(JsonW* w, const char* key, const char* v) {
    js_key(w, key);
    if (v) jw_str(&w->jw, v);
    else jw_null(&w->jw);
}

static void js_u64(JsonW* w, const char* key, u64 v) { js_key(w, key); jw_u64(&w->jw, v); }
static void js_hex(JsonW* w, const char* key, u64 v) { js_key(w, key); jw_hex(&w->jw, v); }
static void js_bool(JsonW* w, const char* key, bool v) { js_key(w, key); jw_bool(&w->jw, v); }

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
    js_open(w, "comments", '[');
    const u64 base = a->prog->img.base;
    for (u32 i = 0; i < a->insn_count; ++i) {
        const Rva rva = a->insns[i].rva;
        for (u8 kind = EC_EOL; kind <= EC_PRE; ++kind) {
            const char* c = o->comment(o->user, rva, kind);
            if (!c || !c[0]) continue;
            js_open(w, nullptr, '{');
            js_hex(w, "va", base + rva);
            js_str(w, "kind", kind == EC_EOL ? "eol" : "pre");
            js_str(w, "text", c);
            js_close(w, '}');
        }
    }
    js_close(w, ']');
}

bool export_json(const Analysis* a, const JsonExportOpts* o, OutBuf* out) {
    const Program* p = a->prog;
    const Image* img = &p->img;
    const u64 base = img->base;
    JsonW w = {};
    jw_init(&w.jw, &out->v);
    char name[256], buf[1024];
    js_open(&w, nullptr, '{');
    js_str(&w, "generator", "peregrine");
    js_u64(&w, "version", 1);
    js_str(&w, "file", p->path);
    js_str(&w, "format", format_name(img->format));
    js_str(&w, "arch", arch_name(img->arch));
    js_str(&w, "abi", abi_name(img->abi));
    js_hex(&w, "base", base);
    if (img->entry != RVA_NONE) js_hex(&w, "entry", base + img->entry);
    else js_str(&w, "entry", nullptr);

    if (o->segments) {
        js_open(&w, "segments", '[');
        for (u32 i = 0; i < img->seg_count; ++i) {
            const Segment& s = img->segs[i];
            js_open(&w, nullptr, '{');
            js_str(&w, "name", s.name);
            js_hex(&w, "va", base + s.rva);
            js_u64(&w, "size", s.vsize);
            js_u64(&w, "file_offset", s.file_off);
            js_u64(&w, "file_size", s.file_size);
            snprintf(buf, sizeof(buf), "%c%c%c", s.flags & SEG_READ ? 'r' : '-', s.flags & SEG_WRITE ? 'w' : '-',
                     s.flags & (SEG_EXEC | SEG_CODE) ? 'x' : '-');
            js_str(&w, "perm", buf);
            js_close(&w, '}');
        }
        js_close(&w, ']');
    }

    if (o->functions) {
        // callers / callees from the call edges
        Vec<ExportCallEdge> edges = {};
        export_call_edges(a, &edges);
        Vec<u32> callers = {}, callees = {};
        const bool have_counts = a->func_count && vec_reserve(&callers, a->func_count) && vec_reserve(&callees, a->func_count);
        if (have_counts) {
            memset(callers.data, 0, (size_t)a->func_count * 4);
            memset(callees.data, 0, (size_t)a->func_count * 4);
            for (u32 i = 0; i < edges.count; ++i) {
                ++callees.data[edges.data[i].from_func];
                const u32 t = an_func_at(a, edges.data[i].to);
                if (t != NONE) ++callers.data[t];
            }
        }
        js_open(&w, "functions", '[');
        for (u32 f = 0; f < a->func_count; ++f) {
            const Func& fn = a->funcs[f];
            js_open(&w, nullptr, '{');
            js_hex(&w, "va", base + fn.start);
            js_hex(&w, "end", base + fn.end);
            js_str(&w, "name", ex_func_name(o->names, a, f, name, sizeof(name)));
            js_str(&w, "flags", func_flag_letters(fn.flags, buf, sizeof(buf)));
            js_u64(&w, "blocks", fn.block_count);
            js_u64(&w, "instructions", fn.insn_count);
            if (have_counts) {
                js_u64(&w, "callers", callers.data[f]);
                js_u64(&w, "callees", callees.data[f]);
            }
            if (fn.flags & FN_NORETURN) js_bool(&w, "noreturn", true);
            if (fn.flags & FN_THUNK) js_bool(&w, "thunk", true);
            if (o->comment) {
                const char* c = o->comment(o->user, fn.start, EC_FUNC);
                if (c && c[0]) js_str(&w, "comment", c);
            }
            js_close(&w, '}');
        }
        js_close(&w, ']');
        vec_free(&edges);
        vec_free(&callers);
        vec_free(&callees);
    }

    if (o->imports) {
        js_open(&w, "imports", '[');
        for (u32 i = 0; i < img->import_count; ++i) {
            const Import& im = img->imports[i];
            js_open(&w, nullptr, '{');
            js_str(&w, "dll", im.dll);
            if (im.name) js_str(&w, "name", im.name);
            else js_u64(&w, "ordinal", im.ordinal);
            js_hex(&w, "slot", base + im.iat);
            if (im.delayed) js_bool(&w, "delayed", true);
            js_close(&w, '}');
        }
        js_close(&w, ']');
    }

    if (o->exports) {
        js_open(&w, "exports", '[');
        for (u32 i = 0; i < img->export_count; ++i) {
            const Export& ex = img->exports[i];
            js_open(&w, nullptr, '{');
            js_str(&w, "name", ex.name);
            js_u64(&w, "ordinal", ex.ordinal);
            if (ex.forward) js_str(&w, "forward", ex.forward);
            else js_hex(&w, "va", base + ex.rva);
            js_close(&w, '}');
        }
        js_close(&w, ']');
    }

    if (o->strings) {
        js_open(&w, "strings", '[');
        const u32 n = a->string_count < o->max_strings ? a->string_count : o->max_strings;
        for (u32 i = 0; i < n; ++i) {
            const StrLit& s = a->strings[i];
            js_open(&w, nullptr, '{');
            js_hex(&w, "va", base + s.rva);
            js_str(&w, "enc", s.enc == STR_UTF16 ? "utf16" : "ascii");
            js_u64(&w, "len", s.len);
            string_utf8(img, s, buf, sizeof(buf));
            js_str(&w, "text", buf);
            js_close(&w, '}');
        }
        js_close(&w, ']');
    }

    if (o->xrefs) {
        u32 kinds[XREF_DATA_PTR + 1] = {};
        for (u32 i = 0; i < a->xref_count; ++i)
            if (a->xrefs[i].kind <= XREF_DATA_PTR) ++kinds[a->xrefs[i].kind];
        js_open(&w, "xrefs", '{');
        js_u64(&w, "total", a->xref_count);
        js_open(&w, "by_kind", '{');
        for (u32 k = 0; k <= XREF_DATA_PTR; ++k) js_u64(&w, xref_kind_name((u8)k), kinds[k]);
        js_close(&w, '}');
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
        js_open(&w, "most_referenced", '[');
        for (u32 i = 0; i < runs.count && i < o->top_referenced; ++i) {
            js_open(&w, nullptr, '{');
            js_hex(&w, "va", base + runs.data[i].to);
            const char* nm = ex_name_at(o->names, a, runs.data[i].to, name, sizeof(name));
            if (!nm) {
                const Import* im = export_import_at(img, runs.data[i].to);
                nm = im ? im->name : nullptr;
            }
            js_str(&w, "name", nm);
            js_u64(&w, "count", runs.data[i].count);
            js_close(&w, '}');
        }
        js_close(&w, ']');
        js_close(&w, '}');
        vec_free(&runs);
        vec_free(&tmp);
    }
    comments(&w, a, o);
    js_close(&w, '}');
    out_str(out, "\n");
    return !out->failed;
}
