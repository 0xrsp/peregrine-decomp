// Search commands (search/search.h): bytes, text, regex, strings, scalars, instruction patterns, names. Results page
// with an opaque cursor (the address of the first unreported hit; names: the rank offset).
#include "api/m11.h"
#include "search/search.h"
#include <stdlib.h>

#define SEARCH_RANGE_ARGS                                                                                         \
    { "from", ARG_ADDR, 0, "Start address (VA or name; default: the image start)" },                              \
    { "to", ARG_ADDR, 0, "End address, exclusive" },                                                              \
    { "scope", ARG_STRING, 0, "all (default), code (executable segments) or data" },                              \
    { "cursor", ARG_U32, 0, "Resume point: next_cursor of the previous call" },                                   \
    { "limit", ARG_U32, 0, "Maximum number of hits to return" }

static bool search_opts(CmdCtx* ctx, const CmdArgs* args, SearchOpts* so, CmdOut* o) {
    *so = SearchOpts{};
    if (arg_has(args, "from") && !arg_addr(ctx, args, "from", &so->from, o)) return false;
    if (arg_has(args, "to") && !arg_addr(ctx, args, "to", &so->to, o)) return false;
    so->cursor = arg_u32(args, "cursor", 0);
    const u32 limit = arg_u32(args, "limit", ctx->default_limit);
    so->max_hits = limit ? limit : 0xFFFFFFFFu;
    const char* scope = arg_str(args, "scope", "all");
    if (!_stricmp(scope, "all")) so->scope = SCOPE_ALL;
    else if (!_stricmp(scope, "code")) so->scope = SCOPE_CODE;
    else if (!_stricmp(scope, "data")) so->scope = SCOPE_DATA;
    else return out_error(o, "scope must be all, code or data");
    return true;
}

// Printable preview of the bytes of a hit: hex (up to 16 bytes) and, for text hits, the characters.
static void hit_preview(CmdCtx* ctx, const SearchHit& h, char* buf, u32 cap) {
    const Analysis* a = ctx->an;
    const Image* img = &ctx->prog->img;
    char name[256];
    buf[0] = 0;
    switch (h.kind) {
        case HIT_STRING: {
            char text[200];
            if (h.aux < a->string_count) an_string_text(a, h.aux, text, sizeof(text));
            else text[0] = 0;
            snprintf(buf, cap, "\"%s\"", text);
            return;
        }
        case HIT_SCALAR:
        case HIT_INSN: {
            char text[256];
            db_format_insn(ctx->db, a, h.rva, text, sizeof(text));
            const u32 f = an_func_containing(a, h.rva);
            if (f != NONE) snprintf(buf, cap, "%-44s ; %s", text, db_func_name(ctx->db, a, f, name, sizeof(name)));
            else snprintf(buf, cap, "%s", text);
            return;
        }
        case HIT_NAME: {
            NameIndex* x = ctx_names(ctx);
            if (h.aux < x->entries.count) snprintf(buf, cap, "%s (%s)", names_text(x, h.aux), name_kind_label(x->entries.data[h.aux].kind));
            return;
        }
        default: break;
    }
    u32 n = 0;
    const u32 show = h.len < 16 ? h.len : 16;
    for (u32 i = 0; i < show && h.rva + i < img->mem_size && n + 4 < cap; ++i)
        n += (u32)snprintf(buf + n, cap - n, "%02X ", img->mem[h.rva + i]);
    if (h.len > show && n + 4 < cap) n += (u32)snprintf(buf + n, cap - n, "...");
    if (h.kind == HIT_ASCII || h.kind == HIT_UTF16 || h.kind == HIT_REGEX) {
        const u32 step = h.kind == HIT_UTF16 ? 2 : 1;
        if (n + 4 < cap) n += (u32)snprintf(buf + n, cap - n, " \"");
        for (u32 i = 0; i < h.len && i < 64 * step && h.rva + i < img->mem_size && n + 3 < cap; i += step) {
            const u8 c = img->mem[h.rva + i];
            buf[n++] = c >= 0x20 && c < 0x7F ? (char)c : '.';
        }
        if (n + 2 < cap) { buf[n++] = '"'; buf[n] = 0; }
    }
}

static bool print_hits(CmdCtx* ctx, const SearchResult* r, CmdOut* o) {
    out_list_begin(o, "hits");
    char preview[512];
    for (u32 i = 0; i < r->hits.count; ++i) {
        const SearchHit& h = r->hits.data[i];
        out_obj_begin(o, nullptr);
        out_hex(o, "address", ctx_va(ctx, h.rva));
        out_text(o, "  ");
        out_str(o, "kind", hit_kind_name(h.kind), -6);
        out_text(o, " ");
        out_u64(o, "length", h.len, 4);
        out_text(o, "  ");
        hit_preview(ctx, h, preview, sizeof(preview));
        out_str(o, "preview", preview);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    out_u64(o, "shown", r->hits.count);
    out_text(o, " hits\n");
    if (r->next != 0xFFFFFFFFu) {
        out_json_u64(o, "next_cursor", r->next);
        out_text(o, "(truncated: more with --cursor %u)\n", r->next);
    }
    return true;
}

// ---- search_bytes ----

static const ArgDesc s_bytes_args[] = {
    { "pattern", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL | ARGF_REST,
      "Hex bytes with wildcards: \"48 8B ?? 05\", nibbles 4?, masks 40&F0, bits b0100x1xx, quoted text" },
    SEARCH_RANGE_ARGS,
};

static bool cmd_search_bytes(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    SearchOpts so;
    if (!search_opts(ctx, args, &so, o)) return false;
    char buf[2048], err[256];
    BytePattern pat;
    if (!pattern_compile(&pat, arg_text(args, "pattern", buf, sizeof(buf)), err, sizeof(err))) return out_error(o, "%s", err);
    SearchResult r = {};
    search_bytes(ctx->prog, &pat, &so, &r);
    print_hits(ctx, &r, o);
    search_result_free(&r);
    return true;
}

static const CmdDesc s_search_bytes = { "search_bytes", "search-bytes", "Find a byte pattern (wildcards, nibbles, bit masks)",
                                        CG_CODE, CMD_ARGS(s_bytes_args), CMD_PAGED, cmd_search_bytes };
CMD_REGISTER(s_search_bytes);

// ---- search_text ----

static const ArgDesc s_text_args[] = {
    { "text", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL | ARGF_REST, "Text to find (UTF-8)" },
    { "encoding", ARG_STRING, 0, "ascii, utf16 or both (default)" },
    { "icase", ARG_BOOL, 0, "Ignore ASCII letter case" },
    SEARCH_RANGE_ARGS,
};

static bool cmd_search_text(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    SearchOpts so;
    if (!search_opts(ctx, args, &so, o)) return false;
    const char* enc_s = arg_str(args, "encoding", "both");
    u8 enc;
    if (!_stricmp(enc_s, "ascii")) enc = TEXT_ASCII;
    else if (!_stricmp(enc_s, "utf16")) enc = TEXT_UTF16;
    else if (!_stricmp(enc_s, "both")) enc = TEXT_BOTH;
    else return out_error(o, "encoding must be ascii, utf16 or both");
    char buf[1024], err[256];
    SearchResult r = {};
    if (!search_text(ctx->prog, arg_text(args, "text", buf, sizeof(buf)), enc, arg_bool(args, "icase") ? TEXT_ICASE : 0, &so, &r,
                     err, sizeof(err))) {
        search_result_free(&r);
        return out_error(o, "%s", err);
    }
    print_hits(ctx, &r, o);
    search_result_free(&r);
    return true;
}

static const CmdDesc s_search_text = { "search_text", "search-text", "Find text in the image bytes (ASCII / UTF-16LE)", CG_CODE,
                                       CMD_ARGS(s_text_args), CMD_PAGED, cmd_search_text };
CMD_REGISTER(s_search_text);

// ---- search_regex ----

static const ArgDesc s_regex_args[] = {
    { "regex", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL | ARGF_REST,
      "Regular expression over the image bytes: classes, . * + ? {m,n} | (...) ^ $ \\d \\w \\s \\b \\xHH" },
    { "icase", ARG_BOOL, 0, "Ignore ASCII letter case" },
    SEARCH_RANGE_ARGS,
};

static bool cmd_search_regex(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    SearchOpts so;
    if (!search_opts(ctx, args, &so, o)) return false;
    char buf[1024], err[256];
    Regex re;
    if (!regex_compile(&re, arg_text(args, "regex", buf, sizeof(buf)), arg_bool(args, "icase") ? RE_ICASE : 0, err, sizeof(err)))
        return out_error(o, "%s", err);
    SearchResult r = {};
    search_regex(ctx->prog, &re, &so, &r);
    regex_free(&re);
    print_hits(ctx, &r, o);
    search_result_free(&r);
    return true;
}

static const CmdDesc s_search_regex = { "search_regex", "search-regex", "Find a regular expression in the image bytes", CG_CODE,
                                        CMD_ARGS(s_regex_args), CMD_PAGED, cmd_search_regex };
CMD_REGISTER(s_search_regex);

// ---- search_strings ----

static const ArgDesc s_strings_args[] = {
    { "query", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL | ARGF_REST, "Substring (or regex with --regex)" },
    { "regex", ARG_BOOL, 0, "The query is a regular expression" },
    { "icase", ARG_BOOL, 0, "Ignore ASCII letter case" },
    SEARCH_RANGE_ARGS,
};

static bool cmd_search_strings(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    SearchOpts so;
    if (!search_opts(ctx, args, &so, o)) return false;
    char buf[1024], err[256];
    SearchResult r = {};
    const u8 flags = arg_bool(args, "icase") ? (u8)((u8)TEXT_ICASE | (u8)RE_ICASE) : 0;
    if (!search_strings(ctx->an, arg_text(args, "query", buf, sizeof(buf)), arg_bool(args, "regex") ? STRM_REGEX : STRM_SUBSTR,
                        flags, &so, &r, err, sizeof(err))) {
        search_result_free(&r);
        return out_error(o, "%s", err);
    }
    print_hits(ctx, &r, o);
    search_result_free(&r);
    return true;
}

static const CmdDesc s_search_strings = { "search_strings", "search-strings", "Find analysis strings by substring or regex "
                                          "(UTF-16 strings decoded)", CG_CODE, CMD_ARGS(s_strings_args), CMD_PAGED, cmd_search_strings };
CMD_REGISTER(s_search_strings);

// ---- search_scalar ----

static const ArgDesc s_scalar_args[] = {
    { "value", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Value (0x hex or decimal, may be negative); the range start with --max" },
    { "max", ARG_STRING, 0, "Range end (inclusive)" },
    { "signed", ARG_BOOL, 0, "Compare as signed numbers" },
    { "what", ARG_STRING, 0, "Comma list of imm, disp, addr (default imm,disp)" },
    SEARCH_RANGE_ARGS,
};

static bool parse_value(const char* s, u64* v) {
    if (!s || !*s) return false;
    const bool neg = *s == '-';
    if (neg) ++s;
    char* end = nullptr;
    const u64 x = (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) ? _strtoui64(s + 2, &end, 16) : _strtoui64(s, &end, 10);
    if (!end || *end) return false;
    *v = neg ? (u64)-(i64)x : x;
    return true;
}

static bool cmd_search_scalar(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    SearchOpts so;
    if (!search_opts(ctx, args, &so, o)) return false;
    ScalarQuery q;
    if (!parse_value(arg_str(args, "value"), &q.lo)) return out_error(o, "bad value '%s'", arg_str(args, "value", ""));
    q.hi = q.lo;
    if (arg_has(args, "max") && !parse_value(arg_str(args, "max"), &q.hi)) return out_error(o, "bad max '%s'", arg_str(args, "max", ""));
    q.is_signed = arg_bool(args, "signed") || (arg_str(args, "value", "")[0] == '-');
    if (arg_has(args, "what")) {
        q.what = 0;
        const char* w = arg_str(args, "what", "");
        q.what |= strstr(w, "imm") ? SCALAR_IMM : 0;
        q.what |= strstr(w, "disp") ? SCALAR_DISP : 0;
        q.what |= strstr(w, "addr") ? SCALAR_ADDR : 0;
        if (!q.what) return out_error(o, "what must list imm, disp and / or addr");
    }
    if (q.is_signed ? (i64)q.hi < (i64)q.lo : q.hi < q.lo) return out_error(o, "max is below value");
    SearchResult r = {};
    search_scalar(ctx->an, &q, &so, &r);
    print_hits(ctx, &r, o);
    search_result_free(&r);
    return true;
}

static const CmdDesc s_search_scalar = { "search_scalar", "search-scalar", "Find instructions whose immediates / displacements / "
                                         "addresses equal a value or fall in a range", CG_CODE, CMD_ARGS(s_scalar_args),
                                         CMD_PAGED, cmd_search_scalar };
CMD_REGISTER(s_search_scalar);

// ---- search_insn ----

static const ArgDesc s_insn_args[] = {
    { "pattern", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL | ARGF_REST,
      "Instruction text pattern: ? = one operand, * = anything, globs in words (j*), ';' between instructions; "
      "e.g. \"mov ?, [rip+?]\", \"call *\", \"push rbp; mov rbp, rsp\"" },
    SEARCH_RANGE_ARGS,
};

static bool cmd_search_insn(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    SearchOpts so;
    if (!search_opts(ctx, args, &so, o)) return false;
    char buf[1024], err[256];
    InsnPattern pat;
    if (!insn_pattern_compile(&pat, arg_text(args, "pattern", buf, sizeof(buf)), err, sizeof(err))) return out_error(o, "%s", err);
    SearchResult r = {};
    search_insn_pattern(ctx->an, &pat, &so, &r);
    print_hits(ctx, &r, o);
    search_result_free(&r);
    return true;
}

static const CmdDesc s_search_insn = { "search_insn", "search-insn", "Find instructions (or sequences) by a text pattern", CG_CODE,
                                       CMD_ARGS(s_insn_args), CMD_PAGED | CMD_SLOW, cmd_search_insn };
CMD_REGISTER(s_search_insn);

// ---- search_names ----

static const ArgDesc s_names_args[] = {
    { "query", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Name or part of it (ranked: exact, prefix, word start, substring)" },
    SEARCH_RANGE_ARGS,
};

static bool cmd_search_names(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    SearchOpts so;
    if (!search_opts(ctx, args, &so, o)) return false;
    SearchResult r = {};
    if (!search_names(ctx_names(ctx), arg_str(args, "query", ""), &so, &r)) return out_error(o, "out of memory");
    print_hits(ctx, &r, o);
    search_result_free(&r);
    return true;
}

static const CmdDesc s_search_names = { "search_names", "search-names", "Find names (user, symbols, functions, strings), ranked",
                                        CG_CODE, CMD_ARGS(s_names_args), CMD_PAGED, cmd_search_names };
CMD_REGISTER(s_search_names);
