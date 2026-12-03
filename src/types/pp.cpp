// C lexer + preprocessor subset (see pp.h). PpMacro expansion keeps a stack of pending tokens: an expansion is
// pushed with a TOK_END_MACRO marker below it that re-enables the macro once its tokens are consumed, and an
// identifier naming a disabled macro is painted TOKF_NOEXPAND for good (C99 6.10.3.4 in practice).
#include "types/pp.h"
#include "core/file.h"
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

// ---- diagnostics ----

void tt_diag(ParseResult* res, bool error, const char* file, u32 line, const char* fmt, ...) {
    if (!res) return;
    if (error) ++res->errors;
    else ++res->warnings;
    const u32 used = (u32)strlen(res->messages);
    if (used + 200 >= sizeof(res->messages)) return;
    char* out = res->messages + used;
    const u32 cap = (u32)sizeof(res->messages) - used;
    int n = snprintf(out, cap, "%s:%u: %s: ", file ? file : "?", line, error ? "error" : "warning");
    if (n < 0 || (u32)n >= cap) return;
    va_list ap;
    va_start(ap, fmt);
    int m = vsnprintf(out + n, cap - n, fmt, ap);
    va_end(ap);
    if (m < 0) m = 0;
    u32 len = (u32)n + (u32)m;
    if (len + 2 > cap) len = cap - 2;
    out[len] = '\n';
    out[len + 1] = 0;
}

// ---- keywords ----

static const struct { const char* s; u16 kw; } k_keywords[] = {
    { "typedef", KW_TYPEDEF }, { "extern", KW_EXTERN }, { "static", KW_STATIC }, { "auto", KW_AUTO },
    { "register", KW_REGISTER }, { "inline", KW_INLINE }, { "__inline", KW_INLINE }, { "__inline__", KW_INLINE },
    { "__forceinline", KW_INLINE }, { "_Thread_local", KW_THREAD_LOCAL }, { "__thread", KW_THREAD_LOCAL },
    { "thread_local", KW_THREAD_LOCAL },
    { "const", KW_CONST }, { "__const", KW_CONST }, { "__const__", KW_CONST },
    { "volatile", KW_VOLATILE }, { "__volatile", KW_VOLATILE }, { "__volatile__", KW_VOLATILE },
    { "restrict", KW_RESTRICT }, { "__restrict", KW_RESTRICT }, { "__restrict__", KW_RESTRICT },
    { "_Restrict", KW_RESTRICT }, { "__unaligned", KW_UNALIGNED },
    { "__ptr32", KW_PTR32 }, { "__ptr64", KW_PTR64 }, { "__sptr", KW_IGNORED_QUAL },
    { "__uptr", KW_IGNORED_QUAL }, { "__w64", KW_IGNORED_QUAL }, { "_Nullable", KW_IGNORED_QUAL },
    { "_Nonnull", KW_IGNORED_QUAL }, { "_Null_unspecified", KW_IGNORED_QUAL }, { "_Nullable_result", KW_IGNORED_QUAL },
    { "__nullable", KW_IGNORED_QUAL }, { "__nonnull", KW_IGNORED_QUAL }, { "__null_unspecified", KW_IGNORED_QUAL },
    { "__kindof", KW_IGNORED_QUAL }, { "_Atomic", KW_ATOMIC },
    { "void", KW_VOID }, { "char", KW_CHAR }, { "short", KW_SHORT }, { "int", KW_INT }, { "long", KW_LONG },
    { "float", KW_FLOAT }, { "double", KW_DOUBLE }, { "signed", KW_SIGNED }, { "__signed", KW_SIGNED },
    { "__signed__", KW_SIGNED }, { "unsigned", KW_UNSIGNED }, { "_Bool", KW_BOOL }, { "bool", KW_BOOL },
    { "wchar_t", KW_WCHAR }, { "char8_t", KW_CHAR8 }, { "char16_t", KW_CHAR16 }, { "char32_t", KW_CHAR32 },
    { "__int8", KW_INT8 }, { "__int16", KW_INT16 }, { "__int32", KW_INT32 }, { "__int64", KW_INT64 },
    { "__int128", KW_INT128 }, { "__float128", KW_FLOAT128 }, { "_Float128", KW_FLOAT128 }, { "_Float16", KW_FLOAT16 }, { "__bf16", KW_BF16 },
    { "_Complex", KW_COMPLEX }, { "__complex__", KW_COMPLEX }, { "__builtin_va_list", KW_VA_LIST },
    { "struct", KW_STRUCT }, { "union", KW_UNION }, { "enum", KW_ENUM },
    { "__declspec", KW_DECLSPEC }, { "__attribute__", KW_ATTRIBUTE }, { "__attribute", KW_ATTRIBUTE },
    { "__cdecl", KW_CDECL }, { "_cdecl", KW_CDECL }, { "__stdcall", KW_STDCALL }, { "_stdcall", KW_STDCALL },
    { "__pascal", KW_STDCALL }, { "_pascal", KW_STDCALL }, { "__fastcall", KW_FASTCALL },
    { "_fastcall", KW_FASTCALL }, { "__thiscall", KW_THISCALL }, { "__vectorcall", KW_VECTORCALL },
    { "__clrcall", KW_CLRCALL }, { "_Noreturn", KW_NORETURN }, { "_Alignas", KW_ALIGNAS }, { "alignas", KW_ALIGNAS },
    { "_Alignof", KW_ALIGNOF }, { "__alignof", KW_ALIGNOF }, { "__alignof__", KW_ALIGNOF }, { "alignof", KW_ALIGNOF },
    { "sizeof", KW_SIZEOF }, { "_Static_assert", KW_STATIC_ASSERT }, { "static_assert", KW_STATIC_ASSERT },
    { "__extension__", KW_EXTENSION }, { "asm", KW_ASM }, { "__asm", KW_ASM }, { "__asm__", KW_ASM },
    { "typeof", KW_TYPEOF }, { "__typeof", KW_TYPEOF }, { "__typeof__", KW_TYPEOF },
    { "__pragma", KW_PRAGMA }, { "_Pragma", KW_PRAGMA_OP }, { "__based", KW_BASED },
};

namespace {
struct KwTable {
    u16 slot[1024];         // keyword table index + 1
};
}   // namespace

static KwTable build_kw_table() {
    KwTable k = {};
    for (u32 i = 0; i < ARRAY_COUNT(k_keywords); ++i) {
        u32 h = tt_hash_str(k_keywords[i].s, (u32)strlen(k_keywords[i].s)) & 1023;
        while (k.slot[h]) h = (h + 1) & 1023;
        k.slot[h] = (u16)(i + 1);
    }
    return k;
}

u16 tt_keyword(const char* s, u32 len) {
    static const KwTable k = build_kw_table();
    if (len < 3 || len > 20) return KW_NONE;
    for (u32 h = tt_hash_str(s, len) & 1023;; h = (h + 1) & 1023) {
        const u16 e = k.slot[h];
        if (!e) return KW_NONE;
        const char* kw = k_keywords[e - 1].s;
        if (!strncmp(kw, s, len) && kw[len] == 0) return k_keywords[e - 1].kw;
    }
}

// ---- lexer ----

static bool ident_start(u8 c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$' || c >= 0x80; }
static bool ident_char(u8 c) { return ident_start(c) || (c >= '0' && c <= '9'); }

static bool tok_is(const PpTok* t, u16 punct) { return t->kind == TOK_PUNCT && t->id == punct; }
static bool tok_text(const PpTok* t, const char* s) {
    const u32 n = (u32)strlen(s);
    return t->len == n && !memcmp(t->p, s, n);
}

static const struct { const char* s; u16 id; } k_puncts[] = {
    { "...", P_ELLIPSIS }, { "<<=", P_ASSIGN_OP }, { ">>=", P_ASSIGN_OP }, { "->", P_ARROW }, { "++", P_INC },
    { "--", P_DEC }, { "<<", P_SHL }, { ">>", P_SHR }, { "<=", P_LE }, { ">=", P_GE }, { "==", P_EQ }, { "!=", P_NE },
    { "&&", P_ANDAND }, { "||", P_OROR }, { "##", P_HASHHASH }, { "::", P_SCOPE }, { "+=", P_ASSIGN_OP },
    { "-=", P_ASSIGN_OP }, { "*=", P_ASSIGN_OP }, { "/=", P_ASSIGN_OP }, { "%=", P_ASSIGN_OP }, { "&=", P_ASSIGN_OP },
    { "|=", P_ASSIGN_OP }, { "^=", P_ASSIGN_OP },
};

// Lexes one token from `s`. Newlines come back as TOK_NEWLINE; the end as TOK_EOF.
static void lex(PPSrc* s, PpTok* t) {
    bool space = false;
    const char* p = s->p;
    const char* end = s->end;
    for (;;) {
        if (p >= end) break;
        const char c = *p;
        if (c == ' ' || c == '\t' || c == '\f' || c == '\v' || c == '\r') { ++p; space = true; continue; }
        if (c == '\\' && p + 1 < end && (p[1] == '\n' || (p[1] == '\r' && p + 2 < end && p[2] == '\n'))) {
            p += p[1] == '\n' ? 2 : 3;
            ++s->line;
            space = true;
            continue;
        }
        if (c == '/' && p + 1 < end && p[1] == '/') {
            while (p < end && *p != '\n') ++p;
            space = true;
            continue;
        }
        if (c == '/' && p + 1 < end && p[1] == '*') {
            p += 2;
            while (p + 1 < end && !(p[0] == '*' && p[1] == '/')) { if (*p == '\n') ++s->line; ++p; }
            p = p + 1 < end ? p + 2 : end;
            space = true;
            continue;
        }
        break;
    }
    *t = {};
    t->file = s->file;
    t->line = s->line;
    t->flags = (u8)((s->bol ? TOKF_BOL : 0) | (space ? TOKF_SPACE : 0));
    t->p = p;
    if (p >= end) {
        s->p = end;
        t->kind = TOK_EOF;
        return;
    }
    if (*p == '\n') {
        s->p = p + 1;
        ++s->line;
        s->bol = true;
        t->kind = TOK_NEWLINE;
        t->len = 1;
        return;
    }
    s->bol = false;
    const u8 c = (u8)*p;
    const char* q = p;
    auto quoted = [&](char close) {
        ++q;
        while (q < end && *q != close && *q != '\n') {
            if (*q == '\\' && q + 1 < end && q[1] != '\n') ++q;
            ++q;
        }
        if (q < end && *q == close) ++q;
    };
    if (ident_start(c)) {
        while (q < end && ident_char((u8)*q)) ++q;
        const u32 n = (u32)(q - p);
        const bool prefix = (n == 1 && (c == 'L' || c == 'u' || c == 'U')) || (n == 2 && p[0] == 'u' && p[1] == '8');
        if (prefix && q < end && (*q == '"' || *q == '\'')) {
            t->kind = *q == '"' ? TOK_STRING : TOK_CHAR;
            quoted(*q);
        } else {
            t->kind = TOK_IDENT;
            t->id = tt_keyword(p, n);
        }
    } else if ((c >= '0' && c <= '9') || (c == '.' && q + 1 < end && q[1] >= '0' && q[1] <= '9')) {
        t->kind = TOK_NUMBER;
        ++q;
        while (q < end) {
            const char d = *q;
            if ((d == '+' || d == '-') && (q[-1] == 'e' || q[-1] == 'E' || q[-1] == 'p' || q[-1] == 'P')) { ++q; continue; }
            if (ident_char((u8)d) || d == '.') { ++q; continue; }
            if (d == '\'' && q + 1 < end && ident_char((u8)q[1])) { ++q; continue; }    // C23 digit separator
            break;
        }
    } else if (c == '"') {
        t->kind = TOK_STRING;
        quoted('"');
    } else if (c == '\'') {
        t->kind = TOK_CHAR;
        quoted('\'');
    } else {
        t->kind = TOK_PUNCT;
        t->id = c;
        ++q;
        for (u32 i = 0; i < ARRAY_COUNT(k_puncts); ++i) {
            const u32 n = (u32)strlen(k_puncts[i].s);
            if ((u32)(end - p) >= n && !memcmp(p, k_puncts[i].s, n)) {
                t->id = k_puncts[i].id;
                q = p + n;
                break;
            }
        }
    }
    t->len = (u32)(q - p);
    s->p = q;
}

// ---- files ----

const char* pp_file_name(const PP* pp, u32 file) {
    return file < pp->files.count ? pp->files.data[file].path : "?";
}

static u32 add_file(PP* pp, const char* path, u32 len) {
    for (u32 i = 0; i < pp->files.count; ++i) {
        const char* f = pp->files.data[i].path;
        if (strlen(f) == len && !_strnicmp(f, path, len)) return i;
    }
    PPFile* f = vec_push(&pp->files);
    if (!f) return 0;
    f->path = arena_strdup(&pp->arena, path, len);
    return pp->files.count - 1;
}

static void diag(PP* pp, bool error, u32 file, u32 line, const char* fmt, const char* arg) {
    tt_diag(pp->res, error, pp_file_name(pp, file), line, fmt, arg);
}

static bool push_src(PP* pp, const char* text, u32 len, u32 file) {
    if (pp->srcs.count >= 200) {
        diag(pp, true, file, 0, "#include nested too deeply%s", "");
        return false;
    }
    PPSrc* s = vec_push(&pp->srcs);
    if (!s) return false;
    s->p = text;
    s->end = text + len;
    s->file = file;
    s->real_file = file;
    s->line = 1;
    s->bol = true;
    s->cond_base = pp->conds.count;
    return true;
}

bool pp_push_text(PP* pp, const char* text, u32 len, const char* name) {
    char* copy = arena_strdup(&pp->arena, text, len);
    if (!copy) return false;
    return push_src(pp, copy, len, add_file(pp, name, (u32)strlen(name)));
}

static bool is_slash(char c) { return c == '\\' || c == '/'; }
static bool is_slash_w(wchar_t c) { return c == L'\\' || c == L'/'; }

// Reject UNC (\\server\share, //server/share), device (\\.\...), and extended (\\?\...) paths.
static bool is_unsafe_path(const char* path) {
    return !path || !path[0] || (is_slash(path[0]) && is_slash(path[1]));
}

static bool is_unsafe_path_w(const wchar_t* path) {
    return !path || !path[0] || (is_slash_w(path[0]) && is_slash_w(path[1]));
}

static bool path_exists(const char* path, char* out = nullptr, u32 out_cap = 0) {
    if (is_unsafe_path(path)) return false;
    wchar_t w[1024], full[1024];
    if (!wide_from_utf8(w, 1024, path)) return false;
    const DWORD n = GetFullPathNameW(w, 1024, full, nullptr);
    if (!n || n >= 1024 || is_unsafe_path_w(full)) return false;
    const DWORD a = GetFileAttributesW(full);
    if (a == INVALID_FILE_ATTRIBUTES || (a & FILE_ATTRIBUTE_DIRECTORY)) return false;
    return !out || utf8_from_wide(out, out_cap, full) != 0;
}

static bool real_dir_of(const PP* pp, char* out, u32 cap) {
    if (!pp->srcs.count) return false;
    const char* cur = pp_file_name(pp, pp->srcs.data[pp->srcs.count - 1].real_file);
    if (!cur || !cur[0] || is_unsafe_path(cur)) return false;
    const char* slash = strrchr(cur, '\\');
    const char* slash2 = strrchr(cur, '/');
    if (slash2 > slash) slash = slash2;
    if (!slash) return false;
    u32 len = (u32)(slash - cur);
    if (len == 2 && cur[1] == ':') ++len;       // keep drive root backslash ("C:\")
    if (!len || len >= cap) return false;
    memcpy(out, cur, len);
    out[len] = 0;
    return true;
}

// Canonicalizes `base_dir\rel` and verifies it stays strictly inside `base_dir` and names an existing file.
static bool resolve_under_dir(const char* base_dir, const char* rel, char* out, u32 out_cap) {
    if (is_unsafe_path(base_dir) || is_unsafe_path(rel)) return false;
    if (is_slash(rel[0]) || (rel[0] && rel[1] == ':')) return false;
    wchar_t wbase[1024], base_full[1024];
    if (!wide_from_utf8(wbase, 1024, base_dir)) return false;
    DWORD base_len = GetFullPathNameW(wbase, 1024, base_full, nullptr);
    if (!base_len || base_len >= 1024 || is_unsafe_path_w(base_full)) return false;
    while (base_len > 1 && is_slash_w(base_full[base_len - 1]) && !(base_len == 3 && base_full[1] == L':'))
        base_full[--base_len] = 0;
    char joined[1024];
    const int jn = snprintf(joined, sizeof(joined), "%s\\%s", base_dir, rel);
    if (jn < 0 || (u32)jn >= sizeof(joined)) return false;
    wchar_t wcand[1024], cand_full[1024];
    if (!wide_from_utf8(wcand, 1024, joined)) return false;
    const DWORD cand_len = GetFullPathNameW(wcand, 1024, cand_full, nullptr);
    if (!cand_len || cand_len >= 1024 || is_unsafe_path_w(cand_full)) return false;
    if (is_slash_w(base_full[base_len - 1])) {
        if (cand_len <= base_len || _wcsnicmp(cand_full, base_full, base_len) != 0) return false;
    } else {
        if (cand_len <= base_len || !is_slash_w(cand_full[base_len]) || _wcsnicmp(cand_full, base_full, base_len) != 0)
            return false;
    }
    const DWORD a = GetFileAttributesW(cand_full);
    if (a == INVALID_FILE_ATTRIBUTES || (a & FILE_ATTRIBUTE_DIRECTORY)) return false;
    return !out || utf8_from_wide(out, out_cap, cand_full) != 0;
}

static char* read_file(Arena* arena, const char* path, u32* len) {
    if (is_unsafe_path(path)) return nullptr;
    wchar_t w[1024], full[1024];
    if (!wide_from_utf8(w, 1024, path)) return nullptr;
    const DWORD n = GetFullPathNameW(w, 1024, full, nullptr);
    if (!n || n >= 1024 || is_unsafe_path_w(full)) return nullptr;
    HANDLE h = CreateFileW(full, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return nullptr;
    char* buf = nullptr;
    if (GetFileType(h) == FILE_TYPE_DISK) {
        LARGE_INTEGER size;
        if (GetFileSizeEx(h, &size) && size.QuadPart >= 0 && size.QuadPart < 1024 * (i64)MiB) {
            buf = (char*)arena_push(arena, (u64)size.QuadPart + 1, 16);
            DWORD got = 0;
            if (buf && (!ReadFile(h, buf, (DWORD)size.QuadPart, &got, nullptr) || got != (DWORD)size.QuadPart)) buf = nullptr;
            if (buf) *len = (u32)size.QuadPart;
        }
    }
    CloseHandle(h);
    return buf;
}

bool pp_push_file(PP* pp, const char* path) {
    const u32 file = add_file(pp, path, (u32)strlen(path));
    if (pp->files.data[file].once) return true;
    u32 len = 0;
    char* text = read_file(&pp->arena, path, &len);
    if (!text) {
        diag(pp, true, file, 0, "cannot read %s", path);
        return false;
    }
    return push_src(pp, text, len, file);
}

// ---- macro table ----

static u32 macro_hash_of(const PP* pp, u32 idx) {
    const PpMacro& m = pp->macros.data[idx];
    return tt_hash_str(m.name, m.name_len);
}

static u32 macro_find(const PP* pp, const char* name, u32 len) {
    const u32 mi = tt_hidx_find(&pp->macro_index, tt_hash_str(name, len), [&](u32 e) {
        const PpMacro& m = pp->macros.data[e];
        return m.name_len == len && !memcmp(m.name, name, len);
    });
    return mi == ~0u || pp->macros.data[mi].dead ? 0 : mi;
}

// Points the name at macro `idx` (0 = undefined), replacing an earlier definition.
static void macro_set(PP* pp, const char* name, u32 len, u32 idx) {
    HIdx* h = &pp->macro_index;
    const u32 hash = tt_hash_str(name, len);
    if (h->cap)
        for (u32 j = hash & (h->cap - 1);; j = (j + 1) & (h->cap - 1)) {
            u32& s = h->slots[j];
            if (!s) break;
            PpMacro& m = pp->macros.data[s - 1];
            if (m.name_len == len && !memcmp(m.name, name, len)) {
                if (s - 1 != idx) m.dead = 1;
                if (idx) {
                    s = idx + 1;
                    pp->macros.data[idx].dead = 0;
                }
                return;
            }
        }
    if (idx) tt_hidx_add(h, hash, idx, [pp](u32 e) { return macro_hash_of(pp, e); });
}

// ---- token reading ----

static void read_line(PP* pp, Vec<PpTok>* line) {
    PPSrc* s = &pp->srcs.data[pp->srcs.count - 1];
    for (;;) {
        PpTok t;
        lex(s, &t);
        if (t.kind == TOK_NEWLINE) return;
        if (t.kind == TOK_EOF) return;
        vec_push(line, t);
    }
}

static void skip_line(PP* pp) {
    PPSrc* s = &pp->srcs.data[pp->srcs.count - 1];
    for (;;) {
        PpTok t;
        lex(s, &t);
        if (t.kind == TOK_NEWLINE || t.kind == TOK_EOF) return;
    }
}

static void directive(PP* pp);

static void next_unexpanded(PP* pp, PpTok* t) {
    for (;;) {
        if (pp->pend.count) {
            *t = pp->pend.data[--pp->pend.count];
            return;
        }
        if (!pp->srcs.count) {
            *t = {};
            t->kind = TOK_EOF;
            return;
        }
        PPSrc* s = &pp->srcs.data[pp->srcs.count - 1];
        lex(s, t);
        if (t->kind == TOK_NEWLINE) continue;
        if (t->kind == TOK_EOF) {
            if (pp->conds.count > s->cond_base) {
                diag(pp, false, s->file, s->line, "unterminated #if%s", "");
                pp->conds.count = s->cond_base;
            }
            --pp->srcs.count;
            continue;
        }
        if (tok_is(t, '#') && (t->flags & TOKF_BOL)) {
            directive(pp);
            continue;
        }
        return;
    }
}

static constexpr u32 PP_MAX_EXPAND_DEPTH = 128;
static constexpr u64 PP_MAX_EXPANDED_TOKENS = 8000000ull;
static constexpr u32 PP_MAX_PEND_TOKENS = 4000000u;
static constexpr u32 PP_MAX_OUT_TOKENS = 4000000u;
static constexpr u32 PP_MAX_STRINGIZE_BYTES = 1u << 20;

namespace {
struct PpDepthGuard {
    u32* depth;
    explicit PpDepthGuard(u32* d) : depth(d) { ++*depth; }
    ~PpDepthGuard() { --*depth; }
};
}   // namespace

static bool pp_over_budget(PP* pp, u32 file, u32 line) {
    if (pp->expanded == ~0ull) return true;
    if (pp->expanded > PP_MAX_EXPANDED_TOKENS) {
        diag(pp, true, file, line, "macro expansion limit reached%s", "");
        pp->expanded = ~0ull;
        return true;
    }
    return false;
}

static bool push_back(PP* pp, const PpTok& t) {
    if (t.kind != TOK_END_MACRO && t.kind != TOK_END_ARG && pp->pend.count >= PP_MAX_PEND_TOKENS) {
        if (pp->expanded != ~0ull) {
            diag(pp, true, t.file, t.line, "macro expansion limit reached%s", "");
            pp->expanded = ~0ull;
        }
        return false;
    }
    return vec_push(&pp->pend, t);
}

static PpTok make_tok(PP* pp, u8 kind, const char* text, u32 len, const PpTok& at) {
    PpTok t = {};
    t.kind = kind;
    t.p = arena_strdup(&pp->arena, text, len);
    t.len = t.p ? len : 0;
    if (!t.p) t.p = "";
    t.file = at.file;
    t.line = at.line;
    if (kind == TOK_IDENT) t.id = tt_keyword(text, len);
    return t;
}

// Concatenates and re-lexes two tokens directly in the arena (no stack buffer in substitute()).
static bool paste_tokens(PP* pp, const PpTok& lhs, const PpTok& rhs, PpTok* out) {
    if (lhs.len >= 1024 || rhs.len >= 1024 || lhs.len + rhs.len >= 1024) return false;
    const u32 total = lhs.len + rhs.len;
    char* copy = (char*)arena_push(&pp->arena, (u64)total + 1, 1);
    if (!copy) return false;
    if (lhs.len) memcpy(copy, lhs.p, lhs.len);
    if (rhs.len) memcpy(copy + lhs.len, rhs.p, rhs.len);
    copy[total] = 0;
    PPSrc s = {};
    s.p = copy;
    s.end = copy + total;
    PpTok r = {};
    lex(&s, &r);
    if (r.kind == TOK_EOF || r.kind == TOK_NEWLINE || r.len != total) {
        r = {};
        r.kind = TOK_IDENT;
        r.p = copy;
        r.len = total;
    }
    r.flags = lhs.flags & (TOKF_SPACE | TOKF_BOL);
    r.file = lhs.file;
    r.line = lhs.line;
    if (r.kind == TOK_IDENT && !ident_start((u8)copy[0])) return false;
    *out = r;
    return true;
}

// ---- macro expansion ----

static void pp_get(PP* pp, PpTok* t);

void pp_expand_list(PP* pp, const PpTok* toks, u32 n, Vec<PpTok>* out) {
    const u32 file = n ? toks[0].file : 0;
    const u32 line = n ? toks[0].line : 0;
    if (pp->expand_depth >= PP_MAX_EXPAND_DEPTH) {
        diag(pp, true, file, line, "macro expansion nested too deeply%s", "");
        for (u32 i = 0; i < n && out->count < PP_MAX_OUT_TOKENS; ++i) vec_push(out, toks[i]);
        return;
    }
    if (pp_over_budget(pp, file, line) || pp->pend.count >= PP_MAX_PEND_TOKENS ||
        n > PP_MAX_PEND_TOKENS - pp->pend.count) {
        if (pp->expanded != ~0ull) {
            diag(pp, true, file, line, "macro expansion limit reached%s", "");
            pp->expanded = ~0ull;
        }
        for (u32 i = 0; i < n && out->count < PP_MAX_OUT_TOKENS; ++i) vec_push(out, toks[i]);
        return;
    }
    PpDepthGuard guard(&pp->expand_depth);
    const bool old = pp->expand;
    pp->expand = true;
    PpTok end = {};
    end.kind = TOK_END_ARG;
    push_back(pp, end);
    for (u32 i = n; i-- > 0;) push_back(pp, toks[i]);
    for (;;) {
        PpTok t;
        pp_get(pp, &t);
        if (t.kind == TOK_END_ARG || t.kind == TOK_EOF) break;
        if (out->count >= PP_MAX_OUT_TOKENS) {
            if (pp->expanded != ~0ull) {
                diag(pp, true, t.file, t.line, "macro expansion limit reached%s", "");
                pp->expanded = ~0ull;
            }
            while (t.kind != TOK_END_ARG && t.kind != TOK_EOF) {
                next_unexpanded(pp, &t);
                if (t.kind == TOK_END_MACRO && t.line < pp->macros.count)
                    pp->macros.data[t.line].disabled = 0;
            }
            break;
        }
        vec_push(out, t);
    }
    pp->expand = old;
}

struct ArgRange {
    u32 first, count;
};

static i32 param_index(const PP* pp, const PpMacro& m, const PpTok& t) {
    if (t.kind != TOK_IDENT || !m.func) return -1;
    for (u32 i = 0; i < m.param_count; ++i) {
        const PpTok& p = pp->mtoks.data[m.params_first + i];
        if (p.len == t.len && !memcmp(p.p, t.p, t.len)) return (i32)i;
    }
    return -1;
}

static PpTok stringize(PP* pp, const PpTok* a, u32 n, const PpTok& at) {
    Vec<char> s = {};
    vec_push(&s, '"');
    for (u32 i = 0; i < n && s.count < PP_MAX_STRINGIZE_BYTES; ++i) {
        if (i && (a[i].flags & TOKF_SPACE)) vec_push(&s, ' ');
        const bool esc = a[i].kind == TOK_STRING || a[i].kind == TOK_CHAR;
        for (u32 k = 0; k < a[i].len && s.count < PP_MAX_STRINGIZE_BYTES; ++k) {
            const char c = a[i].p[k];
            if (esc && (c == '"' || c == '\\')) vec_push(&s, '\\');
            vec_push(&s, c);
        }
    }
    vec_push(&s, '"');
    PpTok t = make_tok(pp, TOK_STRING, s.data, s.count, at);
    vec_free(&s);
    return t;
}

static bool sub_limit_hit(PP* pp, u32 res_count, const PpTok& at) {
    if (pp->expanded == ~0ull) return true;
    if (res_count >= PP_MAX_PEND_TOKENS || pp->expanded + res_count > PP_MAX_EXPANDED_TOKENS) {
        diag(pp, true, at.file, at.line, "macro expansion limit reached%s", "");
        pp->expanded = ~0ull;
        return true;
    }
    return false;
}

static void substitute(PP* pp, const PpMacro& m, const PpTok* args, const ArgRange* ranges, Vec<PpTok>* res, const PpTok& at) {
    const PpTok* body = pp->mtoks.data + m.body_first;
    const u32 n = m.body_count;
    Vec<PpTok> expanded = {};
    for (u32 i = 0; i < n; ++i) {
        if (sub_limit_hit(pp, res->count, at)) break;
        const PpTok& b = body[i];
        if (m.func && tok_is(&b, '#') && i + 1 < n) {
            const i32 pi = param_index(pp, m, body[i + 1]);
            if (pi >= 0) {
                PpTok s = stringize(pp, args + ranges[pi].first, ranges[pi].count, at);
                s.flags = b.flags & TOKF_SPACE;
                vec_push(res, s);
                ++i;
                continue;
            }
        }
        if (tok_is(&b, P_HASHHASH) && res->count && i + 1 < n) {
            const PpTok& next = body[i + 1];
            const i32 pi = param_index(pp, m, next);
            const PpTok* rhs = pi >= 0 ? args + ranges[pi].first : &next;
            const u32 rn = pi >= 0 ? ranges[pi].count : 1;
            ++i;
            PpTok& lhs = res->data[res->count - 1];
            if (rn == 0) {
                // GNU: `, ## __VA_ARGS__` drops the comma when the variadic argument is empty.
                if (m.variadic && pi == (i32)m.param_count - 1 && tok_is(&lhs, ',')) --res->count;
                continue;
            }
            u32 k = 1;
            if (lhs.kind == TOK_PLACEMARKER) {
                lhs = rhs[0];
            } else if (m.variadic && pi == (i32)m.param_count - 1 && tok_is(&lhs, ',')) {
                k = 0;                                  // GNU `, ## __VA_ARGS__` with arguments: keep the comma
            } else {
                PpTok pasted = {};
                if (paste_tokens(pp, lhs, rhs[0], &pasted)) lhs = pasted;
                else k = 0;                             // invalid paste: keep both tokens
            }
            for (; k < rn; ++k) {
                if (sub_limit_hit(pp, res->count, at)) break;
                vec_push(res, rhs[k]);
            }
            continue;
        }
        const i32 pi = param_index(pp, m, b);
        if (pi >= 0) {
            const ArgRange r = ranges[pi];
            const bool raw = i + 1 < n && tok_is(&body[i + 1], P_HASHHASH);
            const u32 start = res->count;
            if (raw) {
                if (!r.count) {
                    PpTok pm = {};
                    pm.kind = TOK_PLACEMARKER;
                    vec_push(res, pm);
                }
                for (u32 k = 0; k < r.count; ++k) {
                    if (sub_limit_hit(pp, res->count, at)) break;
                    vec_push(res, args[r.first + k]);
                }
            } else {
                expanded.count = 0;
                pp_expand_list(pp, args + r.first, r.count, &expanded);
                for (u32 k = 0; k < expanded.count; ++k) {
                    if (sub_limit_hit(pp, res->count, at)) break;
                    vec_push(res, expanded.data[k]);
                }
            }
            if (res->count > start) res->data[start].flags = (u8)((res->data[start].flags & ~TOKF_SPACE) | (b.flags & TOKF_SPACE));
            continue;
        }
        vec_push(res, b);
    }
    vec_free(&expanded);
}

// Expands macro `mi` named by `name`. False (nothing consumed) when a function-like macro isn't followed by `(`.
static bool expand_macro(PP* pp, u32 mi, const PpTok& name) {
    if (pp->expand_depth >= PP_MAX_EXPAND_DEPTH) {
        diag(pp, true, name.file, name.line, "macro expansion nested too deeply%s", "");
        return false;
    }
    if (pp_over_budget(pp, name.file, name.line)) return false;
    PpDepthGuard guard(&pp->expand_depth);
    const PpMacro m = pp->macros.data[mi];
    Vec<PpTok> args = {};
    Vec<ArgRange> ranges = {};
    Vec<PpTok> res = {};
    if (m.func) {
        Vec<PpTok> consumed = {};
        PpTok t;
        for (;;) {
            next_unexpanded(pp, &t);
            if (t.kind != TOK_END_MACRO) break;
            if (t.line < pp->macros.count) pp->macros.data[t.line].disabled = 0;
        }
        if (!tok_is(&t, '(')) {
            push_back(pp, t);
            return false;
        }
        vec_push(&consumed, t);
        u32 depth = 0;
        ArgRange cur = { 0, 0 };
        for (;;) {
            next_unexpanded(pp, &t);
            if (t.kind == TOK_END_MACRO) {
                if (t.line < pp->macros.count) pp->macros.data[t.line].disabled = 0;
                continue;
            }
            if (consumed.count >= PP_MAX_PEND_TOKENS) {
                if (pp->expanded != ~0ull) {
                    diag(pp, true, name.file, name.line, "macro expansion limit reached%s", "");
                    pp->expanded = ~0ull;
                }
                if (t.kind == TOK_EOF || t.kind == TOK_END_ARG) push_back(pp, t);
                vec_free(&consumed);
                vec_free(&args);
                vec_free(&ranges);
                return false;
            }
            if (t.kind == TOK_EOF || t.kind == TOK_END_ARG) {
                // Unbalanced: give everything back and leave the name unexpanded.
                push_back(pp, t);
                for (u32 i = consumed.count; i-- > 0;) push_back(pp, consumed.data[i]);
                vec_free(&consumed);
                vec_free(&args);
                vec_free(&ranges);
                return false;
            }
            vec_push(&consumed, t);
            if (depth == 0 && tok_is(&t, ')')) break;
            if (depth == 0 && tok_is(&t, ',') && !(m.variadic && ranges.count + 1 >= m.param_count)) {
                vec_push(&ranges, cur);
                cur = { args.count, 0 };
                continue;
            }
            if (tok_is(&t, '(')) ++depth;
            else if (tok_is(&t, ')')) --depth;
            vec_push(&args, t);
            ++cur.count;
        }
        vec_push(&ranges, cur);
        vec_free(&consumed);
        if (ranges.count == 1 && m.param_count == 0 && ranges.data[0].count == 0) ranges.count = 0;
        if (ranges.count > m.param_count && !m.variadic)
            diag(pp, false, name.file, name.line, "too many macro arguments%s", "");
        while (ranges.count < m.param_count) vec_push(&ranges, ArgRange{ args.count, 0 });
    }
    substitute(pp, m, args.data, ranges.data, &res, name);
    if (pp->expanded != ~0ull) pp->expanded += res.count + 1;
    if (pp_over_budget(pp, name.file, name.line) || pp->pend.count >= PP_MAX_PEND_TOKENS ||
        res.count > PP_MAX_PEND_TOKENS - pp->pend.count) {
        if (pp->expanded != ~0ull) {
            diag(pp, true, name.file, name.line, "macro expansion limit reached%s", "");
            pp->expanded = ~0ull;
        }
        vec_free(&args);
        vec_free(&ranges);
        vec_free(&res);
        return false;
    }
    PpTok end = {};
    end.kind = TOK_END_MACRO;
    end.line = mi;
    push_back(pp, end);
    for (u32 i = res.count; i-- > 0;) {
        PpTok t = res.data[i];
        t.file = name.file;
        t.line = name.line;
        if (i == 0) t.flags = (u8)((t.flags & ~(TOKF_SPACE | TOKF_BOL)) | (name.flags & (TOKF_SPACE | TOKF_BOL)));
        push_back(pp, t);
    }
    pp->macros.data[mi].disabled = 1;
    vec_free(&args);
    vec_free(&ranges);
    vec_free(&res);
    return true;
}

// ---- pragmas ----

static void set_pack(PP* pp, u32 pack) {
    if (pack > 256 || (pack & (pack - 1))) pack = 0;
    pp->pack = pack;
    if (pp->packs) {
        if (pp->packs->count && pp->packs->data[pp->packs->count - 1].at == pp->out_count)
            pp->packs->data[pp->packs->count - 1].pack = pack;
        else
            vec_push(pp->packs, PackMark{ pp->out_count, pack });
    }
}

static u32 tok_number(const PpTok& t) {
    if (t.kind != TOK_NUMBER) return 0;
    char buf[32];
    const u32 n = t.len < 31 ? t.len : 31;
    memcpy(buf, t.p, n);
    buf[n] = 0;
    return (u32)strtoul(buf, nullptr, 0);
}

static void pragma_tokens(PP* pp, const PpTok* t, u32 n) {
    if (!n || t[0].kind != TOK_IDENT) return;
    if (tok_text(&t[0], "once")) {
        if (pp->srcs.count) pp->files.data[pp->srcs.data[pp->srcs.count - 1].real_file].once = 1;
        return;
    }
    if (tok_text(&t[0], "pack")) {
        if (n < 2 || !tok_is(&t[1], '(')) return;
        bool push = false, pop = false, has_n = false;
        u32 value = 0;
        for (u32 i = 2; i < n && !tok_is(&t[i], ')'); ++i) {
            if (tok_text(&t[i], "push")) push = true;
            else if (tok_text(&t[i], "pop")) pop = true;
            else if (t[i].kind == TOK_NUMBER) { has_n = true; value = tok_number(t[i]); }
        }
        if (push) vec_push(&pp->pack_stack, pp->pack);
        if (pop) {
            u32 restored = 0;
            if (pp->pack_stack.count) restored = pp->pack_stack.data[--pp->pack_stack.count];
            set_pack(pp, has_n ? value : restored);
            return;
        }
        if (has_n || !push) set_pack(pp, has_n ? value : 0);
        return;
    }
    const bool pushm = tok_text(&t[0], "push_macro"), popm = tok_text(&t[0], "pop_macro");
    if ((pushm || popm) && n >= 4 && tok_is(&t[1], '(') && t[2].kind == TOK_STRING && t[2].len >= 2) {
        const char* name = t[2].p + 1;
        const u32 len = t[2].len - 2;
        if (pushm) {
            vec_push(&pp->macro_saves, macro_find(pp, name, len) + 0);
            vec_push(&pp->save_names, t[2]);
            return;
        }
        for (u32 i = pp->save_names.count; i-- > 0;) {
            const PpTok& s = pp->save_names.data[i];
            if (s.len != t[2].len || memcmp(s.p, t[2].p, s.len)) continue;
            const u32 idx = pp->macro_saves.data[i];
            const u32 cur = macro_find(pp, name, len);
            if (idx) macro_set(pp, name, len, idx);
            else if (cur) pp->macros.data[cur].dead = 1;
            for (u32 k = i + 1; k < pp->save_names.count; ++k) {
                pp->save_names.data[k - 1] = pp->save_names.data[k];
                pp->macro_saves.data[k - 1] = pp->macro_saves.data[k];
            }
            --pp->save_names.count;
            --pp->macro_saves.count;
            return;
        }
    }
}

// __pragma(...) / _Pragma("...") in code. True if handled (tokens consumed).
static bool pragma_operator(PP* pp, const PpTok& kw) {
    PpTok t;
    next_unexpanded(pp, &t);
    if (!tok_is(&t, '(')) {
        push_back(pp, t);
        return false;
    }
    Vec<PpTok> body = {};
    u32 depth = 0;
    for (;;) {
        next_unexpanded(pp, &t);
        if (t.kind == TOK_EOF || t.kind == TOK_END_ARG) { push_back(pp, t); break; }
        if (t.kind == TOK_END_MACRO) {
            if (t.line < pp->macros.count) pp->macros.data[t.line].disabled = 0;
            continue;
        }
        if (tok_is(&t, '(')) ++depth;
        if (tok_is(&t, ')') && depth-- == 0) break;
        vec_push(&body, t);
    }
    if (kw.id == KW_PRAGMA_OP && body.count == 1 && body.data[0].kind == TOK_STRING && body.data[0].len >= 2) {
        // Destringize and lex.
        const PpTok& s = body.data[0];
        Vec<char> text = {};
        for (u32 i = 1; i + 1 < s.len; ++i) {
            if (s.p[i] == '\\' && i + 2 < s.len && (s.p[i + 1] == '"' || s.p[i + 1] == '\\')) ++i;
            vec_push(&text, s.p[i]);
        }
        char* copy = arena_strdup(&pp->arena, text.data ? text.data : "", text.count);
        vec_free(&text);
        body.count = 0;
        if (copy) {
            PPSrc src = {};
            src.p = copy;
            src.end = copy + strlen(copy);
            for (;;) {
                PpTok x;
                lex(&src, &x);
                if (x.kind == TOK_EOF || x.kind == TOK_NEWLINE) break;
                vec_push(&body, x);
            }
        }
    }
    pragma_tokens(pp, body.data, body.count);
    vec_free(&body);
    return true;
}

// ---- directives ----

static bool eval_if(PP* pp, Vec<PpTok>* line) {
    // `defined X`, `defined(X)`, __has_include(...) and friends are resolved before expansion.
    Vec<PpTok> pre = {};
    for (u32 i = 0; i < line->count; ++i) {
        const PpTok& t = line->data[i];
        if (t.kind == TOK_IDENT && tok_text(&t, "defined")) {
            u32 j = i + 1;
            const bool paren = j < line->count && tok_is(&line->data[j], '(');
            if (paren) ++j;
            bool v = false;
            if (j < line->count && line->data[j].kind == TOK_IDENT) v = macro_find(pp, line->data[j].p, line->data[j].len) != 0;
            if (paren && j + 1 < line->count && tok_is(&line->data[j + 1], ')')) ++j;
            i = j;
            PpTok num = t;
            num.kind = TOK_NUMBER;
            num.p = v ? "1" : "0";
            num.len = 1;
            vec_push(&pre, num);
            continue;
        }
        if (t.kind == TOK_IDENT && t.len > 6 && !memcmp(t.p, "__has_", 6) && i + 1 < line->count &&
            tok_is(&line->data[i + 1], '(')) {
            bool v = false;
            u32 j = i + 2;
            const bool inc = tok_text(&t, "__has_include") || tok_text(&t, "__has_include_next");
            Vec<char> name = {};
            u32 depth = 0;
            bool quoted = false;
            for (; j < line->count; ++j) {
                const PpTok& a = line->data[j];
                if (tok_is(&a, '(')) ++depth;
                if (tok_is(&a, ')') && depth-- == 0) break;
                if (inc && a.kind == TOK_STRING && a.len >= 2) {
                    quoted = true;
                    for (u32 k = 1; k + 1 < a.len; ++k) vec_push(&name, a.p[k]);
                } else if (inc && !tok_is(&a, '<') && !tok_is(&a, '>')) {
                    for (u32 k = 0; k < a.len; ++k) vec_push(&name, a.p[k]);
                }
            }
            if (inc && name.count && !(pp->flags & PARSE_NO_INCLUDES) && !memchr(name.data, 0, name.count)) {
                vec_push(&name, '\0');
                if (!is_unsafe_path(name.data)) {
                    if (quoted) {
                        char base[1024];
                        if (real_dir_of(pp, base, sizeof(base)))
                            v = resolve_under_dir(base, name.data, nullptr, 0);
                    }
                    for (u32 d = 0; d < pp->include_dir_count && !v; ++d)
                        v = resolve_under_dir(pp->include_dirs[d], name.data, nullptr, 0);
                }
            }
            vec_free(&name);
            i = j;
            PpTok num = t;
            num.kind = TOK_NUMBER;
            num.p = v ? "1" : "0";
            num.len = 1;
            vec_push(&pre, num);
            continue;
        }
        vec_push(&pre, t);
    }
    Vec<PpTok> exp = {};
    pp_expand_list(pp, pre.data, pre.count, &exp);
    i64 v = 0;
    bool ok = tt_eval_pp(exp.data, exp.count, pp->abi, &v);
    if (!ok) {
        const PpTok& at = line->count ? line->data[0] : PpTok{};
        diag(pp, false, at.file, at.line, "can't evaluate #if expression%s", "");
    }
    vec_free(&pre);
    vec_free(&exp);
    return ok && v != 0;
}

static bool cond_value(PP* pp, const PpTok& name, Vec<PpTok>* line) {
    if (tok_text(&name, "ifdef") || tok_text(&name, "elifdef"))
        return line->count && line->data[0].kind == TOK_IDENT && macro_find(pp, line->data[0].p, line->data[0].len);
    if (tok_text(&name, "ifndef") || tok_text(&name, "elifndef"))
        return !(line->count && line->data[0].kind == TOK_IDENT && macro_find(pp, line->data[0].p, line->data[0].len));
    return eval_if(pp, line);
}

// Skips lines of an inactive group until a matching #elif / #else that becomes active, or #endif.
static void skip_group(PP* pp) {
    u32 depth = 0;
    Vec<PpTok> line = {};
    for (;;) {
        if (!pp->srcs.count) break;
        PPSrc* s = &pp->srcs.data[pp->srcs.count - 1];
        PpTok t;
        lex(s, &t);
        if (t.kind == TOK_EOF) break;
        if (!(tok_is(&t, '#') && (t.flags & TOKF_BOL))) continue;
        PpTok name;
        lex(s, &name);
        if (name.kind == TOK_NEWLINE) continue;
        if (name.kind != TOK_IDENT) { skip_line(pp); continue; }
        if (tok_text(&name, "if") || tok_text(&name, "ifdef") || tok_text(&name, "ifndef")) {
            ++depth;
            skip_line(pp);
            continue;
        }
        if (tok_text(&name, "endif")) {
            skip_line(pp);
            if (depth == 0) {
                if (pp->conds.count) --pp->conds.count;
                break;
            }
            --depth;
            continue;
        }
        if (depth) { skip_line(pp); continue; }
        PPCond* c = pp->conds.count ? &pp->conds.data[pp->conds.count - 1] : nullptr;
        if (tok_text(&name, "else")) {
            skip_line(pp);
            if (c && !c->taken) { c->taken = 1; c->in_else = 1; break; }
            continue;
        }
        if (tok_text(&name, "elif") || tok_text(&name, "elifdef") || tok_text(&name, "elifndef")) {
            line.count = 0;
            read_line(pp, &line);
            if (c && !c->taken && cond_value(pp, name, &line)) { c->taken = 1; break; }
            continue;
        }
        skip_line(pp);
    }
    vec_free(&line);
}

static void do_define(PP* pp, PPSrc* s, const PpTok& at) {
    PpTok name;
    lex(s, &name);
    if (name.kind != TOK_IDENT) {
        diag(pp, false, at.file, at.line, "bad #define%s", "");
        if (name.kind != TOK_NEWLINE) skip_line(pp);
        return;
    }
    PpMacro m = {};
    m.name = name.p;
    m.name_len = name.len;
    m.file = at.file;
    m.line = at.line;
    const char* f = pp_file_name(pp, s->file);
    m.builtin = !strcmp(f, "<built-in>") || !strcmp(f, "<command line>");
    if (s->p < s->end && *s->p == '(') {
        m.func = 1;
        PpTok t;
        lex(s, &t);                                     // (
        m.params_first = pp->mtoks.count;
        for (;;) {
            lex(s, &t);
            if (t.kind == TOK_NEWLINE || t.kind == TOK_EOF) { diag(pp, false, at.file, at.line, "bad macro parameters%s", ""); return; }
            if (tok_is(&t, ')')) break;
            if (tok_is(&t, ',')) continue;
            if (tok_is(&t, P_ELLIPSIS)) {
                m.variadic = 1;
                PpTok va = make_tok(pp, TOK_IDENT, "__VA_ARGS__", 11, t);
                vec_push(&pp->mtoks, va);
                ++m.param_count;
                continue;
            }
            if (t.kind == TOK_IDENT) {
                vec_push(&pp->mtoks, t);
                ++m.param_count;
                if (s->p + 3 <= s->end && !memcmp(s->p, "...", 3)) {    // GNU named variadic `args...`
                    lex(s, &t);
                    m.variadic = 1;
                }
            }
        }
    }
    m.body_first = pp->mtoks.count;
    for (;;) {
        PpTok t;
        lex(s, &t);
        if (t.kind == TOK_NEWLINE || t.kind == TOK_EOF) break;
        if (pp->mtoks.count == m.body_first) t.flags &= (u8)~(TOKF_SPACE | TOKF_BOL);
        vec_push(&pp->mtoks, t);
    }
    m.body_count = pp->mtoks.count - m.body_first;
    if (!pp->macros.count) vec_push(&pp->macros);       // index 0 = none
    if (!vec_push(&pp->macros, m)) return;
    macro_set(pp, m.name, m.name_len, pp->macros.count - 1);
}

static void do_include(PP* pp, Vec<PpTok>* line, const PpTok& at) {
    if (pp->flags & PARSE_NO_INCLUDES) {
        diag(pp, true, at.file, at.line, "#include is disabled%s", "");
        return;
    }
    char name[512];
    u32 n = 0;
    bool quoted = false;
    if (line->count && line->data[0].kind == TOK_IDENT) {
        Vec<PpTok> exp = {};
        pp_expand_list(pp, line->data, line->count, &exp);
        line->count = 0;
        for (u32 i = 0; i < exp.count; ++i) vec_push(line, exp.data[i]);
        vec_free(&exp);
    }
    if (line->count && line->data[0].kind == TOK_STRING && line->data[0].len >= 2 && line->data[0].len < sizeof(name)) {
        quoted = true;
        n = line->data[0].len - 2;
        memcpy(name, line->data[0].p + 1, n);
    } else if (line->count && tok_is(&line->data[0], '<')) {
        for (u32 i = 1; i < line->count && !tok_is(&line->data[i], '>'); ++i) {
            const PpTok& t = line->data[i];
            if (n + t.len + 1 >= sizeof(name)) break;
            memcpy(name + n, t.p, t.len);
            n += t.len;
        }
    } else {
        diag(pp, false, at.file, at.line, "bad #include%s", "");
        return;
    }
    if (!n || memchr(name, 0, n)) {
        diag(pp, true, at.file, at.line, "invalid #include path%s", "");
        return;
    }
    name[n] = 0;
    if (is_unsafe_path(name)) {
        diag(pp, true, at.file, at.line, "invalid include path: %s", name);
        return;
    }
    char path[1024];
    bool found = false;
    if (is_slash(name[0]) || (name[0] && name[1] == ':')) {
        found = path_exists(name, path, sizeof(path));
    } else {
        if (quoted) {
            char base[1024];
            if (real_dir_of(pp, base, sizeof(base)))
                found = resolve_under_dir(base, name, path, sizeof(path));
        }
        for (u32 d = 0; d < pp->include_dir_count && !found; ++d)
            found = resolve_under_dir(pp->include_dirs[d], name, path, sizeof(path));
    }
    if (!found) {
        diag(pp, false, at.file, at.line, "include file not found: %s", name);
        return;
    }
    for (char* c = path; *c; ++c)
        if (*c == '/') *c = '\\';
    pp_push_file(pp, path);
}

static void directive(PP* pp) {
    PPSrc* s = &pp->srcs.data[pp->srcs.count - 1];
    PpTok name;
    lex(s, &name);
    if (name.kind == TOK_NEWLINE || name.kind == TOK_EOF) return;
    Vec<PpTok> line = {};
    if (name.kind == TOK_NUMBER || (name.kind == TOK_IDENT && tok_text(&name, "line"))) {
        if (name.kind == TOK_IDENT) lex(s, &name);
        read_line(pp, &line);
        if (name.kind == TOK_NUMBER) s->line = tok_number(name);
        if (line.count && line.data[0].kind == TOK_STRING && line.data[0].len >= 2) {
            char buf[1024];
            u32 n = 0;
            const PpTok& f = line.data[0];
            for (u32 i = 1; i + 1 < f.len && n + 1 < sizeof(buf); ++i) {
                if (f.p[i] == '\\' && i + 2 < f.len && f.p[i + 1] == '\\') ++i;
                buf[n++] = f.p[i];
            }
            s->file = add_file(pp, buf, n);
        }
        vec_free(&line);
        return;
    }
    if (name.kind != TOK_IDENT) { skip_line(pp); return; }
    if (tok_text(&name, "define")) {
        do_define(pp, s, name);
    } else if (tok_text(&name, "undef")) {
        read_line(pp, &line);
        if (line.count && line.data[0].kind == TOK_IDENT) {
            const u32 mi = macro_find(pp, line.data[0].p, line.data[0].len);
            if (mi) pp->macros.data[mi].dead = 1;
        }
    } else if (tok_text(&name, "include") || tok_text(&name, "include_next") || tok_text(&name, "import")) {
        read_line(pp, &line);
        do_include(pp, &line, name);
    } else if (tok_text(&name, "if") || tok_text(&name, "ifdef") || tok_text(&name, "ifndef")) {
        read_line(pp, &line);
        const bool v = cond_value(pp, name, &line);
        PPCond c = {};
        c.taken = v;
        vec_push(&pp->conds, c);
        if (!v) skip_group(pp);
    } else if (tok_text(&name, "elif") || tok_text(&name, "else") || tok_text(&name, "elifdef") ||
               tok_text(&name, "elifndef")) {
        skip_line(pp);
        if (pp->conds.count > s->cond_base) {
            pp->conds.data[pp->conds.count - 1].taken = 1;
            skip_group(pp);
        } else {
            diag(pp, false, name.file, name.line, "#else without #if%s", "");
        }
    } else if (tok_text(&name, "endif")) {
        skip_line(pp);
        if (pp->conds.count > s->cond_base) --pp->conds.count;
        else diag(pp, false, name.file, name.line, "#endif without #if%s", "");
    } else if (tok_text(&name, "pragma")) {
        read_line(pp, &line);
        if (pp->expand && line.count && !tok_text(&line.data[0], "push_macro") && !tok_text(&line.data[0], "pop_macro")) {
            Vec<PpTok> exp = {};
            pp_expand_list(pp, line.data, line.count, &exp);
            pragma_tokens(pp, exp.data, exp.count);
            vec_free(&exp);
        } else {
            pragma_tokens(pp, line.data, line.count);
        }
    } else if (tok_text(&name, "error")) {
        read_line(pp, &line);
        char msg[256];
        const u32 n = line.count ? (u32)(line.data[line.count - 1].p + line.data[line.count - 1].len - line.data[0].p) : 0;
        snprintf(msg, sizeof(msg), "%.*s", (int)(n < 200 ? n : 200), line.count ? line.data[0].p : "");
        diag(pp, false, name.file, name.line, "#error %s", msg);
    } else {
        skip_line(pp);
    }
    vec_free(&line);
}

static void pp_get(PP* pp, PpTok* t) {
    for (;;) {
        next_unexpanded(pp, t);
        if (t->kind == TOK_END_MACRO) {
            if (t->line < pp->macros.count) pp->macros.data[t->line].disabled = 0;
            continue;
        }
        if (t->kind == TOK_PLACEMARKER) continue;
        if (t->kind != TOK_IDENT) return;
        if ((t->id == KW_PRAGMA || t->id == KW_PRAGMA_OP) && pragma_operator(pp, *t)) continue;
        if (!pp->expand || (t->flags & TOKF_NOEXPAND)) return;
        const u32 mi = macro_find(pp, t->p, t->len);
        if (!mi) return;
        if (pp->macros.data[mi].disabled) {
            t->flags |= TOKF_NOEXPAND;
            return;
        }
        if (pp_over_budget(pp, t->file, t->line)) return;
        if (expand_macro(pp, mi, *t)) continue;
        return;
    }
}

// ---- driver ----

bool pp_init(PP* pp, Abi abi, const ParseOptions* opts, ParseResult* res) {
    *pp = {};
    if (!arena_init(&pp->arena, 4 * GiB)) return false;
    pp->abi = abi;
    pp->res = res;
    pp->flags = opts ? opts->flags : 0;
    pp->expand = !(pp->flags & PARSE_PREPROCESSED);
    if (opts) {
        pp->include_dirs = opts->include_dirs;
        pp->include_dir_count = opts->include_dir_count;
    }
    vec_push(&pp->macros);                              // index 0 = none
    return true;
}

void pp_free(PP* pp) {
    arena_free(&pp->arena);
    vec_free(&pp->files);
    vec_free(&pp->srcs);
    vec_free(&pp->conds);
    vec_free(&pp->macros);
    vec_free(&pp->mtoks);
    tt_hidx_free(&pp->macro_index);
    vec_free(&pp->pend);
    vec_free(&pp->pack_stack);
    vec_free(&pp->macro_saves);
    vec_free(&pp->save_names);
    *pp = {};
}

void pp_run(PP* pp, Vec<PpTok>* out, Vec<PackMark>* packs) {
    pp->packs = packs;
    for (;;) {
        PpTok t;
        pp_get(pp, &t);
        if (t.kind == TOK_END_ARG) continue;
        if (t.kind != TOK_EOF && out->count >= PP_MAX_OUT_TOKENS) {
            diag(pp, true, t.file, t.line, "token limit reached%s", "");
            PpTok eof = {};
            eof.kind = TOK_EOF;
            eof.file = t.file;
            eof.line = t.line;
            vec_push(out, eof);
            break;
        }
        vec_push(out, t);
        if (t.kind == TOK_EOF) break;
        ++pp->out_count;
    }
    pp->packs = nullptr;
}
