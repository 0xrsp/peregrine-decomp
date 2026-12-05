// C function recompilation, preamble generation, external compiler / TinyCC driver, and built-in COFF / ELF
// mini-linker for in-place patching and binary growth (code in R-X `.pgpatch`, writable data in RW- `.pgdata`).
#include "export/crecompile.h"
#include "export/patch.h"
#include "export/tcc_driver.h"
#include "arch/abi.h"
#include "arch/x86.h"
#include "zc/file.h"
#include "zc/fileio.h"
#include "zc/proc.h"
#include "zc/rand.h"
#include "zc/str.h"
#include "db/db_types.h"
#include "decomp/decomp.h"
#include "fmt/ldutil.h"
#include <windows.h>
#include <ctype.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

// ---- small string builder ---------------------------------------------------------------------------

struct StrBuf {
    Vec<char> buf;
    u32 lines;
};

void sb_free(StrBuf* sb) {
    vec_free(&sb->buf);
    sb->lines = 0;
}

bool sb_append_n(StrBuf* sb, const char* s, u32 n) {
    if (!n) return true;
    if (!vec_reserve(&sb->buf, sb->buf.count + n + 1)) return false;
    memcpy(sb->buf.data + sb->buf.count, s, n);
    for (u32 i = 0; i < n; ++i)
        if (s[i] == '\n') ++sb->lines;
    sb->buf.count += n;
    sb->buf.data[sb->buf.count] = 0;
    return true;
}

bool sb_append(StrBuf* sb, const char* s) {
    return s ? sb_append_n(sb, s, (u32)strlen(s)) : true;
}

bool sb_printf(StrBuf* sb, const char* fmt, ...) {
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n <= 0) return true;
    if ((u32)n < sizeof(tmp)) return sb_append_n(sb, tmp, (u32)n);
    char* heap = (char*)malloc((size_t)n + 1);
    if (!heap) return false;
    va_start(ap, fmt);
    vsnprintf(heap, (size_t)n + 1, fmt, ap);
    va_end(ap);
    const bool ok = sb_append_n(sb, heap, (u32)n);
    free(heap);
    return ok;
}

// ---- identifier & preamble types --------------------------------------------------------------------

struct IdentStr {
    char text[128];
};

struct PreambleSym {
    char name[160];
    Rva rva;
    bool is_iat;
};

struct ParsedSourceInfo {
    char target_func[128];
    Vec<IdentStr> defined_funcs;
    Vec<IdentStr> param_names;
    Vec<IdentStr> refs;
};

void parsed_source_free(ParsedSourceInfo* p) {
    vec_free(&p->defined_funcs);
    vec_free(&p->param_names);
    vec_free(&p->refs);
    *p = {};
}

bool ident_start(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

bool ident_cont(char c) {
    return ident_start(c) || (c >= '0' && c <= '9');
}

bool vec_has_ident(const Vec<IdentStr>* v, const char* s) {
    for (u32 i = 0; i < v->count; ++i)
        if (!strcmp(v->data[i].text, s)) return true;
    return false;
}

void vec_add_ident(Vec<IdentStr>* v, const char* s) {
    if (!s || !s[0] || strlen(s) >= sizeof(IdentStr::text)) return;
    if (vec_has_ident(v, s)) return;
    IdentStr* e = vec_push(v);
    if (e) strncpy_s(e->text, s, _TRUNCATE);
}

bool is_c_keyword_or_builtin(const char* s) {
    static const char* const KW[] = {
        // C keywords
        "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else",
        "enum", "extern", "float", "for", "goto", "if", "inline", "int", "long", "register",
        "restrict", "return", "short", "signed", "sizeof", "static", "struct", "switch", "typedef",
        "union", "unsigned", "void", "volatile", "while", "_Bool", "_Complex", "_Imaginary",
        "_Static_assert", "_Alignof", "_Alignas", "_Noreturn", "_Thread_local", "_Atomic", "_Generic",
        // Compiler extensions / calling conventions
        "__inline", "__inline__", "__forceinline", "__restrict", "__restrict__", "__asm", "__asm__",
        "__attribute__", "__declspec", "__extension__", "__typeof__", "__alignof__",
        "__cdecl", "__stdcall", "__fastcall", "__thiscall", "__vectorcall",
        "__int8", "__int16", "__int32", "__int64", "__int128",
        // Standard & Windows typedefs provided by preamble
        "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t", "int64_t", "uint64_t",
        "intptr_t", "uintptr_t", "size_t", "ptrdiff_t", "wchar_t", "bool", "true", "false", "NULL",
        "BYTE", "WORD", "DWORD", "QWORD", "DWORD64", "ULONG64", "BOOL", "INT", "UINT", "LONG",
        "ULONG", "SHORT", "USHORT", "UCHAR", "BOOLEAN", "CHAR", "WCHAR", "LONGLONG", "ULONGLONG",
        "HRESULT", "NTSTATUS", "PVOID", "LPVOID", "LPCVOID", "HANDLE", "HWND", "HMODULE", "HINSTANCE",
        "SIZE_T", "ULONG_PTR", "INT_PTR", "UINT_PTR", "LONG_PTR", "DWORD_PTR", "LPCSTR", "LPSTR",
        "LPCWSTR", "LPWSTR", "_UNKNOWN",
        // Decompiler helper macros / inline functions
        "LOBYTE", "HIBYTE", "LOWORD", "HIWORD", "LODWORD", "HIDWORD",
        "BYTE1", "BYTE2", "BYTE3", "BYTE4", "BYTE5", "BYTE6", "BYTE7",
        "CONCAT11", "CONCAT22", "CONCAT44",
        "__rol8", "__ror8", "__rol16", "__ror16", "__rol32", "__ror32", "__rol64", "__ror64",
        "__pg_inline",
    };
    for (u32 i = 0; i < ARRAY_COUNT(KW); ++i)
        if (!strcmp(s, KW[i])) return true;
    return false;
}

// Skips whitespace and C comments starting at *pos.
void skip_ws_comments(const char* src, u32 len, u32* pos) {
    u32 i = *pos;
    while (i < len) {
        const char c = src[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            ++i;
        } else if (c == '/' && i + 1 < len && src[i + 1] == '/') {
            i += 2;
            while (i < len && src[i] != '\n') ++i;
        } else if (c == '/' && i + 1 < len && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < len && !(src[i] == '*' && src[i + 1] == '/')) ++i;
            i = (i + 1 < len) ? i + 2 : len;
        } else {
            break;
        }
    }
    *pos = i;
}

// Scans `src` for top-level function definitions, their parameter names, and candidate external identifiers.
void scan_edited_c(const char* src, const char* orig_func_name, ParsedSourceInfo* out) {
    *out = {};
    if (!src) return;
    const u32 len = (u32)strlen(src);
    u32 brace_depth = 0;
    u32 paren_depth = 0;
    bool prev_member_op = false;    // previous token was '.' or '->'
    bool at_line_start = true;
    bool saw_static_at_top = false;
    char first_nonstatic_fn[128] = {};
    char first_any_fn[128] = {};

    u32 i = 0;
    while (i < len) {
        const char c = src[i];
        if (c == '\n') { at_line_start = true; ++i; continue; }
        if (c == ' ' || c == '\t' || c == '\r') { ++i; continue; }

        // Preprocessor line
        if (c == '#' && at_line_start) {
            while (i < len && src[i] != '\n') {
                if (src[i] == '\\' && i + 1 < len && src[i + 1] == '\n') i += 2;
                else ++i;
            }
            continue;
        }
        at_line_start = false;

        // Comments
        if (c == '/' && i + 1 < len && src[i + 1] == '/') {
            i += 2;
            while (i < len && src[i] != '\n') ++i;
            continue;
        }
        if (c == '/' && i + 1 < len && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < len && !(src[i] == '*' && src[i + 1] == '/')) ++i;
            i = (i + 1 < len) ? i + 2 : len;
            continue;
        }

        // String / char literals (including L"..." / u"..." handled before opening quote)
        if (c == '"' || c == '\'') {
            const char q = c;
            ++i;
            while (i < len && src[i] != q && src[i] != '\n') {
                if (src[i] == '\\' && i + 1 < len) i += 2;
                else ++i;
            }
            if (i < len && src[i] == q) ++i;
            prev_member_op = false;
            continue;
        }

        if (c == '{') { ++brace_depth; prev_member_op = false; ++i; continue; }
        if (c == '}') {
            if (brace_depth) --brace_depth;
            if (brace_depth == 0) saw_static_at_top = false;
            prev_member_op = false;
            ++i;
            continue;
        }
        if (c == '(') { ++paren_depth; prev_member_op = false; ++i; continue; }
        if (c == ')') { if (paren_depth) --paren_depth; prev_member_op = false; ++i; continue; }
        if (c == ';') {
            if (brace_depth == 0 && paren_depth == 0) saw_static_at_top = false;
            prev_member_op = false;
            ++i;
            continue;
        }
        if (c == '.') { prev_member_op = true; ++i; continue; }
        if (c == '-' && i + 1 < len && src[i + 1] == '>') { prev_member_op = true; i += 2; continue; }

        if (ident_start(c)) {
            const u32 start = i;
            while (i < len && ident_cont(src[i])) ++i;
            const u32 ilen = i - start;
            // Skip wide/UTF string literal prefix L"...", u8"...", u"...", U"..."
            if (i < len && (src[i] == '"' || src[i] == '\'') &&
                ((ilen == 1 && (src[start] == 'L' || src[start] == 'u' || src[start] == 'U')) ||
                 (ilen == 2 && src[start] == 'u' && src[start + 1] == '8'))) {
                prev_member_op = false;
                continue;
            }
            char id[128] = {};
            if (ilen < sizeof(id)) {
                memcpy(id, src + start, ilen);
                id[ilen] = 0;
            }
            const bool was_member = prev_member_op;
            prev_member_op = false;
            if (!id[0]) continue;

            if (brace_depth == 0 && paren_depth == 0 && !strcmp(id, "static")) {
                saw_static_at_top = true;
                continue;
            }

            // Detect top-level function definition: `<id> ( ... ) {`
            if (brace_depth == 0 && paren_depth == 0 && !was_member && !is_c_keyword_or_builtin(id)) {
                u32 p = i;
                skip_ws_comments(src, len, &p);
                if (p < len && src[p] == '(') {
                    const u32 param_open = p;
                    u32 pd = 1;
                    ++p;
                    while (p < len && pd > 0) {
                        if (src[p] == '(') ++pd;
                        else if (src[p] == ')') --pd;
                        else if (src[p] == '"' || src[p] == '\'') {
                            const char q = src[p++];
                            while (p < len && src[p] != q && src[p] != '\n') {
                                if (src[p] == '\\' && p + 1 < len) p += 2;
                                else ++p;
                            }
                        } else if (src[p] == '/' && p + 1 < len && src[p + 1] == '/') {
                            while (p < len && src[p] != '\n') ++p;
                        } else if (src[p] == '/' && p + 1 < len && src[p + 1] == '*') {
                            p += 2;
                            while (p + 1 < len && !(src[p] == '*' && src[p + 1] == '/')) ++p;
                            if (p + 1 < len) ++p;
                        }
                        if (p < len) ++p;
                    }
                    const u32 param_close = p > 0 ? p - 1 : p;
                    // Skip attributes/qualifiers between ')' and '{'
                    u32 after = p;
                    skip_ws_comments(src, len, &after);
                    if (after < len && src[after] == '{') {
                        vec_add_ident(&out->defined_funcs, id);
                        if (!first_any_fn[0]) strncpy_s(first_any_fn, id, _TRUNCATE);
                        if (!saw_static_at_top && !first_nonstatic_fn[0])
                            strncpy_s(first_nonstatic_fn, id, _TRUNCATE);
                        // Collect parameter names inside (param_open, param_close): last identifier before ',' or ')'
                        u32 q = param_open + 1;
                        char last_id[128] = {};
                        u32 sub_p = 0;
                        while (q <= param_close && q < len) {
                            skip_ws_comments(src, param_close, &q);
                            if (q >= param_close) {
                                if (last_id[0] && !is_c_keyword_or_builtin(last_id))
                                    vec_add_ident(&out->param_names, last_id);
                                break;
                            }
                            if (src[q] == '(') { ++sub_p; ++q; }
                            else if (src[q] == ')') { if (sub_p) --sub_p; ++q; }
                            else if (src[q] == ',' && sub_p == 0) {
                                if (last_id[0] && !is_c_keyword_or_builtin(last_id))
                                    vec_add_ident(&out->param_names, last_id);
                                last_id[0] = 0;
                                ++q;
                            } else if (ident_start(src[q])) {
                                const u32 qs = q;
                                while (q < param_close && ident_cont(src[q])) ++q;
                                if (sub_p == 0 && q - qs < sizeof(last_id)) {
                                    memcpy(last_id, src + qs, q - qs);
                                    last_id[q - qs] = 0;
                                }
                            } else {
                                ++q;
                            }
                        }
                        continue;
                    }
                }
            }

            if (!was_member && !is_c_keyword_or_builtin(id))
                vec_add_ident(&out->refs, id);
            continue;
        }

        prev_member_op = false;
        ++i;
    }

    if (orig_func_name && orig_func_name[0] && vec_has_ident(&out->defined_funcs, orig_func_name))
        strncpy_s(out->target_func, orig_func_name, _TRUNCATE);
    else if (first_nonstatic_fn[0])
        strncpy_s(out->target_func, first_nonstatic_fn, _TRUNCATE);
    else if (first_any_fn[0])
        strncpy_s(out->target_func, first_any_fn, _TRUNCATE);
    else if (orig_func_name && orig_func_name[0])
        strncpy_s(out->target_func, orig_func_name, _TRUNCATE);
}

// Strips x86 COFF decorations (`_foo`, `_foo@8`, `@foo@8`, `foo@@8`) into `out`.
void undecorate_x86_sym(const char* name, char* out, u32 cap) {
    if (!cap) return;
    out[0] = 0;
    if (!name || !name[0]) return;
    const char* s = name;
    if (s[0] == '_' || s[0] == '@') ++s;
    const char* end = s + strlen(s);
    // Strip trailing @<digits> or @@<digits>
    const char* at = strchr(s, '@');
    if (at && at > s) {
        const char* p = at + 1;
        if (*p == '@') ++p;
        bool all_digits = (*p != 0);
        while (*p) {
            if (*p < '0' || *p > '9') { all_digits = false; break; }
            ++p;
        }
        if (all_digits) end = at;
    }
    u32 n = (u32)(end - s);
    if (n >= cap) n = cap - 1;
    memcpy(out, s, n);
    out[n] = 0;
}

bool has_hex_addr_prefix(const char* id) {
    const char* p = nullptr;
    if (!strncmp(id, "sub_", 4) || !strncmp(id, "loc_", 4)) p = id + 4;
    else if (!strncmp(id, "data_", 5)) p = id + 5;
    if (!p || !*p) return false;
    while (*p) {
        const char c = *p++;
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
}

enum SymKindResolved : u8 {
    RSYM_NONE = 0,
    RSYM_IAT,           // IAT / GOT slot holding a function pointer (needs indirection)
    RSYM_IAT_DIRECT,    // user explicitly wrote __imp_<name> (no #define wrapper needed)
    RSYM_FUNC,          // internal executable function
    RSYM_DATA,          // data / global / string address
};

// Resolves a C identifier referenced in `edited_c` against the loaded program, analysis, and database.
SymKindResolved resolve_ident_in_binary(const Program* prog, const Analysis* a, Database* db,
                                        const char* id, Rva func_rva, Rva* out_rva) {
    *out_rva = RVA_NONE;
    if (!prog || !a || !id || !id[0]) return RSYM_NONE;
    const Image* img = &prog->img;

    // Explicit __imp_<name> reference
    if (!strncmp(id, "__imp_", 6) && id[6]) {
        const char* base = id + 6;
        for (u32 i = 0; i < img->import_count; ++i) {
            const Import& im = img->imports[i];
            const char* disp = import_display_name(&im);
            if ((disp && !strcmp(disp, base)) || (im.name && !strcmp(im.name, base))) {
                *out_rva = im.iat;
                return RSYM_IAT_DIRECT;
            }
        }
    }

    // 1. User-defined names in Database (checked first so user renames take priority)
    if (db) {
        if (!db->name_map_ok) {
            // Trigger lazy name_map build via a harmless lookup or direct scan
            const Vec<UserRec>& t = db->tables[UT_NAME];
            for (u32 i = 0; i < t.count; ++i) {
                const char* n = db_str(db, t.data[i].v0);
                if (n && !strcmp(n, id)) {
                    const Rva r = t.data[i].rva;
                    if (r == func_rva) return RSYM_NONE;
                    *out_rva = r;
                    for (u32 k = 0; k < img->import_count; ++k)
                        if (img->imports[k].iat == r) return RSYM_IAT;
                    if (an_func_at(a, r) != NONE || image_is_exec(img, r)) return RSYM_FUNC;
                    return RSYM_DATA;
                }
            }
        } else {
            u32 r = RVA_NONE;
            if (hm_get(&db->name_map, hash64_str(id), &r)) {
                const char* n = db_user_name(db, r);
                if (n && !strcmp(n, id)) {
                    if (r == func_rva) return RSYM_NONE;
                    *out_rva = r;
                    for (u32 k = 0; k < img->import_count; ++k)
                        if (img->imports[k].iat == r) return RSYM_IAT;
                    if (an_func_at(a, r) != NONE || image_is_exec(img, r)) return RSYM_FUNC;
                    return RSYM_DATA;
                }
            }
        }
    }

    // 2. IAT / GOT imports
    for (u32 i = 0; i < img->import_count; ++i) {
        const Import& im = img->imports[i];
        const char* disp = import_display_name(&im);
        if ((disp && !strcmp(disp, id)) || (im.name && !strcmp(im.name, id))) {
            *out_rva = im.iat;
            return RSYM_IAT;
        }
    }

    // 3. Program symbols (exports, PDB, ELF symtab, DWARF, etc.)
    if (const Symbol* sym = program_symbol_named(prog, id)) {
        if (sym->rva == func_rva) return RSYM_NONE;
        *out_rva = sym->rva;
        if (sym->kind == SYM_IMPORT) return RSYM_IAT;
        for (u32 k = 0; k < img->import_count; ++k)
            if (img->imports[k].iat == sym->rva) return RSYM_IAT;
        if (an_func_at(a, sym->rva) != NONE || image_is_exec(img, sym->rva)) return RSYM_FUNC;
        return RSYM_DATA;
    }

    // 4. Analysis named functions
    for (u32 f = 0; f < a->func_count; ++f) {
        if (a->funcs[f].name && !strcmp(a->funcs[f].name, id)) {
            if (a->funcs[f].start == func_rva) return RSYM_NONE;
            *out_rva = a->funcs[f].start;
            return RSYM_FUNC;
        }
    }

    // 5. sub_<hex> / loc_<hex> / data_<hex>
    if (has_hex_addr_prefix(id)) {
        const Rva r = an_resolve(a, id);
        if (r != RVA_NONE) {
            if (r == func_rva) return RSYM_NONE;
            *out_rva = r;
            for (u32 k = 0; k < img->import_count; ++k)
                if (img->imports[k].iat == r) return RSYM_IAT;
            if (!strncmp(id, "sub_", 4) || an_func_at(a, r) != NONE || image_is_exec(img, r))
                return RSYM_FUNC;
            return RSYM_DATA;
        }
    }

    // 6. Auto-named string literals (`aFooBar`) when table is reasonably sized
    if (id[0] == 'a' && id[1] >= 'A' && id[1] <= 'Z' && a->string_count <= 4096) {
        char nbuf[128];
        for (u32 s = 0; s < a->string_count; ++s) {
            const char* sn = an_name_at(a, a->strings[s].rva, nbuf, sizeof(nbuf));
            if (sn && !strcmp(sn, id)) {
                *out_rva = a->strings[s].rva;
                return RSYM_DATA;
            }
        }
    }

    return RSYM_NONE;
}

const char* cc_keyword_for_proto(const Image* img, u8 acc) {
    if (img->format != FMT_PE || img->arch != ARCH_X86) return "";
    switch (acc) {
        case ACC_STDCALL: return "__stdcall ";
        case ACC_FASTCALL: return "__fastcall ";
        case ACC_THISCALL: return "__thiscall ";
        case ACC_VECTORCALL32: return "__vectorcall ";
        case ACC_CDECL: return "__cdecl ";
        default: return "";
    }
}

bool build_full_source(const Program* prog, const Analysis* a, Database* db, u32 func_idx,
                       const char* edited_c, const ParsedSourceInfo* info,
                       Vec<PreambleSym>* out_syms, StrBuf* out_full, u32* out_preamble_lines) {
    const Image* img = &prog->img;
    const bool is64 = img->arch == ARCH_X64;
    const bool is_pe = img->format == FMT_PE;
    const Rva func_rva = a->funcs[func_idx].start;

    // 1. Fixed-width integer & pointer types (freestanding: no SDK/libc headers required)
    sb_append(out_full,
        "/* peregrine recompile preamble */\n"
        "typedef signed char int8_t;\n"
        "typedef unsigned char uint8_t;\n"
        "typedef short int16_t;\n"
        "typedef unsigned short uint16_t;\n"
        "typedef int int32_t;\n"
        "typedef unsigned int uint32_t;\n"
        "typedef long long int64_t;\n"
        "typedef unsigned long long uint64_t;\n");

    if (is64) {
        sb_append(out_full,
            "typedef long long intptr_t;\n"
            "typedef unsigned long long uintptr_t;\n"
            "typedef unsigned long long size_t;\n"
            "typedef long long ptrdiff_t;\n");
    } else {
        sb_append(out_full,
            "typedef int intptr_t;\n"
            "typedef unsigned int uintptr_t;\n"
            "typedef unsigned int size_t;\n"
            "typedef int ptrdiff_t;\n");
    }

    // MSVC integer specifier macros for non-MSVC / TinyCC compilers (works with `unsigned __int64` too)
    sb_append(out_full,
        "#if defined(__TINYC__) || (!defined(_MSC_VER) && !defined(__clang__))\n"
        "#ifndef __int8\n#define __int8 char\n#endif\n"
        "#ifndef __int16\n#define __int16 short\n#endif\n"
        "#ifndef __int32\n#define __int32 int\n#endif\n"
        "#ifndef __int64\n#define __int64 long long\n#endif\n"
        "#endif\n");

    // Windows / MSVC & decompiler common typedefs
    sb_append(out_full,
        "typedef uint8_t BYTE;\n"
        "typedef uint16_t WORD;\n"
        "typedef uint32_t DWORD;\n"
        "typedef uint64_t QWORD;\n"
        "typedef uint64_t DWORD64;\n"
        "typedef uint64_t ULONG64;\n"
        "typedef int32_t BOOL;\n"
        "typedef int32_t INT;\n"
        "typedef uint32_t UINT;\n"
        "typedef int32_t LONG;\n"
        "typedef uint32_t ULONG;\n"
        "typedef int16_t SHORT;\n"
        "typedef uint16_t USHORT;\n"
        "typedef uint8_t UCHAR;\n"
        "typedef uint8_t BOOLEAN;\n"
        "typedef char CHAR;\n"
        "typedef uint16_t WCHAR;\n"
        "typedef int64_t LONGLONG;\n"
        "typedef uint64_t ULONGLONG;\n"
        "typedef int32_t HRESULT;\n"
        "typedef int32_t NTSTATUS;\n"
        "typedef void* PVOID;\n"
        "typedef void* LPVOID;\n"
        "typedef const void* LPCVOID;\n"
        "typedef void* HANDLE;\n"
        "typedef void* HWND;\n"
        "typedef void* HMODULE;\n"
        "typedef void* HINSTANCE;\n"
        "typedef size_t SIZE_T;\n"
        "typedef uintptr_t ULONG_PTR;\n"
        "typedef intptr_t INT_PTR;\n"
        "typedef uintptr_t UINT_PTR;\n"
        "typedef intptr_t LONG_PTR;\n"
        "typedef uintptr_t DWORD_PTR;\n"
        "typedef const char* LPCSTR;\n"
        "typedef char* LPSTR;\n"
        "typedef const uint16_t* LPCWSTR;\n"
        "typedef uint16_t* LPWSTR;\n"
        "typedef unsigned char _UNKNOWN;\n");

    if (is_pe) {
        sb_append(out_full, "#ifndef _WCHAR_T_DEFINED\ntypedef uint16_t wchar_t;\n#endif\n");
    } else {
        sb_append(out_full, "#ifndef _WCHAR_T_DEFINED\ntypedef int32_t wchar_t;\n#endif\n");
    }

    sb_append(out_full,
        "#ifndef __cplusplus\n"
        "#ifndef bool\n"
        "#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 199901L\n"
        "#define bool _Bool\n"
        "#else\n"
        "typedef unsigned char bool;\n"
        "#endif\n"
        "#endif\n"
        "#ifndef true\n#define true 1\n#endif\n"
        "#ifndef false\n#define false 0\n#endif\n"
        "#endif\n"
        "#ifndef NULL\n#define NULL ((void*)0)\n#endif\n");

    // Calling convention macros per target ABI
    if (is_pe && is64) {
        sb_append(out_full,
            "#if defined(__TINYC__) || (!defined(_MSC_VER) && !defined(__clang__))\n"
            "#ifndef __cdecl\n#define __cdecl\n#endif\n"
            "#ifndef __stdcall\n#define __stdcall\n#endif\n"
            "#ifndef __fastcall\n#define __fastcall\n#endif\n"
            "#ifndef __thiscall\n#define __thiscall\n#endif\n"
            "#ifndef __vectorcall\n#define __vectorcall\n#endif\n"
            "#endif\n");
    } else if (is_pe && !is64) {
        sb_append(out_full,
            "#ifdef __TINYC__\n"
            "#ifndef __stdcall\n#define __stdcall __attribute__((__stdcall__))\n#endif\n"
            "#ifndef __fastcall\n#define __fastcall __attribute__((__fastcall__))\n#endif\n"
            "#ifndef __thiscall\n#define __thiscall\n#endif\n"
            "#ifndef __vectorcall\n#define __vectorcall\n#endif\n"
            "#endif\n");
    } else {
        sb_append(out_full,
            "#define __cdecl\n"
            "#define __stdcall\n"
            "#define __fastcall\n"
            "#define __thiscall\n"
            "#define __vectorcall\n");
    }

    // Decompiler helper macros and rotation intrinsics
    sb_append(out_full,
        "#ifdef _MSC_VER\n#define __pg_inline static __inline\n#else\n#define __pg_inline static inline\n#endif\n"
        "#define LOBYTE(x)  ((uint8_t)((uint64_t)(x) & 0xFFu))\n"
        "#define HIBYTE(x)  ((uint8_t)(((uint64_t)(x) >> 8) & 0xFFu))\n"
        "#define LOWORD(x)  ((uint16_t)((uint64_t)(x) & 0xFFFFu))\n"
        "#define HIWORD(x)  ((uint16_t)(((uint64_t)(x) >> 16) & 0xFFFFu))\n"
        "#define LODWORD(x) ((uint32_t)((uint64_t)(x) & 0xFFFFFFFFu))\n"
        "#define HIDWORD(x) ((uint32_t)(((uint64_t)(x) >> 32) & 0xFFFFFFFFu))\n"
        "#define BYTE1(x)   ((uint8_t)(((uint64_t)(x) >> 8) & 0xFFu))\n"
        "#define BYTE2(x)   ((uint8_t)(((uint64_t)(x) >> 16) & 0xFFu))\n"
        "#define BYTE3(x)   ((uint8_t)(((uint64_t)(x) >> 24) & 0xFFu))\n"
        "#define BYTE4(x)   ((uint8_t)(((uint64_t)(x) >> 32) & 0xFFu))\n"
        "#define BYTE5(x)   ((uint8_t)(((uint64_t)(x) >> 40) & 0xFFu))\n"
        "#define BYTE6(x)   ((uint8_t)(((uint64_t)(x) >> 48) & 0xFFu))\n"
        "#define BYTE7(x)   ((uint8_t)(((uint64_t)(x) >> 56) & 0xFFu))\n"
        "#define CONCAT11(hi, lo) ((uint16_t)(((uint16_t)(uint8_t)(hi) << 8) | (uint8_t)(lo)))\n"
        "#define CONCAT22(hi, lo) ((uint32_t)(((uint32_t)(uint16_t)(hi) << 16) | (uint16_t)(lo)))\n"
        "#define CONCAT44(hi, lo) ((uint64_t)(((uint64_t)(uint32_t)(hi) << 32) | (uint32_t)(lo)))\n"
        "__pg_inline uint8_t  __rol8(uint8_t v, int c)   { unsigned s = (unsigned)c & 7u;  return s ? (uint8_t)((v << s) | (v >> (8u - s))) : v; }\n"
        "__pg_inline uint8_t  __ror8(uint8_t v, int c)   { unsigned s = (unsigned)c & 7u;  return s ? (uint8_t)((v >> s) | (v << (8u - s))) : v; }\n"
        "__pg_inline uint16_t __rol16(uint16_t v, int c) { unsigned s = (unsigned)c & 15u; return s ? (uint16_t)((v << s) | (v >> (16u - s))) : v; }\n"
        "__pg_inline uint16_t __ror16(uint16_t v, int c) { unsigned s = (unsigned)c & 15u; return s ? (uint16_t)((v >> s) | (v << (16u - s))) : v; }\n"
        "__pg_inline uint32_t __rol32(uint32_t v, int c) { unsigned s = (unsigned)c & 31u; return s ? (uint32_t)((v << s) | (v >> (32u - s))) : v; }\n"
        "__pg_inline uint32_t __ror32(uint32_t v, int c) { unsigned s = (unsigned)c & 31u; return s ? (uint32_t)((v >> s) | (v << (32u - s))) : v; }\n"
        "__pg_inline uint64_t __rol64(uint64_t v, int c) { unsigned s = (unsigned)c & 63u; return s ? (uint64_t)((v << s) | (v >> (64u - s))) : v; }\n"
        "__pg_inline uint64_t __ror64(uint64_t v, int c) { unsigned s = (unsigned)c & 63u; return s ? (uint64_t)((v >> s) | (v << (64u - s))) : v; }\n");

    // Visibility attribute helper for ELF x64 PIE (keeps references RIP-relative without needing GOT)
    if (!is_pe && is64) {
        sb_append(out_full,
            "#if (defined(__clang__) || defined(__GNUC__)) && !defined(__TINYC__)\n"
            "#define __pg_vis __attribute__((visibility(\"hidden\")))\n"
            "#else\n#define __pg_vis\n#endif\n");
    } else {
        sb_append(out_full, "#define __pg_vis\n");
    }

    // 2. Include referenced user-defined types from UT_TYPE (only records mentioning an identifier in edited_c)
    if (db && db->tables[UT_TYPE].count > 0) {
        const Vec<UserRec>& types = db->tables[UT_TYPE];
        for (u32 ti = 0; ti < types.count; ++ti) {
            const char* txt = db_str(db, types.data[ti].v0);
            if (!txt || !txt[0]) continue;
            bool referenced = false;
            for (u32 r = 0; r < info->refs.count && !referenced; ++r) {
                if (strstr(txt, info->refs.data[r].text)) referenced = true;
            }
            if (referenced) {
                sb_append(out_full, txt);
                if (txt[strlen(txt) - 1] != '\n') sb_append(out_full, "\n");
            }
        }
    }

    // 3. Auto-declare referenced binary symbols (IAT imports, internal functions, globals/strings)
    const bool db_has_types = db && db_types_program(db) != nullptr;
    for (u32 i = 0; i < info->refs.count; ++i) {
        const char* id = info->refs.data[i].text;
        // Never emit externs for functions defined inside edited_c itself
        if (vec_has_ident(&info->defined_funcs, id)) continue;

        Rva rva = RVA_NONE;
        const SymKindResolved kind = resolve_ident_in_binary(prog, a, db, id, func_rva, &rva);
        if (kind == RSYM_NONE || rva == RVA_NONE) continue;

        if (kind == RSYM_IAT) {
            // Skip macro-wrapping if the identifier is a parameter name of the function being edited
            if (vec_has_ident(&info->param_names, id)) continue;
            DecompProto dp = {};
            const char* cc = "";
            if (db_has_types && db_decomp_proto(db, rva, id, &dp))
                cc = cc_keyword_for_proto(img, dp.cc);
            sb_printf(out_full, "typedef intptr_t %s__pg_fn_%s();\n", cc, id);
            sb_printf(out_full, "extern __pg_fn_%s* const __pg_imp_%s __pg_vis;\n", id, id);
            sb_printf(out_full, "#define %s (*__pg_imp_%s)\n", id, id);
            PreambleSym* ps = vec_push(out_syms);
            if (ps) {
                snprintf(ps->name, sizeof(ps->name), "__pg_imp_%s", id);
                ps->rva = rva;
                ps->is_iat = true;
            }
        } else if (kind == RSYM_IAT_DIRECT) {
            DecompProto dp = {};
            const char* cc = "";
            if (db_has_types && db_decomp_proto(db, rva, id + 6, &dp))
                cc = cc_keyword_for_proto(img, dp.cc);
            sb_printf(out_full, "extern intptr_t (%s* const %s)() __pg_vis;\n", cc, id);
            PreambleSym* ps = vec_push(out_syms);
            if (ps) {
                strncpy_s(ps->name, id, _TRUNCATE);
                ps->rva = rva;
                ps->is_iat = true;
            }
        } else if (kind == RSYM_FUNC) {
            DecompProto dp = {};
            const char* cc = "";
            if (db_has_types && db_decomp_proto(db, rva, id, &dp))
                cc = cc_keyword_for_proto(img, dp.cc);
            sb_printf(out_full, "extern intptr_t %s%s() __pg_vis;\n", cc, id);
            PreambleSym* ps = vec_push(out_syms);
            if (ps) {
                strncpy_s(ps->name, id, _TRUNCATE);
                ps->rva = rva;
                ps->is_iat = false;
            }
        } else if (kind == RSYM_DATA) {
            sb_printf(out_full, "extern unsigned char %s[] __pg_vis;\n", id);
            PreambleSym* ps = vec_push(out_syms);
            if (ps) {
                strncpy_s(ps->name, id, _TRUNCATE);
                ps->rva = rva;
                ps->is_iat = false;
            }
        }
    }

    *out_preamble_lines = out_full->lines;
    if (!sb_append(out_full, edited_c)) return false;
    if (out_full->buf.count == 0 || out_full->buf.data[out_full->buf.count - 1] != '\n')
        if (!sb_append(out_full, "\n")) return false;
    return true;
}

// ---- compiler detection & external process execution ------------------------------------------------

enum CompilerKind : u8 {
    CK_NONE = 0,
    CK_CLANG,
    CK_CLANG_CL,
    CK_GCC,
    CK_CL,
    CK_TCC,
};

struct CompilerSpec {
    CompilerKind kind;
    wchar_t path[1024];
    char label[64];
};

bool file_exists_w(const wchar_t* path) {
    if (!path || !path[0]) return false;
    const DWORD attr = GetFileAttributesW(path);
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

// A compiler name ("gcc.exe") in the absolute PATH entries, or an absolute path to an existing .exe / .com
// (zc/proc.h PROC_SEARCH_SAFE): never the current directory or this exe's directory, so a clang.exe / gcc.exe /
// cl.exe planted next to an opened binary or project doesn't run.
bool find_exe_safe_w(const wchar_t* exe, wchar_t* out, u32 cap) {
    char name8[1024], found8[1024];
    out[0] = 0;
    if (!utf8_from_wide(name8, sizeof(name8), exe) || !proc_find_exe(name8, found8, sizeof(found8))) return false;
    return wide_from_utf8(out, cap, found8) != 0;
}

// `exe` in the user's compiler folders (RecompileOpts::search_dirs: ';'-separated, UTF-8), as `<dir>\<exe>` or
// `<dir>\bin\<exe>` (so a toolchain's root folder works too). Only absolute folders: a relative one would resolve
// against the current directory.
bool find_in_dirs(const char* dirs, const wchar_t* exe, wchar_t* out, u32 cap) {
    if (!dirs) return false;
    for (const char* p = dirs; *p;) {
        const char* end = strchr(p, ';');
        if (!end) end = p + strlen(p);
        const char* a = p;
        const char* b = end;
        p = *end ? end + 1 : end;
        while (a < b && (*a == ' ' || *a == '\t' || *a == '"')) ++a;
        while (b > a && (b[-1] == ' ' || b[-1] == '\t' || b[-1] == '"' || b[-1] == '\\' || b[-1] == '/')) --b;
        if (a == b || b - a >= 1024) continue;
        char dir8[1024];
        memcpy(dir8, a, (size_t)(b - a));
        dir8[b - a] = 0;
        wchar_t dir[1024];
        if (!wide_from_utf8(dir, ARRAY_COUNT(dir), dir8)) continue;
        const bool drive_abs = ((dir[0] >= L'A' && dir[0] <= L'Z') || (dir[0] >= L'a' && dir[0] <= L'z')) &&
                               dir[1] == L':' && (dir[2] == L'\\' || dir[2] == L'/');
        const bool unc = (dir[0] == L'\\' || dir[0] == L'/') && (dir[1] == L'\\' || dir[1] == L'/');
        if (!drive_abs && !unc) continue;
        _snwprintf_s(out, cap, _TRUNCATE, L"%s\\%s", dir, exe);
        if (file_exists_w(out)) return true;
        _snwprintf_s(out, cap, _TRUNCATE, L"%s\\bin\\%s", dir, exe);
        if (file_exists_w(out)) return true;
    }
    out[0] = 0;
    return false;
}

// The user's compiler folders first, then an absolute path / PATH (find_exe_safe_w: never the current directory).
bool find_exe(const char* dirs, const wchar_t* exe, wchar_t* out, u32 cap) {
    return find_in_dirs(dirs, exe, out, cap) || find_exe_safe_w(exe, out, cap);
}

bool find_llvm_exe(const char* dirs, const wchar_t* exe, wchar_t* out, u32 cap) {
    if (find_exe(dirs, exe, out, cap)) return true;
    static const wchar_t* const FIXED[] = {
        L"C:\\Program Files\\LLVM\\bin",
        L"C:\\Program Files (x86)\\LLVM\\bin",
    };
    for (u32 i = 0; i < ARRAY_COUNT(FIXED); ++i) {
        _snwprintf_s(out, cap, _TRUNCATE, L"%s\\%s", FIXED[i], exe);
        if (file_exists_w(out)) return true;
    }
    out[0] = 0;
    return false;
}

// Newest Visual Studio install with the C++ x86/x64 tools, from vswhere (run once per process; empty: none).
wchar_t g_vs_dir[MAX_PATH];

BOOL CALLBACK vs_dir_once(PINIT_ONCE, PVOID, PVOID*) {
    wchar_t pf[MAX_PATH] = {}, vswhere[MAX_PATH] = {};
    const DWORD n = GetEnvironmentVariableW(L"ProgramFiles(x86)", pf, ARRAY_COUNT(pf));
    if (!n || n >= ARRAY_COUNT(pf)) wcscpy_s(pf, L"C:\\Program Files (x86)");
    _snwprintf_s(vswhere, ARRAY_COUNT(vswhere), _TRUNCATE, L"%s\\Microsoft Visual Studio\\Installer\\vswhere.exe", pf);
    if (!file_exists_w(vswhere)) return TRUE;

    static const char* const ARGS[] = {"-latest", "-products", "*", "-requires",
                                       "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                                       "-property", "installationPath", "-utf8", "-nologo"};
    char* exe8 = utf8_dup(vswhere);
    ProcOpts po = {};
    po.exe = exe8;
    po.args = ARGS;
    po.arg_count = ARRAY_COUNT(ARGS);
    po.flags = PROC_NO_JOB | PROC_KEEP_HEAD;
    po.stdout_keep = 4096;
    po.timeout_ms = 10000;
    ProcResult pr = {};
    if (exe8 && proc_run(&po, &pr) && pr.out.data) {
        char* line = pr.out.data;                  // first line only (-latest prints one)
        line[strcspn(line, "\r\n")] = 0;
        wide_from_utf8(g_vs_dir, ARRAY_COUNT(g_vs_dir), line);
        const DWORD attr = GetFileAttributesW(g_vs_dir);
        if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) g_vs_dir[0] = 0;
    }
    free(exe8);
    proc_result_free(&pr);
    return TRUE;
}

// cl.exe for `arch` from the Visual Studio install vswhere reports, for when no Developer Prompt put one on PATH.
// It runs without the vcvars environment: the generated sources include no headers and are only compiled (/c).
bool find_vs_cl(Arch arch, wchar_t* out, u32 cap) {
    out[0] = 0;
    if (arch != ARCH_X64 && arch != ARCH_X86) return false;
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    InitOnceExecuteOnce(&once, vs_dir_once, nullptr, nullptr);
    if (!g_vs_dir[0]) return false;

    wchar_t ver_path[MAX_PATH + 64] = {};
    _snwprintf_s(ver_path, ARRAY_COUNT(ver_path), _TRUNCATE,
                 L"%s\\VC\\Auxiliary\\Build\\Microsoft.VCToolsVersion.default.txt", g_vs_dir);
    char ver8[64] = {};
    HANDLE h = CreateFileW(ver_path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD got = 0;
    const BOOL read_ok = ReadFile(h, ver8, sizeof(ver8) - 1, &got, nullptr);
    CloseHandle(h);
    if (!read_ok) return false;
    ver8[got] = 0;
    ver8[strcspn(ver8, " \t\r\n")] = 0;
    for (const char* p = ver8; *p; ++p)
        if (!isdigit((u8)*p) && *p != '.') return false;   // a version only, never a path fragment
    if (!ver8[0]) return false;
    wchar_t ver[64] = {};
    wide_from_utf8(ver, ARRAY_COUNT(ver), ver8);

    const wchar_t* target = arch == ARCH_X64 ? L"x64" : L"x86";
    static const wchar_t* const HOSTS[] = {L"Hostx64", L"Hostx86"};
    for (u32 i = 0; i < ARRAY_COUNT(HOSTS); ++i) {
        _snwprintf_s(out, cap, _TRUNCATE, L"%s\\VC\\Tools\\MSVC\\%s\\bin\\%s\\%s\\cl.exe", g_vs_dir, ver, HOSTS[i], target);
        if (file_exists_w(out)) return true;
    }
    out[0] = 0;
    return false;
}

// The arch a cl.exe builds code for, from its folder: VS 2017+ `bin\Host<h>\<target>\cl.exe`, VS 2015
// `VC\bin\[<host>_]<target>\cl.exe` (`VC\bin\cl.exe` = x86). ARCH_NONE: unknown layout (used as is).
Arch cl_target_arch(const wchar_t* cl_path) {
    const wchar_t* seps[3] = {};                // last three separators, newest first
    for (const wchar_t* p = cl_path; *p; ++p)
        if (*p == L'\\' || *p == L'/') {
            seps[2] = seps[1];
            seps[1] = seps[0];
            seps[0] = p;
        }
    if (!seps[1]) return ARCH_NONE;
    wchar_t dir[32] = {}, up[32] = {};
    const size_t n = (size_t)(seps[0] - seps[1] - 1);
    if (n == 0 || n >= ARRAY_COUNT(dir)) return ARCH_NONE;
    memcpy(dir, seps[1] + 1, n * sizeof(wchar_t));
    if (seps[2]) {
        const size_t m = (size_t)(seps[1] - seps[2] - 1);
        if (m < ARRAY_COUNT(up)) memcpy(up, seps[2] + 1, m * sizeof(wchar_t));
    }
    static const struct { const wchar_t* dir; Arch arch; } TARGETS[] = {
        { L"x64", ARCH_X64 }, { L"amd64", ARCH_X64 }, { L"x86_amd64", ARCH_X64 },
        { L"x86", ARCH_X86 }, { L"amd64_x86", ARCH_X86 },
        { L"arm64", ARCH_ARM64 }, { L"x86_arm64", ARCH_ARM64 }, { L"amd64_arm64", ARCH_ARM64 },
        { L"arm", ARCH_ARM32 }, { L"x86_arm", ARCH_ARM32 }, { L"amd64_arm", ARCH_ARM32 },
    };
    for (u32 i = 0; i < ARRAY_COUNT(TARGETS); ++i)
        if (!_wcsicmp(dir, TARGETS[i].dir)) return TARGETS[i].arch;
    if (!_wcsicmp(dir, L"bin") && !_wcsicmp(up, L"VC")) return ARCH_X86;
    return ARCH_NONE;
}

bool wstr_icontains(const wchar_t* hay, const wchar_t* needle) {
    const size_t nlen = wcslen(needle);
    if (!nlen) return true;
    for (const wchar_t* p = hay; *p; ++p)
        if (_wcsnicmp(p, needle, nlen) == 0) return true;
    return false;
}

CompilerKind classify_custom_compiler(const wchar_t* path) {
    const wchar_t* leaf = path;
    for (const wchar_t* p = path; *p; ++p)
        if (*p == L'\\' || *p == L'/') leaf = p + 1;
    if (wstr_icontains(leaf, L"clang-cl")) return CK_CLANG_CL;
    if (wstr_icontains(leaf, L"clang")) return CK_CLANG;
    if (wstr_icontains(leaf, L"gcc") || wstr_icontains(leaf, L"mingw")) return CK_GCC;
    if (_wcsicmp(leaf, L"cl.exe") == 0 || _wcsicmp(leaf, L"cl") == 0) return CK_CL;
    return CK_CLANG;
}

const char* compiler_kind_label(CompilerKind k) {
    switch (k) {
        case CK_CLANG: return "clang";
        case CK_CLANG_CL: return "clang-cl";
        case CK_GCC: return "gcc";
        case CK_CL: return "msvc-cl";
        case CK_TCC: return "tcc";
        default: return "none";
    }
}

bool find_compiler(u8 backend, const char* custom_compiler, const char* search_dirs, Arch arch, Format format,
                   CompilerSpec* out, char* err, u32 err_cap) {
    *out = {};
    const bool is_pe = format == FMT_PE;

    if (backend == RECOMP_TCC) {
        if (!tcc_available(arch, format)) {
            snprintf(err, err_cap, "TinyCC backend DLL for %s/%s is not available",
                     arch_name(arch), format_name(format));
            return false;
        }
        out->kind = CK_TCC;
        strncpy_s(out->label, "tcc", _TRUNCATE);
        return true;
    }

    if (custom_compiler && custom_compiler[0]) {
        // An absolute path, or a bare name on PATH; a relative path would resolve against the current directory.
        wchar_t wpath[1024] = {};
        if (!wide_from_utf8(wpath, ARRAY_COUNT(wpath), custom_compiler) ||
            !find_exe(search_dirs, wpath, out->path, ARRAY_COUNT(out->path))) {
            snprintf(err, err_cap,
                     "custom compiler not found (an absolute path to an .exe, or a program name in the compiler folders / "
                     "on PATH): %s",
                     custom_compiler);
            return false;
        }
        out->kind = classify_custom_compiler(out->path);
        strncpy_s(out->label, compiler_kind_label(out->kind), _TRUNCATE);
        return true;
    }

    auto try_clang = [&]() -> bool {
        if (find_llvm_exe(search_dirs, L"clang.exe", out->path, ARRAY_COUNT(out->path))) {
            out->kind = CK_CLANG;
            strncpy_s(out->label, "clang", _TRUNCATE);
            return true;
        }
        return false;
    };
    auto try_clang_cl = [&]() -> bool {
        if (!is_pe) return false;
        if (find_llvm_exe(search_dirs, L"clang-cl.exe", out->path, ARRAY_COUNT(out->path))) {
            out->kind = CK_CLANG_CL;
            strncpy_s(out->label, "clang-cl", _TRUNCATE);
            return true;
        }
        return false;
    };
    auto try_gcc = [&]() -> bool {
        if (find_exe(search_dirs, L"gcc.exe", out->path, ARRAY_COUNT(out->path))) {
            out->kind = CK_GCC;
            strncpy_s(out->label, "gcc", _TRUNCATE);
            return true;
        }
        return false;
    };
    wchar_t wrong_cl[1024] = {};    // a cl.exe skipped because it builds for another arch (for the error)
    Arch wrong_cl_arch = ARCH_NONE;
    auto try_cl = [&]() -> bool {
        if (!is_pe) return false;
        bool found = false;
        if (find_exe(search_dirs, L"cl.exe", out->path, ARRAY_COUNT(out->path))) {
            const Arch target = cl_target_arch(out->path);
            found = target == ARCH_NONE || target == arch;
            if (!found) {
                wcsncpy_s(wrong_cl, out->path, _TRUNCATE);
                wrong_cl_arch = target;
            }
        }
        if (!found) found = find_vs_cl(arch, out->path, ARRAY_COUNT(out->path));
        if (found) {
            out->kind = CK_CL;
            strncpy_s(out->label, "msvc-cl", _TRUNCATE);
        }
        return found;
    };
    auto try_tcc = [&]() -> bool {
        if (tcc_available(arch, format)) {
            out->kind = CK_TCC;
            strncpy_s(out->label, "tcc", _TRUNCATE);
            return true;
        }
        return false;
    };

    switch (backend) {
        case RECOMP_CLANG:
            if (try_clang() || try_clang_cl()) return true;
            snprintf(err, err_cap, "clang compiler not found (install LLVM or select TinyCC)");
            return false;
        case RECOMP_MSVC:
            if (!is_pe) {
                snprintf(err, err_cap, "MSVC backend only supports PE binaries (use clang or tcc for ELF)");
                return false;
            }
            if (try_clang_cl() || try_cl()) return true;
            if (wrong_cl[0]) {
                char p8[1024] = {};
                utf8_from_wide(p8, sizeof(p8), wrong_cl);
                snprintf(err, err_cap, "%s builds %s code but the binary is %s, and Visual Studio has no %s cl.exe",
                         p8, arch_name(wrong_cl_arch), arch_name(arch), arch_name(arch));
            } else {
                snprintf(err, err_cap, "MSVC / clang-cl compiler not found (PATH, LLVM folders, Visual Studio)");
            }
            return false;
        case RECOMP_GCC:
            if (try_gcc()) return true;
            snprintf(err, err_cap, "gcc compiler not found on PATH");
            return false;
        case RECOMP_AUTO:
        default:
            if (try_clang()) return true;
            if (is_pe && try_clang_cl()) return true;
            if (is_pe && try_gcc()) return true;
            if (is_pe && try_cl()) return true;
            if (try_tcc()) return true;
            if (!is_pe && try_gcc()) return true;
            snprintf(err, err_cap, "no C compiler found (checked clang, clang-cl, gcc, cl, and TinyCC)");
            return false;
    }
}

// Remaps line numbers in compiler diagnostics by subtracting `preamble_lines` and stripping temp file paths.
void remap_diagnostics(const char* raw, const char* temp_src_utf8, u32 preamble_lines,
                       char* out, u32 out_cap) {
    if (!out_cap) return;
    out[0] = 0;
    if (!raw || !raw[0]) return;

    const char* leaf = temp_src_utf8 ? temp_src_utf8 : "";
    for (const char* p = leaf; *p; ++p)
        if (*p == '\\' || *p == '/') leaf = p + 1;
    const u32 leaf_len = (u32)strlen(leaf);

    u32 w = 0;
    auto put_n = [&](const char* s, u32 n) {
        if (!n || w + 1 >= out_cap) return;
        const u32 avail = out_cap - 1 - w;
        const u32 take = n < avail ? n : avail;
        memcpy(out + w, s, take);
        w += take;
        out[w] = 0;
    };
    auto put_str = [&](const char* s) { put_n(s, (u32)strlen(s)); };

    const char* p = raw;
    while (*p && w + 1 < out_cap) {
        const char* nl = strchr(p, '\n');
        u32 llen = nl ? (u32)(nl - p) : (u32)strlen(p);
        while (llen > 0 && p[llen - 1] == '\r') --llen;

        // Check for `<temp_file>:<line>:<col>:` or `<temp_file>(<line>...):` or `<string>:<line>:`
        bool matched = false;
        const char* hit = nullptr;
        u32 hit_end_off = 0;
        if (leaf_len > 0) {
            // Search inside this line for leaf
            for (u32 k = 0; k + leaf_len <= llen; ++k) {
                if (_strnicmp(p + k, leaf, leaf_len) == 0) {
                    hit = p + k;
                    hit_end_off = k + leaf_len;
                    break;
                }
            }
        }
        if (!hit && llen >= 8 && !strncmp(p, "<string>", 8)) {
            hit = p;
            hit_end_off = 8;
        }

        if (hit && hit_end_off < llen && (p[hit_end_off] == ':' || p[hit_end_off] == '(')) {
            const bool paren = p[hit_end_off] == '(';
            u32 pos = hit_end_off + 1;
            if (pos < llen && p[pos] >= '0' && p[pos] <= '9') {
                u32 line_num = 0;
                while (pos < llen && p[pos] >= '0' && p[pos] <= '9') {
                    line_num = line_num * 10 + (u32)(p[pos] - '0');
                    ++pos;
                }
                u32 col_num = 0;
                bool has_col = false;
                if (pos < llen && ((!paren && p[pos] == ':') || (paren && p[pos] == ','))) {
                    const u32 saved = pos;
                    ++pos;
                    if (pos < llen && p[pos] >= '0' && p[pos] <= '9') {
                        has_col = true;
                        while (pos < llen && p[pos] >= '0' && p[pos] <= '9') {
                            col_num = col_num * 10 + (u32)(p[pos] - '0');
                            ++pos;
                        }
                    } else {
                        pos = saved;
                    }
                }
                if (paren && pos < llen && p[pos] == ')') ++pos;
                if (pos < llen && p[pos] == ':') ++pos;
                while (pos < llen && p[pos] == ' ') ++pos;

                char prefix[64];
                if (line_num > preamble_lines) {
                    const u32 mapped = line_num - preamble_lines;
                    if (has_col) snprintf(prefix, sizeof(prefix), "line %u:%u: ", mapped, col_num);
                    else snprintf(prefix, sizeof(prefix), "line %u: ", mapped);
                } else {
                    if (has_col) snprintf(prefix, sizeof(prefix), "preamble:%u:%u: ", line_num, col_num);
                    else snprintf(prefix, sizeof(prefix), "preamble:%u: ", line_num);
                }
                put_str(prefix);
                put_n(p + pos, llen - pos);
                matched = true;
            }
        }

        if (!matched) {
            // clang's source excerpt "  140 | code": the edited source's line number, same width.
            u32 d = 0, num = 0;
            while (d < llen && p[d] == ' ') ++d;
            const u32 digits_at = d;
            while (d < llen && p[d] >= '0' && p[d] <= '9' && num < 100000000u) num = num * 10 + (u32)(p[d++] - '0');
            if (d > digits_at && d + 1 < llen && p[d] == ' ' && p[d + 1] == '|' && num > preamble_lines) {
                char lnum[32];
                const int n = snprintf(lnum, sizeof(lnum), "%*u", (int)d, num - preamble_lines);
                if (n > 0) put_n(lnum, (u32)n);
                put_n(p + d, llen - d);
            } else {
                put_n(p, llen);
            }
        }
        if (nl) {
            put_n("\n", 1);
            p = nl + 1;
        } else {
            break;
        }
    }
    // Trim trailing whitespace/newlines
    while (w > 0 && (out[w - 1] == '\n' || out[w - 1] == '\r' || out[w - 1] == ' ')) out[--w] = 0;
}

// Creates `path` (CREATE_NEW: fails when anything is there already, a planted file or link included; a reparse point
// is opened as itself, never followed) and writes `len` bytes (0: just claims the name).
bool create_new_file_w(const wchar_t* path, const void* data, u32 len) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    const bool ok = file_write_all(h, data, len);
    CloseHandle(h);
    if (!ok) DeleteFileW(path);
    return ok;
}

// Temp source + object names "%TEMP%\pg_recomp_<32 random hex>.c / .obj (.o)", both created here before the compiler
// runs: a name nobody can guess ahead, so nothing planted under it is followed, read or overwritten.
bool create_temp_pair(const wchar_t* tmp_dir, bool is_pe, const void* src, u32 src_len, wchar_t* src_path,
                      wchar_t* obj_path, u32 cap) {
    for (u32 attempt = 0; attempt < 4; ++attempt) {
        char hex[33];
        if (!rand_hex(hex, sizeof(hex), 16)) return false;
        wchar_t whex[33];
        for (u32 i = 0; i < 33; ++i) whex[i] = (wchar_t)hex[i];
        _snwprintf_s(src_path, cap, _TRUNCATE, L"%spg_recomp_%s.c", tmp_dir, whex);
        _snwprintf_s(obj_path, cap, _TRUNCATE, L"%spg_recomp_%s.%s", tmp_dir, whex, is_pe ? L"obj" : L"o");
        if (!create_new_file_w(src_path, src, src_len)) continue;
        if (create_new_file_w(obj_path, nullptr, 0)) return true;
        DeleteFileW(src_path);
    }
    return false;
}

bool read_all_file_w(const wchar_t* path, Vec<u8>* out) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (LONGLONG)(64 * MiB)) {
        CloseHandle(h);
        return false;
    }
    const u32 total = (u32)sz.QuadPart;
    if (!vec_reserve(out, total)) { CloseHandle(h); return false; }
    u32 got_total = 0;
    while (got_total < total) {
        DWORD got = 0;
        if (!ReadFile(h, out->data + got_total, total - got_total, &got, nullptr) || !got) {
            CloseHandle(h);
            return false;
        }
        got_total += got;
    }
    out->count = got_total;
    CloseHandle(h);
    return true;
}

bool compile_external(const CompilerSpec* spec, Arch arch, Format format, u8 opt_level,
                      const char* full_src, u32 full_src_len, u32 preamble_lines,
                      Vec<u8>* out_obj, char* err, u32 err_cap, char* warn, u32 warn_cap) {
    const u8 opt = opt_level > 2 ? 2 : opt_level;
    const bool is64 = arch == ARCH_X64;
    const bool is_pe = format == FMT_PE;

    wchar_t tmp_dir[MAX_PATH] = {};
    if (!GetTempPathW(ARRAY_COUNT(tmp_dir), tmp_dir)) {
        snprintf(err, err_cap, "failed to get temp directory");
        return false;
    }
    wchar_t src_path[1024] = {}, obj_path[1024] = {};
    if (!create_temp_pair(tmp_dir, is_pe, full_src, full_src_len, src_path, obj_path, ARRAY_COUNT(src_path))) {
        snprintf(err, err_cap, "failed to write temporary C source file");
        return false;
    }

    char src_utf8[1024] = {};
    utf8_from_wide(src_utf8, sizeof(src_utf8), src_path);

    wchar_t cmd[4096] = {};
    if (spec->kind == CK_CLANG) {
        const wchar_t* triple = is_pe
            ? (is64 ? L"x86_64-pc-windows-msvc" : L"i686-pc-windows-msvc")
            : (is64 ? L"x86_64-pc-linux-gnu" : L"i686-pc-linux-gnu");
        const wchar_t* pic_flags = is_pe ? L"" : (is64 ? L"-fPIE " : L"-fno-pic -fno-pie ");
        _snwprintf_s(cmd, ARRAY_COUNT(cmd), _TRUNCATE,
            L"\"%s\" --target=%s -c -std=gnu11 -O%u %s"
            L"-fno-stack-protector -mno-stack-arg-probe -fno-builtin "
            L"-fno-asynchronous-unwind-tables -fno-unwind-tables -fms-extensions "
            L"-Wno-implicit-function-declaration -Wno-int-conversion -Wno-incompatible-pointer-types "
            L"-Wno-deprecated-non-prototype -Wno-int-to-pointer-cast -Wno-pointer-to-int-cast "
            L"-Wno-pointer-sign -Wno-ignored-attributes "
            L"-x c \"%s\" -o \"%s\"",
            spec->path, triple, (unsigned)opt, pic_flags, src_path, obj_path);
    } else if (spec->kind == CK_CLANG_CL) {
        const wchar_t* triple = is64 ? L"x86_64-pc-windows-msvc" : L"i686-pc-windows-msvc";
        const wchar_t* oflag = opt == 0 ? L"/Od" : (opt == 1 ? L"/O1" : L"/O2");
        _snwprintf_s(cmd, ARRAY_COUNT(cmd), _TRUNCATE,
            L"\"%s\" --target=%s /nologo /c /TC %s /GS- /Gs9999999 "
            L"/clang:-fno-builtin /clang:-fno-asynchronous-unwind-tables /clang:-fno-unwind-tables "
            L"/clang:-Wno-implicit-function-declaration /clang:-Wno-int-conversion "
            L"/clang:-Wno-incompatible-pointer-types /clang:-Wno-deprecated-non-prototype "
            L"/clang:-Wno-int-to-pointer-cast /clang:-Wno-pointer-to-int-cast "
            L"/clang:-Wno-pointer-sign /clang:-Wno-ignored-attributes "
            L"\"/Fo%s\" \"%s\"",
            spec->path, triple, oflag, obj_path, src_path);
    } else if (spec->kind == CK_CL) {
        const wchar_t* oflag = opt == 0 ? L"/Od" : (opt == 1 ? L"/O1" : L"/O2");
        _snwprintf_s(cmd, ARRAY_COUNT(cmd), _TRUNCATE,
            L"\"%s\" /nologo /c /TC %s /GS- /Gs9999999 "
            L"/wd4013 /wd4047 /wd4024 /wd4020 /wd4133 /wd4028 "
            L"\"/Fo%s\" \"%s\"",
            spec->path, oflag, obj_path, src_path);
    } else {
        // CK_GCC
        const wchar_t* mflag = is64 ? L"-m64" : L"-m32";
        const wchar_t* pic_flags = is_pe ? L"" : (is64 ? L"-fPIE " : L"-fno-pic -fno-pie ");
        _snwprintf_s(cmd, ARRAY_COUNT(cmd), _TRUNCATE,
            L"\"%s\" -c -std=gnu11 -O%u %s %s"
            L"-fno-stack-protector -fno-builtin -fno-asynchronous-unwind-tables -fno-unwind-tables "
            L"-Wno-implicit-function-declaration -Wno-int-conversion -Wno-incompatible-pointer-types "
            L"-Wno-int-to-pointer-cast -Wno-pointer-to-int-cast -Wno-pointer-sign "
            L"-x c \"%s\" -o \"%s\"",
            spec->path, (unsigned)opt, mflag, pic_flags, src_path, obj_path);
    }

    // stdout + stderr merged, first 64 KiB kept (the rest read and dropped), killed after 15 s.
    char* exe8 = utf8_dup(spec->path);
    char* cmd8 = utf8_dup(cmd);
    ProcOpts po = {};
    po.exe = exe8;
    po.cmdline = cmd8;
    po.flags = PROC_STDERR_MERGED | PROC_KEEP_HEAD | PROC_NO_JOB;
    po.stdout_keep = 65536;
    po.timeout_ms = 15000;
    ProcResult pr = {};
    if (exe8 && cmd8) proc_run(&po, &pr);
    free(exe8);
    free(cmd8);
    if (!pr.started) {
        DeleteFileW(src_path);
        DeleteFileW(obj_path);
        snprintf(err, err_cap, "failed to launch compiler (%s: %s)", spec->label, pr.error[0] ? pr.error : "out of memory");
        proc_result_free(&pr);
        return false;
    }
    const Vec<char>& output = pr.out;
    const bool timed_out = pr.timed_out;
    const u32 exit_code = pr.exit_code;

    bool ok = false;
    if (timed_out) {
        snprintf(err, err_cap, "compiler (%s) timed out after 15 seconds", spec->label);
    } else if (exit_code != 0) {
        if (output.count > 0 && output.data) {
            remap_diagnostics(output.data, src_utf8, preamble_lines, err, err_cap);
        } else {
            snprintf(err, err_cap, "compiler (%s) failed with exit code %lu", spec->label, (unsigned long)exit_code);
        }
    } else if (!read_all_file_w(obj_path, out_obj)) {
        snprintf(err, err_cap, "compiler (%s) succeeded but produced no object file", spec->label);
    } else {
        ok = true;
        if (output.count > 0 && output.data) remap_diagnostics(output.data, src_utf8, preamble_lines, warn, warn_cap);
    }

    proc_result_free(&pr);
    DeleteFileW(src_path);
    DeleteFileW(obj_path);
    return ok;
}

// ---- COFF (.obj) & ELF (.o) object representation & parsers -----------------------------------------

struct ObjSec {
    char name[64];
    u32 orig_idx;
    u32 align;
    u32 size;
    u32 blob_off;
    const u8* raw_data;     // points into obj_bytes, null for BSS / NOBITS
    u32 raw_size;
    bool is_code;
    bool is_write;
    bool is_bss;
};

struct ObjSym {
    char name[256];
    u32 sec_idx;            // index into ParsedObj.secs, or NONE
    u64 value;
    u64 size;
    bool is_defined;
    bool is_abs;
    bool is_common;
    bool is_func;
    bool is_external;
    // Linker-computed state
    bool ext_resolved;
    Rva ext_rva;
    u32 common_off;         // blob offset if is_common
    u32 got_off;            // blob offset of synthetic GOT slot, or NONE
};

struct ObjReloc {
    u32 sec_idx;            // index into ParsedObj.secs
    u32 sec_off;            // byte offset inside that section
    u32 sym_idx;            // index into ParsedObj.syms
    u32 type;
    i64 addend;
    bool has_addend;        // true for ELF SHT_RELA; false for COFF & ELF SHT_REL
    bool is_elf;
};

struct ParsedObj {
    bool is_elf;
    bool is64;
    Vec<ObjSec> secs;
    Vec<ObjSym> syms;
    Vec<ObjReloc> relocs;
};

void parsed_obj_free(ParsedObj* o) {
    vec_free(&o->secs);
    vec_free(&o->syms);
    vec_free(&o->relocs);
    *o = {};
}

bool skip_section_name(const char* name) {
    if (!name || !name[0]) return false;
    if (!strcmp(name, ".drectve") || !strcmp(name, ".pdata") || !strcmp(name, ".xdata") ||
        !strcmp(name, ".llvm_addrsig") || !strcmp(name, ".comment") || !strcmp(name, ".eh_frame") ||
        !strcmp(name, ".chks64") || !strcmp(name, ".sxdata") || !strcmp(name, ".00cfg") ||
        !strcmp(name, ".gfids") || !strcmp(name, ".giats") || !strcmp(name, ".gljmp") ||
        !strcmp(name, ".CRT$XCU"))
        return true;
    if (!strncmp(name, ".debug", 6) || !strncmp(name, ".note", 5) || !strncmp(name, ".eh_frame", 9))
        return true;
    return false;
}

u32 clamp_pow2_align(u64 a) {
    if (a <= 1 || (a & (a - 1))) return 1;
    return a > 4096 ? 4096 : (u32)a;
}

// ---- COFF .obj parser (standard + /bigobj, x64 & x86) -----------------------------------------------

static constexpr u32 COFF_SCN_CNT_CODE = 0x20;
static constexpr u32 COFF_SCN_CNT_INIT = 0x40;
static constexpr u32 COFF_SCN_CNT_UNINIT = 0x80;
static constexpr u32 COFF_SCN_LNK_INFO = 0x200;
static constexpr u32 COFF_SCN_LNK_REMOVE = 0x800;
static constexpr u32 COFF_SCN_LNK_NRELOC_OVFL = 0x01000000;
static constexpr u32 COFF_SCN_MEM_EXECUTE = 0x20000000;
static constexpr u32 COFF_SCN_MEM_WRITE = 0x80000000;
static constexpr u8 COFF_SYM_EXTERNAL = 2;
static constexpr u8 COFF_SYM_WEAK_EXTERNAL = 105;

static const u8 COFF_BIGOBJ_CLASSID[16] = {
    0xC7, 0xA1, 0xBA, 0xD1, 0xEE, 0xBA, 0xA9, 0x4B,
    0xAF, 0x20, 0xFA, 0xF6, 0x6A, 0xA4, 0xDC, 0xB8,
};

u32 coff_sec_align(u32 ch) {
    const u32 n = (ch >> 20) & 0xFu;
    if (!n) return 16;
    const u32 a = 1u << (n - 1);
    return a > 4096 ? 4096 : a;
}

void coff_decode_sec_name(View strtab, const u8* raw, char* out, u32 cap) {
    char sname[9] = {};
    memcpy(sname, raw, 8);
    const char* s = sname;
    if (sname[0] == '/' && sname[1] == '/') {
        u64 off = 0;
        for (u32 i = 2; i < 8 && sname[i]; ++i) {
            const char ch = sname[i];
            const u32 d = ch >= 'A' && ch <= 'Z' ? (u32)(ch - 'A')
                        : ch >= 'a' && ch <= 'z' ? (u32)(ch - 'a' + 26)
                        : ch >= '0' && ch <= '9' ? (u32)(ch - '0' + 52)
                        : ch == '+' ? 62u : 63u;
            off = off * 64 + d;
        }
        if (const char* l = view_str(strtab, off, cap)) s = l;
    } else if (sname[0] == '/' && sname[1] >= '0' && sname[1] <= '9') {
        if (const char* l = view_str(strtab, strtoul(sname + 1, nullptr, 10), cap)) s = l;
    }
    snprintf(out, cap, "%s", s);
}

bool parse_coff_obj(const u8* data, u64 size, Arch want_arch, ParsedObj* out, char* err, u32 err_cap) {
    *out = {};
    out->is_elf = false;
    const View file = { data, size };
    if (size < 20) {
        snprintf(err, err_cap, "truncated COFF object (%llu bytes)", (unsigned long long)size);
        return false;
    }

    bool bigobj = false;
    u16 machine = 0;
    u32 nsec = 0, nsyms = 0, symsize = 18;
    u64 symptr = 0, sec_off = 0;

    if (rd_u16(file, 0) == 0 && rd_u16(file, 2) == 0xFFFF && rd_u16(file, 4) >= 2 && size >= 56 &&
        !memcmp(data + 12, COFF_BIGOBJ_CLASSID, 16)) {
        bigobj = true;
        machine = rd_u16(file, 6);
        nsec = rd_u32(file, 44);
        symptr = rd_u32(file, 48);
        nsyms = rd_u32(file, 52);
        symsize = 20;
        sec_off = 56;
    } else {
        machine = rd_u16(file, 0);
        nsec = rd_u16(file, 2);
        symptr = rd_u32(file, 8);
        nsyms = rd_u32(file, 12);
        symsize = 18;
        sec_off = 20 + (u64)rd_u16(file, 16);
    }

    if (machine == 0x8664) out->is64 = true;
    else if (machine == 0x014C) out->is64 = false;
    else {
        snprintf(err, err_cap, "unsupported COFF machine 0x%04X", machine);
        return false;
    }
    if ((want_arch == ARCH_X64) != out->is64) {
        snprintf(err, err_cap, "COFF object architecture (%s) does not match binary (%s)",
                 out->is64 ? "x64" : "x86", arch_name(want_arch));
        return false;
    }
    if (nsec > (1u << 16) || nsyms > (1u << 20)) {
        snprintf(err, err_cap, "COFF object section/symbol count out of bounds");
        return false;
    }
    if (sec_off > size || (u64)nsec * 40 > size - sec_off) {
        snprintf(err, err_cap, "COFF section table out of bounds");
        return false;
    }
    if (symptr && (symptr > size || (u64)nsyms * symsize > size - symptr)) {
        snprintf(err, err_cap, "COFF symbol table out of bounds");
        return false;
    }
    if (!symptr) nsyms = 0;

    View strtab = {};
    if (nsyms) {
        const u64 str_off = symptr + (u64)nsyms * symsize;
        const u32 str_size = rd_u32(file, str_off);
        strtab = view_sub(file, str_off, str_size >= 4 ? str_size : 0);
        if (!strtab.p) strtab = view_from(file, str_off);
    }

    // Read section headers & select included sections
    u32* orig_to_inc = (u32*)malloc((size_t)(nsec ? nsec : 1) * sizeof(u32));
    if (!orig_to_inc) { snprintf(err, err_cap, "out of memory"); return false; }
    for (u32 i = 0; i < nsec; ++i) orig_to_inc[i] = NONE;

    struct CoffSecMeta {
        u32 vaddr, raw_size, raw_ptr, reloc_ptr, nrelocs, ch;
    };
    CoffSecMeta* meta = (CoffSecMeta*)calloc(nsec ? nsec : 1, sizeof(CoffSecMeta));
    if (!meta) { free(orig_to_inc); snprintf(err, err_cap, "out of memory"); return false; }

    for (u32 i = 0; i < nsec; ++i) {
        const View h = view_sub(file, sec_off + (u64)i * 40, 40);
        if (!h.p) break;
        char name[64] = {};
        coff_decode_sec_name(strtab, h.p, name, sizeof(name));
        meta[i].vaddr = rd_u32(h, 12);
        meta[i].raw_size = rd_u32(h, 16);
        meta[i].raw_ptr = rd_u32(h, 20);
        meta[i].reloc_ptr = rd_u32(h, 24);
        meta[i].nrelocs = rd_u16(h, 32);
        meta[i].ch = rd_u32(h, 36);

        const u32 ch = meta[i].ch;
        if (ch & (COFF_SCN_LNK_REMOVE | COFF_SCN_LNK_INFO)) continue;
        if (!(ch & (COFF_SCN_CNT_CODE | COFF_SCN_CNT_INIT | COFF_SCN_CNT_UNINIT))) continue;
        if (meta[i].raw_size == 0) continue;
        if (skip_section_name(name)) continue;

        const bool is_bss = (ch & COFF_SCN_CNT_UNINIT) != 0 && meta[i].raw_ptr == 0;
        const u8* raw_p = nullptr;
        u32 raw_n = 0;
        if (!is_bss && meta[i].raw_ptr != 0) {
            const View d = view_sub(file, meta[i].raw_ptr, meta[i].raw_size);
            if (!d.p) {
                free(meta); free(orig_to_inc);
                snprintf(err, err_cap, "COFF section '%s' raw data out of bounds", name);
                return false;
            }
            raw_p = d.p;
            raw_n = meta[i].raw_size;
        }

        ObjSec* s = vec_push(&out->secs);
        if (!s) { free(meta); free(orig_to_inc); snprintf(err, err_cap, "out of memory"); return false; }
        strncpy_s(s->name, name, _TRUNCATE);
        s->orig_idx = i;
        s->align = coff_sec_align(ch);
        s->size = meta[i].raw_size;
        s->raw_data = raw_p;
        s->raw_size = raw_n;
        s->is_code = (ch & (COFF_SCN_CNT_CODE | COFF_SCN_MEM_EXECUTE)) != 0;
        s->is_write = (ch & COFF_SCN_MEM_WRITE) != 0;
        s->is_bss = is_bss || ((ch & COFF_SCN_CNT_UNINIT) != 0);
        orig_to_inc[i] = out->secs.count - 1;
    }

    // Read COFF symbol table (preserving 1:1 raw index mapping for relocations)
    if (nsyms > 0) {
        if (!vec_reserve(&out->syms, nsyms)) {
            free(meta); free(orig_to_inc);
            snprintf(err, err_cap, "out of memory");
            return false;
        }
        memset(out->syms.data, 0, (size_t)nsyms * sizeof(ObjSym));
        out->syms.count = nsyms;
        for (u32 i = 0; i < nsyms; ++i) {
            out->syms.data[i].sec_idx = NONE;
            out->syms.data[i].got_off = NONE;
        }
        for (u32 i = 0; i < nsyms; ++i) {
            const View r = view_sub(file, symptr + (u64)i * symsize, symsize);
            if (!r.p) break;
            ObjSym& s = out->syms.data[i];
            if (rd_u32(r, 0) == 0) {
                const char* nm = view_str(strtab, rd_u32(r, 4), 4096);
                if (nm) strncpy_s(s.name, nm, _TRUNCATE);
            } else {
                const size_t nl = strnlen((const char*)r.p, 8);
                memcpy(s.name, r.p, nl);
                s.name[nl] = 0;
            }
            s.value = rd_u32(r, 8);
            i32 section = 0;
            u16 type = 0;
            u8 storage = 0, naux = 0;
            if (bigobj) {
                section = (i32)rd_u32(r, 12);
                type = rd_u16(r, 16);
                storage = rd_u8(r, 18);
                naux = rd_u8(r, 19);
            } else {
                section = (i16)rd_u16(r, 12);
                type = rd_u16(r, 14);
                storage = rd_u8(r, 16);
                naux = rd_u8(r, 17);
            }
            s.is_external = (storage == COFF_SYM_EXTERNAL || storage == COFF_SYM_WEAK_EXTERNAL);
            s.is_func = ((type >> 4) == 2);
            if (section > 0 && (u32)section <= nsec) {
                const u32 inc = orig_to_inc[section - 1];
                if (inc != NONE) {
                    s.sec_idx = inc;
                    s.is_defined = true;
                    if (out->secs.data[inc].is_code && storage == COFF_SYM_EXTERNAL) s.is_func = true;
                }
            } else if (section == -1) {
                s.is_abs = true;
                s.is_defined = true;
            } else if (section == 0 && storage == COFF_SYM_EXTERNAL && s.value > 0) {
                s.is_common = true;
                s.is_defined = true;
                s.size = s.value;
            }
            if (naux > nsyms - 1 - i) break;
            i += naux;
        }
    }

    // Read relocations for included sections
    for (u32 inc = 0; inc < out->secs.count; ++inc) {
        const u32 orig = out->secs.data[inc].orig_idx;
        const CoffSecMeta& m = meta[orig];
        if (!m.nrelocs || !m.reloc_ptr) continue;
        u64 at = m.reloc_ptr;
        u32 n = m.nrelocs;
        if ((m.ch & COFF_SCN_LNK_NRELOC_OVFL) && n == 0xFFFF) {
            if (!view_ok(file, at, 10)) {
                free(meta); free(orig_to_inc);
                snprintf(err, err_cap, "COFF overflow relocation header out of bounds");
                return false;
            }
            n = rd_u32(file, at);
            at += 10;
            if (n) --n;
        }
        if (n > (1u << 20)) {
            free(meta); free(orig_to_inc);
            snprintf(err, err_cap, "COFF relocation count out of bounds");
            return false;
        }
        for (u32 k = 0; k < n; ++k) {
            const View r = view_sub(file, at + (u64)k * 10, 10);
            if (!r.p) {
                free(meta); free(orig_to_inc);
                snprintf(err, err_cap, "COFF relocation entry out of bounds");
                return false;
            }
            const u32 vaddr = rd_u32(r, 0);
            if (vaddr < m.vaddr) continue;
            ObjReloc* rel = vec_push(&out->relocs);
            if (!rel) { free(meta); free(orig_to_inc); snprintf(err, err_cap, "out of memory"); return false; }
            rel->sec_idx = inc;
            rel->sec_off = vaddr - m.vaddr;
            rel->sym_idx = rd_u32(r, 4);
            rel->type = rd_u16(r, 8);
            rel->addend = 0;
            rel->has_addend = false;
            rel->is_elf = false;
        }
    }

    free(meta);
    free(orig_to_inc);
    return true;
}

// ---- ELF .o parser (ELF64 & ELF32 little-endian, EM_X86_64 & EM_386) --------------------------------

static constexpr u32 E_SHT_PROGBITS = 1;
static constexpr u32 E_SHT_SYMTAB = 2;
static constexpr u32 E_SHT_RELA = 4;
static constexpr u32 E_SHT_NOBITS = 8;
static constexpr u32 E_SHT_REL = 9;
static constexpr u32 E_SHT_SYMTAB_SHNDX = 18;
static constexpr u64 E_SHF_WRITE = 1;
static constexpr u64 E_SHF_ALLOC = 2;
static constexpr u64 E_SHF_EXECINSTR = 4;
static constexpr u32 E_SHN_UNDEF = 0;
static constexpr u32 E_SHN_ABS = 0xFFF1;
static constexpr u32 E_SHN_COMMON = 0xFFF2;
static constexpr u32 E_SHN_XINDEX = 0xFFFF;
static constexpr u8 E_STB_LOCAL = 0;
static constexpr u8 E_STT_FUNC = 2;

struct ElfShLite {
    u32 name, type, link, info;
    u64 flags, offset, size, align, entsize;
};

bool parse_elf_obj(const u8* data, u64 size, Arch want_arch, ParsedObj* out, char* err, u32 err_cap) {
    *out = {};
    out->is_elf = true;
    const View file = { data, size };
    if (size < 52 || memcmp(data, "\x7F" "ELF", 4) != 0) {
        snprintf(err, err_cap, "invalid ELF object header");
        return false;
    }
    const u8 cls = rd_u8(file, 4);
    const u8 endian = rd_u8(file, 5);
    if (endian != 1 || (cls != 1 && cls != 2)) {
        snprintf(err, err_cap, "unsupported ELF object class/endianness");
        return false;
    }
    const bool is64 = (cls == 2);
    if (is64 && size < 64) { snprintf(err, err_cap, "truncated ELF64 header"); return false; }

    const u16 etype = rd_u16(file, 16);
    const u16 machine = rd_u16(file, 18);
    if (etype != 1) {
        snprintf(err, err_cap, "expected relocatable ELF object (ET_REL), got type %u", etype);
        return false;
    }
    if ((is64 && machine != 62) || (!is64 && machine != 3)) {
        snprintf(err, err_cap, "unsupported ELF machine %u for %s", machine, is64 ? "ELF64" : "ELF32");
        return false;
    }
    if ((want_arch == ARCH_X64) != is64) {
        snprintf(err, err_cap, "ELF object architecture (%s) does not match binary (%s)",
                 is64 ? "x64" : "x86", arch_name(want_arch));
        return false;
    }
    out->is64 = is64;

    const u64 shoff = is64 ? rd_u64(file, 40) : rd_u32(file, 32);
    const u16 shentsize = is64 ? rd_u16(file, 58) : rd_u16(file, 46);
    u32 shnum = is64 ? rd_u16(file, 60) : rd_u16(file, 48);
    u32 shstrndx = is64 ? rd_u16(file, 62) : rd_u16(file, 50);
    const u32 min_shent = is64 ? 64u : 40u;

    if (!shoff || shentsize < min_shent) {
        snprintf(err, err_cap, "ELF object has no section header table");
        return false;
    }
    // Extended section numbering when shnum == 0
    if (shnum == 0 && view_ok(file, shoff, min_shent)) {
        shnum = is64 ? (u32)rd_u64(file, shoff + 32) : rd_u32(file, shoff + 20);
        if (shstrndx == E_SHN_XINDEX)
            shstrndx = is64 ? rd_u32(file, shoff + 40) : rd_u32(file, shoff + 24);
    }
    if (shnum == 0 || shnum > (1u << 16) || shoff > size || (u64)shnum * shentsize > size - shoff) {
        snprintf(err, err_cap, "ELF section header table out of bounds");
        return false;
    }

    ElfShLite* sh = (ElfShLite*)calloc(shnum, sizeof(ElfShLite));
    u32* orig_to_inc = (u32*)malloc((size_t)shnum * sizeof(u32));
    if (!sh || !orig_to_inc) { free(sh); free(orig_to_inc); snprintf(err, err_cap, "out of memory"); return false; }

    for (u32 i = 0; i < shnum; ++i) {
        orig_to_inc[i] = NONE;
        const View h = view_sub(file, shoff + (u64)i * shentsize, min_shent);
        if (!h.p) continue;
        sh[i].name = rd_u32(h, 0);
        sh[i].type = rd_u32(h, 4);
        if (is64) {
            sh[i].flags = rd_u64(h, 8);
            sh[i].offset = rd_u64(h, 24);
            sh[i].size = rd_u64(h, 32);
            sh[i].link = rd_u32(h, 40);
            sh[i].info = rd_u32(h, 44);
            sh[i].align = rd_u64(h, 48);
            sh[i].entsize = rd_u64(h, 56);
        } else {
            sh[i].flags = rd_u32(h, 8);
            sh[i].offset = rd_u32(h, 16);
            sh[i].size = rd_u32(h, 20);
            sh[i].link = rd_u32(h, 24);
            sh[i].info = rd_u32(h, 28);
            sh[i].align = rd_u32(h, 32);
            sh[i].entsize = rd_u32(h, 36);
        }
    }

    View shstr = {};
    if (shstrndx < shnum) shstr = view_sub(file, sh[shstrndx].offset, sh[shstrndx].size);

    u32 symtab_idx = 0;
    for (u32 i = 1; i < shnum; ++i) {
        if (sh[i].type == E_SHT_SYMTAB) { symtab_idx = i; continue; }
        if (!(sh[i].flags & E_SHF_ALLOC) || sh[i].size == 0) continue;
        if (sh[i].type != E_SHT_PROGBITS && sh[i].type != E_SHT_NOBITS) continue;
        if (sh[i].size > (64 * MiB)) {
            free(sh); free(orig_to_inc);
            snprintf(err, err_cap, "ELF section too large");
            return false;
        }
        const char* name = view_str(shstr, sh[i].name, 256);
        if (!name) name = "";
        if (skip_section_name(name)) continue;

        const bool is_bss = (sh[i].type == E_SHT_NOBITS);
        const u8* raw_p = nullptr;
        u32 raw_n = 0;
        if (!is_bss) {
            const View d = view_sub(file, sh[i].offset, sh[i].size);
            if (!d.p) {
                free(sh); free(orig_to_inc);
                snprintf(err, err_cap, "ELF section '%s' data out of bounds", name);
                return false;
            }
            raw_p = d.p;
            raw_n = (u32)sh[i].size;
        }

        ObjSec* s = vec_push(&out->secs);
        if (!s) { free(sh); free(orig_to_inc); snprintf(err, err_cap, "out of memory"); return false; }
        strncpy_s(s->name, name, _TRUNCATE);
        s->orig_idx = i;
        s->align = clamp_pow2_align(sh[i].align);
        s->size = (u32)sh[i].size;
        s->raw_data = raw_p;
        s->raw_size = raw_n;
        s->is_code = (sh[i].flags & E_SHF_EXECINSTR) != 0;
        s->is_write = (sh[i].flags & E_SHF_WRITE) != 0;
        s->is_bss = is_bss;
        orig_to_inc[i] = out->secs.count - 1;
    }

    // Read .symtab + .strtab (+ optional SHT_SYMTAB_SHNDX)
    if (symtab_idx > 0 && symtab_idx < shnum) {
        const View symtab = view_sub(file, sh[symtab_idx].offset, sh[symtab_idx].size);
        View strtab = {};
        if (sh[symtab_idx].link < shnum)
            strtab = view_sub(file, sh[sh[symtab_idx].link].offset, sh[sh[symtab_idx].link].size);
        View shndx_tab = {};
        for (u32 i = 1; i < shnum; ++i) {
            if (sh[i].type == E_SHT_SYMTAB_SHNDX && sh[i].link == symtab_idx) {
                shndx_tab = view_sub(file, sh[i].offset, sh[i].size);
                break;
            }
        }
        const u64 sym_ent = is64 ? 24u : 16u;
        const u32 nsyms = symtab.p ? (u32)(symtab.n / sym_ent) : 0;
        if (nsyms > (1u << 20)) {
            free(sh); free(orig_to_inc);
            snprintf(err, err_cap, "ELF symbol table too large");
            return false;
        }
        if (nsyms > 0) {
            if (!vec_reserve(&out->syms, nsyms)) {
                free(sh); free(orig_to_inc);
                snprintf(err, err_cap, "out of memory");
                return false;
            }
            memset(out->syms.data, 0, (size_t)nsyms * sizeof(ObjSym));
            out->syms.count = nsyms;
            for (u32 i = 0; i < nsyms; ++i) {
                ObjSym& s = out->syms.data[i];
                s.sec_idx = NONE;
                s.got_off = NONE;
                const View r = view_sub(symtab, (u64)i * sym_ent, sym_ent);
                if (!r.p) continue;
                u32 st_name = 0, st_shndx = 0;
                u8 st_info = 0;
                if (is64) {
                    st_name = rd_u32(r, 0);
                    st_info = rd_u8(r, 4);
                    st_shndx = rd_u16(r, 6);
                    s.value = rd_u64(r, 8);
                    s.size = rd_u64(r, 16);
                } else {
                    st_name = rd_u32(r, 0);
                    s.value = rd_u32(r, 4);
                    s.size = rd_u32(r, 8);
                    st_info = rd_u8(r, 12);
                    st_shndx = rd_u16(r, 14);
                }
                if (st_shndx == E_SHN_XINDEX && shndx_tab.p)
                    st_shndx = rd_u32(shndx_tab, (u64)i * 4);
                const char* nm = view_str(strtab, st_name, 4096);
                if (nm) strncpy_s(s.name, nm, _TRUNCATE);
                const u8 bind = st_info >> 4;
                const u8 type = st_info & 0xFu;
                s.is_external = (bind != E_STB_LOCAL);
                s.is_func = (type == E_STT_FUNC);
                if (st_shndx == E_SHN_ABS) {
                    s.is_abs = true;
                    s.is_defined = true;
                } else if (st_shndx == E_SHN_COMMON) {
                    s.is_common = true;
                    s.is_defined = true;
                } else if (st_shndx != E_SHN_UNDEF && st_shndx < shnum) {
                    const u32 inc = orig_to_inc[st_shndx];
                    if (inc != NONE) {
                        s.sec_idx = inc;
                        s.is_defined = true;
                        if (out->secs.data[inc].is_code && s.is_external) s.is_func = true;
                    }
                }
            }
        }
    }

    // Read SHT_RELA / SHT_REL sections targeting included sections
    for (u32 i = 1; i < shnum; ++i) {
        if (sh[i].type != E_SHT_RELA && sh[i].type != E_SHT_REL) continue;
        if (sh[i].info >= shnum || orig_to_inc[sh[i].info] == NONE) continue;
        if (symtab_idx && sh[i].link != symtab_idx) continue;

        const bool rela = (sh[i].type == E_SHT_RELA);
        const u64 ent = is64 ? (rela ? 24u : 16u) : (rela ? 12u : 8u);
        const View tab = view_sub(file, sh[i].offset, sh[i].size);
        if (!tab.p) {
            free(sh); free(orig_to_inc);
            snprintf(err, err_cap, "ELF relocation section out of bounds");
            return false;
        }
        const u64 n = tab.n / ent;
        if (n > (1u << 20)) {
            free(sh); free(orig_to_inc);
            snprintf(err, err_cap, "ELF relocation count out of bounds");
            return false;
        }
        const u32 target_inc = orig_to_inc[sh[i].info];
        for (u64 k = 0; k < n; ++k) {
            const View r = view_sub(tab, k * ent, ent);
            if (!r.p) break;
            ObjReloc* rel = vec_push(&out->relocs);
            if (!rel) { free(sh); free(orig_to_inc); snprintf(err, err_cap, "out of memory"); return false; }
            rel->sec_idx = target_inc;
            rel->has_addend = rela;
            rel->is_elf = true;
            if (is64) {
                rel->sec_off = (u32)rd_u64(r, 0);
                const u64 info = rd_u64(r, 8);
                rel->sym_idx = (u32)(info >> 32);
                rel->type = (u32)(info & 0xFFFFFFFFu);
                rel->addend = rela ? (i64)rd_u64(r, 16) : 0;
            } else {
                rel->sec_off = rd_u32(r, 0);
                const u32 info = rd_u32(r, 4);
                rel->sym_idx = info >> 8;
                rel->type = info & 0xFFu;
                rel->addend = rela ? (i32)rd_u32(r, 8) : 0;
            }
        }
    }

    free(sh);
    free(orig_to_inc);
    return true;
}

// ---- Mini-linker & placement ------------------------------------------------------------------------

bool sym_name_matches(const char* sym_name, const char* want, bool allow_x86_undec) {
    if (!sym_name || !sym_name[0] || !want || !want[0]) return false;
    if (!strcmp(sym_name, want)) return true;
    if (allow_x86_undec) {
        char undec[256];
        undecorate_x86_sym(sym_name, undec, sizeof(undec));
        if (undec[0] && !strcmp(undec, want)) return true;
    }
    return false;
}

// Resolves an undefined external symbol name from the compiled object against preamble symbols & binary.
bool resolve_obj_external_sym(const Program* prog, const Analysis* a, Database* db,
                              const Vec<PreambleSym>* pre_syms, const char* raw_name,
                              bool is64, Rva* out_rva) {
    *out_rva = RVA_NONE;
    if (!raw_name || !raw_name[0]) return false;
    const Image* img = &prog->img;
    const bool allow_x86 = !is64;

    // 1. Special MSVC linker symbol __ImageBase (used by x64 jump tables with ADDR32NB)
    if (!strcmp(raw_name, "__ImageBase") || (!is64 && !strcmp(raw_name, "___ImageBase"))) {
        *out_rva = 0;
        return true;
    }

    // 2. Preamble symbol map (exact, then x86 undecorated)
    for (u32 i = 0; i < pre_syms->count; ++i) {
        if (sym_name_matches(raw_name, pre_syms->data[i].name, allow_x86)) {
            *out_rva = pre_syms->data[i].rva;
            return true;
        }
    }

    // 3. Direct __imp_<name> / __imp__<name>@N import slot reference
    if (!strncmp(raw_name, "__imp_", 6)) {
        const char* after = raw_name + 6;
        char undec[256] = {};
        if (allow_x86) undecorate_x86_sym(after, undec, sizeof(undec));
        for (u32 i = 0; i < img->import_count; ++i) {
            const Import& im = img->imports[i];
            const char* disp = import_display_name(&im);
            if ((disp && (!strcmp(disp, after) || (undec[0] && !strcmp(disp, undec)))) ||
                (im.name && (!strcmp(im.name, after) || (undec[0] && !strcmp(im.name, undec))))) {
                *out_rva = im.iat;
                return true;
            }
        }
    }

    // 4. Fallback: check binary's own symbols / functions (e.g. compiler-generated memcpy/memset/chkstk)
    char undec[256] = {};
    const char* candidates[2] = { raw_name, nullptr };
    u32 ncand = 1;
    if (allow_x86) {
        undecorate_x86_sym(raw_name, undec, sizeof(undec));
        if (undec[0] && strcmp(undec, raw_name) != 0) candidates[ncand++] = undec;
    }

    for (u32 ci = 0; ci < ncand; ++ci) {
        const char* nm = candidates[ci];
        if (const Symbol* s = program_symbol_named(prog, nm)) {
            // Do not bind a direct call to an IAT data slot (only executable targets or data globals)
            if (s->kind != SYM_IMPORT) {
                *out_rva = s->rva;
                return true;
            }
        }
        for (u32 f = 0; f < a->func_count; ++f) {
            if (a->funcs[f].name && !strcmp(a->funcs[f].name, nm)) {
                *out_rva = a->funcs[f].start;
                return true;
            }
        }
        if (db) {
            const Vec<UserRec>& t = db->tables[UT_NAME];
            for (u32 i = 0; i < t.count; ++i) {
                const char* un = db_str(db, t.data[i].v0);
                if (un && !strcmp(un, nm)) {
                    *out_rva = t.data[i].rva;
                    return true;
                }
            }
        }
    }

    return false;
}

bool is_elf_x64_got_reloc(u32 type) {
    return type == 9 || type == 41 || type == 42;
}

bool link_and_place(const Program* prog, const Analysis* a, Database* db, u32 func_idx,
                    const char* target_func_name, const char* orig_func_name,
                    const Vec<PreambleSym>* pre_syms, ParsedObj* obj,
                    const GrowCursor* grow, const RecompileOpts* opts, RecompileResult* out) {
    const Image* img = &prog->img;
    const bool is64 = img->arch == ARCH_X64;
    const bool is_pe = img->format == FMT_PE;
    const Rva func_rva = a->funcs[func_idx].start;
    const u32 orig_span = recompile_func_span(a, func_idx);
    out->func_rva = func_rva;
    out->orig_func_size = orig_span;

    if (obj->secs.count == 0) {
        snprintf(out->err, sizeof(out->err), "compiled object contains no code or data sections");
        return false;
    }

    // 1. Locate the entry function symbol & its section
    u32 entry_sec = NONE;
    u32 entry_off = 0;
    const bool allow_x86 = !is64;

    auto find_entry_by_name = [&](const char* want) -> bool {
        if (!want || !want[0]) return false;
        for (u32 i = 0; i < obj->syms.count; ++i) {
            const ObjSym& s = obj->syms.data[i];
            if (!s.is_defined || s.sec_idx == NONE) continue;
            if (!obj->secs.data[s.sec_idx].is_code) continue;
            if (sym_name_matches(s.name, want, allow_x86)) {
                entry_sec = s.sec_idx;
                entry_off = (u32)s.value;
                return true;
            }
        }
        return false;
    };

    if (!find_entry_by_name(target_func_name) && !find_entry_by_name(orig_func_name)) {
        // Fallback: first external function symbol in a code section
        for (u32 i = 0; i < obj->syms.count; ++i) {
            const ObjSym& s = obj->syms.data[i];
            if (s.is_defined && s.sec_idx != NONE && obj->secs.data[s.sec_idx].is_code &&
                s.is_external && s.name[0] && s.name[0] != '.') {
                entry_sec = s.sec_idx;
                entry_off = (u32)s.value;
                break;
            }
        }
        // Final fallback: offset 0 of first code section
        if (entry_sec == NONE) {
            for (u32 i = 0; i < obj->secs.count; ++i) {
                if (obj->secs.data[i].is_code) { entry_sec = i; entry_off = 0; break; }
            }
        }
    }
    if (entry_sec == NONE || entry_off >= obj->secs.data[entry_sec].size) {
        snprintf(out->err, sizeof(out->err), "could not locate compiled function entry in object file");
        return false;
    }

    // 2. Resolve every symbol referenced by any active relocation and detect needed GOT slots
    bool has_got_slots = false;
    for (u32 i = 0; i < obj->relocs.count; ++i) {
        const ObjReloc& r = obj->relocs.data[i];
        if (r.type == 0) continue;
        if (r.sym_idx >= obj->syms.count) {
            snprintf(out->err, sizeof(out->err), "relocation references out-of-range symbol index %u", r.sym_idx);
            return false;
        }
        ObjSym& s = obj->syms.data[r.sym_idx];
        if (!s.is_defined && !s.ext_resolved) {
            Rva ext_rva = RVA_NONE;
            if (!resolve_obj_external_sym(prog, a, db, pre_syms, s.name, is64, &ext_rva)) {
                snprintf(out->err, sizeof(out->err), "unresolved external symbol '%s' referenced by compiled code",
                         s.name[0] ? s.name : "<unnamed>");
                return false;
            }
            s.ext_resolved = true;
            s.ext_rva = ext_rva;
        }
        if (r.is_elf && is64 && is_elf_x64_got_reloc(r.type)) {
            s.got_off = 0;  // mark as needing a GOT slot
            has_got_slots = true;
        }
    }

    // 3. Lay out two parts. The R-X part: entry_sec FIRST (offset 0), other code, read-only data, GOT slots (filled
    //    here, never written at run time). The writable part (initialized data, BSS, COMMON) goes on its own pages
    //    in `.pgdata`, so code never needs a writable section (DESIGN.md §6.7).
    auto sec_rw = [](const ObjSec& s) { return s.is_write && !s.is_code; };
    Vec<u32> order = {};
    vec_push(&order, entry_sec);
    for (u32 i = 0; i < obj->secs.count; ++i)
        if (i != entry_sec && obj->secs.data[i].is_code) vec_push(&order, i);
    for (u32 i = 0; i < obj->secs.count; ++i)
        if (i != entry_sec && !obj->secs.data[i].is_code && !obj->secs.data[i].is_write) vec_push(&order, i);
    for (u32 i = 0; i < obj->secs.count; ++i)
        if (i != entry_sec && sec_rw(obj->secs.data[i]) && !obj->secs.data[i].is_bss) vec_push(&order, i);
    for (u32 i = 0; i < obj->secs.count; ++i)
        if (i != entry_sec && sec_rw(obj->secs.data[i]) && obj->secs.data[i].is_bss) vec_push(&order, i);

    u64 rx_cur = 0, rw_cur = 0;
    for (u32 oi = 0; oi < order.count; ++oi) {
        ObjSec& s = obj->secs.data[order.data[oi]];
        u64* cur = sec_rw(s) ? &rw_cur : &rx_cur;
        const u32 al = oi == 0 ? 1u : (s.align ? s.align : 1u);
        const u64 aligned = (*cur + al - 1) & ~(u64)(al - 1);
        if (aligned + s.size > (64 * MiB)) {
            vec_free(&order);
            snprintf(out->err, sizeof(out->err), "linked function exceeds 64 MiB limit");
            return false;
        }
        s.blob_off = (u32)aligned;
        *cur = aligned + s.size;
    }
    vec_free(&order);

    // Lay out COMMON symbols (zero-initialized RW data)
    for (u32 i = 0; i < obj->syms.count; ++i) {
        ObjSym& s = obj->syms.data[i];
        if (!s.is_common) continue;
        const u32 al = obj->is_elf ? clamp_pow2_align(s.value) : 16u;
        const u64 sz = s.size ? s.size : 1;
        rw_cur = (rw_cur + al - 1) & ~(u64)(al - 1);
        if (rw_cur + sz > (64 * MiB)) {
            snprintf(out->err, sizeof(out->err), "linked function COMMON area exceeds limit");
            return false;
        }
        s.common_off = (u32)rw_cur;
        rw_cur += sz;
    }

    // Lay out synthetic GOT slots (only when ELF x64 emitted GOTPCREL* relocations)
    if (has_got_slots) {
        rx_cur = (rx_cur + 7) & ~7ull;
        for (u32 i = 0; i < obj->syms.count; ++i) {
            ObjSym& s = obj->syms.data[i];
            if (s.got_off == 0) {
                s.got_off = (u32)rx_cur;
                rx_cur += 8;
            }
        }
    }

    const u32 rx_size = (u32)rx_cur;
    const u32 rw_size = (u32)rw_cur;
    if (rx_size == 0) {
        snprintf(out->err, sizeof(out->err), "compiled function produced 0 bytes");
        return false;
    }

    // 4. Decide in-place vs .pgpatch growth + trampoline; writable data always goes to .pgdata.
    const bool prefer_in_place = opts ? opts->prefer_in_place : true;
    const bool can_in_place = prefer_in_place && rx_size <= orig_span && entry_off == 0;
    const bool can_grow = grow && grow->base != RVA_NONE;

    if (!can_grow && (!can_in_place || rw_size)) {
        if (rw_size)
            snprintf(out->err, sizeof(out->err),
                     "compiled function defines %u bytes of writable data (statics / globals), which need a new "
                     ".pgdata section, and binary growth is unavailable", rw_size);
        else if (rx_size > orig_span)
            snprintf(out->err, sizeof(out->err),
                     "compiled function (%u bytes) exceeds original function size (%u bytes) and binary growth is unavailable",
                     rx_size, orig_span);
        else
            snprintf(out->err, sizeof(out->err),
                     "compiled function (%u bytes) requires .pgpatch placement and binary growth is unavailable",
                     rx_size);
        return false;
    }
    GrowPlace place = {};
    if (can_grow && (!can_in_place || rw_size) && !grow_place(grow, can_in_place ? 0u : rx_size, rw_size, &place)) {
        snprintf(out->err, sizeof(out->err), "the patch area is full");
        return false;
    }
    const Rva data_rva = rw_size ? grow->base + place.rw_off : RVA_NONE;

    Rva alloc_rva = RVA_NONE;
    u32 final_code_size = rx_size;

    if (can_in_place) {
        out->grew = false;
        alloc_rva = func_rva;
        final_code_size = orig_span;
    } else {
        const Rva grow_alloc_rva = grow->base + place.rx_off;
        const Rva tramp_target = grow_alloc_rva + entry_off;
        const i64 rel5 = (i64)tramp_target - (i64)(func_rva + 5);
        const bool need_far_x64 = is64 && (rel5 < INT32_MIN || rel5 > INT32_MAX);
        const u32 tramp_min = need_far_x64 ? 14u : 5u;

        if (orig_span < tramp_min) {
            snprintf(out->err, sizeof(out->err),
                     "original function is too small (%u bytes; need at least %u bytes for trampoline)",
                     orig_span, tramp_min);
            return false;
        }

        // Decode original instructions at func_rva up to >= tramp_min so no half-instruction remains
        u32 tramp_len = 0;
        while (tramp_len < tramp_min && tramp_len < orig_span) {
            const Rva r = func_rva + tramp_len;
            const u32 avail = r < img->mem_size ? (img->mem_size - r < 15 ? img->mem_size - r : 15) : 0;
            Insn ins = {};
            const u32 l = avail ? x86_decode(img->arch, img->mem + r, avail, img->base, r, &ins) : 0;
            tramp_len += l ? l : 1;
        }
        if (tramp_len < tramp_min) tramp_len = tramp_min;
        if (tramp_len > orig_span) tramp_len = orig_span;

        if (!vec_reserve(&out->tramp_bytes, tramp_len)) {
            snprintf(out->err, sizeof(out->err), "out of memory");
            return false;
        }
        out->tramp_bytes.count = tramp_len;
        if (!need_far_x64) {
            out->tramp_bytes.data[0] = 0xE9;
            const i32 disp = (i32)rel5;
            memcpy(out->tramp_bytes.data + 1, &disp, 4);
        } else {
            static const u8 JMP_RIP0[6] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
            memcpy(out->tramp_bytes.data, JMP_RIP0, 6);
            const u64 abs_va = img->base + tramp_target;
            memcpy(out->tramp_bytes.data + 6, &abs_va, 8);
            if (is_pe) vec_push(&out->base_relocs, GrowReloc{ func_rva + 6, 8 });
        }
        if (tramp_len > tramp_min)
            nop_fill(out->tramp_bytes.data + tramp_min, tramp_len - tramp_min);

        out->grew = true;
        alloc_rva = grow_alloc_rva;
        final_code_size = rx_size;
    }

    out->alloc_rva = alloc_rva;
    out->data_rva = data_rva;

    // 5. Materialize the code and data buffers
    if (!vec_reserve(&out->code_bytes, final_code_size) || (rw_size && !vec_reserve(&out->data_bytes, rw_size))) {
        snprintf(out->err, sizeof(out->err), "out of memory");
        return false;
    }
    memset(out->code_bytes.data, 0, final_code_size);
    out->code_bytes.count = final_code_size;
    if (rw_size) {
        memset(out->data_bytes.data, 0, rw_size);
        out->data_bytes.count = rw_size;
    }

    auto sec_buf = [&](const ObjSec& s) { return sec_rw(s) ? out->data_bytes.data : out->code_bytes.data; };
    auto sec_rva = [&](const ObjSec& s) { return (sec_rw(s) ? data_rva : alloc_rva) + s.blob_off; };
    for (u32 i = 0; i < obj->secs.count; ++i) {
        const ObjSec& s = obj->secs.data[i];
        if (s.raw_data && s.raw_size > 0)
            memcpy(sec_buf(s) + s.blob_off, s.raw_data, s.raw_size);
    }
    if (can_in_place && final_code_size > rx_size)
        nop_fill(out->code_bytes.data + rx_size, final_code_size - rx_size);

    // Helper: compute final VA of symbol `si`
    auto sym_va_of = [&](const ObjSym& s, bool* is_abs_out) -> u64 {
        if (s.is_abs) {
            *is_abs_out = true;
            return s.value;
        }
        *is_abs_out = false;
        if (s.is_common) return img->base + data_rva + s.common_off;
        if (s.is_defined && s.sec_idx != NONE)
            return img->base + sec_rva(obj->secs.data[s.sec_idx]) + s.value;
        return img->base + s.ext_rva;
    };

    // Populate synthetic GOT slots if any
    if (has_got_slots) {
        for (u32 i = 0; i < obj->syms.count; ++i) {
            const ObjSym& s = obj->syms.data[i];
            if (s.got_off == NONE) continue;
            bool is_abs = false;
            const u64 sva = sym_va_of(s, &is_abs);
            memcpy(out->code_bytes.data + s.got_off, &sva, 8);
            if (is_pe && !is_abs)
                vec_push(&out->base_relocs, GrowReloc{ alloc_rva + s.got_off, 8 });
        }
    }

    // 6. Apply relocations & collect PE base_relocs
    for (u32 i = 0; i < obj->relocs.count; ++i) {
        const ObjReloc& r = obj->relocs.data[i];
        if (r.type == 0) continue;
        const ObjSec& sec = obj->secs.data[r.sec_idx];
        const ObjSym& sym = obj->syms.data[r.sym_idx];

        u32 width = 4;
        bool pc_rel = false;
        bool is_rva_nb = false;
        bool is_abs_ptr = false;
        bool is_got_pc = false;
        bool check_u32 = false;
        bool check_i32 = false;
        u64 pc_bias = 0;

        if (!r.is_elf) {
            // COFF relocations
            if (is64) {
                if (r.type == 1) { width = 8; is_abs_ptr = true; }                        // ADDR64
                else if (r.type == 2) { width = 4; is_abs_ptr = true; check_u32 = true; } // ADDR32
                else if (r.type == 3) { width = 4; is_rva_nb = true; }                    // ADDR32NB
                else if (r.type >= 4 && r.type <= 9) {                                    // REL32 .. REL32_5
                    width = 4; pc_rel = true; pc_bias = 4 + (r.type - 4); check_i32 = true;
                } else {
                    snprintf(out->err, sizeof(out->err), "unsupported COFF x64 relocation type %u", r.type);
                    return false;
                }
            } else {
                if (r.type == 6) { width = 4; is_abs_ptr = true; }                        // DIR32
                else if (r.type == 7) { width = 4; is_rva_nb = true; }                    // DIR32NB
                else if (r.type == 20) { width = 4; pc_rel = true; pc_bias = 4; }         // REL32
                else {
                    snprintf(out->err, sizeof(out->err), "unsupported COFF x86 relocation type %u", r.type);
                    return false;
                }
            }
        } else {
            // ELF relocations (used for ELF targets AND TinyCC PE targets)
            if (is64) {
                switch (r.type) {
                    case 1: width = 8; is_abs_ptr = true; break;                          // R_X86_64_64
                    case 2: case 4: width = 4; pc_rel = true; check_i32 = true; break;    // PC32 / PLT32
                    case 10: width = 4; is_abs_ptr = true; check_u32 = true; break;       // R_X86_64_32
                    case 11: width = 4; is_abs_ptr = true; check_i32 = true; break;       // R_X86_64_32S
                    case 24: width = 8; pc_rel = true; break;                             // R_X86_64_PC64
                    case 9: case 41: case 42:                                             // GOTPCREL / GOTPCRELX / REX_GOTPCRELX
                        width = 4; pc_rel = true; is_got_pc = true; check_i32 = true; break;
                    default:
                        snprintf(out->err, sizeof(out->err), "unsupported ELF x64 relocation type %u", r.type);
                        return false;
                }
            } else {
                switch (r.type) {
                    case 1: width = 4; is_abs_ptr = true; break;                          // R_386_32
                    case 2: case 4: width = 4; pc_rel = true; break;                      // R_386_PC32 / R_386_PLT32
                    default:
                        snprintf(out->err, sizeof(out->err), "unsupported ELF x86 relocation type %u", r.type);
                        return false;
                }
            }
        }

        if ((u64)r.sec_off + width > sec.size) {
            snprintf(out->err, sizeof(out->err), "relocation offset 0x%X (+%u) outside section '%s' (size 0x%X)",
                     r.sec_off, width, sec.name, sec.size);
            return false;
        }
        u8* const site = sec_buf(sec) + sec.blob_off + r.sec_off;
        const Rva P_rva = sec_rva(sec) + r.sec_off;
        const u64 P_va = img->base + P_rva;

        i64 A = r.addend;
        if (!r.has_addend) {
            if (width == 8) {
                memcpy(&A, site, 8);
            } else {
                i32 a32 = 0;
                memcpy(&a32, site, 4);
                A = a32;
            }
        }

        bool is_abs = false;
        u64 S_va = sym_va_of(sym, &is_abs);
        if (is_got_pc) {
            if (sym.got_off == NONE) {
                snprintf(out->err, sizeof(out->err), "internal error: missing GOT slot for '%s'", sym.name);
                return false;
            }
            S_va = img->base + alloc_rva + sym.got_off;
        }

        u64 val = S_va + (u64)A;
        if (pc_rel) val -= P_va + pc_bias;
        if (is_rva_nb) val -= img->base;

        if (check_u32 && val > 0xFFFFFFFFull) {
            snprintf(out->err, sizeof(out->err),
                     "32-bit absolute relocation overflow for '%s' (value 0x%llX)",
                     sym.name, (unsigned long long)val);
            return false;
        }
        if (check_i32 && ((i64)val < INT32_MIN || (i64)val > INT32_MAX)) {
            snprintf(out->err, sizeof(out->err),
                     "32-bit signed relocation overflow for '%s' (value 0x%llX)",
                     sym.name, (unsigned long long)val);
            return false;
        }

        memcpy(site, &val, width);
        if (is_abs_ptr && !is_abs && is_pe)
            vec_push(&out->base_relocs, GrowReloc{ P_rva, (u8)width });
    }

    return true;
}

// Checks whether a gap [lo, hi) between two blocks of the same function is pure alignment padding.
bool is_alignment_gap(const Analysis* a, Rva lo, Rva hi) {
    if (lo >= hi || hi - lo > 15) return false;
    const Image* img = &a->prog->img;
    if (hi > img->mem_size) return false;
    for (Rva r = lo; r < hi; ++r) {
        if (a->bytes[r] & (BF_FUNC_START | BF_DATA | BF_STRING | BF_XREF_TO)) return false;
    }
    Rva p = lo;
    while (p < hi) {
        const u8 b = img->mem[p];
        if (b == 0xCC || b == 0x90) { ++p; continue; }
        // Multi-byte NOP via Zydis
        Insn ins = {};
        const u32 avail = hi - p < 15 ? hi - p : 15;
        const u32 l = x86_decode(img->arch, img->mem + p, avail, img->base, p, &ins);
        if (!l || strncmp(x86_mnemonic_name(ins.mnemonic), "nop", 3) != 0) return false;
        p += l;
    }
    return true;
}

}  // namespace

// ---- public API -------------------------------------------------------------------------------------

const char* recompile_backend_name(u8 backend) {
    switch (backend) {
        case RECOMP_AUTO: return "auto";
        case RECOMP_CLANG: return "clang";
        case RECOMP_MSVC: return "msvc";
        case RECOMP_GCC: return "gcc";
        case RECOMP_TCC: return "tcc";
        default: return "unknown";
    }
}

void recompile_result_free(RecompileResult* r) {
    if (!r) return;
    vec_free(&r->code_bytes);
    vec_free(&r->tramp_bytes);
    vec_free(&r->data_bytes);
    vec_free(&r->base_relocs);
    *r = {};
}

void recompile_detect_summary(const char* custom_compiler, const char* search_dirs, char* buf, u32 cap) {
    if (!buf || !cap) return;
    buf[0] = 0;

    char parts[2048] = {};
    u32 pos = 0;
    auto add_part = [&](const char* fmt, ...) {
        if (pos + 4 >= sizeof(parts)) return;
        if (pos > 0) pos += (u32)snprintf(parts + pos, sizeof(parts) - pos, "; ");
        va_list ap;
        va_start(ap, fmt);
        const int n = vsnprintf(parts + pos, sizeof(parts) - pos, fmt, ap);
        va_end(ap);
        if (n > 0) pos += (u32)n < sizeof(parts) - pos ? (u32)n : (u32)(sizeof(parts) - pos - 1);
    };

    if (custom_compiler && custom_compiler[0]) {
        wchar_t wp[1024] = {}, found[1024] = {};
        wide_from_utf8(wp, ARRAY_COUNT(wp), custom_compiler);
        if (find_exe(search_dirs, wp, found, ARRAY_COUNT(found)))     // same rule as find_compiler
            add_part("custom (%s)", custom_compiler);
        else
            add_part("custom missing (%s)", custom_compiler);
    }

    wchar_t p[1024] = {};
    char u[1024] = {};
    if (find_llvm_exe(search_dirs, L"clang.exe", p, ARRAY_COUNT(p))) {
        utf8_from_wide(u, sizeof(u), p);
        add_part("clang (%s)", u);
    } else if (find_llvm_exe(search_dirs, L"clang-cl.exe", p, ARRAY_COUNT(p))) {
        utf8_from_wide(u, sizeof(u), p);
        add_part("clang-cl (%s)", u);
    }
    if (find_exe(search_dirs, L"gcc.exe", p, ARRAY_COUNT(p))) {
        utf8_from_wide(u, sizeof(u), p);
        add_part("gcc (%s)", u);
    }
    if (find_exe(search_dirs, L"cl.exe", p, ARRAY_COUNT(p))) {
        utf8_from_wide(u, sizeof(u), p);
        const Arch target = cl_target_arch(p);
        if (target != ARCH_NONE) add_part("msvc-cl %s (%s)", arch_name(target), u);
        else add_part("msvc-cl (%s)", u);
    }
    wchar_t p86[1024] = {};
    const bool vs64 = find_vs_cl(ARCH_X64, p, ARRAY_COUNT(p));
    const bool vs86 = find_vs_cl(ARCH_X86, p86, ARRAY_COUNT(p86));
    if (vs64 || vs86) {
        utf8_from_wide(u, sizeof(u), vs64 ? p : p86);
        add_part("Visual Studio msvc-cl %s (%s)", vs64 && vs86 ? "x86-64 + x86" : vs64 ? "x86-64" : "x86", u);
    }

    const bool tcc_pe64 = tcc_available(ARCH_X64, FMT_PE);
    const bool tcc_pe32 = tcc_available(ARCH_X86, FMT_PE);
    const bool tcc_elf64 = tcc_available(ARCH_X64, FMT_ELF);
    const bool tcc_elf32 = tcc_available(ARCH_X86, FMT_ELF);
    if (tcc_pe64 || tcc_pe32 || tcc_elf64 || tcc_elf32)
        add_part("TinyCC fallback ready");

    if (!parts[0]) snprintf(buf, cap, "no C compiler found");
    else snprintf(buf, cap, "%s", parts);
}

u32 recompile_func_span(const Analysis* a, u32 func_idx) {
    if (!a || !a->prog || func_idx >= a->func_count) return 0;
    const Image* img = &a->prog->img;
    const Func& fn = a->funcs[func_idx];
    const Rva start = fn.start;
    if (start >= img->mem_size) return 0;

    // Upper limit: end of segment containing `start`, clamped by next function's start
    Rva limit = img->mem_size;
    if (const Segment* seg = image_segment_at(img, start)) {
        const u64 seg_end = (u64)seg->rva + seg->vsize;
        if (seg_end < limit) limit = (Rva)seg_end;
    }
    if (func_idx + 1 < a->func_count && a->funcs[func_idx + 1].start > start &&
        a->funcs[func_idx + 1].start < limit) {
        limit = a->funcs[func_idx + 1].start;
    }

    Rva end = start;
    u32 idx = an_insn_lower_bound(a, start);
    while (idx < a->insn_count) {
        const Insn& ins = a->insns[idx];
        if (ins.rva >= limit) break;
        const u32 owner = (ins.block != NONE && ins.block < a->block_count)
                        ? a->blocks[ins.block].func : NONE;
        if (owner != func_idx) break;
        if (end > start && ins.rva > end) {
            if (!is_alignment_gap(a, end, ins.rva)) break;
        }
        const u64 ins_end = (u64)ins.rva + ins.len;
        if (ins_end > limit) break;
        end = (Rva)ins_end;
        ++idx;
    }

    return end > start ? end - start : 0;
}

bool recompile_prepare_source(const Analysis* a, Database* db, u32 func_idx, const char* decompiled_c,
                              Vec<char>* out_src) {
    if (!a || !out_src || func_idx >= a->func_count) return false;
    out_src->count = 0;

    if (decompiled_c) {
        // Skip leading blank lines
        const char* p = decompiled_c;
        while (*p) {
            const char* line_start = p;
            while (*p == ' ' || *p == '\t' || *p == '\r') ++p;
            if (*p == '\n') { ++p; continue; }
            p = line_start;
            break;
        }
        if (*p) {
            const u32 raw_len = (u32)strlen(p);
            if (!vec_reserve(out_src, raw_len + 2)) return false;
            u32 w = 0;
            for (u32 i = 0; i < raw_len; ++i) {
                if (p[i] == '\r' && i + 1 < raw_len && p[i + 1] == '\n') continue;
                out_src->data[w++] = p[i];
            }
            if (w > 0 && out_src->data[w - 1] != '\n') out_src->data[w++] = '\n';
            out_src->data[w] = 0;
            out_src->count = w;
            return true;
        }
    }

    // Synthesize a minimal valid stub when decompiled C is unavailable
    char nbuf[128] = {};
    const char* raw_name = db ? db_func_name(db, a, func_idx, nbuf, sizeof(nbuf))
                              : an_func_name(a, func_idx, nbuf, sizeof(nbuf));
    char clean[128] = {};
    u32 w = 0;
    if (raw_name) {
        for (const char* s = raw_name; *s && w + 1 < sizeof(clean); ++s) {
            const char c = *s;
            clean[w++] = ident_cont(c) ? c : '_';
        }
    }
    clean[w] = 0;
    if (!clean[0] || (clean[0] >= '0' && clean[0] <= '9')) {
        snprintf(clean, sizeof(clean), "sub_%llX",
                 (unsigned long long)(a->prog->img.base + a->funcs[func_idx].start));
    }

    char stub[320];
    const int n = snprintf(stub, sizeof(stub), "intptr_t %s(void) {\n    return 0;\n}\n", clean);
    if (n <= 0 || !vec_reserve(out_src, (u32)n + 1)) return false;
    memcpy(out_src->data, stub, (size_t)n + 1);
    out_src->count = (u32)n;
    return true;
}

// Everything the compile step needs, copied out of the program so it can run on another thread.
struct RecompileJob {
    u32 func_idx;
    Arch arch;
    Format format;
    RecompileOpts opts;         // custom_compiler / search_dirs are cleared: the path is resolved into `spec`
    char orig_func_name[128];
    ParsedSourceInfo src_info;
    Vec<PreambleSym> pre_syms;
    StrBuf full_src;
    u32 preamble_lines;
    CompilerSpec spec;
    Vec<u8> obj_bytes;
    bool compiled;
};

void recompile_job_free(RecompileJob* job) {
    if (!job) return;
    parsed_source_free(&job->src_info);
    vec_free(&job->pre_syms);
    sb_free(&job->full_src);
    vec_free(&job->obj_bytes);
    free(job);
}

RecompileJob* recompile_job_prepare(const Program* prog, const Analysis* a, Database* db, u32 func_idx,
                                    const char* edited_c, const RecompileOpts* opts, RecompileResult* out) {
    if (!out) return nullptr;
    *out = {};
    out->data_rva = RVA_NONE;
    if (!prog || !a || func_idx >= a->func_count) {
        snprintf(out->err, sizeof(out->err), "invalid program, analysis, or function index");
        return nullptr;
    }
    if (!edited_c || !edited_c[0]) {
        snprintf(out->err, sizeof(out->err), "C source is empty");
        return nullptr;
    }
    const Image* img = &prog->img;
    if ((img->format != FMT_PE && img->format != FMT_ELF) ||
        (img->arch != ARCH_X64 && img->arch != ARCH_X86)) {
        snprintf(out->err, sizeof(out->err), "C recompilation is only supported for PE and ELF x86/x64 binaries");
        return nullptr;
    }
    RecompileJob* job = (RecompileJob*)calloc(1, sizeof(RecompileJob));
    if (!job) {
        snprintf(out->err, sizeof(out->err), "out of memory");
        return nullptr;
    }
    job->func_idx = func_idx;
    job->arch = img->arch;
    job->format = img->format;
    if (opts) job->opts = *opts;
    else job->opts = RecompileOpts{};

    // 1. Scan edited_c and synthesize the full C translation unit with its preamble.
    const char* nm = db ? db_func_name(db, a, func_idx, job->orig_func_name, sizeof(job->orig_func_name))
                        : an_func_name(a, func_idx, job->orig_func_name, sizeof(job->orig_func_name));
    if (nm != job->orig_func_name) strncpy_s(job->orig_func_name, nm ? nm : "", _TRUNCATE);
    scan_edited_c(edited_c, job->orig_func_name, &job->src_info);
    if (!build_full_source(prog, a, db, func_idx, edited_c, &job->src_info, &job->pre_syms, &job->full_src,
                           &job->preamble_lines)) {
        snprintf(out->err, sizeof(out->err), "out of memory generating preamble");
        recompile_job_free(job);
        return nullptr;
    }

    // 2. Select the compiler backend.
    if (!find_compiler(job->opts.backend, job->opts.custom_compiler, job->opts.search_dirs, img->arch, img->format, &job->spec, out->err,
                       sizeof(out->err))) {
        recompile_job_free(job);
        return nullptr;
    }
    job->opts.custom_compiler = nullptr;
    job->opts.search_dirs = nullptr;
    strncpy_s(out->backend_used, job->spec.label, _TRUNCATE);
    return job;
}

bool recompile_job_compile(RecompileJob* job, RecompileResult* out) {
    if (!job || !out) return false;
    out->err[0] = 0;
    out->warn[0] = 0;
    if (job->spec.kind == CK_TCC) {
        char raw_err[2048] = {};
        job->compiled = tcc_compile_to_obj(job->arch, job->format, job->full_src.buf.data, &job->obj_bytes,
                                           raw_err, sizeof(raw_err));
        if (!job->compiled) {
            remap_diagnostics(raw_err, "<string>", job->preamble_lines, out->err, sizeof(out->err));
            if (!out->err[0]) snprintf(out->err, sizeof(out->err), "TinyCC compilation failed");
        }
    } else {
        job->compiled = compile_external(&job->spec, job->arch, job->format, job->opts.opt_level,
                                         job->full_src.buf.data, job->full_src.buf.count, job->preamble_lines,
                                         &job->obj_bytes, out->err, sizeof(out->err), out->warn, sizeof(out->warn));
    }
    return job->compiled;
}

bool recompile_job_link(RecompileJob* job, const Program* prog, const Analysis* a, Database* db, const GrowCursor* grow,
                        RecompileResult* out) {
    if (!job || !out || !job->compiled) return false;
    if (!prog || !a || job->func_idx >= a->func_count || prog->img.arch != job->arch ||
        prog->img.format != job->format) {
        snprintf(out->err, sizeof(out->err), "the program changed while compiling");
        return false;
    }
    // Parse the object (by magic: TinyCC emits ELF .o even for PE targets), then link it against the program.
    ParsedObj parsed = {};
    const Vec<u8>& ob = job->obj_bytes;
    const bool is_elf_obj = ob.count >= 4 && memcmp(ob.data, "\x7F" "ELF", 4) == 0;
    const bool parsed_ok = is_elf_obj
        ? parse_elf_obj(ob.data, ob.count, job->arch, &parsed, out->err, sizeof(out->err))
        : parse_coff_obj(ob.data, ob.count, job->arch, &parsed, out->err, sizeof(out->err));
    bool ok = false;
    if (parsed_ok) {
        ok = link_and_place(prog, a, db, job->func_idx, job->src_info.target_func, job->orig_func_name,
                            &job->pre_syms, &parsed, grow, &job->opts, out);
    }
    parsed_obj_free(&parsed);
    if (!ok) {
        vec_free(&out->code_bytes);
        vec_free(&out->tramp_bytes);
        vec_free(&out->data_bytes);
        vec_free(&out->base_relocs);
        out->ok = false;
        return false;
    }
    out->ok = true;
    return true;
}

bool recompile_function(const Program* prog, const Analysis* a, Database* db, u32 func_idx,
                        const char* edited_c, const GrowCursor* grow, const RecompileOpts* opts,
                        RecompileResult* out) {
    RecompileJob* job = recompile_job_prepare(prog, a, db, func_idx, edited_c, opts, out);
    if (!job) return false;
    const bool ok = recompile_job_compile(job, out) && recompile_job_link(job, prog, a, db, grow, out);
    recompile_job_free(job);
    return ok;
}
