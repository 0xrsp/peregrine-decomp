#pragma once
// C lexer + preprocessor subset for headers (internal to types/): object / function-like macros with # and ##,
// #if / #ifdef / #elif / #else on known macros (defined, __has_include), #include within the given directories,
// #pragma pack / once / push_macro, line markers of `clang -E` output. Produces one token array for the parser
// plus the #pragma pack changes by token position.
#include "types/internal.h"
#include "core/arena.h"

enum TokKind : u8 {
    TOK_EOF, TOK_IDENT, TOK_NUMBER, TOK_CHAR, TOK_STRING, TOK_PUNCT,
    TOK_NEWLINE,            // only inside the preprocessor
    TOK_END_MACRO,          // end of a macro expansion: re-enables macro `line`
    TOK_END_ARG,            // end of an argument / #if line being expanded in isolation
    TOK_PLACEMARKER,        // empty argument next to ##
};

enum TokFlags : u8 { TOKF_BOL = 1, TOKF_SPACE = 2, TOKF_NOEXPAND = 4 };

// Multi-character punctuators; single characters use their character code.
enum Punct : u16 {
    P_ARROW = 256, P_INC, P_DEC, P_SHL, P_SHR, P_LE, P_GE, P_EQ, P_NE, P_ANDAND, P_OROR, P_ELLIPSIS, P_HASHHASH,
    P_SCOPE, P_ASSIGN_OP /* += -= *= ... */,
};

enum Kw : u16 {
    KW_NONE,
    KW_TYPEDEF, KW_EXTERN, KW_STATIC, KW_AUTO, KW_REGISTER, KW_INLINE, KW_THREAD_LOCAL,
    KW_CONST, KW_VOLATILE, KW_RESTRICT, KW_UNALIGNED, KW_IGNORED_QUAL, KW_PTR32, KW_PTR64, KW_ATOMIC,
    KW_VOID, KW_CHAR, KW_SHORT, KW_INT, KW_LONG, KW_FLOAT, KW_DOUBLE, KW_SIGNED, KW_UNSIGNED, KW_BOOL,
    KW_WCHAR, KW_CHAR8, KW_CHAR16, KW_CHAR32, KW_INT8, KW_INT16, KW_INT32, KW_INT64, KW_INT128, KW_FLOAT128, KW_FLOAT16, KW_BF16,
    KW_COMPLEX, KW_VA_LIST,
    KW_STRUCT, KW_UNION, KW_ENUM,
    KW_DECLSPEC, KW_ATTRIBUTE, KW_CDECL, KW_STDCALL, KW_FASTCALL, KW_THISCALL, KW_VECTORCALL, KW_CLRCALL,
    KW_NORETURN, KW_ALIGNAS, KW_ALIGNOF, KW_SIZEOF, KW_STATIC_ASSERT, KW_EXTENSION, KW_ASM, KW_TYPEOF,
    KW_PRAGMA, KW_PRAGMA_OP, KW_BASED,
    KW_COUNT
};

struct PpTok {                // 24 B
    const char* p;
    u32 len;
    u8 kind;                // TokKind
    u8 flags;               // TokFlags
    u16 id;                 // TOK_PUNCT: char or Punct; TOK_IDENT: Kw
    u32 file;               // index into PP.files
    u32 line;               // TOK_END_MACRO: macro index
};

struct PackMark {           // from token `at` on, #pragma pack is `pack` (bytes, 0 = default)
    u32 at;
    u32 pack;
};

struct PpMacro {
    const char* name;
    u32 name_len;
    u32 body_first, body_count;     // into PP.mtoks
    u32 params_first, param_count;  // into PP.mtoks (identifier tokens)
    u32 file, line;
    u8 func, variadic, disabled, dead, builtin;
};

struct PPFile {
    const char* path;
    u8 once;
};

struct PPSrc {
    const char* p;
    const char* end;
    u32 file;               // diagnostic filename (index into PP.files, updated by #line)
    u32 real_file;          // real filesystem path (index into PP.files, never changed by #line)
    u32 line;
    u32 cond_base;          // cond stack depth when the file was entered
    bool bol;
};

struct PPCond {
    u8 taken;               // a branch of this #if group was taken
    u8 in_else;
};

struct PP {
    Arena arena;            // file texts, pasted / stringized token text
    Abi abi;
    u32 flags;              // ParseFlags
    bool expand;            // macro-expand code (off for PARSE_PREPROCESSED)
    const char* const* include_dirs;
    u32 include_dir_count;
    ParseResult* res;
    Vec<PPFile> files;
    Vec<PPSrc> srcs;
    Vec<PPCond> conds;
    Vec<PpMacro> macros;
    Vec<PpTok> mtoks;         // macro bodies and parameter names
    HIdx macro_index;       // name hash -> macro index (latest definition)
    Vec<PpTok> pend;          // pushed-back tokens, read from the end
    Vec<u32> pack_stack;    // #pragma pack(push) values
    Vec<u32> macro_saves;   // #pragma push_macro: macro index + 1 (0 = undefined), name in save_names
    Vec<PpTok> save_names;
    u32 pack;
    u32 out_count;          // tokens emitted so far (for PackMark positions)
    u32 expand_depth;       // recursive macro expansion depth
    u64 expanded;           // tokens produced by macro expansion (budget against exponential macros)
    Vec<PackMark>* packs;
};

bool pp_init(PP* pp, Abi abi, const ParseOptions* opts, ParseResult* res);
void pp_free(PP* pp);
bool pp_push_text(PP* pp, const char* text, u32 len, const char* name);     // copies the text
bool pp_push_file(PP* pp, const char* path);
// Runs the preprocessor to the end: all tokens (ending with TOK_EOF) and #pragma pack changes.
void pp_run(PP* pp, Vec<PpTok>* out, Vec<PackMark>* packs);
// Fully macro-expands a token list in isolation (for #define constants after the parse).
void pp_expand_list(PP* pp, const PpTok* toks, u32 n, Vec<PpTok>* out);
inline const PpTok* pp_macro_body(const PP* pp, const PpMacro* m) { return pp->mtoks.data + m->body_first; }
const char* pp_file_name(const PP* pp, u32 file);

// Diagnostics shared by the preprocessor and the parser.
void tt_diag(ParseResult* res, bool error, const char* file, u32 line, const char* fmt, ...);

// parse.cpp: integer constant expression of a #if line (identifiers are 0). False on a malformed expression.
bool tt_eval_pp(const PpTok* toks, u32 n, Abi abi, i64* out);
// Keyword id of an identifier (KW_NONE if it isn't one).
u16 tt_keyword(const char* s, u32 len);
