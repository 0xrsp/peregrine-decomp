#pragma once
// Search over a program (DESIGN.md §6.14): byte patterns with wildcards / masks, text (ASCII / UTF-16LE,
// case-insensitive), regular expressions, scalars (operand values), instruction patterns, names and strings.
// Every search returns a flat array of hits sorted by address (names: by rank), capped by SearchOpts.max_hits;
// a capped search returns a cursor to continue with (paging for the CLI / MCP / GUI result tables).
#include "analysis/names.h"
#include "core/vec.h"

enum HitKind : u8 {
    HIT_BYTES, HIT_ASCII, HIT_UTF16, HIT_REGEX, HIT_STRING, HIT_SCALAR, HIT_INSN, HIT_NAME, HIT_KIND_COUNT
};

struct SearchHit {
    Rva rva;
    u32 len;            // bytes covered (instructions: total length; names: 0)
    u32 aux;            // HIT_SCALAR: operand index; HIT_STRING: string id; HIT_NAME: NameIndex entry
    u8 kind;            // HitKind
};

enum SearchScope : u8 { SCOPE_ALL, SCOPE_CODE /* executable segments */, SCOPE_DATA /* the others */ };

struct SearchOpts {
    Rva from = 0, to = RVA_NONE;    // address range [from, to)
    u32 cursor = 0;                 // SearchResult.next of the previous page (0 = from the start)
    u32 max_hits = 1000;
    u8 scope = SCOPE_ALL;
};

struct SearchResult {
    Vec<SearchHit> hits;
    u32 next;           // cursor for the next page, NONE (0xFFFFFFFF) when the search is complete
};

void search_result_free(SearchResult* r);
const char* hit_kind_name(u8 kind);

// ---- byte patterns (search/bytes.cpp) ----

constexpr u32 PATTERN_MAX = 256;

struct BytePattern {
    u8 value[PATTERN_MAX];          // already masked
    u8 mask[PATTERN_MAX];
    u32 len;
};

// Hex bytes ("48 8B 05", "488B05"), wildcards "??" / "?", nibbles "4?" / "?8", value&mask "40&F0",
// bits "b0100x1xx" (x = any), quoted text "\"abc\"". Spaces between tokens are optional for hex pairs.
bool pattern_compile(BytePattern* p, const char* text, char* err, u32 err_cap);
// Offsets >= start of matches in data[0..size), ascending; returns how many were written (<= max).
u32 pattern_scan(const BytePattern* p, const u8* data, u64 size, u64 start, u64* out, u32 max);
// Same, without the AVX2 path (reference for tests).
u32 pattern_scan_scalar(const BytePattern* p, const u8* data, u64 size, u64 start, u64* out, u32 max);
bool search_have_avx2();
void search_force_scalar(bool on);  // tests / benchmarks

bool search_bytes(const Program* p, const BytePattern* pat, const SearchOpts* o, SearchResult* r);

// ---- text (search/text.cpp) ----

enum TextEnc : u8 { TEXT_ASCII = 1, TEXT_UTF16 = 2, TEXT_BOTH = 3 };
enum TextFlags : u8 { TEXT_ICASE = 1 };

// `text` is UTF-8. ASCII search matches its UTF-8 bytes; UTF-16 search matches UTF-16LE code units. Case folding
// covers ASCII letters.
bool text_pattern(BytePattern* p, const char* text, u8 enc /* TEXT_ASCII or TEXT_UTF16 */, u8 flags, char* err,
                  u32 err_cap);
bool search_text(const Program* p, const char* text, u8 enc, u8 flags, const SearchOpts* o, SearchResult* r,
                 char* err, u32 err_cap);

// ---- regular expressions (search/regex.cpp) ----
// Thompson NFA run as a Pike VM: linear in input size, no backtracking. Byte-oriented (UTF-8 passes through
// as bytes). Syntax: literals, escapes (\d \w \s \D \W \S \b \B \xHH \n \r \t \0 and escaped metachars),
// classes [a-z_] [^...], '.', '*' '+' '?' (+ lazy '*?' '+?' '??'), {m} {m,} {m,n}, '|', groups (...) (?:...),
// anchors '^' '$' (start / end of the subject: one string, or one search range). '.' matches any byte but '\n'.

enum RegexFlags : u8 { RE_ICASE = 1 };

struct ReInst {
    u8 op;
    u8 c;
    u16 cls;            // class id
    u32 x, y;           // jump targets
};

struct Regex {
    Vec<ReInst> prog;
    Vec<u8> classes;    // 32-byte bitmaps
    u8 first[32];       // bytes that can start a match (valid when !nullable)
    BytePattern prefix; // literal / case-folded prefix for AVX2 prefiltering (len == 0 when none)
    i16 single_first;   // >= 0 when `first` has a single byte set, -1 otherwise
    bool nullable;      // can match the empty string (no first-byte skipping)
};

struct RegexScratch {
    Vec<u32> a, b;      // thread lists: pc, start pairs
    Vec<u32> mark;      // per-pc generation
    Vec<u32> stack;
    u32 gen;
};

bool regex_compile(Regex* re, const char* pattern, u8 flags, char* err, u32 err_cap);
void regex_free(Regex* re);
void regex_scratch_free(RegexScratch* s);
// Leftmost-first match starting at or after `start`. Returns false when there is none.
bool regex_search(const Regex* re, RegexScratch* s, const u8* data, u64 size, u64 start, u64* mbeg, u64* mend);
// Whole-subject convenience: is there a match anywhere in `text`?
bool regex_find(const Regex* re, RegexScratch* s, const char* text, u64 len);

// Regex over the image bytes (non-empty matches, non-overlapping).
bool search_regex(const Program* p, const Regex* re, const SearchOpts* o, SearchResult* r);

// ---- analysis strings (search/text.cpp) ----

enum StrMatch : u8 { STRM_SUBSTR, STRM_REGEX };
// Matches the decoded text of every analysis string (UTF-16 decoded to UTF-8); hits carry the string id.
bool search_strings(const Analysis* a, const char* query, u8 mode, u8 flags /* TEXT_ICASE / RE_ICASE */,
                    const SearchOpts* o, SearchResult* r, char* err, u32 err_cap);

// ---- instructions (search/insn.cpp) ----

enum ScalarWhat : u8 {
    SCALAR_IMM = 1,     // immediate operands
    SCALAR_DISP = 2,    // memory displacements (not rip-relative)
    SCALAR_ADDR = 4,    // branch targets and rip-relative / absolute memory addresses (VAs)
    SCALAR_ALL = 7,
};

struct ScalarQuery {
    u64 lo, hi;         // inclusive range; lo == hi for "equal"
    bool is_signed;     // compare as signed (lo / hi are i64 bit patterns)
    u8 what = SCALAR_IMM | SCALAR_DISP;
};

// Decodes every analysed instruction in range and reports operands whose value is in [lo, hi].
// Immediates match by their operand-size value or its sign extension (`or eax, -1` matches 0xFFFFFFFF).
bool search_scalar(const Analysis* a, const ScalarQuery* q, const SearchOpts* o, SearchResult* r);

// Instruction text patterns, matched case-insensitively against the Intel-syntax text (rip-relative memory
// printed as [rip+0x..], memory sizes always printed, branch targets as names when known). Tokens: words, and , [ ] + - : { } ( ).
//   ?        one operand unit: a word or a whole [...] group (with its "size ptr" prefix)
//   *        any run of tokens (also empty); "call *" = any call
//   j* cmov? glob inside a word (* = any chars, ? = one char)
// "<size> ptr" is ignored unless the pattern spells it. Several instructions in sequence: separate with ';'.
constexpr u32 INSN_PAT_MAX_TOKENS = 64;
constexpr u32 INSN_PAT_MAX_SEQ = 8;

struct InsnPattern {
    char text[512];                     // lowercase pattern, tokens point into it
    u16 tok_off[INSN_PAT_MAX_TOKENS];
    u8 tok_len[INSN_PAT_MAX_TOKENS];
    u8 seq_first[INSN_PAT_MAX_SEQ];     // first token of each instruction
    u8 seq_count[INSN_PAT_MAX_SEQ];
    u8 seq_len;                         // instructions in the sequence
    bool want_ptr;                      // pattern mentions "ptr": keep size prefixes
};

bool insn_pattern_compile(InsnPattern* p, const char* text, char* err, u32 err_cap);
// Matches instruction `idx` of the pattern's sequence against one formatted instruction.
bool insn_pattern_match(const InsnPattern* p, u32 idx, const char* insn_text);
bool search_insn_pattern(const Analysis* a, const InsnPattern* pat, const SearchOpts* o, SearchResult* r);

// ---- names (analysis/names.h) ----

// Ranked name matches (NameIndex built by names_build); cursor = rank offset.
bool search_names(NameIndex* x, const char* query, const SearchOpts* o, SearchResult* r);
