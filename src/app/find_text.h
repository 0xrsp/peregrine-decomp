#pragma once
// Matching for the listing's find bar (find.h, find_ui.cpp): free text against lines as they are shown. No ImGui in
// here (the tests compile it).
//
// Lines and queries are compared in a canonical form: whitespace only counts between two word characters (and any run
// of it as one space), so "mov rax,[rcx+8]" finds "mov     rax, [rcx+8]" whatever the column padding. Case is ignored
// unless asked for. "0x140001000" also finds the address column's "140001000". A query that reads as hex bytes
// ("48 8B ?? C4", "488BC4") also matches the bytes themselves: past the ones a line shows and across instructions.
#include "core/types.h"

constexpr u32 FIND_QUERY_MAX = 256;
constexpr u32 FIND_BLOOM_WORDS = 64;                // 512 bytes = 4096 bits per bloom block
constexpr u32 FIND_BLOOM_BITS = FIND_BLOOM_WORDS * 64;
constexpr u32 FIND_BLOOM_MAX_PROBES = 16;

struct FindQuery {
    char pat[2][FIND_QUERY_MAX];        // canonical: the text; a hex number without its 0x prefix and leading zeros
    u32 len[2];                         // 0 = none
    u8 bytes[FIND_QUERY_MAX / 2];       // raw bytes
    u8 mask[FIND_QUERY_MAX / 2];        // 0xFF, or 0 for ??
    u32 byte_count;                     // 0 = not a byte pattern
    bool match_case;
    // Precompiled raw-text SIMD anchor (a mandatory contiguous word run, or rarest non-space byte).
    u8 anchor_val[FIND_QUERY_MAX];
    u8 anchor_mask[FIND_QUERY_MAX];
    u32 anchor_len;
    u32 a0, a1;                         // two rarest anchor byte offsets
    bool pure_word;                     // anchor match inside a line is sufficient (no spaces/punct around it)
    // Precompiled trigram Bloom bit positions (lowercased canonical trigrams; 0 when query < 3 chars).
    u16 bloom_bits[FIND_BLOOM_MAX_PROBES * 2];
    u8 bloom_count;
};

struct FindSpan {
    u32 start, len;                     // in the line as shown
};

// False when there is nothing to search for.
bool find_compile(FindQuery* q, const char* text, bool match_case);
// Canonical form of s[0, len) into out (room for len bytes); map (may be null) gets each character's column in s.
u32 find_canon(const char* s, u32 len, bool match_case, char* out, u32* map);
// First match in canonical text at or after `from`.
bool find_match(const FindQuery* q, const char* canon, u32 n, u32 from, u32* at, u32* mlen);
// Does the line hold a match?
bool find_in_line(const FindQuery* q, const char* s, u32 len);
// Fast SIMD anchor pre-filter over a raw text buffer (false guarantees no line inside can match `q`).
bool find_has_anchor(const FindQuery* q, const char* s, u32 len);
// Scans a contiguous multi-line text buffer where line `i` spans [off(i), off(i+1)) and `off(i)` is the leading u32
// at `(const u8*)lines + i * line_stride`. Appends matching line indices to `out` (up to `max`); returns count written.
u32 find_in_lines(const FindQuery* q, const char* text, u32 text_len, const void* lines, u32 line_stride,
                  u32 line_count, u32* out, u32 max);
// The matches of a line, as columns of the line (for highlighting). Returns how many were stored.
u32 find_spans(const FindQuery* q, const char* s, u32 len, FindSpan* out, u32 max);
// Does the byte pattern match at an address in [start, start + size) of mem[0, mem_size)?
bool find_in_bytes(const FindQuery* q, const u8* mem, u32 mem_size, u32 start, u32 size);
// Trigram Bloom filter (bits: FIND_BLOOM_WORDS u64s). Sound for both case-insensitive and case-sensitive queries.
void find_bloom_add_line(u64* bits, const char* s, u32 len);
// Same without the single-line 4096-byte clamp (for indexing contiguous multi-line function text buffers).
void find_bloom_add_text(u64* bits, const char* s, u32 len);
bool find_bloom_may_match(const FindQuery* q, const u64* bits);
// Lightweight C line syntax colorizer for displayed Find matches: fills `kinds[0, len)` with DcTokKind values.
void find_c_color_line(const char* s, u32 len, u8* kinds);
