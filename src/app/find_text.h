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

struct FindQuery {
    char pat[2][FIND_QUERY_MAX];        // canonical: the text; a hex number without its 0x prefix and leading zeros
    u32 len[2];                         // 0 = none
    u8 bytes[FIND_QUERY_MAX / 2];       // raw bytes
    u8 mask[FIND_QUERY_MAX / 2];        // 0xFF, or 0 for ??
    u32 byte_count;                     // 0 = not a byte pattern
    bool match_case;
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
// The matches of a line, as columns of the line (for highlighting). Returns how many were stored.
u32 find_spans(const FindQuery* q, const char* s, u32 len, FindSpan* out, u32 max);
// Does the byte pattern match at an address in [start, start + size) of mem[0, mem_size)?
bool find_in_bytes(const FindQuery* q, const u8* mem, u32 mem_size, u32 start, u32 size);
// Lightweight C line syntax colorizer for displayed Find matches: fills `kinds[0, len)` with DcTokKind values.
void find_c_color_line(const char* s, u32 len, u8* kinds);
