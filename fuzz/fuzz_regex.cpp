// libFuzzer harness: Thompson NFA regex compiler/matcher, instruction pattern matcher, and byte pattern compiler.
#include "search/search.h"
#include <stdlib.h>
#include <string.h>

extern "C" int LLVMFuzzerTestOneInput(const u8* data, size_t size) {
    if (!data || size < 2) return 0;

    const u8 flags = (data[0] & 1u) ? (u8)RE_ICASE : 0u;
    const u8* rest = data + 1;
    const size_t rest_len = size - 1;

    // Split input into pattern + haystack at first NUL byte, or midpoint if no NUL is present.
    const u8* sep = (const u8*)memchr(rest, 0, rest_len);
    size_t pat_len = 0;
    const u8* hay = nullptr;
    size_t hay_len = 0;
    if (sep) {
        pat_len = (size_t)(sep - rest);
        hay = sep + 1;
        hay_len = rest_len - pat_len - 1;
    } else {
        pat_len = rest_len / 2;
        if (pat_len > 256u) pat_len = 256u;
        hay = rest + pat_len;
        hay_len = rest_len - pat_len;
    }

    char* pat = (char*)malloc(pat_len + 1u);
    if (!pat) return 0;
    if (pat_len) memcpy(pat, rest, pat_len);
    pat[pat_len] = '\0';

    char err[256] = {};

    // 1. Regex compile + find / search.
    Regex re = {};
    if (regex_compile(&re, pat, flags, err, (u32)sizeof(err))) {
        RegexScratch sc = {};
        (void)regex_find(&re, &sc, (const char*)hay, (u64)hay_len);
        u64 mbeg = 0, mend = 0;
        (void)regex_search(&re, &sc, hay, (u64)hay_len, 0, &mbeg, &mend);
        regex_scratch_free(&sc);
        regex_free(&re);
    }

    // 2. Instruction pattern compile + match.
    InsnPattern ip = {};
    if (insn_pattern_compile(&ip, pat, err, (u32)sizeof(err))) {
        char* hay_z = (char*)malloc(hay_len + 1u);
        if (hay_z) {
            if (hay_len) memcpy(hay_z, hay, hay_len);
            hay_z[hay_len] = '\0';
            for (u32 i = 0; i < ip.seq_len; ++i) {
                (void)insn_pattern_match(&ip, i, hay_z);
            }
            free(hay_z);
        }
    }

    // 3. Byte pattern compile + scan.
    BytePattern bp = {};
    if (pattern_compile(&bp, pat, err, (u32)sizeof(err))) {
        u64 hits[8] = {};
        (void)pattern_scan(&bp, hay, (u64)hay_len, 0, hits, (u32)ARRAY_COUNT(hits));
    }

    free(pat);
    return 0;
}
