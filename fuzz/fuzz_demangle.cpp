// libFuzzer harness: MSVC, Itanium C++, Rust legacy, and Rust v0 symbol demanglers.
#include "demangle/demangle.h"
#include <stdlib.h>
#include <string.h>

extern "C" int LLVMFuzzerTestOneInput(const u8* data, size_t size) {
    if (!data) return 0;

    char* s = (char*)malloc(size + 1u);
    if (!s) return 0;
    if (size) memcpy(s, data, size);
    s[size] = '\0';

    char out[4096];
    (void)demangle_kind(s);
    (void)demangle(s, out, (u32)sizeof(out), 0);
    (void)demangle(s, out, (u32)sizeof(out), DEM_NAME_ONLY);
    (void)demangle(s, out, 64u, DEM_TRUNCATE);

    const u32 nlen = size > 0xFFFFFFFFu ? 0xFFFFFFFFu : (u32)size;
    (void)demangle_n((const char*)data, nlen, out, (u32)sizeof(out), 0);

    free(s);
    return 0;
}
