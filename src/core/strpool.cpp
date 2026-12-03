#include "core/strpool.h"
#include <stdlib.h>
#include <string.h>

static bool reserve(StrPool* p, u64 need) {
    if (need <= p->cap) return true;
    if (need > 0xFFFFFFF0ull) return false;
    u64 cap = p->cap ? p->cap : 4096;
    while (cap < need) cap *= 2;
    if (cap > 0xFFFFFFF0ull) cap = 0xFFFFFFF0ull;
    char* d = (char*)realloc(p->data, (size_t)cap);
    if (!d) return false;
    p->data = d;
    p->cap = (u32)cap;
    return true;
}

bool strpool_init(StrPool* p) {
    *p = {};
    if (!reserve(p, 1)) return false;
    p->data[0] = 0;
    p->size = 1;
    return true;
}

void strpool_free(StrPool* p) {
    free(p->data);
    hm_free(&p->interned);
    *p = {};
}

u32 strpool_add(StrPool* p, const char* s, u32 len) {
    if (!s) return 0;
    if (len == 0xFFFFFFFFu) {
        const size_t n = strlen(s);
        len = n > 0xFFFFFFu ? 0xFFFFFFu : (u32)n;
    }
    if (!len) return 0;
    if (!p->size && !strpool_init(p)) return 0;
    if (!reserve(p, (u64)p->size + len + 1)) return 0;
    const u32 off = p->size;
    memcpy(p->data + off, s, len);
    p->data[off + len] = 0;
    p->size += len + 1;
    return off;
}

u32 strpool_intern(StrPool* p, const char* s, u32 len) {
    if (!s) return 0;
    if (len == 0xFFFFFFFFu) {
        const size_t n = strlen(s);
        len = n > 0xFFFFFFu ? 0xFFFFFFu : (u32)n;
    }
    if (!len) return 0;
    const u64 h = hash64(s, len);
    u32 off;
    if (hm_get(&p->interned, h, &off)) {
        if (off < p->size && len < p->size - off && !memcmp(p->data + off, s, len) && p->data[off + len] == 0)
            return off;
        return strpool_add(p, s, len);      // 64-bit hash collision: keep the first one interned
    }
    off = strpool_add(p, s, len);
    if (off) hm_put(&p->interned, h, off);
    return off;
}

bool strpool_assign(StrPool* p, const char* blob, u32 size) {
    if (!size || blob[size - 1] != 0 || blob[0] != 0) return false;
    hm_clear(&p->interned);
    if (!reserve(p, size)) return false;
    memcpy(p->data, blob, size);
    p->size = size;
    return true;
}
